package store

import (
	"crypto/sha256"
	"database/sql"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"sort"
	"strconv"
	"strings"
)

// SecretInstance is one concrete secret instance in the value-free catalog.
type SecretInstance struct {
	SecretID         string
	Scope            string
	Unit             string
	AuthorityVersion int
	LiveVersion      sql.NullInt64
}

// AuthorityUnit is the instance selector of the authority path: a unit-scoped
// declaration has one value per unit, a deployment-scoped one has a single
// shared value.
func (s SecretInstance) AuthorityUnit() string {
	if s.Scope == ScopeUnit {
		return s.Unit
	}
	return ""
}

// RecordSecretGeneration upserts the catalog entry for one concrete instance.
// It records only identity and generation metadata.
func (s *Store) RecordSecretGeneration(deploymentID int64, secretID, scope, unit string, version int) error {
	if err := refuseReservedInstance(s.db, deploymentID, secretID, unit); err != nil {
		return err
	}
	_, err := s.db.Exec(`INSERT INTO secret_instances
        (deployment_id, secret_id, scope, unit, authority_version, created_at, updated_at)
        VALUES (?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT (deployment_id, secret_id, unit) DO UPDATE SET
            scope = excluded.scope,
            authority_version = excluded.authority_version,
            updated_at = excluded.updated_at`,
		deploymentID, secretID, scope, unit, version, now(), now())
	return err
}

// SecretInstances returns the catalog entries of one unit, or of the whole
// deployment when unit is empty.
func (s *Store) SecretInstances(deploymentID int64, unit string) ([]SecretInstance, error) {
	query := `SELECT secret_id, scope, unit, authority_version, live_version
        FROM secret_instances WHERE deployment_id = ?`
	args := []any{deploymentID}
	if unit != "" {
		query += ` AND unit = ?`
		args = append(args, unit)
	}
	query += ` ORDER BY unit, secret_id`

	rows, err := s.db.Query(query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []SecretInstance
	for rows.Next() {
		var instance SecretInstance
		if err := rows.Scan(&instance.SecretID, &instance.Scope, &instance.Unit,
			&instance.AuthorityVersion, &instance.LiveVersion); err != nil {
			return nil, err
		}
		out = append(out, instance)
	}
	return out, rows.Err()
}

// SecretInstanceOf returns one catalog entry.
func (s *Store) SecretInstanceOf(deploymentID int64, secretID, unit string) (SecretInstance, error) {
	instance := SecretInstance{SecretID: secretID, Unit: unit}
	err := s.db.QueryRow(`SELECT scope, authority_version, live_version FROM secret_instances
        WHERE deployment_id = ? AND secret_id = ? AND unit = ?`,
		deploymentID, secretID, unit).Scan(&instance.Scope, &instance.AuthorityVersion,
		&instance.LiveVersion)
	if errors.Is(err, sql.ErrNoRows) {
		return SecretInstance{}, ErrNotFound
	}
	return instance, err
}

// PurgeSecretInstances returns owned authority objects this unit exclusively
// owns. Import aliases are omitted: their materialization rows are deleted with
// the unit, but DestroyGenerated must never run against the producer path.
func (s *Store) PurgeSecretInstances(deployment, unit string) ([]SecretInstance, error) {
	rows, err := s.db.Query(`SELECT i.secret_id, i.scope, i.unit, i.authority_version, i.live_version
		FROM secret_instances i
		JOIN deployments d ON d.id = i.deployment_id
		LEFT JOIN secret_declarations decl
			ON decl.deployment_id = i.deployment_id AND decl.secret_id = i.secret_id
		WHERE d.name = ? AND i.unit = ?
		AND COALESCE(decl.source, 'generated') = 'generated'
		AND COALESCE(decl.type, 'password') NOT IN ('service_endpoint', 'database_credentials', 'oidc_client')
		AND (
			i.scope = 'unit' OR NOT EXISTS (
				SELECT 1 FROM secret_instances other
				WHERE other.deployment_id = i.deployment_id
				AND other.secret_id = i.secret_id AND other.unit != i.unit
			)
		) ORDER BY i.secret_id`, deployment, unit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []SecretInstance
	for rows.Next() {
		var instance SecretInstance
		if err := rows.Scan(&instance.SecretID, &instance.Scope, &instance.Unit,
			&instance.AuthorityVersion, &instance.LiveVersion); err != nil {
			return nil, err
		}
		out = append(out, instance)
	}
	return out, rows.Err()
}

// Concrete cardinalities of an owned secret, mirroring the manifest scope.
const (
	ScopeDeployment = "deployment"
	ScopeUnit       = "unit"
)

// Owned secret lifecycle states. They mirror the manifest declaration: active
// is the ordinary state and retired is the deliberate first step of removal.
const (
	SecretActive  = "active"
	SecretRetired = "retired"
)

// Declaration source kinds mirrored from the contract.
const (
	SecretSourceGenerated = "generated"
	SecretSourceImport    = "import"
	// SecretSourceSupplied is an operator-supplied password: adopted and
	// rotated from concealed input, never minted, delivered to installations.
	SecretSourceSupplied = "supplied"
)

// Owned resource types mirrored from the contract.
const (
	SecretTypePassword            = "password"
	SecretTypeServiceEndpoint     = "service_endpoint"
	SecretTypeDatabaseCredentials = "database_credentials"
	SecretTypeOIDCClient          = "oidc_client"
)

// Grant lifecycle. Active delivers; suspended keeps the value-free relationship
// after the consumer retires the import so the transition can reverse.
const (
	GrantActive    = "active"
	GrantSuspended = "suspended"
)

var (
	// ErrActiveSecretRemoval reports an active owned declaration disappearing
	// instead of retiring first.
	ErrActiveSecretRemoval = errors.New("an active secret cannot be removed; declare it retired first")
	// ErrSecretNotRetired reports a retired declaration disappearing while a
	// unit still materializes it, so retirement has not taken effect yet.
	ErrSecretNotRetired = errors.New("a retired secret cannot be removed until every unit has stopped materializing it")
	// ErrSecretScopeChange reports a redeclaration that would change how many
	// concrete instances a logical secret owns.
	ErrSecretScopeChange = errors.New("changing an owned secret's scope is not supported; retire and remove it first")
	// ErrExportHasConsumers reports a producer changing or withdrawing an export
	// that still has consumer grants (active or suspended).
	ErrExportHasConsumers = errors.New("an exported secret still has consumer grants")
	// ErrImportRejected reports a consumer import that names no usable export.
	ErrImportRejected = errors.New("import is not accepted")
	// ErrSecretIdentityChange reports rebinding an existing secret id to a
	// different source or import target without retire→remove first.
	ErrSecretIdentityChange = errors.New("a secret id keeps its source and import target until it is retired and removed")
	// ErrSecretDestroying reports a revision declaring a secret whose authority
	// material an accepted removal is destroying or has already destroyed.
	ErrSecretDestroying = errors.New("this secret's authority material is being destroyed by an accepted removal; " +
		"complete that removal before declaring the secret again")
)

// SecretDeclaration is the value-free desired-state record of one secret:
// owned generated resources and local import aliases share the catalog.
type SecretDeclaration struct {
	SecretID string
	Source   string
	Scope    string
	State    string
	ImportID string
	// ProducerUnit selects which instance of a unit-scoped export this import
	// consumes. It is empty for a deployment-scoped export, which has one.
	ProducerUnit       string
	ExportProtected    *bool
	ExportLocality     string
	ExportCapabilities []string
	Type               string
	Endpoint           string
	Protocol           string
	Port               int
	Issuer             string
	LeaseTTL           string
	LeaseMaxTTL        string
	BeforeExpiry       string
	// RotationInterval is the issued database export's in-place password
	// rotation period; it is empty on the dynamic export.
	RotationInterval string
	// Extensions is an import's requested database extension list.
	Extensions []string
	// OIDC client parameters belong on an import of an oidc_client capability.
	ApplicationType string
	Confidential    bool
	// Redirects is the import's non-empty, unique callback list in declaration
	// order: route-relative for Web, exact absolute values for native.
	Redirects  []string
	PostLogout string
	Roles      []string
	SystemUser string
	PublicKey  string
	// Validates names the existing logical IAM client a resource-server import
	// verifies access tokens for, as deployment/<deployment>/<unit>/<client-alias>.
	Validates string
	// Import-only field-family presence survives contract decoding so producer
	// type resolution can reject even explicit empty or false foreign fields.
	DatabaseParameters bool
	OIDCParameters     bool
}

// IsResourceServer reports an import that only validates access tokens of an
// existing IAM client: it reconciles no application and holds no credential.
func (d SecretDeclaration) IsResourceServer() bool {
	return d.Validates != ""
}

// Database export modes. One adapter exports two capabilities: the dynamic
// `database` capability, which issues one lease per binding, and the issued
// `database-static` capability, which materializes one durable login owner per
// consumer unit. The rotation policy is what distinguishes them — contract
// validation admits a lease window on exactly one and an in-place interval on
// exactly the other — so no second stored field can drift out of step with it.
const (
	DatabaseModeDynamic = "dynamic"
	DatabaseModeIssued  = "issued"
)

// DatabaseMode reports which of the two sibling database exports this producer
// declaration is, or the empty string when it is not a database export.
func (d SecretDeclaration) DatabaseMode() string {
	switch {
	case d.Type != SecretTypeDatabaseCredentials || d.Source == SecretSourceImport:
		return ""
	case d.RotationInterval != "":
		return DatabaseModeIssued
	default:
		return DatabaseModeDynamic
	}
}

// joinExtensions stores a requested extension list as one canonical value:
// sorted, deduplicated and comma separated, so an unordered manifest list is
// not a spurious declaration change.
func joinExtensions(extensions []string) string {
	if len(extensions) == 0 {
		return ""
	}
	unique := append([]string(nil), extensions...)
	sort.Strings(unique)
	return strings.Join(slices.Compact(unique), ",")
}

func splitExtensions(value string) []string {
	if value == "" {
		return nil
	}
	return strings.Split(value, ",")
}

// joinRedirects stores a declared redirect list as one value, in declaration
// order. A route path admits commas, so `app.http:/oauth/callback,final` is one
// redirect the extensions encoding would reload as two. A raw newline is not a
// valid route-path character, which makes it the unambiguous separator, and a
// value carried over from the earlier scalar column is already a one-entry list.
func joinRedirects(redirects []string) string {
	return strings.Join(redirects, "\n")
}

func splitRedirects(value string) []string {
	if value == "" {
		return nil
	}
	return strings.Split(value, "\n")
}

// SecretAuthority names one concrete authority instance of a logical secret.
// Unit is the instance selector Wepwawet derives the deterministic authority
// location from: empty for a deployment-scoped instance.
type SecretAuthority struct {
	SecretID string
	Scope    string
	Unit     string
}

// Grant is one value-free producer→consumer relationship.
type Grant struct {
	ProducerDeployment string
	ProducerSecret     string
	// ProducerUnit selects the producer instance a unit-scoped export delivers.
	ProducerUnit       string
	ConsumerDeployment string
	ConsumerAlias      string
	State              string
}

// ImportConsumer is one consumer unit that must receive a producer generation
// through ordinary activation after the producer rotates.
type ImportConsumer struct {
	Deployment string
	Unit       string
	Alias      string
	Target     string
	Scope      string
}

// querier is the read surface shared by the database handle and a transaction,
// so the same lifecycle checks run before and inside revision acceptance.
type querier interface {
	Query(query string, args ...any) (*sql.Rows, error)
	QueryRow(query string, args ...any) *sql.Row
}

// SecretDeclarations returns the owned declarations of one deployment.
func (s *Store) SecretDeclarations(deploymentID int64) ([]SecretDeclaration, error) {
	return secretDeclarations(s.db, deploymentID)
}

func secretDeclarations(q querier, deploymentID int64) ([]SecretDeclaration, error) {
	rows, err := q.Query(`SELECT secret_id, source, scope, state, import_id,
        export_protected, export_locality, type, endpoint, port, issuer,
        lease_ttl, lease_max_ttl, before_expiry, rotation_interval, extensions,
        confidential, redirects, post_logout, roles, system_user, public_key,
        protocol, export_capabilities, validates, application_type, producer_unit
        FROM secret_declarations
        WHERE deployment_id = ? ORDER BY secret_id`, deploymentID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []SecretDeclaration
	for rows.Next() {
		var declaration SecretDeclaration
		var importID, locality sql.NullString
		var protected sql.NullInt64
		var extensions, redirects, roles, capabilities string
		var confidential int
		if err := rows.Scan(&declaration.SecretID, &declaration.Source, &declaration.Scope,
			&declaration.State, &importID, &protected, &locality,
			&declaration.Type, &declaration.Endpoint, &declaration.Port,
			&declaration.Issuer, &declaration.LeaseTTL, &declaration.LeaseMaxTTL,
			&declaration.BeforeExpiry, &declaration.RotationInterval, &extensions,
			&confidential, &redirects, &declaration.PostLogout, &roles,
			&declaration.SystemUser, &declaration.PublicKey, &declaration.Protocol,
			&capabilities, &declaration.Validates, &declaration.ApplicationType,
			&declaration.ProducerUnit); err != nil {
			return nil, err
		}
		declaration.Extensions = splitExtensions(extensions)
		declaration.Redirects = splitRedirects(redirects)
		declaration.Roles = splitExtensions(roles)
		declaration.ExportCapabilities = splitExtensions(capabilities)
		declaration.Confidential = confidential != 0
		declaration.ImportID = importID.String
		if protected.Valid {
			value := protected.Int64 != 0
			declaration.ExportProtected = &value
		}
		declaration.ExportLocality = locality.String
		out = append(out, declaration)
	}
	return out, rows.Err()
}

// Grants returns every grant involving this deployment as producer or consumer.
func (s *Store) Grants(deployment string) ([]Grant, error) {
	rows, err := s.db.Query(`SELECT pd.name, g.producer_secret_id, g.producer_unit,
        cd.name, g.consumer_alias, g.state
        FROM secret_grants g
        JOIN deployments pd ON pd.id = g.producer_deployment_id
        JOIN deployments cd ON cd.id = g.consumer_deployment_id
        WHERE pd.name = ? OR cd.name = ?
        ORDER BY pd.name, g.producer_secret_id, cd.name, g.consumer_alias`,
		deployment, deployment)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Grant
	for rows.Next() {
		var grant Grant
		if err := rows.Scan(&grant.ProducerDeployment, &grant.ProducerSecret, &grant.ProducerUnit,
			&grant.ConsumerDeployment, &grant.ConsumerAlias, &grant.State); err != nil {
			return nil, err
		}
		out = append(out, grant)
	}
	return out, rows.Err()
}

// SecretAuthorityVersion returns the current logical authority generation of
// one secret. Deployment-scoped resources may have an empty-unit adoption
// marker alongside per-unit delivery rows; MAX is the single current generation
// and never prefers a stale marker over a newer delivery row.
func (s *Store) SecretAuthorityVersion(deploymentID int64, secretID string) (int, error) {
	var version sql.NullInt64
	err := s.db.QueryRow(`SELECT MAX(authority_version) FROM secret_instances
        WHERE deployment_id = ? AND secret_id = ?`,
		deploymentID, secretID).Scan(&version)
	if err != nil {
		return 0, err
	}
	if !version.Valid || version.Int64 <= 0 {
		return 0, ErrNotFound
	}
	return int(version.Int64), nil
}

// ImportGrantOf returns the active producer reference one consumer alias holds.
// It is the authorization record an accepted revision wrote, so delivery never
// re-derives a producer from a declaration string.
func (s *Store) ImportGrantOf(consumerDeploymentID int64, alias string) (Grant, error) {
	var grant Grant
	err := s.db.QueryRow(`SELECT pd.name, g.producer_secret_id, g.producer_unit,
        cd.name, g.consumer_alias, g.state
        FROM secret_grants g
        JOIN deployments pd ON pd.id = g.producer_deployment_id
        JOIN deployments cd ON cd.id = g.consumer_deployment_id
        WHERE g.consumer_deployment_id = ? AND g.consumer_alias = ?`,
		consumerDeploymentID, alias).Scan(&grant.ProducerDeployment, &grant.ProducerSecret,
		&grant.ProducerUnit, &grant.ConsumerDeployment, &grant.ConsumerAlias, &grant.State)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		return Grant{}, ErrNotFound
	case err != nil:
		return Grant{}, err
	case grant.State != GrantActive:
		return Grant{}, ErrNotFound
	}
	return grant, nil
}

// SecretAuthorityVersionOf returns the current authority generation of one
// concrete instance. An empty unit selects the deployment-scoped instance, so a
// unit-scoped export never resolves through a sibling unit's generation.
func (s *Store) SecretAuthorityVersionOf(deploymentID int64, secretID, unit string) (int, error) {
	if unit == "" {
		return s.SecretAuthorityVersion(deploymentID, secretID)
	}
	var version sql.NullInt64
	err := s.db.QueryRow(`SELECT authority_version FROM secret_instances
        WHERE deployment_id = ? AND secret_id = ? AND unit = ?`,
		deploymentID, secretID, unit).Scan(&version)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		return 0, ErrNotFound
	case err != nil:
		return 0, err
	case !version.Valid || version.Int64 <= 0:
		return 0, ErrNotFound
	}
	return int(version.Int64), nil
}

// ImportConsumers lists active consumer units that bind a producer's export and
// must redeploy when that export rotates. Suspended grants are omitted.
// producerUnit selects one instance of a unit-scoped export, so rotating it
// never reaches a consumer of a sibling instance; it is empty for a
// deployment-scoped export, which has one instance and one consumer set.
//
// A returned unit is a candidate, not a proven binding: only the compiled
// bundle knows which services bind an alias, so a caller that plans unit work
// skips a unit whose bundle has no binding for it. An import consumed only by
// an application installation therefore yields no unit here, and the
// installation secret controller delivers it instead.
func (s *Store) ImportConsumers(producerDeployment, producerSecret, producerUnit string) ([]ImportConsumer, error) {
	rows, err := s.db.Query(`SELECT cd.name, u.name, g.consumer_alias, u.target, d.scope
        FROM secret_grants g
        JOIN deployments pd ON pd.id = g.producer_deployment_id
        JOIN deployments cd ON cd.id = g.consumer_deployment_id
        JOIN units u ON u.deployment_id = g.consumer_deployment_id AND u.state = ?
        JOIN secret_declarations d ON d.deployment_id = g.consumer_deployment_id
            AND d.secret_id = g.consumer_alias AND d.state = ?
        WHERE pd.name = ? AND g.producer_secret_id = ? AND g.producer_unit = ? AND g.state = ?
        ORDER BY cd.name, u.name`,
		UnitActive, SecretActive, producerDeployment, producerSecret, producerUnit, GrantActive)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []ImportConsumer
	for rows.Next() {
		var consumer ImportConsumer
		if err := rows.Scan(&consumer.Deployment, &consumer.Unit, &consumer.Alias,
			&consumer.Target, &consumer.Scope); err != nil {
			return nil, err
		}
		out = append(out, consumer)
	}
	return out, rows.Err()
}

// planSecretLifecycle diffs the declared set against the catalog and returns the
// authority instances to destroy together with the logical identities losing
// their catalog ownership. An illegal disappearance or redeclaration is an error
// and nothing in the revision is removed. Import aliases never own authority
// material, so their removal only drops catalog and grant rows.
func planSecretLifecycle(q querier, deploymentID int64, declared []SecretDeclaration) ([]SecretAuthority, []string, error) {
	existing, err := secretDeclarations(q, deploymentID)
	if err != nil {
		return nil, nil, err
	}
	catalogued := make(map[string]SecretDeclaration, len(existing))
	for _, declaration := range existing {
		catalogued[declaration.SecretID] = declaration
	}
	keep := make(map[string]struct{}, len(declared))
	for _, declaration := range declared {
		keep[declaration.SecretID] = struct{}{}
		current := catalogued[declaration.SecretID]
		if current.SecretID != "" {
			// Logical identity is immutable until retire→remove: a different
			// source or import target is a new object under a free id.
			if current.Source == "" {
				current.Source = SecretSourceGenerated
			}
			if declaration.Source == "" {
				declaration.Source = SecretSourceGenerated
			}
			if current.Source != declaration.Source ||
				ownedType(current) != ownedType(declaration) ||
				(current.Source == SecretSourceImport &&
					(current.ImportID != declaration.ImportID ||
						current.ProducerUnit != declaration.ProducerUnit)) {
				// The mode-sibling rebind is the one exception: a retired import
				// of one database export returns to active against its sibling.
				rebind, err := modeSiblingRebind(q, deploymentID, current, declaration)
				if err != nil {
					return nil, nil, err
				}
				if !rebind {
					return nil, nil, fmt.Errorf("secret %q: %w", declaration.SecretID, ErrSecretIdentityChange)
				}
			}
			// Export transition checks use the catalogued owned source even when
			// a bad revision tries to redeclare the id as an import.
			if current.Source != SecretSourceImport {
				if current.Scope != declaration.Scope && declaration.Source != SecretSourceImport {
					return nil, nil, fmt.Errorf("secret %q is scoped %q and this revision declares %q: %w",
						declaration.SecretID, current.Scope, declaration.Scope, ErrSecretScopeChange)
				}
				if err := checkProducerExportTransition(q, deploymentID, current, declaration); err != nil {
					return nil, nil, err
				}
			}
			continue
		}
		if declaration.Source == SecretSourceImport {
			continue
		}
	}
	var removals []SecretAuthority
	var removed []string
	for _, current := range existing {
		if _, still := keep[current.SecretID]; still {
			continue
		}
		if current.State != SecretRetired {
			return nil, nil, fmt.Errorf("secret %q: %w", current.SecretID, ErrActiveSecretRemoval)
		}
		delivered, err := stillDelivered(q, deploymentID, current.SecretID)
		if err != nil {
			return nil, nil, err
		}
		if delivered {
			return nil, nil, fmt.Errorf("secret %q: %w", current.SecretID, ErrSecretNotRetired)
		}
		if current.Source != SecretSourceImport {
			if err := requireNoGrants(q, deploymentID, current.SecretID); err != nil {
				return nil, nil, fmt.Errorf("secret %q: %w", current.SecretID, err)
			}
			if current.Type != SecretTypeServiceEndpoint && current.Type != SecretTypeDatabaseCredentials &&
				current.Type != SecretTypeOIDCClient {
				instances, err := authorityInstances(q, deploymentID, current)
				if err != nil {
					return nil, nil, err
				}
				removals = append(removals, instances...)
			}
		}
		removed = append(removed, current.SecretID)
	}
	return removals, removed, nil
}

// checkProducerExportTransition refuses producer changes that would strand or
// silently rebind active or suspended consumer grants.
func checkProducerExportTransition(q querier, deploymentID int64, current, next SecretDeclaration) error {
	if next.Source == SecretSourceImport {
		return nil
	}
	secretID := next.SecretID
	if secretID == "" {
		secretID = current.SecretID
	}
	count, err := grantCount(q, deploymentID, secretID)
	if err != nil {
		return err
	}
	if count == 0 {
		return nil
	}
	// Grants exist: the export identity must keep serving them.
	if next.State == SecretRetired {
		return fmt.Errorf("secret %q: %w", secretID, ErrExportHasConsumers)
	}
	if next.ExportLocality == "" {
		return fmt.Errorf("secret %q: %w", secretID, ErrExportHasConsumers)
	}
	if current.SecretID != "" {
		if current.ExportLocality != next.ExportLocality && !isOIDCTargetToFleetMigration(current, next) {
			return fmt.Errorf("secret %q: %w", secretID, ErrExportHasConsumers)
		}
		if next.Type == SecretTypeOIDCClient && next.ExportLocality == "fleet" {
			if err := requireSingleActiveOIDCProvider(q, deploymentID, "", secretID); err != nil {
				return err
			}
		}
		if err := rejectInUseCapabilityRemoval(q, deploymentID, secretID,
			current.ExportCapabilities, next.ExportCapabilities); err != nil {
			return err
		}
	}
	return nil
}

// isOIDCTargetToFleetMigration is the one safe in-use locality transition. It
// widens reachability to the already-central issuer without changing the
// logical capability, its management endpoint or the public material that
// identifies the authority. Every other locality change still requires
// consumers to detach first.
func isOIDCTargetToFleetMigration(current, next SecretDeclaration) bool {
	return current.Type == SecretTypeOIDCClient && next.Type == SecretTypeOIDCClient &&
		current.State == SecretActive && next.State == SecretActive &&
		current.ExportLocality == "target" && next.ExportLocality == "fleet" &&
		current.Endpoint == next.Endpoint && current.Port == next.Port &&
		current.Issuer == next.Issuer && current.SystemUser == next.SystemUser &&
		current.PublicKey == next.PublicKey
}

func requireSingleActiveOIDCProvider(q querier, deploymentID int64, deployment, secretID string) error {
	rows, err := q.Query(`SELECT name, target FROM units
		WHERE deployment_id = ? AND state = ? ORDER BY name`, deploymentID, UnitActive)
	if err != nil {
		return err
	}
	defer rows.Close()
	var providers []string
	for rows.Next() {
		var name, target string
		if err := rows.Scan(&name, &target); err != nil {
			return err
		}
		providers = append(providers, name+"@"+target)
	}
	if err := rows.Err(); err != nil {
		return err
	}
	identity := secretID
	if deployment != "" {
		identity = "deployment/" + deployment + "/" + secretID
	}
	if len(providers) != 1 {
		return fmt.Errorf("oidc export %s needs exactly one active producer unit, got %d: %s",
			identity, len(providers), strings.Join(providers, ", "))
	}
	return nil
}

func rejectInUseCapabilityRemoval(q querier, deploymentID int64, secretID string, current, next []string) error {
	allowed := map[string]bool{}
	for _, capability := range next {
		allowed[capability] = true
	}
	removed := map[string]bool{}
	for _, capability := range current {
		if !allowed[capability] {
			removed[capability] = true
		}
	}
	if len(removed) == 0 {
		return nil
	}
	rows, err := q.Query(`SELECT capabilities FROM service_workload_grants
		WHERE producer_deployment_id = ? AND producer_secret_id = ? AND desired_present = 1`,
		deploymentID, secretID)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var requested string
		if err := rows.Scan(&requested); err != nil {
			return err
		}
		for _, capability := range splitExtensions(requested) {
			if removed[capability] {
				return fmt.Errorf("secret %q cannot remove capability %q while a consumer requests it: %w",
					secretID, capability, ErrExportHasConsumers)
			}
		}
	}
	return rows.Err()
}

func requireNoGrants(q querier, deploymentID int64, secretID string) error {
	count, err := grantCount(q, deploymentID, secretID)
	if err != nil {
		return err
	}
	if count > 0 {
		return ErrExportHasConsumers
	}
	return nil
}

func grantCount(q querier, producerDeploymentID int64, producerSecret string) (int, error) {
	var count int
	err := q.QueryRow(`SELECT COUNT(*) FROM secret_grants
        WHERE producer_deployment_id = ? AND producer_secret_id = ?`,
		producerDeploymentID, producerSecret).Scan(&count)
	return count, err
}

// stillDelivered reports whether any unit may still hold this secret. That is
// true while a catalogued instance is materialized, and also while an already
// queued or running activation carries a binding for it: such a step was
// composed from an older bundle and can still write the value to its host after
// this check. Only value-free operation metadata is read.
func stillDelivered(q querier, deploymentID int64, secretID string) (bool, error) {
	var materialized int
	if err := q.QueryRow(`SELECT COUNT(*) FROM secret_instances
        WHERE deployment_id = ? AND secret_id = ? AND live_version IS NOT NULL`,
		deploymentID, secretID).Scan(&materialized); err != nil {
		return false, err
	}
	if materialized > 0 {
		return true, nil
	}
	var deployment string
	if err := q.QueryRow(`SELECT name FROM deployments WHERE id = ?`,
		deploymentID).Scan(&deployment); err != nil {
		return false, err
	}
	if held, err := installationSecretDelivered(q, deployment, secretID); err != nil || held {
		return held, err
	}
	rows, err := q.Query(`SELECT s.payload FROM operations o JOIN steps s ON s.operation_id = o.id
        WHERE o.type = ? AND o.status IN (?, ?)`, opActivate, StatusQueued, StatusRunning)
	if err != nil {
		return false, err
	}
	defer rows.Close()
	for rows.Next() {
		var payload string
		if err := rows.Scan(&payload); err != nil {
			return false, err
		}
		var body activationPayload
		if json.Unmarshal([]byte(payload), &body) != nil || body.Deployment != deployment {
			continue
		}
		for _, binding := range body.Secrets {
			if binding.Secret == secretID {
				return true, nil
			}
		}
	}
	if err := rows.Err(); err != nil {
		return false, err
	}
	// A non-terminal rotation participant still names this local alias and can
	// deliver after the check if the plan is resumed.
	var pendingRotation int
	if err := q.QueryRow(`SELECT COUNT(*) FROM secret_rotation_participants p
        JOIN secret_rotations r ON r.id = p.rotation_id
        WHERE p.deployment = ? AND r.status IN (?, ?, ?)
          AND p.status IN (?, ?, ?)
          AND p.payload LIKE ?`,
		deployment, RotationPlanned, RotationActivating, RotationFailed,
		ParticipantPending, ParticipantQueued, ParticipantFailed,
		`%"secret":"`+secretID+`"%`).Scan(&pendingRotation); err != nil {
		return false, err
	}
	return pendingRotation > 0, nil
}

// authorityInstances enumerates the concrete authority locations one logical
// declaration owns. A deployment-scoped declaration always owns exactly one,
// whether or not a unit ever catalogued a generation for it.
func authorityInstances(q querier, deploymentID int64, declaration SecretDeclaration) ([]SecretAuthority, error) {
	if declaration.Scope != ScopeUnit {
		return []SecretAuthority{{SecretID: declaration.SecretID, Scope: declaration.Scope}}, nil
	}
	rows, err := q.Query(`SELECT DISTINCT unit FROM secret_instances
        WHERE deployment_id = ? AND secret_id = ? AND unit != '' ORDER BY unit`,
		deploymentID, declaration.SecretID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []SecretAuthority
	for rows.Next() {
		instance := SecretAuthority{SecretID: declaration.SecretID, Scope: declaration.Scope}
		if err := rows.Scan(&instance.Unit); err != nil {
			return nil, err
		}
		out = append(out, instance)
	}
	return out, rows.Err()
}

// reserveDestruction records the exact authority instances an accepted removal
// is about to destroy. It writes in the transaction that planned the removal
// and is committed by it, before the destroying call starts, and it is not
// undone by the acceptance transaction that follows: a reservation has to
// outlive both, because material may already be gone when that transaction
// rolls back and the process itself may die between the two.
func reserveDestruction(tx *sql.Tx, deploymentID int64, instances []SecretAuthority) error {
	for _, instance := range instances {
		if _, err := tx.Exec(`INSERT INTO secret_destruction_reservations
            (deployment_id, secret_id, unit, scope, reserved_at) VALUES (?, ?, ?, ?, ?)
            ON CONFLICT (deployment_id, secret_id, unit) DO UPDATE SET
                scope = excluded.scope, reserved_at = excluded.reserved_at`,
			deploymentID, instance.SecretID, instance.Unit, instance.Scope, now()); err != nil {
			return err
		}
	}
	return nil
}

// releaseDestruction drops the reservations of instances whose removal is
// committing in tx, so the guard lives exactly as long as the window it covers.
func releaseDestruction(tx *sql.Tx, deploymentID int64, instances []SecretAuthority) error {
	for _, instance := range instances {
		if _, err := tx.Exec(`DELETE FROM secret_destruction_reservations
            WHERE deployment_id = ? AND secret_id = ? AND unit = ?`,
			deploymentID, instance.SecretID, instance.Unit); err != nil {
			return err
		}
	}
	return nil
}

// refuseReservedDeclarations rejects a revision that declares a secret whose
// material is reserved for destruction. This runs inside every acceptance
// transaction, which is what stops a concurrent revision from committing a
// reactivation across the destroying window; the removing revision itself never
// declares the secrets it removes, so it is unaffected.
func refuseReservedDeclarations(q querier, deploymentID int64, declared []SecretDeclaration) error {
	if len(declared) == 0 {
		return nil
	}
	rows, err := q.Query(`SELECT DISTINCT secret_id FROM secret_destruction_reservations
        WHERE deployment_id = ?`, deploymentID)
	if err != nil {
		return err
	}
	defer rows.Close()
	reserved := map[string]struct{}{}
	for rows.Next() {
		var secretID string
		if err := rows.Scan(&secretID); err != nil {
			return err
		}
		reserved[secretID] = struct{}{}
	}
	if err := rows.Err(); err != nil {
		return err
	}
	for _, declaration := range declared {
		if _, held := reserved[declaration.SecretID]; held {
			return fmt.Errorf("secret %q: %w", declaration.SecretID, ErrSecretDestroying)
		}
	}
	return nil
}

// refuseReservedInstance rejects catalogueing a generation for an instance whose
// material is being destroyed, so a reactivation that slipped past desired state
// still cannot mint material inside the destroying window.
func refuseReservedInstance(q querier, deploymentID int64, secretID, unit string) error {
	var reserved int
	if err := q.QueryRow(`SELECT COUNT(*) FROM secret_destruction_reservations
        WHERE deployment_id = ? AND secret_id = ? AND unit IN (?, '')`,
		deploymentID, secretID, unit).Scan(&reserved); err != nil {
		return err
	}
	if reserved > 0 {
		return fmt.Errorf("secret %q: %w", secretID, ErrSecretDestroying)
	}
	return nil
}

// replaceSecrets reconciles the declared secrets of one revision, including
// import grants, and reports the concrete authority instances owned removals
// cover. Grant and catalog writes share the revision transaction so a rejected
// transition never leaves a half-applied consumer relationship.
func replaceSecrets(tx *sql.Tx, deploymentID int64, declared []SecretDeclaration, bindings []ServiceBinding) ([]SecretAuthority, error) {
	if err := refuseReservedDeclarations(tx, deploymentID, declared); err != nil {
		return nil, err
	}
	// Identity checks run before import resolution so a generated→import attempt
	// is rejected as a rebind rather than as a missing export lookup.
	if err := checkSecretIdentities(tx, deploymentID, declared); err != nil {
		return nil, err
	}
	resolved, err := resolveDeclarations(tx, deploymentID, declared, bindings)
	if err != nil {
		return nil, err
	}
	removals, removed, err := planSecretLifecycle(tx, deploymentID, resolved)
	if err != nil {
		return nil, err
	}
	for _, declaration := range resolved {
		if err := upsertDeclaration(tx, deploymentID, declaration); err != nil {
			return nil, err
		}
		if err := ensureServiceEndpointGeneration(tx, deploymentID, declaration); err != nil {
			return nil, err
		}
		if err := ensureDatabaseIssuerGeneration(tx, deploymentID, declaration); err != nil {
			return nil, err
		}
	}
	for _, declaration := range resolved {
		if declaration.Source == SecretSourceImport {
			if err := upsertGrant(tx, deploymentID, declaration); err != nil {
				return nil, err
			}
		}
	}
	for _, secretID := range removed {
		if _, err := tx.Exec(`DELETE FROM secret_grants
            WHERE consumer_deployment_id = ? AND consumer_alias = ?`, deploymentID, secretID); err != nil {
			return nil, err
		}
		if _, err := tx.Exec(`DELETE FROM secret_instances
            WHERE deployment_id = ? AND secret_id = ?`, deploymentID, secretID); err != nil {
			return nil, err
		}
		if _, err := tx.Exec(`DELETE FROM secret_declarations
            WHERE deployment_id = ? AND secret_id = ?`, deploymentID, secretID); err != nil {
			return nil, err
		}
	}
	return removals, nil
}

// checkSecretIdentities refuses rebinding an existing secret id to a different
// source kind or import target without retire→remove.
func checkSecretIdentities(q querier, deploymentID int64, declared []SecretDeclaration) error {
	existing, err := secretDeclarations(q, deploymentID)
	if err != nil {
		return err
	}
	catalogued := make(map[string]SecretDeclaration, len(existing))
	for _, declaration := range existing {
		if declaration.Source == "" {
			declaration.Source = SecretSourceGenerated
		}
		catalogued[declaration.SecretID] = declaration
	}
	for _, declaration := range declared {
		current, known := catalogued[declaration.SecretID]
		if !known {
			continue
		}
		source := declaration.Source
		if source == "" {
			source = SecretSourceGenerated
		}
		if current.Source != source || ownedType(current) != ownedType(declaration) ||
			(current.Source == SecretSourceImport &&
				(current.ImportID != declaration.ImportID ||
					current.ProducerUnit != declaration.ProducerUnit)) {
			// The one exception is the mode-sibling rebind: a retired import of
			// one database export returns to active against its sibling, keeping
			// the alias and the consumer-derived database it resolves to.
			rebind, err := modeSiblingRebind(q, deploymentID, current, declaration)
			if err != nil {
				return err
			}
			if !rebind {
				return fmt.Errorf("secret %q: %w", declaration.SecretID, ErrSecretIdentityChange)
			}
		}
	}
	return nil
}

// resolveDeclarations fills import scope from the producer export and rejects
// imports that name nothing usable. Sibling exports come from the same
// candidate revision, so both sides can be accepted together.
func resolveDeclarations(tx *sql.Tx, deploymentID int64, declared []SecretDeclaration, bindings []ServiceBinding) ([]SecretDeclaration, error) {
	var consumerName string
	if err := tx.QueryRow(`SELECT name FROM deployments WHERE id = ?`, deploymentID).Scan(&consumerName); err != nil {
		return nil, err
	}
	local := make(map[string]SecretDeclaration, len(declared))
	for _, declaration := range declared {
		local[declaration.SecretID] = declaration
	}
	out := make([]SecretDeclaration, 0, len(declared))
	for _, declaration := range declared {
		if declaration.Source == "" {
			declaration.Source = SecretSourceGenerated
		}
		if declaration.State == "" {
			declaration.State = SecretActive
		}
		if declaration.Source != SecretSourceImport {
			if (declaration.Type == SecretTypeDatabaseCredentials || declaration.Type == SecretTypeOIDCClient) &&
				declaration.Scope == "" {
				declaration.Scope = ScopeDeployment
			}
			out = append(out, declaration)
			continue
		}
		producerDeployment, producerSecret, err := parseImportID(declaration.ImportID)
		if err != nil {
			return nil, fmt.Errorf("secret %q: %w: %v", declaration.SecretID, ErrImportRejected, err)
		}
		consumers := importConsumerUnits(bindings, declaration.SecretID)
		sibling := producerDeployment == consumerName && declaration.ProducerUnit != ""
		var producerID int64
		var scope, state, producerSource, producerType, producerProtocol, producerCapabilities string
		var protected sql.NullInt64
		var locality sql.NullString
		if sibling {
			export := local[producerSecret]
			if export.Source != SecretSourceGenerated || export.Type != SecretTypePassword ||
				export.Scope != ScopeUnit || export.ExportLocality != "fleet" {
				return nil, fmt.Errorf("secret %q: %w: %s must export a unit-scoped generated password",
					declaration.SecretID, ErrImportRejected, declaration.ImportID)
			}
			if declaration.State == SecretActive && (len(consumers) == 0 || slices.Contains(consumers, declaration.ProducerUnit)) {
				return nil, fmt.Errorf("secret %q: %w: bind this import only to other units than %q",
					declaration.SecretID, ErrImportRejected, declaration.ProducerUnit)
			}
			producerID = deploymentID
			scope, state, producerType = export.Scope, export.State, export.Type
			locality.String = export.ExportLocality
			if state == "" {
				state = SecretActive
			}
			if export.ExportProtected != nil && *export.ExportProtected {
				protected = sql.NullInt64{Int64: 1, Valid: true}
			}
		} else {
			err = tx.QueryRow(`SELECT d.id, s.scope, s.state, s.export_protected, s.export_locality, s.type, s.source,
			s.protocol, s.export_capabilities
            FROM deployments d JOIN secret_declarations s ON s.deployment_id = d.id
            WHERE d.name = ? AND s.secret_id = ? AND s.source IN (?, ?)`,
				producerDeployment, producerSecret, SecretSourceGenerated, SecretSourceSupplied).
				Scan(&producerID, &scope, &state, &protected, &locality, &producerType, &producerSource,
					&producerProtocol, &producerCapabilities)
		}
		switch {
		case errors.Is(err, sql.ErrNoRows):
			return nil, fmt.Errorf("secret %q: %w: export deployment/%s/%s is missing",
				declaration.SecretID, ErrImportRejected, producerDeployment, producerSecret)
		case err != nil:
			return nil, err
		case producerDeployment == consumerName && !sibling && producerType != SecretTypeOIDCClient:
			return nil, fmt.Errorf("secret %q: %w: an import must name another deployment's export",
				declaration.SecretID, ErrImportRejected)
		case state != SecretActive:
			return nil, fmt.Errorf("secret %q: %w: export deployment/%s/%s is not active",
				declaration.SecretID, ErrImportRejected, producerDeployment, producerSecret)
		case locality.String == "":
			return nil, fmt.Errorf("secret %q: %w: deployment/%s/%s is not exported",
				declaration.SecretID, ErrImportRejected, producerDeployment, producerSecret)
		case protected.Valid && protected.Int64 != 0:
			return nil, fmt.Errorf("secret %q: %w: export deployment/%s/%s is protected",
				declaration.SecretID, ErrImportRejected, producerDeployment, producerSecret)
		case producerSource == SecretSourceSupplied && slices.ContainsFunc(bindings, func(b ServiceBinding) bool {
			return b.Alias == declaration.SecretID
		}):
			return nil, fmt.Errorf("secret %q: %w: supplied passwords can only reach installations", declaration.SecretID, ErrImportRejected)
		case locality.String == "target":
			if producerType != SecretTypeServiceEndpoint && producerType != SecretTypeDatabaseCredentials &&
				producerType != SecretTypeOIDCClient {
				return nil, fmt.Errorf("secret %q: %w: export deployment/%s/%s locality target is not importable as type %q",
					declaration.SecretID, ErrImportRejected, producerDeployment, producerSecret, producerType)
			}
			if err := checkTargetLocalProvider(tx, producerID, deploymentID, producerDeployment, producerSecret, consumers); err != nil {
				return nil, err
			}
		case locality.String != "fleet":
			return nil, fmt.Errorf("secret %q: %w: export deployment/%s/%s locality %q is not importable in this build",
				declaration.SecretID, ErrImportRejected, producerDeployment, producerSecret, locality.String)
		case producerType == SecretTypeServiceEndpoint:
			// Fleet service endpoints resolve their single active provider during
			// concrete workload-grant reconciliation below.
		case producerType == SecretTypeOIDCClient:
			if scope != ScopeDeployment {
				return nil, fmt.Errorf("secret %q: %w: a fleet oidc issuer must be deployment-scoped",
					declaration.SecretID, ErrImportRejected)
			}
			if err := requireSingleActiveOIDCProvider(tx, producerID, producerDeployment, producerSecret); err != nil {
				return nil, fmt.Errorf("secret %q: %w: %v", declaration.SecretID, ErrImportRejected, err)
			}
		case scope == ScopeUnit:
			// A unit-scoped password export has one instance per producer unit,
			// so the import names the exact unit it consumes.
			if declaration.ProducerUnit == "" {
				return nil, fmt.Errorf(
					"secret %q: %w: export deployment/%s/%s is unit-scoped, so the import must name its producer unit",
					declaration.SecretID, ErrImportRejected, producerDeployment, producerSecret)
			}
			// A retiring alias is releasing the grant, so it must not depend on
			// the instance it names still being active: that is the forward path
			// out of a producer that has already withdrawn.
			if declaration.State == SecretActive {
				if err := requireActiveProducerUnit(tx, producerID, producerDeployment,
					declaration.ProducerUnit); err != nil {
					return nil, fmt.Errorf("secret %q: %w: %v", declaration.SecretID, ErrImportRejected, err)
				}
			}
		case scope != ScopeDeployment:
			return nil, fmt.Errorf("secret %q: %w: only a deployment-scoped password export is importable in this build",
				declaration.SecretID, ErrImportRejected)
		}
		// Only a unit-scoped password export has an instance to select. Every
		// other export is one object, so naming a unit would claim a selector
		// its producer does not have.
		if declaration.ProducerUnit != "" && !(producerType == SecretTypePassword && scope == ScopeUnit) {
			return nil, fmt.Errorf(
				"secret %q: %w: export deployment/%s/%s has no producer unit to select",
				declaration.SecretID, ErrImportRejected, producerDeployment, producerSecret)
		}
		databaseParameters := declaration.DatabaseParameters || len(declaration.Extensions) > 0
		oidcParameters := declaration.OIDCParameters || declaration.ApplicationType != "" || declaration.Confidential || len(declaration.Redirects) > 0 ||
			declaration.PostLogout != "" || len(declaration.Roles) > 0 || declaration.Validates != ""
		switch {
		case databaseParameters && producerType != SecretTypeDatabaseCredentials:
			return nil, fmt.Errorf("secret %q: %w: database extensions belong to a database_credentials import, not %q",
				declaration.SecretID, ErrImportRejected, producerType)
		case oidcParameters && producerType != SecretTypeOIDCClient:
			return nil, fmt.Errorf("secret %q: %w: oidc client parameters belong to an oidc_client import, not %q",
				declaration.SecretID, ErrImportRejected, producerType)
		}
		if declaration.IsResourceServer() {
			if producerType != SecretTypeOIDCClient {
				return nil, fmt.Errorf("secret %q: %w: export deployment/%s/%s is not an oidc issuer, so it has no client to validate",
					declaration.SecretID, ErrImportRejected, producerDeployment, producerSecret)
			}
			if err := checkValidatedClient(tx, declaration); err != nil {
				return nil, err
			}
		}
		declaration.Scope = scope
		if declaration.ProducerUnit != "" {
			// The alias resolves to exactly one producer instance, so the
			// consumer catalogs a single local instance regardless of how the
			// producer scopes its own copies.
			declaration.Scope = ScopeDeployment
		}
		declaration.Type = producerType
		declaration.ExportLocality = locality.String
		declaration.Protocol = producerProtocol
		declaration.ExportCapabilities = splitExtensions(producerCapabilities)
		out = append(out, declaration)
	}
	return out, nil
}

// checkValidatedClient refuses a resource-server binding whose referenced IAM
// client is not a live interactive client of the named deployment. A withdrawn,
// renamed or mistyped client is then rejected at submission instead of
// materializing an audience nothing issues tokens for.
// checkInstallationSecretSources refuses an installation alias whose resolved
// declaration cannot be delivered to a credential directory. The document proves
// on its own that the alias names a declared supplied or imported secret; only
// the resolved catalog knows what an import's producer actually exports, so the
// type rule lands here, inside the accepting transaction.
func checkInstallationSecretSources(q querier, deploymentID int64, installations []Installation) error {
	declarations, err := secretDeclarations(q, deploymentID)
	if err != nil {
		return err
	}
	catalogued := make(map[string]SecretDeclaration, len(declarations))
	for _, declaration := range declarations {
		catalogued[declaration.SecretID] = declaration
	}
	for _, installation := range installations {
		aliases := make([]string, 0, len(installation.RequestedSecrets))
		for alias := range installation.RequestedSecrets {
			aliases = append(aliases, alias)
		}
		sort.Strings(aliases)
		for _, alias := range aliases {
			secretID := installation.RequestedSecrets[alias]
			declared, known := catalogued[secretID]
			if !known || declared.Source != SecretSourceImport {
				continue
			}
			if declared.Type != SecretTypePassword {
				return fmt.Errorf("installation %q alias %q: %w: import %q resolves to type %q, "+
					"which an installation cannot receive", installation.Name, alias,
					ErrImportRejected, secretID, declared.Type)
			}
		}
	}
	return nil
}

// selectedProducerUnits names every producer unit an import grant still
// selects. Suspended grants remain until alias removal has proved that live
// and pending delivery was withdrawn, so they protect the instance too.
func selectedProducerUnits(q querier, producerDeploymentID int64) (map[string][]string, error) {
	rows, err := q.Query(`SELECT g.producer_unit, cd.name, g.consumer_alias
        FROM secret_grants g
        JOIN deployments cd ON cd.id = g.consumer_deployment_id
        WHERE g.producer_deployment_id = ? AND g.producer_unit != ''`,
		producerDeploymentID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string][]string{}
	for rows.Next() {
		var unit, consumer, alias string
		if err := rows.Scan(&unit, &consumer, &alias); err != nil {
			return nil, err
		}
		out[unit] = append(out[unit], consumer+"/"+alias)
	}
	return out, rows.Err()
}

// refuseSelectedProducerUnitWithdrawal keeps a producer unit that an import
// still selects from being retired, dropped or otherwise made unavailable. Its
// consumers resolve their value through that exact instance, and purging it
// deletes the generation rows they read, so the consumer must release the grant
// first. Retiring and removing the consuming alias stays available throughout,
// which is the forward path out of this state.
func refuseSelectedProducerUnitWithdrawal(q querier, deploymentID int64, declared []Unit) error {
	selected, err := selectedProducerUnits(q, deploymentID)
	if err != nil || len(selected) == 0 {
		return err
	}
	active := make(map[string]bool, len(declared))
	for _, unit := range declared {
		state := unit.State
		if state == "" {
			state = UnitActive
		}
		active[unit.Name] = state == UnitActive
	}
	for _, unit := range sortedMapKeys(selected) {
		if active[unit] {
			continue
		}
		return fmt.Errorf("unit %q is the producer instance of import %s: %w",
			unit, strings.Join(selected[unit], ", "), ErrSecretNotRetired)
	}
	return nil
}

func sortedMapKeys[V any](in map[string]V) []string {
	keys := make([]string, 0, len(in))
	for key := range in {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	return keys
}

// requireActiveProducerUnit refuses an import that selects a producer unit the
// producer does not currently declare as active, so a consumer can never point
// at an instance no accepted revision authorizes.
func requireActiveProducerUnit(tx *sql.Tx, producerID int64, producerDeployment, unit string) error {
	var state string
	err := tx.QueryRow(`SELECT state FROM units WHERE deployment_id = ? AND name = ?`,
		producerID, unit).Scan(&state)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		return fmt.Errorf("deployment %s declares no unit %q", producerDeployment, unit)
	case err != nil:
		return err
	case state != UnitActive:
		return fmt.Errorf("unit %s/%s is %s", producerDeployment, unit, state)
	}
	return nil
}

func checkValidatedClient(tx *sql.Tx, declaration SecretDeclaration) error {
	clientDeployment, clientUnit, alias, err := parseClientRef(declaration.Validates)
	if err != nil {
		return fmt.Errorf("secret %q: %w: validates %v", declaration.SecretID, ErrImportRejected, err)
	}
	var clientType, declarationState, source, redirects, unitState string
	err = tx.QueryRow(`SELECT s.type, s.state, s.source, s.redirects, u.state
		FROM deployments d
		JOIN secret_declarations s ON s.deployment_id = d.id
		JOIN units u ON u.deployment_id = d.id AND u.name = ?
		WHERE d.name = ? AND s.secret_id = ?`, clientUnit, clientDeployment, alias).
		Scan(&clientType, &declarationState, &source, &redirects, &unitState)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		return fmt.Errorf("secret %q: %w: iam client deployment/%s/%s/%s is missing",
			declaration.SecretID, ErrImportRejected, clientDeployment, clientUnit, alias)
	case err != nil:
		return err
	case clientType != SecretTypeOIDCClient || source != SecretSourceImport || redirects == "":
		return fmt.Errorf("secret %q: %w: deployment/%s/%s/%s is not an interactive oidc client",
			declaration.SecretID, ErrImportRejected, clientDeployment, clientUnit, alias)
	case declarationState != SecretActive || unitState != UnitActive:
		return fmt.Errorf("secret %q: %w: iam client deployment/%s/%s/%s is not active",
			declaration.SecretID, ErrImportRejected, clientDeployment, clientUnit, alias)
	}
	return nil
}

func upsertDeclaration(tx *sql.Tx, deploymentID int64, declaration SecretDeclaration) error {
	var protected any
	var locality any
	if declaration.ExportLocality != "" {
		// Kept only for databases created before the strict contract removed
		// protected. New exports are always importable authorization boundaries.
		protected = 0
		locality = declaration.ExportLocality
	}
	if declaration.ExportProtected != nil {
		if *declaration.ExportProtected {
			protected = 1
		}
	}
	var importID any
	if declaration.ImportID != "" {
		importID = declaration.ImportID
	}
	secretType := declaration.Type
	if secretType == "" && declaration.Source != SecretSourceImport {
		secretType = SecretTypePassword
	}
	source := declaration.Source
	scope := declaration.Scope
	if (declaration.Type == SecretTypeDatabaseCredentials || declaration.Type == SecretTypeOIDCClient) &&
		scope == "" {
		scope = ScopeDeployment
	}
	if declaration.Type == SecretTypePassword && declaration.Issuer == "oidc" && scope == "" {
		scope = ScopeUnit
	}
	confidential := 0
	if declaration.Confidential {
		confidential = 1
	}
	_, err := tx.Exec(`INSERT INTO secret_declarations
        (deployment_id, secret_id, source, scope, state, import_id,
         export_protected, export_locality, type, endpoint, port, issuer,
         lease_ttl, lease_max_ttl, before_expiry, rotation_interval, extensions,
         confidential, redirects, post_logout, roles, system_user, public_key,
         protocol, export_capabilities, validates, application_type, producer_unit,
         created_at, updated_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT (deployment_id, secret_id) DO UPDATE SET
            source = excluded.source,
            scope = excluded.scope,
            state = excluded.state,
            import_id = excluded.import_id,
            export_protected = excluded.export_protected,
            export_locality = excluded.export_locality,
            type = excluded.type,
            endpoint = excluded.endpoint,
            port = excluded.port,
            issuer = excluded.issuer,
            lease_ttl = excluded.lease_ttl,
            lease_max_ttl = excluded.lease_max_ttl,
            before_expiry = excluded.before_expiry,
            rotation_interval = excluded.rotation_interval,
            extensions = excluded.extensions,
            confidential = excluded.confidential,
            redirects = excluded.redirects,
            post_logout = excluded.post_logout,
            roles = excluded.roles,
            system_user = excluded.system_user,
            public_key = excluded.public_key,
            protocol = excluded.protocol,
            export_capabilities = excluded.export_capabilities,
            validates = excluded.validates,
            application_type = excluded.application_type,
            producer_unit = excluded.producer_unit,
            updated_at = excluded.updated_at`,
		deploymentID, declaration.SecretID, source, scope,
		declaration.State, importID, protected, locality, secretType,
		declaration.Endpoint, declaration.Port, declaration.Issuer,
		declaration.LeaseTTL, declaration.LeaseMaxTTL, declaration.BeforeExpiry,
		declaration.RotationInterval, joinExtensions(declaration.Extensions),
		confidential, joinRedirects(declaration.Redirects), declaration.PostLogout,
		joinExtensions(declaration.Roles), declaration.SystemUser,
		declaration.PublicKey, declaration.Protocol,
		joinExtensions(declaration.ExportCapabilities), declaration.Validates,
		declaration.ApplicationType, declaration.ProducerUnit, now(), now())
	return err
}

// ensureServiceEndpointGeneration records a generation derived from the
// delivered projection so a consumer can import before the producer has
// activated, and so a changed endpoint or port is a new generation.
func ensureServiceEndpointGeneration(tx *sql.Tx, deploymentID int64, declaration SecretDeclaration) error {
	if declaration.Source == SecretSourceImport || declaration.Type != SecretTypeServiceEndpoint ||
		declaration.State != SecretActive {
		return nil
	}
	version := serviceEndpointGeneration(declaration.Endpoint, declaration.Port)
	_, err := tx.Exec(`INSERT INTO secret_instances
        (deployment_id, secret_id, scope, unit, authority_version, created_at, updated_at)
        VALUES (?, ?, ?, '', ?, ?, ?)
        ON CONFLICT (deployment_id, secret_id, unit) DO UPDATE SET
            authority_version = excluded.authority_version,
            updated_at = excluded.updated_at`,
		deploymentID, declaration.SecretID, declaration.Scope, version, now(), now())
	return err
}

// ensureDatabaseIssuerGeneration records a generation derived from the listener
// identity so a consumer can import before the first grant bootstraps, and so a
// changed endpoint or port is a new generation.
func ensureDatabaseIssuerGeneration(tx *sql.Tx, deploymentID int64, declaration SecretDeclaration) error {
	if declaration.Source == SecretSourceImport ||
		(declaration.Type != SecretTypeDatabaseCredentials && declaration.Type != SecretTypeOIDCClient) ||
		declaration.State != SecretActive {
		return nil
	}
	version := serviceEndpointGeneration(declaration.Endpoint, declaration.Port)
	scope := declaration.Scope
	if scope == "" {
		scope = ScopeDeployment
	}
	_, err := tx.Exec(`INSERT INTO secret_instances
        (deployment_id, secret_id, scope, unit, authority_version, created_at, updated_at)
        VALUES (?, ?, ?, '', ?, ?, ?)
        ON CONFLICT (deployment_id, secret_id, unit) DO UPDATE SET
            authority_version = excluded.authority_version,
            updated_at = excluded.updated_at`,
		deploymentID, declaration.SecretID, scope, version, now(), now())
	return err
}

// serviceEndpointGeneration is a positive integer derived from the listener
// identity. It is not an OpenBao version; it exists so public parts rotate
// with the resource.
func serviceEndpointGeneration(endpoint string, port int) int {
	sum := sha256.Sum256([]byte(endpoint + "\x00" + strconv.Itoa(port)))
	n := int(binary.BigEndian.Uint32(sum[:4]) & 0x7fffffff)
	if n == 0 {
		return 1
	}
	return n
}

// ProducerUnit chooses which of a producer deployment's units co-located with a
// consumer unit that consumer resolves to: the only one there, or the one
// carrying the consumer's own name, so per-owner units of two deployments on one
// target pair up by owner. Several candidates and no name match is ambiguous:
// the caller rejects rather than guesses, because the importer names a logical
// export and never a producer unit.
func ProducerUnit(candidates []string, consumerUnit string) (string, bool) {
	if len(candidates) == 1 {
		return candidates[0], true
	}
	if slices.Contains(candidates, consumerUnit) {
		return consumerUnit, true
	}
	return "", false
}

func checkTargetLocalProvider(tx *sql.Tx, producerID, consumerID int64, producerDeployment, producerSecret string, selected []string) error {
	producers, err := activeUnitsByTarget(tx, producerID)
	if err != nil {
		return err
	}
	consumers, err := activeUnitsByTarget(tx, consumerID)
	if err != nil {
		return err
	}
	targets := make([]string, 0, len(consumers))
	for target := range consumers {
		targets = append(targets, target)
	}
	sort.Strings(targets)
	for _, target := range targets {
		candidates := producers[target]
		for _, consumerUnit := range consumers[target] {
			if len(selected) != 0 && !slices.Contains(selected, consumerUnit) {
				continue
			}
			if _, ok := ProducerUnit(candidates, consumerUnit); ok {
				continue
			}
			if len(candidates) == 0 {
				return fmt.Errorf("secret import of deployment/%s/%s: %w: no producer unit on target %s",
					producerDeployment, producerSecret, ErrImportRejected, target)
			}
			return fmt.Errorf("secret import of deployment/%s/%s: %w: %d producer units on target %s and none named %q: %s",
				producerDeployment, producerSecret, ErrImportRejected, len(candidates), target,
				consumerUnit, strings.Join(candidates, ", "))
		}
	}
	return nil
}

func activeUnitsByTarget(tx *sql.Tx, deploymentID int64) (map[string][]string, error) {
	rows, err := tx.Query(`SELECT name, target FROM units WHERE deployment_id = ? AND state = ?
		ORDER BY name`, deploymentID, UnitActive)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string][]string{}
	for rows.Next() {
		var name, target string
		if err := rows.Scan(&name, &target); err != nil {
			return nil, err
		}
		out[target] = append(out[target], name)
	}
	return out, rows.Err()
}

// SecretDeclarationOf returns one catalogued declaration by logical identity.
func (s *Store) SecretDeclarationOf(deployment, secretID string) (SecretDeclaration, error) {
	var deploymentID int64
	if err := s.db.QueryRow(`SELECT id FROM deployments WHERE name = ?`, deployment).Scan(&deploymentID); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return SecretDeclaration{}, ErrNotFound
		}
		return SecretDeclaration{}, err
	}
	declarations, err := secretDeclarations(s.db, deploymentID)
	if err != nil {
		return SecretDeclaration{}, err
	}
	for _, declaration := range declarations {
		if declaration.SecretID == secretID {
			return declaration, nil
		}
	}
	return SecretDeclaration{}, ErrNotFound
}

// DeploymentUnits returns every declared unit of a deployment.
func (s *Store) DeploymentUnits(deployment string) ([]Unit, error) {
	var deploymentID int64
	if err := s.db.QueryRow(`SELECT id FROM deployments WHERE name = ?`, deployment).Scan(&deploymentID); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	return s.units(deploymentID)
}

// UnitConsumesImport checks the accepted scope, including a unit's freeze.
func (s *Store) UnitConsumesImport(deployment string, unit Unit, alias string) (bool, error) {
	repository, err := s.RepositoryByDeployment(deployment)
	if err != nil {
		return false, err
	}
	var sha string
	if unit.Freeze != nil {
		sha = unit.Freeze.Revision
	} else {
		revision, err := s.DesiredRevision(repository.DeploymentID)
		if err != nil {
			return false, err
		}
		sha = revision.CommitSHA
	}
	result, err := s.RevisionResult(repository.DeploymentID, sha)
	if err != nil {
		return false, err
	}
	selected := importConsumerUnits(result.Bindings, alias)
	return len(selected) == 0 || slices.Contains(selected, unit.Name), nil
}

func upsertGrant(tx *sql.Tx, consumerDeploymentID int64, declaration SecretDeclaration) error {
	producerDeployment, producerSecret, err := parseImportID(declaration.ImportID)
	if err != nil {
		return err
	}
	var producerID int64
	if err := tx.QueryRow(`SELECT id FROM deployments WHERE name = ?`, producerDeployment).
		Scan(&producerID); err != nil {
		return err
	}
	state := GrantActive
	if declaration.State == SecretRetired {
		state = GrantSuspended
	}
	_, err = tx.Exec(`INSERT INTO secret_grants
        (consumer_deployment_id, consumer_alias, producer_deployment_id, producer_secret_id,
         producer_unit, state, created_at, updated_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT (consumer_deployment_id, consumer_alias) DO UPDATE SET
            producer_deployment_id = excluded.producer_deployment_id,
            producer_secret_id = excluded.producer_secret_id,
            producer_unit = excluded.producer_unit,
            state = excluded.state,
            updated_at = excluded.updated_at`,
		consumerDeploymentID, declaration.SecretID, producerID, producerSecret,
		declaration.ProducerUnit, state, now(), now())
	return err
}

func ownedType(declaration SecretDeclaration) string {
	if declaration.Source == SecretSourceImport {
		return ""
	}
	if declaration.Type == "" {
		return SecretTypePassword
	}
	return declaration.Type
}

func parseImportID(id string) (deployment, secret string, err error) {
	parts := strings.Split(id, "/")
	if len(parts) != 3 || parts[0] != "deployment" || parts[1] == "" || parts[2] == "" {
		return "", "", fmt.Errorf("%q must be deployment/<deployment>/<secret-id>", id)
	}
	return parts[1], parts[2], nil
}

func parseClientRef(ref string) (deployment, unit, alias string, err error) {
	parts := strings.Split(ref, "/")
	if len(parts) != 4 || parts[0] != "deployment" || parts[1] == "" || parts[2] == "" || parts[3] == "" {
		return "", "", "", fmt.Errorf("%q must be deployment/<deployment>/<unit>/<client-alias>", ref)
	}
	return parts[1], parts[2], parts[3], nil
}
