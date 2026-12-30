package target

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/nostreka/wepwawet/internal/authority"
)

// IssuerSQL executes privileged SQL inside the provider container.
type IssuerSQL interface {
	ContainerID(project, service string) (string, error)
	ExecSQL(containerID, database, statement string) error
	// QuerySQL returns the first column of the first row, or the empty string
	// when the query selected nothing. It exists so bootstrap can reconcile
	// against the live cluster instead of trusting the target journal.
	QuerySQL(containerID, database, statement string) (string, error)
}

// IssuerAuthority is the target's OpenBao database surface. The dynamic half
// issues, renews and revokes binding-specific lease users; the issued half
// materializes one durable owner login per consumer unit and rotates its
// password in place.
type IssuerAuthority interface {
	ConfigureConnection(ctx context.Context, name, connURL, username, password string, roles []string) error
	RotateRoot(ctx context.Context, name string) error
	ResetConnection(ctx context.Context, name string) error
	WriteRole(ctx context.Context, name, connection string, creation, revocation []string, ttl, maxTTL string) error
	ReadCreds(ctx context.Context, role string) (authority.LeaseCreds, error)
	RenewParent(ctx context.Context) error
	RenewLease(ctx context.Context, leaseID string) error
	RevokeLease(ctx context.Context, leaseID string) error
	WriteStaticRole(ctx context.Context, name, connection, username string) error
	RotateStaticRole(ctx context.Context, name string) (time.Time, error)
	ReadStaticCreds(ctx context.Context, name string) (authority.StaticCreds, error)
	DeleteStaticRole(ctx context.Context, name string) error
	DeleteRole(ctx context.Context, name string) error
	DeleteConnection(ctx context.Context, name string) error
}

const postgresAdminDB = "postgres"

// ErrDatabaseOwnership reports a database this consumer cannot prove it owns.
// The activation is refused without touching data.
var ErrDatabaseOwnership = errors.New("the existing database is not owned by this consumer's owner role")

// pendingIssuerCredential is a credential whose identity is already journalled
// but which becomes current only after the activation that materializes it
// succeeds. Issued credentials have no lease identity and keep their distinct
// rotate-in-place lifecycle.
type pendingIssuerCredential struct {
	Binding    string
	Role       string
	LeaseID    string
	Generation int
}

// PrepareDatabaseSecrets bootstraps a consumer's logical database and fills
// every database_credentials binding from its export's authority. The
// management password never leaves this function except as the OpenBao
// configure call. A credential already journalled at this generation is reused
// rather than reissued.
func PrepareDatabaseSecrets(ctx context.Context, journal *Journal, sqlx IssuerSQL, bao IssuerAuthority, mgmtHost string, payload string) (string, []pendingIssuerCredential, []DatabaseOrigin, error) {
	var bundle Bundle
	if err := json.Unmarshal([]byte(payload), &bundle); err != nil {
		return "", nil, nil, err
	}
	if err := refreshLeaseRoles(ctx, journal, bao, bundle); err != nil {
		return "", nil, nil, err
	}
	if err := revokeDroppedCredentials(ctx, journal, sqlx, bao, bundle); err != nil {
		return "", nil, nil, err
	}
	if !bundleNeedsDatabase(bundle) {
		return payload, nil, nil, nil
	}
	if bao == nil {
		return "", nil, nil, fmt.Errorf("database issuer requires OpenBao access")
	}
	byAlias := map[string]GrantAttachment{}
	for _, grant := range bundle.Grants {
		if grant.Role != GrantRoleConsumer {
			continue
		}
		byAlias[grant.ConsumerAlias] = grant
	}
	var pending []pendingIssuerCredential
	var origins []DatabaseOrigin
	prepared := map[string]bool{}
	issued := map[string]authority.StaticCreds{}
	for index, binding := range bundle.Secrets {
		if !binding.IsDatabaseCredentials() {
			continue
		}
		grant, ok := byAlias[binding.Secret]
		if !ok {
			return "", nil, nil, fmt.Errorf("secret %s has no grant attachment", binding.Secret)
		}
		identity := DatabaseIdentity(bundle.Deployment, bundle.Unit, binding.Secret)
		if !prepared[identity] {
			spec := DatabaseSpec{
				Identity: identity, Generation: binding.DatabaseGeneration,
				Mode: binding.DatabaseMode, Extensions: binding.Extensions,
				ProviderProject: ProjectName(grant.ProducerDeployment, grant.ProducerUnit),
				ProviderService: grant.ProviderService,
				GrantNetwork:    grant.Name, ProviderAlias: grant.ProviderAlias,
				ProviderPort: grant.Port,
			}
			origin, err := BootstrapDatabase(ctx, journal, sqlx, bao, mgmtHost, spec)
			if err != nil {
				return "", nil, nil, err
			}
			prepared[identity] = true
			origins = append(origins, DatabaseOrigin{
				Alias: binding.Secret, Generation: binding.DatabaseGeneration, Origin: origin,
			})
		}
		bundle.Secrets[index].Database = DatabaseName(identity, binding.DatabaseGeneration)
		if binding.DatabaseMode == DatabaseModeIssued {
			creds, ok := issued[identity]
			if !ok {
				fresh, credential, err := issueStaticCredential(ctx, journal, bao, identity, binding)
				if err != nil {
					return "", nil, nil, err
				}
				issued[identity] = credential
				creds = credential
				if fresh {
					pending = append(pending, pendingIssuerCredential{
						Binding: credentialKey(identity, ""), Role: DatabaseStaticRole(identity),
						Generation: binding.Version,
					})
				}
			}
			bundle.Secrets[index].Username = creds.Username
			bundle.Secrets[index].Password = creds.Password
			bundle.Secrets[index].CredentialRevision = credentialRevision(creds.LastRotated.UTC().Format(time.RFC3339Nano))
			continue
		}
		if err := ensureLeaseRole(ctx, bao, identity, binding); err != nil {
			return "", nil, nil, err
		}
		creds, reused, err := obtainLease(ctx, journal, bao, identity, binding)
		if err != nil {
			return "", nil, nil, err
		}
		bundle.Secrets[index].CredentialRevision = credentialRevision(creds.LeaseID)
		if reused {
			continue
		}
		bundle.Secrets[index].Username = creds.Username
		bundle.Secrets[index].Password = creds.Password
		pending = append(pending, pendingIssuerCredential{
			Binding: credentialKey(identity, binding.Service), Role: DatabaseLeaseRole(identity, binding.Service),
			LeaseID: creds.LeaseID, Generation: binding.Version,
		})
	}
	out, err := json.Marshal(bundle)
	if err != nil {
		return "", nil, nil, err
	}
	return string(out), pending, origins, nil
}

// CommitIssuerCredentials makes credentials current after a healthy activation
// and revokes the leases they replace. The promotion keeps the prior lease in
// the journal until the authority agrees it is gone, so any failure returned
// here must make the activation fail and a later pass can finish the handoff.
func CommitIssuerCredentials(ctx context.Context, journal *Journal, sqlx IssuerSQL, bao IssuerAuthority, pending []pendingIssuerCredential) error {
	var first error
	for _, item := range pending {
		if journal == nil {
			if first == nil {
				first = fmt.Errorf("database credential handoff requires the target journal")
			}
			continue
		}
		if item.LeaseID == "" {
			if err := journal.RecordIssuerCredential(item.Binding, item.Generation, "", item.Role); err != nil && first == nil {
				first = err
			}
			continue
		}
		retiring, err := journal.PromoteIssuerCredentialHandoff(item.Binding, item.LeaseID)
		if err != nil {
			if first == nil {
				first = err
			}
			continue
		}
		if retiring.LeaseID == "" {
			continue
		}
		if bao == nil {
			if first == nil {
				first = fmt.Errorf("database lease revocation requires OpenBao access")
			}
			continue
		}
		if err := revokeLeaseWithRecovery(ctx, journal, sqlx, bao, retiring.Binding, retiring.LeaseID); err != nil {
			if first == nil {
				first = err
			}
			continue
		}
		if err := journal.AcknowledgeIssuerCredentialHandoff(retiring); err != nil && first == nil {
			first = err
		}
	}
	return first
}

func bundleNeedsDatabase(bundle Bundle) bool {
	for _, binding := range bundle.Secrets {
		if binding.IsDatabaseCredentials() {
			return true
		}
	}
	return false
}

// DatabaseSpec is one logical database generation to prepare: which identity
// and ordinal, which export mode shapes its owner role, which vetted extensions
// it needs, and where its provider runs.
type DatabaseSpec struct {
	Identity        string
	Generation      int
	Mode            string
	Extensions      []string
	ProviderProject string
	ProviderService string
	// The consumer's own attachment to the provider, recorded so a dump, a
	// load, a retirement and a purge can reach the database without recompiling
	// a deployment bundle. ProviderPort is the port the producer declared on
	// its endpoint, and it is the single source for both the management
	// listener Wepwawet binds and the URL the authority connects through.
	GrantNetwork  string
	ProviderAlias string
	ProviderPort  int
}

// BootstrapDatabase makes one logical database generation complete before any
// credential of it exists: the management role, the owner role in the export's
// shape, the database itself, the requested extensions and the OpenBao
// connection. It is reconciled against the live cluster, so one rule covers a
// lost journal, a rebuilt provider and a re-declared alias, and a restore
// pre-creates a new generation through exactly the same path.
func BootstrapDatabase(ctx context.Context, journal *Journal, sqlx IssuerSQL, bao IssuerAuthority,
	mgmtHost string, spec DatabaseSpec) (string, error) {
	extensions, err := extensionSQL(spec.Extensions)
	if err != nil {
		return "", err
	}
	wanted := strings.Join(sortedExtensions(spec.Extensions), ",")
	if journal != nil {
		record, err := journal.IssuerDatabase(spec.Identity, spec.Generation)
		if err != nil {
			return "", err
		}
		if record.Identity != "" && record.Mode == spec.Mode && record.Extensions == wanted {
			// Already prepared at this generation: the honest answer is the one
			// this target recorded when it prepared it.
			return record.Origin, nil
		}
	}
	if sqlx == nil {
		return "", fmt.Errorf("database issuer requires a docker runtime")
	}
	if err := MeshBindAddress(mgmtHost); err != nil {
		return "", fmt.Errorf("the database management listener: %w", err)
	}
	container, err := sqlx.ContainerID(spec.ProviderProject, spec.ProviderService)
	if err != nil {
		return "", err
	}
	if container == "" {
		return "", fmt.Errorf("the database provider is not running")
	}
	database := DatabaseName(spec.Identity, spec.Generation)
	owner := DatabaseOwnerRole(spec.Identity)
	management := DatabaseManagementRole(spec.Identity, spec.Generation)
	connection := DatabaseConnectionName(spec.Identity, spec.Generation)

	password, err := newIssuerPassword()
	if err != nil {
		return "", err
	}
	if err := sqlx.ExecSQL(container, postgresAdminDB, managementRoleSQL(management, password)); err != nil {
		return "", fmt.Errorf("creating the management role failed")
	}
	if err := sqlx.ExecSQL(container, postgresAdminDB, ownerRoleSQL(owner, management, spec.Mode)); err != nil {
		return "", err
	}
	origin, err := reconcileDatabase(sqlx, container, database, owner)
	if err != nil {
		return "", err
	}
	if err := sqlx.ExecSQL(container, postgresAdminDB, databaseConnectSQL(database, owner)); err != nil {
		return "", err
	}
	if extensions != "" {
		if err := sqlx.ExecSQL(container, database, extensions); err != nil {
			return "", err
		}
	}
	if err := sqlx.ExecSQL(container, database, schemaOwnerSQL(owner)); err != nil {
		return "", err
	}
	if spec.ProviderPort <= 0 || spec.ProviderPort > 65535 {
		return "", fmt.Errorf("the database provider declares no usable listener port")
	}
	// One source for the listener and the URL: the port the producer declared.
	connURL := fmt.Sprintf("postgresql://{{username}}:{{password}}@%s/%s?sslmode=disable",
		net.JoinHostPort(mgmtHost, strconv.Itoa(spec.ProviderPort)), database)
	if err := bao.ConfigureConnection(ctx, connection, connURL, management, password, []string{"*"}); err != nil {
		return "", err
	}
	if err := bao.RotateRoot(ctx, connection); err != nil {
		return "", err
	}
	if journal == nil {
		return origin, nil
	}
	return origin, journal.RecordIssuerDatabase(IssuerDatabase{
		Identity: spec.Identity, Generation: spec.Generation, Database: database,
		Connection: connection, Owner: owner, Management: management, Mode: spec.Mode,
		Extensions: wanted, Origin: origin,
		ProviderProject: spec.ProviderProject, ProviderService: spec.ProviderService,
		GrantNetwork: spec.GrantNetwork, ProviderAlias: spec.ProviderAlias,
		ProviderPort: spec.ProviderPort,
	})
}

// reconcileDatabase applies the reuse honesty rule: an absent database is
// created and reported empty, one already owned by the expected owner role is
// attached to and reported as reuse, and one whose ownership cannot be proved
// refuses the activation without touching data.
func reconcileDatabase(sqlx IssuerSQL, container, database, owner string) (string, error) {
	current, err := sqlx.QuerySQL(container, postgresAdminDB, databaseOwnerQuery(database))
	if err != nil {
		return "", err
	}
	switch strings.TrimSpace(current) {
	case "":
		if err := sqlx.ExecSQL(container, postgresAdminDB, createDatabaseSQL(database, owner)); err != nil {
			return "", err
		}
		return OriginCreated, nil
	case owner:
		return OriginReused, nil
	default:
		return "", ErrDatabaseOwnership
	}
}

// refreshLeaseRoles rewrites the roles of databases this target already holds.
// OpenBao revokes a lease with its role's current statements, so a lease that
// failed under older ones can only finish after this.
func refreshLeaseRoles(ctx context.Context, journal *Journal, bao IssuerAuthority, bundle Bundle) error {
	if journal == nil || bao == nil {
		return nil
	}
	for _, binding := range bundle.Secrets {
		if !binding.IsDatabaseCredentials() || binding.DatabaseMode == DatabaseModeIssued {
			continue
		}
		identity := DatabaseIdentity(bundle.Deployment, bundle.Unit, binding.Secret)
		record, err := journal.IssuerDatabase(identity, binding.DatabaseGeneration)
		if err != nil {
			return err
		}
		if record.Identity == "" {
			continue
		}
		if err := ensureLeaseRole(ctx, bao, identity, binding); err != nil {
			return err
		}
	}
	return nil
}

func ensureLeaseRole(ctx context.Context, bao IssuerAuthority, identity string, binding SecretBinding) error {
	ttl := binding.LeaseTTL
	maxTTL := binding.LeaseMaxTTL
	if ttl == "" {
		ttl = "8h"
	}
	if maxTTL == "" {
		maxTTL = "72h"
	}
	creation, revocation := leaseStatements(DatabaseName(identity, binding.DatabaseGeneration),
		DatabaseOwnerRole(identity))
	return bao.WriteRole(ctx, DatabaseLeaseRole(identity, binding.Service),
		DatabaseConnectionName(identity, binding.DatabaseGeneration), creation, revocation, ttl, maxTTL)
}

// issueStaticCredential registers the durable owner login with OpenBao and
// returns its current value. A generation the journal has not yet seen is
// rotated first, so a bumped generation always invalidates the previous
// password immediately rather than overlapping with it.
func issueStaticCredential(ctx context.Context, journal *Journal, bao IssuerAuthority,
	identity string, binding SecretBinding) (fresh bool, creds authority.StaticCreds, err error) {
	role := DatabaseStaticRole(identity)
	if err := bao.WriteStaticRole(ctx, role, DatabaseConnectionName(identity, binding.DatabaseGeneration),
		DatabaseOwnerRole(identity)); err != nil {
		return false, authority.StaticCreds{}, err
	}
	fresh = true
	if journal != nil {
		existing, err := journal.IssuerCredential(credentialKey(identity, ""))
		if err != nil {
			return false, authority.StaticCreds{}, err
		}
		if existing.Binding != "" && existing.Generation >= binding.Version {
			fresh = false
		}
	}
	if !fresh {
		creds, err = readStaticAfter(ctx, bao, role, time.Time{})
		return false, creds, err
	}
	// A standby can be several rotations behind after a failed delivery.
	// Only the active node can supply the baseline for this attempt.
	previous, err := bao.RotateStaticRole(ctx, role)
	if err != nil {
		return false, authority.StaticCreds{}, err
	}
	current, err := readStaticAfter(ctx, bao, role, previous)
	return err == nil, current, err
}

// A newly registered role can also be briefly absent on the standby. Only
// repeat reads, never the rotation, and never deliver an unconfirmed value.
func readStaticAfter(ctx context.Context, bao IssuerAuthority, role string, previous time.Time) (authority.StaticCreds, error) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	for {
		current, err := bao.ReadStaticCreds(ctx, role)
		if err == nil && current.LastRotated.After(previous) {
			return current, nil
		}
		if err != nil && !authority.IsNotFound(err) {
			return authority.StaticCreds{}, err
		}
		select {
		case <-ctx.Done():
			return authority.StaticCreds{}, fmt.Errorf("waiting for current database credential: %w", ctx.Err())
		case <-time.After(200 * time.Millisecond):
		}
	}
}

func obtainLease(ctx context.Context, journal *Journal, bao IssuerAuthority, identity string, binding SecretBinding) (authority.LeaseCreds, bool, error) {
	role := DatabaseLeaseRole(identity, binding.Service)
	key := credentialKey(identity, binding.Service)
	if journal != nil {
		existing, err := journal.IssuerCredential(key)
		if err != nil {
			return authority.LeaseCreds{}, false, err
		}
		if existing.LeaseID != "" && existing.Generation == binding.Version {
			return authority.LeaseCreds{LeaseID: existing.LeaseID}, true, nil
		}
		creds, err := bao.ReadCreds(ctx, role)
		if err != nil {
			return authority.LeaseCreds{}, false, err
		}
		if err := journal.RecordIssuerCredentialHandoff(IssuerCredentialHandoff{
			Binding: key, Generation: binding.Version, LeaseID: creds.LeaseID, Role: role,
		}); err != nil {
			if revokeErr := bao.RevokeLease(ctx, creds.LeaseID); revokeErr != nil && !errors.Is(revokeErr, authority.ErrLeaseUnknown) {
				return authority.LeaseCreds{}, false, fmt.Errorf("recording the issued database lease failed: %v; revoking it also failed: %w", err, revokeErr)
			}
			return authority.LeaseCreds{}, false, err
		}
		return creds, false, nil
	}
	creds, err := bao.ReadCreds(ctx, role)
	if err != nil {
		return authority.LeaseCreds{}, false, err
	}
	return creds, false, nil
}

// credentialRevision distinguishes a replaced database credential in the
// runtime without carrying the lease ID or the password into labels.
func credentialRevision(authorityRevision string) string {
	if authorityRevision == "" {
		return ""
	}
	sum := sha256.Sum256([]byte(authorityRevision))
	return hex.EncodeToString(sum[:6])
}

// credentialKey is the journal key of one issued credential: a lease is keyed
// by its binding's service, and the issued export's per-unit credential by the
// empty service, because it belongs to the alias rather than to one binding.
func credentialKey(identity, service string) string {
	return identity + "\x1f" + service
}

func newIssuerPassword() (string, error) {
	raw := make([]byte, 30)
	if _, err := rand.Read(raw); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(raw), nil
}

// IssuerDatabase is the value-free journal record of one logical database
// generation on this target.
type IssuerDatabase struct {
	Identity        string
	Generation      int
	Database        string
	Connection      string
	Owner           string
	Management      string
	Mode            string
	Extensions      string
	Origin          string
	ProviderProject string
	ProviderService string
	GrantNetwork    string
	ProviderAlias   string
	ProviderPort    int
}

func (j *Journal) IssuerDatabase(identity string, generation int) (IssuerDatabase, error) {
	var record IssuerDatabase
	err := j.db.QueryRow(`SELECT identity, generation, database_name, connection, owner_role,
        management_role, mode, extensions, origin, provider_project, provider_service,
        grant_network, provider_alias, provider_port
        FROM issuer_databases WHERE identity = ? AND generation = ?`, identity, generation).
		Scan(&record.Identity, &record.Generation, &record.Database, &record.Connection,
			&record.Owner, &record.Management, &record.Mode, &record.Extensions, &record.Origin,
			&record.ProviderProject, &record.ProviderService,
			&record.GrantNetwork, &record.ProviderAlias, &record.ProviderPort)
	if errors.Is(err, sql.ErrNoRows) {
		return IssuerDatabase{}, nil
	}
	return record, err
}

func (j *Journal) RecordIssuerDatabase(record IssuerDatabase) error {
	_, err := j.db.Exec(`INSERT INTO issuer_databases
        (identity, generation, database_name, connection, owner_role, management_role,
         mode, extensions, origin, provider_project, provider_service,
         grant_network, provider_alias, provider_port, bootstrapped_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT (identity, generation) DO UPDATE SET
            connection = excluded.connection,
            owner_role = excluded.owner_role,
            management_role = excluded.management_role,
            mode = excluded.mode,
            extensions = excluded.extensions,
            provider_project = excluded.provider_project,
            provider_service = excluded.provider_service,
            grant_network = excluded.grant_network,
            provider_alias = excluded.provider_alias,
            provider_port = excluded.provider_port`,
		record.Identity, record.Generation, record.Database, record.Connection, record.Owner,
		record.Management, record.Mode, record.Extensions, record.Origin,
		record.ProviderProject, record.ProviderService, record.GrantNetwork,
		record.ProviderAlias, record.ProviderPort, time.Now().UTC().Format(time.RFC3339Nano))
	return err
}

// IssuerDatabasesOfUnit lists every generation this unit holds on the target.
func (j *Journal) IssuerDatabasesOfUnit(deployment, unit string) ([]IssuerDatabase, error) {
	rows, err := j.db.Query(`SELECT identity, generation, database_name, connection, owner_role,
        management_role, mode, extensions, origin, provider_project, provider_service,
        grant_network, provider_alias, provider_port
        FROM issuer_databases WHERE identity LIKE ? ORDER BY identity, generation`,
		deployment+"\x1f"+unit+"\x1f%")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []IssuerDatabase
	for rows.Next() {
		var record IssuerDatabase
		if err := rows.Scan(&record.Identity, &record.Generation, &record.Database, &record.Connection,
			&record.Owner, &record.Management, &record.Mode, &record.Extensions, &record.Origin,
			&record.ProviderProject, &record.ProviderService,
			&record.GrantNetwork, &record.ProviderAlias, &record.ProviderPort); err != nil {
			return nil, err
		}
		out = append(out, record)
	}
	return out, rows.Err()
}

// IssuerDatabaseOfIdentity returns the newest recorded generation of one
// logical database, which is what a retirement or purge needs to reach the
// provider without a bundle.
func (j *Journal) IssuerDatabaseOfIdentity(identity string) (IssuerDatabase, error) {
	var generation int
	err := j.db.QueryRow(`SELECT MAX(generation) FROM issuer_databases WHERE identity = ?`,
		identity).Scan(&generation)
	if err != nil || generation == 0 {
		return IssuerDatabase{}, nil
	}
	return j.IssuerDatabase(identity, generation)
}

func (j *Journal) DeleteIssuerDatabase(identity string, generation int) error {
	_, err := j.db.Exec(`DELETE FROM issuer_databases WHERE identity = ? AND generation = ?`,
		identity, generation)
	return err
}

// IssuerCredential is the value-free journal record of one issued database
// credential. A dynamic lease carries its OpenBao lease id; the issued export's
// durable credential carries none, because it is rotated in place rather than
// leased.
type IssuerCredential struct {
	Binding         string
	Generation      int
	LeaseID         string
	Role            string
	RenewalRejected bool
}

// IssuerLeaseFact is the value-free target view of one current dynamic lease.
// RenewalRejected distinguishes a credential that is still available for a
// safe handoff but cannot survive until the central replacement window.
type IssuerLeaseFact struct {
	Deployment      string `json:"deployment"`
	Unit            string `json:"unit"`
	Alias           string `json:"alias"`
	Service         string `json:"service"`
	Generation      int    `json:"generation"`
	RenewalRejected bool   `json:"renewal_rejected,omitempty"`
}

const (
	issuerHandoffPending  = "pending"
	issuerHandoffRevoking = "revoking"
)

// IssuerCredentialHandoff is the one additional dynamic lease identity held
// while an activation changes credentials. Pending names the newly issued
// candidate before activation; revoking names the prior current lease after
// the candidate is promoted. Issued credentials never enter this lifecycle.
type IssuerCredentialHandoff struct {
	Binding    string
	Generation int
	LeaseID    string
	Role       string
	Phase      string
}

// IsIssued reports whether this record is a per-unit durable credential.
func (c IssuerCredential) IsIssued() bool {
	return strings.HasSuffix(c.Binding, "\x1f")
}

func (j *Journal) IssuerCredential(binding string) (IssuerCredential, error) {
	var credential IssuerCredential
	err := j.db.QueryRow(`SELECT binding, generation, lease_id, role, renewal_rejected FROM issuer_leases WHERE binding = ?`, binding).
		Scan(&credential.Binding, &credential.Generation, &credential.LeaseID, &credential.Role, &credential.RenewalRejected)
	if errors.Is(err, sql.ErrNoRows) {
		return IssuerCredential{}, nil
	}
	return credential, err
}

func (j *Journal) RecordIssuerCredential(binding string, generation int, leaseID, role string) error {
	_, err := j.db.Exec(`INSERT INTO issuer_leases (binding, generation, lease_id, role, renewed_at, renewal_rejected)
		VALUES (?, ?, ?, ?, ?, 0)
		ON CONFLICT (binding) DO UPDATE SET generation = excluded.generation, lease_id = excluded.lease_id,
			role = excluded.role, renewed_at = excluded.renewed_at, renewal_rejected = 0`,
		binding, generation, leaseID, role, time.Now().UTC().Format(time.RFC3339Nano))
	return err
}

// RecordIssuerCredentialHandoff names a newly issued dynamic lease before its
// value can be handed to the runtime. An existing handoff is never overwritten:
// it must first be revoked or promoted so no authority identity is forgotten.
func (j *Journal) RecordIssuerCredentialHandoff(handoff IssuerCredentialHandoff) error {
	_, err := j.db.Exec(`INSERT INTO issuer_lease_handoffs
        (binding, generation, lease_id, role, phase, updated_at)
        VALUES (?, ?, ?, ?, ?, ?)`, handoff.Binding, handoff.Generation,
		handoff.LeaseID, handoff.Role, issuerHandoffPending,
		time.Now().UTC().Format(time.RFC3339Nano))
	return err
}

func (j *Journal) IssuerCredentialHandoffs() ([]IssuerCredentialHandoff, error) {
	rows, err := j.db.Query(`SELECT binding, generation, lease_id, role, phase
        FROM issuer_lease_handoffs ORDER BY binding`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []IssuerCredentialHandoff
	for rows.Next() {
		var handoff IssuerCredentialHandoff
		if err := rows.Scan(&handoff.Binding, &handoff.Generation, &handoff.LeaseID,
			&handoff.Role, &handoff.Phase); err != nil {
			return nil, err
		}
		out = append(out, handoff)
	}
	return out, rows.Err()
}

// PromoteIssuerCredentialHandoff atomically makes the pending lease current
// and turns the old current lease into durable revocation work. If there was no
// old lease, the handoff is complete as soon as the new current row commits.
func (j *Journal) PromoteIssuerCredentialHandoff(binding, leaseID string) (IssuerCredentialHandoff, error) {
	tx, err := j.db.Begin()
	if err != nil {
		return IssuerCredentialHandoff{}, err
	}
	defer tx.Rollback()

	var pending IssuerCredentialHandoff
	err = tx.QueryRow(`SELECT binding, generation, lease_id, role, phase
        FROM issuer_lease_handoffs WHERE binding = ?`, binding).Scan(
		&pending.Binding, &pending.Generation, &pending.LeaseID, &pending.Role, &pending.Phase)
	if errors.Is(err, sql.ErrNoRows) {
		return IssuerCredentialHandoff{}, fmt.Errorf("database lease %s has no durable pending handoff", binding)
	}
	if err != nil {
		return IssuerCredentialHandoff{}, err
	}
	if pending.Phase != issuerHandoffPending || pending.LeaseID != leaseID {
		return IssuerCredentialHandoff{}, fmt.Errorf("database lease %s does not match its durable pending handoff", binding)
	}

	var previous IssuerCredential
	err = tx.QueryRow(`SELECT binding, generation, lease_id, role, renewal_rejected FROM issuer_leases WHERE binding = ?`, binding).
		Scan(&previous.Binding, &previous.Generation, &previous.LeaseID, &previous.Role, &previous.RenewalRejected)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return IssuerCredentialHandoff{}, err
	}
	if _, err := tx.Exec(`INSERT INTO issuer_leases (binding, generation, lease_id, role, renewed_at, renewal_rejected)
		VALUES (?, ?, ?, ?, ?, 0)
		ON CONFLICT (binding) DO UPDATE SET generation = excluded.generation,
			lease_id = excluded.lease_id, role = excluded.role, renewed_at = excluded.renewed_at,
			renewal_rejected = 0`,
		pending.Binding, pending.Generation, pending.LeaseID, pending.Role,
		time.Now().UTC().Format(time.RFC3339Nano)); err != nil {
		return IssuerCredentialHandoff{}, err
	}

	retiring := IssuerCredentialHandoff{}
	if previous.LeaseID == "" || previous.LeaseID == pending.LeaseID {
		if _, err := tx.Exec(`DELETE FROM issuer_lease_handoffs WHERE binding = ?`, binding); err != nil {
			return IssuerCredentialHandoff{}, err
		}
	} else {
		retiring = IssuerCredentialHandoff{
			Binding: previous.Binding, Generation: previous.Generation,
			LeaseID: previous.LeaseID, Role: previous.Role, Phase: issuerHandoffRevoking,
		}
		if _, err := tx.Exec(`UPDATE issuer_lease_handoffs
            SET generation = ?, lease_id = ?, role = ?, phase = ?, updated_at = ?
            WHERE binding = ?`, retiring.Generation, retiring.LeaseID, retiring.Role,
			retiring.Phase, time.Now().UTC().Format(time.RFC3339Nano), binding); err != nil {
			return IssuerCredentialHandoff{}, err
		}
	}
	if err := tx.Commit(); err != nil {
		return IssuerCredentialHandoff{}, err
	}
	return retiring, nil
}

// AcknowledgeIssuerCredentialHandoff forgets exactly the extra lease the
// authority has accepted for revocation. Exact matching prevents a stale
// acknowledgement from clearing newer retry state.
func (j *Journal) AcknowledgeIssuerCredentialHandoff(handoff IssuerCredentialHandoff) error {
	result, err := j.db.Exec(`DELETE FROM issuer_lease_handoffs
        WHERE binding = ? AND lease_id = ? AND phase = ?`, handoff.Binding,
		handoff.LeaseID, handoff.Phase)
	if err != nil {
		return err
	}
	removed, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if removed != 1 {
		return fmt.Errorf("database lease handoff changed before it could be acknowledged")
	}
	return nil
}

func (j *Journal) IssuerCredentials() ([]IssuerCredential, error) {
	rows, err := j.db.Query(`SELECT binding, generation, lease_id, role, renewal_rejected FROM issuer_leases ORDER BY binding`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []IssuerCredential
	for rows.Next() {
		var credential IssuerCredential
		if err := rows.Scan(&credential.Binding, &credential.Generation, &credential.LeaseID, &credential.Role, &credential.RenewalRejected); err != nil {
			return nil, err
		}
		out = append(out, credential)
	}
	return out, rows.Err()
}

// IssuerLeaseFacts returns the complete current dynamic-lease inventory. An
// empty slice is an observed empty inventory, unlike a missing heartbeat field
// from an older target daemon.
func (j *Journal) IssuerLeaseFacts() ([]IssuerLeaseFact, error) {
	credentials, err := j.IssuerCredentials()
	if err != nil {
		return nil, err
	}
	facts := make([]IssuerLeaseFact, 0, len(credentials))
	for _, credential := range credentials {
		if credential.LeaseID == "" {
			continue
		}
		parts := strings.Split(credential.Binding, "\x1f")
		if len(parts) != 4 || parts[0] == "" || parts[1] == "" || parts[2] == "" || parts[3] == "" {
			return nil, fmt.Errorf("database lease has an invalid journal binding")
		}
		facts = append(facts, IssuerLeaseFact{
			Deployment: parts[0], Unit: parts[1], Alias: parts[2], Service: parts[3],
			Generation: credential.Generation, RenewalRejected: credential.RenewalRejected,
		})
	}
	return facts, nil
}

func (j *Journal) recordIssuerLeaseRenewal(binding, leaseID string, rejected bool) error {
	result, err := j.db.Exec(`UPDATE issuer_leases SET
		renewed_at = CASE WHEN ? THEN renewed_at ELSE ? END, renewal_rejected = ?
		WHERE binding = ? AND lease_id = ?`, rejected,
		time.Now().UTC().Format(time.RFC3339Nano), rejected, binding, leaseID)
	if err != nil {
		return err
	}
	updated, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if updated != 1 {
		return fmt.Errorf("database lease changed before its renewal state could be recorded")
	}
	return nil
}

func (j *Journal) DeleteIssuerCredential(binding string) error {
	_, err := j.db.Exec(`DELETE FROM issuer_leases WHERE binding = ?`, binding)
	return err
}

func credentialBelongsToUnit(binding, deployment, unit string) bool {
	parts := strings.Split(binding, "\x1f")
	return len(parts) == 4 && parts[0] == deployment && parts[1] == unit
}

// revokeDroppedCredentials withdraws every credential this unit's revision no
// longer declares: dynamic leases are revoked with OpenBao, and an issued
// credential has its static role deleted and its owner login and known password
// revoked in one statement, while the role, its objects and the database stay
// until purge.
func revokeDroppedCredentials(ctx context.Context, journal *Journal, sqlx IssuerSQL, bao IssuerAuthority, bundle Bundle) error {
	if journal == nil {
		return nil
	}
	if err := reconcileCredentialHandoffs(ctx, journal, sqlx, bao, bundle.Deployment, bundle.Unit); err != nil {
		return err
	}
	desired := map[string]bool{}
	for _, binding := range bundle.Secrets {
		if !binding.IsDatabaseCredentials() {
			continue
		}
		identity := DatabaseIdentity(bundle.Deployment, bundle.Unit, binding.Secret)
		if binding.DatabaseMode == DatabaseModeIssued {
			desired[credentialKey(identity, "")] = true
			continue
		}
		desired[credentialKey(identity, binding.Service)] = true
	}
	credentials, err := journal.IssuerCredentials()
	if err != nil {
		return err
	}
	var first error
	for _, credential := range credentials {
		if !credentialBelongsToUnit(credential.Binding, bundle.Deployment, bundle.Unit) || desired[credential.Binding] {
			continue
		}
		if err := revokeCredential(ctx, journal, sqlx, bao, credential); err != nil && first == nil {
			first = err
		}
	}
	return first
}

// reconcileCredentialHandoffs finishes every extra dynamic lease held for one
// unit. A pending candidate cannot be reused after interruption because its
// password was deliberately never persisted; a revoking prior lease has
// already been replaced. Both are revoked by their durable identity, and the
// row survives every refusal so a later activation, retirement or purge retries.
func reconcileCredentialHandoffs(ctx context.Context, journal *Journal, sqlx IssuerSQL, bao IssuerAuthority, deployment, unit string) error {
	return reconcileCredentialHandoffsWith(ctx, journal, bao, deployment, unit, func(binding, leaseID string) error {
		return revokeLeaseWithRecovery(ctx, journal, sqlx, bao, binding, leaseID)
	})
}

func reconcileCredentialHandoffsPrepared(ctx context.Context, journal *Journal, bao IssuerAuthority, deployment, unit string) error {
	return reconcileCredentialHandoffsWith(ctx, journal, bao, deployment, unit, func(_, leaseID string) error {
		return revokeLeaseInPreparedSession(ctx, bao, leaseID)
	})
}

func reconcileCredentialHandoffsWith(ctx context.Context, journal *Journal, bao IssuerAuthority,
	deployment, unit string, revoke func(binding, leaseID string) error) error {
	if journal == nil {
		return nil
	}
	handoffs, err := journal.IssuerCredentialHandoffs()
	if err != nil {
		return err
	}
	var first error
	for _, handoff := range handoffs {
		if deployment != "" && unit != "" && !credentialBelongsToUnit(handoff.Binding, deployment, unit) {
			continue
		}
		if bao == nil {
			if first == nil {
				first = fmt.Errorf("database lease revocation requires OpenBao access")
			}
			continue
		}
		if err := revoke(handoff.Binding, handoff.LeaseID); err != nil {
			if first == nil {
				first = err
			}
			continue
		}
		if err := journal.AcknowledgeIssuerCredentialHandoff(handoff); err != nil && first == nil {
			first = err
		}
	}
	return first
}

func revokeLeaseInPreparedSession(ctx context.Context, bao IssuerAuthority, leaseID string) error {
	err := bao.RevokeLease(ctx, leaseID)
	if errors.Is(err, authority.ErrLeaseUnknown) {
		return nil
	}
	return err
}

// revokeLeaseWithRecovery keeps the ordinary authority revocation as the
// default. It establishes an unprivileged fresh-session baseline before
// recovering an unknown or exactly rejected lease, then elevates only for the
// rejection that identifies failed database statements.
func revokeLeaseWithRecovery(ctx context.Context, journal *Journal, sqlx IssuerSQL,
	bao IssuerAuthority, binding, leaseID string) error {
	err := bao.RevokeLease(ctx, leaseID)
	if errors.Is(err, authority.ErrLeaseUnknown) {
		return ensureCredentialManagementBaseline(ctx, journal, sqlx, bao, binding)
	}
	if !errors.Is(err, authority.ErrLeaseRevocationRejected) {
		return err
	}
	record, err := issuerDatabaseForBinding(journal, binding)
	if err != nil {
		return err
	}
	if err := ensureManagementBaseline(ctx, sqlx, bao, []IssuerDatabase{record}); err != nil {
		return err
	}
	return withPreparedManagementSuperuser(ctx, sqlx, bao, []IssuerDatabase{record}, func() error {
		if err := clearLeaseCreatorMemberships(sqlx, []IssuerDatabase{record}); err != nil {
			return err
		}
		revokeErr := bao.RevokeLease(ctx, leaseID)
		// PostgreSQL gives a CREATEROLE user ADMIN OPTION on every role it
		// creates. Clearing the legacy lease's creator membership necessarily
		// clears that relationship for the other live leases of this owner too;
		// put it back before dropping the temporary superuser privilege so
		// OpenBao can keep renewing those surviving leases.
		restoreErr := restoreLeaseCreatorMemberships(sqlx, []IssuerDatabase{record})
		return errors.Join(revokeErr, restoreErr)
	})
}

func ensureCredentialManagementBaseline(ctx context.Context, journal *Journal, sqlx IssuerSQL,
	bao IssuerAuthority, binding string) error {
	record, err := issuerDatabaseForBinding(journal, binding)
	if err != nil {
		return err
	}
	return ensureManagementBaseline(ctx, sqlx, bao, []IssuerDatabase{record})
}

func issuerDatabaseForBinding(journal *Journal, binding string) (IssuerDatabase, error) {
	if journal == nil {
		return IssuerDatabase{}, fmt.Errorf("database lease recovery requires the target journal")
	}
	parts := strings.Split(binding, "\x1f")
	if len(parts) != 4 {
		return IssuerDatabase{}, fmt.Errorf("database lease has an invalid journal binding")
	}
	record, err := journal.IssuerDatabaseOfIdentity(strings.Join(parts[:3], "\x1f"))
	if err != nil {
		return IssuerDatabase{}, err
	}
	if record.Identity == "" {
		return IssuerDatabase{}, fmt.Errorf("this target holds a lease for a database it never recorded")
	}
	return record, nil
}

// revokeCredential withdraws one credential and only then forgets it.
//
// The journal row is what a later pass uses to try again, so it is deleted
// strictly after the authority and the cluster agree the credential is gone.
// Deleting it first would turn a failed revocation into a permanent leak: the
// login would keep working and nothing would name it any more. Every step is
// idempotent, so re-entering after a partial success repeats the work that
// already succeeded and converges on the row finally being removed.
func revokeCredential(ctx context.Context, journal *Journal, sqlx IssuerSQL, bao IssuerAuthority, credential IssuerCredential) error {
	return revokeCredentialWith(ctx, journal, sqlx, bao, credential, func(binding, leaseID string) error {
		return revokeLeaseWithRecovery(ctx, journal, sqlx, bao, binding, leaseID)
	})
}

func revokeCredentialPrepared(ctx context.Context, journal *Journal, sqlx IssuerSQL, bao IssuerAuthority, credential IssuerCredential) error {
	return revokeCredentialWith(ctx, journal, sqlx, bao, credential, func(_, leaseID string) error {
		return revokeLeaseInPreparedSession(ctx, bao, leaseID)
	})
}

func revokeCredentialWith(ctx context.Context, journal *Journal, sqlx IssuerSQL, bao IssuerAuthority,
	credential IssuerCredential, revoke func(binding, leaseID string) error) error {
	if credential.IsIssued() {
		identity := strings.TrimSuffix(credential.Binding, "\x1f")
		if bao != nil {
			// Withdrawing OpenBao's ownership first stops it rotating the
			// password back under the revocation that follows.
			// Outside purge, a withdrawn import can already be absent from
			// the ACL. Purge retries the deletion with explicit authority.
			if err := bao.DeleteStaticRole(ctx, credential.Role); err != nil && !authority.IsForbidden(err) {
				return err
			}
		}
		if err := revokeOwnerLogin(journal, sqlx, identity); err != nil {
			return err
		}
	} else if bao != nil && credential.LeaseID != "" {
		if err := revoke(credential.Binding, credential.LeaseID); err != nil {
			return err
		}
	}
	return journal.DeleteIssuerCredential(credential.Binding)
}

// revokeOwnerLogin withdraws LOGIN and rotates the known password away on the
// provider recorded for this database, so an issued credential stops working
// the moment its import is retired.
//
// It is fail-closed, like every path that reads the journal: the target journal
// is the only authority for what this target holds, and when it cannot answer
// — no runtime, no journal, or a credential row whose database was never
// recorded — the operation reports a failure rather than reconstructing what
// the cluster might contain. A retirement that silently skipped this would
// leave a working login on a database the consumer has already let go, which is
// exactly the outcome the honesty rule exists to prevent. There is deliberately
// no path that rebuilds journal state by inspecting the provider: the live
// cluster is a preflight, never a second inventory authority.
func revokeOwnerLogin(journal *Journal, sqlx IssuerSQL, identity string) error {
	if journal == nil {
		return fmt.Errorf("this target has no journal, so the issued credential was not revoked")
	}
	if sqlx == nil {
		return fmt.Errorf("this target has no container runtime, so the issued credential was not revoked")
	}
	record, err := journal.IssuerDatabaseOfIdentity(identity)
	if err != nil {
		return err
	}
	if record.Identity == "" {
		return fmt.Errorf("this target holds a credential for a database it never recorded, so nothing was revoked")
	}
	container, err := sqlx.ContainerID(record.ProviderProject, record.ProviderService)
	if err != nil {
		return err
	}
	if container == "" {
		return fmt.Errorf("the database provider is not running, so the issued credential was not revoked")
	}
	return sqlx.ExecSQL(container, postgresAdminDB, revokeOwnerLoginSQL(record.Owner))
}

// RenewIssuerLeases extends every current journalled lease, then resumes any
// incomplete handoff. The daemon calls it only while no activation is open, so
// a pending candidate belongs to an interrupted or failed activation and is
// safe to revoke; a revoking lease is already the replaced prior credential.
// An issued credential has no lease to renew.
func RenewIssuerLeases(ctx context.Context, journal *Journal, sqlx IssuerSQL, bao IssuerAuthority) error {
	if journal == nil || bao == nil {
		return nil
	}
	credentials, err := journal.IssuerCredentials()
	if err != nil {
		return err
	}
	var first error
	for _, credential := range credentials {
		if credential.LeaseID == "" {
			continue
		}
		if err := bao.RenewLease(ctx, credential.LeaseID); errors.Is(err, authority.ErrLeaseUnknown) {
			// The authority is the source of truth for whether this identity can
			// still authenticate. Forget only an exactly unknown lease so the
			// next activation enters the ordinary durable issuance handoff.
			if err := ensureCredentialManagementBaseline(ctx, journal, sqlx, bao, credential.Binding); err != nil && first == nil {
				first = err
			} else if err == nil {
				if err := journal.DeleteIssuerCredential(credential.Binding); err != nil && first == nil {
					first = err
				}
			}
		} else if errors.Is(err, authority.ErrLeaseExpired) {
			if err := revokeExpiredCredential(ctx, journal, sqlx, bao, credential); err != nil && first == nil {
				first = err
			}
		} else if errors.Is(err, authority.ErrLeaseRenewalRejected) {
			if err := journal.recordIssuerLeaseRenewal(credential.Binding, credential.LeaseID, true); err != nil && first == nil {
				first = err
			} else if first == nil {
				first = authority.ErrLeaseRenewalRejected
			}
		} else if err != nil && first == nil {
			first = err
		} else if err == nil {
			if err := journal.recordIssuerLeaseRenewal(credential.Binding, credential.LeaseID, false); err != nil && first == nil {
				first = err
			}
		}
	}
	if err := reconcileCredentialHandoffs(ctx, journal, sqlx, bao, "", ""); err != nil && first == nil {
		first = err
	}
	return first
}

func revokeExpiredCredential(ctx context.Context, journal *Journal, sqlx IssuerSQL, bao IssuerAuthority, credential IssuerCredential) error {
	return revokeCredential(ctx, journal, sqlx, bao, credential)
}

// RevokeUnitCredentials withdraws the database credentials one unit still
// holds. The databases, owner roles and generations stay: retirement retains
// data, and only purge removes it.
//
// Every credential is attempted, so one that cannot be withdrawn does not
// shield the others, and the first failure is returned so the operation that
// asked for the retirement fails with it. A retirement that reported success
// while a credential survived would leave a working login on a database the
// unit no longer runs against, with no record left to retry from.
func RevokeUnitCredentials(ctx context.Context, journal *Journal, sqlx IssuerSQL, bao IssuerAuthority, deployment, unit string) error {
	if journal == nil {
		return nil
	}
	// Already-issued leases carry the revocation statements they were minted
	// with. Those that predate the creator-membership revoke cannot DROP ROLE
	// until that membership is cleared, but clearing it also stops REASSIGN
	// unless the management role can act as a superuser for the call.
	records, err := journal.IssuerDatabasesOfUnit(deployment, unit)
	if err != nil {
		return err
	}
	credentials, err := journal.IssuerCredentials()
	if err != nil {
		return err
	}
	return withFreshManagementSuperuser(ctx, sqlx, bao, records, func() error {
		if err := clearLeaseCreatorMemberships(sqlx, records); err != nil {
			return err
		}
		var first error
		if err := reconcileCredentialHandoffsPrepared(ctx, journal, bao, deployment, unit); err != nil {
			first = err
		}
		for _, credential := range credentials {
			if !credentialBelongsToUnit(credential.Binding, deployment, unit) {
				continue
			}
			if err := revokeCredentialPrepared(ctx, journal, sqlx, bao, credential); err != nil && first == nil {
				first = err
			}
		}
		return first
	})
}

// PurgeUnitDatabases drops every logical database this unit holds, with its
// owner and management roles and its OpenBao connections. It is reached only
// from a confirmed unit purge; retirement never does.
// It runs in the order the objects depend on each other: leftover leases are
// revoked while the management login and databases still exist, then every
// generation's database and management role, then any leaked lease logins that
// still hold the owner, then the durable owner role, and last the connection
// that holds the management credential. Deleting the connection first would
// strand a failed drop with no credential left to retry through.
// Every authority delete is idempotent, so a redelivered purge converges.
func PurgeUnitDatabases(ctx context.Context, journal *Journal, sqlx IssuerSQL, bao IssuerAuthority, lifecycle Lifecycle) ([]string, error) {
	deployment, unit := lifecycle.Deployment, lifecycle.Unit
	if journal == nil {
		return nil, nil
	}
	records, err := journal.IssuerDatabasesOfUnit(deployment, unit)
	if err != nil {
		return nil, err
	}
	credentials, err := journal.IssuerCredentials()
	if err != nil {
		return nil, err
	}
	dropped := make([]string, 0, len(records))
	owners := map[string]IssuerDatabase{}
	if err := withFreshManagementSuperuser(ctx, sqlx, bao, records, func() error {
		if err := clearLeaseCreatorMemberships(sqlx, records); err != nil {
			return err
		}
		if err := reconcileCredentialHandoffsPrepared(ctx, journal, bao, deployment, unit); err != nil {
			return err
		}
		// Withdraw the authority roles first, while the management login and the
		// databases still exist, so leftover leases can still run their revocation
		// statements. Deleting the connection first would strand a failed drop.
		return withdrawAuthorityRoles(ctx, bao, records, credentials, lifecycle)
	}); err != nil {
		return dropped, err
	}
	managementByIdentity := map[string][]string{}
	for _, record := range records {
		container := ""
		if sqlx != nil {
			if container, err = sqlx.ContainerID(record.ProviderProject, record.ProviderService); err != nil {
				return dropped, err
			}
		}
		if container == "" {
			return dropped, fmt.Errorf("the database provider is not running, so no database was dropped")
		}
		if err := sqlx.ExecSQL(container, postgresAdminDB, dropDatabaseSQL(record.Database)); err != nil {
			return dropped, err
		}
		dropped = append(dropped, record.Database)
		owners[record.Identity] = record
		managementByIdentity[record.Identity] = append(managementByIdentity[record.Identity], record.Management)
	}
	// Leftover lease logins hold the owner and were granted by management, so
	// they must go before either role can be dropped.
	for _, identity := range sortedIdentities(owners) {
		record := owners[identity]
		container, err := sqlx.ContainerID(record.ProviderProject, record.ProviderService)
		if err != nil || container == "" {
			return dropped, fmt.Errorf("the database provider is not running, so leftover lease roles cannot be dropped")
		}
		if err := sqlx.ExecSQL(container, postgresAdminDB, dropOwnerLoginMembersSQL(record.Owner, managementByIdentity[identity])); err != nil {
			return dropped, err
		}
	}
	for _, record := range records {
		container, err := sqlx.ContainerID(record.ProviderProject, record.ProviderService)
		if err != nil || container == "" {
			return dropped, fmt.Errorf("the database provider is not running, so no management role was dropped")
		}
		if err := sqlx.ExecSQL(container, postgresAdminDB, dropRoleSQL(record.Management)); err != nil {
			return dropped, err
		}
	}
	// The owner role outlives its generations, so it is dropped once every
	// database that could still reference it is gone.
	for _, identity := range sortedIdentities(owners) {
		record := owners[identity]
		container, err := sqlx.ContainerID(record.ProviderProject, record.ProviderService)
		if err != nil || container == "" {
			return dropped, fmt.Errorf("the database provider is not running, so no owner role was dropped")
		}
		if err := sqlx.ExecSQL(container, postgresAdminDB, dropRoleSQL(record.Owner)); err != nil {
			return dropped, err
		}
	}
	if err := withdrawAuthorityConnections(ctx, bao, records); err != nil {
		return dropped, err
	}
	// The journal is cleared only once the cluster and the authority agree with
	// it, so an interrupted purge is resumed rather than forgotten.
	for _, record := range records {
		if err := journal.DeleteIssuerDatabase(record.Identity, record.Generation); err != nil {
			return dropped, err
		}
	}
	for _, credential := range credentials {
		if !credentialBelongsToUnit(credential.Binding, deployment, unit) {
			continue
		}
		if err := journal.DeleteIssuerCredential(credential.Binding); err != nil {
			return dropped, err
		}
	}
	return dropped, nil
}

func withdrawAuthorityRoles(ctx context.Context, bao IssuerAuthority, records []IssuerDatabase,
	credentials []IssuerCredential, lifecycle Lifecycle) error {
	deployment, unit := lifecycle.Deployment, lifecycle.Unit
	if bao == nil {
		return nil
	}
	roles := map[string]bool{}
	statics := map[string]bool{}
	for _, binding := range lifecycle.DatabaseBindings {
		identity := DatabaseIdentity(deployment, unit, binding.Alias)
		roles[DatabaseLeaseRole(identity, binding.Service)] = true
	}
	for _, credential := range credentials {
		if !credentialBelongsToUnit(credential.Binding, deployment, unit) || credential.Role == "" {
			continue
		}
		if credential.IsIssued() {
			statics[credential.Role] = true
			continue
		}
		roles[credential.Role] = true
	}
	for _, record := range records {
		if record.Mode == DatabaseModeIssued {
			statics[DatabaseStaticRole(record.Identity)] = true
		}
	}
	for _, record := range records {
		roles[JobLeaseRole(record.Identity, record.Generation)] = true
	}
	for _, name := range sortedNames(statics) {
		if err := bao.DeleteStaticRole(ctx, name); err != nil {
			return err
		}
	}
	for _, name := range sortedNames(roles) {
		if err := bao.DeleteRole(ctx, name); err != nil {
			return err
		}
	}
	return nil
}

func withdrawAuthorityConnections(ctx context.Context, bao IssuerAuthority, records []IssuerDatabase) error {
	if bao == nil {
		return nil
	}
	for _, record := range records {
		if err := bao.DeleteConnection(ctx, record.Connection); err != nil {
			return err
		}
	}
	return nil
}

func withFreshManagementSuperuser(ctx context.Context, sqlx IssuerSQL, bao IssuerAuthority,
	records []IssuerDatabase, fn func() error) error {
	if err := ensureManagementBaseline(ctx, sqlx, bao, records); err != nil {
		return err
	}
	return withPreparedManagementSuperuser(ctx, sqlx, bao, records, fn)
}

func withPreparedManagementSuperuser(ctx context.Context, sqlx IssuerSQL, bao IssuerAuthority,
	records []IssuerDatabase, fn func() error) error {
	if err := setManagementSuperuser(sqlx, records, true); err != nil {
		return err
	}
	if err := resetManagementConnections(ctx, bao, records); err != nil {
		cleanupErr := setManagementSuperuser(sqlx, records, false)
		if cleanupErr == nil {
			cleanupErr = resetManagementConnections(ctx, bao, records)
		}
		return errors.Join(err, cleanupErr)
	}
	runErr := fn()
	restoreErr := setManagementSuperuser(sqlx, records, false)
	if restoreErr == nil {
		restoreErr = resetManagementConnections(ctx, bao, records)
	}
	return errors.Join(runErr, restoreErr)
}

func ensureManagementBaseline(ctx context.Context, sqlx IssuerSQL, bao IssuerAuthority, records []IssuerDatabase) error {
	if err := setManagementSuperuser(sqlx, records, false); err != nil {
		return err
	}
	return resetManagementConnections(ctx, bao, records)
}

func resetManagementConnections(ctx context.Context, bao IssuerAuthority, records []IssuerDatabase) error {
	if bao == nil {
		return nil
	}
	seen := map[string]bool{}
	for _, record := range records {
		if record.Connection == "" || seen[record.Connection] {
			continue
		}
		seen[record.Connection] = true
		if err := bao.ResetConnection(ctx, record.Connection); err != nil {
			return err
		}
	}
	return nil
}

func setManagementSuperuser(sqlx IssuerSQL, records []IssuerDatabase, enable bool) error {
	if sqlx == nil || len(records) == 0 {
		return nil
	}
	keyword := "NOSUPERUSER"
	if enable {
		keyword = "SUPERUSER"
	}
	seen := map[string]bool{}
	for _, record := range records {
		if record.Management == "" || seen[record.Management] {
			continue
		}
		seen[record.Management] = true
		container, err := sqlx.ContainerID(record.ProviderProject, record.ProviderService)
		if err != nil {
			return err
		}
		if container == "" {
			return fmt.Errorf("the database provider is not running, so lease revocation cannot be prepared")
		}
		if err := sqlx.ExecSQL(container, postgresAdminDB, "ALTER ROLE "+record.Management+" "+keyword+";"); err != nil {
			return err
		}
	}
	return nil
}

func clearLeaseCreatorMemberships(sqlx IssuerSQL, records []IssuerDatabase) error {
	if sqlx == nil || len(records) == 0 {
		return nil
	}
	byIdentity := map[string][]IssuerDatabase{}
	for _, record := range records {
		byIdentity[record.Identity] = append(byIdentity[record.Identity], record)
	}
	for _, recs := range byIdentity {
		container, err := sqlx.ContainerID(recs[0].ProviderProject, recs[0].ProviderService)
		if err != nil {
			return err
		}
		if container == "" {
			return fmt.Errorf("the database provider is not running, so lease memberships cannot be cleared")
		}
		var management []string
		for _, record := range recs {
			management = append(management, record.Management)
		}
		if err := sqlx.ExecSQL(container, postgresAdminDB, clearCreatorMembershipSQL(recs[0].Owner, management)); err != nil {
			return err
		}
	}
	return nil
}

func restoreLeaseCreatorMemberships(sqlx IssuerSQL, records []IssuerDatabase) error {
	if sqlx == nil || len(records) == 0 {
		return nil
	}
	seen := map[string]bool{}
	for _, record := range records {
		key := record.ProviderProject + "\x1f" + record.ProviderService + "\x1f" + record.Owner + "\x1f" + record.Management
		if record.Management == "" || seen[key] {
			continue
		}
		seen[key] = true
		container, err := sqlx.ContainerID(record.ProviderProject, record.ProviderService)
		if err != nil {
			return err
		}
		if container == "" {
			return fmt.Errorf("the database provider is not running, so lease memberships cannot be restored")
		}
		if err := sqlx.ExecSQL(container, postgresAdminDB,
			restoreCreatorMembershipSQL(record.Owner, record.Management)); err != nil {
			return err
		}
	}
	return nil
}

func pgLiteral(value string) string {
	return "'" + strings.ReplaceAll(value, "'", "''") + "'"
}

func clearCreatorMembershipSQL(owner string, management []string) string {
	var b strings.Builder
	b.WriteString("DO $wep_clear$ DECLARE r record; BEGIN\n")
	b.WriteString("FOR r IN SELECT m.rolname AS member FROM pg_auth_members am ")
	b.WriteString("JOIN pg_roles o ON o.oid = am.roleid JOIN pg_roles m ON m.oid = am.member ")
	fmt.Fprintf(&b, "WHERE o.rolname = %s AND m.rolcanlogin", pgLiteral(owner))
	for _, name := range management {
		fmt.Fprintf(&b, " AND m.rolname <> %s", pgLiteral(name))
	}
	b.WriteString(" LOOP\n")
	for _, name := range management {
		fmt.Fprintf(&b, "BEGIN EXECUTE format('REVOKE %%I FROM %%I', r.member, %s); EXCEPTION WHEN undefined_object THEN NULL; END;\n", pgLiteral(name))
	}
	b.WriteString("END LOOP; END $wep_clear$;")
	return b.String()
}

func dropOwnerLoginMembersSQL(owner string, management []string) string {
	var b strings.Builder
	b.WriteString("DO $wep_drop$ DECLARE r record; BEGIN\n")
	b.WriteString("FOR r IN SELECT m.rolname AS member FROM pg_auth_members am ")
	b.WriteString("JOIN pg_roles o ON o.oid = am.roleid JOIN pg_roles m ON m.oid = am.member ")
	fmt.Fprintf(&b, "WHERE o.rolname = %s AND m.rolcanlogin", pgLiteral(owner))
	for _, name := range management {
		fmt.Fprintf(&b, " AND m.rolname <> %s", pgLiteral(name))
	}
	b.WriteString(" LOOP\n")
	fmt.Fprintf(&b, "BEGIN EXECUTE format('REVOKE %%I FROM %%I', %s, r.member); EXCEPTION WHEN undefined_object THEN NULL; END;\n", pgLiteral(owner))
	for _, name := range management {
		fmt.Fprintf(&b, "BEGIN EXECUTE format('REVOKE %%I FROM %%I', r.member, %s); EXCEPTION WHEN undefined_object THEN NULL; END;\n", pgLiteral(name))
	}
	b.WriteString("EXECUTE format('DROP ROLE IF EXISTS %I', r.member);\n")
	b.WriteString("END LOOP; END $wep_drop$;")
	return b.String()
}

func sortedIdentities(owners map[string]IssuerDatabase) []string {
	out := make([]string, 0, len(owners))
	for identity := range owners {
		out = append(out, identity)
	}
	sort.Strings(out)
	return out
}

func sortedNames(names map[string]bool) []string {
	out := make([]string, 0, len(names))
	for name := range names {
		out = append(out, name)
	}
	sort.Strings(out)
	return out
}

// ProviderDatabaseNames lists the consumer databases that still exist on the
// provider this unit runs. Provider retirement and purge check this rather than
// the central journal, so a lost or stale record cannot authorize destroying a
// database.
func ProviderDatabaseNames(sqlx IssuerSQL, project, service string) ([]string, error) {
	if sqlx == nil {
		return nil, fmt.Errorf("the database provider cannot be inspected on this target")
	}
	container, err := sqlx.ContainerID(project, service)
	if err != nil {
		return nil, err
	}
	if container == "" {
		return nil, fmt.Errorf("the database provider is not running, so its databases cannot be checked")
	}
	answer, err := sqlx.QuerySQL(container, postgresAdminDB, consumerDatabaseQuery)
	if err != nil {
		return nil, err
	}
	var names []string
	for _, line := range strings.Split(answer, "\n") {
		if name := strings.TrimSpace(line); name != "" {
			names = append(names, name)
		}
	}
	return names, nil
}

// databasesReceiptKey is the one key an activation's database report occupies
// in the receipt. Nothing else about the receipt is this function's business.
const databasesReceiptKey = "databases"

// withDatabaseOrigins adds this activation's database report to the receipt the
// activation already produced, and changes nothing else about it.
//
// The receipt is an open operator-facing document — deployment, services and
// their readiness, routed endpoints, port-pool occupancy, withdrawn hostnames
// and whatever a later release adds — so it is carried as a raw document rather
// than decoded into any struct: a typed round trip would silently drop every
// field that struct does not name. Numbers are kept as their original literals,
// so a re-encoded receipt means exactly what the original did rather than what
// float64 happens to render.
//
// It refuses to touch anything it cannot fully account for: a document that is
// not a JSON object, one that repeats a key (where a decoder would silently
// keep the last and the two readers of the receipt could disagree), or one it
// cannot re-encode. It writes exactly one key, so origin data can never
// overwrite an unrelated field, and it adds nothing that did not come from this
// adapter, so nothing external is smuggled into the receipt through it.
func withDatabaseOrigins(result string, origins []DatabaseOrigin) (string, error) {
	if len(origins) == 0 {
		return result, nil
	}
	if strings.TrimSpace(result) == "" {
		return result, errors.New("the activation produced no receipt to report databases in")
	}
	receipt, err := decodeReceipt(result)
	if err != nil {
		return result, err
	}
	// Exactly one key is written. Any earlier report of the same activation is
	// replaced rather than merged, so re-reporting is idempotent.
	receipt[databasesReceiptKey] = origins
	encoded, err := json.Marshal(receipt)
	if err != nil {
		return result, err
	}
	return string(encoded), nil
}

// decodeReceipt reads one JSON object as an open document, preserving numeric
// literals and refusing a shape it could not faithfully re-encode.
func decodeReceipt(document string) (map[string]any, error) {
	decoder := json.NewDecoder(strings.NewReader(document))
	decoder.UseNumber()
	token, err := decoder.Token()
	if err != nil {
		return nil, errors.New("the activation receipt is not a readable document")
	}
	if delim, ok := token.(json.Delim); !ok || delim != '{' {
		return nil, errors.New("the activation receipt is not a JSON object")
	}
	receipt := map[string]any{}
	for decoder.More() {
		key, err := decoder.Token()
		if err != nil {
			return nil, errors.New("the activation receipt is not a readable document")
		}
		name, ok := key.(string)
		if !ok {
			return nil, errors.New("the activation receipt has an unusable key")
		}
		if _, repeated := receipt[name]; repeated {
			return nil, fmt.Errorf("the activation receipt repeats the key %q", name)
		}
		var value any
		if err := decoder.Decode(&value); err != nil {
			return nil, errors.New("the activation receipt is not a readable document")
		}
		receipt[name] = value
	}
	if _, err := decoder.Token(); err != nil {
		return nil, errors.New("the activation receipt is not a readable document")
	}
	if _, err := decoder.Token(); err != io.EOF {
		return nil, errors.New("exactly one activation receipt is accepted")
	}
	return receipt, nil
}
