package store

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/nostreka/wepwawet/internal/contract"
	"github.com/nostreka/wepwawet/internal/identity"
)

// ErrNotFound is returned when a lookup has no row.
var ErrNotFound = errors.New("not found")

// ErrUnitMovement reports a revision that would place an existing unit on
// another target. Moving a unit is a managed move of the same identity, which
// this build does not implement.
var ErrUnitMovement = errors.New("managed unit movement is not supported")

// ErrUnitFrozen reports a desired-state or explicit runtime transition blocked
// by an active unit's exact revision hold.
var ErrUnitFrozen = errors.New("unit is frozen")

var (
	// ErrActiveUnitRemoval reports an active declaration disappearing instead of retiring.
	ErrActiveUnitRemoval = errors.New("an active unit cannot be removed; declare it retired first")
	// ErrUnitNotPurged reports a retired declaration disappearing before explicit purge.
	ErrUnitNotPurged = errors.New("a retired unit cannot be removed before purge")
	// ErrPurgedUnitActivation reports an irreversible purged identity returning to active state.
	ErrPurgedUnitActivation = errors.New("a purged unit cannot return to active state")
	// ErrUnitPurgeStarted reports a revision changing a declaration during confirmed destruction.
	ErrUnitPurgeStarted = errors.New("a unit declaration cannot change while purge is in progress")
	// ErrUnitTargetNotFound reports a unit placement whose target is absent at
	// the same transactional boundary that would make the revision desired.
	ErrUnitTargetNotFound = errors.New("unit target does not exist")
	// ErrHostApplicationPlacement reports a valid document whose executor,
	// artifact pin, or reserved loopback listener cannot be satisfied.
	ErrHostApplicationPlacement = errors.New("host application placement is not satisfiable")
	// ErrListenerHeld reports a revision claiming a target+protocol+port
	// listener another unit already holds.
	ErrListenerHeld = errors.New("listener is already held")
	// ErrGrantOperationPending reports a desired-state change that would make
	// an already composed service-grant operation stale.
	ErrGrantOperationPending = errors.New("a service-grant operation is still pending")
)

const (
	UnitActive  = "active"
	UnitRetired = "retired"
)

// Target operation types the store interprets. They are spelled out here rather
// than imported so the durable layer does not depend on the target package.
const (
	opActivate             = "unit.activate"
	opRestart              = "unit.restart"
	opRetire               = "unit.retire"
	opPurge                = "unit.purge"
	opRegistryAuth         = "registry.auth"
	opHostRouteActivate    = "host-route.activate"
	opHostRouteRetire      = "host-route.retire"
	opHostApplicationPurge = "host-application.purge"
	opBackupRun            = "backup.run"
	opBackupReadback       = "backup.readback"
	opDatabaseRestore      = "database.restore"
)

// Repository is a bound forge repository. A deployment is an optional
// attachment: DeploymentID is zero and Deployment empty until the deployment
// child is attached.
type Repository struct {
	ID             int64
	DeploymentID   int64
	Deployment     string
	Forge          string
	ProjectPath    string
	ProjectID      int64
	DefaultBranch  string
	TokenID        string
	TokenVerifier  string
	TokenAuthority string
	TokenIssuedAt  string
	UnbindingAt    string
}

// Binding describes a repository binding to persist. It carries no deployment:
// binding a repository and attaching a deployment are separate operations.
type Binding struct {
	Forge          string
	ProjectPath    string
	ProjectID      int64
	DefaultBranch  string
	TokenID        string
	TokenVerifier  string
	TokenAuthority string
}

// The capabilities a repository token may exercise. Repository state decides
// them; the token only authenticates the repository.
const (
	CapabilityRevisions = "revisions"
	CapabilityArtifacts = "artifacts"
)

// Capabilities derives authorization from repository state alone: a bound
// product may report its artifacts, an attached deployment child may submit its
// revisions, and an unattached child may do neither.
func (r Repository) Capabilities() []string {
	if r.UnbindingAt != "" {
		return nil
	}
	if !identity.IsDeploymentChild(r.ProjectPath) {
		return []string{CapabilityArtifacts}
	}
	if r.DeploymentID != 0 {
		return []string{CapabilityRevisions}
	}
	return nil
}

// May reports whether repository state authorizes one capability.
func (r Repository) May(capability string) bool {
	return slices.Contains(r.Capabilities(), capability)
}

// Revision is one submitted repository revision.
type Revision struct {
	ID          int64
	CommitSHA   string
	DocumentSHA string
	Status      string
	Detail      string
	SubmittedAt string
}

// Unit is a declared unit and its live revision, which is absent until a target
// activates the deployment.
type Unit struct {
	Name            string
	Freeze          *contract.Freeze
	Target          string
	Executor        string
	Runtime         string
	HostApplication string
	HostFamily      string
	HostVersion     string
	HostVariant     string
	HostDigest      string
	HostPort        int
	LiveHostVersion string
	LiveHostDigest  string
	State           string
	Stateless       bool
	Databases       bool
	LiveSHA         sql.NullString
	RetiredSHA      sql.NullString
	RetiredAt       sql.NullString
	PurgeStartedAt  sql.NullString
	PurgedAt        sql.NullString
	CurrentHealth   CurrentHealth
	Secrets         []SecretInstance
	// Listeners are the revision's desired publications, used only while
	// accepting a revision. They are not scanned back from the units table.
	Listeners []contract.Listener
	// Publications is the value-free live listener state last reported for
	// this unit after a successful activation.
	Publications []PublicationState

	// The Host* observations are what the owning executor last saw: the
	// revision the service selector names and the revisions processes below
	// the unit's root execute. HostRunningObserved is false while the running
	// set is unknown.
	HostSelectedVersion string
	HostRunningVersions []string
	HostRunningObserved bool
	HostObservedAt      sql.NullString
}

// Status is the operator view of one deployment.
type Status struct {
	Deployment  string
	ProjectPath string
	DesiredSHA  sql.NullString
	DesiredAt   sql.NullString
	Secrets     []SecretDeclaration
	Backups     []BackupDeclaration
	Grants      []Grant
	Units       []Unit
	// Installations are the deployment's typed user-boundary installations.
	Installations []Installation
	// Credentials are the deployment-owned standalone executor credentials.
	Credentials []CredentialBinding
}

func now() string { return time.Now().UTC().Format(time.RFC3339Nano) }

var (
	// ErrDeploymentAttached reports a repository that already owns a deployment.
	ErrDeploymentAttached = errors.New("this repository already owns a deployment")
	// ErrUnitsNotPurgedForDetach reports detach while an active or retired unit remains.
	ErrUnitsNotPurgedForDetach = errors.New("every unit must be purged before detach")
	// ErrDeploymentBusy reports detach or unbind while a deployment operation is in flight.
	ErrDeploymentBusy = errors.New("a deployment operation is in flight")
	// ErrRepositoryTokenRotationInProgress reports unbind while token revocation is unfinished.
	ErrRepositoryTokenRotationInProgress = errors.New("a repository token rotation is in progress")
	// ErrRepositoryAttached reports unbind while a deployment is still attached.
	ErrRepositoryAttached = errors.New("the repository still has an attached deployment")
	// ErrBindingHasDependents reports unbind while another bound repository depends on it.
	ErrBindingHasDependents = errors.New("another bound repository depends on this binding")
)

// repositorySelect reads a bound repository with the deployment attached to it,
// if any. The LEFT JOIN is the separation itself: a bound repository exists
// whether or not it carries a deployment.
const repositorySelect = `SELECT r.id, COALESCE(r.deployment_id, 0), COALESCE(d.name, ''),
        r.forge, r.project_path, r.project_id, r.default_branch, r.token_id, r.token_verifier,
        r.token_authority, r.token_issued_at, r.unbinding_at
        FROM repositories r LEFT JOIN deployments d ON d.id = r.deployment_id`

type scanner interface{ Scan(dest ...any) error }

func scanRepository(row scanner) (Repository, error) {
	var repository Repository
	err := row.Scan(&repository.ID, &repository.DeploymentID, &repository.Deployment,
		&repository.Forge, &repository.ProjectPath, &repository.ProjectID,
		&repository.DefaultBranch, &repository.TokenID, &repository.TokenVerifier,
		&repository.TokenAuthority, &repository.TokenIssuedAt, &repository.UnbindingAt)
	if errors.Is(err, sql.ErrNoRows) {
		return Repository{}, ErrNotFound
	}
	return repository, err
}

// BindRepository persists a bound repository, with no deployment attached. It
// fails if that forge project, its path or its token is already bound.
func (s *Store) BindRepository(binding Binding) (Repository, error) {
	guard, err := s.LockRepositoryBinding(binding.Forge, binding.ProjectPath, binding.ProjectID)
	if err != nil {
		return Repository{}, err
	}
	defer guard.Close()
	result, err := s.db.Exec(`INSERT INTO repositories
        (forge, project_path, project_id, default_branch,
         token_id, token_verifier, token_authority, token_issued_at, created_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		binding.Forge, binding.ProjectPath, binding.ProjectID, binding.DefaultBranch,
		binding.TokenID, binding.TokenVerifier, binding.TokenAuthority, now(), now())
	if err != nil {
		return Repository{}, err
	}
	id, err := result.LastInsertId()
	if err != nil {
		return Repository{}, err
	}
	return scanRepository(s.db.QueryRow(repositorySelect+` WHERE r.id = ?`, id))
}

// AttachDeployment attaches the deployment identity to an already bound
// repository. A new name creates the durable deployment row; a later attach
// of the same name reuses that row so detach never changes identity.
func (s *Store) AttachDeployment(repositoryID int64, deployment string) (Repository, error) {
	guard, err := s.LockRepositoryUse(repositoryID)
	if err != nil {
		return Repository{}, err
	}
	defer guard.Close()
	tx, err := s.db.Begin()
	if err != nil {
		return Repository{}, err
	}
	defer tx.Rollback()

	var attached sql.NullInt64
	switch err := tx.QueryRow(`SELECT deployment_id FROM repositories WHERE id = ?`,
		repositoryID).Scan(&attached); {
	case errors.Is(err, sql.ErrNoRows):
		return Repository{}, ErrNotFound
	case err != nil:
		return Repository{}, err
	case attached.Valid:
		return Repository{}, ErrDeploymentAttached
	}
	var deploymentID int64
	switch err := tx.QueryRow(`SELECT id FROM deployments WHERE name = ?`, deployment).Scan(&deploymentID); {
	case errors.Is(err, sql.ErrNoRows):
		result, err := tx.Exec(`INSERT INTO deployments (name, created_at) VALUES (?, ?)`,
			deployment, now())
		if err != nil {
			return Repository{}, err
		}
		deploymentID, err = result.LastInsertId()
		if err != nil {
			return Repository{}, err
		}
	case err != nil:
		return Repository{}, err
	default:
		var holder sql.NullInt64
		if err := tx.QueryRow(`SELECT id FROM repositories WHERE deployment_id = ?`,
			deploymentID).Scan(&holder); err != nil && !errors.Is(err, sql.ErrNoRows) {
			return Repository{}, err
		} else if err == nil {
			return Repository{}, ErrDeploymentAttached
		}
	}
	if _, err := tx.Exec(`UPDATE repositories SET deployment_id = ? WHERE id = ?`,
		deploymentID, repositoryID); err != nil {
		return Repository{}, err
	}
	repository, err := scanRepository(tx.QueryRow(repositorySelect+` WHERE r.id = ?`, repositoryID))
	if err != nil {
		return Repository{}, err
	}
	return repository, tx.Commit()
}

// RepositoryByTokenID resolves the repository a presented token claims to be.
func (s *Store) RepositoryByTokenID(tokenID string) (Repository, error) {
	tx, err := s.beginRead()
	if err != nil {
		return Repository{}, err
	}
	defer tx.Rollback()
	finish := func(repository Repository, err error) (Repository, error) {
		if err != nil {
			return Repository{}, err
		}
		if repository.UnbindingAt != "" {
			return Repository{}, ErrNotFound
		}
		return repository, tx.Commit()
	}

	// Repository and rotation are read in one SQLite snapshot so revocation
	// cannot make a stale current verifier valid. The deadline itself is parsed
	// as time rather than compared as variable-width RFC3339Nano text.
	repository, err := scanRepository(tx.QueryRow(repositorySelect+` WHERE r.token_id = ?`, tokenID))
	if err == nil {
		rotation, rotationErr := scanRepositoryTokenRotation(tx.QueryRow(
			repositoryTokenRotationSelect+` WHERE repository_id = ? AND completed_at IS NULL`,
			repository.ID))
		switch {
		case errors.Is(rotationErr, ErrNotFound):
			return finish(repository, nil)
		case rotationErr != nil:
			return Repository{}, rotationErr
		case rotation.OverlapUntil == "", rotation.RevokedAt != "":
			return finish(repository, nil)
		}
		deadline, parseErr := time.Parse(time.RFC3339Nano, rotation.OverlapUntil)
		if parseErr != nil {
			return Repository{}, fmt.Errorf("repository token overlap deadline: %w", parseErr)
		}
		if time.Now().UTC().Before(deadline) {
			return finish(repository, nil)
		}
		err = ErrNotFound
	}
	if !errors.Is(err, ErrNotFound) {
		return Repository{}, err
	}
	repository, err = scanRepository(tx.QueryRow(`SELECT r.id, COALESCE(r.deployment_id, 0),
		COALESCE(d.name, ''), r.forge, r.project_path, r.project_id, r.default_branch,
		t.token_id, t.token_verifier, r.token_authority, r.token_issued_at, r.unbinding_at
		FROM repository_token_rotations t JOIN repositories r ON r.id = t.repository_id
		LEFT JOIN deployments d ON d.id = r.deployment_id
		WHERE t.token_id = ? AND t.overlap_started_at IS NOT NULL AND t.revoked_at IS NULL
		LIMIT 1`, tokenID))
	return finish(repository, err)
}

// RepositoryByID resolves one bound repository by its SQLite identity.
func (s *Store) RepositoryByID(id int64) (Repository, error) {
	return scanRepository(s.db.QueryRow(repositorySelect+` WHERE r.id = ?`, id))
}

// RepositoryByDeployment resolves the repository a deployment is attached to.
func (s *Store) RepositoryByDeployment(deployment string) (Repository, error) {
	return scanRepository(s.db.QueryRow(repositorySelect+` WHERE d.name = ?`, deployment))
}

// RepositoryByProject resolves a bound repository by its stable forge identity.
func (s *Store) RepositoryByProject(forge string, projectID int64) (Repository, error) {
	return scanRepository(s.db.QueryRow(repositorySelect+
		` WHERE r.forge = ? AND r.project_id = ?`, forge, projectID))
}

// RepositoryByPath resolves a bound repository by its current forge path, which
// is refreshed metadata rather than identity.
func (s *Store) RepositoryByPath(forge, projectPath string) (Repository, error) {
	return repositoryByPath(s.db, forge, projectPath)
}

func repositoryByPath(q querier, forge, projectPath string) (Repository, error) {
	return scanRepository(q.QueryRow(repositorySelect+
		` WHERE r.forge = ? AND r.project_path = ?`, forge, projectPath))
}

// RefreshRepository updates forge-owned metadata without replacing the stable
// repository identity, token or optional deployment attachment.
func (s *Store) RefreshRepository(id int64, projectPath, defaultBranch string) (Repository, error) {
	guard, err := s.LockRepositoryUse(id)
	if err != nil {
		return Repository{}, err
	}
	defer guard.Close()
	repository, err := s.RepositoryByID(id)
	if err != nil {
		return Repository{}, err
	}
	if err := checkRepositoryBinding(s.db, repository.Forge, projectPath, repository.ProjectID); err != nil {
		return Repository{}, err
	}
	result, err := s.db.Exec(`UPDATE repositories SET project_path = ?, default_branch = ? WHERE id = ?`,
		projectPath, defaultBranch, id)
	if err != nil {
		return Repository{}, err
	}
	updated, err := result.RowsAffected()
	if err != nil {
		return Repository{}, err
	}
	if updated == 0 {
		return Repository{}, ErrNotFound
	}
	return scanRepository(s.db.QueryRow(repositorySelect+` WHERE r.id = ?`, id))
}

// DetachDeployment removes the repository's deployment attachment and desired
// revision pointer. History stays on the deployment row. A completed detach
// retries as success.
//
// The guard reads and the mutation share one transaction and the store's
// only connection. Another call on this handle waits until they finish; if
// another process writes meanwhile, SQLite refuses to upgrade the stale
// snapshot to a write transaction rather than detach using an obsolete guard.
func (s *Store) DetachDeployment(repositoryID int64) (Repository, error) {
	tx, err := s.db.Begin()
	if err != nil {
		return Repository{}, err
	}
	defer tx.Rollback()
	repository, err := scanRepository(tx.QueryRow(repositorySelect+` WHERE r.id = ?`, repositoryID))
	if err != nil {
		return Repository{}, err
	}
	if repository.DeploymentID == 0 {
		return repository, nil
	}
	if err := refuseDetach(tx, repository.DeploymentID, repository.Deployment); err != nil {
		return Repository{}, err
	}
	if _, err := tx.Exec(`UPDATE repositories SET deployment_id = NULL WHERE id = ?`, repositoryID); err != nil {
		return Repository{}, err
	}
	if _, err := tx.Exec(`UPDATE deployments SET desired_revision_id = NULL WHERE id = ?`,
		repository.DeploymentID); err != nil {
		return Repository{}, err
	}
	detached, err := scanRepository(tx.QueryRow(repositorySelect+` WHERE r.id = ?`, repositoryID))
	if err != nil {
		return Repository{}, err
	}
	return detached, tx.Commit()
}

func refuseDetach(q querier, deploymentID int64, deployment string) error {
	busy, err := hasInFlightDeploymentOperations(q, deployment)
	if err != nil {
		return err
	}
	if busy {
		return ErrDeploymentBusy
	}
	var remaining int
	if err := q.QueryRow(`SELECT COUNT(*) FROM units WHERE deployment_id = ? AND purged_at IS NULL`,
		deploymentID).Scan(&remaining); err != nil {
		return err
	}
	if remaining > 0 {
		return ErrUnitsNotPurgedForDetach
	}
	return nil
}

// HasInFlightDeploymentOperations reports a queued or running operation that
// names this deployment.
func (s *Store) HasInFlightDeploymentOperations(deployment string) (bool, error) {
	return hasInFlightDeploymentOperations(s.db, deployment)
}

func hasInFlightDeploymentOperations(q querier, deployment string) (bool, error) {
	if deployment == "" {
		return false, nil
	}
	rows, err := q.Query(`SELECT s.payload FROM operations o JOIN steps s ON s.operation_id = o.id
		WHERE o.status IN (?, ?)`, StatusQueued, StatusRunning)
	if err != nil {
		return false, err
	}
	defer rows.Close()
	for rows.Next() {
		var payload string
		if err := rows.Scan(&payload); err != nil {
			return false, err
		}
		var ref struct {
			Deployment string `json:"deployment"`
		}
		if json.Unmarshal([]byte(payload), &ref) == nil && ref.Deployment == deployment {
			return true, nil
		}
	}
	return false, rows.Err()
}

// CheckUnbind reports whether the active binding may be removed.
func (s *Store) CheckUnbind(id int64) error { return checkUnbind(s.db, id) }

func checkUnbind(q querier, id int64) error {
	repository, err := scanRepository(q.QueryRow(repositorySelect+` WHERE r.id = ?`, id))
	if errors.Is(err, ErrNotFound) {
		return nil
	} else if err != nil {
		return err
	}
	if _, err := activeRepositoryTokenRotation(q, id); err == nil {
		return ErrRepositoryTokenRotationInProgress
	} else if !errors.Is(err, ErrNotFound) {
		return err
	}
	return refuseUnbind(q, repository)
}

// UnbindRepository removes the active binding and the publisher record it
// owns. Deployment and operation rows stay. A missing row is success.
//
// The guard runs inside the deleting transaction for the same reason detach
// does: with the check outside it, an attach queued for the store's only
// connection commits between them and the binding is deleted while it owns a
// deployment.
func (s *Store) UnbindRepository(id int64) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err := checkUnbind(tx, id); err != nil {
		return err
	}
	if _, err := tx.Exec(`DELETE FROM product_artifacts WHERE repository_id = ?`, id); err != nil {
		return err
	}
	// The guard left only the product's own reports pointing here. They stay as
	// its history, without a deployment to be current in.
	if _, err := tx.Exec(`UPDATE product_artifacts
		SET deployment_repository_id = NULL, promotion_state = ?, updated_at = ?
		WHERE deployment_repository_id = ?`, PromotionSuperseded, now(), id); err != nil {
		return err
	}
	if _, err := tx.Exec(`DELETE FROM publisher_replacements WHERE repository_id = ?`, id); err != nil {
		return err
	}
	if _, err := tx.Exec(`DELETE FROM publisher_rotations WHERE repository_id = ?`, id); err != nil {
		return err
	}
	if _, err := tx.Exec(`DELETE FROM repository_publishers WHERE repository_id = ?`, id); err != nil {
		return err
	}
	if _, err := tx.Exec(`DELETE FROM repositories WHERE id = ?`, id); err != nil {
		return err
	}
	return tx.Commit()
}

func refuseUnbind(q querier, repository Repository) error {
	var platformReferences int
	if err := q.QueryRow(`SELECT (SELECT COUNT(*) FROM platform_instance WHERE repository_id = ?) +
		(SELECT COUNT(*) FROM platform_revisions WHERE repository_id = ?)`, repository.ID, repository.ID).Scan(&platformReferences); err != nil {
		return err
	}
	if platformReferences != 0 {
		return ErrBindingHasDependents
	}
	if repository.DeploymentID != 0 {
		return ErrRepositoryAttached
	}
	foreign, err := hasForeignArtifactReference(q, repository)
	if err != nil {
		return err
	}
	if foreign {
		return ErrBindingHasDependents
	}
	if identity.IsDeploymentChild(repository.ProjectPath) {
		return refuseUnbindInFlight(q, repository.Deployment, repository.ProjectPath)
	}
	repos, err := listRepositories(q)
	if err != nil {
		return err
	}
	for _, repo := range repos {
		if !deploymentChildOf(q, repository, repo) {
			continue
		}
		return ErrBindingHasDependents
	}
	return refuseUnbindInFlight(q, "", identity.DeploymentPath(repository.ProjectPath))
}

// hasForeignArtifactReference reports a promotion into repository from anyone
// but its own product. The product cannot go before its deployment child, so
// its reports must not hold a detached child back.
func hasForeignArtifactReference(q querier, repository Repository) (bool, error) {
	repos, err := listRepositories(q)
	if err != nil {
		return false, err
	}
	for _, repo := range repos {
		if repo.ID == repository.ID || deploymentChildOf(q, repo, repository) {
			continue
		}
		var n int
		if err := q.QueryRow(`SELECT COUNT(*) FROM product_artifacts
			WHERE deployment_repository_id = ? AND repository_id = ?`,
			repository.ID, repo.ID).Scan(&n); err != nil {
			return false, err
		}
		if n > 0 {
			return true, nil
		}
	}
	return false, nil
}

// deploymentChildOf reports that child is the deployment child of product even
// when one side's recorded path was refreshed after a rename.
func deploymentChildOf(q querier, product, child Repository) bool {
	if product.ID == child.ID || product.Forge != child.Forge {
		return false
	}
	productPath, _, err := identity.DeploymentFor(child.ProjectPath)
	if err != nil {
		return false
	}
	if productPath == product.ProjectPath {
		return true
	}
	owner, err := repositoryByPath(q, product.Forge, productPath)
	if err == nil {
		return owner.ID == product.ID
	}
	if !errors.Is(err, ErrNotFound) || identity.IsDeploymentChild(product.ProjectPath) {
		return false
	}
	productWS, _, _ := strings.Cut(product.ProjectPath, "/")
	childWS, _, _ := strings.Cut(child.ProjectPath, "/")
	return productWS != "" && productWS == childWS
}

func refuseUnbindInFlight(q querier, attached, path string) error {
	if attached != "" {
		busy, err := hasInFlightDeploymentOperations(q, attached)
		if err != nil {
			return err
		}
		if busy {
			return ErrDeploymentBusy
		}
	}
	if _, name, err := identity.DeploymentFor(path); err == nil {
		// A fleet run queues participants one at a time. Its pending consumer
		// already owns work even while only a different provider is queued.
		var planned int
		if err := q.QueryRow(`SELECT COUNT(*) FROM service_grant_run_participants p
			JOIN service_grant_runs r ON r.id = p.run_id
			WHERE p.deployment = ? AND r.status = ? AND p.status = ?`,
			name, FleetRunActivating, ParticipantPending).Scan(&planned); err != nil {
			return err
		}
		if planned != 0 {
			return ErrDeploymentBusy
		}
		busy, err := hasInFlightDeploymentOperations(q, name)
		if err != nil {
			return err
		}
		if busy {
			return ErrDeploymentBusy
		}
	}
	return nil
}

// ListRepositories lists every bound repository, attached or not.
func (s *Store) ListRepositories() ([]Repository, error) { return listRepositories(s.db) }

func listRepositories(q querier) ([]Repository, error) {
	rows, err := q.Query(repositorySelect + ` ORDER BY r.forge, r.project_path`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Repository
	for rows.Next() {
		repository, err := scanRepository(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, repository)
	}
	return out, rows.Err()
}

// DesiredRevision returns the currently accepted revision of a deployment.
func (s *Store) DesiredRevision(deploymentID int64) (Revision, error) {
	var revision Revision
	err := s.db.QueryRow(`SELECT v.id, v.commit_sha, v.document_sha256, v.validation_status,
        v.validation_detail, v.submitted_at
        FROM deployments d JOIN deployment_revisions v ON v.id = d.desired_revision_id
        WHERE d.id = ?`, deploymentID).Scan(&revision.ID, &revision.CommitSHA,
		&revision.DocumentSHA, &revision.Status, &revision.Detail, &revision.SubmittedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return Revision{}, ErrNotFound
	}
	return revision, err
}

// DestroyAuthority permanently deletes the material of the concrete authority
// instances an accepted revision removes. It receives only value-free
// identities, and must be idempotent: an acceptance that does not commit is
// retried by resubmitting the same revision.
type DestroyAuthority func(removals []SecretAuthority) error

// ErrDestructionUnhandled reports a revision that would destroy owned secret
// material submitted through a caller that cannot destroy it.
var ErrDestructionUnhandled = errors.New("this revision removes owned secret material and needs a destroyer")

// ErrRemovalPlanChanged reports a catalog that moved under a removal between
// destroying its material and committing the revision. Nothing is committed;
// resubmitting the revision plans and destroys against the current catalog.
var ErrRemovalPlanChanged = errors.New("the authority instances this revision removes changed while they were destroyed")

// RevisionInput is one submitted revision: the deployment it belongs to, the
// commit and document that produced it, and the typed declarations validation
// derived from that document. Every declaration kind is optional, and an
// omitted one declares nothing — which is a removal, not a no-op, so a caller
// must pass the whole revision rather than the part it happens to care about.
type RevisionInput struct {
	DeploymentID  int64
	CommitSHA     string
	DocumentSHA   string
	Detail        string
	Units         []Unit
	Secrets       []SecretDeclaration
	Bindings      []ServiceBinding
	Backups       []BackupDeclaration
	Artifacts     []ArtifactPin
	Installations []Installation
	Credentials   []CredentialBinding
	Analytics     []AnalyticsDeclaration
}

// AcceptRevision records a validated revision as the deployment's desired
// state and reconciles its typed declarations, artifact pins, service
// bindings, installations and retained route analytics identities in one
// serialized boundary, before any provider can observe the accepted desired
// state. Re-submitting the current desired revision refreshes route metadata
// and reports idempotent without repeating declaration transitions. A revision that moves an existing unit to another target
// fails with ErrUnitMovement, and one that drops an owned secret before
// retirement has taken effect fails with ErrActiveSecretRemoval or
// ErrSecretNotRetired.
//
// destroy permanently deletes the material of the authority instances the
// revision removes. A nil destroyer cannot delete material, so a planned
// removal is refused with ErrDestructionUnhandled before anything is reserved,
// destroyed or committed and material can never be abandoned.
//
// Acceptance runs the whole ruleset twice so no transaction is open while the
// authority answers. The first run plans and reserves in one transaction: it
// applies the transition speculatively — so a revision rejected by any unit or
// secret rule never reaches destroy — takes that speculative work back through
// a savepoint without ending the transaction, and commits the reservation of
// the instances it planned to remove. Destroy then runs with the store's single
// connection free, so a slow or hung authority cannot freeze status, machine or
// target calls, and the committing run applies the same ruleset again, commits
// only when it removes exactly the instances that were destroyed, and releases
// the reservations with it.
//
// Planning and reserving share that one transaction because there must be no
// instant between deciding these instances may be destroyed and making them
// undeclarable: an acceptance already queued for the store's only connection
// would take exactly that instant. The reservation then makes the destroying
// window itself safe: while it stands, no revision may declare those secrets
// and no activation may catalogue a generation for them, so a concurrent
// reactivation cannot commit a declaration whose material is disappearing. A
// failed destruction keeps the reservation, because the material may already be
// gone; resubmitting the same revision destroys idempotently, commits and
// clears it.
func (s *Store) AcceptRevision(revision RevisionInput,
	destroy DestroyAuthority) (revisionID int64, idempotent bool, err error) {
	planned, err := s.planRevision(revision, destroy != nil)
	if err != nil {
		return 0, false, err
	}
	if len(planned) > 0 {
		if destroy == nil {
			return 0, false, fmt.Errorf("%d authority instance(s): %w", len(planned), ErrDestructionUnhandled)
		}
		if err := destroy(planned); err != nil {
			// The reservation stands: a destroyer that reached the authority
			// cannot prove it deleted nothing, so the secrets stay undeclarable
			// until the removal is retried and commits.
			return 0, false, err
		}
	}

	tx, err := s.db.Begin()
	if err != nil {
		return 0, false, err
	}
	defer tx.Rollback()

	revisionID, idempotent, removals, err := applyRevision(tx, revision)
	if err != nil {
		return 0, false, err
	}
	if !slices.Equal(removals, planned) {
		return 0, false, fmt.Errorf("%w: %d instance(s) were destroyed, this transition removes %d",
			ErrRemovalPlanChanged, len(planned), len(removals))
	}
	if err := releaseDestruction(tx, revision.DeploymentID, planned); err != nil {
		return 0, false, err
	}
	return revisionID, idempotent, tx.Commit()
}

// PreflightRevision applies the authoritative revision rules in a transaction
// that is always rolled back. It performs no authority work and leaves no
// revision, desired-state or declaration changes behind.
func (s *Store) PreflightRevision(revision RevisionInput) error {
	_, err := s.planRevision(revision, false)
	return err
}

// planRevision applies the authoritative revision rules to a speculative copy of
// the transition and reports the authority instances the revision would remove.
// Preflight, the destruction plan and the committing run therefore share one
// ruleset.
//
// The speculative work is taken back through a savepoint rather than by ending
// the transaction, which is what lets reserve hand the plan straight to the
// reservation: rolling back to a savepoint keeps the transaction, and with it
// the store's only connection and SQLite's writer lock, so nothing can commit
// between the plan that authorizes a destruction and the reservation that
// guards it. With reserve false — preflight, and any caller that cannot destroy
// — the transaction is simply rolled back and nothing at all is left behind.
func (s *Store) planRevision(revision RevisionInput, reserve bool) ([]SecretAuthority, error) {
	tx, err := s.db.Begin()
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	if _, err := tx.Exec(`SAVEPOINT revision_plan`); err != nil {
		return nil, err
	}
	_, _, removals, err := applyRevision(tx, revision)
	if err != nil {
		return nil, err
	}
	if _, err := tx.Exec(`ROLLBACK TO revision_plan`); err != nil {
		return nil, err
	}
	if !reserve || len(removals) == 0 {
		return removals, nil
	}
	if err := reserveDestruction(tx, revision.DeploymentID, removals); err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return removals, nil
}

// applyRevision writes the revision, points desired state at it and reconciles
// units and owned secrets. The caller decides whether the transaction becomes
// durable, which is what lets preflight and acceptance share one ruleset.
func applyRevision(tx *sql.Tx, revision RevisionInput) (revisionID int64,
	idempotent bool, removals []SecretAuthority, err error) {
	deploymentID := revision.DeploymentID
	var desiredID sql.NullInt64
	if err := tx.QueryRow(`SELECT desired_revision_id FROM deployments WHERE id = ?`,
		deploymentID).Scan(&desiredID); err != nil {
		return 0, false, nil, err
	}
	var existingID int64
	var existingStatus string
	row := tx.QueryRow(`SELECT id, validation_status FROM deployment_revisions
        WHERE deployment_id = ? AND commit_sha = ?`, deploymentID, revision.CommitSHA)
	switch err := row.Scan(&existingID, &existingStatus); {
	case err == nil && existingStatus == "valid" && desiredID.Valid && desiredID.Int64 == existingID:
		// Revalidation of the same immutable SHA can fill route metadata
		// added to the accepted summary after its original acceptance.
		_, err := tx.Exec(`UPDATE deployment_revisions
            SET validation_detail = json_set(validation_detail, '$.routes', json_extract(?, '$.routes'))
            WHERE id = ? AND json_type(?, '$.routes') = 'array'`, revision.Detail, existingID, revision.Detail)
		return existingID, true, nil, err
	case err == nil:
		if _, err := tx.Exec(`UPDATE deployment_revisions
            SET document_sha256 = ?, validation_status = 'valid', validation_detail = ?, submitted_at = ?
            WHERE id = ?`, revision.DocumentSHA, revision.Detail, now(), existingID); err != nil {
			return 0, false, nil, err
		}
		revisionID = existingID
	case errors.Is(err, sql.ErrNoRows):
		result, err := tx.Exec(`INSERT INTO deployment_revisions
            (deployment_id, commit_sha, document_sha256, validation_status, validation_detail, submitted_at)
            VALUES (?, ?, ?, 'valid', ?, ?)`, deploymentID, revision.CommitSHA,
			revision.DocumentSHA, revision.Detail, now())
		if err != nil {
			return 0, false, nil, err
		}
		if revisionID, err = result.LastInsertId(); err != nil {
			return 0, false, nil, err
		}
	default:
		return 0, false, nil, err
	}

	if err := refuseUnsettledWorkloadGrantOperation(tx, deploymentID); err != nil {
		return 0, false, nil, err
	}
	if _, err := tx.Exec(`UPDATE deployments SET desired_revision_id = ? WHERE id = ?`,
		revisionID, deploymentID); err != nil {
		return 0, false, nil, err
	}
	if err := refuseSelectedProducerUnitWithdrawal(tx, deploymentID, revision.Units); err != nil {
		return 0, false, nil, err
	}
	if err := replaceUnits(tx, deploymentID, revision.Units); err != nil {
		return 0, false, nil, err
	}
	if err := validateFrozenRevision(tx, revision); err != nil {
		return 0, false, nil, err
	}
	removals, err = replaceSecrets(tx, deploymentID, revision.Secrets, revision.Bindings)
	if err != nil {
		return 0, false, nil, err
	}
	if err := reconcileWorkloadGrants(tx, deploymentID, revision.Secrets, revision.Bindings); err != nil {
		return 0, false, nil, err
	}
	// Coverage is resolved against the applied catalog in this transaction, so
	// a concurrent catalog replacement cannot admit a stale policy.
	if err := replaceBackups(tx, deploymentID, revision.Backups); err != nil {
		return 0, false, nil, err
	}
	if err := reconcileCurrentArtifacts(tx, deploymentID, revision.Artifacts); err != nil {
		return 0, false, nil, err
	}
	if err := checkInstallationSecretSources(tx, deploymentID, revision.Installations); err != nil {
		return 0, false, nil, err
	}
	if err := replaceInstallations(tx, deploymentID, revision.Installations); err != nil {
		return 0, false, nil, err
	}
	if err := replaceCredentialBindings(tx, deploymentID, revision.Credentials); err != nil {
		return 0, false, nil, err
	}
	deployment, err := deploymentName(tx, deploymentID)
	if err != nil {
		return 0, false, nil, err
	}
	if err := replaceAnalytics(tx, deployment, revision.Analytics); err != nil {
		return 0, false, nil, err
	}
	return revisionID, false, removals, nil
}

// A value-free activation bundle is a snapshot of the grant catalog. Keep that
// snapshot current by serializing a deployment's next desired revision behind
// any operation that can still apply its existing grants. This is the same
// SQLite writer boundary that advances desired state, so there is no window in
// which an older bundle can become runnable after the check.
func refuseUnsettledWorkloadGrantOperation(tx *sql.Tx, deploymentID int64) error {
	var activeGrants int
	if err := tx.QueryRow(`SELECT COUNT(*) FROM service_workload_grants
		WHERE desired_present = 1
		AND (producer_deployment_id = ? OR consumer_deployment_id = ?)`,
		deploymentID, deploymentID).Scan(&activeGrants); err != nil {
		return err
	}
	if activeGrants == 0 {
		return nil
	}
	var deployment string
	if err := tx.QueryRow(`SELECT name FROM deployments WHERE id = ?`, deploymentID).Scan(&deployment); err != nil {
		return err
	}
	var fleetParticipants int
	if err := tx.QueryRow(`SELECT COUNT(*) FROM service_grant_run_participants p
		JOIN service_grant_runs r ON r.id = p.run_id
		WHERE p.deployment = ? AND r.status = ? AND p.status IN (?, ?)`,
		deployment, FleetRunActivating, ParticipantPending, ParticipantQueued).
		Scan(&fleetParticipants); err != nil {
		return err
	}
	if fleetParticipants > 0 {
		return fmt.Errorf("deployment %s: %w", deployment, ErrGrantOperationPending)
	}
	rows, err := tx.Query(`SELECT s.payload FROM operations o
		JOIN steps s ON s.operation_id = o.id
		WHERE o.type = ? AND o.status IN (?, ?)`, opActivate, StatusQueued, StatusRunning)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var payload string
		if err := rows.Scan(&payload); err != nil {
			return err
		}
		var body activationPayload
		if json.Unmarshal([]byte(payload), &body) == nil && body.Deployment == deployment {
			return fmt.Errorf("deployment %s: %w", deployment, ErrGrantOperationPending)
		}
	}
	return rows.Err()
}

// RecordRejection durably records a revision that failed validation. It never
// becomes desired state.
func (s *Store) RecordRejection(deploymentID int64, commitSHA, documentSHA, detail string) error {
	_, err := s.db.Exec(`INSERT INTO deployment_revisions
        (deployment_id, commit_sha, document_sha256, validation_status, validation_detail, submitted_at)
        VALUES (?, ?, ?, 'invalid', ?, ?)
        ON CONFLICT (deployment_id, commit_sha) DO UPDATE SET
            document_sha256 = excluded.document_sha256,
            validation_status = 'invalid',
            validation_detail = excluded.validation_detail,
            submitted_at = excluded.submitted_at`,
		deploymentID, commitSHA, documentSHA, detail, now())
	return err
}

type placement struct {
	target       string
	freeze       *contract.Freeze
	liveRevision string
	executor     string
	runtime      string
	hostPort     int
	state        string
	stateless    bool
	databases    bool
	retired      bool
	purged       bool
	purgeStarted bool
}

func replaceUnits(tx *sql.Tx, deploymentID int64, units []Unit) error {
	rows, err := tx.Query(`SELECT unit.name, unit.target, unit.executor_id, unit.runtime, unit.host_port,
		unit.state, unit.stateless, unit.databases, unit.retired_at, unit.purge_started_at, unit.purged_at,
		unit.freeze_revision, unit.freeze_reason, COALESCE(live.commit_sha, '')
		FROM units unit LEFT JOIN deployment_revisions live ON live.id = unit.live_revision_id
		WHERE unit.deployment_id = ?`,
		deploymentID)
	if err != nil {
		return err
	}
	existing := make(map[string]placement)
	for rows.Next() {
		var name string
		var current placement
		var retiredAt, purgeStartedAt, purgedAt, freezeRevision, freezeReason sql.NullString
		if err := rows.Scan(&name, &current.target, &current.executor, &current.runtime, &current.hostPort, &current.state, &current.stateless, &current.databases,
			&retiredAt, &purgeStartedAt, &purgedAt, &freezeRevision, &freezeReason,
			&current.liveRevision); err != nil {
			rows.Close()
			return err
		}
		current.retired = retiredAt.Valid
		current.purgeStarted = purgeStartedAt.Valid
		current.purged = purgedAt.Valid
		if freezeRevision.Valid {
			current.freeze = &contract.Freeze{Revision: freezeRevision.String, Reason: freezeReason.String}
		}
		existing[name] = current
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}

	deploymentName, err := deploymentName(tx, deploymentID)
	if err != nil {
		return err
	}
	names := make(map[string]struct{}, len(units))
	for _, unit := range units {
		if unit.State == "" {
			unit.State = UnitActive
		}
		if unit.Runtime == "" {
			unit.Runtime = "compose"
		}
		if unit.Freeze != nil {
			pinned, err := revisionResultTx(tx, deploymentID, unit.Freeze.Revision)
			if err != nil {
				return err
			}
			placement, ok := resultPlacement(pinned, unit.Name)
			if !ok {
				return fmt.Errorf("unit %q does not exist in frozen revision %s: %w",
					unit.Name, unit.Freeze.Revision, ErrUnitFrozen)
			}
			applyFrozenPlacement(&unit, placement)
		}
		if err := identity.RequireTargetID(unit.Target); err != nil {
			return fmt.Errorf("unit %q target: %w", unit.Name, err)
		}
		// An existing unit keeps the target it was placed on: moving it is a
		// managed move of the same identity, and until that exists the whole
		// revision is rejected instead of relabelling where the unit lives.
		if current, placed := existing[unit.Name]; placed && current.target != unit.Target {
			return fmt.Errorf("unit %q is placed on target %q and this revision declares %q: %w",
				unit.Name, current.target, unit.Target, ErrUnitMovement)
		}
		if current, placed := existing[unit.Name]; placed &&
			(current.executor != unit.Executor || current.runtime != unit.Runtime) {
			return fmt.Errorf("unit %q cannot change its runtime or executor in place: %w", unit.Name, ErrUnitMovement)
		}
		if current, placed := existing[unit.Name]; placed && unit.Runtime == "host-application" &&
			current.hostPort != unit.HostPort {
			return fmt.Errorf("unit %q cannot change its stable host loopback port from %d to %d: %w",
				unit.Name, current.hostPort, unit.HostPort, ErrUnitMovement)
		}
		var targetExists int
		if err := tx.QueryRow(`SELECT EXISTS(SELECT 1 FROM targets WHERE id = ?)`, unit.Target).
			Scan(&targetExists); err != nil {
			return err
		}
		if targetExists == 0 {
			return fmt.Errorf("unit %q target %q does not exist: %w", unit.Name, unit.Target, ErrUnitTargetNotFound)
		}
		if unit.Runtime == "host-application" {
			var kind, capabilities string
			err := tx.QueryRow(`SELECT kind, capabilities FROM executors WHERE target_id = ? AND id = ?`,
				unit.Target, unit.Executor).Scan(&kind, &capabilities)
			if errors.Is(err, sql.ErrNoRows) {
				return fmt.Errorf("unit %q executor %s/%s does not exist: %w", unit.Name, unit.Target, unit.Executor, ErrUnitTargetNotFound)
			}
			if err != nil {
				return err
			}
			if kind != KindUserLinux || !strings.Contains(capabilities, `"`+CapabilityHostApplication+`"`) {
				return fmt.Errorf("unit %q executor must be user/linux and approved for host-application: %w",
					unit.Name, ErrHostApplicationPlacement)
			}
			var digest string
			err = tx.QueryRow(`SELECT digest FROM generic_artifacts WHERE family = ? AND version = ? AND variant = ?`,
				unit.HostFamily, unit.HostVersion, unit.HostVariant).Scan(&digest)
			if errors.Is(err, sql.ErrNoRows) || err == nil && digest != unit.HostDigest {
				return fmt.Errorf("unit %q host artifact %s/%s/%s at %s does not exist: %w", unit.Name,
					unit.HostFamily, unit.HostVersion, unit.HostVariant, unit.HostDigest,
					ErrHostApplicationPlacement)
			}
			if err != nil {
				return err
			}
			var listenerOwner string
			err = tx.QueryRow(`SELECT u.name FROM units u
				WHERE u.target = ? AND u.runtime = 'host-application' AND u.host_port = ?
				AND NOT (u.deployment_id = ? AND u.name = ?) LIMIT 1`,
				unit.Target, unit.HostPort, deploymentID, unit.Name).Scan(&listenerOwner)
			if err == nil {
				return fmt.Errorf("unit %q loopback port %d is already reserved by unit %q: %w",
					unit.Name, unit.HostPort, listenerOwner, ErrHostApplicationPlacement)
			}
			if !errors.Is(err, sql.ErrNoRows) {
				return err
			}
		}
		if current, placed := existing[unit.Name]; placed && current.purged && unit.State == UnitActive {
			return fmt.Errorf("unit %q: %w", unit.Name, ErrPurgedUnitActivation)
		}
		if current, placed := existing[unit.Name]; placed && current.purgeStarted && !current.purged {
			return fmt.Errorf("unit %q: %w", unit.Name, ErrUnitPurgeStarted)
		}
		if current, placed := existing[unit.Name]; placed {
			if err := checkFreezeTransition(tx, deploymentID, unit.Name, current.freeze,
				current.liveRevision, unit.Freeze, unit.State); err != nil {
				return err
			}
		} else if unit.Freeze != nil {
			return fmt.Errorf("unit %q cannot be introduced frozen without a current live placement: %w",
				unit.Name, ErrUnitFrozen)
		}
		names[unit.Name] = struct{}{}
		var freezeRevision, freezeReason any
		if unit.Freeze != nil {
			freezeRevision, freezeReason = unit.Freeze.Revision, unit.Freeze.Reason
		}
		if _, err := tx.Exec(`INSERT INTO units (deployment_id, name, target, executor_id, runtime,
			host_application, host_family, host_version, host_variant, host_digest, host_port,
			state, stateless, databases, freeze_revision, freeze_reason)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
			ON CONFLICT (deployment_id, name) DO UPDATE SET
				state = excluded.state,
				freeze_revision = excluded.freeze_revision, freeze_reason = excluded.freeze_reason,
				host_application = excluded.host_application,
				host_family = excluded.host_family, host_version = excluded.host_version,
				host_variant = excluded.host_variant, host_digest = excluded.host_digest,
				host_port = excluded.host_port,
				stateless = units.stateless AND excluded.stateless,
				databases = units.databases OR excluded.databases`,
			deploymentID, unit.Name, unit.Target, unit.Executor, unit.Runtime,
			unit.HostApplication, unit.HostFamily, unit.HostVersion, unit.HostVariant,
			unit.HostDigest, unit.HostPort, unit.State, unit.Stateless, unit.Databases,
			freezeRevision, freezeReason); err != nil {
			return err
		}
		if unit.State == UnitActive {
			if err := claimUnitListeners(tx, deploymentName, unit.Name, unit.Target, unit.Listeners); err != nil {
				return err
			}
		}
	}
	for name, current := range existing {
		if _, declared := names[name]; declared {
			continue
		}
		if current.freeze != nil {
			return fmt.Errorf("unit %q must be thawed before removal: %w", name, ErrUnitFrozen)
		}
		if current.state == UnitActive {
			return fmt.Errorf("unit %q: %w", name, ErrActiveUnitRemoval)
		}
		if !current.purged {
			return fmt.Errorf("unit %q: %w", name, ErrUnitNotPurged)
		}
		if _, err := tx.Exec(`DELETE FROM units WHERE deployment_id = ? AND name = ?`,
			deploymentID, name); err != nil {
			return err
		}
	}
	return nil
}

// Status returns the desired and live state of every registered deployment, or
// of one deployment when name is not empty.
func (s *Store) Status(name string) ([]Status, error) {
	query := `SELECT d.id, d.name, COALESCE(r.project_path, ''), v.commit_sha, v.submitted_at
        FROM deployments d
        LEFT JOIN repositories r ON r.deployment_id = d.id
        LEFT JOIN deployment_revisions v ON v.id = d.desired_revision_id`
	args := []any{}
	if name != "" {
		query += ` WHERE d.name = ?`
		args = append(args, name)
	}
	query += ` ORDER BY d.name`

	rows, err := s.db.Query(query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []Status
	var ids []int64
	for rows.Next() {
		var id int64
		var status Status
		if err := rows.Scan(&id, &status.Deployment, &status.ProjectPath,
			&status.DesiredSHA, &status.DesiredAt); err != nil {
			return nil, err
		}
		ids = append(ids, id)
		out = append(out, status)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	for index, id := range ids {
		units, err := s.units(id)
		if err != nil {
			return nil, err
		}
		out[index].Units = units
		for i, unit := range out[index].Units {
			pubs, err := unitPublications(s.db, out[index].Deployment, unit.Name)
			if err != nil {
				return nil, err
			}
			out[index].Units[i].Publications = pubs
		}
		declarations, err := secretDeclarations(s.db, id)
		if err != nil {
			return nil, err
		}
		out[index].Secrets = declarations
		coverage, err := backupDeclarations(s.db, id)
		if err != nil {
			return nil, err
		}
		out[index].Backups = coverage
		grants, err := s.Grants(out[index].Deployment)
		if err != nil {
			return nil, err
		}
		out[index].Grants = grants
		declaredInstallations, err := s.InstallationsOf(out[index].Deployment)
		if err != nil {
			return nil, err
		}
		out[index].Installations = declaredInstallations
		credentials, err := s.CredentialBindingsOf(out[index].Deployment)
		if err != nil {
			return nil, err
		}
		out[index].Credentials = credentials
	}
	return out, nil
}

func (s *Store) units(deploymentID int64) ([]Unit, error) {
	rows, err := s.db.Query(`SELECT u.name, u.target, u.executor_id, u.runtime,
		u.host_application, u.host_family, u.host_version, u.host_variant, u.host_digest, u.host_port,
		u.live_host_version, u.live_host_digest,
		u.host_selected_version, u.host_running_versions, u.host_running_observed, u.host_observed_at,
		u.state, u.stateless, u.databases, v.commit_sha,
		retired.commit_sha, u.retired_at, u.purge_started_at, u.purged_at,
		u.current_health_status, u.current_health_at, u.current_health_services,
		u.freeze_revision, u.freeze_reason,
		CASE WHEN u.runtime = 'host-application' THEN e.last_seen_at ELSE t.last_seen_at END
		FROM units u LEFT JOIN deployment_revisions v ON v.id = u.live_revision_id
		LEFT JOIN deployment_revisions retired ON retired.id = u.retired_revision_id
		LEFT JOIN targets t ON t.id = u.target
		LEFT JOIN executors e ON e.target_id = u.target AND e.id = u.executor_id
        WHERE u.deployment_id = ? ORDER BY u.name`, deploymentID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var units []Unit
	for rows.Next() {
		var unit Unit
		var healthStatus, healthAt, targetSeen, freezeRevision, freezeReason sql.NullString
		var healthServices, hostRunning string
		if err := rows.Scan(&unit.Name, &unit.Target, &unit.Executor, &unit.Runtime,
			&unit.HostApplication, &unit.HostFamily, &unit.HostVersion, &unit.HostVariant,
			&unit.HostDigest, &unit.HostPort, &unit.LiveHostVersion, &unit.LiveHostDigest,
			&unit.HostSelectedVersion, &hostRunning, &unit.HostRunningObserved, &unit.HostObservedAt,
			&unit.State, &unit.Stateless, &unit.Databases,
			&unit.LiveSHA, &unit.RetiredSHA, &unit.RetiredAt,
			&unit.PurgeStartedAt, &unit.PurgedAt, &healthStatus, &healthAt,
			&healthServices, &freezeRevision, &freezeReason, &targetSeen); err != nil {
			return nil, err
		}
		if freezeRevision.Valid {
			unit.Freeze = &contract.Freeze{Revision: freezeRevision.String, Reason: freezeReason.String}
		}
		unit.HostRunningVersions = splitVersions(hostRunning)
		if unit.LiveSHA.Valid {
			health, err := effectiveCurrentHealth(healthStatus.String, healthAt, targetSeen,
				healthServices, time.Now().UTC())
			if err != nil {
				return nil, err
			}
			unit.CurrentHealth = health
		}
		units = append(units, unit)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	for index, unit := range units {
		secrets, err := s.SecretInstances(deploymentID, unit.Name)
		if err != nil {
			return nil, err
		}
		units[index].Secrets = secrets
	}
	return units, nil
}

// UnitPlacement is the persisted lifecycle and current desired SHA for one declared unit.
func (s *Store) UnitPlacement(deployment, unit string) (placed Unit, desiredSHA string, err error) {
	var freezeRevision, freezeReason sql.NullString
	err = s.db.QueryRow(`SELECT u.name, u.target, u.executor_id, u.runtime,
		u.host_application, u.host_family, u.host_version, u.host_variant, u.host_digest, u.host_port,
		u.live_host_version, u.live_host_digest,
		u.state, u.stateless, u.databases, live.commit_sha,
		retired.commit_sha, u.retired_at, u.purge_started_at, u.purged_at,
		u.freeze_revision, u.freeze_reason, v.commit_sha
		FROM units u
		JOIN deployments d ON d.id = u.deployment_id
		JOIN deployment_revisions v ON v.id = d.desired_revision_id
		LEFT JOIN deployment_revisions live ON live.id = u.live_revision_id
		LEFT JOIN deployment_revisions retired ON retired.id = u.retired_revision_id
		WHERE d.name = ? AND u.name = ?`, deployment, unit).Scan(
		&placed.Name, &placed.Target, &placed.Executor, &placed.Runtime,
		&placed.HostApplication, &placed.HostFamily, &placed.HostVersion, &placed.HostVariant,
		&placed.HostDigest, &placed.HostPort, &placed.LiveHostVersion, &placed.LiveHostDigest,
		&placed.State, &placed.Stateless, &placed.Databases, &placed.LiveSHA,
		&placed.RetiredSHA, &placed.RetiredAt, &placed.PurgeStartedAt, &placed.PurgedAt,
		&freezeRevision, &freezeReason, &desiredSHA)
	if errors.Is(err, sql.ErrNoRows) {
		return Unit{}, "", ErrNotFound
	}
	if err == nil && freezeRevision.Valid {
		placed.Freeze = &contract.Freeze{Revision: freezeRevision.String, Reason: freezeReason.String}
	}
	return placed, desiredSHA, err
}

type activationPayload struct {
	Deployment string `json:"deployment"`
	Unit       string `json:"unit"`
	DesiredSHA string `json:"desired_sha"`
	Secrets    []struct {
		Secret       string `json:"secret"`
		Service      string `json:"service"`
		Type         string `json:"type"`
		Version      int    `json:"version"`
		DatabaseMode string `json:"database_mode"`
		GlobalSecret string `json:"global_secret"`
	} `json:"secrets"`
	RegistryAuth *struct {
		Secret  string `json:"secret"`
		Version int    `json:"version"`
	} `json:"registry_auth"`
}

// databaseModeIssued mirrors the target's issued database export mode. The
// store cannot import the target package, so the one value it needs is named
// here and covered by the activation round-trip.
const databaseModeIssued = "issued"

type lifecyclePayload struct {
	Deployment    string `json:"deployment"`
	Unit          string `json:"unit"`
	Abandon       bool   `json:"abandon,omitempty"`
	RetainVolumes bool   `json:"retain_volumes,omitempty"`
}

func promoteActivation(tx *sql.Tx, operationID string) error {
	var typ, payload, targetID string
	err := tx.QueryRow(`SELECT o.type, COALESCE(s.payload, ''), o.target_id
        FROM operations o JOIN steps s ON s.operation_id = o.id
        WHERE o.id = ?`, operationID).Scan(&typ, &payload, &targetID)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrNotFound
	}
	if err != nil {
		return err
	}
	if typ == opRetire || typ == opHostRouteRetire {
		return promoteRetirement(tx, payload)
	}
	if typ == opPurge || typ == opHostApplicationPurge {
		return promotePurge(tx, payload)
	}
	if typ == opRegistryAuth || typ == "onedev-worker.reconcile" {
		return promoteRegistryAuth(tx, targetID, payload)
	}
	if typ == opRestart {
		return completeRestart(tx, payload)
	}
	if typ != opActivate && typ != opHostRouteActivate {
		return nil
	}
	var body activationPayload
	if err := json.Unmarshal([]byte(payload), &body); err != nil {
		return fmt.Errorf("activation payload: %w", err)
	}
	if body.Deployment == "" || body.Unit == "" || body.DesiredSHA == "" {
		return errors.New("activation payload is missing deployment, unit or desired_sha")
	}
	var deploymentID, revisionID int64
	err = tx.QueryRow(`SELECT d.id, v.id FROM deployments d
        JOIN deployment_revisions v ON v.deployment_id = d.id
        WHERE d.name = ? AND v.commit_sha = ? AND v.validation_status = 'valid'`,
		body.Deployment, body.DesiredSHA).Scan(&deploymentID, &revisionID)
	if errors.Is(err, sql.ErrNoRows) {
		return fmt.Errorf("cannot advance live SHA: %s is not a valid accepted revision", body.DesiredSHA)
	}
	if err != nil {
		return err
	}
	updated, err := tx.Exec(`UPDATE units SET live_revision_id = ?, retired_at = NULL,
		retired_revision_id = NULL, current_health_status = NULL,
		current_health_at = NULL, current_health_services = '[]',
		live_host_version = CASE WHEN runtime = 'host-application' THEN host_version ELSE live_host_version END,
		live_host_digest = CASE WHEN runtime = 'host-application' THEN host_digest ELSE live_host_digest END
		WHERE deployment_id = ? AND name = ?`,
		revisionID, deploymentID, body.Unit)
	if err != nil {
		return err
	}
	n, err := updated.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return fmt.Errorf("unit %s/%s not found", body.Deployment, body.Unit)
	}
	// The unit is healthy on exactly the generations this operation delivered.
	for _, binding := range body.Secrets {
		if binding.GlobalSecret != "" {
			if _, err := tx.Exec(`UPDATE global_secret_unit_bindings SET live_version = ?, updated_at = ?
                WHERE deployment_id = ? AND unit = ? AND alias = ? AND global_secret_id = ?`,
				binding.Version, now(), deploymentID, body.Unit, binding.Secret, binding.GlobalSecret); err != nil {
				return err
			}
			continue
		}
		if _, err := tx.Exec(`UPDATE secret_instances SET live_version = ?, updated_at = ?
            WHERE deployment_id = ? AND secret_id = ? AND unit = ?`,
			binding.Version, now(), deploymentID, binding.Secret, body.Unit); err != nil {
			return err
		}
	}
	// A binding the revision no longer declares is no longer materialized on
	// this unit. The catalog entry stays: it is the value-free record of the
	// authority generation a retired secret keeps.
	args := make([]any, 0, len(body.Secrets)+3)
	args = append(args, now(), deploymentID, body.Unit)
	placeholders := make([]string, 0, len(body.Secrets))
	for _, binding := range body.Secrets {
		args = append(args, binding.Secret)
		placeholders = append(placeholders, "?")
	}
	withdraw := `UPDATE secret_instances SET live_version = NULL, updated_at = ?
        WHERE deployment_id = ? AND unit = ? AND live_version IS NOT NULL`
	if len(placeholders) > 0 {
		withdraw += ` AND secret_id NOT IN (` + strings.Join(placeholders, ", ") + `)`
	}
	if _, err := tx.Exec(withdraw, args...); err != nil {
		return err
	}
	globalAliases := make([]string, 0, len(body.Secrets))
	globalArgs := []any{deploymentID, body.Unit}
	for _, binding := range body.Secrets {
		if binding.GlobalSecret == "" {
			continue
		}
		globalAliases = append(globalAliases, "?")
		globalArgs = append(globalArgs, binding.Secret)
	}
	globalWithdraw := `DELETE FROM global_secret_unit_bindings
		WHERE deployment_id = ? AND unit = ?`
	if len(globalAliases) > 0 {
		globalWithdraw += ` AND alias NOT IN (` + strings.Join(globalAliases, ", ") + `)`
	}
	if _, err := tx.Exec(globalWithdraw, globalArgs...); err != nil {
		return err
	}
	if body.RegistryAuth != nil && body.RegistryAuth.Secret != "" && body.RegistryAuth.Version > 0 {
		if err := stampPlatformSecretLive(tx, targetID, body.RegistryAuth.Secret, body.RegistryAuth.Version); err != nil {
			return err
		}
	}
	return stampGrantedLeases(tx, body, payload)
}

func stampGrantedLeases(tx *sql.Tx, body activationPayload, payload string) error {
	// A replacement replays the last successful activation of its lease.
	// Withdraw removed bindings before they can replay an older unit scope.
	bindings, err := json.Marshal(body.Secrets)
	if err != nil {
		return err
	}
	if _, err := tx.Exec(`UPDATE secret_leases AS lease SET state = ?, updated_at = ?
		WHERE consumer_deployment = ? AND consumer_unit = ? AND state = ?
		AND NOT EXISTS (
			SELECT 1 FROM json_each(?) AS binding
			WHERE json_extract(binding.value, '$.type') = 'database_credentials'
			AND json_extract(binding.value, '$.secret') = lease.consumer_alias
			AND CASE WHEN json_extract(binding.value, '$.database_mode') = 'issued'
				THEN '' ELSE json_extract(binding.value, '$.service') END = lease.service
		)`, LeaseRevoked, now(), body.Deployment, body.Unit, LeaseActive, string(bindings)); err != nil {
		return err
	}
	for _, binding := range body.Secrets {
		if binding.Type != "database_credentials" || binding.Service == "" {
			continue
		}
		// The issued export's credential belongs to the consumer unit and
		// alias, so its generation row carries no service; stamping it by
		// service would leave it ungranted and it would never rotate.
		service := binding.Service
		if binding.DatabaseMode == databaseModeIssued {
			service = ""
		}
		if _, err := tx.Exec(`UPDATE secret_leases SET
			granted_at = CASE WHEN granted_generation = ? THEN granted_at ELSE ? END,
			payload = ?, state = ?, granted_generation = ?, updated_at = ?
            WHERE consumer_deployment = ? AND consumer_unit = ? AND consumer_alias = ? AND service = ? AND generation = ?`,
			binding.Version, now(), payload, LeaseActive, binding.Version, now(),
			body.Deployment, body.Unit, binding.Secret, service, binding.Version); err != nil {
			return err
		}
	}
	return nil
}

func promoteRegistryAuth(tx *sql.Tx, targetID, payload string) error {
	var body struct {
		Secret  string `json:"secret"`
		Version int    `json:"version"`
	}
	if err := json.Unmarshal([]byte(payload), &body); err != nil {
		return fmt.Errorf("registry auth payload: %w", err)
	}
	if body.Secret == "" || body.Version <= 0 {
		return errors.New("registry auth payload is missing secret or version")
	}
	return stampPlatformSecretLive(tx, targetID, body.Secret, body.Version)
}

func promoteRetirement(tx *sql.Tx, payload string) error {
	var body lifecyclePayload
	if err := json.Unmarshal([]byte(payload), &body); err != nil {
		return fmt.Errorf("retirement payload: %w", err)
	}
	if body.Deployment == "" || body.Unit == "" {
		return errors.New("retirement payload is missing deployment or unit")
	}
	updated, err := tx.Exec(`UPDATE units SET retired_revision_id = live_revision_id,
		live_revision_id = NULL, retired_at = ?, purged_at = NULL,
		live_host_version = '', live_host_digest = '',
		state = CASE WHEN ? THEN 'retired' ELSE state END,
		current_health_status = NULL, current_health_at = NULL, current_health_services = '[]'
		WHERE deployment_id = (SELECT id FROM deployments WHERE name = ?)
		AND name = ?`, now(), body.Abandon, body.Deployment, body.Unit)
	if err != nil {
		return err
	}
	if n, err := updated.RowsAffected(); err != nil {
		return err
	} else if n == 0 {
		return fmt.Errorf("unit %s/%s no longer exists", body.Deployment, body.Unit)
	}
	if _, err := tx.Exec(`UPDATE secret_instances SET live_version = NULL, updated_at = ?
		WHERE deployment_id = (SELECT id FROM deployments WHERE name = ?) AND unit = ?`,
		now(), body.Deployment, body.Unit); err != nil {
		return err
	}
	if _, err := tx.Exec(`UPDATE global_secret_unit_bindings SET live_version = NULL, updated_at = ?
		WHERE deployment_id = (SELECT id FROM deployments WHERE name = ?) AND unit = ?`,
		now(), body.Deployment, body.Unit); err != nil {
		return err
	}
	_, err = tx.Exec(`UPDATE secret_leases SET state = ?, updated_at = ?
		WHERE consumer_deployment = ? AND consumer_unit = ? AND state = ?`,
		LeaseRevoked, now(), body.Deployment, body.Unit, LeaseActive)
	return err
}

func promotePurge(tx *sql.Tx, payload string) error {
	var body lifecyclePayload
	if err := json.Unmarshal([]byte(payload), &body); err != nil {
		return fmt.Errorf("purge payload: %w", err)
	}
	if body.Deployment == "" || body.Unit == "" {
		return errors.New("purge payload is missing deployment or unit")
	}
	if err := markPurged(tx, body); err != nil {
		return err
	}
	if _, err := tx.Exec(`DELETE FROM secret_instances
		WHERE deployment_id = (SELECT id FROM deployments WHERE name = ?) AND unit = ?`,
		body.Deployment, body.Unit); err != nil {
		return err
	}
	_, err := tx.Exec(`DELETE FROM global_secret_unit_bindings
		WHERE deployment_id = (SELECT id FROM deployments WHERE name = ?) AND unit = ?`,
		body.Deployment, body.Unit)
	return err
}

func markPurged(tx *sql.Tx, body lifecyclePayload) error {
	purged := now()
	updated, err := tx.Exec(`UPDATE units SET purged_at = ?, purge_started_at = COALESCE(purge_started_at, ?),
		live_host_version = '', live_host_digest = ''
		WHERE deployment_id = (SELECT id FROM deployments WHERE name = ?)
		AND name = ? AND state = 'retired' AND retired_at IS NOT NULL
		AND (stateless = 1 OR ?)`, purged, purged, body.Deployment, body.Unit, body.RetainVolumes)
	if err != nil {
		return err
	}
	if n, err := updated.RowsAffected(); err != nil {
		return err
	} else if n == 0 {
		return fmt.Errorf("unit %s/%s is not a purgeable retired unit", body.Deployment, body.Unit)
	}
	return nil
}

func clearActivation(tx *sql.Tx, operationID string) error {
	var typ, payload string
	err := tx.QueryRow(`SELECT o.type, COALESCE(s.payload, '')
        FROM operations o JOIN steps s ON s.operation_id = o.id
        WHERE o.id = ?`, operationID).Scan(&typ, &payload)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrNotFound
	}
	if err != nil {
		return err
	}
	if typ != opRestart && typ != opActivate && typ != OpHostApplicationActivate && typ != opRetire &&
		typ != OpHostApplicationRetire && typ != opHostRouteActivate && typ != opHostRouteRetire {
		return nil
	}
	var body lifecyclePayload
	if err := json.Unmarshal([]byte(payload), &body); err != nil {
		return fmt.Errorf("unit operation payload: %w", err)
	}
	if body.Deployment == "" || body.Unit == "" {
		return errors.New("activation payload is missing deployment or unit")
	}
	// The live SHA is withdrawn because the unit is no longer asserted to run
	// the revision this operation carried. Secret materialization is not: a
	// failure is exactly the case where the previous value may still be on the
	// host, so the catalog keeps reporting it until a successful operation
	// proves otherwise.
	_, err = tx.Exec(`UPDATE units SET live_revision_id = NULL,
		live_host_version = '', live_host_digest = '',
		current_health_status = NULL, current_health_at = NULL, current_health_services = '[]'
        WHERE deployment_id = (SELECT id FROM deployments WHERE name = ?) AND name = ?`,
		body.Deployment, body.Unit)
	return err
}

// CountRepositories reports how many repositories are bound. The platform
// secrets module refuses lifecycle transitions while any remain, because every
// binding keeps its token in the value authority.
func (s *Store) CountRepositories() (int, error) {
	var count int
	err := s.db.QueryRow(`SELECT COUNT(*) FROM repositories`).Scan(&count)
	return count, err
}
