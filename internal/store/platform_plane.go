package store

import (
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
)

const (
	PlatformStepPending   = "pending"
	PlatformStepSucceeded = "succeeded"
	PlatformStepFailed    = "failed"
)

var (
	ErrActivePlatformResourceRemoval    = errors.New("an applied platform resource must retire and purge before removal")
	ErrPurgedPlatformResourceActivation = errors.New("a purged platform resource cannot return to active state")
	ErrPlatformApplyRunning             = errors.New("a platform apply is running")
	ErrHostReplacementRunning           = errors.New("a disposable host replacement is running")
	ErrPlatformRevisionNotDesired       = errors.New("platform revision is no longer desired")
)

type PlatformResource struct {
	Kind, Name, Provider string
	Contract             int
	State                string
	ProviderIdentity     sql.NullString
	LiveState            sql.NullString
	ObservedJSON         string
}

type PlatformRevision struct {
	ID, RepositoryID                            int64
	CommitSHA, DocumentSHA, Detail, SubmittedAt string
}

type PlatformStep struct {
	Position                         int
	Resource, Action, Status, Detail string
}

type PlatformOperation struct {
	ID         string
	RevisionID int64
	Status     string
	Steps      []PlatformStep
}

func (s *Store) InitializePlatform(slug string) error {
	if slug == "" {
		return errors.New("platform instance slug is required")
	}
	var current string
	err := s.db.QueryRow(`SELECT slug FROM platform_instance WHERE singleton = 1`).Scan(&current)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		_, err = s.db.Exec(`INSERT INTO platform_instance (singleton, slug, created_at) VALUES (1, ?, ?)`, slug, now())
		return err
	case err != nil:
		return err
	case current != slug:
		return fmt.Errorf("platform instance is %q and cannot become %q", current, slug)
	default:
		return nil
	}
}

func (s *Store) BindPlatformRepository(repositoryID int64) error {
	guard, err := s.LockRepositoryUse(repositoryID)
	if err != nil {
		return err
	}
	defer guard.Close()

	result, err := s.db.Exec(`UPDATE platform_instance SET repository_id = ?
		WHERE singleton = 1 AND (repository_id IS NULL OR repository_id = ?)`, repositoryID, repositoryID)
	if err != nil {
		return err
	}
	changed, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if changed == 0 {
		return errors.New("this instance already has another platform repository")
	}
	return nil
}

func (s *Store) PlatformInstance() (slug string, repositoryID int64, err error) {
	var repository sql.NullInt64
	err = s.db.QueryRow(`SELECT slug, repository_id FROM platform_instance WHERE singleton = 1`).Scan(&slug, &repository)
	if errors.Is(err, sql.ErrNoRows) {
		return "", 0, ErrNotFound
	}
	return slug, repository.Int64, err
}

func (s *Store) IsPlatformRepository(repositoryID int64) (bool, error) {
	var count int
	err := s.db.QueryRow(`SELECT COUNT(*) FROM platform_instance WHERE repository_id = ?`, repositoryID).Scan(&count)
	return count == 1, err
}

func (s *Store) AcceptPlatformRevision(repositoryID int64, commit, documentSHA, detail string,
	resources []PlatformResource) (PlatformRevision, error) {
	guard, err := s.LockPlatformMutation()
	if err != nil {
		return PlatformRevision{}, err
	}
	defer guard.Close()
	tx, err := s.db.Begin()
	if err != nil {
		return PlatformRevision{}, err
	}
	defer tx.Rollback()
	var running string
	err = tx.QueryRow(`SELECT id FROM platform_operations WHERE status = 'running'`).Scan(&running)
	if err == nil {
		return PlatformRevision{}, fmt.Errorf("%w: operation %s", ErrPlatformApplyRunning, running)
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return PlatformRevision{}, err
	}
	var bound int64
	if err := tx.QueryRow(`SELECT repository_id FROM platform_instance WHERE singleton = 1`).Scan(&bound); err != nil {
		return PlatformRevision{}, err
	}
	if bound != repositoryID {
		return PlatformRevision{}, errors.New("revision repository is not the bound platform repository")
	}
	var existing PlatformRevision
	err = tx.QueryRow(`SELECT id, repository_id, commit_sha, document_sha256, validation_detail, submitted_at
		FROM platform_revisions WHERE repository_id = ? AND commit_sha = ?`, repositoryID, commit).
		Scan(&existing.ID, &existing.RepositoryID, &existing.CommitSHA, &existing.DocumentSHA, &existing.Detail, &existing.SubmittedAt)
	exists := err == nil
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return PlatformRevision{}, err
	}
	if exists && (existing.DocumentSHA != documentSHA || existing.Detail != detail) {
		return PlatformRevision{}, errors.New("accepted platform revision content changed")
	}
	declared := map[string]bool{}
	for _, resource := range resources {
		declared[resource.Kind+"/"+resource.Name] = true
	}
	rows, err := tx.Query(`SELECT kind, name, live_state FROM platform_resources`)
	if err != nil {
		return PlatformRevision{}, err
	}
	for rows.Next() {
		var kind, name string
		var live sql.NullString
		if err := rows.Scan(&kind, &name, &live); err != nil {
			rows.Close()
			return PlatformRevision{}, err
		}
		if !declared[kind+"/"+name] && live.Valid && live.String != "purged" {
			rows.Close()
			return PlatformRevision{}, fmt.Errorf("%s/%s: %w", kind, name, ErrActivePlatformResourceRemoval)
		}
	}
	if err := rows.Close(); err != nil {
		return PlatformRevision{}, err
	}
	for _, resource := range resources {
		var live sql.NullString
		err := tx.QueryRow(`SELECT live_state FROM platform_resources WHERE kind = ? AND name = ?`,
			resource.Kind, resource.Name).Scan(&live)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return PlatformRevision{}, err
		}
		if live.Valid && live.String == "purged" && resource.State == "active" {
			return PlatformRevision{}, fmt.Errorf("%s/%s: %w", resource.Kind, resource.Name,
				ErrPurgedPlatformResourceActivation)
		}
	}
	revisionID := existing.ID
	if !exists {
		result, err := tx.Exec(`INSERT INTO platform_revisions
			(repository_id, commit_sha, document_sha256, validation_detail, submitted_at)
			VALUES (?, ?, ?, ?, ?)`, repositoryID, commit, documentSHA, detail, now())
		if err != nil {
			return PlatformRevision{}, err
		}
		revisionID, err = result.LastInsertId()
		if err != nil {
			return PlatformRevision{}, err
		}
	}
	for _, resource := range resources {
		_, err := tx.Exec(`INSERT INTO platform_resources
			(kind, name, provider, adapter_contract, desired_state, desired_revision_id)
			VALUES (?, ?, ?, ?, ?, ?)
			ON CONFLICT(kind, name) DO UPDATE SET provider=excluded.provider,
			adapter_contract=excluded.adapter_contract, desired_state=excluded.desired_state,
			desired_revision_id=excluded.desired_revision_id`, resource.Kind, resource.Name,
			resource.Provider, resource.Contract, resource.State, revisionID)
		if err != nil {
			return PlatformRevision{}, err
		}
	}
	if _, err := tx.Exec(`DELETE FROM platform_resources
		WHERE provider_identity IS NULL AND live_state IS NULL AND desired_revision_id != ?`, revisionID); err != nil {
		return PlatformRevision{}, err
	}
	if _, err := tx.Exec(`UPDATE platform_instance SET desired_revision_id = ? WHERE singleton = 1`, revisionID); err != nil {
		return PlatformRevision{}, err
	}
	if err := tx.Commit(); err != nil {
		return PlatformRevision{}, err
	}
	return s.PlatformRevisionByID(revisionID)
}

func (s *Store) PlatformRevisionByID(id int64) (PlatformRevision, error) {
	var revision PlatformRevision
	err := s.db.QueryRow(`SELECT id, repository_id, commit_sha, document_sha256, validation_detail, submitted_at
		FROM platform_revisions WHERE id = ?`, id).Scan(&revision.ID, &revision.RepositoryID,
		&revision.CommitSHA, &revision.DocumentSHA, &revision.Detail, &revision.SubmittedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return PlatformRevision{}, ErrNotFound
	}
	return revision, err
}

func (s *Store) PlatformRevisionByCommit(commit string) (PlatformRevision, error) {
	var revision PlatformRevision
	err := s.db.QueryRow(`SELECT id, repository_id, commit_sha, document_sha256, validation_detail, submitted_at
		FROM platform_revisions WHERE commit_sha = ?`, commit).Scan(&revision.ID, &revision.RepositoryID,
		&revision.CommitSHA, &revision.DocumentSHA, &revision.Detail, &revision.SubmittedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return PlatformRevision{}, ErrNotFound
	}
	return revision, err
}

func (s *Store) DesiredPlatformRevision() (PlatformRevision, error) {
	var revision PlatformRevision
	err := s.db.QueryRow(`SELECT r.id, r.repository_id, r.commit_sha, r.document_sha256,
		r.validation_detail, r.submitted_at FROM platform_instance p
		JOIN platform_revisions r ON r.id = p.desired_revision_id WHERE p.singleton = 1`).
		Scan(&revision.ID, &revision.RepositoryID, &revision.CommitSHA, &revision.DocumentSHA,
			&revision.Detail, &revision.SubmittedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return PlatformRevision{}, ErrNotFound
	}
	return revision, err
}

// ActiveBackupModule returns the one applied Kopia module. It refuses an
// absent, retired, not-yet-live or provider-mismatched binding.
func (s *Store) ActiveBackupModule() (PlatformResource, error) {
	bindings, err := s.PlatformBindings()
	if err != nil {
		return PlatformResource{}, err
	}
	var found PlatformResource
	var count int
	for _, binding := range bindings {
		if binding.Kind != "module" || binding.Provider != "kopia" {
			continue
		}
		found = binding
		count++
	}
	if count != 1 {
		return PlatformResource{}, errors.New("there is not exactly one kopia backup module")
	}
	if found.State != "active" {
		return PlatformResource{}, errors.New("the backup module is not desired-active")
	}
	if !found.LiveState.Valid || found.LiveState.String != "active" {
		return PlatformResource{}, errors.New("the backup module is not live-active")
	}
	return found, nil
}

func (s *Store) PlatformBindings() (map[string]PlatformResource, error) {
	rows, err := s.db.Query(`SELECT kind, name, provider, adapter_contract, desired_state,
		provider_identity, live_state, observed_json FROM platform_resources ORDER BY kind, name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]PlatformResource{}
	for rows.Next() {
		var resource PlatformResource
		if err := rows.Scan(&resource.Kind, &resource.Name, &resource.Provider, &resource.Contract,
			&resource.State, &resource.ProviderIdentity, &resource.LiveState, &resource.ObservedJSON); err != nil {
			return nil, err
		}
		out[resource.Kind+"/"+resource.Name] = resource
	}
	return out, rows.Err()
}

func (s *Store) PlatformApplyInProgress() (bool, error) {
	var count int
	err := s.db.QueryRow(`SELECT COUNT(*) FROM platform_operations WHERE status = 'running'`).Scan(&count)
	return count != 0, err
}

// PlatformApplyForRevision finds the unfinished operation before a retry plans
// any work, so it can use that operation's captured runtime release.
func (s *Store) PlatformApplyForRevision(revisionID int64) (PlatformOperation, error) {
	var id string
	err := s.db.QueryRow(`SELECT id FROM platform_operations WHERE revision_id = ? AND status = 'running'`, revisionID).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return PlatformOperation{}, ErrNotFound
	}
	if err != nil {
		return PlatformOperation{}, err
	}
	return s.PlatformOperationByID(id)
}

func (s *Store) BeginPlatformApply(revisionID int64, steps []PlatformStep) (PlatformOperation, error) {
	var id string
	err := s.db.QueryRow(`SELECT id FROM platform_operations WHERE revision_id = ? AND status = 'running'`, revisionID).Scan(&id)
	if err == nil {
		return s.PlatformOperationByID(id)
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return PlatformOperation{}, err
	}
	tx, err := s.db.Begin()
	if err != nil {
		return PlatformOperation{}, err
	}
	defer tx.Rollback()
	var replacements int
	if err := tx.QueryRow(`SELECT COUNT(*) FROM platform_host_replacements`).Scan(&replacements); err != nil {
		return PlatformOperation{}, err
	}
	if replacements != 0 {
		return PlatformOperation{}, ErrHostReplacementRunning
	}
	var desired int64
	if err := tx.QueryRow(`SELECT desired_revision_id FROM platform_instance WHERE singleton = 1`).Scan(&desired); err != nil {
		return PlatformOperation{}, err
	}
	if desired != revisionID {
		return PlatformOperation{}, ErrPlatformRevisionNotDesired
	}
	var running string
	err = tx.QueryRow(`SELECT id FROM platform_operations WHERE status = 'running'`).Scan(&running)
	if err == nil {
		return PlatformOperation{}, fmt.Errorf("%w: operation %s", ErrPlatformApplyRunning, running)
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return PlatformOperation{}, err
	}
	id, err = randomOperationID()
	if err != nil {
		return PlatformOperation{}, err
	}
	if _, err := tx.Exec(`INSERT INTO platform_operations (id, revision_id, status, created_at, updated_at)
		VALUES (?, ?, 'running', ?, ?)`, id, revisionID, now(), now()); err != nil {
		return PlatformOperation{}, err
	}
	for _, step := range steps {
		if _, err := tx.Exec(`INSERT INTO platform_operation_steps
			(operation_id, position, resource, action, status, updated_at)
			VALUES (?, ?, ?, ?, 'pending', ?)`, id, step.Position, step.Resource, step.Action, now()); err != nil {
			return PlatformOperation{}, err
		}
	}
	if err := tx.Commit(); err != nil {
		return PlatformOperation{}, err
	}
	return s.PlatformOperationByID(id)
}

// PlatformOperationByID returns one durable apply operation and its steps.
func (s *Store) PlatformOperationByID(id string) (PlatformOperation, error) {
	var operation PlatformOperation
	err := s.db.QueryRow(`SELECT id, revision_id, status FROM platform_operations WHERE id = ?`, id).
		Scan(&operation.ID, &operation.RevisionID, &operation.Status)
	if errors.Is(err, sql.ErrNoRows) {
		return PlatformOperation{}, ErrNotFound
	}
	if err != nil {
		return PlatformOperation{}, err
	}
	rows, err := s.db.Query(`SELECT position, resource, action, status, detail
		FROM platform_operation_steps WHERE operation_id = ? ORDER BY position`, id)
	if err != nil {
		return PlatformOperation{}, err
	}
	defer rows.Close()
	for rows.Next() {
		var step PlatformStep
		if err := rows.Scan(&step.Position, &step.Resource, &step.Action, &step.Status, &step.Detail); err != nil {
			return PlatformOperation{}, err
		}
		operation.Steps = append(operation.Steps, step)
	}
	return operation, rows.Err()
}

// FailPlatformStep atomically terminalizes the current step and its operation.
func (s *Store) FailPlatformStep(operationID string, position int, detail string) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	result, err := tx.Exec(`UPDATE platform_operation_steps SET status = 'failed', detail = ?, updated_at = ?
		WHERE operation_id = ? AND position = ? AND status = 'pending'
		AND EXISTS (SELECT 1 FROM platform_operations WHERE id = ? AND status = 'running')`,
		detail, now(), operationID, position, operationID)
	if err != nil {
		return err
	}
	changed, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if changed != 1 {
		return errors.New("platform apply step is not pending on a running operation")
	}
	if _, err := tx.Exec(`UPDATE platform_operations SET status = 'failed', updated_at = ?
		WHERE id = ? AND status = 'running'`, now(), operationID); err != nil {
		return err
	}
	return tx.Commit()
}

// FailPlatformApply terminalizes a running operation after a non-step error.
func (s *Store) FailPlatformApply(operationID string) error {
	result, err := s.db.Exec(`UPDATE platform_operations SET status = 'failed', updated_at = ?
		WHERE id = ? AND status = 'running'`, now(), operationID)
	if err != nil {
		return err
	}
	changed, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if changed != 1 {
		return errors.New("platform apply is not running")
	}
	return nil
}

// RecordPlatformReadback stores one value-free observed snapshot of a resource
// an interrupted operation left unrecorded. It deliberately touches neither the
// provider identity nor the live state: recovery reports what the provider
// shows, and only a verified apply step may claim a lifecycle transition.
func (s *Store) RecordPlatformReadback(kind, name, observedJSON string) error {
	result, err := s.db.Exec(`UPDATE platform_resources SET observed_json = ?
		WHERE kind = ? AND name = ?`, observedJSON, kind, name)
	if err != nil {
		return err
	}
	changed, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if changed != 1 {
		return fmt.Errorf("%s/%s: %w", kind, name, ErrNotFound)
	}
	return nil
}

// SupersedePlatformApply closes one running operation whose process is gone,
// after its unrecorded effects have been read back from their providers. Steps
// that were durably recorded keep their result; the rest become failed with the
// recovery detail, so the next desired revision reconciles forward from live
// state instead of resuming steps nobody is executing.
func (s *Store) SupersedePlatformApply(operationID, detail string) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	result, err := tx.Exec(`UPDATE platform_operations SET status = 'failed', updated_at = ?
		WHERE id = ? AND status = 'running'`, now(), operationID)
	if err != nil {
		return err
	}
	changed, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if changed != 1 {
		return errors.New("platform apply is not running")
	}
	if _, err := tx.Exec(`UPDATE platform_operation_steps SET status = 'failed', detail = ?, updated_at = ?
		WHERE operation_id = ? AND status = 'pending'`, detail, now(), operationID); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *Store) CompletePlatformStep(operationID string, position int, providerIdentity, observedJSON string) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var resource string
	if err := tx.QueryRow(`SELECT resource FROM platform_operation_steps WHERE operation_id = ? AND position = ?`,
		operationID, position).Scan(&resource); err != nil {
		return err
	}
	kind, name, ok := strings.Cut(resource, "/")
	if !ok {
		return fmt.Errorf("invalid platform resource %q", resource)
	}
	if _, err := tx.Exec(`UPDATE platform_operation_steps SET status = 'succeeded', detail = ?, updated_at = ?
		WHERE operation_id = ? AND position = ?`, observedJSON, now(), operationID, position); err != nil {
		return err
	}
	// A verified step is the only way live state moves, retirement included, so
	// the retirement stamp belongs to the same statement.
	if _, err := tx.Exec(`UPDATE platform_resources SET provider_identity = ?, observed_json = ?,
		live_state = desired_state,
		retired_at = CASE WHEN desired_state = 'retired' THEN ? ELSE retired_at END
		WHERE kind = ? AND name = ?`, providerIdentity, observedJSON, now(), kind, name); err != nil {
		return err
	}
	// A verified host step proves the host runs this apply's runtime, so the
	// periodic repair's earlier capture is obsolete. Keeping it would reinstall
	// that older release as soon as a later step fails and the lock is free.
	if kind == "host" {
		if _, err := tx.Exec(`DELETE FROM host_runtime_pins WHERE pin_key = ?`,
			"platform-reconcile/"+resource); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// CompletePlatformApply closes an operation whose steps all succeeded and
// records the revision as applied to every desired resource except the deferred
// ones ("kind/name"), whose changes still wait for an offline host.
func (s *Store) CompletePlatformApply(operationID string, deferred []string) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var revisionID int64
	if err := tx.QueryRow(`SELECT revision_id FROM platform_operations WHERE id = ? AND status = 'running'`, operationID).Scan(&revisionID); err != nil {
		return err
	}
	var pending int
	if err := tx.QueryRow(`SELECT COUNT(*) FROM platform_operation_steps WHERE operation_id = ? AND status != 'succeeded'`, operationID).Scan(&pending); err != nil {
		return err
	}
	if pending != 0 {
		return fmt.Errorf("platform apply has %d incomplete step(s)", pending)
	}
	applied := `UPDATE platform_resources SET applied_revision_id = ? WHERE desired_revision_id = ?`
	args := []any{revisionID, revisionID}
	for _, resource := range deferred {
		kind, name, ok := strings.Cut(resource, "/")
		if !ok {
			return fmt.Errorf("invalid platform resource %q", resource)
		}
		applied += ` AND NOT (kind = ? AND name = ?)`
		args = append(args, kind, name)
	}
	if _, err := tx.Exec(applied, args...); err != nil {
		return err
	}
	if _, err := tx.Exec(`UPDATE platform_operations SET status = 'succeeded', updated_at = ? WHERE id = ?`, now(), operationID); err != nil {
		return err
	}
	return tx.Commit()
}

// CheckPlatformPurge is the purge rule: a binding may be forgotten only while
// the resource is retired in both directions. Live-retired alone is not enough,
// because a later revision can return the resource to desired-active while its
// provider is still retired, and purging then is permanent: the key can never
// become active again.
func (s *Store) CheckPlatformPurge(kind, name string) error {
	var desired string
	var live sql.NullString
	err := s.db.QueryRow(`SELECT desired_state, live_state FROM platform_resources
		WHERE kind = ? AND name = ?`, kind, name).Scan(&desired, &live)
	if errors.Is(err, sql.ErrNoRows) {
		return fmt.Errorf("%s/%s: %w", kind, name, ErrNotFound)
	}
	if err != nil {
		return err
	}
	if !live.Valid || live.String != "retired" {
		return errors.New("platform resource must be live-retired before purge")
	}
	if desired != "retired" {
		return errors.New("platform resource must stay desired-retired before purge")
	}
	return nil
}

func (s *Store) PurgePlatformResource(kind, name string) error {
	if err := s.CheckPlatformPurge(kind, name); err != nil {
		return err
	}
	result, err := s.db.Exec(`UPDATE platform_resources SET live_state = 'purged', provider_identity = NULL,
		observed_json = '{}', purged_at = ?
		WHERE kind = ? AND name = ? AND live_state = 'retired' AND desired_state = 'retired'`, now(), kind, name)
	if err != nil {
		return err
	}
	changed, _ := result.RowsAffected()
	if changed == 0 {
		return errors.New("platform resource left its retired state during purge")
	}
	return nil
}

func randomOperationID() (string, error) {
	raw := make([]byte, 16)
	if _, err := rand.Read(raw); err != nil {
		return "", err
	}
	return hex.EncodeToString(raw), nil
}
