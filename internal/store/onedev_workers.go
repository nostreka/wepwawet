package store

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
)

// ErrOneDevWorkerRetired also identifies stale queued reconciliations which
// must fail before poll delivery reads or materializes a registration token.
var ErrOneDevWorkerRetired = errors.New("OneDev worker is no longer eligible for reconciliation")

type OneDevWorkerRetirement struct {
	TargetID, RevisionSHA, RuntimeOperationID string
	ForgeAgentID                              int64
	Completed                                 bool
}

func (s *Store) OneDevWorkerRetirementOf(targetID string) (OneDevWorkerRetirement, error) {
	var out OneDevWorkerRetirement
	err := s.db.QueryRow(`SELECT target_id, revision_sha, forge_agent_id,
		COALESCE(runtime_operation_id, ''), completed FROM onedev_worker_retirements WHERE target_id = ?`, targetID).
		Scan(&out.TargetID, &out.RevisionSHA, &out.ForgeAgentID, &out.RuntimeOperationID, &out.Completed)
	if errors.Is(err, sql.ErrNoRows) {
		return out, ErrNotFound
	}
	return out, err
}

// OneDevWorkerDesired reads accepted intent, including before retirement has
// started. A stale target poll therefore cannot recreate an omitted worker.
func (s *Store) OneDevWorkerDesired(targetID string) (bool, string, error) {
	revision, err := s.DesiredPlatformRevision()
	if err != nil {
		return false, "", err
	}
	var document struct {
		Modules map[string]struct {
			Provider, State string
			Workers         map[string]struct{ Target string }
		}
	}
	if err := json.Unmarshal([]byte(revision.Detail), &document); err != nil {
		return false, "", err
	}
	for _, module := range document.Modules {
		if module.Provider != "onedev" || module.State != "active" {
			continue
		}
		worker, found := module.Workers[targetID]
		if found && worker.Target == targetID {
			return true, revision.CommitSHA, nil
		}
	}
	return false, revision.CommitSHA, nil
}

func (s *Store) CheckOneDevWorkerReconcile(targetID, name, secretID string, version int) error {
	if _, err := s.OneDevWorkerRetirementOf(targetID); err == nil {
		return ErrOneDevWorkerRetired
	} else if !errors.Is(err, ErrNotFound) {
		return err
	}
	desired, _, err := s.OneDevWorkerDesired(targetID)
	if err != nil {
		return err
	}
	if !desired {
		return ErrOneDevWorkerRetired
	}
	credential, err := s.OneDevWorkerCredentialOf(targetID)
	if errors.Is(err, ErrNotFound) {
		return ErrOneDevWorkerRetired
	}
	if err != nil {
		return err
	}
	if credential.WorkerName != name || targetID != name || credential.SecretID != secretID ||
		credential.AuthorityVersion != version || credential.ForgeTokenID == 0 {
		return ErrOneDevWorkerRetired
	}
	return nil
}

func (s *Store) BeginOneDevWorkerRetirement(targetID string) (OneDevWorkerRetirement, error) {
	desired, revision, err := s.OneDevWorkerDesired(targetID)
	if err != nil {
		return OneDevWorkerRetirement{}, err
	}
	if desired {
		return OneDevWorkerRetirement{}, errors.New("retirement requires an accepted worker omission or retired forge module")
	}
	credential, err := s.OneDevWorkerCredentialOf(targetID)
	if err != nil {
		return OneDevWorkerRetirement{}, err
	}
	if credential.TargetID != credential.WorkerName || credential.SecretID != "onedev-worker-"+credential.WorkerName {
		return OneDevWorkerRetirement{}, errors.New("managed OneDev worker identity does not match its target and secret")
	}
	_, err = s.db.Exec(`INSERT INTO onedev_worker_retirements (target_id, revision_sha)
		VALUES (?, ?) ON CONFLICT(target_id) DO NOTHING`, targetID, revision)
	if err != nil {
		return OneDevWorkerRetirement{}, err
	}
	return s.OneDevWorkerRetirementOf(targetID)
}

func (s *Store) RecordOneDevRetiringAgent(targetID string, agentID int64) error {
	result, err := s.db.Exec(`UPDATE onedev_worker_retirements SET forge_agent_id = ?
		WHERE target_id = ? AND (forge_agent_id = 0 OR forge_agent_id = ?)`, agentID, targetID, agentID)
	if err != nil {
		return err
	}
	count, err := result.RowsAffected()
	if err == nil && count != 1 {
		return ErrConflict
	}
	return err
}

// QueueOneDevWorkerRetirement commits the target operation and its checkpoint
// together. Retry follows an already running or successful operation.
func (s *Store) QueueOneDevWorkerRetirement(targetID, payload string) (Operation, error) {
	retirement, err := s.OneDevWorkerRetirementOf(targetID)
	if err != nil {
		return Operation{}, err
	}
	if retirement.RuntimeOperationID != "" {
		operation, err := s.OperationByID(retirement.RuntimeOperationID)
		if err != nil {
			return Operation{}, err
		}
		if operation.Status != StatusFailed {
			return operation, nil
		}
	}
	tx, err := s.db.Begin()
	if err != nil {
		return Operation{}, err
	}
	defer tx.Rollback()
	operation, err := queueOperationTx(tx, targetID, "", "onedev-worker.retire", payload)
	if err != nil {
		return Operation{}, err
	}
	if _, err := tx.Exec(`UPDATE onedev_worker_retirements SET runtime_operation_id = ? WHERE target_id = ?`, operation.ID, targetID); err != nil {
		return Operation{}, err
	}
	return operation, tx.Commit()
}

// CompleteOneDevWorkerRetirement is called only after provider credential and
// authority absence. Keep the checkpoint, but remove every live credential record.
func (s *Store) CompleteOneDevWorkerRetirement(targetID string) error {
	retirement, err := s.OneDevWorkerRetirementOf(targetID)
	if err != nil {
		return err
	}
	operation, err := s.OperationByID(retirement.RuntimeOperationID)
	if err != nil {
		return err
	}
	if operation.TargetID != targetID || operation.Type != "onedev-worker.retire" || operation.Status != StatusSucceeded {
		return fmt.Errorf("OneDev worker %s runtime retirement is not proved", targetID)
	}
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var secretID string
	err = tx.QueryRow(`SELECT secret_id FROM onedev_worker_credentials WHERE target_id = ?`, targetID).Scan(&secretID)
	if errors.Is(err, sql.ErrNoRows) && retirement.Completed {
		return nil
	}
	if err != nil {
		return err
	}
	if _, err := tx.Exec(`DELETE FROM platform_secret_targets WHERE target_id = ? AND secret_id = ?`, targetID, secretID); err != nil {
		return err
	}
	if _, err := tx.Exec(`DELETE FROM platform_secrets WHERE secret_id = ?`, secretID); err != nil {
		return err
	}
	if _, err := tx.Exec(`DELETE FROM onedev_worker_credentials WHERE target_id = ?`, targetID); err != nil {
		return err
	}
	if _, err := tx.Exec(`UPDATE onedev_worker_retirements SET completed = 1 WHERE target_id = ?`, targetID); err != nil {
		return err
	}
	return tx.Commit()
}

const (
	OneDevWorkerCreating     = "creating"
	OneDevWorkerProvisioning = "provisioning"
	OneDevWorkerActive       = "active"
)

// OneDevWorkerCredential is the value-free durable identity of one managed
// worker registration. The token value lives only in OpenBao and poll delivery.
type OneDevWorkerCredential struct {
	TargetID         string
	WorkerName       string
	ForgeTokenID     int64
	TokenFloorID     int64
	SecretID         string
	AuthorityVersion int
	State            string
}

// OneDevWorkerProvisioningStarted reports whether this target enrollment has
// received a worker installation. A replacement VM may inherit the offline
// registration, but that must never authorize a second destructive install.
func (s *Store) OneDevWorkerProvisioningStarted(targetID string) (bool, error) {
	var started bool
	err := s.db.QueryRow(`SELECT t.enrolled_at IS NULL OR EXISTS (
        SELECT 1 FROM operations o
        WHERE o.target_id = t.id AND o.type = 'onedev-worker.reconcile'
          AND COALESCE(julianday(o.created_at) >= julianday(t.enrolled_at), 1)
    ) FROM targets t WHERE t.id = ?`, targetID).Scan(&started)
	return started, err
}

// BeginOneDevWorkerCredential records the remote token boundary before OneDev
// creates anything. A retry can therefore identify an interrupted create
// without minting another registration token.
func (s *Store) BeginOneDevWorkerCredential(targetID, workerName, secretID string, tokenFloorID int64) error {
	if _, err := s.OneDevWorkerRetirementOf(targetID); err == nil {
		return ErrOneDevWorkerRetired
	} else if !errors.Is(err, ErrNotFound) {
		return err
	}
	_, err := s.db.Exec(`INSERT INTO onedev_worker_credentials
		(target_id, worker_name, token_floor_id, secret_id, state, created_at, updated_at)
		VALUES (?, ?, ?, ?, ?, ?, ?)`, targetID, workerName, tokenFloorID, secretID,
		OneDevWorkerCreating, now(), now())
	return err
}

// RecordOneDevWorkerToken attaches the exact remote identity created after
// the durable boundary. It is idempotent for the same token.
func (s *Store) RecordOneDevWorkerToken(targetID string, tokenID int64) error {
	result, err := s.db.Exec(`UPDATE onedev_worker_credentials
		SET forge_token_id = ?, state = ?, updated_at = ?
		WHERE target_id = ? AND (forge_token_id IS NULL OR forge_token_id = ?)`,
		tokenID, OneDevWorkerProvisioning, now(), targetID, tokenID)
	if err != nil {
		return err
	}
	changed, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if changed == 0 {
		return ErrConflict
	}
	return nil
}

// OneDevWorkerCredentialOf returns the managed registration for targetID.
func (s *Store) OneDevWorkerCredentialOf(targetID string) (OneDevWorkerCredential, error) {
	var out OneDevWorkerCredential
	err := s.db.QueryRow(`SELECT target_id, worker_name, COALESCE(forge_token_id, 0), token_floor_id, secret_id,
        authority_version, state FROM onedev_worker_credentials WHERE target_id = ?`, targetID).
		Scan(&out.TargetID, &out.WorkerName, &out.ForgeTokenID, &out.TokenFloorID,
			&out.SecretID, &out.AuthorityVersion, &out.State)
	if errors.Is(err, sql.ErrNoRows) {
		return OneDevWorkerCredential{}, ErrNotFound
	}
	return out, err
}

// OneDevWorkerCredentials returns all managed registrations in stable name order.
func (s *Store) OneDevWorkerCredentials() ([]OneDevWorkerCredential, error) {
	rows, err := s.db.Query(`SELECT target_id, worker_name, COALESCE(forge_token_id, 0),
		token_floor_id, secret_id, authority_version, state
		FROM onedev_worker_credentials ORDER BY worker_name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []OneDevWorkerCredential
	for rows.Next() {
		var row OneDevWorkerCredential
		if err := rows.Scan(&row.TargetID, &row.WorkerName, &row.ForgeTokenID,
			&row.TokenFloorID, &row.SecretID, &row.AuthorityVersion, &row.State); err != nil {
			return nil, err
		}
		out = append(out, row)
	}
	return out, rows.Err()
}

// RecordOneDevWorkerGeneration finishes the OneDev-to-OpenBao handoff without
// claiming that the target has materialized the generation yet.
func (s *Store) RecordOneDevWorkerGeneration(targetID string, version int) error {
	result, err := s.db.Exec(`UPDATE onedev_worker_credentials
        SET authority_version = ?, updated_at = ? WHERE target_id = ?`, version, now(), targetID)
	if err != nil {
		return err
	}
	changed, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if changed == 0 {
		return ErrNotFound
	}
	return nil
}

// ActivateOneDevWorkerCredential marks the registration authoritative after
// its target operation and OneDev agent readback both succeeded.
func (s *Store) ActivateOneDevWorkerCredential(targetID string) error {
	result, err := s.db.Exec(`UPDATE onedev_worker_credentials
        SET state = ?, updated_at = ? WHERE target_id = ? AND authority_version > 0`,
		OneDevWorkerActive, now(), targetID)
	if err != nil {
		return err
	}
	changed, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if changed == 0 {
		return ErrNotFound
	}
	return nil
}
