package store

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/nostreka/wepwawet/internal/contract"
)

const (
	OpSSHCredentialMaterialize = "ssh-credential.materialize"
	OpSSHCredentialRemove      = "ssh-credential.remove"
)

type SSHSubjectBinding struct {
	TargetID, ExecutorID                           string
	Binding, Owner                                 string
	DesiredPolicyDigest, LivePolicyDigest          string
	ObservedPolicyDigest, KeyFingerprint           string
	CAFingerprint, Serial, ValidAfter, ValidBefore string
	KeyID, Principal, Permissions                  string
	MaterializedPath, Phase                        string
	RemovedAt                                      sql.NullString
	CreatedAt, UpdatedAt                           string
}

func (b SSHSubjectBinding) State(now time.Time) string {
	if b.Phase != "live" {
		return b.Phase
	}
	principal, permissions := sshCredentialContract(b.Binding, b.Owner, b.KeyID)
	if b.KeyFingerprint == "" || b.CAFingerprint == "" || b.Serial == "" || b.KeyID != b.ExecutorID+"@"+b.TargetID ||
		b.Principal != principal || b.Permissions != permissions ||
		b.MaterializedPath == "" {
		return "failed"
	}
	after, afterErr := time.Parse(time.RFC3339, b.ValidAfter)
	before, err := time.Parse(time.RFC3339, b.ValidBefore)
	if afterErr != nil || err != nil || now.Before(after) || !now.Before(before) {
		return "failed"
	}
	if b.DesiredPolicyDigest != b.LivePolicyDigest || b.LivePolicyDigest != b.ObservedPolicyDigest {
		return "superseded"
	}
	if now.Add(6 * time.Hour).After(before) {
		return "renewing"
	}
	return "live"
}

// Usable reports a credential its executor can still authenticate with: the
// certificate is valid now, exactly scoped, observed, and not superseded. A
// due renewal keeps the current certificate usable until it expires, so
// consumers are not refused between renewal attempts.
func (b SSHSubjectBinding) Usable(now time.Time) bool {
	state := b.State(now)
	return state == "live" || state == "renewing"
}

type SSHCredentialStep struct {
	Binding      string `json:"binding"`
	Owner        string `json:"owner,omitempty"`
	PolicyDigest string `json:"policy_digest"`
}

type SSHCredentialResult struct {
	Binding          string `json:"binding"`
	PolicyDigest     string `json:"policy_digest"`
	KeyFingerprint   string `json:"key_fingerprint,omitempty"`
	CAFingerprint    string `json:"ca_fingerprint,omitempty"`
	Serial           string `json:"serial,omitempty"`
	KeyID            string `json:"key_id,omitempty"`
	Principal        string `json:"principal,omitempty"`
	Permissions      string `json:"permissions,omitempty"`
	ValidAfter       string `json:"valid_after,omitempty"`
	ValidBefore      string `json:"valid_before,omitempty"`
	MaterializedPath string `json:"materialized_path,omitempty"`
	Removed          bool   `json:"removed,omitempty"`
}

type SSHCredentialObservation = SSHCredentialResult

func (s *Store) DesiredSSHSubjectBindings() ([]SubjectBindingRef, error) {
	all, err := s.DesiredSubjectBindings()
	if err != nil {
		return nil, err
	}
	out := make([]SubjectBindingRef, 0)
	for _, binding := range all {
		if binding.Binding == contract.BindingSSHInfraAdmin {
			out = append(out, binding)
		}
	}
	credentials, err := s.CredentialBindings()
	if err != nil {
		return nil, err
	}
	policy, err := s.SSHPolicyCatalog()
	if err != nil && !errors.Is(err, ErrNotFound) {
		return nil, err
	}
	for _, binding := range credentials {
		if binding.State != InstallationActive {
			continue
		}
		executor, err := s.ExecutorByID(binding.TargetID, binding.ExecutorID)
		if errors.Is(err, ErrNotFound) || !executor.EnrolledAt.Valid {
			continue
		}
		if err != nil {
			return nil, err
		}
		// A deployment only requests personal access. The fleet policy approves
		// it for this person, device and OS account, or withdraws it.
		if binding.Binding == contract.BindingSSHPersonal && !policy.Document().PersonalSourceApproved(
			binding.Owner, executor.OSSubject, binding.TargetID, binding.ExecutorID) {
			continue
		}
		out = append(out, SubjectBindingRef{TargetID: binding.TargetID, ExecutorID: binding.ExecutorID,
			Binding: binding.Binding, Owner: binding.Owner, Consumers: 1})
	}
	return out, nil
}

func (s *Store) SSHSubjectBindings() ([]SSHSubjectBinding, error) {
	rows, err := s.db.Query(`SELECT target_id, executor_id, binding, owner, desired_policy_digest,
		live_policy_digest, observed_policy_digest, key_fingerprint, ca_fingerprint,
		serial, key_id, principal, permissions, valid_after, valid_before, materialized_path, phase, removed_at,
		created_at, updated_at FROM ssh_subject_bindings ORDER BY target_id, executor_id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []SSHSubjectBinding
	for rows.Next() {
		var b SSHSubjectBinding
		if err := rows.Scan(&b.TargetID, &b.ExecutorID, &b.Binding, &b.Owner, &b.DesiredPolicyDigest,
			&b.LivePolicyDigest, &b.ObservedPolicyDigest, &b.KeyFingerprint,
			&b.CAFingerprint, &b.Serial, &b.KeyID, &b.Principal, &b.Permissions, &b.ValidAfter, &b.ValidBefore,
			&b.MaterializedPath, &b.Phase, &b.RemovedAt, &b.CreatedAt, &b.UpdatedAt); err != nil {
			return nil, err
		}
		out = append(out, b)
	}
	return out, rows.Err()
}

func (s *Store) SSHSubjectBinding(targetID, executorID, binding string) (SSHSubjectBinding, error) {
	var b SSHSubjectBinding
	err := s.db.QueryRow(`SELECT target_id, executor_id, binding, owner, desired_policy_digest,
		live_policy_digest, observed_policy_digest, key_fingerprint, ca_fingerprint,
		serial, key_id, principal, permissions, valid_after, valid_before, materialized_path, phase, removed_at,
		created_at, updated_at FROM ssh_subject_bindings WHERE target_id = ? AND executor_id = ? AND binding = ?`,
		targetID, executorID, binding).Scan(&b.TargetID, &b.ExecutorID, &b.Binding, &b.Owner, &b.DesiredPolicyDigest,
		&b.LivePolicyDigest, &b.ObservedPolicyDigest, &b.KeyFingerprint,
		&b.CAFingerprint, &b.Serial, &b.KeyID, &b.Principal, &b.Permissions, &b.ValidAfter, &b.ValidBefore,
		&b.MaterializedPath, &b.Phase, &b.RemovedAt, &b.CreatedAt, &b.UpdatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return SSHSubjectBinding{}, ErrNotFound
	}
	return b, err
}

func (s *Store) EnsureSSHSubjectBinding(targetID, executorID, binding, owner, digest string) (SSHSubjectBinding, error) {
	result, err := s.db.Exec(`INSERT INTO ssh_subject_bindings
		(target_id, executor_id, binding, owner, desired_policy_digest, phase, created_at, updated_at)
		VALUES (?, ?, ?, ?, ?, 'desired', ?, ?)
		ON CONFLICT(target_id, executor_id, binding) DO UPDATE SET
			owner = excluded.owner,
			desired_policy_digest = excluded.desired_policy_digest,
			phase = CASE
				WHEN ssh_subject_bindings.phase IN ('retiring', 'removed') THEN 'desired'
				WHEN ssh_subject_bindings.desired_policy_digest != excluded.desired_policy_digest THEN 'desired'
				ELSE ssh_subject_bindings.phase END,
			removed_at = NULL, updated_at = excluded.updated_at
		WHERE ssh_subject_bindings.owner = excluded.owner OR ssh_subject_bindings.phase = 'removed'`,
		targetID, executorID, binding, owner, digest, now(), now())
	if err != nil {
		return SSHSubjectBinding{}, err
	}
	if affected, err := result.RowsAffected(); err != nil {
		return SSHSubjectBinding{}, err
	} else if affected == 0 {
		return SSHSubjectBinding{}, errors.New("SSH credential owner cannot change in place")
	}
	return s.SSHSubjectBinding(targetID, executorID, binding)
}

func (s *Store) BeginSSHSubjectBindingRetirement(targetID, executorID, binding string) (SSHSubjectBinding, error) {
	_, err := s.db.Exec(`UPDATE ssh_subject_bindings SET phase = 'retiring', updated_at = ?
		WHERE target_id = ? AND executor_id = ? AND binding = ? AND phase != 'removed'`, now(), targetID, executorID, binding)
	if err != nil {
		return SSHSubjectBinding{}, err
	}
	return s.SSHSubjectBinding(targetID, executorID, binding)
}

func (s *Store) QueueSSHCredentialOperation(binding SSHSubjectBinding, remove, force bool) (Operation, bool, error) {
	typ := OpSSHCredentialMaterialize
	payload := SSHCredentialStep{Binding: binding.Binding, Owner: binding.Owner, PolicyDigest: binding.DesiredPolicyDigest}
	if remove {
		typ = OpSSHCredentialRemove
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		return Operation{}, false, err
	}
	tx, err := s.db.Begin()
	if err != nil {
		return Operation{}, false, err
	}
	defer tx.Rollback()
	var desired, phase string
	if err := tx.QueryRow(`SELECT desired_policy_digest, phase FROM ssh_subject_bindings
		WHERE target_id = ? AND executor_id = ? AND binding = ?`, binding.TargetID, binding.ExecutorID, binding.Binding).Scan(&desired, &phase); err != nil {
		return Operation{}, false, err
	}
	if desired != binding.DesiredPolicyDigest || (!remove && phase != "desired") || (remove && phase != "retiring") {
		return Operation{}, false, ErrConflict
	}
	if !force {
		var status, previous string
		err := tx.QueryRow(`SELECT o.status, COALESCE(st.payload, '') FROM operations o
			JOIN steps st ON st.operation_id = o.id
			WHERE o.target_id = ? AND o.executor_id = ? AND o.type = ?
			AND json_valid(st.payload) AND json_extract(st.payload, '$.binding') = ?
			ORDER BY o.created_at DESC, o.id DESC LIMIT 1`, binding.TargetID, binding.ExecutorID, typ, binding.Binding).
			Scan(&status, &previous)
		if err == nil && status == StatusFailed && previous == string(raw) {
			return Operation{}, false, nil
		}
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return Operation{}, false, err
		}
	}
	var active int
	if err := tx.QueryRow(`SELECT COUNT(*) FROM operations WHERE target_id = ? AND executor_id = ?
		AND status IN (?, ?)`, binding.TargetID, binding.ExecutorID, StatusQueued, StatusRunning).Scan(&active); err != nil {
		return Operation{}, false, err
	}
	if active > 0 {
		return Operation{}, false, nil
	}
	id, err := newID()
	if err != nil {
		return Operation{}, false, err
	}
	created := now()
	if _, err := tx.Exec(`INSERT INTO operations (id, target_id, executor_id, type, status, created_at, updated_at)
		VALUES (?, ?, ?, ?, ?, ?, ?)`, id, binding.TargetID, binding.ExecutorID, typ, StatusQueued, created, created); err != nil {
		return Operation{}, false, err
	}
	if _, err := tx.Exec(`INSERT INTO steps (operation_id, step_key, status, payload)
		VALUES (?, 'execute', ?, ?)`, id, StatusQueued, string(raw)); err != nil {
		return Operation{}, false, err
	}
	if err := tx.Commit(); err != nil {
		return Operation{}, false, err
	}
	op := Operation{ID: id, TargetID: binding.TargetID, ExecutorID: binding.ExecutorID,
		Type: typ, Status: StatusQueued, CreatedAt: created, UpdatedAt: created,
		Step: Step{OperationID: id, StepKey: "execute", Type: typ, Status: StatusQueued, Payload: string(raw)}}
	return op, true, nil
}

func (s *Store) SSHCredentialAuthorized(targetID, executorID, binding, owner, digest string) bool {
	desired, err := s.DesiredSSHSubjectBindings()
	if err != nil {
		return false
	}
	wanted := false
	for _, ref := range desired {
		if ref.TargetID == targetID && ref.ExecutorID == executorID && ref.Binding == binding && ref.Owner == owner {
			wanted = true
			break
		}
	}
	if !wanted {
		return false
	}
	stored, err := s.SSHSubjectBinding(targetID, executorID, binding)
	return err == nil && stored.Phase != "retiring" && stored.Phase != "removed" &&
		stored.Owner == owner && stored.DesiredPolicyDigest == digest
}

func (s *Store) RecordSSHCredentialObservation(targetID, executorID string, observed SSHCredentialObservation) error {
	if observed.Binding != contract.BindingSSHInfraAdmin && observed.Binding != contract.BindingSSHComputerUse &&
		observed.Binding != contract.BindingSSHPersonal {
		return errors.New("unsupported SSH credential observation")
	}
	result, err := s.db.Exec(`UPDATE ssh_subject_bindings SET observed_policy_digest = ?,
		key_fingerprint = ?, ca_fingerprint = ?, serial = ?, key_id = ?, principal = ?, permissions = ?, valid_after = ?, valid_before = ?,
		materialized_path = ?, updated_at = ? WHERE target_id = ? AND executor_id = ?
		AND binding = ? AND phase != 'removed'`, observed.PolicyDigest, observed.KeyFingerprint,
		observed.CAFingerprint, observed.Serial, observed.KeyID, observed.Principal, observed.Permissions,
		observed.ValidAfter, observed.ValidBefore,
		observed.MaterializedPath, now(), targetID, executorID, observed.Binding)
	if err != nil {
		return err
	}
	return oneRow(result)
}

func canonicalSSHCredentialResult(tx *sql.Tx, operationID, status, result string) (string, error) {
	var typ, payload string
	err := tx.QueryRow(`SELECT o.type, COALESCE(s.payload, '') FROM operations o
		JOIN steps s ON s.operation_id = o.id WHERE o.id = ?`, operationID).Scan(&typ, &payload)
	if err != nil || (typ != OpSSHCredentialMaterialize && typ != OpSSHCredentialRemove) {
		return result, err
	}
	var requested SSHCredentialStep
	if err := decodeStrictJSON(payload, &requested); err != nil {
		return "", fmt.Errorf("%w: SSH credential request is not valid", ErrInvalidResult)
	}
	reported := SSHCredentialResult{Binding: requested.Binding, PolicyDigest: requested.PolicyDigest}
	if status == StatusSucceeded {
		reported = SSHCredentialResult{}
		if err := decodeStrictJSON(result, &reported); err != nil {
			return "", fmt.Errorf("%w: SSH credential result is not valid readback", ErrInvalidResult)
		}
		principal, permissions := sshCredentialContract(requested.Binding, requested.Owner, reported.KeyID)
		if reported.Binding != requested.Binding || reported.PolicyDigest != requested.PolicyDigest ||
			(typ == OpSSHCredentialMaterialize && (reported.Removed || reported.KeyFingerprint == "" ||
				reported.CAFingerprint == "" || reported.Serial == "" || reported.KeyID == "" ||
				reported.Principal != principal || reported.Permissions != permissions ||
				reported.ValidBefore == "" || reported.MaterializedPath == "")) ||
			(typ == OpSSHCredentialRemove && !reported.Removed) {
			return "", fmt.Errorf("%w: SSH credential result does not match the request", ErrInvalidResult)
		}
	}
	raw, err := json.Marshal(reported)
	return string(raw), err
}

func promoteSSHCredential(tx *sql.Tx, operationID, status, result string) error {
	if status != StatusSucceeded {
		return nil
	}
	var typ string
	if err := tx.QueryRow(`SELECT type FROM operations WHERE id = ?`, operationID).Scan(&typ); err != nil {
		return err
	}
	if typ != OpSSHCredentialMaterialize && typ != OpSSHCredentialRemove {
		return nil
	}
	var reported SSHCredentialResult
	if err := json.Unmarshal([]byte(result), &reported); err != nil {
		return err
	}
	if typ == OpSSHCredentialRemove {
		_, err := tx.Exec(`UPDATE ssh_subject_bindings SET phase = 'removed', removed_at = ?, updated_at = ?
			WHERE target_id = (SELECT target_id FROM operations WHERE id = ?)
			AND executor_id = (SELECT executor_id FROM operations WHERE id = ?) AND binding = ? AND phase = 'retiring'`,
			now(), now(), operationID, operationID, reported.Binding)
		return err
	}
	_, err := tx.Exec(`UPDATE ssh_subject_bindings SET live_policy_digest = ?, observed_policy_digest = ?,
		key_fingerprint = ?, ca_fingerprint = ?, serial = ?, key_id = ?, principal = ?, permissions = ?, valid_after = ?, valid_before = ?,
		materialized_path = ?, phase = 'live', removed_at = NULL, updated_at = ?
		WHERE target_id = (SELECT target_id FROM operations WHERE id = ?)
		AND executor_id = (SELECT executor_id FROM operations WHERE id = ?) AND binding = ?
		AND desired_policy_digest = ? AND phase = 'desired'`, reported.PolicyDigest,
		reported.PolicyDigest, reported.KeyFingerprint, reported.CAFingerprint, reported.Serial,
		reported.KeyID, reported.Principal, reported.Permissions, reported.ValidAfter,
		reported.ValidBefore, reported.MaterializedPath, now(), operationID,
		operationID, reported.Binding, reported.PolicyDigest)
	return err
}

func sshCredentialContract(binding, owner, keyID string) (string, string) {
	if binding == contract.BindingSSHPersonal {
		return contract.PersonalSSHPrincipal(owner, keyID), "permit-pty"
	}
	return sshCredentialPrincipal(binding, owner), sshCredentialPermissions(binding, owner)
}

func sshCredentialPrincipal(binding, owner string) string {
	if binding == contract.BindingSSHComputerUse && contract.ValidIdent(owner) == nil {
		return "nostreka-computer-use-" + owner
	}
	return "nostreka-infra-admin"
}

func sshCredentialPermissions(binding, owner string) string {
	if binding == contract.BindingSSHComputerUse && contract.ValidIdent(owner) == nil {
		return "restricted"
	}
	return "permit-port-forwarding,permit-pty"
}
