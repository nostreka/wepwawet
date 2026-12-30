package store

import (
	"bytes"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sort"
	"time"
)

const (
	OpSubjectBindingMaterialize = "subject-binding.materialize"
	OpSubjectBindingRemove      = "subject-binding.remove"
)

// SubjectBindingRef is one executor-owned binding and its active declaration
// count. Several installations on one OS subject may share this identity.
type SubjectBindingRef struct {
	TargetID   string
	ExecutorID string
	Binding    string
	Owner      string
	// Account is the OneDev account approved for the executor, empty when none is.
	Account   string
	Consumers int
}

// SubjectBinding is value-free ownership and delivery state for one generated
// executor credential. The token value remains in the authority.
type SubjectBinding struct {
	TargetID                 string
	ExecutorID               string
	Binding                  string
	AuthorityPath            string
	AuthorityVersion         int
	LiveVersion              int
	TokenID                  int64
	TokenName                string
	Sequence                 int
	Phase                    string
	PendingTokenID           sql.NullInt64
	PendingTokenName         string
	PreviousTokenID          sql.NullInt64
	PreviousAuthorityVersion sql.NullInt64
	// Issuer, PendingIssuer and PreviousIssuer name the account behind each
	// generation. A generation is only ever revoked through its own issuer.
	Issuer         string
	PendingIssuer  string
	PreviousIssuer string
	RevokedAt      sql.NullString
	RemovedAt      sql.NullString
	CreatedAt      string
	UpdatedAt      string
}

func (b SubjectBinding) State() string {
	if b.Phase != "" {
		return b.Phase
	}
	if b.PreviousTokenID.Valid {
		return "rotating"
	}
	if b.RevokedAt.Valid {
		return "retiring"
	}
	if b.AuthorityVersion > 0 && b.LiveVersion == b.AuthorityVersion {
		return "live"
	}
	return "materializing"
}

func (b SubjectBinding) ExactlyLive() bool {
	return b.State() == "live"
}

// AcquireSubjectBindingController serializes provider and authority mutations
// across the server reconciler and operator CLI. The lease recovers from a
// killed process; normal callers release it immediately.
func (s *Store) AcquireSubjectBindingController() (func(), error) {
	holder, err := newID()
	if err != nil {
		return nil, err
	}
	nowAt := time.Now().UTC()
	result, err := s.db.Exec(`UPDATE subject_binding_controller_lock SET holder = ?, expires_at = ?
		WHERE id = 1 AND (holder = '' OR expires_at < ?)`, holder,
		nowAt.Add(3*time.Minute).Format(time.RFC3339Nano), nowAt.Format(time.RFC3339Nano))
	if err != nil {
		return nil, err
	}
	if changed, _ := result.RowsAffected(); changed != 1 {
		return nil, ErrBusy
	}
	return func() {
		_, _ = s.db.Exec(`UPDATE subject_binding_controller_lock SET holder = '', expires_at = ''
			WHERE id = 1 AND holder = ?`, holder)
	}, nil
}

// SubjectBindingStep is persisted without Value. The machine API attaches
// Value only while delivering the exact generation to its owning executor.
type SubjectBindingStep struct {
	Binding       string `json:"binding"`
	AuthorityPath string `json:"authority_path,omitempty"`
	Generation    int    `json:"generation,omitempty"`
	Value         string `json:"value,omitempty"`
}

// SubjectBindingResult is sanitized executor readback.
type SubjectBindingResult struct {
	Binding    string `json:"binding"`
	Generation int    `json:"generation,omitempty"`
	Removed    bool   `json:"removed,omitempty"`
}

// DesiredSubjectBindings derives one credential per enrolled OS subject from
// every active installation declaration.
func (s *Store) DesiredSubjectBindings() ([]SubjectBindingRef, error) {
	installations, err := s.Installations()
	if err != nil {
		return nil, err
	}
	byKey := map[string]*SubjectBindingRef{}
	for _, installation := range installations {
		if installation.State != InstallationActive {
			continue
		}
		executor, err := s.ExecutorByID(installation.TargetID, installation.ExecutorID)
		if errors.Is(err, ErrNotFound) {
			continue
		}
		if err != nil {
			return nil, err
		}
		requiredCapability := CapabilityAgentInstallation
		if installation.Application != "" {
			requiredCapability = CapabilityHostApplication
		}
		if !executor.EnrolledAt.Valid || !executor.Has(requiredCapability) {
			continue
		}
		for _, binding := range installation.RequestedBindings {
			key := installation.TargetID + "\x00" + installation.ExecutorID + "\x00" + binding
			if byKey[key] == nil {
				byKey[key] = &SubjectBindingRef{
					TargetID: installation.TargetID, ExecutorID: installation.ExecutorID, Binding: binding,
					Account: executor.OneDevAccount,
				}
			}
			byKey[key].Consumers++
		}
	}
	out := make([]SubjectBindingRef, 0, len(byKey))
	for _, binding := range byKey {
		out = append(out, *binding)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].TargetID != out[j].TargetID {
			return out[i].TargetID < out[j].TargetID
		}
		if out[i].ExecutorID != out[j].ExecutorID {
			return out[i].ExecutorID < out[j].ExecutorID
		}
		return out[i].Binding < out[j].Binding
	})
	return out, nil
}

func (s *Store) SubjectBindings() ([]SubjectBinding, error) {
	rows, err := s.db.Query(`SELECT target_id, executor_id, binding, authority_path,
		authority_version, live_version, token_id, token_name, sequence, phase,
		pending_token_id, pending_token_name, previous_token_id,
		previous_authority_version, issuer, pending_issuer, previous_issuer,
		revoked_at, removed_at, created_at, updated_at
		FROM subject_bindings ORDER BY target_id, executor_id, binding`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []SubjectBinding
	for rows.Next() {
		var binding SubjectBinding
		if err := rows.Scan(&binding.TargetID, &binding.ExecutorID, &binding.Binding,
			&binding.AuthorityPath, &binding.AuthorityVersion, &binding.LiveVersion,
			&binding.TokenID, &binding.TokenName, &binding.Sequence, &binding.Phase,
			&binding.PendingTokenID, &binding.PendingTokenName,
			&binding.PreviousTokenID, &binding.PreviousAuthorityVersion,
			&binding.Issuer, &binding.PendingIssuer, &binding.PreviousIssuer,
			&binding.RevokedAt, &binding.RemovedAt, &binding.CreatedAt, &binding.UpdatedAt); err != nil {
			return nil, err
		}
		out = append(out, binding)
	}
	return out, rows.Err()
}

func (s *Store) SubjectBinding(targetID, executorID, name string) (SubjectBinding, error) {
	var binding SubjectBinding
	err := s.db.QueryRow(`SELECT target_id, executor_id, binding, authority_path,
		authority_version, live_version, token_id, token_name, sequence, phase,
		pending_token_id, pending_token_name, previous_token_id,
		previous_authority_version, issuer, pending_issuer, previous_issuer,
		revoked_at, removed_at, created_at, updated_at
		FROM subject_bindings WHERE target_id = ? AND executor_id = ? AND binding = ?`,
		targetID, executorID, name).Scan(&binding.TargetID, &binding.ExecutorID, &binding.Binding,
		&binding.AuthorityPath, &binding.AuthorityVersion, &binding.LiveVersion,
		&binding.TokenID, &binding.TokenName, &binding.Sequence, &binding.Phase,
		&binding.PendingTokenID, &binding.PendingTokenName,
		&binding.PreviousTokenID, &binding.PreviousAuthorityVersion,
		&binding.Issuer, &binding.PendingIssuer, &binding.PreviousIssuer,
		&binding.RevokedAt, &binding.RemovedAt, &binding.CreatedAt, &binding.UpdatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return SubjectBinding{}, ErrNotFound
	}
	return binding, err
}

func (s *Store) CreateSubjectBinding(binding SubjectBinding) error {
	if binding.Sequence == 0 {
		binding.Sequence = 1
	}
	_, err := s.db.Exec(`INSERT INTO subject_bindings
		(target_id, executor_id, binding, authority_path, authority_version, token_id,
		token_name, sequence, phase, issuer, created_at, updated_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`, binding.TargetID, binding.ExecutorID,
		binding.Binding, binding.AuthorityPath, binding.AuthorityVersion, binding.TokenID,
		binding.TokenName, binding.Sequence, binding.Phase, binding.Issuer, now(), now())
	return err
}

// RecordSubjectBindingIssuers stores the verified issuers of a credential that
// predates per-executor accounts. With approve, an executor that has no account
// yet keeps the one that already issued its working credential.
func (s *Store) RecordSubjectBindingIssuers(binding SubjectBinding, approve bool) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	result, err := tx.Exec(`UPDATE subject_bindings SET issuer = ?, pending_issuer = ?,
		previous_issuer = ?, updated_at = ?
		WHERE target_id = ? AND executor_id = ? AND binding = ? AND issuer = ''`,
		binding.Issuer, binding.PendingIssuer, binding.PreviousIssuer, now(),
		binding.TargetID, binding.ExecutorID, binding.Binding)
	if err != nil {
		return err
	}
	if err := oneRow(result); err != nil {
		return err
	}
	if approve {
		if _, err := tx.Exec(`UPDATE executors SET onedev_account = ?
			WHERE target_id = ? AND id = ? AND onedev_account = ''`,
			binding.Issuer, binding.TargetID, binding.ExecutorID); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func (s *Store) CompleteSubjectBindingIssue(targetID, executorID, name string, tokenID int64, version int) error {
	result, err := s.db.Exec(`UPDATE subject_bindings SET authority_version = ?, token_id = ?, phase = '', updated_at = ?
		WHERE target_id = ? AND executor_id = ? AND binding = ? AND phase = 'issuing'
		AND (token_id = 0 OR token_id = ?) AND authority_version = 0`,
		version, tokenID, now(), targetID, executorID, name, tokenID)
	if err != nil {
		return err
	}
	return oneRow(result)
}

func (s *Store) BeginSubjectBindingRotation(targetID, executorID, name, tokenName, issuer string) (SubjectBinding, error) {
	result, err := s.db.Exec(`UPDATE subject_bindings SET phase = 'rotating',
		pending_token_name = ?, pending_token_id = NULL, pending_issuer = ?, updated_at = ?
		WHERE target_id = ? AND executor_id = ? AND binding = ? AND phase = ''
		AND previous_token_id IS NULL AND revoked_at IS NULL`, tokenName, issuer, now(), targetID, executorID, name)
	if err != nil {
		return SubjectBinding{}, err
	}
	if changed, _ := result.RowsAffected(); changed != 1 {
		return SubjectBinding{}, ErrConflict
	}
	return s.SubjectBinding(targetID, executorID, name)
}

func (s *Store) CompleteSubjectBindingRotation(targetID, executorID, name string,
	tokenID int64, authorityVersion int) error {
	result, err := s.db.Exec(`UPDATE subject_bindings SET
		previous_token_id = token_id, previous_authority_version = authority_version,
		previous_issuer = issuer, issuer = pending_issuer, pending_issuer = '',
		token_id = ?, token_name = pending_token_name, sequence = sequence + 1,
		authority_version = ?, pending_token_id = NULL, pending_token_name = '', phase = '', updated_at = ?
		WHERE target_id = ? AND executor_id = ? AND binding = ? AND phase = 'rotating'
		AND (pending_token_id IS NULL OR pending_token_id = ?)`,
		tokenID, authorityVersion, now(), targetID, executorID, name, tokenID)
	if err != nil {
		return err
	}
	return oneRow(result)
}

func (s *Store) BeginSubjectBindingRetirement(targetID, executorID, name string) (SubjectBinding, error) {
	result, err := s.db.Exec(`UPDATE subject_bindings SET phase = 'retiring', updated_at = ?
		WHERE target_id = ? AND executor_id = ? AND binding = ? AND phase != 'retiring' AND revoked_at IS NULL`,
		now(), targetID, executorID, name)
	if err != nil {
		return SubjectBinding{}, err
	}
	if changed, _ := result.RowsAffected(); changed != 1 {
		return SubjectBinding{}, ErrConflict
	}
	return s.SubjectBinding(targetID, executorID, name)
}

func (s *Store) ClearPreviousSubjectBinding(targetID, executorID, name string) error {
	_, err := s.db.Exec(`UPDATE subject_bindings SET previous_token_id = NULL,
		previous_authority_version = NULL, previous_issuer = '', updated_at = ?
		WHERE target_id = ? AND executor_id = ? AND binding = ?`, now(), targetID, executorID, name)
	return err
}

func (s *Store) MarkSubjectBindingRevoked(targetID, executorID, name string) error {
	_, err := s.db.Exec(`UPDATE subject_bindings SET revoked_at = COALESCE(revoked_at, ?), updated_at = ?
		WHERE target_id = ? AND executor_id = ? AND binding = ? AND phase = 'retiring'`,
		now(), now(), targetID, executorID, name)
	return err
}

func (s *Store) MarkSubjectBindingRemoved(targetID, executorID, name string) error {
	_, err := s.db.Exec(`UPDATE subject_bindings SET removed_at = COALESCE(removed_at, ?), updated_at = ?
		WHERE target_id = ? AND executor_id = ? AND binding = ? AND phase = 'retiring'
		AND revoked_at IS NOT NULL`, now(), now(), targetID, executorID, name)
	return err
}

func (s *Store) DeleteSubjectBinding(targetID, executorID, name string) error {
	_, err := s.db.Exec(`DELETE FROM subject_bindings
		WHERE target_id = ? AND executor_id = ? AND binding = ? AND revoked_at IS NOT NULL AND removed_at IS NOT NULL`,
		targetID, executorID, name)
	return err
}

// QueueSubjectBindingOperation queues one exact value-free generation unless
// the same attempt already failed. A forced operator retry may repeat it.
func (s *Store) QueueSubjectBindingOperation(binding SubjectBinding, remove, force bool) (Operation, bool, error) {
	typ := OpSubjectBindingMaterialize
	step := SubjectBindingStep{Binding: binding.Binding, AuthorityPath: binding.AuthorityPath,
		Generation: binding.AuthorityVersion}
	if remove {
		typ = OpSubjectBindingRemove
		step.AuthorityPath = ""
	}
	payload, err := json.Marshal(step)
	if err != nil {
		return Operation{}, false, err
	}
	tx, err := s.db.Begin()
	if err != nil {
		return Operation{}, false, err
	}
	defer tx.Rollback()
	var version int
	var phase string
	var revoked sql.NullString
	err = tx.QueryRow(`SELECT authority_version, phase, revoked_at FROM subject_bindings
		WHERE target_id = ? AND executor_id = ? AND binding = ?`, binding.TargetID,
		binding.ExecutorID, binding.Binding).Scan(&version, &phase, &revoked)
	if err != nil {
		return Operation{}, false, err
	}
	if version != binding.AuthorityVersion || (!remove && (phase != "" || revoked.Valid)) ||
		(remove && (phase != "retiring" || !revoked.Valid)) {
		return Operation{}, false, ErrConflict
	}
	if !force {
		var status, previous string
		err := tx.QueryRow(`SELECT o.status, COALESCE(st.payload, '') FROM operations o
			JOIN steps st ON st.operation_id = o.id
			WHERE o.target_id = ? AND o.executor_id = ? AND o.type = ?
			ORDER BY o.created_at DESC, o.id DESC LIMIT 1`, binding.TargetID, binding.ExecutorID, typ).
			Scan(&status, &previous)
		if err == nil && status == StatusFailed && previous == string(payload) {
			return Operation{}, false, nil
		}
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return Operation{}, false, err
		}
	}
	var active int
	if err := tx.QueryRow(`SELECT COUNT(*) FROM operations WHERE target_id = ? AND executor_id = ?
		AND status IN (?, ?)`, binding.TargetID, binding.ExecutorID, StatusQueued, StatusRunning).
		Scan(&active); err != nil {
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
		VALUES (?, ?, ?, ?, ?, ?, ?)`, id, binding.TargetID, binding.ExecutorID, typ,
		StatusQueued, created, created); err != nil {
		return Operation{}, false, err
	}
	if _, err := tx.Exec(`INSERT INTO steps (operation_id, step_key, status, payload)
		VALUES (?, 'execute', ?, ?)`, id, StatusQueued, string(payload)); err != nil {
		return Operation{}, false, err
	}
	op := Operation{ID: id, TargetID: binding.TargetID, ExecutorID: binding.ExecutorID, Type: typ,
		Status: StatusQueued, CreatedAt: created, UpdatedAt: created,
		Step: Step{OperationID: id, StepKey: "execute", Type: typ, Status: StatusQueued, Payload: string(payload)}}
	if err := tx.Commit(); err != nil {
		return Operation{}, false, err
	}
	return op, true, nil
}

// ActiveSubjectBindingMaterialization reports whether the exact executor lane
// still has queued or delivered work that may need the authority generation.
func (s *Store) ActiveSubjectBindingMaterialization(targetID, executorID, name string) (bool, error) {
	rows, err := s.db.Query(`SELECT COALESCE(st.payload, '') FROM operations o
		JOIN steps st ON st.operation_id = o.id
		WHERE o.target_id = ? AND o.executor_id = ? AND o.type = ?
		AND o.status IN (?, ?)`, targetID, executorID, OpSubjectBindingMaterialize,
		StatusQueued, StatusRunning)
	if err != nil {
		return false, err
	}
	defer rows.Close()
	for rows.Next() {
		var payload string
		if err := rows.Scan(&payload); err != nil {
			return false, err
		}
		var step SubjectBindingStep
		if json.Unmarshal([]byte(payload), &step) == nil && step.Binding == name {
			return true, nil
		}
	}
	return false, rows.Err()
}

func canonicalSubjectBindingResult(tx *sql.Tx, operationID, status, result string) (string, error) {
	var typ, payload string
	err := tx.QueryRow(`SELECT o.type, COALESCE(s.payload, '') FROM operations o
		JOIN steps s ON s.operation_id = o.id WHERE o.id = ?`, operationID).Scan(&typ, &payload)
	if err != nil || (typ != OpSubjectBindingMaterialize && typ != OpSubjectBindingRemove) {
		return result, err
	}
	var requested SubjectBindingStep
	if err := decodeStrictJSON(payload, &requested); err != nil {
		return "", fmt.Errorf("%w: subject binding request is not valid", ErrInvalidResult)
	}
	reported := SubjectBindingResult{Binding: requested.Binding, Generation: requested.Generation}
	if status == StatusSucceeded {
		reported = SubjectBindingResult{}
		if err := decodeStrictJSON(result, &reported); err != nil {
			return "", fmt.Errorf("%w: subject binding result is not valid readback", ErrInvalidResult)
		}
		if reported.Binding != requested.Binding || reported.Generation != requested.Generation ||
			(typ == OpSubjectBindingMaterialize && reported.Removed) ||
			(typ == OpSubjectBindingRemove && !reported.Removed) {
			return "", fmt.Errorf("%w: subject binding result does not match the request", ErrInvalidResult)
		}
	}
	canonical, err := json.Marshal(reported)
	return string(canonical), err
}

func decodeStrictJSON(raw string, value any) error {
	decoder := json.NewDecoder(bytes.NewBufferString(raw))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(value); err != nil {
		return err
	}
	if decoder.More() {
		return errors.New("trailing JSON value")
	}
	var trailing any
	if err := decoder.Decode(&trailing); !errors.Is(err, io.EOF) {
		return errors.New("trailing JSON value")
	}
	return nil
}

func promoteSubjectBinding(tx *sql.Tx, operationID, status, result string) error {
	if status != StatusSucceeded {
		return nil
	}
	var typ, payload string
	err := tx.QueryRow(`SELECT o.type, COALESCE(s.payload, '') FROM operations o
		JOIN steps s ON s.operation_id = o.id WHERE o.id = ?`, operationID).Scan(&typ, &payload)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrNotFound
	}
	if err != nil || (typ != OpSubjectBindingMaterialize && typ != OpSubjectBindingRemove) {
		return err
	}
	var requested SubjectBindingStep
	var reported SubjectBindingResult
	if json.Unmarshal([]byte(payload), &requested) != nil || json.Unmarshal([]byte(result), &reported) != nil {
		return errors.New("subject binding result is not valid readback")
	}
	if reported.Binding != requested.Binding {
		return errors.New("subject binding result names another binding")
	}
	if typ == OpSubjectBindingMaterialize {
		if reported.Removed || reported.Generation != requested.Generation {
			return errors.New("subject binding materialization readback does not match the request")
		}
		changed, err := tx.Exec(`UPDATE subject_bindings SET live_version = ?, removed_at = NULL, updated_at = ?
			WHERE target_id = (SELECT target_id FROM operations WHERE id = ?)
			AND executor_id = (SELECT executor_id FROM operations WHERE id = ?)
			AND binding = ? AND authority_version = ?`, reported.Generation, now(), operationID,
			operationID, requested.Binding, requested.Generation)
		if err != nil {
			return err
		}
		if count, _ := changed.RowsAffected(); count != 1 {
			return fmt.Errorf("subject binding generation changed while materializing")
		}
		return nil
	}
	if !reported.Removed || reported.Generation != requested.Generation {
		return errors.New("subject binding removal readback does not match the request")
	}
	_, err = tx.Exec(`UPDATE subject_bindings SET removed_at = ?, updated_at = ?
		WHERE target_id = (SELECT target_id FROM operations WHERE id = ?)
		AND executor_id = (SELECT executor_id FROM operations WHERE id = ?)
		AND binding = ? AND authority_version = ? AND revoked_at IS NOT NULL`, now(), now(),
		operationID, operationID, requested.Binding, requested.Generation)
	return err
}
