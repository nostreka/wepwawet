package store

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
)

const (
	OpInstallationSecretsMaterialize = "installation-secrets.materialize"
	OpInstallationSecretsRemove      = "installation-secrets.remove"
)

// InstallationSecretRequest is one alias an executor must select: the logical
// secret, its authority instance and generation. Value is attached only to the
// payload the machine API delivers to the owning executor; the stored step
// never has it.
type InstallationSecretRequest struct {
	Secret        string `json:"secret"`
	AuthorityPath string `json:"authority_path,omitempty"`
	Generation    int    `json:"generation"`
	Value         string `json:"value,omitempty"`
}

// InstallationSecretState is the value-free identity of what one alias holds:
// which declared secret and which generation of it. Rebinding an alias to
// another secret is a change even when both are at the same generation.
type InstallationSecretState struct {
	Secret     string `json:"secret"`
	Generation int    `json:"generation"`
}

// InstallationSecretsStep is the persisted, value-free payload of one
// materialization or removal. A removal carries no aliases. Agent marks an
// agent installation, whose executor also selects its stable alias.
type InstallationSecretsStep struct {
	Deployment   string                               `json:"deployment"`
	Installation string                               `json:"installation"`
	Agent        bool                                 `json:"agent,omitempty"`
	Secrets      map[string]InstallationSecretRequest `json:"secrets,omitempty"`
}

// Selections is the alias set a step requests, alias to secret identity.
func (s InstallationSecretsStep) Selections() map[string]InstallationSecretState {
	out := make(map[string]InstallationSecretState, len(s.Secrets))
	for alias, request := range s.Secrets {
		out[alias] = InstallationSecretState{Secret: request.Secret, Generation: request.Generation}
	}
	return out
}

// InstallationSecretsResult is sanitized executor readback: the local
// generation directory it selected and the identity of every alias inside it.
// A superseded result marks a queued request the controller withdrew before
// any executor claimed it.
type InstallationSecretsResult struct {
	Generation int                                `json:"generation,omitempty"`
	Secrets    map[string]InstallationSecretState `json:"secrets,omitempty"`
	Removed    bool                               `json:"removed,omitempty"`
	Superseded bool                               `json:"superseded,omitempty"`
}

// InstallationSecrets is the value-free delivery state of one installation's
// credential directory. A row exists only after a successful materialization.
type InstallationSecrets struct {
	Deployment     string
	Installation   string
	TargetID       string
	ExecutorID     string
	LiveSecrets    map[string]InstallationSecretState
	LiveGeneration int
	UpdatedAt      string
}

func (s *Store) InstallationSecrets() ([]InstallationSecrets, error) {
	rows, err := s.db.Query(`SELECT deployment, installation, target_id, executor_id, live_secrets,
		live_generation, updated_at FROM installation_secrets ORDER BY deployment, installation`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []InstallationSecrets
	for rows.Next() {
		var row InstallationSecrets
		var live string
		if err := rows.Scan(&row.Deployment, &row.Installation, &row.TargetID, &row.ExecutorID,
			&live, &row.LiveGeneration, &row.UpdatedAt); err != nil {
			return nil, err
		}
		if err := json.Unmarshal([]byte(live), &row.LiveSecrets); err != nil {
			return nil, err
		}
		out = append(out, row)
	}
	return out, rows.Err()
}

// QueueInstallationSecretsOperation queues one delivery or removal on the
// exact executor lane. A still-queued request for the same installation that
// differs from this one is superseded first, so an executor returning from
// downtime never materializes a withdrawn alias. It skips silently while the
// lane is busy and, unless forced, when the identical request already failed.
func (s *Store) QueueInstallationSecretsOperation(targetID, executorID string, step InstallationSecretsStep,
	remove, force bool) (Operation, bool, error) {
	typ := OpInstallationSecretsMaterialize
	if remove {
		typ = OpInstallationSecretsRemove
		step.Secrets = nil
	}
	for alias, request := range step.Secrets {
		if request.Value != "" {
			return Operation{}, false, fmt.Errorf("installation secret %s must not carry a value", alias)
		}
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
	if err := supersedeQueuedInstallationSecrets(tx, targetID, executorID, step.Deployment, step.Installation,
		typ, string(payload)); err != nil {
		return Operation{}, false, err
	}
	if !force {
		var status, previous string
		err := tx.QueryRow(`SELECT o.status, COALESCE(st.payload, '') FROM operations o
			JOIN steps st ON st.operation_id = o.id
			WHERE o.target_id = ? AND o.executor_id = ? AND o.type = ?
			AND json_extract(st.payload, '$.deployment') = ? AND json_extract(st.payload, '$.installation') = ?
			AND json_extract(st.result, '$.superseded') IS NOT 1
			ORDER BY o.created_at DESC, o.id DESC LIMIT 1`, targetID, executorID, typ,
			step.Deployment, step.Installation).Scan(&status, &previous)
		if err == nil && status == StatusFailed && previous == string(payload) {
			// The identical request already failed; nothing new is queued, but
			// the supersession above must still land.
			return Operation{}, false, tx.Commit()
		}
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return Operation{}, false, err
		}
	}
	var active int
	if err := tx.QueryRow(`SELECT COUNT(*) FROM operations WHERE target_id = ? AND executor_id = ?
		AND status IN (?, ?)`, targetID, executorID, StatusQueued, StatusRunning).Scan(&active); err != nil {
		return Operation{}, false, err
	}
	if active > 0 {
		return Operation{}, false, tx.Commit()
	}
	id, err := newID()
	if err != nil {
		return Operation{}, false, err
	}
	created := now()
	if _, err := tx.Exec(`INSERT INTO operations (id, target_id, executor_id, type, status, created_at, updated_at)
		VALUES (?, ?, ?, ?, ?, ?, ?)`, id, targetID, executorID, typ, StatusQueued, created, created); err != nil {
		return Operation{}, false, err
	}
	if _, err := tx.Exec(`INSERT INTO steps (operation_id, step_key, status, payload)
		VALUES (?, 'execute', ?, ?)`, id, StatusQueued, string(payload)); err != nil {
		return Operation{}, false, err
	}
	op := Operation{ID: id, TargetID: targetID, ExecutorID: executorID, Type: typ,
		Status: StatusQueued, CreatedAt: created, UpdatedAt: created,
		Step: Step{OperationID: id, StepKey: "execute", Type: typ, Status: StatusQueued, Payload: string(payload)}}
	if err := tx.Commit(); err != nil {
		return Operation{}, false, err
	}
	return op, true, nil
}

// QueuedInstallationSecretsRequest is one installation-secrets step nobody has
// claimed yet, keyed by the lane it waits in.
type QueuedInstallationSecretsRequest struct {
	OperationID  string
	TargetID     string
	ExecutorID   string
	Deployment   string
	Installation string
}

// QueuedInstallationSecretsRequests lists every unclaimed installation-secrets
// step across all executor lanes, so the controller can withdraw requests whose
// installation no longer has desired or live state to be walked from.
func (s *Store) QueuedInstallationSecretsRequests() ([]QueuedInstallationSecretsRequest, error) {
	rows, err := s.db.Query(`SELECT o.id, o.target_id, o.executor_id,
		json_extract(st.payload, '$.deployment'), json_extract(st.payload, '$.installation')
		FROM operations o JOIN steps st ON st.operation_id = o.id
		WHERE o.type IN (?, ?) AND o.status = ? ORDER BY o.created_at`,
		OpInstallationSecretsMaterialize, OpInstallationSecretsRemove, StatusQueued)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []QueuedInstallationSecretsRequest
	for rows.Next() {
		var request QueuedInstallationSecretsRequest
		if err := rows.Scan(&request.OperationID, &request.TargetID, &request.ExecutorID,
			&request.Deployment, &request.Installation); err != nil {
			return nil, err
		}
		out = append(out, request)
	}
	return out, rows.Err()
}

// SupersedeQueuedInstallationSecrets withdraws every still-queued request for
// one installation. The controller calls it when live state already matches
// desired state, so nothing stale waits for a returning executor.
func (s *Store) SupersedeQueuedInstallationSecrets(targetID, executorID, deployment, installation string) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err := supersedeQueuedInstallationSecrets(tx, targetID, executorID, deployment, installation, "", ""); err != nil {
		return err
	}
	return tx.Commit()
}

// supersedeQueuedInstallationSecrets fails, with a superseded result, every
// queued installation-secrets step of one installation except an identical
// keep request. A running step is already in the executor's hands and is left
// to report; the next reconciliation converges from its readback.
func supersedeQueuedInstallationSecrets(tx *sql.Tx, targetID, executorID, deployment, installation,
	keepType, keepPayload string) error {
	rows, err := tx.Query(`SELECT o.id, o.type, COALESCE(st.payload, '') FROM operations o
		JOIN steps st ON st.operation_id = o.id
		WHERE o.target_id = ? AND o.executor_id = ? AND o.type IN (?, ?) AND o.status = ?
		AND json_extract(st.payload, '$.deployment') = ? AND json_extract(st.payload, '$.installation') = ?`,
		targetID, executorID, OpInstallationSecretsMaterialize, OpInstallationSecretsRemove, StatusQueued,
		deployment, installation)
	if err != nil {
		return err
	}
	var stale []string
	for rows.Next() {
		var id, typ, payload string
		if err := rows.Scan(&id, &typ, &payload); err != nil {
			rows.Close()
			return err
		}
		if typ == keepType && payload == keepPayload {
			continue
		}
		stale = append(stale, id)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	superseded, err := json.Marshal(InstallationSecretsResult{Superseded: true})
	if err != nil {
		return err
	}
	for _, id := range stale {
		completed := now()
		if _, err := tx.Exec(`UPDATE steps SET status = ?, result = ?, completed_at = ?
			WHERE operation_id = ? AND status = ?`, StatusFailed, string(superseded), completed, id, StatusQueued); err != nil {
			return err
		}
		if _, err := tx.Exec(`UPDATE operations SET status = ?, updated_at = ? WHERE id = ? AND status = ?`,
			StatusFailed, completed, id, StatusQueued); err != nil {
			return err
		}
	}
	return nil
}

// canonicalInstallationSecretsResult replaces whatever an executor reported
// with a value-free result derived from the request. A failure keeps only the
// requested identities; a success must be exact readback of that request.
func canonicalInstallationSecretsResult(tx *sql.Tx, operationID, status, result string) (string, error) {
	var typ, payload string
	err := tx.QueryRow(`SELECT o.type, COALESCE(s.payload, '') FROM operations o
		JOIN steps s ON s.operation_id = o.id WHERE o.id = ?`, operationID).Scan(&typ, &payload)
	if err != nil || (typ != OpInstallationSecretsMaterialize && typ != OpInstallationSecretsRemove) {
		return result, err
	}
	var requested InstallationSecretsStep
	if err := decodeStrictJSON(payload, &requested); err != nil {
		return "", fmt.Errorf("%w: installation secrets request is not valid", ErrInvalidResult)
	}
	reported := InstallationSecretsResult{Removed: typ == OpInstallationSecretsRemove}
	if typ == OpInstallationSecretsMaterialize {
		reported.Secrets = requested.Selections()
	}
	if status == StatusSucceeded {
		reported = InstallationSecretsResult{}
		if err := decodeStrictJSON(result, &reported); err != nil {
			return "", fmt.Errorf("%w: installation secrets result is not valid readback", ErrInvalidResult)
		}
		switch {
		case reported.Superseded:
			return "", fmt.Errorf("%w: an executor cannot report a superseded request", ErrInvalidResult)
		case typ == OpInstallationSecretsRemove && (!reported.Removed || reported.Generation != 0 || len(reported.Secrets) != 0):
			return "", fmt.Errorf("%w: installation secrets removal readback does not match the request", ErrInvalidResult)
		case typ == OpInstallationSecretsMaterialize && (reported.Removed || reported.Generation <= 0 ||
			!maps.Equal(reported.Secrets, requested.Selections())):
			return "", fmt.Errorf("%w: installation secrets readback does not match the request", ErrInvalidResult)
		}
	}
	canonical, err := json.Marshal(reported)
	return string(canonical), err
}

// promoteInstallationSecrets records a successful, already canonical readback:
// the selected alias identities after a materialization, or the row's removal.
func promoteInstallationSecrets(tx *sql.Tx, operationID, status, result string) error {
	if status != StatusSucceeded {
		return nil
	}
	var typ, targetID, executorID, payload string
	err := tx.QueryRow(`SELECT o.type, o.target_id, o.executor_id, COALESCE(s.payload, '') FROM operations o
		JOIN steps s ON s.operation_id = o.id WHERE o.id = ?`, operationID).
		Scan(&typ, &targetID, &executorID, &payload)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrNotFound
	}
	if err != nil || (typ != OpInstallationSecretsMaterialize && typ != OpInstallationSecretsRemove) {
		return err
	}
	var requested InstallationSecretsStep
	var reported InstallationSecretsResult
	if json.Unmarshal([]byte(payload), &requested) != nil || json.Unmarshal([]byte(result), &reported) != nil {
		return fmt.Errorf("%w: installation secrets result is not valid readback", ErrInvalidResult)
	}
	if typ == OpInstallationSecretsRemove {
		_, err = tx.Exec(`DELETE FROM installation_secrets WHERE deployment = ? AND installation = ?`,
			requested.Deployment, requested.Installation)
		return err
	}
	live, err := json.Marshal(reported.Secrets)
	if err != nil {
		return err
	}
	_, err = tx.Exec(`INSERT INTO installation_secrets
		(deployment, installation, target_id, executor_id, live_secrets, live_generation, updated_at)
		VALUES (?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT (deployment, installation) DO UPDATE SET
			target_id = excluded.target_id, executor_id = excluded.executor_id,
			live_secrets = excluded.live_secrets, live_generation = excluded.live_generation,
			updated_at = excluded.updated_at`,
		requested.Deployment, requested.Installation, targetID, executorID, string(live),
		reported.Generation, now())
	return err
}

// installationSecretDelivered reports whether any installation still holds, or
// has a pending request naming, the given secret. Declaration removal must
// wait for that material to be withdrawn, exactly as it waits for units.
func installationSecretDelivered(q querier, deployment, secretID string) (bool, error) {
	var live int
	if err := q.QueryRow(`SELECT COUNT(*) FROM installation_secrets, json_each(installation_secrets.live_secrets) held
		WHERE installation_secrets.deployment = ? AND json_extract(held.value, '$.secret') = ?`,
		deployment, secretID).Scan(&live); err != nil {
		return false, err
	}
	if live > 0 {
		return true, nil
	}
	var pending int
	if err := q.QueryRow(`SELECT COUNT(*) FROM operations o JOIN steps st ON st.operation_id = o.id,
		json_each(st.payload, '$.secrets') requested
		WHERE o.type = ? AND o.status IN (?, ?) AND json_extract(st.payload, '$.deployment') = ?
		AND json_extract(requested.value, '$.secret') = ?`,
		OpInstallationSecretsMaterialize, StatusQueued, StatusRunning, deployment, secretID).Scan(&pending); err != nil {
		return false, err
	}
	return pending > 0, nil
}
