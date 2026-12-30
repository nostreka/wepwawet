package store

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
)

// ExecutorAbandonment is what forgetting one offline executor removed.
type ExecutorAbandonment struct {
	TargetID          string
	ExecutorID        string
	Installations     []string
	Credentials       []string
	DroppedOperations []AbandonedOperation
	TargetForgotten   bool
}

type AbandonedOperation struct {
	ID     string `json:"id"`
	Type   string `json:"type"`
	Status string `json:"status"`
}

// AbandonExecutor forgets an executor whose machine is gone, when purge can
// no longer run there. Every declaration on it must already be retired and its
// provider credentials revoked; material left on the machine is not touched.
// An empty, never-enrolled target is forgotten with its last executor.
func (s *Store) AbandonExecutor(targetID, executorID string) (ExecutorAbandonment, error) {
	out := ExecutorAbandonment{TargetID: targetID, ExecutorID: executorID}
	tx, err := s.db.Begin()
	if err != nil {
		return out, err
	}
	defer tx.Rollback()

	var lastSeen sql.NullString
	err = tx.QueryRow(`SELECT last_seen_at FROM executors WHERE target_id = ? AND id = ?`,
		targetID, executorID).Scan(&lastSeen)
	if errors.Is(err, sql.ErrNoRows) {
		return out, fmt.Errorf("executor %s/%s: %w", targetID, executorID, ErrNotFound)
	}
	if err != nil {
		return out, err
	}
	if seen, ok := freshHealthTime(lastSeen, time.Now().UTC()); ok && time.Since(seen) <= currentHealthWindow {
		return out, fmt.Errorf("executor %s/%s reported at %s; only an offline executor can be abandoned",
			targetID, executorID, lastSeen.String)
	}

	refusals := []string{}
	refuse := func(query, reason string) error {
		rows, err := tx.Query(query, targetID, executorID)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var name string
			if err := rows.Scan(&name); err != nil {
				return err
			}
			refusals = append(refusals, reason+" "+name)
		}
		return rows.Err()
	}
	for _, check := range []struct{ query, reason string }{
		{`SELECT d.name || '/' || u.name FROM units u JOIN deployments d ON d.id = u.deployment_id
			WHERE u.target = ? AND u.executor_id = ?`, "unit"},
		{`SELECT d.name || '/' || i.name FROM installations i JOIN deployments d ON d.id = i.deployment_id
			WHERE i.target_id = ? AND i.executor_id = ? AND i.state != 'retired'`, "active installation"},
		{`SELECT d.name || '/' || c.name FROM credential_bindings c JOIN deployments d ON d.id = c.deployment_id
			WHERE c.target_id = ? AND c.executor_id = ? AND c.state != 'retired'`, "active credential"},
		{`SELECT binding FROM subject_bindings
			WHERE target_id = ? AND executor_id = ? AND revoked_at IS NULL`, "unrevoked subject binding"},
		{`SELECT binding FROM ssh_subject_bindings
			WHERE target_id = ? AND executor_id = ? AND phase NOT IN ('retiring', 'removed')`, "unretired SSH binding"},
		{`SELECT id || ' ' || type FROM operations
			WHERE target_id = ? AND executor_id = ? AND status = 'running'`, "running operation"},
		{`SELECT p.rotation_id FROM secret_rotation_participants p JOIN operations o ON o.id = p.operation_id
			WHERE o.target_id = ? AND o.executor_id = ? AND p.status IN ('pending', 'queued')`, "pending rotation"},
	} {
		if err := refuse(check.query, check.reason); err != nil {
			return out, err
		}
	}
	if len(refusals) != 0 {
		return out, fmt.Errorf("executor %s/%s cannot be abandoned: %s", targetID, executorID, strings.Join(refusals, "; "))
	}

	collect := func(query string) ([]string, error) {
		rows, err := tx.Query(query, targetID, executorID)
		if err != nil {
			return nil, err
		}
		defer rows.Close()
		names := []string{}
		for rows.Next() {
			var name string
			if err := rows.Scan(&name); err != nil {
				return nil, err
			}
			names = append(names, name)
		}
		return names, rows.Err()
	}
	if out.Installations, err = collect(`SELECT d.name || '/' || i.name FROM installations i
		JOIN deployments d ON d.id = i.deployment_id WHERE i.target_id = ? AND i.executor_id = ? ORDER BY 1`); err != nil {
		return out, err
	}
	if out.Credentials, err = collect(`SELECT d.name || '/' || c.name FROM credential_bindings c
		JOIN deployments d ON d.id = c.deployment_id WHERE c.target_id = ? AND c.executor_id = ? ORDER BY 1`); err != nil {
		return out, err
	}
	rows, err := tx.Query(`SELECT id, type, status FROM operations WHERE target_id = ? AND executor_id = ?
		ORDER BY created_at, id`, targetID, executorID)
	if err != nil {
		return out, err
	}
	for rows.Next() {
		var op AbandonedOperation
		if err := rows.Scan(&op.ID, &op.Type, &op.Status); err != nil {
			rows.Close()
			return out, err
		}
		out.DroppedOperations = append(out.DroppedOperations, op)
	}
	if err := rows.Close(); err != nil {
		return out, err
	}

	// The lane's history and never-delivered work go with the executor: no
	// boundary can claim them again once its identity is gone.
	for _, statement := range []string{
		`DELETE FROM steps WHERE operation_id IN (SELECT id FROM operations WHERE target_id = ? AND executor_id = ?)`,
		`DELETE FROM infra_reviews WHERE operation_id IN (SELECT id FROM operations WHERE target_id = ? AND executor_id = ?)`,
		`DELETE FROM operations WHERE target_id = ? AND executor_id = ?`,
		`DELETE FROM installation_secrets WHERE target_id = ? AND executor_id = ?`,
		`DELETE FROM installations WHERE target_id = ? AND executor_id = ?`,
		`DELETE FROM credential_bindings WHERE target_id = ? AND executor_id = ?`,
		`DELETE FROM subject_bindings WHERE target_id = ? AND executor_id = ?`,
		`DELETE FROM ssh_subject_bindings WHERE target_id = ? AND executor_id = ?`,
		`DELETE FROM enrollment_tokens WHERE target_id = ? AND executor_id = ?`,
		`DELETE FROM executors WHERE target_id = ? AND id = ?`,
	} {
		if _, err := tx.Exec(statement, targetID, executorID); err != nil {
			return out, err
		}
	}

	if out.TargetForgotten, err = forgetEmptyTarget(tx, targetID); err != nil {
		return out, err
	}

	installations, _ := json.Marshal(out.Installations)
	credentials, _ := json.Marshal(out.Credentials)
	dropped, err := json.Marshal(out.DroppedOperations)
	if err != nil {
		return out, err
	}
	if out.DroppedOperations == nil {
		dropped = []byte("[]")
	}
	if _, err := tx.Exec(`INSERT INTO executor_abandonments
		(target_id, executor_id, abandoned_at, last_seen_at, installations, credentials, dropped_operations, target_forgotten)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?)`, targetID, executorID, now(), lastSeen,
		string(installations), string(credentials), string(dropped), out.TargetForgotten); err != nil {
		return out, err
	}
	return out, tx.Commit()
}

// forgetEmptyTarget removes a target that only ever hosted user executors:
// no capabilities, no system enrollment, executors, units or operations left.
// Any other remaining reference keeps the target.
func forgetEmptyTarget(tx *sql.Tx, targetID string) (bool, error) {
	var remaining int
	err := tx.QueryRow(`SELECT
		(SELECT COUNT(*) FROM targets WHERE id = ? AND capabilities IN ('', '[]', 'null')
			AND enrolled_at IS NULL AND last_seen_at IS NULL) = 0
		OR EXISTS (SELECT 1 FROM executors WHERE target_id = ?)
		OR EXISTS (SELECT 1 FROM units WHERE target = ?)
		OR EXISTS (SELECT 1 FROM operations WHERE target_id = ?)`,
		targetID, targetID, targetID, targetID).Scan(&remaining)
	if err != nil || remaining != 0 {
		return false, err
	}
	if _, err := tx.Exec(`SAVEPOINT forget_target`); err != nil {
		return false, err
	}
	for _, statement := range []string{
		`DELETE FROM enrollment_tokens WHERE target_id = ?`,
		`DELETE FROM targets WHERE id = ?`,
	} {
		if _, err := tx.Exec(statement, targetID); err != nil {
			// A foreign key names a reference this rule does not know; keep the target.
			if _, rollback := tx.Exec(`ROLLBACK TO forget_target`); rollback != nil {
				return false, rollback
			}
			_, err = tx.Exec(`RELEASE forget_target`)
			return false, err
		}
	}
	_, err = tx.Exec(`RELEASE forget_target`)
	return err == nil, err
}
