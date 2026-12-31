package store

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
)

// UnitAbandonment is what completing one unit's cleanup without its machine
// changed centrally. Settled reports that the server has also withdrawn the
// unit's DNS records and database permissions.
type UnitAbandonment struct {
	Deployment        string
	Unit              string
	TargetID          string
	AbandonedAt       string
	Routes            []string
	Databases         []string
	DroppedOperations []AbandonedOperation
	Stateless         bool
	Settled           bool
	Replayed          bool
}

// AbandonUnit completes retirement and purge of a unit whose machine is gone,
// when neither can run there. The unit must already be declared retired and
// its host must be offline and no longer desired. Secret values and their
// catalog entries, backups and anything left on the machine are not touched.
func (s *Store) AbandonUnit(deployment, unit string) (UnitAbandonment, error) {
	out := UnitAbandonment{Deployment: deployment, Unit: unit}
	identity := deployment + "/" + unit
	tx, err := s.db.Begin()
	if err != nil {
		return out, err
	}
	defer tx.Rollback()

	var state string
	var frozen, retiredAt, purgedAt, lastSeen sql.NullString
	err = tx.QueryRow(`SELECT u.target, u.state, u.stateless, u.freeze_revision, u.retired_at, u.purged_at,
			t.last_seen_at
		FROM units u JOIN deployments d ON d.id = u.deployment_id JOIN targets t ON t.id = u.target
		WHERE d.name = ? AND u.name = ?`, deployment, unit).Scan(&out.TargetID, &state, &out.Stateless,
		&frozen, &retiredAt, &purgedAt, &lastSeen)
	if errors.Is(err, sql.ErrNoRows) {
		return out, fmt.Errorf("unit %s: %w", identity, ErrNotFound)
	}
	if err != nil {
		return out, err
	}
	if state != UnitRetired {
		return out, fmt.Errorf("unit %s is desired %s; commit state: retired first", identity, state)
	}
	if purgedAt.Valid {
		out.Replayed = true
		var unsettled int
		err := tx.QueryRow(`SELECT COUNT(*) FROM unit_abandonments
			WHERE deployment = ? AND unit = ? AND settled_at = ''`, deployment, unit).Scan(&unsettled)
		out.Settled = unsettled == 0
		return out, err
	}
	if frozen.String != "" {
		return out, fmt.Errorf("unit %s: %w", identity, ErrUnitFrozen)
	}
	if seen, ok := freshHealthTime(lastSeen, time.Now().UTC()); ok && time.Since(seen) <= currentHealthWindow {
		return out, fmt.Errorf("target %s reported at %s; only a unit on a removed host can be abandoned",
			out.TargetID, lastSeen.String)
	}
	var activeHosts int
	if err := tx.QueryRow(`SELECT COUNT(*) FROM platform_resources
		WHERE kind = 'host' AND name = ? AND desired_state = 'active'`, out.TargetID).Scan(&activeHosts); err != nil {
		return out, err
	}
	if activeHosts != 0 {
		return out, fmt.Errorf("host %s is still desired active in the platform document; retire it first", out.TargetID)
	}
	blockers, err := queryStrings(tx, `SELECT 'pending rotation ' || rotation_id FROM secret_rotation_participants
		WHERE deployment = ? AND unit = ? AND status IN ('pending', 'queued')
		UNION ALL
		SELECT 'fleet grant ' || g.grant_id || ' still open on ' || g.listener_target
			|| '; queue unit retire so its provider revokes it'
		FROM service_workload_grants g JOIN deployments d ON d.id = g.consumer_deployment_id
		WHERE d.name = ? AND g.consumer_unit = ? AND g.locality = 'fleet'
			AND g.listener_port > 0 AND g.listener_target != g.consumer_target`,
		deployment, unit, deployment, unit)
	if err != nil {
		return out, err
	}
	if len(blockers) != 0 {
		return out, fmt.Errorf("unit %s cannot be abandoned: %s", identity, strings.Join(blockers, "; "))
	}

	if out.Routes, err = queryStrings(tx, `SELECT DISTINCT host FROM target_routes
		WHERE target_id = ? AND deployment = ? AND unit = ? ORDER BY host`, out.TargetID, deployment, unit); err != nil {
		return out, err
	}
	if out.Databases, err = queryStrings(tx, `SELECT consumer_alias FROM consumer_databases
		WHERE consumer_deployment = ? AND consumer_unit = ? ORDER BY consumer_alias`, deployment, unit); err != nil {
		return out, err
	}
	if out.DroppedOperations, err = failUnitOperations(tx, out.TargetID, deployment, unit); err != nil {
		return out, err
	}
	payload, err := json.Marshal(lifecyclePayload{Deployment: deployment, Unit: unit, RetainVolumes: true})
	if err != nil {
		return out, err
	}
	if !retiredAt.Valid {
		if err := promoteRetirement(tx, string(payload)); err != nil {
			return out, err
		}
	}
	if err := markPurged(tx, lifecyclePayload{Deployment: deployment, Unit: unit, RetainVolumes: true}); err != nil {
		return out, err
	}
	for _, statement := range []string{
		`DELETE FROM target_routes WHERE target_id = ? AND deployment = ? AND unit = ?`,
		`DELETE FROM target_listeners WHERE target_id = ? AND deployment = ? AND unit = ?`,
	} {
		if _, err := tx.Exec(statement, out.TargetID, deployment, unit); err != nil {
			return out, err
		}
	}
	for _, statement := range []string{
		`DELETE FROM unit_publications WHERE deployment = ? AND unit = ?`,
		`DELETE FROM consumer_databases WHERE consumer_deployment = ? AND consumer_unit = ?`,
		`DELETE FROM global_secret_unit_bindings
			WHERE deployment_id = (SELECT id FROM deployments WHERE name = ?) AND unit = ?`,
	} {
		if _, err := tx.Exec(statement, deployment, unit); err != nil {
			return out, err
		}
	}

	routes, _ := json.Marshal(out.Routes)
	databases, _ := json.Marshal(out.Databases)
	dropped, err := json.Marshal(out.DroppedOperations)
	if err != nil {
		return out, err
	}
	out.AbandonedAt = now()
	if _, err := tx.Exec(`INSERT INTO unit_abandonments
		(deployment, unit, target_id, abandoned_at, last_seen_at, routes, databases, dropped_operations)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?)`, deployment, unit, out.TargetID, out.AbandonedAt, lastSeen,
		string(routes), string(databases), string(dropped)); err != nil {
		return out, err
	}
	return out, tx.Commit()
}

// failUnitOperations ends this unit's open work on the gone machine, which can
// neither claim nor report it, so it stops occupying the target's lane.
func failUnitOperations(tx *sql.Tx, targetID, deployment, unit string) ([]AbandonedOperation, error) {
	rows, err := tx.Query(`SELECT o.id, o.type, o.status FROM operations o JOIN steps s ON s.operation_id = o.id
		WHERE o.target_id = ? AND s.deployment = ? AND s.unit = ? AND o.status IN (?, ?)
		ORDER BY o.created_at, o.id`, targetID, deployment, unit, StatusQueued, StatusRunning)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	open := []AbandonedOperation{}
	for rows.Next() {
		var op AbandonedOperation
		if err := rows.Scan(&op.ID, &op.Type, &op.Status); err != nil {
			return nil, err
		}
		open = append(open, op)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	for _, op := range open {
		ended := now()
		if _, err := tx.Exec(`UPDATE steps SET status = ?, result = ?, completed_at = ? WHERE operation_id = ?`,
			StatusFailed, `{"error":"the host was removed and its unit abandoned"}`, ended, op.ID); err != nil {
			return nil, err
		}
		if _, err := tx.Exec(`UPDATE operations SET status = ?, updated_at = ? WHERE id = ?`,
			StatusFailed, ended, op.ID); err != nil {
			return nil, err
		}
		if err := noteFleetGrantOperationResult(tx, op.ID, StatusFailed); err != nil {
			return nil, err
		}
	}
	return open, nil
}

// UnsettledUnitAbandonments lists abandoned units whose DNS records and
// database permissions the server still has to withdraw.
func (s *Store) UnsettledUnitAbandonments() ([]UnitAbandonment, error) {
	rows, err := s.db.Query(`SELECT deployment, unit, target_id, abandoned_at, routes FROM unit_abandonments
		WHERE settled_at = '' ORDER BY abandoned_at, deployment, unit`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []UnitAbandonment
	for rows.Next() {
		var item UnitAbandonment
		var routes string
		if err := rows.Scan(&item.Deployment, &item.Unit, &item.TargetID, &item.AbandonedAt, &routes); err != nil {
			return nil, err
		}
		if err := json.Unmarshal([]byte(routes), &item.Routes); err != nil {
			return nil, err
		}
		out = append(out, item)
	}
	return out, rows.Err()
}

// SettleUnitAbandonment records that the external half of one abandonment is done.
func (s *Store) SettleUnitAbandonment(item UnitAbandonment) error {
	_, err := s.db.Exec(`UPDATE unit_abandonments SET settled_at = ?
		WHERE deployment = ? AND unit = ? AND abandoned_at = ?`,
		now(), item.Deployment, item.Unit, item.AbandonedAt)
	return err
}

func queryStrings(tx *sql.Tx, query string, args ...any) ([]string, error) {
	rows, err := tx.Query(query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []string{}
	for rows.Next() {
		var value string
		if err := rows.Scan(&value); err != nil {
			return nil, err
		}
		out = append(out, value)
	}
	return out, rows.Err()
}
