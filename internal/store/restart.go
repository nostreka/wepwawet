package store

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
)

// QueueUnitRestart snapshots the successful live activation and reserves its
// system-target lane in the same transaction. No desired compilation or secret
// reconciliation belongs to a restart.
func (s *Store) QueueUnitRestart(deployment, unit string) (Operation, error) {
	tx, err := s.db.Begin()
	if err != nil {
		return Operation{}, err
	}
	defer tx.Rollback()
	payload, err := restartPayloadTx(tx, deployment, unit)
	if errors.Is(err, ErrNotFound) {
		return Operation{}, fmt.Errorf("unit %s/%s has no successful live Compose activation", deployment, unit)
	}
	if err != nil {
		return Operation{}, err
	}
	var targetID string
	if err := tx.QueryRow(`SELECT unit.target FROM units unit JOIN deployments d ON d.id = unit.deployment_id WHERE d.name = ? AND unit.name = ?`, deployment, unit).Scan(&targetID); err != nil {
		return Operation{}, err
	}
	op, err := queueOperationTx(tx, targetID, "", opRestart, payload)
	if err != nil {
		return Operation{}, err
	}
	return op, tx.Commit()
}

// The ordinary queue also enforces admission so callers cannot substitute a
// newer bundle, another executor, or a stale snapshot via QueueOperationPayload.
func checkRestartOperation(tx *sql.Tx, targetID, executorID, payload string) error {
	var body activationPayload
	if json.Unmarshal([]byte(payload), &body) != nil || body.Deployment == "" || body.Unit == "" || body.DesiredSHA == "" {
		return errors.New("restart requires a live activation payload")
	}
	var state, runtime, placed string
	var freeze sql.NullString
	var retired, purged sql.NullString
	err := tx.QueryRow(`SELECT u.state, u.runtime, u.target, u.freeze_revision, u.retired_at, u.purged_at
 FROM units u JOIN deployments d ON d.id = u.deployment_id WHERE d.name = ? AND u.name = ?`, body.Deployment, body.Unit).Scan(&state, &runtime, &placed, &freeze, &retired, &purged)
	if err != nil {
		return err
	}
	if freeze.Valid {
		return fmt.Errorf("unit %s/%s is frozen: %w", body.Deployment, body.Unit, ErrUnitFrozen)
	}
	if state != UnitActive || retired.Valid || purged.Valid {
		return errors.New("restart requires an active, non-retired live unit")
	}
	if runtime != "compose" || executorID != "" || targetID != placed {
		return errors.New("restart supports only the live unit's Compose system target")
	}
	live, err := restartPayloadTx(tx, body.Deployment, body.Unit)
	if err != nil {
		return fmt.Errorf("restart requires a successful live activation: %w", err)
	}
	if payload != live {
		return errors.New("restart payload does not match the current live activation")
	}
	var ready int
	err = tx.QueryRow(`SELECT COUNT(*) FROM targets t WHERE t.id = ? AND t.enrolled_at IS NOT NULL AND t.revoked_at IS NULL
 AND EXISTS (SELECT 1 FROM json_each(t.capabilities) WHERE value = 'compose')`, targetID).Scan(&ready)
	if err != nil {
		return err
	}
	if ready != 1 {
		return fmt.Errorf("target %s is not enrolled and approved for Compose restart", targetID)
	}
	return nil
}

// Restart keeps live and desired identities and all credential generations.
// An old health sample cannot prove the just-completed restart.
func completeRestart(tx *sql.Tx, payload string) error {
	var body activationPayload
	if err := json.Unmarshal([]byte(payload), &body); err != nil {
		return err
	}
	_, err := tx.Exec(`UPDATE units SET current_health_status = NULL, current_health_at = NULL, current_health_services = '[]'
 WHERE deployment_id = (SELECT id FROM deployments WHERE name = ?) AND name = ?`, body.Deployment, body.Unit)
	return err
}

// Container IDs in the successful receipt bind the live image, configuration
// and materialized credential generations, including target-issued credentials
// that were never persisted in the server's activation payload.
func restartPayloadTx(tx *sql.Tx, deployment, unit string) (string, error) {
	payload, _, result, err := liveActivationPayloadTx(tx, deployment, unit)
	if err != nil {
		return "", err
	}
	var receipt struct {
		Services []struct {
			Name string `json:"service"`
			ID   string `json:"container_id"`
		} `json:"services"`
	}
	if err := json.Unmarshal([]byte(result), &receipt); err != nil {
		return "", err
	}
	containers := map[string]string{}
	for _, service := range receipt.Services {
		if service.Name == "" || service.ID == "" || containers[service.Name] != "" {
			return "", errors.New("live activation has an invalid container receipt")
		}
		containers[service.Name] = service.ID
	}
	if len(containers) == 0 {
		return "", errors.New("live activation has no container receipt; use unit activate for forward repair")
	}
	var body map[string]json.RawMessage
	if err := json.Unmarshal([]byte(payload), &body); err != nil {
		return "", err
	}
	body["restart_containers"], err = json.Marshal(containers)
	if err != nil {
		return "", err
	}
	raw, err := json.Marshal(body)
	return string(raw), err
}
