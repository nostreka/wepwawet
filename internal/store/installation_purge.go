package store

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
)

const OpInstallationPurge = "installation.purge"

// InstallationPurgeStep identifies the retired application material assigned
// to one executor. Configurations have separate ownership and cannot be purged
// through this operation.
type InstallationPurgeStep struct {
	Deployment   string `json:"deployment"`
	Installation string `json:"installation"`
	Application  string `json:"application"`
}

type InstallationPurgeResult struct {
	Purged bool `json:"purged"`
}

// QueueInstallationPurge validates the declaration and reserves its executor
// lane in one transaction, so a refused queue cannot partially begin a purge.
func (s *Store) QueueInstallationPurge(deployment, installation string) (Operation, error) {
	tx, err := s.db.Begin()
	if err != nil {
		return Operation{}, err
	}
	defer tx.Rollback()

	var step InstallationPurgeStep
	var configuration, targetID, executorID, state string
	err = tx.QueryRow(`SELECT d.name, i.name, i.application, i.configuration,
		i.target_id, i.executor_id, i.state
		FROM installations i JOIN deployments d ON d.id = i.deployment_id
		WHERE d.name = ? AND i.name = ?`, deployment, installation).Scan(
		&step.Deployment, &step.Installation, &step.Application, &configuration,
		&targetID, &executorID, &state)
	if errors.Is(err, sql.ErrNoRows) {
		return Operation{}, ErrNotFound
	}
	if err != nil {
		return Operation{}, err
	}
	if configuration != "" {
		return Operation{}, errors.New("configuration installation purge is unsupported")
	}
	if step.Application == "" {
		return Operation{}, errors.New("installation does not declare an application")
	}
	if state != InstallationRetired {
		return Operation{}, fmt.Errorf("installation %s/%s is not retired", deployment, installation)
	}
	payload, err := json.Marshal(step)
	if err != nil {
		return Operation{}, err
	}
	queued, err := queueOperationTx(tx, targetID, executorID, OpInstallationPurge, string(payload))
	if err != nil {
		return Operation{}, err
	}
	return queued, tx.Commit()
}

// promoteInstallationPurge forgets content only after the exact assigned
// application purge succeeds. The retired declaration remains as the durable
// lifecycle and ownership record until a later accepted revision removes it.
func promoteInstallationPurge(tx *sql.Tx, operationID, status, result string) error {
	var typ, targetID, executorID, payload string
	err := tx.QueryRow(`SELECT o.type, o.target_id, o.executor_id, COALESCE(s.payload, '')
		FROM operations o JOIN steps s ON s.operation_id = o.id
		WHERE o.id = ?`, operationID).Scan(&typ, &targetID, &executorID, &payload)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrNotFound
	}
	if err != nil {
		return err
	}
	if typ != OpInstallationPurge || status != StatusSucceeded {
		return nil
	}
	var step InstallationPurgeStep
	if err := json.Unmarshal([]byte(payload), &step); err != nil {
		return fmt.Errorf("installation purge payload: %w", err)
	}
	var reported InstallationPurgeResult
	if err := json.Unmarshal([]byte(result), &reported); err != nil {
		return fmt.Errorf("installation purge result: %w", err)
	}
	if !reported.Purged {
		return errors.New("installation purge did not confirm purged material")
	}
	updated, err := tx.Exec(`UPDATE installations SET
		family = '', variant = '',
		desired_version = '', desired_digest = '', desired_source_commit = '', desired_binding_digest = '', desired_at = NULL,
		live_version = '', live_digest = '', live_source_commit = '', live_binding_digest = '', live_at = NULL,
		selected_version = '', running_version = '', running_observed = 0, observed_source_commit = '', observed_digest = '',
		observed_binding_digest = '', observed_at = NULL
		WHERE deployment_id = (SELECT id FROM deployments WHERE name = ?) AND name = ?
		AND application = ? AND configuration = '' AND target_id = ? AND executor_id = ? AND state = ?`,
		step.Deployment, step.Installation, step.Application, targetID, executorID, InstallationRetired)
	if err != nil {
		return err
	}
	if n, err := updated.RowsAffected(); err != nil {
		return err
	} else if n != 1 {
		return errors.New("installation purge no longer matches its retired assignment")
	}
	return nil
}
