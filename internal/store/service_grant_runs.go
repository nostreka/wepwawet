package store

import (
	"database/sql"
	"errors"
	"fmt"
)

const (
	FleetRunActivating = "activating"
	FleetRunSucceeded  = "succeeded"
	FleetRunFailed     = "failed"

	FleetRoleProvider = "provider"
	FleetRoleConsumer = "consumer"
)

// FleetGrantParticipantSpec is one value-free unit operation in a provider-first run.
type FleetGrantParticipantSpec struct {
	Deployment string
	Unit       string
	TargetID   string
	Role       string
	Operation  string
	Payload    string
}

// FleetGrantRun is the durable parent of one consumer operation that spans targets.
type FleetGrantRun struct {
	ID                 string
	ConsumerDeployment string
	ConsumerUnit       string
	DesiredSHA         string
	Status             string
	OperationID        string
	TargetID           string
	Participants       []FleetGrantParticipant
}

type FleetGrantParticipant struct {
	Position    int
	Deployment  string
	Unit        string
	TargetID    string
	Role        string
	Operation   string
	Status      string
	OperationID string
}

// PlanFleetGrantRun records every participant and queues only the first provider.
// Completion of each operation queues the next participant, so the consumer cannot
// activate or retire before every provider has applied its side.
func (s *Store) PlanFleetGrantRun(consumerDeployment, consumerUnit, desiredSHA string,
	grantIDs []string, participants []FleetGrantParticipantSpec) (FleetGrantRun, error) {
	if err := validateFleetGrantPlan(consumerDeployment, consumerUnit, desiredSHA, grantIDs, participants); err != nil {
		return FleetGrantRun{}, err
	}
	tx, err := s.db.Begin()
	if err != nil {
		return FleetGrantRun{}, err
	}
	defer tx.Rollback()
	run, err := planFleetGrantRunTx(tx, consumerDeployment, consumerUnit, desiredSHA, grantIDs, participants)
	if err != nil {
		return FleetGrantRun{}, err
	}
	return run, tx.Commit()
}

func validateFleetGrantPlan(consumerDeployment, consumerUnit, desiredSHA string,
	grantIDs []string, participants []FleetGrantParticipantSpec) error {
	if consumerDeployment == "" || consumerUnit == "" || desiredSHA == "" || len(grantIDs) == 0 {
		return errors.New("fleet service grant run identity is incomplete")
	}
	if len(participants) < 2 {
		return errors.New("fleet service grant run needs a provider and consumer")
	}
	seen := map[string]bool{}
	for position, participant := range participants {
		key := participant.Deployment + "\x00" + participant.Unit
		if seen[key] || participant.TargetID == "" || participant.Payload == "" || HasSecretValues(participant.Payload) {
			return fmt.Errorf("fleet participant %s/%s is invalid", participant.Deployment, participant.Unit)
		}
		seen[key] = true
		want := FleetRoleProvider
		if position == len(participants)-1 {
			want = FleetRoleConsumer
		}
		if participant.Role != want {
			return errors.New("fleet service grant participants must be providers followed by the consumer")
		}
		if participant.Operation != opActivate &&
			!(position == len(participants)-1 && participant.Operation == opRetire) {
			return errors.New("fleet service grant providers must activate and the consumer may activate or retire")
		}
	}
	last := participants[len(participants)-1]
	if last.Deployment != consumerDeployment || last.Unit != consumerUnit {
		return errors.New("fleet service grant run does not end with its consumer")
	}
	return nil
}

func planFleetGrantRunTx(tx *sql.Tx, consumerDeployment, consumerUnit, desiredSHA string,
	grantIDs []string, participants []FleetGrantParticipantSpec) (FleetGrantRun, error) {
	id, err := newID()
	if err != nil {
		return FleetGrantRun{}, err
	}
	for _, participant := range participants {
		if err := checkUnbindingOperation(tx, participant.Payload); err != nil {
			return FleetGrantRun{}, err
		}
		if err := checkFrozenOperation(tx, participant.Operation, participant.Payload); err != nil {
			return FleetGrantRun{}, err
		}
	}
	created := now()
	if _, err := tx.Exec(`INSERT INTO service_grant_runs
		(id, consumer_deployment, consumer_unit, desired_sha, status, created_at, updated_at)
		VALUES (?, ?, ?, ?, ?, ?, ?)`, id, consumerDeployment, consumerUnit, desiredSHA,
		FleetRunActivating, created, created); err != nil {
		if isUnique(err) {
			return FleetGrantRun{}, ErrBusy
		}
		return FleetGrantRun{}, err
	}
	for position, participant := range participants {
		if _, err := tx.Exec(`INSERT INTO service_grant_run_participants
			(run_id, position, deployment, unit, target_id, role, operation_type, status, payload, created_at, updated_at)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`, id, position, participant.Deployment,
			participant.Unit, participant.TargetID, participant.Role, participant.Operation,
			ParticipantPending, participant.Payload, created, created); err != nil {
			return FleetGrantRun{}, err
		}
	}
	for _, grantID := range grantIDs {
		if _, err := tx.Exec(`INSERT INTO service_grant_run_grants (run_id, grant_id) VALUES (?, ?)`,
			id, grantID); err != nil {
			return FleetGrantRun{}, err
		}
	}
	operationID, err := queueNextFleetGrantParticipant(tx, id)
	if err != nil {
		return FleetGrantRun{}, err
	}
	return FleetGrantRun{ID: id, ConsumerDeployment: consumerDeployment, ConsumerUnit: consumerUnit,
		DesiredSHA: desiredSHA, Status: FleetRunActivating, OperationID: operationID,
		TargetID: participants[0].TargetID}, nil
}

// FleetGrantRunByID returns the parent and its ordered participant progress.
func (s *Store) FleetGrantRunByID(id string) (FleetGrantRun, error) {
	var run FleetGrantRun
	err := s.db.QueryRow(`SELECT id, consumer_deployment, consumer_unit, desired_sha, status
		FROM service_grant_runs WHERE id = ?`, id).Scan(&run.ID, &run.ConsumerDeployment,
		&run.ConsumerUnit, &run.DesiredSHA, &run.Status)
	if errors.Is(err, sql.ErrNoRows) {
		return FleetGrantRun{}, ErrNotFound
	}
	if err != nil {
		return FleetGrantRun{}, err
	}
	rows, err := s.db.Query(`SELECT position, deployment, unit, target_id, role, operation_type, status,
		COALESCE(operation_id, '') FROM service_grant_run_participants
		WHERE run_id = ? ORDER BY position`, id)
	if err != nil {
		return FleetGrantRun{}, err
	}
	defer rows.Close()
	for rows.Next() {
		var participant FleetGrantParticipant
		if err := rows.Scan(&participant.Position, &participant.Deployment, &participant.Unit,
			&participant.TargetID, &participant.Role, &participant.Operation, &participant.Status,
			&participant.OperationID); err != nil {
			return FleetGrantRun{}, err
		}
		run.Participants = append(run.Participants, participant)
		if participant.Status == ParticipantQueued {
			run.OperationID = participant.OperationID
			run.TargetID = participant.TargetID
		}
	}
	return run, rows.Err()
}

// ListOpenFleetGrantRuns returns cross-target activations that still need work.
func (s *Store) ListOpenFleetGrantRuns(deployment string) ([]FleetGrantRun, error) {
	query := `SELECT id FROM service_grant_runs WHERE status IN (?, ?)`
	args := []any{FleetRunActivating, FleetRunFailed}
	if deployment != "" {
		query += ` AND consumer_deployment = ?`
		args = append(args, deployment)
	}
	query += ` ORDER BY created_at`
	rows, err := s.db.Query(query, args...)
	if err != nil {
		return nil, err
	}
	var ids []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			rows.Close()
			return nil, err
		}
		ids = append(ids, id)
	}
	if err := rows.Close(); err != nil {
		return nil, err
	}
	var out []FleetGrantRun
	for _, id := range ids {
		run, err := s.FleetGrantRunByID(id)
		if err != nil {
			return nil, err
		}
		out = append(out, run)
	}
	return out, nil
}

func queueNextFleetGrantParticipant(tx *sql.Tx, runID string) (string, error) {
	var position int
	var targetID, operation, payload string
	err := tx.QueryRow(`SELECT position, target_id, operation_type, payload FROM service_grant_run_participants
		WHERE run_id = ? AND status = ? ORDER BY position LIMIT 1`, runID, ParticipantPending).
		Scan(&position, &targetID, &operation, &payload)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	if err := checkUnbindingOperation(tx, payload); err != nil {
		return "", err
	}
	if err := checkFrozenOperation(tx, operation, payload); err != nil {
		return "", err
	}
	operationID, err := newID()
	if err != nil {
		return "", err
	}
	created := now()
	if _, err := tx.Exec(`INSERT INTO operations
		(id, target_id, executor_id, type, status, created_at, updated_at)
		VALUES (?, ?, '', ?, ?, ?, ?)`, operationID, targetID, operation, StatusQueued, created, created); err != nil {
		return "", err
	}
	if _, err := tx.Exec(`INSERT INTO steps (operation_id, step_key, status, payload)
		VALUES (?, 'execute', ?, ?)`, operationID, StatusQueued, payload); err != nil {
		return "", err
	}
	if _, err := tx.Exec(`UPDATE service_grant_run_participants
		SET status = ?, operation_id = ?, updated_at = ? WHERE run_id = ? AND position = ?`,
		ParticipantQueued, operationID, created, runID, position); err != nil {
		return "", err
	}
	return operationID, nil
}

func noteFleetGrantOperationResult(tx *sql.Tx, operationID, status string) error {
	var runID, role string
	err := tx.QueryRow(`SELECT run_id, role FROM service_grant_run_participants
		WHERE operation_id = ?`, operationID).Scan(&runID, &role)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	updated := now()
	if status != StatusSucceeded {
		if _, err := tx.Exec(`UPDATE service_grant_run_participants SET status = ?, updated_at = ?
			WHERE operation_id = ?`, ParticipantFailed, updated, operationID); err != nil {
			return err
		}
		_, err = tx.Exec(`UPDATE service_grant_runs SET status = ?, updated_at = ? WHERE id = ?`,
			FleetRunFailed, updated, runID)
		return err
	}
	if _, err := tx.Exec(`UPDATE service_grant_run_participants SET status = ?, updated_at = ?
		WHERE operation_id = ?`, ParticipantSucceeded, updated, operationID); err != nil {
		return err
	}
	var pendingProviders int
	if err := tx.QueryRow(`SELECT COUNT(*) FROM service_grant_run_participants
		WHERE run_id = ? AND role = ? AND status IN (?, ?)`, runID, FleetRoleProvider,
		ParticipantPending, ParticipantQueued).Scan(&pendingProviders); err != nil {
		return err
	}
	if role == FleetRoleProvider && pendingProviders == 0 {
		if err := releaseRetiredFleetListeners(tx, runID); err != nil {
			return err
		}
	}
	next, err := queueNextFleetGrantParticipant(tx, runID)
	if errors.Is(err, ErrUnitFrozen) {
		_, err = tx.Exec(`UPDATE service_grant_runs SET status = ?, updated_at = ? WHERE id = ?`,
			FleetRunFailed, updated, runID)
		return err
	}
	if err != nil {
		return err
	}
	if next == "" {
		_, err = tx.Exec(`UPDATE service_grant_runs SET status = ?, updated_at = ? WHERE id = ?`,
			FleetRunSucceeded, updated, runID)
	}
	return err
}

func releaseRetiredFleetListeners(tx *sql.Tx, runID string) error {
	rows, err := tx.Query(`SELECT g.grant_id, g.listener_target, g.listener_port
		FROM service_grant_run_grants rg JOIN service_workload_grants g ON g.grant_id = rg.grant_id
		WHERE rg.run_id = ? AND g.desired_present = 0 AND g.listener_port > 0`, runID)
	if err != nil {
		return err
	}
	type listener struct {
		grant, target string
		port          int
	}
	var listeners []listener
	for rows.Next() {
		var item listener
		if err := rows.Scan(&item.grant, &item.target, &item.port); err != nil {
			rows.Close()
			return err
		}
		listeners = append(listeners, item)
	}
	if err := rows.Close(); err != nil {
		return err
	}
	for _, item := range listeners {
		if _, err := tx.Exec(`DELETE FROM target_listeners WHERE target_id = ? AND protocol = 'tcp'
			AND port = ? AND deployment = ? AND unit = ?`, item.target, item.port,
			serviceGrantListenerOwner, item.grant); err != nil {
			return err
		}
		if _, err := tx.Exec(`UPDATE service_workload_grants SET listener_target = '', listener_port = 0,
			updated_at = ? WHERE grant_id = ?`, now(), item.grant); err != nil {
			return err
		}
	}
	return nil
}
