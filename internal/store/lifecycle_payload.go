package store

import (
	"database/sql"
	"errors"
)

// LiveActivationPayload returns the successful value-free bundle matching the
// unit's current live revision. It is the cleanup authority when the attached
// deployment repository has been deleted.
func (s *Store) LiveActivationPayload(deployment, unit string) (string, error) {
	payload, _, err := s.liveActivationPayload(deployment, unit)
	return payload, err
}

func (s *Store) liveActivationPayload(deployment, unit string) (payload, activated string, err error) {
	payload, activated, _, err = liveActivationPayloadTx(s.db, deployment, unit)
	return
}

func liveActivationPayloadTx(db interface{ QueryRow(string, ...any) *sql.Row }, deployment, unit string) (payload, activated, result string, err error) {
	err = db.QueryRow(`SELECT step.payload, operation.updated_at, COALESCE(step.result, '')
		FROM units unit
		JOIN deployments deployment ON deployment.id = unit.deployment_id
		JOIN deployment_revisions revision ON revision.id = unit.live_revision_id
		JOIN operations operation ON operation.target_id = unit.target
			AND operation.executor_id = '' AND operation.type IN (?, ?) AND operation.status = ?
		JOIN steps step ON step.operation_id = operation.id
		WHERE deployment.name = ? AND unit.name = ?
			AND step.deployment = deployment.name
			AND step.unit = unit.name
			AND step.desired_sha = revision.commit_sha
		ORDER BY operation.updated_at DESC LIMIT 1`, opActivate, opHostRouteActivate, StatusSucceeded,
		deployment, unit).Scan(&payload, &activated, &result)
	if errors.Is(err, sql.ErrNoRows) {
		return "", "", "", ErrNotFound
	}
	return payload, activated, result, err
}

// SuccessfulRetirementPayload returns the latest completed cleanup payload for
// one unit. Stateful purge reuses it so no deleted or changed repository is
// needed to release retained target ownership.
func (s *Store) SuccessfulRetirementPayload(deployment, unit string) (string, error) {
	var payload string
	err := s.db.QueryRow(`SELECT step.payload
		FROM operations operation JOIN steps step ON step.operation_id = operation.id
		WHERE operation.type = ? AND operation.status = ?
			AND step.deployment = ?
			AND step.unit = ?
		ORDER BY operation.updated_at DESC LIMIT 1`, opRetire, StatusSucceeded,
		deployment, unit).Scan(&payload)
	if errors.Is(err, sql.ErrNoRows) {
		return "", ErrNotFound
	}
	return payload, err
}
