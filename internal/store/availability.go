package store

import (
	"encoding/json"
	"errors"
	"fmt"

	"github.com/nostreka/wepwawet/internal/contract"
)

// ActiveActivationPayloads returns the latest successful activation payload
// matching every unit's live revision. The payload is the retrofit record: it
// predates availability facts but already contains the complete active routes.
func (s *Store) ActiveActivationPayloads() ([]string, error) {
	// Read each successful receipt's subject once, then fetch just the payload of
	// the newest exact match per live unit. A missing match is still an error.
	rows, err := s.db.Query(`WITH receipts AS MATERIALIZED (
		SELECT operation.target_id, operation.updated_at, operation.rowid AS seq, step.rowid AS step_id,
			step.deployment AS deployment,
			step.unit AS unit,
			step.desired_sha AS commit_sha
		FROM operations operation JOIN steps step ON step.operation_id = operation.id
		WHERE operation.executor_id = '' AND operation.type IN (?, ?) AND operation.status = ?
			AND step.deployment IS NOT NULL
	)
	SELECT d.name, u.name, COALESCE(step.payload, '')
	FROM units u
	JOIN deployments d ON d.id = u.deployment_id
	JOIN deployment_revisions revision ON revision.id = u.live_revision_id
	LEFT JOIN steps step ON step.rowid = (
		SELECT step_id FROM receipts
		WHERE target_id = u.target AND deployment = d.name AND unit = u.name
			AND commit_sha = revision.commit_sha
		ORDER BY updated_at DESC, seq DESC LIMIT 1
	)
	ORDER BY d.name, u.name`, opActivate, opHostRouteActivate, StatusSucceeded)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var deployment, unit, payload string
		if err := rows.Scan(&deployment, &unit, &payload); err != nil {
			return nil, err
		}
		if payload == "" {
			return nil, fmt.Errorf("live unit %s/%s has no matching successful activation payload", deployment, unit)
		}
		out = append(out, payload)
	}
	return out, rows.Err()
}

// AvailabilityFact is the durable operator view of one managed probe or of the
// availability backend itself. Failed facts are problem records; ready facts
// are readback receipts.
type AvailabilityFact struct {
	Owner      string
	Deployment string
	Unit       string
	Host       string
	BackendID  string
	Desired    bool
	Status     string
	Detail     string
	UpdatedAt  string
}

// RecordAvailabilityFact replaces one owner's latest reconciliation outcome.
func (s *Store) RecordAvailabilityFact(fact AvailabilityFact) error {
	desired := 0
	if fact.Desired {
		desired = 1
	}
	_, err := s.db.Exec(`INSERT INTO availability_facts
		(owner, deployment, unit, host, backend_id, desired, status, detail, updated_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(owner) DO UPDATE SET deployment = excluded.deployment,
		unit = excluded.unit, host = excluded.host, backend_id = excluded.backend_id,
		desired = excluded.desired, status = excluded.status, detail = excluded.detail,
		updated_at = excluded.updated_at`, fact.Owner, fact.Deployment, fact.Unit,
		fact.Host, fact.BackendID, desired, fact.Status, fact.Detail, now())
	return err
}

// DeleteAvailabilityFact removes a settled owner outcome. Repeating the
// deletion is a no-op.
func (s *Store) DeleteAvailabilityFact(owner string) error {
	_, err := s.db.Exec(`DELETE FROM availability_facts WHERE owner = ?`, owner)
	return err
}

// AvailabilityFacts returns all reconciliation outcomes, optionally limited to
// one deployment while retaining backend-wide problems.
func (s *Store) AvailabilityFacts(deployment string) ([]AvailabilityFact, error) {
	query := `SELECT owner, deployment, unit, host, backend_id, desired, status, detail, updated_at
		FROM availability_facts`
	args := []any{}
	if deployment != "" {
		query += ` WHERE deployment = ? OR deployment = ''`
		args = append(args, deployment)
	}
	query += ` ORDER BY owner`
	rows, err := s.db.Query(query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []AvailabilityFact
	for rows.Next() {
		var fact AvailabilityFact
		var desired int
		if err := rows.Scan(&fact.Owner, &fact.Deployment, &fact.Unit, &fact.Host,
			&fact.BackendID, &desired, &fact.Status, &fact.Detail, &fact.UpdatedAt); err != nil {
			return nil, err
		}
		fact.Desired = desired == 1
		out = append(out, fact)
	}
	return out, errors.Join(rows.Err())
}

// AcceptedAvailabilityRoutes reads route settings from each deployment's
// accepted revision. These declarations do not establish live route ownership.
func (s *Store) AcceptedAvailabilityRoutes() (map[string][]contract.RouteBinding, error) {
	rows, err := s.db.Query(`SELECT d.name, r.validation_detail FROM deployments d
 JOIN deployment_revisions r ON r.id = d.desired_revision_id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string][]contract.RouteBinding{}
	for rows.Next() {
		var deployment, detail string
		if err := rows.Scan(&deployment, &detail); err != nil {
			return nil, err
		}
		var result contract.Result
		if err := json.Unmarshal([]byte(detail), &result); err != nil {
			return nil, fmt.Errorf("decode accepted availability routes: %w", err)
		}
		out[deployment] = result.Routes
	}
	return out, rows.Err()
}
