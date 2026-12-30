package store

import (
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/nostreka/wepwawet/internal/contract"
)

const (
	LeaseActive  = "active"
	LeaseRevoked = "revoked"
)

// ErrLeaseReplacementDeferred leaves the system lane available for unrelated
// work and explicit unit activation after an automatic replacement fails.
var ErrLeaseReplacementDeferred = errors.New("lease replacement deferred after failed activation")

// A replacement is due one hour before its credential expires, so the first
// hour of failures retries often enough to use that window. What still fails
// after it needs a repair, and each further attempt restarts the unit.
const (
	leaseReplacementRetryDelay     = 5 * time.Minute
	leaseReplacementQuickRetries   = 12
	leaseReplacementLongRetryDelay = 30 * time.Minute
)

// SecretLease is one credential generation of a database issuer capability.
// A dynamic export has one row per binding, keyed by its service. The issued
// `database-static` export has one row per consumer unit and alias, shared by
// every binding of that alias, and its Service is therefore empty: the durable
// owner login belongs to the unit, not to one service. An issued row carries
// its rotation interval in MaxTTL and leaves BeforeExpiry empty, because the
// credential never expires — it is replaced in place on a schedule.
type SecretLease struct {
	ConsumerDeployment string
	ConsumerUnit       string
	ConsumerAlias      string
	Service            string
	Generation         int
	GrantedGeneration  int
	GrantedAt          string
	MaxTTL             string
	BeforeExpiry       string
	Payload            string
	State              string
}

// IsIssued reports whether this row is the consumer unit's durable issued
// credential rather than one binding's lease.
func (l SecretLease) IsIssued() bool { return l.Service == "" }

// EnsureIssuedGeneration returns the current generation of one consumer unit's
// durable issued credential, creating generation 1 when the alias is first
// catalogued. Every binding of the alias materializes this one generation.
func (s *Store) EnsureIssuedGeneration(deployment, unit, alias, interval string) (int, error) {
	return s.EnsureLeaseGeneration(deployment, unit, alias, "", interval, "")
}

// EnsureLeaseGeneration returns the current generation of one binding lease,
// creating generation 1 when the binding is first catalogued.
func (s *Store) EnsureLeaseGeneration(deployment, unit, alias, service, maxTTL, beforeExpiry string) (int, error) {
	now := now()
	_, err := s.db.Exec(`INSERT INTO secret_leases
        (consumer_deployment, consumer_unit, consumer_alias, service, generation,
         granted_at, max_ttl, before_expiry, payload, state, created_at, updated_at)
        VALUES (?, ?, ?, ?, 1, '', ?, ?, '', ?, ?, ?)
        ON CONFLICT (consumer_deployment, consumer_unit, consumer_alias, service) DO UPDATE SET
            max_ttl = excluded.max_ttl,
            before_expiry = excluded.before_expiry,
            updated_at = excluded.updated_at`,
		deployment, unit, alias, service, maxTTL, beforeExpiry, LeaseActive, now, now)
	if err != nil {
		return 0, err
	}
	var generation int
	err = s.db.QueryRow(`SELECT generation FROM secret_leases
        WHERE consumer_deployment = ? AND consumer_unit = ? AND consumer_alias = ? AND service = ?`,
		deployment, unit, alias, service).Scan(&generation)
	return generation, err
}

// ConvergeLeaseGeneration advances one dynamic binding lease to the exact
// generation of a durable manual rotation without incrementing again on
// resume.
func (s *Store) ConvergeLeaseGeneration(deployment, unit, alias, service string, planned int) (int, error) {
	if planned <= 0 || service == "" {
		return 0, errors.New("dynamic lease generation needs a positive version and service")
	}
	_, err := s.db.Exec(`UPDATE secret_leases SET generation = ?, updated_at = ?
		WHERE consumer_deployment = ? AND consumer_unit = ? AND consumer_alias = ?
		AND service = ? AND state = ? AND generation < ?`,
		planned, now(), deployment, unit, alias, service, LeaseActive, planned)
	if err != nil {
		return 0, err
	}
	var generation int
	err = s.db.QueryRow(`SELECT generation FROM secret_leases
		WHERE consumer_deployment = ? AND consumer_unit = ? AND consumer_alias = ?
		AND service = ? AND state = ?`, deployment, unit, alias, service, LeaseActive).Scan(&generation)
	return generation, err
}

// LeaseGeneration reads the current generation of one active dynamic binding
// lease, or zero when the binding has none yet.
func (s *Store) LeaseGeneration(deployment, unit, alias, service string) (int, error) {
	var generation int
	err := s.db.QueryRow(`SELECT generation FROM secret_leases
		WHERE consumer_deployment = ? AND consumer_unit = ? AND consumer_alias = ?
		AND service = ? AND state = ?`, deployment, unit, alias, service, LeaseActive).Scan(&generation)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, nil
	}
	return generation, err
}

// ConvergeIssuedGeneration advances an issued credential to the exact planned
// generation without allowing concurrent resumes to increment past it.
func (s *Store) ConvergeIssuedGeneration(deployment, unit, alias string, planned int) (int, error) {
	if planned <= 0 {
		return 0, errors.New("issued generation must be positive")
	}
	_, err := s.db.Exec(`UPDATE secret_leases SET generation = ?, updated_at = ?
		WHERE consumer_deployment = ? AND consumer_unit = ? AND consumer_alias = ?
		AND service = '' AND state = ? AND generation < ?`,
		planned, now(), deployment, unit, alias, LeaseActive, planned)
	if err != nil {
		return 0, err
	}
	var generation int
	err = s.db.QueryRow(`SELECT generation FROM secret_leases
		WHERE consumer_deployment = ? AND consumer_unit = ? AND consumer_alias = ?
		AND service = '' AND state = ?`, deployment, unit, alias, LeaseActive).Scan(&generation)
	return generation, err
}

// RevokeUnitLeases marks every lease of one unit revoked so a later grant is a
// new generation rather than a reuse of a dead credential.
func (s *Store) RevokeUnitLeases(deployment, unit string) error {
	_, err := s.db.Exec(`UPDATE secret_leases SET state = ?, updated_at = ?
        WHERE consumer_deployment = ? AND consumer_unit = ? AND state = ?`,
		LeaseRevoked, now(), deployment, unit, LeaseActive)
	return err
}

// LeasesDueForReplacement returns active credentials inside their replacement
// window. It includes a due issued generation whose delivery needs to retry.
func (s *Store) LeasesDueForReplacement(at time.Time) ([]SecretLease, error) {
	rows, err := s.db.Query(`SELECT consumer_deployment, consumer_unit, consumer_alias, service,
		generation, granted_generation, granted_at, max_ttl, before_expiry, payload, state FROM secret_leases
        WHERE state = ? AND granted_at != '' AND payload != ''
          AND (granted_generation = generation OR (service = '' AND granted_generation < generation))`, LeaseActive)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []SecretLease
	for rows.Next() {
		var lease SecretLease
		if err := rows.Scan(&lease.ConsumerDeployment, &lease.ConsumerUnit, &lease.ConsumerAlias,
			&lease.Service, &lease.Generation, &lease.GrantedGeneration, &lease.GrantedAt, &lease.MaxTTL,
			&lease.BeforeExpiry, &lease.Payload, &lease.State); err != nil {
			return nil, err
		}
		due, err := leaseDue(lease, at)
		if err != nil {
			return nil, fmt.Errorf("lease %s/%s/%s/%s: %w", lease.ConsumerDeployment,
				lease.ConsumerUnit, lease.ConsumerAlias, lease.Service, err)
		}
		if due {
			out = append(out, lease)
		}
	}
	return out, rows.Err()
}

// DynamicLeasesOnTarget returns every active dynamic credential catalogued on
// one target. A generation ahead of GrantedGeneration is a replacement whose
// activation must be retried at that same generation.
func (s *Store) DynamicLeasesOnTarget(targetID string) ([]SecretLease, error) {
	rows, err := s.db.Query(`SELECT l.consumer_deployment, l.consumer_unit, l.consumer_alias, l.service,
		l.generation, l.granted_generation, l.granted_at, l.max_ttl, l.before_expiry, l.payload, l.state
		FROM secret_leases l
		JOIN deployments d ON d.name = l.consumer_deployment
		JOIN units u ON u.deployment_id = d.id AND u.name = l.consumer_unit
		WHERE u.target = ? AND u.state = ? AND l.state = ? AND l.service != ''
		AND l.granted_at != '' AND l.payload != ''
		ORDER BY l.consumer_deployment, l.consumer_unit, l.consumer_alias, l.service`,
		targetID, UnitActive, LeaseActive)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var leases []SecretLease
	for rows.Next() {
		var lease SecretLease
		if err := rows.Scan(&lease.ConsumerDeployment, &lease.ConsumerUnit, &lease.ConsumerAlias,
			&lease.Service, &lease.Generation, &lease.GrantedGeneration, &lease.GrantedAt, &lease.MaxTTL,
			&lease.BeforeExpiry, &lease.Payload, &lease.State); err != nil {
			return nil, err
		}
		leases = append(leases, lease)
	}
	return leases, rows.Err()
}

// QueueLeaseReplacement atomically advances every named lease generation and
// queues the one activation that materializes them. A busy target, a unit that
// moved elsewhere, or a lease whose generation or activation payload changed
// since it was read changes neither half of that state transition.
func (s *Store) QueueLeaseReplacement(targetID string, leases []SecretLease, payload string, at time.Time) (Operation, error) {
	if len(leases) == 0 || payload == "" {
		return Operation{}, errors.New("database lease replacement needs leases and an activation payload")
	}
	tx, err := s.db.Begin()
	if err != nil {
		return Operation{}, err
	}
	defer tx.Rollback()
	if err := checkFrozenOperation(tx, opActivate, payload); err != nil {
		return Operation{}, err
	}

	if err := checkLaneIdle(tx, targetID, "", opActivate, payload); err != nil {
		return Operation{}, err
	}

	// The latest activations are durable retry state, including failures created
	// before a controller restart. Only automatic replacements take this delay;
	// an operator can still queue the normal forward-repair activation now.
	failures, finishedAt, err := recentActivationFailures(tx, targetID,
		leases[0].ConsumerDeployment, leases[0].ConsumerUnit)
	if err != nil {
		return Operation{}, err
	}
	if failures > 0 {
		finished, err := time.Parse(time.RFC3339Nano, finishedAt)
		if err != nil {
			return Operation{}, err
		}
		delay := leaseReplacementRetryDelay
		if failures >= leaseReplacementQuickRetries {
			delay = leaseReplacementLongRetryDelay
		}
		if at.Before(finished.Add(delay)) {
			return Operation{}, ErrLeaseReplacementDeferred
		}
	}

	updatedAt := now()
	for _, lease := range leases {
		replacement := lease.Generation
		if lease.Generation == lease.GrantedGeneration {
			replacement++
		}
		if lease.GrantedGeneration <= 0 || lease.Generation < lease.GrantedGeneration {
			return Operation{}, fmt.Errorf("database lease %s/%s/%s/%s has invalid generations: %w",
				lease.ConsumerDeployment, lease.ConsumerUnit, lease.ConsumerAlias, lease.Service, ErrConflict)
		}
		result, err := tx.Exec(`UPDATE secret_leases SET generation = ?, updated_at = ?
			WHERE consumer_deployment = ? AND consumer_unit = ? AND consumer_alias = ?
			AND service = ? AND generation = ? AND granted_generation = ? AND state = ? AND payload = ?
			AND EXISTS (SELECT 1 FROM units u JOIN deployments d ON d.id = u.deployment_id
				WHERE d.name = consumer_deployment AND u.name = consumer_unit AND u.target = ?)`,
			replacement, updatedAt, lease.ConsumerDeployment, lease.ConsumerUnit,
			lease.ConsumerAlias, lease.Service, lease.Generation, lease.GrantedGeneration, LeaseActive,
			lease.Payload, targetID)
		if err != nil {
			return Operation{}, err
		}
		changed, err := result.RowsAffected()
		if err != nil {
			return Operation{}, err
		}
		if changed != 1 {
			return Operation{}, fmt.Errorf("database lease %s/%s/%s/%s changed before replacement: %w",
				lease.ConsumerDeployment, lease.ConsumerUnit, lease.ConsumerAlias, lease.Service, ErrConflict)
		}
	}

	id, err := newID()
	if err != nil {
		return Operation{}, err
	}
	if _, err := tx.Exec(`INSERT INTO operations (id, target_id, executor_id, type, status, created_at, updated_at)
		VALUES (?, ?, '', 'unit.activate', ?, ?, ?)`, id, targetID, StatusQueued, updatedAt, updatedAt); err != nil {
		return Operation{}, err
	}
	if _, err := tx.Exec(`INSERT INTO steps (operation_id, step_key, status, payload)
		VALUES (?, 'execute', ?, ?)`, id, StatusQueued, payload); err != nil {
		return Operation{}, err
	}
	operation := Operation{
		ID: id, TargetID: targetID, Type: "unit.activate", Status: StatusQueued,
		CreatedAt: updatedAt, UpdatedAt: updatedAt,
		Step: Step{OperationID: id, StepKey: "execute", Type: "unit.activate", Status: StatusQueued, Payload: payload},
	}
	return operation, tx.Commit()
}

// recentActivationFailures counts the unit's failed activations since its last
// successful one, up to the number that ends the quick retries, and reports
// when the newest finished.
func recentActivationFailures(tx *sql.Tx, targetID, deployment, unit string) (int, string, error) {
	rows, err := tx.Query(`SELECT o.status, o.updated_at FROM operations o
		JOIN steps step ON step.operation_id = o.id
		WHERE o.target_id = ? AND o.executor_id = '' AND o.type = 'unit.activate'
		AND step.deployment = ? AND step.unit = ?
		ORDER BY o.created_at DESC LIMIT ?`, targetID, deployment, unit, leaseReplacementQuickRetries)
	if err != nil {
		return 0, "", err
	}
	defer rows.Close()
	failures, newest := 0, ""
	for rows.Next() {
		var status, finished string
		if err := rows.Scan(&status, &finished); err != nil {
			return 0, "", err
		}
		if status != StatusFailed {
			break
		}
		if failures == 0 {
			newest = finished
		}
		failures++
	}
	return failures, newest, rows.Err()
}

func leaseDue(lease SecretLease, at time.Time) (bool, error) {
	granted, err := time.Parse(time.RFC3339Nano, lease.GrantedAt)
	if err != nil {
		granted, err = time.Parse(time.RFC3339, lease.GrantedAt)
		if err != nil {
			return false, err
		}
	}
	if lease.IsIssued() {
		// An issued credential does not expire, so there is no window to act
		// ahead of: it is due exactly one rotation interval after it was
		// materialized.
		interval, err := contract.ParseInterval(lease.MaxTTL)
		if err != nil {
			return false, err
		}
		return !at.Before(granted.Add(interval)), nil
	}
	maxTTL, err := time.ParseDuration(lease.MaxTTL)
	if err != nil {
		return false, err
	}
	window, err := time.ParseDuration(lease.BeforeExpiry)
	if err != nil {
		return false, err
	}
	return !at.Before(granted.Add(maxTTL - window)), nil
}

// IssuerGrantPath is one database credential placed on a target, enough to
// derive OpenBao connection and role paths without duplicating the adapter's
// hashes. Service is empty for the issued export's per-unit credential.
type IssuerGrantPath struct {
	ProducerDeployment string
	ProducerUnit       string
	ProducerSecret     string
	ConsumerDeployment string
	ConsumerUnit       string
	ConsumerAlias      string
	Service            string
	Mode               string
	Generation         int
	// Reserved is the generation a restore claimed, or zero. It is authorized
	// alongside the live one, because a restore mints its load credential
	// against that generation's own connection before anything is loaded.
	Reserved int
}

// IssuerGrantsOnTarget lists active database credentials whose consumer unit is
// on this target, together with the export mode and the live database
// generation, which is everything the OpenBao policy paths are derived from.
func (s *Store) IssuerGrantsOnTarget(targetID string) ([]IssuerGrantPath, error) {
	rows, err := s.db.Query(`SELECT pd.name, pu.name, g.producer_secret_id, cd.name, cu.name,
            g.consumer_alias, l.service, pdecl.rotation_interval, COALESCE(c.generation, 1),
            COALESCE(c.reserved_generation, 0)
        FROM secret_grants g
        JOIN deployments pd ON pd.id = g.producer_deployment_id
        JOIN deployments cd ON cd.id = g.consumer_deployment_id
        JOIN units cu ON cu.deployment_id = cd.id AND cu.state = ? AND cu.target = ?
        JOIN secret_declarations pdecl ON pdecl.deployment_id = pd.id AND pdecl.secret_id = g.producer_secret_id
        JOIN units pu ON pu.deployment_id = pd.id AND pu.state = ? AND pu.target = ?
        JOIN secret_leases l ON l.consumer_deployment = cd.name AND l.consumer_unit = cu.name
            AND l.consumer_alias = g.consumer_alias AND l.state = ?
        LEFT JOIN consumer_databases c ON c.consumer_deployment = cd.name
            AND c.consumer_unit = cu.name AND c.consumer_alias = g.consumer_alias
        WHERE g.state = ? AND pdecl.type = ?`,
		UnitActive, targetID, UnitActive, targetID, LeaseActive, GrantActive, SecretTypeDatabaseCredentials)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []IssuerGrantPath
	for rows.Next() {
		var row IssuerGrantPath
		var interval string
		if err := rows.Scan(&row.ProducerDeployment, &row.ProducerUnit, &row.ProducerSecret,
			&row.ConsumerDeployment, &row.ConsumerUnit, &row.ConsumerAlias, &row.Service,
			&interval, &row.Generation, &row.Reserved); err != nil {
			return nil, err
		}
		row.Mode = DatabaseModeDynamic
		if interval != "" {
			row.Mode = DatabaseModeIssued
		}
		out = append(out, row)
	}
	return out, rows.Err()
}

// UnitIssuerHistory survives retirement (which revokes leases) and purge
// queueing (which releases the catalog). Include failed deliveries: the target
// may have prepared a database before the rest of the operation failed.
func (s *Store) UnitIssuerHistory(targetID, deployment, unit string) ([]IssuerGrantPath, error) {
	rows, err := s.db.Query(`WITH history AS (
        SELECT o.type, s.payload FROM operations o JOIN steps s ON s.operation_id = o.id
        WHERE o.target_id = ? AND o.executor_id = '' AND o.type IN (?, 'database.restore')
          AND o.status IN (?, ?) AND s.deployment = ? AND s.unit = ?
    ), bindings AS (
        SELECT json_extract(b.value, '$.secret') AS alias, json_extract(b.value, '$.service') AS service,
               COALESCE(json_extract(b.value, '$.database_mode'), '') AS mode,
               COALESCE(json_extract(b.value, '$.database_generation'), 1) AS generation
        FROM history h, json_each(h.payload, '$.secrets') b
        WHERE h.type = ? AND json_extract(b.value, '$.type') = ?
    )
    SELECT alias, service, mode, generation FROM bindings
    UNION
    SELECT b.alias, b.service, b.mode, json_extract(h.payload, '$.restore_into')
    FROM history h JOIN bindings b ON b.alias = json_extract(h.payload, '$.database')
    WHERE h.type = 'database.restore'`, targetID, opActivate, StatusSucceeded, StatusFailed,
		deployment, unit, opActivate, SecretTypeDatabaseCredentials)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var grants []IssuerGrantPath
	for rows.Next() {
		g := IssuerGrantPath{ConsumerDeployment: deployment, ConsumerUnit: unit}
		if err := rows.Scan(&g.ConsumerAlias, &g.Service, &g.Mode, &g.Generation); err != nil {
			return nil, err
		}
		grants = append(grants, g)
	}
	return grants, rows.Err()
}
