package store

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
)

const (
	HealthHealthy     = "healthy"
	HealthDegraded    = "degraded"
	HealthStale       = "stale"
	HealthUnreachable = "unreachable"

	currentHealthWindow = 2 * time.Minute
)

type CurrentHealthService struct {
	Service string `json:"service"`
	Status  string `json:"status"`
	Reason  string `json:"reason"`
}

type CurrentHealthReport struct {
	Deployment string
	Unit       string
	LiveSHA    string
	Status     string
	Services   []CurrentHealthService
}

type CurrentHealth struct {
	Status     string
	ObservedAt sql.NullString
	Reason     string
	Services   []CurrentHealthService
}

// RecordCurrentHealth stores an authenticated target's latest non-mutating
// observation only when it names that target's exact current live revision.
func (s *Store) RecordCurrentHealth(targetID string, reports []CurrentHealthReport) error {
	return s.recordCurrentHealth(targetID, "", reports)
}

// RecordExecutorCurrentHealth stores the same unit-health projection from the
// exact user executor that owns a host-application unit.
func (s *Store) RecordExecutorCurrentHealth(targetID, executorID string, reports []CurrentHealthReport) error {
	return s.recordCurrentHealth(targetID, executorID, reports)
}

func (s *Store) recordCurrentHealth(targetID, executorID string, reports []CurrentHealthReport) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	observed := now()
	for _, report := range reports {
		if report.Deployment == "" || report.Unit == "" || report.LiveSHA == "" ||
			len(report.Services) == 0 ||
			(report.Status != HealthHealthy && report.Status != HealthDegraded) {
			return errors.New("invalid current health report")
		}
		for _, service := range report.Services {
			if service.Service == "" || service.Reason == "" ||
				(service.Status != HealthHealthy && service.Status != HealthDegraded) {
				return errors.New("invalid current health service report")
			}
		}
		encoded, err := json.Marshal(report.Services)
		if err != nil {
			return err
		}
		if _, err := tx.Exec(`UPDATE units SET current_health_status = ?, current_health_at = ?,
			current_health_services = ?
			WHERE target = ? AND state = 'active' AND purged_at IS NULL AND name = ?
			AND executor_id = ?
			AND deployment_id = (SELECT id FROM deployments WHERE name = ?)
			AND live_revision_id = (SELECT id FROM deployment_revisions
				WHERE deployment_id = units.deployment_id AND commit_sha = ?)`,
			report.Status, observed, string(encoded), targetID, report.Unit, executorID,
			report.Deployment, report.LiveSHA); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// RecordObservedHostUnit stores what the exact user executor owning a
// host-application unit observes: the revision its service selector names and,
// when its process observation completed, every revision executing below the
// unit's root. Neither is desired or live state; a process adopts a selected
// revision only when its service next starts.
func (s *Store) RecordObservedHostUnit(targetID, executorID, deployment, unit, selected string,
	running []string, runningObserved bool) error {
	for _, version := range running {
		if version == "" || strings.Contains(version, ",") {
			return errors.New("invalid observed running revision")
		}
	}
	if !runningObserved {
		running = nil
	}
	_, err := s.db.Exec(`UPDATE units SET host_selected_version = ?, host_running_versions = ?,
		host_running_observed = ?, host_observed_at = ?
		WHERE target = ? AND executor_id = ? AND runtime = 'host-application' AND name = ?
		AND purged_at IS NULL AND deployment_id = (SELECT id FROM deployments WHERE name = ?)`,
		selected, strings.Join(running, ","), runningObserved, now(), targetID, executorID, unit, deployment)
	return err
}

// splitVersions decodes a stored comma-separated revision set.
func splitVersions(joined string) []string {
	if joined == "" {
		return []string{}
	}
	return strings.Split(joined, ",")
}

func effectiveCurrentHealth(rawStatus string, observedAt, targetSeen sql.NullString,
	servicesJSON string, now time.Time) (CurrentHealth, error) {
	health := CurrentHealth{ObservedAt: observedAt}
	if servicesJSON != "" {
		if err := json.Unmarshal([]byte(servicesJSON), &health.Services); err != nil {
			return CurrentHealth{}, fmt.Errorf("decode current health services: %w", err)
		}
	}
	seen, ok := freshHealthTime(targetSeen, now)
	if !ok || now.Sub(seen) > currentHealthWindow {
		health.Status = HealthUnreachable
		health.Reason = "target has no current authenticated heartbeat"
		return health, nil
	}
	observed, ok := freshHealthTime(observedAt, now)
	if !ok || now.Sub(observed) > currentHealthWindow {
		health.Status = HealthStale
		health.Reason = "target has not reported current unit health recently"
		return health, nil
	}
	health.Status = rawStatus
	if rawStatus == HealthHealthy {
		health.Reason = "activation readiness predicate is satisfied"
	} else {
		health.Reason = "one or more services fail the activation readiness predicate"
	}
	return health, nil
}

func freshHealthTime(value sql.NullString, now time.Time) (time.Time, bool) {
	if !value.Valid {
		return time.Time{}, false
	}
	parsed, err := time.Parse(time.RFC3339Nano, value.String)
	if err != nil || parsed.After(now.Add(time.Minute)) {
		return time.Time{}, false
	}
	return parsed, true
}
