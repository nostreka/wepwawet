package store

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/nostreka/wepwawet/internal/backuppolicy"
	"github.com/nostreka/wepwawet/internal/contract"
)

// backupCaptureView decodes only the value-free schedule in the live bundle.
type backupCaptureView struct {
	Name         string   `json:"name"`
	Schedule     string   `json:"schedule"`
	Delay        string   `json:"delay"`
	Destinations []string `json:"destinations"`
}

// liveUnitBackup is one backup declaration as the live activation carries it.
type liveUnitBackup struct {
	ID, Policy string
	Captures   []backupCaptureView
}

// liveUnitBackups returns the coverage of the unit's live activation and when
// that activation finished; a unit without one has no coverage yet.
func (s *Store) liveUnitBackups(deployment, unit string) ([]liveUnitBackup, string, error) {
	payload, activated, err := s.liveActivationPayload(deployment, unit)
	if errors.Is(err, ErrNotFound) {
		return nil, "", nil
	}
	if err != nil {
		return nil, "", err
	}
	var bundle struct{ Backups []liveUnitBackup }
	if err := json.Unmarshal([]byte(payload), &bundle); err != nil {
		return nil, "", err
	}
	return bundle.Backups, activated, nil
}

// sourceCaptures returns the standard-policy captures one platform source
// follows. The recovery seed is built once a day from the other sources.
func sourceCaptures(catalog BackupPolicyCatalog, source string) []backupCaptureView {
	var out []backupCaptureView
	for _, policy := range catalog.Policies {
		if policy.Name != backuppolicy.StandardPolicy {
			continue
		}
		for _, capture := range policy.Captures {
			if source == "recovery-seed" && capture.Name != backuppolicy.CaptureDaily {
				continue
			}
			out = append(out, backupCaptureView{Name: capture.Name, Schedule: capture.Schedule, Delay: capture.RandomizedDelay, Destinations: capture.Destinations})
		}
	}
	return out
}

func (s *Store) deploymentBackupProblems(repository Repository, subject ViewSubject, at time.Time) ([]Diagnostic, error) {
	rows, err := s.db.Query(`SELECT u.name, u.target
		FROM units u JOIN deployment_revisions live ON live.id = u.live_revision_id
		WHERE u.deployment_id = ? AND u.state = ? ORDER BY u.name`,
		repository.DeploymentID, UnitActive)
	if err != nil {
		return nil, err
	}
	var units []struct{ name, target string }
	for rows.Next() {
		var unit struct{ name, target string }
		if err := rows.Scan(&unit.name, &unit.target); err != nil {
			rows.Close()
			return nil, err
		}
		units = append(units, unit)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	var out []Diagnostic
	for _, unit := range units {
		if subject.Kind == SubjectUnit && subject.Unit != unit.name {
			continue
		}
		backups, activated, err := s.liveUnitBackups(repository.Deployment, unit.name)
		if err != nil {
			return nil, err
		}
		for _, coverage := range backups {
			if coverage.Policy == contract.PolicyNone || (subject.Kind == SubjectResource && subject.Resource != "backup/"+coverage.ID && subject.Resource != "unit/"+unit.name) {
				continue
			}
			problems, err := s.backupDestinationProblems(repository.Deployment, unit.name, coverage.ID, "", unit.target, coverage.Captures, activated, at)
			if err != nil {
				return nil, err
			}
			out = append(out, problems...)
		}
	}
	return out, nil
}

// A destination is overdue only after its next scheduled capture, its complete
// randomized delay, and the broker's existing execution timeout have elapsed.
// Frequent SFTP success cannot hide a failed or overdue daily B2 copy.
func (s *Store) backupDestinationProblems(deployment, unit, backup, source, target string, captures []backupCaptureView, since string, at time.Time) ([]Diagnostic, error) {
	destinations := map[string][]backupCaptureView{}
	for _, capture := range captures {
		for _, dest := range capture.Destinations {
			destinations[dest] = append(destinations[dest], capture)
		}
	}
	var out []Diagnostic
	for dest, schedules := range destinations {
		facts := map[string]any{"unit": unit, "backup": backup, "source": source, "target": target, "destination": dest}
		resource := "backup/" + backup
		if source != "" {
			resource = "backup-source/" + target + "/" + source
		}
		where := ` FROM backup_points p JOIN backup_point_destinations d ON d.point_id=p.point_id WHERE p.deployment=? AND p.unit=? AND p.backup_id=? AND p.source=? AND p.target_id=? AND d.destination=?`
		args := []any{deployment, unit, backup, source, target, dest}
		var point, outcome, category, completed string
		err := s.db.QueryRow(`SELECT p.point_id,d.outcome,CASE WHEN d.category='' THEN p.category ELSE d.category END,p.completed_at`+where+` ORDER BY p.completed_at DESC,p.point_id LIMIT 1`, args...).Scan(&point, &outcome, &category, &completed)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return nil, err
		}
		if err == nil && outcome != StatusSucceeded {
			failed := map[string]any{}
			for key, value := range facts {
				failed[key] = value
			}
			failed["point_id"], failed["category"], failed["completed_at"] = point, category, completed
			out = append(out, Diagnostic{Code: "backup_failed", Resource: resource, Facts: failed})
		}
		var successful string
		err = s.db.QueryRow(`SELECT p.completed_at`+where+` AND d.outcome='succeeded' ORDER BY p.completed_at DESC,p.point_id LIMIT 1`, args...).Scan(&successful)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return nil, err
		}
		start, err := time.Parse(time.RFC3339Nano, since)
		if err != nil {
			return nil, fmt.Errorf("backup freshness baseline: %w", err)
		}
		if successful != "" {
			lastSuccess, err := time.Parse(time.RFC3339Nano, successful)
			if err != nil {
				return nil, fmt.Errorf("backup freshness success: %w", err)
			}
			if lastSuccess.After(start) {
				start = lastSuccess
			}
		}
		var deadline time.Time
		for _, capture := range schedules {
			schedule, err := backuppolicy.ParseSchedule(capture.Schedule)
			if err != nil {
				return nil, err
			}
			delay, err := backuppolicy.ParseDelay(capture.Delay)
			if err != nil {
				return nil, err
			}
			next := schedule.Next(start).Add(delay + backuppolicy.CaptureTimeout)
			if source == "recovery-seed" {
				next = next.Add(backuppolicy.CaptureTimeout)
			}
			if deadline.IsZero() || next.Before(deadline) {
				deadline = next
			}
		}
		if !deadline.IsZero() && at.After(deadline) {
			facts["last_success_at"], facts["deadline"] = successful, deadline.UTC().Format(time.RFC3339)
			out = append(out, Diagnostic{Code: "backup_overdue", Resource: resource, Facts: facts})
		}
	}
	return out, nil
}

func (s *Store) sourceBackupProblems(at time.Time) ([]OperatorProblem, error) {
	catalog, err := s.BackupPolicyCatalog()
	if errors.Is(err, ErrNotFound) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	targets, err := s.ListTargets()
	if err != nil {
		return nil, err
	}
	var out []OperatorProblem
	for _, target := range targets {
		if target.RevokedAt.Valid {
			continue
		}
		for _, source := range target.ProviderFacts.Backup.Foundations {
			since := catalog.AppliedAt
			if target.EnrolledAt.Valid && target.EnrolledAt.String > since {
				since = target.EnrolledAt.String
			}
			diagnostics, err := s.backupDestinationProblems("", "", "", source, target.ID, sourceCaptures(catalog, source), since, at)
			if err != nil {
				return nil, err
			}
			for _, d := range diagnostics {
				out = append(out, explainOperatorDiagnostic("", d))
			}
		}
	}
	return out, nil
}
