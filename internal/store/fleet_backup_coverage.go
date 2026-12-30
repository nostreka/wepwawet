package store

import (
	"errors"
	"sort"

	"github.com/nostreka/wepwawet/internal/contract"
)

// FleetBackupCoverage is one copy the live desired state requires: a backup
// source and one destination its policy names. Unlike FleetBackup it exists
// before the first copy does, and a retired declaration leaves no row.
type FleetBackupCoverage struct {
	Target      string `json:"target"`
	Deployment  string `json:"deployment"`
	Unit        string `json:"unit"`
	Backup      string `json:"backup"`
	Source      string `json:"source"`
	Destination string `json:"destination"`
	Policy      string `json:"policy"`

	// Outcome, Category and CompletedAt describe the latest recorded run;
	// Outcome is "" while no run was ever recorded.
	Outcome       string  `json:"outcome"`
	Category      string  `json:"category"`
	CompletedAt   *string `json:"completed_at"`
	LastSuccessAt *string `json:"last_success_at"`

	// LastVerifiedAt is the newest read-back that reproduced a copy from this
	// destination, whichever point it read. LastReadbackAt and its outcome are
	// the newest finished attempt, which may have failed since.
	LastVerifiedAt      *string `json:"last_verified_at"`
	LastReadbackAt      *string `json:"last_readback_at"`
	LastReadbackOutcome string  `json:"last_readback_outcome"`
}

type backupCopyKey struct{ target, deployment, unit, backup, source, destination string }

func (s *Store) fleetBackupCoverage(states []Status, targets []Target, recorded []FleetBackup) ([]FleetBackupCoverage, error) {
	out := []FleetBackupCoverage{}
	seen := map[backupCopyKey]bool{}
	require := func(row FleetBackupCoverage, captures []backupCaptureView) {
		for _, capture := range captures {
			for _, destination := range capture.Destinations {
				row.Destination = destination
				if key := row.key(); !seen[key] {
					seen[key] = true
					out = append(out, row)
				}
			}
		}
	}
	for _, state := range states {
		for _, unit := range state.Units {
			if unit.State != UnitActive || unit.PurgedAt.Valid {
				continue
			}
			backups, _, err := s.liveUnitBackups(state.Deployment, unit.Name)
			if err != nil {
				return nil, err
			}
			for _, backup := range backups {
				if backup.Policy == contract.PolicyNone {
					continue
				}
				require(FleetBackupCoverage{Target: unit.Target, Deployment: state.Deployment, Unit: unit.Name,
					Backup: backup.ID, Policy: backup.Policy}, backup.Captures)
			}
		}
	}
	catalog, err := s.BackupPolicyCatalog()
	if err != nil && !errors.Is(err, ErrNotFound) {
		return nil, err
	}
	for _, target := range targets {
		if target.RevokedAt.Valid {
			continue
		}
		for _, source := range target.ProviderFacts.Backup.Foundations {
			require(FleetBackupCoverage{Target: target.ID, Source: source, Policy: "standard"}, sourceCaptures(catalog, source))
		}
	}

	latest := map[backupCopyKey]FleetBackup{}
	for _, row := range recorded {
		latest[backupCopyKey{row.Target, row.Deployment, row.Unit, row.Backup, row.Source, row.Destination}] = row
	}
	verified, err := s.lastVerifications()
	if err != nil {
		return nil, err
	}
	attempts, err := s.lastReadbacks()
	if err != nil {
		return nil, err
	}
	for i := range out {
		row := &out[i]
		if run, found := latest[row.key()]; found {
			row.Outcome, row.Category = run.Outcome, run.Category
			row.CompletedAt, row.LastSuccessAt = optional(run.CompletedAt), run.LastSuccessAt
		}
		row.LastVerifiedAt = optional(verified[row.key()])
		if attempt, found := attempts[row.key()]; found {
			row.LastReadbackAt, row.LastReadbackOutcome = optional(attempt.at), attempt.outcome
		}
	}
	sort.Slice(out, func(i, j int) bool {
		a, b := out[i], out[j]
		for _, pair := range [][2]string{{a.Target, b.Target}, {a.Deployment, b.Deployment}, {a.Unit, b.Unit},
			{a.Backup, b.Backup}, {a.Source, b.Source}} {
			if pair[0] != pair[1] {
				return pair[0] < pair[1]
			}
		}
		return a.Destination < b.Destination
	})
	return out, nil
}

func (r FleetBackupCoverage) key() backupCopyKey {
	return backupCopyKey{r.Target, r.Deployment, r.Unit, r.Backup, r.Source, r.Destination}
}

func (s *Store) lastVerifications() (map[backupCopyKey]string, error) {
	rows, err := s.db.Query(`SELECT p.target_id, p.deployment, p.unit, p.backup_id, p.source, d.destination, MAX(d.verified_at)
		FROM backup_points p JOIN backup_point_destinations d ON d.point_id = p.point_id
		WHERE d.verified_at <> '' GROUP BY 1, 2, 3, 4, 5, 6`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[backupCopyKey]string{}
	for rows.Next() {
		var key backupCopyKey
		var at string
		if err := rows.Scan(&key.target, &key.deployment, &key.unit, &key.backup, &key.source, &key.destination, &at); err != nil {
			return nil, err
		}
		out[key] = at
	}
	return out, rows.Err()
}

type readbackAttempt struct{ at, outcome string }

func (s *Store) lastReadbacks() (map[backupCopyKey]readbackAttempt, error) {
	rows, err := s.db.Query(`SELECT o.target_id,
			COALESCE(json_extract(step.payload, '$.deployment'), ''), COALESCE(json_extract(step.payload, '$.unit'), ''),
			COALESCE(json_extract(step.payload, '$.backup'), ''), COALESCE(json_extract(step.payload, '$.source'), ''),
			COALESCE(json_extract(step.payload, '$.restore_destination'), ''), o.updated_at, o.status
		FROM operations o JOIN steps step ON step.operation_id = o.id
		WHERE o.type = ? AND o.status IN (?, ?) ORDER BY o.updated_at`,
		opBackupReadback, StatusSucceeded, StatusFailed)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[backupCopyKey]readbackAttempt{}
	for rows.Next() {
		var key backupCopyKey
		var attempt readbackAttempt
		if err := rows.Scan(&key.target, &key.deployment, &key.unit, &key.backup, &key.source, &key.destination,
			&attempt.at, &attempt.outcome); err != nil {
			return nil, err
		}
		out[key] = attempt
	}
	return out, rows.Err()
}
