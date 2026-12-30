package store

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"sort"

	"github.com/nostreka/wepwawet/internal/backuppolicy"
)

// BackupPolicyCatalog is the value-free active catalog metadata.
type BackupPolicyCatalog struct {
	Revision       int
	ContentDigest  string
	SourceRevision string
	AppliedAt      string
	Policies       []BackupPolicy
}

// BackupPolicy is one persisted value-free policy row.
type BackupPolicy struct {
	Name      string
	Kind      string
	Captures  []BackupPolicyCapture
	Retention []BackupPolicyRetention
}

// BackupPolicyCapture is one target-local schedule and the exact logical
// destination set its backup points require.
type BackupPolicyCapture struct {
	Name            string
	Schedule        string
	RandomizedDelay string
	Destinations    []string
}

// BackupPolicyRetention is one destination's value-free keep policy.
type BackupPolicyRetention struct {
	Destination string
	SixHourly   int
	Daily       int
	Monthly     int
}

// Names returns sorted policy names.
func (c BackupPolicyCatalog) Names() []string {
	names := make([]string, 0, len(c.Policies))
	for _, policy := range c.Policies {
		names = append(names, policy.Name)
	}
	sort.Strings(names)
	return names
}

// BackupPolicyCatalog returns the active catalog, or ErrNotFound when none.
// Metadata and policy rows are read in one transaction so concurrent apply
// cannot pair revision N with names from N+1.
func (s *Store) BackupPolicyCatalog() (BackupPolicyCatalog, error) {
	tx, err := s.beginRead()
	if err != nil {
		return BackupPolicyCatalog{}, err
	}
	defer tx.Rollback()

	var catalog BackupPolicyCatalog
	err = tx.QueryRow(`SELECT revision, content_digest, source_revision, applied_at
        FROM backup_policy_catalog WHERE id = 1`).
		Scan(&catalog.Revision, &catalog.ContentDigest, &catalog.SourceRevision, &catalog.AppliedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return BackupPolicyCatalog{}, ErrNotFound
	}
	if err != nil {
		return BackupPolicyCatalog{}, err
	}
	rows, err := tx.Query(`SELECT name, kind FROM backup_policies ORDER BY name`)
	if err != nil {
		return BackupPolicyCatalog{}, err
	}
	for rows.Next() {
		var policy BackupPolicy
		if err := rows.Scan(&policy.Name, &policy.Kind); err != nil {
			rows.Close()
			return BackupPolicyCatalog{}, err
		}
		catalog.Policies = append(catalog.Policies, policy)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return BackupPolicyCatalog{}, err
	}
	rows.Close()
	for index := range catalog.Policies {
		policy := &catalog.Policies[index]
		captureRows, err := tx.Query(`SELECT capture_name, schedule, randomized_delay, destinations
			FROM backup_policy_captures WHERE policy_name = ? ORDER BY capture_name`, policy.Name)
		if err != nil {
			return BackupPolicyCatalog{}, err
		}
		for captureRows.Next() {
			var capture BackupPolicyCapture
			var destinations string
			if err := captureRows.Scan(&capture.Name, &capture.Schedule, &capture.RandomizedDelay, &destinations); err != nil {
				captureRows.Close()
				return BackupPolicyCatalog{}, err
			}
			if err := json.Unmarshal([]byte(destinations), &capture.Destinations); err != nil {
				captureRows.Close()
				return BackupPolicyCatalog{}, err
			}
			policy.Captures = append(policy.Captures, capture)
		}
		if err := captureRows.Close(); err != nil {
			return BackupPolicyCatalog{}, err
		}
		retentionRows, err := tx.Query(`SELECT destination, six_hourly, daily, monthly
			FROM backup_policy_retention WHERE policy_name = ? ORDER BY destination`, policy.Name)
		if err != nil {
			return BackupPolicyCatalog{}, err
		}
		for retentionRows.Next() {
			var retention BackupPolicyRetention
			if err := retentionRows.Scan(&retention.Destination, &retention.SixHourly,
				&retention.Daily, &retention.Monthly); err != nil {
				retentionRows.Close()
				return BackupPolicyCatalog{}, err
			}
			policy.Retention = append(policy.Retention, retention)
		}
		if err := retentionRows.Close(); err != nil {
			return BackupPolicyCatalog{}, err
		}
	}
	return catalog, tx.Commit()
}

// ApplyBackupPolicyCatalog replaces the active catalog in one transaction.
// Invalid input must not reach this method. Returns idempotent=true when the
// apply did not change state.
func (s *Store) ApplyBackupPolicyCatalog(doc backuppolicy.Document, sourceRevision string) (idempotent bool, err error) {
	if err := backuppolicy.ValidSourceRevision(sourceRevision); err != nil {
		return false, err
	}
	if err := doc.Validate(); err != nil {
		return false, err
	}
	digest := doc.Digest()
	tx, err := s.db.Begin()
	if err != nil {
		return false, err
	}
	defer tx.Rollback()

	var currentRevision int
	var currentDigest, currentSource string
	err = tx.QueryRow(`SELECT revision, content_digest, source_revision FROM backup_policy_catalog WHERE id = 1`).
		Scan(&currentRevision, &currentDigest, &currentSource)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		// first apply
	case err != nil:
		return false, err
	default:
		// One git commit cannot author two different catalogs.
		if sourceRevision == currentSource && digest != currentDigest {
			return false, fmt.Errorf("%w: source commit already applied with different content",
				backuppolicy.ErrConflict)
		}
		switch {
		case doc.Revision < currentRevision:
			return false, fmt.Errorf("%w: active=%d offered=%d",
				backuppolicy.ErrDowngrade, currentRevision, doc.Revision)
		case doc.Revision == currentRevision && digest != currentDigest:
			return false, fmt.Errorf("%w: revision %d", backuppolicy.ErrConflict, doc.Revision)
		case digest == currentDigest:
			// Same content: no-op even from a later unrelated infrastructure commit.
			// Active source_revision and applied_at are preserved.
			return true, tx.Commit()
		}
		// doc.Revision > currentRevision and different digest: replace below.
	}

	if _, err := tx.Exec(`DELETE FROM backup_policies`); err != nil {
		return false, err
	}
	applied := now()
	if _, err := tx.Exec(`INSERT INTO backup_policy_catalog
        (id, revision, content_digest, source_revision, applied_at)
        VALUES (1, ?, ?, ?, ?)
        ON CONFLICT(id) DO UPDATE SET
            revision = excluded.revision,
            content_digest = excluded.content_digest,
            source_revision = excluded.source_revision,
            applied_at = excluded.applied_at`,
		doc.Revision, digest, sourceRevision, applied); err != nil {
		return false, err
	}
	for _, name := range doc.Names() {
		policy := doc.Policies[name]
		if _, err := tx.Exec(`INSERT INTO backup_policies (name, kind) VALUES (?, ?)`,
			name, policy.Kind); err != nil {
			return false, err
		}
		captureNames := make([]string, 0, len(policy.Captures))
		for captureName := range policy.Captures {
			captureNames = append(captureNames, captureName)
		}
		sort.Strings(captureNames)
		for _, captureName := range captureNames {
			capture := policy.Captures[captureName]
			destinations, err := json.Marshal(capture.Destinations)
			if err != nil {
				return false, err
			}
			if _, err := tx.Exec(`INSERT INTO backup_policy_captures
				(policy_name, capture_name, schedule, randomized_delay, destinations)
				VALUES (?, ?, ?, ?, ?)`, name, captureName, capture.Schedule,
				capture.RandomizedDelay, string(destinations)); err != nil {
				return false, err
			}
		}
		retentionDestinations := make([]string, 0, len(policy.Retention))
		for destination := range policy.Retention {
			retentionDestinations = append(retentionDestinations, destination)
		}
		sort.Strings(retentionDestinations)
		for _, destination := range retentionDestinations {
			retention := policy.Retention[destination]
			if _, err := tx.Exec(`INSERT INTO backup_policy_retention
				(policy_name, destination, six_hourly, daily, monthly)
				VALUES (?, ?, ?, ?, ?)`, name, destination, retention.SixHourly,
				retention.Daily, retention.Monthly); err != nil {
				return false, err
			}
		}
	}
	return false, tx.Commit()
}
