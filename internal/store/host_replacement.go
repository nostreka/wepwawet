package store

import (
	"database/sql"
	"errors"
	"fmt"
	"time"
)

const (
	HostReplacementRequested          = "requested"
	HostReplacementCredentialsRevoked = "credentials_revoked"
	HostReplacementProviderAbsent     = "provider_absent"
	HostReplacementRecreating         = "recreating"
)

// HostReplacement is the value-free durable progress of one disposable host
// replacement. Provider and target-credential mutations are idempotent around
// these checkpoints, so a restarted server resumes instead of allocating successors.
type HostReplacement struct {
	Resource, Authority, Phase, Detail, NextAttemptAt string
	Attempts                                          int
}

func (s *Store) RequestHostReplacement(resource, authority string) error {
	if resource == "" || authority == "" {
		return errors.New("replacement resource and authority are required")
	}
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var applies int
	if err := tx.QueryRow(`SELECT COUNT(*) FROM platform_operations WHERE status = 'running'`).Scan(&applies); err != nil {
		return err
	}
	if applies != 0 {
		return ErrPlatformApplyRunning
	}
	_, err = tx.Exec(`INSERT INTO platform_host_replacements
        (resource, authority, phase, requested_at, updated_at)
        VALUES (?, ?, ?, ?, ?)
        ON CONFLICT(resource) DO NOTHING`, resource, authority,
		HostReplacementRequested, now(), now())
	if err != nil {
		return err
	}
	return tx.Commit()
}

func (s *Store) HostReplacementOf(resource string) (HostReplacement, error) {
	var out HostReplacement
	var next sql.NullString
	err := s.db.QueryRow(`SELECT resource, authority, phase, attempts,
        next_attempt_at, detail FROM platform_host_replacements WHERE resource = ?`, resource).
		Scan(&out.Resource, &out.Authority, &out.Phase, &out.Attempts, &next, &out.Detail)
	if errors.Is(err, sql.ErrNoRows) {
		return HostReplacement{}, ErrNotFound
	}
	out.NextAttemptAt = next.String
	return out, err
}

func (s *Store) AdvanceHostReplacement(resource, from, to string) error {
	result, err := s.db.Exec(`UPDATE platform_host_replacements
        SET phase = ?, attempts = 0, next_attempt_at = NULL, detail = '', updated_at = ?
        WHERE resource = ? AND phase = ?`, to, now(), resource, from)
	if err != nil {
		return err
	}
	changed, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if changed != 1 {
		return ErrConflict
	}
	return nil
}

// DeferHostReplacement records a bounded exponential retry without widening
// the authorization or changing the completed phase.
func (s *Store) DeferHostReplacement(resource, detail string) error {
	replacement, err := s.HostReplacementOf(resource)
	if err != nil {
		return err
	}
	delay := time.Minute << min(replacement.Attempts, 4)
	next := time.Now().UTC().Add(delay).Format(time.RFC3339Nano)
	_, err = s.db.Exec(`UPDATE platform_host_replacements
        SET attempts = attempts + 1, next_attempt_at = ?, detail = ?, updated_at = ?
        WHERE resource = ?`, next, detail, now(), resource)
	return err
}

func (r HostReplacement) Due(at time.Time) bool {
	if r.NextAttemptAt == "" {
		return true
	}
	next, err := time.Parse(time.RFC3339Nano, r.NextAttemptAt)
	return err != nil || !at.Before(next)
}

func (s *Store) CompleteHostReplacement(resource string) error {
	result, err := s.db.Exec(`DELETE FROM platform_host_replacements
        WHERE resource = ? AND phase = ?`, resource, HostReplacementRecreating)
	if err != nil {
		return err
	}
	changed, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if changed != 1 {
		return ErrConflict
	}
	return nil
}

// RevokeTargetForReplacement closes the machine API boundary before any
// external credential is removed. Active work is never silently abandoned.
func (s *Store) RevokeTargetForReplacement(targetID string) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var active int
	if err := tx.QueryRow(`SELECT COUNT(*) FROM operations
        WHERE target_id = ? AND status IN (?, ?)`, targetID, StatusQueued, StatusRunning).Scan(&active); err != nil {
		return err
	}
	if active != 0 {
		return fmt.Errorf("target %s has %d active operation(s): %w", targetID, active, ErrBusy)
	}
	result, err := tx.Exec(`UPDATE targets SET revoked_at = COALESCE(revoked_at, ?) WHERE id = ?`, now(), targetID)
	if err != nil {
		return err
	}
	if changed, _ := result.RowsAffected(); changed != 1 {
		return ErrNotFound
	}
	return tx.Commit()
}

// ResetTargetForReplacement forgets only replaceable runtime state. The
// logical target row and historical operations remain, while revoked_at stays
// set until the successor completes a new enrollment.
func (s *Store) ResetTargetForReplacement(targetID string) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.Exec(`DELETE FROM platform_secret_targets WHERE target_id = ?`, targetID); err != nil {
		return err
	}
	if _, err := tx.Exec(`DELETE FROM platform_host_preparations WHERE target_id = ?`, targetID); err != nil {
		return err
	}
	if _, err := tx.Exec(`DELETE FROM enrollment_tokens WHERE target_id = ? AND executor_id = ''`, targetID); err != nil {
		return err
	}
	result, err := tx.Exec(`UPDATE targets SET enrolled_at = NULL, cert_serial = NULL,
        cert_not_after = NULL, last_seen_at = NULL, os = '', os_version = '', architecture = '',
        backup_primary = '', backup_mirror = '', provider_facts = '{}',
        container_images = NULL, container_images_at = NULL
        WHERE id = ? AND revoked_at IS NOT NULL`, targetID)
	if err != nil {
		return err
	}
	if changed, _ := result.RowsAffected(); changed != 1 {
		return ErrConflict
	}
	return tx.Commit()
}
