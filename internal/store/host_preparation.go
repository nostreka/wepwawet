package store

import (
	"database/sql"
	"errors"
	"time"
)

// HostPreparation is the value-free record of the exact SSH recovery lane and
// runtime pin last prepared for one platform target.
type HostPreparation struct {
	TargetID         string
	RecoveryEndpoint string
	RecoveryUser     string
	RecoveryHostKey  string
	RuntimeSHA256    string
	PreparedAt       string
}

func (s *Store) HostPreparationByTarget(targetID string) (HostPreparation, error) {
	var out HostPreparation
	err := s.db.QueryRow(`SELECT target_id, recovery_endpoint, recovery_user,
        recovery_host_key, runtime_sha256, prepared_at
        FROM platform_host_preparations WHERE target_id = ?`, targetID).Scan(
		&out.TargetID, &out.RecoveryEndpoint, &out.RecoveryUser,
		&out.RecoveryHostKey, &out.RuntimeSHA256, &out.PreparedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return HostPreparation{}, ErrNotFound
	}
	return out, err
}

// RecordHostPreparation records only value-free facts after the fixed host
// bootstrap has installed and verified the declared runtime.
func (s *Store) RecordHostPreparation(preparation HostPreparation) error {
	_, err := s.db.Exec(`INSERT INTO platform_host_preparations
        (target_id, recovery_endpoint, recovery_user, recovery_host_key,
         runtime_sha256, prepared_at, updated_at)
        VALUES (?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT (target_id) DO UPDATE SET
            recovery_endpoint = excluded.recovery_endpoint,
            recovery_user = excluded.recovery_user,
            recovery_host_key = excluded.recovery_host_key,
            runtime_sha256 = excluded.runtime_sha256,
            prepared_at = excluded.prepared_at,
            updated_at = excluded.updated_at`,
		preparation.TargetID, preparation.RecoveryEndpoint, preparation.RecoveryUser,
		preparation.RecoveryHostKey, preparation.RuntimeSHA256, now(), now())
	return err
}

// ReplaceEnrollmentToken keeps at most one unconsumed grant for a target. It
// is the platform bootstrap variant of SaveEnrollmentToken: a process killed
// before delivery can retry without accumulating simultaneously valid grants.
func (s *Store) ReplaceEnrollmentToken(tokenID, targetID, verifier string, ttl time.Duration) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var exists int
	if err := tx.QueryRow(`SELECT count(*) FROM targets WHERE id = ?`, targetID).Scan(&exists); err != nil {
		return err
	}
	if exists == 0 {
		return ErrNotFound
	}
	if _, err := tx.Exec(`DELETE FROM enrollment_tokens
        WHERE target_id = ? AND executor_id = '' AND consumed_at IS NULL`, targetID); err != nil {
		return err
	}
	if _, err := tx.Exec(`INSERT INTO enrollment_tokens
        (id, target_id, verifier, created_at, expires_at) VALUES (?, ?, ?, ?, ?)`,
		tokenID, targetID, verifier, now(), time.Now().UTC().Add(ttl).Format(time.RFC3339Nano)); err != nil {
		return err
	}
	return tx.Commit()
}

// EnrollmentTokenUsable reports whether the target-local token can still
// complete its one logical enrollment. A completed response remains readable
// to the same token and CSR even though the grant itself is consumed.
func (s *Store) EnrollmentTokenUsable(tokenID, targetID string) (bool, error) {
	return s.enrollmentTokenUsable(tokenID, targetID, "")
}

// ExecutorEnrollmentTokenUsable is EnrollmentTokenUsable for one exact user
// executor beneath the prepared host.
func (s *Store) ExecutorEnrollmentTokenUsable(tokenID, targetID, executorID string) (bool, error) {
	return s.enrollmentTokenUsable(tokenID, targetID, executorID)
}

func (s *Store) enrollmentTokenUsable(tokenID, targetID, executorID string) (bool, error) {
	var expiresAt string
	var consumedAt, response sql.NullString
	err := s.db.QueryRow(`SELECT expires_at, consumed_at, response_json
		FROM enrollment_tokens WHERE id = ? AND target_id = ? AND executor_id = ?`,
		tokenID, targetID, executorID).Scan(&expiresAt, &consumedAt, &response)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if consumedAt.Valid {
		return response.Valid && response.String != "", nil
	}
	expires, err := time.Parse(time.RFC3339, expiresAt)
	if err != nil {
		return false, err
	}
	return time.Now().UTC().Before(expires), nil
}
