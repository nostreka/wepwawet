package store

import (
	"database/sql"
	"errors"
	"time"
)

// BeginEnrollment verifies and claims one token for one exact CSR. Retrying
// the same token and CSR returns the already completed public response; a
// different CSR cannot turn the grant into a second credential.
func (s *Store) BeginEnrollment(tokenID, secret, csrSHA256 string,
	verify func(verifier, secret string) bool) (targetID, executorID, response string, err error) {
	tx, err := s.db.Begin()
	if err != nil {
		return "", "", "", err
	}
	defer tx.Rollback()

	var verifier, expiresAt string
	var consumedAt, claimedCSR, storedResponse sql.NullString
	err = tx.QueryRow(`SELECT target_id, executor_id, verifier, expires_at,
        consumed_at, csr_sha256, response_json FROM enrollment_tokens WHERE id = ?`, tokenID).Scan(
		&targetID, &executorID, &verifier, &expiresAt, &consumedAt, &claimedCSR, &storedResponse)
	if errors.Is(err, sql.ErrNoRows) || (err == nil && !verify(verifier, secret)) {
		return "", "", "", ErrNotFound
	}
	if err != nil {
		return "", "", "", err
	}
	if claimedCSR.Valid && claimedCSR.String != csrSHA256 {
		return "", "", "", ErrConsumed
	}
	if consumedAt.Valid {
		if storedResponse.Valid && storedResponse.String != "" {
			return targetID, executorID, storedResponse.String, tx.Commit()
		}
		return "", "", "", ErrConsumed
	}
	expires, err := time.Parse(time.RFC3339, expiresAt)
	if err != nil {
		return "", "", "", err
	}
	if !time.Now().UTC().Before(expires) {
		return "", "", "", ErrExpired
	}
	if !claimedCSR.Valid {
		if _, err := tx.Exec(`UPDATE enrollment_tokens SET csr_sha256 = ?
            WHERE id = ? AND csr_sha256 IS NULL`, csrSHA256, tokenID); err != nil {
			return "", "", "", err
		}
	}
	return targetID, executorID, "", tx.Commit()
}

// CompleteEnrollment atomically consumes the grant, stores the public
// response for same-CSR retry, and records the enrolled boundary.
func (s *Store) CompleteEnrollment(tokenID, csrSHA256, response, serial, notAfter string) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var targetID, executorID string
	var claimedCSR, storedResponse sql.NullString
	err = tx.QueryRow(`SELECT target_id, executor_id, csr_sha256, response_json
        FROM enrollment_tokens WHERE id = ?`, tokenID).Scan(
		&targetID, &executorID, &claimedCSR, &storedResponse)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrNotFound
	}
	if err != nil {
		return err
	}
	if !claimedCSR.Valid || claimedCSR.String != csrSHA256 {
		return ErrConsumed
	}
	if storedResponse.Valid {
		if storedResponse.String == response {
			return tx.Commit()
		}
		return ErrConflict
	}
	if _, err := tx.Exec(`UPDATE enrollment_tokens
        SET consumed_at = ?, response_json = ? WHERE id = ? AND response_json IS NULL`,
		now(), response, tokenID); err != nil {
		return err
	}
	if executorID == "" {
		if _, err := tx.Exec(`UPDATE targets SET enrolled_at = ?, cert_serial = ?, cert_not_after = ?, revoked_at = NULL
            WHERE id = ?`, now(), serial, notAfter, targetID); err != nil {
			return err
		}
	} else if _, err := tx.Exec(`UPDATE executors SET enrolled_at = ?, cert_serial = ?, cert_not_after = ?
        WHERE target_id = ? AND id = ?`, now(), serial, notAfter, targetID, executorID); err != nil {
		return err
	}
	return tx.Commit()
}
