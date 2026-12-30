package store

import (
	"database/sql"
	"errors"
	"fmt"
	"time"
)

// The owner browser boundary is one identity with several passkeys, expiring
// single-use ceremony challenges, revocable server-side sessions and
// single-use local enrollment grants. This file owns only the durable state:
// verification of a WebAuthn ceremony belongs to the ownerauth package, and
// every identifier a browser holds is stored as a digest, never as the value.

// OwnerPasskey is one registered owner credential. Credential is the public
// credential record as JSON; the store treats it as opaque.
type OwnerPasskey struct {
	CredentialID string
	Label        string
	Credential   string
	CreatedAt    string
	LastUsedAt   string
}

// OwnerChallenge is one in-flight ceremony. Purpose separates registration
// from login so a challenge issued for one can never finish the other, and
// GrantID records the local enrollment grant a bootstrap registration spends.
type OwnerChallenge struct {
	ID        string
	Purpose   string
	Session   string
	GrantID   string
	ExpiresAt string
}

// Owner challenge purposes.
const (
	OwnerChallengeLogin    = "login"
	OwnerChallengeRegister = "register"
)

// OwnerSession is one authenticated browser session.
type OwnerSession struct {
	TokenSHA256  string
	CSRFToken    string
	CredentialID string
	CreatedAt    string
	ExpiresAt    string
}

// OwnerEnrollmentGrant is one local root-authorized permission to register a
// passkey. It is single-use and expiring.
type OwnerEnrollmentGrant struct {
	ID          string
	TokenSHA256 string
	Label       string
	CreatedAt   string
	ExpiresAt   string
	ConsumedAt  string
}

// OwnerRecovery counts what revoking owner access removed.
type OwnerRecovery struct {
	Passkeys   int64
	Sessions   int64
	Challenges int64
	Grants     int64
}

// ErrLastOwnerPasskey refuses the removal that would leave the owner with no
// way in short of local root recovery.
var ErrLastOwnerPasskey = errors.New("last owner passkey")

// EnsureOwnerHandle returns the owner's stable WebAuthn user handle, adopting
// the candidate the caller generated when no owner exists yet.
func (s *Store) EnsureOwnerHandle(candidate string) (string, error) {
	if candidate == "" {
		return "", errors.New("owner handle candidate is empty")
	}
	tx, err := s.db.Begin()
	if err != nil {
		return "", err
	}
	defer tx.Rollback()
	var handle string
	err = tx.QueryRow(`SELECT handle FROM owner_identity WHERE id = 1`).Scan(&handle)
	if errors.Is(err, sql.ErrNoRows) {
		if _, err := tx.Exec(`INSERT INTO owner_identity (id, handle, created_at) VALUES (1, ?, ?)`,
			candidate, now()); err != nil {
			return "", err
		}
		return candidate, tx.Commit()
	}
	if err != nil {
		return "", err
	}
	return handle, tx.Commit()
}

// OwnerPasskeys returns every registered passkey, oldest first.
func (s *Store) OwnerPasskeys() ([]OwnerPasskey, error) {
	rows, err := s.db.Query(`SELECT credential_id, label, credential, created_at, last_used_at
        FROM owner_passkeys ORDER BY created_at, credential_id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []OwnerPasskey
	for rows.Next() {
		var passkey OwnerPasskey
		if err := rows.Scan(&passkey.CredentialID, &passkey.Label, &passkey.Credential,
			&passkey.CreatedAt, &passkey.LastUsedAt); err != nil {
			return nil, err
		}
		out = append(out, passkey)
	}
	return out, rows.Err()
}

// RemoveOwnerPasskey revokes one passkey. The last one cannot be removed
// through the browser: emptying the set is local root recovery's decision.
func (s *Store) RemoveOwnerPasskey(credentialID string) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var count int
	if err := tx.QueryRow(`SELECT COUNT(*) FROM owner_passkeys`).Scan(&count); err != nil {
		return err
	}
	if count <= 1 {
		return ErrLastOwnerPasskey
	}
	result, err := tx.Exec(`DELETE FROM owner_passkeys WHERE credential_id = ?`, credentialID)
	if err != nil {
		return err
	}
	if affected, err := result.RowsAffected(); err != nil {
		return err
	} else if affected == 0 {
		return ErrNotFound
	}
	// Every session this passkey authenticated goes with it, through the
	// reference owner_sessions declares.
	return tx.Commit()
}

// PutOwnerChallenge stores one in-flight ceremony.
func (s *Store) PutOwnerChallenge(challenge OwnerChallenge) error {
	if challenge.ID == "" || challenge.Purpose == "" || challenge.Session == "" {
		return fmt.Errorf("%w: challenge is incomplete", ErrConflict)
	}
	_, err := s.db.Exec(`INSERT INTO owner_challenges (id, purpose, session, grant_id, expires_at)
        VALUES (?, ?, ?, ?, ?)`, challenge.ID, challenge.Purpose, challenge.Session,
		challenge.GrantID, challenge.ExpiresAt)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrConflict, err)
	}
	return nil
}

// ClaimOwnerChallenge consumes the one challenge with this identifier and
// purpose. The row is deleted whether or not it had expired, so a challenge
// answers exactly one ceremony and a replayed response finds nothing.
func (s *Store) ClaimOwnerChallenge(id, purpose string, at time.Time) (OwnerChallenge, error) {
	tx, err := s.db.Begin()
	if err != nil {
		return OwnerChallenge{}, err
	}
	defer tx.Rollback()
	var challenge OwnerChallenge
	err = tx.QueryRow(`SELECT id, purpose, session, grant_id, expires_at
        FROM owner_challenges WHERE id = ?`, id).Scan(&challenge.ID, &challenge.Purpose,
		&challenge.Session, &challenge.GrantID, &challenge.ExpiresAt)
	if errors.Is(err, sql.ErrNoRows) {
		return OwnerChallenge{}, ErrNotFound
	}
	if err != nil {
		return OwnerChallenge{}, err
	}
	if _, err := tx.Exec(`DELETE FROM owner_challenges WHERE id = ?`, id); err != nil {
		return OwnerChallenge{}, err
	}
	if challenge.Purpose != purpose {
		if err := tx.Commit(); err != nil {
			return OwnerChallenge{}, err
		}
		return OwnerChallenge{}, ErrNotFound
	}
	expires, err := time.Parse(time.RFC3339, challenge.ExpiresAt)
	if err != nil {
		return OwnerChallenge{}, err
	}
	if !at.Before(expires) {
		if err := tx.Commit(); err != nil {
			return OwnerChallenge{}, err
		}
		return OwnerChallenge{}, ErrExpired
	}
	return challenge, tx.Commit()
}

// ExpireOwnerChallenges drops ceremonies nobody finished.
func (s *Store) ExpireOwnerChallenges(at time.Time) (int64, error) {
	result, err := s.db.Exec(`DELETE FROM owner_challenges WHERE expires_at <= ?`,
		at.UTC().Format(time.RFC3339Nano))
	if err != nil {
		return 0, err
	}
	return result.RowsAffected()
}

// insertOwnerSessionTx opens one session inside the transaction that has
// already established its credential, either by advancing an existing record
// or by inserting a new one. The reference owner_sessions declares is what
// enforces that structurally for any caller.
func insertOwnerSessionTx(tx *sql.Tx, session OwnerSession) error {
	if session.TokenSHA256 == "" || session.CSRFToken == "" {
		return fmt.Errorf("%w: session is incomplete", ErrConflict)
	}
	if _, err := tx.Exec(`INSERT INTO owner_sessions
        (token_sha256, csrf_token, credential_id, created_at, expires_at)
        VALUES (?, ?, ?, ?, ?)`, session.TokenSHA256, session.CSRFToken,
		session.CredentialID, now(), session.ExpiresAt); err != nil {
		return fmt.Errorf("%w: %w", ErrConflict, err)
	}
	return nil
}

// OpenOwnerSession is the whole durable result of one verified login: the
// credential record the assertion advanced, and the session it opens, in one
// transaction. Recovery or a passkey removal landing between the two would
// otherwise resurrect a revoked credential as a live session.
func (s *Store) OpenOwnerSession(credentialID, credential string, session OwnerSession) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	result, err := tx.Exec(`UPDATE owner_passkeys SET credential = ?, last_used_at = ?
        WHERE credential_id = ?`, credential, now(), credentialID)
	if err != nil {
		return err
	}
	if affected, err := result.RowsAffected(); err != nil {
		return err
	} else if affected == 0 {
		return ErrNotFound
	}
	if err := insertOwnerSessionTx(tx, session); err != nil {
		return err
	}
	return tx.Commit()
}

// OwnerEnrollment is one verified registration together with the authority
// that permitted it. Exactly one authority applies: GrantID names the local
// authorization to spend, SessionSHA256 the live owner session that stood in
// for it. Session, when set, is opened for the new credential.
type OwnerEnrollment struct {
	Passkey       OwnerPasskey
	GrantID       string
	SessionSHA256 string
	Session       *OwnerSession
}

// FinishOwnerEnrollment stores one verified registration only while the
// authority that permitted it is still standing, spending that authority and
// writing the credential in one transaction. Verification of the ceremony
// happens before this call; what this owns is the durable outcome, so a
// recovery that revokes the authorizing grant or session cannot be overtaken
// by a registration it already refused.
func (s *Store) FinishOwnerEnrollment(enrollment OwnerEnrollment, at time.Time) error {
	if enrollment.Passkey.CredentialID == "" || enrollment.Passkey.Credential == "" {
		return fmt.Errorf("%w: passkey has no credential", ErrConflict)
	}
	if (enrollment.GrantID == "") == (enrollment.SessionSHA256 == "") {
		return fmt.Errorf("%w: enrollment names no single authority", ErrConflict)
	}
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if enrollment.GrantID != "" {
		if err := spendOwnerGrantTx(tx, enrollment.GrantID, at); err != nil {
			return err
		}
	} else if err := requireOwnerSessionTx(tx, enrollment.SessionSHA256, at); err != nil {
		return err
	}
	if _, err := tx.Exec(`INSERT INTO owner_passkeys (credential_id, label, credential, created_at)
        VALUES (?, ?, ?, ?)`, enrollment.Passkey.CredentialID, enrollment.Passkey.Label,
		enrollment.Passkey.Credential, now()); err != nil {
		return fmt.Errorf("%w: %w", ErrConflict, err)
	}
	if enrollment.Session != nil {
		if err := insertOwnerSessionTx(tx, *enrollment.Session); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// requireOwnerSessionTx proves the authorizing session is still live.
func requireOwnerSessionTx(tx *sql.Tx, tokenSHA256 string, at time.Time) error {
	var expiresAt string
	err := tx.QueryRow(`SELECT expires_at FROM owner_sessions WHERE token_sha256 = ?`,
		tokenSHA256).Scan(&expiresAt)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrNotFound
	}
	if err != nil {
		return err
	}
	expires, err := time.Parse(time.RFC3339, expiresAt)
	if err != nil {
		return err
	}
	if !at.Before(expires) {
		return ErrExpired
	}
	return nil
}

// OwnerSessionByToken returns the live session a cookie digest identifies. An
// expired session is deleted and reported as expired rather than accepted.
func (s *Store) OwnerSessionByToken(tokenSHA256 string, at time.Time) (OwnerSession, error) {
	var session OwnerSession
	err := s.db.QueryRow(`SELECT token_sha256, csrf_token, credential_id, created_at, expires_at
        FROM owner_sessions WHERE token_sha256 = ?`, tokenSHA256).Scan(&session.TokenSHA256,
		&session.CSRFToken, &session.CredentialID, &session.CreatedAt, &session.ExpiresAt)
	if errors.Is(err, sql.ErrNoRows) {
		return OwnerSession{}, ErrNotFound
	}
	if err != nil {
		return OwnerSession{}, err
	}
	expires, err := time.Parse(time.RFC3339, session.ExpiresAt)
	if err != nil {
		return OwnerSession{}, err
	}
	if !at.Before(expires) {
		if _, err := s.db.Exec(`DELETE FROM owner_sessions WHERE token_sha256 = ?`, tokenSHA256); err != nil {
			return OwnerSession{}, err
		}
		return OwnerSession{}, ErrExpired
	}
	return session, nil
}

// ExpireOwnerSessions drops sessions nobody will present again.
func (s *Store) ExpireOwnerSessions(at time.Time) (int64, error) {
	result, err := s.db.Exec(`DELETE FROM owner_sessions WHERE expires_at <= ?`,
		at.UTC().Format(time.RFC3339Nano))
	if err != nil {
		return 0, err
	}
	return result.RowsAffected()
}

// RevokeOwnerSession ends one session.
func (s *Store) RevokeOwnerSession(tokenSHA256 string) error {
	_, err := s.db.Exec(`DELETE FROM owner_sessions WHERE token_sha256 = ?`, tokenSHA256)
	return err
}

// OwnerSessions lists live sessions, newest first.
func (s *Store) OwnerSessions(at time.Time) ([]OwnerSession, error) {
	rows, err := s.db.Query(`SELECT token_sha256, csrf_token, credential_id, created_at, expires_at
        FROM owner_sessions WHERE expires_at > ? ORDER BY created_at DESC`,
		at.UTC().Format(time.RFC3339Nano))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []OwnerSession
	for rows.Next() {
		var session OwnerSession
		if err := rows.Scan(&session.TokenSHA256, &session.CSRFToken, &session.CredentialID,
			&session.CreatedAt, &session.ExpiresAt); err != nil {
			return nil, err
		}
		out = append(out, session)
	}
	return out, rows.Err()
}

// CreateOwnerEnrollmentGrant records one local root-authorized grant.
func (s *Store) CreateOwnerEnrollmentGrant(grant OwnerEnrollmentGrant) error {
	if grant.ID == "" || grant.TokenSHA256 == "" {
		return fmt.Errorf("%w: grant is incomplete", ErrConflict)
	}
	_, err := s.db.Exec(`INSERT INTO owner_enrollment_grants
        (id, token_sha256, label, created_at, expires_at) VALUES (?, ?, ?, ?, ?)`,
		grant.ID, grant.TokenSHA256, grant.Label, now(), grant.ExpiresAt)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrConflict, err)
	}
	return nil
}

// OwnerEnrollmentGrantByToken returns the unspent grant a presented token
// identifies. A spent grant is consumed, an expired one is expired; neither
// authorizes a registration.
func (s *Store) OwnerEnrollmentGrantByToken(tokenSHA256 string, at time.Time) (OwnerEnrollmentGrant, error) {
	var grant OwnerEnrollmentGrant
	err := s.db.QueryRow(`SELECT id, token_sha256, label, created_at, expires_at, consumed_at
        FROM owner_enrollment_grants WHERE token_sha256 = ?`, tokenSHA256).Scan(&grant.ID,
		&grant.TokenSHA256, &grant.Label, &grant.CreatedAt, &grant.ExpiresAt, &grant.ConsumedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return OwnerEnrollmentGrant{}, ErrNotFound
	}
	if err != nil {
		return OwnerEnrollmentGrant{}, err
	}
	if grant.ConsumedAt != "" {
		return OwnerEnrollmentGrant{}, ErrConsumed
	}
	expires, err := time.Parse(time.RFC3339, grant.ExpiresAt)
	if err != nil {
		return OwnerEnrollmentGrant{}, err
	}
	if !at.Before(expires) {
		return OwnerEnrollmentGrant{}, ErrExpired
	}
	return grant, nil
}

// spendOwnerGrantTx spends a grant exactly once. Two registrations racing on
// one grant resolve to one winner, and a grant revoked by recovery is simply
// no longer there to spend.
func spendOwnerGrantTx(tx *sql.Tx, id string, at time.Time) error {
	var expiresAt, consumedAt string
	err := tx.QueryRow(`SELECT expires_at, consumed_at FROM owner_enrollment_grants WHERE id = ?`,
		id).Scan(&expiresAt, &consumedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrNotFound
	}
	if err != nil {
		return err
	}
	if consumedAt != "" {
		return ErrConsumed
	}
	expires, err := time.Parse(time.RFC3339, expiresAt)
	if err != nil {
		return err
	}
	if !at.Before(expires) {
		return ErrExpired
	}
	result, err := tx.Exec(`UPDATE owner_enrollment_grants SET consumed_at = ?
        WHERE id = ? AND consumed_at = ''`, at.UTC().Format(time.RFC3339Nano), id)
	if err != nil {
		return err
	}
	if affected, err := result.RowsAffected(); err != nil {
		return err
	} else if affected == 0 {
		return ErrConsumed
	}
	return nil
}

// OwnerEnrollmentGrants lists unspent, unexpired grants.
func (s *Store) OwnerEnrollmentGrants(at time.Time) ([]OwnerEnrollmentGrant, error) {
	rows, err := s.db.Query(`SELECT id, token_sha256, label, created_at, expires_at, consumed_at
        FROM owner_enrollment_grants WHERE consumed_at = '' AND expires_at > ?
        ORDER BY created_at DESC`, at.UTC().Format(time.RFC3339Nano))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []OwnerEnrollmentGrant
	for rows.Next() {
		var grant OwnerEnrollmentGrant
		if err := rows.Scan(&grant.ID, &grant.TokenSHA256, &grant.Label, &grant.CreatedAt,
			&grant.ExpiresAt, &grant.ConsumedAt); err != nil {
			return nil, err
		}
		out = append(out, grant)
	}
	return out, rows.Err()
}

// RecoverOwnerAccess is local root recovery's one write: every session,
// passkey, in-flight challenge and open grant goes in one transaction, so a
// stolen credential cannot survive the recovery that was meant to revoke it.
func (s *Store) RecoverOwnerAccess() (OwnerRecovery, error) {
	tx, err := s.db.Begin()
	if err != nil {
		return OwnerRecovery{}, err
	}
	defer tx.Rollback()
	var recovery OwnerRecovery
	// Sessions go first so their count is the number recovery actually found;
	// emptying the passkeys would otherwise take them through the reference.
	for _, removal := range []struct {
		statement string
		count     *int64
	}{
		{`DELETE FROM owner_sessions`, &recovery.Sessions},
		{`DELETE FROM owner_passkeys`, &recovery.Passkeys},
		{`DELETE FROM owner_challenges`, &recovery.Challenges},
		{`DELETE FROM owner_enrollment_grants WHERE consumed_at = ''`, &recovery.Grants},
	} {
		result, err := tx.Exec(removal.statement)
		if err != nil {
			return OwnerRecovery{}, err
		}
		affected, err := result.RowsAffected()
		if err != nil {
			return OwnerRecovery{}, err
		}
		*removal.count = affected
	}
	return recovery, tx.Commit()
}
