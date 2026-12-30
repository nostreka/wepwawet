package store

import (
	"database/sql"
	"errors"
	"fmt"
	"time"
)

// RepositoryTokenRotation is the value-free durable state of one repository
// bearer-token rotation.
type RepositoryTokenRotation struct {
	ID                       string
	RepositoryID             int64
	PreviousTokenID          string
	PreviousTokenVerifier    string
	PreviousAuthorityVersion int
	TokenID                  string
	TokenVerifier            string
	AuthorityVersion         int
	OverlapDuration          time.Duration
	OverlapStartedAt         string
	OverlapUntil             string
	RevokedAt                string
	CompletedAt              string
	CreatedAt                string
}

const repositoryTokenRotationSelect = `SELECT id, repository_id, previous_token_id,
        previous_token_verifier, previous_authority_version, token_id, token_verifier,
        authority_version, overlap_duration_ns, overlap_started_at, overlap_until,
        revoked_at, completed_at, created_at FROM repository_token_rotations`

func scanRepositoryTokenRotation(row scanner) (RepositoryTokenRotation, error) {
	var rotation RepositoryTokenRotation
	var duration int64
	var started, until, revoked, completed sql.NullString
	err := row.Scan(&rotation.ID, &rotation.RepositoryID, &rotation.PreviousTokenID,
		&rotation.PreviousTokenVerifier, &rotation.PreviousAuthorityVersion,
		&rotation.TokenID, &rotation.TokenVerifier, &rotation.AuthorityVersion,
		&duration, &started, &until, &revoked, &completed, &rotation.CreatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return RepositoryTokenRotation{}, ErrNotFound
	}
	rotation.OverlapDuration = time.Duration(duration)
	rotation.OverlapStartedAt = started.String
	rotation.OverlapUntil = until.String
	rotation.RevokedAt = revoked.String
	rotation.CompletedAt = completed.String
	return rotation, err
}

// BeginRepositoryTokenRotation records a token generation already written to
// the authority. A retry with the same id returns the stored record.
func (s *Store) BeginRepositoryTokenRotation(rotation RepositoryTokenRotation) (RepositoryTokenRotation, error) {
	if rotation.ID == "" || rotation.RepositoryID == 0 || rotation.PreviousTokenID == "" ||
		rotation.PreviousTokenVerifier == "" || rotation.TokenID == "" ||
		rotation.TokenVerifier == "" || rotation.OverlapDuration <= 0 ||
		rotation.PreviousAuthorityVersion <= 0 ||
		rotation.AuthorityVersion <= rotation.PreviousAuthorityVersion {
		return RepositoryTokenRotation{}, errors.New("repository token rotation is incomplete")
	}
	guard, err := s.LockRepositoryUse(rotation.RepositoryID)
	if err != nil {
		return RepositoryTokenRotation{}, err
	}
	defer guard.Close()

	_, err = s.db.Exec(`INSERT INTO repository_token_rotations
        (id, repository_id, previous_token_id, previous_token_verifier,
         previous_authority_version, token_id, token_verifier, authority_version,
         overlap_duration_ns, created_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		rotation.ID, rotation.RepositoryID, rotation.PreviousTokenID,
		rotation.PreviousTokenVerifier, rotation.PreviousAuthorityVersion,
		rotation.TokenID, rotation.TokenVerifier, rotation.AuthorityVersion,
		int64(rotation.OverlapDuration), now())
	if err != nil {
		if existing, getErr := s.RepositoryTokenRotationByID(rotation.ID); getErr == nil {
			return existing, nil
		}
		return RepositoryTokenRotation{}, err
	}
	return s.RepositoryTokenRotationByID(rotation.ID)
}

// RepositoryTokenRotationByID returns a rotation for replay.
func (s *Store) RepositoryTokenRotationByID(id string) (RepositoryTokenRotation, error) {
	return scanRepositoryTokenRotation(s.db.QueryRow(repositoryTokenRotationSelect+` WHERE id = ?`, id))
}

// ActiveRepositoryTokenRotation returns the one unfinished rotation of a repository.
func (s *Store) ActiveRepositoryTokenRotation(repositoryID int64) (RepositoryTokenRotation, error) {
	return activeRepositoryTokenRotation(s.db, repositoryID)
}

func activeRepositoryTokenRotation(q querier, repositoryID int64) (RepositoryTokenRotation, error) {
	return scanRepositoryTokenRotation(q.QueryRow(repositoryTokenRotationSelect+
		` WHERE repository_id = ? AND completed_at IS NULL`, repositoryID))
}

// StartRepositoryTokenOverlap makes the new verifier valid and fixes the
// revocation deadline. Replaying it never extends an overlap already started.
func (s *Store) StartRepositoryTokenOverlap(id string) (RepositoryTokenRotation, error) {
	rotation, err := s.RepositoryTokenRotationByID(id)
	if err != nil || rotation.OverlapStartedAt != "" {
		return rotation, err
	}
	started := time.Now().UTC()
	until := started.Add(rotation.OverlapDuration)
	result, err := s.db.Exec(`UPDATE repository_token_rotations
        SET overlap_started_at = ?, overlap_until = ?
        WHERE id = ? AND overlap_started_at IS NULL`,
		started.Format(time.RFC3339Nano), until.Format(time.RFC3339Nano), id)
	if err != nil {
		return RepositoryTokenRotation{}, err
	}
	if changed, err := result.RowsAffected(); err != nil {
		return RepositoryTokenRotation{}, err
	} else if changed == 0 {
		return s.RepositoryTokenRotationByID(id)
	}
	return s.RepositoryTokenRotationByID(id)
}

// RevokeRepositoryTokenRotation atomically promotes the new verifier and
// removes the previous verifier from authentication after the overlap deadline.
func (s *Store) RevokeRepositoryTokenRotation(id string) (RepositoryTokenRotation, error) {
	tx, err := s.db.Begin()
	if err != nil {
		return RepositoryTokenRotation{}, err
	}
	defer tx.Rollback()
	rotation, err := scanRepositoryTokenRotation(tx.QueryRow(repositoryTokenRotationSelect+` WHERE id = ?`, id))
	if err != nil {
		return RepositoryTokenRotation{}, err
	}
	if rotation.RevokedAt != "" {
		return rotation, tx.Commit()
	}
	if rotation.OverlapUntil == "" {
		return RepositoryTokenRotation{}, errors.New("repository token overlap has not started")
	}
	deadline, err := time.Parse(time.RFC3339Nano, rotation.OverlapUntil)
	if err != nil {
		return RepositoryTokenRotation{}, fmt.Errorf("repository token overlap deadline: %w", err)
	}
	if time.Now().UTC().Before(deadline) {
		return RepositoryTokenRotation{}, errors.New("repository token overlap has not ended")
	}
	result, err := tx.Exec(`UPDATE repositories
        SET token_id = ?, token_verifier = ?, token_issued_at = ?
        WHERE id = ? AND token_id = ?`, rotation.TokenID, rotation.TokenVerifier,
		now(), rotation.RepositoryID, rotation.PreviousTokenID)
	if err != nil {
		return RepositoryTokenRotation{}, err
	}
	if changed, err := result.RowsAffected(); err != nil {
		return RepositoryTokenRotation{}, err
	} else if changed != 1 {
		return RepositoryTokenRotation{}, errors.New("repository token changed outside its rotation")
	}
	if _, err := tx.Exec(`UPDATE repository_token_rotations
        SET previous_token_verifier = '', revoked_at = ? WHERE id = ?`, now(), id); err != nil {
		return RepositoryTokenRotation{}, err
	}
	if err := tx.Commit(); err != nil {
		return RepositoryTokenRotation{}, err
	}
	return s.RepositoryTokenRotationByID(id)
}

// CompleteRepositoryTokenRotation records permanent destruction of the prior
// authority generation. Replays return this terminal result without mutation.
func (s *Store) CompleteRepositoryTokenRotation(id string) (RepositoryTokenRotation, error) {
	result, err := s.db.Exec(`UPDATE repository_token_rotations
        SET token_verifier = '', completed_at = ?
        WHERE id = ? AND revoked_at IS NOT NULL AND completed_at IS NULL`, now(), id)
	if err != nil {
		return RepositoryTokenRotation{}, err
	}
	if changed, err := result.RowsAffected(); err != nil {
		return RepositoryTokenRotation{}, err
	} else if changed == 0 {
		rotation, getErr := s.RepositoryTokenRotationByID(id)
		if getErr != nil {
			return RepositoryTokenRotation{}, getErr
		}
		if rotation.CompletedAt == "" {
			return RepositoryTokenRotation{}, errors.New("repository token has not been revoked")
		}
		return rotation, nil
	}
	return s.RepositoryTokenRotationByID(id)
}
