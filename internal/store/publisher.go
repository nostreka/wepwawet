package store

import (
	"database/sql"
	"errors"
	"fmt"
)

// Publisher is the value-free record of one product repository's OneDev package
// publisher: where the retrievable value lives, which generation is live, and
// the forge identity to revoke.
type Publisher struct {
	RepositoryID         int64
	ForgeTokenID         int64
	TokenName            string
	AuthorityPath        string
	AuthorityVersion     int
	ExtraReleaseBranches string
	IssuedAt             string
}

// RecordPublisher persists a freshly provisioned publisher. It never updates an
// existing row: a second publisher for the same repository, forge token or
// authority location is a conflict rather than a replacement.
func (s *Store) RecordPublisher(publisher Publisher) error {
	guard, err := s.LockRepositoryUse(publisher.RepositoryID)
	if err != nil {
		return err
	}
	defer guard.Close()

	_, err = s.db.Exec(`INSERT INTO repository_publishers
        (repository_id, forge_token_id, token_name, authority_path, authority_version,
         extra_branches, issued_at)
        VALUES (?, ?, ?, ?, ?, ?, ?)`,
		publisher.RepositoryID, publisher.ForgeTokenID, publisher.TokenName,
		publisher.AuthorityPath, publisher.AuthorityVersion, publisher.ExtraReleaseBranches, now())
	if err != nil && isUnique(err) {
		return ErrAlreadyExists
	}
	return err
}

// PublisherOf returns the publisher of one bound repository.
func (s *Store) PublisherOf(repositoryID int64) (Publisher, error) {
	var publisher Publisher
	err := s.db.QueryRow(`SELECT repository_id, forge_token_id, token_name, authority_path,
        authority_version, extra_branches, issued_at
        FROM repository_publishers WHERE repository_id = ?`,
		repositoryID).Scan(&publisher.RepositoryID, &publisher.ForgeTokenID, &publisher.TokenName,
		&publisher.AuthorityPath, &publisher.AuthorityVersion, &publisher.ExtraReleaseBranches,
		&publisher.IssuedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return Publisher{}, ErrNotFound
	}
	return publisher, err
}

// SetPublisherExtraReleaseBranches replaces the durable set of non-default
// product branches whose builds may publish and report artifacts.
func (s *Store) SetPublisherExtraReleaseBranches(repositoryID int64, branches string) error {
	guard, err := s.LockRepositoryUse(repositoryID)
	if err != nil {
		return err
	}
	defer guard.Close()

	result, err := s.db.Exec(`UPDATE repository_publishers SET extra_branches = ?
        WHERE repository_id = ?`, branches, repositoryID)
	if err != nil {
		return err
	}
	if changed, err := result.RowsAffected(); err != nil {
		return err
	} else if changed != 1 {
		return ErrNotFound
	}
	return nil
}

// PublisherReplacement is the value-free record of one product repository's
// move from a manually owned publishing identity to a Wepwawet-issued one. The
// prior credential appears by name only — the job secret that carried it and
// the forge identity to revoke — because Wepwawet never reads its value.
type PublisherReplacement struct {
	RepositoryID   int64
	PriorSecret    string
	PriorTokenName string
	StartedAt      string
	ProvenAt       string
	RevokedAt      string
}

// BeginPublisherReplacement records a replacement before the new identity is
// issued. A repository replaces its publisher once: a second replacement of the
// same repository is a conflict, so a retry resumes this row instead.
func (s *Store) BeginPublisherReplacement(replacement PublisherReplacement) error {
	guard, err := s.LockRepositoryUse(replacement.RepositoryID)
	if err != nil {
		return err
	}
	defer guard.Close()

	_, err = s.db.Exec(`INSERT INTO publisher_replacements
        (repository_id, prior_secret, prior_token_name, started_at)
        VALUES (?, ?, ?, ?)`,
		replacement.RepositoryID, replacement.PriorSecret, replacement.PriorTokenName, now())
	if err != nil && isUnique(err) {
		return ErrAlreadyExists
	}
	return err
}

// PublisherReplacementOf returns the replacement one bound repository is in or
// has completed.
func (s *Store) PublisherReplacementOf(repositoryID int64) (PublisherReplacement, error) {
	var replacement PublisherReplacement
	var proven, revoked sql.NullString
	err := s.db.QueryRow(`SELECT repository_id, prior_secret, prior_token_name, started_at,
        proven_at, revoked_at FROM publisher_replacements WHERE repository_id = ?`,
		repositoryID).Scan(&replacement.RepositoryID, &replacement.PriorSecret,
		&replacement.PriorTokenName, &replacement.StartedAt, &proven, &revoked)
	if errors.Is(err, sql.ErrNoRows) {
		return PublisherReplacement{}, ErrNotFound
	}
	replacement.ProvenAt, replacement.RevokedAt = proven.String, revoked.String
	return replacement, err
}

// MarkPublisherReplacementProven records that the issued publisher was proved
// able to publish. It is what a resumed replacement skips the proof on.
func (s *Store) MarkPublisherReplacementProven(repositoryID int64) error {
	guard, err := s.LockRepositoryUse(repositoryID)
	if err != nil {
		return err
	}
	defer guard.Close()

	_, err = s.db.Exec(`UPDATE publisher_replacements SET proven_at = ?
        WHERE repository_id = ? AND proven_at IS NULL`, now(), repositoryID)
	return err
}

// MarkPublisherReplacementRevoked completes a replacement: the prior external
// identity is gone and the escrowed copy of it no longer authenticates.
func (s *Store) MarkPublisherReplacementRevoked(repositoryID int64) error {
	guard, err := s.LockRepositoryUse(repositoryID)
	if err != nil {
		return err
	}
	defer guard.Close()

	_, err = s.db.Exec(`UPDATE publisher_replacements SET revoked_at = ?
        WHERE repository_id = ? AND revoked_at IS NULL`, now(), repositoryID)
	return err
}

// PublisherRotation is the value-free record of one product repository's move
// from the publishing identity Wepwawet issued it to the next one. It names
// both identities and the generation each lives at, never their values.
type PublisherRotation struct {
	ID               string
	RepositoryID     int64
	Sequence         int
	PriorTokenID     int64
	PriorTokenName   string
	PriorVersion     int
	TokenID          int64
	AuthorityVersion int
	StartedAt        string
	IssuedAt         string
	RevokedAt        string
}

// BeginPublisherRotation records a rotation of prior before anything is minted.
// Its sequence is the ordinal of the identity it will issue, so the name that
// identity takes is fixed from here and a resumed rotation mints nothing new.
func (s *Store) BeginPublisherRotation(prior Publisher) (PublisherRotation, error) {
	guard, err := s.LockRepositoryUse(prior.RepositoryID)
	if err != nil {
		return PublisherRotation{}, err
	}
	defer guard.Close()

	id, err := newID()
	if err != nil {
		return PublisherRotation{}, err
	}
	tx, err := s.db.Begin()
	if err != nil {
		return PublisherRotation{}, err
	}
	defer tx.Rollback()

	var inFlight string
	err = tx.QueryRow(`SELECT id FROM publisher_rotations
        WHERE repository_id = ? AND revoked_at IS NULL`, prior.RepositoryID).Scan(&inFlight)
	switch {
	case err == nil:
		return PublisherRotation{}, fmt.Errorf("publisher rotation %s is still in flight", inFlight)
	case !errors.Is(err, sql.ErrNoRows):
		return PublisherRotation{}, err
	}
	var recorded int
	if err := tx.QueryRow(`SELECT COUNT(*) FROM publisher_rotations WHERE repository_id = ?`,
		prior.RepositoryID).Scan(&recorded); err != nil {
		return PublisherRotation{}, err
	}
	if _, err := tx.Exec(`INSERT INTO publisher_rotations
        (id, repository_id, sequence, prior_token_id, prior_token_name, prior_version, started_at)
        VALUES (?, ?, ?, ?, ?, ?, ?)`,
		id, prior.RepositoryID, recorded+2, prior.ForgeTokenID, prior.TokenName,
		prior.AuthorityVersion, now()); err != nil {
		return PublisherRotation{}, err
	}
	if err := tx.Commit(); err != nil {
		return PublisherRotation{}, err
	}
	return s.PublisherRotationByID(id)
}

// PublisherRotationByID returns one recorded rotation, which is the operation
// identity a replay names.
func (s *Store) PublisherRotationByID(id string) (PublisherRotation, error) {
	return scanPublisherRotation(s.db.QueryRow(publisherRotationSelect+` WHERE id = ?`, id))
}

// InFlightPublisherRotation returns the rotation a repository has started and
// not finished revoking.
func (s *Store) InFlightPublisherRotation(repositoryID int64) (PublisherRotation, error) {
	return scanPublisherRotation(s.db.QueryRow(publisherRotationSelect+
		` WHERE repository_id = ? AND revoked_at IS NULL`, repositoryID))
}

// RecordRotatedIdentity records the identity a rotation minted before its value
// reaches the authority. Until this lands, a token of that name is wreckage no
// record holds; after it, the rotation owns that exact token.
func (s *Store) RecordRotatedIdentity(rotationID string, tokenID int64) error {
	rotation, err := s.PublisherRotationByID(rotationID)
	if err != nil {
		return err
	}
	guard, err := s.LockRepositoryUse(rotation.RepositoryID)
	if err != nil {
		return err
	}
	defer guard.Close()

	result, err := s.db.Exec(`UPDATE publisher_rotations SET token_id = ?
        WHERE id = ? AND issued_at IS NULL`, tokenID, rotationID)
	if err != nil {
		return err
	}
	return oneRow(result)
}

// RotatePublisher makes the identity a rotation minted the repository's
// publisher at version, and stamps the rotation issued. Both happen in one
// transaction so the publisher record and the operation can never disagree
// about which identity CI is being handed.
func (s *Store) RotatePublisher(rotationID, tokenName string, version int) error {
	if version <= 0 {
		return errors.New("a rotated publisher needs the generation it lives at")
	}
	rotation, err := s.PublisherRotationByID(rotationID)
	if err != nil {
		return err
	}
	guard, err := s.LockRepositoryUse(rotation.RepositoryID)
	if err != nil {
		return err
	}
	defer guard.Close()

	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()

	var repositoryID, tokenID int64
	err = tx.QueryRow(`SELECT repository_id, COALESCE(token_id, 0) FROM publisher_rotations
        WHERE id = ? AND issued_at IS NULL`, rotationID).Scan(&repositoryID, &tokenID)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrNotFound
	} else if err != nil {
		return err
	}
	if tokenID == 0 {
		return errors.New("the rotation records no minted identity to hand over")
	}
	stamp := now()
	result, err := tx.Exec(`UPDATE repository_publishers
        SET forge_token_id = ?, token_name = ?, authority_version = ?, issued_at = ?
        WHERE repository_id = ?`, tokenID, tokenName, version, stamp, repositoryID)
	if err != nil {
		return err
	}
	if err := oneRow(result); err != nil {
		return err
	}
	if _, err := tx.Exec(`UPDATE publisher_rotations SET authority_version = ?, issued_at = ?
        WHERE id = ?`, version, stamp, rotationID); err != nil {
		return err
	}
	return tx.Commit()
}

// MarkPublisherRotationRevoked completes a rotation: the identity it moved from
// is gone and the repository publishes only through the one it issued.
func (s *Store) MarkPublisherRotationRevoked(rotationID string) error {
	rotation, err := s.PublisherRotationByID(rotationID)
	if err != nil {
		return err
	}
	guard, err := s.LockRepositoryUse(rotation.RepositoryID)
	if err != nil {
		return err
	}
	defer guard.Close()

	_, err = s.db.Exec(`UPDATE publisher_rotations SET revoked_at = ?
        WHERE id = ? AND revoked_at IS NULL`, now(), rotationID)
	return err
}

const publisherRotationSelect = `SELECT id, repository_id, sequence, prior_token_id,
    prior_token_name, prior_version, COALESCE(token_id, 0), COALESCE(authority_version, 0),
    started_at, COALESCE(issued_at, ''), COALESCE(revoked_at, '')
    FROM publisher_rotations`

func scanPublisherRotation(row *sql.Row) (PublisherRotation, error) {
	var rotation PublisherRotation
	err := row.Scan(&rotation.ID, &rotation.RepositoryID, &rotation.Sequence,
		&rotation.PriorTokenID, &rotation.PriorTokenName, &rotation.PriorVersion,
		&rotation.TokenID, &rotation.AuthorityVersion, &rotation.StartedAt,
		&rotation.IssuedAt, &rotation.RevokedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return PublisherRotation{}, ErrNotFound
	}
	return rotation, err
}

// oneRow reports whether a statement matched the single row it addressed.
func oneRow(result sql.Result) error {
	affected, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if affected == 0 {
		return ErrNotFound
	}
	return nil
}
