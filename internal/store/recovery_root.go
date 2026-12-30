package store

import (
	"database/sql"
	"errors"
	"fmt"
	"regexp"
	"time"
)

// RecoveryRoot is one physical recovery root generation: the sealed set a
// printed sheet authorizes and where it stands in the candidate ceremony.
type RecoveryRoot struct {
	Generation        string
	RootOfTrustSHA256 string
	Recipient         string
	Synthetic         bool
	ActivationPhrase  string
	Status            string
	RegisteredAt      string
	ActivatedAt       string
	RetiredAt         string
}

const (
	RecoveryRootCandidate  = "candidate"
	RecoveryRootActive     = "active"
	RecoveryRootSuperseded = "superseded"
	RecoveryRootDiscarded  = "discarded"
)

// RootReadback is one destination's proof that a seed point carrying the
// candidate's sealed set was published to and read back from it.
type RootReadback struct {
	Destination string
	Generation  string
	Snapshot    string
	VerifiedAt  string
}

var (
	rootGeneration = regexp.MustCompile(`^root-[0-9]{8}T[0-9]{6}Z$`)
	rootPhrase     = regexp.MustCompile(`^[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}$`)
	recoveryDigest = backupDigest

	// ErrRootConflict is returned when another candidate is already open or
	// the same generation was registered with different facts.
	ErrRootConflict = errors.New("recovery root conflict")
	// ErrRootNotReady is returned when activation is refused: no candidate,
	// a wrong phrase, or an incomplete dual readback.
	ErrRootNotReady = errors.New("recovery root not ready")
)

// RegisterRecoveryRoot records one candidate. Exactly one candidate can be
// open at a time: an interrupted one is resumed by registering the same
// facts again, or discarded first.
func (s *Store) RegisterRecoveryRoot(root RecoveryRoot, now time.Time) (stored bool, err error) {
	if !rootGeneration.MatchString(root.Generation) || !recoveryDigest.MatchString(root.RootOfTrustSHA256) ||
		root.Recipient == "" || !rootPhrase.MatchString(root.ActivationPhrase) {
		return false, fmt.Errorf("%w: candidate identity is unusable", ErrInvalidBackupPoint)
	}
	tx, err := s.db.Begin()
	if err != nil {
		return false, err
	}
	defer tx.Rollback()
	if current, err := recoveryRootTx(tx, `WHERE status = ?`, RecoveryRootCandidate); err == nil {
		if current.Generation == root.Generation && current.RootOfTrustSHA256 == root.RootOfTrustSHA256 &&
			current.Recipient == root.Recipient && current.Synthetic == root.Synthetic &&
			current.ActivationPhrase == root.ActivationPhrase {
			return false, tx.Commit()
		}
		return false, fmt.Errorf("%w: candidate %s is still open; discard it first", ErrRootConflict, current.Generation)
	} else if !errors.Is(err, ErrNotFound) {
		return false, err
	}
	if active, err := recoveryRootTx(tx, `WHERE status = ?`, RecoveryRootActive); err == nil {
		if root.Synthetic && !active.Synthetic {
			return false, fmt.Errorf("%w: a synthetic candidate cannot follow the real active root %s", ErrRootConflict, active.Generation)
		}
	} else if !errors.Is(err, ErrNotFound) {
		return false, err
	}
	if _, err := tx.Exec(`INSERT INTO recovery_roots
        (generation, root_of_trust_sha256, recipient, synthetic, activation_phrase, status, registered_at)
        VALUES (?, ?, ?, ?, ?, ?, ?)`,
		root.Generation, root.RootOfTrustSHA256, root.Recipient, root.Synthetic, root.ActivationPhrase,
		RecoveryRootCandidate, now.UTC().Format(time.RFC3339)); err != nil {
		return false, fmt.Errorf("%w: %w", ErrRootConflict, err)
	}
	return true, tx.Commit()
}

// RecoveryRootByStatus returns the one root in a status that holds at most
// one: candidate or active.
func (s *Store) RecoveryRootByStatus(status string) (RecoveryRoot, error) {
	tx, err := s.beginRead()
	if err != nil {
		return RecoveryRoot{}, err
	}
	defer tx.Rollback()
	root, err := recoveryRootTx(tx, `WHERE status = ?`, status)
	if err != nil {
		return RecoveryRoot{}, err
	}
	return root, tx.Commit()
}

// RecoveryRootReadbacks returns, per destination, the newest reproduced
// capsule of a generation whose sealed set is the given manifest digest.
func (s *Store) RecoveryRootReadbacks(rootOfTrustSHA256 string) ([]RootReadback, error) {
	tx, err := s.beginRead()
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	readbacks, err := rootReadbacksTx(tx, rootOfTrustSHA256)
	if err != nil {
		return nil, err
	}
	return readbacks, tx.Commit()
}

func rootReadbacksTx(tx pointQuerier, rootOfTrustSHA256 string) ([]RootReadback, error) {
	rows, err := tx.Query(`SELECT d.destination, p.generation, d.snapshot, d.verified_at
        FROM backup_point_destinations d
        JOIN backup_points p ON p.point_id = d.point_id
        WHERE p.root_of_trust_sha256 = ? AND p.outcome = ? AND d.outcome = ? AND d.verified_at != ''
        ORDER BY d.destination, d.verified_at DESC`,
		rootOfTrustSHA256, StatusSucceeded, StatusSucceeded)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []RootReadback
	seen := map[string]bool{}
	for rows.Next() {
		var readback RootReadback
		if err := rows.Scan(&readback.Destination, &readback.Generation, &readback.Snapshot, &readback.VerifiedAt); err != nil {
			return nil, err
		}
		if seen[readback.Destination] {
			continue
		}
		seen[readback.Destination] = true
		out = append(out, readback)
	}
	return out, rows.Err()
}

// ActivateRecoveryRoot marks the open candidate active when the entered
// phrase is the one its sheet carries and every named destination has
// reproduced a capsule holding its sealed set. The previously active root is
// superseded in the same transaction. Anything short of that changes nothing.
func (s *Store) ActivateRecoveryRoot(phrase string, destinations []string, now time.Time) (RecoveryRoot, error) {
	tx, err := s.db.Begin()
	if err != nil {
		return RecoveryRoot{}, err
	}
	defer tx.Rollback()
	candidate, err := recoveryRootTx(tx, `WHERE status = ?`, RecoveryRootCandidate)
	if errors.Is(err, ErrNotFound) {
		return RecoveryRoot{}, fmt.Errorf("%w: no candidate is open", ErrRootNotReady)
	}
	if err != nil {
		return RecoveryRoot{}, err
	}
	if phrase != candidate.ActivationPhrase {
		return RecoveryRoot{}, fmt.Errorf("%w: the phrase is not the one printed on candidate %s's sheet", ErrRootNotReady, candidate.Generation)
	}
	readbacks, err := rootReadbacksTx(tx, candidate.RootOfTrustSHA256)
	if err != nil {
		return RecoveryRoot{}, err
	}
	proved := map[string]bool{}
	for _, readback := range readbacks {
		proved[readback.Destination] = true
	}
	for _, destination := range destinations {
		if !proved[destination] {
			return RecoveryRoot{}, fmt.Errorf("%w: %s has not reproduced a capsule holding the candidate's sealed set", ErrRootNotReady, destination)
		}
	}
	stamp := now.UTC().Format(time.RFC3339)
	if _, err := tx.Exec(`UPDATE recovery_roots SET status = ?, retired_at = ? WHERE status = ?`,
		RecoveryRootSuperseded, stamp, RecoveryRootActive); err != nil {
		return RecoveryRoot{}, err
	}
	if _, err := tx.Exec(`UPDATE recovery_roots SET status = ?, activated_at = ? WHERE generation = ?`,
		RecoveryRootActive, stamp, candidate.Generation); err != nil {
		return RecoveryRoot{}, err
	}
	candidate.Status, candidate.ActivatedAt = RecoveryRootActive, stamp
	return candidate, tx.Commit()
}

// DiscardRecoveryRoot closes the open candidate without activating it.
func (s *Store) DiscardRecoveryRoot(now time.Time) (RecoveryRoot, error) {
	tx, err := s.db.Begin()
	if err != nil {
		return RecoveryRoot{}, err
	}
	defer tx.Rollback()
	candidate, err := recoveryRootTx(tx, `WHERE status = ?`, RecoveryRootCandidate)
	if err != nil {
		return RecoveryRoot{}, err
	}
	stamp := now.UTC().Format(time.RFC3339)
	if _, err := tx.Exec(`UPDATE recovery_roots SET status = ?, retired_at = ? WHERE generation = ?`,
		RecoveryRootDiscarded, stamp, candidate.Generation); err != nil {
		return RecoveryRoot{}, err
	}
	candidate.Status, candidate.RetiredAt = RecoveryRootDiscarded, stamp
	return candidate, tx.Commit()
}

func recoveryRootTx(tx pointQuerier, clause string, args ...any) (RecoveryRoot, error) {
	var root RecoveryRoot
	err := tx.QueryRow(`SELECT generation, root_of_trust_sha256, recipient, synthetic, activation_phrase,
        status, registered_at, activated_at, retired_at FROM recovery_roots `+clause+
		` ORDER BY registered_at DESC LIMIT 1`, args...).
		Scan(&root.Generation, &root.RootOfTrustSHA256, &root.Recipient, &root.Synthetic, &root.ActivationPhrase,
			&root.Status, &root.RegisteredAt, &root.ActivatedAt, &root.RetiredAt)
	if errors.Is(err, sql.ErrNoRows) {
		return RecoveryRoot{}, ErrNotFound
	}
	return root, err
}
