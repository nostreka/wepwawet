package store

import (
	"database/sql"
	"errors"
	"fmt"
	"reflect"
	"regexp"
	"time"

	"github.com/nostreka/wepwawet/internal/backuppolicy"
	"github.com/nostreka/wepwawet/internal/contract"
)

var (
	ErrBackupPointConflict = errors.New("backup point conflicts with the stored result")
	ErrInvalidBackupPoint  = errors.New("backup point is invalid")
	backupPointID          = regexp.MustCompile(`^[0-9a-f]{32}$`)
	backupPointCommitSHA   = regexp.MustCompile(`^[0-9a-f]{40}$`)
	providerSnapshotID     = regexp.MustCompile(`^[0-9a-zA-Z][0-9a-zA-Z_.-]{0,127}$`)
	backupSourceID         = regexp.MustCompile(`^[a-z][a-z0-9-]{0,62}$`)
	backupDigest           = regexp.MustCompile(`^[0-9a-f]{64}$`)
	seedGeneration         = regexp.MustCompile(`^[0-9]{8}T[0-9]{6}Z$`)
)

// BackupPoint is one capture: an application run, a platform foundation
// capture or a recovery-seed publication, manual or scheduled. Destinations
// are the exact required set in stable order.
type BackupPoint struct {
	PointID     string
	TargetID    string
	Deployment  string
	Unit        string
	Backup      string
	Volume      string
	Database    string
	Source      string
	Policy      string
	DesiredSHA  string
	RunKind     string
	NominalAt   string
	Timing      string
	Outcome     string
	Category    string
	StartedAt   string
	CompletedAt string
	// Generation, ManifestSHA256, RootOfTrustSHA256 and Synthetic describe a
	// published recovery-seed capsule: what a printed sheet is bound to.
	Generation        string
	ManifestSHA256    string
	RootOfTrustSHA256 string
	Synthetic         bool
	Destinations      []BackupPointDestination
	Components        []BackupPointComponent
	// References are the foundation points a seed was assembled from.
	References []BackupPointReference
}

// BackupPointDestination is one sanitized provider result. A successful row
// carries the provider's snapshot identity and no provider output; VerifiedAt
// is written only by a read-back that reproduced the point from this
// repository alone.
type BackupPointDestination struct {
	Destination string
	Outcome     string
	Snapshot    string
	Category    string
	VerifiedAt  string
}

// BackupPointComponent is one application-consistent artifact inside a
// foundation or seed point.
type BackupPointComponent struct {
	Component  string
	Format     string
	Artifact   string
	Outcome    string
	CapturedAt string
	SizeBytes  int64
	SHA256     string
	Validation string
	Category   string
}

// BackupPointReference names one foundation point a seed point binds.
type BackupPointReference struct {
	Source string
	Point  string
}

var backupPointCategories = map[string]bool{
	"": true, "request": true, "ownership": true, "runtime": true,
	"kopia": true, "lock": true, "broker": true,
}

func validateBackupPoint(point BackupPoint) error {
	fail := func(message string) error { return fmt.Errorf("%w: %s", ErrInvalidBackupPoint, message) }
	if !backupPointID.MatchString(point.PointID) {
		return fail("point id is not an operation identity")
	}
	if point.TargetID == "" {
		return fail("target is empty")
	}
	if !contract.ValidExecutableBackupPolicy(point.Policy) {
		return fail("policy is not supported")
	}
	if point.Source != "" {
		if !backupSourceID.MatchString(point.Source) {
			return fail("source is invalid")
		}
		if point.Deployment != "" || point.Unit != "" || point.Backup != "" ||
			point.Volume != "" || point.Database != "" || point.DesiredSHA != "" {
			return fail("a platform source carries no deployment coverage")
		}
	} else {
		for label, value := range map[string]string{
			"deployment": point.Deployment, "unit": point.Unit, "backup": point.Backup,
		} {
			if err := contract.ValidIdent(value); err != nil {
				return fail(label + " is invalid")
			}
		}
		switch {
		case point.Volume != "" && point.Database != "":
			return fail("point names two sources")
		case point.Database != "":
			if contract.ValidSecretID(point.Database) != nil {
				return fail("database is invalid")
			}
		default:
			if contract.ValidVolumeName(point.Volume) != nil {
				return fail("volume is invalid")
			}
		}
		if point.DesiredSHA != "" && !backupPointCommitSHA.MatchString(point.DesiredSHA) {
			return fail("desired sha is invalid")
		}
	}
	if point.RunKind != "manual" && point.RunKind != "scheduled" {
		return fail("run kind is invalid")
	}
	if point.RunKind == "manual" {
		if point.NominalAt != "" || point.Timing != "" {
			return fail("manual point carries scheduled timing")
		}
	} else {
		if _, err := time.Parse(time.RFC3339, point.NominalAt); err != nil {
			return fail("nominal time is invalid")
		}
		if point.Timing != "on-time" && point.Timing != "delayed" {
			return fail("scheduled timing is invalid")
		}
	}
	started, err := time.Parse(time.RFC3339, point.StartedAt)
	if err != nil {
		return fail("start time is invalid")
	}
	completed, err := time.Parse(time.RFC3339, point.CompletedAt)
	if err != nil || completed.Before(started) {
		return fail("completion time is invalid")
	}
	if point.Outcome != StatusSucceeded && point.Outcome != StatusFailed {
		return fail("outcome is invalid")
	}
	if !backupPointCategories[point.Category] {
		return fail("category is invalid")
	}
	if point.Outcome == StatusSucceeded && point.Category != "" {
		return fail("successful point carries a category")
	}
	if point.Outcome == StatusFailed && point.Category == "" {
		return fail("failed point has no category")
	}
	want := []string{backuppolicy.DestinationMnemosyneSFTP}
	if point.Policy == contract.PolicyShortSFTP {
		if len(point.Destinations) != 1 {
			return fail("destination set is invalid")
		}
	} else if len(point.Destinations) == 2 {
		want = append(want, backuppolicy.DestinationMnemosyneB2)
	} else if len(point.Destinations) != 1 {
		return fail("destination set is invalid")
	}
	for index, result := range point.Destinations {
		if result.Destination != want[index] {
			return fail("destination set is invalid")
		}
		if result.Outcome != StatusSucceeded && result.Outcome != StatusFailed {
			return fail("destination outcome is invalid")
		}
		if !backupPointCategories[result.Category] {
			return fail("destination category is invalid")
		}
		if result.Outcome == StatusSucceeded {
			if !providerSnapshotID.MatchString(result.Snapshot) || result.Category != "" {
				return fail("successful destination result is incomplete")
			}
		} else if result.Snapshot != "" || result.Category == "" {
			return fail("failed destination result is unusable")
		}
		if result.VerifiedAt != "" {
			return fail("a capture never records its own verification")
		}
	}
	if point.Outcome == StatusSucceeded {
		for _, result := range point.Destinations {
			if result.Outcome != StatusSucceeded {
				return fail("successful point has a failed destination")
			}
		}
	}
	seen := map[string]bool{}
	for _, component := range point.Components {
		if !backupSourceID.MatchString(component.Component) || seen[component.Component] ||
			component.Format == "" || component.Artifact == "" || component.Validation == "" {
			return fail("component identity or contract is unusable")
		}
		seen[component.Component] = true
		switch component.Outcome {
		case StatusSucceeded:
			if !backupDigest.MatchString(component.SHA256) || component.SizeBytes <= 0 {
				return fail("a validated component records its size and digest")
			}
			if _, err := time.Parse(time.RFC3339, component.CapturedAt); err != nil {
				return fail("component capture time is unusable")
			}
		case StatusFailed:
			if component.SHA256 != "" || component.SizeBytes != 0 || component.CapturedAt != "" ||
				component.Category == "" || !backupPointCategories[component.Category] {
				return fail("a stale component records only its failure")
			}
		default:
			return fail("component outcome is invalid")
		}
	}
	if point.Generation != "" || point.ManifestSHA256 != "" || point.RootOfTrustSHA256 != "" || point.Synthetic {
		if point.Source == "" || !seedGeneration.MatchString(point.Generation) ||
			!backupDigest.MatchString(point.ManifestSHA256) || !backupDigest.MatchString(point.RootOfTrustSHA256) {
			return fail("a published seed records its generation and digests")
		}
	}
	referenced := map[string]bool{}
	for _, reference := range point.References {
		if point.Source == "" || !backupSourceID.MatchString(reference.Source) ||
			referenced[reference.Source] || !backupPointID.MatchString(reference.Point) {
			return fail("seed references are unusable")
		}
		referenced[reference.Source] = true
	}
	return nil
}

// RecordBackupPoint stores one immutable result. Exact redelivery is a no-op;
// the same point identity can never be rewritten into another capture.
func (s *Store) RecordBackupPoint(point BackupPoint) (bool, error) {
	if err := validateBackupPoint(point); err != nil {
		return false, err
	}
	tx, err := s.db.Begin()
	if err != nil {
		return false, err
	}
	defer tx.Rollback()
	current, err := backupPointByID(tx, point.PointID)
	switch {
	case err == nil:
		if !reflect.DeepEqual(withoutVerification(current), point) {
			return false, fmt.Errorf("%w: point %s", ErrBackupPointConflict, point.PointID)
		}
		return false, tx.Commit()
	case !errors.Is(err, ErrNotFound):
		return false, err
	}
	if _, err := tx.Exec(`INSERT INTO backup_points
		(point_id, target_id, deployment, unit, backup_id, volume, source_database, source,
		 policy, desired_sha, run_kind, nominal_at, timing, outcome, category,
		 started_at, completed_at, generation, manifest_sha256, root_of_trust_sha256, synthetic,
		 recorded_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		point.PointID, point.TargetID, point.Deployment, point.Unit, point.Backup,
		point.Volume, point.Database, point.Source, point.Policy, point.DesiredSHA, point.RunKind,
		point.NominalAt, point.Timing, point.Outcome, point.Category,
		point.StartedAt, point.CompletedAt, point.Generation, point.ManifestSHA256,
		point.RootOfTrustSHA256, point.Synthetic, now()); err != nil {
		return false, err
	}
	for index, result := range point.Destinations {
		if _, err := tx.Exec(`INSERT INTO backup_point_destinations
			(point_id, position, destination, outcome, snapshot, category)
			VALUES (?, ?, ?, ?, ?, ?)`, point.PointID, index, result.Destination,
			result.Outcome, result.Snapshot, result.Category); err != nil {
			return false, err
		}
	}
	for index, component := range point.Components {
		if _, err := tx.Exec(`INSERT INTO backup_point_components
			(point_id, position, component, format, artifact, outcome, captured_at,
			 size_bytes, sha256, validation, category)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`, point.PointID, index,
			component.Component, component.Format, component.Artifact, component.Outcome,
			component.CapturedAt, component.SizeBytes, component.SHA256, component.Validation,
			component.Category); err != nil {
			return false, err
		}
	}
	for _, reference := range point.References {
		if _, err := tx.Exec(`INSERT INTO backup_point_references
			(point_id, source, reference_point) VALUES (?, ?, ?)`,
			point.PointID, reference.Source, reference.Point); err != nil {
			return false, err
		}
	}
	return true, tx.Commit()
}

// withoutVerification is the capture as reported: verification times are
// written later by read-backs, so a replayed capture never contradicts them.
func withoutVerification(point BackupPoint) BackupPoint {
	destinations := make([]BackupPointDestination, 0, len(point.Destinations))
	for _, destination := range point.Destinations {
		destination.VerifiedAt = ""
		destinations = append(destinations, destination)
	}
	point.Destinations = destinations
	return point
}

// RecordBackupVerification marks one destination of one point as
// independently proved: a read-back from that repository alone materialized
// the exact recorded snapshot and, for a seed, the exact published manifest.
// A read-back of anything else proves nothing and leaves the row untouched;
// only a storage failure is returned as an error.
func (s *Store) RecordBackupVerification(pointID, destination, snapshot, manifestSHA256, verifiedAt string) (bool, error) {
	if !backupPointID.MatchString(pointID) || !providerSnapshotID.MatchString(snapshot) {
		return false, nil
	}
	if _, err := time.Parse(time.RFC3339, verifiedAt); err != nil {
		return false, nil
	}
	tx, err := s.db.Begin()
	if err != nil {
		return false, err
	}
	defer tx.Rollback()
	point, err := backupPointByID(tx, pointID)
	if errors.Is(err, ErrNotFound) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if point.ManifestSHA256 != manifestSHA256 {
		return false, nil
	}
	for _, stored := range point.Destinations {
		if stored.Destination != destination {
			continue
		}
		if stored.Outcome != StatusSucceeded || stored.Snapshot != snapshot {
			return false, nil
		}
		if stored.VerifiedAt != "" {
			return true, tx.Commit()
		}
		if _, err := tx.Exec(`UPDATE backup_point_destinations SET verified_at = ?
			WHERE point_id = ? AND destination = ?`, verifiedAt, pointID, destination); err != nil {
			return false, err
		}
		return true, tx.Commit()
	}
	return false, nil
}

type pointQuerier interface {
	QueryRow(query string, args ...any) *sql.Row
	Query(query string, args ...any) (*sql.Rows, error)
}

func backupPointByID(q pointQuerier, pointID string) (BackupPoint, error) {
	var point BackupPoint
	err := q.QueryRow(`SELECT point_id, target_id, deployment, unit, backup_id, volume,
		source_database, source, policy, desired_sha, run_kind, nominal_at, timing, outcome,
		category, started_at, completed_at, generation, manifest_sha256, root_of_trust_sha256,
		synthetic FROM backup_points WHERE point_id = ?`, pointID).
		Scan(&point.PointID, &point.TargetID, &point.Deployment, &point.Unit, &point.Backup,
			&point.Volume, &point.Database, &point.Source, &point.Policy, &point.DesiredSHA,
			&point.RunKind, &point.NominalAt, &point.Timing, &point.Outcome, &point.Category,
			&point.StartedAt, &point.CompletedAt, &point.Generation, &point.ManifestSHA256,
			&point.RootOfTrustSHA256, &point.Synthetic)
	if errors.Is(err, sql.ErrNoRows) {
		return BackupPoint{}, ErrNotFound
	}
	if err != nil {
		return BackupPoint{}, err
	}
	rows, err := q.Query(`SELECT destination, outcome, snapshot, category, verified_at
		FROM backup_point_destinations WHERE point_id = ? ORDER BY position`, pointID)
	if err != nil {
		return BackupPoint{}, err
	}
	for rows.Next() {
		var result BackupPointDestination
		if err := rows.Scan(&result.Destination, &result.Outcome, &result.Snapshot,
			&result.Category, &result.VerifiedAt); err != nil {
			rows.Close()
			return BackupPoint{}, err
		}
		point.Destinations = append(point.Destinations, result)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return BackupPoint{}, err
	}
	rows.Close()
	componentRows, err := q.Query(`SELECT component, format, artifact, outcome, captured_at,
		size_bytes, sha256, validation, category FROM backup_point_components
		WHERE point_id = ? ORDER BY position`, pointID)
	if err != nil {
		return BackupPoint{}, err
	}
	for componentRows.Next() {
		var component BackupPointComponent
		if err := componentRows.Scan(&component.Component, &component.Format, &component.Artifact,
			&component.Outcome, &component.CapturedAt, &component.SizeBytes, &component.SHA256,
			&component.Validation, &component.Category); err != nil {
			componentRows.Close()
			return BackupPoint{}, err
		}
		point.Components = append(point.Components, component)
	}
	if err := componentRows.Err(); err != nil {
		componentRows.Close()
		return BackupPoint{}, err
	}
	componentRows.Close()
	referenceRows, err := q.Query(`SELECT source, reference_point FROM backup_point_references
		WHERE point_id = ? ORDER BY rowid`, pointID)
	if err != nil {
		return BackupPoint{}, err
	}
	defer referenceRows.Close()
	for referenceRows.Next() {
		var reference BackupPointReference
		if err := referenceRows.Scan(&reference.Source, &reference.Point); err != nil {
			return BackupPoint{}, err
		}
		point.References = append(point.References, reference)
	}
	return point, referenceRows.Err()
}

func (s *Store) BackupPointByID(pointID string) (BackupPoint, error) {
	return backupPointByID(s.db, pointID)
}

func (s *Store) latestBackupPoint(where string, args ...any) (BackupPoint, error) {
	var pointID string
	err := s.db.QueryRow(`SELECT point_id FROM backup_points WHERE `+where+
		` ORDER BY completed_at DESC, point_id LIMIT 1`, args...).Scan(&pointID)
	if errors.Is(err, sql.ErrNoRows) {
		return BackupPoint{}, ErrNotFound
	}
	if err != nil {
		return BackupPoint{}, err
	}
	return s.BackupPointByID(pointID)
}

func (s *Store) LatestBackupPoint(deployment, unit, backup string) (BackupPoint, error) {
	return s.latestBackupPoint(`deployment = ? AND unit = ? AND backup_id = ?`, deployment, unit, backup)
}

func (s *Store) LatestBackupPointOfKind(deployment, unit, backup, kind string) (BackupPoint, error) {
	return s.latestBackupPoint(`deployment = ? AND unit = ? AND backup_id = ? AND run_kind = ?`,
		deployment, unit, backup, kind)
}

// LatestSucceededSourcePoint returns the newest succeeded point of one
// platform source that was written to every destination, or ErrNotFound. It
// is what a recovery seed may reference: a point either repository can
// rebuild from.
func (s *Store) LatestSucceededSourcePoint(source string) (BackupPoint, error) {
	return s.latestBackupPoint(`source = ? AND outcome = ? AND
		(SELECT COUNT(*) FROM backup_point_destinations d WHERE d.point_id = backup_points.point_id) = 2`,
		source, StatusSucceeded)
}

// HasBackupPointAt reports whether a target already recorded a point of one
// source for one nominal calendar event, whatever its outcome.
func (s *Store) HasBackupPointAt(targetID, source, nominalAt string) (bool, error) {
	var count int
	err := s.db.QueryRow(`SELECT COUNT(*) FROM backup_points
		WHERE target_id = ? AND source = ? AND nominal_at = ?`, targetID, source, nominalAt).Scan(&count)
	return count > 0, err
}

// BackupPointFilter selects points by platform source or deployment coverage.
type BackupPointFilter struct {
	Source     string
	Deployment string
	Unit       string
	Backup     string
	Limit      int
}

// BackupPoints lists recorded points newest first.
func (s *Store) BackupPoints(filter BackupPointFilter) ([]BackupPoint, error) {
	query := `SELECT point_id FROM backup_points WHERE 1 = 1`
	var args []any
	if filter.Source != "" {
		query += ` AND source = ?`
		args = append(args, filter.Source)
	}
	if filter.Deployment != "" {
		query += ` AND deployment = ?`
		args = append(args, filter.Deployment)
	}
	if filter.Unit != "" {
		query += ` AND unit = ?`
		args = append(args, filter.Unit)
	}
	if filter.Backup != "" {
		query += ` AND backup_id = ?`
		args = append(args, filter.Backup)
	}
	query += ` ORDER BY completed_at DESC, point_id`
	if filter.Limit > 0 {
		query += fmt.Sprintf(` LIMIT %d`, filter.Limit)
	}
	rows, err := s.db.Query(query, args...)
	if err != nil {
		return nil, err
	}
	var ids []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			rows.Close()
			return nil, err
		}
		ids = append(ids, id)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return nil, err
	}
	rows.Close()
	points := make([]BackupPoint, 0, len(ids))
	for _, id := range ids {
		point, err := s.BackupPointByID(id)
		if err != nil {
			return nil, err
		}
		points = append(points, point)
	}
	return points, nil
}

func (s *Store) CountBackupPoints() (int, error) {
	var count int
	err := s.db.QueryRow(`SELECT COUNT(*) FROM backup_points`).Scan(&count)
	return count, err
}
