package store

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"time"
)

// Generic artifact origins. Each stream of one family and variant is ordered
// per origin, so first-party builds and deliberate imports never reorder each
// other.
const (
	OriginRepositoryBuild = "repository-build"
	OriginExternalImport  = "external-import"
)

var (
	// ErrArtifactImmutable refuses to overwrite a named version with
	// different bytes or different provenance.
	ErrArtifactImmutable = errors.New("this artifact version already exists and is immutable")
	// ErrFamilyOwned refuses a publication into a family another repository
	// already publishes.
	ErrFamilyOwned = errors.New("this artifact family is published by another repository")
	// ErrArtifactNotImported refuses explicit deletion of anything but an
	// external import; first-party retention is automatic.
	ErrArtifactNotImported = errors.New("only an externally imported artifact can be deleted explicitly")
	// ErrHostRuntimeReserved keeps managed-host releases on their dedicated
	// promotion path and fixed provenance.
	ErrHostRuntimeReserved = errors.New("the managed-host runtime family has a dedicated promotion path")
	// ErrArtifactReferenced refuses deletion while desired, live, current or
	// in-flight state still retains the artifact.
	ErrArtifactReferenced = errors.New("this artifact is the desired or live revision of an installation")
	// ErrReleaseUnresolved means accepted desired state does not prove one
	// source repository and commit for every member of a grouped release.
	ErrReleaseUnresolved = errors.New("release does not resolve to one current source commit")
)

// GenericArtifact is one immutable registry record: a named version of one
// artifact family for one platform variant, bound to content-addressed bytes.
type GenericArtifact struct {
	ID        int64
	Family    string
	Version   string
	Variant   string
	Origin    string
	Digest    string
	Size      int64
	Ordinal   int64
	CreatedAt string
	// Repository-build provenance. The path is denormalized so the record
	// survives a later unbind of the publishing repository.
	RepositoryID   sql.NullInt64
	RepositoryPath string
	SourceCommit   string
	// External-import provenance.
	Vendor           string
	OriginURL        string
	Importer         string
	UpstreamChecksum string
	// SupersededAt starts the fixed first-party grace clock when a newer
	// publication takes the stream head. Imports never carry it.
	SupersededAt sql.NullString
}

// PublishArtifact records one first-party publication and advances its
// ordered stream. An exact repeat is idempotent; a different digest or a
// different origin under the same name is refused as immutable.
func (s *Store) PublishArtifact(repositoryID int64, repositoryPath, sourceCommit,
	family, version, variant, digest string, size int64) (GenericArtifact, bool, error) {
	if family == HostRuntimeFamily {
		return GenericArtifact{}, false, ErrHostRuntimeReserved
	}
	guard, err := s.LockRepositoryUse(repositoryID)
	if err != nil {
		return GenericArtifact{}, false, err
	}
	defer guard.Close()

	return s.insertArtifact(GenericArtifact{
		Family: family, Version: version, Variant: variant,
		Origin: OriginRepositoryBuild, Digest: digest, Size: size,
		RepositoryID:   sql.NullInt64{Int64: repositoryID, Valid: true},
		RepositoryPath: repositoryPath, SourceCommit: sourceCommit,
	})
}

// ImportArtifact records one deliberate external import and advances its
// ordered stream.
func (s *Store) ImportArtifact(family, version, variant, digest string, size int64,
	vendor, originURL, importer, upstreamChecksum string) (GenericArtifact, bool, error) {
	if family == HostRuntimeFamily {
		return GenericArtifact{}, false, ErrHostRuntimeReserved
	}
	return s.insertArtifact(GenericArtifact{
		Family: family, Version: version, Variant: variant,
		Origin: OriginExternalImport, Digest: digest, Size: size,
		Vendor: vendor, OriginURL: originURL, Importer: importer,
		UpstreamChecksum: upstreamChecksum,
	})
}

func (s *Store) insertArtifact(artifact GenericArtifact) (GenericArtifact, bool, error) {
	// Every publication commits its record here, so holding the publication
	// lock in this one place keeps a record from appearing inside a running
	// sweep even if a caller streamed its bytes without taking it first.
	// Callers that do hold it are shared holders and pass through.
	guard, err := s.LockArtifactPublication()
	if err != nil {
		return GenericArtifact{}, false, err
	}
	defer guard.Close()

	tx, err := s.db.Begin()
	if err != nil {
		return GenericArtifact{}, false, err
	}
	defer tx.Rollback()

	existing, err := scanGenericArtifact(tx.QueryRow(genericArtifactSelect+
		` WHERE family = ? AND version = ? AND variant = ?`,
		artifact.Family, artifact.Version, artifact.Variant))
	if err == nil {
		// The registry is immutable: the exact same publication is an
		// idempotent retry, anything else under the same name is refused.
		if existing.Origin == artifact.Origin && existing.Digest == artifact.Digest &&
			(artifact.Origin != OriginRepositoryBuild ||
				existing.RepositoryID.Int64 == artifact.RepositoryID.Int64 &&
					existing.SourceCommit == artifact.SourceCommit) {
			return existing, true, nil
		}
		return GenericArtifact{}, false, ErrArtifactImmutable
	}
	if !errors.Is(err, ErrNotFound) {
		return GenericArtifact{}, false, err
	}

	if artifact.Origin == OriginRepositoryBuild {
		// The first publishing repository owns the family's build stream.
		var owner int64
		err := tx.QueryRow(`SELECT repository_id FROM generic_artifacts
            WHERE family = ? AND origin = ? AND repository_id IS NOT NULL
            ORDER BY id DESC LIMIT 1`, artifact.Family, OriginRepositoryBuild).Scan(&owner)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return GenericArtifact{}, false, err
		}
		if err == nil && owner != artifact.RepositoryID.Int64 {
			return GenericArtifact{}, false, ErrFamilyOwned
		}
	}

	stamp := now()
	var ordinal int64
	if err := tx.QueryRow(`SELECT COALESCE(MAX(ordinal), 0) + 1 FROM generic_artifacts
        WHERE family = ? AND variant = ? AND origin = ?`,
		artifact.Family, artifact.Variant, artifact.Origin).Scan(&ordinal); err != nil {
		return GenericArtifact{}, false, err
	}
	if artifact.Origin == OriginRepositoryBuild {
		// The superseded stamp starts the fixed grace clock on the previous
		// head. Imports remain until explicit deletion, so they get no stamp.
		if _, err := tx.Exec(`UPDATE generic_artifacts SET superseded_at = ?
            WHERE family = ? AND variant = ? AND origin = ? AND superseded_at IS NULL`,
			stamp, artifact.Family, artifact.Variant, OriginRepositoryBuild); err != nil {
			return GenericArtifact{}, false, err
		}
	}
	result, err := tx.Exec(`INSERT INTO generic_artifacts
        (family, version, variant, origin, digest, size, ordinal, created_at,
         repository_id, repository_path, source_commit,
         vendor, origin_url, importer, upstream_checksum)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		artifact.Family, artifact.Version, artifact.Variant, artifact.Origin,
		artifact.Digest, artifact.Size, ordinal, stamp,
		artifact.RepositoryID, artifact.RepositoryPath, artifact.SourceCommit,
		artifact.Vendor, artifact.OriginURL, artifact.Importer, artifact.UpstreamChecksum)
	if err != nil {
		return GenericArtifact{}, false, err
	}
	id, err := result.LastInsertId()
	if err != nil {
		return GenericArtifact{}, false, err
	}
	if _, err := tx.Exec(`INSERT INTO artifact_blobs (digest, size, created_at)
        VALUES (?, ?, ?) ON CONFLICT (digest) DO NOTHING`,
		artifact.Digest, artifact.Size, stamp); err != nil {
		return GenericArtifact{}, false, err
	}
	inserted, err := scanGenericArtifact(tx.QueryRow(genericArtifactSelect+` WHERE id = ?`, id))
	if err != nil {
		return GenericArtifact{}, false, err
	}
	return inserted, false, tx.Commit()
}

// ArtifactFamilyOwner returns the repository that owns a family's build
// stream, if one has published into it. The first publisher owns the family,
// so callers can refuse an unauthorized publication before streaming bytes.
func (s *Store) ArtifactFamilyOwner(family string) (int64, bool, error) {
	var owner int64
	err := s.db.QueryRow(`SELECT repository_id FROM generic_artifacts
        WHERE family = ? AND origin = ? AND repository_id IS NOT NULL
        ORDER BY id DESC LIMIT 1`, family, OriginRepositoryBuild).Scan(&owner)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, false, nil
	}
	if err != nil {
		return 0, false, err
	}
	return owner, true, nil
}

// ArtifactStreamHead returns the newest record of one family and platform
// variant. Accepting a publication or a deliberate import advances the head
// immediately, so an installation tracking the stream acquires one newest
// desired revision without a separate promotion or apply step.
func (s *Store) ArtifactStreamHead(family, variant string) (GenericArtifact, error) {
	return scanGenericArtifact(s.db.QueryRow(genericArtifactSelect+
		` WHERE family = ? AND variant = ? ORDER BY id DESC LIMIT 1`, family, variant))
}

// ArtifactForRelease returns the repository-build artifact made from the same
// source repository and commit as every currently accepted member of a grouped
// deployment release. Missing provenance and release skew fail closed.
func (s *Store) ArtifactForRelease(deployment, release, family, variant string) (GenericArtifact, error) {
	tx, err := s.beginRead()
	if err != nil {
		return GenericArtifact{}, err
	}
	defer tx.Rollback()
	rows, err := tx.Query(`SELECT artifact.repository_id, artifact.source_commit
		FROM deployment_artifact_pins pin
		JOIN deployments deployment ON deployment.id = pin.deployment_id
		JOIN repositories deployment_repository ON deployment_repository.deployment_id = deployment.id
		LEFT JOIN product_artifacts artifact ON artifact.id = (
			SELECT candidate.id FROM product_artifacts candidate
			WHERE candidate.deployment_repository_id = deployment_repository.id
			AND candidate.unit = pin.unit AND candidate.service = pin.service AND candidate.package_path = pin.package_path
			AND candidate.digest = pin.digest AND candidate.promotion_state = ?
			ORDER BY candidate.updated_at DESC, candidate.id DESC LIMIT 1)
		WHERE deployment.name = ? AND pin.release_group = ?
		ORDER BY pin.service, pin.package_path`, PromotionCurrent, deployment, release)
	if err != nil {
		return GenericArtifact{}, err
	}
	var repositoryID int64
	var sourceCommit string
	found := false
	for rows.Next() {
		var rowRepository sql.NullInt64
		var rowCommit sql.NullString
		if err := rows.Scan(&rowRepository, &rowCommit); err != nil {
			rows.Close()
			return GenericArtifact{}, err
		}
		if !rowRepository.Valid || !rowCommit.Valid || rowCommit.String == "" {
			rows.Close()
			return GenericArtifact{}, ErrReleaseUnresolved
		}
		if found && (repositoryID != rowRepository.Int64 || sourceCommit != rowCommit.String) {
			rows.Close()
			return GenericArtifact{}, ErrReleaseUnresolved
		}
		found = true
		repositoryID = rowRepository.Int64
		sourceCommit = rowCommit.String
	}
	if err := rows.Close(); err != nil {
		return GenericArtifact{}, err
	}
	if err := rows.Err(); err != nil {
		return GenericArtifact{}, err
	}
	if !found {
		return GenericArtifact{}, ErrReleaseUnresolved
	}
	return scanGenericArtifact(tx.QueryRow(genericArtifactSelect+
		` WHERE family = ? AND variant = ? AND origin = ? AND repository_id = ? AND source_commit = ?
		ORDER BY id DESC LIMIT 1`, family, variant, OriginRepositoryBuild, repositoryID, sourceCommit))
}

// ArtifactByName returns the record of one exact named version.
func (s *Store) ArtifactByName(family, version, variant string) (GenericArtifact, error) {
	return scanGenericArtifact(s.db.QueryRow(genericArtifactSelect+
		` WHERE family = ? AND version = ? AND variant = ?`, family, version, variant))
}

// ExecutorMayReadHostArtifact authorizes an exact pinned host unit or an
// activation already in flight on this executor.
func (s *Store) ExecutorMayReadHostArtifact(targetID, executorID, family, variant, version, digest string) (bool, error) {
	var count int
	err := s.db.QueryRow(`SELECT COUNT(*) FROM units
		WHERE target = ? AND executor_id = ? AND runtime = 'host-application'
		AND host_family = ? AND host_variant = ? AND host_version = ? AND host_digest = ?`,
		targetID, executorID, family, variant, version, digest).Scan(&count)
	if err != nil || count > 0 {
		return count > 0, err
	}
	rows, err := s.db.Query(`SELECT st.payload FROM operations o JOIN steps st ON st.operation_id = o.id
		WHERE o.target_id = ? AND o.executor_id = ? AND o.type = ? AND o.status IN (?, ?)`,
		targetID, executorID, OpHostApplicationActivate, StatusQueued, StatusRunning)
	if err != nil {
		return false, err
	}
	defer rows.Close()
	for rows.Next() {
		var payload string
		if err := rows.Scan(&payload); err != nil {
			return false, err
		}
		var body struct {
			HostApplication *struct {
				Artifact struct {
					Family  string `json:"family"`
					Variant string `json:"variant"`
					Version string `json:"version"`
					Digest  string `json:"digest"`
				} `json:"artifact"`
			} `json:"host_application"`
		}
		if json.Unmarshal([]byte(payload), &body) == nil && body.HostApplication != nil {
			pin := body.HostApplication.Artifact
			if pin.Family == family && pin.Variant == variant && pin.Version == version && pin.Digest == digest {
				return true, nil
			}
		}
	}
	return false, rows.Err()
}

// GenericArtifacts returns all records, or one family's, in stream order.
func (s *Store) GenericArtifacts(family string) ([]GenericArtifact, error) {
	query := genericArtifactSelect
	args := []any{}
	if family != "" {
		query += ` WHERE family = ?`
		args = append(args, family)
	}
	query += ` ORDER BY family, variant, origin, ordinal`
	rows, err := s.db.Query(query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var artifacts []GenericArtifact
	for rows.Next() {
		artifact, err := scanGenericArtifact(rows)
		if err != nil {
			return nil, err
		}
		artifacts = append(artifacts, artifact)
	}
	return artifacts, rows.Err()
}

// artifactUnreferenced is the complete retention predicate: an artifact is
// free only while no installation names it as desired or live and no operation
// carrying it is still queued or running. The in-flight half matters because
// desired state can move on while an executor is materializing the revision it
// was told to select, which would otherwise leave that operation reaching for
// bytes retention had just released.
const artifactUnreferenced = `
        NOT EXISTS (SELECT 1 FROM installations i
            WHERE i.family = generic_artifacts.family AND i.variant = generic_artifacts.variant
            AND (i.desired_version = generic_artifacts.version
                OR i.live_version = generic_artifacts.version))
		AND NOT EXISTS (SELECT 1 FROM units u
			WHERE u.runtime = 'host-application'
			AND u.host_family = generic_artifacts.family AND u.host_variant = generic_artifacts.variant
			AND ((u.host_version = generic_artifacts.version AND u.host_digest = generic_artifacts.digest)
				OR (u.live_host_version = generic_artifacts.version AND u.live_host_digest = generic_artifacts.digest)))
		AND NOT EXISTS (SELECT 1 FROM host_runtime_pins runtime_pin
			WHERE runtime_pin.artifact_id = generic_artifacts.id)
        AND NOT EXISTS (SELECT 1 FROM operations o JOIN steps st ON st.operation_id = o.id
			WHERE o.type IN ('` + OpInstallationSelect + `', '` + OpAgentReconcile + `', '` + OpUserConfigurationReconcile + `', '` + OpHostApplicationActivate + `')
			AND o.status IN ('queued', 'running')
			AND CASE WHEN json_valid(st.payload) THEN
					COALESCE(json_extract(st.payload, '$.family'), json_extract(st.payload, '$.host_application.artifact.family')) || '/' ||
					COALESCE(json_extract(st.payload, '$.variant'), json_extract(st.payload, '$.host_application.artifact.variant')) || '/' ||
					COALESCE(json_extract(st.payload, '$.version'), json_extract(st.payload, '$.host_application.artifact.version')) END
                = generic_artifacts.family || '/' || generic_artifacts.variant || '/' ||
                    generic_artifacts.version)`

const hostRuntimeCurrent = `generic_artifacts.family = '` + HostRuntimeFamily + `'
		AND generic_artifacts.variant = '` + HostRuntimeVariant + `'
		AND generic_artifacts.id = (SELECT current.id FROM generic_artifacts current
			WHERE current.family = '` + HostRuntimeFamily + `'
			AND current.variant = '` + HostRuntimeVariant + `'
			ORDER BY current.ordinal DESC, current.id DESC LIMIT 1)`

const hostRuntimeCollectible = `generic_artifacts.family = '` + HostRuntimeFamily + `'
		AND generic_artifacts.variant = '` + HostRuntimeVariant + `'
		AND NOT (` + hostRuntimeCurrent + `)`

// ExpiredArtifacts returns unreferenced records eligible for collection.
// Ordinary first-party revisions keep their fixed grace period; managed-host
// runtimes keep only the current and operation-pinned revisions.
func (s *Store) ExpiredArtifacts(grace time.Duration) ([]GenericArtifact, error) {
	if err := s.pruneHostRuntimePins(); err != nil {
		return nil, err
	}
	cutoff := time.Now().UTC().Add(-grace).Format(time.RFC3339Nano)
	rows, err := s.db.Query(genericArtifactSelect+`
		WHERE ((origin = ? AND superseded_at IS NOT NULL AND superseded_at < ?)
			OR (`+hostRuntimeCollectible+`))
        AND `+artifactUnreferenced+`
        ORDER BY id`, OriginRepositoryBuild, cutoff)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var artifacts []GenericArtifact
	for rows.Next() {
		artifact, err := scanGenericArtifact(rows)
		if err != nil {
			return nil, err
		}
		artifacts = append(artifacts, artifact)
	}
	return artifacts, rows.Err()
}

// DeleteExpiredArtifact removes one retention candidate only while it remains
// superseded or an older managed-host runtime, and still unreferenced. Keeping
// those predicates in the deletion closes races with new references and heads.
func (s *Store) DeleteExpiredArtifact(id int64) error {
	_, err := s.db.Exec(`DELETE FROM generic_artifacts
		WHERE id = ? AND ((origin = ? AND superseded_at IS NOT NULL)
			OR (`+hostRuntimeCollectible+`)) AND `+artifactUnreferenced,
		id, OriginRepositoryBuild)
	return err
}

// DeleteImportedArtifact removes one externally imported record. First-party
// records follow automatic retention and are refused here.
func (s *Store) DeleteImportedArtifact(family, version, variant string) (GenericArtifact, error) {
	artifact, err := s.ArtifactByName(family, version, variant)
	if err != nil {
		return GenericArtifact{}, err
	}
	if artifact.Origin != OriginExternalImport {
		return GenericArtifact{}, ErrArtifactNotImported
	}
	// The reference check is the deletion's own predicate, so an import cannot
	// be removed by a command that raced a selection or a new desired revision.
	result, err := s.db.Exec(`DELETE FROM generic_artifacts WHERE id = ?
		AND NOT (`+hostRuntimeCurrent+`) AND `+artifactUnreferenced,
		artifact.ID)
	if err != nil {
		return GenericArtifact{}, err
	}
	removed, err := result.RowsAffected()
	if err != nil {
		return GenericArtifact{}, err
	}
	if removed == 0 {
		return GenericArtifact{}, ErrArtifactReferenced
	}
	return artifact, nil
}

// UnreferencedBlobs returns digests no registry record references anymore.
// Their rows remain — and stay inside backup coverage — until ForgetBlob
// confirms the stored bytes are gone.
func (s *Store) UnreferencedBlobs() ([]string, error) {
	rows, err := s.db.Query(`SELECT digest FROM artifact_blobs
        WHERE digest NOT IN (SELECT digest FROM generic_artifacts) ORDER BY digest`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var digests []string
	for rows.Next() {
		var digest string
		if err := rows.Scan(&digest); err != nil {
			return nil, err
		}
		digests = append(digests, digest)
	}
	return digests, rows.Err()
}

// ForgetBlob removes a blob record after its bytes were deleted from the
// store. It refuses while any registry record still references the digest.
func (s *Store) ForgetBlob(digest string) error {
	result, err := s.db.Exec(`DELETE FROM artifact_blobs
        WHERE digest = ? AND digest NOT IN (SELECT digest FROM generic_artifacts)`, digest)
	if err != nil {
		return err
	}
	changed, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if changed == 0 {
		return fmt.Errorf("blob %s is still referenced or unknown", digest)
	}
	return nil
}

const genericArtifactSelect = `SELECT id, family, version, variant, origin, digest, size,
        ordinal, created_at, repository_id, repository_path, source_commit,
        vendor, origin_url, importer, upstream_checksum, superseded_at
        FROM generic_artifacts`

func scanGenericArtifact(row scanner) (GenericArtifact, error) {
	var artifact GenericArtifact
	err := row.Scan(&artifact.ID, &artifact.Family, &artifact.Version, &artifact.Variant,
		&artifact.Origin, &artifact.Digest, &artifact.Size, &artifact.Ordinal,
		&artifact.CreatedAt, &artifact.RepositoryID, &artifact.RepositoryPath,
		&artifact.SourceCommit, &artifact.Vendor, &artifact.OriginURL, &artifact.Importer,
		&artifact.UpstreamChecksum, &artifact.SupersededAt)
	if errors.Is(err, sql.ErrNoRows) {
		return GenericArtifact{}, ErrNotFound
	}
	return artifact, err
}
