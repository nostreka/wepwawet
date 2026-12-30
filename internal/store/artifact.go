package store

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"

	"github.com/nostreka/wepwawet/internal/instance"
)

// ArtifactPin is one value-free package digest followed by a deployment
// service in an accepted revision.
type ArtifactPin struct {
	PackagePath string
	Digest      string
	Service     string
	// Unit is the only unit the package is followed in, and is empty when the
	// service follows it in every unit.
	Unit string
	// ReleaseGroup names the release asserting one source commit for this
	// package, and is empty for an independently promoted one.
	ReleaseGroup string
}

// reconcileCurrentArtifacts advances reports whose exact package digest is in
// the accepted deployment document. It runs inside revision acceptance so
// desired state and the value-free promotion ledger cannot diverge.
func reconcileCurrentArtifacts(tx *sql.Tx, deploymentID int64, artifacts []ArtifactPin) error {
	var repositoryID int64
	if err := tx.QueryRow(`SELECT id FROM repositories WHERE deployment_id = ?`, deploymentID).
		Scan(&repositoryID); err != nil {
		return err
	}
	stamp := now()
	if _, err := tx.Exec(`DELETE FROM deployment_artifact_pins WHERE deployment_id = ?`, deploymentID); err != nil {
		return err
	}
	for _, artifact := range artifacts {
		if _, err := tx.Exec(`INSERT INTO deployment_artifact_pins
			(deployment_id, package_path, digest, service, unit, release_group)
			VALUES (?, ?, ?, ?, ?, ?)`, deploymentID, artifact.PackagePath, artifact.Digest,
			artifact.Service, artifact.Unit, artifact.ReleaseGroup); err != nil {
			return err
		}
		// Desired state owns the selected digest. Supersede the previous report
		// before looking for provenance for the replacement, because a valid
		// hand-authored digest may never have been reported to Wepwawet.
		if _, err := tx.Exec(`UPDATE product_artifacts
			SET promotion_state = ?, updated_at = ?
			WHERE deployment_repository_id = ? AND unit = ? AND service = ? AND promotion_state IN (?, ?)
			AND (package_path <> ? OR digest <> ?)`, PromotionSuperseded, stamp,
			repositoryID, artifact.Unit, artifact.Service, PromotionCurrent, PromotionMerged,
			artifact.PackagePath, artifact.Digest); err != nil {
			return err
		}
		// A package has one target in a deployment, so a report from before its
		// mapping was narrowed to a unit, or widened again, is still its report.
		var artifactID int64
		err := tx.QueryRow(`SELECT id FROM product_artifacts
            WHERE deployment_repository_id = ? AND service = ? AND package_path = ? AND digest = ?
            AND promotion_state IN (?, ?, ?, ?, ?, ?, ?)
            ORDER BY updated_at DESC, id DESC LIMIT 1`, repositoryID, artifact.Service,
			artifact.PackagePath, artifact.Digest, PromotionOpen, PromotionAutoMerge, PromotionMerged,
			PromotionSuperseded, PromotionCurrent, PromotionIncomplete, PromotionDiscarded).
			Scan(&artifactID)
		if errors.Is(err, sql.ErrNoRows) {
			continue
		}
		if err != nil {
			return err
		}
		if _, err := tx.Exec(`UPDATE product_artifacts
            SET promotion_state = ?, updated_at = ?
            WHERE id <> ? AND deployment_repository_id = ? AND unit = ? AND service = ?
            AND promotion_state = ?`, PromotionSuperseded, stamp, artifactID,
			repositoryID, artifact.Unit, artifact.Service, PromotionCurrent); err != nil {
			return err
		}
		if _, err := tx.Exec(`UPDATE product_artifacts
			SET pull_request_id = NULL, pull_request_number = NULL, promotion_state = ?, unit = ?, release_group = ?, updated_at = ?
			WHERE id = ?`,
			PromotionCurrent, artifact.Unit, artifact.ReleaseGroup, stamp, artifactID); err != nil {
			return err
		}
	}
	// A target removed from the accepted deployment revision can no longer
	// hold an open, merged, or current promotion. Keep its pull request link so
	// status retains ledger provenance without claiming the promotion is open.
	if _, err := tx.Exec(`UPDATE product_artifacts
		SET promotion_state = ?, updated_at = ?
		WHERE deployment_repository_id = ?
		AND promotion_state IN (?, ?, ?, ?)
		AND NOT EXISTS (
			SELECT 1 FROM deployment_artifact_pins pin
			WHERE pin.deployment_id = ? AND pin.service = product_artifacts.service
			AND pin.unit = product_artifacts.unit
		)`, PromotionSuperseded, stamp, repositoryID,
		PromotionOpen, PromotionAutoMerge, PromotionMerged, PromotionCurrent,
		deploymentID); err != nil {
		return err
	}
	return nil
}

// ReleaseGroupMember is one service digest in current accepted desired state.
// SourceCommit is empty when no current product report proves its provenance.
type ReleaseGroupMember struct {
	Service      string
	SourceCommit string
}

// ReleaseGroupStatus describes accepted release-group membership and the
// provenance currently known for it. Missing provenance is itself skew: an
// unreported digest can never make a group appear aligned.
type ReleaseGroupStatus struct {
	DeploymentRepositoryPath string
	ReleaseGroup             string
	Unit                     string // empty when the group covers every unit
	Members                  []ReleaseGroupMember
	Skew                     bool
}

// ReleaseGroups returns release groups from current accepted desired state,
// joining a report only when it proves the exact selected package digest.
func (s *Store) ReleaseGroups(deployment string) ([]ReleaseGroupStatus, error) {
	query := `SELECT repository.project_path, pin.release_group, pin.unit, pin.service,
		COALESCE((SELECT artifact.source_commit FROM product_artifacts artifact
			WHERE artifact.deployment_repository_id = repository.id
			AND artifact.unit = pin.unit AND artifact.service = pin.service
			AND artifact.package_path = pin.package_path
			AND artifact.digest = pin.digest
			AND artifact.promotion_state = ?
			ORDER BY artifact.updated_at DESC, artifact.id DESC LIMIT 1), '')
		FROM deployment_artifact_pins pin
		JOIN deployments deployment ON deployment.id = pin.deployment_id
		JOIN repositories repository ON repository.deployment_id = deployment.id
		WHERE pin.release_group <> ?`
	args := []any{PromotionCurrent, ""}
	if deployment != "" {
		query += ` AND deployment.name = ?`
		args = append(args, deployment)
	}
	query += ` ORDER BY repository.project_path, pin.release_group, pin.service, pin.package_path`
	rows, err := s.db.Query(query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var groups []ReleaseGroupStatus
	for rows.Next() {
		var repository, release, unit, service, sourceCommit string
		if err := rows.Scan(&repository, &release, &unit, &service, &sourceCommit); err != nil {
			return nil, err
		}
		if len(groups) == 0 || groups[len(groups)-1].DeploymentRepositoryPath != repository ||
			groups[len(groups)-1].ReleaseGroup != release {
			groups = append(groups, ReleaseGroupStatus{
				DeploymentRepositoryPath: repository,
				ReleaseGroup:             release,
				Unit:                     unit,
			})
		}
		group := &groups[len(groups)-1]
		group.Members = append(group.Members, ReleaseGroupMember{Service: service, SourceCommit: sourceCommit})
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	for index := range groups {
		first := ""
		for _, member := range groups[index].Members {
			if member.SourceCommit == "" {
				groups[index].Skew = true
				continue
			}
			if first == "" {
				first = member.SourceCommit
			} else if member.SourceCommit != first {
				groups[index].Skew = true
			}
		}
	}
	return groups, nil
}

const (
	PromotionUnmatched = "unmatched"
	// PromotionIncomplete is a verified member of a release group whose report
	// did not carry the whole group. It names the deployment service it would
	// update, but no branch, pull request or desired state was changed for it.
	PromotionIncomplete = "incomplete"
	PromotionOpen       = "open"
	PromotionAutoMerge  = "auto_merge"
	PromotionMerged     = "merged"
	PromotionDiscarded  = "discarded"
	PromotionCurrent    = "current"
	PromotionSuperseded = "superseded"
)

// PullRequestRef pairs OneDev's internal pull request id with its
// project-scoped pull request number.
type PullRequestRef struct {
	ID     int64
	Number int64
}

// Artifact is one verified immutable package report and its value-free
// promotion state.
type Artifact struct {
	ID                       int64
	RepositoryID             int64
	RepositoryPath           string
	SourceCommit             string
	PackagePath              string
	Digest                   string
	ReportedAt               string
	DeploymentRepositoryID   sql.NullInt64
	DeploymentRepositoryPath string
	Service                  string
	Unit                     string // empty when the promotion covers every unit
	PullRequestID            sql.NullInt64
	PullRequestNumber        sql.NullInt64
	PromotionState           string
	ReleaseGroup             string
	UpdatedAt                string
	// PublicInputs is what the publisher declared for this exact report, and
	// is empty when it declared nothing.
	PublicInputs []PublicInput
	// Workflow is the GitHub workflow file that reported this from a push to
	// the default branch, as GitHub signed it. Empty for any other report.
	Workflow string
}

// PullRequestRef returns the project-scoped reference (for example "#2") when
// known, or empty otherwise.
func (a Artifact) PullRequestRef() string {
	if !a.PullRequestNumber.Valid {
		return ""
	}
	return "#" + strconv.FormatInt(a.PullRequestNumber.Int64, 10)
}

// PullRequestURL returns the forge's web link for this pull request when its
// project-scoped number and deployment repository path are known.
func (a Artifact) PullRequestURL(baseURL string) string {
	if !a.PullRequestNumber.Valid || a.DeploymentRepositoryPath == "" {
		return ""
	}
	return pullRequestURL(baseURL, a.DeploymentRepositoryPath, a.PullRequestNumber.Int64)
}

func pullRequestURL(baseURL, projectPath string, number int64) string {
	if baseURL == "" {
		baseURL = instance.Current().ForgeURL()
	}
	pulls := "/~pulls/"
	if instance.Current().Forge == "github" {
		pulls = "/pull/"
	}
	return strings.TrimRight(baseURL, "/") + "/" + strings.Trim(projectPath, "/") + pulls + strconv.FormatInt(number, 10)
}

// ArtifactReport is one package digest in a product repository report.
type ArtifactReport struct {
	PackagePath  string
	Digest       string
	Workflow     string // see Artifact
	PublicInputs []PublicInput
}

// ArtifactRecord is the durable row produced for one report member. Idempotent
// means the report added nothing to it.
type ArtifactRecord struct {
	Artifact   Artifact
	Idempotent bool
}

// ArtifactIdentityConflictError refuses a different digest for an immutable
// repository, source commit and package path identity.
type ArtifactIdentityConflictError struct {
	SourceCommit   string
	PackagePath    string
	ExistingDigest string
	ReportedDigest string
}

func (e *ArtifactIdentityConflictError) Error() string {
	return fmt.Sprintf("artifact identity source_commit=%s package_path=%s already has digest %s; reported digest %s conflicts",
		e.SourceCommit, e.PackagePath, e.ExistingDigest, e.ReportedDigest)
}

// RecordArtifact inserts one verified report, or returns its existing row for
// an exact retry.
func (s *Store) RecordArtifact(repositoryID int64, sourceCommit, packagePath, digest string) (Artifact, bool, error) {
	recorded, err := s.RecordArtifacts(repositoryID, sourceCommit, []ArtifactReport{{
		PackagePath: packagePath,
		Digest:      digest,
	}})
	if err != nil {
		return Artifact{}, false, err
	}
	return recorded[0].Artifact, recorded[0].Idempotent, nil
}

// RecordArtifacts atomically inserts every verified member of one report. The
// insert precedes the identity read inside the transaction so concurrent
// writers serialize at SQLite's write boundary; a conflicting insert is then
// observed and rolled back. Historical ambiguous identities are left intact
// and refused even when the reported digest matches one of their rows. Public
// inputs contradicting a member's recorded ones roll back the whole report too.
func (s *Store) RecordArtifacts(repositoryID int64, sourceCommit string,
	reports []ArtifactReport) ([]ArtifactRecord, error) {
	guard, err := s.LockRepositoryUse(repositoryID)
	if err != nil {
		return nil, err
	}
	defer guard.Close()

	tx, err := s.db.Begin()
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	recorded := make([]ArtifactRecord, 0, len(reports))
	for _, report := range reports {
		stamp := now()
		result, err := tx.Exec(`INSERT INTO product_artifacts
            (repository_id, source_commit, package_path, digest, reported_at, promotion_state, updated_at)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT (repository_id, source_commit, package_path, digest) DO NOTHING`,
			repositoryID, sourceCommit, report.PackagePath, report.Digest,
			stamp, PromotionUnmatched, stamp)
		if err != nil {
			return nil, err
		}
		inserted, err := result.RowsAffected()
		if err != nil {
			return nil, err
		}
		var conflictingDigest string
		err = tx.QueryRow(`SELECT digest FROM product_artifacts
            WHERE repository_id = ? AND source_commit = ? AND package_path = ? AND digest <> ?
            ORDER BY id LIMIT 1`, repositoryID, sourceCommit, report.PackagePath, report.Digest).
			Scan(&conflictingDigest)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return nil, err
		}
		if err == nil {
			return nil, &ArtifactIdentityConflictError{
				SourceCommit: sourceCommit, PackagePath: report.PackagePath,
				ExistingDigest: conflictingDigest, ReportedDigest: report.Digest,
			}
		}
		if report.Workflow != "" {
			if _, err := tx.Exec(`UPDATE product_artifacts SET workflow = ?
                WHERE repository_id = ? AND source_commit = ? AND package_path = ? AND digest = ?`,
				report.Workflow, repositoryID, sourceCommit, report.PackagePath, report.Digest); err != nil {
				return nil, err
			}
		}
		artifact, err := scanArtifact(tx.QueryRow(artifactSelect+`
            WHERE a.repository_id = ? AND a.source_commit = ? AND a.package_path = ? AND a.digest = ?`,
			repositoryID, sourceCommit, report.PackagePath, report.Digest))
		if err != nil {
			return nil, err
		}
		attributed, err := recordPublicInputs(tx, &artifact, report.PublicInputs)
		if err != nil {
			return nil, err
		}
		recorded = append(recorded, ArtifactRecord{Artifact: artifact, Idempotent: inserted == 0 && !attributed})
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return recorded, nil
}

// SetArtifactPromotion records reconciliation and supersedes an older open PR
// state for the same unit and service. Advancing a report to current also
// supersedes the target's previous current report. An empty unit is the
// deployment-wide scope. releaseGroup names the
// release that asserts one source commit for the package, and is empty for an
// independently promoted one.
func (s *Store) SetArtifactPromotion(id, deploymentRepositoryID int64, unit, service, state, releaseGroup string, pullRequest *PullRequestRef) (Artifact, error) {
	guard, err := s.LockRepositoryUse(deploymentRepositoryID)
	if err != nil {
		return Artifact{}, err
	}
	defer guard.Close()
	var sourceRepositoryID int64
	if err := s.db.QueryRow(`SELECT repository_id FROM product_artifacts WHERE id = ?`, id).Scan(&sourceRepositoryID); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return Artifact{}, ErrNotFound
		}
		return Artifact{}, err
	}
	if err := checkRepositoryUse(s.db, sourceRepositoryID); err != nil {
		return Artifact{}, err
	}

	tx, err := s.db.Begin()
	if err != nil {
		return Artifact{}, err
	}
	defer tx.Rollback()
	stamp := now()
	if state == PromotionCurrent {
		if _, err := tx.Exec(`UPDATE product_artifacts SET promotion_state = ?, updated_at = ?
            WHERE id <> ? AND deployment_repository_id = ? AND unit = ? AND service = ?
            AND promotion_state = ?`, PromotionSuperseded, stamp, id,
			deploymentRepositoryID, unit, service, PromotionCurrent); err != nil {
			return Artifact{}, err
		}
	}
	// An incomplete group member opens nothing, so it must not supersede the
	// promotion still open for the service it failed to join.
	if state != PromotionIncomplete {
		if _, err := tx.Exec(`UPDATE product_artifacts SET promotion_state = ?, updated_at = ?
        WHERE id <> ? AND deployment_repository_id = ? AND unit = ? AND service = ?
        AND promotion_state IN (?, ?)`, PromotionSuperseded, stamp, id,
			deploymentRepositoryID, unit, service, PromotionOpen, PromotionAutoMerge); err != nil {
			return Artifact{}, err
		}
	}
	var pullID, pullNumber any
	if pullRequest != nil {
		pullID = pullRequest.ID
		if pullRequest.Number > 0 {
			pullNumber = pullRequest.Number
		}
	}
	result, err := tx.Exec(`UPDATE product_artifacts SET deployment_repository_id = ?, unit = ?, service = ?,
        pull_request_id = ?, pull_request_number = ?, promotion_state = ?, release_group = ?, updated_at = ? WHERE id = ?`,
		deploymentRepositoryID, unit, service, pullID, pullNumber, state, releaseGroup, stamp, id)
	if err != nil {
		return Artifact{}, err
	}
	if changed, err := result.RowsAffected(); err != nil {
		return Artifact{}, err
	} else if changed == 0 {
		return Artifact{}, ErrNotFound
	}
	artifact, err := scanArtifact(tx.QueryRow(artifactSelect+` WHERE a.id = ?`, id))
	if err != nil {
		return Artifact{}, err
	}
	return artifact, tx.Commit()
}

// ArtifactReported reports whether this product itself reported digest.
func (s *Store) ArtifactReported(repositoryID int64, packagePath, digest string) (bool, error) {
	var found bool
	err := s.db.QueryRow(`SELECT EXISTS (SELECT 1 FROM product_artifacts
		WHERE repository_id = ? AND package_path = ? AND digest = ?)`, repositoryID, packagePath, digest).Scan(&found)
	return found, err
}

// DisarmPromotion records the controller's intent before a write that can
// disable auto-merge. Even if the reply is lost, a retry can distinguish
// this from an operator pause. Update all members of the PR together.
func (s *Store) DisarmPromotion(deploymentRepositoryID, pullID int64) error {
	_, err := s.db.Exec(`UPDATE product_artifacts SET promotion_state = ?, updated_at = ?
        WHERE deployment_repository_id = ? AND pull_request_id = ? AND promotion_state = ?`,
		PromotionOpen, now(), deploymentRepositoryID, pullID, PromotionAutoMerge)
	return err
}

// ActivePromotions returns the outstanding reports of one deployment.
func (s *Store) ActivePromotions(deploymentRepositoryID int64) ([]Artifact, error) {
	return s.queryArtifacts(artifactSelect+`
		WHERE a.deployment_repository_id = ? AND a.promotion_state IN (?, ?)
		AND a.pull_request_id IS NOT NULL ORDER BY a.pull_request_id, a.id`,
		deploymentRepositoryID, PromotionOpen, PromotionAutoMerge)
}

// MatchesPendingPromotion reports whether any pin in pins matches a currently
// open, auto-merge, or merged managed promotion for deploymentRepositoryID.
func (s *Store) MatchesPendingPromotion(deploymentRepositoryID int64, pins []ArtifactPin) (bool, error) {
	for _, pin := range pins {
		var count int
		if err := s.db.QueryRow(`SELECT COUNT(*) FROM product_artifacts
			WHERE deployment_repository_id = ? AND unit = ? AND service = ? AND package_path = ? AND digest = ?
			AND promotion_state IN (?, ?, ?)`,
			deploymentRepositoryID, pin.Unit, pin.Service, pin.PackagePath, pin.Digest,
			PromotionOpen, PromotionAutoMerge, PromotionMerged).Scan(&count); err != nil {
			return false, err
		}
		if count > 0 {
			return true, nil
		}
	}
	return false, nil
}

// PromotionPull groups reports sharing the same OneDev request. An active
// request can also have earlier, superseded reports that need its number.
type PromotionPull struct {
	ID, RepositoryID, DeploymentRepositoryID, ProjectID int64
	Active, MissingNumber                               bool
}

// PromotionPulls reads each active or unnumbered request once, with current
// work first so a slow history backfill never delays ordinary observation.
func (s *Store) PromotionPulls() ([]PromotionPull, error) {
	rows, err := s.db.Query(`SELECT a.pull_request_id, a.repository_id, a.deployment_repository_id,
			dr.project_id, MAX(a.promotion_state IN (?, ?)) AS active, MAX(a.pull_request_number IS NULL)
		FROM product_artifacts a
		JOIN repositories dr ON dr.id = a.deployment_repository_id
		WHERE a.pull_request_id IS NOT NULL
		AND (a.promotion_state IN (?, ?) OR a.pull_request_number IS NULL)
		GROUP BY a.pull_request_id, a.repository_id, a.deployment_repository_id
		ORDER BY active DESC, a.pull_request_id`, PromotionOpen, PromotionAutoMerge, PromotionOpen, PromotionAutoMerge)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []PromotionPull
	for rows.Next() {
		var p PromotionPull
		if err := rows.Scan(&p.ID, &p.RepositoryID, &p.DeploymentRepositoryID, &p.ProjectID, &p.Active, &p.MissingNumber); err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

// ReconcilePromotionPull fills in the reference without changing event times.
// Only a still-open report for the same pull can transition to a closed state.
func (s *Store) ReconcilePromotionPull(p PromotionPull, number int64, closed string) error {
	guard, err := s.LockRepositoryUse(p.RepositoryID, p.DeploymentRepositoryID)
	if err != nil {
		return err
	}
	defer guard.Close()
	if p.MissingNumber && number > 0 {
		if _, err := s.db.Exec(`UPDATE product_artifacts SET pull_request_number = ?
			WHERE repository_id = ? AND deployment_repository_id = ? AND pull_request_id = ?
			AND pull_request_number IS NULL`, number, p.RepositoryID, p.DeploymentRepositoryID, p.ID); err != nil {
			return err
		}
	}
	if p.Active && (closed == PromotionDiscarded || closed == PromotionMerged) {
		_, err = s.db.Exec(`UPDATE product_artifacts SET promotion_state = ?, updated_at = ?
			WHERE repository_id = ? AND deployment_repository_id = ? AND pull_request_id = ?
			AND promotion_state IN (?, ?)`, closed, now(), p.RepositoryID, p.DeploymentRepositoryID, p.ID,
			PromotionOpen, PromotionAutoMerge)
	}
	return err
}

func (s *Store) queryArtifacts(query string, args ...any) ([]Artifact, error) {
	rows, err := s.db.Query(query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var artifacts []Artifact
	for rows.Next() {
		artifact, err := scanArtifact(rows)
		if err != nil {
			return nil, err
		}
		artifacts = append(artifacts, artifact)
	}
	return artifacts, rows.Err()
}

// Artifacts returns all reports, or only reports linked to one deployment.
func (s *Store) Artifacts(deployment string) ([]Artifact, error) {
	query := artifactSelect
	args := []any{}
	if deployment != "" {
		query += ` WHERE d.name = ?`
		args = append(args, deployment)
	}
	return s.queryArtifacts(query+` ORDER BY a.reported_at, a.id`, args...)
}

const artifactSelect = `SELECT a.id, a.repository_id, r.project_path, a.source_commit,
        a.package_path, a.digest, a.reported_at, a.deployment_repository_id,
        COALESCE(dr.project_path, ''), COALESCE(a.service, ''), a.unit, a.pull_request_id,
        a.pull_request_number, a.promotion_state, a.release_group, a.updated_at,
        COALESCE(a.public_inputs, ''), a.workflow
        FROM product_artifacts a
        JOIN repositories r ON r.id = a.repository_id
        LEFT JOIN repositories dr ON dr.id = a.deployment_repository_id
        LEFT JOIN deployments d ON d.id = dr.deployment_id`

func scanArtifact(row scanner) (Artifact, error) {
	var artifact Artifact
	var publicInputs string
	err := row.Scan(&artifact.ID, &artifact.RepositoryID, &artifact.RepositoryPath,
		&artifact.SourceCommit, &artifact.PackagePath, &artifact.Digest, &artifact.ReportedAt,
		&artifact.DeploymentRepositoryID, &artifact.DeploymentRepositoryPath, &artifact.Service,
		&artifact.Unit, &artifact.PullRequestID, &artifact.PullRequestNumber, &artifact.PromotionState,
		&artifact.ReleaseGroup, &artifact.UpdatedAt, &publicInputs, &artifact.Workflow)
	if errors.Is(err, sql.ErrNoRows) {
		return Artifact{}, ErrNotFound
	}
	if err != nil {
		return Artifact{}, err
	}
	if publicInputs != "" {
		if err := json.Unmarshal([]byte(publicInputs), &artifact.PublicInputs); err != nil {
			return Artifact{}, fmt.Errorf("public inputs of artifact %d: %w", artifact.ID, err)
		}
	}
	return artifact, nil
}
