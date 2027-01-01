// Package server exposes the repository-facing Wepwawet API.
package server

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"regexp"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/nostreka/wepwawet/internal/authority"
	"github.com/nostreka/wepwawet/internal/contract"
	"github.com/nostreka/wepwawet/internal/forge"
	"github.com/nostreka/wepwawet/internal/identity"
	"github.com/nostreka/wepwawet/internal/platform"
	"github.com/nostreka/wepwawet/internal/registry"
	"github.com/nostreka/wepwawet/internal/revision"
	"github.com/nostreka/wepwawet/internal/store"
	"github.com/nostreka/wepwawet/internal/token"
)

// Forge is the repository access the server needs to fetch a revision itself.
type Forge interface {
	BranchHead(ctx context.Context, projectID int64, branch string) (string, error)
	File(ctx context.Context, projectID int64, revision, path string) ([]byte, error)
	PackageDigest(ctx context.Context, projectPath, packageName, digest, credential string) (bool, error)
	SuccessfulBuild(ctx context.Context, projectPath, branch, commit string) (bool, error)
	CreateBranch(ctx context.Context, projectID int64, branch, revision string) error
	DeleteBranch(ctx context.Context, projectID int64, branch string) error
	PutFile(ctx context.Context, projectID int64, branch, path, message string, content []byte) error
	PullRequest(ctx context.Context, projectID int64, projectPath, sourceBranch, targetBranch string) (forge.PullRequest, bool, error)
	PullRequestByID(ctx context.Context, projectID, pullRequestID int64) (forge.PullRequest, error)
	CheckPromotionBranch(ctx context.Context, projectID int64, head, tip, subject string, pull forge.PullRequest) error
	CreatePullRequest(ctx context.Context, projectID int64, sourceBranch, targetBranch, title, description string) (forge.PullRequest, error)
	DiscardPullRequest(ctx context.Context, projectID, pullRequestID int64, note string) error
	SetPullRequestDescription(ctx context.Context, projectID, pullRequestID int64, description string) error
	SetAutoMerge(ctx context.Context, projectID, pullRequestID int64, enabled bool) (merged bool, err error)
}

// releaseVerifier is a forge that remembers which job published an image.
// GitHub does not, so its reports carry the workflow GitHub signed for.
type releaseVerifier interface {
	VerifiedRelease(ctx context.Context, projectID int64, projectPath, packageName, digest, commit, job, credential string) (bool, error)
}

// Authority manages generated secret material and reads the package-only
// publisher credential used to verify product artifacts.
type Authority interface {
	DestroyGenerated(ctx context.Context, path string) error
	ReadValue(ctx context.Context, path string) (string, error)
}

var commitPattern = regexp.MustCompile(`^[0-9a-f]{40}$`)
var digestPattern = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)

// Server serves the API backed by one store, one forge and one authority.
type Server struct {
	store          *store.Store
	forge          Forge
	actions        *forge.Actions // set when the forge is GitHub
	authority      Authority
	blobs          registry.BlobStore
	log            *slog.Logger
	revisions      *revision.Service
	promotion      sync.Mutex
	missingPullIDs sync.Map
	cockpit        http.Handler
	accepted       func()
}

// New returns a server.
func New(database *store.Store, forge Forge, authority Authority, log *slog.Logger) *Server {
	return &Server{
		store: database, forge: forge, authority: authority, log: log,
		revisions: &revision.Service{Store: database, Forge: forge, Authority: authority},
	}
}

// WithArtifactStore attaches the blob transport of the generic artifact
// registry. Without it the registry endpoints answer 503.
func (s *Server) WithArtifactStore(blobs registry.BlobStore) *Server {
	s.blobs = blobs
	return s
}

// WithActions authenticates repositories by the identity GitHub signs for
// their Actions jobs instead of a stored repository token.
func (s *Server) WithActions(actions *forge.Actions) *Server {
	s.actions = actions
	return s
}

// WithAccepted calls accepted after a new deployment revision became desired
// state, so its delivery need not wait for the next periodic pass.
func (s *Server) WithAccepted(accepted func()) *Server {
	s.accepted = accepted
	return s
}

// WithCockpit mounts the separately authenticated owner browser surface.
// Repository and machine credentials never authorize this handler.
func (s *Server) WithCockpit(handler http.Handler) *Server {
	s.cockpit = handler
	return s
}

// Handler returns the routed API.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	if s.cockpit != nil {
		mux.Handle("/", s.cockpit)
	}
	mux.HandleFunc("POST /api/v1/revisions", s.submitRevision)
	mux.HandleFunc("POST /api/v1/revisions/preflight", s.preflightRevision)
	mux.HandleFunc("GET /api/v1/views/status", s.statusView)
	mux.HandleFunc("GET /api/v1/views/problems", s.problemsView)
	mux.HandleFunc("POST /api/v1/views/impact", s.impactView)
	mux.HandleFunc("GET /api/v1/views/history", s.historyView)
	mux.HandleFunc("GET /api/v1/views/fleet", s.fleetView)
	mux.HandleFunc("GET /api/v1/views/operations", s.operationsView)
	mux.HandleFunc("PUT /api/v1/checks/{id}", s.requestCheck)
	mux.HandleFunc("GET /api/v1/checks/{id}", s.checkRun)
	mux.HandleFunc("POST /api/v1/artifacts", s.reportArtifact)
	mux.HandleFunc("POST /api/v1/registry/{family}/{version}/{variant}", s.publishGenericArtifact)
	mux.HandleFunc("GET /api/v1/registry/{family}/{version}/{variant}", s.fetchGenericArtifact)
	mux.HandleFunc("GET /api/v1/health", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
	})
	return mux
}

type artifactRequest struct {
	SourceCommit string `json:"source_commit"`
	PackagePath  string `json:"package_path"`
	Digest       string `json:"digest"`
	// PublicInputs belongs to the single image above; a list declares them per
	// member instead.
	PublicInputs []store.PublicInput `json:"public_inputs"`
	// Artifacts reports several packages built from the one source_commit
	// above. A product uses it to report a whole release group, which promotes
	// only as a complete set; one package_path and digest remain the report of
	// an independently promoted image.
	Artifacts []artifactMember `json:"artifacts"`
}

type artifactMember struct {
	PackagePath  string              `json:"package_path"`
	Digest       string              `json:"digest"`
	PublicInputs []store.PublicInput `json:"public_inputs"`
}

type artifactResponse struct {
	Repository   string `json:"repository"`
	SourceCommit string `json:"source_commit"`
	// The single-package fields describe a report that carried exactly one
	// package; every report also lists its members below.
	PackagePath    string                   `json:"package_path,omitempty"`
	Digest         string                   `json:"digest,omitempty"`
	Promotion      string                   `json:"promotion,omitempty"`
	Deployment     string                   `json:"deployment,omitempty"`
	Service        string                   `json:"service,omitempty"`
	Unit           string                   `json:"unit,omitempty"`
	PullRequest    int64                    `json:"pull_request,omitempty"`
	PullRequestURL string                   `json:"pull_request_url,omitempty"`
	Idempotent     bool                     `json:"idempotent"`
	PublicInputs   []store.PublicInput      `json:"public_inputs,omitempty"`
	Artifacts      []artifactMemberResponse `json:"artifacts"`
}

type artifactMemberResponse struct {
	PackagePath    string `json:"package_path"`
	Digest         string `json:"digest"`
	Service        string `json:"service,omitempty"`
	Unit           string `json:"unit,omitempty"`
	Promotion      string `json:"promotion"`
	PullRequest    int64  `json:"pull_request,omitempty"`
	PullRequestURL string `json:"pull_request_url,omitempty"`
	Idempotent     bool   `json:"idempotent"`
	// PublicInputs is what the ledger holds after this report, so a publisher
	// can confirm its declaration was kept and not ignored by an older server.
	PublicInputs []store.PublicInput `json:"public_inputs,omitempty"`
}

// reportedArtifact is one member of a report as it moves from the request
// through forge verification and the ledger into its promotion.
type reportedArtifact struct {
	name       string
	path       string
	digest     string
	inputs     []store.PublicInput
	artifact   store.Artifact
	idempotent bool
	promotion  contract.ArtifactPromotion
}

func (a reportedArtifact) image() string { return a.path + "@" + a.digest }

func (s *Server) reportArtifact(w http.ResponseWriter, r *http.Request) {
	repository, ok := s.authenticate(r)
	if !ok {
		writeError(w, http.StatusUnauthorized, "unauthorized")
		return
	}
	guard, err := s.store.LockRepositoryUse(repository.ID)
	if err != nil {
		if errors.Is(err, store.ErrRepositoryUseBusy) || errors.Is(err, store.ErrRepositoryUnbinding) || errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusConflict, "repository use is excluded by unbind; retry after it finishes")
		} else {
			writeError(w, http.StatusInternalServerError, "internal error")
		}
		return
	}
	defer guard.Close()

	if isPlatform, err := s.store.IsPlatformRepository(repository.ID); err != nil {
		writeError(w, http.StatusInternalServerError, "internal error")
		return
	} else if isPlatform {
		writeError(w, http.StatusForbidden, "the platform repository may not report product artifacts")
		return
	}
	if !repository.May(store.CapabilityArtifacts) {
		writeError(w, http.StatusForbidden, "this repository may not report product artifacts")
		return
	}

	var request artifactRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxArtifactReportBytes)).Decode(&request); err != nil {
		writeError(w, http.StatusBadRequest, "malformed request body")
		return
	}
	request.SourceCommit = strings.ToLower(strings.TrimSpace(request.SourceCommit))
	if !commitPattern.MatchString(request.SourceCommit) {
		writeError(w, http.StatusBadRequest, "source_commit must be a full 40-character hexadecimal SHA")
		return
	}
	reported, status, refusal := reportedArtifacts(repository, request)
	if status != 0 {
		writeError(w, status, refusal)
		return
	}

	workflow := ""
	if s.actions != nil {
		run, err := s.actionsRun(r)
		if err != nil || run.Commit != request.SourceCommit {
			writeError(w, http.StatusForbidden, "source_commit is not the commit this workflow run was started for")
			return
		}
		if run.Event == "push" {
			workflow = run.Workflow
		}
	}
	credential, err := revision.PackageCredential(r.Context(), s.store, s.authority, repository)
	if errors.Is(err, store.ErrNotFound) {
		s.log.Error("artifact publisher lookup failed", "repository", repository.ProjectPath, "error", err)
		writeError(w, http.StatusServiceUnavailable, "this product repository has no package verifier")
		return
	}
	if err != nil {
		s.log.Error("artifact publisher read failed", "repository", repository.ProjectPath, "error", err)
		writeError(w, http.StatusBadGateway, "the product package verifier is unavailable")
		return
	}
	// Every member is verified before any of them is recorded, so a release
	// group whose forge cannot prove one package leaves no partial ledger.
	unproven, verifyErr := s.verifyReported(r.Context(), repository, reported, credential)
	credential = ""
	if verifyErr != nil {
		s.log.Error("artifact verification failed", "repository", repository.ProjectPath, "error", verifyErr)
		writeError(w, http.StatusBadGateway, "the forge did not verify this product artifact")
		return
	}
	if unproven != "" {
		msg := "the reported digest does not exist at " + unproven
		if repository.Forge == forge.GitHubName {
			msg += " (for a private GHCR package, adopt a classic GitHub token with read:packages as global/registry-pull)"
		}
		writeError(w, http.StatusUnprocessableEntity, msg)
		return
	}

	report := make([]store.ArtifactReport, len(reported))
	for index, member := range reported {
		report[index] = store.ArtifactReport{
			PackagePath: member.path, Digest: member.digest, Workflow: workflow, PublicInputs: member.inputs,
		}
	}
	recorded, err := s.store.RecordArtifacts(repository.ID, request.SourceCommit, report)
	if err != nil {
		var conflict *store.ArtifactIdentityConflictError
		if errors.As(err, &conflict) {
			writeError(w, http.StatusConflict, fmt.Sprintf(
				"artifact identity repository=%s source_commit=%s package_path=%s already has digest %s; reported digest %s conflicts",
				repository.ProjectPath, conflict.SourceCommit, conflict.PackagePath,
				conflict.ExistingDigest, conflict.ReportedDigest))
			return
		}
		var inputs *store.ArtifactInputsConflictError
		if errors.As(err, &inputs) {
			writeError(w, http.StatusConflict, fmt.Sprintf(
				"artifact identity repository=%s source_commit=%s package_path=%s already has different public_inputs",
				repository.ProjectPath, inputs.SourceCommit, inputs.PackagePath))
			return
		}
		s.log.Error("artifact not persisted", "repository", repository.ProjectPath, "error", err)
		writeError(w, http.StatusInternalServerError, "internal error")
		return
	}
	for index, record := range recorded {
		reported[index].artifact = record.Artifact
		reported[index].idempotent = record.Idempotent
	}
	s.promotion.Lock()
	deployment, err := s.reconcileArtifacts(r.Context(), repository, request.SourceCommit, reported)
	s.promotion.Unlock()
	if err != nil {
		s.log.Error("artifact promotion failed", "repository", repository.ProjectPath, "error", err)
		var invalid *invalidDeploymentDocumentError
		if errors.As(err, &invalid) {
			writeError(w, http.StatusUnprocessableEntity,
				"artifact was recorded, but the deployment document is invalid: "+invalid.err.Error())
			return
		}
		writeError(w, http.StatusBadGateway, "artifact was recorded but its promotion could not be reconciled")
		return
	}
	response := artifactResponse{
		Repository: repository.ProjectPath, SourceCommit: request.SourceCommit,
		Deployment: deployment, Idempotent: true,
	}
	for _, member := range reported {
		entry := artifactMemberResponse{
			PackagePath: member.artifact.PackagePath, Digest: member.artifact.Digest,
			Service: member.artifact.Service, Unit: member.artifact.Unit, Promotion: member.artifact.PromotionState,
			Idempotent: member.idempotent, PublicInputs: member.artifact.PublicInputs,
		}
		if member.artifact.PullRequestNumber.Valid {
			entry.PullRequest = member.artifact.PullRequestNumber.Int64
			entry.PullRequestURL = member.artifact.PullRequestURL("")
		}
		response.Artifacts = append(response.Artifacts, entry)
		response.Idempotent = response.Idempotent && member.idempotent
		s.log.Info("artifact reported", "repository", repository.ProjectPath,
			"source_commit", request.SourceCommit, "package", member.artifact.PackagePath,
			"digest", member.artifact.Digest, "promotion", member.artifact.PromotionState,
			"release_group", member.artifact.ReleaseGroup, "idempotent", member.idempotent)
	}
	if len(response.Artifacts) == 1 {
		only := response.Artifacts[0]
		response.PackagePath, response.Digest = only.PackagePath, only.Digest
		response.Service, response.Unit, response.Promotion = only.Service, only.Unit, only.Promotion
		response.PullRequest, response.PullRequestURL = only.PullRequest, only.PullRequestURL
		response.PublicInputs = only.PublicInputs
	}
	if deployment != "" {
		// An exact product report may be what finally proves the accepted
		// release's source commit; wake installations just as revision
		// acceptance and generic publication do.
		s.reconcileInstallations(deployment, "")
	}
	writeJSON(w, http.StatusOK, response)
}

// reportedArtifacts normalizes one report into its members. A duplicated
// package is refused here, before verification, so a release group can never
// present the same service twice and promote whichever copy came last.
func reportedArtifacts(repository store.Repository, request artifactRequest) ([]reportedArtifact, int, string) {
	members := request.Artifacts
	if len(members) > maxReportedArtifacts {
		return nil, http.StatusBadRequest,
			fmt.Sprintf("a report carries at most %d artifacts", maxReportedArtifacts)
	}
	single := strings.TrimSpace(request.PackagePath) != "" || strings.TrimSpace(request.Digest) != ""
	switch {
	case len(members) > 0 && single:
		return nil, http.StatusBadRequest,
			"report either one package_path and digest or an artifacts list, not both"
	case len(members) > 0 && request.PublicInputs != nil:
		return nil, http.StatusBadRequest,
			"public_inputs of an artifacts list belong to its members"
	case len(members) == 0 && !single:
		return nil, http.StatusBadRequest, "package_path and digest are required"
	case len(members) == 0:
		members = []artifactMember{{
			PackagePath: request.PackagePath, Digest: request.Digest, PublicInputs: request.PublicInputs,
		}}
	}
	reported := make([]reportedArtifact, 0, len(members))
	seen := make(map[string]bool, len(members))
	for _, member := range members {
		path := strings.TrimSpace(member.PackagePath)
		digest := strings.ToLower(strings.TrimSpace(member.Digest))
		if !digestPattern.MatchString(digest) {
			return nil, http.StatusBadRequest, "digest must be an immutable sha256 digest"
		}
		name, allowed := productPackage(repository, path)
		if !allowed {
			return nil, http.StatusForbidden, "package_path is outside this product repository"
		}
		if seen[name] {
			return nil, http.StatusBadRequest, "package " + path + " is reported twice"
		}
		seen[name] = true
		if err := validatePublicInputs(member.PublicInputs); err != nil {
			return nil, http.StatusBadRequest, "package " + path + ": " + err.Error()
		}
		reported = append(reported, reportedArtifact{
			name: name, path: path, digest: digest, inputs: member.PublicInputs,
		})
	}
	sort.Slice(reported, func(i, j int) bool { return reported[i].name < reported[j].name })
	return reported, 0, ""
}

// verifyReported resolves every reported digest at its exact package path and
// names the first one the forge cannot prove.
func (s *Server) verifyReported(ctx context.Context, repository store.Repository,
	reported []reportedArtifact, credential string) (string, error) {
	for _, member := range reported {
		exists, err := s.forge.PackageDigest(ctx, repository.ProjectPath, member.name,
			member.digest, credential)
		if err != nil {
			return "", err
		}
		if !exists {
			return member.path, nil
		}
	}
	return "", nil
}

type invalidDeploymentDocumentError struct {
	err error
}

func (e *invalidDeploymentDocumentError) Error() string {
	return "validate deployment contract: " + e.err.Error()
}

func (e *invalidDeploymentDocumentError) Unwrap() error {
	return e.err
}

func productPackage(repository store.Repository, packagePath string) (string, bool) {
	prefix := contract.RegistryHost() + "/" + repository.ProjectPath + "/"
	packageName, found := strings.CutPrefix(packagePath, prefix)
	if !found || strings.Contains(packageName, "/") || contract.ValidIdent(packageName) != nil {
		return "", false
	}
	return packageName, true
}

type deploymentSnapshot struct {
	head      string
	document  []byte
	validated contract.Validated
}

func (s *Server) loadDeploymentDocument(ctx context.Context, child store.Repository) (deploymentSnapshot, error) {
	head, err := s.forge.BranchHead(ctx, child.ProjectID, child.DefaultBranch)
	if err != nil {
		return deploymentSnapshot{}, err
	}
	document, err := s.forge.File(ctx, child.ProjectID, head, contract.DocumentName)
	if err != nil {
		return deploymentSnapshot{}, err
	}
	validated, err := contract.Validate(ctx, document, child.Deployment)
	if err != nil {
		return deploymentSnapshot{}, &invalidDeploymentDocumentError{err: err}
	}
	return deploymentSnapshot{head: head, document: document, validated: validated}, nil
}

func promotionTarget(promotion contract.ArtifactPromotion) (branch, subject string) {
	if promotion.Members == nil && promotion.Unit != "" {
		return "wepwawet/unit-" + promotion.Unit + "/promote-" + promotion.Service,
			fmt.Sprintf("Promote %s image in %s", promotion.Service, promotion.Unit)
	}
	if promotion.Members == nil {
		return "wepwawet/promote-" + promotion.Service, fmt.Sprintf("Promote %s image", promotion.Service)
	}
	// "promote-", "unit-" and "release-" keep the three kinds of branch apart,
	// also for a service or release named like a unit.
	return "wepwawet/release-" + promotion.Release, fmt.Sprintf("Promote %s release", promotion.Release)
}

// reconcileArtifacts promotes one report into the deployment child attached to
// the product, deciding each followed release as a whole.
func (s *Server) reconcileArtifacts(ctx context.Context, product store.Repository,
	sourceCommit string, reported []reportedArtifact) (string, error) {
	child, err := s.store.RepositoryByPath(product.Forge, identity.DeploymentPath(product.ProjectPath))
	if errors.Is(err, store.ErrNotFound) || err == nil && !child.May(store.CapabilityRevisions) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	snap, err := s.loadDeploymentDocument(ctx, child)
	if err != nil {
		return child.Deployment, err
	}

	// Members are gathered per followed release, because a release that asserts
	// one source commit is promoted or refused as a whole set.
	followed := map[string][]*reportedArtifact{}
	promotions := map[string]contract.ArtifactPromotion{}
	for index := range reported {
		member := &reported[index]
		promotion, found := snap.validated.Spec.PromotionFor(product.ProjectPath, member.name)
		if !found {
			continue
		}
		member.promotion = promotion
		promotions[promotion.Release] = promotion
		followed[promotion.Release] = append(followed[promotion.Release], member)
	}
	releases := make([]string, 0, len(followed))
	for release := range followed {
		releases = append(releases, release)
	}
	sort.Strings(releases)
	for i, release := range releases {
		merged, err := s.promoteRelease(ctx, child, &snap, product.ProjectPath, sourceCommit,
			promotions[release], followed[release])
		if err != nil {
			return child.Deployment, err
		}
		if merged && i+1 < len(releases) {
			snap, err = s.loadDeploymentDocument(ctx, child)
			if err != nil {
				return child.Deployment, err
			}
		}
	}
	return child.Deployment, nil
}

// promoteRelease reconciles the members of one followed release. A release
// group opens one pull request for its complete set; an incomplete report is
// recorded and stops there, leaving desired state and any open promotion alone.
func (s *Server) promoteRelease(ctx context.Context, child store.Repository, snap *deploymentSnapshot,
	productPath, sourceCommit string, promotion contract.ArtifactPromotion,
	members []*reportedArtifact) (bool, error) {
	opts := promoteOptions{allowAutoMerge: true}
	if promotion.Members == nil {
		anyMerged := false
		for i, member := range members {
			curPromotion, found := snap.validated.Spec.PromotionFor(productPath, member.name)
			if !found || curPromotion.Members != nil {
				continue
			}
			member.promotion = curPromotion
			branch, subject := promotionTarget(curPromotion)
			merged, err := s.promoteMembers(ctx, child, *snap, sourceCommit,
				curPromotion, branch, subject, []*reportedArtifact{member}, opts)
			if err != nil {
				return anyMerged, err
			}
			if merged {
				anyMerged = true
				if i+1 < len(members) {
					next, err := s.loadDeploymentDocument(ctx, child)
					if err != nil {
						return anyMerged, err
					}
					*snap = next
				}
			}
		}
		return anyMerged, nil
	}
	// Every member here already resolved to this release, so covering it is
	// exactly reporting as many distinct packages as it declares.
	if len(members) != len(promotion.Members) {
		return false, s.recordPromotion(child, promotion, members, store.PromotionIncomplete, nil)
	}
	branch, subject := promotionTarget(promotion)
	return s.promoteMembers(ctx, child, *snap, sourceCommit, promotion,
		branch, subject, members, opts)
}

type promoteOptions struct {
	expectedOpenID int64 // when non-zero, only replace this exact open PR
	allowAutoMerge bool
}

func matchingPullIdentity(pull forge.PullRequest, projectID int64, sourceBranch, targetBranch string) bool {
	return pull.ID > 0 &&
		pull.Status == forge.PullRequestStatusOpen &&
		pull.SourceProjectID == projectID &&
		pull.TargetProjectID == projectID &&
		pull.SourceBranch == sourceBranch &&
		pull.TargetBranch == targetBranch
}

// A reporting job cannot vouch for its own result. The dependent reporter
// submits the same artifact contract after the publishing job has finished.
func (s *Server) verifiedUnitRelease(ctx context.Context, commit string, members []*reportedArtifact) bool {
	product, err := s.store.RepositoryByID(members[0].artifact.RepositoryID)
	if err != nil || !product.May(store.CapabilityArtifacts) {
		return false
	}
	for _, m := range members {
		if m.artifact.RepositoryID != product.ID || m.promotion.ReleaseJob == "" {
			return false
		}
	}
	if !s.builtBy(ctx, product, commit, members) {
		return false
	}
	// An older successful release may report after a newer one.
	head, err := s.forge.BranchHead(ctx, product.ProjectID, "main")
	return err == nil && head == commit
}

// builtBy reports whether every member comes from its configured release job.
func (s *Server) builtBy(ctx context.Context, product store.Repository, commit string, members []*reportedArtifact) bool {
	verifier, remembers := s.forge.(releaseVerifier)
	if !remembers {
		return !slices.ContainsFunc(members, func(m *reportedArtifact) bool {
			return m.artifact.Workflow != m.promotion.ReleaseJob
		})
	}
	credential, err := revision.PackageCredential(ctx, s.store, s.authority, product)
	if err != nil {
		return false
	}
	for _, m := range members {
		ok, err := verifier.VerifiedRelease(ctx, product.ProjectID, product.ProjectPath, m.name, m.digest, commit, m.promotion.ReleaseJob, credential)
		if err != nil || !ok {
			return false
		}
	}
	return true
}

// promoteMembers applies every member's digest-only edit on one deterministic
// branch and keeps at most one managed open pull request rooted at head.
func (s *Server) promoteMembers(ctx context.Context, child store.Repository,
	snap deploymentSnapshot, sourceCommit string, promotion contract.ArtifactPromotion,
	branch, subject string, members []*reportedArtifact, opts promoteOptions) (bool, error) {
	head, document := snap.head, snap.document
	images := make([]contract.ImagePromotion, 0, len(members))
	for _, member := range members {
		images = append(images, contract.ImagePromotion{Service: member.promotion.Service,
			Unit: member.promotion.Unit, Input: member.promotion.Input, Image: member.image()})
	}
	updated, err := snap.validated.Promote(ctx, document, images)
	if err != nil {
		return false, err
	}
	if bytes.Equal(updated, document) {
		if opts.expectedOpenID != 0 {
			return false, nil
		}
		return false, s.recordPromotion(child, promotion, members, store.PromotionCurrent, nil)
	}

	pull, open, err := s.forge.PullRequest(ctx, child.ProjectID, child.ProjectPath,
		branch, child.DefaultBranch)
	if err != nil {
		return false, err
	}
	branchExists := true
	tip, err := s.forge.BranchHead(ctx, child.ProjectID, branch)
	if errors.Is(err, forge.ErrNotFound) {
		branchExists = false
	} else if err != nil {
		return false, err
	}
	if open {
		if !matchingPullIdentity(pull, child.ProjectID, branch, child.DefaultBranch) {
			return false, fmt.Errorf("forge pull request %d does not match %s (%s -> %s)",
				pull.ID, child.ProjectPath, branch, child.DefaultBranch)
		}
		if opts.expectedOpenID != 0 && pull.ID != opts.expectedOpenID {
			return false, fmt.Errorf("open pull request %d on %s does not match expected promotion pull request %d",
				pull.ID, branch, opts.expectedOpenID)
		}
		// Respect an operator who paused auto-merge in OneDev.
		if opts.expectedOpenID != 0 && opts.allowAutoMerge && !pull.AutoMerge.Enabled {
			return false, nil
		}
		if !branchExists || pull.BaseCommitHash == "" {
			return false, fmt.Errorf("cannot verify the branch and base of open pull request %d", pull.ID)
		}
	} else if opts.expectedOpenID != 0 {
		// Expected PR is no longer open; do not resurrect a closed/discarded PR.
		return false, nil
	}
	paused := false
	automatic := opts.allowAutoMerge && promotion.Policy == contract.PromotionAutomatic
	if promotion.Unit != "" {
		automatic = automatic && s.verifiedUnitRelease(ctx, sourceCommit, members)
		if open && !pull.AutoMerge.Enabled {
			// A retry must not undo an operator pause.
			active, err := s.store.ActivePromotions(child.ID)
			if err != nil {
				return false, err
			}
			paused = slices.ContainsFunc(active, func(row store.Artifact) bool {
				return row.PullRequestID.Int64 == pull.ID && row.PromotionState == store.PromotionAutoMerge
			})
		}
	}

	if branchExists {
		if err := s.forge.CheckPromotionBranch(ctx, child.ProjectID, head, tip, subject, pull); err != nil {
			return false, err
		}
		current, err := s.forge.BranchHead(ctx, child.ProjectID, branch)
		if err != nil || current != tip {
			return false, fmt.Errorf("promotion branch %s changed during verification", branch)
		}
	}
	if current, err := s.forge.BranchHead(ctx, child.ProjectID, child.DefaultBranch); err != nil || current != head {
		return false, fmt.Errorf("default branch %s changed during promotion", child.DefaultBranch)
	}

	// Reuse the existing branch and pull request only while it is still rooted
	// at the current default-branch head. Once main advances, editing the old
	// branch would rewrite unrelated pins relative to its stale merge base and
	// conflict with sibling promotions.
	reuse := open && strings.EqualFold(pull.BaseCommitHash, head)
	if !reuse {
		if open {
			// Once we discard the old request, a disconnected CI client must
			// not interrupt creation of its replacement.
			if err := ctx.Err(); err != nil {
				return false, err
			}
			var cancel context.CancelFunc
			ctx, cancel = context.WithTimeout(context.WithoutCancel(ctx), time.Minute)
			defer cancel()
			if err := s.forge.DiscardPullRequest(ctx, child.ProjectID, pull.ID,
				"Refreshed onto updated "+child.DefaultBranch); err != nil {
				return false, err
			}
			open = false
		}
		if branchExists {
			if err := s.forge.DeleteBranch(ctx, child.ProjectID, branch); err != nil {
				return false, err
			}
		}
		if err := s.forge.CreateBranch(ctx, child.ProjectID, branch, head); err != nil {
			return false, err
		}
	}
	branchDocument, err := s.forge.File(ctx, child.ProjectID, branch, contract.DocumentName)
	if err != nil {
		return false, err
	}
	// A new commit can disable auto-merge in OneDev even for a verified
	// image. Record either kind of reset before the first remote write so
	// an interrupted update cannot be mistaken for an operator pause.
	changed := !bytes.Equal(updated, branchDocument)
	armed := open && pull.AutoMerge.Enabled
	if armed && promotion.Unit != "" && (changed || !automatic) {
		if err := s.store.DisarmPromotion(child.ID, pull.ID); err != nil {
			return false, err
		}
	}
	disarm := armed && !automatic
	if disarm {
		if _, err := s.forge.SetAutoMerge(ctx, child.ProjectID, pull.ID, false); err != nil {
			return false, err
		}
	}
	if changed {
		if err := s.forge.PutFile(ctx, child.ProjectID, branch, contract.DocumentName,
			subject, updated); err != nil {
			return false, err
		}
	}
	// Keep the controller's previous auto-merge intent on a paused PR.
	// New reports still update the proposal, without rearming it.
	state := store.PromotionOpen
	if paused {
		state = store.PromotionAutoMerge
	}
	description := promotionDescription(sourceCommit, members)
	if open {
		if err := s.forge.SetPullRequestDescription(ctx, child.ProjectID, pull.ID, description); err != nil {
			return false, err
		}
	} else {
		pull, err = s.forge.CreatePullRequest(ctx, child.ProjectID, branch,
			child.DefaultBranch, subject, description)
		// Record the ID returned by the create call even if the follow-up GET
		// failed. A retry must be able to recognize our own open request.
		if pull.ID > 0 {
			if recordErr := s.recordPromotion(child, promotion, members, state,
				&store.PullRequestRef{ID: pull.ID, Number: pull.Number}); recordErr != nil {
				return false, recordErr
			}
		}
		if err != nil {
			return false, err
		}
		if !matchingPullIdentity(pull, child.ProjectID, branch, child.DefaultBranch) {
			return false, fmt.Errorf("created pull request %d returned mismatched metadata", pull.ID)
		}
	}
	var merged bool
	if !paused && !disarm {
		merged, err = s.forge.SetAutoMerge(ctx, child.ProjectID, pull.ID, automatic)
		if err != nil {
			return false, err
		}
	}
	if automatic {
		state = store.PromotionAutoMerge
	}
	if merged {
		state = store.PromotionMerged
	}
	return merged, s.recordPromotion(child, promotion, members, state,
		&store.PullRequestRef{ID: pull.ID, Number: pull.Number})
}

func (s *Server) recordPromotion(child store.Repository, promotion contract.ArtifactPromotion,
	members []*reportedArtifact, state string, pullRequest *store.PullRequestRef) error {
	for _, member := range members {
		artifact, err := s.store.SetArtifactPromotion(member.artifact.ID, child.ID,
			member.promotion.Unit, member.promotion.Service, state, promotion.Group(), pullRequest)
		if err != nil {
			return err
		}
		member.artifact = artifact
	}
	return nil
}

// ReconcilePromotions only reads OneDev. Each successful number backfill
// removes that request from the history backlog for subsequent passes.
func (s *Server) ReconcilePromotions(ctx context.Context) error {
	requests, err := s.store.PromotionPulls()
	if err != nil {
		return err
	}
	const historyLimit = 50
	history := 0
	var errs []error
	for _, request := range requests {
		if ctx.Err() != nil {
			return errors.Join(append(errs, ctx.Err())...)
		}
		if !request.Active {
			if _, missing := s.missingPullIDs.Load([2]int64{request.ProjectID, request.ID}); missing {
				continue
			}
			if history >= historyLimit {
				break
			}
			history++
		}
		pull, err := s.forge.PullRequestByID(ctx, request.ProjectID, request.ID)
		var closed string
		switch {
		case errors.Is(err, forge.ErrNotFound):
			s.missingPullIDs.Store([2]int64{request.ProjectID, request.ID}, true)
			closed = store.PromotionDiscarded
		case err != nil:
			errs = append(errs, fmt.Errorf("pull request %d: %w", request.ID, err))
			continue
		case pull.ID != request.ID || pull.SourceProjectID != request.ProjectID || pull.TargetProjectID != request.ProjectID:
			errs = append(errs, fmt.Errorf("pull request %d does not belong to deployment project %d", request.ID, request.ProjectID))
			continue
		case pull.Status == forge.PullRequestStatusDiscarded:
			closed = store.PromotionDiscarded
		case pull.Status == forge.PullRequestStatusMerged:
			closed = store.PromotionMerged
		}
		if closed != "" || request.MissingNumber && pull.Number > 0 {
			if err := s.store.ReconcilePromotionPull(request, pull.Number, closed); err != nil {
				errs = append(errs, err)
			}
		}
	}
	return errors.Join(errs...)
}

// refreshSiblingPromotions refreshes automatic promotions after main moves.
// Manual promotions are refreshed only after a sibling promotion merged. It verifies
// exact PR identity, refuses to resurrect closed PRs, refuses to downgrade a
// service whose pin changed since the PR base commit, and never escalates a
// manual promotion into auto-merge.
func (s *Server) refreshSiblingPromotions(ctx context.Context, child store.Repository, promotedManaged bool) error {
	s.promotion.Lock()
	defer s.promotion.Unlock()

	rows, err := s.store.ActivePromotions(child.ID)
	if err != nil || len(rows) == 0 {
		return err
	}
	if !promotedManaged && !slices.ContainsFunc(rows, func(row store.Artifact) bool {
		return row.PromotionState == store.PromotionAutoMerge
	}) {
		return nil
	}
	snap, err := s.loadDeploymentDocument(ctx, child)
	if err != nil {
		return err
	}

	byPR := map[int64][]store.Artifact{}
	var prOrder []int64
	for _, row := range rows {
		if !row.PullRequestID.Valid {
			continue
		}
		prID := row.PullRequestID.Int64
		if _, seen := byPR[prID]; !seen {
			prOrder = append(prOrder, prID)
		}
		byPR[prID] = append(byPR[prID], row)
	}

	var errs []error
	for i, prID := range prOrder {
		groupRows := byPR[prID]
		pull, err := s.forge.PullRequestByID(ctx, child.ProjectID, prID)
		if errors.Is(err, forge.ErrNotFound) {
			continue
		}
		if err != nil {
			errs = append(errs, fmt.Errorf("pull request %d: %w", prID, err))
			continue
		}
		if pull.ID != prID || pull.SourceProjectID != child.ProjectID || pull.TargetProjectID != child.ProjectID ||
			pull.Status != forge.PullRequestStatusOpen || pull.BaseCommitHash == "" || strings.EqualFold(pull.BaseCommitHash, snap.head) {
			continue
		}

		// Map every row through the current deployment spec and require exact
		// agreement on release, branch, target branch, source commit, and
		// completeness before touching the open PR.
		var (
			promotion      contract.ArtifactPromotion
			branch         string
			subject        string
			sourceCommit   string
			members        []*reportedArtifact
			allowAutoMerge = true
			valid          = true
			seenServices   = map[string]bool{}
		)
		for idx, row := range groupRows {
			pkgName, allowed := productPackage(store.Repository{ProjectPath: row.RepositoryPath}, row.PackagePath)
			if !allowed {
				valid = false
				break
			}
			cur, found := snap.validated.Spec.PromotionFor(row.RepositoryPath, pkgName)
			if !found || cur.Service != row.Service || cur.Unit != row.Unit || seenServices[cur.Service] {
				valid = false
				break
			}
			seenServices[cur.Service] = true
			b, subj := promotionTarget(cur)
			if idx == 0 {
				promotion, branch, subject, sourceCommit = cur, b, subj, row.SourceCommit
			} else if cur.Release != promotion.Release || b != branch || row.SourceCommit != sourceCommit {
				valid = false
				break
			}
			allowAutoMerge = allowAutoMerge && row.PromotionState == store.PromotionAutoMerge
			members = append(members, &reportedArtifact{
				name: pkgName, path: row.PackagePath, digest: row.Digest,
				artifact: row, promotion: cur,
			})
		}
		if !valid || len(members) == 0 ||
			pull.SourceBranch != branch || pull.TargetBranch != child.DefaultBranch {
			continue
		}
		if !promotedManaged && !allowAutoMerge {
			continue
		}
		if promotion.Members != nil && len(members) != len(promotion.Members) {
			continue
		}
		if promotion.Members == nil && len(members) != 1 {
			continue
		}
		sort.Slice(members, func(a, b int) bool { return members[a].name < members[b].name })

		// Prove every promoted service's pin is unchanged between the PR's
		// base commit and current main so refreshing cannot downgrade a service
		// that already moved on main.
		baseDoc, err := s.forge.File(ctx, child.ProjectID, pull.BaseCommitHash, contract.DocumentName)
		if err != nil {
			s.log.Warn("skipping sibling promotion refresh: base document unavailable",
				"deployment", child.Deployment, "pull_request_id", prID, "base", pull.BaseCommitHash, "error", err)
			continue
		}
		baseValidated, err := contract.Validate(ctx, baseDoc, child.Deployment)
		if err != nil || !sameArtifactPins(baseValidated.Result.Artifacts, snap.validated.Result.Artifacts, members) {
			s.log.Warn("skipping sibling promotion refresh: service pin changed since pull request base",
				"deployment", child.Deployment, "pull_request_id", prID, "branch", branch)
			continue
		}

		merged, err := s.promoteMembers(ctx, child, snap, sourceCommit,
			promotion, branch, subject, members, promoteOptions{
				expectedOpenID: prID,
				allowAutoMerge: allowAutoMerge,
			})
		if err != nil {
			errs = append(errs, err)
			continue
		}
		if merged && i+1 < len(prOrder) {
			next, err := s.loadDeploymentDocument(ctx, child)
			if err != nil {
				errs = append(errs, err)
				break
			}
			snap = next
		}
	}
	return errors.Join(errs...)
}

func sameArtifactPins(base, current []contract.ArtifactPin, members []*reportedArtifact) bool {
	pinOf := func(pins []contract.ArtifactPin, target contract.ArtifactPromotion) (contract.ArtifactPin, bool) {
		for _, pin := range pins {
			if pin.Service == target.Service && pin.Unit == target.Unit {
				return pin, true
			}
		}
		return contract.ArtifactPin{}, false
	}
	for _, member := range members {
		basePin, baseOK := pinOf(base, member.promotion)
		curPin, curOK := pinOf(current, member.promotion)
		if !baseOK || !curOK || basePin.PackagePath != curPin.PackagePath || basePin.Digest != curPin.Digest {
			return false
		}
	}
	return true
}

func promotionDescription(sourceCommit string, members []*reportedArtifact) string {
	if len(members) == 1 {
		return fmt.Sprintf("Promotes `%s` from product commit `%s`.", members[0].image(), sourceCommit)
	}
	description := fmt.Sprintf("Promotes one release from product commit `%s`:\n", sourceCommit)
	for _, member := range members {
		description += fmt.Sprintf("\n- `%s`: `%s`", member.promotion.Service, member.image())
	}
	return description
}

type submitRequest struct {
	Commit string `json:"commit"`
}

type submitResponse struct {
	Deployment  string `json:"deployment"`
	Commit      string `json:"commit"`
	DesiredSHA  string `json:"desired_sha"`
	DocumentSHA string `json:"document_sha256"`
	Idempotent  bool   `json:"idempotent"`
}

type preflightResponse struct {
	Deployment  string `json:"deployment"`
	Commit      string `json:"commit"`
	DocumentSHA string `json:"document_sha256"`
}

func (s *Server) preflightRevision(w http.ResponseWriter, r *http.Request) {
	repository, ok := s.deploymentRepository(w, r)
	if !ok {
		return
	}
	commit, ok := readRevisionCommit(w, r)
	if !ok {
		return
	}
	candidate, err := s.revisions.Prepare(r.Context(), repository, commit)
	if err != nil {
		s.writeCandidateError(w, repository, commit, err)
		return
	}
	s.log.Info("revision preflight passed", "deployment", repository.Deployment, "commit", commit,
		"document_sha256", candidate.Result.DocumentSHA)
	writeJSON(w, http.StatusOK, preflightResponse{
		Deployment: repository.Deployment, Commit: commit, DocumentSHA: candidate.Result.DocumentSHA,
	})
}

func (s *Server) submitRevision(w http.ResponseWriter, r *http.Request) {
	repository, ok := s.authenticate(r)
	if !ok {
		writeError(w, http.StatusUnauthorized, "unauthorized")
		return
	}
	isPlatform, err := s.store.IsPlatformRepository(repository.ID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal error")
		return
	}
	if isPlatform {
		s.submitPlatformRevision(w, r, repository)
		return
	}
	if !s.requireDeploymentRepository(w, repository) {
		return
	}
	commit, ok := readRevisionCommit(w, r)
	if !ok {
		return
	}
	if s.actions != nil {
		// Any branch may preflight. Only the default branch's own run submits,
		// and only the commit GitHub started it for.
		run, err := s.actionsRun(r)
		if err != nil || run.Ref != "refs/heads/"+repository.DefaultBranch || run.Commit != commit {
			writeError(w, http.StatusForbidden,
				"only a workflow run of "+repository.DefaultBranch+" may submit, and only the commit it was started for")
			return
		}
	}

	// Revalidate even the accepted SHA so resubmission refreshes its route
	// summary. Only a different revision must still be the branch head.
	desired, desiredErr := s.store.DesiredRevision(repository.DeploymentID)
	repeated := desiredErr == nil && desired.CommitSHA == commit
	ctx := r.Context()
	if !repeated {
		head, err := s.forge.BranchHead(ctx, repository.ProjectID, repository.DefaultBranch)
		if err != nil {
			s.log.Error("branch head lookup failed", "deployment", repository.Deployment, "error", err)
			writeError(w, http.StatusBadGateway, "the forge did not answer for this repository")
			return
		}
		if !strings.EqualFold(head, commit) {
			s.log.Warn("revision rejected", "deployment", repository.Deployment, "commit", commit,
				"reason", "not the default branch head")
			writeError(w, http.StatusConflict,
				"only the current head of "+repository.DefaultBranch+" may become desired state")
			return
		}
	}

	candidate, err := s.revisions.Prepare(ctx, repository, commit)
	if err != nil {
		var failure *revision.Error
		// A failed refresh must not overwrite the still-accepted summary.
		if !repeated && errors.As(err, &failure) && failure.Kind == revision.ErrorInvalid &&
			candidate.Result.DocumentSHA != "" {
			if recordErr := s.store.RecordRejection(repository.DeploymentID, commit,
				candidate.Result.DocumentSHA, failure.Message); recordErr != nil {
				s.log.Error("rejection not recorded", "deployment", repository.Deployment, "error", recordErr)
			}
		}
		s.writeCandidateError(w, repository, commit, err)
		return
	}
	promotedManaged := false
	if !repeated {
		promotedManaged, err = s.store.MatchesPendingPromotion(repository.ID, candidate.Input.Artifacts)
		if err != nil {
			s.log.Warn("pending promotion lookup failed", "deployment", repository.Deployment, "error", err)
		}
	}
	// The store owns the whole transition: it validates units and secrets, calls
	// this destroyer with the planned instances while no transaction is open,
	// and commits only when the committing pass removes exactly what was
	// destroyed. A rejected revision therefore destroys nothing, and a failed
	// destruction leaves desired state where it was for an ordinary forward retry.
	_, idempotent, err := s.store.AcceptRevision(candidate.Input,
		func(removals []store.SecretAuthority) error {
			return s.destroyRemovedSecrets(ctx, repository, removals)
		})
	if err != nil {
		s.writeRevisionError(w, repository, commit, err)
		return
	}
	s.log.Info("revision accepted", "deployment", repository.Deployment, "commit", commit,
		"document_sha256", candidate.Result.DocumentSHA, "idempotent", idempotent)
	// A newly declared installation acquires its desired revision from the
	// stream head at once; a selection it needs is queued in the executor's own
	// lane. Reconciliation failure is reported and repaired by the next pass,
	// because the revision itself is already accepted.
	if !idempotent {
		if s.accepted != nil {
			s.accepted()
		}
		s.reconcileInstallations(repository.Deployment, "")
		if err := s.refreshSiblingPromotions(ctx, repository, promotedManaged); err != nil {
			s.log.Warn("sibling promotion refresh failed", "deployment", repository.Deployment, "error", err)
		}
	}
	writeJSON(w, http.StatusOK, submitResponse{
		Deployment:  repository.Deployment,
		Commit:      commit,
		DesiredSHA:  commit,
		DocumentSHA: candidate.Result.DocumentSHA,
		Idempotent:  idempotent,
	})
}

func (s *Server) deploymentRepository(w http.ResponseWriter, r *http.Request) (store.Repository, bool) {
	repository, ok := s.authenticate(r)
	if !ok {
		writeError(w, http.StatusUnauthorized, "unauthorized")
		return store.Repository{}, false
	}
	isPlatform, err := s.store.IsPlatformRepository(repository.ID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal error")
		return store.Repository{}, false
	}
	if isPlatform {
		writeError(w, http.StatusForbidden, "the platform repository may not preflight deployment revisions")
		return store.Repository{}, false
	}
	return repository, s.requireDeploymentRepository(w, repository)
}

func (s *Server) requireDeploymentRepository(w http.ResponseWriter, repository store.Repository) bool {
	// The token authenticates the repository; repository state authorizes what
	// it may do. Only an attached deployment child handles revisions, so a
	// product repository and an unattached child are refused here.
	if repository.May(store.CapabilityRevisions) {
		return true
	}
	s.log.Warn("revision refused", "repository", repository.ProjectPath,
		"reason", "no attached deployment")
	writeError(w, http.StatusForbidden,
		"this repository has no attached deployment and may not handle revisions")
	return false
}

func readRevisionCommit(w http.ResponseWriter, r *http.Request) (string, bool) {
	var request submitRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&request); err != nil {
		writeError(w, http.StatusBadRequest, "malformed request body")
		return "", false
	}
	commit := strings.ToLower(strings.TrimSpace(request.Commit))
	if !commitPattern.MatchString(commit) {
		writeError(w, http.StatusBadRequest, "commit must be a full 40-character hexadecimal SHA")
		return "", false
	}
	return commit, true
}

func (s *Server) writeCandidateError(w http.ResponseWriter, repository store.Repository,
	commit string, err error) {
	var failure *revision.Error
	if !errors.As(err, &failure) {
		failure = &revision.Error{Kind: revision.ErrorInternal, Message: "internal error"}
	}
	status := revisionStatus(failure.Kind)
	if status >= 500 {
		s.log.Error("revision validation failed", "deployment", repository.Deployment,
			"commit", commit, "reason", failure.Message, "error", errors.Unwrap(failure))
	} else {
		s.log.Warn("revision rejected", "deployment", repository.Deployment,
			"commit", commit, "reason", failure.Message)
	}
	writeError(w, status, failure.Message)
}

func revisionStatus(kind revision.ErrorKind) int {
	switch kind {
	case revision.ErrorBadRequest:
		return http.StatusBadRequest
	case revision.ErrorForbidden:
		return http.StatusForbidden
	case revision.ErrorNotFound:
		return http.StatusNotFound
	case revision.ErrorInvalid:
		return http.StatusUnprocessableEntity
	case revision.ErrorConflict:
		return http.StatusConflict
	case revision.ErrorUnavailable:
		return http.StatusBadGateway
	default:
		return http.StatusInternalServerError
	}
}

type platformSubmitResponse struct {
	Instance    string `json:"instance"`
	Commit      string `json:"commit"`
	DesiredSHA  string `json:"desired_sha"`
	DocumentSHA string `json:"document_sha256"`
	Idempotent  bool   `json:"idempotent"`
}

func (s *Server) submitPlatformRevision(w http.ResponseWriter, r *http.Request, repository store.Repository) {
	var request submitRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&request); err != nil {
		writeError(w, http.StatusBadRequest, "malformed request body")
		return
	}
	commit := strings.ToLower(strings.TrimSpace(request.Commit))
	if !commitPattern.MatchString(commit) {
		writeError(w, http.StatusBadRequest, "commit must be a full 40-character hexadecimal SHA")
		return
	}
	instance, _, err := s.store.PlatformInstance()
	if err != nil {
		writeError(w, http.StatusConflict, "the platform instance is not initialized")
		return
	}
	if desired, err := s.store.DesiredPlatformRevision(); err == nil && desired.CommitSHA == commit {
		writeJSON(w, http.StatusOK, platformSubmitResponse{Instance: instance, Commit: commit,
			DesiredSHA: commit, DocumentSHA: desired.DocumentSHA, Idempotent: true})
		return
	}
	head, err := s.forge.BranchHead(r.Context(), repository.ProjectID, repository.DefaultBranch)
	if err != nil {
		writeError(w, http.StatusBadGateway, "the forge did not answer for this repository")
		return
	}
	if !strings.EqualFold(head, commit) {
		writeError(w, http.StatusConflict, "only the current head of "+repository.DefaultBranch+" may become desired state")
		return
	}
	raw, err := s.forge.File(r.Context(), repository.ProjectID, commit, platform.DocumentName)
	if err != nil {
		writeError(w, http.StatusBadGateway, "could not read "+platform.DocumentName+" at that revision")
		return
	}
	document, err := platform.Parse(raw, instance)
	if err != nil {
		writeError(w, http.StatusUnprocessableEntity, err.Error())
		return
	}
	detail, err := json.Marshal(document)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal error")
		return
	}
	resources := make([]store.PlatformResource, 0, len(document.Hosts)+len(document.Modules))
	for _, resource := range document.Resources() {
		resources = append(resources, store.PlatformResource{Kind: resource.Kind, Name: resource.Name,
			Provider: resource.Provider, Contract: resource.Contract, State: resource.State})
	}
	digest := fmt.Sprintf("%x", sha256.Sum256(raw))
	if _, err := s.store.AcceptPlatformRevision(repository.ID, commit, digest, string(detail), resources); err != nil {
		if errors.Is(err, store.ErrActivePlatformResourceRemoval) ||
			errors.Is(err, store.ErrPurgedPlatformResourceActivation) ||
			errors.Is(err, store.ErrPlatformApplyRunning) ||
			errors.Is(err, store.ErrPlatformMutationBusy) {
			writeError(w, http.StatusConflict, err.Error())
		} else {
			writeError(w, http.StatusInternalServerError, "internal error")
		}
		return
	}
	s.log.Info("platform revision accepted", "instance", instance, "commit", commit,
		"document_sha256", digest)
	writeJSON(w, http.StatusOK, platformSubmitResponse{Instance: instance, Commit: commit,
		DesiredSHA: commit, DocumentSHA: digest})
}

// errDestruction marks a failure to delete removed authority material, which is
// an upstream fault rather than a rejected transition.
var errDestruction = errors.New("the authority did not destroy the removed secret")

// destroyRemovedSecrets permanently deletes the authority material of the owned
// declarations an already validated revision removes. It derives every location
// from the deterministic authority path and never sees a value.
//
// Failing here leaves the revision unaccepted, so the declarations stay retired
// and the removal is simply resubmitted; DestroyGenerated is idempotent, so the
// retry completes forward over whatever this run already destroyed.
func (s *Server) destroyRemovedSecrets(ctx context.Context, repository store.Repository,
	removals []store.SecretAuthority) error {
	for _, instance := range removals {
		path := authority.SecretPath(repository.Deployment, instance.SecretID, instance.Unit)
		if err := s.authority.DestroyGenerated(ctx, path); err != nil {
			s.log.Error("secret destruction failed", "deployment", repository.Deployment,
				"secret", instance.SecretID, "scope", instance.Scope, "error", err)
			return fmt.Errorf("%w: %v", errDestruction, err)
		}
		s.log.Info("secret destroyed", "deployment", repository.Deployment,
			"secret", instance.SecretID, "scope", instance.Scope, "instance", instance.Unit)
	}
	return nil
}

// writeRevisionError answers a revision that conflicts with the lifecycle a unit
// or an owned secret already has. The document is valid; nothing became desired
// state.
func (s *Server) writeRevisionError(w http.ResponseWriter, repository store.Repository,
	commit string, err error) {
	switch {
	case errors.Is(err, store.ErrUnitTargetNotFound), errors.Is(err, store.ErrHostApplicationPlacement):
		s.log.Warn("revision rejected", "deployment", repository.Deployment, "commit", commit,
			"reason", err.Error())
		writeError(w, http.StatusUnprocessableEntity, err.Error())
	case revision.IsConflict(err):
		s.log.Warn("revision rejected", "deployment", repository.Deployment, "commit", commit,
			"reason", err.Error())
		writeError(w, http.StatusConflict, err.Error())
	case errors.Is(err, errDestruction):
		writeError(w, http.StatusBadGateway, errDestruction.Error())
	default:
		s.log.Error("revision not persisted", "deployment", repository.Deployment, "error", err)
		writeError(w, http.StatusInternalServerError, "internal error")
	}
}

func (s *Server) authenticate(r *http.Request) (store.Repository, bool) {
	if s.actions != nil {
		return s.authenticateActions(r)
	}
	header := r.Header.Get("Authorization")
	value, found := strings.CutPrefix(header, "Bearer ")
	if !found {
		return store.Repository{}, false
	}
	id, secret, ok := token.Split(strings.TrimSpace(value))
	if !ok {
		return store.Repository{}, false
	}
	repository, err := s.store.RepositoryByTokenID(id)
	if err != nil {
		if !errors.Is(err, store.ErrNotFound) {
			s.log.Error("token lookup failed", "error", err)
		}
		return store.Repository{}, false
	}
	if !token.Verify(repository.TokenVerifier, secret) {
		s.log.Warn("token rejected", "deployment", repository.Deployment)
		return store.Repository{}, false
	}
	return repository, true
}

func (s *Server) actionsRun(r *http.Request) (forge.ActionsRun, error) {
	value, _ := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	return s.actions.Verify(r.Context(), strings.TrimSpace(value))
}

// authenticateActions resolves the repository GitHub signed the job's identity
// for. A product speaks only through its default branch, because what it
// reports may be deployed. A deployment repository also preflights pull
// requests; GitHub gives those of forks no identity.
func (s *Server) authenticateActions(r *http.Request) (store.Repository, bool) {
	run, err := s.actionsRun(r)
	if err != nil {
		s.log.Warn("GitHub identity rejected", "error", err)
		return store.Repository{}, false
	}
	repository, err := s.store.RepositoryByProject(forge.GitHubName, run.RepositoryID)
	if err != nil || repository.UnbindingAt != "" {
		if err != nil && !errors.Is(err, store.ErrNotFound) {
			s.log.Error("repository lookup failed", "error", err)
		}
		return store.Repository{}, false
	}
	if !identity.IsDeploymentChild(repository.ProjectPath) && run.Ref != "refs/heads/"+repository.DefaultBranch {
		s.log.Warn("GitHub identity rejected", "repository", repository.ProjectPath, "ref", run.Ref)
		return store.Repository{}, false
	}
	return repository, true
}

func writeJSON(w http.ResponseWriter, status int, body any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(body)
}

func writeError(w http.ResponseWriter, status int, message string) {
	writeJSON(w, status, map[string]string{"error": message})
}
