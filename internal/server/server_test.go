package server_test

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/nostreka/wepwawet/internal/authority"
	"github.com/nostreka/wepwawet/internal/backuppolicy"
	"github.com/nostreka/wepwawet/internal/bundle"
	"github.com/nostreka/wepwawet/internal/cli"
	"github.com/nostreka/wepwawet/internal/contract"
	"github.com/nostreka/wepwawet/internal/forge"
	"github.com/nostreka/wepwawet/internal/server"
	"github.com/nostreka/wepwawet/internal/store"
	"github.com/nostreka/wepwawet/internal/token"
)

const head = "1111111111111111111111111111111111111111"

type fakeForge struct {
	descriptionErr   error
	enableErr        error
	putFileErr       error
	disableErr       error
	verifyRelease    func(int64, string, string, string, string, string, string) (bool, error)
	head             string
	document         []byte
	fetches          int
	packages         map[string]bool
	branches         map[string]string
	branchBase       map[string]string
	branchHeadErrors map[string]error
	files            map[string][]byte
	createdBranches  int
	deletedBranches  int
	edits            [][]byte
	pulls            []fakePullRequest
	nextPullID       int64
	nextPullNumber   map[int64]int64
	pullByIDLookups  map[int64]int
	discardedPulls   int
	descriptionEdits int
	autoMergeEnabled []bool
	autoMergeInstant bool
	onInstantMerge   func(pull fakePullRequest) (newMainCommit string, newMainDoc []byte)
	greenBuilds      map[string]bool
	credentials      []string
}

func (f *fakeForge) VerifiedRelease(_ context.Context, id int64, path, name, digest, commit, job, credential string) (bool, error) {
	return f.verifyRelease(id, path, name, digest, commit, job, credential)
}

// SuccessfulBuild reports green builds registered as "path:branch:commit".
func (f *fakeForge) SuccessfulBuild(_ context.Context, projectPath, branch, commit string) (bool, error) {
	return f.greenBuilds[projectPath+":"+branch+":"+commit], nil
}

type fakePullRequest struct {
	autoMerge                  bool
	id                         int64
	submitterID                int64
	number                     int64
	status                     string
	projectID                  int64
	sourceBranch, targetBranch string
	baseCommitHash             string
	description                string
}

func (p fakePullRequest) toForge() forge.PullRequest {
	status := p.status
	if status == "" {
		status = forge.PullRequestStatusOpen
	}
	pull := forge.PullRequest{
		ID:              p.id,
		SubmitterID:     p.submitterID,
		Number:          p.number,
		Status:          status,
		SourceProjectID: p.projectID,
		TargetProjectID: p.projectID,
		SourceBranch:    p.sourceBranch,
		TargetBranch:    p.targetBranch,
		BaseCommitHash:  p.baseCommitHash,
	}
	pull.AutoMerge.Enabled = p.autoMerge
	return pull
}

func (f *fakeForge) CheckPromotionBranch(_ context.Context, _ int64, _, _, _ string, pull forge.PullRequest) error {
	if pull.ID != 0 && pull.SubmitterID != 3 {
		return fmt.Errorf("foreign pull request")
	}
	return nil
}

func forgeKey(projectID int64, revision string) string {
	return fmt.Sprintf("%d:%s", projectID, revision)
}

func (f *fakeForge) BranchHead(_ context.Context, projectID int64, branch string) (string, error) {
	if f.branchHeadErrors != nil {
		if err, found := f.branchHeadErrors[forgeKey(projectID, branch)]; found && err != nil {
			return "", err
		}
	}
	if f.branches != nil {
		head, found := f.branches[forgeKey(projectID, branch)]
		if !found {
			return "", forge.ErrNotFound
		}
		return head, nil
	}
	return f.head, nil
}

func (f *fakeForge) File(_ context.Context, projectID int64, revision, path string) ([]byte, error) {
	f.fetches++
	if f.files != nil {
		document, found := f.files[forgeKey(projectID, revision)+":"+path]
		if !found {
			return nil, forge.ErrNotFound
		}
		return document, nil
	}
	return f.document, nil
}

func (f *fakeForge) PackageDigest(_ context.Context, projectPath, packageName, digest, credential string) (bool, error) {
	f.credentials = append(f.credentials, credential)
	if f.packages == nil {
		return true, nil
	}
	return f.packages[fmt.Sprintf("%s:%s:%s", projectPath, packageName, digest)], nil
}

func (f *fakeForge) CreateBranch(_ context.Context, projectID int64, branch, revision string) error {
	f.createdBranches++
	if f.branches == nil {
		f.branches = map[string]string{}
	}
	if f.branchBase == nil {
		f.branchBase = map[string]string{}
	}
	f.branches[forgeKey(projectID, branch)] = revision
	f.branchBase[forgeKey(projectID, branch)] = revision
	key := forgeKey(projectID, revision) + ":deployment.yaml"
	f.files[forgeKey(projectID, branch)+":deployment.yaml"] = append([]byte(nil), f.files[key]...)
	return nil
}

func (f *fakeForge) DeleteBranch(_ context.Context, projectID int64, branch string) error {
	f.deletedBranches++
	delete(f.branches, forgeKey(projectID, branch))
	delete(f.branchBase, forgeKey(projectID, branch))
	delete(f.files, forgeKey(projectID, branch)+":deployment.yaml")
	return nil
}

func (f *fakeForge) PutFile(_ context.Context, projectID int64, branch, path, _ string, content []byte) error {
	if f.putFileErr != nil {
		return f.putFileErr
	}
	// OneDev can disable auto-merge when a new commit changes the merge plan.
	for i := range f.pulls {
		pull := &f.pulls[i]
		if pull.projectID == projectID && pull.sourceBranch == branch && pull.status == forge.PullRequestStatusOpen {
			pull.autoMerge = false
		}
	}
	f.files[forgeKey(projectID, branch)+":"+path] = append([]byte(nil), content...)
	f.edits = append(f.edits, append([]byte(nil), content...))
	return nil
}

func (f *fakeForge) PullRequest(_ context.Context, projectID int64, _ string, sourceBranch, targetBranch string) (forge.PullRequest, bool, error) {
	for _, pull := range f.pulls {
		status := pull.status
		if status == "" {
			status = forge.PullRequestStatusOpen
		}
		if status == forge.PullRequestStatusOpen &&
			pull.projectID == projectID && pull.sourceBranch == sourceBranch && pull.targetBranch == targetBranch {
			return pull.toForge(), true, nil
		}
	}
	return forge.PullRequest{}, false, nil
}

func (f *fakeForge) PullRequestByID(_ context.Context, _ int64, pullRequestID int64) (forge.PullRequest, error) {
	if f.pullByIDLookups == nil {
		f.pullByIDLookups = map[int64]int{}
	}
	f.pullByIDLookups[pullRequestID]++
	for _, pull := range f.pulls {
		if pull.id == pullRequestID {
			return pull.toForge(), nil
		}
	}
	return forge.PullRequest{}, forge.ErrNotFound
}

func (f *fakeForge) CreatePullRequest(_ context.Context, projectID int64, sourceBranch, targetBranch, _, description string) (forge.PullRequest, error) {
	if f.nextPullID == 0 {
		f.nextPullID = 400
	}
	f.nextPullID++
	if f.nextPullNumber == nil {
		f.nextPullNumber = map[int64]int64{}
	}
	f.nextPullNumber[projectID]++
	base := f.branchBase[forgeKey(projectID, sourceBranch)]
	if base == "" {
		base = f.branches[forgeKey(projectID, targetBranch)]
	}
	pull := fakePullRequest{
		id:             f.nextPullID,
		submitterID:    3,
		number:         f.nextPullNumber[projectID],
		status:         forge.PullRequestStatusOpen,
		projectID:      projectID,
		sourceBranch:   sourceBranch,
		targetBranch:   targetBranch,
		baseCommitHash: base,
		description:    description,
	}
	f.pulls = append(f.pulls, pull)
	return pull.toForge(), nil
}

func (f *fakeForge) DiscardPullRequest(_ context.Context, _ int64, pullRequestID int64, _ string) error {
	for i := range f.pulls {
		if f.pulls[i].id == pullRequestID {
			if f.pulls[i].status == "" || f.pulls[i].status == forge.PullRequestStatusOpen {
				f.pulls[i].status = forge.PullRequestStatusDiscarded
				f.discardedPulls++
			}
			return nil
		}
	}
	return nil
}

func (f *fakeForge) openPulls() []fakePullRequest {
	var open []fakePullRequest
	for _, pull := range f.pulls {
		if pull.status == "" || pull.status == forge.PullRequestStatusOpen {
			open = append(open, pull)
		}
	}
	return open
}

func (f *fakeForge) SetPullRequestDescription(_ context.Context, _ int64, pullRequestID int64, description string) error {
	if f.descriptionErr != nil {
		return f.descriptionErr
	}
	for i := range f.pulls {
		if f.pulls[i].id == pullRequestID {
			if f.pulls[i].description != description {
				f.pulls[i].description = description
				f.descriptionEdits++
			}
			return nil
		}
	}
	return forge.ErrNotFound
}

func (f *fakeForge) SetAutoMerge(_ context.Context, _ int64, pullRequestID int64, enabled bool) (bool, error) {
	if enabled && f.enableErr != nil {
		return false, f.enableErr
	}
	f.autoMergeEnabled = append(f.autoMergeEnabled, enabled)
	for i := range f.pulls {
		if f.pulls[i].id == pullRequestID {
			f.pulls[i].autoMerge = enabled
		}
	}
	if !enabled && f.disableErr != nil {
		return false, f.disableErr
	}
	if !enabled || !f.autoMergeInstant {
		return false, nil
	}
	for i := range f.pulls {
		if f.pulls[i].id == pullRequestID {
			f.pulls[i].status = forge.PullRequestStatusMerged
			if f.onInstantMerge != nil {
				newCommit, newDoc := f.onInstantMerge(f.pulls[i])
				if newCommit != "" {
					f.branches[forgeKey(f.pulls[i].projectID, f.pulls[i].targetBranch)] = newCommit
					f.files[forgeKey(f.pulls[i].projectID, newCommit)+":deployment.yaml"] = newDoc
				}
			}
			return true, nil
		}
	}
	return true, nil
}

// Catches: a repeated CI submission of the same green revision duplicating or
// regressing desired state, and a rejected document becoming desired anyway.
func TestSubmitRevision(t *testing.T) {
	document, err := os.ReadFile(filepath.Join("..", "contract", "testdata", "valid.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	database, err := store.Open(filepath.Join(t.TempDir(), "wepwawet.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()

	issued, err := token.New()
	if err != nil {
		t.Fatal(err)
	}
	repository := bindDeployment(t, database, "wepwawet-proof", "wepwawet/proof/deployment", 5, issued)

	forge := &fakeForge{head: head, document: document}
	accepts := 0
	handler := server.New(database, forge, &fakeAuthority{},
		slog.New(slog.NewTextHandler(io.Discard, nil))).WithAccepted(func() { accepts++ }).Handler()

	first := submit(t, handler, issued.Value, head)
	if first.Code != http.StatusOK {
		t.Fatalf("first submission returned %d: %s", first.Code, first.Body.String())
	}
	var accepted struct {
		DesiredSHA string `json:"desired_sha"`
		Idempotent bool   `json:"idempotent"`
	}
	decode(t, first.Body.Bytes(), &accepted)
	if accepted.DesiredSHA != head || accepted.Idempotent {
		t.Fatalf("unexpected first response: %+v", accepted)
	}

	second := submit(t, handler, issued.Value, head)
	if second.Code != http.StatusOK {
		t.Fatalf("repeat submission returned %d: %s", second.Code, second.Body.String())
	}
	decode(t, second.Body.Bytes(), &accepted)
	if accepted.DesiredSHA != head || !accepted.Idempotent {
		t.Fatalf("repeat submission was not idempotent: %+v", accepted)
	}
	if forge.fetches != 2 {
		t.Fatalf("expected revalidation on resubmission, got %d document fetches", forge.fetches)
	}

	rows, err := database.Status("wepwawet-proof")
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 1 || rows[0].DesiredSHA.String != head {
		t.Fatalf("desired state was not recorded once: %+v", rows)
	}
	if len(rows[0].Units) != 1 || rows[0].Units[0].LiveSHA.Valid {
		t.Fatalf("expected exactly one unit with an absent live SHA: %+v", rows[0].Units)
	}

	// Model a repeat that no longer passes validation. The error must not
	// replace the accepted summary still used by availability reconciliation.
	before, err := database.DesiredRevision(repository.DeploymentID)
	if err != nil {
		t.Fatal(err)
	}
	forge.document = []byte(strings.Replace(string(document), "exposure: private",
		"exposure: private\n          monitor: {responses: [700]}", 1))
	rejected := submit(t, handler, issued.Value, head)
	if rejected.Code != http.StatusUnprocessableEntity {
		t.Fatalf("invalid repeat returned %d: %s", rejected.Code, rejected.Body.String())
	}
	after, err := database.DesiredRevision(repository.DeploymentID)
	if err != nil {
		t.Fatal(err)
	}
	if after != before {
		t.Fatalf("failed repeat changed accepted revision: before=%+v after=%+v", before, after)
	}
	forge.document = document

	if code := submit(t, handler, issued.Value, strings.Repeat("2", 40)).Code; code != http.StatusConflict {
		t.Fatalf("a revision that is not the branch head returned %d", code)
	}
	if code := submit(t, handler, "wpw_absent_secret", head).Code; code != http.StatusUnauthorized {
		t.Fatalf("an unknown token returned %d", code)
	}
	if accepts != 1 {
		t.Fatalf("one new desired revision announced %d times", accepts)
	}
}

// Catches: a repository rotation dropping either credential during its
// overlap, or an interrupted foreground command leaving the superseded bearer
// valid and the overdue handoff invisible after the durable deadline.
func TestRepositoryTokenRotationAuthenticationOverlap(t *testing.T) {
	document, err := os.ReadFile(filepath.Join("..", "contract", "testdata", "valid.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	database, err := store.Open(filepath.Join(t.TempDir(), "wepwawet.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	oldToken, err := token.New()
	if err != nil {
		t.Fatal(err)
	}
	repository := bindDeployment(t, database, "wepwawet-proof",
		"wepwawet/proof/deployment", 5, oldToken)
	newToken, err := token.New()
	if err != nil {
		t.Fatal(err)
	}
	rotation, err := database.BeginRepositoryTokenRotation(store.RepositoryTokenRotation{
		ID: "rr-test", RepositoryID: repository.ID,
		PreviousTokenID: oldToken.ID, PreviousTokenVerifier: oldToken.Verifier,
		PreviousAuthorityVersion: 1, TokenID: newToken.ID,
		TokenVerifier: newToken.Verifier, AuthorityVersion: 2,
		OverlapDuration: 2 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	rotation, err = database.StartRepositoryTokenOverlap(rotation.ID)
	if err != nil {
		t.Fatal(err)
	}

	handler := server.New(database, &fakeForge{head: head, document: document},
		&fakeAuthority{}, slog.New(slog.NewTextHandler(io.Discard, nil))).Handler()
	if response := submit(t, handler, oldToken.Value, head); response.Code != http.StatusOK {
		t.Fatalf("old bearer failed during overlap: %d %s", response.Code, response.Body.String())
	}
	if response := submit(t, handler, newToken.Value, head); response.Code != http.StatusOK {
		t.Fatalf("new bearer failed during overlap: %d %s", response.Code, response.Body.String())
	}
	deadline, err := time.Parse(time.RFC3339Nano, rotation.OverlapUntil)
	if err != nil {
		t.Fatal(err)
	}
	if delay := time.Until(deadline); delay > 0 {
		time.Sleep(delay + time.Millisecond)
	}
	if response := submit(t, handler, oldToken.Value, head); response.Code != http.StatusUnauthorized {
		t.Fatalf("old bearer survived the durable deadline: %d %s", response.Code, response.Body.String())
	}
	if response := submit(t, handler, newToken.Value, head); response.Code != http.StatusOK {
		t.Fatalf("new bearer failed after the durable deadline: %d %s", response.Code, response.Body.String())
	}
	problems, err := database.ScopedProblems(repository, store.ViewSubject{Kind: store.SubjectRepository})
	if err != nil {
		t.Fatal(err)
	}
	if len(problems) != 1 || problems[0].Code != "repository_token_overlap_overdue" ||
		problems[0].Facts["rotation_id"] != rotation.ID {
		t.Fatalf("overdue overlap diagnostics = %+v", problems)
	}
	if _, err := database.RevokeRepositoryTokenRotation(rotation.ID); err != nil {
		t.Fatal(err)
	}
	if response := submit(t, handler, oldToken.Value, head); response.Code != http.StatusUnauthorized {
		t.Fatalf("old bearer survived revocation: %d %s", response.Code, response.Body.String())
	}
	if response := submit(t, handler, newToken.Value, head); response.Code != http.StatusOK {
		t.Fatalf("new bearer failed after revocation: %d %s", response.Code, response.Body.String())
	}
}

// Catches: a repository token authorizing more than the repository's state
// allows — a bound product repository or a deployment child with no attached
// deployment submitting desired state for a deployment it does not own.
func TestSubmitRevisionRequiresAnAttachedDeployment(t *testing.T) {
	database, err := store.Open(filepath.Join(t.TempDir(), "wepwawet.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()

	forge := &fakeForge{head: head, document: []byte("unused")}
	handler := server.New(database, forge, &fakeAuthority{},
		slog.New(slog.NewTextHandler(io.Discard, nil))).Handler()

	for _, bound := range []struct {
		name        string
		projectPath string
		projectID   int64
	}{
		{"a bound product repository", "wepwawet/proof", 4},
		{"a bound but unattached deployment child", "wepwawet/proof/deployment", 5},
	} {
		issued, err := token.New()
		if err != nil {
			t.Fatal(err)
		}
		if _, err := database.BindRepository(store.Binding{
			Forge: "onedev", ProjectPath: bound.projectPath, ProjectID: bound.projectID,
			DefaultBranch: "main", TokenID: issued.ID, TokenVerifier: issued.Verifier,
			TokenAuthority: authority.RepositoryPath("onedev", bound.projectID),
		}); err != nil {
			t.Fatal(err)
		}
		response := submit(t, handler, issued.Value, head)
		if response.Code != http.StatusForbidden {
			t.Fatalf("%s submitted a revision: %d %s", bound.name, response.Code,
				response.Body.String())
		}
	}
	if forge.fetches != 0 {
		t.Fatalf("a refused repository still read %d document(s) from the forge", forge.fetches)
	}
}

func submit(t *testing.T, handler http.Handler, bearer, commit string) *httptest.ResponseRecorder {
	t.Helper()
	request := httptest.NewRequest(http.MethodPost, "/api/v1/revisions",
		strings.NewReader(`{"commit":"`+commit+`"}`))
	request.Header.Set("Authorization", "Bearer "+bearer)
	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, request)
	return recorder
}

func preflight(t *testing.T, handler http.Handler, bearer, commit string) *httptest.ResponseRecorder {
	t.Helper()
	request := httptest.NewRequest(http.MethodPost, "/api/v1/revisions/preflight",
		strings.NewReader(`{"commit":"`+commit+`"}`))
	request.Header.Set("Authorization", "Bearer "+bearer)
	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, request)
	return recorder
}

// Catches: pull-request validation mutating deployment state, skipping
// store-dependent placement rules, validating a different SHA, or accepting an
// image digest that the product-scoped registry credential cannot resolve.
func TestPreflightRevisionIsAuthoritativeAndNonMutating(t *testing.T) {
	databasePath := filepath.Join(t.TempDir(), "wepwawet.db")
	database, err := store.Open(databasePath)
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	issued, err := token.New()
	if err != nil {
		t.Fatal(err)
	}
	repository := bindDeployment(t, database, "wepwawet-proof", "wepwawet/proof/deployment", 5, issued)

	const currentDigest = "sha256:0000000000000000000000000000000000000000000000000000000000000000"
	const goodDigest = "sha256:1111111111111111111111111111111111111111111111111111111111111111"
	const missingDigest = "sha256:2222222222222222222222222222222222222222222222222222222222222222"
	document := func(target, digest, secondDigest string) []byte {
		second := ""
		if secondDigest != "" {
			second = "    beta:\n      target: alder\n      compose_env:\n        APP_IMAGE: git.example.com/nostreka/example/image@" + secondDigest + "\n"
		}
		return []byte(`x-wepwawet:
  version: 1
  deployment: wepwawet-proof
  units:
    alpha:
      target: ` + target + `
` + second + `
services:
  proof:
    image: ${APP_IMAGE:-git.example.com/nostreka/example/image@` + digest + `}
`)
	}
	moveCommit := strings.Repeat("2", 40)
	missingCommit := strings.Repeat("3", 40)
	goodCommit := strings.Repeat("4", 40)
	missingTargetCommit := strings.Repeat("5", 40)
	forgeAPI := &fakeForge{
		branches: map[string]string{forgeKey(5, "main"): head},
		files: map[string][]byte{
			forgeKey(5, head) + ":deployment.yaml":          document("alder", currentDigest, ""),
			forgeKey(5, moveCommit) + ":deployment.yaml":    document("willow", goodDigest, ""),
			forgeKey(5, missingCommit) + ":deployment.yaml": document("alder", goodDigest, missingDigest),
			forgeKey(5, goodCommit) + ":deployment.yaml":    document("alder", goodDigest, goodDigest),
			forgeKey(5, missingTargetCommit) + ":deployment.yaml": bytes.Replace(
				document("alder", goodDigest, goodDigest), []byte("target: alder\n      compose_env"),
				[]byte("target: missing\n      compose_env"), 1),
		},
		packages: map[string]bool{
			"nostreka/example:image:" + currentDigest: true,
			"nostreka/example:image:" + goodDigest:    true,
		},
	}
	authority := &fakeAuthority{values: map[string]string{
		authority.PublisherPath("onedev", 9001): "example-package-verifier",
	}}
	handler := server.New(database, forgeAPI, authority,
		slog.New(slog.NewTextHandler(io.Discard, nil))).Handler()
	if response := submit(t, handler, issued.Value, head); response.Code != http.StatusOK {
		t.Fatalf("initial submission returned %d: %s", response.Code, response.Body.String())
	}
	before, err := database.Status(repository.Deployment)
	if err != nil {
		t.Fatal(err)
	}
	beforeJSON, err := json.Marshal(before)
	if err != nil {
		t.Fatal(err)
	}

	if response := preflight(t, handler, issued.Value, moveCommit); response.Code != http.StatusConflict ||
		!strings.Contains(response.Body.String(), "movement is not supported") {
		t.Fatalf("moved-unit preflight returned %d: %s", response.Code, response.Body.String())
	}
	if response := preflight(t, handler, issued.Value, missingCommit); response.Code != http.StatusUnprocessableEntity ||
		!strings.Contains(response.Body.String(), "image digest does not exist") {
		t.Fatalf("missing-image preflight returned %d: %s", response.Code, response.Body.String())
	}
	if response := preflight(t, handler, issued.Value, missingTargetCommit); response.Code != http.StatusUnprocessableEntity ||
		!strings.Contains(response.Body.String(), "target") || !strings.Contains(response.Body.String(), "does not exist") {
		t.Fatalf("missing-target preflight returned %d: %s", response.Code, response.Body.String())
	}
	forgeAPI.branches[forgeKey(5, "main")] = missingCommit
	if response := submit(t, handler, issued.Value, missingCommit); response.Code != http.StatusUnprocessableEntity {
		t.Fatalf("missing-image submission returned %d: %s", response.Code, response.Body.String())
	}
	for attempt := 0; attempt < 2; attempt++ {
		if response := preflight(t, handler, issued.Value, goodCommit); response.Code != http.StatusOK {
			t.Fatalf("good preflight %d returned %d: %s", attempt+1, response.Code, response.Body.String())
		}
	}
	after, err := database.Status(repository.Deployment)
	if err != nil {
		t.Fatal(err)
	}
	afterJSON, err := json.Marshal(after)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(beforeJSON, afterJSON) || len(authority.destroyed) != 0 {
		t.Fatalf("preflight changed deployment state: before=%s after=%s destroyed=%v",
			beforeJSON, afterJSON, authority.destroyed)
	}
	inspection, err := sql.Open("sqlite", databasePath)
	if err != nil {
		t.Fatal(err)
	}
	defer inspection.Close()
	var preflightRevisions int
	if err := inspection.QueryRow(`SELECT COUNT(*) FROM deployment_revisions
        WHERE commit_sha IN (?, ?)`, moveCommit, goodCommit).Scan(&preflightRevisions); err != nil {
		t.Fatal(err)
	}
	if preflightRevisions != 0 {
		t.Fatalf("preflight created %d durable revision(s)", preflightRevisions)
	}
	for _, credential := range forgeAPI.credentials {
		if credential != "example-package-verifier" {
			t.Fatalf("image verification used credential %q", credential)
		}
	}
	forgeAPI.branches[forgeKey(5, "main")] = goodCommit
	if response := submit(t, handler, issued.Value, goodCommit); response.Code != http.StatusOK {
		t.Fatalf("preflighted main submission returned %d: %s", response.Code, response.Body.String())
	}
}

// Catches: a repository-scoped read crossing into another deployment, status
// omitting current runtime health, impact bypassing ordinary acceptance or
// mutating state, and diagnostic/history responses exposing payloads or results.
func TestScopedAgentViews(t *testing.T) {
	database, err := store.Open(filepath.Join(t.TempDir(), "wepwawet.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()

	issued, err := token.New()
	if err != nil {
		t.Fatal(err)
	}
	repository := bindDeployment(t, database, "wepwawet-proof", "wepwawet/proof/deployment", 5, issued)
	otherToken, err := token.New()
	if err != nil {
		t.Fatal(err)
	}
	bindProduct(t, database, "nostreka/other", 9003, otherToken)

	const digest = "sha256:1111111111111111111111111111111111111111111111111111111111111111"
	candidateCommit := strings.Repeat("2", 40)
	movedCommit := strings.Repeat("3", 40)
	document := func(second bool) []byte {
		extra := ""
		if second {
			extra = "    gamma:\n      target: alder\n"
		}
		return []byte(`x-wepwawet:
  version: 1
  deployment: wepwawet-proof
  units:
    alpha:
      target: alder
    beta:
      target: alder
` + extra + `services:
  proof:
    image: git.example.com/nostreka/example/image@` + digest + `
`)
	}
	forgeAPI := &fakeForge{
		branches: map[string]string{forgeKey(5, "main"): head},
		files: map[string][]byte{
			forgeKey(5, head) + ":deployment.yaml":            document(false),
			forgeKey(5, candidateCommit) + ":deployment.yaml": document(true),
			forgeKey(5, movedCommit) + ":deployment.yaml": bytes.Replace(
				document(false), []byte("target: alder"), []byte("target: willow"), 1),
		},
		packages: map[string]bool{"nostreka/example:image:" + digest: true},
	}
	authority := &fakeAuthority{values: map[string]string{
		authority.PublisherPath("onedev", 9001): "example-package-verifier",
	}}
	handler := server.New(database, forgeAPI, authority,
		slog.New(slog.NewTextHandler(io.Discard, nil))).Handler()
	if response := submit(t, handler, issued.Value, head); response.Code != http.StatusOK {
		t.Fatalf("initial submission returned %d: %s", response.Code, response.Body.String())
	}
	activation, err := database.QueueOperationPayload("alder", "unit.activate",
		`{"deployment":"wepwawet-proof","unit":"alpha","desired_sha":"`+head+`"}`)
	if err != nil {
		t.Fatal(err)
	}
	step, err := database.ClaimNextStep("alder")
	if err != nil {
		t.Fatal(err)
	}
	if err := database.CompleteStepForTarget("alder", activation.ID,
		step.StepKey, store.StatusSucceeded, `{"ok":true}`); err != nil {
		t.Fatal(err)
	}

	op, err := database.QueueOperationPayload("alder", "proof.fail",
		`{"deployment":"wepwawet-proof","unit":"alpha","command_output":"PAYLOAD-SECRET"}`)
	if err != nil {
		t.Fatal(err)
	}
	if err := database.CompleteStepForTarget("alder", op.ID, "execute", store.StatusFailed,
		`{"output":"RESULT-SECRET"}`); err != nil {
		t.Fatal(err)
	}

	request := func(method, path, bearer, body string) *httptest.ResponseRecorder {
		t.Helper()
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+bearer)
		recorder := httptest.NewRecorder()
		handler.ServeHTTP(recorder, req)
		return recorder
	}
	status := request(http.MethodGet,
		"/api/v1/views/status?deployment=wepwawet-proof", issued.Value, "")
	if status.Code != http.StatusOK || !strings.Contains(status.Body.String(), `"identity":"unit/alpha"`) ||
		!strings.Contains(status.Body.String(), `"desired_sha":"`+head+`"`) ||
		!strings.Contains(status.Body.String(), `"current_health":{"reason":"target has no current authenticated heartbeat","status":"unreachable"`) {
		t.Fatalf("status returned %d: %s", status.Code, status.Body.String())
	}
	if crossed := request(http.MethodGet,
		"/api/v1/views/status?deployment=wepwawet-proof", otherToken.Value, ""); crossed.Code != http.StatusForbidden {
		t.Fatalf("other repository read deployment: %d %s", crossed.Code, crossed.Body.String())
	}

	problems := request(http.MethodGet,
		"/api/v1/views/problems?deployment=wepwawet-proof", issued.Value, "")
	if problems.Code != http.StatusOK || !strings.Contains(problems.Body.String(), `"code":"unit_not_live"`) ||
		!strings.Contains(problems.Body.String(), `"code":"operation_failed"`) ||
		!strings.Contains(problems.Body.String(), `"code":"current_health_unreachable"`) {
		t.Fatalf("problems returned %d: %s", problems.Code, problems.Body.String())
	}

	before, err := database.DesiredRevision(repository.DeploymentID)
	if err != nil {
		t.Fatal(err)
	}
	invalidImpact := request(http.MethodPost,
		"/api/v1/views/impact?deployment=wepwawet-proof", issued.Value,
		`{"commit":"`+movedCommit+`"}`)
	if invalidImpact.Code != http.StatusConflict ||
		!strings.Contains(invalidImpact.Body.String(), "movement is not supported") {
		t.Fatalf("invalid impact returned %d: %s", invalidImpact.Code, invalidImpact.Body.String())
	}
	impact := request(http.MethodPost,
		"/api/v1/views/impact?deployment=wepwawet-proof", issued.Value,
		`{"commit":"`+candidateCommit+`"}`)
	if impact.Code != http.StatusOK || !strings.Contains(impact.Body.String(), `"identity":"unit/gamma"`) ||
		!strings.Contains(impact.Body.String(), `"action":"create"`) {
		t.Fatalf("impact returned %d: %s", impact.Code, impact.Body.String())
	}
	after, err := database.DesiredRevision(repository.DeploymentID)
	if err != nil {
		t.Fatal(err)
	}
	if after.CommitSHA != before.CommitSHA {
		t.Fatalf("impact changed desired SHA from %s to %s", before.CommitSHA, after.CommitSHA)
	}

	history := request(http.MethodGet,
		"/api/v1/views/history?deployment=wepwawet-proof&limit=2", issued.Value, "")
	if history.Code != http.StatusOK || strings.Count(history.Body.String(), `"at":`) != 2 {
		t.Fatalf("bounded history returned %d: %s", history.Code, history.Body.String())
	}
	for _, response := range []*httptest.ResponseRecorder{status, problems, impact, history} {
		for _, leak := range []string{"PAYLOAD-SECRET", "RESULT-SECRET", "command_output", `"output"`} {
			if strings.Contains(response.Body.String(), leak) {
				t.Fatalf("%s leaked in %s", leak, response.Body.String())
			}
		}
	}
}

// Catches: derived unit metadata added to validation summaries making an
// unchanged revision look different, or normalization hiding a real image pin.
func TestImpactNormalizesLegacySummaryWithoutHidingImageChanges(t *testing.T) {
	databasePath := filepath.Join(t.TempDir(), "wepwawet.db")
	database, err := store.Open(databasePath)
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	issued, err := token.New()
	if err != nil {
		t.Fatal(err)
	}
	repository := bindDeployment(t, database, "wepwawet-proof", "wepwawet/proof/deployment", 5, issued)

	const firstDigest = "sha256:1111111111111111111111111111111111111111111111111111111111111111"
	const secondDigest = "sha256:2222222222222222222222222222222222222222222222222222222222222222"
	changedCommit := strings.Repeat("2", 40)
	document := func(digest string) []byte {
		return []byte(`x-wepwawet:
  version: 1
  deployment: wepwawet-proof
  units:
    alder:
      target: alder
services:
  proof:
    image: git.example.com/nostreka/example/image@` + digest + "\n")
	}
	forgeAPI := &fakeForge{
		branches: map[string]string{forgeKey(5, "main"): head},
		files: map[string][]byte{
			forgeKey(5, head) + ":deployment.yaml":          document(firstDigest),
			forgeKey(5, changedCommit) + ":deployment.yaml": document(secondDigest),
		},
		packages: map[string]bool{
			"nostreka/example:image:" + firstDigest:  true,
			"nostreka/example:image:" + secondDigest: true,
		},
	}
	handler := server.New(database, forgeAPI, &fakeAuthority{},
		slog.New(slog.NewTextHandler(io.Discard, nil))).Handler()
	if response := submit(t, handler, issued.Value, head); response.Code != http.StatusOK {
		t.Fatalf("initial submission returned %d: %s", response.Code, response.Body.String())
	}
	live, err := bundle.Compile(t.Context(), document(firstDigest), "wepwawet-proof", "alder", head)
	if err != nil {
		t.Fatal(err)
	}
	payload, err := json.Marshal(live)
	if err != nil {
		t.Fatal(err)
	}
	activation, err := database.QueueOperationPayload("alder", "unit.activate", string(payload))
	if err != nil {
		t.Fatal(err)
	}
	step, err := database.ClaimNextStep("alder")
	if err != nil {
		t.Fatal(err)
	}
	if err := database.CompleteStepForTarget("alder", activation.ID, step.StepKey,
		store.StatusSucceeded, `{"ok":true}`); err != nil {
		t.Fatal(err)
	}

	validated, err := contract.Validate(context.Background(), document(firstDigest), repository.Deployment)
	if err != nil {
		t.Fatal(err)
	}
	legacy := validated.Result
	legacy.Images[0].Unit = ""
	legacy.Units[0].Runtime = ""
	legacyDetail, err := json.Marshal(legacy)
	if err != nil {
		t.Fatal(err)
	}
	inspection, err := sql.Open("sqlite", databasePath)
	if err != nil {
		t.Fatal(err)
	}
	defer inspection.Close()
	if _, err := inspection.Exec(`UPDATE deployment_revisions SET validation_detail = ? WHERE commit_sha = ?`,
		string(legacyDetail), head); err != nil {
		t.Fatal(err)
	}

	requestImpact := func(commit string) *httptest.ResponseRecorder {
		t.Helper()
		request := httptest.NewRequest(http.MethodPost,
			"/api/v1/views/impact?deployment=wepwawet-proof", strings.NewReader(`{"commit":"`+commit+`"}`))
		request.Header.Set("Authorization", "Bearer "+issued.Value)
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, request)
		return response
	}
	unchanged := requestImpact(head)
	if unchanged.Code != http.StatusOK || !strings.Contains(unchanged.Body.String(), `"changes":[]`) {
		t.Fatalf("unchanged legacy summary returned %d: %s", unchanged.Code, unchanged.Body.String())
	}
	changed := requestImpact(changedCommit)
	for _, expected := range []string{`"identity":"service/proof"`, `"action":"update"`, secondDigest, `"recreate":["proof"]`} {
		if changed.Code != http.StatusOK || !strings.Contains(changed.Body.String(), expected) {
			t.Fatalf("changed image impact %d misses %s: %s", changed.Code, expected, changed.Body.String())
		}
	}
	// A deliberately held legacy revision must keep its image even when the
	// shared document advances, without being proposed for reconciliation.
	frozenCommit := strings.Repeat("3", 40)
	frozenDocument := strings.Replace(string(document(secondDigest)), "      target: alder",
		"      target: alder\n      freeze:\n        revision: '"+head+"'\n        reason: 'Stable production waits for migration tests'", 1)
	forgeAPI.files[forgeKey(5, frozenCommit)+":deployment.yaml"] = []byte(frozenDocument)
	forgeAPI.branches[forgeKey(5, "main")] = frozenCommit
	if response := submit(t, handler, issued.Value, frozenCommit); response.Code != http.StatusOK {
		t.Fatalf("freeze submission returned %d: %s", response.Code, response.Body.String())
	}
	frozen := requestImpact(frozenCommit)
	for _, expected := range []string{`"changes":[]`, `"frozen_units":{"alder":`, head, "Stable production waits for migration tests"} {
		if frozen.Code != http.StatusOK || !strings.Contains(frozen.Body.String(), expected) {
			t.Fatalf("frozen impact returned %d, missing %s: %s", frozen.Code, expected, frozen.Body.String())
		}
	}
}

// Catches: monitoring or analytics failures vanishing from the scoped agent
// views at any subject scope, or exact-SHA impact losing the route monitor and
// analytics fields acceptance will reconcile.
func TestTelemetrySurfacesInScopedViewsAndImpact(t *testing.T) {
	database, err := store.Open(filepath.Join(t.TempDir(), "wepwawet.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	issued, err := token.New()
	if err != nil {
		t.Fatal(err)
	}
	bindDeployment(t, database, "wepwawet-proof", "wepwawet/proof/deployment", 5, issued)

	const digest = "sha256:1111111111111111111111111111111111111111111111111111111111111111"
	candidateCommit := strings.Repeat("2", 40)
	document := func(monitor string) []byte {
		return []byte(`x-wepwawet:
  version: 1
  deployment: wepwawet-proof
  services:
    proof:
      endpoints:
        web:
          protocol: http
          port: 8080
  units:
    alpha:
      target: alder
      routes:
        proof.web:
          host: proof.example.net
          exposure: private
          analytics: umami
` + monitor + `services:
  proof:
    image: git.example.com/nostreka/example/image@` + digest + `
    healthcheck:
      test: ["CMD", "true"]
      interval: 2s
      timeout: 1s
      retries: 3
`)
	}
	forgeAPI := &fakeForge{
		branches: map[string]string{forgeKey(5, "main"): head},
		files: map[string][]byte{
			forgeKey(5, head) + ":deployment.yaml": document(""),
			forgeKey(5, candidateCommit) + ":deployment.yaml": document(
				"          monitor:\n            path: /healthz\n            responses: [200]\n"),
		},
		packages: map[string]bool{"nostreka/example:image:" + digest: true},
	}
	verifier := &fakeAuthority{values: map[string]string{
		authority.PublisherPath("onedev", 9001): "example-package-verifier",
	}}
	handler := server.New(database, forgeAPI, verifier,
		slog.New(slog.NewTextHandler(io.Discard, nil))).Handler()
	if response := submit(t, handler, issued.Value, head); response.Code != http.StatusOK {
		t.Fatalf("submission returned %d: %s", response.Code, response.Body.String())
	}

	if err := database.RecordAvailabilityFact(store.AvailabilityFact{
		Owner: "route/proof.example.net", Deployment: "wepwawet-proof", Unit: "alpha",
		Host: "proof.example.net", Desired: true, Status: store.StatusFailed,
		Detail: "reconcile route/proof.example.net: connection refused",
	}); err != nil {
		t.Fatal(err)
	}
	website, err := database.AnalyticsWebsite("wepwawet-proof", "alpha", "proof.web")
	if err != nil {
		t.Fatal(err)
	}
	if err := database.RecordAnalyticsProblem(website, "provider_unavailable",
		"umami is unreachable"); err != nil {
		t.Fatal(err)
	}

	request := func(method, path, body string) *httptest.ResponseRecorder {
		t.Helper()
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+issued.Value)
		recorder := httptest.NewRecorder()
		handler.ServeHTTP(recorder, req)
		return recorder
	}
	status := request(http.MethodGet, "/api/v1/views/status?deployment=wepwawet-proof", "")
	for _, want := range []string{
		`"identity":"monitor/route/proof.example.net"`,
		`"identity":"analytics/alpha/proof.web"`,
		website.WebsiteID,
	} {
		if status.Code != http.StatusOK || !strings.Contains(status.Body.String(), want) {
			t.Fatalf("status %d misses %s: %s", status.Code, want, status.Body.String())
		}
	}
	scopes := map[string]string{
		"repository": "/api/v1/views/problems",
		"deployment": "/api/v1/views/problems?deployment=wepwawet-proof",
		"unit":       "/api/v1/views/problems?deployment=wepwawet-proof&unit=alpha",
		"monitor":    "/api/v1/views/problems?deployment=wepwawet-proof&resource=monitor/route/proof.example.net",
		"analytics":  "/api/v1/views/problems?deployment=wepwawet-proof&resource=analytics/alpha/proof.web",
	}
	for scope, path := range scopes {
		response := request(http.MethodGet, path, "")
		if response.Code != http.StatusOK {
			t.Fatalf("%s problems returned %d: %s", scope, response.Code, response.Body.String())
		}
		body := response.Body.String()
		if scope != "analytics" && !strings.Contains(body, `"code":"availability_reconciliation_failed"`) {
			t.Fatalf("%s problems miss the availability failure: %s", scope, body)
		}
		if scope != "monitor" && !strings.Contains(body, `"code":"analytics_reconciliation_failed"`) {
			t.Fatalf("%s problems miss the analytics failure: %s", scope, body)
		}
	}

	impact := request(http.MethodPost, "/api/v1/views/impact?deployment=wepwawet-proof",
		`{"commit":"`+candidateCommit+`"}`)
	for _, want := range []string{
		`"identity":"route/proof.example.net"`,
		`"monitor_path":"/healthz"`,
		`"monitor_responses":[200]`,
		`"analytics":"umami"`,
	} {
		if impact.Code != http.StatusOK || !strings.Contains(impact.Body.String(), want) {
			t.Fatalf("impact %d misses %s: %s", impact.Code, want, impact.Body.String())
		}
	}
}

func decode(t *testing.T, body []byte, out any) {
	t.Helper()
	if err := json.Unmarshal(body, out); err != nil {
		t.Fatalf("response is not JSON: %v", err)
	}
}

// Catches: a two-unit document persists swapped targets when unit names and
// target names do not sort in the same order.
func TestSubmitRevisionKeepsUnitTargetPairs(t *testing.T) {
	document := []byte(`x-wepwawet:
  version: 1
  deployment: wepwawet-proof
  units:
    alpha:
      target: willow
    beta:
      target: alder

services:
  proof:
    image: git.example.com/nostreka/example/image@sha256:0000000000000000000000000000000000000000000000000000000000000000
`)
	database, err := store.Open(filepath.Join(t.TempDir(), "wepwawet.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()

	issued, err := token.New()
	if err != nil {
		t.Fatal(err)
	}
	bindDeployment(t, database, "wepwawet-proof", "wepwawet/proof/deployment", 5, issued)
	if err := database.CreateTarget("willow", []string{"compose"}); err != nil {
		t.Fatal(err)
	}

	handler := server.New(database, &fakeForge{head: head, document: document}, &fakeAuthority{},
		slog.New(slog.NewTextHandler(io.Discard, nil))).Handler()
	if response := submit(t, handler, issued.Value, head); response.Code != http.StatusOK {
		t.Fatalf("submission returned %d: %s", response.Code, response.Body.String())
	}

	rows, err := database.Status("wepwawet-proof")
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]string{"alpha": "willow", "beta": "alder"}
	if len(rows) != 1 || len(rows[0].Units) != len(want) {
		t.Fatalf("expected %d stored units: %+v", len(want), rows)
	}
	for _, unit := range rows[0].Units {
		if unit.Target != want[unit.Name] {
			t.Fatalf("unit %q was stored on target %q, want %q", unit.Name, unit.Target, want[unit.Name])
		}
	}
}

// Catches: a revision that moves an existing unit to another target is accepted
// and silently relabels desired placement instead of failing as unsupported
// movement.
func TestSubmitRevisionRejectsUnitMovement(t *testing.T) {
	document := func(target string) []byte {
		return []byte(`x-wepwawet:
  version: 1
  deployment: wepwawet-proof
  units:
    alpha:
      target: ` + target + `

services:
  proof:
    image: git.example.com/nostreka/example/image@sha256:0000000000000000000000000000000000000000000000000000000000000000
`)
	}
	database, err := store.Open(filepath.Join(t.TempDir(), "wepwawet.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()

	issued, err := token.New()
	if err != nil {
		t.Fatal(err)
	}
	bindDeployment(t, database, "wepwawet-proof", "wepwawet/proof/deployment", 5, issued)
	if err := database.CreateTarget("willow", []string{"compose"}); err != nil {
		t.Fatal(err)
	}

	forge := &fakeForge{head: head, document: document("willow")}
	handler := server.New(database, forge, &fakeAuthority{},
		slog.New(slog.NewTextHandler(io.Discard, nil))).Handler()
	if response := submit(t, handler, issued.Value, head); response.Code != http.StatusOK {
		t.Fatalf("first submission returned %d: %s", response.Code, response.Body.String())
	}

	moved := strings.Repeat("2", 40)
	forge.head, forge.document = moved, document("alder")
	response := submit(t, handler, issued.Value, moved)
	if response.Code != http.StatusConflict {
		t.Fatalf("a moved unit returned %d: %s", response.Code, response.Body.String())
	}
	var rejection struct {
		Error string `json:"error"`
	}
	decode(t, response.Body.Bytes(), &rejection)
	if !strings.Contains(rejection.Error, "movement is not supported") {
		t.Fatalf("rejection does not name unsupported movement: %q", rejection.Error)
	}

	rows, err := database.Status("wepwawet-proof")
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 1 || rows[0].DesiredSHA.String != head {
		t.Fatalf("desired state changed on a rejected move: %+v", rows)
	}
	if len(rows[0].Units) != 1 || rows[0].Units[0].Target != "willow" {
		t.Fatalf("unit placement changed on a rejected move: %+v", rows[0].Units)
	}

	// The same placement at a later revision is an ordinary update.
	next := strings.Repeat("3", 40)
	forge.head, forge.document = next, document("willow")
	if response := submit(t, handler, issued.Value, next); response.Code != http.StatusOK {
		t.Fatalf("an unchanged placement returned %d: %s", response.Code, response.Body.String())
	}
	rows, err = database.Status("wepwawet-proof")
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 1 || rows[0].DesiredSHA.String != next {
		t.Fatalf("an unchanged placement did not advance desired state: %+v", rows)
	}
}

const proofImage = "git.example.com/nostreka/example/image@sha256:0000000000000000000000000000000000000000000000000000000000000000"

// activeSecretDocument declares two bound generated secrets, one per scope.
const activeSecretDocument = `x-wepwawet:
  version: 1
  deployment: wepwawet-proof
  secrets:
    proof-token:
      type: password
      scope: unit
      source:
        kind: generated
      rotation: manual
    shared-token:
      type: password
      scope: deployment
      source:
        kind: generated
      rotation: manual
  services:
    proof:
      secrets:
        - use: proof-token
          as:
            env: PROOF_TOKEN
          on_change: redeploy
        - use: shared-token
          as:
            env: SHARED_TOKEN
          on_change: redeploy
  units:
    alder:
      target: alder

services:
  proof:
    image: ` + proofImage + `
`

// retiredSecretDocument keeps both complete declarations and drops the bindings.
const retiredSecretDocument = `x-wepwawet:
  version: 1
  deployment: wepwawet-proof
  secrets:
    proof-token:
      state: retired
      type: password
      scope: unit
      source:
        kind: generated
      rotation: manual
    shared-token:
      state: retired
      type: password
      scope: deployment
      source:
        kind: generated
      rotation: manual
  units:
    alder:
      target: alder

services:
  proof:
    image: ` + proofImage + `
`

// movedUnitDocument removes the retired secrets legally but moves the unit, so
// the revision as a whole is not an acceptable transition.
const movedUnitDocument = `x-wepwawet:
  version: 1
  deployment: wepwawet-proof
  units:
    alder:
      target: willow

services:
  proof:
    image: ` + proofImage + `
`

// removedSecretDocument no longer declares the secrets at all.
const removedSecretDocument = `x-wepwawet:
  version: 1
  deployment: wepwawet-proof
  units:
    alder:
      target: alder

services:
  proof:
    image: ` + proofImage + `
`

type fakeAuthority struct {
	destroyed []string
	// failFrom is the 1-based destruction that starts failing, so a destroyer
	// can fail after it has already destroyed something.
	failFrom int
	// probe runs once, during the first destruction, and stands in for the rest
	// of the control plane calling the store while the authority answers.
	probe  func()
	probed bool
	values map[string]string
}

func (f *fakeAuthority) DestroyGenerated(_ context.Context, path string) error {
	if f.probe != nil && !f.probed {
		f.probed = true
		f.probe()
	}
	if f.failFrom > 0 && len(f.destroyed)+1 >= f.failFrom {
		return errors.New("authority unavailable")
	}
	f.destroyed = append(f.destroyed, path)
	return nil
}

func (f *fakeAuthority) ReadValue(_ context.Context, path string) (string, error) {
	if f.values != nil {
		return f.values[path], nil
	}
	return "publisher-credential", nil
}

// Catches: a revision that drops an active owned secret being accepted and
// abandoning its OpenBao material; a revision rejected for an unrelated unit
// conflict destroying that material anyway; a destruction that fails partway
// committing the removal or becoming unrepeatable; and a destruction holding
// the store's only connection, which freezes every other control-plane call
// for as long as the authority takes to answer.
func TestSubmitRevisionDestroysRemovedRetiredSecret(t *testing.T) {
	path := filepath.Join(t.TempDir(), "wepwawet.db")
	database, err := store.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	// A second Store on the same file stands in for the operator CLI. It is
	// opened before any destruction so its own migration reads are already done.
	operator, err := store.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer operator.Close()

	issued, err := token.New()
	if err != nil {
		t.Fatal(err)
	}
	bindDeployment(t, database, "wepwawet-proof", "wepwawet/proof/deployment", 5, issued)
	repository, err := database.RepositoryByDeployment("wepwawet-proof")
	if err != nil {
		t.Fatal(err)
	}

	forge := &fakeForge{head: head, document: []byte(activeSecretDocument)}
	vault := &fakeAuthority{}
	handler := server.New(database, forge, vault,
		slog.New(slog.NewTextHandler(io.Discard, nil))).Handler()

	if response := submit(t, handler, issued.Value, head); response.Code != http.StatusOK {
		t.Fatalf("active declarations returned %d: %s", response.Code, response.Body.String())
	}
	// One unit-scoped instance and one deployment-scope authority marker.
	if err := database.RecordSecretGeneration(repository.DeploymentID, "proof-token",
		"unit", "alder", 1); err != nil {
		t.Fatal(err)
	}
	if err := database.RecordSecretGeneration(repository.DeploymentID, "shared-token",
		"deployment", "", 1); err != nil {
		t.Fatal(err)
	}

	dropped := strings.Repeat("2", 40)
	forge.head, forge.document = dropped, []byte(removedSecretDocument)
	response := submit(t, handler, issued.Value, dropped)
	if response.Code != http.StatusConflict {
		t.Fatalf("dropping active secrets returned %d: %s", response.Code, response.Body.String())
	}
	var rejection struct {
		Error string `json:"error"`
	}
	decode(t, response.Body.Bytes(), &rejection)
	if !strings.Contains(rejection.Error, "retired") {
		t.Fatalf("rejection does not point at retirement: %q", rejection.Error)
	}
	if len(vault.destroyed) != 0 {
		t.Fatalf("an active secret was destroyed: %v", vault.destroyed)
	}

	retire := strings.Repeat("3", 40)
	forge.head, forge.document = retire, []byte(retiredSecretDocument)
	if response := submit(t, handler, issued.Value, retire); response.Code != http.StatusOK {
		t.Fatalf("retiring the secrets returned %d: %s", response.Code, response.Body.String())
	}
	if len(vault.destroyed) != 0 {
		t.Fatalf("retirement destroyed authority material: %v", vault.destroyed)
	}
	if _, err := database.SecretInstanceOf(repository.DeploymentID, "proof-token", "alder"); err != nil {
		t.Fatalf("retirement dropped the catalog entry: %v", err)
	}

	// Destruction may not start before the whole transition is acceptable: this
	// revision removes the retired secrets legally and moves the unit illegally.
	moved := strings.Repeat("6", 40)
	forge.head, forge.document = moved, []byte(movedUnitDocument)
	if response := submit(t, handler, issued.Value, moved); response.Code != http.StatusConflict {
		t.Fatalf("a rejected unit movement returned %d: %s", response.Code, response.Body.String())
	}
	if len(vault.destroyed) != 0 {
		t.Fatalf("a rejected revision destroyed authority material: %v", vault.destroyed)
	}

	// Fail the second of two destructions, and while the first one runs check
	// that the rest of the control plane is not waiting behind the authority:
	// the store's own connection answers a status read and a second Store can
	// still write. Both run on another goroutine so a regression reports a
	// blocked call instead of deadlocking the suite. Desired state cannot drift
	// past this window unnoticed either: the committing pass applies the whole
	// ruleset again over whatever landed here.
	var probeErr error
	var probeRan bool
	vault.failFrom = 2
	vault.probe = func() {
		probeRan = true
		answered := make(chan error, 1)
		go func() {
			_, err := database.Status("wepwawet-proof")
			if err == nil {
				_, err = operator.QueueOperationPayload("alder", "unit.activate",
					`{"deployment":"wepwawet-proof","unit":"alder","desired_sha":"`+retire+`"}`)
			}
			answered <- err
		}()
		select {
		case probeErr = <-answered:
		case <-time.After(5 * time.Second):
			probeErr = errors.New("still blocked after 5s")
		}
	}

	remove := strings.Repeat("4", 40)
	forge.head, forge.document = remove, []byte(removedSecretDocument)
	if response := submit(t, handler, issued.Value, remove); response.Code != http.StatusBadGateway {
		t.Fatalf("a failing authority returned %d: %s", response.Code, response.Body.String())
	}
	if !probeRan {
		t.Fatal("the concurrent store probe never ran")
	}
	if probeErr != nil {
		t.Fatalf("the control plane could not use the store while the authority ran: %v", probeErr)
	}
	want := "wepwawet/deployments/wepwawet-proof/units/alder/secrets/proof-token"
	if len(vault.destroyed) != 1 || vault.destroyed[0] != want {
		t.Fatalf("destroyed before the failure = %v, want [%s]", vault.destroyed, want)
	}
	rows, err := database.Status("wepwawet-proof")
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 1 || rows[0].DesiredSHA.String != retire {
		t.Fatalf("a failed destruction advanced desired state: %+v", rows)
	}
	if len(rows[0].Secrets) != 2 {
		t.Fatalf("a failed destruction dropped declarations: %+v", rows[0].Secrets)
	}
	if _, err := database.SecretInstanceOf(repository.DeploymentID, "proof-token", "alder"); err != nil {
		t.Fatalf("a failed destruction dropped the catalog entry: %v", err)
	}

	// Retrying the same revision destroys idempotently over what already went.
	vault.failFrom = 0
	if response := submit(t, handler, issued.Value, remove); response.Code != http.StatusOK {
		t.Fatalf("retrying the removal returned %d: %s", response.Code, response.Body.String())
	}
	shared := "wepwawet/deployments/wepwawet-proof/secrets/shared-token"
	if len(vault.destroyed) != 3 || vault.destroyed[1] != want || vault.destroyed[2] != shared {
		t.Fatalf("destroyed authority instances = %v", vault.destroyed)
	}
	for _, instance := range []struct{ secret, unit string }{{"proof-token", "alder"}, {"shared-token", ""}} {
		if _, err := database.SecretInstanceOf(repository.DeploymentID, instance.secret,
			instance.unit); !errors.Is(err, store.ErrNotFound) {
			t.Fatalf("catalog ownership of %s survived removal: %v", instance.secret, err)
		}
	}

	settled := strings.Repeat("5", 40)
	forge.head = settled
	if response := submit(t, handler, issued.Value, settled); response.Code != http.StatusOK {
		t.Fatalf("a later revision without the secrets returned %d: %s", response.Code, response.Body.String())
	}
	if len(vault.destroyed) != 3 {
		t.Fatalf("removal was not idempotent: %v", vault.destroyed)
	}
}

// Catches: a revision committing while an accepted removal destroys the same
// secrets' material. Destruction runs with no transaction open, so nothing but
// the reservation stops a concurrent reactivation from becoming desired state
// with an active declaration whose OpenBao generations are already gone - and
// nothing but releasing that reservation on the removal's commit keeps the
// secret id usable again afterwards.
func TestReactivationCannotCommitWhileRemovalDestroys(t *testing.T) {
	database, err := store.Open(filepath.Join(t.TempDir(), "wepwawet.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	issued, err := token.New()
	if err != nil {
		t.Fatal(err)
	}
	bindDeployment(t, database, "wepwawet-proof", "wepwawet/proof/deployment", 5, issued)
	repository, err := database.RepositoryByDeployment("wepwawet-proof")
	if err != nil {
		t.Fatal(err)
	}
	forge := &fakeForge{head: head, document: []byte(activeSecretDocument)}
	vault := &fakeAuthority{}
	handler := server.New(database, forge, vault,
		slog.New(slog.NewTextHandler(io.Discard, nil))).Handler()

	if response := submit(t, handler, issued.Value, head); response.Code != http.StatusOK {
		t.Fatalf("active declarations returned %d: %s", response.Code, response.Body.String())
	}
	if err := database.RecordSecretGeneration(repository.DeploymentID, "proof-token",
		"unit", "alder", 1); err != nil {
		t.Fatal(err)
	}
	if err := database.RecordSecretGeneration(repository.DeploymentID, "shared-token",
		"deployment", "", 1); err != nil {
		t.Fatal(err)
	}
	retire := strings.Repeat("3", 40)
	forge.head, forge.document = retire, []byte(retiredSecretDocument)
	if response := submit(t, handler, issued.Value, retire); response.Code != http.StatusOK {
		t.Fatalf("retiring the secrets returned %d: %s", response.Code, response.Body.String())
	}

	// The authority is answering, so the first instance is really destroyed;
	// the second fails, which is the state a reactivation must survive.
	reactivate := strings.Repeat("7", 40)
	var nested *httptest.ResponseRecorder
	vault.failFrom = 2
	vault.probe = func() {
		forge.head, forge.document = reactivate, []byte(activeSecretDocument)
		nested = submit(t, handler, issued.Value, reactivate)
	}

	remove := strings.Repeat("4", 40)
	forge.head, forge.document = remove, []byte(removedSecretDocument)
	if response := submit(t, handler, issued.Value, remove); response.Code != http.StatusBadGateway {
		t.Fatalf("a failing authority returned %d: %s", response.Code, response.Body.String())
	}
	if nested == nil {
		t.Fatal("the concurrent reactivation never ran")
	}
	if nested.Code != http.StatusConflict {
		t.Fatalf("a reactivation during destruction returned %d: %s", nested.Code, nested.Body.String())
	}
	if !strings.Contains(nested.Body.String(), "destroyed") {
		t.Fatalf("the refusal does not name the destruction: %s", nested.Body.String())
	}
	rows, err := database.Status("wepwawet-proof")
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 1 || rows[0].DesiredSHA.String != retire {
		t.Fatalf("a reactivation across destruction advanced desired state: %+v", rows)
	}

	// The reservation outlives the failed removal: the material of the first
	// instance is gone, so the declaration may not come back before the removal
	// completes, even from an ordinary later revision.
	vault.probe = nil
	forge.head, forge.document = reactivate, []byte(activeSecretDocument)
	if response := submit(t, handler, issued.Value, reactivate); response.Code != http.StatusConflict {
		t.Fatalf("a reactivation after a failed destruction returned %d: %s",
			response.Code, response.Body.String())
	}
	if err := database.RecordSecretGeneration(repository.DeploymentID, "proof-token",
		"unit", "alder", 2); !errors.Is(err, store.ErrSecretDestroying) {
		t.Fatalf("catalogueing a generation for destroyed material returned %v", err)
	}

	// Completing the removal is the ordinary forward step, and it settles the
	// guard: the id is free for a new object again.
	vault.failFrom = 0
	forge.head, forge.document = remove, []byte(removedSecretDocument)
	if response := submit(t, handler, issued.Value, remove); response.Code != http.StatusOK {
		t.Fatalf("retrying the removal returned %d: %s", response.Code, response.Body.String())
	}
	forge.head, forge.document = reactivate, []byte(activeSecretDocument)
	if response := submit(t, handler, issued.Value, reactivate); response.Code != http.StatusOK {
		t.Fatalf("declaring the secrets again after the removal returned %d: %s",
			response.Code, response.Body.String())
	}
}

// backupDocument declares two durable volumes: one covered by the applied
// catalog policy and one explicitly not backed up.
func backupDocument(policy string) []byte {
	return []byte(`x-wepwawet:
  version: 1
  deployment: wepwawet-proof
  services:
    proof:
      endpoints:
        web:
          protocol: http
          port: 8080
  backups:
    uploads:
      source:
        volume: uploads
      policy: ` + policy + `
      consistency: live
    cache:
      source:
        volume: cache
      policy: none
  units:
    alder:
      target: alder

services:
  proof:
    image: ` + proofImage + `
    healthcheck:
      test: [CMD, "/bin/true"]
      interval: 10s
      timeout: 3s
      retries: 3
    volumes:
      - uploads:/app/uploads
      - cache:/app/cache

volumes:
  uploads:
  cache:
`)
}

const backupCatalog = `revision: 1
authority: infrastructure/catalog/backup-policies.yml
policies:
  standard:
    kind: standard
    captures:
      frequent: {schedule: "*-*-* 06,12,18:10:00 UTC", randomized_delay: 45m, destinations: [mnemosyne-sftp]}
      daily: {schedule: "*-*-* 00:10:00 UTC", randomized_delay: 45m, destinations: [mnemosyne-sftp, mnemosyne-b2]}
    retention:
      mnemosyne-sftp: {six_hourly: 28, daily: 30, monthly: 12}
      mnemosyne-b2: {six_hourly: 0, daily: 30, monthly: 0}
`

// Catches: coverage accepted against a policy the applied catalog does not
// define; a rejected coverage revision still advancing desired state or
// queueing target work; declarations persisted or rendered unsorted; an
// explicit `policy: none` disappearing from value-free status; and a compiled
// bundle carrying a rendered Docker volume name, host path or policy internals
// instead of logical coverage metadata.
func TestSubmitRevisionRequiresCatalogBackedCoverage(t *testing.T) {
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "wepwawet.db")
	t.Setenv("WEPWAWET_DATABASE", dbPath)
	database, err := store.Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()

	issued, err := token.New()
	if err != nil {
		t.Fatal(err)
	}
	bindDeployment(t, database, "wepwawet-proof", "wepwawet/proof/deployment", 5, issued)
	repository, err := database.RepositoryByDeployment("wepwawet-proof")
	if err != nil {
		t.Fatal(err)
	}

	// Without an applied catalog no executable policy can be resolved.
	forge := &fakeForge{head: head, document: backupDocument("standard")}
	handler := server.New(database, forge, &fakeAuthority{},
		slog.New(slog.NewTextHandler(io.Discard, nil))).Handler()
	if code := submit(t, handler, issued.Value, head).Code; code != http.StatusConflict {
		t.Fatalf("coverage accepted before any catalog was applied: %d", code)
	}

	doc, err := backuppolicy.Parse([]byte(backupCatalog))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := database.ApplyBackupPolicyCatalog(doc, strings.Repeat("a", 40)); err != nil {
		t.Fatal(err)
	}
	if code := submit(t, handler, issued.Value, head).Code; code != http.StatusOK {
		t.Fatalf("coverage rejected with the policy applied: %d", code)
	}

	// Declarations persist sorted, with the explicit no-backup decision visible.
	coverage, err := database.BackupDeclarations(repository.DeploymentID)
	if err != nil {
		t.Fatal(err)
	}
	if len(coverage) != 2 || coverage[0].ID != "cache" || coverage[1].ID != "uploads" {
		t.Fatalf("coverage is not persisted sorted: %+v", coverage)
	}
	if coverage[0].Policy != "none" || coverage[0].Consistency != "" ||
		coverage[0].SourceVolume != "cache" {
		t.Fatalf("no-backup declaration = %+v", coverage[0])
	}
	if coverage[1].Policy != "standard" || coverage[1].Consistency != "live" {
		t.Fatalf("policy declaration = %+v", coverage[1])
	}

	var status bytes.Buffer
	if code := cli.Run([]string{"status", "--deployment", "wepwawet-proof"}, &status, io.Discard); code != 0 {
		t.Fatalf("status exit %d", code)
	}
	out := status.String()
	if !strings.Contains(out, "backup=cache volume=cache policy=none consistency=none") ||
		!strings.Contains(out, "backup=uploads volume=uploads policy=standard consistency=live") {
		t.Fatalf("status coverage = %q", out)
	}
	if strings.Contains(out, "storagebox\n") || strings.Contains(out, "45m") ||
		strings.Contains(out, "/app/uploads") || strings.Contains(out, dir) {
		t.Fatalf("status leaked policy detail or a host path: %q", out)
	}

	compiled, err := bundle.Compile(context.Background(), backupDocument("standard"),
		"wepwawet-proof", "alder", head)
	if err != nil {
		t.Fatal(err)
	}
	if len(compiled.Backups) != 2 || compiled.Backups[0].ID != "cache" || compiled.Backups[1].ID != "uploads" {
		t.Fatalf("bundle coverage is not sorted logical metadata: %+v", compiled.Backups)
	}
	if compiled.Backups[1].Volume != "uploads" || compiled.Backups[1].Policy != "standard" ||
		compiled.Backups[1].Consistency != "live" || compiled.Backups[0].Consistency != "" {
		t.Fatalf("bundle coverage = %+v", compiled.Backups)
	}
	payload, err := json.Marshal(compiled.Backups)
	if err != nil {
		t.Fatal(err)
	}
	for _, forbidden := range []string{"wepwawet-proof_uploads", "/app/uploads", "/var/lib",
		"04:30", "storagebox\"", "primary", "mirror"} {
		if strings.Contains(string(payload), forbidden) {
			t.Fatalf("bundle coverage carries %q: %s", forbidden, payload)
		}
	}

	// An unknown policy is refused, and nothing about desired state moves.
	forge.document = backupDocument("retired-provider")
	next := strings.Repeat("3", 40)
	forge.head = next
	response := submit(t, handler, issued.Value, next)
	if response.Code != http.StatusUnprocessableEntity {
		t.Fatalf("unknown policy returned %d: %s", response.Code, response.Body.String())
	}
	rows, err := database.Status("wepwawet-proof")
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 1 || rows[0].DesiredSHA.String != head {
		t.Fatalf("a rejected coverage revision advanced desired state: %+v", rows)
	}
	after, err := database.BackupDeclarations(repository.DeploymentID)
	if err != nil {
		t.Fatal(err)
	}
	if len(after) != 2 || after[1].Policy != "standard" {
		t.Fatalf("a rejected revision changed persisted coverage: %+v", after)
	}
	if _, err := database.LatestOperation("alder"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("accepting coverage queued target work: %v", err)
	}
}

const artifactDigest1 = "sha256:1111111111111111111111111111111111111111111111111111111111111111"
const artifactDigest2 = "sha256:2222222222222222222222222222222222222222222222222222222222222222"
const artifactDigest3 = "sha256:3333333333333333333333333333333333333333333333333333333333333333"

// Catches: a deployment child or another product path using a repository token
// to report an artifact, a missing registry digest entering the ledger, and an
// exact CI retry creating a second value-free artifact record.
func TestReportArtifactAuthenticatesVerifiesAndRecordsOnce(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "wepwawet.db")
	t.Setenv("WEPWAWET_DATABASE", dbPath)
	database, err := store.Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()

	productToken, err := token.New()
	if err != nil {
		t.Fatal(err)
	}
	product := bindProduct(t, database, "nostreka/proof", 4, productToken)
	childToken, err := token.New()
	if err != nil {
		t.Fatal(err)
	}
	bindDeployment(t, database, "nostreka-other", "nostreka/other/deployment", 5, childToken)

	packagePath := "git.example.com/nostreka/proof/api"
	forgeAPI := &fakeForge{packages: map[string]bool{
		fmt.Sprintf("%s:%s:%s", product.ProjectPath, "api", artifactDigest1): true,
	}}
	handler := server.New(database, forgeAPI, &fakeAuthority{},
		slog.New(slog.NewTextHandler(io.Discard, nil))).Handler()

	first := reportArtifact(t, handler, productToken.Value, strings.Repeat("3", 40), packagePath, artifactDigest1)
	if first.Code != http.StatusOK {
		t.Fatalf("first report returned %d: %s", first.Code, first.Body.String())
	}
	var accepted struct {
		Idempotent bool   `json:"idempotent"`
		Promotion  string `json:"promotion"`
	}
	decode(t, first.Body.Bytes(), &accepted)
	if accepted.Idempotent || accepted.Promotion != "unmatched" {
		t.Fatalf("unexpected first report: %+v", accepted)
	}

	repeat := reportArtifact(t, handler, productToken.Value, strings.Repeat("3", 40), packagePath, artifactDigest1)
	if repeat.Code != http.StatusOK {
		t.Fatalf("repeat report returned %d: %s", repeat.Code, repeat.Body.String())
	}
	decode(t, repeat.Body.Bytes(), &accepted)
	if !accepted.Idempotent {
		t.Fatalf("repeat report was not idempotent: %+v", accepted)
	}

	missing := reportArtifact(t, handler, productToken.Value, strings.Repeat("4", 40), packagePath, artifactDigest2)
	if missing.Code != http.StatusUnprocessableEntity {
		t.Fatalf("missing digest returned %d: %s", missing.Code, missing.Body.String())
	}
	foreign := reportArtifact(t, handler, productToken.Value, strings.Repeat("4", 40),
		"git.example.com/nostreka/elsewhere/api", artifactDigest1)
	if foreign.Code != http.StatusForbidden {
		t.Fatalf("foreign package path returned %d: %s", foreign.Code, foreign.Body.String())
	}
	if response := reportArtifact(t, handler, childToken.Value, strings.Repeat("4", 40),
		packagePath, artifactDigest1); response.Code != http.StatusForbidden {
		t.Fatalf("deployment child reported an artifact: %d %s", response.Code, response.Body.String())
	}

	var status bytes.Buffer
	if code := cli.Run([]string{"status"}, &status, io.Discard); code != 0 {
		t.Fatalf("status exit %d", code)
	}
	out := status.String()
	if strings.Count(out, "artifact repository=nostreka/proof") != 1 ||
		!strings.Contains(out, "source_commit="+strings.Repeat("3", 40)) ||
		!strings.Contains(out, "digest="+artifactDigest1+" promotion=unmatched") {
		t.Fatalf("artifact status = %q", out)
	}
	if strings.Contains(out, productToken.Value) || strings.Contains(out, childToken.Value) {
		t.Fatalf("status exposed a repository credential: %q", out)
	}
}

// Catches: a rebuild of one repository commit publishing different bytes under
// the same package identity, or a retry of a historically ambiguous identity,
// silently entering or changing provenance rows.
func TestReportArtifactRejectsConflictingDigest(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "wepwawet.db")
	database, err := store.Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	productToken, _ := token.New()
	product := bindProduct(t, database, "nostreka/proof", 4, productToken)
	packagePath := "git.example.com/nostreka/proof/api"
	forgeAPI := &fakeForge{packages: map[string]bool{
		fmt.Sprintf("%s:%s:%s", product.ProjectPath, "api", artifactDigest1): true,
		fmt.Sprintf("%s:%s:%s", product.ProjectPath, "api", artifactDigest2): true,
	}}
	handler := server.New(database, forgeAPI, &fakeAuthority{},
		slog.New(slog.NewTextHandler(io.Discard, nil))).Handler()
	source := strings.Repeat("3", 40)
	if response := reportArtifact(t, handler, productToken.Value, source, packagePath,
		artifactDigest1); response.Code != http.StatusOK {
		t.Fatalf("first report returned %d: %s", response.Code, response.Body.String())
	}

	response := reportArtifact(t, handler, productToken.Value, source, packagePath, artifactDigest2)
	if response.Code != http.StatusConflict {
		t.Errorf("conflicting report returned %d: %s", response.Code, response.Body.String())
	}
	for _, want := range []string{product.ProjectPath, source, packagePath, artifactDigest1, artifactDigest2} {
		if !strings.Contains(response.Body.String(), want) {
			t.Errorf("conflict response does not name %q: %s", want, response.Body.String())
		}
	}
	if strings.Contains(response.Body.String(), productToken.Value) {
		t.Errorf("conflict response exposed the repository credential: %s", response.Body.String())
	}
	artifacts, err := database.Artifacts("")
	if err != nil {
		t.Fatal(err)
	}
	if len(artifacts) != 1 || artifacts[0].Digest != artifactDigest1 ||
		artifacts[0].PromotionState != store.PromotionUnmatched {
		t.Fatalf("conflicting report changed the ledger: %+v", artifacts)
	}

	// Production predates the immutable identity guard. Keep every historical
	// row and refuse to re-promote even one of its previously recorded digests.
	legacy, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatal(err)
	}
	stamp := time.Now().UTC().Format(time.RFC3339Nano)
	if _, err := legacy.Exec(`INSERT INTO product_artifacts
        (repository_id, source_commit, package_path, digest, reported_at, promotion_state, updated_at)
        VALUES (?, ?, ?, ?, ?, ?, ?)`, product.ID, source, packagePath, artifactDigest2,
		stamp, store.PromotionCurrent, stamp); err != nil {
		legacy.Close()
		t.Fatal(err)
	}
	if err := legacy.Close(); err != nil {
		t.Fatal(err)
	}
	ambiguous := reportArtifact(t, handler, productToken.Value, source, packagePath, artifactDigest1)
	if ambiguous.Code != http.StatusConflict {
		t.Errorf("ambiguous identity retry returned %d: %s", ambiguous.Code, ambiguous.Body.String())
	}
	artifacts, err = database.Artifacts("")
	if err != nil {
		t.Fatal(err)
	}
	states := map[string]string{}
	for _, artifact := range artifacts {
		states[artifact.Digest] = artifact.PromotionState
	}
	if len(artifacts) != 2 || states[artifactDigest1] != store.PromotionUnmatched ||
		states[artifactDigest2] != store.PromotionCurrent {
		t.Fatalf("ambiguous identity retry changed historical rows: %+v", artifacts)
	}
}

// Catches: an invalid deployment document making a successfully recorded
// artifact look like an upstream outage and hiding the actionable contract error.
func TestReportArtifactReturnsDeploymentValidationError(t *testing.T) {
	database, err := store.Open(filepath.Join(t.TempDir(), "wepwawet.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	productToken, _ := token.New()
	product := bindProduct(t, database, "nostreka/proof", 4, productToken)
	childToken, _ := token.New()
	child := bindRepository(t, database, "nostreka/proof/deployment", 5, childToken)
	if _, err := database.AttachDeployment(child.ID, "nostreka-proof"); err != nil {
		t.Fatal(err)
	}
	packagePath := "git.example.com/nostreka/proof/api"
	forgeAPI := &fakeForge{
		head: head,
		document: []byte(`x-wepwawet:
  version: 1
  deployment: nostreka-proof
  secrets:
    password:
      type: password
      source: {kind: generated}
      state: retired
  units: {}
services: {}
`),
		packages: map[string]bool{
			fmt.Sprintf("%s:%s:%s", product.ProjectPath, "api", artifactDigest1): true,
		},
	}
	handler := server.New(database, forgeAPI, &fakeAuthority{},
		slog.New(slog.NewTextHandler(io.Discard, nil))).Handler()
	response := reportArtifact(t, handler, productToken.Value, strings.Repeat("3", 40), packagePath, artifactDigest1)
	if response.Code != http.StatusUnprocessableEntity ||
		!strings.Contains(response.Body.String(), "password needs an explicit scope") {
		t.Fatalf("invalid deployment returned %d: %s", response.Code, response.Body.String())
	}
}

// Catches: artifact reconciliation rewriting deployment content beyond the one
// image digest, retries opening duplicate pull requests, a newer artifact
// opening another PR or leaving its description on the previous digest/source
// instead of updating the existing one, automatic policy
// bypassing the deployment repository's ordinary merge checks, and a manually
// merged promotion remaining reported open after its accepted deployment
// document already contains the digest, and reverting to an earlier promoted
// digest leaving the newer artifact current.
func TestReportArtifactReconcilesOneDigestOnlyPullRequest(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "wepwawet.db")
	t.Setenv("WEPWAWET_DATABASE", dbPath)
	database, err := store.Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()

	productToken, err := token.New()
	if err != nil {
		t.Fatal(err)
	}
	product := bindProduct(t, database, "nostreka/proof", 4, productToken)
	childToken, err := token.New()
	if err != nil {
		t.Fatal(err)
	}
	bindDeployment(t, database, "nostreka-proof", "nostreka/proof/deployment", 5, childToken)

	mainCommit := strings.Repeat("a", 40)
	manual := artifactDeployment("manual", strings.Repeat("0", 64))
	automatic := artifactDeployment("automatic", strings.Repeat("0", 64))
	packagePath := "git.example.com/nostreka/proof/api"
	forgeAPI := &fakeForge{
		packages: map[string]bool{
			fmt.Sprintf("%s:%s:%s", product.ProjectPath, "api", artifactDigest1): true,
			fmt.Sprintf("%s:%s:%s", product.ProjectPath, "api", artifactDigest2): true,
			fmt.Sprintf("%s:%s:%s", product.ProjectPath, "api", artifactDigest3): true,
		},
		branches: map[string]string{forgeKey(5, "main"): mainCommit},
		files:    map[string][]byte{forgeKey(5, mainCommit) + ":deployment.yaml": manual},
	}
	handler := server.New(database, forgeAPI, &fakeAuthority{},
		slog.New(slog.NewTextHandler(io.Discard, nil))).Handler()

	source1 := strings.Repeat("3", 40)
	if response := reportArtifact(t, handler, productToken.Value, source1, packagePath, artifactDigest1); response.Code != http.StatusOK {
		t.Fatalf("manual report returned %d: %s", response.Code, response.Body.String())
	}
	if forgeAPI.createdBranches != 1 || len(forgeAPI.pulls) != 1 || len(forgeAPI.edits) != 1 {
		t.Fatalf("first reconciliation created branches=%d pulls=%d edits=%d",
			forgeAPI.createdBranches, len(forgeAPI.pulls), len(forgeAPI.edits))
	}
	wantFirst := bytes.Replace(manual, []byte("sha256:"+strings.Repeat("0", 64)), []byte(artifactDigest1), 1)
	if !bytes.Equal(forgeAPI.edits[0], wantFirst) {
		t.Fatalf("promotion changed more than the image digest:\n%s", forgeAPI.edits[0])
	}
	if len(forgeAPI.autoMergeEnabled) != 1 || forgeAPI.autoMergeEnabled[0] {
		t.Fatalf("manual promotion auto-merge calls = %v", forgeAPI.autoMergeEnabled)
	}

	if response := reportArtifact(t, handler, productToken.Value, source1, packagePath, artifactDigest1); response.Code != http.StatusOK {
		t.Fatalf("manual retry returned %d: %s", response.Code, response.Body.String())
	}
	if forgeAPI.createdBranches != 1 || len(forgeAPI.pulls) != 1 || len(forgeAPI.edits) != 1 {
		t.Fatalf("retry created branches=%d pulls=%d edits=%d",
			forgeAPI.createdBranches, len(forgeAPI.pulls), len(forgeAPI.edits))
	}
	if forgeAPI.descriptionEdits != 0 {
		t.Fatalf("identical manual report edited the description %d times", forgeAPI.descriptionEdits)
	}

	// The operator merges the manual PR and its exact deployment revision is
	// accepted. That desired-state transition is the proof that this artifact is
	// current; it must not depend on another artifact report arriving later.
	mainCommit = strings.Repeat("b", 40)
	forgeAPI.branches[forgeKey(5, "main")] = mainCommit
	forgeAPI.files[forgeKey(5, mainCommit)+":deployment.yaml"] = wantFirst
	forgeAPI.pulls = nil
	if response := submit(t, handler, childToken.Value, mainCommit); response.Code != http.StatusOK {
		t.Fatalf("merged promotion revision returned %d: %s", response.Code, response.Body.String())
	}
	artifacts, err := database.Artifacts("nostreka-proof")
	if err != nil {
		t.Fatal(err)
	}
	if len(artifacts) != 1 || artifacts[0].PromotionState != store.PromotionCurrent ||
		artifacts[0].PullRequestID.Valid {
		t.Fatalf("accepted manual promotion state = %+v", artifacts)
	}
	newestSource1 := strings.Repeat("8", 40)
	if response := reportArtifact(t, handler, productToken.Value, newestSource1, packagePath, artifactDigest1); response.Code != http.StatusOK {
		t.Fatalf("post-acceptance D1 report returned %d: %s", response.Code, response.Body.String())
	}
	artifacts, err = database.Artifacts("nostreka-proof")
	if err != nil {
		t.Fatal(err)
	}
	if len(artifacts) != 2 || artifacts[0].PromotionState != store.PromotionSuperseded ||
		artifacts[1].SourceCommit != newestSource1 || artifacts[1].PromotionState != store.PromotionCurrent {
		t.Fatalf("newest D1 report state = %+v", artifacts)
	}

	mainCommit = strings.Repeat("c", 40)
	forgeAPI.branches[forgeKey(5, "main")] = mainCommit
	forgeAPI.files[forgeKey(5, mainCommit)+":deployment.yaml"] = automatic
	source2 := strings.Repeat("4", 40)
	if response := reportArtifact(t, handler, productToken.Value, source2, packagePath, artifactDigest2); response.Code != http.StatusOK {
		t.Fatalf("automatic report returned %d: %s", response.Code, response.Body.String())
	}
	if forgeAPI.createdBranches != 2 || forgeAPI.deletedBranches != 1 ||
		len(forgeAPI.pulls) != 1 || len(forgeAPI.edits) != 2 {
		t.Fatalf("post-merge reconciliation created=%d deleted=%d pulls=%d edits=%d",
			forgeAPI.createdBranches, forgeAPI.deletedBranches, len(forgeAPI.pulls), len(forgeAPI.edits))
	}
	wantSecond := bytes.Replace(automatic, []byte("sha256:"+strings.Repeat("0", 64)), []byte(artifactDigest2), 1)
	if !bytes.Equal(forgeAPI.edits[1], wantSecond) {
		t.Fatalf("updated promotion was not based on current main:\n%s", forgeAPI.edits[1])
	}
	if !forgeAPI.autoMergeEnabled[len(forgeAPI.autoMergeEnabled)-1] {
		t.Fatalf("automatic promotion did not defer merge to OneDev checks: %v", forgeAPI.autoMergeEnabled)
	}

	// While deployment main has not moved, a newer artifact updates the same
	// promotion branch and refreshes the same PR's description in place.
	source2b := strings.Repeat("a", 40)
	if response := reportArtifact(t, handler, productToken.Value, source2b, packagePath, artifactDigest3); response.Code != http.StatusOK {
		t.Fatalf("same-base updated automatic report returned %d: %s", response.Code, response.Body.String())
	}
	if forgeAPI.createdBranches != 2 || forgeAPI.deletedBranches != 1 ||
		len(forgeAPI.openPulls()) != 1 || len(forgeAPI.edits) != 3 {
		t.Fatalf("same-base updated reconciliation created=%d deleted=%d openPulls=%d edits=%d",
			forgeAPI.createdBranches, forgeAPI.deletedBranches, len(forgeAPI.openPulls()), len(forgeAPI.edits))
	}
	wantSameBase := fmt.Sprintf("Promotes `%s@%s` from product commit `%s`.", packagePath, artifactDigest3, source2b)
	if open := forgeAPI.openPulls(); open[0].description != wantSameBase || forgeAPI.descriptionEdits != 1 {
		t.Fatalf("same-base description = %q (edits=%d), want %q", open[0].description, forgeAPI.descriptionEdits, wantSameBase)
	}
	sameBaseRetry := reportArtifact(t, handler, productToken.Value, source2b, packagePath, artifactDigest3)
	if sameBaseRetry.Code != http.StatusOK {
		t.Fatalf("same-base retry returned %d: %s", sameBaseRetry.Code, sameBaseRetry.Body.String())
	}
	if len(forgeAPI.edits) != 3 || forgeAPI.descriptionEdits != 1 {
		t.Fatalf("same-base retry changed edits=%d descriptions=%d", len(forgeAPI.edits), forgeAPI.descriptionEdits)
	}

	// Deployment main advances while the automatic PR remains open. A newer
	// artifact must discard the stale PR, recreate the branch from current
	// main so its diff touches only this service's pin, and open a clean PR.
	mainCommit = strings.Repeat("9", 40)
	automatic = bytes.Replace(automatic, []byte("  app:\n"), []byte("  app:\n    restart: unless-stopped\n"), 1)
	forgeAPI.branches[forgeKey(5, "main")] = mainCommit
	forgeAPI.files[forgeKey(5, mainCommit)+":deployment.yaml"] = automatic
	source3 := strings.Repeat("5", 40)
	if response := reportArtifact(t, handler, productToken.Value, source3, packagePath, artifactDigest3); response.Code != http.StatusOK {
		t.Fatalf("updated automatic report returned %d: %s", response.Code, response.Body.String())
	}
	if forgeAPI.createdBranches != 3 || forgeAPI.deletedBranches != 2 ||
		forgeAPI.discardedPulls != 1 || len(forgeAPI.openPulls()) != 1 || len(forgeAPI.edits) != 4 {
		t.Fatalf("rebased reconciliation created=%d deleted=%d discarded=%d openPulls=%d edits=%d",
			forgeAPI.createdBranches, forgeAPI.deletedBranches, forgeAPI.discardedPulls,
			len(forgeAPI.openPulls()), len(forgeAPI.edits))
	}
	wantThird := bytes.Replace(automatic, []byte("sha256:"+strings.Repeat("0", 64)), []byte(artifactDigest3), 1)
	if !bytes.Equal(forgeAPI.edits[3], wantThird) {
		t.Fatalf("updated promotion was not based on current main:\n%s", forgeAPI.edits[3])
	}
	wantDescription := fmt.Sprintf("Promotes `%s@%s` from product commit `%s`.", packagePath, artifactDigest3, source3)
	if open := forgeAPI.openPulls(); open[0].description != wantDescription || open[0].baseCommitHash != mainCommit {
		t.Fatalf("rebased PR = %+v, want base=%s desc=%q", open[0], mainCommit, wantDescription)
	}
	retry := reportArtifact(t, handler, productToken.Value, source3, packagePath, artifactDigest3)
	if retry.Code != http.StatusOK {
		t.Fatalf("replacement retry returned %d: %s", retry.Code, retry.Body.String())
	}
	var retried struct {
		Idempotent  bool   `json:"idempotent"`
		PullRequest int64  `json:"pull_request"`
		PullURL     string `json:"pull_request_url"`
	}
	decode(t, retry.Body.Bytes(), &retried)
	if !retried.Idempotent || retried.PullRequest != forgeAPI.openPulls()[0].number ||
		!strings.HasSuffix(retried.PullURL, fmt.Sprintf("/nostreka/proof/deployment/~pulls/%d", retried.PullRequest)) {
		t.Fatalf("identical replacement retry = %+v, want project-scoped PR #%d", retried, forgeAPI.openPulls()[0].number)
	}
	if len(forgeAPI.openPulls()) != 1 || len(forgeAPI.edits) != 4 || forgeAPI.descriptionEdits != 1 {
		t.Fatalf("replacement retry changed openPulls=%d edits=%d descriptions=%d",
			len(forgeAPI.openPulls()), len(forgeAPI.edits), forgeAPI.descriptionEdits)
	}

	// A buildspec-only merge must refresh an automatic PR for strict OneDev builds.
	forgeAPI.packages[fmt.Sprintf("%s:api:sha256:%s", product.ProjectPath, strings.Repeat("0", 64))] = true
	moved := strings.Repeat("8", 40)
	forgeAPI.branches[forgeKey(5, "main")] = moved
	forgeAPI.files[forgeKey(5, moved)+":deployment.yaml"] = automatic
	if response := submit(t, handler, childToken.Value, moved); response.Code != http.StatusOK {
		t.Fatalf("CI-only revision returned %d: %s", response.Code, response.Body.String())
	}
	if open := forgeAPI.openPulls(); len(open) != 1 || open[0].baseCommitHash != moved || !open[0].autoMerge {
		t.Fatalf("automatic promotion stuck on outdated preview: %+v", open)
	}

	// A byte-identical report that has never been reconciled to this deployment
	// must not hitchhike on revision acceptance.
	source4 := strings.Repeat("6", 40)
	if _, idempotent, err := database.RecordArtifact(product.ID, source4, packagePath, artifactDigest3); err != nil {
		t.Fatal(err)
	} else if idempotent {
		t.Fatal("the unmatched byte-identical artifact was already recorded")
	}
	mainCommit = strings.Repeat("d", 40)
	forgeAPI.branches[forgeKey(5, "main")] = mainCommit
	forgeAPI.files[forgeKey(5, mainCommit)+":deployment.yaml"] = wantThird
	forgeAPI.pulls = nil
	if response := submit(t, handler, childToken.Value, mainCommit); response.Code != http.StatusOK {
		t.Fatalf("second merged promotion revision returned %d: %s", response.Code, response.Body.String())
	}
	artifacts, err = database.Artifacts("")
	if err != nil {
		t.Fatal(err)
	}
	bySource := make(map[string]store.Artifact, len(artifacts))
	current := 0
	for _, artifact := range artifacts {
		bySource[artifact.SourceCommit] = artifact
		if artifact.PromotionState == store.PromotionCurrent {
			current++
		}
	}
	if current != 1 {
		t.Fatalf("current artifact count = %d, artifacts = %+v", current, artifacts)
	}
	if bySource[source1].PromotionState != store.PromotionSuperseded {
		t.Fatalf("first accepted artifact state = %+v", bySource[source1])
	}
	if bySource[source2].PromotionState != store.PromotionSuperseded {
		t.Fatalf("superseded open artifact state = %+v", bySource[source2])
	}
	if promoted := bySource[source3]; promoted.PromotionState != store.PromotionCurrent ||
		promoted.PullRequestID.Valid {
		t.Fatalf("second accepted artifact state = %+v", promoted)
	}
	if unmatched := bySource[source4]; unmatched.PromotionState != store.PromotionUnmatched ||
		unmatched.DeploymentRepositoryID.Valid || unmatched.PullRequestID.Valid {
		t.Fatalf("unpromoted byte-identical artifact state = %+v", unmatched)
	}

	// A report that arrives after this digest is accepted takes the explicit
	// report-reconciliation path and becomes the sole current row. That must not
	// change the unrelated unmatched row above.
	source5 := strings.Repeat("7", 40)
	if response := reportArtifact(t, handler, productToken.Value, source5, packagePath, artifactDigest3); response.Code != http.StatusOK {
		t.Fatalf("post-acceptance report returned %d: %s", response.Code, response.Body.String())
	}
	artifacts, err = database.Artifacts("")
	if err != nil {
		t.Fatal(err)
	}
	bySource = make(map[string]store.Artifact, len(artifacts))
	current = 0
	for _, artifact := range artifacts {
		bySource[artifact.SourceCommit] = artifact
		if artifact.PromotionState == store.PromotionCurrent {
			current++
		}
	}
	if current != 1 || bySource[source5].PromotionState != store.PromotionCurrent ||
		bySource[source5].PullRequestID.Valid ||
		bySource[source3].PromotionState != store.PromotionSuperseded ||
		bySource[source4].PromotionState != store.PromotionUnmatched {
		t.Fatalf("post-acceptance reconciliation artifacts = %+v", artifacts)
	}

	// Reverting the accepted document to D1 re-advances the newest attributed D1
	// row and supersedes D2. The unrelated unmatched D2 report stays untouched.
	mainCommit = strings.Repeat("e", 40)
	forgeAPI.branches[forgeKey(5, "main")] = mainCommit
	forgeAPI.files[forgeKey(5, mainCommit)+":deployment.yaml"] = wantFirst
	if response := submit(t, handler, childToken.Value, mainCommit); response.Code != http.StatusOK {
		t.Fatalf("reverted promotion revision returned %d: %s", response.Code, response.Body.String())
	}
	artifacts, err = database.Artifacts("")
	if err != nil {
		t.Fatal(err)
	}
	bySource = make(map[string]store.Artifact, len(artifacts))
	current = 0
	for _, artifact := range artifacts {
		bySource[artifact.SourceCommit] = artifact
		if artifact.PromotionState == store.PromotionCurrent {
			current++
		}
	}
	if current != 1 || bySource[newestSource1].PromotionState != store.PromotionCurrent ||
		bySource[newestSource1].PullRequestID.Valid ||
		bySource[source1].PromotionState != store.PromotionSuperseded ||
		bySource[source5].PromotionState != store.PromotionSuperseded ||
		bySource[source4].PromotionState != store.PromotionUnmatched {
		t.Fatalf("reverted promotion artifacts = %+v", artifacts)
	}
	revertedID := bySource[newestSource1].ID

	// Accepting another revision with the unchanged D1 pin keeps the selected
	// provenance stable instead of alternating with an older superseded D1 row.
	mainCommit = strings.Repeat("f", 40)
	forgeAPI.branches[forgeKey(5, "main")] = mainCommit
	forgeAPI.files[forgeKey(5, mainCommit)+":deployment.yaml"] = wantFirst
	if response := submit(t, handler, childToken.Value, mainCommit); response.Code != http.StatusOK {
		t.Fatalf("unchanged promotion revision returned %d: %s", response.Code, response.Body.String())
	}
	artifacts, err = database.Artifacts("")
	if err != nil {
		t.Fatal(err)
	}
	bySource = make(map[string]store.Artifact, len(artifacts))
	current = 0
	currentID := int64(0)
	for _, artifact := range artifacts {
		bySource[artifact.SourceCommit] = artifact
		if artifact.PromotionState == store.PromotionCurrent {
			current++
			currentID = artifact.ID
		}
	}
	if current != 1 || currentID != revertedID ||
		bySource[newestSource1].PromotionState != store.PromotionCurrent ||
		bySource[newestSource1].PullRequestID.Valid ||
		bySource[source1].PromotionState != store.PromotionSuperseded ||
		bySource[source5].PromotionState != store.PromotionSuperseded ||
		bySource[source4].PromotionState != store.PromotionUnmatched {
		t.Fatalf("unchanged promotion artifacts = %+v", artifacts)
	}

	var status bytes.Buffer
	if code := cli.Run([]string{"status", "--deployment", "nostreka-proof"}, &status, io.Discard); code != 0 {
		t.Fatalf("status exit %d", code)
	}
	out := status.String()
	if !strings.Contains(out, "source_commit="+newestSource1) ||
		!strings.Contains(out, "digest="+artifactDigest1+" promotion=current") ||
		!strings.Contains(out, "pull_request=absent") {
		t.Fatalf("promotion status = %q", out)
	}
}

func artifactDeployment(promotion, digest string) []byte {
	return []byte(`x-wepwawet:
  version: 1
  deployment: nostreka-proof
  releases:
    application:
      source_repository: nostreka/proof
      promotion: ` + promotion + `
      artifacts:
        api:
          service: app
  units: {}

services:
  app:
    image: git.example.com/nostreka/proof/api@sha256:` + digest + `
`)
}

// Catches: a complete release group opening a pull request per service instead
// of one for the whole set, an incomplete report promoting the part it carries
// or superseding the promotion its siblings still hold open, and a duplicated
// member letting arrival order decide a service digest.
func TestReportReleaseGroupPromotesTheCompleteSetOnce(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "wepwawet.db")
	t.Setenv("WEPWAWET_DATABASE", dbPath)
	database, err := store.Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()

	productToken, err := token.New()
	if err != nil {
		t.Fatal(err)
	}
	product := bindProduct(t, database, "nostreka/proof", 4, productToken)
	childToken, err := token.New()
	if err != nil {
		t.Fatal(err)
	}
	bindDeployment(t, database, "nostreka-proof", "nostreka/proof/deployment", 5, childToken)

	empty := strings.Repeat("0", 64)
	mainCommit := strings.Repeat("a", 40)
	document := releaseGroupDeployment("automatic", true, empty, empty)
	apiPackage := "git.example.com/nostreka/proof/api"
	webPackage := "git.example.com/nostreka/proof/web"
	forgeAPI := &fakeForge{
		packages: map[string]bool{
			fmt.Sprintf("%s:%s:%s", product.ProjectPath, "api", artifactDigest1): true,
			fmt.Sprintf("%s:%s:%s", product.ProjectPath, "api", artifactDigest2): true,
			fmt.Sprintf("%s:%s:%s", product.ProjectPath, "web", artifactDigest3): true,
		},
		branches: map[string]string{forgeKey(5, "main"): mainCommit},
		files:    map[string][]byte{forgeKey(5, mainCommit) + ":deployment.yaml": document},
	}
	handler := server.New(database, forgeAPI, &fakeAuthority{},
		slog.New(slog.NewTextHandler(io.Discard, nil))).Handler()

	// One member of the group on its own is a verified immutable report, but
	// promoting it would deploy half a build.
	partial := strings.Repeat("3", 40)
	if response := reportArtifact(t, handler, productToken.Value, partial, apiPackage,
		artifactDigest1); response.Code != http.StatusOK {
		t.Fatalf("partial report returned %d: %s", response.Code, response.Body.String())
	}
	if forgeAPI.createdBranches != 0 || len(forgeAPI.pulls) != 0 || len(forgeAPI.edits) != 0 {
		t.Fatalf("incomplete group touched the deployment repository: branches=%d pulls=%d edits=%d",
			forgeAPI.createdBranches, len(forgeAPI.pulls), len(forgeAPI.edits))
	}
	states := artifactStates(t, database, "nostreka-proof")
	if incomplete := states["app@"+partial]; incomplete.PromotionState != store.PromotionIncomplete ||
		incomplete.PullRequestID.Valid || incomplete.ReleaseGroup != "application" {
		t.Fatalf("incomplete member state = %+v", incomplete)
	}

	// The complete set updates every declared digest in one pull request.
	release := strings.Repeat("4", 40)
	if response := reportRelease(t, handler, productToken.Value, release,
		reportedMember{webPackage, artifactDigest3},
		reportedMember{apiPackage, artifactDigest2}); response.Code != http.StatusOK {
		t.Fatalf("release group report returned %d: %s", response.Code, response.Body.String())
	}
	if forgeAPI.createdBranches != 1 || len(forgeAPI.pulls) != 1 || len(forgeAPI.edits) != 1 {
		t.Fatalf("release group reconciliation created branches=%d pulls=%d edits=%d",
			forgeAPI.createdBranches, len(forgeAPI.pulls), len(forgeAPI.edits))
	}
	want := releaseGroupDeployment("automatic", true,
		strings.TrimPrefix(artifactDigest2, "sha256:"), strings.TrimPrefix(artifactDigest3, "sha256:"))
	if !bytes.Equal(forgeAPI.edits[0], want) {
		t.Fatalf("release group promotion did not update the complete group:\n%s", forgeAPI.edits[0])
	}
	if forgeAPI.pulls[0].sourceBranch != "wepwawet/release-application" {
		t.Fatalf("release group branch = %q", forgeAPI.pulls[0].sourceBranch)
	}
	states = artifactStates(t, database, "nostreka-proof")
	for _, service := range []string{"app", "front"} {
		member := states[service+"@"+release]
		if member.PromotionState != store.PromotionAutoMerge || !member.PullRequestID.Valid ||
			member.PullRequestID.Int64 != forgeAPI.pulls[0].id ||
			!member.PullRequestNumber.Valid || member.PullRequestNumber.Int64 != forgeAPI.pulls[0].number ||
			member.ReleaseGroup != "application" {
			t.Fatalf("%s group member state = %+v", service, member)
		}
	}

	// A later partial report neither promotes nor disturbs the open group.
	stray := strings.Repeat("5", 40)
	if response := reportArtifact(t, handler, productToken.Value, stray, apiPackage,
		artifactDigest1); response.Code != http.StatusOK {
		t.Fatalf("stray report returned %d: %s", response.Code, response.Body.String())
	}
	if forgeAPI.createdBranches != 1 || len(forgeAPI.pulls) != 1 || len(forgeAPI.edits) != 1 {
		t.Fatalf("stray report changed the deployment repository: branches=%d pulls=%d edits=%d",
			forgeAPI.createdBranches, len(forgeAPI.pulls), len(forgeAPI.edits))
	}
	states = artifactStates(t, database, "nostreka-proof")
	if promoted := states["app@"+release]; promoted.PromotionState != store.PromotionAutoMerge {
		t.Fatalf("open group member after a stray report = %+v", promoted)
	}
	if strayState := states["app@"+stray]; strayState.PromotionState != store.PromotionIncomplete {
		t.Fatalf("stray member state = %+v", strayState)
	}

	// A duplicated member is refused before the ledger or the forge sees it.
	duplicate := strings.Repeat("6", 40)
	response := reportRelease(t, handler, productToken.Value, duplicate,
		reportedMember{apiPackage, artifactDigest1},
		reportedMember{apiPackage, artifactDigest2})
	if response.Code != http.StatusBadRequest {
		t.Fatalf("duplicated member returned %d: %s", response.Code, response.Body.String())
	}
	if states := artifactStates(t, database, "nostreka-proof"); len(states) != 4 {
		t.Fatalf("duplicated member entered the ledger: %+v", states)
	}
}

// Catches: a conflict in a later release-group member leaving earlier members
// recorded or allowing the partially accepted group to touch promotion state.
func TestReportReleaseGroupConflictIsAtomic(t *testing.T) {
	database, err := store.Open(filepath.Join(t.TempDir(), "wepwawet.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	productToken, _ := token.New()
	product := bindProduct(t, database, "nostreka/proof", 4, productToken)
	childToken, _ := token.New()
	bindDeployment(t, database, "nostreka-proof", "nostreka/proof/deployment", 5, childToken)

	source := strings.Repeat("3", 40)
	mainCommit := strings.Repeat("a", 40)
	apiPackage := "git.example.com/nostreka/proof/api"
	webPackage := "git.example.com/nostreka/proof/web"
	forgeAPI := &fakeForge{
		packages: map[string]bool{
			fmt.Sprintf("%s:%s:%s", product.ProjectPath, "api", artifactDigest2): true,
			fmt.Sprintf("%s:%s:%s", product.ProjectPath, "web", artifactDigest1): true,
			fmt.Sprintf("%s:%s:%s", product.ProjectPath, "web", artifactDigest3): true,
		},
		branches: map[string]string{forgeKey(5, "main"): mainCommit},
		files: map[string][]byte{
			forgeKey(5, mainCommit) + ":deployment.yaml": releaseGroupDeployment(
				"automatic", true, strings.Repeat("0", 64), strings.Repeat("0", 64)),
		},
	}
	handler := server.New(database, forgeAPI, &fakeAuthority{},
		slog.New(slog.NewTextHandler(io.Discard, nil))).Handler()
	if response := reportArtifact(t, handler, productToken.Value, source, webPackage,
		artifactDigest1); response.Code != http.StatusOK {
		t.Fatalf("initial report returned %d: %s", response.Code, response.Body.String())
	}
	before, err := database.Artifacts("")
	if err != nil {
		t.Fatal(err)
	}

	response := reportRelease(t, handler, productToken.Value, source,
		reportedMember{apiPackage, artifactDigest2},
		reportedMember{webPackage, artifactDigest3})
	if response.Code != http.StatusConflict {
		t.Errorf("conflicting release returned %d: %s", response.Code, response.Body.String())
	}
	after, err := database.Artifacts("")
	if err != nil {
		t.Fatal(err)
	}
	if len(before) != 1 || len(after) != 1 || after[0].ID != before[0].ID ||
		after[0].Digest != artifactDigest1 || after[0].PromotionState != store.PromotionIncomplete {
		t.Errorf("conflicting release changed the ledger: before=%+v after=%+v", before, after)
	}
	if forgeAPI.createdBranches != 0 || len(forgeAPI.pulls) != 0 || len(forgeAPI.edits) != 0 {
		t.Errorf("conflicting release touched promotion: branches=%d pulls=%d edits=%d",
			forgeAPI.createdBranches, len(forgeAPI.pulls), len(forgeAPI.edits))
	}
}

// Catches: a release group declared on a live deployment rewriting or orphaning
// the ledger entries recorded before it, a hand-authored pull request updating
// part of a group being refused, and status hiding the source-commit skew that
// leaves until one complete release-group promotion realigns the services.
func TestReleaseGroupIsDeclaredLaterAndReportsSkew(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "wepwawet.db")
	t.Setenv("WEPWAWET_DATABASE", dbPath)
	database, err := store.Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()

	productToken, err := token.New()
	if err != nil {
		t.Fatal(err)
	}
	product := bindProduct(t, database, "nostreka/proof", 4, productToken)
	childToken, err := token.New()
	if err != nil {
		t.Fatal(err)
	}
	bindDeployment(t, database, "nostreka-proof", "nostreka/proof/deployment", 5, childToken)

	empty := strings.Repeat("0", 64)
	digest1 := strings.TrimPrefix(artifactDigest1, "sha256:")
	digest2 := strings.TrimPrefix(artifactDigest2, "sha256:")
	digest3 := strings.TrimPrefix(artifactDigest3, "sha256:")
	apiPackage := "git.example.com/nostreka/proof/api"
	webPackage := "git.example.com/nostreka/proof/web"
	mainCommit := strings.Repeat("a", 40)
	forgeAPI := &fakeForge{
		packages: map[string]bool{
			fmt.Sprintf("%s:%s:%s", product.ProjectPath, "api", artifactDigest1): true,
			fmt.Sprintf("%s:%s:%s", product.ProjectPath, "api", artifactDigest3): true,
			fmt.Sprintf("%s:%s:%s", product.ProjectPath, "web", artifactDigest2): true,
			fmt.Sprintf("%s:%s:%s", product.ProjectPath, "web", artifactDigest3): true,
			fmt.Sprintf("%s:%s:sha256:%s", product.ProjectPath, "web", empty):    true,
		},
		branches: map[string]string{forgeKey(5, "main"): mainCommit},
		files: map[string][]byte{
			forgeKey(5, mainCommit) + ":deployment.yaml": releaseGroupDeployment("manual", false, digest1, empty),
		},
	}
	handler := server.New(database, forgeAPI, &fakeAuthority{},
		slog.New(slog.NewTextHandler(io.Discard, nil))).Handler()

	// One package promoted independently, before any release group exists.
	independent := strings.Repeat("3", 40)
	if response := reportArtifact(t, handler, productToken.Value, independent, apiPackage,
		artifactDigest1); response.Code != http.StatusOK {
		t.Fatalf("independent report returned %d: %s", response.Code, response.Body.String())
	}
	if response := submit(t, handler, childToken.Value, mainCommit); response.Code != http.StatusOK {
		t.Fatalf("first revision returned %d: %s", response.Code, response.Body.String())
	}
	before := artifactStates(t, database, "nostreka-proof")["app@"+independent]
	if before.PromotionState != store.PromotionCurrent || before.ReleaseGroup != "" {
		t.Fatalf("independently promoted artifact = %+v", before)
	}

	// An ordinary revision declares the group over the same services, and a
	// later hand-authored revision moves only one of them.
	mainCommit = strings.Repeat("b", 40)
	forgeAPI.branches[forgeKey(5, "main")] = mainCommit
	forgeAPI.files[forgeKey(5, mainCommit)+":deployment.yaml"] =
		releaseGroupDeployment("manual", true, digest1, empty)
	if response := submit(t, handler, childToken.Value, mainCommit); response.Code != http.StatusOK {
		t.Fatalf("release-group revision returned %d: %s", response.Code, response.Body.String())
	}
	after := artifactStates(t, database, "nostreka-proof")["app@"+independent]
	if after.ID != before.ID || after.PromotionState != store.PromotionCurrent ||
		after.ReleaseGroup != "application" {
		t.Fatalf("ledger entry after the release group was declared = %+v", after)
	}

	subset := strings.Repeat("4", 40)
	if response := reportArtifact(t, handler, productToken.Value, subset, webPackage,
		artifactDigest2); response.Code != http.StatusOK {
		t.Fatalf("group member report returned %d: %s", response.Code, response.Body.String())
	}
	mainCommit = strings.Repeat("c", 40)
	forgeAPI.branches[forgeKey(5, "main")] = mainCommit
	forgeAPI.files[forgeKey(5, mainCommit)+":deployment.yaml"] =
		releaseGroupDeployment("manual", true, digest1, digest2)
	if response := submit(t, handler, childToken.Value, mainCommit); response.Code != http.StatusOK {
		t.Fatalf("hand-authored subset revision returned %d: %s", response.Code, response.Body.String())
	}
	var skewed bytes.Buffer
	if code := cli.Run([]string{"status", "--deployment", "nostreka-proof"}, &skewed, io.Discard); code != 0 {
		t.Fatalf("status exit %d", code)
	}
	out := skewed.String()
	if !strings.Contains(out, "release_group=application deployment_repository=nostreka/proof/deployment skew=true") ||
		!strings.Contains(out, "  service=app source_commit="+independent) ||
		!strings.Contains(out, "  service=front source_commit="+subset) {
		t.Fatalf("skewed release-group status = %q", out)
	}

	// A forge-valid digest may also arrive through an ordinary hand-authored
	// revision without ever being reported by the product. It still replaces
	// the service's prior provenance: status must not keep the older commit or
	// call the resulting group aligned.
	mainCommit = strings.Repeat("e", 40)
	forgeAPI.branches[forgeKey(5, "main")] = mainCommit
	forgeAPI.files[forgeKey(5, mainCommit)+":deployment.yaml"] =
		releaseGroupDeployment("manual", true, digest1, empty)
	if response := submit(t, handler, childToken.Value, mainCommit); response.Code != http.StatusOK {
		t.Fatalf("unreported subset revision returned %d: %s", response.Code, response.Body.String())
	}
	var unknown bytes.Buffer
	if code := cli.Run([]string{"status", "--deployment", "nostreka-proof"}, &unknown, io.Discard); code != 0 {
		t.Fatalf("status exit %d", code)
	}
	out = unknown.String()
	if !strings.Contains(out, "release_group=application deployment_repository=nostreka/proof/deployment skew=true") ||
		!strings.Contains(out, "  service=app source_commit="+independent) ||
		!strings.Contains(out, "  service=front source_commit=unknown") {
		t.Fatalf("unreported release-group status = %q", out)
	}
	if previous := artifactStates(t, database, "nostreka-proof")["front@"+subset]; previous.PromotionState != store.PromotionSuperseded {
		t.Fatalf("prior reported member after unreported digest = %+v", previous)
	}

	// One complete release-group promotion realigns both services.
	aligned := strings.Repeat("5", 40)
	if response := reportRelease(t, handler, productToken.Value, aligned,
		reportedMember{apiPackage, artifactDigest3},
		reportedMember{webPackage, artifactDigest3}); response.Code != http.StatusOK {
		t.Fatalf("realigning release returned %d: %s", response.Code, response.Body.String())
	}
	mainCommit = strings.Repeat("d", 40)
	forgeAPI.branches[forgeKey(5, "main")] = mainCommit
	forgeAPI.files[forgeKey(5, mainCommit)+":deployment.yaml"] =
		releaseGroupDeployment("manual", true, digest3, digest3)
	if response := submit(t, handler, childToken.Value, mainCommit); response.Code != http.StatusOK {
		t.Fatalf("realigned revision returned %d: %s", response.Code, response.Body.String())
	}
	var realigned bytes.Buffer
	if code := cli.Run([]string{"status", "--deployment", "nostreka-proof"}, &realigned, io.Discard); code != 0 {
		t.Fatalf("status exit %d", code)
	}
	out = realigned.String()
	if !strings.Contains(out, "release_group=application deployment_repository=nostreka/proof/deployment skew=false") ||
		!strings.Contains(out, "  service=app source_commit="+aligned) ||
		!strings.Contains(out, "  service=front source_commit="+aligned) {
		t.Fatalf("realigned release-group status = %q", out)
	}
}

// releaseGroupDeployment follows two packages of one product from a single
// release, optionally asserting that they are built from one source commit.
func releaseGroupDeployment(promotion string, group bool, apiDigest, webDigest string) []byte {
	assertion := ""
	if group {
		assertion = "      group: true\n"
	}
	return []byte(`x-wepwawet:
  version: 1
  deployment: nostreka-proof
  releases:
    application:
      source_repository: nostreka/proof
      promotion: ` + promotion + `
` + assertion + `      artifacts:
        api:
          service: app
        web:
          service: front
  units: {}

services:
  app:
    image: git.example.com/nostreka/proof/api@sha256:` + apiDigest + `
  front:
    image: git.example.com/nostreka/proof/web@sha256:` + webDigest + `
`)
}

type reportedMember struct{ packagePath, digest string }

func reportRelease(t *testing.T, handler http.Handler, bearer, sourceCommit string,
	members ...reportedMember) *httptest.ResponseRecorder {
	t.Helper()
	list := make([]map[string]string, 0, len(members))
	for _, member := range members {
		list = append(list, map[string]string{
			"package_path": member.packagePath, "digest": member.digest,
		})
	}
	body, err := json.Marshal(map[string]any{"source_commit": sourceCommit, "artifacts": list})
	if err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodPost, "/api/v1/artifacts", bytes.NewReader(body))
	request.Header.Set("Authorization", "Bearer "+bearer)
	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, request)
	return recorder
}

// artifactStates keys the ledger by the service and source commit of each
// report, which is what distinguishes the members of one release group.
func artifactStates(t *testing.T, database *store.Store, deployment string) map[string]store.Artifact {
	t.Helper()
	artifacts, err := database.Artifacts(deployment)
	if err != nil {
		t.Fatal(err)
	}
	states := make(map[string]store.Artifact, len(artifacts))
	for _, artifact := range artifacts {
		states[artifact.Service+"@"+artifact.SourceCommit] = artifact
	}
	return states
}

func reportArtifact(t *testing.T, handler http.Handler, bearer, sourceCommit, packagePath, digest string) *httptest.ResponseRecorder {
	t.Helper()
	body, err := json.Marshal(map[string]string{
		"source_commit": sourceCommit,
		"package_path":  packagePath,
		"digest":        digest,
	})
	if err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodPost, "/api/v1/artifacts", bytes.NewReader(body))
	request.Header.Set("Authorization", "Bearer "+bearer)
	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, request)
	return recorder
}

func bindRepository(t *testing.T, database *store.Store, projectPath string,
	projectID int64, issued token.Token) store.Repository {
	t.Helper()
	bound, err := database.BindRepository(store.Binding{
		Forge: "onedev", ProjectPath: projectPath, ProjectID: projectID, DefaultBranch: "main",
		TokenID: issued.ID, TokenVerifier: issued.Verifier,
		TokenAuthority: authority.RepositoryPath("onedev", projectID),
	})
	if err != nil {
		t.Fatal(err)
	}
	return bound
}

func bindProduct(t *testing.T, database *store.Store, projectPath string,
	projectID int64, issued token.Token) store.Repository {
	t.Helper()
	bound := bindRepository(t, database, projectPath, projectID, issued)
	if err := database.RecordPublisher(store.Publisher{
		RepositoryID: bound.ID, ForgeTokenID: projectID + 100,
		TokenName:     fmt.Sprintf("publisher-%d", projectID),
		AuthorityPath: authority.PublisherPath("onedev", projectID), AuthorityVersion: 1,
	}); err != nil {
		t.Fatal(err)
	}
	return bound
}

// bindDeployment binds a deployment child repository with an issued token and
// attaches the deployment it owns, which is what an operator's repository bind
// and deployment attach do.
func bindDeployment(t *testing.T, database *store.Store, deployment, projectPath string,
	projectID int64, issued token.Token) store.Repository {
	t.Helper()
	if _, err := database.TargetByID("alder"); errors.Is(err, store.ErrNotFound) {
		if err := database.CreateTarget("alder", []string{"compose"}); err != nil {
			t.Fatal(err)
		}
	} else if err != nil {
		t.Fatal(err)
	}
	for index, product := range []string{"nostreka/example", "nostreka/wepwawet-tracer"} {
		if _, err := database.RepositoryByPath("onedev", product); errors.Is(err, store.ErrNotFound) {
			productToken, tokenErr := token.New()
			if tokenErr != nil {
				t.Fatal(tokenErr)
			}
			bindProduct(t, database, product, int64(9001+index), productToken)
		} else if err != nil {
			t.Fatal(err)
		}
	}
	bound := bindRepository(t, database, projectPath, projectID, issued)
	attached, err := database.AttachDeployment(bound.ID, deployment)
	if err != nil {
		t.Fatal(err)
	}
	return attached
}

// Catches: merging one independent service promotion leaving a sibling open
// promotion branch rooted at the old main commit so it rewrites the sibling's
// pin or conflicts when merged second (wepwawet#ajn7).
func TestSiblingPromotionRefreshesCleanlyAfterSiblingMerges(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "wepwawet.db")
	t.Setenv("WEPWAWET_DATABASE", dbPath)
	database, err := store.Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()

	productToken, err := token.New()
	if err != nil {
		t.Fatal(err)
	}
	product := bindProduct(t, database, "nostreka/proof", 4, productToken)
	childToken, err := token.New()
	if err != nil {
		t.Fatal(err)
	}
	bindDeployment(t, database, "nostreka-proof", "nostreka/proof/deployment", 5, childToken)

	d0 := strings.Repeat("0", 64)
	d1 := strings.TrimPrefix(artifactDigest1, "sha256:")
	d2 := strings.TrimPrefix(artifactDigest2, "sha256:")
	d3 := strings.TrimPrefix(artifactDigest3, "sha256:")
	apiPackage := "git.example.com/nostreka/proof/api"
	webPackage := "git.example.com/nostreka/proof/web"

	m0 := strings.Repeat("a", 40)
	docM0 := releaseGroupDeployment("manual", false, d0, d0)
	forgeAPI := &fakeForge{
		packages: map[string]bool{
			fmt.Sprintf("%s:%s:sha256:%s", product.ProjectPath, "api", d0):       true,
			fmt.Sprintf("%s:%s:sha256:%s", product.ProjectPath, "web", d0):       true,
			fmt.Sprintf("%s:%s:%s", product.ProjectPath, "api", artifactDigest1): true,
			fmt.Sprintf("%s:%s:%s", product.ProjectPath, "web", artifactDigest2): true,
			fmt.Sprintf("%s:%s:%s", product.ProjectPath, "web", artifactDigest3): true,
		},
		branches: map[string]string{forgeKey(5, "main"): m0},
		files:    map[string][]byte{forgeKey(5, m0) + ":deployment.yaml": docM0},
	}
	srv := server.New(database, forgeAPI, &fakeAuthority{},
		slog.New(slog.NewTextHandler(io.Discard, nil)))
	handler := srv.Handler()

	// Both independent services open promotion PRs against M0.
	source1 := strings.Repeat("1", 40)
	if resp := reportArtifact(t, handler, productToken.Value, source1, apiPackage, artifactDigest1); resp.Code != http.StatusOK {
		t.Fatalf("api report returned %d: %s", resp.Code, resp.Body.String())
	}
	if resp := reportArtifact(t, handler, productToken.Value, source1, webPackage, artifactDigest2); resp.Code != http.StatusOK {
		t.Fatalf("web report returned %d: %s", resp.Code, resp.Body.String())
	}
	if open := forgeAPI.openPulls(); len(open) != 2 {
		t.Fatalf("expected 2 open sibling PRs, got %+v", open)
	}
	var frontPR fakePullRequest
	for _, pull := range forgeAPI.openPulls() {
		if pull.sourceBranch == "wepwawet/promote-front" {
			frontPR = pull
		}
	}
	if frontPR.baseCommitHash != m0 {
		t.Fatalf("initial front PR base = %q, want %q", frontPR.baseCommitHash, m0)
	}

	// Operator merges the app PR; deployment main advances to M1 and is accepted.
	m1 := strings.Repeat("b", 40)
	docM1 := releaseGroupDeployment("manual", false, d1, d0)
	forgeAPI.branches[forgeKey(5, "main")] = m1
	forgeAPI.files[forgeKey(5, m1)+":deployment.yaml"] = docM1
	for i := range forgeAPI.pulls {
		if forgeAPI.pulls[i].sourceBranch == "wepwawet/promote-app" {
			forgeAPI.pulls[i].status = forge.PullRequestStatusMerged
		}
	}
	if resp := submit(t, handler, childToken.Value, m1); resp.Code != http.StatusOK {
		t.Fatalf("M1 revision acceptance returned %d: %s", resp.Code, resp.Body.String())
	}

	// The sibling front promotion must have been refreshed onto M1: old PR
	// discarded, branch recreated from M1, and its deployment.yaml preserves
	// app's merged digest while changing only front's digest.
	open := forgeAPI.openPulls()
	if len(open) != 1 || open[0].sourceBranch != "wepwawet/promote-front" ||
		open[0].baseCommitHash != m1 || open[0].id == frontPR.id {
		t.Fatalf("open PRs after sibling merge = %+v, want refreshed front PR based on %s", open, m1)
	}
	wantFrontDoc := releaseGroupDeployment("manual", false, d1, d2)
	gotFrontDoc := forgeAPI.files[forgeKey(5, "wepwawet/promote-front")+":deployment.yaml"]
	if !bytes.Equal(gotFrontDoc, wantFrontDoc) {
		t.Fatalf("refreshed front branch document:\n%s\nwant:\n%s", gotFrontDoc, wantFrontDoc)
	}
	states := artifactStates(t, database, "nostreka-proof")
	if app := states["app@"+source1]; app.PromotionState != store.PromotionCurrent {
		t.Fatalf("merged app artifact = %+v, want current", app)
	}
	if front := states["front@"+source1]; front.PromotionState != store.PromotionOpen ||
		!front.PullRequestNumber.Valid || front.PullRequestNumber.Int64 != open[0].number {
		t.Fatalf("refreshed front artifact = %+v, want open PR #%d", front, open[0].number)
	}

	// Calling ReconcilePromotions again when main has not moved is a quiet no-op.
	beforeCreated := forgeAPI.createdBranches
	beforeDiscarded := forgeAPI.discardedPulls
	if err := srv.ReconcilePromotions(context.Background()); err != nil {
		t.Fatalf("steady-state ReconcilePromotions: %v", err)
	}
	if forgeAPI.createdBranches != beforeCreated || forgeAPI.discardedPulls != beforeDiscarded {
		t.Fatalf("steady-state reconcile recreated branches=%d->%d discarded=%d->%d",
			beforeCreated, forgeAPI.createdBranches, beforeDiscarded, forgeAPI.discardedPulls)
	}

	// If main advances again before a newer front report arrives, updating the
	// promotion starts from M2 so its diff still changes only front's pin.
	m2 := strings.Repeat("c", 40)
	docM2 := releaseGroupDeployment("manual", false, d3, d0)
	forgeAPI.branches[forgeKey(5, "main")] = m2
	forgeAPI.files[forgeKey(5, m2)+":deployment.yaml"] = docM2
	source2 := strings.Repeat("2", 40)
	if resp := reportArtifact(t, handler, productToken.Value, source2, webPackage, artifactDigest3); resp.Code != http.StatusOK {
		t.Fatalf("web report on M2 returned %d: %s", resp.Code, resp.Body.String())
	}
	open = forgeAPI.openPulls()
	if len(open) != 1 || open[0].sourceBranch != "wepwawet/promote-front" || open[0].baseCommitHash != m2 {
		t.Fatalf("open PRs after M2 front update = %+v, want base=%s", open, m2)
	}
	wantFrontDocM2 := releaseGroupDeployment("manual", false, d3, d3)
	if got := forgeAPI.files[forgeKey(5, "wepwawet/promote-front")+":deployment.yaml"]; !bytes.Equal(got, wantFrontDocM2) {
		t.Fatalf("M2 front branch document:\n%s\nwant:\n%s", got, wantFrontDocM2)
	}
}

// Catches: status keeping discarded or removed-service promotions as
// promotion=open, reopening a human-discarded PR on reconcile, or printing
// OneDev's internal pull request id instead of its project-scoped #number and
// link (wepwawet#9w1f).
func TestReconcilePromotionsHandlesDiscardedRemovedAndTruePRNumbers(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "wepwawet.db")
	t.Setenv("WEPWAWET_DATABASE", dbPath)
	database, err := store.Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()

	productToken, err := token.New()
	if err != nil {
		t.Fatal(err)
	}
	product := bindProduct(t, database, "nostreka/proof", 4, productToken)
	childToken, err := token.New()
	if err != nil {
		t.Fatal(err)
	}
	child := bindDeployment(t, database, "nostreka-proof", "nostreka/proof/deployment", 5, childToken)

	d0 := strings.Repeat("0", 64)
	apiPackage := "git.example.com/nostreka/proof/api"
	webPackage := "git.example.com/nostreka/proof/web"
	m0 := strings.Repeat("a", 40)
	forgeAPI := &fakeForge{
		packages: map[string]bool{
			fmt.Sprintf("%s:%s:sha256:%s", product.ProjectPath, "api", d0):       true,
			fmt.Sprintf("%s:%s:sha256:%s", product.ProjectPath, "web", d0):       true,
			fmt.Sprintf("%s:%s:%s", product.ProjectPath, "api", artifactDigest1): true,
			fmt.Sprintf("%s:%s:%s", product.ProjectPath, "web", artifactDigest2): true,
		},
		branches: map[string]string{forgeKey(5, "main"): m0},
		files: map[string][]byte{
			forgeKey(5, m0) + ":deployment.yaml": releaseGroupDeployment("manual", false, d0, d0),
		},
	}
	srv := server.New(database, forgeAPI, &fakeAuthority{},
		slog.New(slog.NewTextHandler(io.Discard, nil)))
	handler := srv.Handler()

	// Accept initial revision M0 with both app and front.
	if resp := submit(t, handler, childToken.Value, m0); resp.Code != http.StatusOK {
		t.Fatalf("M0 submit returned %d: %s", resp.Code, resp.Body.String())
	}

	// Open promotion PRs for app (#1, internal id 401) and front (#2, internal id 402).
	source1 := strings.Repeat("1", 40)
	if resp := reportArtifact(t, handler, productToken.Value, source1, apiPackage, artifactDigest1); resp.Code != http.StatusOK {
		t.Fatalf("api report returned %d: %s", resp.Code, resp.Body.String())
	}
	if resp := reportArtifact(t, handler, productToken.Value, source1, webPackage, artifactDigest2); resp.Code != http.StatusOK {
		t.Fatalf("web report returned %d: %s", resp.Code, resp.Body.String())
	}

	// Simulate a legacy row whose pull_request_number was never populated (pre-091),
	// and a human discarding app's PR (#1, internal id 401) on OneDev.
	legacy, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := legacy.Exec(`UPDATE product_artifacts SET pull_request_number = NULL WHERE service = 'app'`); err != nil {
		legacy.Close()
		t.Fatal(err)
	}
	legacy.Close()
	for i := range forgeAPI.pulls {
		if forgeAPI.pulls[i].sourceBranch == "wepwawet/promote-app" {
			forgeAPI.pulls[i].status = forge.PullRequestStatusDiscarded
		}
	}

	// Accept a new revision M1 that removes the front service altogether.
	m1 := strings.Repeat("b", 40)
	forgeAPI.branches[forgeKey(5, "main")] = m1
	forgeAPI.files[forgeKey(5, m1)+":deployment.yaml"] = artifactDeployment("manual", d0)
	if resp := submit(t, handler, childToken.Value, m1); resp.Code != http.StatusOK {
		t.Fatalf("M1 submit removing front returned %d: %s", resp.Code, resp.Body.String())
	}

	// Run promotion reconciliation: discarded app PR must become discarded (not
	// reopened!) and backfill its true project-scoped number #1.
	if err := srv.ReconcilePromotions(context.Background()); err != nil {
		t.Fatalf("ReconcilePromotions: %v", err)
	}
	states := artifactStates(t, database, "nostreka-proof")
	appRow := states["app@"+source1]
	if appRow.PromotionState != store.PromotionDiscarded || !appRow.PullRequestNumber.Valid ||
		appRow.PullRequestNumber.Int64 != 1 {
		t.Fatalf("discarded app row = %+v, want promotion=discarded PR #1", appRow)
	}
	frontRow := states["front@"+source1]
	if frontRow.PromotionState != store.PromotionSuperseded || !frontRow.PullRequestNumber.Valid ||
		frontRow.PullRequestNumber.Int64 != 2 {
		t.Fatalf("removed-service front row = %+v, want promotion=superseded PR #2", frontRow)
	}
	if len(forgeAPI.pulls) != 2 {
		t.Fatalf("reconciliation unexpectedly opened a replacement PR for discarded/removed promotions: %+v", forgeAPI.pulls)
	}

	// CLI status must report true project-scoped references (#1, #2) and links,
	// never OneDev's internal ids (401, 402), and no promotion=open.
	var status bytes.Buffer
	if code := cli.Run([]string{"status", "--deployment", "nostreka-proof"}, &status, io.Discard); code != 0 {
		t.Fatalf("status exit %d", code)
	}
	out := status.String()
	if strings.Contains(out, "promotion=open") {
		t.Fatalf("stale promotion=open remained in status:\n%s", out)
	}
	if strings.Contains(out, "pull_request=401") || strings.Contains(out, "pull_request=402") {
		t.Fatalf("internal OneDev PR id leaked into status:\n%s", out)
	}
	if !strings.Contains(out, "promotion=discarded deployment_repository=nostreka/proof/deployment service=app release_group=absent pull_request=#1 pull_request_url=https://git.example.com/nostreka/proof/deployment/~pulls/1") {
		t.Fatalf("missing discarded app PR #1 line in status:\n%s", out)
	}
	if !strings.Contains(out, "promotion=superseded deployment_repository=nostreka/proof/deployment service=front release_group=absent pull_request=#2 pull_request_url=https://git.example.com/nostreka/proof/deployment/~pulls/2") {
		t.Fatalf("missing removed front PR #2 line in status:\n%s", out)
	}

	// Scoped repository status view must also expose true PR numbers and links.
	req := httptest.NewRequest(http.MethodGet, "/api/v1/views/status", nil)
	req.Header.Set("Authorization", "Bearer "+productToken.Value)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("scoped status view returned %d: %s", rec.Code, rec.Body.String())
	}
	viewBody := rec.Body.String()
	for _, id := range []string{"401", "402"} {
		// A timestamp can contain the same digits; look only at pull request fields.
		if strings.Contains(viewBody, `"pull_request":`+id) || strings.Contains(viewBody, "#"+id) || strings.Contains(viewBody, "~pulls/"+id) {
			t.Fatalf("internal OneDev PR id leaked into scoped status view: %s", viewBody)
		}
	}
	if !strings.Contains(viewBody, `"pull_request":1`) ||
		!strings.Contains(viewBody, `"pull_request_ref":"#1"`) ||
		!strings.Contains(viewBody, `"pull_request_url":"https://git.example.com/`+child.ProjectPath+`/~pulls/1"`) {
		t.Fatalf("scoped status view missing true PR #1 ref/link: %s", viewBody)
	}
}

// Catches: periodic ReconcilePromotions mutating OneDev, re-polling already-known
// merged rows, erasing historical pull_request_id on 404, discarding unmanaged
// PRs or open PRs after a BranchHead read error, refreshing on a non-promotion
// commit, downgrading a moved service pin or escalating manual->auto-merge on
// sibling refresh, racing with revision acceptance, or using stale main between
// consecutive members of one multi-artifact report after instant auto-merge.
func TestPromotionSafetyGuards(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "wepwawet.db")
	t.Setenv("WEPWAWET_DATABASE", dbPath)
	database, err := store.Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()

	productToken, err := token.New()
	if err != nil {
		t.Fatal(err)
	}
	product := bindProduct(t, database, "nostreka/proof", 4, productToken)
	childToken, err := token.New()
	if err != nil {
		t.Fatal(err)
	}
	child := bindDeployment(t, database, "nostreka-proof", "nostreka/proof/deployment", 5, childToken)

	d0 := strings.Repeat("0", 64)
	d1 := strings.TrimPrefix(artifactDigest1, "sha256:")
	d2 := strings.TrimPrefix(artifactDigest2, "sha256:")
	d3 := strings.TrimPrefix(artifactDigest3, "sha256:")
	apiPackage := "git.example.com/nostreka/proof/api"
	webPackage := "git.example.com/nostreka/proof/web"

	m0 := strings.Repeat("a", 40)
	forgeAPI := &fakeForge{
		packages: map[string]bool{
			fmt.Sprintf("%s:%s:sha256:%s", product.ProjectPath, "api", d0):       true,
			fmt.Sprintf("%s:%s:sha256:%s", product.ProjectPath, "web", d0):       true,
			fmt.Sprintf("%s:%s:%s", product.ProjectPath, "api", artifactDigest1): true,
			fmt.Sprintf("%s:%s:%s", product.ProjectPath, "api", artifactDigest2): true,
			fmt.Sprintf("%s:%s:%s", product.ProjectPath, "api", artifactDigest3): true,
			fmt.Sprintf("%s:%s:%s", product.ProjectPath, "web", artifactDigest1): true,
			fmt.Sprintf("%s:%s:%s", product.ProjectPath, "web", artifactDigest2): true,
			fmt.Sprintf("%s:%s:%s", product.ProjectPath, "web", artifactDigest3): true,
		},
		branches: map[string]string{forgeKey(5, "main"): m0},
		files: map[string][]byte{
			forgeKey(5, m0) + ":deployment.yaml": releaseGroupDeployment("manual", false, d0, d0),
		},
	}
	srv := server.New(database, forgeAPI, &fakeAuthority{},
		slog.New(slog.NewTextHandler(io.Discard, nil)))
	handler := srv.Handler()

	// 1. Refuse to mutate or discard an unknown/unmanaged open PR.
	forgeAPI.pulls = append(forgeAPI.pulls, fakePullRequest{
		id: 999, number: 99, status: forge.PullRequestStatusOpen, projectID: 5,
		sourceBranch: "wepwawet/promote-app", targetBranch: "main", baseCommitHash: m0,
	})
	forgeAPI.branches[forgeKey(5, "wepwawet/promote-app")] = m0
	forgeAPI.files[forgeKey(5, "wepwawet/promote-app")+":deployment.yaml"] = releaseGroupDeployment("manual", false, d0, d0)
	s0 := strings.Repeat("0", 40)
	if resp := reportArtifact(t, handler, productToken.Value, s0, apiPackage, artifactDigest1); resp.Code != http.StatusBadGateway {
		t.Fatalf("unmanaged open PR returned %d, want 502 refusal: %s", resp.Code, resp.Body.String())
	}
	if forgeAPI.discardedPulls != 0 || forgeAPI.deletedBranches != 0 || len(forgeAPI.edits) != 0 {
		t.Fatalf("unmanaged open PR was mutated: discarded=%d deleted=%d edits=%d",
			forgeAPI.discardedPulls, forgeAPI.deletedBranches, len(forgeAPI.edits))
	}
	forgeAPI.pulls = nil
	delete(forgeAPI.branches, forgeKey(5, "wepwawet/promote-app"))
	delete(forgeAPI.files, forgeKey(5, "wepwawet/promote-app")+":deployment.yaml")

	// Open two managed manual promotions on M0 (app -> d1, front -> d2).
	s1 := strings.Repeat("1", 40)
	if resp := reportArtifact(t, handler, productToken.Value, s1, apiPackage, artifactDigest1); resp.Code != http.StatusOK {
		t.Fatalf("api report returned %d: %s", resp.Code, resp.Body.String())
	}
	if resp := reportArtifact(t, handler, productToken.Value, s1, webPackage, artifactDigest2); resp.Code != http.StatusOK {
		t.Fatalf("web report returned %d: %s", resp.Code, resp.Body.String())
	}

	// 2. BranchHead transient error must NOT discard the open PR or delete the branch.
	forgeAPI.branchHeadErrors = map[string]error{
		forgeKey(5, "wepwawet/promote-app"): errors.New("temporary forge error"),
	}
	s1b := strings.Repeat("2", 40)
	if resp := reportArtifact(t, handler, productToken.Value, s1b, apiPackage, artifactDigest2); resp.Code != http.StatusBadGateway {
		t.Fatalf("BranchHead error returned %d, want 502", resp.Code)
	}
	if forgeAPI.discardedPulls != 0 || forgeAPI.deletedBranches != 0 {
		t.Fatalf("BranchHead error mutated PR/branch: discarded=%d deleted=%d",
			forgeAPI.discardedPulls, forgeAPI.deletedBranches)
	}
	forgeAPI.branchHeadErrors = nil

	// 3. ReconcilePromotions is strictly read-only on OneDev even when main moves.
	mManual := strings.Repeat("b", 40)
	docManual := bytes.Replace(releaseGroupDeployment("manual", false, d0, d0),
		[]byte("  app:\n"), []byte("  app:\n    restart: unless-stopped\n"), 1)
	forgeAPI.branches[forgeKey(5, "main")] = mManual
	forgeAPI.files[forgeKey(5, mManual)+":deployment.yaml"] = docManual
	beforeCreated, beforeDiscarded, beforeEdits := forgeAPI.createdBranches, forgeAPI.discardedPulls, len(forgeAPI.edits)
	if err := srv.ReconcilePromotions(context.Background()); err != nil {
		t.Fatalf("read-only ReconcilePromotions: %v", err)
	}
	if forgeAPI.createdBranches != beforeCreated || forgeAPI.discardedPulls != beforeDiscarded ||
		len(forgeAPI.edits) != beforeEdits {
		t.Fatalf("periodic ReconcilePromotions mutated OneDev: created=%d->%d discarded=%d->%d edits=%d->%d",
			beforeCreated, forgeAPI.createdBranches, beforeDiscarded, forgeAPI.discardedPulls, beforeEdits, len(forgeAPI.edits))
	}

	// 4. Accepting a non-promotion manual commit on main does NOT refresh open PRs.
	if resp := submit(t, handler, childToken.Value, mManual); resp.Code != http.StatusOK {
		t.Fatalf("manual revision submit returned %d: %s", resp.Code, resp.Body.String())
	}
	if forgeAPI.discardedPulls != beforeDiscarded || forgeAPI.createdBranches != beforeCreated {
		t.Fatalf("non-promotion commit triggered sibling refresh: created=%d->%d discarded=%d->%d",
			beforeCreated, forgeAPI.createdBranches, beforeDiscarded, forgeAPI.discardedPulls)
	}

	// 5. On sibling merge: if front's pin ALSO moved on main (d0 -> d3), sibling
	// refresh must skip front to prevent downgrading d3 back to d2.
	mDowngradeGuard := strings.Repeat("c", 40)
	forgeAPI.branches[forgeKey(5, "main")] = mDowngradeGuard
	forgeAPI.files[forgeKey(5, mDowngradeGuard)+":deployment.yaml"] = releaseGroupDeployment("automatic", false, d1, d3)
	for i := range forgeAPI.pulls {
		if forgeAPI.pulls[i].sourceBranch == "wepwawet/promote-app" {
			forgeAPI.pulls[i].status = forge.PullRequestStatusMerged
		}
	}
	if resp := submit(t, handler, childToken.Value, mDowngradeGuard); resp.Code != http.StatusOK {
		t.Fatalf("mDowngradeGuard submit returned %d: %s", resp.Code, resp.Body.String())
	}
	if forgeAPI.discardedPulls != beforeDiscarded {
		t.Fatalf("sibling refresh downgraded front despite pin moving from d0 to d3 (discarded=%d)", forgeAPI.discardedPulls)
	}

	// 6. When a manual PR IS refreshed after a sibling merges and main switched
	// policy to automatic, sibling refresh must NOT escalate manual->auto-merge.
	mAutoBase := strings.Repeat("d", 40)
	forgeAPI.branches[forgeKey(5, "main")] = mAutoBase
	forgeAPI.files[forgeKey(5, mAutoBase)+":deployment.yaml"] = releaseGroupDeployment("manual", false, d1, d3)
	s2 := strings.Repeat("3", 40)
	if resp := reportArtifact(t, handler, productToken.Value, s2, apiPackage, artifactDigest2); resp.Code != http.StatusOK {
		t.Fatalf("api report on mAutoBase returned %d: %s", resp.Code, resp.Body.String())
	}
	if resp := reportArtifact(t, handler, productToken.Value, s2, webPackage, artifactDigest1); resp.Code != http.StatusOK {
		t.Fatalf("web report on mAutoBase returned %d: %s", resp.Code, resp.Body.String())
	}
	mAutoSwitch := strings.Repeat("e", 40)
	forgeAPI.branches[forgeKey(5, "main")] = mAutoSwitch
	// Policy changes to automatic on main when app (d2) lands; front stays at d3.
	forgeAPI.files[forgeKey(5, mAutoSwitch)+":deployment.yaml"] = releaseGroupDeployment("automatic", false, d2, d3)
	for i := range forgeAPI.pulls {
		if forgeAPI.pulls[i].sourceBranch == "wepwawet/promote-app" {
			forgeAPI.pulls[i].status = forge.PullRequestStatusMerged
		}
	}
	autoBefore := len(forgeAPI.autoMergeEnabled)
	if resp := submit(t, handler, childToken.Value, mAutoSwitch); resp.Code != http.StatusOK {
		t.Fatalf("mAutoSwitch submit returned %d: %s", resp.Code, resp.Body.String())
	}
	if len(forgeAPI.autoMergeEnabled) != autoBefore+1 || forgeAPI.autoMergeEnabled[autoBefore] {
		t.Fatalf("sibling refresh escalated manual promotion to auto-merge: %v", forgeAPI.autoMergeEnabled[autoBefore:])
	}

	// 7. Known merged row with pull_request_number is NOT re-polled; 404 preserves
	// historical pull_request_id; conditional DB update does not race with current.
	mergedArt, _, err := database.RecordArtifact(product.ID, strings.Repeat("4", 40), apiPackage, artifactDigest3)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := database.SetArtifactPromotion(mergedArt.ID, child.ID, "", "app",
		store.PromotionMerged, "", &store.PullRequestRef{ID: 777, Number: 77}); err != nil {
		t.Fatal(err)
	}
	missingArt, _, err := database.RecordArtifact(product.ID, strings.Repeat("5", 40), webPackage, artifactDigest3)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := database.SetArtifactPromotion(missingArt.ID, child.ID, "", "front",
		store.PromotionSuperseded, "", &store.PullRequestRef{ID: 888, Number: 0}); err != nil {
		t.Fatal(err)
	}
	forgeAPI.pullByIDLookups = map[int64]int{}
	if err := srv.ReconcilePromotions(context.Background()); err != nil {
		t.Fatalf("ReconcilePromotions (merged+404): %v", err)
	}
	if forgeAPI.pullByIDLookups[777] != 0 {
		t.Fatalf("already-numbered merged PR 777 was re-polled %d times", forgeAPI.pullByIDLookups[777])
	}
	if forgeAPI.pullByIDLookups[888] != 1 {
		t.Fatalf("historical 404 PR 888 lookups = %d, want 1", forgeAPI.pullByIDLookups[888])
	}
	// Second pass must not keep polling known-404 historical PR 888, and its
	// pull_request_id must remain preserved in DB.
	if err := srv.ReconcilePromotions(context.Background()); err != nil {
		t.Fatalf("second ReconcilePromotions: %v", err)
	}
	if forgeAPI.pullByIDLookups[888] != 1 {
		t.Fatalf("known-404 historical PR 888 was re-polled (%d lookups)", forgeAPI.pullByIDLookups[888])
	}
	if row := artifactStates(t, database, "nostreka-proof")["front@"+strings.Repeat("5", 40)]; !row.PullRequestID.Valid || row.PullRequestID.Int64 != 888 {
		t.Fatalf("historical 404 pull_request_id was erased: %+v", row)
	}
	// Conditional update must not overwrite a row already moved to current.
	stale := store.PromotionPull{ID: 401, RepositoryID: product.ID, DeploymentRepositoryID: child.ID, Active: true}
	if err := database.ReconcilePromotionPull(stale, 0, store.PromotionDiscarded); err != nil {
		t.Fatal(err)
	}
	if row := artifactStates(t, database, "nostreka-proof")["app@"+s2]; row.PromotionState != store.PromotionCurrent {
		t.Fatalf("stale observation modified current promotion: %v", row.PromotionState)
	}

	// 8. Multi-artifact report with fast auto-merge refreshes main between member 1 and member 2.
	mFast0 := strings.Repeat("f", 40)
	mFast1 := strings.Repeat("7", 40)
	forgeAPI.branches[forgeKey(5, "main")] = mFast0
	forgeAPI.files[forgeKey(5, mFast0)+":deployment.yaml"] = releaseGroupDeployment("automatic", false, d0, d0)
	forgeAPI.pulls = nil
	delete(forgeAPI.branches, forgeKey(5, "wepwawet/promote-app"))
	delete(forgeAPI.branches, forgeKey(5, "wepwawet/promote-front"))
	forgeAPI.autoMergeInstant = true
	forgeAPI.onInstantMerge = func(pull fakePullRequest) (string, []byte) {
		if pull.sourceBranch == "wepwawet/promote-app" {
			return mFast1, releaseGroupDeployment("automatic", false, d1, d0)
		}
		return "", nil
	}
	sFast := strings.Repeat("6", 40)
	if resp := reportRelease(t, handler, productToken.Value, sFast,
		reportedMember{apiPackage, artifactDigest1},
		reportedMember{webPackage, artifactDigest2}); resp.Code != http.StatusOK {
		t.Fatalf("fast multi-artifact report returned %d: %s", resp.Code, resp.Body.String())
	}
	var frontFast fakePullRequest
	for _, pull := range forgeAPI.pulls {
		if pull.sourceBranch == "wepwawet/promote-front" {
			frontFast = pull
		}
	}
	if frontFast.baseCommitHash != mFast1 {
		t.Fatalf("second member after instant auto-merge used stale base %q, want %q", frontFast.baseCommitHash, mFast1)
	}
	wantFastFront := releaseGroupDeployment("automatic", false, d1, d2)
	if got := forgeAPI.files[forgeKey(5, "wepwawet/promote-front")+":deployment.yaml"]; !bytes.Equal(got, wantFastFront) {
		t.Fatalf("second member branch document did not include first member's fast merge:\n%s", got)
	}
}
