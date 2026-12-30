package forge

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// gitHubActionsApp is the ID of the GitHub Actions app. A required check bound
// to it cannot be satisfied by a status another token reports.
const gitHubActionsApp = 15368

// GitHubWorkflowPath is the workflow a deployment repository is created with.
const GitHubWorkflowPath = ".github/workflows/deployment.yml"

// GitHub talks to github.com and its container registry. Repositories are
// addressed by ID, so a rename does not break a binding.
type GitHub struct {
	APIURL      string
	RegistryURL string
	Token       string
	HTTP        *http.Client
}

// NewGitHub returns a client with a bounded HTTP timeout.
func NewGitHub(token string) *GitHub {
	return &GitHub{
		APIURL:      "https://api.github.com",
		RegistryURL: "https://ghcr.io",
		Token:       token,
		HTTP:        &http.Client{Timeout: 30 * time.Second},
	}
}

type gitHubRepository struct {
	ID            int64  `json:"id"`
	FullName      string `json:"full_name"`
	DefaultBranch string `json:"default_branch"`
	Owner         struct {
		Login string `json:"login"`
		Type  string `json:"type"`
	} `json:"owner"`
}

func repositoryPath(projectID int64, format string, args ...any) string {
	return fmt.Sprintf("/repositories/%d", projectID) + fmt.Sprintf(format, args...)
}

// ProjectID resolves "owner/name" to the repository's stable ID. GitHub
// redirects a former name, but images live below the current one, so a former
// name counts as absent.
func (g *GitHub) ProjectID(ctx context.Context, path string) (int64, error) {
	var repository gitHubRepository
	if err := g.call(ctx, http.MethodGet, "/repos/"+path, nil, &repository); err != nil {
		return 0, err
	}
	if !strings.EqualFold(repository.FullName, path) {
		return 0, fmt.Errorf("%w: %s is now called %s", ErrNotFound, path, repository.FullName)
	}
	return repository.ID, nil
}

func (g *GitHub) repository(ctx context.Context, projectID int64) (gitHubRepository, error) {
	var repository gitHubRepository
	err := g.call(ctx, http.MethodGet, repositoryPath(projectID, ""), nil, &repository)
	return repository, err
}

func (g *GitHub) DefaultBranch(ctx context.Context, projectID int64) (string, error) {
	repository, err := g.repository(ctx, projectID)
	return repository.DefaultBranch, err
}

func (g *GitHub) BranchHead(ctx context.Context, projectID int64, branch string) (string, error) {
	var ref struct {
		Object struct {
			SHA string `json:"sha"`
		} `json:"object"`
	}
	err := g.call(ctx, http.MethodGet, repositoryPath(projectID, "/git/ref/heads/%s", branch), nil, &ref)
	return ref.Object.SHA, err
}

func (g *GitHub) File(ctx context.Context, projectID int64, revision, path string) ([]byte, error) {
	content, _, err := g.file(ctx, projectID, revision, path)
	return content, err
}

func (g *GitHub) file(ctx context.Context, projectID int64, revision, path string) (content []byte, blob string, err error) {
	var file struct {
		Type     string `json:"type"`
		Encoding string `json:"encoding"`
		Content  string `json:"content"`
		SHA      string `json:"sha"`
	}
	if err := g.call(ctx, http.MethodGet, repositoryPath(projectID, "/contents/%s?ref=%s", path,
		url.QueryEscape(revision)), nil, &file); err != nil {
		return nil, "", err
	}
	// GitHub leaves out the content of files over 1 MB.
	if file.Type != "file" || file.Encoding != "base64" {
		return nil, "", fmt.Errorf("forge: %s is not a file GitHub returns whole", path)
	}
	content, err = base64.StdEncoding.DecodeString(strings.ReplaceAll(file.Content, "\n", ""))
	return content, file.SHA, err
}

type gitHubCommit struct {
	SHA    string `json:"sha"`
	Commit struct {
		Message string `json:"message"`
	} `json:"commit"`
	Author *struct {
		ID int64 `json:"id"`
	} `json:"author"`
	Parents []struct {
		SHA string `json:"sha"`
	} `json:"parents"`
	Files []struct {
		Filename         string `json:"filename"`
		PreviousFilename string `json:"previous_filename"`
	} `json:"files"`
}

func (g *GitHub) commit(ctx context.Context, projectID int64, sha string) (gitHubCommit, error) {
	var commit gitHubCommit
	if err := g.call(ctx, http.MethodGet, repositoryPath(projectID, "/commits/%s", sha), nil, &commit); err != nil {
		return commit, err
	}
	if !strings.EqualFold(commit.SHA, sha) {
		return commit, fmt.Errorf("forge: repository %d returned another commit than %s", projectID, sha)
	}
	return commit, nil
}

func (g *GitHub) Parents(ctx context.Context, projectID int64, sha string) ([]string, error) {
	commit, err := g.commit(ctx, projectID, sha)
	if err != nil {
		return nil, err
	}
	parents := make([]string, 0, len(commit.Parents))
	for _, parent := range commit.Parents {
		parents = append(parents, parent.SHA)
	}
	return parents, nil
}

type gitHubComparison struct {
	MergeBase struct {
		SHA string `json:"sha"`
	} `json:"merge_base_commit"`
	TotalCommits int            `json:"total_commits"`
	Commits      []gitHubCommit `json:"commits"`
}

// compare describes the commits head has and base does not.
func (g *GitHub) compare(ctx context.Context, projectID int64, base, head string) (gitHubComparison, error) {
	var comparison gitHubComparison
	err := g.call(ctx, http.MethodGet, repositoryPath(projectID, "/compare/%s...%s?per_page=100",
		url.PathEscape(base), url.PathEscape(head)), nil, &comparison)
	return comparison, err
}

func (g *GitHub) Contains(ctx context.Context, projectID int64, revision, commit string) (bool, error) {
	if strings.EqualFold(revision, commit) {
		return true, nil
	}
	comparison, err := g.compare(ctx, projectID, commit, revision)
	return err == nil && strings.EqualFold(comparison.MergeBase.SHA, commit), err
}

// PackageDigest reports whether digest exists at this product's package path.
// That says nothing about its origin, because every repository of an owner
// shares one registry namespace; see ActionsRun. credential is the registry
// login "user:token", or empty for public packages.
func (g *GitHub) PackageDigest(ctx context.Context, projectPath, packageName, digest, credential string) (bool, error) {
	image := projectPath + "/" + packageName
	query := url.Values{"service": {"ghcr.io"}, "scope": {"repository:" + image + ":pull"}}
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, g.RegistryURL+"/token?"+query.Encode(), nil)
	if err != nil {
		return false, err
	}
	if user, token, ok := strings.Cut(credential, ":"); ok {
		request.SetBasicAuth(user, token)
	}
	var access struct {
		Token string `json:"token"`
	}
	if err := g.do(request, &access); err != nil {
		return false, err
	}
	request, err = http.NewRequestWithContext(ctx, http.MethodHead,
		g.RegistryURL+"/v2/"+image+"/manifests/"+digest, nil)
	if err != nil {
		return false, err
	}
	request.Header.Set("Authorization", "Bearer "+access.Token)
	request.Header.Set("Accept", manifestTypes)
	err = g.do(request, nil)
	if errors.Is(err, ErrNotFound) {
		return false, nil
	}
	return err == nil, err
}

// SuccessfulBuild accepts one successful job of a push run, because the job
// that publishes is still running and its run has no result yet.
func (g *GitHub) SuccessfulBuild(ctx context.Context, projectPath, branch, commit string) (bool, error) {
	query := url.Values{"head_sha": {commit}, "branch": {branch}, "event": {"push"}, "per_page": {"100"}}
	var runs struct {
		Runs []struct {
			ID int64 `json:"id"`
		} `json:"workflow_runs"`
	}
	if err := g.call(ctx, http.MethodGet, "/repos/"+projectPath+"/actions/runs?"+query.Encode(), nil, &runs); err != nil {
		return false, err
	}
	for _, run := range runs.Runs {
		var jobs struct {
			Jobs []struct {
				Conclusion string `json:"conclusion"`
			} `json:"jobs"`
		}
		if err := g.call(ctx, http.MethodGet,
			fmt.Sprintf("/repos/%s/actions/runs/%d/jobs?per_page=100", projectPath, run.ID), nil, &jobs); err != nil {
			return false, err
		}
		for _, job := range jobs.Jobs {
			if job.Conclusion == "success" {
				return true, nil
			}
		}
	}
	return false, nil
}

func (g *GitHub) CreateBranch(ctx context.Context, projectID int64, branch, revision string) error {
	return g.call(ctx, http.MethodPost, repositoryPath(projectID, "/git/refs"),
		map[string]string{"ref": "refs/heads/" + branch, "sha": revision}, nil)
}

// DeleteBranch removes a promotion branch. Missing is the desired state.
func (g *GitHub) DeleteBranch(ctx context.Context, projectID int64, branch string) error {
	if _, err := g.BranchHead(ctx, projectID, branch); errors.Is(err, ErrNotFound) {
		return nil
	} else if err != nil {
		return err
	}
	return g.call(ctx, http.MethodDelete, repositoryPath(projectID, "/git/refs/heads/%s", branch), nil, nil)
}

func (g *GitHub) PutFile(ctx context.Context, projectID int64, branch, path, message string, content []byte) error {
	body := map[string]string{
		"message": message, "branch": branch, "content": base64.StdEncoding.EncodeToString(content),
	}
	// GitHub replaces a file only when told which version it replaces.
	_, blob, err := g.file(ctx, projectID, branch, path)
	if err == nil {
		body["sha"] = blob
	} else if !errors.Is(err, ErrNotFound) {
		return err
	}
	return g.call(ctx, http.MethodPut, repositoryPath(projectID, "/contents/%s", path), body, nil)
}

type gitHubPull struct {
	NodeID    string          `json:"node_id"`
	Number    int64           `json:"number"`
	State     string          `json:"state"`
	MergedAt  *string         `json:"merged_at"`
	Draft     bool            `json:"draft"`
	Title     string          `json:"title"`
	Body      string          `json:"body"`
	AutoMerge json.RawMessage `json:"auto_merge"`
	User      struct {
		ID int64 `json:"id"`
	} `json:"user"`
	Head gitHubPullSide `json:"head"`
	Base gitHubPullSide `json:"base"`
}

type gitHubPullSide struct {
	Ref  string            `json:"ref"`
	SHA  string            `json:"sha"`
	Repo *gitHubRepository `json:"repo"` // null when a fork is gone
}

func (g *GitHub) pull(ctx context.Context, projectID, number int64) (gitHubPull, error) {
	var pull gitHubPull
	err := g.call(ctx, http.MethodGet, repositoryPath(projectID, "/pulls/%d", number), nil, &pull)
	return pull, err
}

// describe converts a pull request and, while it is open, finds where its
// branch left the target. The base in GitHub's answer follows the target.
func (g *GitHub) describe(ctx context.Context, projectID int64, raw gitHubPull) (PullRequest, error) {
	pull := PullRequest{
		ID: raw.Number, Number: raw.Number, SubmitterID: raw.User.ID, WorkInProgress: raw.Draft,
		Status: PullRequestStatusOpen, SourceBranch: raw.Head.Ref, TargetBranch: raw.Base.Ref,
	}
	if raw.Head.Repo != nil {
		pull.SourceProjectID = raw.Head.Repo.ID
	}
	if raw.Base.Repo != nil {
		pull.TargetProjectID = raw.Base.Repo.ID
	}
	pull.AutoMerge.Enabled = len(raw.AutoMerge) > 0 && string(raw.AutoMerge) != "null"
	switch {
	case raw.MergedAt != nil:
		pull.Status = PullRequestStatusMerged
		return pull, nil
	case raw.State != "open":
		pull.Status = PullRequestStatusDiscarded
		return pull, nil
	case pull.SourceProjectID != pull.TargetProjectID:
		return pull, nil
	}
	comparison, err := g.compare(ctx, projectID, raw.Base.Ref, raw.Head.SHA)
	if err != nil {
		return PullRequest{}, err
	}
	pull.BaseCommitHash = comparison.MergeBase.SHA
	return pull, nil
}

func (g *GitHub) PullRequest(ctx context.Context, projectID int64, projectPath, sourceBranch, targetBranch string) (PullRequest, bool, error) {
	owner, _, _ := strings.Cut(projectPath, "/")
	query := url.Values{"state": {"open"}, "head": {owner + ":" + sourceBranch}, "base": {targetBranch}}
	var pulls []gitHubPull
	if err := g.call(ctx, http.MethodGet, repositoryPath(projectID, "/pulls?%s", query.Encode()), nil, &pulls); err != nil {
		return PullRequest{}, false, err
	}
	for _, raw := range pulls {
		if raw.Head.Repo == nil || raw.Head.Repo.ID != projectID ||
			raw.Head.Ref != sourceBranch || raw.Base.Ref != targetBranch {
			continue
		}
		pull, err := g.describe(ctx, projectID, raw)
		return pull, err == nil, err
	}
	return PullRequest{}, false, nil
}

func (g *GitHub) PullRequestByID(ctx context.Context, projectID, number int64) (PullRequest, error) {
	raw, err := g.pull(ctx, projectID, number)
	if err != nil {
		return PullRequest{}, err
	}
	return g.describe(ctx, projectID, raw)
}

// CheckPromotionBranch protects changes people have pushed to a generated
// branch before it is replaced or written over.
func (g *GitHub) CheckPromotionBranch(ctx context.Context, projectID int64, head, tip, subject string, pull PullRequest) error {
	var me struct {
		ID int64 `json:"id"`
	}
	if err := g.call(ctx, http.MethodGet, "/user", nil, &me); err != nil {
		return err
	}
	if me.ID <= 0 || pull.ID != 0 && (pull.SubmitterID != me.ID || pull.WorkInProgress) {
		return errors.New("forge: promotion request is a draft or belongs to another account")
	}
	comparison, err := g.compare(ctx, projectID, head, tip)
	if err != nil {
		return err
	}
	if comparison.TotalCommits != len(comparison.Commits) {
		return errors.New("forge: cannot verify complete promotion branch history")
	}
	for _, listed := range comparison.Commits {
		// Only the single-commit answer names the changed files.
		commit, err := g.commit(ctx, projectID, listed.SHA)
		if err != nil {
			return err
		}
		if commit.Commit.Message != subject || commit.Author == nil || commit.Author.ID != me.ID ||
			len(commit.Parents) != 1 || len(commit.Files) != 1 ||
			commit.Files[0].Filename != "deployment.yaml" || commit.Files[0].PreviousFilename != "" {
			return errors.New("forge: promotion branch contains unrecognized changes")
		}
	}
	return nil
}

func (g *GitHub) CreatePullRequest(ctx context.Context, projectID int64, sourceBranch, targetBranch, title, description string) (PullRequest, error) {
	var raw gitHubPull
	if err := g.call(ctx, http.MethodPost, repositoryPath(projectID, "/pulls"), map[string]string{
		"head": sourceBranch, "base": targetBranch, "title": title, "body": description,
	}, &raw); err != nil {
		return PullRequest{}, err
	}
	pull, err := g.describe(ctx, projectID, raw)
	if err != nil {
		return PullRequest{ID: raw.Number, Number: raw.Number}, err
	}
	return pull, nil
}

func (g *GitHub) DiscardPullRequest(ctx context.Context, projectID, number int64, note string) error {
	if err := g.call(ctx, http.MethodPatch, repositoryPath(projectID, "/pulls/%d", number),
		map[string]string{"state": "closed"}, nil); err != nil {
		return err
	}
	return g.call(ctx, http.MethodPost, repositoryPath(projectID, "/issues/%d/comments", number),
		map[string]string{"body": note}, nil)
}

func (g *GitHub) SetPullRequestDescription(ctx context.Context, projectID, number int64, description string) error {
	pull, err := g.pull(ctx, projectID, number)
	if err != nil || pull.Body == description {
		return err
	}
	return g.call(ctx, http.MethodPatch, repositoryPath(projectID, "/pulls/%d", number),
		map[string]string{"body": description}, nil)
}

// SetAutoMerge asks GitHub to merge once every requirement passes. GitHub
// refuses that when nothing is left to wait for, and then merging at once is
// the same checked outcome. Without a required preflight there is never
// anything to wait for, so such a repository is refused instead.
func (g *GitHub) SetAutoMerge(ctx context.Context, projectID, number int64, enabled bool) (bool, error) {
	pull, err := g.pull(ctx, projectID, number)
	if err != nil {
		return false, err
	}
	armed := len(pull.AutoMerge) > 0 && string(pull.AutoMerge) != "null"
	if armed == enabled {
		return false, nil
	}
	if !enabled {
		return false, g.graphQL(ctx, `mutation($id: ID!) {
			disablePullRequestAutoMerge(input: {pullRequestId: $id}) { clientMutationId } }`, pull.NodeID)
	}
	required, err := g.requiresPreflight(ctx, projectID, pull.Base.Ref)
	if err != nil {
		return false, err
	}
	if !required {
		return false, fmt.Errorf("forge: automatic promotion needs a GitHub ruleset that requires the %s check from GitHub Actions on %s",
			PreflightJob, pull.Base.Ref)
	}
	err = g.graphQL(ctx, `mutation($id: ID!) {
		enablePullRequestAutoMerge(input: {pullRequestId: $id, mergeMethod: MERGE}) { clientMutationId } }`, pull.NodeID)
	if err == nil || !strings.Contains(err.Error(), "clean status") {
		return false, err
	}
	err = g.call(ctx, http.MethodPut, repositoryPath(projectID, "/pulls/%d/merge", number),
		map[string]string{"merge_method": "merge", "sha": pull.Head.SHA}, nil)
	return err == nil, err
}

func (g *GitHub) requiresPreflight(ctx context.Context, projectID int64, branch string) (bool, error) {
	var rules []struct {
		Type       string `json:"type"`
		Parameters struct {
			Checks []struct {
				Context string `json:"context"`
				App     int64  `json:"integration_id"`
			} `json:"required_status_checks"`
		} `json:"parameters"`
	}
	if err := g.call(ctx, http.MethodGet, repositoryPath(projectID, "/rules/branches/%s?per_page=100", branch), nil, &rules); err != nil {
		return false, err
	}
	for _, rule := range rules {
		for _, check := range rule.Parameters.Checks {
			if rule.Type == "required_status_checks" && check.Context == PreflightJob && check.App == gitHubActionsApp {
				return true, nil
			}
		}
	}
	return false, nil
}

// CreateDeployment creates a private repository next to the product. GitHub
// has no child projects, so the name carries the relation.
func (g *GitHub) CreateDeployment(ctx context.Context, productID int64, path, branch, description, message string, document, ci []byte) (int64, string, error) {
	product, err := g.repository(ctx, productID)
	if err != nil {
		return 0, "", err
	}
	endpoint := "/user/repos"
	if product.Owner.Type == "Organization" {
		endpoint = "/orgs/" + product.Owner.Login + "/repos"
	}
	var created gitHubRepository
	if err := g.call(ctx, http.MethodPost, endpoint, map[string]any{
		"name": path[strings.LastIndexByte(path, '/')+1:], "description": description, "private": true,
		"has_issues": false, "has_projects": false, "has_wiki": false,
		"allow_auto_merge": true, "delete_branch_on_merge": true,
	}, &created); err != nil {
		return 0, "", fmt.Errorf("create repository %s: %w", path, err)
	}
	if !strings.EqualFold(created.FullName, path) {
		return created.ID, "", fmt.Errorf("GitHub created %s instead of %s; the token must belong to the owner of the product",
			created.FullName, path)
	}
	// Nothing can be submitted before the repository is bound.
	message += "\n\n[skip ci]"
	if err := g.PutFile(ctx, created.ID, branch, "deployment.yaml", message, document); err != nil {
		return created.ID, "", fmt.Errorf("write deployment.yaml: %w", err)
	}
	if err := g.PutFile(ctx, created.ID, branch, GitHubWorkflowPath, message, ci); err != nil {
		return created.ID, "", fmt.Errorf("write %s: %w", GitHubWorkflowPath, err)
	}
	if created.DefaultBranch != branch {
		if err := g.call(ctx, http.MethodPatch, repositoryPath(created.ID, ""),
			map[string]string{"default_branch": branch}, nil); err != nil {
			return created.ID, "", fmt.Errorf("set the default branch: %w", err)
		}
	}
	err = g.call(ctx, http.MethodPost, repositoryPath(created.ID, "/rulesets"), map[string]any{
		"name": "Wepwawet", "target": "branch", "enforcement": "active",
		"conditions": map[string]any{"ref_name": map[string]any{
			"include": []string{"~DEFAULT_BRANCH"}, "exclude": []string{},
		}},
		"rules": []map[string]any{
			{"type": "deletion"},
			{"type": "non_fast_forward"},
			{"type": "required_status_checks", "parameters": map[string]any{
				"strict_required_status_checks_policy": true,
				"required_status_checks": []map[string]any{
					{"context": PreflightJob, "integration_id": gitHubActionsApp},
				},
			}},
		},
	}, nil)
	var refused *httpError
	if errors.As(err, &refused) && refused.status == http.StatusForbidden {
		return created.ID, "GitHub offers no rulesets for this private repository on the owner's plan, " +
			"so the preflight is not required and promotions stay manual", nil
	}
	if err != nil {
		return created.ID, "", fmt.Errorf("require the preflight: %w", err)
	}
	return created.ID, "", nil
}

// graphQL runs one mutation on a node. GitHub offers auto-merge only here.
func (g *GitHub) graphQL(ctx context.Context, query, nodeID string) error {
	var answer struct {
		Errors []struct {
			Message string `json:"message"`
		} `json:"errors"`
	}
	if err := g.call(ctx, http.MethodPost, "/graphql", map[string]any{
		"query": query, "variables": map[string]string{"id": nodeID},
	}, &answer); err != nil {
		return err
	}
	if len(answer.Errors) > 0 {
		return fmt.Errorf("forge: GitHub refused: %s", answer.Errors[0].Message)
	}
	return nil
}

func (g *GitHub) call(ctx context.Context, method, path string, body, out any) error {
	var payload io.Reader
	if body != nil {
		encoded, err := json.Marshal(body)
		if err != nil {
			return err
		}
		payload = bytes.NewReader(encoded)
	}
	request, err := http.NewRequestWithContext(ctx, method, g.APIURL+path, payload)
	if err != nil {
		return err
	}
	request.Header.Set("Authorization", "Bearer "+g.Token)
	request.Header.Set("Accept", "application/vnd.github+json")
	request.Header.Set("X-GitHub-Api-Version", "2022-11-28")
	return g.do(request, out)
}

func (g *GitHub) do(request *http.Request, out any) error {
	response, err := g.HTTP.Do(request)
	if err != nil {
		return err
	}
	defer response.Body.Close()
	if response.StatusCode == http.StatusNotFound {
		return fmt.Errorf("%w: %s", ErrNotFound, request.URL.Path)
	}
	if response.StatusCode >= 300 {
		detail, _ := io.ReadAll(io.LimitReader(response.Body, 512))
		return &httpError{method: request.Method, path: request.URL.Path, status: response.StatusCode,
			body: strings.TrimSpace(string(detail))}
	}
	if out == nil {
		return nil
	}
	return json.NewDecoder(response.Body).Decode(out)
}
