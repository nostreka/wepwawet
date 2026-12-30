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
	"regexp"
	"strconv"
	"strings"
	"time"
)

// JobSecretName is the OneDev job secret that carries a repository's Wepwawet
// token into its own CI.
const JobSecretName = "wepwawet-token"

// PublisherSecretName is the OneDev job secret that carries a product
// repository's own package publisher into its CI. It is separate from the
// submission token because the two identities authenticate to different
// systems and are revoked independently.
const PublisherSecretName = "wepwawet-publisher"

// ManagerRole is the OneDev role an owner grants Wepwawet's runtime account on
// a product project before that project may be bound. OneDev does not let the
// account grant itself project management, so this authorization is a standing
// prerequisite rather than something binding can create.
const ManagerRole = "Wepwawet Repository Manager"

// PublisherRole is the OneDev role a package publisher holds: package write on
// the one project it is authorized on, and nothing else. The built-in Package
// Writer role is not usable here because it also carries code read, issue
// access and the right to run every job.
const PublisherRole = "Wepwawet Package Publisher"

// RegistryReaderRole is the read-only role held by the one shared target
// credential on every bound product repository.
const RegistryReaderRole = "Package Reader"

// Client talks to one OneDev server with a scoped access token.
type Client struct {
	BaseURL  string
	Username string
	Token    string
	HTTP     *http.Client
}

// New returns a client with a bounded HTTP timeout.
func New(baseURL, username, token string) *Client {
	return &Client{
		BaseURL:  strings.TrimRight(baseURL, "/"),
		Username: username,
		Token:    token,
		HTTP:     &http.Client{Timeout: 30 * time.Second},
	}
}

// ProjectID resolves a project path such as "nostreka/example-deployment".
func (c *Client) ProjectID(ctx context.Context, path string) (int64, error) {
	var id int64
	if err := c.call(ctx, http.MethodGet, "/~api/projects/ids/"+path, nil, &id); err != nil {
		return 0, err
	}
	return id, nil
}

// EnsurePackageManagement enables publishing on exactly one product project.
// OneDev updates the full project document, so preserve every other field,
// including values outside the client's schema, and leave enabled projects alone.
func (c *Client) EnsurePackageManagement(ctx context.Context, projectID int64) error {
	path := fmt.Sprintf("/~api/projects/%d", projectID)
	var project map[string]json.RawMessage
	if err := c.call(ctx, http.MethodGet, path, nil, &project); err != nil {
		return err
	}
	var enabled *bool
	if err := json.Unmarshal(project["packManagement"], &enabled); err != nil || enabled == nil {
		return fmt.Errorf("forge: project %d reports no boolean packManagement", projectID)
	}
	if *enabled {
		return nil
	}
	project["packManagement"] = json.RawMessage("true")
	if err := c.call(ctx, http.MethodPost, path, project, nil); err != nil {
		return err
	}
	var verified struct {
		PackManagement bool `json:"packManagement"`
	}
	if err := c.call(ctx, http.MethodGet, path, nil, &verified); err != nil {
		return err
	}
	if !verified.PackManagement {
		return fmt.Errorf("forge: project %d still has package management disabled", projectID)
	}
	return nil
}

// CreateDeployment creates the product's direct child project and seeds it.
func (c *Client) CreateDeployment(ctx context.Context, productID int64, path, branch, description, message string, document, ci []byte) (int64, string, error) {
	name := path[strings.LastIndexByte(path, '/')+1:]
	projectID, err := c.CreateChildProject(ctx, productID, name, description)
	if err != nil {
		return 0, "", fmt.Errorf("create project %s: %w", path, err)
	}
	if err := c.InitializeDeployment(ctx, projectID, branch, message, document, ci); err != nil {
		return projectID, "", fmt.Errorf("initialize deployment files and branch protection: %w", err)
	}
	if err := c.SetDefaultBranch(ctx, projectID, branch); err != nil {
		return projectID, "", fmt.Errorf("set the default branch: %w", err)
	}
	return projectID, "", nil
}

// CreateChildProject creates a code-only project named name beneath parentID
// and returns its project id. OneDev authorizes this against the parent alone,
// so the control plane needs child creation on an opted-in product project and
// no write access to the product's own code.
func (c *Client) CreateChildProject(ctx context.Context, parentID int64, name, description string) (int64, error) {
	body := map[string]any{
		"parentId":            parentID,
		"name":                name,
		"description":         description,
		"codeManagement":      true,
		"packManagement":      false,
		"issueManagement":     false,
		"timeTracking":        false,
		"gitPackConfig":       map[string]any{},
		"codeIndexingSetting": map[string]any{},
	}
	var id int64
	if err := c.call(ctx, http.MethodPost, "/~api/projects", body, &id); err != nil {
		return 0, err
	}
	return id, nil
}

// InitializeDeployment seeds a newly created child. OneDev applies parent
// build requirements even to the first REST file write, before any CI exists.
func (c *Client) InitializeDeployment(ctx context.Context, projectID int64, branch, message string, document, spec []byte) error {
	setting, err := c.projectSetting(ctx, projectID)
	if err != nil {
		return err
	}
	if rules, _ := setting["branchProtections"].([]any); len(rules) != 0 {
		return errors.New("new deployment already has local branch protections")
	}
	rule := map[string]any{
		"enabled": true, "branches": branch, "userMatch": "anyone",
		"preventDeletion": true, "preventForcedPush": true, "preventCreation": false,
		"jobNames": []string{}, "fileProtections": []any{},
	}
	setting["branchProtections"] = []any{rule}
	endpoint := fmt.Sprintf("/~api/projects/%d/setting", projectID)
	if err := c.call(ctx, http.MethodPost, endpoint, setting, nil); err != nil {
		return err
	}
	if err := c.PutFile(ctx, projectID, branch, "deployment.yaml", message, document); err != nil {
		return err
	}
	if err := c.PutFile(ctx, projectID, branch, ".onedev-buildspec.yml", message, spec); err != nil {
		return err
	}
	setting, err = c.projectSetting(ctx, projectID)
	if err != nil {
		return err
	}
	rules, _ := setting["branchProtections"].([]any)
	if len(rules) != 1 {
		return errors.New("deployment protection changed during initialization")
	}
	rule, _ = rules[0].(map[string]any)
	if rule["branches"] != branch || rule["userMatch"] != "anyone" || rule["enabled"] != true {
		return errors.New("deployment protection changed during initialization")
	}
	rule["jobNames"] = []string{PreflightJob}
	rule["fileProtections"] = []any{map[string]any{
		"paths": ".onedev-buildspec.yml", "jobNames": []string{"ci-policy"},
	}}
	rule["requireStrictBuilds"] = true
	return c.call(ctx, http.MethodPost, endpoint, setting, nil)
}

// PutFile commits content at path on branch. In a repository that has no commit
// yet, the commit creates the branch.
func (c *Client) PutFile(ctx context.Context, projectID int64, branch, path, message string, content []byte) error {
	body := map[string]any{
		"@type":         "FileCreateOrUpdateRequest",
		"commitMessage": message,
		"base64Content": base64.StdEncoding.EncodeToString(content),
	}
	endpoint := fmt.Sprintf("/~api/repositories/%d/files/%s/%s", projectID,
		url.PathEscape(branch), path)
	return c.call(ctx, http.MethodPost, endpoint, body, nil)
}

// SetDefaultBranch points the project's default branch at branch, so that an
// ordinary pull request targets the branch Wepwawet accepts revisions from.
func (c *Client) SetDefaultBranch(ctx context.Context, projectID int64, branch string) error {
	endpoint := fmt.Sprintf("/~api/repositories/%d/default-branch", projectID)
	return c.call(ctx, http.MethodPost, endpoint, branch, nil)
}

// DefaultBranch returns the project's current default branch, which is live
// forge metadata rather than an operator input. OneDev answers this one with a
// bare branch name instead of JSON.
func (c *Client) DefaultBranch(ctx context.Context, projectID int64) (string, error) {
	branch, err := c.text(ctx, fmt.Sprintf("/~api/repositories/%d/default-branch", projectID))
	if err != nil {
		return "", err
	}
	if branch == "" {
		return "", fmt.Errorf("%w: project %d has no default branch", ErrNotFound, projectID)
	}
	return branch, nil
}

// BranchHead returns the commit a branch currently points at.
func (c *Client) BranchHead(ctx context.Context, projectID int64, branch string) (string, error) {
	var payload struct {
		RefName    string `json:"refName"`
		CommitHash string `json:"commitHash"`
	}
	path := fmt.Sprintf("/~api/repositories/%d/branches/%s", projectID, url.PathEscape(branch))
	if err := c.call(ctx, http.MethodGet, path, nil, &payload); err != nil {
		return "", err
	}
	return payload.CommitHash, nil
}

// ServerVersion returns the running OneDev release as observed through its API.
func (c *Client) ServerVersion(ctx context.Context) (string, error) {
	return c.text(ctx, "/~api/server/version")
}

// Agent is the value-free runtime state OneDev reports for one build agent.
type Agent struct {
	ID       int64  `json:"id"`
	Name     string `json:"name"`
	Online   bool   `json:"online"`
	Paused   bool   `json:"paused"`
	OSName   string `json:"osName"`
	OSArch   string `json:"osArch"`
	CPUCount int    `json:"cpuCount"`
}

// AgentToken is the value-free identity of one OneDev registration token.
type AgentToken struct {
	ID int64 `json:"id"`
}

// AgentTokens returns all registration identities without retaining their values.
func (c *Client) AgentTokens(ctx context.Context) ([]AgentToken, error) {
	const pageSize = 100
	var out []AgentToken
	for offset := 0; ; offset += pageSize {
		var page []AgentToken
		path := fmt.Sprintf("/~api/agent-tokens?offset=%d&count=%d", offset, pageSize)
		if err := c.call(ctx, http.MethodGet, path, nil, &page); err != nil {
			return nil, err
		}
		// Absence is proved from this list, so null or an empty body is not [].
		if page == nil {
			return nil, errors.New("forge: agent token list is not an array")
		}
		out = append(out, page...)
		if len(page) < pageSize {
			return out, nil
		}
	}
}

// CreateAgentToken issues one global OneDev agent registration token.
func (c *Client) CreateAgentToken(ctx context.Context) (int64, error) {
	var id int64
	if err := c.call(ctx, http.MethodPost, "/~api/agent-tokens", nil, &id); err != nil {
		return 0, err
	}
	return id, nil
}

// AgentTokenValue reads an issued token for the immediate OpenBao handoff.
func (c *Client) AgentTokenValue(ctx context.Context, tokenID int64) (string, error) {
	var token struct {
		Value string `json:"value"`
	}
	if err := c.call(ctx, http.MethodGet, fmt.Sprintf("/~api/agent-tokens/%d", tokenID), nil, &token); err != nil {
		return "", err
	}
	if token.Value == "" {
		return "", errors.New("forge: agent token has no value")
	}
	return token.Value, nil
}

// DeleteAgentToken revokes a worker registration. Missing is already revoked.
func (c *Client) DeleteAgentToken(ctx context.Context, tokenID int64) error {
	err := c.call(ctx, http.MethodDelete, fmt.Sprintf("/~api/agent-tokens/%d", tokenID), nil, nil)
	if errors.Is(err, ErrNotFound) {
		return nil
	}
	return err
}

// HasAgentToken reports whether tokenID is an existing registration token.
// OneDev has no value-free lookup by ID, so this scans the token list.
func (c *Client) HasAgentToken(ctx context.Context, tokenID int64) (bool, error) {
	tokens, err := c.AgentTokens(ctx)
	if err != nil {
		return false, err
	}
	for _, token := range tokens {
		if token.ID == tokenID {
			return true, nil
		}
	}
	return false, nil
}

// AgentForToken reads the agent registered with tokenID. A token that has not
// connected yet returns (zero, false, nil). So does a deleted token: OneDev
// resolves the ID to an unloaded reference and answers HTTP 204, so use
// HasAgentToken to prove the token itself exists.
func (c *Client) AgentForToken(ctx context.Context, tokenID int64) (Agent, bool, error) {
	var raw json.RawMessage
	if err := c.call(ctx, http.MethodGet,
		fmt.Sprintf("/~api/agent-tokens/%d/agent", tokenID), nil, &raw); err != nil {
		return Agent{}, false, err
	}
	if string(raw) == "null" || len(raw) == 0 {
		return Agent{}, false, nil
	}
	var agent Agent
	if err := json.Unmarshal(raw, &agent); err != nil {
		return Agent{}, false, err
	}
	return agent, true, nil
}

// JobExecutors returns the global executor documents without flattening their
// plugin-specific fields. Reconciliation changes only the owned Linux entry.
func (c *Client) JobExecutors(ctx context.Context) ([]map[string]any, error) {
	var executors []map[string]any
	if err := c.call(ctx, http.MethodGet, "/~api/settings/job-executors", nil, &executors); err != nil {
		return nil, err
	}
	return executors, nil
}

// SetJobExecutors replaces the global list after the caller has preserved all
// entries and fields it does not own.
func (c *Client) SetJobExecutors(ctx context.Context, executors []map[string]any) error {
	return c.call(ctx, http.MethodPost, "/~api/settings/job-executors", executors, nil)
}

// File returns the contents of path at an exact revision.
func (c *Client) File(ctx context.Context, projectID int64, revision, path string) ([]byte, error) {
	var payload struct {
		Path          string `json:"path"`
		Base64Content string `json:"base64Content"`
	}
	values := url.Values{"revision": {revision}, "file": {path}}
	endpoint := fmt.Sprintf("/~api/repositories/%d/files?%s", projectID, values.Encode())
	if err := c.call(ctx, http.MethodGet, endpoint, nil, &payload); err != nil {
		return nil, err
	}
	return base64.StdEncoding.DecodeString(payload.Base64Content)
}

// Parents returns the parent commits of one exact commit, first parent first.
// A commit the project does not have is ErrNotFound.
func (c *Client) Parents(ctx context.Context, projectID int64, commit string) ([]string, error) {
	commits, err := c.commits(ctx, projectID, "until commit("+commit+")")
	if err != nil {
		return nil, err
	}
	if len(commits) != 1 || !strings.EqualFold(commits[0].Hash, commit) {
		return nil, fmt.Errorf("forge: project %d returned another commit than %s", projectID, commit)
	}
	return commits[0].ParentHashes, nil
}

// Contains reports whether revision is commit or one of its descendants.
func (c *Client) Contains(ctx context.Context, projectID int64, revision, commit string) (bool, error) {
	if strings.EqualFold(revision, commit) {
		return true, nil
	}
	missing, err := c.commits(ctx, projectID, "since commit("+revision+") until commit("+commit+")")
	return err == nil && len(missing) == 0, err
}

type commit struct {
	Hash         string   `json:"hash"`
	ParentHashes []string `json:"parentHashes"`
}

// commits reads the newest commit a revision query selects.
func (c *Client) commits(ctx context.Context, projectID int64, query string) ([]commit, error) {
	values := url.Values{"query": {query}, "field": {"PARENTS"}, "count": {"1"}}
	commits := []commit{}
	err := c.call(ctx, http.MethodGet, fmt.Sprintf("/~api/repositories/%d/commits?%s", projectID, values.Encode()), nil, &commits)
	return commits, err
}

// PackageDigest reports whether digest resolves as a manifest at exactly this
// product package path. It authenticates with that product's package-only
// publisher rather than giving the control-plane identity package access.
func (c *Client) PackageDigest(ctx context.Context, projectPath, packageName, digest, credential string) (bool, error) {
	resolved, found, err := c.manifestDigest(ctx, projectPath, packageName, digest, credential)
	if err != nil || !found {
		return false, err
	}
	if resolved != "" && !strings.EqualFold(resolved, digest) {
		return false, fmt.Errorf("forge: package manifest resolved digest %s, want %s", resolved, digest)
	}
	return true, nil
}

// manifestDigest resolves a tag or digest to the digest the registry reports,
// which is empty when the registry omits the header.
func (c *Client) manifestDigest(ctx context.Context, projectPath, packageName, reference, credential string) (string, bool, error) {
	segments := append(strings.Split(projectPath, "/"), packageName)
	for index := range segments {
		segments[index] = url.PathEscape(segments[index])
	}
	path := "/v2/" + strings.Join(segments, "/") + "/manifests/" + url.PathEscape(reference)
	request, err := http.NewRequestWithContext(ctx, http.MethodHead, c.BaseURL+path, nil)
	if err != nil {
		return "", false, err
	}
	request.SetBasicAuth(c.Username, credential)
	request.Header.Set("Accept", manifestTypes)
	response, err := c.HTTP.Do(request)
	if err != nil {
		return "", false, err
	}
	defer response.Body.Close()
	switch {
	case response.StatusCode == http.StatusNotFound:
		return "", false, nil
	case response.StatusCode >= 300:
		return "", false, &httpError{method: http.MethodHead, path: path, status: response.StatusCode}
	}
	return response.Header.Get("Docker-Content-Digest"), true, nil
}

// manifestTypes are the image manifests a registry may answer with.
const manifestTypes = "application/vnd.oci.image.index.v1+json, " +
	"application/vnd.oci.image.manifest.v1+json, " +
	"application/vnd.docker.distribution.manifest.list.v2+json, " +
	"application/vnd.docker.distribution.manifest.v2+json"

var (
	fullCommit  = regexp.MustCompile(`^[0-9a-f]{40}$`)
	imageDigest = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
)

// VerifiedRelease reports whether OneDev itself attributes the image tagged
// with commit to a successful, unparameterized run of job on main, and that
// tag still resolves to digest. Evidence that does not match is false; evidence
// that cannot be read is an error.
func (c *Client) VerifiedRelease(ctx context.Context, projectID int64, projectPath, packageName, digest, commit, job, credential string) (bool, error) {
	if projectID <= 0 || packageName == "" || job == "" ||
		!fullCommit.MatchString(commit) || !imageDigest.MatchString(digest) {
		return false, errors.New("forge: release verification needs a project, package, job, full commit and sha256 digest")
	}
	// Use the product publisher for both package reads and registry access.
	registry := *c
	registry.Token = credential
	published, found, err := registry.containerImage(ctx, projectID, projectPath, packageName, commit)
	if err != nil || !found {
		return false, err
	}
	var build struct {
		ID         int64  `json:"id"`
		ProjectID  int64  `json:"projectId"`
		JobName    string `json:"jobName"`
		RefName    string `json:"refName"`
		CommitHash string `json:"commitHash"`
		Status     string `json:"status"`
		// Raw, so that an absent field is not mistaken for an explicit null.
		RequestID json.RawMessage `json:"requestId"`
	}
	path := fmt.Sprintf("/~api/builds/%d", published.BuildID)
	if err := c.call(ctx, http.MethodGet, path, nil, &build); err != nil {
		return false, err
	}
	if build.ID != published.BuildID || build.ProjectID != projectID || build.JobName != job ||
		build.RefName != "refs/heads/main" || build.CommitHash != commit ||
		build.Status != "SUCCESSFUL" || string(build.RequestID) != "null" {
		return false, nil
	}
	var params []json.RawMessage
	if err := c.call(ctx, http.MethodGet, path+"/params", nil, &params); err != nil {
		return false, err
	}
	if params == nil || len(params) != 0 {
		return false, nil
	}
	resolved, found, err := c.manifestDigest(ctx, projectPath, packageName, commit, credential)
	if err != nil || !found || resolved != digest {
		return false, err
	}
	// Another build can push the same tag between these reads. The digest
	// belongs to the verified build only if the package has not changed.
	current, found, err := registry.containerImage(ctx, projectID, projectPath, packageName, commit)
	return err == nil && found && current == published, err
}

type containerImage struct {
	ID          int64  `json:"id"`
	Type        string `json:"type"`
	Name        string `json:"name"`
	Version     string `json:"version"`
	PublishDate string `json:"publishDate"`
	ProjectID   int64  `json:"projectId"`
	BuildID     int64  `json:"buildId"`
}

// containerImage reads the only package with this name and version, provided
// it is a container image published by a build.
func (c *Client) containerImage(ctx context.Context, projectID int64, projectPath, name, version string) (containerImage, bool, error) {
	query := fmt.Sprintf(`"Project" is "%s" and "Name" is "%s" and "Version" is "%s"`,
		queryValue(projectPath), queryValue(name), queryValue(version))
	values := url.Values{"query": {query}, "offset": {"0"}, "count": {"2"}}
	var images []containerImage
	if err := c.call(ctx, http.MethodGet, "/~api/packages?"+values.Encode(), nil, &images); err != nil {
		return containerImage{}, false, err
	}
	if len(images) != 1 {
		return containerImage{}, false, nil
	}
	image := images[0]
	return image, image.ID > 0 && image.ProjectID == projectID && image.Name == name && image.Version == version &&
		image.Type == "Container Image" && image.BuildID > 0 && image.PublishDate != "", nil
}

// CreateBranch creates branch at an exact revision.
func (c *Client) CreateBranch(ctx context.Context, projectID int64, branch, revision string) error {
	body := map[string]string{"branchName": branch, "revision": revision}
	return c.call(ctx, http.MethodPost, fmt.Sprintf("/~api/repositories/%d/branches", projectID), body, nil)
}

// DeleteBranch removes a platform-owned promotion branch. Missing is already
// the desired state, which makes reset safe to retry.
func (c *Client) DeleteBranch(ctx context.Context, projectID int64, branch string) error {
	path := fmt.Sprintf("/~api/repositories/%d/branches/%s", projectID, url.PathEscape(branch))
	if err := c.call(ctx, http.MethodDelete, path, nil, nil); err != nil && !errors.Is(err, ErrNotFound) {
		return err
	}
	return nil
}

// CheckPromotionBranch protects changes people have pushed to a generated
// branch. Read the range by SHA, including all commits since the default
// branch, before replacing the branch or writing over its deployment file.
func (c *Client) CheckPromotionBranch(ctx context.Context, projectID int64, head, tip, subject string, pull PullRequest) error {
	var me struct {
		ID       int64  `json:"id"`
		Name     string `json:"name"`
		FullName string `json:"fullName"`
	}
	if err := c.call(ctx, http.MethodGet, "/~api/users/me", nil, &me); err != nil {
		return err
	}
	if me.ID <= 0 || pull.ID != 0 && (pull.SubmitterID != me.ID || pull.WorkInProgress) {
		return errors.New("forge: promotion request is a draft or belongs to another account")
	}
	if me.FullName == "" {
		me.FullName = me.Name
	}
	var commits []struct {
		Subject      string
		Committer    struct{ Name string }
		ParentHashes []string
		FileChanges  []struct{ OldPath, NewPath string }
	}
	query := url.Values{
		"query": {"since commit(" + head + ") until commit(" + tip + ")"},
		"field": {"SUBJECT", "COMMITTER", "PARENTS", "FILE_CHANGES"},
		"count": {"100"},
	}
	if err := c.call(ctx, http.MethodGet, fmt.Sprintf("/~api/repositories/%d/commits?%s", projectID, query.Encode()), nil, &commits); err != nil {
		return err
	}
	if len(commits) >= 100 {
		return errors.New("forge: cannot verify complete promotion branch history")
	}
	for _, commit := range commits {
		if commit.Subject != subject || commit.Committer.Name != me.FullName || len(commit.ParentHashes) != 1 ||
			len(commit.FileChanges) != 1 || commit.FileChanges[0].OldPath != "deployment.yaml" || commit.FileChanges[0].NewPath != "deployment.yaml" {
			return errors.New("forge: promotion branch contains unrecognized changes")
		}
	}
	return nil
}

// PullRequest finds the one open pull request for this source and target branch.
func (c *Client) PullRequest(ctx context.Context, projectID int64, projectPath, sourceBranch, targetBranch string) (PullRequest, bool, error) {
	query := fmt.Sprintf(`open and "Target Project" is "%s" and "Source Branch" is "%s" and "Target Branch" is "%s"`,
		queryValue(projectPath), queryValue(sourceBranch), queryValue(targetBranch))
	values := url.Values{"query": {query}, "offset": {"0"}, "count": {"100"}}
	var pulls []PullRequest
	if err := c.call(ctx, http.MethodGet, "/~api/pulls?"+values.Encode(), nil, &pulls); err != nil {
		return PullRequest{}, false, err
	}
	for _, pull := range pulls {
		if pull.SourceProjectID == projectID && pull.TargetProjectID == projectID &&
			pull.SourceBranch == sourceBranch && pull.TargetBranch == targetBranch {
			if err := c.readPullBase(ctx, &pull); err != nil {
				return PullRequest{}, false, err
			}
			return pull, true, nil
		}
	}
	return PullRequest{}, false, nil
}

// PullRequestByID reads one pull request's current status, project-scoped
// number, and base commit by OneDev's internal id, which needs no project.
func (c *Client) PullRequestByID(ctx context.Context, _, pullRequestID int64) (PullRequest, error) {
	var pull PullRequest
	path := fmt.Sprintf("/~api/pulls/%d", pullRequestID)
	if err := c.call(ctx, http.MethodGet, path, nil, &pull); err != nil {
		return PullRequest{}, err
	}
	if err := c.readPullBase(ctx, &pull); err != nil {
		return PullRequest{}, err
	}
	return pull, nil
}

// readPullBase fills in the base commit, which OneDev 17 no longer reports.
// The target head in a pull request's updates is no substitute: OneDev moves
// it while the target advances. The parent of the oldest commit that only the
// source branch has is where that branch started.
func (c *Client) readPullBase(ctx context.Context, pull *PullRequest) error {
	if pull.Status != PullRequestStatusOpen || pull.SourceProjectID != pull.TargetProjectID {
		return nil
	}
	const limit = 100
	query := url.Values{
		"query": {"since branch(" + pull.TargetBranch + ") until branch(" + pull.SourceBranch + ")"},
		"field": {"PARENTS"},
		"count": {strconv.Itoa(limit)},
	}
	var commits []struct{ ParentHashes []string }
	if err := c.call(ctx, http.MethodGet, fmt.Sprintf("/~api/repositories/%d/commits?%s", pull.TargetProjectID, query.Encode()), nil, &commits); errors.Is(err, ErrNotFound) {
		return nil // The branch is gone. The pull request itself still exists.
	} else if err != nil {
		return err
	}
	// Leave the base unknown when the oldest commit is not in the answer.
	if n := len(commits); n > 0 && n < limit && len(commits[n-1].ParentHashes) == 1 {
		pull.BaseCommitHash = commits[n-1].ParentHashes[0]
	}
	return nil
}

// CreatePullRequest opens a same-project pull request and reads back its full
// metadata, including its project-scoped number and base commit.
func (c *Client) CreatePullRequest(ctx context.Context, projectID int64, sourceBranch, targetBranch, title, description string) (PullRequest, error) {
	body := map[string]any{
		"targetProjectId": projectID,
		"sourceProjectId": projectID,
		"targetBranch":    targetBranch,
		"sourceBranch":    sourceBranch,
		"title":           title,
		"description":     description,
		"mergeStrategy":   "CREATE_MERGE_COMMIT",
		"reviewerIds":     []int64{},
		"assigneeIds":     []int64{},
	}
	var id int64
	if err := c.call(ctx, http.MethodPost, "/~api/pulls", body, &id); err != nil {
		return PullRequest{}, err
	}
	pull, err := c.PullRequestByID(ctx, projectID, id)
	if err != nil {
		return PullRequest{ID: id}, err
	}
	if pull.ID != id {
		return PullRequest{ID: id}, fmt.Errorf("forge: expected pull request %d, received %d", id, pull.ID)
	}
	return pull, nil
}

// DiscardPullRequest closes an open pull request without merging it.
func (c *Client) DiscardPullRequest(ctx context.Context, _, pullRequestID int64, note string) error {
	path := fmt.Sprintf("/~api/pulls/%d/discard", pullRequestID)
	// OneDev's String handler reads raw text despite consuming application/json.
	return c.call(ctx, http.MethodPost, path, []byte(note), nil)
}

// SetPullRequestDescription refreshes an open promotion's provenance. Reading
// first keeps identical reports quiet and repairs a failed update on retry,
// even when the branch already contains the promoted artifact.
func (c *Client) SetPullRequestDescription(ctx context.Context, _, pullRequestID int64, description string) error {
	path := fmt.Sprintf("/~api/pulls/%d", pullRequestID)
	var pull struct {
		Description string `json:"description"`
	}
	if err := c.call(ctx, http.MethodGet, path, nil, &pull); err != nil {
		return err
	}
	if pull.Description == description {
		return nil
	}
	// OneDev's String handler reads raw text despite consuming application/json.
	return c.call(ctx, http.MethodPost, path+"/description", []byte(description), nil)
}

// SetAutoMerge leaves a manual pull request open, or asks OneDev to merge an
// automatic one only when all of its ordinary merge conditions pass. OneDev
// rejects enabling auto-merge when those conditions already pass, in which case
// merging immediately is the same checked outcome.
func (c *Client) SetAutoMerge(ctx context.Context, _, pullRequestID int64, enabled bool) (bool, error) {
	body := map[string]any{"enabled": enabled, "commitMessage": nil}
	path := fmt.Sprintf("/~api/pulls/%d", pullRequestID)
	err := c.call(ctx, http.MethodPost, path+"/auto-merge", body, nil)
	var responseError *httpError
	if !enabled || !errors.As(err, &responseError) || responseError.status != http.StatusNotAcceptable {
		return false, err
	}
	var pull struct {
		Number       int64  `json:"number"`
		Title        string `json:"title"`
		SourceBranch string `json:"sourceBranch"`
		TargetBranch string `json:"targetBranch"`
	}
	if err := c.call(ctx, http.MethodGet, path, nil, &pull); err != nil {
		return false, err
	}
	// The merge note is a raw String body, so it cannot ask for OneDev's
	// default: an absent body arrives as an empty message and JSON null as the
	// text "null". Send the default auto-merge would have used instead.
	message := fmt.Sprintf("Merges PR #%d from %s into %s\n\n%s",
		pull.Number, pull.SourceBranch, pull.TargetBranch, pull.Title)
	if err := c.call(ctx, http.MethodPost, path+"/merge", []byte(message), nil); err != nil {
		return false, err
	}
	return true, nil
}

// SuccessfulBuild reports whether the project has a successful CI build at
// the exact commit on the given branch. The global build query cannot filter
// by commit directly, so the newest successful builds of the project are
// scanned; a publication always follows its own just-finished builds, so the
// window is more than sufficient.
func (c *Client) SuccessfulBuild(ctx context.Context, projectPath, branch, commit string) (bool, error) {
	query := fmt.Sprintf(`"Project" is "%s" and successful`, queryValue(projectPath))
	values := url.Values{"query": {query}, "offset": {"0"}, "count": {"100"}}
	var builds []struct {
		CommitHash string `json:"commitHash"`
		RefName    string `json:"refName"`
		Status     string `json:"status"`
	}
	if err := c.call(ctx, http.MethodGet, "/~api/builds?"+values.Encode(), nil, &builds); err != nil {
		return false, err
	}
	for _, build := range builds {
		if strings.EqualFold(build.CommitHash, commit) &&
			build.RefName == "refs/heads/"+branch && build.Status == "SUCCESSFUL" {
			return true, nil
		}
	}
	return false, nil
}

func queryValue(value string) string {
	return strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(value)
}

// CurrentUserID returns the id of the account the client authenticates as.
// OneDev lets a non-administrator own only its own access tokens, so this is
// the owner of every publisher Wepwawet creates.
func (c *Client) CurrentUserID(ctx context.Context) (int64, error) {
	id, _, err := c.CurrentUser(ctx)
	return id, err
}

// CurrentUser returns the id and login of the account the client authenticates
// as, which is decided by the token and not by the configured username.
func (c *Client) CurrentUser(ctx context.Context) (int64, string, error) {
	var payload struct {
		ID   int64  `json:"id"`
		Name string `json:"name"`
	}
	if err := c.call(ctx, http.MethodGet, "/~api/users/me", nil, &payload); err != nil {
		return 0, "", err
	}
	if payload.ID == 0 {
		return 0, "", errors.New("forge: the authenticated account reports no id")
	}
	return payload.ID, payload.Name, nil
}

// RoleID resolves a role by its exact name.
func (c *Client) RoleID(ctx context.Context, name string) (int64, error) {
	var id int64
	if err := c.call(ctx, http.MethodGet, "/~api/roles/ids/"+url.PathEscape(name), nil, &id); err != nil {
		return 0, err
	}
	return id, nil
}

// HasUserAuthorization reports whether a project grants userID exactly roleID
// directly on that project. OneDev answers with the project's own user
// authorizations, so a role inherited from a parent project or held through a
// group is deliberately not visible here.
func (c *Client) HasUserAuthorization(ctx context.Context, projectID, userID, roleID int64) (bool, error) {
	var authorizations []struct {
		UserID int64 `json:"userId"`
		RoleID int64 `json:"roleId"`
	}
	path := fmt.Sprintf("/~api/projects/%d/user-authorizations", projectID)
	if err := c.call(ctx, http.MethodGet, path, nil, &authorizations); err != nil {
		return false, err
	}
	for _, authorization := range authorizations {
		if authorization.UserID == userID && authorization.RoleID == roleID {
			return true, nil
		}
	}
	return false, nil
}

// AccessTokenID resolves one of ownerID's access tokens by name, which OneDev
// 17.2 calls its description. This is how an identity that already exists is
// found before anything is created.
func (c *Client) AccessTokenID(ctx context.Context, ownerID int64, name string) (int64, error) {
	var tokens []struct {
		ID          int64  `json:"id"`
		Description string `json:"description"`
		Name        string `json:"name"` // OneDev before 17.2
	}
	path := fmt.Sprintf("/~api/users/%d/access-tokens", ownerID)
	if err := c.call(ctx, http.MethodGet, path, nil, &tokens); err != nil {
		return 0, err
	}
	for _, token := range tokens {
		if token.Description == name || token.Name == name {
			return token.ID, nil
		}
	}
	return 0, fmt.Errorf("%w: access token %q", ErrNotFound, name)
}

// CreateAccessToken creates a never-expiring access token owned by ownerID that
// carries none of its owner's permissions. Everything such a token may reach
// comes from an explicit per-project authorization, which is what keeps one
// repository's publisher out of every other project.
func (c *Client) CreateAccessToken(ctx context.Context, ownerID int64, name string) (int64, string, error) {
	return c.createAccessToken(ctx, ownerID, name, false)
}

// CreateOwnerAccessToken creates a token that carries the owner's permissions.
// It is intentionally separate from package publishers, whose least-privilege
// contract requires hasOwnerPermissions=false.
func (c *Client) CreateOwnerAccessToken(ctx context.Context, ownerID int64, name string) (int64, string, error) {
	return c.createAccessToken(ctx, ownerID, name, true)
}

// createAccessToken returns the token's value with its ID. OneDev keeps only a
// hash, so this response is the one chance to store the value in the authority.
func (c *Client) createAccessToken(ctx context.Context, ownerID int64, name string,
	ownerPermissions bool) (int64, string, error) {
	body := map[string]any{
		"description":         name,
		"ownerId":             ownerID,
		"hasOwnerPermissions": ownerPermissions,
		"expireDate":          nil,
	}
	var created struct {
		ID    int64  `json:"id"`
		Value string `json:"value"`
	}
	if err := c.call(ctx, http.MethodPost, "/~api/access-tokens", body, &created); err != nil {
		return 0, "", err
	}
	if created.ID == 0 || created.Value == "" {
		return 0, "", errors.New("forge: the created access token carries no id or value")
	}
	return created.ID, created.Value, nil
}

// DeleteAccessToken removes an access token, which revokes it everywhere. A
// token that is already gone is not an error, so cleanup can be repeated.
func (c *Client) DeleteAccessToken(ctx context.Context, tokenID int64) error {
	path := fmt.Sprintf("/~api/access-tokens/%d", tokenID)
	if err := c.call(ctx, http.MethodDelete, path, nil, nil); err != nil && !errors.Is(err, ErrNotFound) {
		return err
	}
	return nil
}

// AuthorizeAccessToken grants a token one role on exactly one project. OneDev
// has no per-package rule and no authorization inherited from a parent project,
// so this single grant is the isolation itself.
func (c *Client) AuthorizeAccessToken(ctx context.Context, tokenID, projectID, roleID int64) error {
	body := map[string]any{"tokenId": tokenID, "projectId": projectID, "roleId": roleID}
	return c.call(ctx, http.MethodPost, "/~api/access-token-authorizations", body, nil)
}

// ReconcileAccessTokenAuthorizations gives one Wepwawet-owned token exactly
// one role on the named projects. OneDev has no inherited package-only grant,
// so these direct authorizations are the registry read boundary.
func (c *Client) ReconcileAccessTokenAuthorizations(ctx context.Context, tokenID, roleID int64,
	projectIDs []int64) error {
	var current []struct {
		ID        int64 `json:"id"`
		ProjectID int64 `json:"projectId"`
		RoleID    int64 `json:"roleId"`
	}
	path := fmt.Sprintf("/~api/access-tokens/%d/authorizations", tokenID)
	if err := c.call(ctx, http.MethodGet, path, nil, &current); err != nil {
		return err
	}
	desired := make(map[int64]bool, len(projectIDs))
	for _, projectID := range projectIDs {
		desired[projectID] = true
	}
	have := make(map[int64]bool, len(current))
	for _, authorization := range current {
		if authorization.RoleID == roleID && desired[authorization.ProjectID] {
			have[authorization.ProjectID] = true
			continue
		}
		if err := c.call(ctx, http.MethodDelete,
			fmt.Sprintf("/~api/access-token-authorizations/%d", authorization.ID), nil, nil); err != nil {
			return err
		}
	}
	for _, projectID := range projectIDs {
		if have[projectID] {
			continue
		}
		if err := c.AuthorizeAccessToken(ctx, tokenID, projectID, roleID); err != nil {
			return err
		}
	}
	return nil
}

// HasJobSecret reports whether a project already defines a job secret of this
// name. Provisioning asks before it creates anything, because writing a secret
// replaces whatever holds that name.
func (c *Client) HasJobSecret(ctx context.Context, projectID int64, name string) (bool, error) {
	setting, err := c.projectSetting(ctx, projectID)
	if err != nil {
		return false, err
	}
	buildSetting, _ := setting["buildSetting"].(map[string]any)
	secrets, _ := buildSetting["jobSecrets"].([]any)
	for _, existing := range secrets {
		if entry, ok := existing.(map[string]any); ok && entry["name"] == name {
			return true, nil
		}
	}
	return false, nil
}

// projectSetting reads the whole project setting document, which OneDev also
// requires back in full on any write.
func (c *Client) projectSetting(ctx context.Context, projectID int64) (map[string]any, error) {
	var setting map[string]any
	path := fmt.Sprintf("/~api/projects/%d/setting", projectID)
	if err := c.call(ctx, http.MethodGet, path, nil, &setting); err != nil {
		return nil, err
	}
	return setting, nil
}

// SetJobSecret writes a project job secret, authorized for the given branch
// expression only. It replaces any existing secret of the same name.
func (c *Client) SetJobSecret(ctx context.Context, projectID int64, name, value, authorization string) error {
	return c.updateJobSecrets(ctx, projectID, func(secrets []any) []any {
		replacement := map[string]any{
			"name":          name,
			"value":         value,
			"authorization": authorization,
			"archived":      false,
		}
		for index, existing := range secrets {
			entry, ok := existing.(map[string]any)
			if ok && entry["name"] == name {
				secrets[index] = replacement
				return secrets
			}
		}
		return append(secrets, replacement)
	})
}

// RemoveJobSecret removes a project job secret by name. A secret that is not
// there is not an error, so a repeated removal succeeds. Removing one is an
// explicitly authorized act: ordinary reconciliation only ever writes the
// secrets Wepwawet owns.
func (c *Client) RemoveJobSecret(ctx context.Context, projectID int64, name string) error {
	return c.updateJobSecrets(ctx, projectID, func(secrets []any) []any {
		kept := make([]any, 0, len(secrets))
		for _, existing := range secrets {
			if entry, ok := existing.(map[string]any); ok && entry["name"] == name {
				continue
			}
			kept = append(kept, existing)
		}
		return kept
	})
}

// updateJobSecrets reads the whole project setting, hands the job secret list
// to mutate and writes the document back, because OneDev requires the complete
// setting on any write.
func (c *Client) updateJobSecrets(ctx context.Context, projectID int64,
	mutate func([]any) []any) error {
	setting, err := c.projectSetting(ctx, projectID)
	if err != nil {
		return err
	}
	// GET returns a null board list that the server then dereferences on POST.
	issueSetting, _ := setting["issueSetting"].(map[string]any)
	if issueSetting == nil {
		issueSetting = map[string]any{}
		setting["issueSetting"] = issueSetting
	}
	if issueSetting["boardSpecs"] == nil {
		issueSetting["boardSpecs"] = []any{}
	}
	buildSetting, _ := setting["buildSetting"].(map[string]any)
	if buildSetting == nil {
		buildSetting = map[string]any{}
		setting["buildSetting"] = buildSetting
	}
	secrets, _ := buildSetting["jobSecrets"].([]any)
	buildSetting["jobSecrets"] = mutate(secrets)
	return c.call(ctx, http.MethodPost, fmt.Sprintf("/~api/projects/%d/setting", projectID),
		setting, nil)
}

// publishProbePackage is the package one publication proof addresses. OneDev
// maps an OCI repository as <project-path>/<package>, so a probe under this
// name exercises package write on exactly the project the publisher is
// authorized on and can reach no other project's package path.
const publishProbePackage = "wepwawet-publish-check"

// VerifyPackageWrite proves that value may publish packages to projectPath. It
// opens an OCI blob upload against that project and cancels it at once: a blob
// becomes part of a package only when a manifest references it, so a session
// that is opened and cancelled publishes nothing and leaves no package behind.
//
// This is the smallest exchange the registry offers that exercises package
// write rather than mere authentication. GET /v2/ answers 200 for any
// authenticated principal, including a token with no authorization at all, and
// the REST API can only report back the authorization Wepwawet has just
// written instead of the registry's own answer to it.
func (c *Client) VerifyPackageWrite(ctx context.Context, projectPath, value string) error {
	endpoint := fmt.Sprintf("%s/v2/%s/%s/blobs/uploads/", c.BaseURL,
		strings.Trim(projectPath, "/"), publishProbePackage)
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, nil)
	if err != nil {
		return err
	}
	request.SetBasicAuth(c.Username, value)
	response, err := c.HTTP.Do(request)
	if err != nil {
		return err
	}
	defer response.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(response.Body, 4096))
	if response.StatusCode != http.StatusAccepted {
		return fmt.Errorf("forge: opening a package upload on %s returned HTTP %d, so the "+
			"credential may not publish there", projectPath, response.StatusCode)
	}
	c.cancelUpload(ctx, response, value)
	return nil
}

// cancelUpload closes the session the proof opened. It is best effort on
// purpose: an abandoned upload holds no package and expires on its own, so a
// failed cancel does not make a successful proof unsuccessful.
func (c *Client) cancelUpload(ctx context.Context, opened *http.Response, value string) {
	location := opened.Header.Get("Location")
	if location == "" {
		return
	}
	session, err := opened.Request.URL.Parse(location)
	if err != nil {
		return
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodDelete, session.String(), nil)
	if err != nil {
		return
	}
	request.SetBasicAuth(c.Username, value)
	response, err := c.HTTP.Do(request)
	if err == nil {
		response.Body.Close()
	}
}

// text performs a GET whose response body is a bare string rather than JSON.
func (c *Client) text(ctx context.Context, path string) (string, error) {
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, c.BaseURL+path, nil)
	if err != nil {
		return "", err
	}
	request.SetBasicAuth(c.Username, c.Token)
	response, err := c.HTTP.Do(request)
	if err != nil {
		return "", err
	}
	defer response.Body.Close()
	switch {
	case response.StatusCode == http.StatusNotFound:
		return "", fmt.Errorf("%w: %s", ErrNotFound, path)
	case response.StatusCode >= 300:
		return "", fmt.Errorf("forge: GET %s returned HTTP %d", path, response.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(response.Body, 4096))
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(strings.Trim(strings.TrimSpace(string(body)), `"`)), nil
}

func (c *Client) call(ctx context.Context, method, path string, body, out any) error {
	encoded, raw := body.([]byte)
	if body != nil && !raw {
		var err error
		encoded, err = json.Marshal(body)
		if err != nil {
			return err
		}
	}
	request, err := http.NewRequestWithContext(ctx, method, c.BaseURL+path, bytes.NewReader(encoded))
	if err != nil {
		return err
	}
	request.SetBasicAuth(c.Username, c.Token)
	request.Header.Set("Accept", "application/json")
	request.Header.Set("Content-Type", "application/json")
	response, err := c.HTTP.Do(request)
	if err != nil {
		return err
	}
	defer response.Body.Close()

	switch {
	case response.StatusCode == http.StatusNotFound:
		return fmt.Errorf("%w: %s", ErrNotFound, path)
	case response.StatusCode >= 300:
		return &httpError{method: method, path: path, status: response.StatusCode}
	}
	if out == nil || response.StatusCode == http.StatusNoContent {
		return nil
	}
	return json.NewDecoder(response.Body).Decode(out)
}

type httpError struct {
	method string
	path   string
	status int
	body   string // GitHub explains a refusal here
}

func (e *httpError) Error() string {
	message := fmt.Sprintf("forge: %s %s returned HTTP %d", e.method, e.path, e.status)
	if e.body != "" {
		message += ": " + e.body
	}
	return message
}
