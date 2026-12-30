// Package forge reads and changes the repositories Wepwawet deploys from. Forge
// holds the operations every supported forge provides. Client is the OneDev
// adapter and GitHub the GitHub adapter. What only one of them has stays outside
// the interface: OneDev's access tokens, roles, job secrets and build agents,
// and the identity tokens of GitHub Actions.
package forge

import (
	"context"
	"errors"
)

// The forges an installation can use. The name is half of a repository's
// stable identity.
const (
	OneDevName = "onedev"
	GitHubName = "github"
)

// ErrNotFound reports a missing project, branch or path.
var ErrNotFound = errors.New("forge: not found")

// PreflightJob is the CI job a deployment repository requires before a merge.
const PreflightJob = "preflight-revision"

// Forge is what Wepwawet needs from the host of its repositories. A project ID
// is the forge's own stable repository ID.
type Forge interface {
	// ProjectID resolves a project path such as "example/shop".
	ProjectID(ctx context.Context, path string) (int64, error)
	DefaultBranch(ctx context.Context, projectID int64) (string, error)
	BranchHead(ctx context.Context, projectID int64, branch string) (string, error)
	File(ctx context.Context, projectID int64, revision, path string) ([]byte, error)
	Parents(ctx context.Context, projectID int64, commit string) ([]string, error)
	Contains(ctx context.Context, projectID int64, revision, commit string) (bool, error)

	// PackageDigest reports whether digest exists at this product's package path.
	PackageDigest(ctx context.Context, projectPath, packageName, digest, credential string) (bool, error)
	// SuccessfulBuild reports whether CI has a successful job for commit on branch.
	SuccessfulBuild(ctx context.Context, projectPath, branch, commit string) (bool, error)

	CreateBranch(ctx context.Context, projectID int64, branch, revision string) error
	DeleteBranch(ctx context.Context, projectID int64, branch string) error
	PutFile(ctx context.Context, projectID int64, branch, path, message string, content []byte) error

	PullRequest(ctx context.Context, projectID int64, projectPath, sourceBranch, targetBranch string) (PullRequest, bool, error)
	PullRequestByID(ctx context.Context, projectID, pullRequestID int64) (PullRequest, error)
	CheckPromotionBranch(ctx context.Context, projectID int64, head, tip, subject string, pull PullRequest) error
	CreatePullRequest(ctx context.Context, projectID int64, sourceBranch, targetBranch, title, description string) (PullRequest, error)
	DiscardPullRequest(ctx context.Context, projectID, pullRequestID int64, note string) error
	SetPullRequestDescription(ctx context.Context, projectID, pullRequestID int64, description string) error
	SetAutoMerge(ctx context.Context, projectID, pullRequestID int64, enabled bool) (merged bool, err error)

	// CreateDeployment creates the deployment repository at path for an
	// existing product, with document and ci on branch, and requires the
	// preflight job before a merge. The ID is set once the repository exists,
	// also with an error. notice names a protection the forge does not offer
	// for this repository.
	CreateDeployment(ctx context.Context, productID int64, path, branch, description, message string,
		document, ci []byte) (projectID int64, notice string, err error)
}

// Pull request states.
const (
	PullRequestStatusOpen      = "OPEN"
	PullRequestStatusMerged    = "MERGED"
	PullRequestStatusDiscarded = "DISCARDED"
)

// PullRequest is the value-free state of one pull request. ID addresses it in
// API calls together with its project; Number is the one people see. OneDev
// has a separate internal ID, on GitHub both are the number.
type PullRequest struct {
	ID              int64  `json:"id"`
	Number          int64  `json:"number"`
	SubmitterID     int64  `json:"submitterId"`
	WorkInProgress  bool   `json:"workInProgress"`
	Status          string `json:"status"`
	SourceProjectID int64  `json:"sourceProjectId"`
	TargetProjectID int64  `json:"targetProjectId"`
	SourceBranch    string `json:"sourceBranch"`
	TargetBranch    string `json:"targetBranch"`
	// BaseCommitHash is where the source branch left the target branch. It is
	// set only while the pull request is open.
	BaseCommitHash string `json:"-"`
	AutoMerge      struct {
		Enabled bool `json:"enabled"`
	} `json:"autoMerge"`
}
