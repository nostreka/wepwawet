package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"time"

	"github.com/nostreka/wepwawet/internal/forge"
	"github.com/nostreka/wepwawet/internal/identity"
	"github.com/nostreka/wepwawet/internal/store"
)

// runGitHubBind binds a GitHub repository or refreshes its path and default
// branch. Its Actions jobs prove who they are with the identity GitHub signs
// for them and publish with their built-in token, so there is no credential to
// issue here.
func runGitHubBind(path string, stdout io.Writer) error {
	database, err := openStore()
	if err != nil {
		return err
	}
	defer database.Close()
	client, err := openAuthority()
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	gitHub, err := openForge(ctx, client)
	if err != nil {
		return err
	}
	projectID, err := gitHub.ProjectID(ctx, path)
	if err != nil {
		return fmt.Errorf("resolve repository %s: %w", path, err)
	}
	branch, err := gitHub.DefaultBranch(ctx, projectID)
	if err != nil {
		return fmt.Errorf("resolve the default branch of %s: %w", path, err)
	}
	if _, err := gitHub.BranchHead(ctx, projectID, branch); err != nil {
		return fmt.Errorf("resolve branch %s of %s: %w", branch, path, err)
	}
	guard, err := database.LockRepositoryBinding(forgeName(), path, projectID)
	if err != nil {
		return err
	}
	defer guard.Close()

	if other, err := database.RepositoryByPath(forgeName(), path); err == nil && other.ProjectID != projectID {
		return fmt.Errorf("repository path %s is already held by %s", path,
			identity.Repository(other.Forge, other.ProjectID))
	} else if err != nil && !errors.Is(err, store.ErrNotFound) {
		return err
	}
	verb := "refreshed"
	bound, err := database.RepositoryByProject(forgeName(), projectID)
	switch {
	case errors.Is(err, store.ErrNotFound):
		verb = "bound"
		bound, err = recordGitHubBinding(database, path, projectID, branch)
	case err == nil:
		bound, err = database.RefreshRepository(bound.ID, path, branch)
	}
	if err != nil {
		return err
	}
	fmt.Fprintf(stdout, "%s repository=%s identity=%s branch=%s\n", verb, bound.ProjectPath,
		identity.Repository(bound.Forge, bound.ProjectID), bound.DefaultBranch)
	return nil
}

// recordGitHubBinding stores a binding without a token. The token ID is only a
// unique name here: nothing splits into it and the empty verifier matches no
// secret.
func recordGitHubBinding(database *store.Store, path string, projectID int64, branch string) (store.Repository, error) {
	return database.BindRepository(store.Binding{
		Forge: forge.GitHubName, ProjectPath: path, ProjectID: projectID, DefaultBranch: branch,
		TokenID: fmt.Sprintf("github-actions/%d", projectID),
	})
}
