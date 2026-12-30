package cli

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"time"

	"github.com/nostreka/wepwawet/internal/authority"
	"github.com/nostreka/wepwawet/internal/forge"
	"github.com/nostreka/wepwawet/internal/identity"
	"github.com/nostreka/wepwawet/internal/store"
)

func runRepositoryUnbind(args []string, stdout io.Writer) error {
	flags := flag.NewFlagSet("repository unbind", flag.ContinueOnError)
	project := flags.String("project", "", "bound repository path, for example acme/app")
	if err := flags.Parse(args); err != nil {
		return err
	}
	path := projectPath(*project)
	if path == "" {
		return errors.New("--project is required")
	}

	database, err := openStore()
	if err != nil {
		return err
	}
	defer database.Close()
	repository, guard, err := database.BeginRepositoryUnbind(forgeName(), path)
	if errors.Is(err, store.ErrNotFound) {
		fmt.Fprintf(stdout, "unbound repository=%s already-absent\n", path)
		return nil
	} else if err != nil {
		return err
	}
	defer guard.Close()

	// A GitHub binding issued nothing that could be revoked.
	if repository.Forge == forge.OneDevName {
		if err := revokeOneDevBinding(database, repository); err != nil {
			return err
		}
	}
	if err := database.UnbindRepository(repository.ID); err != nil {
		return err
	}
	fmt.Fprintf(stdout, "unbound repository=%s identity=%s\n",
		path, identity.Repository(repository.Forge, repository.ProjectID))
	return nil
}

func revokeOneDevBinding(database *store.Store, repository store.Repository) error {
	client, err := openAuthority()
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	forgeClient, err := openOneDev(ctx, client)
	if err != nil {
		return err
	}
	if err := reconcileRegistryCredentialWithout(ctx, database, forgeClient, repository); err != nil {
		return err
	}
	return revokeBindingAuthorities(ctx, database, client, forgeClient, repository)
}

func revokeBindingAuthorities(ctx context.Context, database *store.Store, client *authority.Client,
	forgeClient *forge.Client, repository store.Repository) error {
	projectGone := false
	if _, err := forgeClient.ProjectID(ctx, repository.ProjectPath); errors.Is(err, forge.ErrNotFound) {
		projectGone = true
	} else if err != nil {
		return fmt.Errorf("resolve project %s: %w", repository.ProjectPath, err)
	}

	// A rotation caught mid-handoff owns two identities: the one it minted and
	// the one it has not revoked yet. Unbinding revokes both, because the
	// publisher record names only whichever of them is current.
	rotation, err := database.InFlightPublisherRotation(repository.ID)
	switch {
	case errors.Is(err, store.ErrNotFound):
	case err != nil:
		return err
	default:
		for _, tokenID := range []int64{rotation.TokenID, rotation.PriorTokenID} {
			if tokenID == 0 {
				continue
			}
			if err := forgeClient.DeleteAccessToken(ctx, tokenID); err != nil &&
				!errors.Is(err, forge.ErrNotFound) {
				return fmt.Errorf("revoke publisher token %d of rotation %s: %w", tokenID,
					rotation.ID, err)
			}
		}
	}

	publisher, err := database.PublisherOf(repository.ID)
	switch {
	case errors.Is(err, store.ErrNotFound):
	case err != nil:
		return err
	default:
		if err := forgeClient.DeleteAccessToken(ctx, publisher.ForgeTokenID); err != nil &&
			!errors.Is(err, forge.ErrNotFound) {
			return fmt.Errorf("revoke publisher token %s: %w", publisher.TokenName, err)
		}
		if err := client.DestroyGenerated(ctx, publisher.AuthorityPath); err != nil {
			return fmt.Errorf("destroy publisher authority kv/%s: %w", publisher.AuthorityPath, err)
		}
		if !projectGone {
			if err := forgeClient.RemoveJobSecret(ctx, repository.ProjectID, forge.PublisherSecretName); err != nil &&
				!errors.Is(err, forge.ErrNotFound) {
				return fmt.Errorf("remove publisher job secret: %w", err)
			}
		}
	}

	if err := client.DestroyGenerated(ctx, repository.TokenAuthority); err != nil {
		return fmt.Errorf("destroy repository token kv/%s: %w", repository.TokenAuthority, err)
	}
	if !projectGone {
		if err := forgeClient.RemoveJobSecret(ctx, repository.ProjectID, forge.JobSecretName); err != nil &&
			!errors.Is(err, forge.ErrNotFound) {
			return fmt.Errorf("remove repository job secret: %w", err)
		}
	}
	return nil
}

// proveConsistentProject allows a bind to refresh metadata only when the
// recorded path still resolves to the same forge project id. A reused id whose
// old path is gone is refused so the new project cannot inherit the old identity.
func proveConsistentProject(ctx context.Context, forgeClient *forge.Client, bound store.Repository,
	path string, projectID int64) error {
	if bound.ProjectPath == path {
		return nil
	}
	recordedID, err := forgeClient.ProjectID(ctx, bound.ProjectPath)
	switch {
	case errors.Is(err, forge.ErrNotFound):
		return fmt.Errorf("forge project id %d was reused: recorded path %s no longer resolves; "+
			"unbind that identity before binding %s", projectID, bound.ProjectPath, path)
	case err != nil:
		return fmt.Errorf("resolve recorded path %s: %w", bound.ProjectPath, err)
	case recordedID != projectID:
		return fmt.Errorf("forge project id %d does not match recorded path %s (id %d); "+
			"unbind that identity before binding %s", projectID, bound.ProjectPath, recordedID, path)
	}
	return nil
}
