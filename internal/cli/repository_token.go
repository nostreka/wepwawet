package cli

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/nostreka/wepwawet/internal/authority"
	"github.com/nostreka/wepwawet/internal/forge"
	"github.com/nostreka/wepwawet/internal/identity"
	"github.com/nostreka/wepwawet/internal/store"
	"github.com/nostreka/wepwawet/internal/token"
)

const (
	defaultRepositoryTokenOverlap = time.Minute
	maxRepositoryTokenOverlap     = 10 * time.Minute
)

func runRepositoryRotateToken(args []string, stdout io.Writer) error {
	flags := flag.NewFlagSet("repository rotate-token", flag.ContinueOnError)
	project := flags.String("project", "", "bound OneDev project path")
	rotationID := flags.String("rotation", "", "resume or replay this durable rotation id")
	overlapText := flags.String("overlap", defaultRepositoryTokenOverlap.String(),
		"bounded old/new acceptance window (maximum 10m)")
	if err := flags.Parse(args); err != nil {
		return err
	}
	path := strings.Trim(*project, "/")
	if (path == "") == (*rotationID == "") {
		return errors.New("pass exactly one of --project or --rotation")
	}
	if *rotationID != "" && *overlapText != defaultRepositoryTokenOverlap.String() {
		return errors.New("--overlap is used only when starting a rotation with --project")
	}
	overlap, err := time.ParseDuration(*overlapText)
	if err != nil || overlap <= 0 || overlap > maxRepositoryTokenOverlap {
		return errors.New("--overlap must be a positive duration no greater than 10m")
	}

	database, err := openStore()
	if err != nil {
		return err
	}
	defer database.Close()

	var rotation store.RepositoryTokenRotation
	if *rotationID != "" {
		rotation, err = database.RepositoryTokenRotationByID(*rotationID)
		if errors.Is(err, store.ErrNotFound) {
			return fmt.Errorf("rotation %s is not recorded", *rotationID)
		}
		if err != nil {
			return err
		}
		if rotation.CompletedAt != "" {
			repository, err := database.RepositoryByID(rotation.RepositoryID)
			if err != nil {
				return err
			}
			fmt.Fprint(stdout, repositoryTokenRotationReport(repository, rotation))
			return nil
		}
	}

	client, err := openAuthority()
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), maxRepositoryTokenOverlap+2*time.Minute)
	defer cancel()
	forgeClient, err := openOneDev(ctx, client)
	if err != nil {
		return err
	}

	var repository store.Repository
	if *rotationID == "" {
		projectID, err := forgeClient.ProjectID(ctx, path)
		if err != nil {
			return fmt.Errorf("resolve project %s: %w", path, err)
		}
		repository, err = database.RepositoryByProject(forgeName(), projectID)
		if errors.Is(err, store.ErrNotFound) {
			return fmt.Errorf("%s is not a bound repository", path)
		}
		if err != nil {
			return err
		}
		if err := proveConsistentProject(ctx, forgeClient, repository, path, projectID); err != nil {
			return err
		}
		if !identity.IsDeploymentChild(path) {
			if err := requireRepositoryManager(ctx, forgeClient, projectID, path); err != nil {
				return err
			}
		}
		rotation, err = startRepositoryTokenRotation(ctx, database, client, repository, overlap)
		if err != nil {
			return err
		}
	} else {
		repository, err = database.RepositoryByID(rotation.RepositoryID)
		if err != nil {
			return err
		}
	}

	fmt.Fprintf(stdout, "rotating repository=%s identity=%s rotation=%s overlap=%s\n",
		repository.ProjectPath, identity.Repository(repository.Forge, repository.ProjectID),
		rotation.ID, rotation.OverlapDuration)
	rotation, err = finishRepositoryTokenRotation(ctx, database, client, forgeClient,
		repository, rotation)
	if err != nil {
		return err
	}
	fmt.Fprint(stdout, repositoryTokenRotationReport(repository, rotation))
	return nil
}

func startRepositoryTokenRotation(ctx context.Context, database *store.Store,
	client *authority.Client, repository store.Repository,
	overlap time.Duration) (store.RepositoryTokenRotation, error) {
	guard, err := database.LockRepositoryUse(repository.ID)
	if err != nil {
		return store.RepositoryTokenRotation{}, err
	}
	defer guard.Close()

	if active, err := database.ActiveRepositoryTokenRotation(repository.ID); err == nil {
		return active, nil
	} else if !errors.Is(err, store.ErrNotFound) {
		return store.RepositoryTokenRotation{}, err
	}

	material, currentVersion, err := client.GetKVVersion(ctx, repository.TokenAuthority)
	if err != nil {
		return store.RepositoryTokenRotation{}, fmt.Errorf("read the repository token: %w", err)
	}
	if material["token"] == "" || currentVersion <= 0 {
		return store.RepositoryTokenRotation{}, errors.New("the repository token authority record is incomplete")
	}

	if material["token_id"] != repository.TokenID {
		return recoverRepositoryTokenRotation(database, repository, material, currentVersion)
	}

	issued, err := token.New()
	if err != nil {
		return store.RepositoryTokenRotation{}, err
	}
	rotationID := "rr-" + issued.ID
	newVersion, err := client.RotateRepositoryToken(ctx, repository.TokenAuthority,
		rotationID, repository.TokenID, issued.ID, issued.Value, overlap.String(), currentVersion)
	if err != nil {
		return store.RepositoryTokenRotation{}, fmt.Errorf("write the rotated repository token: %w", err)
	}
	return database.BeginRepositoryTokenRotation(store.RepositoryTokenRotation{
		ID: rotationID, RepositoryID: repository.ID,
		PreviousTokenID: repository.TokenID, PreviousTokenVerifier: repository.TokenVerifier,
		PreviousAuthorityVersion: currentVersion, TokenID: issued.ID,
		TokenVerifier: issued.Verifier, AuthorityVersion: newVersion,
		OverlapDuration: overlap,
	})
}

// recoverRepositoryTokenRotation reconstructs only a verifier from the exact
// value already written to OpenBao. The value stays in memory and is never
// persisted or reported.
func recoverRepositoryTokenRotation(database *store.Store, repository store.Repository,
	material map[string]string, currentVersion int) (store.RepositoryTokenRotation, error) {
	if material["rotation_id"] == "" || material["previous_token_id"] != repository.TokenID {
		return store.RepositoryTokenRotation{}, errors.New("the repository token does not match its authority record")
	}
	overlap, err := time.ParseDuration(material["overlap"])
	if err != nil || overlap <= 0 || overlap > maxRepositoryTokenOverlap {
		return store.RepositoryTokenRotation{}, errors.New("the repository token authority record has an invalid overlap")
	}
	issued, err := token.FromValue(material["token"])
	if err != nil || issued.ID != material["token_id"] {
		return store.RepositoryTokenRotation{}, errors.New("the rotated repository token authority record is invalid")
	}
	return database.BeginRepositoryTokenRotation(store.RepositoryTokenRotation{
		ID: material["rotation_id"], RepositoryID: repository.ID,
		PreviousTokenID: repository.TokenID, PreviousTokenVerifier: repository.TokenVerifier,
		PreviousAuthorityVersion: currentVersion - 1, TokenID: issued.ID,
		TokenVerifier: issued.Verifier, AuthorityVersion: currentVersion,
		OverlapDuration: overlap,
	})
}

func finishRepositoryTokenRotation(ctx context.Context, database *store.Store,
	client *authority.Client, forgeClient *forge.Client, repository store.Repository,
	rotation store.RepositoryTokenRotation) (store.RepositoryTokenRotation, error) {
	guard, err := database.LockRepositoryUse(repository.ID)
	if err != nil {
		return store.RepositoryTokenRotation{}, err
	}
	defer guard.Close()

	if rotation.CompletedAt != "" {
		return rotation, nil
	}
	if rotation.RevokedAt == "" {
		material, version, err := client.GetKVVersion(ctx, repository.TokenAuthority)
		if err != nil {
			return rotation, fmt.Errorf("read the rotated repository token: %w", err)
		}
		if version != rotation.AuthorityVersion || material["token_id"] != rotation.TokenID ||
			material["token"] == "" {
			return rotation, errors.New("the rotated repository token does not match its authority record")
		}
		if err := forgeClient.SetJobSecret(ctx, repository.ProjectID, forge.JobSecretName,
			material["token"], repositoryTokenAuthorization(repository.ProjectPath,
				repository.DefaultBranch)); err != nil {
			return rotation, fmt.Errorf("materialize the rotated repository token: %w", err)
		}
		rotation, err = database.StartRepositoryTokenOverlap(rotation.ID)
		if err != nil {
			return rotation, err
		}
		deadline, err := time.Parse(time.RFC3339Nano, rotation.OverlapUntil)
		if err != nil {
			return rotation, err
		}
		if delay := time.Until(deadline); delay > 0 {
			timer := time.NewTimer(delay)
			defer timer.Stop()
			select {
			case <-ctx.Done():
				return rotation, ctx.Err()
			case <-timer.C:
			}
		}
		rotation, err = database.RevokeRepositoryTokenRotation(rotation.ID)
		if err != nil {
			return rotation, err
		}
	}
	if err := client.DestroyKVVersion(ctx, repository.TokenAuthority,
		rotation.PreviousAuthorityVersion); err != nil {
		return rotation, fmt.Errorf("destroy the revoked repository token generation: %w", err)
	}
	return database.CompleteRepositoryTokenRotation(rotation.ID)
}

func repositoryTokenRotationReport(repository store.Repository,
	rotation store.RepositoryTokenRotation) string {
	return fmt.Sprintf("rotated repository=%s identity=%s rotation=%s previous_token_id=%s "+
		"token_id=%s overlap_started=%s overlap_ended=%s previous=revoked authority_generation=%d\n",
		repository.ProjectPath, identity.Repository(repository.Forge, repository.ProjectID),
		rotation.ID, rotation.PreviousTokenID, rotation.TokenID,
		rotation.OverlapStartedAt, rotation.RevokedAt, rotation.AuthorityVersion)
}
