package cli

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/nostreka/wepwawet/internal/authority"
	"github.com/nostreka/wepwawet/internal/contract"
	"github.com/nostreka/wepwawet/internal/forge"
	"github.com/nostreka/wepwawet/internal/identity"
	"github.com/nostreka/wepwawet/internal/store"
	"github.com/nostreka/wepwawet/internal/target"
)

const registryTokenName = "wepwawet-registry-pull"

func registryCredentialReport(provisioned bool, busy []string) string {
	state := "reconciled"
	if provisioned {
		state = "provisioned"
	}
	report := " registry_reader=" + state
	if len(busy) > 0 {
		report += " registry_busy_targets=" + strings.Join(busy, ",")
	}
	return report
}

// ensureRegistryCredential makes the target registry login a Wepwawet-owned
// OneDev token. It grants Package Reader on the built-in service image project
// and the bound repositories. The first run replaces an adopted login only
// after the new token can read every product, then queues the ordinary
// value-free target delivery.
func ensureRegistryCredential(ctx context.Context, database *store.Store,
	client *authority.Client, forgeClient *forge.Client) (bool, []string, error) {
	credential, err := database.RegistryCredentialOf(contract.RegistryPullID)
	provisioned := false
	value := "" // known only right after minting; the forge never shows it again
	if errors.Is(err, store.ErrNotFound) {
		credential, value, err = provisionRegistryCredential(ctx, database, forgeClient)
		provisioned = err == nil
	}
	if err != nil {
		return false, nil, err
	}

	ownerID, err := forgeClient.CurrentUserID(ctx)
	if err != nil {
		return provisioned, nil, fmt.Errorf("resolve the registry token owner: %w", err)
	}
	tokenID, err := forgeClient.AccessTokenID(ctx, ownerID, credential.TokenName)
	if err != nil && !errors.Is(err, forge.ErrNotFound) {
		// A forge that did not answer is not a verdict on the token: reporting
		// it as a wrong identity points the operator at deleting a healthy one.
		return provisioned, nil, fmt.Errorf("read the forge identity of the registry token %s: %w",
			credential.TokenName, err)
	}
	recorded := err == nil && tokenID == credential.ForgeTokenID
	active := credential.State == store.RegistryCredentialActive
	if active && !recorded {
		return provisioned, nil, fmt.Errorf("the recorded registry token %s is absent or has a different forge identity",
			credential.TokenName)
	}
	path := authority.GlobalSecretPath(contract.RegistryPullID)
	storedVersion, stored, err := currentRegistryValue(ctx, client, path)
	if err != nil && !errors.Is(err, authority.ErrAbsent) {
		return provisioned, nil, err
	}
	// An adopted login belongs to a person's account, so one of this account is
	// the managed token's: an interrupted run stored it before recording it.
	managed := recorded && strings.HasPrefix(stored, forgeClient.Username+":")
	if !active && value == "" && !managed {
		if tokenID, value, err = replaceRegistryToken(ctx, database, forgeClient, ownerID, tokenID, credential); err != nil {
			return provisioned, nil, err
		}
	}
	roleID, err := forgeClient.RoleID(ctx, forge.RegistryReaderRole)
	if err != nil {
		return provisioned, nil, fmt.Errorf("resolve the %q role: %w", forge.RegistryReaderRole, err)
	}
	projects, err := registryProjects(ctx, database, forgeClient, 0)
	if err != nil {
		return provisioned, nil, err
	}
	if err := forgeClient.ReconcileAccessTokenAuthorizations(ctx, tokenID, roleID, projects); err != nil {
		return provisioned, nil, fmt.Errorf("reconcile registry reader projects: %w", err)
	}

	platform, platformErr := database.PlatformSecretOf(contract.RegistryPullID)
	if platformErr != nil && !errors.Is(platformErr, store.ErrNotFound) {
		return provisioned, nil, platformErr
	}
	version := storedVersion
	if active {
		if platformErr != nil || !managed || storedVersion != platform.AuthorityVersion {
			return provisioned, nil, errors.New("the active managed registry token does not match its authority generation")
		}
	} else if value != "" {
		login := forgeClient.Username + ":" + value
		if _, _, err := target.ParseDockerLogin(login); err != nil {
			return provisioned, nil, errors.New("the managed registry login is not a valid Docker credential")
		}
		if storedVersion == 0 {
			generation, err := client.Adopt(ctx, path, login)
			if err != nil {
				return provisioned, nil, fmt.Errorf("create %s: %w", contract.GlobalIdentity(contract.RegistryPullID), err)
			}
			version = generation.Version
		} else if version, err = client.RotateValue(ctx, path, login, storedVersion); err != nil {
			return provisioned, nil, fmt.Errorf("replace the adopted registry login: %w", err)
		}
	}
	if err := database.RecordPlatformSecret(contract.RegistryPullID, version); err != nil {
		return provisioned, nil, err
	}
	if err := database.ActivateRegistryCredential(contract.RegistryPullID); err != nil {
		return provisioned, nil, err
	}
	busy, err := queueRegistryAuth(database, contract.RegistryPullID, version)
	return provisioned, busy, err
}

func provisionRegistryCredential(ctx context.Context, database *store.Store,
	forgeClient *forge.Client) (store.RegistryCredential, string, error) {
	ownerID, err := forgeClient.CurrentUserID(ctx)
	if err != nil {
		return store.RegistryCredential{}, "", fmt.Errorf("resolve the registry token owner: %w", err)
	}
	if _, err := forgeClient.AccessTokenID(ctx, ownerID, registryTokenName); err == nil {
		return store.RegistryCredential{}, "", fmt.Errorf("the forge account already owns an unrecorded access token named %s; delete it and retry",
			registryTokenName)
	} else if !errors.Is(err, forge.ErrNotFound) {
		return store.RegistryCredential{}, "", fmt.Errorf("read the forge account's access tokens: %w", err)
	}
	tokenID, value, err := forgeClient.CreateAccessToken(ctx, ownerID, registryTokenName)
	if err != nil {
		return store.RegistryCredential{}, "", fmt.Errorf("create the registry pull token: %w", err)
	}
	if err := database.RecordRegistryCredential(contract.RegistryPullID, tokenID, registryTokenName); err != nil {
		if cleanupErr := forgeClient.DeleteAccessToken(ctx, tokenID); cleanupErr != nil {
			return store.RegistryCredential{}, "", fmt.Errorf("record the registry token: %w; cleanup left OneDev access token %d: %v",
				err, tokenID, cleanupErr)
		}
		return store.RegistryCredential{}, "", fmt.Errorf("record the registry token: %w", err)
	}
	credential, err := database.RegistryCredentialOf(contract.RegistryPullID)
	return credential, value, err
}

// replaceRegistryToken mints the unfinished registry token again. Nothing uses
// existing, the token of its name an interrupted run left: its value is lost.
func replaceRegistryToken(ctx context.Context, database *store.Store, forgeClient *forge.Client,
	ownerID, existing int64, credential store.RegistryCredential) (int64, string, error) {
	if existing != 0 {
		if err := forgeClient.DeleteAccessToken(ctx, existing); err != nil {
			return 0, "", fmt.Errorf("remove the unfinished registry token: %w", err)
		}
	}
	tokenID, value, err := forgeClient.CreateAccessToken(ctx, ownerID, credential.TokenName)
	if err != nil {
		return 0, "", fmt.Errorf("create the registry pull token: %w", err)
	}
	if err := database.ReplaceRegistryToken(credential.SecretID, tokenID); err != nil {
		return 0, "", fmt.Errorf("record the registry token: %w", err)
	}
	return tokenID, value, nil
}

func currentRegistryValue(ctx context.Context, client *authority.Client, path string) (int, string, error) {
	value, err := client.ReadValue(ctx, path)
	if err != nil {
		return 0, "", fmt.Errorf("read the current registry login: %w", err)
	}
	version, err := client.CurrentVersion(ctx, path)
	if err != nil {
		return 0, "", fmt.Errorf("read the current registry generation: %w", err)
	}
	return version, value, nil
}

// reconcileRegistryCredentialWithout removes one product from the managed
// reader scope before its repository binding disappears. A deployment child or
// an installation without a managed token has nothing to change.
func reconcileRegistryCredentialWithout(ctx context.Context, database *store.Store,
	forgeClient *forge.Client, repository store.Repository) error {
	if identity.IsDeploymentChild(repository.ProjectPath) {
		return nil
	}
	credential, err := database.RegistryCredentialOf(contract.RegistryPullID)
	if errors.Is(err, store.ErrNotFound) {
		return nil
	}
	if err != nil {
		return err
	}
	roleID, err := forgeClient.RoleID(ctx, forge.RegistryReaderRole)
	if err != nil {
		return fmt.Errorf("resolve the %q role: %w", forge.RegistryReaderRole, err)
	}
	projects, err := registryProjects(ctx, database, forgeClient, repository.ID)
	if err != nil {
		return err
	}
	if err := forgeClient.ReconcileAccessTokenAuthorizations(ctx, credential.ForgeTokenID, roleID, projects); err != nil {
		return fmt.Errorf("remove %s from the registry reader scope: %w", repository.ProjectPath, err)
	}
	return nil
}

func registryProjects(ctx context.Context, database *store.Store, forgeClient *forge.Client,
	excludeRepositoryID int64) ([]int64, error) {
	builtInProjectID, err := forgeClient.ProjectID(ctx, "nostreka/wepwawet")
	if err != nil {
		return nil, fmt.Errorf("resolve the built-in service image project nostreka/wepwawet: %w", err)
	}
	repositories, err := database.ListRepositories()
	if err != nil {
		return nil, err
	}
	projects := make([]int64, 0, len(repositories)+1)
	projects = append(projects, builtInProjectID)
	for _, repository := range repositories {
		if repository.ID == excludeRepositoryID || repository.UnbindingAt != "" || identity.IsDeploymentChild(repository.ProjectPath) {
			continue
		}
		projects = append(projects, repository.ProjectID)
	}
	slices.Sort(projects)
	return slices.Compact(projects), nil
}
