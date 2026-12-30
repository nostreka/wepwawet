package cli

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"sort"
	"strings"
	"time"

	"github.com/nostreka/wepwawet/internal/authority"
	"github.com/nostreka/wepwawet/internal/forge"
	"github.com/nostreka/wepwawet/internal/identity"
	"github.com/nostreka/wepwawet/internal/store"
)

// errRepositoryManagerMissing names the one authorization an owner must grant
// before a product repository can be bound.
var errRepositoryManagerMissing = errors.New("the forge account does not hold the " +
	forge.ManagerRole + " role on this project")

// requireRepositoryManager refuses a product binding unless the forge account
// already holds that exact role directly on that exact project. OneDev does not
// let the runtime account bootstrap its own project management, so the grant is
// an owner-made prerequisite; checking it before anything is written is what
// keeps a missing grant from leaving half-issued credentials behind.
//
// Only this exact user-and-role pair satisfies it. Project Owner, a built-in
// role, a grant inherited from a parent project and any other authorization
// that happens to manage the project are not accepted, because a binding's
// authority is meant to be the role the design names and no more.
func requireRepositoryManager(ctx context.Context, forgeClient *forge.Client, projectID int64,
	path string) error {
	userID, err := forgeClient.CurrentUserID(ctx)
	if err != nil {
		return fmt.Errorf("%w: the forge account could not be resolved: %w",
			errRepositoryManagerMissing, err)
	}
	roleID, err := forgeClient.RoleID(ctx, forge.ManagerRole)
	if err != nil {
		return fmt.Errorf("%w: the %q role could not be resolved: %w",
			errRepositoryManagerMissing, forge.ManagerRole, err)
	}
	granted, err := forgeClient.HasUserAuthorization(ctx, projectID, userID, roleID)
	if err != nil {
		return fmt.Errorf("%w: the authorizations of %s could not be read: %w",
			errRepositoryManagerMissing, path, err)
	}
	if !granted {
		return fmt.Errorf("%w: an owner must grant the %q role to the forge account on %s itself "+
			"before it can be bound", errRepositoryManagerMissing, forge.ManagerRole, path)
	}
	return nil
}

// publisherTokenName is the deterministic OneDev name of one repository's
// package publisher. Access token names are unique per owner, so deriving the
// name from the repository's stable project id makes a second publisher for the
// same repository visible before it is created, and one for another repository
// impossible to confuse with it.
func publisherTokenName(projectID int64) string {
	return fmt.Sprintf("wepwawet-publisher-%d", projectID)
}

// ensurePublisher gives a bound product repository the OneDev package publisher
// its CI pushes images with, and reports whether this run provisioned it.
//
// Only a product repository receives one: a deployment child submits revisions
// and publishes nothing, so binding one never creates a publishing identity.
// Provisioning refuses instead of reconciling when any part of a publisher is
// already there, because a credential Wepwawet did not issue is one it cannot
// vouch for. Once recorded, a repeated bind re-materializes the job secret from
// the authority and issues no second token.
func ensurePublisher(ctx context.Context, database *store.Store, client *authority.Client,
	forgeClient *forge.Client, repository store.Repository) (store.Publisher, bool, error) {
	if identity.IsDeploymentChild(repository.ProjectPath) {
		return store.Publisher{}, false, nil
	}
	if err := forgeClient.EnsurePackageManagement(ctx, repository.ProjectID); err != nil {
		return store.Publisher{}, false, fmt.Errorf("publishing on %s requires OneDev package "+
			"management (packManagement=true); could not enable or verify it on that exact "+
			"project: %w; enable Packages in its project settings and retry binding",
			repository.ProjectPath, err)
	}
	existing, err := database.PublisherOf(repository.ID)
	switch {
	case errors.Is(err, store.ErrNotFound):
		return provisionPublisher(ctx, database, client, forgeClient, repository, "")
	case err != nil:
		return store.Publisher{}, false, err
	}
	value, err := client.ReadGeneration(ctx, existing.AuthorityPath, existing.AuthorityVersion)
	if err != nil {
		return store.Publisher{}, false, fmt.Errorf("read the recorded publisher: %w", err)
	}
	if err := materializePublisher(ctx, forgeClient, repository, existing, value); err != nil {
		return store.Publisher{}, false, err
	}
	return existing, false, nil
}

// provisionPublisher issues one repository's publishing identity: a OneDev
// access token of its own, authorized on that exact project with the
// package-only role, its value kept in the authority and materialized as the
// repository's publisher job secret.
//
// authorizedSecret names the one job secret this run may overwrite. Ordinary
// binding authorizes none, so any publisher already in place refuses; an
// explicit replacement authorizes the secret the operator named, which is how a
// prior credential occupying Wepwawet's own secret name is replaced rather than
// making the repository unbindable.
func provisionPublisher(ctx context.Context, database *store.Store, client *authority.Client,
	forgeClient *forge.Client, repository store.Repository,
	authorizedSecret string) (store.Publisher, bool, error) {
	name := publisherTokenName(repository.ProjectID)
	path := authority.PublisherPath(repository.Forge, repository.ProjectID)
	refuse := func(format string, args ...any) (store.Publisher, bool, error) {
		return store.Publisher{}, false, fmt.Errorf(format+
			"; binding never adopts or replaces a publishing identity it did not issue, so run "+
			"`wepwawet repository replace-publisher --project %s` to hand %s over to a fresh "+
			"Wepwawet publisher, or remove the existing one before binding it again",
			append(args, repository.ProjectPath, repository.ProjectPath)...)
	}
	orphaned := func(format string, args ...any) (store.Publisher, bool, error) {
		return store.Publisher{}, false, fmt.Errorf(format+
			"; no publisher record owns this material. Delete the OpenBao KV metadata at kv/%s "+
			"and the current OneDev account's access token named %s if present, then retry; "+
			"both cleanup actions use identity only and do not require either credential value",
			append(args, path, name)...)
	}

	// Everything below this point is a read. Provisioning refuses before its
	// first mutation when any part of a publisher already exists.
	switch _, err := client.CurrentVersion(ctx, path); {
	case err == nil:
		return orphaned("the authority already holds publisher material at kv/%s", path)
	case !errors.Is(err, authority.ErrAbsent):
		return store.Publisher{}, false, fmt.Errorf("read kv/%s: %w", path, err)
	}
	present, err := forgeClient.HasJobSecret(ctx, repository.ProjectID, forge.PublisherSecretName)
	if err != nil {
		return store.Publisher{}, false, fmt.Errorf("read the job secrets of %s: %w",
			repository.ProjectPath, err)
	}
	if present && forge.PublisherSecretName != authorizedSecret {
		return refuse("%s already defines the job secret %s", repository.ProjectPath,
			forge.PublisherSecretName)
	}
	ownerID, err := forgeClient.CurrentUserID(ctx)
	if err != nil {
		return store.Publisher{}, false, fmt.Errorf("resolve the forge account: %w", err)
	}
	switch _, err := forgeClient.AccessTokenID(ctx, ownerID, name); {
	case err == nil:
		return orphaned("the forge account already owns an access token named %s", name)
	case !errors.Is(err, forge.ErrNotFound):
		return store.Publisher{}, false, fmt.Errorf("read the forge account's access tokens: %w", err)
	}
	roleID, err := forgeClient.RoleID(ctx, forge.PublisherRole)
	if err != nil {
		return store.Publisher{}, false, fmt.Errorf("resolve the %q role, which is what keeps a "+
			"publisher to packages alone: %w", forge.PublisherRole, err)
	}

	tokenID, value, err := forgeClient.CreateAccessToken(ctx, ownerID, name)
	if err != nil {
		return store.Publisher{}, false, fmt.Errorf("create the publisher access token: %w", err)
	}
	// The identity exists from here. Until it is recorded, a failure undoes it,
	// so a retry starts from nothing rather than from the wreckage of this run.
	generation, err := client.Adopt(ctx, path, value)
	if err != nil {
		return store.Publisher{}, false, discardPublisher(ctx, client, forgeClient, "", tokenID,
			fmt.Errorf("store the publisher in the authority: %w", err))
	}
	if err := forgeClient.AuthorizeAccessToken(ctx, tokenID, repository.ProjectID, roleID); err != nil {
		return store.Publisher{}, false, discardPublisher(ctx, client, forgeClient, path, tokenID,
			fmt.Errorf("authorize the publisher on %s: %w", repository.ProjectPath, err))
	}
	publisher := store.Publisher{
		RepositoryID:     repository.ID,
		ForgeTokenID:     tokenID,
		TokenName:        name,
		AuthorityPath:    path,
		AuthorityVersion: generation.Version,
	}
	if err := database.RecordPublisher(publisher); err != nil {
		return store.Publisher{}, false, discardPublisher(ctx, client, forgeClient, path, tokenID,
			fmt.Errorf("record the publisher: %w", err))
	}
	// The record is what a retry resumes from: it re-materializes the job secret
	// from the authority instead of issuing a second identity.
	if err := materializePublisher(ctx, forgeClient, repository, publisher, value); err != nil {
		return store.Publisher{}, false, fmt.Errorf("%w; the publisher is provisioned, so retry", err)
	}
	return publisher, true, nil
}

// productReleaseBranches returns the current default branch followed by the
// stable, sorted set of additional product release branches.
func productReleaseBranches(repository store.Repository, publisher store.Publisher) []string {
	branches := []string{repository.DefaultBranch}
	if publisher.ExtraReleaseBranches == "" {
		return branches
	}
	branches = append(branches, strings.Split(publisher.ExtraReleaseBranches, "\n")...)
	return branches
}

func publisherAuthorization(repository store.Repository, publisher store.Publisher) string {
	branches := productReleaseBranches(repository, publisher)
	terms := make([]string, 0, len(branches))
	for _, branch := range branches {
		terms = append(terms, fmt.Sprintf("on branch %q", branch))
	}
	return strings.Join(terms, " or ")
}

// materializePublisher writes the publisher job secret, authorized only for
// the default branch and explicitly configured additional release branches.
func materializePublisher(ctx context.Context, forgeClient *forge.Client, repository store.Repository,
	publisher store.Publisher, value string) error {
	if err := forgeClient.SetJobSecret(ctx, repository.ProjectID, forge.PublisherSecretName, value,
		publisherAuthorization(repository, publisher)); err != nil {
		return fmt.Errorf("materialize the publisher job secret: %w", err)
	}
	return nil
}

// resolveReleaseBranches validates an explicit complete branch policy and
// returns only its non-default members for durable storage. The default branch
// is implicit so a later rename keeps the product release policy aligned.
func resolveReleaseBranches(ctx context.Context, forgeClient *forge.Client,
	repository store.Repository, raw string) (string, error) {
	wanted := map[string]bool{}
	for _, candidate := range strings.Split(raw, ",") {
		branch := strings.TrimSpace(candidate)
		if branch == "" || strings.ContainsAny(branch, "\r\n") {
			return "", errors.New("--release-branches must be a comma-separated list of branch names")
		}
		wanted[branch] = true
	}
	if !wanted[repository.DefaultBranch] {
		return "", fmt.Errorf("--release-branches must include the default branch %s",
			repository.DefaultBranch)
	}
	delete(wanted, repository.DefaultBranch)
	extra := make([]string, 0, len(wanted))
	for branch := range wanted {
		if _, err := forgeClient.BranchHead(ctx, repository.ProjectID, branch); err != nil {
			return "", fmt.Errorf("resolve publisher branch %s of %s: %w",
				branch, repository.ProjectPath, err)
		}
		extra = append(extra, branch)
	}
	sort.Strings(extra)
	return strings.Join(extra, "\n"), nil
}

// configureReleaseBranches persists an explicit branch policy before
// materializing it. A failed forge write is repaired by an ordinary repeated
// bind, which reads the stored policy and writes both job secrets again.
func configureReleaseBranches(ctx context.Context, database *store.Store,
	client *authority.Client, forgeClient *forge.Client, repository store.Repository,
	publisher store.Publisher, extra string) (store.Publisher, error) {
	if publisher.ExtraReleaseBranches == extra {
		return publisher, nil
	}
	if err := database.SetPublisherExtraReleaseBranches(repository.ID, extra); err != nil {
		return store.Publisher{}, fmt.Errorf("record publisher branches: %w", err)
	}
	publisher.ExtraReleaseBranches = extra
	value, err := client.ReadGeneration(ctx, publisher.AuthorityPath, publisher.AuthorityVersion)
	if err != nil {
		return store.Publisher{}, fmt.Errorf("read the recorded publisher: %w", err)
	}
	if err := materializePublisher(ctx, forgeClient, repository, publisher, value); err != nil {
		return store.Publisher{}, err
	}
	return publisher, nil
}

// discardPublisher removes what a failed provisioning already created and
// returns the failure to report. Cleanup is best effort: whatever survives is
// named, because an operator finishing forward needs to know exactly what is
// still there.
func discardPublisher(ctx context.Context, client *authority.Client, forgeClient *forge.Client,
	authorityPath string, tokenID int64, cause error) error {
	var remaining []string
	if authorityPath != "" {
		if err := client.DestroyGenerated(ctx, authorityPath); err != nil {
			remaining = append(remaining, fmt.Sprintf("the authority material at kv/%s (%v)",
				authorityPath, err))
		}
	}
	if err := forgeClient.DeleteAccessToken(ctx, tokenID); err != nil {
		remaining = append(remaining, fmt.Sprintf("the OneDev access token %d (%v)", tokenID, err))
	}
	if len(remaining) == 0 {
		return cause
	}
	return fmt.Errorf("%w; cleanup left %s in place, so remove it before binding again",
		cause, strings.Join(remaining, " and "))
}

// publisherReport describes a provisioned publisher in the value-free terms a
// result line may carry. A repository that holds no publisher reports nothing.
func publisherReport(publisher store.Publisher, provisioned bool) string {
	if publisher.TokenName == "" {
		return ""
	}
	state := "present"
	if provisioned {
		state = "provisioned"
	}
	return fmt.Sprintf(" publisher=%s publisher_token=%s publisher_authority=kv/%s publisher_job_secret=%s",
		state, publisher.TokenName, publisher.AuthorityPath, forge.PublisherSecretName)
}

func releaseBranchReport(repository store.Repository, publisher store.Publisher) string {
	if publisher.TokenName == "" {
		return ""
	}
	return " release_branches=" + strings.Join(productReleaseBranches(repository, publisher), ",")
}

// runRepositoryReplacePublisher hands one already bound product repository from
// a manually owned publishing identity to a Wepwawet-issued one.
//
// The prior credential is named, never read: the run learns which job secret
// carries it and which OneDev access token is its external identity, and takes
// neither value into the authority nor into the store. The handoff is ordered
// so the repository is never left unable to publish — issue, prove, revoke —
// and the run reports success only once the prior identity is gone.
func runRepositoryReplacePublisher(args []string, stdout io.Writer) error {
	flags := flag.NewFlagSet("repository replace-publisher", flag.ContinueOnError)
	project := flags.String("project", "", "bound product project path, for example acme/app")
	priorSecret := flags.String("prior-secret", "",
		"job secret that carries the manually owned publisher today")
	priorToken := flags.String("prior-token", "",
		"name of the access token the forge account owns as the prior publisher")
	confirm := flags.String("confirm", "", "exact project path whose publisher is replaced")
	if err := flags.Parse(args); err != nil {
		return err
	}
	path := strings.Trim(*project, "/")
	switch {
	case path == "" || *priorSecret == "" || *priorToken == "":
		return errors.New("--project, --prior-secret and --prior-token are required")
	case *confirm != path:
		return fmt.Errorf("replacing a publishing identity is owner-authorized: --confirm %s", path)
	}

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
	forgeClient, err := openOneDev(ctx, client)
	if err != nil {
		return err
	}

	if identity.IsDeploymentChild(path) {
		return fmt.Errorf("%s is a deployment child; it submits revisions and holds no publisher",
			path)
	}
	projectID, err := forgeClient.ProjectID(ctx, path)
	if err != nil {
		return fmt.Errorf("resolve project %s: %w", path, err)
	}
	repository, err := database.RepositoryByProject(forgeName(), projectID)
	if errors.Is(err, store.ErrNotFound) {
		return fmt.Errorf("%s is not bound, so Wepwawet owns nothing to replace there", path)
	} else if err != nil {
		return err
	}
	// The same authority boundary binding uses, for the same reason: the exact
	// runtime account holding the exact stable role directly on this exact
	// product, verified before any authority, store or forge mutation.
	if err := requireRepositoryManager(ctx, forgeClient, projectID, path); err != nil {
		return err
	}

	guard, err := database.LockRepositoryUse(repository.ID)
	if err != nil {
		return err
	}
	defer guard.Close()

	replacement, err := database.PublisherReplacementOf(repository.ID)
	switch {
	case errors.Is(err, store.ErrNotFound):
		if replacement, err = beginReplacement(ctx, database, forgeClient, repository,
			*priorSecret, *priorToken); err != nil {
			return err
		}
	case err != nil:
		return err
	case replacement.PriorSecret != *priorSecret || replacement.PriorTokenName != *priorToken:
		return fmt.Errorf("%s is already replacing the publisher %s carried by job secret %s; "+
			"finish that replacement rather than starting another", path,
			replacement.PriorTokenName, replacement.PriorSecret)
	}

	publisher, err := ensureReplacementPublisher(ctx, database, client, forgeClient, repository,
		replacement)
	if err != nil {
		return err
	}
	if replacement.RevokedAt == "" {
		if err := revokePriorPublisher(ctx, forgeClient, repository, replacement); err != nil {
			return err
		}
		if err := database.MarkPublisherReplacementRevoked(repository.ID); err != nil {
			return err
		}
		if replacement, err = database.PublisherReplacementOf(repository.ID); err != nil {
			return err
		}
	}
	fmt.Fprint(stdout, replacementReport(repository, replacement, publisher))
	return nil
}

// beginReplacement checks everything a replacement needs and records it before
// the first mutation, so a refusal leaves the repository exactly as it was.
//
// Resolving the prior identity is part of that check rather than of the
// revocation: an identity Wepwawet cannot revoke would otherwise be discovered
// only after the new publisher is live, leaving a handoff nobody can finish.
func beginReplacement(ctx context.Context, database *store.Store, forgeClient *forge.Client,
	repository store.Repository, priorSecret, priorToken string) (store.PublisherReplacement, error) {
	none := store.PublisherReplacement{}
	switch _, err := database.PublisherOf(repository.ID); {
	case err == nil:
		return none, fmt.Errorf("%s already publishes through a Wepwawet-issued identity; "+
			"replacing that one is rotation, which this is not", repository.ProjectPath)
	case !errors.Is(err, store.ErrNotFound):
		return none, err
	}
	present, err := forgeClient.HasJobSecret(ctx, repository.ProjectID, priorSecret)
	if err != nil {
		return none, fmt.Errorf("read the job secrets of %s: %w", repository.ProjectPath, err)
	}
	if !present {
		return none, fmt.Errorf("%s defines no job secret %s, so there is no publisher to replace",
			repository.ProjectPath, priorSecret)
	}
	ownerID, err := forgeClient.CurrentUserID(ctx)
	if err != nil {
		return none, fmt.Errorf("resolve the forge account: %w", err)
	}
	switch _, err := forgeClient.AccessTokenID(ctx, ownerID, priorToken); {
	case errors.Is(err, forge.ErrNotFound):
		// The contract wants the prior external identity revoked, and this is
		// the one case where Wepwawet cannot do it. OneDev lets a
		// non-administrator list and delete only its own access tokens, offers
		// no lookup of a token by its value, and the escrowed item records no
		// token identity — so an identity owned elsewhere can neither be found
		// nor deleted from here, and looking for it by value is exactly the
		// ingestion this flow exists to avoid.
		return none, fmt.Errorf("the forge account owns no access token named %s, so Wepwawet "+
			"cannot revoke it: OneDev exposes a non-administrator only its own access tokens and "+
			"no lookup of a token by value. A prior publisher owned by another account has to be "+
			"deleted by that account or an administrator, and %s keeps its manually owned "+
			"publisher until then", priorToken, repository.ProjectPath)
	case err != nil:
		return none, fmt.Errorf("read the forge account's access tokens: %w", err)
	}
	replacement := store.PublisherReplacement{RepositoryID: repository.ID,
		PriorSecret: priorSecret, PriorTokenName: priorToken}
	if err := database.BeginPublisherReplacement(replacement); err != nil {
		return none, err
	}
	return database.PublisherReplacementOf(repository.ID)
}

// ensureReplacementPublisher issues the fresh publisher a replacement hands the
// repository to, materializes it and proves the repository can publish through
// it. Each step resumes from what the record already holds, so a retry of an
// interrupted replacement never issues a second identity.
//
// The value is materialized on every path that has not yet proved, because a
// recorded publisher is not evidence of a materialized one: provisioning
// records the identity before it writes the job secret, so an interrupted run
// can leave the value in the authority and not in the repository. Proving
// without that write would prove a credential CI does not hold and then revoke
// the one it does.
func ensureReplacementPublisher(ctx context.Context, database *store.Store,
	client *authority.Client, forgeClient *forge.Client, repository store.Repository,
	replacement store.PublisherReplacement) (store.Publisher, error) {
	publisher, err := database.PublisherOf(repository.ID)
	switch {
	case errors.Is(err, store.ErrNotFound):
		publisher, _, err = provisionPublisher(ctx, database, client, forgeClient, repository,
			replacement.PriorSecret)
		if err != nil {
			return store.Publisher{}, fmt.Errorf("issue the replacement publisher of %s: %w",
				repository.ProjectPath, err)
		}
	case err != nil:
		return store.Publisher{}, err
	}
	if replacement.ProvenAt != "" {
		return publisher, nil
	}
	value, err := client.ReadGeneration(ctx, publisher.AuthorityPath, publisher.AuthorityVersion)
	if err != nil {
		return store.Publisher{}, fmt.Errorf("read the replacement publisher: %w", err)
	}
	if err := materializePublisher(ctx, forgeClient, repository, publisher, value); err != nil {
		return store.Publisher{}, err
	}
	if err := forgeClient.VerifyPackageWrite(ctx, repository.ProjectPath, value); err != nil {
		return store.Publisher{}, fmt.Errorf("%s cannot publish through its replacement "+
			"publisher, so the prior identity stays live: %w", repository.ProjectPath, err)
	}
	if err := database.MarkPublisherReplacementProven(repository.ID); err != nil {
		return store.Publisher{}, err
	}
	return publisher, nil
}

// revokePriorPublisher deletes the prior external identity and removes the job
// secret that carried it. The token goes first because that is the revocation
// itself; a job secret left behind by a failed removal carries a value that no
// longer authenticates anywhere, and a retry removes it.
func revokePriorPublisher(ctx context.Context, forgeClient *forge.Client,
	repository store.Repository, replacement store.PublisherReplacement) error {
	ownerID, err := forgeClient.CurrentUserID(ctx)
	if err != nil {
		return fmt.Errorf("resolve the forge account: %w", err)
	}
	switch tokenID, err := forgeClient.AccessTokenID(ctx, ownerID, replacement.PriorTokenName); {
	case errors.Is(err, forge.ErrNotFound):
		// Resuming a replacement whose revocation already landed. The identity
		// is gone; only the job secret it was materialized as can remain.
	case err != nil:
		return fmt.Errorf("resolve the prior publisher %s: %w", replacement.PriorTokenName, err)
	default:
		if err := forgeClient.DeleteAccessToken(ctx, tokenID); err != nil {
			return fmt.Errorf("revoke the prior publisher %s: %w", replacement.PriorTokenName, err)
		}
	}
	if replacement.PriorSecret == forge.PublisherSecretName {
		// The prior credential occupied Wepwawet's own job secret name, which
		// the replacement value has already overwritten in place.
		return nil
	}
	if err := forgeClient.RemoveJobSecret(ctx, repository.ProjectID, replacement.PriorSecret); err != nil {
		return fmt.Errorf("remove the job secret %s that carried the prior publisher: %w",
			replacement.PriorSecret, err)
	}
	return nil
}

// replacementReport is the value-free result of one completed replacement: the
// repository, both credentials named rather than shown, the generation the new
// publisher lives at, and what that leaves the escrowed copy of the prior one
// safe to become.
func replacementReport(repository store.Repository, replacement store.PublisherReplacement,
	publisher store.Publisher) string {
	return fmt.Sprintf("replaced repository=%s identity=%s prior_secret=%s prior_token=%s "+
		"prior=revoked publisher_token=%s publisher_authority=kv/%s publisher_generation=%d "+
		"job_secret=%s escrow=deletable\n",
		repository.ProjectPath, identity.Repository(repository.Forge, repository.ProjectID),
		replacement.PriorSecret, replacement.PriorTokenName, publisher.TokenName,
		publisher.AuthorityPath, publisher.AuthorityVersion, forge.PublisherSecretName)
}

// rotatedPublisherTokenName is the deterministic OneDev name of the identity
// one rotation issues. Both identities exist at once during a handoff and token
// names are unique per owner, so each successive publisher carries its ordinal;
// the one a binding provisions is identity 1 and carries no suffix.
func rotatedPublisherTokenName(projectID int64, sequence int) string {
	return fmt.Sprintf("%s-%d", publisherTokenName(projectID), sequence)
}

// runRepositoryRotatePublisher replaces one bound product repository's
// Wepwawet-issued publishing identity with a fresh one of the same scope.
//
// The handoff is ordered issue, prove, materialize, revoke, so the repository
// is never left unable to publish and the identity it moves from is never kept
// as a fallback. Nothing about the repository binding changes: the same bound
// repository keeps its identity, its Wepwawet bearer token and its deployment.
//
// A rotation is an operation identity. Rerunning it with `--project` continues
// the one in flight rather than minting a second publisher, and replaying a
// finished one with `--rotation <id>` reports the result it already reached.
func runRepositoryRotatePublisher(args []string, stdout io.Writer) error {
	flags := flag.NewFlagSet("repository rotate-publisher", flag.ContinueOnError)
	project := flags.String("project", "", "bound product project path, for example acme/app")
	replay := flags.String("rotation", "", "replay this recorded rotation id")
	if err := flags.Parse(args); err != nil {
		return err
	}
	path := strings.Trim(*project, "/")
	switch {
	case path == "" && *replay == "":
		return errors.New("--project is required (or --rotation to replay a recorded rotation)")
	case path != "" && *replay != "":
		return errors.New("--project and --rotation name the same rotation two ways; pass one")
	}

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
	forgeClient, err := openOneDev(ctx, client)
	if err != nil {
		return err
	}

	repository, rotation, err := resolveRotation(ctx, database, forgeClient, path, *replay)
	if err != nil {
		return err
	}
	guard, err := database.LockRepositoryUse(repository.ID)
	if err != nil {
		return err
	}
	defer guard.Close()

	if rotation.RevokedAt != "" {
		// A finished rotation is a stored result, not work to repeat.
		fmt.Fprint(stdout, rotationReport(repository, rotation))
		return nil
	}
	// The same authority boundary binding uses, for the same reason: the exact
	// runtime account holding the exact stable role directly on this exact
	// product, verified before any authority, store or forge mutation.
	if err := requireRepositoryManager(ctx, forgeClient, repository.ProjectID,
		repository.ProjectPath); err != nil {
		return err
	}
	if rotation.ID == "" {
		if rotation, err = beginRotation(database, repository); err != nil {
			return err
		}
	}
	if rotation.IssuedAt == "" {
		if rotation, err = issueRotatedPublisher(ctx, database, client, forgeClient, repository,
			rotation); err != nil {
			return err
		}
	}
	if err := handOverPublisher(ctx, database, client, forgeClient, repository, rotation); err != nil {
		return err
	}
	if rotation, err = database.PublisherRotationByID(rotation.ID); err != nil {
		return err
	}
	fmt.Fprint(stdout, rotationReport(repository, rotation))
	return nil
}

// resolveRotation names the repository and the rotation one invocation is
// about. A replay is resolved from the recorded operation, a `--project` run
// from the repository's own state: the rotation it has in flight, or the empty
// rotation that means one has to be started.
func resolveRotation(ctx context.Context, database *store.Store, forgeClient *forge.Client,
	path, replay string) (store.Repository, store.PublisherRotation, error) {
	none := store.PublisherRotation{}
	if replay != "" {
		rotation, err := database.PublisherRotationByID(replay)
		if errors.Is(err, store.ErrNotFound) {
			return store.Repository{}, none, fmt.Errorf("%s is not a recorded publisher rotation",
				replay)
		} else if err != nil {
			return store.Repository{}, none, err
		}
		repository, err := database.RepositoryByID(rotation.RepositoryID)
		if err != nil {
			return store.Repository{}, none, err
		}
		return repository, rotation, nil
	}

	if identity.IsDeploymentChild(path) {
		return store.Repository{}, none, fmt.Errorf(
			"%s is a deployment child; it submits revisions and holds no publisher to rotate", path)
	}
	projectID, err := forgeClient.ProjectID(ctx, path)
	if err != nil {
		return store.Repository{}, none, fmt.Errorf("resolve project %s: %w", path, err)
	}
	repository, err := database.RepositoryByProject(forgeName(), projectID)
	if errors.Is(err, store.ErrNotFound) {
		return store.Repository{}, none, fmt.Errorf(
			"%s is not bound, so Wepwawet owns no publisher to rotate there", path)
	} else if err != nil {
		return store.Repository{}, none, err
	}
	rotation, err := database.InFlightPublisherRotation(repository.ID)
	switch {
	case errors.Is(err, store.ErrNotFound):
		return repository, none, nil
	case err != nil:
		return store.Repository{}, none, err
	}
	return repository, rotation, nil
}

// beginRotation records the handoff before its first mutation, refusing
// everything a rotation needs and does not have. A refusal here leaves the
// repository exactly as it was, still publishing through its current identity.
func beginRotation(database *store.Store, repository store.Repository) (store.PublisherRotation,
	error) {
	none := store.PublisherRotation{}
	publisher, err := database.PublisherOf(repository.ID)
	if errors.Is(err, store.ErrNotFound) {
		return none, fmt.Errorf("%s publishes through no Wepwawet-issued identity; bind it, or "+
			"hand its manually owned publisher over with `wepwawet repository replace-publisher`, "+
			"before rotating one", repository.ProjectPath)
	} else if err != nil {
		return none, err
	}
	replacement, err := database.PublisherReplacementOf(repository.ID)
	switch {
	case errors.Is(err, store.ErrNotFound):
	case err != nil:
		return none, err
	case replacement.RevokedAt == "":
		return none, fmt.Errorf("%s is still handing its publisher over from %s; finish that "+
			"replacement before rotating", repository.ProjectPath, replacement.PriorTokenName)
	}
	return database.BeginPublisherRotation(publisher)
}

// issueRotatedPublisher mints the identity a rotation hands the repository to,
// proves it can publish to that exact product and stores it as the repository's
// publisher. Ordinary publication keeps using the current identity throughout:
// nothing is stored or materialized until the fresh one is known to work.
func issueRotatedPublisher(ctx context.Context, database *store.Store, client *authority.Client,
	forgeClient *forge.Client, repository store.Repository,
	rotation store.PublisherRotation) (store.PublisherRotation, error) {
	none := store.PublisherRotation{}
	name := rotatedPublisherTokenName(repository.ProjectID, rotation.Sequence)
	publisher, err := database.PublisherOf(repository.ID)
	if err != nil {
		return none, err
	}
	// The forge shows a value only while minting. An interrupted rotation
	// resumes from the generation it already wrote; without one the value is
	// lost, and minting again replaces that identity.
	var value string
	if rotation.TokenID != 0 {
		version, err := client.CurrentVersion(ctx, publisher.AuthorityPath)
		if err != nil {
			return none, fmt.Errorf("read the rotated publisher generation: %w", err)
		}
		if version > rotation.PriorVersion {
			if value, err = client.ReadGeneration(ctx, publisher.AuthorityPath, version); err != nil {
				return none, fmt.Errorf("read the rotated publisher: %w", err)
			}
		}
	}
	if value == "" {
		if value, err = mintRotatedPublisher(ctx, database, client, forgeClient, repository,
			rotation, name); err != nil {
			return none, err
		}
	}
	if err := forgeClient.VerifyPackageWrite(ctx, repository.ProjectPath, value); err != nil {
		return none, fmt.Errorf("%s cannot publish through the identity this rotation minted, so "+
			"its current publisher stays live: %w", repository.ProjectPath, err)
	}
	// The write is anchored on the generation the rotation moves from, so a
	// rotation interrupted between this write and the record below converges by
	// recognizing the generation it already wrote. Writing the same value again
	// would instead strand the first copy as a readable historical generation
	// that no record names and no later revocation destroys.
	version, err := client.EnsureRotated(ctx, publisher.AuthorityPath, value, rotation.PriorVersion)
	if err != nil {
		return none, fmt.Errorf("store the rotated publisher in the authority: %w", err)
	}
	if err := database.RotatePublisher(rotation.ID, name, version); err != nil {
		return none, fmt.Errorf("record the rotated publisher: %w; the identity is minted, "+
			"authorized and stored, so replay this rotation with "+
			"`wepwawet repository rotate-publisher --rotation %s`", err, rotation.ID)
	}
	return database.PublisherRotationByID(rotation.ID)
}

// mintRotatedPublisher creates the rotation's own package-only access token and
// records it, returning its value. A token of its name left by a kill is this
// rotation's wreckage and is removed: its value is lost, and it has reached
// neither the authority nor a job secret, because both come later.
func mintRotatedPublisher(ctx context.Context, database *store.Store, client *authority.Client,
	forgeClient *forge.Client, repository store.Repository, rotation store.PublisherRotation,
	name string) (string, error) {
	ownerID, err := forgeClient.CurrentUserID(ctx)
	if err != nil {
		return "", fmt.Errorf("resolve the forge account: %w", err)
	}
	roleID, err := forgeClient.RoleID(ctx, forge.PublisherRole)
	if err != nil {
		return "", fmt.Errorf("resolve the %q role, which is what keeps a publisher to packages "+
			"alone: %w", forge.PublisherRole, err)
	}
	switch stranded, err := forgeClient.AccessTokenID(ctx, ownerID, name); {
	case err == nil:
		if err := forgeClient.DeleteAccessToken(ctx, stranded); err != nil {
			return "", fmt.Errorf("remove the access token %s an interrupted rotation left: %w",
				name, err)
		}
	case !errors.Is(err, forge.ErrNotFound):
		return "", fmt.Errorf("read the forge account's access tokens: %w", err)
	}

	tokenID, value, err := forgeClient.CreateAccessToken(ctx, ownerID, name)
	if err != nil {
		return "", fmt.Errorf("mint the rotated publisher access token: %w", err)
	}
	if err := forgeClient.AuthorizeAccessToken(ctx, tokenID, repository.ProjectID, roleID); err != nil {
		return "", discardPublisher(ctx, client, forgeClient, "", tokenID,
			fmt.Errorf("authorize the rotated publisher on %s: %w", repository.ProjectPath, err))
	}
	if err := database.RecordRotatedIdentity(rotation.ID, tokenID); err != nil {
		return "", discardPublisher(ctx, client, forgeClient, "", tokenID,
			fmt.Errorf("record the minted publisher identity: %w", err))
	}
	return value, nil
}

// handOverPublisher gives CI the rotated value and then revokes the identity it
// replaces. Materializing first is what keeps the repository able to publish
// across the handoff; revoking immediately after is what keeps the prior
// identity from surviving as a second live credential.
//
// Revocation is the forge deletion — that is what stops the value
// authenticating anywhere. Destroying the generation it occupied follows, so
// the authority does not keep a readable copy of a credential nothing accepts.
func handOverPublisher(ctx context.Context, database *store.Store, client *authority.Client,
	forgeClient *forge.Client, repository store.Repository,
	rotation store.PublisherRotation) error {
	publisher, err := database.PublisherOf(repository.ID)
	if err != nil {
		return err
	}
	value, err := client.ReadGeneration(ctx, publisher.AuthorityPath, publisher.AuthorityVersion)
	if err != nil {
		return fmt.Errorf("read the rotated publisher: %w", err)
	}
	if err := materializePublisher(ctx, forgeClient, repository, publisher, value); err != nil {
		return err
	}
	if err := forgeClient.DeleteAccessToken(ctx, rotation.PriorTokenID); err != nil {
		return fmt.Errorf("revoke the prior publisher %s: %w", rotation.PriorTokenName, err)
	}
	// Every generation below the one handed over is this rotation's to destroy:
	// the one the revoked credential lived at, and any copy an interrupted
	// attempt stranded between it and the recorded generation.
	for version := rotation.PriorVersion; version < publisher.AuthorityVersion; version++ {
		if err := client.DestroyKVVersion(ctx, publisher.AuthorityPath, version); err != nil {
			return fmt.Errorf("destroy the revoked publisher generation %d: %w", version, err)
		}
	}
	return database.MarkPublisherRotationRevoked(rotation.ID)
}

// rotationReport is the value-free result of one publisher rotation: the
// repository whose binding is untouched, both identities named rather than
// shown, and the generation the live one occupies.
func rotationReport(repository store.Repository, rotation store.PublisherRotation) string {
	return fmt.Sprintf("rotated repository=%s identity=%s rotation=%s publisher_token=%s "+
		"publisher_authority=kv/%s publisher_generation=%d prior_token=%s prior=revoked "+
		"job_secret=%s\n",
		repository.ProjectPath, identity.Repository(repository.Forge, repository.ProjectID),
		rotation.ID, rotatedPublisherTokenName(repository.ProjectID, rotation.Sequence),
		authority.PublisherPath(repository.Forge, repository.ProjectID),
		rotation.AuthorityVersion, rotation.PriorTokenName, forge.PublisherSecretName)
}
