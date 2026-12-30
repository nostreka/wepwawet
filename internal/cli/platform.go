package cli

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/nostreka/wepwawet/internal/authority"
	"github.com/nostreka/wepwawet/internal/forge"
	"github.com/nostreka/wepwawet/internal/identity"
	"github.com/nostreka/wepwawet/internal/instance"
	"github.com/nostreka/wepwawet/internal/platform"
	"github.com/nostreka/wepwawet/internal/store"
)

var errPlatformUsage = errors.New("usage: wepwawet platform bind --instance <slug> --project <forge/path>\n" +
	"       wepwawet platform plan --revision <40hex>\n" +
	"       wepwawet platform apply --revision <40hex> [--adopt <resource>=<provider-identity>] [--rebind <resource>=<old-identity>,<new-identity>]\n" +
	"       wepwawet platform recover --operation <id> --confirm <id>\n" +
	"       wepwawet platform replace --resource <host/name> --confirm <host/name>\n" +
	"       wepwawet platform purge --resource <kind/name> --confirm <kind/name>")

func runPlatform(args []string, stdout io.Writer) error {
	if len(args) == 0 {
		return errPlatformUsage
	}
	switch args[0] {
	case "bind":
		return runPlatformBind(args[1:], stdout)
	case "plan":
		return runPlatformPlan(args[1:], stdout)
	case "apply":
		return runPlatformApply(args[1:], stdout)
	case "recover":
		return runPlatformRecover(args[1:], stdout)
	case "replace":
		return runPlatformReplace(args[1:], stdout)
	case "purge":
		return runPlatformPurge(args[1:], stdout)
	default:
		return errPlatformUsage
	}
}

func runPlatformReplace(args []string, stdout io.Writer) error {
	flags := flag.NewFlagSet("platform replace", flag.ContinueOnError)
	resourceKey := flags.String("resource", "", "exact disposable host resource kind/name")
	confirm := flags.String("confirm", "", "must exactly match --resource")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if *resourceKey == "" || *confirm != *resourceKey {
		return errors.New("--resource and exact matching --confirm are required")
	}
	database, err := openStore()
	if err != nil {
		return err
	}
	defer database.Close()
	guard, err := database.LockPlatformMutation()
	if err != nil {
		return err
	}
	defer guard.Close()
	revision, err := database.DesiredPlatformRevision()
	if err != nil {
		return err
	}
	var document platform.Document
	if err := json.Unmarshal([]byte(revision.Detail), &document); err != nil {
		return err
	}
	var resource platform.Resource
	for _, candidate := range document.Resources() {
		if candidate.Key == *resourceKey {
			resource = candidate
		}
	}
	if resource.Key == "" || resource.Kind != "host" || resource.State != platform.StateActive ||
		resource.Proxmox == nil || resource.Proxmox.Disposition != "disposable" {
		return errors.New("resource is not a desired-active disposable provider host")
	}
	bindings, err := database.PlatformBindings()
	if err != nil {
		return err
	}
	bound := bindings[resource.Key]
	if !bound.ProviderIdentity.Valid || !bound.LiveState.Valid || bound.LiveState.String != platform.StateActive {
		return errors.New("resource is not already bound and live-active")
	}
	if bound.ProviderIdentity.String != fmt.Sprintf("proxmox/%s/nodes/%s/qemu/%d",
		resource.Proxmox.Authority, resource.Proxmox.Node, resource.Proxmox.VMID) {
		return errors.New("resource binding is not the exact declared Proxmox identity")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	adapters, err := platformAdapters(ctx, database, document, "")
	if err != nil {
		return err
	}
	adapter, ok := adapters[resource.Provider].(platform.ProxmoxHostAdapter)
	if !ok {
		return errors.New("resource has no disposable Proxmox replacement adapter")
	}
	readback, err := adapter.ProviderReadback(ctx, resource)
	if err != nil {
		return err
	}
	if readback.Present && !readback.Managed {
		return errors.New("provider object does not carry Wepwawet's exact owner marker")
	}
	if err := database.RequestHostReplacement(resource.Key, resource.Proxmox.Authority); err != nil {
		return err
	}
	if _, err := database.PinHostRuntime(platformReplacementRuntimePinPrefix + resource.Key); err != nil {
		return err
	}
	replacement, err := database.HostReplacementOf(resource.Key)
	if err != nil {
		return err
	}
	fmt.Fprintf(stdout, "resource=%s replacement=%s provider_state=%s\n",
		resource.Key, replacement.Phase, readback.State)
	return nil
}

func runPlatformBind(args []string, stdout io.Writer) error {
	flags := flag.NewFlagSet("platform bind", flag.ContinueOnError)
	instance := flags.String("instance", "", "immutable platform instance slug")
	project := flags.String("project", "", "existing OneDev platform project path")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if *instance == "" || *project == "" {
		return errors.New("--instance and --project are required")
	}
	path := strings.Trim(*project, "/")
	database, err := openStore()
	if err != nil {
		return err
	}
	defer database.Close()
	guard, err := database.LockPlatformMutation()
	if err != nil {
		return err
	}
	defer guard.Close()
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
	projectID, err := forgeClient.ProjectID(ctx, path)
	if err != nil {
		return fmt.Errorf("resolve project %s: %w", path, err)
	}
	if err := requireRepositoryManager(ctx, forgeClient, projectID, path); err != nil {
		return err
	}
	branch, err := forgeClient.DefaultBranch(ctx, projectID)
	if err != nil {
		return fmt.Errorf("resolve the default branch of %s: %w", path, err)
	}
	if _, err := forgeClient.BranchHead(ctx, projectID, branch); err != nil {
		return fmt.Errorf("resolve branch %s of %s: %w", branch, path, err)
	}
	repositoryGuard, err := database.LockRepositoryBinding(forgeName(), path, projectID)
	if err != nil {
		return err
	}
	defer repositoryGuard.Close()

	bound, boundErr := database.RepositoryByProject(forgeName(), projectID)
	if boundErr != nil && !errors.Is(boundErr, store.ErrNotFound) {
		return boundErr
	}
	// The instance slug is pinned forever by the first initialization, so every
	// refusal below runs before it — and before any other write. A run that
	// names the wrong project or the wrong slug leaves nothing behind.
	_, currentRepositoryID, err := database.PlatformInstance()
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		return err
	}
	if currentRepositoryID != 0 && (bound.ID == 0 || bound.ID != currentRepositoryID) {
		return errors.New("this instance already has another platform repository")
	}
	refresh := boundErr == nil
	var material map[string]string
	if refresh {
		if bound.DeploymentID != 0 {
			return errors.New("a deployment repository cannot become the platform repository")
		}
		if _, err := database.PublisherOf(bound.ID); err == nil {
			return errors.New("a product repository with a package publisher cannot become the platform repository")
		} else if !errors.Is(err, store.ErrNotFound) {
			return err
		}
		// The stored project id is the platform repository's identity. Prove it
		// still resolves to the recorded path before this bind hands the
		// existing bearer, role and job secret to whatever holds the id now.
		if err := proveConsistentProject(ctx, forgeClient, bound, path, projectID); err != nil {
			return err
		}
		if other, err := database.RepositoryByPath(forgeName(), path); err == nil && other.ID != bound.ID {
			return fmt.Errorf("project path %s is already held by %s", path, identity.Repository(other.Forge, other.ProjectID))
		} else if err != nil && !errors.Is(err, store.ErrNotFound) {
			return err
		}
		material, err = client.GetKV(ctx, bound.TokenAuthority)
		if err != nil {
			return fmt.Errorf("read the existing repository token: %w", err)
		}
		if material["token_id"] != bound.TokenID || material["token"] == "" {
			return errors.New("the existing repository token does not match its authority record")
		}
	}
	if err := database.InitializePlatform(*instance); err != nil {
		return err
	}
	if !refresh {
		created, token, err := bindRepository(ctx, database, client, forgeClient, path, projectID, branch)
		if err != nil {
			return err
		}
		if err := database.BindPlatformRepository(created.ID); err != nil {
			return err
		}
		fmt.Fprintf(stdout, "bound platform=%s repository=%s identity=%s branch=%s token_id=%s\n",
			*instance, path, identity.Repository(forgeName(), projectID), branch, token.ID)
		return nil
	}
	bound, err = database.RefreshRepository(bound.ID, path, branch)
	if err != nil {
		return err
	}
	if err := forgeClient.SetJobSecret(ctx, projectID, forge.JobSecretName, material["token"],
		fmt.Sprintf("on branch %q", branch)); err != nil {
		return err
	}
	if err := database.BindPlatformRepository(bound.ID); err != nil {
		return err
	}
	fmt.Fprintf(stdout, "refreshed platform=%s repository=%s identity=%s branch=%s\n",
		*instance, path, identity.Repository(forgeName(), projectID), branch)
	return nil
}

func runPlatformPlan(args []string, stdout io.Writer) error {
	flags := flag.NewFlagSet("platform plan", flag.ContinueOnError)
	revision := flags.String("revision", "", "accepted platform revision")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if *revision == "" {
		return errors.New("--revision is required")
	}
	database, err := openStore()
	if err != nil {
		return err
	}
	defer database.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	document, plan, _, _, runtime, err := platformPlan(ctx, database, *revision, nil)
	_ = document
	if err != nil {
		return err
	}
	defer runtime.close()
	if text := plan.String(); text != "" {
		fmt.Fprintln(stdout, text)
	} else {
		fmt.Fprintln(stdout, "no changes")
	}
	if plan.Blocked() {
		fmt.Fprintln(stdout, "apply=blocked")
	}
	return nil
}

type adoptionFlags []string

func (values *adoptionFlags) String() string { return strings.Join(*values, ",") }
func (values *adoptionFlags) Set(value string) error {
	*values = append(*values, value)
	return nil
}

func runPlatformApply(args []string, stdout io.Writer) error {
	flags := flag.NewFlagSet("platform apply", flag.ContinueOnError)
	revisionSHA := flags.String("revision", "", "accepted platform revision")
	var rawAdoptions adoptionFlags
	var rawRebindings adoptionFlags
	flags.Var(&rawAdoptions, "adopt", "exact resource=provider-identity selector")
	flags.Var(&rawRebindings, "rebind", "exact resource=old-identity,new-identity selector")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if *revisionSHA == "" {
		return errors.New("--revision is required")
	}
	adoptions, err := parseAdoptions(rawAdoptions)
	if err != nil {
		return err
	}
	rebindings, err := parseRebindings(rawRebindings)
	if err != nil {
		return err
	}
	database, err := openStore()
	if err != nil {
		return err
	}
	defer database.Close()
	guard, err := database.LockPlatformMutation()
	if err != nil {
		return err
	}
	defer guard.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	revision, err := database.PlatformRevisionByCommit(strings.ToLower(strings.TrimSpace(*revisionSHA)))
	if err != nil {
		return err
	}
	runtimePin := ""
	var resumedRuntime *platformRuntime
	if running, runningErr := database.PlatformApplyForRevision(revision.ID); runningErr == nil {
		runtimePin = platformApplyRuntimePinPrefix + running.ID
		if artifact, pinErr := database.HostRuntimePin(runtimePin); pinErr == nil {
			runtime, materializeErr := materializePlatformRuntime(ctx, database, artifact)
			if materializeErr != nil {
				return materializeErr
			}
			resumedRuntime = &runtime
		} else if !runtimePinMissing(pinErr) {
			return pinErr
		}
	} else if !errors.Is(runningErr, store.ErrNotFound) {
		return runningErr
	}
	document, plan, adapters, revision, plannedRuntime, err := platformPlan(ctx, database, *revisionSHA, resumedRuntime)
	if err != nil {
		if resumedRuntime != nil {
			resumedRuntime.close()
		}
		return err
	}
	defer plannedRuntime.close()
	if plan.Blocked() {
		return errors.New("platform plan is blocked; run platform plan for prerequisites or immutable drift")
	}
	desired, err := database.DesiredPlatformRevision()
	if err != nil {
		return err
	}
	if desired.ID != revision.ID {
		return fmt.Errorf("revision %s is accepted but no longer desired; current desired revision is %s",
			revision.CommitSHA, desired.CommitSHA)
	}
	storedBindings, err := database.PlatformBindings()
	if err != nil {
		return err
	}
	byResource, reportOnly, deferred := platformApplyChanges(plan.Changes, storedBindings)
	requiredAdoptions := map[string]string{}
	requiredRebindings := map[string]identityRebinding{}
	for _, change := range plan.Changes {
		if change.Action == "adopt" {
			requiredAdoptions[change.Resource] = change.After
		} else if change.Action == "rebind" {
			requiredRebindings[change.Resource] = identityRebinding{From: change.Before, To: change.After}
		}
	}
	for resource, identity := range requiredAdoptions {
		if adoptions[resource] != identity {
			return fmt.Errorf("adoption of %s requires --adopt %s=%s", resource, resource, identity)
		}
	}
	for resource := range adoptions {
		if _, required := requiredAdoptions[resource]; !required {
			return fmt.Errorf("adoption selector for %s is not required by this plan", resource)
		}
	}
	for resource, required := range requiredRebindings {
		if rebindings[resource] != required {
			return fmt.Errorf("rebinding %s requires --rebind %s=%s,%s",
				resource, resource, required.From, required.To)
		}
	}
	for resource := range rebindings {
		if _, required := requiredRebindings[resource]; !required {
			return fmt.Errorf("rebind selector for %s is not required by this plan", resource)
		}
	}
	expectedIdentities := make(map[string]string, len(requiredAdoptions)+len(requiredRebindings))
	for resource, providerIdentity := range requiredAdoptions {
		expectedIdentities[resource] = providerIdentity
	}
	for resource, rebinding := range requiredRebindings {
		expectedIdentities[resource] = rebinding.To
	}
	resources := map[string]platform.Resource{}
	for _, resource := range document.Resources() {
		resources[resource.Key] = resource
	}
	steps := orderPlatformStepsObservedAware(document.Resources(), byResource, reportOnly)
	operation, err := database.BeginPlatformApply(revision.ID, steps)
	if errors.Is(err, store.ErrPlatformApplyRunning) {
		return fmt.Errorf("%w; retry that operation's own revision to resume it, or supersede it "+
			"with platform recover once its provider state has been read back", err)
	}
	if err != nil {
		return err
	}
	if platformNeedsHostRuntime(document) {
		runtimePin = platformApplyRuntimePinPrefix + operation.ID
		artifact, selectErr := pinnedHostRuntimeArtifact(database, runtimePin)
		if selectErr == nil && artifact.ID != plannedRuntime.artifact.ID {
			selectErr = errors.New("promoted host runtime changed while platform apply started; retry the revision")
		}
		if selectErr != nil {
			if markErr := database.FailPlatformApply(operation.ID); markErr != nil {
				return fmt.Errorf("%w; mark platform apply failed: %v", selectErr, markErr)
			}
			if releaseErr := releasePlatformRuntime(database, runtimePin); releaseErr != nil {
				return fmt.Errorf("%w; %v", selectErr, releaseErr)
			}
			return selectErr
		}
	}
	if err := applyPlatformOperation(ctx, database, operation, resources, adapters, byResource, deferred,
		expectedIdentities, storedBindings, runtimePin, stdout); err != nil {
		return err
	}
	fmt.Fprintf(stdout, "operation=%s revision=%s status=succeeded\n", operation.ID, revision.CommitSHA)
	return nil
}

func applyPlatformOperation(ctx context.Context, database *store.Store, operation store.PlatformOperation,
	resources map[string]platform.Resource, adapters map[string]platform.Adapter,
	byResource map[string][]platform.Change, deferred []string, expectedIdentities map[string]string,
	storedBindings map[string]store.PlatformResource, runtimePin string, stdout io.Writer) (resultErr error) {
	deferred = slices.Clone(deferred)
	var current *store.PlatformStep
	defer func() {
		if resultErr == nil {
			return
		}
		var markErr error
		if current != nil {
			markErr = database.FailPlatformStep(operation.ID, current.Position, resultErr.Error())
		} else {
			markErr = database.FailPlatformApply(operation.ID)
		}
		if markErr != nil {
			resultErr = fmt.Errorf("%w; mark platform apply failed: %v", resultErr, markErr)
			return
		}
		if releaseErr := releasePlatformRuntime(database, runtimePin); releaseErr != nil {
			resultErr = fmt.Errorf("%w; %v", resultErr, releaseErr)
		}
	}()

	for index := range operation.Steps {
		step := &operation.Steps[index]
		if step.Status == store.PlatformStepSucceeded {
			continue
		}
		current = step
		resource := resources[step.Resource]
		adapter := adapters[resource.Provider]
		changes := byResource[step.Resource]
		if step.Action != "report" {
			if err := adapter.Apply(ctx, resource, changes); err != nil {
				return err
			}
			for _, change := range changes {
				var actionErr error
				switch change.Action {
				case "retire":
					actionErr = adapter.Retire(ctx, resource)
				case "activate":
					actionErr = adapter.Activate(ctx, resource)
				}
				if actionErr != nil {
					return actionErr
				}
			}
		}
		snapshot, err := adapter.Inspect(ctx, resource)
		if err != nil {
			return err
		}
		expectedIdentity := expectedIdentities[step.Resource]
		for _, change := range changes {
			if change.Field == "provider_identity" && change.Action == "create" {
				expectedIdentity = change.After
			}
		}
		if expectedIdentity == "" && storedBindings[step.Resource].ProviderIdentity.Valid {
			expectedIdentity = storedBindings[step.Resource].ProviderIdentity.String
		}
		stepDeferred, err := verifyPlatformSnapshot(resource, snapshot, expectedIdentity)
		if err != nil {
			return err
		}
		// A host that went offline after planning defers its readback: the step
		// completes, but the resource is not recorded as applied.
		if stepDeferred && !slices.Contains(deferred, step.Resource) {
			deferred = append(deferred, step.Resource)
		}
		observed, err := json.Marshal(snapshot.Observed)
		if err != nil {
			return err
		}
		if err := database.CompletePlatformStep(operation.ID, step.Position, snapshot.ProviderIdentity, string(observed)); err != nil {
			return err
		}
		current = nil
		fmt.Fprintf(stdout, "operation=%s resource=%s status=succeeded\n", operation.ID, step.Resource)
	}
	sort.Strings(deferred)
	if err := database.CompletePlatformApply(operation.ID, deferred); err != nil {
		return err
	}
	for _, resource := range deferred {
		fmt.Fprintf(stdout, "operation=%s resource=%s status=deferred\n", operation.ID, resource)
	}
	return releasePlatformRuntime(database, runtimePin)
}

// runPlatformRecover is the explicit second recovery path. Retrying the same
// revision resumes an interrupted operation and stays the ordinary fix; this
// command exists for the case where the correction needs a different revision,
// which acceptance refuses while an operation is still running. It reads every
// unrecorded resource back from its provider and then closes the operation, so
// the corrected revision reconciles forward from observed state. It rolls
// nothing back, touches no provider, and closes nothing it could not read.
func runPlatformRecover(args []string, stdout io.Writer) error {
	flags := flag.NewFlagSet("platform recover", flag.ContinueOnError)
	operationID := flags.String("operation", "", "running platform operation id")
	confirm := flags.String("confirm", "", "must exactly match --operation")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if *operationID == "" || *confirm != *operationID {
		return errors.New("--operation and exact matching --confirm are required")
	}
	database, err := openStore()
	if err != nil {
		return err
	}
	defer database.Close()
	guard, err := database.LockPlatformMutation()
	if err != nil {
		return err
	}
	defer guard.Close()
	operation, err := database.PlatformOperationByID(*operationID)
	if err != nil {
		return err
	}
	if operation.Status != "running" {
		return fmt.Errorf("platform operation %s is already %s", operation.ID, operation.Status)
	}
	revision, err := database.PlatformRevisionByID(operation.RevisionID)
	if err != nil {
		return err
	}
	var document platform.Document
	if err := json.Unmarshal([]byte(revision.Detail), &document); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	runtimePin := platformApplyRuntimePinPrefix + operation.ID
	var runtime platformRuntime
	if platformNeedsHostRuntime(document) {
		artifact, pinErr := pinnedHostRuntimeArtifact(database, runtimePin)
		if pinErr != nil {
			return pinErr
		}
		runtime, err = materializePlatformRuntime(ctx, database, artifact)
		if err != nil {
			return err
		}
		defer runtime.close()
		document = runtime.bind(document)
	}
	adapters, err := platformAdapters(ctx, database, document, runtime.path)
	if err != nil {
		return err
	}
	resources := map[string]platform.Resource{}
	for _, resource := range document.Resources() {
		resources[resource.Key] = resource
	}
	return recoverPlatformOperation(ctx, database, operation, resources, adapters,
		revision.CommitSHA, runtimePin, stdout)
}

// recoverPlatformOperation reads the provider state of every step the
// interrupted operation never recorded, stores that value-free observation, and
// only then closes the operation. It never completes a step it did not verify:
// an identity or lifecycle transition still needs an ordinary apply with its
// own adoption consent.
//
// Every unrecorded step must read back. A step whose provider cannot be read is
// exactly the one whose effect may have landed before the process died, and
// closing the operation over it would let a corrected revision drop the
// resource while the store still holds no identity for it — an orphaned
// provider object nobody can find again. Recovery therefore fails and leaves
// the operation running, which is retryable: repair the provider path and run
// the same command again, or resume the operation's own revision.
func recoverPlatformOperation(ctx context.Context, database *store.Store, operation store.PlatformOperation,
	resources map[string]platform.Resource, adapters map[string]platform.Adapter,
	commit, runtimePin string, stdout io.Writer) error {
	for _, step := range operation.Steps {
		if step.Status == store.PlatformStepSucceeded {
			fmt.Fprintf(stdout, "operation=%s resource=%s status=recorded\n", operation.ID, step.Resource)
			continue
		}
		resource, declared := resources[step.Resource]
		adapter := adapters[resource.Provider]
		if !declared || adapter == nil {
			return fmt.Errorf("read %s back: the revision has no compiled adapter for it; "+
				"operation %s stays running", step.Resource, operation.ID)
		}
		snapshot, err := adapter.Inspect(ctx, resource)
		if err != nil {
			return fmt.Errorf("read %s back: %w; operation %s stays running, so repair that "+
				"provider path and recover again", step.Resource, err, operation.ID)
		}
		observed, err := json.Marshal(snapshot.Observed)
		if err != nil {
			return err
		}
		if err := database.RecordPlatformReadback(resource.Kind, resource.Name, string(observed)); err != nil {
			return err
		}
		fmt.Fprintf(stdout, "operation=%s resource=%s status=read-back provider_identity=%s observed=%s\n",
			operation.ID, step.Resource, snapshot.ProviderIdentity, observed)
	}
	if err := database.SupersedePlatformApply(operation.ID,
		fmt.Sprintf("superseded after readback of revision %s", commit)); err != nil {
		return err
	}
	if err := releasePlatformRuntime(database, runtimePin); err != nil {
		return err
	}
	fmt.Fprintf(stdout, "operation=%s revision=%s status=superseded\n", operation.ID, commit)
	return nil
}

func runPlatformPurge(args []string, stdout io.Writer) error {
	flags := flag.NewFlagSet("platform purge", flag.ContinueOnError)
	resourceKey := flags.String("resource", "", "resource kind/name")
	confirm := flags.String("confirm", "", "must exactly match --resource")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if *resourceKey == "" || *confirm != *resourceKey {
		return errors.New("--resource and exact matching --confirm are required")
	}
	kind, name, ok := strings.Cut(*resourceKey, "/")
	if !ok {
		return errors.New("--resource must be kind/name")
	}
	database, err := openStore()
	if err != nil {
		return err
	}
	defer database.Close()
	guard, err := database.LockPlatformMutation()
	if err != nil {
		return err
	}
	defer guard.Close()
	// The store owns the purge rule; running it here keeps a resource that is
	// live-retired but desired-active from reaching the provider's purge guard
	// at all. Purge is permanent: the key can never become active again.
	if err := database.CheckPlatformPurge(kind, name); err != nil {
		return err
	}
	revision, err := database.DesiredPlatformRevision()
	if err != nil {
		return err
	}
	var document platform.Document
	if err := json.Unmarshal([]byte(revision.Detail), &document); err != nil {
		return err
	}
	var resource platform.Resource
	for _, candidate := range document.Resources() {
		if candidate.Key == *resourceKey {
			resource = candidate
		}
	}
	if resource.Key == "" {
		return errors.New("retired resource is not declared by the desired revision")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	adapters, err := platformAdapters(ctx, database, document, "")
	if err != nil {
		return err
	}
	if err := adapters[resource.Provider].Purge(ctx, resource); err != nil {
		return err
	}
	if err := database.PurgePlatformResource(kind, name); err != nil {
		return err
	}
	fmt.Fprintf(stdout, "resource=%s status=purged\n", *resourceKey)
	return nil
}

func platformPlan(ctx context.Context, database *store.Store, revisionSHA string,
	selected *platformRuntime) (platform.Document, platform.Plan, map[string]platform.Adapter,
	store.PlatformRevision, platformRuntime, error) {
	revision, err := database.PlatformRevisionByCommit(strings.ToLower(strings.TrimSpace(revisionSHA)))
	if err != nil {
		return platform.Document{}, platform.Plan{}, nil, store.PlatformRevision{}, platformRuntime{}, err
	}
	var document platform.Document
	if err := json.Unmarshal([]byte(revision.Detail), &document); err != nil {
		return platform.Document{}, platform.Plan{}, nil, store.PlatformRevision{}, platformRuntime{}, err
	}
	runtime := platformRuntime{}
	if platformNeedsHostRuntime(document) {
		if selected == nil {
			runtime, err = currentPlatformRuntime(ctx, database)
			if err != nil {
				return platform.Document{}, platform.Plan{}, nil, store.PlatformRevision{}, platformRuntime{}, err
			}
		} else {
			runtime = *selected
		}
		document = runtime.bind(document)
	}
	adapters, err := platformAdapters(ctx, database, document, runtime.path)
	if err != nil {
		if selected == nil {
			runtime.close()
		}
		return platform.Document{}, platform.Plan{}, nil, store.PlatformRevision{}, platformRuntime{}, err
	}
	stored, err := database.PlatformBindings()
	if err != nil {
		if selected == nil {
			runtime.close()
		}
		return platform.Document{}, platform.Plan{}, nil, store.PlatformRevision{}, platformRuntime{}, err
	}
	bindings := map[string]platform.Binding{}
	for key, binding := range stored {
		if binding.LiveState.Valid && binding.LiveState.String == "purged" {
			bindings[key] = platform.Binding{State: binding.LiveState.String}
		} else if binding.ProviderIdentity.Valid && binding.LiveState.Valid {
			bindings[key] = platform.Binding{ProviderIdentity: binding.ProviderIdentity.String, State: binding.LiveState.String}
		}
	}
	plan, err := platform.BuildPlan(ctx, document, bindings, adapters)
	if err != nil && selected == nil {
		runtime.close()
	}
	return document, plan, adapters, revision, runtime, err
}

func platformAdapters(ctx context.Context, database *store.Store, document platform.Document,
	runtimePath string) (map[string]platform.Adapter, error) {
	var hostLane platform.HostLane
	managedHosts := false
	for _, host := range document.Hosts {
		managedHosts = managedHosts || host.AdapterContract == 2
	}
	if managedHosts {
		keyFile := env("WEPWAWET_HOST_SSH_KEY_FILE", "")
		if keyFile != "" {
			var err error
			sshLane, err := platform.NewSSHHostLane(keyFile)
			if err != nil {
				return nil, err
			}
			hostLane = sshLane
		}
	}
	hostRuntime := platform.RuntimeMaterial{
		BinaryPath:    runtimePath,
		CAFile:        env("WEPWAWET_HOST_CA_FILE", env("WEPWAWET_MACHINE_CLIENT_CA_FILE", "")),
		API:           env("WEPWAWET_HOST_API", ""),
		ServerName:    env("WEPWAWET_HOST_TLS_SERVER_NAME", instance.Current().TLSServerName),
		AuthorityAddr: env("WEPWAWET_AUTHORITY_ADDR", ""),
	}
	preparedHost := platform.TargetAdapter{Store: database, Lane: hostLane, Runtime: hostRuntime}
	adapters := map[string]platform.Adapter{
		"prepared-ubuntu": preparedHost,
		"prepared-debian": preparedHost,
		"caddy":           platform.CaddyAdapter{Store: database},
		"headscale":       platform.HeadscaleAdapter{Store: database},
		"tailscale":       platform.TailscaleAdapter{Store: database},
		"cloudflare": platform.DeploymentDNSAdapter{
			Dir:       env("WEPWAWET_DNS_TERRAFORM", ""),
			Terraform: env("WEPWAWET_TERRAFORM", "terraform"),
		},
	}
	providers := map[string]bool{}
	for _, module := range document.Modules {
		providers[module.Provider] = true
	}
	hasProxmox := false
	for _, host := range document.Hosts {
		hasProxmox = hasProxmox || platform.IsProxmoxProvider(host.Provider)
	}
	var client *authority.Client
	if hasProxmox || providers["onedev"] || providers["openbao"] || providers["kopia"] {
		var err error
		client, err = openAuthority()
		if err != nil {
			return nil, err
		}
	}
	for _, host := range document.Hosts {
		if !platform.IsProxmoxProvider(host.Provider) {
			continue
		}
		suffix := strings.ToUpper(strings.ReplaceAll(strings.TrimPrefix(host.Provider, "proxmox-"), "-", "_"))
		prefix := "WEPWAWET_PROXMOX_" + suffix + "_"
		endpoint := env(prefix+"ENDPOINT", "")
		tokenIDFile := env(prefix+"TOKEN_ID_FILE", "")
		tokenSecretFile := env(prefix+"TOKEN_SECRET_FILE", "")
		imageFileID := env(prefix+"IMAGE_FILE_ID", "")
		vendorDataFileID := env(prefix+"VENDOR_DATA_FILE_ID", "")
		recoveryPrivateKeyFile := env(prefix+"RECOVERY_PRIVATE_KEY_FILE", env("WEPWAWET_HOST_SSH_KEY_FILE", ""))
		recoveryPublicKeyFile := env(prefix+"RECOVERY_PUBLIC_KEY_FILE", env("WEPWAWET_HOST_RECOVERY_PUBLIC_KEY_FILE", ""))
		providerClient, err := platform.NewProxmoxAPI(
			host.Provider, endpoint, tokenIDFile, tokenSecretFile, imageFileID,
			vendorDataFileID, recoveryPublicKeyFile,
		)
		if err != nil {
			return nil, err
		}
		providerLane, err := platform.NewSSHHostLane(recoveryPrivateKeyFile)
		if err != nil {
			return nil, err
		}
		operatorAccess, err := platform.NewSSHOperatorAccess(
			providerLane, database, env("WEPWAWET_PROXMOX_OPERATOR_AUTHORIZED_KEYS_FILE", ""),
			"/etc/ssh/nostreka-agent-ca.pub",
		)
		if err != nil {
			return nil, err
		}
		providerPreparedHost := platform.TargetAdapter{
			Store: database, Lane: providerLane, Runtime: hostRuntime,
		}
		adapters[host.Provider] = platform.ProxmoxHostAdapter{
			Provider: providerClient,
			Access:   operatorAccess,
			Mesh: platform.TailnetBootstrap{
				Lane: providerLane, Issuer: platform.NewHeadscaleCLI(),
				ControlURL: instance.Current().HeadscaleURL,
			},
			Prepared: providerPreparedHost,
			Certificate: &platform.SSHHostCertificateManager{
				Store: database, Issuer: client, Lane: providerLane,
				CAFile: env("WEPWAWET_SSH_ONLINE_HOST_CA_FILE", ""),
			},
		}
	}
	if !providers["onedev"] && !providers["openbao"] && !providers["kopia"] {
		return adapters, nil
	}
	if providers["onedev"] {
		forgeClient, err := openOneDev(ctx, client)
		if err != nil {
			return nil, err
		}
		workerOperator, err := openWorkerForge(ctx, client)
		if err != nil {
			return nil, err
		}
		adapters["onedev"] = platform.OneDevAdapter{
			Version: forgeClient.ServerVersion, Store: database,
			Authority: client, Operator: workerOperator,
		}
	}
	if providers["openbao"] {
		adapters["openbao"] = platform.OpenBaoAdapter{Client: client, Address: client.Address, Store: database}
	}
	if providers["kopia"] {
		adapters["kopia"] = platform.KopiaAdapter{Store: database}
	}
	return adapters, nil
}

func parseAdoptions(raw []string) (map[string]string, error) {
	adoptions := map[string]string{}
	for _, item := range raw {
		resource, providerIdentity, ok := strings.Cut(item, "=")
		if !ok || resource == "" || providerIdentity == "" {
			return nil, fmt.Errorf("invalid adoption selector %q", item)
		}
		if _, duplicate := adoptions[resource]; duplicate {
			return nil, fmt.Errorf("duplicate adoption selector for %s", resource)
		}
		adoptions[resource] = providerIdentity
	}
	return adoptions, nil
}

type identityRebinding struct {
	From string
	To   string
}

func parseRebindings(raw []string) (map[string]identityRebinding, error) {
	rebindings := map[string]identityRebinding{}
	for _, item := range raw {
		resource, transition, ok := strings.Cut(item, "=")
		if !ok || resource == "" {
			return nil, fmt.Errorf("invalid rebind selector %q", item)
		}
		from, to, ok := strings.Cut(transition, ",")
		if !ok || from == "" || to == "" {
			return nil, fmt.Errorf("invalid rebind selector %q", item)
		}
		if _, duplicate := rebindings[resource]; duplicate {
			return nil, fmt.Errorf("duplicate rebind selector for %s", resource)
		}
		rebindings[resource] = identityRebinding{From: from, To: to}
	}
	return rebindings, nil
}

// orderPlatformSteps sequences one apply: build-up steps in the resources'
// typed dependency order, then retirement steps in reverse dependency order,
// so the backup module retires before the forge and secrets modules whose
// foundations it protects instead of deadlocking a whole-estate transition.
func orderPlatformSteps(ordered []platform.Resource, byResource map[string][]platform.Change) []store.PlatformStep {
	return orderPlatformStepsObservedAware(ordered, byResource, nil)
}

func orderPlatformStepsObservedAware(ordered []platform.Resource, byResource map[string][]platform.Change,
	reportOnly map[string]bool) []store.PlatformStep {
	var building, retiring []string
	for _, resource := range ordered {
		changes := byResource[resource.Key]
		if len(changes) == 0 && !reportOnly[resource.Key] {
			continue
		}
		if strings.Contains(platformActions(changes), "retire") {
			retiring = append([]string{resource.Key}, retiring...)
		} else {
			building = append(building, resource.Key)
		}
	}
	steps := make([]store.PlatformStep, 0, len(building)+len(retiring))
	for _, key := range append(building, retiring...) {
		action := platformActions(byResource[key])
		if reportOnly[key] {
			action = "report"
		}
		steps = append(steps, store.PlatformStep{Position: len(steps), Resource: key,
			Action: action})
	}
	return steps
}

// platformApplyChanges groups the actionable changes by resource. Observed-only
// active resources get a report step; deferred changes wait for an offline
// intermittent host, so they are never applied and their resources, returned
// sorted, are neither reported as verified nor recorded as applied.
func platformApplyChanges(changes []platform.Change,
	bindings map[string]store.PlatformResource) (map[string][]platform.Change, map[string]bool, []string) {
	byResource := map[string][]platform.Change{}
	observed := map[string]bool{}
	deferred := map[string]bool{}
	for _, change := range changes {
		switch change.Class {
		case "observed":
			observed[change.Resource] = true
			continue
		case "deferred":
			deferred[change.Resource] = true
			continue
		}
		byResource[change.Resource] = append(byResource[change.Resource], change)
	}
	reportOnly := map[string]bool{}
	for resource := range observed {
		binding, bound := bindings[resource]
		if len(byResource[resource]) == 0 && !deferred[resource] && bound && binding.State == platform.StateActive {
			reportOnly[resource] = true
		}
	}
	deferredResources := make([]string, 0, len(deferred))
	for resource := range deferred {
		deferredResources = append(deferredResources, resource)
	}
	sort.Strings(deferredResources)
	return byResource, reportOnly, deferredResources
}

func platformActions(changes []platform.Change) string {
	actions := make([]string, 0, len(changes))
	seen := map[string]bool{}
	for _, change := range changes {
		if !seen[change.Action] {
			actions = append(actions, change.Action)
			seen[change.Action] = true
		}
	}
	return strings.Join(actions, ",")
}

// verifyPlatformSnapshot proves a step's readback. It reports whether an owned
// difference was tolerated only because its offline intermittent host deferred it.
func verifyPlatformSnapshot(resource platform.Resource, snapshot platform.Snapshot, expectedIdentity string) (bool, error) {
	if expectedIdentity != "" && snapshot.ProviderIdentity != expectedIdentity {
		return false, fmt.Errorf("%s provider identity changed during apply: got %s, want %s",
			resource.Key, snapshot.ProviderIdentity, expectedIdentity)
	}
	if len(snapshot.Prerequisites) != 0 {
		return false, fmt.Errorf("%s still has prerequisite: %s", resource.Key, snapshot.Prerequisites[0])
	}
	deferred := false
	for field, desired := range resource.Owned {
		if snapshot.Owned[field] == desired {
			continue
		}
		if !slices.Contains(snapshot.DeferredOwned, field) {
			return false, fmt.Errorf("%s owned field %s is %q after apply, want %q",
				resource.Key, field, snapshot.Owned[field], desired)
		}
		deferred = true
	}
	for field, desired := range resource.Immutable {
		if snapshot.Immutable[field] != desired {
			return false, fmt.Errorf("%s immutable field %s changed during apply", resource.Key, field)
		}
	}
	return deferred, nil
}
