package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"github.com/nostreka/wepwawet/internal/platform"
	"github.com/nostreka/wepwawet/internal/store"
)

var errPlatformHostApplyRequired = errors.New("platform host apply requires runtime material")

func reconcilePlatformHostsLoop(ctx context.Context, database *store.Store, every time.Duration, log *slog.Logger) {
	reconcilePlatformHosts(ctx, database, log)
	ticker := time.NewTicker(every)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			reconcilePlatformHosts(ctx, database, log)
		}
	}
}

func reconcilePlatformHosts(ctx context.Context, database *store.Store, log *slog.Logger) {
	guard, err := database.LockPlatformMutation()
	if errors.Is(err, store.ErrPlatformMutationBusy) {
		return
	}
	if err != nil {
		log.Warn("platform execution lock failed", "error", err)
		return
	}
	defer guard.Close()
	running, err := database.PlatformApplyInProgress()
	if err != nil {
		log.Warn("platform host reconciliation state failed", "error", err)
		return
	}
	if running {
		return
	}
	revision, err := database.DesiredPlatformRevision()
	if errors.Is(err, store.ErrNotFound) {
		return
	}
	if err != nil {
		log.Warn("platform host desired revision failed", "error", err)
		return
	}
	var document platform.Document
	if err := json.Unmarshal([]byte(revision.Detail), &document); err != nil {
		log.Warn("platform host desired document failed", "error", err)
		return
	}
	bindings, err := database.PlatformBindings()
	if err != nil {
		log.Warn("platform host bindings failed", "error", err)
		return
	}
	baseResources := document.Resources()
	for _, baseResource := range baseResources {
		resource := baseResource
		binding := bindings[resource.Key]
		if resource.Kind != "host" || resource.State != platform.StateActive ||
			!binding.ProviderIdentity.Valid || !binding.LiveState.Valid ||
			binding.LiveState.String != platform.StateActive {
			continue
		}
		if !platform.IsProxmoxProvider(resource.Provider) || resource.Proxmox == nil {
			continue
		}
		replacement, replacementErr := database.HostReplacementOf(resource.Key)
		if replacementErr != nil && !errors.Is(replacementErr, store.ErrNotFound) {
			log.Warn("platform host replacement state failed", "resource", resource.Key, "error", replacementErr)
			continue
		}
		if replacementErr == nil && !replacement.Due(time.Now().UTC()) {
			continue
		}
		runtimePin := platformReconcileRuntimePinPrefix + resource.Key
		artifact, pinErr := database.HostRuntimePin(runtimePin)
		pinned := pinErr == nil
		if replacementErr == nil {
			runtimePin = platformReplacementRuntimePinPrefix + resource.Key
			artifact, pinErr = database.HostRuntimePin(runtimePin)
			if errors.Is(pinErr, store.ErrNotFound) {
				artifact, pinErr = pinnedHostRuntimeArtifact(database, runtimePin)
			}
			pinned = pinErr == nil
		} else if errors.Is(pinErr, store.ErrNotFound) {
			artifact, pinErr = currentHostRuntimeArtifact(database)
		}
		if pinErr != nil {
			log.Warn("platform host runtime selection failed", "resource", resource.Key, "error", pinErr)
			continue
		}
		runtime := platformRuntime{artifact: artifact}
		preparation, preparationErr := database.HostPreparationByTarget(resource.Name)
		digest := runtime.bind(document).Hosts[resource.Name].Runtime.SHA256
		needsRuntime := replacementErr == nil && replacement.Phase == store.HostReplacementProviderAbsent
		if replacementErr != nil && (preparationErr != nil || preparation.RuntimeSHA256 != digest) {
			needsRuntime = true
		}
		if needsRuntime {
			if !pinned {
				artifact, err = pinnedHostRuntimeArtifact(database, runtimePin)
				if err != nil {
					log.Warn("platform host runtime pin failed", "resource", resource.Key, "error", err)
					continue
				}
				pinned = true
			}
			runtime, err = materializePlatformRuntime(ctx, database, artifact)
			if err != nil {
				log.Warn("platform host runtime download failed", "resource", resource.Key, "error", err)
				continue
			}
		}
		runtimeDocument := runtime.bind(document)
		resources := runtimeDocument.Resources()
		for _, candidate := range resources {
			if candidate.Key == resource.Key {
				resource = candidate
				break
			}
		}
		adapters, err := platformAdapters(ctx, database, runtimeDocument, runtime.path)
		if err != nil {
			runtime.close()
			log.Warn("platform host adapters failed", "resource", resource.Key, "error", err)
			continue
		}
		host, ok := adapters[resource.Provider].(platform.ProxmoxHostAdapter)
		if !ok {
			runtime.close()
			continue
		}
		expectedIdentity := fmt.Sprintf("proxmox/%s/nodes/%s/qemu/%d",
			resource.Proxmox.Authority, resource.Proxmox.Node, resource.Proxmox.VMID)
		if binding.ProviderIdentity.String != expectedIdentity {
			runtime.close()
			log.Warn("platform host reconciliation refused mismatched binding", "resource", resource.Key,
				"bound", binding.ProviderIdentity.String, "expected", expectedIdentity)
			continue
		}
		hostCtx, cancel := context.WithTimeout(ctx, 5*time.Minute)
		err = reconcileProviderHost(hostCtx, database, resources, adapters, resource, host, runtime.path != "")
		if errors.Is(err, errPlatformHostApplyRequired) && replacementErr != nil {
			if !pinned {
				artifact, err = pinnedHostRuntimeArtifact(database, runtimePin)
				pinned = err == nil
			} else {
				err = nil
			}
			if err == nil {
				runtime.close()
				runtime, err = materializePlatformRuntime(hostCtx, database, artifact)
			}
			if err == nil {
				runtimeDocument = runtime.bind(document)
				resources = runtimeDocument.Resources()
				for _, candidate := range resources {
					if candidate.Key == resource.Key {
						resource = candidate
						break
					}
				}
				adapters, err = platformAdapters(hostCtx, database, runtimeDocument, runtime.path)
			}
			if err == nil {
				host = adapters[resource.Provider].(platform.ProxmoxHostAdapter)
				err = reconcileProviderHost(hostCtx, database, resources, adapters, resource, host, true)
			}
		}
		cancel()
		runtime.close()
		if err != nil {
			if replacement, lookupErr := database.HostReplacementOf(resource.Key); lookupErr == nil {
				_ = database.DeferHostReplacement(resource.Key, err.Error())
				log.Warn("disposable host replacement deferred", "resource", resource.Key,
					"phase", replacement.Phase, "error", err)
			} else {
				log.Warn("platform host reconciliation failed", "resource", resource.Key, "error", err)
			}
			continue
		}
		completed := replacementErr != nil
		if replacementErr == nil {
			_, lookupErr := database.HostReplacementOf(resource.Key)
			completed = errors.Is(lookupErr, store.ErrNotFound)
			if lookupErr != nil && !completed {
				log.Warn("platform host replacement completion check failed", "resource", resource.Key, "error", lookupErr)
				continue
			}
		}
		if completed && pinned {
			if err := releasePlatformRuntime(database, runtimePin); err != nil {
				log.Warn("platform host runtime release failed", "resource", resource.Key, "error", err)
				continue
			}
		}
	}
	if err := sweepArtifactsWithLogger(ctx, database, log); err != nil {
		log.Warn("platform host runtime sweep failed", "error", err)
	}
}

func reconcileProviderHost(ctx context.Context, database *store.Store,
	resources []platform.Resource, adapters map[string]platform.Adapter, resource platform.Resource,
	host platform.ProxmoxHostAdapter, runtimeReady bool) error {
	replacement, replacementErr := database.HostReplacementOf(resource.Key)
	if replacementErr != nil && !errors.Is(replacementErr, store.ErrNotFound) {
		return replacementErr
	}
	if replacementErr == nil && !replacement.Due(time.Now().UTC()) {
		return nil
	}
	provider, err := host.ProviderReadback(ctx, resource)
	if err != nil {
		return err
	}
	if errors.Is(replacementErr, store.ErrNotFound) {
		if !provider.Present {
			if resource.Proxmox.Disposition != "disposable" {
				return errors.New("bound provider host is absent but is not disposable")
			}
			if err := database.RequestHostReplacement(resource.Key, resource.Proxmox.Authority); err != nil {
				return err
			}
			return nil
		} else {
			return repairProviderHost(ctx, resources, adapters, resource, host, provider, runtimeReady)
		}
	}
	return advanceProviderHostReplacement(ctx, database, resources, adapters, resource, host, provider, replacement)
}

func repairProviderHost(ctx context.Context, resources []platform.Resource,
	adapters map[string]platform.Adapter, resource platform.Resource, host platformHostRepairer,
	provider platform.ProxmoxVMReadback, runtimeReady bool) error {
	if provider.State == platform.ProxmoxStopped {
		if !runtimeReady {
			return errPlatformHostApplyRequired
		}
		return host.Apply(ctx, resource, nil)
	}
	snapshot, err := host.Inspect(ctx, resource)
	if err != nil {
		return err
	}
	if snapshot.Observed["target_health"] != "healthy" ||
		snapshot.Owned["operator_access"] != resource.Owned["operator_access"] ||
		snapshot.Owned["ssh_host_certificate"] != resource.Owned["ssh_host_certificate"] ||
		snapshot.Owned["runtime_sha256"] != resource.Owned["runtime_sha256"] ||
		snapshot.Owned["recovery_user_executor"] != resource.Owned["recovery_user_executor"] ||
		snapshot.Owned["worker_swap"] != resource.Owned["worker_swap"] {
		if !runtimeReady {
			return errPlatformHostApplyRequired
		}
		if err := host.Apply(ctx, resource, nil); err != nil {
			return err
		}
	}
	return reconcileHostWorker(ctx, resources, adapters, resource.Name)
}

type platformHostRepairer interface {
	Inspect(context.Context, platform.Resource) (platform.Snapshot, error)
	Apply(context.Context, platform.Resource, []platform.Change) error
}

func advanceProviderHostReplacement(ctx context.Context, database *store.Store,
	resources []platform.Resource, adapters map[string]platform.Adapter, resource platform.Resource,
	host platform.ProxmoxHostAdapter, provider platform.ProxmoxVMReadback,
	replacement store.HostReplacement) error {
	switch replacement.Phase {
	case store.HostReplacementRequested:
		if provider.Present && !provider.Managed {
			return errors.New("refuse replacement: provider object lost Wepwawet's owner marker")
		}
		if err := database.RevokeTargetForReplacement(resource.Name); err != nil {
			return err
		}
		if err := host.QuiesceDisposable(ctx, resource); err != nil {
			return err
		}
		if err := requireHostWorkerOffline(ctx, resources, adapters, resource.Name); err != nil {
			return err
		}
		if err := database.ResetTargetForReplacement(resource.Name); err != nil {
			return err
		}
		return database.AdvanceHostReplacement(resource.Key, replacement.Phase,
			store.HostReplacementCredentialsRevoked)
	case store.HostReplacementCredentialsRevoked:
		if err := host.DeleteDisposable(ctx, resource); err != nil {
			return err
		}
		readback, err := host.ProviderReadback(ctx, resource)
		if err != nil {
			return err
		}
		if readback.Present {
			return errors.New("Proxmox guest is still present after disposable delete")
		}
		return database.AdvanceHostReplacement(resource.Key, replacement.Phase,
			store.HostReplacementProviderAbsent)
	case store.HostReplacementProviderAbsent:
		if err := host.Apply(ctx, resource, []platform.Change{{
			Resource: resource.Key, Class: "lifecycle", Action: "create",
		}}); err != nil {
			return err
		}
		return database.AdvanceHostReplacement(resource.Key, replacement.Phase,
			store.HostReplacementRecreating)
	case store.HostReplacementRecreating:
		snapshot, err := host.Inspect(ctx, resource)
		if err != nil {
			return err
		}
		if snapshot.Observed["target_health"] != "healthy" ||
			snapshot.Owned["recovery_user_executor"] != resource.Owned["recovery_user_executor"] ||
			snapshot.Owned["worker_swap"] != resource.Owned["worker_swap"] {
			return errors.New("replacement target has not reached complete prepared-host readback")
		}
		if err := reconcileHostWorker(ctx, resources, adapters, resource.Name); err != nil {
			return err
		}
		return database.CompleteHostReplacement(resource.Key)
	default:
		return fmt.Errorf("unsupported host replacement phase %q", replacement.Phase)
	}
}

func oneDevModuleForTarget(resources []platform.Resource, targetID string) (platform.Resource, string, bool) {
	for _, resource := range resources {
		if resource.Provider != "onedev" || resource.State != platform.StateActive {
			continue
		}
		for name, worker := range resource.Workers {
			if worker.Target == targetID {
				return resource, name, true
			}
		}
	}
	return platform.Resource{}, "", false
}

func requireHostWorkerOffline(ctx context.Context, _ []platform.Resource,
	adapters map[string]platform.Adapter, targetID string) error {
	// The durable credential still owns the registration after desired
	// omission. Host replacement must prove it offline before proceeding.
	adapter, ok := adapters["onedev"].(platform.OneDevAdapter)
	if !ok {
		return errors.New("OneDev worker replacement adapter is not configured")
	}
	return adapter.RequireWorkerOffline(ctx, targetID)
}

func reconcileHostWorker(ctx context.Context, resources []platform.Resource,
	adapters map[string]platform.Adapter, targetID string) error {
	module, name, found := oneDevModuleForTarget(resources, targetID)
	if !found {
		return nil
	}
	adapter, ok := adapters[module.Provider].(platform.OneDevAdapter)
	if !ok {
		return errors.New("OneDev worker replacement adapter is not configured")
	}
	if _, err := adapter.Store.OneDevWorkerRetirementOf(targetID); err == nil {
		return nil
	} else if !errors.Is(err, store.ErrNotFound) {
		return err
	}
	snapshot, err := adapter.Inspect(ctx, module)
	if err != nil {
		return err
	}
	if len(snapshot.Prerequisites) != 0 {
		return fmt.Errorf("OneDev worker %s reconciliation blocked: %s", name,
			strings.Join(snapshot.Prerequisites, "; "))
	}
	field := "worker/" + name
	if snapshot.Owned[field] == "" {
		if err := adapter.Apply(ctx, module, []platform.Change{{
			Resource: module.Key, Class: "owned", Field: field, Action: "correct",
		}}); err != nil {
			return err
		}
	}
	return nil
}
