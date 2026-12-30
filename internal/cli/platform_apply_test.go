package cli

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nostreka/wepwawet/internal/authority"
	"github.com/nostreka/wepwawet/internal/forge"
	"github.com/nostreka/wepwawet/internal/platform"
	"github.com/nostreka/wepwawet/internal/providerfacts"
	"github.com/nostreka/wepwawet/internal/store"
	"github.com/nostreka/wepwawet/internal/target"
	"golang.org/x/crypto/ssh"
)

type platformApplyTestAdapter struct {
	snapshot platform.Snapshot
	apply    int
	// inspectErr is how a test makes a provider unreachable, the state every
	// readback has to survive being refused in.
	inspectErr error
}

func (a *platformApplyTestAdapter) Inspect(context.Context, platform.Resource) (platform.Snapshot, error) {
	if a.inspectErr != nil {
		return platform.Snapshot{}, a.inspectErr
	}
	return a.snapshot, nil
}

func (a *platformApplyTestAdapter) Apply(context.Context, platform.Resource, []platform.Change) error {
	a.apply++
	return nil
}

func (*platformApplyTestAdapter) Retire(context.Context, platform.Resource) error   { return nil }
func (*platformApplyTestAdapter) Activate(context.Context, platform.Resource) error { return nil }
func (*platformApplyTestAdapter) Purge(context.Context, platform.Resource) error    { return nil }

// Catches: a host step completing before a later OneDev inspect/verify failure
// leaves the operation running, so a forward fix cannot start a new operation
// from the corrected typed plan; or the periodic repair's older runtime pin
// surviving that verified host step and downgrading the host once the lock is
// free, while replacement and apply selections must stay untouched.
func TestPlatformApplyFailureAllowsCorrectedRetry(t *testing.T) {
	database, err := store.Open(filepath.Join(t.TempDir(), "wepwawet.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	if err := database.InitializePlatform("nostreka"); err != nil {
		t.Fatal(err)
	}
	repository, err := database.BindRepository(store.Binding{
		Forge: "onedev", ProjectPath: "platform", ProjectID: 7, DefaultBranch: "main",
		TokenID: "token", TokenVerifier: "verifier", TokenAuthority: "authority",
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := database.BindPlatformRepository(repository.ID); err != nil {
		t.Fatal(err)
	}
	revision, err := database.AcceptPlatformRevision(repository.ID,
		"1111111111111111111111111111111111111111", "document", `{}`,
		[]store.PlatformResource{
			{Kind: "host", Name: "willow", Provider: "prepared-ubuntu", Contract: 1, State: "active"},
			{Kind: "module", Name: "forge", Provider: "onedev", Contract: 1, State: "active"},
		})
	if err != nil {
		t.Fatal(err)
	}

	resources := map[string]platform.Resource{
		"host/willow": {
			Key: "host/willow", Kind: "host", Name: "willow", Provider: "prepared-ubuntu", State: "active",
			Owned: map[string]string{"capabilities": "caddy"}, Immutable: map[string]string{"target_id": "willow"},
		},
		"module/forge": {
			Key: "module/forge", Kind: "module", Name: "forge", Provider: "onedev", State: "active",
			Endpoint: "git.example.com", Owned: map[string]string{}, Immutable: map[string]string{"endpoint": "git.example.com"},
		},
	}
	changes := map[string][]platform.Change{
		"host/willow":  {{Resource: "host/willow", Class: "immutable", Field: "target_id", After: "willow", Action: "adopt"}},
		"module/forge": {{Resource: "module/forge", Class: "immutable", Field: "endpoint", After: "git.example.com", Action: "adopt"}},
	}
	adoptions := map[string]string{"host/willow": "target/willow", "module/forge": "SHA256:onedev"}
	host := &platformApplyTestAdapter{snapshot: platform.Snapshot{
		ProviderIdentity: "target/willow", Owned: map[string]string{"capabilities": "caddy"},
		Immutable: map[string]string{"target_id": "willow"}, Observed: map[string]string{},
	}}
	forge := &platformApplyTestAdapter{snapshot: platform.Snapshot{
		ProviderIdentity: "SHA256:onedev", Immutable: map[string]string{"endpoint": "git.example.com"},
		Observed: map[string]string{}, Prerequisites: []string{"OneDev API must answer"},
	}}
	adapters := map[string]platform.Adapter{"prepared-ubuntu": host, "onedev": forge}
	operation, err := database.BeginPlatformApply(revision.ID, []store.PlatformStep{
		{Position: 0, Resource: "host/willow", Action: "adopt"},
		{Position: 1, Resource: "module/forge", Action: "adopt"},
	})
	if err != nil {
		t.Fatal(err)
	}
	oldRuntime, _, err := database.PromoteHostRuntime(strings.Repeat("1", 40), "sha256:"+strings.Repeat("1", 64), 100)
	if err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"platform-reconcile/host/willow", "platform-replacement/host/willow"} {
		if _, err := database.PinHostRuntime(key); err != nil {
			t.Fatal(err)
		}
	}
	newRuntime, _, err := database.PromoteHostRuntime(strings.Repeat("2", 40), "sha256:"+strings.Repeat("2", 64), 100)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := database.PinHostRuntime("platform-apply/" + operation.ID); err != nil {
		t.Fatal(err)
	}

	err = applyPlatformOperation(context.Background(), database, operation, resources, adapters,
		changes, nil, adoptions, map[string]store.PlatformResource{}, "", io.Discard)
	if err == nil || !strings.Contains(err.Error(), "OneDev API must answer") {
		t.Fatalf("apply returned %v, want the OneDev verification failure", err)
	}
	failed, err := database.PlatformOperationByID(operation.ID)
	if err != nil {
		t.Fatal(err)
	}
	if failed.Status != "failed" || failed.Steps[0].Status != store.PlatformStepSucceeded ||
		failed.Steps[1].Status != store.PlatformStepFailed {
		t.Fatalf("failed apply did not preserve terminal step state: %+v", failed)
	}
	if _, err := database.HostRuntimePin("platform-reconcile/host/willow"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("verified host step kept the stale repair runtime pin: %v", err)
	}
	if pinned, err := database.HostRuntimePin("platform-replacement/host/willow"); err != nil || pinned.ID != oldRuntime.ID {
		t.Fatalf("replacement runtime pin = %+v, %v", pinned, err)
	}
	if pinned, err := database.HostRuntimePin("platform-apply/" + operation.ID); err != nil || pinned.ID != newRuntime.ID {
		t.Fatalf("apply runtime pin = %+v, %v", pinned, err)
	}

	retry, err := database.BeginPlatformApply(revision.ID, []store.PlatformStep{{
		Position: 0, Resource: "module/forge", Action: "adopt",
	}})
	if err != nil {
		t.Fatalf("corrected retry stayed blocked: %v", err)
	}
	if retry.ID == operation.ID {
		t.Fatal("corrected retry resumed the failed operation")
	}
	forge.snapshot.Prerequisites = nil
	forge.snapshot.Observed = map[string]string{"version": "16.5.4"}
	bindings, err := database.PlatformBindings()
	if err != nil {
		t.Fatal(err)
	}
	if err := applyPlatformOperation(context.Background(), database, retry, resources, adapters,
		map[string][]platform.Change{"module/forge": changes["module/forge"]}, nil,
		map[string]string{"module/forge": "SHA256:onedev"}, bindings, "", io.Discard); err != nil {
		t.Fatalf("corrected retry failed: %v", err)
	}
	completed, err := database.PlatformOperationByID(retry.ID)
	if err != nil {
		t.Fatal(err)
	}
	if completed.Status != "succeeded" {
		t.Fatalf("corrected retry ended as %s", completed.Status)
	}
}

var _ platform.Adapter = (*platformApplyTestAdapter)(nil)

func activeWorkerStore(t *testing.T) *store.Store {
	t.Helper()
	database, err := store.Open(filepath.Join(t.TempDir(), "wepwawet.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { database.Close() })
	if err := database.CreateTarget("birch", []string{"onedev-worker"}); err != nil {
		t.Fatal(err)
	}
	if err := database.BeginOneDevWorkerCredential("birch", "birch", "onedev-worker-birch", 5); err != nil {
		t.Fatal(err)
	}
	if err := database.RecordOneDevWorkerToken("birch", 6); err != nil {
		t.Fatal(err)
	}
	if err := database.RecordOneDevWorkerGeneration("birch", 1); err != nil {
		t.Fatal(err)
	}
	if err := database.ActivateOneDevWorkerCredential("birch"); err != nil {
		t.Fatal(err)
	}
	return database
}

// Catches: a paused agent reconnect triggering background engine replacement
// even though its host still reports the declared runtime.
func TestReconcileHostWorkerReconnect(t *testing.T) {
	database := activeWorkerStore(t)
	worker := platform.OneDevWorker{Target: "birch", AgentImage: "agent", EngineImage: "engine", CacheMaxAge: "168h", CacheHighWaterBytes: 1000}
	if err := database.TouchTarget("birch", "linux", "", "amd64", "", "", providerfacts.Facts{OneDevWorker: providerfacts.OneDevWorker{
		Ready: true, ServerURL: target.OneDevWorkerServerURL(), AgentImage: worker.AgentImage, EngineImage: worker.EngineImage,
		CacheMaxAge: worker.CacheMaxAge, CacheHighWaterBytes: worker.CacheHighWaterBytes}}); err != nil {
		t.Fatal(err)
	}
	var online, resumed atomic.Bool
	provider := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/~api/settings/job-executors", "/~api/builds", "/~api/workspaces":
			io.WriteString(w, "[]")
		case "/~api/agent-tokens/6/agent":
			json.NewEncoder(w).Encode(forge.Agent{ID: 4, Name: "birch", Paused: !resumed.Load(), Online: online.Load()})
		default:
			http.NotFound(w, r)
		}
	}))
	defer provider.Close()
	_, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(key)
	if err != nil {
		t.Fatal(err)
	}
	config := &ssh.ServerConfig{NoClientAuth: true}
	config.AddHostKey(signer)
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			if session, _, _, err := ssh.NewServerConn(conn, config); err == nil {
				session.Close()
			}
			conn.Close()
		}
	}()
	module := platform.Resource{Key: "module/forge", Provider: "onedev", State: platform.StateActive, Workers: map[string]platform.OneDevWorker{"birch": worker}}
	adapter := platform.OneDevAdapter{Store: database, Operator: forge.New(provider.URL, "worker", "token"), Authority: &authority.Client{},
		Version: func(context.Context) (string, error) { return "17.0.2", nil },
		Dial: func(ctx context.Context, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "tcp", listener.Addr().String())
		},
	}
	adapters := map[string]platform.Adapter{"onedev": adapter}
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	for _, status := range []string{"offline", "online"} {
		online.Store(status == "online")
		snapshot, err := adapter.Inspect(ctx, module)
		if err != nil || snapshot.Observed["worker/birch/agent"] != status || snapshot.Owned["worker/birch"] == "" {
			t.Errorf("%s inspection = %+v, %v", status, snapshot, err)
		}
		if err := reconcileHostWorker(ctx, []platform.Resource{module}, adapters, "birch"); err != nil {
			t.Error(err)
		}
		if op, err := database.LatestOperation("birch"); !errors.Is(err, store.ErrNotFound) {
			t.Fatalf("%s queued operation: %+v, %v", status, op, err)
		}
	}

	// A real image change must still reach the drain guard during a reconnect.
	online.Store(false)
	resumed.Store(true)
	worker.EngineImage = "new-engine"
	module.Workers["birch"] = worker
	err = reconcileHostWorker(ctx, []platform.Resource{module}, adapters, "birch")
	if err == nil || !strings.Contains(err.Error(), "click Pause") {
		t.Fatalf("unpaused engine update = %v, want Pause requirement", err)
	}
}

// Catches: an incomplete OneDev inspection queuing a worker recreation and
// disconnecting running builds when a provider prerequisite is unavailable.
func TestReconcileHostWorkerRefusesUnmetPrerequisites(t *testing.T) {
	database := activeWorkerStore(t)
	module := platform.Resource{Key: "module/forge", Provider: "onedev", State: platform.StateActive,
		Workers: map[string]platform.OneDevWorker{"birch": {Target: "birch"}}}
	adapter := platform.OneDevAdapter{
		Store: database, Operator: &forge.Client{}, Authority: &authority.Client{},
		Dial: func(context.Context, string) (net.Conn, error) {
			return nil, errors.New("provider unavailable")
		},
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	err := reconcileHostWorker(ctx, []platform.Resource{module},
		map[string]platform.Adapter{"onedev": adapter}, "birch")
	if err == nil || !strings.Contains(err.Error(), "OneDev SSH endpoint must answer") {
		t.Errorf("worker reconciliation = %v, want prerequisite failure", err)
	}
	if operation, err := database.LatestOperation("birch"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("incomplete inspection queued worker operation: %+v, %v", operation, err)
	}
}

// Catches: an all-retired revision sequencing the forge and secrets modules
// before the backup module whose obligations anchor them — the ordering that
// deadlocks a whole-estate retirement.
func TestOrderPlatformStepsRetiresDependentsFirst(t *testing.T) {
	document, err := platform.Parse([]byte(`version: 1
instance: nostreka
hosts:
  dogwood:
    provider: prepared-ubuntu
    adapter_contract: 1
    state: active
    capabilities: [backup, caddy, compose]
  birch:
    provider: prepared-ubuntu
    adapter_contract: 1
    state: retired
    capabilities: [onedev-worker]
modules:
  forge:
    provider: onedev
    adapter_contract: 3
    state: retired
    placement: dogwood
    endpoint: git.example.com
    executors:
      linux:
        agents: [alder, birch, dogwood]
        concurrency: 2
        run_options: --dns 100.64.0.8 --dns 100.64.0.24
    workers:
      birch:
        target: birch
        agent_image: 1dev/agent@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
        engine_image: docker:dind@sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb
        cache_max_age: 168h
        cache_high_water_bytes: 53687091200
  secrets:
    provider: openbao
    adapter_contract: 1
    state: retired
    endpoint: bao.example.net
    voters: [willow, hazel, hawthorn]
    nonvoters: [holly]
  backup:
    provider: kopia
    adapter_contract: 1
    state: retired
    policy: standard
`), "nostreka")
	if err != nil {
		t.Fatal(err)
	}
	byResource := map[string][]platform.Change{
		"host/birch":     {{Resource: "host/birch", Class: "owned", Field: "capabilities", Action: "correct"}},
		"host/dogwood":   {{Resource: "host/dogwood", Class: "owned", Field: "capabilities", Action: "correct"}},
		"module/forge":   {{Resource: "module/forge", Class: "lifecycle", Field: "state", Action: "retire"}},
		"module/secrets": {{Resource: "module/secrets", Class: "lifecycle", Field: "state", Action: "retire"}},
		"module/backup":  {{Resource: "module/backup", Class: "lifecycle", Field: "state", Action: "retire"}},
	}
	steps := orderPlatformSteps(document.Resources(), byResource)
	var order []string
	for _, step := range steps {
		order = append(order, step.Resource)
	}
	want := "host/birch host/dogwood module/backup module/secrets module/forge"
	if strings.Join(order, " ") != want {
		t.Fatalf("apply order %v, want %q", order, want)
	}
}

// Catches: an active backup module with only observed policy drift being
// omitted from apply, leaving its observed foundation placement unrecorded.
func TestPlatformApplyPersistsObservedOnlyResourceWithoutApplying(t *testing.T) {
	database, err := store.Open(filepath.Join(t.TempDir(), "wepwawet.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	if err := database.InitializePlatform("nostreka"); err != nil {
		t.Fatal(err)
	}
	repository, err := database.BindRepository(store.Binding{
		Forge: "onedev", ProjectPath: "platform", ProjectID: 7, DefaultBranch: "main",
		TokenID: "token", TokenVerifier: "verifier", TokenAuthority: "authority",
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := database.BindPlatformRepository(repository.ID); err != nil {
		t.Fatal(err)
	}
	revision, err := database.AcceptPlatformRevision(repository.ID,
		"1111111111111111111111111111111111111111", "document", `{}`,
		[]store.PlatformResource{{Kind: "module", Name: "backup", Provider: "kopia", Contract: 1, State: "active"}})
	if err != nil {
		t.Fatal(err)
	}
	initial, err := database.BeginPlatformApply(revision.ID, []store.PlatformStep{{
		Position: 0, Resource: "module/backup", Action: "adopt",
	}})
	if err != nil {
		t.Fatal(err)
	}
	if err := database.CompletePlatformStep(initial.ID, 0, "backup/storagebox-b2", `{}`); err != nil {
		t.Fatal(err)
	}
	if err := database.CompletePlatformApply(initial.ID, nil); err != nil {
		t.Fatal(err)
	}

	resource := platform.Resource{
		Key: "module/backup", Kind: "module", Name: "backup", Provider: "kopia", State: "active",
	}
	changes := []platform.Change{{
		Resource: resource.Key, Class: "observed", Field: "foundation/openbao-raft", After: "cedar", Action: "report",
	}}
	bindings, err := database.PlatformBindings()
	if err != nil {
		t.Fatal(err)
	}
	byResource, reportOnly, _ := platformApplyChanges(changes, bindings)
	steps := orderPlatformStepsObservedAware([]platform.Resource{resource}, byResource, reportOnly)
	if len(steps) != 1 || steps[0].Resource != resource.Key || steps[0].Action != "report" {
		t.Fatalf("observed-only steps = %+v, want one report step", steps)
	}
	operation, err := database.BeginPlatformApply(revision.ID, steps)
	if err != nil {
		t.Fatal(err)
	}
	adapter := &platformApplyTestAdapter{snapshot: platform.Snapshot{
		ProviderIdentity: "backup/storagebox-b2",
		Observed:         map[string]string{"foundation/openbao-raft": "cedar"},
	}}
	if err := applyPlatformOperation(context.Background(), database, operation,
		map[string]platform.Resource{resource.Key: resource},
		map[string]platform.Adapter{"kopia": adapter}, byResource, nil,
		map[string]string{}, bindings, "", io.Discard); err != nil {
		t.Fatal(err)
	}
	if adapter.apply != 0 {
		t.Fatalf("observed-only report called Apply %d time(s)", adapter.apply)
	}
	bindings, err = database.PlatformBindings()
	if err != nil {
		t.Fatal(err)
	}
	if got := bindings[resource.Key].ObservedJSON; got != `{"foundation/openbao-raft":"cedar"}` {
		t.Fatalf("persisted observed state = %s", got)
	}
}

// Catches: an offline intermittent host's deferred change being stepped and
// applied, failing the whole apply over SSH or reporting it verified, its
// deferred worker field failing verification of an independent forge
// correction, or a host that goes offline between plan and verification being
// recorded as applied instead of deferred.
func TestPlatformApplySkipsDeferredHostAndVerifiesTheRest(t *testing.T) {
	fixture := newPlatformPlaneFixture(t)
	fixture.resources["module/forge"].Owned["executor/linux/agents"] = "elder-ci"
	fixture.resources["module/forge"].Owned["worker/elder-ci"] = "elder-ci|promoted"
	fixture.forge.snapshot.Owned = map[string]string{"executor/linux/agents": "elder-ci", "worker/elder-ci": "elder-ci|previous"}
	fixture.forge.snapshot.DeferredOwned = []string{"worker/elder-ci"}
	changes := []platform.Change{
		{Resource: "host/willow", Class: "deferred", Field: "runtime_sha256", Before: "previous", After: "promoted", Action: "defer"},
		{Resource: "host/willow", Class: "observed", Field: "target_health", After: "offline", Action: "report"},
		{Resource: "module/forge", Class: "owned", Field: "executor/linux/agents", After: "elder-ci", Action: "correct"},
		{Resource: "module/forge", Class: "deferred", Field: "worker/elder-ci", Before: "elder-ci|previous",
			After: "elder-ci|promoted", Action: "defer"},
	}
	bindings := map[string]store.PlatformResource{
		"host/willow": {State: platform.StateActive}, "module/forge": {State: platform.StateActive},
	}
	byResource, reportOnly, deferred := platformApplyChanges(changes, bindings)
	steps := orderPlatformStepsObservedAware([]platform.Resource{fixture.resources["host/willow"],
		fixture.resources["module/forge"]}, byResource, reportOnly)
	if len(steps) != 1 || steps[0].Resource != "module/forge" || strings.Join(deferred, ",") != "host/willow,module/forge" {
		t.Fatalf("steps = %+v deferred = %v, want only the forge correction stepped", steps, deferred)
	}
	operation, err := fixture.database.BeginPlatformApply(fixture.revision.ID, steps)
	if err != nil {
		t.Fatal(err)
	}
	var output strings.Builder
	if err := applyPlatformOperation(context.Background(), fixture.database, operation, fixture.resources,
		fixture.adapters, byResource, deferred, map[string]string{}, bindings, "", &output); err != nil {
		t.Fatal(err)
	}
	if fixture.host.apply != 0 || fixture.forge.apply != 1 ||
		!strings.Contains(output.String(), "resource=host/willow status=deferred") ||
		strings.Contains(output.String(), "resource=host/willow status=succeeded") {
		t.Fatalf("host apply=%d forge apply=%d output:\n%s", fixture.host.apply, fixture.forge.apply, output.String())
	}

	// The host was online when planned and goes offline before its correction is
	// read back: the step completes, but the resource is deferred, not applied.
	fixture.resources["host/willow"].Owned["runtime_sha256"] = "promoted"
	fixture.host.snapshot.Owned["runtime_sha256"] = "previous"
	fixture.host.snapshot.DeferredOwned = []string{"runtime_sha256"}
	changes = []platform.Change{{Resource: "host/willow", Class: "owned", Field: "runtime_sha256",
		Before: "previous", After: "promoted", Action: "correct"}}
	byResource, reportOnly, deferred = platformApplyChanges(changes, bindings)
	steps = orderPlatformStepsObservedAware([]platform.Resource{fixture.resources["host/willow"]}, byResource, reportOnly)
	if len(deferred) != 0 || len(steps) != 1 {
		t.Fatalf("online plan steps = %+v deferred = %v", steps, deferred)
	}
	operation, err = fixture.database.BeginPlatformApply(fixture.revision.ID, steps)
	if err != nil {
		t.Fatal(err)
	}
	output.Reset()
	if err := applyPlatformOperation(context.Background(), fixture.database, operation, fixture.resources,
		fixture.adapters, byResource, deferred, map[string]string{}, bindings, "", &output); err != nil {
		t.Fatal(err)
	}
	if fixture.host.apply != 1 || !strings.Contains(output.String(), "resource=host/willow status=deferred") {
		t.Fatalf("host offline at verification: apply=%d output:\n%s", fixture.host.apply, output.String())
	}
}

// Catches: runtime, recovery-executor, SSH operator-access or worker-swap drift
// being detected during periodic host reconciliation but never reaching the
// prepared-host Apply path, or retirement awaiting secret cleanup after token
// revocation wedging that host's replacement lane.
func TestRepairProviderHostAppliesRuntimeDriftWhenMaterialized(t *testing.T) {
	for name, owned := range map[string]map[string]string{
		"runtime": {"runtime_sha256": strings.Repeat("a", 64),
			"recovery_user_executor": "recovery", "operator_access": "configured"},
		"recovery executor": {"runtime_sha256": strings.Repeat("b", 64), "operator_access": "configured"},
		"operator access":   {"runtime_sha256": strings.Repeat("b", 64), "recovery_user_executor": "recovery"},
		"worker swap":       {"runtime_sha256": strings.Repeat("b", 64), "recovery_user_executor": "recovery", "operator_access": "configured"},
	} {
		t.Run(name, func(t *testing.T) {
			adapter := &platformApplyTestAdapter{snapshot: platform.Snapshot{
				Owned: owned, Observed: map[string]string{"target_health": "healthy"},
			}}
			resource := platform.Resource{
				Key: "host/birch", Name: "birch",
				Owned: map[string]string{
					"runtime_sha256": strings.Repeat("b", 64), "recovery_user_executor": "recovery",
					"operator_access": "configured",
				},
			}
			if name == "worker swap" {
				resource.Owned["worker_swap"] = "8GiB"
			}
			err := repairProviderHost(context.Background(), nil, nil, resource, adapter,
				platform.ProxmoxVMReadback{State: platform.ProxmoxRunning}, true)
			if adapter.apply != 1 {
				t.Fatalf("host drift called Apply %d times, want 1", adapter.apply)
			}
			if err != nil {
				t.Fatalf("host repair without a desired worker was blocked: %v", err)
			}
		})
	}
	t.Run("retiring worker keeps host repair and replacement moving", func(t *testing.T) {
		fixture := newPlatformPlaneFixture(t)
		database := fixture.database
		if err := database.CreateTarget("willow", []string{"onedev-worker"}); err != nil {
			t.Fatal(err)
		}
		if err := database.BeginOneDevWorkerCredential("willow", "willow", "onedev-worker-willow", 5); err != nil {
			t.Fatal(err)
		}
		if err := database.RecordOneDevWorkerToken("willow", 6); err != nil {
			t.Fatal(err)
		}
		if err := database.RequestHostReplacement("host/willow", "proxmox"); err != nil {
			t.Fatal(err)
		}
		revision, err := database.AcceptPlatformRevision(fixture.revision.RepositoryID, strings.Repeat("2", 40), "omitted",
			`{"Modules":{"forge":{"Provider":"onedev","State":"active","Workers":{}}}}`,
			[]store.PlatformResource{{Kind: "host", Name: "willow", Provider: "prepared-ubuntu", Contract: 1, State: "active"},
				{Kind: "module", Name: "forge", Provider: "onedev", Contract: 1, State: "active"}})
		if err != nil {
			t.Fatalf("worker omission froze an open replacement: %v", err)
		}
		if _, err := database.BeginPlatformApply(revision.ID, nil); !errors.Is(err, store.ErrHostReplacementRunning) {
			t.Fatalf("apply bypassed the existing replacement guard: %v", err)
		}
		var online, tokenMissing, recordedAgentPresent, namedAgentPresent, denied atomic.Bool
		online.Store(true)
		provider := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodGet {
				http.Error(w, "unexpected provider access", 500)
				return
			}
			switch r.URL.Path {
			case "/~api/agent-tokens":
				tokens := []map[string]int{}
				if !tokenMissing.Load() {
					tokens = append(tokens, map[string]int{"id": 6})
				}
				json.NewEncoder(w).Encode(tokens)
			case "/~api/agent-tokens/6/agent":
				// OneDev answers a deleted token's agent read with 204, never 404.
				if tokenMissing.Load() {
					w.WriteHeader(http.StatusNoContent)
					return
				}
				json.NewEncoder(w).Encode(map[string]any{"id": 4, "name": "willow", "online": online.Load()})
			case "/~api/agents/4":
				if recordedAgentPresent.Load() {
					json.NewEncoder(w).Encode(map[string]any{"id": 4, "name": "willow", "online": false})
					return
				}
				http.NotFound(w, r)
			case "/~api/agents":
				if r.URL.Query().Get("query") != `"Name" is "willow"` {
					http.Error(w, "incorrect worker name query", 500)
					return
				}
				if denied.Load() {
					w.WriteHeader(http.StatusForbidden)
					return
				}
				if namedAgentPresent.Load() {
					json.NewEncoder(w).Encode([]map[string]any{{"id": 7, "name": "willow"}})
					return
				}
				json.NewEncoder(w).Encode([]map[string]any{})
			default:
				http.Error(w, "unexpected provider access", 500)
			}
		}))
		defer provider.Close()
		operator := forge.New(provider.URL, "worker", "token")
		adapters := map[string]platform.Adapter{"onedev": platform.OneDevAdapter{Store: database, Operator: operator}}
		if err := requireHostWorkerOffline(context.Background(), nil, adapters, "willow"); err == nil || !strings.Contains(err.Error(), "still online") {
			t.Fatalf("omitted registration was not checked before replacement: %v", err)
		}
		online.Store(false)
		if err := requireHostWorkerOffline(context.Background(), nil, adapters, "willow"); err != nil {
			t.Fatal(err)
		}
		tokenMissing.Store(true)
		if err := requireHostWorkerOffline(context.Background(), nil, adapters, "willow"); err == nil || !strings.Contains(err.Error(), "explicit credential rotation") {
			t.Fatalf("missing token without retirement bypassed credential rotation: %v", err)
		}
		if _, err := database.BeginOneDevWorkerRetirement("willow"); err != nil {
			t.Fatal(err)
		}
		if err := database.RecordOneDevRetiringAgent("willow", 4); err != nil {
			t.Fatal(err)
		}
		// Remove revoked the token and registration, but authority cleanup is
		// still pending: retain the credential and retirement checkpoint.
		if err := requireHostWorkerOffline(context.Background(), nil, adapters, "willow"); err != nil {
			t.Fatalf("post-Remove secret cleanup retry blocked host replacement: %v", err)
		}
		recordedAgentPresent.Store(true)
		if err := requireHostWorkerOffline(context.Background(), nil, adapters, "willow"); err == nil || !strings.Contains(err.Error(), "still exists") {
			t.Fatalf("missing token bypassed a surviving recorded registration: %v", err)
		}
		recordedAgentPresent.Store(false)
		namedAgentPresent.Store(true)
		if err := requireHostWorkerOffline(context.Background(), nil, adapters, "willow"); err == nil || !strings.Contains(err.Error(), "another OneDev token") {
			t.Fatalf("missing token bypassed a mismatched named registration: %v", err)
		}
		namedAgentPresent.Store(false)
		denied.Store(true)
		if err := requireHostWorkerOffline(context.Background(), nil, adapters, "willow"); err == nil || !strings.Contains(err.Error(), "HTTP 403") {
			t.Fatalf("denied registration read was treated as absence: %v", err)
		}
		denied.Store(false)
		// Even a restored declaration must not install the retirement-marked
		// worker, while the host's own runtime repair still completes.
		resources := []platform.Resource{{Key: "module/forge", Provider: "onedev", State: platform.StateActive,
			Workers: map[string]platform.OneDevWorker{"willow": {Target: "willow"}}}}
		host := &platformApplyTestAdapter{snapshot: platform.Snapshot{Owned: map[string]string{"runtime_sha256": "old"},
			Observed: map[string]string{"target_health": "healthy"}}}
		resource := platform.Resource{Key: "host/willow", Name: "willow", Owned: map[string]string{"runtime_sha256": "new"}}
		if err := repairProviderHost(context.Background(), resources, adapters, resource, host,
			platform.ProxmoxVMReadback{State: platform.ProxmoxRunning}, true); err != nil || host.apply != 1 {
			t.Fatalf("retiring worker blocked host runtime repair: apply=%d err=%v", host.apply, err)
		}
		for _, transition := range [][2]string{{store.HostReplacementRequested, store.HostReplacementCredentialsRevoked},
			{store.HostReplacementCredentialsRevoked, store.HostReplacementProviderAbsent},
			{store.HostReplacementProviderAbsent, store.HostReplacementRecreating}} {
			if err := database.AdvanceHostReplacement("host/willow", transition[0], transition[1]); err != nil {
				t.Fatal(err)
			}
		}
		if err := database.CompleteHostReplacement("host/willow"); err != nil {
			t.Fatal(err)
		}
		if _, err := database.BeginPlatformApply(revision.ID, nil); err != nil {
			t.Fatalf("completed replacement still blocked retirement apply: %v", err)
		}
	})
}

// platformPlaneFixture is one bound platform instance with an accepted
// revision declaring the host and forge module, ready to apply.
type platformPlaneFixture struct {
	database  *store.Store
	revision  store.PlatformRevision
	resources map[string]platform.Resource
	changes   map[string][]platform.Change
	adoptions map[string]string
	host      *platformApplyTestAdapter
	forge     *platformApplyTestAdapter
	adapters  map[string]platform.Adapter
}

func newPlatformPlaneFixture(t *testing.T) platformPlaneFixture {
	t.Helper()
	database, err := store.Open(filepath.Join(t.TempDir(), "wepwawet.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { database.Close() })
	if err := database.InitializePlatform("nostreka"); err != nil {
		t.Fatal(err)
	}
	repository, err := database.BindRepository(store.Binding{
		Forge: "onedev", ProjectPath: "platform", ProjectID: 7, DefaultBranch: "main",
		TokenID: "token", TokenVerifier: "verifier", TokenAuthority: "authority",
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := database.BindPlatformRepository(repository.ID); err != nil {
		t.Fatal(err)
	}
	revision, err := database.AcceptPlatformRevision(repository.ID,
		"1111111111111111111111111111111111111111", "document", `{}`,
		[]store.PlatformResource{
			{Kind: "host", Name: "willow", Provider: "prepared-ubuntu", Contract: 1, State: "active"},
			{Kind: "module", Name: "forge", Provider: "onedev", Contract: 1, State: "active"},
		})
	if err != nil {
		t.Fatal(err)
	}
	host := &platformApplyTestAdapter{snapshot: platform.Snapshot{
		ProviderIdentity: "target/willow", Owned: map[string]string{"capabilities": "caddy"},
		Immutable: map[string]string{"target_id": "willow"}, Observed: map[string]string{},
	}}
	forge := &platformApplyTestAdapter{snapshot: platform.Snapshot{
		ProviderIdentity: "SHA256:onedev", Immutable: map[string]string{"endpoint": "git.example.com"},
		Observed: map[string]string{"version": "16.5.4"},
	}}
	return platformPlaneFixture{
		database: database, revision: revision,
		resources: map[string]platform.Resource{
			"host/willow": {
				Key: "host/willow", Kind: "host", Name: "willow", Provider: "prepared-ubuntu", State: "active",
				Owned: map[string]string{"capabilities": "caddy"}, Immutable: map[string]string{"target_id": "willow"},
			},
			"module/forge": {
				Key: "module/forge", Kind: "module", Name: "forge", Provider: "onedev", State: "active",
				Endpoint: "git.example.com", Owned: map[string]string{}, Immutable: map[string]string{"endpoint": "git.example.com"},
			},
		},
		changes: map[string][]platform.Change{
			"host/willow":  {{Resource: "host/willow", Class: "lifecycle", Field: "provider_identity", After: "target/willow", Action: "adopt"}},
			"module/forge": {{Resource: "module/forge", Class: "lifecycle", Field: "provider_identity", After: "SHA256:onedev", Action: "adopt"}},
		},
		adoptions: map[string]string{"host/willow": "target/willow", "module/forge": "SHA256:onedev"},
		host:      host, forge: forge,
		adapters: map[string]platform.Adapter{"prepared-ubuntu": host, "onedev": forge},
	}
}

// interrupt begins the two-step apply and records the host step, then leaves
// the operation running exactly as a killed process does.
func (f platformPlaneFixture) interrupt(t *testing.T) store.PlatformOperation {
	t.Helper()
	operation, err := f.database.BeginPlatformApply(f.revision.ID, []store.PlatformStep{
		{Position: 0, Resource: "host/willow", Action: "adopt"},
		{Position: 1, Resource: "module/forge", Action: "adopt"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := f.database.CompletePlatformStep(operation.ID, 0, "target/willow", `{}`); err != nil {
		t.Fatal(err)
	}
	return operation
}

// Catches: retrying the revision of an apply whose process was killed starting
// a second operation instead of resuming the durable one, so a step already
// verified against the provider is applied again.
func TestInterruptedPlatformApplyResumesItsOwnRevision(t *testing.T) {
	fixture := newPlatformPlaneFixture(t)
	interrupted := fixture.interrupt(t)

	resumed, err := fixture.database.BeginPlatformApply(fixture.revision.ID, []store.PlatformStep{
		{Position: 0, Resource: "host/willow", Action: "adopt"},
		{Position: 1, Resource: "module/forge", Action: "adopt"},
	})
	if err != nil {
		t.Fatalf("retrying the interrupted revision was refused: %v", err)
	}
	if resumed.ID != interrupted.ID {
		t.Fatalf("retry started operation %s instead of resuming %s", resumed.ID, interrupted.ID)
	}
	bindings, err := fixture.database.PlatformBindings()
	if err != nil {
		t.Fatal(err)
	}
	if err := applyPlatformOperation(context.Background(), fixture.database, resumed, fixture.resources,
		fixture.adapters, map[string][]platform.Change{"module/forge": fixture.changes["module/forge"]}, nil,
		map[string]string{"module/forge": "SHA256:onedev"}, bindings, "", io.Discard); err != nil {
		t.Fatalf("resumed apply failed: %v", err)
	}
	if fixture.host.apply != 0 {
		t.Fatalf("the resumed apply reapplied the recorded host step %d time(s)", fixture.host.apply)
	}
	completed, err := fixture.database.PlatformOperationByID(interrupted.ID)
	if err != nil {
		t.Fatal(err)
	}
	if completed.Status != "succeeded" {
		t.Fatalf("resumed operation ended as %s", completed.Status)
	}
}

// Catches: an apply whose process was killed wedging the whole platform plane —
// the running operation refusing every corrected revision with no command that
// closes it, so the only recovery is editing SQLite by hand.
func TestPlatformRecoverSupersedesAnInterruptedApply(t *testing.T) {
	fixture := newPlatformPlaneFixture(t)
	interrupted := fixture.interrupt(t)
	corrected := []store.PlatformResource{
		{Kind: "host", Name: "willow", Provider: "prepared-ubuntu", Contract: 1, State: "active"},
		{Kind: "module", Name: "forge", Provider: "onedev", Contract: 1, State: "active"},
	}
	_, err := fixture.database.AcceptPlatformRevision(fixture.revision.RepositoryID,
		"2222222222222222222222222222222222222222", "document-2", `{"corrected":true}`, corrected)
	if !errors.Is(err, store.ErrPlatformApplyRunning) {
		t.Fatalf("accepting a corrected revision returned %v", err)
	}
	if !strings.Contains(err.Error(), interrupted.ID) {
		t.Fatalf("the refusal does not name the operation to recover: %v", err)
	}

	var out strings.Builder
	if err := recoverPlatformOperation(context.Background(), fixture.database, interrupted,
		fixture.resources, fixture.adapters, fixture.revision.CommitSHA, "", &out); err != nil {
		t.Fatalf("recover failed: %v", err)
	}
	if fixture.host.apply != 0 || fixture.forge.apply != 0 {
		t.Fatal("recovery mutated a provider")
	}
	if !strings.Contains(out.String(), "resource=module/forge status=read-back") ||
		!strings.Contains(out.String(), "status=superseded") {
		t.Fatalf("recovery did not report the readback and the closure: %q", out.String())
	}
	closed, err := fixture.database.PlatformOperationByID(interrupted.ID)
	if err != nil {
		t.Fatal(err)
	}
	if closed.Status != "failed" || closed.Steps[0].Status != store.PlatformStepSucceeded ||
		closed.Steps[1].Status != store.PlatformStepFailed {
		t.Fatalf("recovery left the operation as %+v", closed)
	}
	bindings, err := fixture.database.PlatformBindings()
	if err != nil {
		t.Fatal(err)
	}
	unrecorded := bindings["module/forge"]
	if unrecorded.ObservedJSON != `{"version":"16.5.4"}` {
		t.Fatalf("recovery recorded observed state %q", unrecorded.ObservedJSON)
	}
	if unrecorded.ProviderIdentity.Valid || unrecorded.LiveState.Valid {
		t.Fatalf("recovery claimed an unverified transition: %+v", unrecorded)
	}

	if _, err := fixture.database.AcceptPlatformRevision(fixture.revision.RepositoryID,
		"2222222222222222222222222222222222222222", "document-2", `{"corrected":true}`, corrected); err != nil {
		t.Fatalf("the corrected revision stayed blocked after recovery: %v", err)
	}
}

// Catches: recovery closing an interrupted operation over a resource it could
// not read. That step is exactly the one whose provider effect may have landed
// before the process died, and once the operation is closed a corrected
// revision can drop the resource while the store holds no identity for it,
// orphaning the provider object.
func TestPlatformRecoverKeepsAnOperationItCannotReadBack(t *testing.T) {
	fixture := newPlatformPlaneFixture(t)
	interrupted := fixture.interrupt(t)
	fixture.forge.inspectErr = errors.New("dial git.example.com: connection refused")

	var out strings.Builder
	err := recoverPlatformOperation(context.Background(), fixture.database, interrupted,
		fixture.resources, fixture.adapters, fixture.revision.CommitSHA, "", &out)
	if err == nil {
		t.Fatalf("recovery superseded an operation it could not read back: %q", out.String())
	}
	if !strings.Contains(err.Error(), "module/forge") || !strings.Contains(err.Error(), "stays running") {
		t.Fatalf("the failure does not name the unreadable resource and the operation's fate: %v", err)
	}
	if strings.Contains(out.String(), "status=superseded") {
		t.Fatalf("recovery reported a closure it did not perform: %q", out.String())
	}
	running, err := fixture.database.PlatformOperationByID(interrupted.ID)
	if err != nil {
		t.Fatal(err)
	}
	if running.Status != "running" || running.Steps[1].Status != store.PlatformStepPending {
		t.Fatalf("a refused recovery left the operation as %+v", running)
	}

	// Repairing the provider path and running the same command again is the
	// retry this refusal points at.
	fixture.forge.inspectErr = nil
	if err := recoverPlatformOperation(context.Background(), fixture.database, interrupted,
		fixture.resources, fixture.adapters, fixture.revision.CommitSHA, "", &out); err != nil {
		t.Fatalf("recovery after repairing the provider path failed: %v", err)
	}
	closed, err := fixture.database.PlatformOperationByID(interrupted.ID)
	if err != nil {
		t.Fatal(err)
	}
	if closed.Status != "failed" {
		t.Fatalf("the retried recovery left the operation as %s", closed.Status)
	}
}
