package platform

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/nostreka/wepwawet/internal/providerfacts"
	"github.com/nostreka/wepwawet/internal/store"
)

type fakeHostLane struct {
	database         *store.Store
	state            HostLaneState
	inspectCalls     int
	prepareCalls     int
	ensureSwapCalls  int
	updateCalls      int
	enrollCalls      int
	userPrepareCalls int
	userEnrollCalls  int
	userHeartbeat    bool
	userEnrolled     chan struct{}
	grant            string
}

func (f *fakeHostLane) Inspect(context.Context, Resource) (HostLaneState, error) {
	f.inspectCalls++
	return f.state, nil
}

func (f *fakeHostLane) Prepare(_ context.Context, resource Resource, _ RuntimeMaterial) error {
	f.prepareCalls++
	f.state.RuntimeSHA256 = resource.Runtime.SHA256
	f.state.WorkerReady = resource.Owned["worker_prerequisites"] == "docker"
	f.state.WorkerSwapReady = f.state.WorkerReady
	return nil
}

func (f *fakeHostLane) EnsureWorkerSwap(context.Context, Resource) error {
	f.ensureSwapCalls++
	f.state.WorkerSwapReady = true
	return nil
}

func (f *fakeHostLane) UpdateRuntime(_ context.Context, resource Resource, _ RuntimeMaterial) error {
	f.updateCalls++
	f.state.RuntimeSHA256 = resource.Runtime.SHA256
	f.state.RunningRuntimeSHA256 = resource.Runtime.SHA256
	f.state.ServiceActive = true
	return nil
}

func (f *fakeHostLane) Enroll(_ context.Context, resource Resource, _ RuntimeMaterial, grant string) error {
	f.enrollCalls++
	f.grant = grant
	f.state.IdentityInstalled = true
	f.state.ServiceActive = true
	f.state.RunningRuntimeSHA256 = f.state.RuntimeSHA256
	if err := f.database.MarkEnrolled(resource.Name, "serial-1", time.Now().Add(30*24*time.Hour).Format(time.RFC3339)); err != nil {
		return err
	}
	return f.database.TouchTarget(resource.Name, "ubuntu", "26.04", "amd64", "", "", providerfacts.Facts{
		OneDevWorker: providerfacts.OneDevWorker{DockerReady: f.state.WorkerReady},
	})
}

func (f *fakeHostLane) PrepareRecoveryUserExecutor(_ context.Context, resource Resource, _ RuntimeMaterial) error {
	f.userPrepareCalls++
	f.state.RecoveryUserRuntimeSHA256 = resource.Runtime.SHA256
	f.state.RecoveryUserToolsReady = true
	return nil
}

func (f *fakeHostLane) EnrollRecoveryUserExecutor(_ context.Context, resource Resource,
	_ RuntimeMaterial, grant string) error {
	f.userEnrollCalls++
	f.grant = grant
	f.state.RecoveryUserIdentityInstalled = true
	f.state.RecoveryUserServiceActive = true
	if err := f.database.MarkExecutorEnrolled(resource.Name, resource.RecoveryUserExecutor,
		"executor-serial", time.Now().Add(30*24*time.Hour).Format(time.RFC3339)); err != nil {
		return err
	}
	if f.userEnrolled != nil {
		f.userEnrolled <- struct{}{}
	}
	if !f.userHeartbeat {
		return nil
	}
	return f.database.TouchExecutor(resource.Name, resource.RecoveryUserExecutor, "ubuntu", "26.04", "amd64")
}

// Catches: a resumed host apply creating another target, or a promoted runtime
// update repeating bootstrap/enrollment instead of preserving the target identity.
// It also catches a missing worker swap being repaired without restarting the
// enrolled worker identity.
func TestManagedPreparedHostEnrollsOnceThenUsesTargetHealth(t *testing.T) {
	dir := t.TempDir()
	database, err := store.Open(filepath.Join(dir, "wepwawet.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	binary := filepath.Join(dir, "wepwawet")
	if err := os.WriteFile(binary, []byte("pinned runtime"), 0o755); err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256([]byte("pinned runtime"))
	fingerprint := "SHA256:" + base64.RawStdEncoding.EncodeToString(make([]byte, 32))
	raw := []byte(fmt.Sprintf(`version: 1
instance: nostreka
hosts:
  worker-oak:
    provider: prepared-ubuntu
    adapter_contract: 2
    state: active
    capabilities: [onedev-worker]
    recovery_ssh:
      endpoint: 192.0.2.10:22
      user: recovery
      host_key_sha256: %s
modules: {}
`, fingerprint))
	document, err := Parse(raw, "nostreka")
	if err != nil {
		t.Fatal(err)
	}
	// Revision submission enumerates resources before an operation selects its
	// runtime. An absent internal pin must not panic or become desired state.
	if unresolved := document.Resources()[0]; unresolved.Runtime != nil || unresolved.Owned["runtime_sha256"] != "" {
		t.Fatalf("submitted host already resolved a runtime: %+v", unresolved)
	}
	document = document.WithHostRuntime(hex.EncodeToString(digest[:]))
	resource := document.Resources()[0]
	lane := &fakeHostLane{database: database, state: HostLaneState{
		OS: "ubuntu", OSVersion: "26.04", Architecture: "amd64",
	}}
	caFile := filepath.Join(dir, "ca.pem")
	if err := os.WriteFile(caFile, []byte("root"), 0o644); err != nil {
		t.Fatal(err)
	}
	adapter := TargetAdapter{Store: database, Lane: lane, Runtime: RuntimeMaterial{
		BinaryPath: binary, CAFile: caFile, API: "https://wepwawet.example:9443", ServerName: "wepwawet.example",
	}}
	snapshot, err := adapter.Inspect(context.Background(), resource)
	if err != nil {
		t.Fatal(err)
	}
	if snapshot.Observed["phase"] != "preparation" || len(snapshot.Prerequisites) != 0 {
		t.Fatalf("initial host snapshot = %+v", snapshot)
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if err := adapter.Apply(ctx, resource, nil); err != nil {
		t.Fatal(err)
	}
	if lane.prepareCalls != 1 || lane.enrollCalls != 1 || lane.grant == "" {
		t.Fatalf("bootstrap calls prepare=%d enroll=%d grant=%t",
			lane.prepareCalls, lane.enrollCalls, lane.grant != "")
	}
	sshInspections := lane.inspectCalls
	snapshot, err = adapter.Inspect(context.Background(), resource)
	if err != nil {
		t.Fatal(err)
	}
	if snapshot.Observed["phase"] != "target" || snapshot.Observed["target_health"] != "healthy" {
		t.Fatalf("ordinary host snapshot = %+v", snapshot)
	}
	if lane.inspectCalls != sshInspections+1 || snapshot.Observed["worker_swap"] != "yes" {
		t.Fatalf("ordinary target inspection did not read worker swap: calls=%d observed=%q",
			lane.inspectCalls, snapshot.Observed["worker_swap"])
	}
	lane.state.WorkerSwapReady = false
	if err := adapter.Apply(ctx, resource, nil); err != nil {
		t.Fatal(err)
	}
	if lane.prepareCalls != 1 || lane.enrollCalls != 1 || lane.ensureSwapCalls != 1 {
		t.Fatalf("missing worker swap repair repeated host preparation or enrollment: prepare=%d enroll=%d ensure_swap=%d",
			lane.prepareCalls, lane.enrollCalls, lane.ensureSwapCalls)
	}

	if err := os.WriteFile(binary, []byte("promoted runtime"), 0o755); err != nil {
		t.Fatal(err)
	}
	promoted := sha256.Sum256([]byte("promoted runtime"))
	document = document.WithHostRuntime(hex.EncodeToString(promoted[:]))
	resource = document.Resources()[0]
	lane.state.ServiceActive = false
	lane.state.RunningRuntimeSHA256 = ""
	snapshot, err = adapter.Inspect(context.Background(), resource)
	if err != nil {
		t.Fatal(err)
	}
	if snapshot.Observed["phase"] != "preparation" || snapshot.Owned["runtime_sha256"] != "" ||
		snapshot.Observed["installed_runtime_sha256"] != hex.EncodeToString(digest[:]) {
		t.Fatalf("runtime drift snapshot = %+v", snapshot)
	}
	if err := adapter.Apply(ctx, resource, nil); err != nil {
		t.Fatal(err)
	}
	if lane.updateCalls != 1 || lane.prepareCalls != 1 || lane.enrollCalls != 1 {
		t.Fatalf("runtime update calls update=%d prepare=%d enroll=%d", lane.updateCalls, lane.prepareCalls, lane.enrollCalls)
	}
	if err := adapter.Apply(ctx, resource, nil); err != nil {
		t.Fatal(err)
	}
	if lane.updateCalls != 1 || lane.prepareCalls != 1 || lane.enrollCalls != 1 {
		t.Fatal("selected runtime update was not a no-op on repeat")
	}
}

// Catches: an initial platform apply omitting the recovery executor, or a VM
// replacement trusting the old executor heartbeat instead of rebuilding its
// missing local identity while preserving other executor rows.
func TestManagedPreparedHostReconcilesRecoveryUserExecutor(t *testing.T) {
	dir := t.TempDir()
	database, err := store.Open(filepath.Join(dir, "wepwawet.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	if err := database.CreateTarget("birch", []string{"onedev-worker"}); err != nil {
		t.Fatal(err)
	}
	if err := database.MarkEnrolled("birch", "target-serial", time.Now().Add(30*24*time.Hour).Format(time.RFC3339)); err != nil {
		t.Fatal(err)
	}
	if err := database.TouchTarget("birch", "ubuntu", "26.04", "amd64", "", "", providerfacts.Facts{}); err != nil {
		t.Fatal(err)
	}
	if err := database.CreateExecutor("birch", "agent", store.KindUserLinux, "recovery",
		[]string{store.CapabilityAgentInstallation}); err != nil {
		t.Fatal(err)
	}
	binary := filepath.Join(dir, "wepwawet")
	if err := os.WriteFile(binary, []byte("pinned runtime"), 0o755); err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256([]byte("pinned runtime"))
	digestText := hex.EncodeToString(digest[:])
	fingerprint := "SHA256:" + base64.RawStdEncoding.EncodeToString(make([]byte, 32))
	resource := Resource{
		Name: "birch", Contract: 2, State: StateActive,
		RecoverySSH:          &RecoverySSH{Endpoint: "192.0.2.10:22", User: "recovery", HostKeySHA256: fingerprint},
		RecoveryUserExecutor: "recovery", Runtime: &HostRuntime{SHA256: digestText},
		Owned: map[string]string{"capabilities": "onedev-worker", "recovery_user_executor": "recovery"},
	}
	if err := database.RecordHostPreparation(store.HostPreparation{
		TargetID: "birch", RecoveryEndpoint: resource.RecoverySSH.Endpoint,
		RecoveryUser: "recovery", RecoveryHostKey: fingerprint, RuntimeSHA256: digestText,
	}); err != nil {
		t.Fatal(err)
	}
	caFile := filepath.Join(dir, "ca.pem")
	if err := os.WriteFile(caFile, []byte("root"), 0o644); err != nil {
		t.Fatal(err)
	}
	lane := &fakeHostLane{database: database, userHeartbeat: true, state: HostLaneState{
		OS: "ubuntu", OSVersion: "26.04", Architecture: "amd64",
		RuntimeSHA256: digestText, RunningRuntimeSHA256: digestText, IdentityInstalled: true, ServiceActive: true,
	}}
	adapter := TargetAdapter{Store: database, Lane: lane, Runtime: RuntimeMaterial{
		BinaryPath: binary, CAFile: caFile, API: "https://wepwawet.example:9443", ServerName: "wepwawet.example",
	}}
	snapshot, err := adapter.Inspect(context.Background(), resource)
	if err != nil || snapshot.Observed["recovery_user_executor"] != "absent" {
		t.Fatalf("initial recovery executor snapshot = %+v err=%v", snapshot, err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if err := adapter.Apply(ctx, resource, nil); err != nil {
		t.Fatal(err)
	}
	if lane.userPrepareCalls != 1 || lane.userEnrollCalls != 1 || lane.grant == "" {
		t.Fatalf("initial recovery executor prepare=%d enroll=%d grant=%t",
			lane.userPrepareCalls, lane.userEnrollCalls, lane.grant != "")
	}
	executor, err := database.ExecutorByID("birch", "recovery")
	if err != nil || validRecoveryUserExecutor(resource, executor) != nil {
		t.Fatalf("recovery executor = %+v err=%v", executor, err)
	}
	if _, err := database.ExecutorByID("birch", "agent"); err != nil {
		t.Fatalf("existing agent executor was removed: %v", err)
	}
	// An application installation on the recovery account needs a separate
	// operator grant, which later platform applies must keep.
	if _, err := database.GrantExecutorCapability("birch", "recovery", store.CapabilityHostApplication); err != nil {
		t.Fatal(err)
	}

	// A replacement guest has no local user identity even while the previous
	// guest's central heartbeat is still fresh.
	lane.state.RecoveryUserRuntimeSHA256 = ""
	lane.state.RecoveryUserIdentityInstalled = false
	lane.state.RecoveryUserServiceActive = false
	lane.state.RecoveryUserToolsReady = false
	lane.userHeartbeat = false
	lane.userEnrolled = make(chan struct{}, 1)
	time.Sleep(time.Millisecond)
	replacementCtx, replacementCancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer replacementCancel()
	replaced := make(chan error, 1)
	go func() { replaced <- adapter.Apply(replacementCtx, resource, nil) }()
	select {
	case <-lane.userEnrolled:
	case err := <-replaced:
		t.Fatalf("replacement ended before re-enrollment: %v", err)
	case <-time.After(time.Second):
		t.Fatal("replacement did not reach recovery executor enrollment")
	}
	select {
	case err := <-replaced:
		t.Fatalf("replacement accepted the old executor heartbeat: %v", err)
	case <-time.After(50 * time.Millisecond):
	}
	snapshot, err = adapter.Inspect(context.Background(), resource)
	if err != nil || snapshot.Observed["recovery_user_executor"] != "not-ready" {
		t.Fatalf("re-enrolled executor with old heartbeat snapshot = %+v err=%v", snapshot, err)
	}
	if err := database.TouchExecutor("birch", "recovery", "ubuntu", "26.04", "amd64"); err != nil {
		t.Fatal(err)
	}
	if err := <-replaced; err != nil {
		t.Fatal(err)
	}
	if lane.userPrepareCalls != 2 || lane.userEnrollCalls != 2 || lane.grant == "" {
		t.Fatalf("replacement recovery executor prepare=%d enroll=%d grant=%t",
			lane.userPrepareCalls, lane.userEnrollCalls, lane.grant != "")
	}
	executor, err = database.ExecutorByID("birch", "recovery")
	if err != nil || !executor.Has(store.CapabilityHostApplication) || !executor.Has(store.CapabilityUserConfiguration) {
		t.Fatalf("replacement recovery executor = %+v err=%v", executor, err)
	}
}

// Catches: a plan for a host still in preparation passing a wrong recovery
// executor identity that apply then refuses.
func TestPreparingHostPlanBlocksInvalidRecoveryUserExecutor(t *testing.T) {
	database, err := store.Open(filepath.Join(t.TempDir(), "wepwawet.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	if err := database.CreateTarget("birch", []string{"onedev-worker"}); err != nil {
		t.Fatal(err)
	}
	if err := database.CreateExecutor("birch", "recovery", store.KindUserLinux, "jamie",
		[]string{store.CapabilityUserConfiguration}); err != nil {
		t.Fatal(err)
	}
	resource := Resource{
		Name: "birch", Contract: 2, State: StateActive,
		RecoverySSH:          &RecoverySSH{Endpoint: "192.0.2.10:22", User: "recovery"},
		RecoveryUserExecutor: "recovery", Runtime: &HostRuntime{SHA256: hex.EncodeToString(make([]byte, 32))},
		Owned: map[string]string{"capabilities": "onedev-worker", "recovery_user_executor": "recovery"},
	}
	executor, err := database.ExecutorByID("birch", "recovery")
	if err != nil {
		t.Fatal(err)
	}
	invalid := validRecoveryUserExecutor(resource, executor)
	snapshot, err := TargetAdapter{Store: database, Lane: &fakeHostLane{database: database}}.Inspect(
		context.Background(), resource)
	if err != nil || invalid == nil || len(snapshot.Prerequisites) != 1 || snapshot.Prerequisites[0] != invalid.Error() {
		t.Fatalf("preparing host snapshot = %+v err=%v", snapshot, err)
	}
}

// Catches: platform plan rejecting an enrolled Ubuntu 26.04 arm64 Ansible-adopted
// host as not matching the prepared-ubuntu contract-1 operating-system contract.
func TestAdoptedUbuntuARMHostUsesTargetHealth(t *testing.T) {
	database, err := store.Open(filepath.Join(t.TempDir(), "wepwawet.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	if err := database.CreateTarget("beech", []string{"compose"}); err != nil {
		t.Fatal(err)
	}
	if err := database.MarkEnrolled("beech", "serial-1", time.Now().Add(30*24*time.Hour).Format(time.RFC3339)); err != nil {
		t.Fatal(err)
	}
	if err := database.TouchTarget("beech", "ubuntu", "26.04", "arm64", "", "", providerfacts.Facts{}); err != nil {
		t.Fatal(err)
	}
	document, err := Parse([]byte(`version: 1
instance: nostreka
hosts:
  beech:
    provider: prepared-ubuntu
    adapter_contract: 1
    state: active
    capabilities: [compose]
modules: {}
`), "nostreka")
	if err != nil {
		t.Fatal(err)
	}
	resource := document.Resources()[0]
	adapter := TargetAdapter{Store: database}
	snapshot, err := adapter.Inspect(context.Background(), resource)
	if err != nil || len(snapshot.Prerequisites) != 0 || snapshot.Observed["connected"] != "yes" ||
		snapshot.Observed["os"] != "ubuntu" || snapshot.Observed["os_version"] != "26.04" ||
		snapshot.Observed["architecture"] != "arm64" {
		t.Fatalf("adopted Ubuntu ARM snapshot = %+v err=%v", snapshot, err)
	}
	if err := adapter.Apply(context.Background(), resource, []Change{
		{Class: "owned", Field: "capabilities", After: "compose"},
	}); err != nil {
		t.Fatal(err)
	}
	target, err := database.TargetByID("beech")
	if err != nil || !slices.Equal(target.Capabilities, []string{"compose"}) {
		t.Fatalf("adopted capabilities = %v err=%v", target.Capabilities, err)
	}
}

// Catches: the adopted Debian ARM host being excluded from the platform plane,
// which also silently excludes its broker from the backup fleet.
func TestAdoptedDebianARMHostUsesTargetHealth(t *testing.T) {
	database, err := store.Open(filepath.Join(t.TempDir(), "wepwawet.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	if err := database.CreateTarget("holly", []string{"caddy", "compose", "private-ingress"}); err != nil {
		t.Fatal(err)
	}
	if err := database.MarkEnrolled("holly", "serial-1", time.Now().Add(30*24*time.Hour).Format(time.RFC3339)); err != nil {
		t.Fatal(err)
	}
	if err := database.TouchTarget("holly", "debian", "12", "arm64", "", "", providerfacts.Facts{}); err != nil {
		t.Fatal(err)
	}
	document, err := Parse([]byte(`version: 1
instance: nostreka
hosts:
  holly:
    provider: prepared-debian
    adapter_contract: 1
    state: active
    capabilities: [backup, caddy, compose, private-ingress]
modules: {}
`), "nostreka")
	if err != nil {
		t.Fatal(err)
	}
	resource := document.Resources()[0]
	adapter := TargetAdapter{Store: database}
	snapshot, err := adapter.Inspect(context.Background(), resource)
	if err != nil || len(snapshot.Prerequisites) != 0 || snapshot.Observed["connected"] != "yes" {
		t.Fatalf("adopted Debian ARM snapshot = %+v err=%v", snapshot, err)
	}
	if err := adapter.Apply(context.Background(), resource, []Change{
		{Class: "owned", Field: "capabilities", After: "backup,caddy,compose,private-ingress"},
	}); err != nil {
		t.Fatal(err)
	}
	target, err := database.TargetByID("holly")
	if err != nil || !slices.Equal(target.Capabilities, []string{"backup", "caddy", "compose", "private-ingress"}) {
		t.Fatalf("adopted capabilities = %v err=%v", target.Capabilities, err)
	}
}
