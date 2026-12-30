package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"path/filepath"
	"strings"
	"testing"

	"github.com/nostreka/wepwawet/internal/platform"
	"github.com/nostreka/wepwawet/internal/store"
)

const purgeSurvivingHost = `
  dogwood:
    provider: prepared-ubuntu
    adapter_contract: 1
    state: active
    capabilities: [compose]
modules: {}
`

const purgeBirchHost = `
  birch:
    provider: proxmox-oak
    adapter_contract: 1
    state: active
    capabilities: [onedev-worker]
    proxmox:
      authority: oak
      node: pve-oak
      vm_id: 103
      name: birch
      image: ubuntu-26.04-server-cloudimg-amd64-20260731
      os: ubuntu
      os_version: "26.04"
      architecture: amd64
      vcpus: 8
      memory_mib: 8192
      disk_gib: 80
      disk_datastore: vmdata
      ipv4: 10.30.0.13/24
      ipv4_gateway: 10.30.0.1
      ipv6: 2001:db8:602:311::13/64
      ipv6_gateway: 2001:db8:602:3ff:ff:ff:ff:ff
      disposition: disposable
    recovery_ssh:
      endpoint: '[2001:db8:602:311::13]:22'
      user: recovery
    recovery_user_executor: recovery`

// purgeProvider answers only readback; any provider mutation panics on the nil
// embedded interface.
type purgeProvider struct {
	platform.ProxmoxVMProvider
	present bool
	err     error
}

func (p purgeProvider) InspectVM(context.Context, platform.Resource) (platform.ProxmoxVMReadback, error) {
	return platform.ProxmoxVMReadback{Present: p.present, Managed: p.present, State: platform.ProxmoxStopped}, p.err
}

// Catches: a Proxmox host whose hypervisor is going away staying undroppable,
// purge accepting anything short of the provider's own absence, or the fleet
// still needing that hypervisor once the purged host left the document.
func TestPurgedProxmoxHostLeavesThePlatform(t *testing.T) {
	path := filepath.Join(t.TempDir(), "wepwawet.db")
	t.Setenv("WEPWAWET_DATABASE", path)
	t.Setenv("WEPWAWET_PROXMOX_OAK_ENDPOINT", "")
	database, err := store.Open(path)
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
	var birch platform.Resource
	accept := func(commit, hosts string) error {
		t.Helper()
		document, err := platform.Parse([]byte("version: 1\ninstance: nostreka\nhosts:"+hosts), "nostreka")
		if err != nil {
			t.Fatal(err)
		}
		detail, err := json.Marshal(document)
		if err != nil {
			t.Fatal(err)
		}
		var resources []store.PlatformResource
		for _, resource := range document.Resources() {
			if resource.Name == "birch" {
				birch = resource
			}
			resources = append(resources, store.PlatformResource{Kind: resource.Kind, Name: resource.Name,
				Provider: resource.Provider, Contract: resource.Contract, State: resource.State})
		}
		_, err = database.AcceptPlatformRevision(repository.ID, strings.Repeat(commit, 40), commit, string(detail), resources)
		return err
	}
	apply := func(action string) {
		t.Helper()
		revision, err := database.DesiredPlatformRevision()
		if err != nil {
			t.Fatal(err)
		}
		operation, err := database.BeginPlatformApply(revision.ID,
			[]store.PlatformStep{{Position: 0, Resource: "host/birch", Action: action}})
		if err != nil {
			t.Fatal(err)
		}
		if err := database.CompletePlatformStep(operation.ID, 0, "proxmox/oak/nodes/pve-oak/qemu/103", `{}`); err != nil {
			t.Fatal(err)
		}
		if err := database.CompletePlatformApply(operation.ID, nil); err != nil {
			t.Fatal(err)
		}
	}
	// The enrollment history stays behind after the VM is gone.
	if err := database.CreateTarget("birch", []string{"onedev-worker"}); err != nil {
		t.Fatal(err)
	}
	if err := database.MarkEnrolled("birch", "serial", "2020-01-01T00:00:00Z"); err != nil {
		t.Fatal(err)
	}
	if err := database.CreateExecutor("birch", "recovery", store.KindUserLinux, "recovery",
		[]string{store.CapabilityUserConfiguration}); err != nil {
		t.Fatal(err)
	}

	if err := accept("1", purgeBirchHost+purgeSurvivingHost); err != nil {
		t.Fatal(err)
	}
	apply("create")
	purge := []string{"purge", "--resource", "host/birch", "--confirm", "host/birch"}
	if err := runPlatform(purge, io.Discard); err == nil || !strings.Contains(err.Error(), "must be live-retired") {
		t.Fatalf("active host purge = %v", err)
	}

	if err := accept("2", strings.Replace(purgeBirchHost, "state: active", "state: retired", 1)+purgeSurvivingHost); err != nil {
		t.Fatal(err)
	}
	apply("retire")
	var log bytes.Buffer
	reconcilePlatformHosts(context.Background(), database, slog.New(slog.NewTextHandler(&log, nil)))
	if strings.Contains(log.String(), "host/birch") {
		t.Fatalf("background reconciliation touched the retired host: %s", log.String())
	}
	unreachable := errors.New("connection refused")
	for name, refused := range map[string]purgeProvider{
		"present": {present: true}, "unreachable": {err: unreachable},
	} {
		err := platform.ProxmoxHostAdapter{Provider: refused}.Purge(context.Background(), birch)
		if err == nil || refused.err != nil && !errors.Is(err, unreachable) {
			t.Fatalf("%s VM purge = %v", name, err)
		}
	}
	if err := accept("3", purgeSurvivingHost); !errors.Is(err, store.ErrActivePlatformResourceRemoval) {
		t.Fatalf("unpurged host removal = %v", err)
	}

	if err := (platform.ProxmoxHostAdapter{Provider: purgeProvider{}}).Purge(context.Background(), birch); err != nil {
		t.Fatalf("absent VM purge = %v", err)
	}
	if err := database.PurgePlatformResource("host", "birch"); err != nil {
		t.Fatal(err)
	}
	if err := accept("3", purgeSurvivingHost); err != nil {
		t.Fatalf("purged host removal = %v", err)
	}
	// Oak has no configured endpoint here, so building its adapter would fail.
	_, plan, adapters, _, _, err := platformPlan(context.Background(), database, strings.Repeat("3", 40), nil)
	if err != nil {
		t.Fatal(err)
	}
	if adapters["proxmox-oak"] != nil || strings.Contains(plan.String(), "birch") {
		t.Fatalf("plan still reaches Oak: %s", plan.String())
	}
	problems, err := database.OperatorProblems("")
	if err != nil {
		t.Fatal(err)
	}
	for _, problem := range problems {
		if strings.Contains(problem.Resource, "birch") {
			t.Fatalf("purged host still reports %+v", problem)
		}
	}
}
