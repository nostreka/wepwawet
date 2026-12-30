package platform

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"
)

const oakProxmoxDocument = `version: 1
instance: nostreka
hosts:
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
    recovery_user_executor: recovery
modules: {}
`

const aspenProxmoxDocument = `version: 1
instance: nostreka
hosts:
  sequoia:
    provider: proxmox-aspen
    adapter_contract: 1
    state: active
    capabilities: [onedev-worker]
    proxmox:
      authority: aspen
      node: pve-aspen
      vm_id: 113
      name: sequoia
      image: ubuntu-26.04-server-cloudimg-amd64-20260731
      os: ubuntu
      os_version: "26.04"
      architecture: amd64
      vcpus: 8
      memory_mib: 8192
      disk_gib: 80
      disk_datastore: vmdata
      ipv4: 10.20.0.13/24
      ipv4_gateway: 10.20.0.1
      ipv6: 2001:db8:403:3956::13/64
      ipv6_gateway: 2001:db8:403:39ff:ff:ff:ff:ff
      disposition: disposable
    recovery_ssh:
      endpoint: '[2001:db8:403:3956::13]:22'
      user: recovery
    recovery_user_executor: recovery
modules: {}
`

// Catches: the first Proxmox contract drifting into an arbitrary VM provider
// or accepting a different guest than the one explicitly placed on Oak.
func TestProxmoxOakContractIsClosedAndExact(t *testing.T) {
	document, err := Parse([]byte(oakProxmoxDocument), "nostreka")
	if err != nil {
		t.Fatal(err)
	}
	document = document.WithHostRuntime(strings.Repeat("a", 64))
	resource := document.Resources()[0]
	if resource.Provider != "proxmox-oak" || resource.Proxmox.VMID != 103 ||
		resource.Owned["power_state"] != ProxmoxRunning ||
		resource.Owned["recovery_user_executor"] != "recovery" ||
		resource.Immutable["disk_gib"] != "80" || resource.Immutable["target_id"] != "birch" ||
		resource.Immutable["pool"] != "wepwawet-oak" {
		t.Fatalf("compiled Oak resource = %+v", resource)
	}

	for name, invalid := range map[string]string{
		"aspen authority": strings.Replace(oakProxmoxDocument, "authority: oak", "authority: aspen", 1),
		"zero VMID":       strings.Replace(oakProxmoxDocument, "vm_id: 103", "vm_id: 0", 1),
		"zero disk":       strings.Replace(oakProxmoxDocument, "disk_gib: 80", "disk_gib: 0", 1),
		"provider token":  strings.Replace(oakProxmoxDocument, "      authority: oak", "      authority: oak\n      token: secret", 1),
		"other recovery executor": strings.Replace(oakProxmoxDocument,
			"recovery_user_executor: recovery", "recovery_user_executor: jamie", 1),
		"runtime pin": strings.Replace(oakProxmoxDocument, "modules: {}",
			"    runtime:\n      sha256: "+strings.Repeat("a", 64)+"\nmodules: {}", 1),
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := Parse([]byte(invalid), "nostreka"); err == nil {
				t.Fatal("invalid Proxmox guest was accepted")
			}
		})
	}
}

// Catches: the Aspen worker being accepted under an arbitrary identity, VMID,
// address or resource pool instead of the one compiled Sequoia placement.
func TestProxmoxAspenContractIsClosedAndExact(t *testing.T) {
	document, err := Parse([]byte(aspenProxmoxDocument), "nostreka")
	if err != nil {
		t.Fatal(err)
	}
	document = document.WithHostRuntime(strings.Repeat("a", 64))
	resource := document.Resources()[0]
	if resource.Provider != "proxmox-aspen" || resource.Proxmox.VMID != 113 ||
		resource.Immutable["target_id"] != "sequoia" ||
		resource.Immutable["pool"] != "wepwawet-aspen" {
		t.Fatalf("compiled Aspen resource = %+v", resource)
	}

	for name, invalid := range map[string]string{
		"oak authority": strings.Replace(aspenProxmoxDocument, "authority: aspen", "authority: oak", 1),
		"zero VMID":     strings.Replace(aspenProxmoxDocument, "vm_id: 113", "vm_id: 0", 1),
		"empty IPv4":    strings.Replace(aspenProxmoxDocument, "10.20.0.13/24", `""`, 1),
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := Parse([]byte(invalid), "nostreka"); err == nil {
				t.Fatal("invalid Aspen guest was accepted")
			}
		})
	}
}

// Catches: Proxmox rejecting VM creation because the OpenSSH key was encoded
// only once, the cloud image was stored as ISO content, the import volume used
// an invalid QCOW2 extension, a root-only architecture override was sent, the
// persistent pool was omitted, or the imported disk was not expanded to its
// declared size.
func TestProxmoxCreateURLencodesSSHKeysValue(t *testing.T) {
	const (
		publicKey    = "ssh-ed25519 AAAA+BBBB/CCCC= birch-recovery"
		resourcePool = "wepwawet-oak"
		imageFileID  = "local:import/ubuntu-26.04-server-cloudimg-amd64-20260731.qcow2"
	)
	document, err := Parse([]byte(oakProxmoxDocument), "nostreka")
	if err != nil {
		t.Fatal(err)
	}
	document = document.WithHostRuntime(strings.Repeat("a", 64))
	resource := document.Resources()[0]

	server := httptest.NewServer(http.HandlerFunc(func(response http.ResponseWriter, request *http.Request) {
		response.Header().Set("Content-Type", "application/json")
		if request.Method == http.MethodGet && request.URL.Path == "/api2/json/pools/"+resourcePool {
			_, _ = response.Write([]byte(`{"data":{"members":[]}}`))
			return
		}
		if request.Method == http.MethodDelete {
			if request.ContentLength != 0 || request.URL.Query().Get("purge") != "1" ||
				request.URL.Query().Get("destroy-unreferenced-disks") != "1" {
				t.Errorf("delete request body=%d query=%v", request.ContentLength, request.URL.Query())
			}
			_, _ = response.Write([]byte(`{"data":"UPID:test"}`))
			return
		}
		if request.Method == http.MethodPost {
			if err := request.ParseForm(); err != nil {
				t.Error(err)
				return
			}
			if _, present := request.PostForm["arch"]; present {
				t.Error("create payload must use the x86_64 node default instead of root-only arch")
			}
			if request.PostForm.Get("pool") != resourcePool {
				t.Errorf("create pool = %q, want %q", request.PostForm.Get("pool"), resourcePool)
			}
			if source := parseProxmoxProperties(request.PostForm.Get("scsi0"))["import-from"]; source != imageFileID || !strings.HasPrefix(source, "local:import/") ||
				!strings.HasSuffix(source, ".qcow2") {
				t.Errorf("scsi0 import source = %q, want %q", source, imageFileID)
			}
			encoded := request.PostForm.Get("sshkeys")
			if encoded == publicKey {
				t.Errorf("sshkeys was not URL-encoded before form encoding")
			}
			decoded, err := url.QueryUnescape(encoded)
			if err != nil || decoded != publicKey {
				t.Errorf("sshkeys decoded to %q, want %q (error %v)", decoded, publicKey, err)
			}
			_, _ = response.Write([]byte(`{"data":"UPID:test"}`))
			return
		}
		if request.Method == http.MethodPut {
			if err := request.ParseForm(); err != nil {
				t.Error(err)
				return
			}
			if request.URL.Path != "/api2/json/nodes/pve-oak/qemu/103/resize" ||
				request.PostForm.Get("disk") != "scsi0" || request.PostForm.Get("size") != "80G" {
				t.Errorf("resize request path=%q form=%v", request.URL.Path, request.PostForm)
			}
			_, _ = response.Write([]byte(`{"data":"UPID:test"}`))
			return
		}
		_, _ = response.Write([]byte(`{"data":{"status":"stopped","exitstatus":"OK"}}`))
	}))
	defer server.Close()
	endpoint, err := url.Parse(server.URL)
	if err != nil {
		t.Fatal(err)
	}
	provider := &ProxmoxAPI{
		endpoint: endpoint, tokenID: "user@realm!token", tokenSecret: "secret",
		imageFileID: imageFileID, vendorDataFileID: proxmoxVendorDataFile,
		recoveryPublicKey: publicKey, resourcePool: resourcePool,
		nameServers: proxmoxNameServers, http: server.Client(),
	}
	if err := provider.CreateVM(context.Background(), resource); err != nil {
		t.Fatal(err)
	}
	readback, err := provider.InspectVM(context.Background(), resource)
	if err != nil || readback.State != ProxmoxAbsent {
		t.Fatalf("VM outside provider pool readback = %+v, error %v", readback, err)
	}
	if err := provider.ResizeVM(context.Background(), resource); err != nil {
		t.Fatal(err)
	}
	var task string
	if err := provider.request(context.Background(), http.MethodDelete,
		"/api2/json/nodes/pve-oak/qemu/103", url.Values{
			"purge": {"1"}, "destroy-unreferenced-disks": {"1"},
		}, &task); err != nil {
		t.Fatal(err)
	}
}

type fakeProxmoxVMProvider struct {
	readback ProxmoxVMReadback
	creates  int
	resizes  int
	starts   int
	stops    int
	deletes  int
}

func (f *fakeProxmoxVMProvider) InspectVM(context.Context, Resource) (ProxmoxVMReadback, error) {
	return f.readback, nil
}

func (f *fakeProxmoxVMProvider) CreateVM(_ context.Context, resource Resource) error {
	f.creates++
	f.readback = ProxmoxVMReadback{
		Present: true, Managed: true, State: ProxmoxStopped,
		Immutable: proxmoxDesiredImmutable(resource),
	}
	f.readback.Immutable["disk_gib"] = "3584M"
	return nil
}

func (f *fakeProxmoxVMProvider) ResizeVM(_ context.Context, resource Resource) error {
	f.resizes++
	f.readback.Immutable["disk_gib"] = strconv.Itoa(resource.Proxmox.DiskGiB)
	return nil
}

func (f *fakeProxmoxVMProvider) StartVM(context.Context, Resource) error {
	f.starts++
	f.readback.State = ProxmoxRunning
	return nil
}

func (f *fakeProxmoxVMProvider) StopVM(context.Context, Resource) error {
	if f.readback.Present && f.readback.State == ProxmoxRunning {
		f.stops++
		f.readback.State = ProxmoxStopped
	}
	return nil
}

func (f *fakeProxmoxVMProvider) DeleteVM(context.Context, Resource) error {
	f.deletes++
	f.readback = ProxmoxVMReadback{State: ProxmoxAbsent}
	return nil
}

func (*fakeProxmoxVMProvider) SSHHostKey(context.Context, Resource) (SSHHostIdentity, error) {
	return SSHHostIdentity{
		PublicKey:   "ssh-ed25519 fake",
		Fingerprint: "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
	}, nil
}

type fakePreparedAdapter struct {
	applies int
}

type fakeMeshBootstrapper struct {
	ensures int
}

type fakeHostCertificateReconciler struct{}

type fakeOperatorAccess struct {
	configured         bool
	ensures            int
	inspectFingerprint string
	ensureFingerprint  string
}

func (f *fakeOperatorAccess) Inspect(_ context.Context, resource Resource) (bool, error) {
	f.inspectFingerprint = resource.RecoverySSH.HostKeySHA256
	return f.configured, nil
}

func (f *fakeOperatorAccess) Ensure(_ context.Context, resource Resource) error {
	f.ensures++
	f.configured = true
	f.ensureFingerprint = resource.RecoverySSH.HostKeySHA256
	return nil
}

func (fakeHostCertificateReconciler) Inspect(_ context.Context, resource Resource,
	_ SSHHostIdentity) (string, error) {
	return resource.Name + ".example.net", nil
}

func (fakeHostCertificateReconciler) Ensure(context.Context, Resource, SSHHostIdentity) error {
	return nil
}

func (f *fakeMeshBootstrapper) Ensure(context.Context, Resource) error {
	f.ensures++
	return nil
}

func (f *fakeMeshBootstrapper) Forget(context.Context, Resource) error { return nil }

func (*fakePreparedAdapter) Inspect(_ context.Context, resource Resource) (Snapshot, error) {
	return Snapshot{
		ProviderIdentity: "target/" + resource.Name + "/ssh/" + resource.RecoverySSH.HostKeySHA256,
		Owned: map[string]string{
			"capabilities":   resource.Owned["capabilities"],
			"runtime_sha256": resource.Runtime.SHA256,
		},
		Observed: map[string]string{
			"phase": "target", "os": "ubuntu", "os_version": "26.04", "architecture": "amd64",
		},
		Immutable: map[string]string{
			"target_id": resource.Name, "recovery_endpoint": resource.RecoverySSH.Endpoint,
			"recovery_user":            resource.RecoverySSH.User,
			"recovery_host_key_sha256": resource.RecoverySSH.HostKeySHA256,
		},
	}, nil
}

func (f *fakePreparedAdapter) Apply(context.Context, Resource, []Change) error {
	f.applies++
	return nil
}
func (*fakePreparedAdapter) Retire(context.Context, Resource) error   { return nil }
func (*fakePreparedAdapter) Activate(context.Context, Resource) error { return nil }
func (*fakePreparedAdapter) Purge(context.Context, Resource) error    { return nil }

// Catches: a killed apply creating a second VM or repeating its disk resize on
// retry, provider readback collapsing absent, stopped and running, or a guest
// outside the persistent provider pool passing immutable verification.
func TestProxmoxOakCreateRetryAndReadback(t *testing.T) {
	const resourcePool = "wepwawet-oak"
	document, err := Parse([]byte(oakProxmoxDocument), "nostreka")
	if err != nil {
		t.Fatal(err)
	}
	document = document.WithHostRuntime(strings.Repeat("a", 64))
	resource := document.Resources()[0]
	config := map[string]json.RawMessage{
		"name": rawTestJSON("birch"), "description": rawTestJSON(proxmoxOwnerMarker(resource)),
		"cores": rawTestJSON(8), "sockets": rawTestJSON(1), "cpu": rawTestJSON("host"),
		"balloon": rawTestJSON(0), "memory": rawTestJSON(8192), "ostype": rawTestJSON("l26"),
		"scsihw":    rawTestJSON("virtio-scsi-single"),
		"scsi0":     rawTestJSON("vmdata:vm-103-disk-0,backup=0,discard=on,iothread=1,size=80G,ssd=1"),
		"ide2":      rawTestJSON("vmdata:vm-103-cloudinit,media=cdrom"),
		"net0":      rawTestJSON("virtio=AA:BB:CC:DD:EE:01,bridge=vmbr1,firewall=0"),
		"net1":      rawTestJSON("virtio=AA:BB:CC:DD:EE:02,bridge=vmbr0,firewall=0"),
		"ipconfig0": rawTestJSON("gw=10.30.0.1,ip=10.30.0.13/24"),
		"ipconfig1": rawTestJSON("gw6=2001:db8:602:3ff:ff:ff:ff:ff,ip6=2001:db8:602:311::13/64"),
		"ciuser":    rawTestJSON("recovery"), "nameserver": rawTestJSON(proxmoxNameServers),
		"cicustom": rawTestJSON("vendor=" + proxmoxVendorDataFile), "boot": rawTestJSON("order=scsi0;net0"),
		"agent": rawTestJSON("enabled=1"), "onboot": rawTestJSON(1), "protection": rawTestJSON(1),
	}
	readback, managed := readProxmoxImmutable(resource, config, resourcePool)
	if !managed {
		t.Fatal("provider ownership marker was not read back")
	}
	for field, desired := range proxmoxDesiredImmutable(resource) {
		if readback[field] != desired {
			t.Fatalf("provider readback %s = %q, want %q", field, readback[field], desired)
		}
	}
	delete(readback, "pool")
	if err := verifyProxmoxVM(resource, ProxmoxVMReadback{
		Present: true, Managed: true, State: ProxmoxStopped, Immutable: readback,
	}); err == nil || !strings.Contains(err.Error(), "field pool") {
		t.Fatalf("guest outside provider pool verification error = %v", err)
	}
	readback["pool"] = resourcePool
	// Catches: a failed delete after unprotecting the exact guest making the
	// next durable retry forget its disposable disposition and stop forever.
	config["protection"] = rawTestJSON(0)
	interruptedDelete, managed := readProxmoxImmutable(resource, config, resourcePool)
	if !managed || interruptedDelete["disposition"] != "disposable" ||
		interruptedDelete["protection"] != "no" {
		t.Fatalf("unprotected managed guest readback = %+v managed=%t", interruptedDelete, managed)
	}
	provider := &fakeProxmoxVMProvider{}
	prepared := &fakePreparedAdapter{}
	mesh := &fakeMeshBootstrapper{}
	certificate := fakeHostCertificateReconciler{}
	access := &fakeOperatorAccess{}
	adapter := ProxmoxHostAdapter{
		Provider: provider, Mesh: mesh, Prepared: prepared, Certificate: certificate, Access: access,
	}

	absent, err := adapter.Inspect(context.Background(), resource)
	if err != nil {
		t.Fatal(err)
	}
	if !absent.Absent || absent.Observed["provider_state"] != ProxmoxAbsent {
		t.Fatalf("absent readback = %+v", absent)
	}
	plan, err := BuildPlan(context.Background(), document, nil,
		map[string]Adapter{"proxmox-oak": adapter})
	if err != nil {
		t.Fatal(err)
	}
	if plan.Blocked() || !strings.Contains(plan.String(), "[create]") {
		t.Fatalf("absent VM plan = %s", plan.String())
	}
	// Catches: SSH negotiates another advertised host-key type before checking
	// the ED25519 fingerprint read through the trusted guest-agent channel.
	preparedFromProvider, _, err := adapter.preparedResource(context.Background(), resource)
	if err != nil {
		t.Fatal(err)
	}
	if preparedFromProvider.Owned["worker_swap"] != "8GiB" {
		t.Fatalf("prepared worker swap = %q, want 8GiB", preparedFromProvider.Owned["worker_swap"])
	}
	if got := preparedFromProvider.RecoverySSH.hostKeyAlgorithms; len(got) != 1 || got[0] != ssh.KeyAlgoED25519 {
		t.Fatalf("provider host key algorithms = %v, want ED25519 only", got)
	}

	// Catches: an interrupted import leaves a managed source-sized disk that
	// the generic immutable-drift guard blocks before the adapter can resize it.
	interrupted := &fakeProxmoxVMProvider{}
	if err := interrupted.CreateVM(context.Background(), resource); err != nil {
		t.Fatal(err)
	}
	interruptedAdapter := ProxmoxHostAdapter{
		Provider: interrupted, Mesh: &fakeMeshBootstrapper{}, Prepared: &fakePreparedAdapter{},
		Certificate: certificate, Access: &fakeOperatorAccess{},
	}
	resume, err := BuildPlan(context.Background(), document, nil,
		map[string]Adapter{"proxmox-oak": interruptedAdapter})
	if err != nil {
		t.Fatal(err)
	}
	if resume.Blocked() || !strings.Contains(resume.String(), "immutable disk_gib: 3584M -> 80 [correct]") {
		t.Fatalf("interrupted import plan = %s", resume.String())
	}
	if err := interruptedAdapter.Apply(context.Background(), resource, resume.Changes); err != nil {
		t.Fatal(err)
	}
	if interrupted.creates != 1 || interrupted.resizes != 1 {
		t.Fatalf("interrupted import created %d VMs and resized %d disks", interrupted.creates, interrupted.resizes)
	}

	if err := adapter.Apply(context.Background(), resource, plan.Changes); err != nil {
		t.Fatal(err)
	}
	if provider.creates != 1 || provider.resizes != 1 || provider.starts != 1 || mesh.ensures != 1 ||
		prepared.applies != 1 || access.ensures != 1 || !access.configured {
		t.Fatalf("first apply creates=%d resizes=%d starts=%d meshes=%d prepares=%d access=%d configured=%t",
			provider.creates, provider.resizes, provider.starts, mesh.ensures, prepared.applies,
			access.ensures, access.configured)
	}
	// Catches: operator access using the value-free platform declaration instead
	// of the host fingerprint proved through the Proxmox guest agent.
	if access.ensureFingerprint != "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA" {
		t.Fatalf("operator access apply fingerprint = %q", access.ensureFingerprint)
	}

	// The VM exists with Wepwawet's marker, but the platform binding was not
	// recorded before interruption. The fresh plan resumes create instead of
	// requiring adoption or allocating another VMID.
	retry, err := BuildPlan(context.Background(), document, nil,
		map[string]Adapter{"proxmox-oak": adapter})
	if err != nil {
		t.Fatal(err)
	}
	if retry.Blocked() || strings.Contains(retry.String(), "[adopt]") || !strings.Contains(retry.String(), "[create]") {
		t.Fatalf("retry plan = %s", retry.String())
	}
	if err := adapter.Apply(context.Background(), resource, retry.Changes); err != nil {
		t.Fatal(err)
	}
	if provider.creates != 1 || provider.resizes != 1 {
		t.Fatalf("retry created %d VMs and resized %d disks", provider.creates, provider.resizes)
	}

	provider.readback.State = ProxmoxStopped
	stopped, err := adapter.Inspect(context.Background(), resource)
	if err != nil {
		t.Fatal(err)
	}
	if stopped.Observed["provider_state"] != ProxmoxStopped {
		t.Fatalf("stopped readback = %+v", stopped)
	}
	provider.readback.Managed = false
	for _, field := range []string{"image", "os", "os_version", "architecture"} {
		delete(provider.readback.Immutable, field)
	}
	boundStopped, err := BuildPlan(context.Background(), document, map[string]Binding{
		resource.Key: {ProviderIdentity: proxmoxProviderIdentity(resource), State: StateActive},
	}, map[string]Adapter{"proxmox-oak": adapter})
	if err != nil {
		t.Fatal(err)
	}
	if boundStopped.Blocked() || !strings.Contains(boundStopped.String(), "power_state") {
		t.Fatalf("bound adopted stopped VM plan = %s", boundStopped.String())
	}
	provider.readback.Managed = true
	provider.readback.Immutable = proxmoxDesiredImmutable(resource)
	provider.readback.State = ProxmoxRunning
	running, err := adapter.Inspect(context.Background(), resource)
	if err != nil {
		t.Fatal(err)
	}
	if running.Observed["provider_state"] != ProxmoxRunning {
		t.Fatalf("running readback = %+v", running)
	}
	if access.inspectFingerprint != "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA" {
		t.Fatalf("operator access inspect fingerprint = %q", access.inspectFingerprint)
	}

	missingBoundPlan, err := BuildPlan(context.Background(), document, map[string]Binding{
		resource.Key: {ProviderIdentity: proxmoxProviderIdentity(resource), State: StateActive},
	}, map[string]Adapter{"proxmox-oak": ProxmoxHostAdapter{
		Provider: &fakeProxmoxVMProvider{}, Mesh: mesh, Prepared: prepared, Certificate: certificate,
		Access: &fakeOperatorAccess{},
	}})
	if err != nil {
		t.Fatal(err)
	}
	if !missingBoundPlan.Blocked() || strings.Contains(missingBoundPlan.String(), "[create]") {
		t.Fatalf("missing bound VM plan = %s", missingBoundPlan.String())
	}
}

// Catches: a forced replacement deleting a guest merely because it occupies
// Birch' VMID instead of requiring Wepwawet's exact disposable owner marker.
func TestDeleteDisposableRequiresManagedExactGuest(t *testing.T) {
	document, err := Parse([]byte(oakProxmoxDocument), "nostreka")
	if err != nil {
		t.Fatal(err)
	}
	document = document.WithHostRuntime(strings.Repeat("a", 64))
	resource := document.Resources()[0]
	provider := &fakeProxmoxVMProvider{readback: ProxmoxVMReadback{
		Present: true, State: ProxmoxRunning, Immutable: proxmoxDesiredImmutable(resource),
	}}
	adapter := ProxmoxHostAdapter{Provider: provider}
	if err := adapter.DeleteDisposable(context.Background(), resource); err == nil {
		t.Fatal("unmanaged guest was accepted for deletion")
	}
	if provider.deletes != 0 {
		t.Fatalf("unmanaged guest delete calls = %d", provider.deletes)
	}
	provider.readback.Managed = true
	provider.readback.Immutable["protection"] = "no"
	if err := adapter.DeleteDisposable(context.Background(), resource); err != nil {
		t.Fatal(err)
	}
	if provider.deletes != 1 || provider.readback.Present {
		t.Fatalf("managed guest deletes=%d readback=%+v", provider.deletes, provider.readback)
	}
}

// Catches: retirement never converging because the plan demands guest state,
// such as the promoted runtime of the recovery executor, that Apply no longer
// restores on a retired host.
func TestRetiredProxmoxHostDemandsNoGuestRepair(t *testing.T) {
	document, err := Parse([]byte(strings.Replace(oakProxmoxDocument,
		"state: active", "state: retired", 1)), "nostreka")
	if err != nil {
		t.Fatal(err)
	}
	document = document.WithHostRuntime(strings.Repeat("b", 64))
	resource := document.Resources()[0]
	// The prepared host does not report its recovery executor ready, and the
	// guest lacks the current operator access.
	adapter := ProxmoxHostAdapter{Provider: &fakeProxmoxVMProvider{readback: ProxmoxVMReadback{
		Present: true, Managed: true, State: ProxmoxRunning, Immutable: proxmoxDesiredImmutable(resource),
	}}, Prepared: &fakePreparedAdapter{}, Access: &fakeOperatorAccess{}}
	plan, err := BuildPlan(context.Background(), document, map[string]Binding{
		resource.Key: {ProviderIdentity: proxmoxProviderIdentity(resource), State: StateActive},
	}, map[string]Adapter{"proxmox-oak": adapter})
	if err != nil {
		t.Fatal(err)
	}
	if plan.Blocked() || !strings.Contains(plan.String(), "[retire]") {
		t.Fatalf("retirement plan = %s", plan.String())
	}
	for _, change := range plan.Changes {
		if change.Class == "owned" && change.Field != "worker_prerequisites" {
			t.Fatalf("retired host demands %s: %s", change.Field, plan.String())
		}
	}
}

func rawTestJSON(value any) json.RawMessage {
	raw, _ := json.Marshal(value)
	return raw
}
