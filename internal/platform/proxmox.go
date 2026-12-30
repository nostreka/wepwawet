package platform

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"
)

const (
	ProxmoxAbsent  = "absent"
	ProxmoxStopped = "stopped"
	ProxmoxRunning = "running"
)

// ProxmoxHost is one exact guest contract. Adding another placement
// or shape is a code change, not scheduler input.
type ProxmoxHost struct {
	Authority     string `yaml:"authority"`
	Node          string `yaml:"node"`
	VMID          int    `yaml:"vm_id"`
	Name          string `yaml:"name"`
	Image         string `yaml:"image"`
	OS            string `yaml:"os"`
	OSVersion     string `yaml:"os_version"`
	Architecture  string `yaml:"architecture"`
	VCPUs         int    `yaml:"vcpus"`
	MemoryMiB     int    `yaml:"memory_mib"`
	DiskGiB       int    `yaml:"disk_gib"`
	DiskDatastore string `yaml:"disk_datastore"`
	IPv4          string `yaml:"ipv4"`
	IPv4Gateway   string `yaml:"ipv4_gateway"`
	IPv6          string `yaml:"ipv6"`
	IPv6Gateway   string `yaml:"ipv6_gateway"`
	Disposition   string `yaml:"disposition"`
}

const proxmoxProviderPrefix = "proxmox-"

func proxmoxAuthority(provider string) (string, bool) {
	authority, ok := strings.CutPrefix(provider, proxmoxProviderPrefix)
	if !ok || validID(authority) != nil {
		return "", false
	}
	return authority, true
}

func proxmoxResourcePool(authority string) string {
	return "wepwawet-" + authority
}

func IsProxmoxProvider(provider string) bool {
	_, ok := proxmoxAuthority(provider)
	return ok
}

func validateProxmoxHost(provider, name string, host Host) error {
	authority, ok := proxmoxAuthority(provider)
	if !ok {
		return fmt.Errorf("host %s selects unsupported Proxmox provider %s", name, provider)
	}
	if host.Proxmox == nil || host.RecoverySSH == nil {
		return fmt.Errorf("host %s %s contract requires proxmox and recovery_ssh", name, provider)
	}
	if host.Proxmox.Name != name {
		return fmt.Errorf("%s host must use its declared logical identity %s", provider, host.Proxmox.Name)
	}
	if host.Proxmox.Authority != authority {
		return fmt.Errorf("host %s proxmox authority %q must match provider %s", name, host.Proxmox.Authority, provider)
	}
	if validID(host.Proxmox.Node) != nil || host.Proxmox.VMID <= 0 || host.Proxmox.VCPUs <= 0 ||
		host.Proxmox.MemoryMiB <= 0 || host.Proxmox.DiskGiB <= 0 ||
		strings.TrimSpace(host.Proxmox.Image) == "" || strings.TrimSpace(host.Proxmox.OS) == "" ||
		strings.TrimSpace(host.Proxmox.OSVersion) == "" || strings.TrimSpace(host.Proxmox.Architecture) == "" ||
		strings.TrimSpace(host.Proxmox.DiskDatastore) == "" || strings.TrimSpace(host.Proxmox.IPv4) == "" ||
		strings.TrimSpace(host.Proxmox.IPv4Gateway) == "" || strings.TrimSpace(host.Proxmox.IPv6) == "" ||
		strings.TrimSpace(host.Proxmox.IPv6Gateway) == "" || host.Proxmox.Disposition != "disposable" {
		return fmt.Errorf("host %s declares an incomplete Proxmox guest specification", name)
	}
	if strings.TrimSpace(host.RecoverySSH.Endpoint) == "" || strings.TrimSpace(host.RecoverySSH.User) == "" {
		return fmt.Errorf("host %s requires recovery_ssh endpoint and user", name)
	}
	if host.RecoveryUserExecutor != "" && host.RecoveryUserExecutor != host.RecoverySSH.User {
		return fmt.Errorf("host %s recovery_user_executor must use recovery identity %s",
			name, host.RecoverySSH.User)
	}
	if host.RecoverySSH.HostKeySHA256 != "" {
		return fmt.Errorf("host %s recovery host key is provider readback, not desired state", name)
	}
	return nil
}

// ProxmoxVMReadback is the value-free provider observation for the exact VMID.
// Managed is true only when the VM carries the deterministic marker written by
// this adapter during creation.
type ProxmoxVMReadback struct {
	Present   bool
	Managed   bool
	State     string
	Immutable map[string]string
}

// ProxmoxVMProvider is deliberately narrower than the Proxmox API. DeleteVM
// may remove only the exact managed disposable guest after the replacement
// controller has revoked its target credential and proved its worker offline.
type ProxmoxVMProvider interface {
	InspectVM(context.Context, Resource) (ProxmoxVMReadback, error)
	CreateVM(context.Context, Resource) error
	ResizeVM(context.Context, Resource) error
	StartVM(context.Context, Resource) error
	StopVM(context.Context, Resource) error
	DeleteVM(context.Context, Resource) error
	SSHHostKey(context.Context, Resource) (SSHHostIdentity, error)
}

// SSHHostIdentity is the guest-generated Ed25519 host key proved through the
// QEMU guest agent. The private key never leaves the guest.
type SSHHostIdentity struct {
	PublicKey   string
	Fingerprint string
}

// OperatorAccess reconciles fleet user-CA authentication and independent human
// and break-glass keys for the disposable guest's administrative account.
type OperatorAccess interface {
	Inspect(context.Context, Resource) (bool, error)
	Ensure(context.Context, Resource) error
}

// ProxmoxHostAdapter composes the exact provider VM with the ordinary managed
// prepared-host path. The Proxmox identity remains the durable platform
// identity; target enrollment is the next phase of the same host resource.
type ProxmoxHostAdapter struct {
	Provider    ProxmoxVMProvider
	Mesh        MeshBootstrapper
	Prepared    Adapter
	Certificate SSHHostCertificateReconciler
	Access      OperatorAccess
}

func (a ProxmoxHostAdapter) Inspect(ctx context.Context, resource Resource) (Snapshot, error) {
	if a.Provider == nil || a.Prepared == nil {
		return Snapshot{}, errors.New("Proxmox provider and prepared-host adapter must be configured")
	}
	provider, err := a.Provider.InspectVM(ctx, resource)
	if err != nil {
		return Snapshot{}, err
	}
	snapshot := Snapshot{
		ProviderIdentity: proxmoxProviderIdentity(resource),
		Absent:           !provider.Present,
		Managed:          provider.Managed,
		Owned:            map[string]string{},
		Observed:         map[string]string{"provider_state": ProxmoxAbsent},
		Immutable:        cloneStrings(provider.Immutable),
	}
	if !provider.Present {
		return snapshot, nil
	}
	snapshot.Observed["provider_state"] = provider.State
	snapshot.Observed["provider_owner"] = yesNo(provider.Managed)
	snapshot.Owned["power_state"] = provider.State
	if provider.Managed && proxmoxDiskSmallerThan(provider.Immutable["disk_gib"], resource.Proxmox.DiskGiB) {
		snapshot.RecoverableImmutable = []string{"disk_gib"}
	}
	if provider.State != ProxmoxRunning {
		if !provider.Managed {
			snapshot.DeferredImmutable = []string{"image", "os", "os_version", "architecture"}
		}
		return snapshot, nil
	}
	preparedResource, identity, err := a.preparedResource(ctx, resource)
	if err != nil {
		snapshot.Prerequisites = []string{"Proxmox guest agent must expose the SSH host key: " + err.Error()}
		return snapshot, nil
	}
	if a.Access == nil {
		snapshot.Prerequisites = append(snapshot.Prerequisites,
			"fleet operator-access reconciler must be configured")
	} else if configured, accessErr := a.Access.Inspect(ctx, preparedResource); accessErr != nil {
		snapshot.Prerequisites = append(snapshot.Prerequisites,
			"fleet operator access must be inspectable: "+accessErr.Error())
	} else if configured {
		snapshot.Owned["operator_access"] = "configured"
	}

	if resource.Owned["ssh_host_certificate"] == "wepwawet-online" {
		if a.Certificate == nil {
			snapshot.Prerequisites = append(snapshot.Prerequisites,
				"online SSH host certificate manager must be configured")
		} else if principal, certErr := a.Certificate.Inspect(ctx, preparedResource, identity); certErr != nil {
			if !errors.Is(certErr, ErrSSHHostCertificateNotReady) {
				snapshot.Prerequisites = append(snapshot.Prerequisites,
					"online SSH host certificate must be configured: "+certErr.Error())
			}
		} else {
			snapshot.Owned["ssh_host_certificate"] = "wepwawet-online"
			snapshot.Observed["ssh_host_principal"] = principal
		}
	}
	prepared, err := a.Prepared.Inspect(ctx, preparedResource)
	if err != nil {
		return Snapshot{}, err
	}
	mergeSnapshot(&snapshot, prepared)
	snapshot.Immutable["os"] = prepared.Observed["os"]
	snapshot.Immutable["os_version"] = prepared.Observed["os_version"]
	snapshot.Immutable["architecture"] = prepared.Observed["architecture"]
	// A platform-created marker binds the imported image. An adopted guest can
	// prove the supported image through the prepared-host OS readback instead.
	if provider.Managed || (prepared.Observed["os"] == resource.Proxmox.OS &&
		prepared.Observed["os_version"] == resource.Proxmox.OSVersion &&
		prepared.Observed["architecture"] == resource.Proxmox.Architecture) {
		snapshot.Immutable["image"] = resource.Proxmox.Image
	}
	return snapshot, nil
}

func (a ProxmoxHostAdapter) Apply(ctx context.Context, resource Resource, changes []Change) error {
	if resource.State != StateActive {
		return nil
	}
	if a.Provider == nil || a.Mesh == nil || a.Prepared == nil {
		return errors.New("Proxmox provider, mesh bootstrap and prepared-host adapter must be configured")
	}
	provider, err := a.Provider.InspectVM(ctx, resource)
	if err != nil {
		return err
	}
	if !provider.Present {
		if !hasPlatformAction(changes, "create") {
			return errors.New("Proxmox VM disappeared after a non-create plan")
		}
		if err := a.Provider.CreateVM(ctx, resource); err != nil {
			return fmt.Errorf("create exact Proxmox VM: %w", err)
		}
		provider, err = a.Provider.InspectVM(ctx, resource)
		if err != nil {
			return err
		}
	}
	if provider.Managed && proxmoxDiskSmallerThan(provider.Immutable["disk_gib"], resource.Proxmox.DiskGiB) {
		if err := a.Provider.ResizeVM(ctx, resource); err != nil {
			return fmt.Errorf("resize imported Proxmox disk: %w", err)
		}
		provider, err = a.Provider.InspectVM(ctx, resource)
		if err != nil {
			return err
		}
	}
	if err := verifyProxmoxVM(resource, provider); err != nil {
		return err
	}
	if provider.State == ProxmoxStopped {
		if err := a.Provider.StartVM(ctx, resource); err != nil {
			return fmt.Errorf("start exact Proxmox VM: %w", err)
		}
		provider, err = a.Provider.InspectVM(ctx, resource)
		if err != nil {
			return err
		}
	}
	if provider.State != ProxmoxRunning {
		return fmt.Errorf("Proxmox VM state is %q after start", provider.State)
	}
	preparedResource, identity, err := a.waitPreparedResource(ctx, resource)
	if err != nil {
		return err
	}
	if a.Access == nil {
		return errors.New("fleet operator-access reconciler is not configured")
	}
	if err := a.Access.Ensure(ctx, preparedResource); err != nil {
		return fmt.Errorf("ensure fleet operator access: %w", err)
	}
	if resource.Owned["ssh_host_certificate"] == "wepwawet-online" {
		if a.Certificate == nil {
			return errors.New("online SSH host certificate manager is not configured")
		}
		if err := a.Certificate.Ensure(ctx, preparedResource, identity); err != nil {
			return fmt.Errorf("ensure online SSH host certificate: %w", err)
		}
	}
	if err := a.Mesh.Ensure(ctx, preparedResource); err != nil {
		return fmt.Errorf("bootstrap Proxmox VM mesh: %w", err)
	}
	if err := a.Prepared.Apply(ctx, preparedResource, nil); err != nil {
		return fmt.Errorf("prepare Proxmox VM: %w", err)
	}
	return nil
}

func proxmoxDiskSmallerThan(current string, desiredGiB int) bool {
	if len(current) < 2 {
		return false
	}
	multiplier, ok := map[byte]float64{
		'K': 1 << 10, 'M': 1 << 20, 'G': 1 << 30, 'T': 1 << 40,
	}[current[len(current)-1]]
	if !ok {
		return false
	}
	value, err := strconv.ParseFloat(current[:len(current)-1], 64)
	return err == nil && value*multiplier < float64(desiredGiB)*(1<<30)
}

func (ProxmoxHostAdapter) Retire(context.Context, Resource) error   { return nil }
func (ProxmoxHostAdapter) Activate(context.Context, Resource) error { return nil }

// Purge deletes nothing. It lets the binding be forgotten only after the
// provider itself reports the VM absent; an unreachable provider proves nothing.
func (a ProxmoxHostAdapter) Purge(ctx context.Context, resource Resource) error {
	readback, err := a.ProviderReadback(ctx, resource)
	if err != nil {
		return fmt.Errorf("prove the Proxmox VM absent before purge: %w", err)
	}
	if readback.Present {
		return fmt.Errorf("%s still exists; delete the VM before platform purge", proxmoxProviderIdentity(resource))
	}
	return nil
}

// ProviderReadback exposes the authoritative provider observation to the
// replacement controller without confusing it with target heartbeat health.
func (a ProxmoxHostAdapter) ProviderReadback(ctx context.Context, resource Resource) (ProxmoxVMReadback, error) {
	if a.Provider == nil {
		return ProxmoxVMReadback{}, errors.New("Proxmox provider is not configured")
	}
	return a.Provider.InspectVM(ctx, resource)
}

// DeleteDisposable removes only the exact provider-owned guest declared as
// disposable. Provider readback is repeated immediately before deletion.
func (a ProxmoxHostAdapter) DeleteDisposable(ctx context.Context, resource Resource) error {
	if resource.Proxmox == nil || resource.Proxmox.Disposition != "disposable" {
		return errors.New("host is not declared disposable")
	}
	readback, err := a.ProviderReadback(ctx, resource)
	if err != nil {
		return err
	}
	if !readback.Present {
		return nil
	}
	if !readback.Managed {
		return errors.New("refuse to delete a Proxmox guest without Wepwawet's exact owner marker")
	}
	if err := verifyProxmoxDeletionVM(resource, readback); err != nil {
		return fmt.Errorf("refuse to delete unexpected Proxmox guest: %w", err)
	}
	return a.Provider.DeleteVM(ctx, resource)
}

// QuiesceDisposable stops the exact owned worker guest and forgets its old
// Tailnet node before deletion. An absent or already stopped guest is already
// quiesced.
func (a ProxmoxHostAdapter) QuiesceDisposable(ctx context.Context, resource Resource) error {
	if resource.Proxmox == nil || resource.Proxmox.Disposition != "disposable" {
		return errors.New("host is not declared disposable")
	}
	readback, err := a.ProviderReadback(ctx, resource)
	if err != nil {
		return err
	}
	if readback.Present {
		if !readback.Managed {
			return errors.New("refuse to stop a Proxmox guest without Wepwawet's exact owner marker")
		}
		if err := verifyProxmoxDeletionVM(resource, readback); err != nil {
			return fmt.Errorf("refuse to stop unexpected Proxmox guest: %w", err)
		}
		if err := a.Provider.StopVM(ctx, resource); err != nil {
			return err
		}
	}
	readback, err = a.ProviderReadback(ctx, resource)
	if err != nil {
		return err
	}
	if readback.Present {
		if readback.State != ProxmoxStopped || !readback.Managed {
			return errors.New("refuse Tailnet cleanup before the exact provider guest is stopped")
		}
		if err := verifyProxmoxDeletionVM(resource, readback); err != nil {
			return fmt.Errorf("refuse Tailnet cleanup for unexpected Proxmox guest: %w", err)
		}
	}
	if a.Mesh == nil {
		return errors.New("Tailnet replacement cleanup is not configured")
	}
	return a.Mesh.Forget(ctx, resource)
}

func verifyProxmoxDeletionVM(resource Resource, readback ProxmoxVMReadback) error {
	// Clearing protection is the first provider-side deletion step. Accepting
	// that one exact difference lets a killed process resume deletion; every
	// identity and payload fact remains closed.
	if readback.Immutable["protection"] == "no" {
		readback.Immutable = cloneStrings(readback.Immutable)
		readback.Immutable["protection"] = "yes"
	}
	return verifyProxmoxVM(resource, readback)
}

func (a ProxmoxHostAdapter) preparedResource(ctx context.Context, resource Resource) (Resource, SSHHostIdentity, error) {
	identity, err := a.Provider.SSHHostKey(ctx, resource)
	if err != nil {
		return Resource{}, SSHHostIdentity{}, err
	}
	prepared := resource
	prepared.Provider = "prepared-ubuntu"
	prepared.Contract = 2
	prepared.Proxmox = nil
	prepared.RecoverySSH = &RecoverySSH{
		Endpoint: resource.RecoverySSH.Endpoint, User: resource.RecoverySSH.User,
		HostKeySHA256: identity.Fingerprint, hostKeyAlgorithms: []string{ssh.KeyAlgoED25519},
	}
	prepared.RecoveryUserExecutor = resource.RecoveryUserExecutor
	prepared.Owned = map[string]string{
		"capabilities": resource.Owned["capabilities"], "runtime_sha256": resource.Runtime.SHA256,
	}
	if resource.RecoveryUserExecutor != "" {
		prepared.Owned["recovery_user_executor"] = resource.RecoveryUserExecutor
	}
	if prerequisite := resource.Owned["worker_prerequisites"]; prerequisite != "" {
		prepared.Owned["worker_prerequisites"] = prerequisite
	}
	if swap := resource.Owned["worker_swap"]; swap != "" {
		prepared.Owned["worker_swap"] = swap
	}
	prepared.Immutable = map[string]string{
		"target_id": resource.Name, "recovery_endpoint": prepared.RecoverySSH.Endpoint,
		"recovery_user": prepared.RecoverySSH.User, "recovery_host_key_sha256": identity.Fingerprint,
	}
	return prepared, identity, nil
}

func (a ProxmoxHostAdapter) waitPreparedResource(ctx context.Context, resource Resource) (Resource, SSHHostIdentity, error) {
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	for {
		prepared, identity, err := a.preparedResource(ctx, resource)
		if err == nil {
			return prepared, identity, nil
		}
		if !errors.Is(err, ErrProxmoxGuestAgentUnavailable) {
			return Resource{}, SSHHostIdentity{}, fmt.Errorf("read Proxmox guest SSH host key: %w", err)
		}
		select {
		case <-ctx.Done():
			return Resource{}, SSHHostIdentity{}, fmt.Errorf("wait for Proxmox guest agent: %w", ctx.Err())
		case <-ticker.C:
		}
	}
}

func verifyProxmoxVM(resource Resource, readback ProxmoxVMReadback) error {
	if !readback.Present {
		return errors.New("Proxmox VM is absent after create")
	}
	for field, desired := range proxmoxVMDesiredImmutable(resource) {
		if field == "image" && !readback.Managed {
			// Adoption proves the supported Ubuntu release through the
			// authenticated prepared-host readback instead of trusting a
			// description marker the external VM does not have yet.
			continue
		}
		if readback.Immutable[field] != desired {
			return fmt.Errorf("Proxmox VM immutable field %s is %q, want %q",
				field, readback.Immutable[field], desired)
		}
	}
	if readback.State != ProxmoxStopped && readback.State != ProxmoxRunning {
		return fmt.Errorf("Proxmox VM has unsupported state %q", readback.State)
	}
	return nil
}

func proxmoxProviderIdentity(resource Resource) string {
	return fmt.Sprintf("proxmox/%s/nodes/%s/qemu/%d",
		resource.Proxmox.Authority, resource.Proxmox.Node, resource.Proxmox.VMID)
}

func proxmoxDesiredImmutable(resource Resource) map[string]string {
	values := proxmoxVMDesiredImmutable(resource)
	values["target_id"] = resource.Name
	values["recovery_endpoint"] = resource.RecoverySSH.Endpoint
	values["recovery_user"] = resource.RecoverySSH.User
	values["os"] = resource.Proxmox.OS
	values["os_version"] = resource.Proxmox.OSVersion
	values["architecture"] = resource.Proxmox.Architecture
	return values
}

func proxmoxVMDesiredImmutable(resource Resource) map[string]string {
	host := resource.Proxmox
	return map[string]string{
		"authority": host.Authority, "node": host.Node, "vm_id": strconv.Itoa(host.VMID),
		"pool": proxmoxResourcePool(host.Authority),
		"name": host.Name, "image": host.Image, "vcpus": strconv.Itoa(host.VCPUs),
		"sockets": "1", "cpu_type": "host", "balloon": "disabled", "os_type": "l26",
		"memory_mib": strconv.Itoa(host.MemoryMiB), "disk_count": "1",
		"disk_gib": strconv.Itoa(host.DiskGiB), "disk_datastore": host.DiskDatastore,
		"disk_controller": "virtio-scsi-single", "disk_backup": "no",
		"disk_discard": "on", "disk_iothread": "yes", "disk_ssd": "yes",
		"private_bridge": "vmbr1", "public_bridge": "vmbr0",
		"private_model": "virtio", "public_model": "virtio",
		"cloudinit": "vmdata", "vendor_data": proxmoxVendorDataFile, "boot_order": "scsi0;net0",
		"guest_agent": "enabled", "cloudinit_upgrade": "yes", "on_boot": "yes", "protection": "yes",
		"ipv4": host.IPv4, "ipv4_gateway": host.IPv4Gateway,
		"ipv6": host.IPv6, "ipv6_gateway": host.IPv6Gateway,
		"nameserver":  proxmoxNameServers,
		"disposition": host.Disposition,
	}
}

func mergeSnapshot(destination *Snapshot, source Snapshot) {
	for key, value := range source.Owned {
		destination.Owned[key] = value
	}
	for key, value := range source.Observed {
		destination.Observed[key] = value
	}
	for key, value := range source.Immutable {
		destination.Immutable[key] = value
	}
	destination.Prerequisites = append(destination.Prerequisites, source.Prerequisites...)
}

func cloneStrings(values map[string]string) map[string]string {
	copy := make(map[string]string, len(values))
	for key, value := range values {
		copy[key] = value
	}
	return copy
}

func hasPlatformAction(changes []Change, action string) bool {
	for _, change := range changes {
		if change.Action == action {
			return true
		}
	}
	return false
}
