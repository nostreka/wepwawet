package platform

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"
)

const (
	proxmoxVendorDataFile = "local:snippets/nostreka-guest-vendor-data.yaml"
	proxmoxNameServers    = "1.1.1.1 2606:4700:4700::1111"
)

var ErrProxmoxGuestAgentUnavailable = errors.New("Proxmox guest agent is unavailable")

// ProxmoxAPI is the credentialed implementation of one Proxmox guest
// surface. Its methods can inspect, create, start, and read one public host key.
type ProxmoxAPI struct {
	endpoint          *url.URL
	tokenID           string
	tokenSecret       string
	imageFileID       string
	vendorDataFileID  string
	recoveryPublicKey string
	resourcePool      string
	nameServers       string
	http              *http.Client
}

func NewProxmoxAPI(provider, endpoint, tokenIDFile, tokenSecretFile, imageFileID,
	vendorDataFileID, recoveryPublicKeyFile string) (*ProxmoxAPI, error) {
	authority, ok := proxmoxAuthority(provider)
	if !ok {
		return nil, fmt.Errorf("unsupported Proxmox provider %s", provider)
	}
	origin, err := url.Parse(endpoint)
	if err != nil || origin.Scheme != "https" || origin.Host == "" || origin.User != nil ||
		(origin.Path != "" && origin.Path != "/") || origin.RawQuery != "" || origin.Fragment != "" {
		return nil, fmt.Errorf("%s endpoint must be one HTTPS origin", provider)
	}
	tokenID, err := readProviderFile(tokenIDFile, "token id")
	if err != nil {
		return nil, err
	}
	if !strings.Contains(tokenID, "@") || !strings.Contains(tokenID, "!") {
		return nil, fmt.Errorf("%s token id must be user@realm!token", provider)
	}
	tokenSecret, err := readProviderFile(tokenSecretFile, "token secret")
	if err != nil {
		return nil, err
	}
	publicKey, err := readProviderFile(recoveryPublicKeyFile, "recovery public key")
	if err != nil {
		return nil, err
	}
	if _, _, _, _, err := ssh.ParseAuthorizedKey([]byte(publicKey)); err != nil {
		return nil, fmt.Errorf("%s recovery public key is not an OpenSSH public key", provider)
	}
	if strings.TrimSpace(imageFileID) == "" || strings.TrimSpace(vendorDataFileID) == "" {
		return nil, fmt.Errorf("%s image and vendor-data pins must be configured", provider)
	}
	origin.Path = ""
	return &ProxmoxAPI{
		endpoint: origin, tokenID: tokenID, tokenSecret: tokenSecret,
		imageFileID: imageFileID, vendorDataFileID: vendorDataFileID,
		recoveryPublicKey: publicKey,
		resourcePool:      proxmoxResourcePool(authority),
		nameServers:       proxmoxNameServers,
		http:              &http.Client{Timeout: 30 * time.Second},
	}, nil
}

func (a *ProxmoxAPI) InspectVM(ctx context.Context, resource Resource) (ProxmoxVMReadback, error) {
	path := "/api2/json/pools/" + url.PathEscape(a.resourcePool)
	var pool struct {
		Members []struct {
			Type string `json:"type"`
			Node string `json:"node"`
			VMID int    `json:"vmid"`
		} `json:"members"`
	}
	if err := a.request(ctx, http.MethodGet, path, nil, &pool); err != nil {
		return ProxmoxVMReadback{}, fmt.Errorf("read Proxmox resource pool: %w", err)
	}
	present := false
	for _, member := range pool.Members {
		if member.VMID == resource.Proxmox.VMID {
			if member.Type != "qemu" || member.Node != resource.Proxmox.Node {
				return ProxmoxVMReadback{}, fmt.Errorf(
					"Proxmox pool member VMID %d has type %q on node %q",
					member.VMID, member.Type, member.Node)
			}
			present = true
			break
		}
	}
	if !present {
		return ProxmoxVMReadback{State: ProxmoxAbsent}, nil
	}
	base := fmt.Sprintf("/api2/json/nodes/%s/qemu/%d",
		url.PathEscape(resource.Proxmox.Node), resource.Proxmox.VMID)
	var config map[string]json.RawMessage
	if err := a.request(ctx, http.MethodGet, base+"/config", nil, &config); err != nil {
		return ProxmoxVMReadback{}, fmt.Errorf("read Proxmox VM config: %w", err)
	}
	var status struct {
		State string `json:"status"`
	}
	if err := a.request(ctx, http.MethodGet, base+"/status/current", nil, &status); err != nil {
		return ProxmoxVMReadback{}, fmt.Errorf("read Proxmox VM status: %w", err)
	}
	if status.State != ProxmoxStopped && status.State != ProxmoxRunning {
		return ProxmoxVMReadback{}, fmt.Errorf("Proxmox VM returned unsupported state %q", status.State)
	}
	immutable, managed := readProxmoxImmutable(resource, config, a.resourcePool)
	return ProxmoxVMReadback{
		Present: true, Managed: managed, State: status.State, Immutable: immutable,
	}, nil
}

func (a *ProxmoxAPI) CreateVM(ctx context.Context, resource Resource) error {
	host := resource.Proxmox
	form := url.Values{
		"vmid":        {strconv.Itoa(host.VMID)},
		"pool":        {a.resourcePool},
		"name":        {host.Name},
		"description": {proxmoxOwnerMarker(resource)},
		"ostype":      {"l26"},
		"cores":       {strconv.Itoa(host.VCPUs)},
		"sockets":     {"1"},
		"cpu":         {"host"},
		"memory":      {strconv.Itoa(host.MemoryMiB)},
		"balloon":     {"0"},
		"scsihw":      {"virtio-scsi-single"},
		"scsi0": {fmt.Sprintf("%s:0,import-from=%s,size=%dG,backup=0,discard=on,iothread=1,ssd=1",
			host.DiskDatastore, a.imageFileID, host.DiskGiB)},
		"ide2":       {host.DiskDatastore + ":cloudinit"},
		"boot":       {"order=scsi0;net0"},
		"net0":       {"virtio,bridge=vmbr1"},
		"net1":       {"virtio,bridge=vmbr0"},
		"ipconfig0":  {"ip=" + host.IPv4 + ",gw=" + host.IPv4Gateway},
		"ipconfig1":  {"ip6=" + host.IPv6 + ",gw6=" + host.IPv6Gateway},
		"ciuser":     {resource.RecoverySSH.User},
		"sshkeys":    {strings.ReplaceAll(url.QueryEscape(a.recoveryPublicKey), "+", "%20")},
		"nameserver": {a.nameServers},
		"cicustom":   {"vendor=" + a.vendorDataFileID},
		"agent":      {"enabled=1"},
		"ciupgrade":  {"1"},
		"onboot":     {"1"},
		"protection": {"1"},
		"start":      {"0"},
	}
	path := fmt.Sprintf("/api2/json/nodes/%s/qemu", url.PathEscape(host.Node))
	var task string
	if err := a.request(ctx, http.MethodPost, path, form, &task); err != nil {
		return err
	}
	return a.waitTask(ctx, host.Node, task)
}

func (a *ProxmoxAPI) StartVM(ctx context.Context, resource Resource) error {
	path := fmt.Sprintf("/api2/json/nodes/%s/qemu/%d/status/start",
		url.PathEscape(resource.Proxmox.Node), resource.Proxmox.VMID)
	var task string
	if err := a.request(ctx, http.MethodPost, path, url.Values{}, &task); err != nil {
		return err
	}
	return a.waitTask(ctx, resource.Proxmox.Node, task)
}

func (a *ProxmoxAPI) StopVM(ctx context.Context, resource Resource) error {
	readback, err := a.InspectVM(ctx, resource)
	if err != nil || !readback.Present || readback.State == ProxmoxStopped {
		return err
	}
	path := fmt.Sprintf("/api2/json/nodes/%s/qemu/%d/status/stop",
		url.PathEscape(resource.Proxmox.Node), resource.Proxmox.VMID)
	var task string
	if err := a.request(ctx, http.MethodPost, path, url.Values{}, &task); err != nil {
		return err
	}
	return a.waitTask(ctx, resource.Proxmox.Node, task)
}

// DeleteVM removes the exact managed disposable guest. It first stops a
// running VM, then deliberately clears Proxmox's protection bit and finally
// purges the guest with its unreferenced disposable disks.
func (a *ProxmoxAPI) DeleteVM(ctx context.Context, resource Resource) error {
	readback, err := a.InspectVM(ctx, resource)
	if err != nil {
		return err
	}
	if !readback.Present {
		return nil
	}
	if !readback.Managed || resource.Proxmox.Disposition != "disposable" {
		return errors.New("refuse to delete an unmanaged or durable Proxmox guest")
	}
	base := fmt.Sprintf("/api2/json/nodes/%s/qemu/%d",
		url.PathEscape(resource.Proxmox.Node), resource.Proxmox.VMID)
	if err := a.StopVM(ctx, resource); err != nil {
		return fmt.Errorf("stop disposable Proxmox VM: %w", err)
	}
	if err := a.request(ctx, http.MethodPut, base+"/config", url.Values{"protection": {"0"}}, nil); err != nil {
		return fmt.Errorf("unprotect disposable Proxmox VM: %w", err)
	}
	var task string
	if err := a.request(ctx, http.MethodDelete, base, url.Values{
		"purge": {"1"}, "destroy-unreferenced-disks": {"1"},
	}, &task); err != nil {
		return fmt.Errorf("delete disposable Proxmox VM: %w", err)
	}
	return a.waitTask(ctx, resource.Proxmox.Node, task)
}

func (a *ProxmoxAPI) ResizeVM(ctx context.Context, resource Resource) error {
	path := fmt.Sprintf("/api2/json/nodes/%s/qemu/%d/resize",
		url.PathEscape(resource.Proxmox.Node), resource.Proxmox.VMID)
	values := url.Values{
		"disk": {"scsi0"},
		"size": {strconv.Itoa(resource.Proxmox.DiskGiB) + "G"},
	}
	var task string
	if err := a.request(ctx, http.MethodPut, path, values, &task); err != nil {
		return err
	}
	return a.waitTask(ctx, resource.Proxmox.Node, task)
}

func (a *ProxmoxAPI) SSHHostKey(ctx context.Context, resource Resource) (SSHHostIdentity, error) {
	path := fmt.Sprintf("/api2/json/nodes/%s/qemu/%d/agent/file-read",
		url.PathEscape(resource.Proxmox.Node), resource.Proxmox.VMID)
	query := url.Values{"file": {"/etc/ssh/ssh_host_ed25519_key.pub"}, "count": {"1024"}}
	var response struct {
		Content   string `json:"content"`
		Truncated bool   `json:"truncated"`
	}
	if err := a.request(ctx, http.MethodGet, path, query, &response); err != nil {
		var apiError *proxmoxAPIError
		if errors.As(err, &apiError) && apiError.Status >= 500 {
			return SSHHostIdentity{}, fmt.Errorf("%w: %s", ErrProxmoxGuestAgentUnavailable, apiError.Message)
		}
		return SSHHostIdentity{}, err
	}
	if response.Truncated {
		return SSHHostIdentity{}, errors.New("guest SSH host public key was truncated")
	}
	key, _, _, _, err := ssh.ParseAuthorizedKey([]byte(response.Content))
	if err != nil {
		return SSHHostIdentity{}, errors.New("guest SSH host public key is invalid")
	}
	if key.Type() != ssh.KeyAlgoED25519 {
		return SSHHostIdentity{}, errors.New("guest SSH host public key is not Ed25519")
	}
	return SSHHostIdentity{
		PublicKey:   strings.TrimSpace(string(ssh.MarshalAuthorizedKey(key))),
		Fingerprint: ssh.FingerprintSHA256(key),
	}, nil
}

func (a *ProxmoxAPI) waitTask(ctx context.Context, node, task string) error {
	if task == "" {
		return errors.New("Proxmox API returned an empty task identity")
	}
	path := fmt.Sprintf("/api2/json/nodes/%s/tasks/%s/status",
		url.PathEscape(node), task)
	ticker := time.NewTicker(500 * time.Millisecond)
	defer ticker.Stop()
	for {
		var status struct {
			State      string `json:"status"`
			ExitStatus string `json:"exitstatus"`
		}
		if err := a.request(ctx, http.MethodGet, path, nil, &status); err != nil {
			return err
		}
		if status.State == "stopped" {
			if status.ExitStatus != "OK" {
				return fmt.Errorf("Proxmox task %s finished with %s", task, status.ExitStatus)
			}
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ticker.C:
		}
	}
}

func (a *ProxmoxAPI) request(ctx context.Context, method, path string, values url.Values, out any) error {
	requestURL := *a.endpoint
	requestURL.Path = path
	var body io.Reader
	if method == http.MethodGet || method == http.MethodDelete {
		requestURL.RawQuery = values.Encode()
	} else {
		body = strings.NewReader(values.Encode())
	}
	request, err := http.NewRequestWithContext(ctx, method, requestURL.String(), body)
	if err != nil {
		return err
	}
	request.Header.Set("Authorization", "PVEAPIToken="+a.tokenID+"="+a.tokenSecret)
	if body != nil {
		request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	response, err := a.http.Do(request)
	if err != nil {
		return err
	}
	defer response.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(response.Body, 4<<20))
	if err != nil {
		return err
	}
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		message := strings.TrimSpace(response.Status)
		var envelope struct {
			Errors map[string]string `json:"errors"`
		}
		if json.Unmarshal(raw, &envelope) == nil && len(envelope.Errors) != 0 {
			parts := make([]string, 0, len(envelope.Errors))
			for field, detail := range envelope.Errors {
				parts = append(parts, field+": "+detail)
			}
			message = strings.Join(parts, "; ")
		}
		return &proxmoxAPIError{Status: response.StatusCode, Message: message}
	}
	if out == nil {
		return nil
	}
	var envelope struct {
		Data json.RawMessage `json:"data"`
	}
	if err := json.Unmarshal(raw, &envelope); err != nil {
		return fmt.Errorf("decode Proxmox response: %w", err)
	}
	if len(envelope.Data) == 0 || string(envelope.Data) == "null" {
		return errors.New("Proxmox response has no data")
	}
	if err := json.Unmarshal(envelope.Data, out); err != nil {
		return fmt.Errorf("decode Proxmox data: %w", err)
	}
	return nil
}

type proxmoxAPIError struct {
	Status  int
	Message string
}

func (e *proxmoxAPIError) Error() string {
	return fmt.Sprintf("Proxmox API HTTP %d: %s", e.Status, e.Message)
}

func readProviderFile(path, label string) (string, error) {
	if path == "" {
		return "", fmt.Errorf("Proxmox %s file is not configured", label)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return "", fmt.Errorf("read Proxmox %s file: %w", label, err)
	}
	value := strings.TrimSpace(string(raw))
	if value == "" || strings.ContainsAny(value, "\r\n") {
		return "", fmt.Errorf("Proxmox %s file must contain one non-empty line", label)
	}
	return value, nil
}

func readProxmoxImmutable(resource Resource, config map[string]json.RawMessage, pool string) (map[string]string, bool) {
	desired := resource.Proxmox
	description := rawString(config["description"])
	managed := description == proxmoxOwnerMarker(resource)
	cores := rawInt(config["cores"], 1)
	sockets := rawInt(config["sockets"], 1)
	scsi0 := parseProxmoxProperties(rawString(config["scsi0"]))
	net0Raw := rawString(config["net0"])
	net1Raw := rawString(config["net1"])
	net0 := parseProxmoxProperties(net0Raw)
	net1 := parseProxmoxProperties(net1Raw)
	ip0 := parseProxmoxProperties(rawString(config["ipconfig0"]))
	ip1 := parseProxmoxProperties(rawString(config["ipconfig1"]))
	immutable := map[string]string{
		"authority":         desired.Authority,
		"node":              desired.Node,
		"vm_id":             strconv.Itoa(desired.VMID),
		"pool":              pool,
		"target_id":         resource.Name,
		"name":              rawString(config["name"]),
		"vcpus":             strconv.Itoa(cores * sockets),
		"sockets":           strconv.Itoa(sockets),
		"cpu_type":          rawString(config["cpu"]),
		"balloon":           yesDisabled(rawInt(config["balloon"], -1) == 0),
		"os_type":           rawString(config["ostype"]),
		"memory_mib":        strconv.Itoa(rawInt(config["memory"], 0)),
		"disk_count":        strconv.Itoa(proxmoxDiskCount(config)),
		"disk_gib":          strings.TrimSuffix(scsi0["size"], "G"),
		"disk_datastore":    strings.SplitN(scsi0["file"], ":", 2)[0],
		"disk_controller":   rawString(config["scsihw"]),
		"disk_backup":       yesBool(scsi0["backup"] != "0"),
		"disk_discard":      scsi0["discard"],
		"disk_iothread":     yesBool(scsi0["iothread"] == "1"),
		"disk_ssd":          yesBool(scsi0["ssd"] == "1"),
		"private_bridge":    net0["bridge"],
		"public_bridge":     net1["bridge"],
		"private_model":     proxmoxNetworkModel(net0Raw),
		"public_model":      proxmoxNetworkModel(net1Raw),
		"cloudinit":         strings.SplitN(parseProxmoxProperties(rawString(config["ide2"]))["file"], ":", 2)[0],
		"vendor_data":       parseProxmoxProperties(rawString(config["cicustom"]))["vendor"],
		"boot_order":        parseProxmoxProperties(rawString(config["boot"]))["order"],
		"guest_agent":       yesEnabled(rawString(config["agent"])),
		"cloudinit_upgrade": yesBool(rawInt(config["ciupgrade"], 1) == 1),
		"on_boot":           yesBool(rawInt(config["onboot"], 0) == 1),
		"protection":        yesBool(rawInt(config["protection"], 0) == 1),
		"ipv4":              ip0["ip"],
		"ipv4_gateway":      ip0["gw"],
		"ipv6":              ip1["ip6"],
		"ipv6_gateway":      ip1["gw6"],
		"recovery_endpoint": resource.RecoverySSH.Endpoint,
		"recovery_user":     rawString(config["ciuser"]),
		"nameserver":        rawString(config["nameserver"]),
	}
	if managed {
		immutable["image"] = desired.Image
		immutable["os"] = desired.OS
		immutable["os_version"] = desired.OSVersion
		immutable["architecture"] = desired.Architecture
	}
	if managed && scsi0["backup"] == "0" {
		immutable["disposition"] = "disposable"
	}
	return immutable, managed
}

func proxmoxOwnerMarker(resource Resource) string {
	return fmt.Sprintf("Wepwawet owner=%s provider=%s image=%s disposition=disposable",
		resource.Key, resource.Provider, resource.Proxmox.Image)
}

func parseProxmoxProperties(value string) map[string]string {
	properties := map[string]string{}
	for index, part := range strings.Split(value, ",") {
		key, item, found := strings.Cut(part, "=")
		if found {
			properties[key] = item
		} else if index == 0 && part != "" {
			properties["file"] = part
		}
	}
	return properties
}

func proxmoxDiskCount(config map[string]json.RawMessage) int {
	count := 0
	for key, value := range config {
		if indexedProxmoxDevice(key, "scsi") || indexedProxmoxDevice(key, "sata") ||
			indexedProxmoxDevice(key, "virtio") || (indexedProxmoxDevice(key, "ide") && key != "ide2") {
			if rawString(value) != "" {
				count++
			}
		}
	}
	return count
}

func proxmoxNetworkModel(value string) string {
	first, _, _ := strings.Cut(value, ",")
	model, _, found := strings.Cut(first, "=")
	if !found {
		return first
	}
	return model
}

func indexedProxmoxDevice(value, prefix string) bool {
	if !strings.HasPrefix(value, prefix) || len(value) == len(prefix) {
		return false
	}
	for _, character := range value[len(prefix):] {
		if character < '0' || character > '9' {
			return false
		}
	}
	return true
}

func rawString(raw json.RawMessage) string {
	if len(raw) == 0 {
		return ""
	}
	var text string
	if json.Unmarshal(raw, &text) == nil {
		return text
	}
	var number json.Number
	if json.Unmarshal(raw, &number) == nil {
		return number.String()
	}
	return ""
}

func rawInt(raw json.RawMessage, fallback int) int {
	value, err := strconv.Atoi(rawString(raw))
	if err != nil {
		return fallback
	}
	return value
}

func yesEnabled(value string) string {
	properties := parseProxmoxProperties(value)
	if properties["enabled"] == "1" || value == "1" {
		return "enabled"
	}
	return "disabled"
}

func yesDisabled(value bool) string {
	if value {
		return "disabled"
	}
	return "enabled"
}

func yesBool(value bool) string {
	if value {
		return "yes"
	}
	return "no"
}
