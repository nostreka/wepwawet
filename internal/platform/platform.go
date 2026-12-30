// Package platform owns the value-free distribution document and reconciliation plan.
package platform

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/nostreka/wepwawet/internal/target"
	"gopkg.in/yaml.v3"
)

const (
	DocumentName = "platform.yaml"
	StateActive  = "active"
	StateRetired = "retired"
	// PresenceIntermittent declares a host that may be powered off on purpose.
	// While it is offline its corrections are deferred instead of blocking apply.
	PresenceIntermittent = "intermittent"
)

type Document struct {
	Version  int               `yaml:"version"`
	Instance string            `yaml:"instance"`
	Hosts    map[string]Host   `yaml:"hosts"`
	Modules  map[string]Module `yaml:"modules"`
}

type Host struct {
	Provider             string       `yaml:"provider"`
	AdapterContract      int          `yaml:"adapter_contract"`
	State                string       `yaml:"state"`
	Capabilities         []string     `yaml:"capabilities"`
	Proxmox              *ProxmoxHost `yaml:"proxmox,omitempty"`
	RecoverySSH          *RecoverySSH `yaml:"recovery_ssh,omitempty"`
	RecoveryUserExecutor string       `yaml:"recovery_user_executor,omitempty"`
	Presence             string       `yaml:"presence,omitempty"`
	Runtime              *HostRuntime `yaml:"-" json:"-"`
}

// RecoverySSH is the independently authenticated administrative lane used
// only to prepare or recover one exact host. The private key remains local
// control-plane configuration and never enters the platform document.
type RecoverySSH struct {
	Endpoint          string `yaml:"endpoint"`
	User              string `yaml:"user"`
	HostKeySHA256     string `yaml:"host_key_sha256"`
	hostKeyAlgorithms []string
}

// HostRuntime identifies the Wepwawet binary selected by the control plane.
type HostRuntime struct {
	SHA256 string
}

type Module struct {
	Provider        string `yaml:"provider"`
	AdapterContract int    `yaml:"adapter_contract"`
	State           string `yaml:"state"`
	Placement       string `yaml:"placement,omitempty"`
	Endpoint        string `yaml:"endpoint,omitempty"`
	// Voters and Nonvoters are the openbao module's cluster topology: exact
	// provider Raft node IDs, not host references. The authority runtime is
	// host-layer infrastructure until cold bootstrap owns its installation.
	Voters    []string `yaml:"voters,omitempty"`
	Nonvoters []string `yaml:"nonvoters,omitempty"`
	// Policy names the applied backend-neutral backup-policy catalog entry the
	// module realizes. Destinations, credentials and retention stay in the
	// catalog and on the root broker; none of them are document fields.
	Policy string `yaml:"policy,omitempty"`
	// Executors are the exact agent selections of the named global OneDev
	// RemoteDockerExecutors this module owns; one agent may serve several.
	// Workers are the subset whose registration and runtime this module owns;
	// transitional agents may remain selected without transferring their
	// credentials here.
	Executors map[string]OneDevExecutor `yaml:"executors,omitempty"`
	Workers   map[string]OneDevWorker   `yaml:"workers,omitempty"`
}

// OneDevExecutor is one owned executor. OneDev reserves concurrency per agent
// and executor, so executors sharing an agent never share capacity.
type OneDevExecutor struct {
	Agents      []string `yaml:"agents"`
	Concurrency int      `yaml:"concurrency"`
	RunOptions  string   `yaml:"run_options"`
	// Projects are the root projects whose trees may run jobs on the executor.
	// Left out, OneDev keeps the executor's current applicable jobs.
	Projects []string `yaml:"projects,omitempty"`
}

type OneDevWorker struct {
	Target              string `yaml:"target"`
	AgentImage          string `yaml:"agent_image"`
	EngineImage         string `yaml:"engine_image"`
	CacheMaxAge         string `yaml:"cache_max_age"`
	CacheHighWaterBytes int64  `yaml:"cache_high_water_bytes"`
}

var moduleContracts = map[string]int{
	"onedev":     3,
	"openbao":    1,
	"kopia":      1,
	"headscale":  1,
	"tailscale":  1,
	"caddy":      1,
	"cloudflare": 1,
}

// Parse validates one closed, self-contained platform document for instance.
func Parse(raw []byte, instance string) (Document, error) {
	decoder := yaml.NewDecoder(bytes.NewReader(raw))
	decoder.KnownFields(true)
	var document Document
	if err := decoder.Decode(&document); err != nil {
		return Document{}, fmt.Errorf("platform document: %w", err)
	}
	var extra any
	if err := decoder.Decode(&extra); err == nil {
		return Document{}, errors.New("platform document contains more than one YAML document")
	} else if !errors.Is(err, io.EOF) {
		return Document{}, fmt.Errorf("platform document: %w", err)
	}
	if document.Version != 1 {
		return Document{}, fmt.Errorf("platform document version is %d, want 1", document.Version)
	}
	if document.Instance != instance || instance == "" {
		return Document{}, fmt.Errorf("platform instance is %q, want %q", document.Instance, instance)
	}
	if len(document.Hosts) == 0 {
		return Document{}, errors.New("platform document must declare at least one host")
	}
	for name, host := range document.Hosts {
		if err := validID(name); err != nil {
			return Document{}, fmt.Errorf("host %q: %w", name, err)
		}
		if host.Presence != "" && (host.Presence != PresenceIntermittent ||
			host.Provider != "prepared-ubuntu" || host.AdapterContract != 2) {
			return Document{}, fmt.Errorf("host %s presence must be %q and requires prepared-ubuntu contract 2",
				name, PresenceIntermittent)
		}
		switch host.Provider {
		case "prepared-ubuntu", "prepared-debian":
			if host.AdapterContract != 1 && host.AdapterContract != 2 {
				return Document{}, fmt.Errorf("host %s selects unsupported %s adapter contract %d",
					name, host.Provider, host.AdapterContract)
			}
			if host.Provider == "prepared-debian" && host.AdapterContract != 1 {
				return Document{}, fmt.Errorf("host %s prepared-debian supports only adopted contract 1", name)
			}
			if host.Proxmox != nil {
				return Document{}, fmt.Errorf("host %s %s contract does not declare proxmox", name, host.Provider)
			}
			if host.RecoveryUserExecutor != "" {
				return Document{}, fmt.Errorf("host %s %s contract does not declare recovery_user_executor", name, host.Provider)
			}
			if host.AdapterContract == 1 && host.RecoverySSH != nil {
				return Document{}, fmt.Errorf("host %s contract 1 does not declare recovery_ssh", name)
			}
			if host.AdapterContract == 2 {
				if err := validateManagedHost(name, host); err != nil {
					return Document{}, err
				}
			}
		default:
			if IsProxmoxProvider(host.Provider) {
				if host.AdapterContract != 1 {
					return Document{}, fmt.Errorf("host %s selects unsupported %s adapter contract %d",
						name, host.Provider, host.AdapterContract)
				}
				if err := validateProxmoxHost(host.Provider, name, host); err != nil {
					return Document{}, err
				}
			} else {
				return Document{}, fmt.Errorf("host %s selects unsupported %s adapter contract %d",
					name, host.Provider, host.AdapterContract)
			}
		}
		if err := validState(host.State); err != nil {
			return Document{}, fmt.Errorf("host %s: %w", name, err)
		}
		if len(host.Capabilities) == 0 {
			return Document{}, fmt.Errorf("host %s must declare concrete capabilities", name)
		}
		seen := map[string]bool{}
		for _, capability := range host.Capabilities {
			if err := validID(capability); err != nil || seen[capability] {
				return Document{}, fmt.Errorf("host %s has invalid or duplicate capability %q", name, capability)
			}
			seen[capability] = true
		}
		if host.Presence == PresenceIntermittent && (len(host.Capabilities) != 1 || host.Capabilities[0] != "onedev-worker") {
			return Document{}, fmt.Errorf("intermittent host %s must declare only the onedev-worker capability", name)
		}
		sort.Strings(host.Capabilities)
		document.Hosts[name] = host
	}
	activeModules := map[string]string{}
	activeProvider := map[string]string{}
	for name, module := range document.Modules {
		if err := validID(name); err != nil {
			return Document{}, fmt.Errorf("module %q: %w", name, err)
		}
		contract, supported := moduleContracts[module.Provider]
		if !supported || contract != module.AdapterContract {
			return Document{}, fmt.Errorf("module %s selects unsupported %s adapter contract %d",
				name, module.Provider, module.AdapterContract)
		}
		if err := validState(module.State); err != nil {
			return Document{}, fmt.Errorf("module %s: %w", name, err)
		}
		if module.Provider != "onedev" && (module.Executors != nil || len(module.Workers) != 0) {
			return Document{}, fmt.Errorf("module %s declares fields its %s contract does not have", name, module.Provider)
		}
		var err error
		switch module.Provider {
		case "onedev":
			err = validateForgeModule(document, name, module)
		case "openbao":
			err = validateSecretsModule(name, module)
		case "kopia":
			err = validateBackupModule(name, module)
		case "headscale", "tailscale":
			if len(module.Voters) != 0 || len(module.Nonvoters) != 0 || module.Policy != "" {
				err = fmt.Errorf("module %s declares fields its %s contract does not have", name, module.Provider)
				break
			}
			if !validDNSName(module.Endpoint) {
				err = fmt.Errorf("module %s endpoint must be one DNS hostname", name)
			}
		case "caddy", "cloudflare":
			if len(module.Voters) != 0 || len(module.Nonvoters) != 0 || module.Policy != "" {
				err = fmt.Errorf("module %s declares fields its %s contract does not have", name, module.Provider)
				break
			}
			if module.Endpoint != "" {
				err = fmt.Errorf("module %s provider %s does not accept an endpoint", name, module.Provider)
			}
		}
		if err != nil {
			return Document{}, err
		}
		if module.State == StateActive {
			scope := module.Provider
			if module.Provider == "caddy" || module.Provider == "tailscale" {
				scope += "/" + module.Placement
			}
			if existing := activeModules[scope]; existing != "" {
				return Document{}, fmt.Errorf("active modules %s and %s select the same %s scope",
					existing, name, scope)
			}
			activeModules[scope] = name
			activeProvider[module.Provider] = name
		}
	}
	// The backup module's fleet is the document's backup-capable hosts; the
	// foundation sources each host captures are the host's own declared facts.
	if backup, ok := activeProvider["kopia"]; ok {
		if len(document.backupHosts()) == 0 {
			return Document{}, fmt.Errorf("active module %s requires an active host with the backup capability", backup)
		}
	}
	return document, nil
}

func validateManagedHost(name string, host Host) error {
	if host.RecoverySSH == nil {
		return fmt.Errorf("host %s contract 2 requires recovery_ssh", name)
	}
	address, port, err := net.SplitHostPort(host.RecoverySSH.Endpoint)
	if err != nil || address == "" {
		return fmt.Errorf("host %s recovery_ssh endpoint must be host:port", name)
	}
	parsedPort, err := strconv.Atoi(port)
	if err != nil || parsedPort < 1 || parsedPort > 65535 {
		return fmt.Errorf("host %s recovery_ssh endpoint has an invalid port", name)
	}
	if !validSSHUser(host.RecoverySSH.User) {
		return fmt.Errorf("host %s recovery_ssh user is invalid", name)
	}
	fingerprint := strings.TrimPrefix(host.RecoverySSH.HostKeySHA256, "SHA256:")
	rawFingerprint, err := base64.RawStdEncoding.DecodeString(fingerprint)
	if err != nil || len(rawFingerprint) != 32 || fingerprint == host.RecoverySSH.HostKeySHA256 {
		return fmt.Errorf("host %s recovery_ssh host_key_sha256 is not an SSH SHA-256 fingerprint", name)
	}
	return nil
}

// WithHostRuntime returns a document whose managed hosts use the internally
// selected Wepwawet runtime. The runtime is deliberately not a YAML field.
func (d Document) WithHostRuntime(digest string) Document {
	hosts := make(map[string]Host, len(d.Hosts))
	for name, host := range d.Hosts {
		if host.AdapterContract == 2 || IsProxmoxProvider(host.Provider) {
			host.Runtime = &HostRuntime{SHA256: digest}
		}
		hosts[name] = host
	}
	d.Hosts = hosts
	return d
}

func validSSHUser(value string) bool {
	if value == "" || value[0] == '-' {
		return false
	}
	for _, char := range value {
		if char != '-' && char != '_' && (char < 'a' || char > 'z') && (char < '0' || char > '9') {
			return false
		}
	}
	return true
}

// backupHosts is the sorted set of active hosts declaring the backup
// capability: the exact fleet the backup module must prove.
func (d Document) backupHosts() []string {
	var hosts []string
	for name, host := range d.Hosts {
		if host.State != StateActive {
			continue
		}
		for _, capability := range host.Capabilities {
			if capability == "backup" {
				hosts = append(hosts, name)
			}
		}
	}
	sort.Strings(hosts)
	return hosts
}

func validateForgeModule(document Document, name string, module Module) error {
	if len(module.Voters) != 0 || len(module.Nonvoters) != 0 || module.Policy != "" {
		return fmt.Errorf("module %s declares fields its onedev contract does not have", name)
	}
	host, ok := document.Hosts[module.Placement]
	if !ok {
		return fmt.Errorf("module %s placement names unknown host %q", name, module.Placement)
	}
	if module.State == StateActive && host.State != StateActive {
		return fmt.Errorf("active module %s cannot be placed on retired host %s", name, module.Placement)
	}
	if !validDNSName(module.Endpoint) {
		return fmt.Errorf("module %s endpoint must be one DNS hostname", name)
	}
	if len(module.Executors) == 0 {
		return fmt.Errorf("module %s must declare its exact OneDev executors", name)
	}
	agents := map[string]bool{}
	for executorName, executor := range module.Executors {
		if validID(executorName) != nil {
			return fmt.Errorf("module %s has invalid executor name %q", name, executorName)
		}
		if executor.Concurrency < 1 || executor.Concurrency > 16 {
			return fmt.Errorf("module %s executor %s concurrency must be between 1 and 16", name, executorName)
		}
		if strings.TrimSpace(executor.RunOptions) == "" {
			return fmt.Errorf("module %s executor %s must declare its exact run options", name, executorName)
		}
		if executor.Projects != nil && len(executor.Projects) == 0 {
			return fmt.Errorf("module %s executor %s projects must name at least one root project", name, executorName)
		}
		projects := map[string]bool{}
		for _, project := range executor.Projects {
			if validID(project) != nil || projects[project] {
				return fmt.Errorf("module %s executor %s has invalid or duplicate root project %q", name, executorName, project)
			}
			projects[project] = true
		}
		sort.Strings(executor.Projects)
		selected := map[string]bool{}
		for _, agent := range executor.Agents {
			if validID(agent) != nil || selected[agent] {
				return fmt.Errorf("module %s executor %s has invalid or duplicate agent %q", name, executorName, agent)
			}
			selected[agent] = true
			agents[agent] = true
		}
		sort.Strings(executor.Agents)
	}
	for workerName, worker := range module.Workers {
		if validID(workerName) != nil || worker.Target != workerName {
			return fmt.Errorf("module %s worker %q must use the same valid target identity", name, workerName)
		}
		workerHost, ok := document.Hosts[worker.Target]
		if !ok || (module.State == StateActive && workerHost.State != StateActive) {
			return fmt.Errorf("module %s worker %s requires active host %s", name, workerName, worker.Target)
		}
		if len(workerHost.Capabilities) != 1 || workerHost.Capabilities[0] != "onedev-worker" {
			return fmt.Errorf("module %s worker %s target must declare only the onedev-worker capability", name, workerName)
		}
		if !agents[workerName] {
			return fmt.Errorf("module %s worker %s is absent from every executor's agents", name, workerName)
		}
		if !pinnedOCIImage(worker.AgentImage) || !pinnedOCIImage(worker.EngineImage) {
			return fmt.Errorf("module %s worker %s images must be pinned by sha256 digest", name, workerName)
		}
		age, err := time.ParseDuration(worker.CacheMaxAge)
		if err != nil || age < time.Hour || age > 30*24*time.Hour {
			return fmt.Errorf("module %s worker %s cache_max_age must be between 1h and 720h", name, workerName)
		}
		if worker.CacheHighWaterBytes <= 0 {
			return fmt.Errorf("module %s worker %s cache high-water must be positive", name, workerName)
		}
		if workerHost.Proxmox != nil && worker.CacheHighWaterBytes >= int64(workerHost.Proxmox.DiskGiB)*(1<<30) {
			return fmt.Errorf("module %s worker %s cache high-water must fit inside its VM disk", name, workerName)
		}
	}
	return nil
}

func pinnedOCIImage(value string) bool {
	name, digest, ok := strings.Cut(value, "@sha256:")
	if !ok || name == "" || strings.ContainsAny(name, " \t\r\n") {
		return false
	}
	raw, err := hex.DecodeString(digest)
	return err == nil && len(raw) == 32 && digest == strings.ToLower(digest)
}

func validateSecretsModule(name string, module Module) error {
	if module.Placement != "" || module.Policy != "" {
		return fmt.Errorf("module %s declares fields its openbao contract does not have", name)
	}
	if !validDNSName(module.Endpoint) {
		return fmt.Errorf("module %s endpoint must be one DNS hostname", name)
	}
	if len(module.Voters) == 0 {
		return fmt.Errorf("module %s must declare its Raft voter node IDs", name)
	}
	seen := map[string]bool{}
	for _, member := range append(append([]string(nil), module.Voters...), module.Nonvoters...) {
		if err := validID(member); err != nil || seen[member] {
			return fmt.Errorf("module %s has an invalid or duplicate Raft member %q", name, member)
		}
		seen[member] = true
	}
	return nil
}

func validateBackupModule(name string, module Module) error {
	if module.Placement != "" || module.Endpoint != "" || len(module.Voters) != 0 || len(module.Nonvoters) != 0 {
		return fmt.Errorf("module %s declares fields its kopia contract does not have", name)
	}
	if err := validID(module.Policy); err != nil {
		return fmt.Errorf("module %s must name one applied backup policy", name)
	}
	return nil
}

func validState(state string) error {
	if state != StateActive && state != StateRetired {
		return fmt.Errorf("state must be %q or %q", StateActive, StateRetired)
	}
	return nil
}

func validID(value string) error {
	if value == "" || value[0] == '-' || value[len(value)-1] == '-' {
		return errors.New("identity must be lower-case hyphenated text")
	}
	for _, char := range value {
		if char != '-' && (char < 'a' || char > 'z') && (char < '0' || char > '9') {
			return errors.New("identity must be lower-case hyphenated text")
		}
	}
	return nil
}

func validDNSName(value string) bool {
	if len(value) > 253 || !strings.Contains(value, ".") {
		return false
	}
	for _, label := range strings.Split(value, ".") {
		if len(label) > 63 || validID(label) != nil {
			return false
		}
	}
	return true
}

type Resource struct {
	Key                  string
	Kind                 string
	Name                 string
	Provider             string
	Contract             int
	State                string
	Placement            string
	Endpoint             string
	Voters               []string
	Nonvoters            []string
	Policy               string
	Proxmox              *ProxmoxHost
	RecoverySSH          *RecoverySSH
	RecoveryUserExecutor string
	Presence             string
	Runtime              *HostRuntime
	Executors            map[string]OneDevExecutor
	Workers              map[string]OneDevWorker
	// IntermittentTargets are the forge module's worker targets whose hosts
	// declare intermittent presence.
	IntermittentTargets map[string]bool
	// Hosts is the backup module's required fleet: the document's active
	// hosts declaring the backup capability.
	Hosts     []string
	Owned     map[string]string
	Immutable map[string]string
}

// rank orders resources by typed dependency: hosts precede every module, and
// the backup module follows the forge and secrets modules whose foundations
// it protects. Retirement runs this order in reverse.
func (r Resource) rank() int {
	switch {
	case r.Kind == "host":
		return 0
	case r.Provider == "kopia":
		return 2
	default:
		return 1
	}
}

type Binding struct {
	ProviderIdentity string
	State            string
}

type Snapshot struct {
	ProviderIdentity string
	// Absent is an authoritative readback that the exact provider identity
	// does not exist. Managed distinguishes an unbound object carrying the
	// adapter's deterministic owner marker from an external adoption candidate.
	Absent    bool
	Managed   bool
	Owned     map[string]string
	Observed  map[string]string
	Immutable map[string]string
	// DeferredImmutable names facts that cannot be read in the current provider
	// state. They are tolerated only for an already bound matching identity.
	DeferredImmutable []string
	// RecoverableImmutable names fields an adapter can finish converging on an
	// unbound object carrying its deterministic owner marker. This is only the
	// interrupted-create path; immutable drift on a bound or external object
	// remains blocked.
	RecoverableImmutable []string
	// DeferredOwned names owned fields that wait for an offline intermittent
	// host. Their differences are reported as deferred: neither corrected nor
	// verified, and the resource is not recorded as applied.
	DeferredOwned []string
	Prerequisites []string
}

type Adapter interface {
	Inspect(context.Context, Resource) (Snapshot, error)
	Apply(context.Context, Resource, []Change) error
	Retire(context.Context, Resource) error
	Activate(context.Context, Resource) error
	Purge(context.Context, Resource) error
}

type Change struct {
	Resource string
	Class    string
	Field    string
	Before   string
	After    string
	Action   string
}

type Plan struct {
	Changes []Change
	blocked bool
}

func (p Plan) Blocked() bool { return p.blocked }

func (p Plan) String() string {
	var lines []string
	for _, change := range p.Changes {
		switch change.Class {
		case "observed":
			lines = append(lines, fmt.Sprintf("%s observed %s=%s", change.Resource, change.Field, change.After))
		case "prerequisite":
			lines = append(lines, fmt.Sprintf("%s prerequisite %s [%s]", change.Resource, change.Field, change.Action))
		default:
			lines = append(lines, fmt.Sprintf("%s %s %s: %s -> %s [%s]", change.Resource,
				change.Class, change.Field, absent(change.Before), absent(change.After), change.Action))
		}
	}
	return strings.Join(lines, "\n")
}

func absent(value string) string {
	if value == "" {
		return "absent"
	}
	return value
}

// BuildPlan inspects every declared resource through its compiled provider adapter.
func BuildPlan(ctx context.Context, document Document, bindings map[string]Binding,
	adapters map[string]Adapter) (Plan, error) {
	resources := document.Resources()
	plan := Plan{}
	for _, resource := range resources {
		adapter := adapters[resource.Provider]
		if adapter == nil {
			return Plan{}, fmt.Errorf("no compiled adapter for %s", resource.Provider)
		}
		snapshot, err := adapter.Inspect(ctx, resource)
		if err != nil {
			return Plan{}, fmt.Errorf("inspect %s: %w", resource.Key, err)
		}
		for _, prerequisite := range snapshot.Prerequisites {
			plan.blocked = true
			plan.Changes = append(plan.Changes, Change{Resource: resource.Key, Class: "prerequisite",
				Field: prerequisite, Action: "required"})
		}
		if snapshot.ProviderIdentity == "" {
			continue
		}
		binding, bound := bindings[resource.Key]
		if snapshot.Absent {
			if bound {
				plan.blocked = true
				plan.Changes = append(plan.Changes, Change{Resource: resource.Key, Class: "prerequisite",
					Field:  "owned provider " + binding.ProviderIdentity + " is absent; replacement is not implemented",
					Action: "required"})
			} else if resource.State == StateActive {
				plan.Changes = append(plan.Changes, Change{Resource: resource.Key, Class: "lifecycle",
					Field: "provider_identity", After: snapshot.ProviderIdentity, Action: "create"})
			}
			for _, key := range sortedKeys(snapshot.Observed) {
				plan.Changes = append(plan.Changes, Change{Resource: resource.Key, Class: "observed",
					Field: key, After: snapshot.Observed[key], Action: "report"})
			}
			continue
		}
		if bound && binding.State == "purged" {
			if resource.State == StateActive {
				plan.blocked = true
				plan.Changes = append(plan.Changes, Change{Resource: resource.Key, Class: "immutable",
					Field: "state", Before: "purged", After: StateActive, Action: "blocked"})
			}
			for _, key := range sortedKeys(snapshot.Observed) {
				plan.Changes = append(plan.Changes, Change{Resource: resource.Key, Class: "observed",
					Field: key, After: snapshot.Observed[key], Action: "report"})
			}
			continue
		}
		if !bound {
			action := "adopt"
			if snapshot.Managed {
				action = "create"
			}
			plan.Changes = append(plan.Changes, Change{Resource: resource.Key, Class: "lifecycle",
				Field: "provider_identity", After: snapshot.ProviderIdentity, Action: action})
		} else if binding.ProviderIdentity != snapshot.ProviderIdentity {
			plan.blocked = true
			plan.Changes = append(plan.Changes, Change{Resource: resource.Key, Class: "immutable",
				Field: "provider_identity", Before: binding.ProviderIdentity,
				After: snapshot.ProviderIdentity, Action: "blocked"})
		}
		for _, key := range sortedKeys(resource.Owned) {
			if snapshot.Owned[key] != resource.Owned[key] {
				class, action := "owned", "correct"
				if containsString(snapshot.DeferredOwned, key) {
					class, action = "deferred", "defer"
				}
				plan.Changes = append(plan.Changes, Change{Resource: resource.Key, Class: class,
					Field: key, Before: snapshot.Owned[key], After: resource.Owned[key], Action: action})
			}
		}
		// Managed worker omission is explicit retirement intent in an accepted
		// forge document. Retiring credentials remain visible until all provider,
		// target and authority cleanup has converged.
		if resource.Provider == "onedev" {
			for _, key := range sortedKeys(snapshot.Owned) {
				if strings.HasPrefix(key, "retire_worker/") {
					plan.Changes = append(plan.Changes, Change{Resource: resource.Key, Class: "owned", Field: key, Before: snapshot.Owned[key], Action: "correct"})
				}
			}
		}
		for _, key := range sortedKeys(snapshot.Observed) {
			plan.Changes = append(plan.Changes, Change{Resource: resource.Key, Class: "observed",
				Field: key, After: snapshot.Observed[key], Action: "report"})
		}
		for _, key := range sortedKeys(resource.Immutable) {
			if snapshot.Immutable[key] != resource.Immutable[key] {
				if !bound && snapshot.Managed && containsString(snapshot.RecoverableImmutable, key) {
					plan.Changes = append(plan.Changes, Change{Resource: resource.Key, Class: "immutable",
						Field: key, Before: snapshot.Immutable[key], After: resource.Immutable[key], Action: "correct"})
					continue
				}
				if bound && binding.ProviderIdentity == snapshot.ProviderIdentity &&
					containsString(snapshot.DeferredImmutable, key) {
					continue
				}
				plan.blocked = true
				plan.Changes = append(plan.Changes, Change{Resource: resource.Key, Class: "immutable",
					Field: key, Before: snapshot.Immutable[key], After: resource.Immutable[key], Action: "blocked"})
			}
		}
		if bound && binding.State != resource.State {
			action := "retire"
			if resource.State == StateActive {
				action = "activate"
			}
			plan.Changes = append(plan.Changes, Change{Resource: resource.Key, Class: "lifecycle",
				Field: "state", Before: binding.State, After: resource.State, Action: action})
		}
	}
	return plan, nil
}

func (d Document) Resources() []Resource {
	resources := make([]Resource, 0, len(d.Hosts)+len(d.Modules))
	for name, host := range d.Hosts {
		resource := Resource{Key: "host/" + name, Kind: "host", Name: name,
			Provider: host.Provider, Contract: host.AdapterContract, State: host.State,
			Owned:     map[string]string{"capabilities": strings.Join(host.Capabilities, ",")},
			Immutable: map[string]string{"target_id": name}, Proxmox: host.Proxmox,
			RecoverySSH: host.RecoverySSH, RecoveryUserExecutor: host.RecoveryUserExecutor,
			Presence: host.Presence, Runtime: host.Runtime}
		// The adapters prepare only active hosts, so a retired host keeps its
		// recovery identity without demanding anything only Apply could restore:
		// the promoted runtime, swap, guest access, certificate or executor.
		active := host.State == StateActive
		if host.Runtime != nil && active {
			resource.Owned["runtime_sha256"] = host.Runtime.SHA256
		}
		if host.AdapterContract == 2 {
			resource.Immutable["recovery_endpoint"] = host.RecoverySSH.Endpoint
			resource.Immutable["recovery_user"] = host.RecoverySSH.User
			resource.Immutable["recovery_host_key_sha256"] = host.RecoverySSH.HostKeySHA256
		}
		if IsProxmoxProvider(host.Provider) {
			resource.Owned["power_state"] = ProxmoxRunning
			if active {
				resource.Owned["operator_access"] = "configured"
				if host.Proxmox.Disposition == "disposable" {
					resource.Owned["ssh_host_certificate"] = "wepwawet-online"
				}
			}
			resource.Immutable = proxmoxDesiredImmutable(resource)
		}
		if host.RecoveryUserExecutor != "" && active {
			resource.Owned["recovery_user_executor"] = host.RecoveryUserExecutor
		}
		if len(host.Capabilities) == 1 && host.Capabilities[0] == "onedev-worker" {
			resource.Owned["worker_prerequisites"] = "docker"
			if active && (host.AdapterContract == 2 || IsProxmoxProvider(host.Provider)) {
				resource.Owned["worker_swap"] = workerSwapDesired
			}
		}
		resources = append(resources, resource)
	}
	for name, module := range d.Modules {
		resource := Resource{Key: "module/" + name, Kind: "module", Name: name,
			Provider: module.Provider, Contract: module.AdapterContract, State: module.State,
			Placement: module.Placement, Endpoint: module.Endpoint,
			Voters: module.Voters, Nonvoters: module.Nonvoters, Policy: module.Policy,
			Executors: module.Executors, Workers: module.Workers,
			Owned: map[string]string{}}
		immutable := map[string]string{}
		if module.Provider != "onedev" && module.Placement != "" {
			immutable["placement"] = module.Placement
		}
		if module.Endpoint != "" {
			immutable["endpoint"] = module.Endpoint
		}
		resource.Immutable = immutable
		if module.Provider == "kopia" {
			resource.Hosts = d.backupHosts()
		}
		for executorName, executor := range module.Executors {
			field := "executor/" + executorName + "/"
			resource.Owned[field+"enabled"] = yesNo(module.State == StateActive && len(executor.Agents) > 0)
			if module.State == StateActive {
				resource.Owned[field+"agents"] = strings.Join(executor.Agents, ",")
				resource.Owned[field+"concurrency"] = strconv.Itoa(executor.Concurrency)
				resource.Owned[field+"run_options"] = executor.RunOptions
				if len(executor.Projects) > 0 {
					resource.Owned[field+"job_match"] = oneDevJobMatch(executor.Projects)
				}
			}
		}
		if module.Provider == "onedev" && module.State == StateActive {
			for workerName, worker := range module.Workers {
				resource.Owned["worker/"+workerName] = oneDevWorkerFingerprint(worker)
				if d.Hosts[worker.Target].Presence == PresenceIntermittent {
					if resource.IntermittentTargets == nil {
						resource.IntermittentTargets = map[string]bool{}
					}
					resource.IntermittentTargets[worker.Target] = true
				}
			}
		}
		resources = append(resources, resource)
	}
	sort.Slice(resources, func(i, j int) bool {
		if resources[i].rank() != resources[j].rank() {
			return resources[i].rank() < resources[j].rank()
		}
		return resources[i].Key < resources[j].Key
	})
	return resources
}

func oneDevWorkerFingerprint(worker OneDevWorker) string {
	return strings.Join([]string{worker.Target, target.OneDevWorkerServerURL(), worker.AgentImage, worker.EngineImage,
		worker.CacheMaxAge, strconv.FormatInt(worker.CacheHighWaterBytes, 10)}, "|")
}

func sortedKeys(values map[string]string) []string {
	keys := make([]string, 0, len(values))
	for key := range values {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	return keys
}

func containsString(values []string, target string) bool {
	for _, value := range values {
		if value == target {
			return true
		}
	}
	return false
}
