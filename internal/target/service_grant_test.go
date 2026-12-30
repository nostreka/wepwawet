package target

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/nostreka/wepwawet/internal/instance"
	"gopkg.in/yaml.v3"
)

// Catches: a crash-looping provider whose Docker sandbox disappeared blocking
// the Compose pass that would replace it with its fresh database credential.
func TestPrepareServiceGrantDefersMissingProviderSandbox(t *testing.T) {
	message := "Error response from daemon: network sandbox for container deadbeef not found"
	if !containerNetworkSandboxUnavailable(message) {
		t.Fatal("Docker's missing-sandbox response was not classified")
	}
	if containerNetworkSandboxUnavailable("Error response from daemon: network grant not found") {
		t.Fatal("an unrelated Docker response was classified as a missing sandbox")
	}
	sandboxErr := errors.New("unavailable")
	wrapped := errors.Join(errContainerNetworkSandboxUnavailable, sandboxErr)
	if !shouldDeferProviderAttachment(true, wrapped) {
		t.Fatal("the pre-Compose pass did not defer a missing provider sandbox")
	}
	if shouldDeferProviderAttachment(false, wrapped) {
		t.Fatal("the final grant pass deferred a missing provider sandbox")
	}
	if shouldDeferProviderAttachment(true, errors.New("network denied")) {
		t.Fatal("an unrelated provider attachment failure was deferred")
	}
	bundle := Bundle{ServiceGrants: []ServiceGrant{{
		DesiredPresent: true, Locality: "target", Side: ServiceGrantSideBoth, ProxyHealth: "pending-provider",
	}}}
	if !hasPendingServiceGrantProvider(bundle) {
		t.Fatal("a target-local provider was not scheduled for final reconciliation")
	}
}

// Catches: a unit whose every service grant is desired-retired rendering a
// bare top-level `networks:` that Compose rejects as "networks must be a
// mapping", blocking activation of the replacement revision.
func TestRetiredServiceGrantsRenderValidOverride(t *testing.T) {
	unitDir := t.TempDir()
	bundle := Bundle{
		Deployment: "nostreka-browser", Unit: "alder", Target: "alder", DesiredSHA: "revision",
		Document: "services:\n  browser:\n    image: example.invalid/browser\n",
		Services: []Service{{Name: "browser"}},
		ServiceGrants: []ServiceGrant{{
			ID: "sg-22222222222222222222222222222222", DesiredPresent: false,
			Locality: "target", Side: ServiceGrantSideBoth, Protocol: "h2c",
			ProducerDeployment: "nostreka-browser", ProducerUnit: "alder", ProducerService: "browser",
			ConsumerDeployment: "runtime", ConsumerUnit: "jamie", ConsumerService: "runtime",
		}},
	}
	if err := writeUnitFiles(unitDir, bundle, "nostreka-browser--alder", nil, nil, nil, ""); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(filepath.Join(unitDir, "override.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	var override map[string]any
	if err := yaml.Unmarshal(raw, &override); err != nil {
		t.Fatalf("override yaml: %v\n%s", err, raw)
	}
	if networks, ok := override["networks"]; ok {
		if _, mapping := networks.(map[string]any); !mapping {
			t.Fatalf("top-level networks is not a mapping:\n%s", raw)
		}
	}
}

type failingServiceGrantIssuer struct{}

func (failingServiceGrantIssuer) SignGrant(context.Context, string, string, string) (SignedGrantLeaf, error) {
	return SignedGrantLeaf{}, errors.New("signing unavailable")
}

// Catches: a transient signing failure leaving the server leaf directory
// inaccessible either to the target daemon on retry or Envoy's CA watcher.
func TestFailedGrantIssuanceLeavesManagedDirectoryRetryable(t *testing.T) {
	root := t.TempDir()
	_, err := ensureGrantLeaf(context.Background(), failingServiceGrantIssuer{}, root,
		"sg-0123456789abcdef0123456789abcdef", "server", os.Geteuid())
	if err == nil {
		t.Fatal("grant issuance unexpectedly succeeded")
	}
	info, err := os.Stat(filepath.Join(root, "server"))
	if err != nil {
		t.Fatal(err)
	}
	if got := info.Mode().Perm(); got != 0o755 {
		t.Fatalf("leaf directory mode = %o, want 755", got)
	}
}

// Catches: an h2c grant losing its exact mTLS identity, caller headers,
// WebSocket support, HTTP/2 upstream policy, or isolated three-network shape.
func TestRenderHTTPServiceGrant(t *testing.T) {
	grant := ServiceGrant{
		ID: "sg-0123456789abcdef0123456789abcdef", DesiredPresent: true,
		Locality: "target", Side: ServiceGrantSideBoth,
		Protocol: "h2c", Capabilities: []string{"sessions.write", "sessions.read"},
		ProducerDeployment: "memory", ProducerUnit: "one", ProducerService: "api", ProducerPort: 19741,
		ConsumerDeployment: "runtime", ConsumerUnit: "one", ConsumerService: "agent",
		ConsumerAlias: "memory", EgressHost: ServiceGrantEgressHost("sg-0123456789abcdef0123456789abcdef"),
	}
	compose := renderGrantCompose(grant)
	envoy := renderGrantEnvoy(grant)
	for name, body := range map[string]string{"compose": compose, "envoy": envoy} {
		var parsed any
		if err := yaml.Unmarshal([]byte(body), &parsed); err != nil {
			t.Fatalf("%s yaml: %v\n%s", name, err, body)
		}
	}
	for _, want := range []string{
		"--verify-uri=spiffe://wepwawet.example.net/grant/" + grant.ID + "/server",
		"match_typed_subject_alt_names:", "spiffe://wepwawet.example.net/grant/" + grant.ID + "/client",
		"upgrade_type: websocket", "http2_protocol_options: {}", "X-Wepwawet-Caller",
		"dns_lookup_family: V4_ONLY",
		`value: "runtime/one/agent"`, `value: "sessions.read,sessions.write"`,
	} {
		if !strings.Contains(compose+envoy, want) {
			t.Errorf("generated proxy configuration does not contain %q", want)
		}
	}
	for _, network := range []string{
		serviceGrantConsumerNetwork(grant.ID), serviceGrantTransportNetwork(grant.ID), serviceGrantProviderNetwork(grant.ID),
	} {
		if !strings.Contains(compose, "name: "+network) {
			t.Errorf("compose does not declare isolated network %s", network)
		}
	}
}

// Catches: a TCP grant regressing to direct application reachability, an HTTP
// ingress, or a tunnel that accepts any client identity.
func TestRenderTCPServiceGrant(t *testing.T) {
	grant := ServiceGrant{
		ID: "sg-fedcba9876543210fedcba9876543210", DesiredPresent: true,
		Locality: "target", Side: ServiceGrantSideBoth,
		Protocol: "tcp", ProducerDeployment: "queue", ProducerUnit: "one",
		ProducerService: "broker", ProducerPort: 4222,
		ConsumerDeployment: "worker", ConsumerUnit: "one", ConsumerService: "jobs",
		ConsumerAlias: "queue", EgressHost: ServiceGrantEgressHost("sg-fedcba9876543210fedcba9876543210"),
	}
	compose := renderGrantCompose(grant)
	var parsed any
	if err := yaml.Unmarshal([]byte(compose), &parsed); err != nil {
		t.Fatalf("compose yaml: %v\n%s", err, compose)
	}
	for _, want := range []string{
		"- server", "--target=broker:4222", "--unsafe-target",
		"--allow-uri=spiffe://wepwawet.example.net/grant/" + grant.ID + "/client",
		"--verify-uri=spiffe://wepwawet.example.net/grant/" + grant.ID + "/server",
	} {
		if !strings.Contains(compose, want) {
			t.Errorf("generated TCP proxy configuration does not contain %q", want)
		}
	}
	for _, absent := range []string{instance.Current().ServiceGrantEnvoyImage, "X-Wepwawet-Caller", "Capabilities"} {
		if strings.Contains(compose, absent) {
			t.Errorf("generated TCP proxy configuration unexpectedly contains %q", absent)
		}
	}
}

// Catches: fleet provider and consumer payloads accidentally recreating a
// shared Docker network or disagreeing on the Tailnet-only transport endpoint.
func TestRenderFleetServiceGrantSides(t *testing.T) {
	base := ServiceGrant{
		ID: "sg-11111111111111111111111111111111", DesiredPresent: true,
		Locality: "fleet", Protocol: "tcp", ProducerDeployment: "queue",
		ProducerUnit: "one", ProducerService: "broker", ProducerPort: 4222,
		ConsumerDeployment: "worker", ConsumerUnit: "one", ConsumerService: "jobs",
		ConsumerAlias: "queue", EgressHost: ServiceGrantEgressHost("sg-11111111111111111111111111111111"),
		TransportHost: "100.99.0.10", TransportPort: 15443,
	}
	provider := base
	provider.Side = ServiceGrantSideProvider
	consumer := base
	consumer.Side = ServiceGrantSideConsumer
	providerCompose, consumerCompose := renderGrantCompose(provider), renderGrantCompose(consumer)
	for name, body := range map[string]string{"provider": providerCompose, "consumer": consumerCompose} {
		var parsed any
		if err := yaml.Unmarshal([]byte(body), &parsed); err != nil {
			t.Fatalf("%s yaml: %v\n%s", name, err, body)
		}
	}
	if !strings.Contains(providerCompose, `"100.99.0.10:15443:8443"`) || strings.Contains(providerCompose, "egress:") {
		t.Fatalf("provider does not own exactly the Tailnet ingress:\n%s", providerCompose)
	}
	if !strings.Contains(consumerCompose, "--target=100.99.0.10:15443") || strings.Contains(consumerCompose, "ingress:") {
		t.Fatalf("consumer does not own exactly the remote egress:\n%s", consumerCompose)
	}
	if !strings.Contains(providerCompose, serviceGrantTransportNetwork(base.ID)) ||
		strings.Contains(consumerCompose, serviceGrantProviderNetwork(base.ID)) {
		t.Fatal("fleet sides do not keep transport and provider reachability separate")
	}
}

func writeLocalServiceGrant(t *testing.T, stateDir, id string, files ...string) string {
	t.Helper()
	dir := filepath.Join(stateDir, "grants", id)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	for name, body := range map[string]string{"protocol": "tcp\n", "side": ServiceGrantSideBoth + "\n"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	for _, name := range files {
		if err := os.WriteFile(filepath.Join(dir, name), nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

type grantRecoveryRuntime struct {
	states  map[string]string
	started []string
}

func (r *grantRecoveryRuntime) Inspect(project, service string) (UnitState, error) {
	state := r.states[project+"/"+service]
	return UnitState{Present: state != "", Status: state}, nil
}

func (r *grantRecoveryRuntime) StartServiceGrant(_, project string) error {
	r.started = append(r.started, project)
	return nil
}

// Catches: a desired grant's proxy staying stopped after a host reboot, or
// recovery reviving a grant whose revocation failed halfway.
func TestRecoverServiceGrantProxiesStartsOnlyStoppedDesiredGrants(t *testing.T) {
	stateDir := t.TempDir()
	journal, err := OpenJournal(filepath.Join(stateDir, "journal.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer journal.Close()
	var grants []ServiceGrant
	runtime := &grantRecoveryRuntime{states: map[string]string{}}
	for id, states := range map[string][2]string{
		"sg-rebooted":   {"exited", "running"},
		"sg-healthy":    {"running", "running"},
		"sg-restarting": {"restarting", "running"},
		"sg-revoking":   {"running", "exited"},
		"sg-unapplied":  {"", ""},
		"sg-revoked":    {"", ""},
	} {
		dir := writeLocalServiceGrant(t, stateDir, id, "compose.yaml")
		if id != "sg-unapplied" {
			health := "egress=running,ingress=running"
			if id == "sg-revoked" {
				health = "revoked"
			}
			grants = append(grants, ServiceGrant{ID: id, Side: ServiceGrantSideBoth, IngressGeneration: 1,
				EgressGeneration: 1, ProxyHealth: health})
		}
		if id == "sg-revoking" {
			if err := markServiceGrantWithdrawn(dir); err != nil {
				t.Fatal(err)
			}
		}
		runtime.states[ServiceGrantProject(id)+"/egress"] = states[0]
		runtime.states[ServiceGrantProject(id)+"/ingress"] = states[1]
	}
	if _, _, err := journal.Receive("op", "execute", OpActivate); err != nil {
		t.Fatal(err)
	}
	result, err := json.Marshal(map[string]any{"service_grants": serviceGrantReceipt(grants)})
	if err != nil {
		t.Fatal(err)
	}
	if err := journal.Finish("op", "execute", statusSucceeded, string(result)); err != nil {
		t.Fatal(err)
	}
	recovered, err := recoverServiceGrantProxies(journal, runtime, stateDir)
	if err != nil {
		t.Fatal(err)
	}
	if len(recovered) != 1 || recovered[0] != "sg-rebooted" ||
		len(runtime.started) != 1 || runtime.started[0] != ServiceGrantProject("sg-rebooted") {
		t.Fatalf("recovered %v, started %v; want only the stopped desired grant", recovered, runtime.started)
	}
}

type grantReloadRuntime struct {
	ServiceGrantRuntime
	fail    bool
	signals []string
}

func (r *grantReloadRuntime) SignalServiceGrantProxy(project, side string) error {
	if r.fail {
		return errors.New("container is not running")
	}
	r.signals = append(r.signals, project+"/"+side)
	return nil
}

// Catches: one grant's failed renewal leaving the grants after it unrenewed,
// or a proxy reload that failed after its leaf was written never being retried.
func TestServiceGrantRenewalAttemptsEveryGrantAndRetriesReload(t *testing.T) {
	stateDir := t.TempDir()
	ids := []string{"sg-first", "sg-second"}
	for _, id := range ids {
		writeLocalServiceGrant(t, stateDir, id, "client.reload-pending")
	}
	runtime := &grantReloadRuntime{fail: true}
	err := RenewServiceGrantLeaves(context.Background(), runtime, failingServiceGrantIssuer{}, stateDir)
	for _, id := range ids {
		if err == nil || !strings.Contains(err.Error(), "service grant "+id+" ") {
			t.Fatalf("renewal did not attempt %s after an earlier failure: %v", id, err)
		}
	}
	runtime.fail = false
	_ = RenewServiceGrantLeaves(context.Background(), runtime, failingServiceGrantIssuer{}, stateDir)
	if len(runtime.signals) != 2 {
		t.Fatalf("pending reloads were not retried: %v", runtime.signals)
	}
	for _, id := range ids {
		if _, err := os.Stat(grantReloadMarker(filepath.Join(stateDir, "grants", id), "client")); !os.IsNotExist(err) {
			t.Fatalf("%s reload marker outlived its successful reload: %v", id, err)
		}
	}
}
