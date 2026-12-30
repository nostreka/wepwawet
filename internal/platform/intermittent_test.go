package platform

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/nostreka/wepwawet/internal/forge"
	"github.com/nostreka/wepwawet/internal/providerfacts"
	"github.com/nostreka/wepwawet/internal/store"
	"github.com/nostreka/wepwawet/internal/target"
	"golang.org/x/crypto/ssh"
)

// unreachableHostLane is a powered-off host: its SSH recovery lane never answers.
type unreachableHostLane struct{ *fakeHostLane }

func (l unreachableHostLane) Inspect(context.Context, Resource) (HostLaneState, error) {
	l.inspectCalls++
	return HostLaneState{}, errors.New("dial tcp 192.0.2.20:22: connect: no route to host")
}

// Catches: a powered-off intermittent worker turning a runtime promotion or a
// worker image change into an SSH prerequisite or a worker correction that
// blocks or wedges the whole platform apply, that relaxation reaching a host
// that does not declare intermittent presence, or a retired host demanding the
// runtime and swap its adapter never applies (failing apply readback).
func TestOfflineIntermittentHostDefersInsteadOfBlocking(t *testing.T) {
	dir := t.TempDir()
	database, err := store.Open(filepath.Join(dir, "wepwawet.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	binary := filepath.Join(dir, "wepwawet")
	if err := os.WriteFile(binary, []byte("promoted runtime"), 0o755); err != nil {
		t.Fatal(err)
	}
	promoted := sha256.Sum256([]byte("promoted runtime"))
	fingerprint := "SHA256:" + base64.RawStdEncoding.EncodeToString(make([]byte, 32))
	raw := fmt.Sprintf(`version: 1
instance: nostreka
hosts:
  dogwood:
    provider: prepared-ubuntu
    adapter_contract: 1
    state: active
    capabilities: [compose]
  elder-ci:
    provider: prepared-ubuntu
    adapter_contract: 2
    state: active
    capabilities: [onedev-worker]
    presence: intermittent
    recovery_ssh:
      endpoint: 192.0.2.20:22
      user: recovery
      host_key_sha256: %s
modules:
  forge:
    provider: onedev
    adapter_contract: 3
    state: active
    placement: dogwood
    endpoint: git.example.com
    executors:
      linux:
        agents: [elder-ci]
        concurrency: 2
        run_options: --dns 100.64.0.8
    workers:
      elder-ci:
        target: elder-ci
        agent_image: 1dev/agent@sha256:%s
        engine_image: docker:dind@sha256:%s
        cache_max_age: 168h
        cache_high_water_bytes: 10737418240
`, fingerprint, strings.Repeat("b", 64), strings.Repeat("c", 64))

	// Both hosts reported once; then elder-ci was powered off while running the
	// previous Wepwawet runtime and worker agent image.
	for _, host := range []struct{ id, version, capability string }{
		{"dogwood", "24.04", "compose"}, {"elder-ci", "26.04", "onedev-worker"},
	} {
		if err := database.CreateTarget(host.id, []string{host.capability}); err != nil {
			t.Fatal(err)
		}
		if err := database.MarkEnrolled(host.id, "serial", time.Now().Add(30*24*time.Hour).Format(time.RFC3339)); err != nil {
			t.Fatal(err)
		}
		if err := database.TouchTarget(host.id, "ubuntu", host.version, "amd64", "", "", providerfacts.Facts{
			OneDevWorker: providerfacts.OneDevWorker{
				DockerReady: true, Ready: host.id == "elder-ci", ServerURL: target.OneDevWorkerServerURL(),
				AgentImage:  "1dev/agent@sha256:" + strings.Repeat("a", 64),
				EngineImage: "docker:dind@sha256:" + strings.Repeat("c", 64), CacheMaxAge: "168h",
				CacheHighWaterBytes: 10737418240,
			},
		}); err != nil {
			t.Fatal(err)
		}
	}
	if err := database.RecordHostPreparation(store.HostPreparation{TargetID: "elder-ci",
		RecoveryEndpoint: "192.0.2.20:22", RecoveryUser: "recovery", RecoveryHostKey: fingerprint,
		RuntimeSHA256: strings.Repeat("d", 64)}); err != nil {
		t.Fatal(err)
	}

	provider := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.URL.Path != "/~api/settings/job-executors" {
			http.NotFound(w, r)
			return
		}
		json.NewEncoder(w).Encode([]map[string]any{{"@type": "RemoteDockerExecutor", "name": "linux",
			"agentQuery": `"Name" is "elder-ci"`, "concurrency": float64(2), "runOptions": "--dns 100.64.0.8"}})
	}))
	defer provider.Close()
	operator := forge.New(provider.URL, "worker", "token")
	operator.HTTP = provider.Client()
	forgeKey := testSSHSigner(t)
	forgeSSH, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer forgeSSH.Close()
	go func() {
		config := &ssh.ServerConfig{NoClientAuth: true}
		config.AddHostKey(forgeKey)
		for {
			connection, err := forgeSSH.Accept()
			if err != nil {
				return
			}
			if session, _, _, err := ssh.NewServerConn(connection, config); err == nil {
				session.Close()
			}
			connection.Close()
		}
	}()
	later := func() time.Time { return time.Now().Add(time.Hour) }
	lane := unreachableHostLane{&fakeHostLane{database: database}}
	caFile := filepath.Join(dir, "ca.pem")
	if err := os.WriteFile(caFile, []byte("root"), 0o644); err != nil {
		t.Fatal(err)
	}
	adapters := map[string]Adapter{
		"prepared-ubuntu": TargetAdapter{Store: database, Lane: lane, Now: later, Runtime: RuntimeMaterial{
			BinaryPath: binary, CAFile: caFile, API: "https://wepwawet.example:9443", ServerName: "wepwawet.example",
		}},
		"onedev": OneDevAdapter{Store: database, Operator: operator, Now: later,
			Version: func(context.Context) (string, error) { return "16.5.4", nil },
			Dial: func(ctx context.Context, _ string) (net.Conn, error) {
				return (&net.Dialer{}).DialContext(ctx, "tcp", forgeSSH.Addr().String())
			}},
	}
	bindings := map[string]Binding{
		"host/dogwood":  {ProviderIdentity: "target/dogwood", State: StateActive},
		"host/elder-ci": {ProviderIdentity: "target/elder-ci/ssh/" + fingerprint, State: StateActive},
		"module/forge":  {ProviderIdentity: ssh.FingerprintSHA256(forgeKey.PublicKey()), State: StateActive},
	}
	plan := func(raw string) Plan {
		t.Helper()
		document, err := Parse([]byte(raw), "nostreka")
		if err != nil {
			t.Fatal(err)
		}
		plan, err := BuildPlan(context.Background(), document.WithHostRuntime(hex.EncodeToString(promoted[:])),
			bindings, adapters)
		if err != nil {
			t.Fatal(err)
		}
		return plan
	}

	intermittent := plan(raw)
	classes := map[string]string{}
	for _, change := range intermittent.Changes {
		classes[change.Resource+" "+change.Field] = change.Class
	}
	if intermittent.Blocked() || lane.inspectCalls != 0 ||
		classes["host/elder-ci runtime_sha256"] != "deferred" ||
		classes["host/elder-ci worker_swap"] != "deferred" ||
		classes["host/elder-ci target_health"] != "observed" ||
		classes["module/forge worker/elder-ci"] != "deferred" {
		t.Fatalf("offline intermittent host plan (ssh inspections=%d):\n%s", lane.inspectCalls, intermittent)
	}

	strict := plan(strings.Replace(raw, "    presence: intermittent\n", "", 1))
	if !strict.Blocked() || lane.inspectCalls == 0 {
		t.Fatalf("strict host without a heartbeat stopped blocking on its SSH lane:\n%s", strict)
	}
	for _, change := range strict.Changes {
		if change.Class == "deferred" {
			t.Fatalf("strict host deferred %s:\n%s", change.Field, strict)
		}
	}

	// A retired host is never prepared, so it must not demand the promoted
	// runtime or worker swap while still up, nor need SSH once powered off.
	retired := strings.NewReplacer("    state: active\n    capabilities: [onedev-worker]\n",
		"    state: retired\n    capabilities: [onedev-worker]\n", "agents: [elder-ci]", "agents: []").Replace(raw)
	retired = retired[:strings.Index(retired, "    workers:\n")] + "    workers: {}\n"
	for _, now := range []func() time.Time{time.Now, later} {
		adapter := adapters["prepared-ubuntu"].(TargetAdapter)
		adapter.Now = now
		adapters["prepared-ubuntu"] = adapter
		lane.inspectCalls = 0
		for _, change := range plan(retired).Changes {
			if change.Resource == "host/elder-ci" && change.Class != "observed" &&
				(change.Class != "lifecycle" || change.Action != "retire") {
				t.Fatalf("retired host planned %s %s:\n%s", change.Class, change.Field, plan(retired))
			}
		}
		if lane.inspectCalls != 0 {
			t.Fatalf("retired host needed %d SSH inspection(s)", lane.inspectCalls)
		}
	}
}
