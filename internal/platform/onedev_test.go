package platform

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nostreka/wepwawet/internal/authority"
	"github.com/nostreka/wepwawet/internal/forge"
	"github.com/nostreka/wepwawet/internal/providerfacts"
	"github.com/nostreka/wepwawet/internal/store"
	"github.com/nostreka/wepwawet/internal/target"
)

// Catches: a transient readiness failure or agent reconnect, or a real worker
// update, queuing destructive engine replacement before Pause and a proved drain.
func TestOneDevWorkerReconciliationRequiresDrain(t *testing.T) {
	for _, scenario := range []struct {
		name, blocked                      string
		online, paused, running, workspace bool
		replacing, provisioned             bool
		readyProvisioning, matching, drift bool
	}{
		{name: "readiness timeout", online: true, blocked: "click Pause"},
		{name: "agent reconnect", blocked: "click Pause"},
		{name: "paused running build", paused: true, running: true, blocked: "running builds"},
		{name: "paused workspace", paused: true, workspace: true, blocked: "workspaces"},
		{name: "drained update", online: true, paused: true},
		{name: "paused reconnect", paused: true, matching: true},
		{name: "offline engine update", paused: true, drift: true},
		{name: "first replacement installation", replacing: true},
		{name: "replacement reconnect after installation", replacing: true, provisioned: true, blocked: "click Pause"},
		{name: "replacement already online", replacing: true, online: true, blocked: "click Pause"},
		{name: "completed provisioning readback", online: true, readyProvisioning: true},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			database, err := store.Open(filepath.Join(t.TempDir(), "state.db"))
			if err != nil {
				t.Fatal(err)
			}
			defer database.Close()
			for _, err := range []error{
				database.CreateTarget("birch", []string{"onedev-worker"}),
				database.BeginOneDevWorkerCredential("birch", "birch", "onedev-worker-birch", 5),
				database.RecordOneDevWorkerToken("birch", 6),
				database.RecordOneDevWorkerGeneration("birch", 1),
				database.ActivateOneDevWorkerCredential("birch"),
			} {
				if err != nil {
					t.Fatal(err)
				}
			}
			worker := OneDevWorker{Target: "birch", AgentImage: "agent-image", EngineImage: "new-engine-image",
				CacheMaxAge: "168h", CacheHighWaterBytes: 1000}
			if scenario.readyProvisioning {
				if err := database.RecordOneDevWorkerToken("birch", 6); err != nil {
					t.Fatal(err)
				}
			}
			if scenario.readyProvisioning || scenario.matching || scenario.drift {
				engine := worker.EngineImage
				if scenario.drift {
					engine = "old-engine-image"
				}
				if err := database.TouchTarget("birch", "linux", "", "amd64", "", "", providerfacts.Facts{OneDevWorker: providerfacts.OneDevWorker{
					Ready: true, ServerURL: target.OneDevWorkerServerURL(), AgentImage: worker.AgentImage, EngineImage: engine,
					CacheMaxAge: worker.CacheMaxAge, CacheHighWaterBytes: worker.CacheHighWaterBytes}}); err != nil {
					t.Fatal(err)
				}
			}
			var priorOperationID string
			if scenario.replacing {
				if err := database.RequestHostReplacement("host/birch", "oak"); err != nil {
					t.Fatal(err)
				}
				if err := database.AdvanceHostReplacement("host/birch", store.HostReplacementRequested, store.HostReplacementRecreating); err != nil {
					t.Fatal(err)
				}
				if scenario.provisioned {
					if err := database.MarkEnrolled("birch", "new-vm", "2030-01-01T00:00:00Z"); err != nil {
						t.Fatal(err)
					}
				}
				if err := database.RecordPlatformSecret("onedev-worker-birch", 1); err != nil {
					t.Fatal(err)
				}
				operation, err := database.QueueOperationPayload("birch", target.OpOneDevWorkerReconcile, `{"secret":"onedev-worker-birch","version":1}`)
				if err != nil {
					t.Fatal(err)
				}
				priorOperationID = operation.ID
				step, err := database.ClaimNextStep("birch")
				if err != nil {
					t.Fatal(err)
				}
				if err := database.CompleteStepForTarget("birch", step.OperationID, step.StepKey, store.StatusSucceeded, `{}`); err != nil {
					t.Fatal(err)
				}
				if !scenario.provisioned {
					// The store compares both times by the millisecond, and an
					// enrollment in the operation's own one counts as provisioned.
					time.Sleep(2 * time.Millisecond)
					if err := database.MarkEnrolled("birch", "new-vm", "2030-01-01T00:00:00Z"); err != nil {
						t.Fatal(err)
					}
				}
			}
			var ready atomic.Bool
			provider := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/~api/agent-tokens/6/agent":
					json.NewEncoder(w).Encode(forge.Agent{ID: 4, Name: "birch", Online: scenario.online || ready.Load(), Paused: scenario.paused})
				case "/~api/builds", "/~api/workspaces":
					want := `ran on "birch"`
					blocked := scenario.workspace
					if r.URL.Path == "/~api/builds" {
						want = "running and " + want
						blocked = scenario.running
					}
					if r.URL.Query().Get("query") != want {
						http.Error(w, "wrong drain query", 400)
						return
					}
					rows := []forge.Agent{}
					if blocked {
						rows = append(rows, forge.Agent{ID: 457})
					}
					json.NewEncoder(w).Encode(rows)
				default:
					http.NotFound(w, r)
				}
			}))
			defer provider.Close()
			operator := forge.New(provider.URL, "worker", "token")
			operator.HTTP = provider.Client()
			adapter := OneDevAdapter{Store: database, Operator: operator, Authority: &authority.Client{}}
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			result := make(chan error, 1)
			go func() {
				result <- adapter.Apply(ctx, Resource{State: StateActive, Workers: map[string]OneDevWorker{"birch": worker}},
					[]Change{{Class: "owned", Field: "worker/birch", Action: "correct"}})
			}()
			if scenario.readyProvisioning || scenario.matching {
				if err := <-result; err != nil {
					t.Fatal(err)
				}
				credential, err := database.OneDevWorkerCredentialOf("birch")
				if err != nil || credential.State != store.OneDevWorkerActive {
					t.Fatalf("completed install not activated: %+v, %v", credential, err)
				}
				if operation, err := database.LatestOperation("birch"); !errors.Is(err, store.ErrNotFound) {
					t.Fatalf("completed install queued replacement: %+v, %v", operation, err)
				}
				return
			}
			if scenario.blocked != "" {
				if err := <-result; err == nil || !strings.Contains(err.Error(), scenario.blocked) {
					t.Errorf("reconcile = %v, want %s", err, scenario.blocked)
				}
				operation, err := database.LatestOperation("birch")
				if priorOperationID == "" && !errors.Is(err, store.ErrNotFound) || priorOperationID != "" && (err != nil || operation.ID != priorOperationID) {
					t.Fatalf("undrained worker queued destructive operation: %+v, %v", operation, err)
				}
				return
			}
			var step store.Step
			for step.OperationID == "" {
				step, err = database.ClaimNextStep("birch")
				if err == nil {
					break
				}
				if !errors.Is(err, store.ErrNotFound) {
					t.Fatal(err)
				}
				select {
				case err := <-result:
					t.Fatalf("drained update stopped before dispatch: %v", err)
				case <-ctx.Done():
					t.Fatal("drained update was not dispatched")
				case <-time.After(time.Millisecond):
				}
			}
			var payload target.OneDevWorkerStep
			if step.Type != target.OpOneDevWorkerReconcile || json.Unmarshal([]byte(step.Payload), &payload) != nil || payload.EngineImage != worker.EngineImage {
				t.Fatalf("wrong drained update: %+v", step)
			}
			if err := database.TouchTarget("birch", "linux", "", "amd64", "", "", providerfacts.Facts{OneDevWorker: providerfacts.OneDevWorker{
				Ready: true, ServerURL: target.OneDevWorkerServerURL(), AgentImage: worker.AgentImage, EngineImage: worker.EngineImage,
				CacheMaxAge: worker.CacheMaxAge, CacheHighWaterBytes: worker.CacheHighWaterBytes}}); err != nil {
				t.Fatal(err)
			}
			ready.Store(true)
			if err := database.CompleteStepForTarget("birch", step.OperationID, step.StepKey, store.StatusSucceeded, `{}`); err != nil {
				t.Fatal(err)
			}
			if err := <-result; err != nil {
				t.Fatal(err)
			}
		})
	}
}

// Catches: changing the managed selections replacing or rewriting the
// independent macOS executor in OneDev's global settings list, one agent's
// membership in two named executors collapsing into one, or a missing declared
// executor not being created from linux's settings right after it.
func TestOneDevExecutorReconcilePreservesOtherExecutors(t *testing.T) {
	current := []map[string]any{
		{"@type": "RemoteDockerExecutor", "name": "linux", "agentQuery": `"Name" is "alder"`,
			"concurrency": float64(1), "runOptions": "--mount old", "mountDockerSock": false},
		{"@type": "RemoteShellExecutor", "name": "macos", "agentQuery": `"Name" is "juniper"`,
			"concurrency": float64(1), "shell": "zsh"},
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/~api/settings/job-executors":
			json.NewEncoder(w).Encode(current)
		case r.Method == http.MethodPost && r.URL.Path == "/~api/settings/job-executors":
			if err := json.NewDecoder(r.Body).Decode(&current); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			w.WriteHeader(http.StatusNoContent)
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()
	client := forge.New(server.URL, "worker", "token")
	client.HTTP = server.Client()
	adapter := OneDevAdapter{Operator: client}
	resource := Resource{State: StateActive, Executors: map[string]OneDevExecutor{
		"linux": {Agents: []string{"alder", "birch", "elder-ci"}, Concurrency: 2,
			RunOptions: "--dns 100.64.0.8 --dns 100.64.0.24"},
		"linux-large": {Agents: []string{"elder-ci"}, Concurrency: 1, RunOptions: "--dns 100.64.0.8"},
	}}
	if err := adapter.reconcileExecutors(context.Background(), resource, true, nil); err != nil {
		t.Fatal(err)
	}
	if len(current) != 3 || current[2]["name"] != "macos" || current[2]["shell"] != "zsh" {
		t.Fatalf("independent executor changed: %#v", current)
	}
	if current[0]["agentQuery"] != `"Name" is "alder" or "Name" is "birch" or "Name" is "elder-ci"` ||
		current[0]["enabled"] != true ||
		current[0]["concurrency"] != float64(2) ||
		current[0]["runOptions"] != "--dns 100.64.0.8 --dns 100.64.0.24" ||
		current[1]["name"] != "linux-large" || current[1]["@type"] != "RemoteDockerExecutor" ||
		current[1]["mountDockerSock"] != false ||
		current[1]["agentQuery"] != `"Name" is "elder-ci"` || current[1]["enabled"] != true ||
		current[1]["concurrency"] != float64(1) || current[1]["runOptions"] != "--dns 100.64.0.8" {
		t.Fatalf("named executor reconciliation wrong: %#v", current)
	}
	resource.Executors["linux-large"] = OneDevExecutor{Concurrency: 1, RunOptions: "--dns 100.64.0.8"}
	if err := adapter.reconcileExecutors(context.Background(), resource, true, nil); err != nil {
		t.Fatal(err)
	}
	if len(current) != 3 || current[1]["name"] != "linux-large" || current[1]["enabled"] != false ||
		current[0]["enabled"] != true || current[2]["name"] != "macos" || current[2]["shell"] != "zsh" {
		t.Fatalf("emptied executor remained enabled or changed another executor: %#v", current)
	}
}

// Catches: a declared project allowlist not reaching OneDev, a new executor
// inheriting linux's wider filter, or a later run undoing it.
func TestOneDevExecutorProjectsRestrictApplicableJobs(t *testing.T) {
	want := `"Project" is "nostreka/**" or "Project" is "platform/**"`
	current := []map[string]any{{"@type": "RemoteDockerExecutor", "name": "linux", "jobMatch": nil}}
	writes := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			writes++
			if err := json.NewDecoder(r.Body).Decode(&current); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
			}
			return
		}
		json.NewEncoder(w).Encode(current)
	}))
	defer server.Close()
	client := forge.New(server.URL, "worker", "token")
	client.HTTP = server.Client()
	adapter := OneDevAdapter{Operator: client}
	declared := OneDevExecutor{Agents: []string{"birch"}, Concurrency: 1, RunOptions: "--dns 100.64.0.8",
		Projects: []string{"nostreka", "platform"}}
	resource := Resource{State: StateActive, Executors: map[string]OneDevExecutor{"linux": declared, "linux-large": declared}}
	for range 2 {
		if err := adapter.reconcileExecutors(context.Background(), resource, true, nil); err != nil {
			t.Fatal(err)
		}
		if len(current) != 2 || current[0]["jobMatch"] != want || current[1]["jobMatch"] != want {
			t.Fatalf("project allowlist not applied: %#v", current)
		}
	}
	declared.Projects = nil
	resource.Executors = map[string]OneDevExecutor{"linux": declared}
	if err := adapter.reconcileExecutors(context.Background(), resource, true, nil); err != nil {
		t.Fatal(err)
	}
	if writes != 3 || current[0]["jobMatch"] != want {
		t.Fatalf("an undeclared allowlist changed the filter: %#v", current)
	}
}

// Catches: a server crash after OneDev created an agent token causing retry to
// adopt an unrelated token or mint a second token over an ambiguous first.
func TestOneDevTokenCreateStopsAtDurableBoundary(t *testing.T) {
	var creates atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/~api/agent-tokens":
			json.NewEncoder(w).Encode([]map[string]any{{"id": 10, "value": "ignored"}, {"id": 11, "value": "ignored"}})
		case r.Method == http.MethodGet && r.URL.Path == "/~api/agent-tokens/11/agent":
			w.Write([]byte("null"))
		case r.Method == http.MethodPost && r.URL.Path == "/~api/agent-tokens":
			creates.Add(1)
			json.NewEncoder(w).Encode(12)
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()
	client := forge.New(server.URL, "worker", "token")
	client.HTTP = server.Client()
	adapter := OneDevAdapter{Operator: client}
	tokenID, err := adapter.resumeOneDevTokenCreate(context.Background(), store.OneDevWorkerCredential{
		WorkerName: "birch", TokenFloorID: 10,
	})
	if err == nil || !strings.Contains(err.Error(), "unbound token IDs [11]") {
		t.Fatalf("ambiguous create was accepted: token=%d err=%v", tokenID, err)
	}
	if tokenID != 0 || creates.Load() != 0 {
		t.Fatalf("resume token=%d creates=%d", tokenID, creates.Load())
	}
}

// Catches: the first worker credential persisting its create boundary and then
// returning the stale not-found lookup instead of issuing the OneDev token.
func TestOneDevWorkerFirstCredentialContinuesPastCreateBoundary(t *testing.T) {
	var creates atomic.Int32
	forgeServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/~api/agent-tokens":
			json.NewEncoder(w).Encode([]map[string]any{})
		case r.Method == http.MethodPost && r.URL.Path == "/~api/agent-tokens":
			creates.Add(1)
			json.NewEncoder(w).Encode(6)
		case r.Method == http.MethodGet && r.URL.Path == "/~api/agent-tokens/6":
			json.NewEncoder(w).Encode(map[string]string{"value": "worker-token"})
		default:
			http.NotFound(w, r)
		}
	}))
	defer forgeServer.Close()
	authorityServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/v1/auth/approle/login":
			json.NewEncoder(w).Encode(map[string]any{"auth": map[string]any{
				"client_token": "test", "lease_duration": 300,
			}})
		case r.Method == http.MethodGet && r.URL.Path == "/v1/kv/data/wepwawet/global/onedev-worker-birch":
			http.NotFound(w, r)
		case r.Method == http.MethodPost && r.URL.Path == "/v1/kv/data/wepwawet/global/onedev-worker-birch":
			json.NewEncoder(w).Encode(map[string]any{"data": map[string]int{"version": 1}})
		default:
			http.NotFound(w, r)
		}
	}))
	defer authorityServer.Close()

	database, err := store.Open(filepath.Join(t.TempDir(), "wepwawet.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	if err := database.CreateTarget("birch", []string{"onedev-worker"}); err != nil {
		t.Fatal(err)
	}
	operator := forge.New(forgeServer.URL, "worker", "token")
	operator.HTTP = forgeServer.Client()
	secrets := authority.New(authorityServer.URL, "role", "secret")
	secrets.HTTP = authorityServer.Client()
	adapter := OneDevAdapter{Store: database, Operator: operator, Authority: secrets}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	errCh := make(chan error, 1)
	go func() {
		errCh <- adapter.reconcileWorker(ctx, "birch", OneDevWorker{
			Target: "birch", AgentImage: "1dev/agent@sha256:" + strings.Repeat("a", 64),
			EngineImage: "docker:dind@sha256:" + strings.Repeat("b", 64),
			CacheMaxAge: "168h", CacheHighWaterBytes: 53687091200,
		})
	}()
	deadline := time.After(5 * time.Second)
	for {
		credential, lookupErr := database.OneDevWorkerCredentialOf("birch")
		if lookupErr == nil && credential.AuthorityVersion == 1 {
			cancel()
			break
		}
		select {
		case err = <-errCh:
			t.Fatalf("reconcile stopped before persisting authority generation: %v", err)
		case <-deadline:
			t.Fatal("timed out waiting for authority generation")
		case <-time.After(time.Millisecond):
		}
	}
	err = <-errCh
	if err == nil || errors.Is(err, store.ErrNotFound) {
		t.Fatalf("first credential stopped at stale lookup: %v", err)
	}
	credential, err := database.OneDevWorkerCredentialOf("birch")
	if err != nil {
		t.Fatal(err)
	}
	if creates.Load() != 1 || credential.ForgeTokenID != 6 || credential.AuthorityVersion != 1 {
		t.Fatalf("creates=%d credential=%+v", creates.Load(), credential)
	}
}

// Catches: routine disposable-host replacement revoking the durable OneDev
// registration instead of handing it to the successor VM.
func TestOneDevWorkerReplacementPreservesRegistration(t *testing.T) {
	var deletes atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/~api/agent-tokens/6/agent":
			json.NewEncoder(w).Encode(map[string]any{"id": 4, "name": "birch", "online": false})
		case r.Method == http.MethodDelete && r.URL.Path == "/~api/agent-tokens/6":
			deletes.Add(1)
			w.WriteHeader(http.StatusNoContent)
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()

	database, err := store.Open(filepath.Join(t.TempDir(), "wepwawet.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	if err := database.CreateTarget("birch", []string{"onedev-worker"}); err != nil {
		t.Fatal(err)
	}
	if err := database.BeginOneDevWorkerCredential("birch", "birch", "onedev-worker-birch", 5); err != nil {
		t.Fatal(err)
	}
	if err := database.RecordOneDevWorkerToken("birch", 6); err != nil {
		t.Fatal(err)
	}

	operator := forge.New(server.URL, "worker", "token")
	operator.HTTP = server.Client()
	adapter := OneDevAdapter{Store: database, Operator: operator}
	if err := adapter.RequireWorkerOffline(context.Background(), "birch"); err != nil {
		t.Fatal(err)
	}
	if deletes.Load() != 0 {
		t.Fatalf("replacement deleted OneDev registration %d time(s)", deletes.Load())
	}
}
