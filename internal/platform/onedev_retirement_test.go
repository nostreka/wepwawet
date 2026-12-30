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

func workerRetirementStore(t *testing.T) (*store.Store, string) {
	t.Helper()
	database, err := store.Open(filepath.Join(t.TempDir(), "state.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { database.Close() })
	if err := database.CreateTarget("birch", []string{"onedev-worker"}); err != nil {
		t.Fatal(err)
	}
	if err := database.CreateTarget("dogwood", []string{"onedev-worker"}); err != nil {
		t.Fatal(err)
	}
	if err := database.InitializePlatform("nostreka"); err != nil {
		t.Fatal(err)
	}
	repository, err := database.BindRepository(store.Binding{Forge: "onedev", ProjectPath: "platform", ProjectID: 7, DefaultBranch: "main", TokenID: "t", TokenVerifier: "v", TokenAuthority: "a"})
	if err != nil {
		t.Fatal(err)
	}
	if err := database.BindPlatformRepository(repository.ID); err != nil {
		t.Fatal(err)
	}
	sha := strings.Repeat("2", 40)
	if _, err := database.AcceptPlatformRevision(repository.ID, sha, "d", `{"Modules":{"forge":{"Provider":"onedev","State":"active","Workers":{"dogwood":{"Target":"dogwood"}}}}}`,
		[]store.PlatformResource{{Kind: "module", Name: "forge", Provider: "onedev", Contract: 2, State: "active"}}); err != nil {
		t.Fatal(err)
	}
	if err := database.BeginOneDevWorkerCredential("birch", "birch", "onedev-worker-birch", 5); err != nil {
		t.Fatal(err)
	}
	if err := database.RecordOneDevWorkerToken("birch", 6); err != nil {
		t.Fatal(err)
	}
	if err := database.RecordOneDevWorkerGeneration("birch", 2); err != nil {
		t.Fatal(err)
	}
	if err := database.RecordPlatformSecret("onedev-worker-birch", 2); err != nil {
		t.Fatal(err)
	}
	if err := database.BeginOneDevWorkerCredential("dogwood", "dogwood", "onedev-worker-dogwood", 7); err != nil {
		t.Fatal(err)
	}
	if err := database.RecordOneDevWorkerToken("dogwood", 8); err != nil {
		t.Fatal(err)
	}
	if err := database.RecordOneDevWorkerGeneration("dogwood", 2); err != nil {
		t.Fatal(err)
	}
	return database, sha
}

// Catches: switching the executor and retiring its last working agent while
// a registered successor with a matching engine is reconnecting.
func TestOneDevRetirementWaitsForReconnectingSuccessor(t *testing.T) {
	database, _ := workerRetirementStore(t)
	successor := OneDevWorker{Target: "dogwood", AgentImage: "agent", EngineImage: "engine", CacheMaxAge: "168h", CacheHighWaterBytes: 1000}
	if err := database.ActivateOneDevWorkerCredential("dogwood"); err != nil {
		t.Fatal(err)
	}
	if err := database.TouchTarget("dogwood", "linux", "", "amd64", "", "", providerfacts.Facts{OneDevWorker: providerfacts.OneDevWorker{
		Ready: true, ServerURL: target.OneDevWorkerServerURL(), AgentImage: successor.AgentImage, EngineImage: successor.EngineImage,
		CacheMaxAge: successor.CacheMaxAge, CacheHighWaterBytes: successor.CacheHighWaterBytes}}); err != nil {
		t.Fatal(err)
	}
	var online, paused atomic.Bool
	var posts atomic.Int32
	provider := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/~api/settings/job-executors":
			if r.Method == http.MethodPost {
				posts.Add(1)
				w.WriteHeader(http.StatusNoContent)
				return
			}
			json.NewEncoder(w).Encode([]map[string]any{{"@type": "RemoteDockerExecutor", "name": "linux", "agentQuery": oneDevAgentQuery([]string{"birch"})}})
		case "/~api/agent-tokens/8/agent":
			json.NewEncoder(w).Encode(forge.Agent{ID: 8, Name: "dogwood", Online: online.Load(), Paused: paused.Load()})
		case "/~api/agents":
			json.NewEncoder(w).Encode([]forge.Agent{{ID: 4, Name: "birch", Online: true}})
		case "/~api/agent-tokens/6/agent":
			json.NewEncoder(w).Encode(forge.Agent{ID: 4, Name: "birch", Online: true})
		default:
			http.NotFound(w, r)
		}
	}))
	defer provider.Close()
	adapter := OneDevAdapter{Store: database, Operator: forge.New(provider.URL, "worker", "test"), Authority: &authority.Client{}}
	resource := Resource{State: StateActive, Workers: map[string]OneDevWorker{"dogwood": successor}, Executors: map[string]OneDevExecutor{"linux": {Agents: []string{"dogwood"}}}}
	changes := []Change{{Class: "owned", Field: "retire_worker/birch"}, {Class: "owned", Field: "executor/linux/agents"}}
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	if err := adapter.Apply(ctx, resource, changes); err == nil || !strings.Contains(err.Error(), "online") || posts.Load() != 0 {
		t.Errorf("offline successor: posts=%d err=%v", posts.Load(), err)
	}
	// A stale plan may also ask to reconcile the already matching engine.
	stale := append(changes, Change{Class: "owned", Field: "worker/dogwood"})
	if err := adapter.Apply(ctx, resource, stale); err == nil || !strings.Contains(err.Error(), "online") || posts.Load() != 0 {
		t.Fatalf("stale plan: posts=%d err=%v", posts.Load(), err)
	}
	if _, err := database.OneDevWorkerRetirementOf("birch"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("premature retirement: %v", err)
	}
	online.Store(true)
	paused.Store(true)
	if err := adapter.Apply(ctx, resource, changes); err == nil || !strings.Contains(err.Error(), "unpaused") || posts.Load() != 0 {
		t.Fatalf("paused successor: posts=%d err=%v", posts.Load(), err)
	}
	paused.Store(false)
	if err := adapter.Apply(ctx, resource, changes); err == nil || !strings.Contains(err.Error(), "click Pause") || posts.Load() != 1 {
		t.Fatalf("online successor: posts=%d err=%v", posts.Load(), err)
	}
	if _, err := database.LatestOperation("dogwood"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("unexpected successor operation: %v", err)
	}
}

// Catches: retirement stopping active work, mistaking denied reads for a drain,
// blocking cleanup after UI Remove (OneDev 17 answers a removed agent ID with
// HTTP 400 and its deleted token's agent read as 204), treating any other
// HTTP 400 or a null token list as removal, clearing credentials
// before authority cleanup, or pausing an old worker before its declared
// successor is selected.
func TestOneDevWorkerRetirementDrainsAndResumes(t *testing.T) {
	database, sha := workerRetirementStore(t)
	var paused, online, removed, otherMissing, tokenListNull, running, workspace, denied, nullList, authorityFailure atomic.Bool
	online.Store(true)
	var wrongName atomic.Bool
	var providerMutations, authorityDeletes atomic.Int32
	var agentlessRevoked atomic.Bool
	var successorOnline atomic.Bool
	var executorPosts atomic.Int32
	provider := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		username, password, ok := r.BasicAuth()
		if !ok || username != "worker-operator" || password != "test-operator" {
			http.Error(w, "denied", 403)
			return
		}
		if r.Method == http.MethodDelete && r.URL.Path == "/~api/agent-tokens/7" {
			providerMutations.Add(1)
			agentlessRevoked.Store(true)
			w.WriteHeader(http.StatusNoContent)
			return
		}
		if r.Method == http.MethodPost && r.URL.Path == "/~api/settings/job-executors" {
			var executors []map[string]any
			if json.NewDecoder(r.Body).Decode(&executors) != nil || len(executors) != 1 ||
				executors[0]["agentQuery"] != `"Name" is "dogwood"` || executors[0]["enabled"] != true || !successorOnline.Load() {
				http.Error(w, "successor must be ready before executor selection", 400)
				return
			}
			executorPosts.Add(1)
			w.WriteHeader(http.StatusNoContent)
			return
		}
		if r.Method != http.MethodGet {
			providerMutations.Add(1)
			http.Error(w, "unexpected mutation", 500)
			return
		}
		name := "birch"
		if wrongName.Load() {
			name = "other"
		}
		agent := map[string]any{"id": 4, "name": name, "online": online.Load(), "paused": paused.Load()}
		switch r.URL.Path {
		case "/~api/settings/job-executors":
			json.NewEncoder(w).Encode([]map[string]any{{"@type": "RemoteDockerExecutor", "name": "linux", "enabled": true,
				"agentQuery": `"Name" is "birch"`, "concurrency": 2, "runOptions": "--dns 100.64.0.8"}})
		case "/~api/agent-tokens/8/agent":
			if !successorOnline.Load() {
				w.Write([]byte("null"))
				return
			}
			json.NewEncoder(w).Encode(map[string]any{"id": 8, "name": "dogwood", "online": successorOnline.Load()})
		case "/~api/agent-tokens":
			if tokenListNull.Load() {
				w.Write([]byte("null"))
				return
			}
			// OneDev 17 deletes the token with Remove; IDs are value-free here.
			tokens := []map[string]int{{"id": 8}}
			if !removed.Load() {
				tokens = append(tokens, map[string]int{"id": 6})
			}
			if !agentlessRevoked.Load() {
				tokens = append(tokens, map[string]int{"id": 7})
			}
			json.NewEncoder(w).Encode(tokens)
		case "/~api/agent-tokens/7/agent":
			// OneDev answers an agentless or deleted token with 204, never 404.
			w.WriteHeader(http.StatusNoContent)
		case "/~api/agent-tokens/6/agent":
			if removed.Load() {
				w.WriteHeader(http.StatusNoContent)
			} else {
				json.NewEncoder(w).Encode(agent)
			}
		case "/~api/agents/4":
			if otherMissing.Load() {
				http.Error(w, "No row with the given identifier exists for entity [io.onedev.server.model.Agent with id '5']", http.StatusBadRequest)
			} else if removed.Load() {
				http.Error(w, "No row with the given identifier exists for entity [io.onedev.server.model.Agent with id '4']", http.StatusBadRequest)
			} else {
				json.NewEncoder(w).Encode(agent)
			}
		case "/~api/agents":
			query := r.URL.Query().Get("query")
			if query != `"Name" is "birch"` && query != `"Name" is "sequoia"` {
				http.Error(w, "incorrect agent identity query", 400)
				return
			}
			rows := []any{}
			if !removed.Load() {
				rows = append(rows, agent)
			}
			json.NewEncoder(w).Encode(rows)
		case "/~api/builds", "/~api/workspaces":
			query := r.URL.Query().Get("query")
			prefix := ""
			if r.URL.Path == "/~api/builds" {
				prefix = "running and "
			}
			if (query != prefix+`ran on "birch"` && query != prefix+`ran on "sequoia"`) ||
				r.URL.Query().Get("offset") != "0" || r.URL.Query().Get("count") != "2" {
				http.Error(w, "incorrect worker drain query", 400)
				return
			}
			// OneDev 16.5.4 resolves RanOnCriteria through the current agent
			// registration; removed and never-registered names are errors.
			if removed.Load() || strings.Contains(query, `"sequoia"`) {
				http.Error(w, "No agent with name", http.StatusBadRequest)
				return
			}
			if denied.Load() {
				http.Error(w, "denied", 403)
				return
			}
			if nullList.Load() {
				w.Write([]byte("null"))
				return
			}
			rows := []any{}
			if (r.URL.Path == "/~api/builds" && running.Load()) || (r.URL.Path == "/~api/workspaces" && workspace.Load()) {
				rows = append(rows, map[string]int{"id": 99})
			}
			json.NewEncoder(w).Encode(rows)
		default:
			http.NotFound(w, r)
		}
	}))
	defer provider.Close()
	bao := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/auth/approle/login" {
			json.NewEncoder(w).Encode(map[string]any{"auth": map[string]any{"client_token": "test", "lease_duration": 300}})
			return
		}
		if r.Method == http.MethodDelete && (r.URL.Path == "/v1/kv/metadata/wepwawet/global/onedev-worker-birch" ||
			r.URL.Path == "/v1/kv/metadata/wepwawet/global/onedev-worker-sequoia") {
			authorityDeletes.Add(1)
			if authorityFailure.Load() {
				http.Error(w, "unavailable", 503)
			} else {
				w.WriteHeader(http.StatusNoContent)
			}
			return
		}
		http.NotFound(w, r)
	}))
	defer bao.Close()
	operator := forge.New(provider.URL, "worker-operator", "test-operator")
	operator.HTTP = provider.Client()
	secrets := authority.New(bao.URL, "role", "secret")
	secrets.HTTP = bao.Client()
	adapter := OneDevAdapter{Store: database, Operator: operator, Authority: secrets}
	successor := OneDevWorker{Target: "dogwood", AgentImage: "agent-image", EngineImage: "engine-image", CacheMaxAge: "168h", CacheHighWaterBytes: 1000}
	resource := Resource{State: StateActive, Workers: map[string]OneDevWorker{"dogwood": successor}, Executors: map[string]OneDevExecutor{"linux": {Agents: []string{"dogwood"}, Concurrency: 2, RunOptions: "--dns 100.64.0.8"}}}
	retire := func() error { return adapter.retireWorker(context.Background(), resource, "birch") }
	emptyPool := resource
	emptyPool.Workers = map[string]OneDevWorker{}
	emptyPool.Executors = map[string]OneDevExecutor{"linux": {Agents: []string{}, Concurrency: 2, RunOptions: "--dns 100.64.0.8"}}
	if err := adapter.Apply(context.Background(), emptyPool, []Change{{Class: "owned", Field: "retire_worker/birch"}, {Class: "owned", Field: "executor/linux/enabled"}}); err == nil || !strings.Contains(err.Error(), "click Pause") || !strings.Contains(err.Error(), sha) {
		t.Fatalf("missing bounded pause handoff: %v", err)
	}
	if executorPosts.Load() != 0 {
		t.Fatal("empty pool disabled its executor before the final retirement")
	}
	applyCtx, cancelApply := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancelApply()
	successorErr := make(chan error, 1)
	go func() {
		successorErr <- adapter.Apply(applyCtx, resource, []Change{{Class: "owned", Field: "retire_worker/birch"},
			{Class: "owned", Field: "executor/linux/agents"}, {Class: "owned", Field: "worker/dogwood"}})
	}()
	var successorStep store.Step
	for successorStep.OperationID == "" {
		step, err := database.ClaimNextStep("dogwood")
		if err == nil {
			successorStep = step
			break
		} else if !errors.Is(err, store.ErrNotFound) {
			t.Fatal(err)
		}
		select {
		case err := <-successorErr:
			t.Fatalf("retirement handoff preceded successor preparation: %v", err)
		case <-applyCtx.Done():
			t.Fatal("successor reconciliation was not queued")
		case <-time.After(time.Millisecond):
		}
	}
	if successorStep.Type != target.OpOneDevWorkerReconcile {
		t.Fatalf("unexpected successor operation: %s", successorStep.Type)
	}
	if err := database.TouchTarget("dogwood", "linux", "", "amd64", "", "", providerfacts.Facts{OneDevWorker: providerfacts.OneDevWorker{
		Ready: true, ServerURL: target.OneDevWorkerServerURL(), AgentImage: successor.AgentImage, EngineImage: successor.EngineImage,
		CacheMaxAge: successor.CacheMaxAge, CacheHighWaterBytes: successor.CacheHighWaterBytes}}); err != nil {
		t.Fatal(err)
	}
	successorOnline.Store(true)
	if err := database.CompleteStepForTarget("dogwood", successorStep.OperationID, successorStep.StepKey, store.StatusSucceeded, `{}`); err != nil {
		t.Fatal(err)
	}
	if err := <-successorErr; err == nil || !strings.Contains(err.Error(), "click Pause") || executorPosts.Load() != 1 {
		t.Fatalf("successor was not selected before the retirement handoff: executor posts=%d err=%v", executorPosts.Load(), err)
	}
	paused.Store(true)
	for _, check := range []struct {
		flag *atomic.Bool
		want string
	}{{&running, "running builds"}, {&workspace, "workspaces"}, {&denied, "HTTP 403"}, {&nullList, "null list"}, {&wrongName, "different OneDev worker"}} {
		check.flag.Store(true)
		if err := retire(); err == nil || !strings.Contains(err.Error(), check.want) {
			t.Fatalf("unsafe drain for %s: %v", check.want, err)
		}
		check.flag.Store(false)
		checkpoint, err := database.OneDevWorkerRetirementOf("birch")
		if err != nil || checkpoint.RuntimeOperationID != "" {
			t.Fatalf("blocked drain queued cleanup: %+v %v", checkpoint, err)
		}
	}
	errCh := make(chan error, 1)
	go func() { errCh <- retire() }()
	deadline := time.After(5 * time.Second)
	var runtimeID string
	for runtimeID == "" {
		checkpoint, err := database.OneDevWorkerRetirementOf("birch")
		if err != nil {
			t.Fatal(err)
		}
		runtimeID = checkpoint.RuntimeOperationID
		if runtimeID != "" {
			break
		}
		select {
		case err := <-errCh:
			t.Fatalf("retirement stopped before target operation: %v", err)
		case <-deadline:
			t.Fatal("retirement did not queue runtime cleanup")
		case <-time.After(time.Millisecond):
		}
	}
	if _, err := database.ClaimNextStep("birch"); err != nil {
		t.Fatal(err)
	}
	online.Store(false)
	if err := database.CompleteStepForTarget("birch", runtimeID, "execute", store.StatusSucceeded, `{"retired":true,"target":"birch","worker":"birch","token_id":6}`); err != nil {
		t.Fatal(err)
	}
	if err := <-errCh; err == nil || !strings.Contains(err.Error(), "click Remove") || !strings.Contains(err.Error(), provider.URL+"/~administration/agents/birch") || !strings.Contains(err.Error(), sha) {
		t.Fatalf("missing exact removal handoff: %v", err)
	}
	if authorityDeletes.Load() != 0 || providerMutations.Load() != 0 {
		t.Fatal("handoff revoked credentials before registration removal")
	}
	removed.Store(true)
	otherMissing.Store(true)
	if err := retire(); err == nil || !strings.Contains(err.Error(), "HTTP 400") || authorityDeletes.Load() != 0 {
		t.Fatalf("unrelated HTTP 400 was treated as removal: %v", err)
	}
	otherMissing.Store(false)
	tokenListNull.Store(true)
	if err := retire(); err == nil || !strings.Contains(err.Error(), "not an array") || authorityDeletes.Load() != 0 {
		t.Fatalf("null token list proved token absence: %v", err)
	}
	tokenListNull.Store(false)
	authorityFailure.Store(true)
	if err := retire(); err == nil {
		t.Fatal("failed authority cleanup cleared credentials")
	}
	if _, err := database.OneDevWorkerCredentialOf("birch"); err != nil {
		t.Fatalf("credential lost before cleanup: %v", err)
	}
	authorityFailure.Store(false)
	if err := retire(); err != nil {
		t.Fatal(err)
	}
	checkpoint, err := database.OneDevWorkerRetirementOf("birch")
	if err != nil || !checkpoint.Completed || checkpoint.RuntimeOperationID != runtimeID {
		t.Fatalf("retirement did not converge on original runtime operation: %+v %v", checkpoint, err)
	}
	if _, err := database.OneDevWorkerCredentialOf("birch"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("credential not cleared: %v", err)
	}
	if err := adapter.reconcileWorker(context.Background(), "birch", OneDevWorker{Target: "birch"}); !errors.Is(err, store.ErrOneDevWorkerRetired) {
		t.Fatalf("retirement revived worker: %v", err)
	}
	// An issued token that never registered has the supported REST revoke
	// path. An interrupted authority adoption still needs metadata destruction
	// even when the store never recorded its generation.
	if err := database.CreateTarget("sequoia", []string{"onedev-worker"}); err != nil {
		t.Fatal(err)
	}
	if err := database.BeginOneDevWorkerCredential("sequoia", "sequoia", "onedev-worker-sequoia", 6); err != nil {
		t.Fatal(err)
	}
	if err := database.RecordOneDevWorkerToken("sequoia", 7); err != nil {
		t.Fatal(err)
	}
	deletesBefore := authorityDeletes.Load()
	go func() { errCh <- adapter.retireWorker(context.Background(), resource, "sequoia") }()
	deadline = time.After(5 * time.Second)
	var agentlessOperation string
	for agentlessOperation == "" {
		checkpoint, err := database.OneDevWorkerRetirementOf("sequoia")
		if err == nil {
			agentlessOperation = checkpoint.RuntimeOperationID
		}
		if agentlessOperation != "" {
			break
		}
		select {
		case err := <-errCh:
			t.Fatalf("agentless retirement stopped before cleanup: %v", err)
		case <-deadline:
			t.Fatal("agentless retirement did not queue runtime cleanup")
		case <-time.After(time.Millisecond):
		}
	}
	if _, err := database.ClaimNextStep("sequoia"); err != nil {
		t.Fatal(err)
	}
	if err := database.CompleteStepForTarget("sequoia", agentlessOperation, "execute", store.StatusSucceeded,
		`{"retired":true,"target":"sequoia","worker":"sequoia","token_id":7}`); err != nil {
		t.Fatal(err)
	}
	if err := <-errCh; err != nil {
		t.Fatal(err)
	}
	if !agentlessRevoked.Load() || authorityDeletes.Load() != deletesBefore+1 {
		t.Fatal("agentless retirement retained its token or unrecorded authority generation")
	}
}

// Catches: an accepted omission producing no executable retirement change, or
// retiring the final worker accidentally enabling an unrestricted executor.
func TestOneDevOmissionPlansRetirementWithoutWorkerState(t *testing.T) {
	document, err := Parse([]byte(`version: 1
instance: nostreka
hosts:
  dogwood:
    provider: prepared-ubuntu
    adapter_contract: 1
    state: active
    capabilities: [compose]
modules:
  forge:
    provider: onedev
    adapter_contract: 3
    state: active
    placement: dogwood
    endpoint: git.example.com
    executors:
      linux:
        agents: []
        concurrency: 2
        run_options: --dns 100.64.0.8
    workers: {}
`), "nostreka")
	if err != nil {
		t.Fatalf("final worker omission was rejected: %v", err)
	}
	plan, err := BuildPlan(context.Background(), document, map[string]Binding{"module/forge": {ProviderIdentity: "forge", State: StateActive}},
		map[string]Adapter{"prepared-ubuntu": fixedAdapter{snapshot: Snapshot{ProviderIdentity: "host"}},
			"onedev": fixedAdapter{snapshot: Snapshot{ProviderIdentity: "forge", Owned: map[string]string{"executor/linux/enabled": "no", "executor/linux/agents": "", "executor/linux/concurrency": "0", "executor/linux/run_options": "", "retire_worker/birch": "6"}}}})
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, change := range plan.Changes {
		if change.Field == "retire_worker/birch" {
			found = true
		}
	}
	if !found || document.Resources()[1].Owned["executor/linux/enabled"] != "no" {
		t.Fatalf("omission plan lost retirement or enabled empty pool: %s", plan.String())
	}
}
