package machine_test

import (
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/nostreka/wepwawet/internal/machine"
	"github.com/nostreka/wepwawet/internal/store"
	"github.com/nostreka/wepwawet/internal/target"
)

// Catches: an already queued worker payload reading a registration secret and
// reviving an omitted or retirement-marked worker, while stranding its target lane.
func TestPollRefusesOmittedAndRetiringOneDevWorker(t *testing.T) {
	database, err := store.Open(filepath.Join(t.TempDir(), "state.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	if err := database.CreateTarget("birch", []string{"onedev-worker"}); err != nil {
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
	accept := func(sha, workers string) {
		t.Helper()
		detail := `{"Modules":{"forge":{"Provider":"onedev","State":"active","Workers":` + workers + `}}}`
		if _, err := database.AcceptPlatformRevision(repository.ID, strings.Repeat(sha, 40), "d"+sha, detail, []store.PlatformResource{{Kind: "module", Name: "forge", Provider: "onedev", Contract: 2, State: "active"}}); err != nil {
			t.Fatal(err)
		}
	}
	active := `{"birch":{"Target":"birch"}}`
	accept("1", active)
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
	fake := &fakeAuthority{}
	handler := machine.New(database, fake, slog.New(slog.DiscardHandler)).Handler()
	poll := func() *httptest.ResponseRecorder {
		t.Helper()
		request := targetRequest("birch")
		request.URL.RawQuery = "wait=0"
		recorder := httptest.NewRecorder()
		handler.ServeHTTP(recorder, request)
		return recorder
	}
	reconcilePayload := `{"name":"birch","secret":"onedev-worker-birch","version":2}`
	activeOperation, err := database.QueueOperationPayload("birch", target.OpOneDevWorkerReconcile, reconcilePayload)
	if err != nil {
		t.Fatal(err)
	}
	if response := poll(); response.Code != http.StatusOK || !strings.Contains(response.Body.String(), secretValue) || len(fake.reads) != 1 {
		t.Fatalf("active worker delivery changed: HTTP %d reads=%v", response.Code, fake.reads)
	}
	if err := database.CompleteStepForTarget("birch", activeOperation.ID, "execute", store.StatusSucceeded, `{}`); err != nil {
		t.Fatal(err)
	}
	fake.reads = nil
	assertBlocked := func() {
		t.Helper()
		op, err := database.QueueOperationPayload("birch", target.OpOneDevWorkerReconcile, reconcilePayload)
		if err != nil {
			t.Fatal(err)
		}
		recorder := poll()
		if recorder.Code != http.StatusNoContent || len(fake.reads) != 0 {
			t.Fatalf("stale worker read authority: HTTP %d reads=%v", recorder.Code, fake.reads)
		}
		failed, err := database.OperationByID(op.ID)
		if err != nil || failed.Status != store.StatusFailed {
			t.Fatalf("stale operation stranded target lane: %+v %v", failed, err)
		}
	}
	accept("2", `{}`)
	assertBlocked()
	if _, err := database.BeginOneDevWorkerRetirement("birch"); err != nil {
		t.Fatal(err)
	}
	accept("3", active)
	assertBlocked()
	accept("4", `{}`)
	retirementPayload, _ := json.Marshal(target.OneDevWorkerRetirementStep{Target: "birch", Name: "birch", TokenID: 6, Secret: "onedev-worker-birch", Version: 2})
	retirementOperation, err := database.QueueOneDevWorkerRetirement("birch", string(retirementPayload))
	if err != nil {
		t.Fatal(err)
	}
	if response := poll(); response.Code != http.StatusOK || !strings.Contains(response.Body.String(), secretValue) || len(fake.reads) != 1 {
		t.Fatalf("exact accepted retirement failed to materialize: HTTP %d reads=%v", response.Code, fake.reads)
	}
	storedOperation, err := database.OperationByID(retirementOperation.ID)
	if err != nil || strings.Contains(storedOperation.Step.Payload, secretValue) {
		t.Fatalf("retirement persisted delivered token: %+v %v", storedOperation, err)
	}
	if err := database.CompleteStepForTarget("birch", retirementOperation.ID, "execute", store.StatusSucceeded, `{"retired":true,"target":"birch","worker":"birch","token_id":6}`); err != nil {
		t.Fatal(err)
	}
	fake.reads = nil
	// A worker-shaped payload alone does not authorize credential delivery:
	// the operation must be the exact persisted retirement checkpoint.
	unrecorded, err := database.QueueOperationPayload("birch", target.OpOneDevWorkerRetire, string(retirementPayload))
	if err != nil {
		t.Fatal(err)
	}
	if response := poll(); response.Code != http.StatusNoContent || len(fake.reads) != 0 {
		t.Fatalf("unrecorded retirement read authority: HTTP %d reads=%v", response.Code, fake.reads)
	}
	if failed, err := database.OperationByID(unrecorded.ID); err != nil || failed.Status != store.StatusFailed {
		t.Fatalf("unrecorded retirement stranded target lane: %+v %v", failed, err)
	}
}
