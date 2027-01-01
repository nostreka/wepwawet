package server_test

import (
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/nostreka/wepwawet/internal/authority"
	"github.com/nostreka/wepwawet/internal/infra"
	"github.com/nostreka/wepwawet/internal/server"
	"github.com/nostreka/wepwawet/internal/store"
)

type checkFixture struct {
	t       *testing.T
	db      *store.Store
	handler http.Handler
	catalog infra.Catalog
}

func newCheckFixture(t *testing.T) *checkFixture {
	t.Helper()
	t.Setenv(infra.EnvController, "hickory")
	t.Setenv(infra.EnvOperator, "jamie")
	db, err := store.Open(filepath.Join(t.TempDir(), "control.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	if err := db.CreateTarget("hickory", nil); err != nil {
		t.Fatal(err)
	}
	if err := db.CreateExecutor("hickory", "jamie", store.KindUserLinux, "jamie", []string{store.CapabilityHostApplication}); err != nil {
		t.Fatal(err)
	}
	password := []store.SecretDeclaration{{SecretID: "checks", Scope: store.ScopeDeployment, State: store.SecretActive}}
	for i, revision := range []store.RevisionInput{
		{Installations: []store.Installation{{Name: "hickory", Application: "nosop", Release: "nosop", TargetID: "hickory", ExecutorID: "jamie", State: store.InstallationActive}}},
		{Secrets: password}, {Secrets: password},
	} {
		name := []string{"nostreka-nosop", "panel", "portal"}[i]
		repository, err := db.BindRepository(store.Binding{Forge: "onedev", ProjectID: int64(i + 1), ProjectPath: "example/" + name, DefaultBranch: "main",
			TokenID: name, TokenVerifier: "fixture", TokenAuthority: name})
		if err != nil {
			t.Fatal(err)
		}
		attached, err := db.AttachDeployment(repository.ID, name)
		if err != nil {
			t.Fatal(err)
		}
		revision.DeploymentID, revision.CommitSHA, revision.DocumentSHA, revision.Detail = attached.DeploymentID, name, "doc", "{}"
		if _, _, err := db.AcceptRevision(revision, nil); err != nil {
			t.Fatal(err)
		}
	}
	vault := &fakeAuthority{values: map[string]string{
		authority.SecretPath("panel", "checks", ""):  "panel-credential",
		authority.SecretPath("portal", "checks", ""): "portal-credential",
	}}
	f := &checkFixture{t: t, db: db, handler: server.New(db, nil, vault, slog.New(slog.DiscardHandler)).Handler()}
	f.publish("a")
	if err := db.GrantCheck("panel", "checks", "disk-health", "verify"); err != nil {
		t.Fatal(err)
	}
	return f
}

func (f *checkFixture) publish(revision string) {
	f.t.Helper()
	host := []infra.Input{{Name: "NOSOP_LIMIT", Host: true, Prompt: "Host", Pattern: "^(oak|elm)$"}}
	f.catalog = infra.Catalog{Revision: strings.Repeat(revision, 40), Hosts: []string{"oak", "elm", "ash"}, Playbooks: []string{"ansible/playbooks/platform/10-disk.yml"},
		Operations: []infra.Operation{{Name: "disk-health", Executor: "ansible", Summary: "Disk probe", Target: "one host", Risk: "low", Status: "approved",
			Steps: []infra.Step{{Mode: "check", Inputs: host}, {Mode: "apply", Inputs: host}, {Mode: "verify", Inputs: host}}}}}
	if err := f.db.RecordInfraCatalog("hickory", "jamie", f.catalog); err != nil {
		f.t.Fatal(err)
	}
}

func (f *checkFixture) request(change func(map[string]any)) map[string]any {
	body := map[string]any{"revision": f.catalog.Revision, "name": "disk-health", "mode": "verify", "parameters": map[string]string{"NOSOP_LIMIT": "oak"},
		"expires": time.Now().UTC().Add(5 * time.Minute).Format(time.RFC3339)}
	if change != nil {
		change(body)
	}
	return body
}

func (f *checkFixture) call(method, bearer, id string, body any) (int, store.CheckRun) {
	raw, _ := json.Marshal(body)
	request := httptest.NewRequest(method, "/api/v1/checks/"+id, strings.NewReader(string(raw)))
	request.Header.Set("Authorization", "Bearer "+bearer)
	response := httptest.NewRecorder()
	f.handler.ServeHTTP(response, request)
	var run store.CheckRun
	_ = json.Unmarshal(response.Body.Bytes(), &run)
	return response.Code, run
}

func (f *checkFixture) want(what string, code, expected int) {
	f.t.Helper()
	if code != expected {
		f.t.Fatalf("%s: got %d, want %d", what, code, expected)
	}
}

// Catches: a repeated or concurrent delivery that queues a second run, an ID
// reused for other work, a requester reading another's check, or a result that
// is lost once the request expired.
func TestRequestedCheckRunsOnceAndStaysReadable(t *testing.T) {
	f := newCheckFixture(t)
	id, body := uuid.NewString(), f.request(nil)
	var deliveries sync.WaitGroup
	for range 4 {
		deliveries.Go(func() {
			if code, run := f.call("PUT", "panel-credential", id, body); code != 200 || run.Status != "queued" || run.RequestedBy != "panel" {
				t.Errorf("delivery: %d %+v", code, run)
			}
		})
	}
	deliveries.Wait()
	code, _ := f.call("PUT", "panel-credential", id, f.request(func(b map[string]any) { b["parameters"] = map[string]string{"NOSOP_LIMIT": "elm"} }))
	f.want("same ID for another host", code, 409)
	code, _ = f.call("PUT", "panel-credential", uuid.NewString(), body)
	f.want("second check while the first waits", code, 503)

	step, err := f.db.ClaimNextExecutorStep("hickory", "jamie")
	if err != nil || step.Type != store.OpInfraRun {
		t.Fatalf("claim: %+v %v", step, err)
	}
	if err := f.db.CompleteStepForExecutor("hickory", "jamie", step.OperationID, step.StepKey, store.StatusSucceeded, `{"status":"succeeded","changed":0}`); err != nil {
		t.Fatal(err)
	}
	// The requester never saw an answer and the catalog has moved on.
	f.publish("b")
	code, run := f.call("PUT", "panel-credential", id, body)
	if f.want("delivery after the result", code, 200); run.Status != "succeeded" || run.FinishedAt == "" || run.Changed == nil {
		t.Fatalf("result: %+v", run)
	}
	if code, read := f.call("GET", "panel-credential", id, nil); code != 200 || read.Status != "succeeded" {
		t.Fatalf("read: %d %+v", code, read)
	}
	if _, err := f.db.ClaimNextExecutorStep("hickory", "jamie"); err == nil {
		t.Fatal("a repeated delivery queued a second run")
	}
	if err := f.db.GrantCheck("portal", "checks", "disk-health", "verify"); err != nil {
		t.Fatal(err)
	}
	code, _ = f.call("GET", "portal-credential", id, nil)
	f.want("read by another requester", code, 404)
	code, _ = f.call("PUT", "portal-credential", id, body)
	f.want("ID of another requester", code, 409)
	runs, err := f.db.InfraHistory("disk-health", "", 0)
	if err != nil || len(runs) != 1 || runs[0].RequestedBy != "panel" || runs[0].Origin != "service" {
		t.Fatalf("history: %+v %v", runs, err)
	}
}

// Catches: a check accepted outside its grant, catalog revision, parameters or
// validity. None of them may leave work for the executor.
func TestCheckRequestIsRefusedOutsideItsLimits(t *testing.T) {
	f := newCheckFixture(t)
	set := func(key string, value any) func(map[string]any) { return func(b map[string]any) { b[key] = value } }
	at := func(d time.Duration) string { return time.Now().UTC().Add(d).Format(time.RFC3339) }
	for name, c := range map[string]struct {
		bearer string
		change func(map[string]any)
		want   int
	}{
		"no credential":      {"", nil, 401},
		"ungranted service":  {"portal-credential", nil, 401},
		"mode not granted":   {"panel-credential", set("mode", "check"), 403},
		"apply":              {"panel-credential", set("mode", "apply"), 403},
		"other operation":    {"panel-credential", set("name", "host-docker"), 403},
		"other revision":     {"panel-credential", set("revision", strings.Repeat("c", 40)), 412},
		"host out of scope":  {"panel-credential", set("parameters", map[string]string{"NOSOP_LIMIT": "ash"}), 422},
		"missing host":       {"panel-credential", set("parameters", nil), 422},
		"unknown parameter":  {"panel-credential", set("parameters", map[string]string{"NOSOP_LIMIT": "oak", "PATH": "x"}), 400},
		"unknown field":      {"panel-credential", set("command", "id"), 400},
		"expired":            {"panel-credential", set("expires", at(-time.Second)), 410},
		"valid for too long": {"panel-credential", set("expires", at(time.Hour)), 400},
	} {
		code, _ := f.call("PUT", c.bearer, uuid.NewString(), f.request(c.change))
		f.want(name, code, c.want)
	}
	if err := f.db.GrantCheck("panel", "checks", "disk-health", "apply"); err == nil {
		t.Fatal("granted a change")
	}
	if step, err := f.db.ClaimNextExecutorStep("hickory", "jamie"); err == nil {
		t.Fatalf("a refused request queued %+v", step)
	}
}

// Catches: a revoked requester whose waiting check still reaches the executor,
// or one that keeps blocking the lane.
func TestRevokedCheckNeverReachesTheExecutor(t *testing.T) {
	f := newCheckFixture(t)
	if err := f.db.GrantCheck("panel", "checks", "disk-health", "check"); err != nil {
		t.Fatal(err)
	}
	id, body := uuid.NewString(), f.request(nil)
	code, _ := f.call("PUT", "panel-credential", id, body)
	f.want("request", code, 200)
	if err := f.db.RevokeCheck("panel", "disk-health", "verify"); err != nil {
		t.Fatal(err)
	}
	if step, err := f.db.ClaimNextExecutorStep("hickory", "jamie"); err == nil {
		t.Fatalf("the executor received a revoked check: %+v", step)
	}
	code, run := f.call("GET", "panel-credential", id, nil)
	if f.want("read with the remaining grant", code, 200); run.Status != "rejected" || run.Reason != infra.ReasonAccessRevoked {
		t.Fatalf("revoked check: %+v", run)
	}
	code, _ = f.call("PUT", "panel-credential", id, body)
	f.want("delivery after revocation", code, 403)
	code, _ = f.call("PUT", "panel-credential", uuid.NewString(), f.request(func(b map[string]any) { b["mode"] = "check" }))
	f.want("the lane is free again", code, 200)
	if err := f.db.RevokeCheck("panel", "disk-health", "check"); err != nil {
		t.Fatal(err)
	}
	code, _ = f.call("GET", "panel-credential", id, nil)
	f.want("read without any grant", code, 401)
}

// Catches: an apply that runs without its own grant, or under a grant for
// another operation, catalog revision or host, and an apply grant that widens
// what the same credential may check.
func TestApplyNeedsItsOwnPinnedGrant(t *testing.T) {
	f := newCheckFixture(t)
	apply := func(change func(map[string]any)) map[string]any {
		return f.request(func(b map[string]any) {
			b["mode"] = "apply"
			if change != nil {
				change(b)
			}
		})
	}
	code, _ := f.call("PUT", "panel-credential", uuid.NewString(), apply(nil))
	f.want("apply with only a verify grant", code, 403)
	current := f.catalog.Revision
	for name, grant := range map[string][4]string{
		"other revision":    {"disk-health", strings.Repeat("c", 40), "NOSOP_LIMIT", "oak"},
		"unknown operation": {"host-docker", current, "NOSOP_LIMIT", "oak"},
		"host out of scope": {"disk-health", current, "NOSOP_LIMIT", "ash"},
		"other input":       {"disk-health", current, "NOSOP_HOST", "oak"},
		"not a host input":  {"disk-health", current, "NOSOP_REMOTE_USER", "oak"},
	} {
		if err := f.db.GrantApply("panel", "checks", grant[0], grant[1], grant[2], grant[3]); err == nil {
			t.Fatalf("granted %s", name)
		}
	}
	for _, deployment := range []string{"panel", "portal"} {
		if err := f.db.GrantApply(deployment, "checks", "disk-health", current, "NOSOP_LIMIT", "oak"); err != nil {
			t.Fatal(err)
		}
	}
	code, _ = f.call("PUT", "panel-credential", uuid.NewString(), apply(func(b map[string]any) { b["parameters"] = map[string]string{"NOSOP_LIMIT": "elm"} }))
	f.want("apply on another host", code, 403)
	code, _ = f.call("PUT", "portal-credential", uuid.NewString(), f.request(nil))
	f.want("verify with only an apply grant", code, 403)

	id, body := uuid.NewString(), apply(nil)
	for range 2 {
		code, run := f.call("PUT", "panel-credential", id, body)
		if f.want("granted apply", code, 200); run.Status != "queued" || run.Mode != "apply" {
			t.Fatalf("apply: %+v", run)
		}
	}
	step, err := f.db.ClaimNextExecutorStep("hickory", "jamie")
	if err != nil {
		t.Fatal(err)
	}
	if err := f.db.CompleteStepForExecutor("hickory", "jamie", step.OperationID, step.StepKey, store.StatusSucceeded, `{"status":"succeeded","changed":1}`); err != nil {
		t.Fatal(err)
	}
	code, run := f.call("PUT", "panel-credential", id, body)
	if f.want("delivery after the result", code, 200); run.Status != "succeeded" {
		t.Fatalf("result: %+v", run)
	}
	if step, err := f.db.ClaimNextExecutorStep("hickory", "jamie"); err == nil {
		t.Fatalf("a repeated delivery queued %+v", step)
	}

	f.publish("b")
	code, _ = f.call("PUT", "panel-credential", uuid.NewString(), apply(nil))
	f.want("new revision under the old grant", code, 403)
	code, _ = f.call("PUT", "panel-credential", uuid.NewString(), apply(func(b map[string]any) { b["revision"] = current }))
	f.want("granted revision after the catalog moved", code, 412)
}

// Catches: a waiting apply that reaches the executor after its grant was
// withdrawn or moved, or after the catalog changed.
func TestWaitingApplyIsCheckedAgainBeforeItRuns(t *testing.T) {
	for name, c := range map[string]struct {
		change func(*checkFixture) error
		reason string
	}{
		"revoked": {func(f *checkFixture) error { return f.db.RevokeCheck("panel", "disk-health", "apply") }, infra.ReasonAccessRevoked},
		"granted for another host": {func(f *checkFixture) error {
			return f.db.GrantApply("panel", "checks", "disk-health", f.catalog.Revision, "NOSOP_LIMIT", "elm")
		}, infra.ReasonAccessRevoked},
		"catalog moved": {func(f *checkFixture) error { f.publish("b"); return nil }, "revision_changed"},
		"operation changed at the same revision": {func(f *checkFixture) error {
			f.catalog.Operations[0].Risk = "high"
			return f.db.RecordInfraCatalog("hickory", "jamie", f.catalog)
		}, "revision_changed"},
	} {
		t.Run(name, func(t *testing.T) {
			f := newCheckFixture(t)
			if err := f.db.GrantApply("panel", "checks", "disk-health", f.catalog.Revision, "NOSOP_LIMIT", "oak"); err != nil {
				t.Fatal(err)
			}
			id := uuid.NewString()
			code, _ := f.call("PUT", "panel-credential", id, f.request(func(b map[string]any) { b["mode"] = "apply" }))
			f.want("request", code, 200)
			if err := c.change(f); err != nil {
				t.Fatal(err)
			}
			if step, err := f.db.ClaimNextExecutorStep("hickory", "jamie"); err == nil {
				t.Fatalf("the executor received %+v", step)
			}
			code, run := f.call("GET", "panel-credential", id, nil)
			if f.want("read", code, 200); run.Status != "rejected" || run.Reason != c.reason {
				t.Fatalf("got %+v, want reason %s", run, c.reason)
			}
		})
	}
}
