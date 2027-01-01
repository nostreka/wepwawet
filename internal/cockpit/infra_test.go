package cockpit

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"log/slog"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/nostreka/wepwawet/internal/identity"
	"github.com/nostreka/wepwawet/internal/infra"
	"github.com/nostreka/wepwawet/internal/machine"
	"github.com/nostreka/wepwawet/internal/store"
)

func infraFixture(t *testing.T) *store.Store {
	t.Helper()
	t.Setenv(infra.EnvController, "hickory-b")
	t.Setenv(infra.EnvOperator, "jamie")
	t.Setenv(infra.EnvSourceURL, "https://git.example.com/nostreka/infrastructure/~files")
	t.Setenv(infra.EnvControlTarget, "cedar")
	db, err := store.Open(filepath.Join(t.TempDir(), "control.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	var installations []store.Installation
	for _, host := range []string{"hickory", "hickory-b"} {
		if err = db.CreateTarget(host, nil); err != nil {
			t.Fatal(err)
		}
		for _, name := range []string{"jamie", "other"} {
			if err = db.CreateExecutor(host, name, store.KindUserLinux, name, []string{store.CapabilityHostApplication}); err != nil {
				t.Fatal(err)
			}
		}
		installations = append(installations, store.Installation{Name: host, Application: "nosop", Release: "nosop", TargetID: host, ExecutorID: "jamie", State: store.InstallationActive})
	}
	repo, err := db.BindRepository(store.Binding{Forge: "onedev", ProjectID: 89, ProjectPath: "nostreka/nosop/deployment", DefaultBranch: "main", TokenID: "fixture", TokenVerifier: "fixture"})
	if err != nil {
		t.Fatal(err)
	}
	dep, err := db.AttachDeployment(repo.ID, "nostreka-nosop")
	if err != nil {
		t.Fatal(err)
	}
	_, _, err = db.AcceptRevision(store.RevisionInput{DeploymentID: dep.DeploymentID, CommitSHA: "fixture", DocumentSHA: "doc", Detail: "{}",
		Installations: installations}, nil)
	if err != nil {
		t.Fatal(err)
	}
	return db
}

func sampleInfra() infra.Catalog {
	book := "ansible/playbooks/platform/15-seszat.yml"
	return infra.Catalog{Revision: strings.Repeat("a", 40), Hosts: []string{"hickory", "elder"}, Playbooks: []string{book},
		Automations: []infra.Automation{{Playbook: book, Name: "Example trigger", Kind: "service", Source: "ansible/roles/example/tasks/main.yml", Trigger: "daily", Target: "hickory", Effect: "Check the service"}},
		Operations: []infra.Operation{
			{Name: "seszat-host", Executor: "ansible", Summary: "Runtime on one host", Risk: "medium", Target: "hickory", Status: "approved", Sources: []string{book}, Steps: []infra.Step{{Mode: "check"}, {Mode: "apply", Inputs: []infra.Input{{Name: "NOSOP_LIMIT", Host: true, Prompt: "Host", Pattern: "^hickory$"}}}, {Mode: "verify", Blocked: "CLI only"}}},
			{Name: "terraform-demo-plan", Executor: "terraform", Target: "example", Risk: "low", Status: "check-only", Summary: "Read the plan", Steps: []infra.Step{{Mode: "check"}}},
		}}
}

func browse(t *testing.T, h http.Handler, path string, form url.Values, want int, contains ...string) *httptest.ResponseRecorder {
	t.Helper()
	r := httptest.NewRequest("GET", path, nil)
	if form != nil {
		r = httptest.NewRequest("POST", path, strings.NewReader(form.Encode()))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != want {
		t.Fatalf("%s: got %d want %d", path, w.Code, want)
	}
	for _, s := range contains {
		if !strings.Contains(w.Body.String(), s) {
			t.Errorf("%s missing %s", path, s)
		}
	}
	return w
}

// Exercise the machine ingress, owner HTML and actual executor queue together.
// No executable, session, provider or external credential is needed.
func TestInfraCockpit(t *testing.T) {
	db := infraFixture(t)
	logger := slog.New(slog.DiscardHandler)
	h := New(db, logger).Handler()
	api := machine.New(db, nil, logger).Handler()
	post := func(suffix, host, who, body string, want int) {
		t.Helper()
		req := httptest.NewRequest("POST", "/api/v1/infra-"+suffix, strings.NewReader(body))
		if who != "" {
			req.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{{URIs: []*url.URL{identity.ExecutorURL(host, who)}}}}
		}
		w := httptest.NewRecorder()
		api.ServeHTTP(w, req)
		if w.Code != want {
			t.Fatalf("%s/%s/%s got %d want %d", suffix, host, who, w.Code, want)
		}
	}
	browse(t, h, "/operations", nil, 200, "Fleet activity", "Playbooks")
	browse(t, h, infraPath, nil, 200, "Waiting for the infrastructure catalog")
	c := sampleInfra()
	raw, _ := json.Marshal(c)
	post("catalog", "hickory-b", "", string(raw), 401)
	post("catalog", "hickory-b", "other", string(raw), 403)
	post("catalog", "hickory", "jamie", string(raw), 403)
	post("catalog", "hickory-b", "jamie", string(raw)+"{}", 400)
	post("catalog", "hickory-b", "jamie", string(raw), 200)
	browse(t, h, infraPath, nil, 200, "15-seszat.yml", "Example trigger", "seszat-host", "Playbook source")
	browse(t, h, infraPath+"?tab=automations", nil, 200, "Installed by Ansible", "daily")
	c.Automations[0].Kind = "ansible"
	c.Automations[0].Playbook = "ansible/playbooks/platform/22-wepwawet-target.yml"
	c.Playbooks = append(c.Playbooks, c.Automations[0].Playbook)
	raw, _ = json.Marshal(c)
	post("catalog", "hickory-b", "jamie", string(raw), 200)
	browse(t, h, infraPath+"?tab=automations", nil, 200, "No automated run reported", "View playbook and operations")
	local := infra.Event{ID: "01111111-2222-4333-8144-555555555555", Origin: "timer", Mode: "apply", Status: "failed", Playbook: c.Automations[0].Playbook, Started: "2026-12-27T23:30:01Z", Finished: "2026-12-27T23:30:33Z"}
	if err := db.RecordLocalInfraEvent("root", local); err != nil {
		t.Fatal(err)
	}
	browse(t, h, infraPath+"?tab=automations", nil, 200, "Last reported timer run", "23:30:33 UTC", "failed")
	browse(t, h, infraPath+"?tab=terraform", nil, 200, "terraform-demo-plan")
	browse(t, h, infraPath+"?q=missing", nil, 200, "No results")
	browse(t, h, infraPath+"?tab=run&select=seszat-host&mode=verify", nil, 200, "CLI only", "nosop -V seszat-host")
	w := browse(t, h, infraPath+"?tab=run&select=seszat-host&mode=apply", nil, 200, "Review apply", "<option>hickory</option>")
	if strings.Contains(w.Body.String(), "<option>elder</option>") {
		t.Fatal("host pattern ignored")
	}
	form := url.Values{"name": {"seszat-host"}, "mode": {"apply"}, "revision": {c.Revision}, "NOSOP_LIMIT": {"hickory"}}
	w = browse(t, h, infraPath+"/review", form, 303)
	review := w.Header().Get("Location")
	browse(t, h, review, nil, 200, "Confirm apply", "NOSOP_LIMIT", "hickory-b/jamie", c.Revision)
	browse(t, h, review+"/execute", url.Values{"confirm": {"wrong"}}, 200, "Review required")
	if _, err := db.ClaimNextExecutorStep("hickory-b", "jamie"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("work before consent: %v", err)
	}
	for range 2 {
		browse(t, h, review+"/execute", url.Values{"confirm": {"seszat-host"}}, 303)
	}
	if _, err := db.ClaimNextExecutorStep("hickory-b", "other"); !errors.Is(err, store.ErrNotFound) {
		t.Fatal("wrong executor claimed step")
	}
	if _, err := db.ClaimNextExecutorStep("hickory", "jamie"); !errors.Is(err, store.ErrNotFound) {
		t.Fatal("other host claimed an controller operation")
	}
	step, err := db.ClaimNextExecutorStep("hickory-b", "jamie")
	if err != nil || step.Type != store.OpInfraRun {
		t.Fatalf("step %q: %v", step.Type, err)
	}
	var req infra.Request
	if json.Unmarshal([]byte(step.Payload), &req) != nil || !c.Allows(req) || req.Mode != "apply" || req.Parameters["NOSOP_LIMIT"] != "hickory" {
		t.Fatal("lost reviewed scope")
	}
	complete := func(result string) error {
		return db.CompleteStepForExecutor("hickory-b", "jamie", step.OperationID, step.StepKey, "succeeded", result)
	}
	if !errors.Is(complete(`{"status":"failed"}`), store.ErrInvalidResult) {
		t.Fatal("conflicting result accepted")
	}
	if err := complete(`{"status":"succeeded","changed":2,"output":"untrusted"}`); err != nil {
		t.Fatal(err)
	}
	op, err := db.OperationByID(step.OperationID)
	if err != nil || strings.Contains(op.Step.Result, "untrusted") {
		t.Fatal("raw output stored")
	}
	browse(t, h, review+"/execute", url.Values{"confirm": {"seszat-host"}}, 303)
	if _, err := db.ClaimNextExecutorStep("hickory-b", "jamie"); !errors.Is(err, store.ErrNotFound) {
		t.Fatal("replayed operation")
	}
	receipt := `{"id":"6164ffaa-20c8-41cf-b8ed-ddd6bb3ef8cb","origin":"nosop","name":"seszat-host","revision":"` + c.Revision + `","mode":"check","started":"2026-12-27T10:00:00Z","finished":"2026-12-27T10:00:02Z","status":"succeeded"}`
	post("events", "hickory-b", "other", receipt, 403)
	post("events", "hickory-b", "jamie", strings.Replace(receipt, "nosop", "cockpit", 1), 400)
	for _, host := range []string{"hickory", "hickory-b"} {
		for range 2 {
			post("events", host, "jamie", receipt, 200)
		}
	}
	w = browse(t, h, infraPath+"?tab=history&name=seszat-host", nil, 200, "change 2", "cockpit", "nosop")
	if strings.Count(w.Body.String(), `class="operation-row infra-run"`) != 3 {
		t.Fatal("receipt lost or duplicated")
	}

	// A procedure reaches readers but can never be reviewed. The view keeps the
	// newest run of each mode and adds the machine chosen in the cockpit.
	c.Operations[0].Hosts = []string{"hickory"}
	c.Procedures = []infra.Operation{{Name: "restore-by-hand", Executor: "manual", Summary: "Follow the runbook", Risk: "high", Target: "one host", Status: "approved",
		Steps: []infra.Step{{Mode: "apply"}}}}
	raw, _ = json.Marshal(c)
	post("catalog", "hickory-b", "jamie", string(raw), 400)
	c.Procedures[0].Steps[0] = infra.Step{Mode: "apply", Blocked: "Done by hand", Reason: "manual"}
	raw, _ = json.Marshal(c)
	post("catalog", "hickory-b", "jamie", string(raw), 200)
	if _, err := db.ReviewInfra(c.Revision, "restore-by-hand", "apply", nil); !errors.Is(err, store.ErrOperatorActionBlocked) {
		t.Fatalf("procedure reviewed: %v", err)
	}
	older := strings.NewReplacer("6164ffaa", "7164ffaa", "2026-12-27T10", "2026-12-27T09", "succeeded", "failed").Replace(receipt)
	post("events", "hickory", "jamie", older, 200)
	view, err := db.OperationsView()
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(view.Operations[0].Hosts, []string{"hickory"}) || len(view.Procedures) != 1 || view.Procedures[0].Steps[0].Reason != "manual" {
		t.Fatalf("catalog lost its scope: %+v", view)
	}
	got := map[string]string{}
	for _, run := range view.LatestRuns {
		got[run.Name+run.Playbook+" "+run.Mode] = run.Origin + " " + run.Status + " " + strings.Join(run.Hosts, ",")
	}
	if want := map[string]string{
		"seszat-host apply": "cockpit succeeded hickory", "seszat-host check": "nosop succeeded ",
		"ansible/playbooks/platform/22-wepwawet-target.yml apply": "timer failed ",
	}; !maps.Equal(got, want) {
		t.Fatalf("latest runs %v, want %v", got, want)
	}
}

func TestInfraReviewBoundaries(t *testing.T) {
	db := infraFixture(t)
	c := sampleInfra()
	post := func() {
		t.Helper()
		if err := db.RecordInfraCatalog("hickory-b", "jamie", c); err != nil {
			t.Fatal(err)
		}
	}
	post()
	for _, param := range []map[string]string{nil, {"NOSOP_LIMIT": "other"}, {"NOSOP_LIMIT": "elder"}, {"NOSOP_LIMIT": "all"}, {"PARAM": "value"}, {"NOSOP_LIMIT": "hickory", "X": "extra"}} {
		if _, err := db.ReviewInfra(c.Revision, "seszat-host", "apply", param); !errors.Is(err, store.ErrOperatorActionBlocked) {
			t.Fatalf("invalid input accepted: %v", err)
		}
	}
	for _, pair := range [][2]string{{"seszat-host", "verify"}, {"terraform-demo-plan", "apply"}, {"missing", "check"}} {
		if _, err := db.ReviewInfra(c.Revision, pair[0], pair[1], nil); !errors.Is(err, store.ErrOperatorActionBlocked) {
			t.Fatalf("blocked action accepted: %v", err)
		}
	}
	review, err := db.ReviewInfra(c.Revision, "seszat-host", "check", nil)
	if err != nil {
		t.Fatal(err)
	}
	c.Revision = strings.Repeat("b", 40)
	post()
	if _, err = db.ExecuteInfra(review.ID, "seszat-host"); !errors.Is(err, store.ErrOperatorActionStale) {
		t.Fatalf("accepted stale revision: %v", err)
	}
}
