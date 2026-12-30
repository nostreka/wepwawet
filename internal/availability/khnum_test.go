package availability_test

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/nostreka/wepwawet/internal/availability"
	"github.com/nostreka/wepwawet/internal/contract"
	"github.com/nostreka/wepwawet/internal/store"
	"github.com/nostreka/wepwawet/internal/target"
)

type khnumProbeListView struct {
	Version  int              `json:"version"`
	Runner   string           `json:"runner"`
	Revision string           `json:"revision"`
	Checks   []khnumCheckView `json:"checks"`
}

type khnumCheckView struct {
	ID           string   `json:"id"`
	Host         string   `json:"host"`
	Installation string   `json:"installation"`
	Service      string   `json:"service,omitempty"`
	Check        string   `json:"check"`
	URL          string   `json:"url"`
	Statuses     []string `json:"statuses,omitempty"`
	Timeout      string   `json:"timeout"`
	Interval     string   `json:"interval"`
	ValidFor     string   `json:"valid_for"`
}

// Catches: Khnum probe derivation drifting from Wepwawet's route/alias/TCP
// contract, emitting wildcard or UDP probes, failing to repair hand-edited
// drift, or rewriting the file on an idempotent pass.
func TestKhnumReconcileOwnsProbeList(t *testing.T) {
	database := liveRouteStore(t)
	dir := t.TempDir()
	listPath := filepath.Join(dir, "wepwawet-probes.json")
	loadedPath := filepath.Join(dir, "runner.db.loaded.json")
	stopRunner := startKhnumStub(t, listPath, loadedPath)
	defer stopRunner()

	provider, err := availability.NewKhnum(listPath, loadedPath, "cedar")
	if err != nil {
		t.Fatal(err)
	}
	if err := availability.Reconcile(context.Background(), database, provider); err != nil {
		t.Fatal(err)
	}

	got := readKhnumList(t, listPath)
	if got.Version != 1 || got.Runner != "cedar" || !strings.HasPrefix(got.Revision, "sha256:") {
		t.Fatalf("probe list header = %+v", got)
	}
	if len(got.Checks) != 3 {
		t.Fatalf("expected 3 checks (canonical, concrete alias, TCP; no wildcard/UDP), got %+v", got.Checks)
	}
	want := []khnumCheckView{
		{
			ID: "publication/mail.example.test:2525", Host: "node", Installation: "web",
			Service: "example", Check: "publication/mail.example.test:2525",
			URL: "tcp://mail.example.test:2525", Timeout: "10s", Interval: "60s", ValidFor: "3m",
		},
		{
			ID: "route/app.example.test", Host: "node", Installation: "web",
			Service: "example", Check: "route/app.example.test",
			URL: "https://app.example.test/", Statuses: []string{"200-399"},
			Timeout: "10s", Interval: "60s", ValidFor: "3m",
		},
		{
			ID: "route/www.example.test", Host: "node", Installation: "web",
			Service: "example", Check: "route/www.example.test",
			URL: "https://www.example.test/", Statuses: []string{"200-399"},
			Timeout: "10s", Interval: "60s", ValidFor: "3m",
		},
	}
	for i := range want {
		if !equalKhnumView(got.Checks[i], want[i]) {
			t.Fatalf("check[%d] = %+v, want %+v", i, got.Checks[i], want[i])
		}
	}

	facts := factsByOwner(t, database)
	for _, owner := range []string{
		"khnum/route/app.example.test",
		"khnum/route/www.example.test",
		"khnum/publication/mail.example.test:2525",
	} {
		f := facts[owner]
		if f.Status != "ready" || !f.Desired || f.BackendID != strings.TrimPrefix(owner, "khnum/") || f.Unit != "web" {
			t.Fatalf("fact for %s = %+v", owner, f)
		}
	}
	if len(facts) != 3 {
		t.Fatalf("unexpected facts = %+v", facts)
	}

	// Drift in the owned probe list is repaired on the next pass.
	if err := os.WriteFile(listPath, []byte(`{"version":1,"runner":"cedar","revision":"drifted","checks":[]}`), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := availability.Reconcile(context.Background(), database, provider); err != nil {
		t.Fatal(err)
	}
	if repaired := readKhnumList(t, listPath); repaired.Revision != got.Revision || len(repaired.Checks) != 3 {
		t.Fatalf("repaired list = %+v", repaired)
	}

	// An idempotent pass must not rewrite the file.
	before := modTime(t, listPath)
	if err := availability.Reconcile(context.Background(), database, provider); err != nil {
		t.Fatal(err)
	}
	if modTime(t, listPath) != before {
		t.Fatal("an idempotent pass touched the Khnum probe list")
	}
}

// Catches: adding or removing routes failing to update Khnum's revision, leaving
// stale facts behind, or serializing an empty probe list as JSON null.
func TestKhnumRouteAdditionRemovalAndEmptyList(t *testing.T) {
	database := liveStore(t, target.Bundle{
		Routes: []target.Route{{Host: "app.example.test"}},
	})
	dir := t.TempDir()
	listPath := filepath.Join(dir, "probes.json")
	loadedPath := filepath.Join(dir, "runner.db.loaded.json")
	provider, err := availability.NewKhnum(listPath, loadedPath, "cedar")
	if err != nil {
		t.Fatal(err)
	}

	// Sync helper copies listPath -> loadedPath like a healthy Khnum runner.
	syncLoaded := func() {
		t.Helper()
		raw := readFile(t, listPath)
		if err := os.WriteFile(loadedPath, []byte(raw), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	// Initial pass with background sync.
	stop := startKhnumStub(t, listPath, loadedPath)
	if err := availability.Reconcile(context.Background(), database, provider); err != nil {
		stop()
		t.Fatal(err)
	}
	rev1 := readKhnumList(t, listPath).Revision

	// Add a second route by activating a new revision.
	activateLiveBundle(t, database, strings.Repeat("b", 40), target.Bundle{
		Routes: []target.Route{{Host: "app.example.test"}, {Host: "api.example.test"}},
	})
	if err := availability.Reconcile(context.Background(), database, provider); err != nil {
		stop()
		t.Fatal(err)
	}
	list2 := readKhnumList(t, listPath)
	if list2.Revision == rev1 || len(list2.Checks) != 2 {
		stop()
		t.Fatalf("after route add: %+v", list2)
	}
	if factsByOwner(t, database)["khnum/route/api.example.test"].Status != "ready" {
		stop()
		t.Fatalf("added route not ready: %+v", factsByOwner(t, database))
	}
	stop()

	// Remove the added route while the runner has not reloaded yet: Wepwawet
	// must report the still-loaded removed probe as failed, then clear it once
	// the runner catches up.
	activateLiveBundle(t, database, strings.Repeat("c", 40), target.Bundle{
		Routes: []target.Route{{Host: "app.example.test"}},
	})
	brief, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	if err := availability.Reconcile(brief, database, provider); err == nil {
		t.Fatal("reconcile succeeded while Khnum still loaded a removed probe")
	}
	facts := factsByOwner(t, database)
	removed := facts["khnum/route/api.example.test"]
	if removed.Status != store.StatusFailed || !strings.Contains(removed.Detail, "still loads the removed probe") {
		t.Fatalf("removed probe fact = %+v", removed)
	}
	if facts["backend/availability/khnum"].Status != store.StatusFailed {
		t.Fatalf("expected revision mismatch backend fact, got %+v", facts["backend/availability/khnum"])
	}

	// Runner catches up on retry.
	syncLoaded()
	if err := availability.Reconcile(context.Background(), database, provider); err != nil {
		t.Fatal(err)
	}
	facts = factsByOwner(t, database)
	if _, stillPresent := facts["khnum/route/api.example.test"]; stillPresent {
		t.Fatalf("stale removed probe fact remained: %+v", facts)
	}
	if _, backendErr := facts["backend/availability/khnum"]; backendErr {
		t.Fatalf("backend failure fact was not cleared: %+v", facts)
	}

	// Empty route set must serialize checks as [] (never null).
	activateLiveBundle(t, database, strings.Repeat("d", 40), target.Bundle{})
	stop = startKhnumStub(t, listPath, loadedPath)
	defer stop()
	if err := availability.Reconcile(context.Background(), database, provider); err != nil {
		t.Fatal(err)
	}
	raw := readFile(t, listPath)
	if !strings.Contains(raw, `"checks": []`) {
		t.Fatalf("empty checks did not serialize as []:\n%s", raw)
	}
	if facts := factsByOwner(t, database); len(facts) != 0 {
		t.Fatalf("expected zero facts for empty probe list, got %+v", facts)
	}
}

// Catches: accepted monitor path/status edits not updating Khnum without
// redeployment, non-contiguous custom status codes losing fidelity, or a stale
// runner definition behind the same check ID passing as ready.
func TestKhnumAcceptedMonitorWithoutActivationAndCustomCodes(t *testing.T) {
	database := liveStore(t, target.Bundle{
		Routes: []target.Route{{
			Service: "app", Endpoint: "web", Host: "app.example.test",
			Aliases: []string{"www.example.test"},
			Monitor: &contract.Monitor{Path: "/old", Responses: []int{204}},
		}},
	})
	dir := t.TempDir()
	listPath := filepath.Join(dir, "probes.json")
	loadedPath := filepath.Join(dir, "runner.db.loaded.json")
	provider, err := availability.NewKhnum(listPath, loadedPath, "cedar")
	if err != nil {
		t.Fatal(err)
	}
	stop := startKhnumStub(t, listPath, loadedPath)

	cases := []struct {
		sha      string
		monitor  string
		path     string
		statuses []string
	}{
		{strings.Repeat("a", 40), "monitor: {responses: [401]}", "/", []string{"401"}},
		{strings.Repeat("b", 40), "monitor: {path: /healthz, responses: [200, 204, 401]}", "/healthz", []string{"200", "204", "401"}},
		{strings.Repeat("c", 40), "monitor: {path: /api, responses: [200, 201, 202, 401]}", "/api", []string{"200-202", "401"}},
		{strings.Repeat("d", 40), "", "/", []string{"200-399"}},
	}
	for _, tc := range cases {
		acceptRoutes(t, database, tc.sha, "app.web", "app.example.test", tc.monitor)
		if err := availability.Reconcile(context.Background(), database, provider); err != nil {
			stop()
			t.Fatalf("sha %s: %v", tc.sha, err)
		}
		list := readKhnumList(t, listPath)
		if len(list.Checks) != 2 {
			stop()
			t.Fatalf("expected 2 checks, got %+v", list.Checks)
		}
		for _, check := range list.Checks {
			wantURL := "https://" + strings.TrimPrefix(check.ID, "route/") + tc.path
			if check.URL != wantURL || !slices.Equal(check.Statuses, tc.statuses) {
				stop()
				t.Fatalf("sha %s check %s = url %q statuses %v, want %q %v",
					tc.sha, check.ID, check.URL, check.Statuses, wantURL, tc.statuses)
			}
		}
	}
	stop()

	// Change the path while the runner is frozen on the old loaded list:
	// Wepwawet must detect the outdated definition even though the check ID exists.
	acceptRoutes(t, database, strings.Repeat("e", 40), "app.web", "app.example.test", "monitor: {path: /ready, responses: [204]}")
	brief, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	if err := availability.Reconcile(brief, database, provider); err == nil {
		t.Fatal("reconcile succeeded while Khnum loaded an outdated probe definition")
	}
	outdated := factsByOwner(t, database)["khnum/route/app.example.test"]
	if outdated.Status != store.StatusFailed || !strings.Contains(outdated.Detail, "outdated probe") {
		t.Fatalf("outdated probe fact = %+v", outdated)
	}
}

// Catches: a missing Khnum runner failing to write the desired list, leaking
// filesystem paths in the problem detail, or failing to recover on retry.
func TestKhnumMissingReceiverAndRetry(t *testing.T) {
	database := liveRouteStore(t)
	dir := t.TempDir()
	listPath := filepath.Join(dir, "probes.json")
	loadedPath := filepath.Join(dir, "missing", "runner.db.loaded.json")
	provider, err := availability.NewKhnum(listPath, loadedPath, "cedar")
	if err != nil {
		t.Fatal(err)
	}

	brief, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	if err := availability.Reconcile(brief, database, provider); err == nil {
		t.Fatal("reconcile succeeded without a Khnum receiver")
	}
	// Desired list was still written so the runner can pick it up when started.
	if list := readKhnumList(t, listPath); len(list.Checks) != 3 {
		t.Fatalf("probe list not written while receiver absent: %+v", list)
	}
	facts := factsByOwner(t, database)
	backend := facts["backend/availability/khnum"]
	if backend.Status != store.StatusFailed || !strings.Contains(backend.Detail, "read the loaded Khnum probe list") {
		t.Fatalf("missing receiver fact = %+v", backend)
	}
	if strings.Contains(backend.Detail, dir) {
		t.Fatalf("problem detail leaked provider path: %q", backend.Detail)
	}

	// Wrong runner in loaded list is rejected cleanly.
	if err := os.MkdirAll(filepath.Dir(loadedPath), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(loadedPath, []byte(`{"version":1,"runner":"other","revision":"r1","checks":[]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := availability.Reconcile(context.Background(), database, provider); err == nil {
		t.Fatal("reconcile accepted a loaded list from a different runner")
	}
	if !strings.Contains(factsByOwner(t, database)["backend/availability/khnum"].Detail, `runner "other"`) {
		t.Fatalf("wrong-runner detail = %+v", factsByOwner(t, database)["backend/availability/khnum"])
	}

	// Receiver starts and loads the written list: retry converges and clears the failure.
	if err := os.WriteFile(loadedPath, []byte(readFile(t, listPath)), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := availability.Reconcile(context.Background(), database, provider); err != nil {
		t.Fatal(err)
	}
	facts = factsByOwner(t, database)
	if _, failed := facts["backend/availability/khnum"]; failed {
		t.Fatalf("backend failure did not clear after retry: %+v", facts)
	}
	if len(facts) != 3 || facts["khnum/route/app.example.test"].Status != "ready" {
		t.Fatalf("facts after retry = %+v", facts)
	}
}

// Catches: parallel Gatus and Khnum reconciliation overwriting or deleting each
// other's facts, or one provider's outage preventing the other from converging.
func TestParallelGatusAndKhnumComparison(t *testing.T) {
	database := liveRouteStore(t)
	gatusDir := t.TempDir()
	gatusProvider, gatusStub := newGatus(t, gatusDir)

	khnumDir := t.TempDir()
	listPath := filepath.Join(khnumDir, "probes.json")
	loadedPath := filepath.Join(khnumDir, "runner.db.loaded.json")
	khnumProvider, err := availability.NewKhnum(listPath, loadedPath, "cedar")
	if err != nil {
		t.Fatal(err)
	}
	stopKhnum := startKhnumStub(t, listPath, loadedPath)
	defer stopKhnum()

	if err := availability.Reconcile(context.Background(), database, gatusProvider, khnumProvider); err != nil {
		t.Fatal(err)
	}
	facts := factsByOwner(t, database)
	if len(facts) != 6 {
		t.Fatalf("expected 3 Gatus + 3 Khnum facts, got %d: %+v", len(facts), facts)
	}
	for _, owner := range []string{
		"route/app.example.test", "route/www.example.test", "publication/mail.example.test:2525",
		"khnum/route/app.example.test", "khnum/route/www.example.test", "khnum/publication/mail.example.test:2525",
	} {
		if facts[owner].Status != "ready" {
			t.Fatalf("parallel fact %s = %+v", owner, facts[owner])
		}
	}

	// Take Gatus down while adding a route: Khnum must still converge and stay
	// ready while Gatus records its own backend failure.
	gatusStub.server.Close()
	activateLiveBundle(t, database, strings.Repeat("f", 40), target.Bundle{
		Routes: []target.Route{{Host: "app.example.test"}, {Host: "new.example.test"}},
	})
	brief, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if err := availability.Reconcile(brief, database, gatusProvider, khnumProvider); err == nil {
		t.Fatal("reconcile succeeded with Gatus unreachable")
	}
	facts = factsByOwner(t, database)
	if facts["backend/availability"].Status != store.StatusFailed {
		t.Fatalf("expected Gatus backend failure, got %+v", facts["backend/availability"])
	}
	if _, khnumBackendErr := facts["backend/availability/khnum"]; khnumBackendErr {
		t.Fatalf("Gatus failure tainted Khnum backend: %+v", facts["backend/availability/khnum"])
	}
	if facts["khnum/route/new.example.test"].Status != "ready" {
		t.Fatalf("Khnum did not converge while Gatus was down: %+v", facts)
	}
	if _, stale := facts["khnum/route/www.example.test"]; stale {
		t.Fatalf("Khnum did not clean up its own stale fact: %+v", facts)
	}
	// Gatus's earlier facts stay untouched while Gatus is unreachable.
	if _, ok := facts["route/app.example.test"]; !ok {
		t.Fatalf("Khnum cleanup deleted Gatus fact: %+v", facts)
	}
}

func TestNewKhnumValidation(t *testing.T) {
	dir := t.TempDir()
	list := filepath.Join(dir, "probes.json")
	loaded := filepath.Join(dir, "runner.db.loaded.json")
	for _, tc := range []struct {
		name                string
		list, loaded, nameR string
	}{
		{"empty list", "", loaded, "cedar"},
		{"empty loaded", list, "", "cedar"},
		{"same path", list, list, "cedar"},
		{"empty runner", list, loaded, ""},
		{"long runner", list, loaded, strings.Repeat("a", 129)},
		{"missing parent dir", filepath.Join(dir, "nope", "probes.json"), loaded, "cedar"},
		{"list is dir", dir, loaded, "cedar"},
	} {
		if _, err := availability.NewKhnum(tc.list, tc.loaded, tc.nameR); err == nil {
			t.Errorf("%s: expected error", tc.name)
		}
	}
}

// startKhnumStub mirrors Khnum runner's watch loop: whenever listPath changes,
// it atomically updates loadedPath.
func startKhnumStub(t *testing.T, listPath, loadedPath string) func() {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		var last string
		ticker := time.NewTicker(20 * time.Millisecond)
		defer ticker.Stop()
		for {
			if raw, err := os.ReadFile(listPath); err == nil && string(raw) != last {
				tmp := loadedPath + ".tmp"
				if os.WriteFile(tmp, raw, 0o600) == nil && os.Rename(tmp, loadedPath) == nil {
					last = string(raw)
				}
			}
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
			}
		}
	}()
	return func() {
		cancel()
		<-done
	}
}

func activateLiveBundle(t *testing.T, database *store.Store, sha string, live target.Bundle) {
	t.Helper()
	repository, err := database.RepositoryByDeployment("example")
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := database.AcceptRevision(store.RevisionInput{
		DeploymentID: repository.DeploymentID,
		CommitSHA:    sha,
		DocumentSHA:  "doc-" + sha[:8],
		Detail:       `{}`,
		Units:        []store.Unit{{Name: "web", Target: "node"}},
	}, nil); err != nil {
		t.Fatal(err)
	}
	live.Deployment, live.Unit, live.Target, live.DesiredSHA = "example", "web", "node", sha
	payload, err := json.Marshal(live)
	if err != nil {
		t.Fatal(err)
	}
	operation, err := database.QueueOperationPayload("node", target.OpActivate, string(payload))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := database.ClaimNextStep("node"); err != nil {
		t.Fatal(err)
	}
	if err := database.CompleteStepForTarget("node", operation.ID, "execute", store.StatusSucceeded, `{"ok":true}`); err != nil {
		t.Fatal(err)
	}
}

func readKhnumList(t *testing.T, path string) khnumProbeListView {
	t.Helper()
	var list khnumProbeListView
	if err := json.Unmarshal([]byte(readFile(t, path)), &list); err != nil {
		t.Fatal(err)
	}
	return list
}

func equalKhnumView(a, b khnumCheckView) bool {
	return a.ID == b.ID && a.Host == b.Host && a.Installation == b.Installation &&
		a.Service == b.Service && a.Check == b.Check && a.URL == b.URL &&
		slices.Equal(a.Statuses, b.Statuses) && a.Timeout == b.Timeout &&
		a.Interval == b.Interval && a.ValidFor == b.ValidFor
}
