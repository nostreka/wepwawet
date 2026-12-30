package activation

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/nostreka/wepwawet/internal/authority"
	"github.com/nostreka/wepwawet/internal/contract"
	"github.com/nostreka/wepwawet/internal/forge"
	"github.com/nostreka/wepwawet/internal/providerfacts"
	"github.com/nostreka/wepwawet/internal/store"
	"github.com/nostreka/wepwawet/internal/target"
)

// Catches a fresh sibling import waiting for the producer to activate before
// either side can start with reciprocal passwords.
func TestReconcileSiblingPasswordBeforeProducerActivation(t *testing.T) {
	f := newAutomaticFixture(t)
	wantPath := "/v1/kv/data/" + authority.SecretPath(f.repo.Deployment, "beta-token", "beta")
	bao := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/v1/auth/approle/login":
			io.WriteString(w, `{"auth":{"client_token":"fake","lease_duration":60}}`)
		case r.URL.Path == wantPath && r.Method == http.MethodGet:
			http.NotFound(w, r)
		case r.URL.Path == wantPath && r.Method == http.MethodPost:
			w.WriteHeader(http.StatusOK)
			io.WriteString(w, `{"data":{"version":1}}`)
		default:
			t.Errorf("unexpected authority request %s %s", r.Method, r.URL.Path)
			http.NotFound(w, r)
		}
	}))
	defer bao.Close()
	prepared := Prepared{
		client: authority.New(bao.URL, "role", "test"),
		Bundle: target.Bundle{Deployment: f.repo.Deployment, Unit: "alpha"},
	}
	version, err := prepared.reconcileBinding(context.Background(), f.db, target.SecretBinding{
		Secret: "alpha-peer", AuthorityDeployment: f.repo.Deployment,
		AuthoritySecret: "beta-token", AuthorityProducerUnit: "beta",
	})
	if err != nil || version != 1 {
		t.Fatalf("import generation = %d, %v", version, err)
	}
}

// Catches the controller sending retained revisions to a daemon that labels every service with the new unit SHA.
func TestSelectiveActivationWaitsForUpgradedTarget(t *testing.T) {
	f := newAutomaticFixture(t)
	document := func(digest string) string {
		return strings.Replace(f.document(digest, ""), "x-wepwawet:",
			"  worker:\n    image: git.example.com/nostreka/example/worker@sha256:"+strings.Repeat("c", 64)+"\nx-wepwawet:", 1)
	}
	f.accept("one", document("a"))
	f.activateAll()
	f.accept("two", document("b"))
	f.reconcile()
	f.assertNoWork("alder")
	if err := f.db.TouchTarget("alder", "linux", "", "amd64", "", "", providerfacts.Facts{ServiceRevisions: true}); err != nil {
		t.Fatal(err)
	}
	f.reconcile()
	step, err := f.db.ClaimNextStep("alder")
	if err != nil {
		t.Fatal(err)
	}
	var bundle target.Bundle
	if err := json.Unmarshal([]byte(step.Payload), &bundle); err != nil {
		t.Fatal(err)
	}
	if bundle.DesiredSHA != "two" || len(bundle.Services) != 2 || bundle.Services[1].Name != "worker" || bundle.Services[1].Revision != "one" {
		t.Fatal("upgraded target did not receive the retained worker revision")
	}
}

// Catches: a failed automatic upgrade looping after a server restart or a
// metadata commit, or allowing the next unit to upgrade before forward repair.
func TestAutomaticFailureStopsDeploymentUntilInputsChange(t *testing.T) {
	f := newAutomaticFixture(t)
	f.accept("one", f.document("a", ""))
	f.activateAll()
	f.accept("two", f.document("b", ""))
	f.reconcile()
	first, err := f.db.ClaimNextStep("alder")
	if err != nil {
		t.Fatal(err)
	}
	f.reconcile()
	f.assertNoWork("dogwood")
	controller := NewAutomatic(f.service)
	states, err := f.db.Status(f.repo.Deployment)
	if err != nil {
		t.Fatal(err)
	}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	if _, blocked, err := controller.evaluateDeployment(context.Background(), states[0], log); err != nil || !blocked {
		t.Fatalf("running attempt evaluation: blocked=%v err=%v", blocked, err)
	}
	if err := f.db.CompleteStepForTarget("alder", first.OperationID, first.StepKey, store.StatusFailed, `{}`); err != nil {
		t.Fatal(err)
	}
	// Complete between evaluation and scheduling, as happens while a later
	// deployment is being read. Neither this unit nor its sibling may queue.
	if err := controller.deliver(context.Background(), f.repo.Deployment, log); err != nil {
		t.Fatal(err)
	}
	f.assertNoWork("alder")
	f.assertNoWork("dogwood")
	f.reconcile() // Every call constructs a new controller, like a server restart.
	f.assertNoWork("alder")
	f.assertNoWork("dogwood")
	f.accept("metadata", f.document("b", "x-note: metadata only\n"))
	f.reconcile()
	f.assertNoWork("alder")
	f.assertNoWork("dogwood")
	problem, err := f.db.UnitDelivery(f.repo.Deployment, "alpha")
	if err != nil || problem.Problem != "execution" {
		t.Fatalf("failure not retained: %+v %v", problem, err)
	}
	f.accept("fixed", f.document("c", ""))
	f.reconcile()
	f.finish("alder")
	f.reconcile()
	f.finish("dogwood")
	f.reconcile()
	f.assertNoWork("alder")
	f.assertNoWork("dogwood")
}

// Catches: metadata-only acceptance rewriting live provenance or restarting
// containers, and an offline target accumulating upgrade operations.
func TestAutomaticPreservesUnchangedLiveRevisionAndDefersOffline(t *testing.T) {
	f := newAutomaticFixture(t)
	f.accept("one", f.document("a", ""))
	f.activateAll()
	f.accept("metadata", f.document("a", "x-note: metadata only\n"))
	f.reconcile()
	for _, unit := range []string{"alpha", "beta"} {
		placed, _, err := f.db.UnitPlacement(f.repo.Deployment, unit)
		if err != nil || placed.LiveSHA.String != "one" {
			t.Fatalf("live provenance changed: %+v %v", placed, err)
		}
		drift, err := f.db.UnitRevisionDrift(f.repo.Deployment, unit, "metadata", "one")
		if err != nil || drift {
			t.Fatalf("metadata reported as drift: %v %v", drift, err)
		}
	}
	f.assertNoWork("alder")
	f.assertNoWork("dogwood")
	// The fixture's third target has no authenticated heartbeat.
	if err := f.db.CreateTarget("offline", []string{"compose"}); err != nil {
		t.Fatal(err)
	}
	newDoc := f.document("a", "")
	newDoc = strings.Replace(newDoc, "    beta:\n      target: dogwood", "    beta:\n      target: dogwood\n    gamma:\n      target: offline", 1)
	f.accept("new-unit", newDoc)
	f.reconcile()
	f.assertNoWork("offline")
	if err := f.db.TouchTarget("offline", "linux", "", "amd64", "", "", providerfacts.Facts{}); err != nil {
		t.Fatal(err)
	}
	f.reconcile()
	f.finish("offline")
}

type automaticFixture struct {
	t       *testing.T
	db      *store.Store
	repo    store.Repository
	service *Service
	docs    map[string]string
	// commits is the linear history of docs.
	commits []string
}

// Catches: an offline installation operation blocking an independent Compose
// upgrade, while work on its own lane or another unit still needs serialization.
func TestAutomaticDeliveryIgnoresIndependentInstallation(t *testing.T) {
	for _, test := range []struct {
		name, target, executor, operation string
		blocked                           bool
	}{
		{"offline-installation", "offline", "desktop", store.OpInstallationSelect, false},
		{"offline-agent", "offline", "desktop", store.OpAgentReconcile, false},
		{"offline-user-configuration", "offline", "desktop", store.OpUserConfigurationReconcile, false},
		{"offline-purge", "offline", "desktop", store.OpInstallationPurge, false},
		{"offline-secrets", "offline", "desktop", store.OpInstallationSecretsMaterialize, false},
		{"offline-secrets-removal", "offline", "desktop", store.OpInstallationSecretsRemove, false},
		{"same-lane", "alder", "", store.OpInstallationSelect, true},
		{"same-lane-agent", "alder", "", store.OpAgentReconcile, true},
		{"sibling-unit", "dogwood", "", "unit.activate", true},
	} {
		t.Run(test.name, func(t *testing.T) {
			f := newAutomaticFixture(t)
			f.accept("one", f.document("a", ""))
			f.activateAll()
			if err := f.db.CreateTarget("offline", []string{"compose"}); err != nil {
				t.Fatal(err)
			}
			f.accept("two", f.document("b", ""))
			pending, err := f.db.QueueExecutorOperation(test.target, test.executor, test.operation,
				`{"deployment":"nostreka-example","unit":"beta","desired_sha":"two"}`)
			if err != nil {
				t.Fatal(err)
			}
			f.reconcile()
			if test.blocked {
				attempt, err := f.db.LatestUnitDeliveryAttempt(f.repo.Deployment, "alpha")
				if err != nil || attempt.SHA != "one" {
					t.Fatalf("blocked unit acquired an automatic attempt: %+v %v", attempt, err)
				}
				problems, err := f.db.OperatorProblems(f.repo.Deployment)
				if err != nil {
					t.Fatal(err)
				}
				found := false
				for _, problem := range problems {
					if problem.Resource == "unit/alpha" && problem.Code == "unit_revision_drift" {
						found = problem.OperationID == pending.ID && strings.Contains(problem.Summary, test.target)
					}
				}
				if !found {
					t.Fatalf("deferral did not name its blocking boundary: %+v", problems)
				}
			} else {
				problems, err := f.db.OperatorProblems(f.repo.Deployment)
				if err != nil {
					t.Fatal(err)
				}
				for _, problem := range problems {
					if strings.HasPrefix(problem.Resource, "unit/") && problem.OperationID == pending.ID {
						t.Fatalf("independent operation reported as the unit's blocker: %+v", problem)
					}
				}
				f.finish("alder")
				placed, _, err := f.db.UnitPlacement(f.repo.Deployment, "alpha")
				if err != nil || placed.LiveSHA.String != "two" {
					t.Fatalf("independent unit did not converge: %+v %v", placed, err)
				}
			}
			retained, err := f.db.OperationByID(pending.ID)
			if err != nil || retained.Status != store.StatusQueued {
				t.Fatalf("pending work changed: %+v %v", retained, err)
			}
		})
	}
}

// Catches: a historical accepted document using a removed field blocking a
// provably new image, or unknown configuration being treated as unchanged.
func TestAutomaticUsesPersistedHistoricalImagePins(t *testing.T) {
	for _, imageChanged := range []bool{false, true} {
		name := "unknown-configuration"
		if imageChanged {
			name = "proven-image-change"
		}
		t.Run(name, func(t *testing.T) {
			f := newAutomaticFixture(t)
			withSidecar := func(doc string) string {
				return strings.Replace(doc, "services:\n", "services:\n  exporter:\n    image: git.example.com/nostreka/example/exporter@sha256:"+strings.Repeat("d", 64)+"\n", 1)
			}
			// These are the persisted acceptance fields from before per-unit
			// images existed. Today's parser cannot revalidate that document.
			detail, _ := json.Marshal(contract.Result{Artifacts: []contract.ArtifactPin{{
				Service: "app", PackagePath: "git.example.com/nostreka/example/app", Digest: "sha256:" + strings.Repeat("a", 64),
			}}})
			units := []store.Unit{{Name: "alpha", Target: "alder", State: store.UnitActive, Stateless: true},
				{Name: "beta", Target: "dogwood", State: store.UnitActive, Stateless: true}}
			if _, _, err := f.db.AcceptRevision(store.RevisionInput{DeploymentID: f.repo.DeploymentID,
				CommitSHA: "historical", DocumentSHA: "old", Detail: string(detail), Units: units}, nil); err != nil {
				t.Fatal(err)
			}
			f.docs["historical"] = strings.Replace(withSidecar(f.document("a", "")), "version: 1", "version: 1\n  removed_field: true", 1)
			for _, unit := range units {
				payload, _ := json.Marshal(map[string]string{"deployment": f.repo.Deployment, "unit": unit.Name, "desired_sha": "historical"})
				if _, err := f.db.QueueOperationPayload(unit.Target, "unit.activate", string(payload)); err != nil {
					t.Fatal(err)
				}
				f.finish(unit.Target)
			}
			digest := "a"
			if imageChanged {
				digest = "b"
			}
			f.accept("current", withSidecar(f.document(digest, "")))
			f.reconcile()
			if imageChanged {
				f.finish("alder")
				f.reconcile()
				f.finish("dogwood")
			} else {
				f.assertNoWork("alder")
				f.assertNoWork("dogwood")
				value, err := f.db.UnitDelivery(f.repo.Deployment, "alpha")
				if err != nil || value.Problem != "comparison" {
					t.Fatalf("unknown historical state = %+v %v", value, err)
				}
			}
		})
	}
}

func newAutomaticFixture(t *testing.T) *automaticFixture {
	t.Helper()
	db, err := store.Open(filepath.Join(t.TempDir(), "store.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	f := &automaticFixture{t: t, db: db, docs: map[string]string{}}
	for _, target := range []string{"alder", "dogwood"} {
		if err := db.CreateTarget(target, []string{"compose"}); err != nil {
			t.Fatal(err)
		}
		if err := db.TouchTarget(target, "linux", "", "amd64", "", "", providerfacts.Facts{}); err != nil {
			t.Fatal(err)
		}
	}
	bound, err := db.BindRepository(store.Binding{Forge: "onedev", ProjectPath: "nostreka/example/deployment", ProjectID: 991,
		DefaultBranch: "main", TokenID: "token", TokenVerifier: "verifier", TokenAuthority: "test"})
	if err != nil {
		t.Fatal(err)
	}
	f.repo, err = db.AttachDeployment(bound.ID, "nostreka-example")
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/commits") {
			f.serveCommits(w, r.URL.Query().Get("query"))
			return
		}
		sha := r.URL.Query().Get("revision")
		doc, found := f.docs[sha]
		if !found {
			http.NotFound(w, r)
			return
		}
		json.NewEncoder(w).Encode(map[string]string{"base64Content": base64.StdEncoding.EncodeToString([]byte(doc))})
	}))
	t.Cleanup(server.Close)
	f.service = &Service{Store: db, Forge: forge.New(server.URL, "test", "test")}
	return f
}

func (f *automaticFixture) document(digest, metadata string) string {
	return "name: example\n" + metadata + "services:\n  app:\n    image: git.example.com/nostreka/example/app@sha256:" + strings.Repeat(digest, 64) + `
x-wepwawet:
  version: 1
  deployment: nostreka-example
  units:
    alpha:
      target: alder
    beta:
      target: dogwood
`
}

func (f *automaticFixture) accept(sha, document string) {
	f.t.Helper()
	validated, err := contract.Validate(context.Background(), []byte(document), f.repo.Deployment)
	if err != nil {
		f.t.Fatal(err)
	}
	detail, err := json.Marshal(validated.Result)
	if err != nil {
		f.t.Fatal(err)
	}
	var units []store.Unit
	for name, unit := range validated.Spec.Units {
		units = append(units, store.Unit{Name: name, Target: unit.Target, State: unit.State, Stateless: true, Freeze: unit.Freeze})
	}
	var installations []store.Installation
	for _, placed := range validated.Result.Installations {
		installations = append(installations, store.Installation{Name: placed.Name, Application: placed.Application,
			Configuration: placed.Configuration, RequestedCapabilities: placed.Capabilities, RequestedBindings: placed.Bindings,
			TargetID: placed.Target, ExecutorID: placed.Executor, State: placed.State, RequestedSecrets: placed.Secrets})
	}
	var credentials []store.CredentialBinding
	for _, placed := range validated.Result.Credentials {
		credentials = append(credentials, store.CredentialBinding{Name: placed.Name, Binding: placed.Binding, Owner: placed.Owner,
			TargetID: placed.Target, ExecutorID: placed.Executor, State: placed.State})
	}
	var pins []store.ArtifactPin
	for _, pin := range validated.Result.Artifacts {
		pins = append(pins, store.ArtifactPin{PackagePath: pin.PackagePath, Digest: pin.Digest, Service: pin.Service})
	}
	_, _, err = f.db.AcceptRevision(store.RevisionInput{DeploymentID: f.repo.DeploymentID, CommitSHA: sha,
		DocumentSHA: validated.Result.DocumentSHA, Detail: string(detail), Units: units,
		Installations: installations, Artifacts: pins, Credentials: credentials}, nil)
	if err != nil {
		f.t.Fatal(err)
	}
	f.commit(sha, document)
}

func (f *automaticFixture) commit(sha, document string) {
	f.docs[sha] = document
	f.commits = append(f.commits, sha)
}

// serveCommits answers the two history queries of the forge client.
func (f *automaticFixture) serveCommits(w http.ResponseWriter, query string) {
	until := query[strings.LastIndex(query, "(")+1 : len(query)-1]
	at := slices.Index(f.commits, until)
	if at < 0 {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	found := []map[string]any{{"hash": until, "parentHashes": f.commits[max(at-1, 0):at]}}
	if since, ranged := strings.CutPrefix(query, "since commit("); ranged {
		since, _, _ = strings.Cut(since, ")")
		if at <= slices.Index(f.commits, since) {
			found = nil
		}
	}
	json.NewEncoder(w).Encode(found)
}

func (f *automaticFixture) activateAll() {
	f.t.Helper()
	for _, pair := range [][2]string{{"alpha", "alder"}, {"beta", "dogwood"}} {
		if _, err := f.service.Activate(context.Background(), f.repo.Deployment, pair[0]); err != nil {
			f.t.Fatal(err)
		}
		f.finish(pair[1])
	}
}

func (f *automaticFixture) finish(target string) {
	f.t.Helper()
	step, err := f.db.ClaimNextStep(target)
	if err != nil {
		f.t.Fatal(err)
	}
	if err := f.db.CompleteStepForTarget(target, step.OperationID, step.StepKey, store.StatusSucceeded, `{"healthy":true}`); err != nil {
		f.t.Fatal(err)
	}
}

func (f *automaticFixture) reconcile() {
	f.t.Helper()
	if err := NewAutomatic(f.service).Reconcile(context.Background(), slog.New(slog.NewTextHandler(io.Discard, nil))); err != nil {
		f.t.Fatal(err)
	}
}

func (f *automaticFixture) assertNoWork(target string) {
	f.t.Helper()
	if step, err := f.db.ClaimNextStep(target); !errors.Is(err, store.ErrNotFound) {
		f.t.Fatalf("unexpected work on %s: %+v %v", target, step, err)
	}
}

// Catches: an accepted revision, or a unit waiting for its sibling, standing
// still until the next minute tick.
func TestWakeDeliversWithoutWaitingForTheTick(t *testing.T) {
	f := newAutomaticFixture(t)
	f.accept("one", f.document("a", ""))
	f.activateAll()
	controller := NewAutomatic(f.service)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		controller.Run(ctx, slog.New(slog.NewTextHandler(io.Discard, nil)))
	}()
	t.Cleanup(func() { cancel(); <-done })
	claim := func(target string) store.Step {
		t.Helper()
		deadline := time.Now().Add(20 * time.Second)
		for {
			step, err := f.db.ClaimNextStep(target)
			if err == nil {
				return step
			}
			if !errors.Is(err, store.ErrNotFound) || time.Now().After(deadline) {
				t.Fatalf("no activation of %s before the next tick: %v", target, err)
			}
			time.Sleep(20 * time.Millisecond)
		}
	}
	f.accept("two", f.document("b", ""))
	controller.Wake()
	controller.Wake() // A second caller must never block on a pending pass.
	for _, target := range []string{"alder", "dogwood"} {
		step := claim(target)
		if err := f.db.CompleteStepForTarget(target, step.OperationID, step.StepKey, store.StatusSucceeded, `{}`); err != nil {
			t.Fatal(err)
		}
		controller.Wake()
	}
}
