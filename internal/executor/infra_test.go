package executor

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/nostreka/wepwawet/internal/infra"
	"github.com/nostreka/wepwawet/internal/store"
	"github.com/nostreka/wepwawet/internal/target"
)

const fixtureSecret = "fixture-secret-value"

// infraFixture is an executor on the controller boundary with an inert nosop
// and a server that records every request body by path.
type infraFixture struct {
	cfg     Config
	client  *http.Client
	journal *target.Journal
	log     *bytes.Buffer
	answer  func(path string, body []byte) int

	mu    sync.Mutex
	posts map[string][]string
}

func newInfraFixture(t *testing.T, script string) *infraFixture {
	t.Helper()
	f := &infraFixture{log: new(bytes.Buffer), posts: map[string][]string{},
		answer: func(string, []byte) int { return http.StatusOK }}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			t.Error(err)
		}
		f.mu.Lock()
		f.posts[r.URL.Path] = append(f.posts[r.URL.Path], string(body))
		f.mu.Unlock()
		w.WriteHeader(f.answer(r.URL.Path, body))
		if r.URL.Path == "/api/v1/results" {
			var response target.ResultResponse
			if err := json.Unmarshal(body, &response); err != nil {
				t.Error(err)
			}
			json.NewEncoder(w).Encode(response)
		}
	}))
	t.Cleanup(server.Close)
	f.client = server.Client()
	t.Setenv(infra.EnvController, "hickory-b")
	t.Setenv(infra.EnvOperator, "jamie")
	t.Setenv(infra.EnvEventBoundaries, "hickory/jamie,elder/jdoe,juniper/jamie")
	f.cfg = Config{API: server.URL, Home: t.TempDir(), StateDir: t.TempDir(),
		Log: slog.New(slog.NewTextHandler(f.log, nil)), boundary: infra.ControllerBoundary(), nosopMu: new(sync.Mutex)}
	if script != "" {
		if err := os.MkdirAll(filepath.Dir(nosopPath(f.cfg.Home)), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(nosopPath(f.cfg.Home), []byte("#!/bin/sh\n"+script), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	f.reopen(t)
	t.Cleanup(func() { f.journal.Close() })
	return f
}

// reopen replaces the journal handle, as a restarted executor would.
func (f *infraFixture) reopen(t *testing.T) {
	t.Helper()
	if f.journal != nil {
		if err := f.journal.Close(); err != nil {
			t.Fatal(err)
		}
	}
	journal, err := target.OpenJournal(filepath.Join(f.cfg.StateDir, "journal.db"))
	if err != nil {
		t.Fatal(err)
	}
	f.journal = journal
}

func (f *infraFixture) received(path string) []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.posts[path]...)
}

// lastResult decodes the most recently reported operation result.
func (f *infraFixture) lastResult(t *testing.T) (status string, outcome infra.Result) {
	t.Helper()
	results := f.received("/api/v1/results")
	if len(results) == 0 {
		t.Fatal("no result was reported")
	}
	var report struct{ Status, Result string }
	if err := json.Unmarshal([]byte(results[len(results)-1]), &report); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal([]byte(report.Result), &outcome); err != nil {
		t.Fatal(err)
	}
	return report.Status, outcome
}

func (f *infraFixture) runs(t *testing.T) int {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(f.cfg.Home, "runs"))
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		t.Fatal(err)
	}
	return strings.Count(string(raw), "run\n")
}

// child waits for the process a fixture left in the background.
func (f *infraFixture) child(t *testing.T) int {
	t.Helper()
	for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); time.Sleep(5 * time.Millisecond) {
		raw, _ := os.ReadFile(filepath.Join(f.cfg.Home, "child"))
		if pid, err := strconv.Atoi(strings.TrimSpace(string(raw))); err == nil && strings.HasSuffix(string(raw), "\n") {
			return pid
		}
	}
	t.Fatal("fixture did not start its child")
	return 0
}

func requireGone(t *testing.T, pid int) {
	t.Helper()
	for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); time.Sleep(5 * time.Millisecond) {
		if errors.Is(syscall.Kill(pid, 0), syscall.ESRCH) {
			return
		}
	}
	syscall.Kill(pid, syscall.SIGKILL)
	t.Fatal("a process nosop started survived it")
}

func infraRequest() infra.Request {
	return infra.Request{ID: "0b0f6c1e-54a3-4c0e-9a55-0d8f5f6f2a11", Revision: strings.Repeat("a", 40),
		Name: "host-docker", Mode: "check", Confirm: "host-docker",
		Parameters: map[string]string{"NOSOP_HOST": "elder"},
		Expires:    time.Now().Add(time.Minute).UTC().Format(time.RFC3339)}
}

func infraStep(t *testing.T, request infra.Request) step {
	t.Helper()
	payload, err := json.Marshal(request)
	if err != nil {
		t.Fatal(err)
	}
	return step{OperationID: "infra-operation", StepID: "execute", Type: store.OpInfraRun, Payload: string(payload)}
}

// Catches: a redelivered owner request running twice, nosop receiving a key it
// refuses or the executor's own environment, and raw output reaching the
// journal, the server or the log.
func TestInfraRunReportsSanitizedResultOnce(t *testing.T) {
	t.Setenv("WEPWAWET_FIXTURE", fixtureSecret)
	f := newInfraFixture(t, `echo run >> "$HOME/runs"
printf '%s' "$*" > "$HOME/arguments"
cat > "$HOME/input"
env > "$HOME/environment"
echo `+fixtureSecret+` >&2
echo '{"status":"succeeded","changed":2,"output":"`+fixtureSecret+`"}'
`)
	delivered := infraStep(t, infraRequest())
	for range 2 {
		if err := handle(context.Background(), f.cfg, f.journal, f.client, delivered); err != nil {
			t.Fatal(err)
		}
		status, outcome := f.lastResult(t)
		if status != target.StatusSucceeded || outcome.Status != "succeeded" || outcome.Changed == nil || *outcome.Changed != 2 {
			t.Fatalf("result = %s %+v", status, outcome)
		}
	}
	if f.runs(t) != 1 {
		t.Fatalf("nosop ran %d times", f.runs(t))
	}
	record, _, err := f.journal.Receive(delivered.OperationID, delivered.StepID, delivered.Type)
	if err != nil {
		t.Fatal(err)
	}
	if text := record.Result + f.log.String() + strings.Join(f.received("/api/v1/results"), ""); strings.Contains(text, fixtureSecret) {
		t.Fatalf("raw nosop output escaped: %s", text)
	}
	read := func(name string) string {
		raw, err := os.ReadFile(filepath.Join(f.cfg.Home, name))
		if err != nil {
			t.Fatal(err)
		}
		return string(raw)
	}
	if arguments := read("arguments"); arguments != "--cockpit-run" {
		t.Fatalf("arguments = %q", arguments)
	}
	var input map[string]any
	if err := json.Unmarshal([]byte(read("input")), &input); err != nil {
		t.Fatal(err)
	}
	if _, sent := input["expires"]; sent || len(input) != 6 || input["name"] != "host-docker" {
		t.Fatalf("request = %v", input)
	}
	environment := read("environment")
	if strings.Contains(environment, fixtureSecret) || strings.Contains(environment, "NOSOP_HOST") ||
		!strings.Contains(environment, "PATH="+filepath.Join(f.cfg.Home, ".local", "bin")+":") {
		t.Fatal("nosop did not receive exactly the subject's tool environment")
	}
}

// Catches: an executor restart orphaning the process tree of a running request
// or repeating it, including once the request has expired.
func TestInfraRunInterruptedIsNeverRepeated(t *testing.T) {
	f := newInfraFixture(t, `echo run >> "$HOME/runs"
sleep 60 &
echo $! > "$HOME/child"
wait
`)
	request := infraRequest()
	request.Expires = time.Now().Add(3 * time.Second).UTC().Format(time.RFC3339)
	delivered := infraStep(t, request)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	finished := make(chan error, 1)
	go func() { finished <- handle(ctx, f.cfg, f.journal, f.client, delivered) }()
	child := f.child(t)
	cancel()
	select {
	case err := <-finished:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("shutdown = %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("shutdown did not stop nosop")
	}
	requireGone(t, child)
	if reports := f.received("/api/v1/results"); len(reports) != 0 {
		t.Fatalf("shutdown reported a result: %v", reports)
	}
	time.Sleep(3 * time.Second) // past the expiry
	f.reopen(t)
	if err := handle(context.Background(), f.cfg, f.journal, f.client, delivered); err != nil {
		t.Fatal(err)
	}
	status, outcome := f.lastResult(t)
	if status != target.StatusFailed || outcome.Status != "failed" || outcome.Reason != "execution_failed" || f.runs(t) != 1 {
		t.Fatalf("redelivery = %s %+v after %d runs", status, outcome, f.runs(t))
	}
}

// Catches: a stuck request holding the executor's only mutating lane, or its
// children surviving because they ignore the first signal.
func TestInfraRunTimeoutKillsProcessTree(t *testing.T) {
	defer func(timeout, grace time.Duration) { infraRunTimeout, nosopStopGrace = timeout, grace }(infraRunTimeout, nosopStopGrace)
	infraRunTimeout, nosopStopGrace = 500*time.Millisecond, 200*time.Millisecond
	f := newInfraFixture(t, `trap '' TERM
sleep 60 &
echo $! > "$HOME/child"
echo '{"status":"succeeded"}'
while :; do sleep 1; done
`)
	if err := handle(context.Background(), f.cfg, f.journal, f.client, infraStep(t, infraRequest())); err != nil {
		t.Fatal(err)
	}
	requireGone(t, f.child(t))
	if status, outcome := f.lastResult(t); status != target.StatusFailed || outcome.Reason != "execution_failed" {
		t.Fatalf("timeout = %s %+v", status, outcome)
	}
}

// Catches: a request reaching nosop from another boundary, after expiry or with
// inputs the contract refuses, and a missing nosop looking like a failed run.
func TestInfraRunRejectsBeforeExecution(t *testing.T) {
	for name, test := range map[string]struct {
		change func(*infraFixture, *infra.Request)
		reason string
	}{
		"other host":     {func(f *infraFixture, _ *infra.Request) { f.cfg.boundary = "hickory/jamie" }, "unavailable"},
		"other boundary": {func(f *infraFixture, _ *infra.Request) { f.cfg.boundary = "elder/jdoe" }, "unavailable"},
		"no boundary":    {func(f *infraFixture, _ *infra.Request) { f.cfg.boundary = "" }, "unavailable"},
		"expired": {func(_ *infraFixture, r *infra.Request) {
			r.Expires = time.Now().Add(-time.Second).UTC().Format(time.RFC3339)
		}, "unavailable"},
		"no expiry":   {func(_ *infraFixture, r *infra.Request) { r.Expires = "" }, "invalid_input"},
		"parameter":   {func(_ *infraFixture, r *infra.Request) { r.Parameters["PATH"] = "/tmp" }, "invalid_input"},
		"unconfirmed": {func(_ *infraFixture, r *infra.Request) { r.Confirm = "" }, "invalid_input"},
		"missing nosop": {func(f *infraFixture, _ *infra.Request) {
			os.Remove(nosopPath(f.cfg.Home))
		}, "unavailable"},
	} {
		t.Run(name, func(t *testing.T) {
			f := newInfraFixture(t, `echo run >> "$HOME/runs"
echo '{"status":"succeeded"}'
`)
			request := infraRequest()
			test.change(f, &request)
			if err := handle(context.Background(), f.cfg, f.journal, f.client, infraStep(t, request)); err != nil {
				t.Fatal(err)
			}
			status, outcome := f.lastResult(t)
			if status != target.StatusFailed || outcome.Status != "rejected" || outcome.Reason != test.reason || f.runs(t) != 0 {
				t.Fatalf("result = %s %+v after %d runs", status, outcome, f.runs(t))
			}
		})
	}
}

// Catches: trusting output that does not match the contract or contradicts the
// exit status, and losing a valid refusal because nosop exited nonzero.
func TestInfraRunMapsNosopOutput(t *testing.T) {
	for name, test := range map[string]struct{ script, status, reason string }{
		"refusal":            {`echo '{"status":"rejected","reason":"revision_changed"}'; exit 1`, "rejected", "revision_changed"},
		"contradictory exit": {`echo '{"status":"succeeded"}'; exit 1`, "failed", "execution_failed"},
		"free text reason":   {`echo '{"status":"failed","reason":"` + fixtureSecret + `"}'`, "failed", "execution_failed"},
		"trailing output":    {`echo '{"status":"succeeded"}'; echo ` + fixtureSecret, "failed", "execution_failed"},
		"no output":          {`exit 0`, "failed", "execution_failed"},
		"oversized": {`echo '{"status":"succeeded"}'; head -c 70000 /dev/zero | tr '\0' ' '`,
			"failed", "execution_failed"},
	} {
		t.Run(name, func(t *testing.T) {
			f := newInfraFixture(t, test.script+"\n")
			if err := handle(context.Background(), f.cfg, f.journal, f.client, infraStep(t, infraRequest())); err != nil {
				t.Fatal(err)
			}
			if _, outcome := f.lastResult(t); outcome.Status != test.status || outcome.Reason != test.reason {
				t.Fatalf("result = %+v", outcome)
			}
			if text := f.log.String() + strings.Join(f.received("/api/v1/results"), ""); strings.Contains(text, fixtureSecret) {
				t.Fatalf("raw nosop output escaped: %s", text)
			}
		})
	}
}

const fixtureCatalog = `{"revision":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","hosts":["elder"],
"operations":[{"name":"host-docker","summary":"Docker","target":"elder","risk":"low","status":"approved",
"executor":"ansible","sources":[],"steps":[],"command":"` + fixtureSecret + `"}],
"playbooks":["ansible/playbooks/platform/docker.yml"],"automations":[]}`

// Catches: the catalog being published from a boundary other than the
// controller, waiting a full interval after startup, carrying fields outside
// the contract, or an invalid one being sent or logged.
func TestBridgeInfraPublishesCatalog(t *testing.T) {
	valid := `test "$*" = --cockpit-catalog || exit 1
echo run >> "$HOME/runs"
echo ` + fixtureSecret + ` >&2
cat <<'CATALOG'
` + fixtureCatalog + `
CATALOG
`
	for name, test := range map[string]struct {
		boundary, script string
		published, runs  int
	}{
		"controller":    {"hickory-b/jamie", valid, 1, 1},
		"other host":    {"hickory/jamie", valid, 0, 0},
		"invalid":       {"hickory-b/jamie", "echo run >> \"$HOME/runs\"\necho '{\"revision\":\"" + fixtureSecret + "\"}'\n", 0, 1},
		"not installed": {"hickory-b/jamie", "", 0, 0},
	} {
		t.Run(name, func(t *testing.T) {
			f := newInfraFixture(t, test.script)
			f.cfg.boundary = test.boundary
			// Both hosts still forward local history, even when they cannot publish the catalog.
			dir := filepath.Join(f.cfg.Home, ".local", "state", "nosop", "events")
			if err := os.MkdirAll(dir, 0o700); err != nil {
				t.Fatal(err)
			}
			id := fixtureEventID(1)
			if err := os.WriteFile(filepath.Join(dir, id+".json"), []byte(fixtureEvent(id)), 0o600); err != nil {
				t.Fatal(err)
			}
			stop := bridgeInfra(context.Background(), f.cfg, f.client)
			expected := func() bool {
				return f.runs(t) == test.runs && len(f.received("/api/v1/infra-catalog")) == test.published &&
					len(f.received("/api/v1/infra-events")) == 1
			}
			for deadline := time.Now().Add(5 * time.Second); !expected() && time.Now().Before(deadline); {
				time.Sleep(5 * time.Millisecond)
			}
			// Leave an unexpected publication time to show up before joining.
			time.Sleep(100 * time.Millisecond)
			stop()
			published := f.received("/api/v1/infra-catalog")
			if !expected() {
				t.Fatalf("nosop ran %d times, published %d catalogs and forwarded %d events", f.runs(t), len(published), len(f.received("/api/v1/infra-events")))
			}
			if text := f.log.String() + strings.Join(published, ""); strings.Contains(text, fixtureSecret) {
				t.Fatalf("content outside the contract escaped: %s", text)
			}
		})
	}
}

func fixtureEventID(n int) string {
	return "0b0f6c1e-54a3-4c0e-9a55-" + strings.Repeat(strconv.Itoa(n), 12)
}

func fixtureEvent(id string) string {
	return `{"id":"` + id + `","revision":"` + strings.Repeat("a", 40) + `","name":"host-docker","playbook":"",
"mode":"check","origin":"nosop","started":"2026-12-27T10:00:00Z","finished":"2026-12-27T10:01:00Z",
"status":"succeeded","hosts":["elder"],"output":"` + fixtureSecret + `"}`
}

// Catches: an event being lost before the server stored it, a link, pipe or
// malformed file being sent or blocking the others, and extra content leaving
// the host.
func TestForwardInfraEvents(t *testing.T) {
	f := newInfraFixture(t, "")
	dir := filepath.Join(f.cfg.Home, ".local", "state", "nosop", "events")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	path := func(n int) string { return filepath.Join(dir, fixtureEventID(n)+".json") }
	write := func(path, body string) {
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	outside := filepath.Join(f.cfg.Home, "outside.json")
	write(outside, fixtureEvent(fixtureEventID(1)))
	if err := os.Symlink(outside, path(1)); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Mkfifo(path(2), 0o600); err != nil {
		t.Fatal(err)
	}
	write(path(3), fixtureEvent(fixtureEventID(9)))
	write(path(4), fixtureEvent(fixtureEventID(4))+strings.Repeat(" ", infraEventLimit))
	write(path(5), fixtureEvent(fixtureEventID(5)))
	write(path(6), fixtureEvent(fixtureEventID(6)))
	write(path(7), fixtureEvent(fixtureEventID(7)))
	write(path(8)+".tmp", fixtureEvent(fixtureEventID(8)))

	// The server refuses event 5 for good and is unavailable from event 7 on.
	unavailable := true
	f.answer = func(_ string, body []byte) int {
		switch {
		case bytes.Contains(body, []byte(fixtureEventID(5))):
			return http.StatusBadRequest
		case unavailable && bytes.Contains(body, []byte(fixtureEventID(7))):
			return http.StatusServiceUnavailable
		}
		return http.StatusOK
	}
	exists := func(path string) bool {
		_, err := os.Lstat(path)
		return err == nil
	}
	if unusable := forwardInfraEvents(context.Background(), f.cfg, f.client); unusable != 5 {
		t.Fatalf("unusable files = %d", unusable)
	}
	if exists(path(6)) || !exists(path(7)) {
		t.Fatal("removal did not follow the server's answer")
	}
	unavailable = false
	forwardInfraEvents(context.Background(), f.cfg, f.client)
	if exists(path(7)) {
		t.Fatal("event was not removed once the server stored it")
	}
	for _, kept := range []string{outside, path(1), path(2), path(3), path(4), path(5), path(8) + ".tmp"} {
		if !exists(kept) {
			t.Fatalf("%s was removed", filepath.Base(kept))
		}
	}
	posts := f.received("/api/v1/infra-events")
	if len(posts) != 5 {
		t.Fatalf("posted %d events", len(posts))
	}
	for _, body := range posts {
		var event infra.Event
		if err := json.Unmarshal([]byte(body), &event); err != nil || event.Validate() != nil {
			t.Fatalf("posted event = %s", body)
		}
	}
	if text := f.log.String() + strings.Join(posts, ""); strings.Contains(text, fixtureSecret) {
		t.Fatalf("content outside the contract escaped: %s", text)
	}
}
