package target

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// Catches: a release restarting the target during a deployment recording that
// deployment as failed, which stops automatic delivery until somebody repeats
// it by hand.
func TestActivationSurvivesTargetRestart(t *testing.T) {
	dir := t.TempDir()
	entered, stopped := filepath.Join(dir, "entered"), filepath.Join(dir, "stopped")
	// Compose runs with a built environment, so the paths are part of the script.
	script := `#!/bin/sh
case "$1" in
compose)
	touch "` + entered + `"
	while [ ! -f "` + stopped + `" ]; do sleep 0.01; done
	echo "Container proof Starting" >&2
	exit 1 ;;
esac
`
	if err := os.WriteFile(filepath.Join(dir, "docker"), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+":"+os.Getenv("PATH"))

	reported := make(chan string, 2)
	central := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var result struct {
			Status string `json:"status"`
		}
		if err := json.NewDecoder(r.Body).Decode(&result); err != nil {
			t.Error(err)
		}
		reported <- result.Status
		json.NewEncoder(w).Encode(ResultResponse{OperationID: "op", StepID: "execute", Status: result.Status})
	}))
	defer central.Close()
	payload, err := json.Marshal(Bundle{Deployment: "proof", Unit: "production", DesiredSHA: "sha",
		Document: "services: {web: {image: i}}\n", Services: []Service{{Name: "web", Image: "i"}}})
	if err != nil {
		t.Fatal(err)
	}
	journal := openTestJournal(t)
	delivered := step{OperationID: "op", StepID: "execute", Type: OpActivate, Payload: string(payload)}
	cfg := Config{API: central.URL, StateDir: t.TempDir(), Log: discardLog()}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- handle(ctx, cfg, journal, central.Client(), delivered) }()
	for deadline := time.Now().Add(10 * time.Second); ; time.Sleep(5 * time.Millisecond) {
		if _, err := os.Stat(entered); err == nil {
			break
		}
		select {
		case err := <-done:
			t.Fatalf("activation ended before Compose ran: %v", err)
		default:
		}
		if time.Now().After(deadline) {
			t.Fatal("activation never reached Compose")
		}
	}
	// The service manager stops the daemon and its Compose command together.
	cancel()
	if err := os.WriteFile(stopped, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := <-done; !errors.Is(err, context.Canceled) {
		t.Fatalf("interrupted activation = %v", err)
	}
	if record, finished, err := journal.Receive("op", "execute", OpActivate); err != nil || finished {
		t.Fatalf("interrupted activation was recorded as %+v, %v", record, err)
	}

	// The redelivery runs it again, and a failure of a running target counts.
	if err := os.Remove(entered); err != nil {
		t.Fatal(err)
	}
	if err := handle(context.Background(), cfg, journal, central.Client(), delivered); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(entered); err != nil {
		t.Fatal("the redelivered activation did not run Compose again")
	}
	if status := <-reported; status != statusFailed || len(reported) != 0 {
		t.Fatalf("reported %q and %d more", status, len(reported))
	}
}
