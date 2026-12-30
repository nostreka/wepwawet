package target

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// stoppableRuntime answers health inspections and can be stopped between them,
// the way a crashing container changes what the next inspection must report.
type stoppableRuntime struct {
	mu      sync.Mutex
	stopped bool
	sha     string
}

func (r *stoppableRuntime) stop() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.stopped = true
}

func (r *stoppableRuntime) Inspect(_, _ string) (UnitState, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.stopped {
		return UnitState{Present: true, Status: "exited", ExitCode: 1, SHA: r.sha}, nil
	}
	return UnitState{Present: true, Status: "running", SHA: r.sha}, nil
}

func discardLog() *slog.Logger { return slog.New(slog.NewTextHandler(io.Discard, nil)) }

func noImages(context.Context) ([]string, error) { return nil, errors.New("not observed") }

func observerJournal(t *testing.T, dir string) *Journal {
	t.Helper()
	journal, err := OpenJournal(filepath.Join(dir, "journal.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { journal.Close() })
	return journal
}

// Catches: the observer re-sending the health snapshot the step lane last had
// time to take, so central keeps calling a unit healthy while its services are
// already stopped, or reviving withdrawn/unknown grant generations from older receipts.
func TestHostObserverHeartbeatsFreshHealth(t *testing.T) {
	dir := t.TempDir()
	journal := observerJournal(t, dir)
	sha := "0123456789012345678901234567890123456789"
	bundle := Bundle{Deployment: "memory", Unit: "jamie", DesiredSHA: sha,
		Services: []Service{{Name: "worker"}}}
	if err := writeHealthDefinition(filepath.Join(dir, "units", bundle.Deployment, bundle.Unit), bundle, nil); err != nil {
		t.Fatal(err)
	}

	// Receipt ordering deliberately shares a timestamp, so rowid breaks ties.
	for i, receipt := range []struct {
		id         string
		generation int
		health     string
		status     string
	}{
		{"sg-live", 1, "egress=running,ingress=running", statusSucceeded},
		{"sg-live", 2, "egress=running,ingress=running", statusSucceeded},
		{"sg-live", 3, "egress=running,ingress=running", statusFailed},
		{"sg-withdrawn", 1, "egress=running,ingress=running", statusSucceeded},
		{"sg-withdrawn", 1, "revoked", statusSucceeded},
		{"sg-incomplete", 1, "egress=running,ingress=running", statusSucceeded},
		{"sg-incomplete", 0, "egress=running,ingress=running", statusSucceeded},
	} {
		id := fmt.Sprintf("grant-%d", i)
		if _, _, err := journal.Receive(id, "execute", OpActivate); err != nil {
			t.Fatal(err)
		}
		body := encodeResult(ActivationResult{ServiceGrants: []ServiceGrantStatus{{
			ID: receipt.id, Side: ServiceGrantSideBoth,
			IngressGeneration: receipt.generation, EgressGeneration: receipt.generation, ProxyHealth: receipt.health,
		}}})
		if err := journal.Finish(id, "execute", receipt.status, body); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := journal.db.Exec(`UPDATE steps SET completed_at = '2026-10-29 00:00:00'`); err != nil {
		t.Fatal(err)
	}

	received := make(chan HostFacts, 64)
	central := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var facts HostFacts
		if err := json.NewDecoder(r.Body).Decode(&facts); err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		select {
		case received <- facts:
		default:
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer central.Close()

	runtime := &stoppableRuntime{sha: sha}
	var collected atomic.Int64
	host := HostFacts{OS: "debian", Version: "13", Architecture: "amd64"}
	observer := hostObserver{
		Config:  Config{API: central.URL, StateDir: dir, Log: discardLog()},
		Client:  central.Client(),
		Journal: journal,
		Observe: func() HealthRuntime { return runtime },
		// A cadence a long backup step would swallow whole in the old loop.
		Interval: 10 * time.Millisecond,
		Images:   noImages,
		Collect: func(context.Context) (HostFacts, error) {
			collected.Add(1)
			return host, nil
		},
	}
	// The seed carries a healthy report with no services: only a fresh
	// inspection can produce the per-service detail asserted below.
	seed := host
	seed.CurrentHealth = []HealthReport{{Deployment: bundle.Deployment, Unit: bundle.Unit,
		LiveSHA: sha, Status: HealthHealthy}}
	stop := observer.start(context.Background(), seed)
	defer stop()

	first := awaitHeartbeat(t, received)
	if len(first.CurrentHealth) != 1 || first.CurrentHealth[0].Status != HealthHealthy ||
		len(first.CurrentHealth[0].Services) != 1 {
		t.Fatalf("first heartbeat did not carry a fresh inspection: %+v", first.CurrentHealth)
	}
	if len(first.ServiceGrants) != 1 || first.ServiceGrants[0].ID != "sg-live" ||
		first.ServiceGrants[0].IngressGeneration != 2 || first.ServiceGrants[0].EgressGeneration != 2 ||
		first.ServiceGrants[0].ProxyHealth != "egress=running,ingress=running" {
		t.Fatalf("heartbeat did not join newest applied receipt and live proxies: %+v", first.ServiceGrants)
	}
	runtime.stop()
	deadline := time.After(5 * time.Second)
	for {
		select {
		case facts := <-received:
			if len(facts.CurrentHealth) == 1 && facts.CurrentHealth[0].Status == HealthDegraded {
				if len(facts.ServiceGrants) != 1 || facts.ServiceGrants[0].ProxyHealth != "egress=exited,ingress=exited" {
					t.Fatalf("heartbeat reused successful receipt health for stopped proxies: %+v", facts.ServiceGrants)
				}
				if collected.Load() == 0 {
					t.Fatal("the observer never re-read the host's own facts between heartbeats")
				}
				return
			}
		case <-deadline:
			t.Fatal("the observer kept reporting an earlier health snapshot after the service stopped")
		}
	}
}

// Catches: a stopped daemon leaving its observer behind, so central still
// receives liveness for a target that is no longer running.
func TestHostObserverStopsWithTheDaemon(t *testing.T) {
	dir := t.TempDir()
	journal := observerJournal(t, dir)

	var beats atomic.Int64
	arrived := make(chan struct{}, 1)
	central := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.Copy(io.Discard, r.Body)
		beats.Add(1)
		select {
		case arrived <- struct{}{}:
		default:
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer central.Close()

	host := HostFacts{OS: "debian", Version: "13", Architecture: "amd64"}
	observer := hostObserver{
		Config:   Config{API: central.URL, StateDir: dir, Log: discardLog()},
		Client:   central.Client(),
		Journal:  journal,
		Observe:  func() HealthRuntime { return &stoppableRuntime{} },
		Interval: 5 * time.Millisecond,
		Images:   noImages,
		Collect:  func(context.Context) (HostFacts, error) { return host, nil },
	}
	stop := observer.start(context.Background(), host)
	select {
	case <-arrived:
	case <-time.After(5 * time.Second):
		t.Fatal("the observer sent no heartbeat")
	}

	stop()
	settled := beats.Load()
	time.Sleep(100 * time.Millisecond)
	if extra := beats.Load() - settled; extra != 0 {
		t.Fatalf("the observer sent %d heartbeats after the daemon stopped", extra)
	}
}

func awaitHeartbeat(t *testing.T, received <-chan HostFacts) HostFacts {
	t.Helper()
	select {
	case facts := <-received:
		return facts
	case <-time.After(5 * time.Second):
		t.Fatal("no heartbeat arrived")
		return HostFacts{}
	}
}
