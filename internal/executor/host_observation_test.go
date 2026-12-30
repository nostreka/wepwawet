package executor

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"testing"
	"time"

	"github.com/nostreka/wepwawet/internal/hostapp"
	"github.com/nostreka/wepwawet/internal/machine"
)

type observedServices struct{ state hostapp.ServiceState }

func (s observedServices) Activate(hostapp.Service) error { return nil }
func (s observedServices) Inspect(hostapp.Service) (hostapp.ServiceState, error) {
	return s.state, nil
}
func (s observedServices) Resume(hostapp.Service) error { return nil }
func (s observedServices) Retire(hostapp.Service) error { return nil }

// Catches: an active host service whose process the scan cannot find below its
// root (another mount view or a symlinked home) reported as running nothing,
// which would read as proof that no old revision still serves.
func TestHeartbeatReportsHostUnitAdoptionOnlyWhenObserved(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("host application services are Linux user services")
	}
	cfg := Config{Home: t.TempDir(), StateDir: t.TempDir(),
		Log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	root := hostapp.ServiceRoot(cfg.Home, "toolbox", "toolbox")
	if err := os.MkdirAll(hostapp.RevisionDir(root, "1.0.1"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join("releases", "1.0.1"), hostapp.Selector(root)); err != nil {
		t.Fatal(err)
	}
	if err := remember(cfg, known{Deployment: "toolbox", Name: "toolbox", Application: "toolbox",
		HostUnit: true, DesiredSHA: "live", Version: "1.0.1", Port: 1, HealthPath: "/"}); err != nil {
		t.Fatal(err)
	}
	reported := make(chan machine.ExecutorFacts, 1)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var facts machine.ExecutorFacts
		if err := json.NewDecoder(r.Body).Decode(&facts); err != nil {
			t.Error(err)
		}
		reported <- facts
	}))
	defer server.Close()
	cfg.API = server.URL
	observe := func(active bool) machine.ObservedHostUnit {
		return observeHostUnit(t, cfg, server.Client(), reported, hostapp.ServiceState{Active: active})
	}

	if unit := observe(true); unit.Selected != "1.0.1" || unit.RunningObserved || unit.Running != nil {
		t.Fatalf("active service without an observed process: %+v", unit)
	}
	if unit := observe(false); unit.Selected != "1.0.1" || !unit.RunningObserved || len(unit.Running) != 0 {
		t.Fatalf("inactive service: %+v", unit)
	}
}

// Catches: an interpreted host application (its executable is the
// interpreter, its script reached through the selector) that started before a
// new selection reported as running that newly selected revision.
func TestHeartbeatBindsInterpretedHostUnitOnlyToSelectorAtStart(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("host application services are Linux user services")
	}
	cfg := Config{Home: t.TempDir(), StateDir: t.TempDir(),
		Log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	root := hostapp.ServiceRoot(cfg.Home, "tet", "tet")
	selectRevision := func(version string) {
		t.Helper()
		if err := os.MkdirAll(hostapp.RevisionDir(root, version), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(hostapp.RevisionDir(root, version), "application"),
			[]byte("sleep 30\n"), 0o755); err != nil {
			t.Fatal(err)
		}
		staged := hostapp.Selector(root) + ".selecting"
		if err := os.Symlink(filepath.Join("releases", version), staged); err != nil {
			t.Fatal(err)
		}
		if err := os.Rename(staged, hostapp.Selector(root)); err != nil {
			t.Fatal(err)
		}
	}
	if err := remember(cfg, known{Deployment: "tet", Name: "tet", Application: "tet",
		HostUnit: true, DesiredSHA: "live", Version: "1.0.0", Port: 1, HealthPath: "/"}); err != nil {
		t.Fatal(err)
	}
	reported := make(chan machine.ExecutorFacts, 1)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var facts machine.ExecutorFacts
		if err := json.NewDecoder(r.Body).Decode(&facts); err != nil {
			t.Error(err)
		}
		reported <- facts
	}))
	defer server.Close()
	cfg.API = server.URL

	selectRevision("1.0.0")
	// Filesystem timestamps are coarse; keep the selection clearly before the start.
	time.Sleep(50 * time.Millisecond)
	process := exec.Command("/bin/sh", hostapp.SelectorExecutable(root))
	if err := process.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { process.Process.Kill(); process.Wait() })
	started := hostapp.ServiceState{Active: true, MainPID: process.Process.Pid, MainStartedAt: time.Now()}

	if unit := observeHostUnit(t, cfg, server.Client(), reported, started); !unit.RunningObserved ||
		!slices.Equal(unit.Running, []string{"1.0.0"}) {
		t.Fatalf("interpreted process started through the current selector: %+v", unit)
	}
	time.Sleep(50 * time.Millisecond)
	selectRevision("1.0.1")
	if unit := observeHostUnit(t, cfg, server.Client(), reported, started); unit.Selected != "1.0.1" ||
		unit.RunningObserved || unit.Running != nil {
		t.Fatalf("interpreted process that predates the selection: %+v", unit)
	}
}

func observeHostUnit(t *testing.T, cfg Config, client *http.Client, reported chan machine.ExecutorFacts,
	state hostapp.ServiceState) machine.ObservedHostUnit {
	t.Helper()
	cfg.HostServices = observedServices{state: state}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := heartbeat(ctx, cfg, client); err != nil {
		t.Fatal(err)
	}
	facts := <-reported
	if len(facts.HostUnits) != 1 {
		t.Fatalf("host units: %+v", facts.HostUnits)
	}
	return facts.HostUnits[0]
}
