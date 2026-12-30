package target

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type healthRuntime struct {
	states map[string]UnitState
}

func (r healthRuntime) Inspect(_ string, service string) (UnitState, error) {
	return r.states[service], nil
}

// Catches: periodic health drifting from activation's readiness classes, such
// as treating an exited long-lived service or a running one-shot as healthy.
func TestInspectCurrentHealthUsesActivationReadiness(t *testing.T) {
	dir := t.TempDir()
	sha := "0123456789012345678901234567890123456789"
	bundle := Bundle{
		Deployment: "memory", Unit: "jamie", DesiredSHA: sha,
		Services: []Service{
			{Name: "migrate", OneShot: true},
			{Name: "api", Healthcheck: true},
			{Name: "worker"},
		},
	}
	unitDir := filepath.Join(dir, "units", bundle.Deployment, bundle.Unit)
	if err := writeHealthDefinition(unitDir, bundle, nil); err != nil {
		t.Fatal(err)
	}
	runtime := healthRuntime{states: map[string]UnitState{
		"migrate": {Present: true, Status: "exited", ExitCode: 0, SHA: sha},
		"api":     {Present: true, Status: "running", Health: "healthy", SHA: sha},
		"worker":  {Present: true, Status: "running", SHA: sha},
	}}

	reports, err := InspectCurrentHealth(dir, runtime, nil)
	if err != nil || len(reports) != 1 || reports[0].Status != HealthHealthy {
		t.Fatalf("healthy reports=%+v err=%v", reports, err)
	}
	if len(reports[0].Services) != 3 {
		t.Fatalf("service reasons=%+v", reports[0].Services)
	}

	state := runtime.states["worker"]
	state.Status = "exited"
	runtime.states["worker"] = state
	reports, err = InspectCurrentHealth(dir, runtime, nil)
	if err != nil || len(reports) != 1 || reports[0].Status != HealthDegraded {
		t.Fatalf("degraded reports=%+v err=%v", reports, err)
	}
	if got := reports[0].Services[2].Reason; got != "service worker exited 0 and is not a declared one-shot" {
		t.Fatalf("worker reason=%q", got)
	}
}

// Catches: retained retired bundles or host-route directories causing false
// Compose health errors, or filtering hiding a later successful activation.
func TestCurrentHealthUsesLastSuccessfulUnitLifecycle(t *testing.T) {
	root := t.TempDir()
	journal, err := OpenJournal(filepath.Join(root, "journal.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer journal.Close()
	finish := func(id, typ, status, result string) {
		t.Helper()
		if _, _, err := journal.Receive(id, "execute", typ); err != nil {
			t.Fatal(err)
		}
		if err := journal.Finish(id, "execute", status, result); err != nil {
			t.Fatal(err)
		}
	}
	retained := filepath.Join(root, "units", "browser", "old")
	missing := filepath.Join(root, "units", "browser", "missing")
	hostRoute := filepath.Join(root, "units", "tet", "application")
	if err := os.MkdirAll(hostRoute, 0o700); err != nil {
		t.Fatal(err)
	}
	finish("host-active", OpHostRouteActivate, statusSucceeded, `{"deployment":"tet","unit":"application"}`)
	finish("failed-compose", OpActivate, statusFailed, `{"deployment":"tet","unit":"application"}`)
	if _, _, err := journal.Receive("pending-compose", "execute", OpActivate); err != nil {
		t.Fatal(err)
	}
	compose := []byte("services:\n  browser:\n    image: browser:latest\n")
	for _, dir := range []string{retained, missing} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "compose.yaml"), compose, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	finish("old-active", OpActivate, statusSucceeded, `{"deployment":"browser","unit":"old"}`)
	finish("old-retired", OpRetire, statusSucceeded, `{"deployment":"browser","unit":"old","retired":true}`)
	finish("failed-reactivation", OpActivate, statusFailed, `{"deployment":"browser","unit":"old"}`)
	if _, _, err := journal.Receive("pending-reactivation", "execute", OpActivate); err != nil {
		t.Fatal(err)
	}
	bundle := Bundle{Deployment: "browser", Unit: "live", DesiredSHA: strings.Repeat("a", 40),
		Services: []Service{{Name: "live"}}}
	if err := writeHealthDefinition(filepath.Join(root, "units", "browser", "live"), bundle, nil); err != nil {
		t.Fatal(err)
	}
	runtime := healthRuntime{states: map[string]UnitState{
		"live": {Present: true, Status: "running", SHA: bundle.DesiredSHA},
	}}
	excluded, err := journal.ComposeHealthExclusions()
	if err != nil || !excluded["browser/old"] || !excluded["tet/application"] {
		t.Fatalf("Compose health exclusions=%v err=%v", excluded, err)
	}
	reports, err := InspectCurrentHealth(root, runtime, excluded)
	if len(reports) != 1 || reports[0].Unit != "live" || reports[0].Status != HealthHealthy ||
		err == nil || !strings.Contains(err.Error(), "browser/missing") || strings.Contains(err.Error(), "browser/old") ||
		strings.Contains(err.Error(), "tet/application") {
		t.Fatalf("active health=%+v err=%v", reports, err)
	}
	if body, err := os.ReadFile(filepath.Join(retained, "compose.yaml")); err != nil || string(body) != string(compose) {
		t.Fatalf("retained recovery bundle changed: %q %v", body, err)
	}
	finish("pending-reactivation", OpActivate, statusSucceeded, `{"deployment":"browser","unit":"old"}`)
	finish("pending-compose", OpActivate, statusSucceeded, `{"deployment":"tet","unit":"application"}`)
	excluded, err = journal.ComposeHealthExclusions()
	if err != nil || excluded["browser/old"] || excluded["tet/application"] {
		t.Fatalf("successful Compose activation remains excluded: %v %v", excluded, err)
	}
	_, err = InspectCurrentHealth(root, runtime, excluded)
	if err == nil || !strings.Contains(err.Error(), "browser/old: live revision is not observable") ||
		!strings.Contains(err.Error(), "tet/application") {
		t.Fatalf("reactivated unit's missing runtime was hidden: %v", err)
	}
}
