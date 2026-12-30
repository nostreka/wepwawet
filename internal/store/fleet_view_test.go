package store_test

import (
	"path/filepath"
	"slices"
	"testing"

	"github.com/nostreka/wepwawet/internal/apppackage"
	"github.com/nostreka/wepwawet/internal/store"
	"github.com/nostreka/wepwawet/internal/token"
)

// Catches: a host application reported as running nothing, or as running its
// selected file, when no completed process observation says so; and a privately
// routed host application reported private although its user service can bind
// any address.
func TestFleetViewKeepsHostApplicationAdoptionAndExposureHonest(t *testing.T) {
	database, err := store.Open(filepath.Join(t.TempDir(), "wepwawet.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	issued, err := token.New()
	if err != nil {
		t.Fatal(err)
	}
	bindDeployment(t, database, "toolbox", "toolbox/deployment", 73, issued)
	repo, err := database.RepositoryByDeployment("toolbox")
	if err != nil {
		t.Fatal(err)
	}
	if err := database.CreateTarget("hickory", []string{"caddy"}); err != nil {
		t.Fatal(err)
	}
	if err := database.CreateExecutor("hickory", "jamie", store.KindUserLinux, "jamie",
		[]string{store.CapabilityHostApplication}); err != nil {
		t.Fatal(err)
	}
	const digest = "sha256:0000000000000000000000000000000000000000000000000000000000000000"
	if _, _, err := database.ImportArtifact("toolbox", "1.0.1", "linux-amd64", digest, 1,
		"test", "https://example.invalid/toolbox", "test", digest); err != nil {
		t.Fatal(err)
	}
	if _, _, err := database.AcceptRevision(store.RevisionInput{
		DeploymentID: repo.DeploymentID, CommitSHA: "live", DocumentSHA: "doc", Detail: `{}`,
		Units: []store.Unit{{Name: "toolbox", Target: "hickory", Executor: "jamie",
			Runtime: "host-application", HostApplication: "toolbox", HostFamily: "toolbox",
			HostVersion: "1.0.1", HostVariant: "linux-amd64", HostDigest: digest, HostPort: 13001,
			State: store.UnitActive, Stateless: true}},
	}, nil); err != nil {
		t.Fatal(err)
	}
	activation, err := database.QueueOperationPayload("hickory", "host-route.activate",
		`{"deployment":"toolbox","unit":"toolbox","target":"hickory","desired_sha":"live"}`)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := database.ClaimNextStep("hickory"); err != nil {
		t.Fatal(err)
	}
	if err := database.CompleteStepForTarget("hickory", activation.ID, "execute",
		store.StatusSucceeded, `{}`); err != nil {
		t.Fatal(err)
	}
	if err := database.ClaimRouteRecords("hickory", "toolbox", "toolbox",
		[]string{"toolbox.example.test"}, "private", true); err != nil {
		t.Fatal(err)
	}
	unit := func() store.FleetUnit {
		t.Helper()
		view, err := database.FleetView()
		if err != nil {
			t.Fatal(err)
		}
		if len(view.Deployments) != 1 || len(view.Deployments[0].Units) != 1 ||
			view.Deployments[0].Units[0].HostApplication == nil {
			t.Fatalf("fleet deployments: %+v", view.Deployments)
		}
		return view.Deployments[0].Units[0]
	}

	before := unit()
	if before.LiveSHA == nil || *before.LiveSHA != "live" || before.Exposure != "unknown" ||
		len(before.Routes) != 1 || before.Routes[0].Exposure != "private" {
		t.Fatalf("privately routed host application: live=%v exposure=%q routes=%+v",
			before.LiveSHA, before.Exposure, before.Routes)
	}
	if host := before.HostApplication; host.Observation != "absent" || host.RunningVersions != nil {
		t.Fatalf("never observed host application: %+v", host)
	}

	// A selector the executor read beside a process observation it could not
	// complete leaves adoption unknown, not empty.
	if err := database.RecordObservedHostUnit("hickory", "jamie", "toolbox", "toolbox",
		"1.0.1", []string{"1.0.0"}, false); err != nil {
		t.Fatal(err)
	}
	if host := unit().HostApplication; host.Observation != "current" || host.SelectedVersion != "1.0.1" ||
		host.RunningVersions != nil {
		t.Fatalf("incomplete process observation: %+v", host)
	}

	// The selected file moved on; the old process has not adopted it yet.
	if err := database.RecordObservedHostUnit("hickory", "jamie", "toolbox", "toolbox",
		"1.0.1", []string{"1.0.0"}, true); err != nil {
		t.Fatal(err)
	}
	if host := unit().HostApplication; host.SelectedVersion != "1.0.1" ||
		!slices.Equal(host.RunningVersions, []string{"1.0.0"}) || host.DesiredVersion != "1.0.1" {
		t.Fatalf("selected and running revisions: %+v", host)
	}
	// Catches: persisted listener absence becoming a completed empty set, a
	// foreign executor replacing it, or unrelated revision reports refreshing it.
	if got := unit().HostApplication.RuntimeIngress; got.Status != "unknown" || got.Observation != "absent" || got.Listeners != nil {
		t.Fatalf("absent ingress: %+v", got)
	}
	for _, snapshot := range []apppackage.Ingress{
		{Status: "observed", Processes: []apppackage.Process{{PID: 123, Version: "1.0.0"}}, Listeners: []apppackage.Listener{{PID: 123, Transport: "tcp", Address: "127.0.0.1", Port: 13001}}},
		{Status: "unknown", Processes: []apppackage.Process{{PID: 123, Version: "1.0.0"}}},
		{Status: "observed", Processes: []apppackage.Process{{PID: 123, Version: "1.0.0"}}, Listeners: []apppackage.Listener{}},
		{Status: "not-running", Processes: []apppackage.Process{}},
	} {
		if err := database.RecordRuntimeIngress("hickory", "jamie", "toolbox", "toolbox", "unit", snapshot); err != nil {
			t.Fatal(err)
		}
		got := unit().HostApplication.RuntimeIngress
		if got.Status != snapshot.Status || got.Observation != "current" || got.ObservedAt == nil || (got.Listeners == nil) != (snapshot.Listeners == nil) || len(got.Listeners) != len(snapshot.Listeners) {
			t.Fatalf("ingress round trip: %+v want %+v", got, snapshot)
		}
		if err := database.RecordRuntimeIngress("hickory", "foreign", "toolbox", "toolbox", "unit", apppackage.Ingress{Status: "unknown"}); err != nil {
			t.Fatal(err)
		}
		if err := database.RecordObservedHostUnit("hickory", "jamie", "toolbox", "toolbox", "1.0.1", nil, false); err != nil {
			t.Fatal(err)
		}
		after := unit().HostApplication.RuntimeIngress
		if after.Status != got.Status || *after.ObservedAt != *got.ObservedAt {
			t.Fatalf("ingress ownership/freshness changed: %+v", after)
		}
	}
	// Catches: a host application behind the enforced loopback filter still
	// judged unknown, or one without it judged by its claims alone.
	if got := unit().Exposure; got != "unknown" {
		t.Fatalf("exposure without the filter = %q", got)
	}
	if err := database.RecordRuntimeIngress("hickory", "jamie", "toolbox", "toolbox", "unit",
		apppackage.Ingress{Status: "unknown", LoopbackOnly: true}); err != nil {
		t.Fatal(err)
	}
	if got := unit().Exposure; got != "private" {
		t.Fatalf("exposure behind the filter = %q", got)
	}
}
