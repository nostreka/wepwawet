package store_test

import (
	"path/filepath"
	"testing"

	"github.com/nostreka/wepwawet/internal/store"
)

// Catches: the operator readback calling a compound activation complete from an
// intermediate stage — a fleet run whose first provider succeeded while the
// consumer has not run, or a user-executor application half whose system-target
// route operation does not exist yet.
func TestOperationViewIsPendingUntilEveryStageSucceeds(t *testing.T) {
	database, err := store.Open(filepath.Join(t.TempDir(), "wepwawet.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()

	run := planProofFleetRun(t, database)
	view, err := database.OperationViewByID(run.OperationID)
	if err != nil {
		t.Fatal(err)
	}
	if view.Kind != store.OperationKindFleet || view.RunID != run.ID || len(view.Stages) != 2 {
		t.Fatalf("provider operation did not project its whole run: %+v", view)
	}
	if _, err := database.ClaimNextStep("dogwood"); err != nil {
		t.Fatal(err)
	}
	if err := database.CompleteStepForTarget("dogwood", run.OperationID, "execute",
		store.StatusSucceeded, `{}`); err != nil {
		t.Fatal(err)
	}
	view, err = database.OperationViewByID(run.OperationID)
	if err != nil {
		t.Fatal(err)
	}
	if view.Status != store.OperationPending {
		t.Fatalf("run reported %s after only its first provider succeeded: %+v", view.Status, view.Stages)
	}
	if view.Stages[0].Status != store.StatusSucceeded || view.Stages[1].Status == store.StatusSucceeded {
		t.Fatalf("stages do not follow the run: %+v", view.Stages)
	}

	// A host-application activation is complete only once the system target has
	// published its route, and that operation exists only after the executor
	// half is durably succeeded.
	if err := database.CreateTarget("hickory", []string{"caddy"}); err != nil {
		t.Fatal(err)
	}
	if err := database.CreateExecutor("hickory", "jamie", store.KindUserLinux, "jamie",
		[]string{store.CapabilityHostApplication}); err != nil {
		t.Fatal(err)
	}
	toolbox := registerDeployment(t, database, "toolbox", 73)
	const digest = "sha256:0000000000000000000000000000000000000000000000000000000000000000"
	if _, _, err := database.ImportArtifact("toolbox", "1.0.0", "linux-amd64", digest, 1,
		"test", "https://example.invalid/toolbox", "test", digest); err != nil {
		t.Fatal(err)
	}
	if _, _, err := database.AcceptRevision(store.RevisionInput{
		DeploymentID: toolbox.DeploymentID, CommitSHA: "t1", DocumentSHA: "doc", Detail: `{}`,
		Units: []store.Unit{{Name: "toolbox", Target: "hickory", Executor: "jamie",
			Runtime: "host-application", HostApplication: "toolbox", HostFamily: "toolbox",
			HostVersion: "1.0.0", HostVariant: "linux-amd64", HostDigest: digest, HostPort: 13001,
			State: store.UnitActive, Stateless: true}},
	}, refuseDestruction); err != nil {
		t.Fatal(err)
	}
	source, err := database.QueueExecutorOperation("hickory", "jamie",
		store.OpHostApplicationActivate, `{"deployment":"toolbox","unit":"toolbox","target":"hickory","desired_sha":"t1"}`)
	if err != nil {
		t.Fatal(err)
	}
	step, err := database.ClaimNextExecutorStep("hickory", "jamie")
	if err != nil {
		t.Fatal(err)
	}
	if err := database.CompleteStepForExecutor("hickory", "jamie", source.ID, step.StepKey,
		store.StatusSucceeded, `{"healthy":true}`); err != nil {
		t.Fatal(err)
	}
	view, err = database.OperationViewByID(source.ID)
	if err != nil {
		t.Fatal(err)
	}
	if view.Status != store.OperationPending || len(view.Stages) != 2 ||
		view.Stages[1].Status != store.StageAbsent {
		t.Fatalf("succeeded executor half without its route handoff reported %s: %+v", view.Status, view.Stages)
	}
	if view.Stages[0].Boundary != "executor:hickory/jamie" {
		t.Fatalf("execution boundary = %q", view.Stages[0].Boundary)
	}
	route, err := database.EnsureHandoffOperation(source.ID, "hickory",
		"host-route.activate", source.Step.Payload)
	if err != nil {
		t.Fatal(err)
	}
	view, err = database.OperationViewByID(source.ID)
	if err != nil {
		t.Fatal(err)
	}
	if view.Status != store.OperationPending || view.Stages[1].OperationID != route.ID {
		t.Fatalf("queued route handoff did not become the second stage: %+v", view)
	}
	if _, err := database.ClaimNextStep("hickory"); err != nil {
		t.Fatal(err)
	}
	if err := database.CompleteStepForTarget("hickory", route.ID, "execute",
		store.StatusSucceeded, `{}`); err != nil {
		t.Fatal(err)
	}
	view, err = database.OperationViewByID(source.ID)
	if err != nil {
		t.Fatal(err)
	}
	if view.Status != store.OperationSucceeded {
		t.Fatalf("both halves succeeded but the view is %s: %+v", view.Status, view.Stages)
	}
}

// planProofFleetRun declares one exported fleet endpoint and its importer, then
// plans the provider-first run the consumer's activation needs.
func planProofFleetRun(t *testing.T, database *store.Store) store.FleetGrantRun {
	t.Helper()
	producer := registerDeployment(t, database, "queue", 71)
	consumer := registerDeployment(t, database, "worker", 72)
	for _, id := range []string{"dogwood", "alder"} {
		if err := database.CreateTarget(id, []string{"compose"}); err != nil {
			t.Fatal(err)
		}
	}
	if _, _, err := database.AcceptRevision(store.RevisionInput{
		DeploymentID: producer.DeploymentID, CommitSHA: "p1", DocumentSHA: "doc", Detail: `{}`,
		Units: []store.Unit{{Name: "one", Target: "dogwood", State: store.UnitActive, Stateless: true}},
		Secrets: []store.SecretDeclaration{{
			SecretID: "nats", Source: store.SecretSourceGenerated, Scope: store.ScopeDeployment,
			State: store.SecretActive, ExportLocality: "fleet", Type: store.SecretTypeServiceEndpoint,
			Endpoint: "broker.tcp", Port: 4222, Protocol: "tcp",
		}},
	}, refuseDestruction); err != nil {
		t.Fatal(err)
	}
	if _, _, err := database.AcceptRevision(store.RevisionInput{
		DeploymentID: consumer.DeploymentID, CommitSHA: "c1", DocumentSHA: "doc", Detail: `{}`,
		Units: []store.Unit{{Name: "one", Target: "alder", State: store.UnitActive, Stateless: true}},
		Secrets: []store.SecretDeclaration{{SecretID: "queue", Source: store.SecretSourceImport,
			State: store.SecretActive, ImportID: "deployment/queue/nats"}},
		Bindings: []store.ServiceBinding{{Service: "jobs", Alias: "queue"}},
	}, refuseDestruction); err != nil {
		t.Fatal(err)
	}
	grants, err := database.WorkloadGrants("worker")
	if err != nil || len(grants) != 1 {
		t.Fatalf("fleet grants = %+v, err=%v", grants, err)
	}
	run, err := database.PlanFleetGrantRun("worker", "one", "c1", []string{grants[0].ID},
		[]store.FleetGrantParticipantSpec{
			{Deployment: "queue", Unit: "one", TargetID: "dogwood", Role: store.FleetRoleProvider,
				Operation: "unit.activate", Payload: `{"deployment":"queue","unit":"one","target":"dogwood","desired_sha":"p1"}`},
			{Deployment: "worker", Unit: "one", TargetID: "alder", Role: store.FleetRoleConsumer,
				Operation: "unit.activate", Payload: `{"deployment":"worker","unit":"one","target":"alder","desired_sha":"c1"}`},
		})
	if err != nil {
		t.Fatal(err)
	}
	return run
}

// Catches: the minute planner loading finished captures again, or missing one
// that is still queued or running and queueing the same event twice.
func TestOpenBackupOperationsLeavesOutFinishedOnes(t *testing.T) {
	database, err := store.Open(filepath.Join(t.TempDir(), "wepwawet.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	const typ = "backup.run"
	open := map[string]bool{}
	for target, status := range map[string]string{
		"queued": store.StatusQueued, "running": store.StatusRunning,
		"done": store.StatusSucceeded, "broken": store.StatusFailed,
	} {
		if err := database.CreateTarget(target, nil); err != nil {
			t.Fatal(err)
		}
		operation, err := database.QueueOperationPayload(target, typ, `{}`)
		if err != nil {
			t.Fatal(err)
		}
		open[operation.ID] = status == store.StatusQueued || status == store.StatusRunning
		if status == store.StatusQueued {
			continue
		}
		if _, err := database.ClaimNextStep(target); err != nil {
			t.Fatal(err)
		}
		if status != store.StatusRunning {
			if err := database.CompleteStepForTarget(target, operation.ID, "execute", status, `{}`); err != nil {
				t.Fatal(err)
			}
		}
	}
	operations, err := database.OpenBackupOperations(typ)
	if err != nil {
		t.Fatal(err)
	}
	if len(operations) != 2 || !open[operations[0].ID] || !open[operations[1].ID] {
		t.Fatalf("open operations = %+v", operations)
	}
	if all, err := database.BackupOperations(typ); err != nil || len(all) != 4 {
		t.Fatalf("BackupOperations = %d, %v", len(all), err)
	}
}
