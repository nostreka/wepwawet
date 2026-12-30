package store_test

import (
	"errors"
	"path/filepath"
	"testing"

	"github.com/nostreka/wepwawet/internal/store"
)

// Catches: an automatic fleet run queueing past a provider lane that became busy
// or a provider revision superseded during preparation, or latest attempts that
// hide a provider's own failed activation, fail a succeeded provider because its
// consumer failed, hide a provider failure from the consumer, or hide a newer
// activation queued without delivery metadata.
func TestAutomaticFleetActivationAdmissionAndLatestAttempt(t *testing.T) {
	database, err := store.Open(filepath.Join(t.TempDir(), "wepwawet.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	producer := registerDeployment(t, database, "queue", 81)
	consumer := registerDeployment(t, database, "worker", 82)
	for _, target := range []struct{ id, address string }{{"dogwood", "100.99.0.10"}, {"alder", "100.99.0.11"}} {
		if err := database.CreateTarget(target.id, []string{"compose"}); err != nil {
			t.Fatal(err)
		}
		if err := database.SetAddress(target.id, target.address); err != nil {
			t.Fatal(err)
		}
		if err := database.SetM2MPortRange(target.id, 15440, 15449); err != nil {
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
	const consumerPayload = `{"deployment":"worker","unit":"one","target":"alder","desired_sha":"c1"}`
	plan := func(providerSHA string) (store.FleetGrantRun, error) {
		stamp, err := database.UnitDeliveryWorkStamp("worker")
		if err != nil {
			t.Fatal(err)
		}
		providerStamp, err := database.UnitDeliveryWorkStamp("queue")
		if err != nil {
			t.Fatal(err)
		}
		return database.PlanUnitActivationFleetRun(store.UnitActivation{Automatic: true, Digest: "worker-c1", WorkStamp: stamp, ProviderWork: map[string]string{"queue": providerStamp}},
			"worker", "one", "c1", []string{grants[0].ID}, []store.FleetGrantParticipantSpec{
				{Deployment: "queue", Unit: "one", TargetID: "dogwood", Role: store.FleetRoleProvider, Operation: "unit.activate",
					Payload: `{"deployment":"queue","unit":"one","target":"dogwood","desired_sha":"` + providerSHA + `"}`},
				{Deployment: "worker", Unit: "one", TargetID: "alder", Role: store.FleetRoleConsumer, Operation: "unit.activate",
					Payload: consumerPayload},
			})
	}
	complete := func(target, operationID, status string) {
		t.Helper()
		if _, err := database.ClaimNextStep(target); err != nil {
			t.Fatal(err)
		}
		if err := database.CompleteStepForTarget(target, operationID, "execute", status, `{}`); err != nil {
			t.Fatal(err)
		}
	}
	latest := func(deployment string, want store.UnitDeliveryAttempt) {
		t.Helper()
		attempt, err := database.LatestUnitDeliveryAttempt(deployment, "one")
		if err != nil || attempt != want {
			t.Fatalf("%s latest attempt = %+v, err=%v; want %+v", deployment, attempt, err, want)
		}
	}
	if _, err := plan("p0"); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("automatic fleet run admitted a superseded provider revision: %v", err)
	}
	marker, err := database.QueueOperation("dogwood", "proof.marker")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := plan("p1"); !errors.Is(err, store.ErrBusy) {
		t.Fatalf("automatic fleet run queued past a busy provider lane: %v", err)
	}
	if _, err := database.LatestUnitDeliveryAttempt("worker", "one"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("refused automatic fleet run left an attempt: %v", err)
	}
	complete("dogwood", marker.ID, store.StatusFailed)

	failed, err := plan("p1")
	if err != nil {
		t.Fatal(err)
	}
	complete("dogwood", failed.OperationID, store.StatusFailed)
	latest("worker", store.UnitDeliveryAttempt{ID: failed.ID, SHA: "c1", Digest: "worker-c1", Status: store.OperationFailed})
	latest("queue", store.UnitDeliveryAttempt{ID: failed.OperationID, SHA: "p1", Status: store.OperationFailed})

	retry, err := plan("p1")
	if err != nil {
		t.Fatal(err)
	}
	complete("dogwood", retry.OperationID, store.StatusSucceeded)
	progressed, err := database.FleetGrantRunByID(retry.ID)
	if err != nil || len(progressed.Participants) != 2 || progressed.Participants[1].OperationID == "" {
		t.Fatalf("run after provider = %+v, err=%v", progressed, err)
	}
	complete("alder", progressed.Participants[1].OperationID, store.StatusFailed)
	latest("queue", store.UnitDeliveryAttempt{ID: retry.OperationID, SHA: "p1", Status: store.OperationSucceeded})
	latest("worker", store.UnitDeliveryAttempt{ID: retry.ID, SHA: "c1", Digest: "worker-c1", Status: store.OperationFailed})

	direct, err := database.QueueOperationPayload("alder", "unit.activate", consumerPayload)
	if err != nil {
		t.Fatal(err)
	}
	latest("worker", store.UnitDeliveryAttempt{ID: direct.ID, SHA: "c1", Status: store.OperationPending})
}

// Catches: automatic admission joining deployment work already in progress or
// queueing a revision superseded after evaluation, or recording an attempt for
// work it refused.
func TestAutomaticUnitActivationAdmission(t *testing.T) {
	database, err := store.Open(filepath.Join(t.TempDir(), "wepwawet.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	repo := registerDeployment(t, database, "app", 83)
	for _, id := range []string{"alder", "dogwood"} {
		if err := database.CreateTarget(id, []string{"compose"}); err != nil {
			t.Fatal(err)
		}
	}
	accept := func(sha string) {
		t.Helper()
		if _, _, err := database.AcceptRevision(store.RevisionInput{
			DeploymentID: repo.DeploymentID, CommitSHA: sha, DocumentSHA: "doc", Detail: `{}`,
			Units: []store.Unit{{Name: "one", Target: "alder", State: store.UnitActive},
				{Name: "two", Target: "dogwood", State: store.UnitActive}},
		}, refuseDestruction); err != nil {
			t.Fatal(err)
		}
	}
	payload := func(unit, target, sha string) string {
		return `{"deployment":"app","unit":"` + unit + `","target":"` + target + `","desired_sha":"` + sha + `"}`
	}
	accept("a1")
	manual, err := database.QueueUnitActivation(store.UnitActivation{Digest: "one-a1"},
		"alder", "", "unit.activate", payload("one", "alder", "a1"))
	if err != nil {
		t.Fatal(err)
	}
	stamp, err := database.UnitDeliveryWorkStamp("app")
	if err != nil {
		t.Fatal(err)
	}
	stale := store.UnitActivation{Automatic: true, Digest: "two-a1", WorkStamp: stamp}
	if _, err := database.QueueUnitActivation(stale, "dogwood", "", "unit.activate",
		payload("two", "dogwood", "a1")); !errors.Is(err, store.ErrBusy) {
		t.Fatalf("automatic activation joined deployment work in progress: %v", err)
	}
	if _, err := database.ClaimNextStep("alder"); err != nil {
		t.Fatal(err)
	}
	if err := database.CompleteStepForTarget("alder", manual.ID, "execute", store.StatusSucceeded, `{}`); err != nil {
		t.Fatal(err)
	}
	if _, err := database.QueueUnitActivation(stale, "dogwood", "", "unit.activate",
		payload("two", "dogwood", "a1")); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("automatic activation used evaluation preceding completed sibling work: %v", err)
	}
	accept("a2")
	if _, err := database.QueueUnitActivation(stale, "dogwood", "", "unit.activate",
		payload("two", "dogwood", "a1")); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("automatic activation admitted a superseded revision: %v", err)
	}
	if _, err := database.LatestUnitDeliveryAttempt("app", "two"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("refused automatic activation recorded an attempt: %v", err)
	}
	stamp, err = database.UnitDeliveryWorkStamp("app")
	if err != nil {
		t.Fatal(err)
	}
	queued, err := database.QueueUnitActivation(store.UnitActivation{Automatic: true, Digest: "two-a2", WorkStamp: stamp},
		"dogwood", "", "unit.activate", payload("two", "dogwood", "a2"))
	if err != nil {
		t.Fatal(err)
	}
	attempt, err := database.LatestUnitDeliveryAttempt("app", "two")
	want := store.UnitDeliveryAttempt{ID: queued.ID, SHA: "a2", Digest: "two-a2", Status: store.OperationPending}
	if err != nil || attempt != want {
		t.Fatalf("latest attempt = %+v, err=%v; want %+v", attempt, err, want)
	}
}
