package store_test

import (
	"errors"
	"path/filepath"
	"testing"

	"github.com/nostreka/wepwawet/internal/store"
)

// Catches: a fleet consumer being queued before provider ingress succeeds, or
// revocation releasing its listener before the provider has stopped accepting it.
func TestFleetServiceGrantRunOrdersParticipantsAndListenerRelease(t *testing.T) {
	database, err := store.Open(filepath.Join(t.TempDir(), "wepwawet.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	producer := registerDeployment(t, database, "queue", 71)
	consumer := registerDeployment(t, database, "worker", 72)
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
	providerUnits := []store.Unit{{Name: "one", Target: "dogwood", State: store.UnitActive, Stateless: true}}
	consumerUnits := []store.Unit{{Name: "one", Target: "alder", State: store.UnitActive, Stateless: true}}
	exported := store.SecretDeclaration{
		SecretID: "nats", Source: store.SecretSourceGenerated, Scope: store.ScopeDeployment,
		State: store.SecretActive, ExportLocality: "fleet", Type: store.SecretTypeServiceEndpoint,
		Endpoint: "broker.tcp", Port: 4222, Protocol: "tcp",
	}
	if _, _, err := database.AcceptRevision(store.RevisionInput{
		DeploymentID: producer.DeploymentID,
		CommitSHA:    "p1",
		DocumentSHA:  "doc",
		Detail:       `{}`,
		Units:        providerUnits,
		Secrets:      []store.SecretDeclaration{exported},
	}, refuseDestruction); err != nil {
		t.Fatal(err)
	}
	imported := store.SecretDeclaration{SecretID: "queue", Source: store.SecretSourceImport,
		State: store.SecretActive, ImportID: "deployment/queue/nats"}
	binding := store.ServiceBinding{Service: "jobs", Alias: "queue"}
	if _, _, err := database.AcceptRevision(store.RevisionInput{
		DeploymentID: consumer.DeploymentID,
		CommitSHA:    "c1",
		DocumentSHA:  "doc",
		Detail:       `{}`,
		Units:        consumerUnits,
		Secrets:      []store.SecretDeclaration{imported},
		Bindings:     []store.ServiceBinding{binding},
	}, refuseDestruction); err != nil {
		t.Fatal(err)
	}
	grants, err := database.WorkloadGrants("worker")
	if err != nil || len(grants) != 1 {
		t.Fatalf("fleet grants = %+v, err=%v", grants, err)
	}
	grant, _, err := database.ClaimWorkloadGrantListener(grants[0].ID)
	if err != nil || grant.ListenerPort == 0 {
		t.Fatalf("listener claim = %+v, err=%v", grant, err)
	}
	if _, err := database.AuthorizeWorkloadGrant(grant.ID, "alder", "client"); err != nil {
		t.Fatal(err)
	}
	if _, err := database.AuthorizeWorkloadGrant(grant.ID, "dogwood", "server"); err != nil {
		t.Fatal(err)
	}
	if _, err := database.AuthorizeWorkloadGrant(grant.ID, "alder", "server"); err != store.ErrConflict {
		t.Fatalf("consumer obtained provider leaf: %v", err)
	}
	providerPayload := `{"deployment":"queue","unit":"one","target":"dogwood","desired_sha":"p1"}`
	consumerPayload := `{"deployment":"worker","unit":"one","target":"alder","desired_sha":"c1"}`
	run, err := database.PlanFleetGrantRun("worker", "one", "c1", []string{grant.ID},
		[]store.FleetGrantParticipantSpec{
			{Deployment: "queue", Unit: "one", TargetID: "dogwood", Role: store.FleetRoleProvider,
				Operation: "unit.activate", Payload: providerPayload},
			{Deployment: "worker", Unit: "one", TargetID: "alder", Role: store.FleetRoleConsumer,
				Operation: "unit.activate", Payload: consumerPayload},
		})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := database.ClaimNextStep("alder"); err != store.ErrNotFound {
		t.Fatalf("consumer was available before provider success: %v", err)
	}
	if _, _, err := database.AcceptRevision(store.RevisionInput{
		DeploymentID: consumer.DeploymentID,
		CommitSHA:    "c2",
		DocumentSHA:  "doc",
		Detail:       `{}`,
		Units:        consumerUnits,
		Secrets:      []store.SecretDeclaration{imported},
	}, refuseDestruction); !errors.Is(err, store.ErrGrantOperationPending) {
		t.Fatalf("new desired revision overtook queued grant payload: %v", err)
	}
	if _, err := database.ClaimNextStep("dogwood"); err != nil {
		t.Fatal(err)
	}
	if err := database.CompleteStepForTarget("dogwood", run.OperationID, "execute", store.StatusSucceeded, `{}`); err != nil {
		t.Fatal(err)
	}
	afterProvider, err := database.FleetGrantRunByID(run.ID)
	if err != nil || len(afterProvider.Participants) != 2 || afterProvider.Participants[1].Status != store.ParticipantQueued {
		t.Fatalf("run after provider = %+v, err=%v", afterProvider, err)
	}
	if _, err := database.ClaimNextStep("alder"); err != nil {
		t.Fatal(err)
	}
	if err := database.CompleteStepForTarget("alder", afterProvider.Participants[1].OperationID,
		"execute", store.StatusSucceeded, `{}`); err != nil {
		t.Fatal(err)
	}
	done, err := database.FleetGrantRunByID(run.ID)
	if err != nil || done.Status != store.FleetRunSucceeded {
		t.Fatalf("completed run = %+v, err=%v", done, err)
	}

	if _, _, err := database.AcceptRevision(store.RevisionInput{
		DeploymentID: consumer.DeploymentID,
		CommitSHA:    "c2",
		DocumentSHA:  "doc",
		Detail:       `{}`,
		Units:        consumerUnits,
		Secrets:      []store.SecretDeclaration{imported},
	}, refuseDestruction); err != nil {
		t.Fatal(err)
	}
	revoking, err := database.PlanFleetGrantRun("worker", "one", "c2", []string{grant.ID},
		[]store.FleetGrantParticipantSpec{
			{Deployment: "queue", Unit: "one", TargetID: "dogwood", Role: store.FleetRoleProvider,
				Operation: "unit.activate", Payload: providerPayload},
			{Deployment: "worker", Unit: "one", TargetID: "alder", Role: store.FleetRoleConsumer,
				Operation: "unit.retire", Payload: `{"deployment":"worker","unit":"one"}`},
		})
	if err != nil {
		t.Fatal(err)
	}
	before, _ := database.WorkloadGrants("worker")
	if before[0].ListenerPort == 0 {
		t.Fatal("listener was released before provider revocation")
	}
	if _, err := database.ClaimNextStep("dogwood"); err != nil {
		t.Fatal(err)
	}
	if err := database.CompleteStepForTarget("dogwood", revoking.OperationID, "execute", store.StatusSucceeded, `{}`); err != nil {
		t.Fatal(err)
	}
	after, _ := database.WorkloadGrants("worker")
	if after[0].ListenerPort != 0 {
		t.Fatalf("listener remains after provider revocation: %+v", after[0])
	}
	retire, err := database.ClaimNextStep("alder")
	if err != nil || retire.Type != "unit.retire" {
		t.Fatalf("consumer retirement after provider revocation = %+v, err=%v", retire, err)
	}
}
