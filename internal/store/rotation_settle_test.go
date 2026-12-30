package store_test

import (
	"path/filepath"
	"testing"

	"github.com/nostreka/wepwawet/internal/store"
)

// rotationPair plans and activates two unit-scoped rotations back to back on
// one target, the way an operator does: the first queues its participant and
// the second finds the lane busy and stays pending.
func rotationPair(t *testing.T) (*store.Store, store.Rotation, store.Rotation) {
	t.Helper()
	database, err := store.Open(filepath.Join(t.TempDir(), "wepwawet.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { database.Close() })
	repository := registerDeployment(t, database, "application", 1)
	if err := database.CreateTarget("shared", []string{"compose"}); err != nil {
		t.Fatal(err)
	}
	if _, _, err := database.AcceptRevision(store.RevisionInput{
		DeploymentID: repository.DeploymentID, CommitSHA: "revision", DocumentSHA: "doc", Detail: `{}`,
		Units: []store.Unit{{Name: "a", Target: "shared", State: store.UnitActive, Stateless: true}},
		Secrets: []store.SecretDeclaration{
			{SecretID: "one", Source: store.SecretSourceGenerated, Scope: store.ScopeUnit, State: store.SecretActive},
			{SecretID: "two", Source: store.SecretSourceGenerated, Scope: store.ScopeUnit, State: store.SecretActive},
		},
	}, nil); err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{"one", "two"} {
		if err := database.RecordSecretGeneration(repository.DeploymentID, secret, store.ScopeUnit, "a", 1); err != nil {
			t.Fatal(err)
		}
	}
	rotate := func(secret string, one, two int) store.Rotation {
		payload := activationPayloadMulti("application", "a", "revision", []map[string]any{
			{"secret": "one", "scope": "unit", "version": one},
			{"secret": "two", "scope": "unit", "version": two},
		})
		planned, err := database.PlanSecretRotation("application", secret, "a", 1,
			[]store.RotationParticipantSpec{{Deployment: "application", Unit: "a", TargetID: "shared",
				Role: store.RotationRoleProducer, Payload: payload}})
		if err != nil {
			t.Fatal(err)
		}
		active, err := database.ActivateRotation(planned.ID)
		if err != nil {
			t.Fatal(err)
		}
		return active
	}
	first := rotate("one", 1, 1)
	// The second plan compiles after the first advanced its catalog generation.
	second := rotate("two", 2, 1)
	if first.Participants[0].Status != store.ParticipantQueued || second.Participants[0].Status != store.ParticipantPending {
		t.Fatalf("first=%+v second=%+v, want queued and pending", first.Participants, second.Participants)
	}
	return database, first, second
}

func completeNext(t *testing.T, database *store.Store, status string) {
	t.Helper()
	step, err := database.ClaimNextStep("shared")
	if err != nil {
		t.Fatal(err)
	}
	if err := database.CompleteStepForTarget("shared", step.OperationID, "execute", status, `{}`); err != nil {
		t.Fatal(err)
	}
}

func rotationStatus(t *testing.T, database *store.Store, id string) store.Rotation {
	t.Helper()
	rotation, err := database.RotationByID(id)
	if err != nil {
		t.Fatal(err)
	}
	return rotation
}

// Catches: a rotation whose participant found its target lane busy staying
// pending forever, because only its own completion chain could queue it.
func TestSettlementQueuesRotationOnceItsLaneIsFree(t *testing.T) {
	database, first, second := rotationPair(t)
	completeNext(t, database, store.StatusSucceeded)
	if got := rotationStatus(t, database, first.ID).Status; got != store.RotationSucceeded {
		t.Fatalf("first rotation = %s, want succeeded", got)
	}
	if err := database.SettleOpenRotations(); err != nil {
		t.Fatal(err)
	}
	if got := rotationStatus(t, database, second.ID).Participants[0].Status; got != store.ParticipantQueued {
		t.Fatalf("second participant = %s, want queued once the lane is free", got)
	}
	completeNext(t, database, store.StatusSucceeded)
	if got := rotationStatus(t, database, second.ID).Status; got != store.RotationSucceeded {
		t.Fatalf("second rotation = %s, want succeeded", got)
	}
}

// Catches: rotations left failed or pending, unreported by problems and
// refusing a freeze, after an ordinary activation delivered their generation.
func TestSettlementCompletesRotationsAnActivationDelivered(t *testing.T) {
	database, first, second := rotationPair(t)
	completeNext(t, database, store.StatusFailed)
	problems, err := database.OperatorProblems("application")
	if err != nil {
		t.Fatal(err)
	}
	codes := map[string]bool{}
	for _, problem := range problems {
		codes[problem.Code+" "+problem.Resource] = true
	}
	if !codes["rotation_failed secret/one"] || !codes["rotation_stalled secret/two"] {
		t.Fatalf("problems = %+v, want the failed and the stalled rotation", problems)
	}

	if _, err := database.QueueOperationPayload("shared", "unit.activate",
		activationPayloadMulti("application", "a", "revision", []map[string]any{
			{"secret": "one", "scope": "unit", "version": 2},
			{"secret": "two", "scope": "unit", "version": 2},
		})); err != nil {
		t.Fatal(err)
	}
	completeNext(t, database, store.StatusSucceeded)
	if err := database.SettleOpenRotations(); err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{first.ID, second.ID} {
		if rotation := rotationStatus(t, database, id); rotation.Status != store.RotationSucceeded {
			t.Fatalf("rotation %s = %s %+v, want succeeded", rotation.SecretID, rotation.Status, rotation.Participants)
		}
	}
	if _, err := database.ClaimNextStep("shared"); err == nil {
		t.Fatal("settling a delivered generation queued another activation")
	}
}
