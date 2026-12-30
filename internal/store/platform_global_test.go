package store

import (
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"

	"github.com/nostreka/wepwawet/internal/contract"
)

// Catches: successful activation failing to expose the global credential's
// live generation, or a later activation without the binding leaving stale
// desired/live status behind.
func TestGlobalSecretBindingPromotionAndWithdrawal(t *testing.T) {
	database, err := Open(filepath.Join(t.TempDir(), "wepwawet.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	sha := strings.Repeat("a", 40)
	if _, err := database.db.Exec(`
        INSERT INTO deployments (id, name, created_at) VALUES (1, 'mail', 'now');
        INSERT INTO deployment_revisions
            (id, deployment_id, commit_sha, document_sha256, validation_status, validation_detail, submitted_at)
            VALUES (1, 1, ?, 'doc', 'valid', '{}', 'now');
        UPDATE deployments SET desired_revision_id = 1 WHERE id = 1;
        INSERT INTO targets (id, capabilities, created_at) VALUES ('willow', '["compose"]', 'now');
        INSERT INTO units (deployment_id, name, target, state, stateless, databases)
            VALUES (1, 'production', 'willow', 'active', 1, 0);`, sha); err != nil {
		t.Fatal(err)
	}
	if err := database.RecordPlatformSecret(contract.CloudflareDNSID, 1); err != nil {
		t.Fatal(err)
	}
	if err := database.RecordGlobalSecretBinding(1, "production", "dns", contract.CloudflareDNSID, 1); err != nil {
		t.Fatal(err)
	}

	type secretBinding struct {
		Secret       string `json:"secret"`
		Service      string `json:"service"`
		Version      int    `json:"version"`
		GlobalSecret string `json:"global_secret"`
	}
	complete := func(secrets []secretBinding) {
		payload, err := json.Marshal(struct {
			Deployment string          `json:"deployment"`
			Unit       string          `json:"unit"`
			Target     string          `json:"target"`
			DesiredSHA string          `json:"desired_sha"`
			Secrets    []secretBinding `json:"secrets,omitempty"`
		}{
			Deployment: "mail", Unit: "production", Target: "willow", DesiredSHA: sha, Secrets: secrets,
		})
		if err != nil {
			t.Fatal(err)
		}
		operation, err := database.QueueOperationPayload("willow", opActivate, string(payload))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := database.ClaimNextStep("willow"); err != nil {
			t.Fatal(err)
		}
		if err := database.CompleteStepForTarget("willow", operation.ID, "execute", StatusSucceeded, `{}`); err != nil {
			t.Fatal(err)
		}
	}

	complete([]secretBinding{{
		Secret: "dns", Service: "stalwart", Version: 1, GlobalSecret: contract.CloudflareDNSID,
	}})
	bindings, err := database.GlobalSecretBindings(contract.CloudflareDNSID)
	if err != nil || len(bindings) != 1 || !bindings[0].LiveVersion.Valid || bindings[0].LiveVersion.Int64 != 1 {
		t.Fatalf("live global binding = %+v (%v)", bindings, err)
	}

	complete(nil)
	bindings, err = database.GlobalSecretBindings(contract.CloudflareDNSID)
	if err != nil || len(bindings) != 0 {
		t.Fatalf("withdrawn global binding = %+v (%v)", bindings, err)
	}
}

// Catches: global rotation activating an unrelated pending desired revision,
// dropping a busy consumer, or losing that consumer after a failed redeploy
// clears its live SHA.
func TestGlobalSecretRotationDurablyReplaysLastSuccessfulActivation(t *testing.T) {
	database, err := Open(filepath.Join(t.TempDir(), "wepwawet.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	liveSHA := strings.Repeat("a", 40)
	desiredSHA := strings.Repeat("b", 40)
	if _, err := database.db.Exec(`
        INSERT INTO deployments (id, name, created_at) VALUES (1, 'mail', 'now');
        INSERT INTO deployment_revisions
            (id, deployment_id, commit_sha, document_sha256, validation_status, validation_detail, submitted_at)
            VALUES (1, 1, ?, 'doc1', 'valid', '{}', 'now'),
                   (2, 1, ?, 'doc2', 'valid', '{}', 'later');
        UPDATE deployments SET desired_revision_id = 2 WHERE id = 1;
        INSERT INTO targets (id, capabilities, created_at) VALUES ('willow', '["compose"]', 'now');
        INSERT INTO units (deployment_id, name, target, live_revision_id, state, stateless, databases)
            VALUES (1, 'production', 'willow', 1, 'active', 1, 0);`, liveSHA, desiredSHA); err != nil {
		t.Fatal(err)
	}
	if err := database.RecordPlatformSecret(contract.CloudflareDNSID, 1); err != nil {
		t.Fatal(err)
	}
	if err := database.RecordGlobalSecretBinding(1, "production", "dns", contract.CloudflareDNSID, 1); err != nil {
		t.Fatal(err)
	}
	payload, err := json.Marshal(map[string]any{
		"deployment": "mail", "unit": "production", "target": "willow", "desired_sha": liveSHA,
		"secrets": []map[string]any{{
			"secret": "dns", "service": "stalwart", "version": 1,
			"global_secret": contract.CloudflareDNSID,
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	// Seed the last proven bundle without changing the intentionally newer
	// desired revision.
	if _, err := database.db.Exec(`
        INSERT INTO operations (id, target_id, type, status, created_at, updated_at)
            VALUES ('live', 'willow', 'unit.activate', 'succeeded', '1', '1');
        INSERT INTO steps (operation_id, step_key, status, payload)
            VALUES ('live', 'execute', 'succeeded', ?);
        INSERT INTO operations (id, target_id, type, status, created_at, updated_at)
            VALUES ('busy', 'willow', 'unit.activate', 'queued', '2', '2');
        INSERT INTO steps (operation_id, step_key, status, payload)
            VALUES ('busy', 'execute', 'queued', '{}');`, string(payload)); err != nil {
		t.Fatal(err)
	}
	consumers, err := database.ActiveGlobalSecretConsumers(contract.CloudflareDNSID)
	if err != nil || len(consumers) != 1 || !strings.Contains(consumers[0].Payload, liveSHA) ||
		strings.Contains(consumers[0].Payload, desiredSHA) {
		t.Fatalf("live consumers = %+v (%v)", consumers, err)
	}
	planned, err := database.PlanSecretRotation(GlobalRotationDeployment, contract.CloudflareDNSID, "", 1,
		[]RotationParticipantSpec{{
			Deployment: "mail", Unit: "production", TargetID: "willow",
			Role: RotationRoleConsumer, Payload: consumers[0].Payload,
		}})
	if err != nil {
		t.Fatal(err)
	}
	rotated, err := database.ActivateRotation(planned.ID)
	if err != nil {
		t.Fatal(err)
	}
	if rotated.Status != RotationActivating || rotated.Participants[0].Status != ParticipantPending {
		t.Fatalf("busy rotation was not left durable: %+v", rotated)
	}
	if _, err := database.db.Exec(`DELETE FROM steps WHERE operation_id = 'busy'; DELETE FROM operations WHERE id = 'busy'`); err != nil {
		t.Fatal(err)
	}
	rotated, err = database.ResumeRotation(planned.ID)
	if err != nil || rotated.Participants[0].Status != ParticipantQueued {
		t.Fatalf("resumed rotation = %+v (%v)", rotated, err)
	}
	first := rotated.Participants[0].OperationID
	operation, err := database.ClaimNextStep("willow")
	if err != nil || operation.OperationID != first {
		t.Fatalf("claimed first rotation operation = %+v (%v)", operation, err)
	}
	if err := database.CompleteStepForTarget("willow", first, "execute", StatusFailed, `{"error":"unhealthy"}`); err != nil {
		t.Fatal(err)
	}
	placed, _, err := database.UnitPlacement("mail", "production")
	if err != nil || placed.LiveSHA.Valid {
		t.Fatalf("failed rotation retained live SHA: %+v (%v)", placed, err)
	}
	rotated, err = database.ResumeRotation(planned.ID)
	if err != nil || rotated.Participants[0].Status != ParticipantQueued ||
		rotated.Participants[0].OperationID == first {
		t.Fatalf("second resume lost the failed consumer: %+v (%v)", rotated, err)
	}
	second := rotated.Participants[0].OperationID
	operation, err = database.ClaimNextStep("willow")
	if err != nil || operation.OperationID != second || !strings.Contains(operation.Payload, liveSHA) ||
		strings.Contains(operation.Payload, desiredSHA) || !strings.Contains(operation.Payload, `"version":2`) {
		t.Fatalf("replayed payload = %+v (%v)", operation, err)
	}
	if err := database.CompleteStepForTarget("willow", second, "execute", StatusSucceeded, `{}`); err != nil {
		t.Fatal(err)
	}
	rotated, err = database.RotationByID(planned.ID)
	if err != nil || rotated.Status != RotationSucceeded {
		t.Fatalf("completed rotation = %+v (%v)", rotated, err)
	}
	bindings, err := database.GlobalSecretBindings(contract.CloudflareDNSID)
	if err != nil || len(bindings) != 1 || !bindings[0].LiveVersion.Valid || bindings[0].LiveVersion.Int64 != 2 {
		t.Fatalf("rotated live binding = %+v (%v)", bindings, err)
	}
}
