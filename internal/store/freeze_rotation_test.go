package store

import (
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/nostreka/wepwawet/internal/contract"
)

// Catches: a purged unit being reintroduced already frozen even though no
// current placement is live at the declared hold revision.
func TestFreezeRequiresExistingLivePlacement(t *testing.T) {
	database, err := Open(t.TempDir() + "/wepwawet.db")
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	sha := "1111111111111111111111111111111111111111"
	freeze := &contract.Freeze{Revision: sha, Reason: "migration pending"}
	summary := contract.Result{Deployment: "memory", Units: []contract.Placement{{
		Name: "stable", Target: "alder", Runtime: "compose", State: UnitActive, Stateless: true,
	}}}
	raw, _ := json.Marshal(summary)
	if _, err := database.db.Exec(`
		INSERT INTO deployments (id, name, created_at) VALUES (1, 'memory', 'now');
		INSERT INTO targets (id, capabilities, created_at) VALUES ('alder', '["compose"]', 'now');
		INSERT INTO deployment_revisions
			(id, deployment_id, commit_sha, document_sha256, validation_status, validation_detail, submitted_at)
			VALUES (1, 1, ?, 'old-doc', 'valid', ?, 'now');
	`, sha, string(raw)); err != nil {
		t.Fatal(err)
	}
	summary.Units[0].Freeze = freeze
	raw, _ = json.Marshal(summary)
	_, _, err = database.AcceptRevision(RevisionInput{
		DeploymentID: 1, CommitSHA: "2222222222222222222222222222222222222222",
		DocumentSHA: "next-doc", Detail: string(raw),
		Units: []Unit{{Name: "stable", Target: "alder", Runtime: "compose", State: UnitActive,
			Stateless: true, Freeze: freeze}},
	}, nil)
	if !errors.Is(err, ErrUnitFrozen) {
		t.Fatalf("unit without a live placement was introduced frozen: %v", err)
	}
}

// Catches: accepting a hold while an already queued activation can still apply
// a different revision after the acceptance commits.
func TestFreezeWaitsForQueuedUnitMutation(t *testing.T) {
	database, err := Open(t.TempDir() + "/wepwawet.db")
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	oldSHA, nextSHA := "1111111111111111111111111111111111111111", "2222222222222222222222222222222222222222"
	pinned := contract.Result{Deployment: "memory", Units: []contract.Placement{{
		Name: "stable", Target: "alder", Runtime: "compose", State: UnitActive, Stateless: true,
	}}}
	raw, _ := json.Marshal(pinned)
	if _, err := database.db.Exec(`
		INSERT INTO deployments (id, name, created_at) VALUES (1, 'memory', 'now');
		INSERT INTO targets (id, capabilities, created_at) VALUES ('alder', '["compose"]', 'now');
		INSERT INTO deployment_revisions
			(id, deployment_id, commit_sha, document_sha256, validation_status, validation_detail, submitted_at)
			VALUES (1, 1, ?, 'old-doc', 'valid', ?, 'now');
		UPDATE deployments SET desired_revision_id = 1 WHERE id = 1;
		INSERT INTO units
			(deployment_id, name, target, runtime, live_revision_id, state, stateless, databases)
			VALUES (1, 'stable', 'alder', 'compose', 1, 'active', 1, 0);
	`, oldSHA, string(raw)); err != nil {
		t.Fatal(err)
	}
	if _, err := database.QueueOperationPayload("alder", opActivate,
		`{"deployment":"memory","unit":"stable","desired_sha":"`+nextSHA+`"}`); err != nil {
		t.Fatal(err)
	}
	freeze := &contract.Freeze{Revision: oldSHA, Reason: "migration pending"}
	pinned.Units[0].Freeze = freeze
	raw, _ = json.Marshal(pinned)
	_, _, err = database.AcceptRevision(RevisionInput{
		DeploymentID: 1, CommitSHA: nextSHA, DocumentSHA: "next-doc", Detail: string(raw),
		Units: []Unit{{Name: "stable", Target: "alder", Runtime: "compose", State: UnitActive,
			Stateless: true, Freeze: freeze}},
	}, nil)
	if !errors.Is(err, ErrUnitFrozen) {
		t.Fatalf("freeze accepted over queued mutation: %v", err)
	}
}

// Catches: credential rotation maintenance for a frozen unit stalling because
// freshness is compared with the deployment's newer sibling revision.
func TestFrozenRotationPayloadUsesPinnedRevision(t *testing.T) {
	database, err := Open(t.TempDir() + "/wepwawet.db")
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	if _, err := database.db.Exec(`
		INSERT INTO deployments (id, name, created_at) VALUES (1, 'memory', 'now');
		INSERT INTO targets (id, capabilities, created_at) VALUES ('alder', '["compose"]', 'now');
		INSERT INTO deployment_revisions
			(id, deployment_id, commit_sha, document_sha256, validation_status, validation_detail, submitted_at)
			VALUES (1, 1, 'old', 'old-doc', 'valid', '{}', 'now'),
			       (2, 1, 'new', 'new-doc', 'valid', '{}', 'now');
		UPDATE deployments SET desired_revision_id = 2 WHERE id = 1;
		INSERT INTO units
			(deployment_id, name, target, live_revision_id, state, stateless, databases, freeze_revision, freeze_reason)
			VALUES (1, 'stable', 'alder', 1, 'active', 1, 0, 'old', 'migration pending');
	`); err != nil {
		t.Fatal(err)
	}
	tx, err := database.db.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	rotation := Rotation{Deployment: "memory"}
	fresh, err := payloadFreshEnough(tx, "memory",
		`{"deployment":"memory","unit":"stable","desired_sha":"old","secrets":[]}`, rotation)
	if err != nil {
		t.Fatal(err)
	}
	if !fresh {
		t.Fatal("pinned maintenance payload was treated as stale")
	}
	fresh, err = payloadFreshEnough(tx, "memory",
		`{"deployment":"memory","unit":"stable","desired_sha":"new","secrets":[]}`, rotation)
	if err != nil {
		t.Fatal(err)
	}
	if fresh {
		t.Fatal("deployment desired revision was accepted for frozen maintenance")
	}
	if err := tx.Rollback(); err != nil {
		t.Fatal(err)
	}
	if _, err := database.QueueOperationPayload("alder", opActivate,
		`{"deployment":"memory","unit":"stable","desired_sha":"new"}`); !errors.Is(err, ErrUnitFrozen) {
		t.Fatalf("newer revision crossed the frozen queue boundary: %v", err)
	}
	if err := database.CreateTarget("willow", []string{"compose"}); err != nil {
		t.Fatal(err)
	}
	if _, err := database.db.Exec(`
		INSERT INTO deployments (id, name, created_at) VALUES (2, 'provider', 'now');
		INSERT INTO service_workload_grants
			(grant_id, producer_deployment_id, producer_secret_id, consumer_deployment_id,
			 consumer_unit, consumer_service, consumer_alias, protocol, locality, capabilities,
			 provider_unit, provider_target, consumer_target, desired_present, created_at, updated_at)
			VALUES ('grant', 2, 'endpoint', 1, 'stable', 'api', 'provider', 'http', 'fleet', '',
			        'api', 'willow', 'alder', 1, 'now', 'now');
	`); err != nil {
		t.Fatal(err)
	}
	_, err = database.PlanFleetGrantRun("memory", "stable", "new", []string{"grant"},
		[]FleetGrantParticipantSpec{
			{Deployment: "provider", Unit: "api", TargetID: "willow", Role: FleetRoleProvider,
				Operation: opActivate, Payload: `{"deployment":"provider","unit":"api","desired_sha":"provider"}`},
			{Deployment: "memory", Unit: "stable", TargetID: "alder", Role: FleetRoleConsumer,
				Operation: opActivate, Payload: `{"deployment":"memory","unit":"stable","desired_sha":"new"}`},
		})
	if !errors.Is(err, ErrUnitFrozen) {
		t.Fatalf("fleet plan accepted stale frozen consumer: %v", err)
	}
	var runs, providerOperations int
	if err := database.db.QueryRow(`SELECT COUNT(*) FROM service_grant_runs`).Scan(&runs); err != nil {
		t.Fatal(err)
	}
	if err := database.db.QueryRow(`SELECT COUNT(*) FROM operations WHERE target_id='willow'`).Scan(&providerOperations); err != nil {
		t.Fatal(err)
	}
	if runs != 0 || providerOperations != 0 {
		t.Fatalf("rejected fleet plan mutated state: runs=%d provider_operations=%d", runs, providerOperations)
	}
	if _, err := database.EnsureLeaseGeneration("memory", "stable", "database", "api", "72h", "1h"); err != nil {
		t.Fatal(err)
	}
	if _, err := database.db.Exec(`UPDATE secret_leases SET granted_generation=1, granted_at='now', payload='old'
		WHERE consumer_deployment='memory' AND consumer_unit='stable'`); err != nil {
		t.Fatal(err)
	}
	lease := SecretLease{ConsumerDeployment: "memory", ConsumerUnit: "stable", ConsumerAlias: "database",
		Service: "api", Generation: 1, GrantedGeneration: 1, Payload: "old"}
	if _, err := database.QueueLeaseReplacement("alder", []SecretLease{lease},
		`{"deployment":"memory","unit":"stable","desired_sha":"new"}`, time.Now()); !errors.Is(err, ErrUnitFrozen) {
		t.Fatalf("stale lease replacement crossed the frozen queue boundary: %v", err)
	}
	if _, err := database.QueueLeaseReplacement("alder", []SecretLease{lease},
		`{"deployment":"memory","unit":"stable","desired_sha":"old"}`, time.Now()); err != nil {
		t.Fatalf("pinned lease maintenance was refused: %v", err)
	}
}
