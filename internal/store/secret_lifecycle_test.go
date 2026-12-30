package store_test

import (
	"encoding/json"
	"errors"
	"path/filepath"
	"testing"

	"github.com/nostreka/wepwawet/internal/store"
	"github.com/nostreka/wepwawet/internal/token"
)

// Catches: an owned secret disappearing from desired state while it is active,
// while a unit still materializes it, while only a failed activation claims to
// have withdrawn it, or while an already queued activation can still write it -
// each of which would keep OpenBao generations with no declaration left to reach
// or destroy them. Also catches the mirror failure, a completed removal leaving
// catalog ownership behind for the deployment-scope authority marker or a
// per-unit delivery row.
func TestOwnedSecretRemovalRequiresCompletedRetirement(t *testing.T) {
	database, err := store.Open(filepath.Join(t.TempDir(), "wepwawet.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()

	issued, err := token.New()
	if err != nil {
		t.Fatal(err)
	}
	bindDeployment(t, database, "wepwawet-proof", "wepwawet/proof/deployment", 5, issued)
	repo, err := database.RepositoryByDeployment("wepwawet-proof")
	if err != nil {
		t.Fatal(err)
	}
	if err := database.CreateTarget("alder", []string{"compose"}); err != nil {
		t.Fatal(err)
	}

	units := []store.Unit{{Name: "alder", Target: "alder", State: store.UnitActive, Stateless: true}}
	// One generated unit-scoped secret and one adopted deployment-scoped
	// secret, so both first-generation origins travel the same lifecycle.
	generated := store.SecretDeclaration{SecretID: "proof-token", Scope: "unit", State: store.SecretActive}
	adopted := store.SecretDeclaration{SecretID: "adopted-token", Scope: "deployment", State: store.SecretActive}
	declared := []store.SecretDeclaration{generated, adopted}

	if _, _, err := database.AcceptRevision(store.RevisionInput{
		DeploymentID: repo.DeploymentID,
		CommitSHA:    "active",
		DocumentSHA:  "doc1",
		Detail:       `{}`,
		Units:        units,
		Secrets:      declared,
	}, nil); err != nil {
		t.Fatal(err)
	}
	// Adoption catalogs the deployment-scope authority marker before any unit
	// activates; activation adds the per-unit delivery rows.
	if err := database.RecordSecretGeneration(repo.DeploymentID, "adopted-token", "deployment", "", 1); err != nil {
		t.Fatal(err)
	}
	if err := database.RecordSecretGeneration(repo.DeploymentID, "proof-token", "unit", "alder", 1); err != nil {
		t.Fatal(err)
	}
	if err := database.RecordSecretGeneration(repo.DeploymentID, "adopted-token", "deployment", "alder", 1); err != nil {
		t.Fatal(err)
	}
	activateUnit(t, database, "wepwawet-proof", "alder", "active",
		[]map[string]any{{"secret": "proof-token", "version": 1}, {"secret": "adopted-token", "version": 1}})

	if _, _, err := database.AcceptRevision(store.RevisionInput{
		DeploymentID: repo.DeploymentID,
		CommitSHA:    "removed-active",
		DocumentSHA:  "doc2",
		Detail:       `{}`,
		Units:        units,
	}, nil); !errors.Is(err, store.ErrActiveSecretRemoval) {
		t.Fatalf("active secret removal error = %v", err)
	}

	retired := []store.SecretDeclaration{
		{SecretID: "proof-token", Scope: "unit", State: store.SecretRetired},
		{SecretID: "adopted-token", Scope: "deployment", State: store.SecretRetired},
	}
	if _, _, err := database.AcceptRevision(store.RevisionInput{
		DeploymentID: repo.DeploymentID,
		CommitSHA:    "retired",
		DocumentSHA:  "doc3",
		Detail:       `{}`,
		Units:        units,
		Secrets:      retired,
	}, nil); err != nil {
		t.Fatal(err)
	}
	if _, _, err := database.AcceptRevision(store.RevisionInput{
		DeploymentID: repo.DeploymentID,
		CommitSHA:    "removed-delivered",
		DocumentSHA:  "doc4",
		Detail:       `{}`,
		Units:        units,
	}, nil); !errors.Is(err, store.ErrSecretNotRetired) {
		t.Fatalf("removal while still materialized error = %v", err)
	}

	// A failed activation proves nothing about the host, so it must not report
	// the materialization as withdrawn.
	failed := queueActivation(t, database, "wepwawet-proof", "alder", "retired", nil)
	finishActivation(t, database, "alder", failed, store.StatusFailed)
	if _, _, err := database.AcceptRevision(store.RevisionInput{
		DeploymentID: repo.DeploymentID,
		CommitSHA:    "removed-after-failure",
		DocumentSHA:  "doc4b",
		Detail:       `{}`,
		Units:        units,
	}, nil); !errors.Is(err, store.ErrSecretNotRetired) {
		t.Fatalf("removal after a failed activation error = %v", err)
	}

	// Re-activating at the retired revision stops delivery. The authority
	// generation must survive so the transition is still reversible.
	activateUnit(t, database, "wepwawet-proof", "alder", "retired", nil)
	for _, secret := range []string{"proof-token", "adopted-token"} {
		instance, err := database.SecretInstanceOf(repo.DeploymentID, secret, "alder")
		if err != nil {
			t.Fatalf("%s lost its catalog entry on retirement: %v", secret, err)
		}
		if instance.LiveVersion.Valid {
			t.Fatalf("%s is still materialized after retirement: %+v", secret, instance)
		}
		if instance.AuthorityVersion != 1 {
			t.Fatalf("%s lost its authority generation on retirement: %+v", secret, instance)
		}
	}

	// An activation queued from an older bundle can still write the value after
	// any point-in-time check, so it keeps the secret ineligible for removal.
	inflight := queueActivation(t, database, "wepwawet-proof", "alder", "active",
		[]map[string]any{{"secret": "proof-token", "version": 1}})
	if _, _, err := database.AcceptRevision(store.RevisionInput{
		DeploymentID: repo.DeploymentID,
		CommitSHA:    "removed-in-flight",
		DocumentSHA:  "doc4c",
		Detail:       `{}`,
		Units:        units,
	}, nil); !errors.Is(err, store.ErrSecretNotRetired) {
		t.Fatalf("removal with a queued secret-bearing activation error = %v", err)
	}
	finishActivation(t, database, "alder", inflight, store.StatusFailed)

	// A caller with no way to destroy the material cannot remove it.
	if _, _, err := database.AcceptRevision(store.RevisionInput{
		DeploymentID: repo.DeploymentID,
		CommitSHA:    "removed",
		DocumentSHA:  "doc5",
		Detail:       `{}`,
		Units:        units,
	}, nil); !errors.Is(err, store.ErrDestructionUnhandled) {
		t.Fatalf("removal without a destroyer error = %v", err)
	}

	// A destroyer that fails rolls the whole transition back, so the retired
	// declarations and their generations remain authoritative.
	if _, _, err := database.AcceptRevision(store.RevisionInput{
		DeploymentID: repo.DeploymentID,
		CommitSHA:    "removed",
		DocumentSHA:  "doc5",
		Detail:       `{}`,
		Units:        units,
	}, func([]store.SecretAuthority) error {
		return errors.New("authority unavailable")
	}); err == nil {
		t.Fatal("a failing destroyer accepted the revision")
	}
	for _, secret := range []string{"proof-token", "adopted-token"} {
		if _, err := database.SecretInstanceOf(repo.DeploymentID, secret, "alder"); err != nil {
			t.Fatalf("a failed destruction dropped %s from the catalog: %v", secret, err)
		}
	}
	rows, err := database.Status("wepwawet-proof")
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 1 || rows[0].DesiredSHA.String != "retired" {
		t.Fatalf("a failed destruction advanced desired state: %+v", rows)
	}

	var removals []store.SecretAuthority
	if _, _, err := database.AcceptRevision(store.RevisionInput{
		DeploymentID: repo.DeploymentID,
		CommitSHA:    "removed",
		DocumentSHA:  "doc5",
		Detail:       `{}`,
		Units:        units,
	}, func(planned []store.SecretAuthority) error {
		removals = append(removals, planned...)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	want := []store.SecretAuthority{
		{SecretID: "adopted-token", Scope: "deployment", Unit: ""},
		{SecretID: "proof-token", Scope: "unit", Unit: "alder"},
	}
	if len(removals) != len(want) {
		t.Fatalf("planned authority instances = %+v, want %+v", removals, want)
	}
	for index, instance := range removals {
		if instance != want[index] {
			t.Fatalf("planned authority instance %d = %+v, want %+v", index, instance, want[index])
		}
	}
	for _, unit := range []string{"", "alder"} {
		for _, secret := range []string{"proof-token", "adopted-token"} {
			if _, err := database.SecretInstanceOf(repo.DeploymentID, secret,
				unit); !errors.Is(err, store.ErrNotFound) {
				t.Fatalf("catalog ownership of %s (unit %q) survived removal: %v", secret, unit, err)
			}
		}
	}
	rows, err = database.Status("wepwawet-proof")
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 1 || len(rows[0].Secrets) != 0 {
		t.Fatalf("removed declarations remain in status: %+v", rows)
	}

	// A later revision that still omits them plans no further destruction, so
	// it needs no destroyer at all.
	if _, _, err := database.AcceptRevision(store.RevisionInput{
		DeploymentID: repo.DeploymentID,
		CommitSHA:    "removed-again",
		DocumentSHA:  "doc6",
		Detail:       `{}`,
		Units:        units,
	}, nil); err != nil {
		t.Fatal(err)
	}
}

// activateUnit promotes one successful unit.activate carrying exactly the
// value-free secret bindings the revision still declares.
func activateUnit(t *testing.T, database *store.Store, deployment, unit, sha string, secrets []map[string]any) {
	t.Helper()
	finishActivation(t, database, unit,
		queueActivation(t, database, deployment, unit, sha, secrets), store.StatusSucceeded)
}

// queueActivation leaves one unit.activate waiting for its target, as a step
// composed from the bundle current when it was queued.
func queueActivation(t *testing.T, database *store.Store, deployment, unit, sha string,
	secrets []map[string]any) store.Operation {
	t.Helper()
	payload, err := json.Marshal(map[string]any{
		"deployment": deployment, "unit": unit, "desired_sha": sha, "secrets": secrets,
	})
	if err != nil {
		t.Fatal(err)
	}
	op, err := database.QueueOperationPayload(unit, "unit.activate", string(payload))
	if err != nil {
		t.Fatal(err)
	}
	return op
}

func finishActivation(t *testing.T, database *store.Store, unit string, op store.Operation, status string) {
	t.Helper()
	if _, err := database.ClaimNextStep(unit); err != nil {
		t.Fatal(err)
	}
	if err := database.CompleteStepForTarget(unit, op.ID, "execute", status, `{"done":true}`); err != nil {
		t.Fatal(err)
	}
}
