package store

import (
	"errors"
	"path/filepath"
	"strings"
	"testing"
)

// A submitted review references the operation even after the step finishes.
// Forgetting an offline executor must remove only its own linked reviews.
func TestAbandonExecutorWithCompletedInfraRun(t *testing.T) {
	db, err := Open(filepath.Join(t.TempDir(), "wepwawet.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	for _, target := range []string{"hickory", "elder"} {
		if err := db.CreateTarget(target, nil); err != nil {
			t.Fatal(err)
		}
	}
	complete := func(target, executor string) string {
		t.Helper()
		if err := db.CreateExecutor(target, executor, KindUserLinux, executor, []string{CapabilityHostApplication}); err != nil {
			t.Fatal(err)
		}
		op, err := db.QueueExecutorOperation(target, executor, OpInfraRun, `{}`)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := db.db.Exec(`INSERT INTO infra_reviews (id, request, scope, expires_at, operation_id)
			VALUES (?, '{}', '{}', '2026-12-27T00:00:00Z', ?)`, op.ID, op.ID); err != nil {
			t.Fatal(err)
		}
		step, err := db.ClaimNextExecutorStep(target, executor)
		if err != nil {
			t.Fatal(err)
		}
		if err := db.CompleteStepForExecutor(target, executor, op.ID, step.StepKey, StatusSucceeded, `{"status":"succeeded"}`); err != nil {
			t.Fatal(err)
		}
		return op.ID
	}
	gone := complete("hickory", "jamie")
	otherExecutor := complete("hickory", "other")
	otherTarget := complete("elder", "jamie")
	dropped, err := db.AbandonExecutor("hickory", "jamie")
	if err != nil {
		t.Fatal(err)
	}
	if len(dropped.DroppedOperations) != 1 || dropped.DroppedOperations[0].ID != gone {
		t.Fatalf("dropped operations = %+v", dropped.DroppedOperations)
	}
	if _, err := db.InfraReview(gone); !errors.Is(err, ErrNotFound) {
		t.Fatalf("forgotten review: %v", err)
	}
	for _, id := range []string{otherExecutor, otherTarget} {
		if review, err := db.InfraReview(id); err != nil || review.OperationID != id {
			t.Fatalf("retained review %s references %s: %v", id, review.OperationID, err)
		}
	}
}

// Catches: abandoning an executor that is still reporting or still declares
// active work, or forgetting more than the gone executor and its empty target.
func TestAbandonExecutorForgetsOnlyARetiredOfflineExecutor(t *testing.T) {
	database, err := Open(filepath.Join(t.TempDir(), "wepwawet.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	for _, target := range []string{"gone", "kept"} {
		if err := database.CreateTarget(target, nil); err != nil {
			t.Fatal(err)
		}
		if err := database.CreateExecutor(target, "user", KindUserLinux, "user",
			[]string{CapabilityHostApplication}); err != nil {
			t.Fatal(err)
		}
	}
	repository, err := database.BindRepository(Binding{
		Forge: "onedev", ProjectID: 8, ProjectPath: "proof/deployment",
		DefaultBranch: "main", TokenID: "token", TokenVerifier: "verifier",
	})
	if err != nil {
		t.Fatal(err)
	}
	attached, err := database.AttachDeployment(repository.ID, "proof")
	if err != nil {
		t.Fatal(err)
	}
	accept := func(commit, state string) {
		t.Helper()
		if _, _, err := database.AcceptRevision(RevisionInput{
			DeploymentID: attached.DeploymentID, CommitSHA: commit, DocumentSHA: "doc", Detail: `{}`,
			Installations: []Installation{
				{Name: "gone-app", Application: "seszat", TargetID: "gone", ExecutorID: "user", State: state},
				{Name: "kept-app", Application: "seszat", TargetID: "kept", ExecutorID: "user"},
			},
		}, nil); err != nil {
			t.Fatal(err)
		}
	}
	accept("active", InstallationActive)
	if _, err := database.db.Exec(`UPDATE installations SET live_version = 'v1'`); err != nil {
		t.Fatal(err)
	}
	if _, err := database.AbandonExecutor("gone", "user"); err == nil ||
		!strings.Contains(err.Error(), "active installation proof/gone-app") {
		t.Fatalf("abandon with active installation = %v", err)
	}
	accept("retired", InstallationRetired)
	if _, err := database.QueueExecutorOperation("gone", "user", "proof.never-delivered", `{}`); err != nil {
		t.Fatal(err)
	}
	if err := database.TouchExecutor("gone", "user", "debian", "13", "amd64"); err != nil {
		t.Fatal(err)
	}
	if _, err := database.AbandonExecutor("gone", "user"); err == nil || !strings.Contains(err.Error(), "offline") {
		t.Fatalf("abandon while reporting = %v", err)
	}
	if _, err := database.db.Exec(`UPDATE executors SET last_seen_at = '2026-01-01T00:00:00Z' WHERE target_id = 'gone'`); err != nil {
		t.Fatal(err)
	}

	abandoned, err := database.AbandonExecutor("gone", "user")
	if err != nil {
		t.Fatal(err)
	}
	if !abandoned.TargetForgotten || len(abandoned.DroppedOperations) != 1 ||
		strings.Join(abandoned.Installations, ",") != "proof/gone-app" {
		t.Fatalf("abandonment = %+v", abandoned)
	}
	if _, err := database.TargetByID("gone"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("gone target = %v", err)
	}
	if _, err := database.TargetByID("kept"); err != nil {
		t.Fatal(err)
	}
	if _, err := database.ExecutorByID("kept", "user"); err != nil {
		t.Fatal(err)
	}
	installations, err := database.InstallationsOf("proof")
	if err != nil || len(installations) != 1 || installations[0].Name != "kept-app" {
		t.Fatalf("installations = %+v, %v", installations, err)
	}
	var recorded int
	if err := database.db.QueryRow(`SELECT COUNT(*) FROM executor_abandonments
		WHERE target_id = 'gone' AND executor_id = 'user' AND target_forgotten = 1`).Scan(&recorded); err != nil || recorded != 1 {
		t.Fatalf("abandonment record = %d, %v", recorded, err)
	}
	// The next revision may drop the forgotten declaration without a purge.
	if _, _, err := database.AcceptRevision(RevisionInput{
		DeploymentID: attached.DeploymentID, CommitSHA: "removed", DocumentSHA: "doc", Detail: `{}`,
		Installations: []Installation{{Name: "kept-app", Application: "seszat", TargetID: "kept", ExecutorID: "user"}},
	}, nil); err != nil {
		t.Fatal(err)
	}
}
