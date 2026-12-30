package store

import (
	"errors"
	"path/filepath"
	"strings"
	"testing"
)

// Catches: a restart minting another retirement operation, or cleanup allowing
// an accepted-again worker to revive its old credential after retirement began.
func TestOneDevWorkerRetirementPersistsAndPreventsRevival(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.db")
	database, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := database.CreateTarget("birch", []string{"onedev-worker"}); err != nil {
		t.Fatal(err)
	}
	if err := database.InitializePlatform("nostreka"); err != nil {
		t.Fatal(err)
	}
	repository, err := database.BindRepository(Binding{Forge: "onedev", ProjectPath: "platform", ProjectID: 7, DefaultBranch: "main", TokenID: "t", TokenVerifier: "v", TokenAuthority: "a"})
	if err != nil {
		t.Fatal(err)
	}
	if err := database.BindPlatformRepository(repository.ID); err != nil {
		t.Fatal(err)
	}
	active := `{"Modules":{"forge":{"Provider":"onedev","State":"active","Workers":{"birch":{"Target":"birch"}}}}}`
	omitted := `{"Modules":{"forge":{"Provider":"onedev","State":"active","Workers":{}}}}`
	accept := func(sha, detail string) {
		t.Helper()
		if _, err := database.AcceptPlatformRevision(repository.ID, strings.Repeat(sha, 40), "d"+sha, detail,
			[]PlatformResource{{Kind: "module", Name: "forge", Provider: "onedev", Contract: 2, State: "active"}}); err != nil {
			t.Fatal(err)
		}
	}
	accept("1", active)
	if err := database.BeginOneDevWorkerCredential("birch", "birch", "onedev-worker-birch", 5); err != nil {
		t.Fatal(err)
	}
	if err := database.RecordOneDevWorkerToken("birch", 6); err != nil {
		t.Fatal(err)
	}
	if err := database.RecordOneDevWorkerGeneration("birch", 2); err != nil {
		t.Fatal(err)
	}
	if _, err := database.BeginOneDevWorkerRetirement("birch"); err == nil {
		t.Fatal("desired active worker retired")
	}
	accept("2", omitted)
	if err := database.CheckOneDevWorkerReconcile("birch", "birch", "onedev-worker-birch", 2); !errors.Is(err, ErrOneDevWorkerRetired) {
		t.Fatalf("accepted omission delivery: %v", err)
	}
	if _, err := database.BeginOneDevWorkerRetirement("birch"); err != nil {
		t.Fatal(err)
	}
	if err := database.RecordOneDevRetiringAgent("birch", 4); err != nil {
		t.Fatal(err)
	}
	if err := database.RecordOneDevRetiringAgent("birch", 9); !errors.Is(err, ErrConflict) {
		t.Fatalf("agent identity changed: %v", err)
	}
	operation, err := database.QueueOneDevWorkerRetirement("birch", `{"name":"birch"}`)
	if err != nil {
		t.Fatal(err)
	}
	if err := database.Close(); err != nil {
		t.Fatal(err)
	}
	database, err = Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	retry, err := database.QueueOneDevWorkerRetirement("birch", `{"name":"birch"}`)
	if err != nil || retry.ID != operation.ID {
		t.Fatalf("restart duplicated operation: %+v %v", retry, err)
	}
	if err := database.CompleteOneDevWorkerRetirement("birch"); err == nil {
		t.Fatal("unproved runtime cleanup cleared credentials")
	}
	if _, err := database.ClaimNextStep("birch"); err != nil {
		t.Fatal(err)
	}
	if err := database.CompleteStepForTarget("birch", operation.ID, "execute", StatusSucceeded, `{"retired":true}`); err != nil {
		t.Fatal(err)
	}
	if err := database.RecordPlatformSecret("onedev-worker-birch", 2); err != nil {
		t.Fatal(err)
	}
	if err := database.CompleteOneDevWorkerRetirement("birch"); err != nil {
		t.Fatal(err)
	}
	accept("3", active)
	if err := database.BeginOneDevWorkerCredential("birch", "birch", "onedev-worker-birch", 6); !errors.Is(err, ErrOneDevWorkerRetired) {
		t.Fatalf("retired credential recreated: %v", err)
	}
	if err := database.CheckOneDevWorkerReconcile("birch", "birch", "onedev-worker-birch", 2); !errors.Is(err, ErrOneDevWorkerRetired) {
		t.Fatalf("accepted again revived credential: %v", err)
	}
	if _, err := database.OneDevWorkerCredentialOf("birch"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("credential remains: %v", err)
	}
	if _, err := database.PlatformSecretOf("onedev-worker-birch"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("secret catalog remains: %v", err)
	}
	retirement, err := database.OneDevWorkerRetirementOf("birch")
	if err != nil || !retirement.Completed || retirement.ForgeAgentID != 4 {
		t.Fatalf("retirement checkpoint lost: %+v %v", retirement, err)
	}
}
