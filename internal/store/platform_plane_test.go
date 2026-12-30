package store

import (
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Catches: a process restart duplicating completed platform apply steps, and a
// module disappearing before its durable retire then purge lifecycle completes.
func TestPlatformApplyResumesAndEnforcesLifecycle(t *testing.T) {
	path := filepath.Join(t.TempDir(), "wepwawet.db")
	database, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := database.InitializePlatform("nostreka"); err != nil {
		t.Fatal(err)
	}
	repository, err := database.BindRepository(Binding{
		Forge: "onedev", ProjectPath: "platform", ProjectID: 7, DefaultBranch: "main",
		TokenID: "token", TokenVerifier: "verifier", TokenAuthority: "authority",
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := database.BindPlatformRepository(repository.ID); err != nil {
		t.Fatal(err)
	}
	revision, err := database.AcceptPlatformRevision(repository.ID, "1111111111111111111111111111111111111111", "document", `{}`,
		[]PlatformResource{{Kind: "host", Name: "willow", Provider: "prepared-ubuntu", Contract: 1, State: "active"},
			{Kind: "module", Name: "forge", Provider: "onedev", Contract: 1, State: "active"}})
	if err != nil {
		t.Fatal(err)
	}
	operation, err := database.BeginPlatformApply(revision.ID, []PlatformStep{
		{Position: 1, Resource: "host/willow", Action: "adopt"},
		{Position: 2, Resource: "module/forge", Action: "adopt"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := database.CompletePlatformStep(operation.ID, 1, "target/willow", `{}`); err != nil {
		t.Fatal(err)
	}
	firstRuntime, _, err := database.PromoteHostRuntime(strings.Repeat("1", 40), "sha256:"+strings.Repeat("1", 64), 100)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := database.PinHostRuntime("platform-apply/" + operation.ID); err != nil {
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
	if running, err := database.PlatformApplyForRevision(revision.ID); err != nil || running.ID != operation.ID {
		t.Fatalf("unfinished apply lookup = %+v, %v", running, err)
	}
	if _, _, err := database.PromoteHostRuntime(strings.Repeat("2", 40), "sha256:"+strings.Repeat("2", 64), 100); err != nil {
		t.Fatal(err)
	}
	if expired, err := database.ExpiredArtifacts(72 * time.Hour); err != nil || len(expired) != 0 {
		t.Fatalf("running apply lost runtime protection: %+v, %v", expired, err)
	}
	resumed, err := database.BeginPlatformApply(revision.ID, []PlatformStep{
		{Position: 1, Resource: "host/willow", Action: "adopt"},
		{Position: 2, Resource: "module/forge", Action: "adopt"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if resumed.ID != operation.ID || resumed.Steps[0].Status != PlatformStepSucceeded ||
		resumed.Steps[1].Status != PlatformStepPending {
		t.Fatalf("apply did not resume its durable steps: %+v", resumed)
	}
	if err := database.CompletePlatformStep(operation.ID, 2, "SHA256:onedev", `{"version":"16.5.4"}`); err != nil {
		t.Fatal(err)
	}
	if err := database.CompletePlatformApply(operation.ID, nil); err != nil {
		t.Fatal(err)
	}
	// Simulate interruption after completion but before CLI pin cleanup: the
	// next sweep must collect that old runtime without dropping active pins.
	if expired, err := database.ExpiredArtifacts(72 * time.Hour); err != nil || len(expired) != 1 || expired[0].ID != firstRuntime.ID {
		t.Fatalf("terminal apply retained its runtime: %+v, %v", expired, err)
	}

	if _, err := database.AcceptPlatformRevision(repository.ID, "2222222222222222222222222222222222222222", "document-2", `{}`,
		[]PlatformResource{{Kind: "host", Name: "willow", Provider: "prepared-ubuntu", Contract: 1, State: "active"}}); !errors.Is(err, ErrActivePlatformResourceRemoval) {
		t.Fatalf("active module removal returned %v", err)
	}
	// Retirement is a desired-state transition applied like any other: the
	// revision declares it and a verified step moves live state to it.
	retirement, err := database.AcceptPlatformRevision(repository.ID, "3333333333333333333333333333333333333333", "document-3", `{}`,
		[]PlatformResource{{Kind: "host", Name: "willow", Provider: "prepared-ubuntu", Contract: 1, State: "active"},
			{Kind: "module", Name: "forge", Provider: "onedev", Contract: 1, State: "retired"}})
	if err != nil {
		t.Fatal(err)
	}
	if err := database.CheckPlatformPurge("module", "forge"); err == nil {
		t.Fatal("a module that is still live-active was purgeable")
	}
	retiring, err := database.BeginPlatformApply(retirement.ID, []PlatformStep{
		{Position: 1, Resource: "module/forge", Action: "retire"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := database.CompletePlatformStep(retiring.ID, 1, "SHA256:onedev", `{}`); err != nil {
		t.Fatal(err)
	}
	if err := database.CompletePlatformApply(retiring.ID, nil); err != nil {
		t.Fatal(err)
	}
	if err := database.PurgePlatformResource("module", "forge"); err != nil {
		t.Fatal(err)
	}
	if _, err := database.AcceptPlatformRevision(repository.ID, "2222222222222222222222222222222222222222", "document-2", `{}`,
		[]PlatformResource{{Kind: "host", Name: "willow", Provider: "prepared-ubuntu", Contract: 1, State: "active"}}); err != nil {
		t.Fatalf("purged module could not leave the document: %v", err)
	}
}

// Catches: a resource that was live-retired and then returned to desired-active
// by a later revision still being purgeable, which is permanent — every
// revision naming that key afterwards is refused for good.
func TestPurgeRefusesAResourceReturnedToDesiredActive(t *testing.T) {
	database, err := Open(filepath.Join(t.TempDir(), "wepwawet.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	if err := database.InitializePlatform("nostreka"); err != nil {
		t.Fatal(err)
	}
	repository, err := database.BindRepository(Binding{
		Forge: "onedev", ProjectPath: "platform", ProjectID: 7, DefaultBranch: "main",
		TokenID: "token", TokenVerifier: "verifier", TokenAuthority: "authority",
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := database.BindPlatformRepository(repository.ID); err != nil {
		t.Fatal(err)
	}
	host := PlatformResource{Kind: "host", Name: "willow", Provider: "prepared-ubuntu", Contract: 1, State: "active"}
	retired, err := database.AcceptPlatformRevision(repository.ID, "1111111111111111111111111111111111111111",
		"document", `{}`, []PlatformResource{host,
			{Kind: "module", Name: "forge", Provider: "onedev", Contract: 1, State: "retired"}})
	if err != nil {
		t.Fatal(err)
	}
	operation, err := database.BeginPlatformApply(retired.ID, []PlatformStep{
		{Position: 0, Resource: "module/forge", Action: "retire"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := database.CompletePlatformStep(operation.ID, 0, "SHA256:onedev", `{}`); err != nil {
		t.Fatal(err)
	}
	if err := database.CompletePlatformApply(operation.ID, nil); err != nil {
		t.Fatal(err)
	}

	// The operator changed their mind: the next revision keeps the module and
	// returns it to active. Its provider is still retired, so live state alone
	// would let the purge through.
	if _, err := database.AcceptPlatformRevision(repository.ID, "2222222222222222222222222222222222222222",
		"document-2", `{}`, []PlatformResource{host,
			{Kind: "module", Name: "forge", Provider: "onedev", Contract: 1, State: "active"}}); err != nil {
		t.Fatal(err)
	}
	if err := database.CheckPlatformPurge("module", "forge"); err == nil {
		t.Fatal("a module returned to desired-active was purgeable")
	}
	if err := database.PurgePlatformResource("module", "forge"); err == nil {
		t.Fatal("purging a module returned to desired-active succeeded")
	}
	bindings, err := database.PlatformBindings()
	if err != nil {
		t.Fatal(err)
	}
	if live := bindings["module/forge"].LiveState; !live.Valid || live.String != "retired" {
		t.Fatalf("the refused purge left live state %+v, want retired", live)
	}
}
