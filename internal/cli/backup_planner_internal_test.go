package cli

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"path/filepath"
	"strings"
	"testing"
	"time"

	backupdomain "github.com/nostreka/wepwawet/internal/backup"
	"github.com/nostreka/wepwawet/internal/backuppolicy"
	"github.com/nostreka/wepwawet/internal/platform"
	"github.com/nostreka/wepwawet/internal/providerfacts"
	"github.com/nostreka/wepwawet/internal/store"
	"github.com/nostreka/wepwawet/internal/target"
)

func TestFoundationPlannerSchedulesMultipleSeszatSourcesIndependently(t *testing.T) {
	database, err := store.Open(filepath.Join(t.TempDir(), "state.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()

	runNow := time.Now().UTC()
	dailyHour := (runNow.Hour() + 12) % 24
	freqHour := (runNow.Hour() + 18) % 24
	catalog := backuppolicy.Document{
		Revision: 1,
		Policies: map[string]backuppolicy.Policy{
			"standard": {
				Kind: "standard",
				Captures: map[string]backuppolicy.Capture{
					"frequent": {Schedule: fmt.Sprintf("*-*-* %02d:00:00 UTC", freqHour), RandomizedDelay: "45m", Destinations: []string{"mnemosyne-sftp"}},
					"daily":    {Schedule: fmt.Sprintf("*-*-* %02d:00:00 UTC", dailyHour), RandomizedDelay: "45m", Destinations: []string{"mnemosyne-sftp", "mnemosyne-b2"}},
				},
				Retention: map[string]backuppolicy.Retention{
					"mnemosyne-sftp": {SixHourly: 28, Daily: 30, Monthly: 12},
					"mnemosyne-b2":   {Daily: 30},
				},
			},
		},
	}
	if _, err := database.ApplyBackupPolicyCatalog(catalog, strings.Repeat("a", 40)); err != nil {
		t.Fatal(err)
	}
	if err := database.CreateTarget("hickory-b", []string{target.BackupCapability}); err != nil {
		t.Fatal(err)
	}
	sources := []string{target.SourceSeszatState, "seszat-state-lee"}
	if err := database.TouchTarget("hickory-b", "linux", "24.04", "amd64", "", "",
		providerfacts.Facts{Backup: providerfacts.Backup{Foundations: sources}}); err != nil {
		t.Fatal(err)
	}

	// Verify platform backup adapter observes both sources separately.
	snapshot, err := (platform.KopiaAdapter{Store: database, Now: time.Now}).Inspect(context.Background(), platform.Resource{
		Key: "module/backup", Kind: "module", Name: "backup",
		Provider: "kopia", State: platform.StateActive, Policy: "standard",
		Hosts: []string{"hickory-b"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if snapshot.Observed["foundation/seszat-state"] != "hickory-b" ||
		snapshot.Observed["foundation/seszat-state-lee"] != "hickory-b" {
		t.Fatalf("observed foundations = %v", snapshot.Observed)
	}

	// Activate the backup module so manual resolution via backup.Service also passes.
	if err := database.InitializePlatform("nostreka"); err != nil {
		t.Fatal(err)
	}
	repo, err := database.BindRepository(store.Binding{
		Forge: "onedev", ProjectPath: "platform", ProjectID: 1, DefaultBranch: "main",
		TokenID: "token", TokenVerifier: "verifier", TokenAuthority: "authority",
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := database.BindPlatformRepository(repo.ID); err != nil {
		t.Fatal(err)
	}
	rev, err := database.AcceptPlatformRevision(repo.ID, strings.Repeat("b", 40), strings.Repeat("c", 64), "{}", []store.PlatformResource{{
		Kind: "module", Name: "backup", Provider: "kopia", Contract: 1, State: "active",
	}})
	if err != nil {
		t.Fatal(err)
	}
	applyOp, err := database.BeginPlatformApply(rev.ID, []store.PlatformStep{{
		Position: 0, Resource: "module/backup", Action: "activate",
	}})
	if err != nil {
		t.Fatal(err)
	}
	observedJSON, _ := json.Marshal(snapshot.Observed)
	if err := database.CompletePlatformStep(applyOp.ID, 0, snapshot.ProviderIdentity, string(observedJSON)); err != nil {
		t.Fatal(err)
	}
	if err := database.CompletePlatformApply(applyOp.ID, nil); err != nil {
		t.Fatal(err)
	}

	service := &backupdomain.Service{Store: database}
	for _, src := range sources {
		plan, err := service.Resolve(context.Background(), backupdomain.Request{Source: src, Target: "hickory-b"})
		if err != nil || len(plan.Blockers) != 0 {
			t.Fatalf("resolve %s: plan=%+v err=%v", src, plan, err)
		}
	}
	undeclared, err := service.Resolve(context.Background(), backupdomain.Request{Source: "seszat-state-other", Target: "hickory-b"})
	if err != nil || len(undeclared.Blockers) == 0 {
		t.Fatalf("undeclared named source was not blocked: %+v, %v", undeclared, err)
	}
	if _, err := service.Resolve(context.Background(), backupdomain.Request{Source: "seszat-state-../bad", Target: "hickory-b"}); err == nil {
		t.Fatal("invalid named source was accepted")
	}

	// Scheduled planning queues both sources independently (one per lane turn).
	if err := database.TouchTarget("hickory-b", "linux", "24.04", "amd64", "", "",
		providerfacts.Facts{Backup: providerfacts.Backup{Foundations: sources}}); err != nil {
		t.Fatal(err)
	}
	planner := &foundationPlanner{database: database, log: slog.New(slog.NewTextHandler(io.Discard, nil)), reasons: map[string]string{}}
	// Record seszat-state for the current nominal events so only seszat-state-lee is due.
	for _, capture := range catalog.Policies["standard"].Captures {
		schedule, err := backuppolicy.ParseSchedule(capture.Schedule)
		if err != nil {
			t.Fatal(err)
		}
		nominal, ok := lastNominal(schedule, runNow)
		if !ok {
			continue
		}
		stamp := nominal.UTC().Format(time.RFC3339)
		destinations := []store.BackupPointDestination{{Destination: target.DestinationMnemosyneSFTP, Outcome: store.StatusSucceeded, Snapshot: "sftp-k"}}
		if len(capture.Destinations) == 2 {
			destinations = append(destinations, store.BackupPointDestination{Destination: target.DestinationMnemosyneB2, Outcome: store.StatusSucceeded, Snapshot: "b2-k"})
		}
		id := strings.Repeat("1", 32)
		if len(capture.Destinations) == 1 {
			id = strings.Repeat("2", 32)
		}
		if _, err := database.RecordBackupPoint(store.BackupPoint{
			PointID: id, TargetID: "hickory-b", Source: target.SourceSeszatState,
			Policy: "standard", RunKind: target.KindScheduled, NominalAt: stamp, Timing: "on-time",
			Outcome: store.StatusSucceeded, StartedAt: stamp, CompletedAt: stamp, Destinations: destinations,
		}); err != nil {
			t.Fatal(err)
		}
	}
	planner.tick(runNow)
	ops, err := database.OpenBackupOperations(target.OpBackupRun)
	if err != nil {
		t.Fatal(err)
	}
	if len(ops) != 1 {
		t.Fatalf("expected 1 queued capture for seszat-state-lee, got %d", len(ops))
	}
	var payload target.BackupPayload
	if err := json.Unmarshal([]byte(ops[0].Step.Payload), &payload); err != nil {
		t.Fatal(err)
	}
	if payload.Source != "seszat-state-lee" {
		t.Fatalf("queued source = %q, want seszat-state-lee", payload.Source)
	}
}
