package store

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/nostreka/wepwawet/internal/backuppolicy"
	"github.com/nostreka/wepwawet/internal/providerfacts"
)

// Catches: a failed scheduled copy is absent from attention, or a newer SFTP
// success hides a B2 failure/overdue copy; healthy and retired coverage must clear.
func TestBackupProblemsTrackEachDestination(t *testing.T) {
	db, repo := diagnosticFixture(t)
	captured := time.Now().UTC().Add(-72 * time.Hour)
	payload, _ := json.Marshal(map[string]any{"deployment": repo.Deployment, "unit": "live", "desired_sha": "desired", "backups": []any{map[string]any{"id": "data", "policy": "standard", "captures": []backupCaptureView{{Name: "frequent", Schedule: "*-*-* 06,12,18:10:00 UTC", Delay: "45m", Destinations: []string{"mnemosyne-sftp"}}, {Name: "daily", Schedule: "*-*-* 00:10:00 UTC", Delay: "45m", Destinations: []string{"mnemosyne-sftp", "mnemosyne-b2"}}}}}})
	op, err := db.QueueOperationPayload("alder", opActivate, string(payload))
	if err != nil {
		t.Fatal(err)
	}
	if _, err = db.ClaimNextStep("alder"); err != nil {
		t.Fatal(err)
	}
	if err = db.CompleteStepForTarget("alder", op.ID, "execute", StatusSucceeded, `{}`); err != nil {
		t.Fatal(err)
	}
	if _, err = db.db.Exec(`UPDATE operations SET updated_at=? WHERE id=?`, captured.Format(time.RFC3339Nano), op.ID); err != nil {
		t.Fatal(err)
	}
	record := func(id int, when time.Time, destinations []BackupPointDestination) {
		t.Helper()
		outcome, category := StatusSucceeded, ""
		for _, dest := range destinations {
			if dest.Outcome == StatusFailed {
				outcome, category = StatusFailed, "broker"
			}
		}
		_, err := db.RecordBackupPoint(BackupPoint{PointID: strings.Repeat(string(rune('a'+id)), 32), TargetID: "alder", Deployment: repo.Deployment, Unit: "live", Backup: "data", Volume: "data", Policy: "standard", DesiredSHA: strings.Repeat("a", 40), RunKind: "scheduled", NominalAt: when.Format(time.RFC3339), Timing: "on-time", Outcome: outcome, Category: category, StartedAt: when.Format(time.RFC3339), CompletedAt: when.Add(time.Minute).Format(time.RFC3339), Destinations: destinations})
		if err != nil {
			t.Fatal(err)
		}
	}
	record(3, captured.Add(-24*time.Hour), []BackupPointDestination{{Destination: "mnemosyne-sftp", Outcome: StatusSucceeded, Snapshot: "older"}, {Destination: "mnemosyne-b2", Outcome: StatusSucceeded, Snapshot: "older"}})
	record(0, captured, []BackupPointDestination{{Destination: "mnemosyne-sftp", Outcome: StatusFailed, Category: "broker"}, {Destination: "mnemosyne-b2", Outcome: StatusFailed, Category: "broker"}})
	record(1, time.Now().UTC().Add(-time.Hour), []BackupPointDestination{{Destination: "mnemosyne-sftp", Outcome: StatusSucceeded, Snapshot: "good"}})
	assert := func(want int) {
		t.Helper()
		problems, err := db.ScopedProblems(repo, ViewSubject{Kind: SubjectDeployment, Deployment: repo.Deployment})
		if err != nil {
			t.Fatal(err)
		}
		found := 0
		for _, p := range problems {
			if p.Code == "backup_failed" || p.Code == "backup_overdue" {
				found++
				if p.Facts["destination"] != "mnemosyne-b2" {
					t.Fatalf("healthy destination alarms: %+v", p)
				}
			}
		}
		if found != want {
			t.Fatalf("backup problems=%d want %d: %+v", found, want, problems)
		}
	}
	assert(2)
	// A new activation restarts the schedule's grace period despite old points.
	if _, err = db.db.Exec(`UPDATE operations SET updated_at=? WHERE id=?`, time.Now().UTC().Format(time.RFC3339Nano), op.ID); err != nil {
		t.Fatal(err)
	}
	assert(1)
	record(2, time.Now().UTC().Add(-time.Minute), []BackupPointDestination{{Destination: "mnemosyne-sftp", Outcome: StatusSucceeded, Snapshot: "good2"}, {Destination: "mnemosyne-b2", Outcome: StatusSucceeded, Snapshot: "good2"}})
	assert(0)
	if _, err = db.db.Exec(`UPDATE units SET state='retired'`); err != nil {
		t.Fatal(err)
	}
	assert(0)
}

// Catches: foundation and seed failures disappear from fleet attention because
// they have no deployment; they must never enter a repository-scoped view.
func TestPlatformBackupProblemsStayInFleetScope(t *testing.T) {
	db, repo := diagnosticFixture(t)
	catalog := backuppolicy.Document{Revision: 1, Policies: map[string]backuppolicy.Policy{"standard": {
		Kind: "standard", Captures: map[string]backuppolicy.Capture{
			"frequent": {Schedule: "*-*-* 06,12,18:10:00 UTC", RandomizedDelay: "45m", Destinations: []string{"mnemosyne-sftp"}},
			"daily":    {Schedule: "*-*-* 00:10:00 UTC", RandomizedDelay: "45m", Destinations: []string{"mnemosyne-sftp", "mnemosyne-b2"}},
		}, Retention: map[string]backuppolicy.Retention{"mnemosyne-sftp": {SixHourly: 1, Daily: 1, Monthly: 1}, "mnemosyne-b2": {Daily: 1}},
	}}}
	if _, err := db.ApplyBackupPolicyCatalog(catalog, strings.Repeat("d", 40)); err != nil {
		t.Fatal(err)
	}
	old := time.Now().UTC().Add(-96 * time.Hour).Format(time.RFC3339)
	if _, err := db.db.Exec(`UPDATE backup_policy_catalog SET applied_at=?`, old); err != nil {
		t.Fatal(err)
	}
	if err := db.TouchTarget("alder", "linux", "test", "amd64", "mnemosyne-sftp", "mnemosyne-b2", providerfacts.Facts{Backup: providerfacts.Backup{Foundations: []string{"headscale-sqlite", "recovery-seed"}}}); err != nil {
		t.Fatal(err)
	}
	older := time.Now().UTC().Add(-120 * time.Hour).Format(time.RFC3339)
	_, err := db.RecordBackupPoint(BackupPoint{PointID: strings.Repeat("e", 32), TargetID: "alder", Source: "headscale-sqlite", Policy: "standard", RunKind: "manual", Outcome: StatusSucceeded, StartedAt: older, CompletedAt: older, Destinations: []BackupPointDestination{{Destination: "mnemosyne-sftp", Outcome: StatusSucceeded, Snapshot: "older"}, {Destination: "mnemosyne-b2", Outcome: StatusSucceeded, Snapshot: "older"}}})
	if err != nil {
		t.Fatal(err)
	}
	_, err = db.RecordBackupPoint(BackupPoint{PointID: strings.Repeat("d", 32), TargetID: "alder", Source: "headscale-sqlite", Policy: "standard", RunKind: "manual", Outcome: StatusFailed, Category: "broker", StartedAt: old, CompletedAt: old, Destinations: []BackupPointDestination{{Destination: "mnemosyne-sftp", Outcome: StatusFailed, Category: "broker"}, {Destination: "mnemosyne-b2", Outcome: StatusFailed, Category: "broker"}}})
	if err != nil {
		t.Fatal(err)
	}
	for _, scope := range []string{"", repo.Deployment} {
		problems, err := db.OperatorProblems(scope)
		if err != nil {
			t.Fatal(err)
		}
		failures, overdue := 0, 0
		for _, p := range problems {
			if strings.HasPrefix(p.Resource, "backup-source/") {
				if scope != "" {
					t.Fatalf("platform data in deployment scope: %+v", p)
				}
				if p.Code == "backup_failed" {
					failures++
				}
				if p.Code == "backup_overdue" {
					overdue++
				}
				if p.Target != "alder" || !strings.Contains(p.Next, "--source") {
					t.Fatalf("unusable diagnostic: %+v", p)
				}
			}
		}
		if scope == "" && (failures != 2 || overdue != 4) {
			t.Fatalf("failures=%d overdue=%d: %+v", failures, overdue, problems)
		}
	}
	if _, err := db.db.Exec(`UPDATE backup_policy_catalog SET applied_at=?`, time.Now().UTC().Format(time.RFC3339)); err != nil {
		t.Fatal(err)
	}
	problems, err := db.OperatorProblems("")
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range problems {
		if p.Code == "backup_overdue" {
			t.Fatalf("new policy has not reached its first deadline: %+v", p)
		}
	}
}

// Catches: two local Seszat sources on the same system target masking each
// other's overdue or failed status.
func TestNamedSeszatSourceProblemsAreIndependent(t *testing.T) {
	db, _ := diagnosticFixture(t)
	catalog := backuppolicy.Document{Revision: 1, Policies: map[string]backuppolicy.Policy{"standard": {
		Kind: "standard", Captures: map[string]backuppolicy.Capture{
			"frequent": {Schedule: "*-*-* 06,12,18:10:00 UTC", RandomizedDelay: "45m", Destinations: []string{"mnemosyne-sftp"}},
			"daily":    {Schedule: "*-*-* 00:10:00 UTC", RandomizedDelay: "45m", Destinations: []string{"mnemosyne-sftp", "mnemosyne-b2"}},
		}, Retention: map[string]backuppolicy.Retention{"mnemosyne-sftp": {SixHourly: 1, Daily: 1, Monthly: 1}, "mnemosyne-b2": {Daily: 1}},
	}}}
	if _, err := db.ApplyBackupPolicyCatalog(catalog, strings.Repeat("d", 40)); err != nil {
		t.Fatal(err)
	}
	old := time.Now().UTC().Add(-96 * time.Hour).Format(time.RFC3339)
	if _, err := db.db.Exec(`UPDATE backup_policy_catalog SET applied_at=?`, old); err != nil {
		t.Fatal(err)
	}
	if err := db.TouchTarget("alder", "linux", "test", "amd64", "mnemosyne-sftp", "mnemosyne-b2", providerfacts.Facts{
		Backup: providerfacts.Backup{Foundations: []string{"seszat-state", "seszat-state-lee"}},
	}); err != nil {
		t.Fatal(err)
	}
	recent := time.Now().UTC().Add(-time.Minute).Format(time.RFC3339)
	if _, err := db.RecordBackupPoint(BackupPoint{
		PointID: strings.Repeat("a", 32), TargetID: "alder", Source: "seszat-state", Policy: "standard",
		RunKind: "manual", Outcome: StatusSucceeded, StartedAt: recent, CompletedAt: recent,
		Destinations: []BackupPointDestination{
			{Destination: "mnemosyne-sftp", Outcome: StatusSucceeded, Snapshot: "sftp-jamie"},
			{Destination: "mnemosyne-b2", Outcome: StatusSucceeded, Snapshot: "b2-jamie"},
		},
	}); err != nil {
		t.Fatal(err)
	}
	problems, err := db.OperatorProblems("")
	if err != nil {
		t.Fatal(err)
	}
	var secondOverdue int
	for _, p := range problems {
		if p.Resource == "backup-source/alder/seszat-state" {
			t.Fatalf("healthy seszat-state reported problem: %+v", p)
		}
		if p.Resource == "backup-source/alder/seszat-state-lee" && p.Code == "backup_overdue" {
			secondOverdue++
		}
	}
	if secondOverdue != 2 {
		t.Fatalf("expected 2 overdue destinations for seszat-state-lee, got %d: %+v", secondOverdue, problems)
	}
}
