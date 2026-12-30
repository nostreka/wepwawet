package store

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/nostreka/wepwawet/internal/backuppolicy"
	"github.com/nostreka/wepwawet/internal/providerfacts"
)

// Catches: a required copy that was never made is missing from the view, a
// declaration that is no longer live still counts as required, a newer copy
// hides the last proven restore, or an older success hides a failed one.
func TestFleetViewListsEveryRequiredCopy(t *testing.T) {
	db, repo := diagnosticFixture(t)
	policy := backuppolicy.Document{Revision: 1, Policies: map[string]backuppolicy.Policy{"standard": {
		Kind: "standard", Captures: map[string]backuppolicy.Capture{
			"frequent": {Schedule: "*-*-* 06,12,18:10:00 UTC", RandomizedDelay: "45m", Destinations: []string{"mnemosyne-sftp"}},
			"daily":    {Schedule: "*-*-* 00:10:00 UTC", RandomizedDelay: "45m", Destinations: []string{"mnemosyne-sftp", "mnemosyne-b2"}},
		}, Retention: map[string]backuppolicy.Retention{"mnemosyne-sftp": {SixHourly: 1, Daily: 1, Monthly: 1}, "mnemosyne-b2": {Daily: 1}},
	}}}
	if _, err := db.ApplyBackupPolicyCatalog(policy, strings.Repeat("d", 40)); err != nil {
		t.Fatal(err)
	}
	if err := db.TouchTarget("alder", "linux", "test", "amd64", "mnemosyne-sftp", "mnemosyne-b2",
		providerfacts.Facts{Backup: providerfacts.Backup{Foundations: []string{"headscale-sqlite"}}}); err != nil {
		t.Fatal(err)
	}
	finish := func(kind string, payload map[string]any, status string) {
		t.Helper()
		raw, _ := json.Marshal(payload)
		op, err := db.QueueOperationPayload("alder", kind, string(raw))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := db.ClaimNextStep("alder"); err != nil {
			t.Fatal(err)
		}
		if err := db.CompleteStepForTarget("alder", op.ID, "execute", status, `{}`); err != nil {
			t.Fatal(err)
		}
	}
	captures := []backupCaptureView{{Name: "daily", Schedule: "*-*-* 00:10:00 UTC", Delay: "45m", Destinations: []string{"mnemosyne-sftp", "mnemosyne-b2"}}}
	finish(opActivate, map[string]any{"deployment": repo.Deployment, "unit": "live", "desired_sha": "desired", "backups": []any{
		map[string]any{"id": "data", "policy": "standard", "captures": captures},
		map[string]any{"id": "cache", "policy": "none"},
	}}, StatusSucceeded)

	older, newer := time.Now().UTC().Add(-48*time.Hour).Format(time.RFC3339), time.Now().UTC().Add(-time.Hour).Format(time.RFC3339)
	record := func(id, backup, at string, destinations ...BackupPointDestination) {
		t.Helper()
		if _, err := db.RecordBackupPoint(BackupPoint{PointID: strings.Repeat(id, 32), TargetID: "alder", Deployment: repo.Deployment,
			Unit: "live", Backup: backup, Volume: backup, Policy: "standard", DesiredSHA: strings.Repeat("a", 40), RunKind: "manual",
			Outcome: StatusSucceeded, StartedAt: at, CompletedAt: at, Destinations: destinations}); err != nil {
			t.Fatal(err)
		}
	}
	record("a", "data", older, BackupPointDestination{Destination: "mnemosyne-sftp", Outcome: StatusSucceeded, Snapshot: "older"})
	record("b", "data", newer, BackupPointDestination{Destination: "mnemosyne-sftp", Outcome: StatusSucceeded, Snapshot: "newer"})
	record("c", "removed", older, BackupPointDestination{Destination: "mnemosyne-sftp", Outcome: StatusSucceeded, Snapshot: "removed"})
	if proved, err := db.RecordBackupVerification(strings.Repeat("a", 32), "mnemosyne-sftp", "older", "", older); err != nil || !proved {
		t.Fatalf("verification: %v %v", proved, err)
	}
	finish(opBackupReadback, map[string]any{"deployment": repo.Deployment, "unit": "live", "backup": "data", "restore_destination": "mnemosyne-sftp"}, StatusFailed)

	view, err := db.FleetView()
	if err != nil {
		t.Fatal(err)
	}
	rows := map[string]FleetBackupCoverage{}
	for _, row := range view.BackupCoverage {
		rows[row.Backup+row.Source+" "+row.Destination] = row
	}
	if len(view.BackupCoverage) != 4 || len(rows) != 4 {
		t.Fatalf("coverage: %+v", view.BackupCoverage)
	}
	sftp := rows["data mnemosyne-sftp"]
	if sftp.Target != "alder" || sftp.Unit != "live" || sftp.Policy != "standard" || sftp.Outcome != StatusSucceeded ||
		sftp.LastSuccessAt == nil || *sftp.LastSuccessAt != newer || sftp.LastVerifiedAt == nil || *sftp.LastVerifiedAt != older ||
		sftp.LastReadbackAt == nil || sftp.LastReadbackOutcome != StatusFailed {
		t.Fatalf("copied source: %+v", sftp)
	}
	for _, key := range []string{"data mnemosyne-b2", "headscale-sqlite mnemosyne-sftp", "headscale-sqlite mnemosyne-b2"} {
		row, found := rows[key]
		if !found || row.Outcome != "" || row.CompletedAt != nil || row.LastSuccessAt != nil || row.LastVerifiedAt != nil || row.LastReadbackAt != nil {
			t.Fatalf("%s must be required and uncopied: %+v", key, row)
		}
	}
}
