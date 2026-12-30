package target_test

import (
	"context"
	"encoding/json"
	"net"
	"path/filepath"
	"testing"
	"time"

	"github.com/nostreka/wepwawet/internal/target"
)

// Catches: the daily standard capture losing B2, splitting into separate
// points, or reporting a result without each provider snapshot identity.
func TestSchedulerRecordsOneDestinationAwareBackupPoint(t *testing.T) {
	journal, err := target.OpenJournal(filepath.Join(t.TempDir(), "target.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer journal.Close()
	base := time.Date(2026, 8, 31, 23, 0, 0, 0, time.UTC)
	bundle := target.Bundle{
		Deployment: "memory", Unit: "alder", DesiredSHA: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
		Backups: []target.BackupCoverage{{
			ID: "uploads", Volume: "uploads", Policy: "standard", Consistency: "live",
			Captures: []target.BackupCapture{{
				Name: "daily", Schedule: "*-*-* 00:00:00 UTC", Delay: "0s",
				Destinations: []string{"mnemosyne-sftp", "mnemosyne-b2"},
			}},
		}},
	}
	if err := target.ReconcileSchedules(journal, bundle, base); err != nil {
		t.Fatal(err)
	}
	now := base.Add(time.Hour)
	var reported []target.ScheduledResult
	scheduler := target.Scheduler{
		Journal: journal, Socket: "/run/wepwawet/backup.sock", Now: func() time.Time { return now },
		Dial: func(string) (net.Conn, error) {
			client, server := net.Pipe()
			go func() {
				defer server.Close()
				var request target.BackupRequest
				if err := json.NewDecoder(server).Decode(&request); err != nil {
					return
				}
				_ = json.NewEncoder(server).Encode(target.BackupResult{
					Version: 1, Point: request.Point, Kind: request.Kind,
					Deployment: request.Deployment, Unit: request.Unit, Backup: request.Backup,
					Volume: request.Volume, Policy: request.Policy, Consistency: request.Consistency,
					Outcome: "succeeded", StartedAt: now.Format(time.RFC3339),
					CompletedAt: now.Add(time.Minute).Format(time.RFC3339),
					Destinations: []target.DestinationResult{
						{Destination: "mnemosyne-sftp", Outcome: "succeeded", Snapshot: "sftp-snapshot"},
						{Destination: "mnemosyne-b2", Outcome: "succeeded", Snapshot: "b2-snapshot"},
					},
				})
			}()
			return client, nil
		},
		Report: func(result target.ScheduledResult) error {
			reported = append(reported, result)
			return nil
		},
	}
	scheduler.Pass(context.Background())
	if len(reported) != 1 {
		t.Fatalf("reported %d points, want one", len(reported))
	}
	point := reported[0]
	if point.Outcome != "succeeded" || len(point.Destinations) != 2 ||
		point.Destinations[0].Snapshot != "sftp-snapshot" ||
		point.Destinations[1].Snapshot != "b2-snapshot" {
		t.Fatalf("destination-aware point = %+v", point)
	}
	if err := target.ValidateScheduledResult(point); err != nil {
		t.Fatalf("reported point is invalid: %v", err)
	}
}
