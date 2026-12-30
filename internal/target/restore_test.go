package target

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"strings"
	"testing"
	"time"
)

func recordActivatedDatabase(t *testing.T, journal *Journal, job DatabaseJob) {
	t.Helper()
	if err := journal.RecordIssuerDatabase(IssuerDatabase{
		Identity: job.identity(), Generation: job.Generation,
		Database: DatabaseName(job.identity(), job.Generation), Mode: job.Mode,
		ProviderProject: job.ProviderProject, ProviderService: job.ProviderService,
		GrantNetwork: job.GrantNetwork, ProviderAlias: job.ProviderAlias,
		ProviderPort: job.ProviderPort, Origin: OriginCreated,
	}); err != nil {
		t.Fatal(err)
	}
	id := DatabaseName(job.identity(), job.Generation)
	if _, _, err := journal.Receive(id, "execute", OpActivate); err != nil {
		t.Fatal(err)
	}
	result, err := withDatabaseOrigins(encodeResult(map[string]string{"deployment": job.Deployment, "unit": job.Unit}),
		[]DatabaseOrigin{{Alias: job.Alias, Generation: job.Generation, Origin: OriginCreated}})
	if err != nil {
		t.Fatal(err)
	}
	if err := journal.Finish(id, "execute", statusSucceeded, result); err != nil {
		t.Fatal(err)
	}
}

type interruptedDumpJobs struct {
	fakeJobs
	run func(context.Context) error
}

func (f *interruptedDumpJobs) RunJob(ctx context.Context, image, network, envFile, stagingVolume string, args []string) error {
	f.ran++
	return f.run(ctx)
}

// Catches: shutdown or an orphaned job terminalizing a central/scheduled dump,
// losing its original point on redelivery, or hiding a real dump failure.
func TestInterruptedDatabaseDumpKeepsItsCaptureIdentity(t *testing.T) {
	for _, source := range []string{"central", "scheduled"} {
		for _, interruption := range []string{"shutdown", "busy", "failure"} {
			t.Run(source+"/"+interruption, func(t *testing.T) {
				journal := openTestJournal(t)
				job := dumpJob()
				recordActivatedDatabase(t, journal, job)
				ctx, cancel := context.WithCancel(context.Background())
				defer cancel()
				jobs := &interruptedDumpJobs{run: func(context.Context) error {
					if interruption == "shutdown" {
						cancel()
					}
					if interruption == "busy" {
						return errDatabaseJobBusy
					}
					return errors.New("pg_dump exited non-zero")
				}}
				archived := make(chan string, 2)
				dial := func(string) (net.Conn, error) {
					client, server := net.Pipe()
					go func() {
						defer server.Close()
						var request BackupRequest
						if json.NewDecoder(server).Decode(&request) != nil {
							return
						}
						archived <- request.Point
						answer := captureResult(request, "2026-10-06T06:00:00Z")
						answer.Outcome, answer.CompletedAt = statusSucceeded, answer.StartedAt
						answer.Destinations = []DestinationResult{{
							Destination: DestinationMnemosyneSFTP, Outcome: statusSucceeded, Snapshot: "dump-snapshot",
						}}
						_ = json.NewEncoder(server).Encode(answer)
					}()
					return client, nil
				}
				stateDir := t.TempDir()
				payload, _ := json.Marshal(BackupPayload{
					Deployment: job.Deployment, Unit: job.Unit, Backup: job.Backup, Database: job.Alias,
					Policy: "standard", Destinations: []string{DestinationMnemosyneSFTP},
				})
				point := strings.Repeat("a", 32)
				var scheduler Scheduler
				var reported []ScheduledResult
				if source == "scheduled" {
					base := time.Date(2026, 10, 5, 23, 0, 0, 0, time.UTC)
					if err := ReconcileSchedules(journal, Bundle{
						Deployment: job.Deployment, Unit: job.Unit, DesiredSHA: strings.Repeat("a", 40),
						Backups: []BackupCoverage{{
							ID: job.Backup, Database: job.Alias, Policy: "standard",
							Captures: []BackupCapture{{
								Name: "frequent", Schedule: "*-*-* 00:00:00 UTC", Delay: "0s",
								Destinations: []string{DestinationMnemosyneSFTP},
							}},
						}},
					}, base); err != nil {
						t.Fatal(err)
					}
					scheduler = Scheduler{
						Journal: journal, Jobs: jobs, Issuer: &fakeBao{}, StateDir: stateDir,
						Socket: "backup.sock", Dial: dial, Now: func() time.Time { return base.Add(time.Hour) },
						Report: func(result ScheduledResult) error { reported = append(reported, result); return nil },
					}
					scheduler.Pass(ctx)
					entry, event, claimed, err := journal.ClaimedSchedule()
					if err != nil || claimed != (interruption != "failure") {
						t.Fatalf("claim after %s: claimed=%v err=%v", interruption, claimed, err)
					}
					if interruption == "failure" {
						if len(reported) != 1 || reported[0].Outcome != statusFailed || ValidateScheduledResult(reported[0]) != nil {
							t.Fatalf("real failure was not terminal: %+v", reported)
						}
						return
					}
					if len(reported) != 0 {
						t.Fatalf("interruption reported a terminal point: %+v", reported)
					}
					point = ScheduledRunID(entry.ScheduleID, event.Nominal)
				} else {
					if _, _, err := journal.Receive(point, "execute", OpBackupRun); err != nil {
						t.Fatal(err)
					}
					status, raw, err := RunDatabaseBackup(ctx, journal, jobs, &fakeBao{}, stateDir,
						"backup.sock", string(payload), point, dial)
					if interruption == "failure" {
						if err != nil || status != statusFailed {
							t.Fatalf("real failure was not terminal: %s %s %v", status, raw, err)
						}
						if _, err := ValidateBackupStep(string(payload), point, status, raw); err != nil {
							t.Fatal(err)
						}
						return
					}
					want := context.Canceled
					if interruption == "busy" {
						want = errBrokerRetry
					}
					if status != "" || raw != "" || !errors.Is(err, want) {
						t.Fatalf("interruption was not retryable: %s %s %v", status, raw, err)
					}
					assertCaptureRunning(t, journal, point)
				}
				if holder, err := journal.stagedDump(job.StagingVolume()); err != nil || holder != "" || len(archived) != 0 {
					t.Fatalf("incomplete dump reached staging/archive: holder=%q err=%v archives=%d", holder, err, len(archived))
				}
				jobs.run = func(context.Context) error { return nil }
				if source == "scheduled" {
					scheduler.Pass(context.Background())
					if len(reported) != 1 || reported[0].Point != point || reported[0].Outcome != statusSucceeded {
						t.Fatalf("redelivery changed/failed its point: %+v", reported)
					}
				} else {
					status, raw, err := RunDatabaseBackup(context.Background(), journal, jobs, &fakeBao{}, stateDir,
						"backup.sock", string(payload), point, dial)
					if err != nil || status != statusSucceeded {
						t.Fatalf("redelivery failed: %s %s %v", status, raw, err)
					}
					if _, err := ValidateBackupStep(string(payload), point, status, raw); err != nil {
						t.Fatal(err)
					}
				}
				if jobs.ran != 2 || <-archived != point {
					t.Fatalf("redelivery did not restage/archive the same point: dumps=%d", jobs.ran)
				}
			})
		}
	}
}
