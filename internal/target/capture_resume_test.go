package target

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// Catches: a target restart during a brokered capture blocking shutdown or
// terminalizing the point as a broker failure, including the redelivery the
// one-connection broker socket drops while the original root process still
// runs, instead of redelivering the same point until the broker's receipt
// answers it.
func TestCaptureSurvivesTargetRestart(t *testing.T) {
	point := "0123456789abcdef0123456789abcdef"
	payload, err := json.Marshal(BackupPayload{
		Deployment: "memory", Unit: "alder", Backup: "uploads", Volume: "uploads",
		Policy: "standard", Consistency: "live", Destinations: []string{DestinationMnemosyneSFTP},
	})
	if err != nil {
		t.Fatal(err)
	}
	answer, err := json.Marshal(BackupResult{
		Version: backupProtocol, Point: point, Kind: KindManual,
		Deployment: "memory", Unit: "alder", Backup: "uploads", Volume: "uploads",
		Policy: "standard", Consistency: "live", Outcome: statusSucceeded,
		StartedAt: "2026-09-13T16:22:12Z", CompletedAt: "2026-09-13T16:33:25Z",
		Destinations: []DestinationResult{{
			Destination: DestinationMnemosyneSFTP, Outcome: statusSucceeded, Snapshot: "sftp-snapshot",
		}},
	})
	if err != nil {
		t.Fatal(err)
	}

	// A full test directory can exceed the platform's Unix socket path limit.
	t.Chdir(t.TempDir())
	socket := "backup.sock"
	listener, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	requestRead := make(chan struct{})
	releaseFirst := make(chan struct{})
	serverDone := make(chan error, 1)
	go func() {
		first, err := listener.Accept()
		if err != nil {
			serverDone <- err
			return
		}
		if _, err := io.ReadAll(first); err != nil {
			serverDone <- err
			return
		}
		close(requestRead)
		<-releaseFirst
		first.Close()

		// The socket runs one root process at a time: a redelivery reaching it
		// while the original capture still runs is dropped unanswered.
		dropped, err := listener.Accept()
		if err != nil {
			serverDone <- err
			return
		}
		dropped.Close()

		replay, err := listener.Accept()
		if err != nil {
			serverDone <- err
			return
		}
		if _, err := io.ReadAll(replay); err != nil {
			serverDone <- err
			return
		}
		_, err = replay.Write(append(answer, '\n'))
		replay.Close()
		serverDone <- err
	}()

	reported := make(chan string, 1)
	central := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var result struct {
			Status string `json:"status"`
		}
		if err := json.NewDecoder(r.Body).Decode(&result); err != nil {
			t.Error(err)
		}
		reported <- result.Status
		json.NewEncoder(w).Encode(ResultResponse{OperationID: point, StepID: "execute", Status: result.Status})
	}))
	defer central.Close()

	journal := openTestJournal(t)
	delivered := step{OperationID: point, StepID: "execute", Type: OpBackupRun, Payload: string(payload)}
	cfg := Config{API: central.URL, BrokerSocket: socket}

	ctx, cancel := context.WithCancel(context.Background())
	stopped := make(chan error, 1)
	go func() { stopped <- handle(ctx, cfg, journal, central.Client(), delivered) }()
	<-requestRead
	cancel()
	select {
	case err := <-stopped:
		if err == nil {
			t.Fatal("shutdown reported the interrupted capture as terminal")
		}
	case <-time.After(time.Second):
		t.Fatal("target shutdown stayed blocked on the backup broker")
	}
	close(releaseFirst)
	assertCaptureRunning(t, journal, point)

	if err := handle(context.Background(), cfg, journal, central.Client(), delivered); err == nil {
		t.Fatal("a dropped broker connection was terminal instead of retryable")
	}
	assertCaptureRunning(t, journal, point)

	if err := handle(context.Background(), cfg, journal, central.Client(), delivered); err != nil {
		t.Fatalf("redelivered capture did not complete: %v", err)
	}
	select {
	case status := <-reported:
		if status != statusSucceeded {
			t.Fatalf("reported status = %q", status)
		}
	case <-time.After(time.Second):
		t.Fatal("completed redelivery was not reported")
	}
	if err := <-serverDone; err != nil {
		t.Fatal(err)
	}
	record, done, err := journal.Receive(point, "execute", OpBackupRun)
	if err != nil || !done || record.Status != statusSucceeded || !strings.Contains(record.Result, "sftp-snapshot") {
		t.Fatalf("final journal record = %+v, done=%v, err=%v", record, done, err)
	}
}

func assertCaptureRunning(t *testing.T, journal *Journal, point string) {
	t.Helper()
	record, done, err := journal.Receive(point, "execute", OpBackupRun)
	if err != nil || done || record.Status != statusRunning {
		t.Fatalf("capture step = %+v, done=%v, err=%v", record, done, err)
	}
}

// Catches: a resumed database capture dumping again over the staging volume
// its broker may still be reading, another capture overwriting that staged
// dump before its point finishes, or a schedule retired mid-capture abandoning
// the point so its staging is never released.
func TestDatabaseCaptureKeepsItsStagedDumpUntilItsPointFinishes(t *testing.T) {
	journal := openTestJournal(t)
	job := dumpJob()
	recordActivatedDatabase(t, journal, job)
	base := time.Date(2026, 9, 13, 23, 0, 0, 0, time.UTC)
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
	now := base.Add(time.Hour)
	answering := false
	dials := 0
	dial := func(string) (net.Conn, error) {
		dials++
		client, server := net.Pipe()
		go func() {
			defer server.Close()
			var request BackupRequest
			if json.NewDecoder(server).Decode(&request) != nil || !answering {
				return
			}
			_ = json.NewEncoder(server).Encode(BackupResult{
				Version: backupProtocol, Point: request.Point, Kind: request.Kind,
				Deployment: request.Deployment, Unit: request.Unit, Backup: request.Backup,
				Database: request.Database, Policy: request.Policy, Outcome: statusSucceeded,
				StartedAt: now.Format(time.RFC3339), CompletedAt: now.Format(time.RFC3339),
				Destinations: []DestinationResult{{
					Destination: DestinationMnemosyneSFTP, Outcome: statusSucceeded, Snapshot: "sftp-snapshot",
				}},
			})
		}()
		return client, nil
	}
	jobs := &fakeJobs{}
	var reported []ScheduledResult
	scheduler := Scheduler{
		Journal: journal, Socket: "/run/wepwawet/backup.sock", Now: func() time.Time { return now },
		Dial: dial, Jobs: jobs, Issuer: &fakeBao{}, StateDir: t.TempDir(),
		Report: func(result ScheduledResult) error {
			reported = append(reported, result)
			return nil
		},
	}

	// The broker socket drops the exchange while an earlier root process is
	// still archiving: the claim stays and nothing is recorded.
	scheduler.Pass(context.Background())
	if jobs.ran != 1 || len(reported) != 0 {
		t.Fatalf("interrupted pass: dumps=%d reported=%d", jobs.ran, len(reported))
	}
	// Retirement stops future events, not the point its broker may already be
	// archiving: that capture still owns the staged dump until it finishes.
	if err := RetireSchedules(journal, job.Deployment, job.Unit, now); err != nil {
		t.Fatal(err)
	}
	if _, _, claimed, err := journal.ClaimedSchedule(); err != nil || !claimed {
		t.Fatalf("interrupted capture lost its claim: claimed=%v err=%v", claimed, err)
	}

	manual, err := json.Marshal(BackupPayload{
		Deployment: job.Deployment, Unit: job.Unit, Backup: job.Backup, Database: job.Alias,
		Policy: "standard", Destinations: []string{DestinationMnemosyneSFTP},
	})
	if err != nil {
		t.Fatal(err)
	}
	captureManually := func() (string, string, error) {
		return RunDatabaseBackup(context.Background(), journal, jobs, &fakeBao{}, t.TempDir(),
			"/run/wepwawet/backup.sock", string(manual), strings.Repeat("b", 32), dial)
	}
	before := dials
	status, result, err := captureManually()
	if err != nil || status != statusFailed || !strings.Contains(result, errStagingHeld.Error()) ||
		jobs.ran != 1 || dials != before {
		t.Fatalf("held staging was not refused: status=%s err=%v dumps=%d result=%s", status, err, jobs.ran, result)
	}

	answering = true
	scheduler.Pass(context.Background())
	if jobs.ran != 1 || len(reported) != 1 || reported[0].Outcome != statusSucceeded {
		t.Fatalf("resumed pass: dumps=%d reported=%+v", jobs.ran, reported)
	}
	status, result, err = captureManually()
	if err != nil || status != statusSucceeded || jobs.ran != 2 {
		t.Fatalf("released staging was not dumped again: status=%s err=%v dumps=%d result=%s", status, err, jobs.ran, result)
	}
}
