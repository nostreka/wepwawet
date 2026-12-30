package target

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

func readbackFixture(t *testing.T) (BrokerConfig, BackupRequest, *int) {
	t.Helper()
	home, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	password := filepath.Join(home, "password")
	if err := os.WriteFile(password, []byte("fixture"), 0o600); err != nil {
		t.Fatal(err)
	}
	scratch := filepath.Join(home, "recovery")
	if err := os.MkdirAll(scratch, 0o700); err != nil {
		t.Fatal(err)
	}
	request := BackupRequest{Version: backupProtocol, Action: ActionReadback,
		Point: strings.Repeat("a", 32), Operation: strings.Repeat("b", 32),
		Deadline: time.Now().Add(time.Hour).UTC().Format(time.RFC3339Nano),
		Source:   SourceTetState, Policy: "standard", Destination: DestinationMnemosyneSFTP,
		Snapshot: "snapshot-a"}
	restores := new(int)
	cfg := BrokerConfig{ReceiptRoot: filepath.Join(home, "receipts"), ScratchRoot: scratch,
		LockPath: filepath.Join(home, "kopia.lock"), PasswordFile: password,
		Repositories: map[string]string{DestinationMnemosyneSFTP: "sftp", DestinationMnemosyneB2: "b2"}}
	cfg.Run = func(env []string, name string, args ...string) ([]byte, error) {
		switch args[2] {
		case "snapshot":
			return json.Marshal([]map[string]any{{"id": request.Snapshot,
				"rootEntry": map[string]string{"obj": "tree-a"},
				"tags":      map[string]string{kopiaTagPrefix + tagPoint: request.Point, kopiaTagPrefix + tagSource: request.Source}}})
		case "restore":
			*restores++
			path := args[len(args)-1]
			if err := os.MkdirAll(path, 0o700); err != nil {
				return nil, err
			}
			return nil, os.WriteFile(filepath.Join(path, "state"), []byte("retained state"), 0o600)
		default:
			t.Fatalf("unexpected read-back command: %v", args)
			return nil, nil
		}
	}
	return cfg, request, restores
}

func brokerReadback(t *testing.T, cfg BrokerConfig, request BackupRequest) ReadbackResult {
	t.Helper()
	body, err := json.Marshal(request)
	if err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if err := ServeBackupBroker(bytes.NewReader(body), &out, cfg); err != nil {
		t.Fatal(err)
	}
	var result ReadbackResult
	if err := json.Unmarshal(out.Bytes(), &result); err != nil {
		t.Fatal(err)
	}
	if err := ValidateReadbackResult(result, request); err != nil {
		t.Fatalf("invalid result: %+v: %v", result, err)
	}
	return result
}

type disconnectedReadbackWriter struct{}

func (disconnectedReadbackWriter) Write([]byte) (int, error) { return 0, io.ErrClosedPipe }

// Catches: a target disconnect after completed extraction causes redelivery
// to discard the result and perform a second Kopia restore.
func TestReadbackReplaysReceiptAfterDisconnectedReply(t *testing.T) {
	cfg, request, restores := readbackFixture(t)
	body, _ := json.Marshal(request)
	if err := ServeBackupBroker(bytes.NewReader(body), disconnectedReadbackWriter{}, cfg); !errors.Is(err, io.ErrClosedPipe) {
		t.Fatalf("reply did not disconnect: %v", err)
	}
	// Replaying a validated local result needs neither credentials nor Kopia.
	if err := os.Remove(cfg.PasswordFile); err != nil {
		t.Fatal(err)
	}
	result := brokerReadback(t, cfg, request)
	if result.Outcome != statusSucceeded || *restores != 1 {
		t.Fatalf("completed extraction was not replayed: %+v restores=%d", result, *restores)
	}
}

// Catches: redelivery accepts another snapshot/source, a renewed deadline,
// or recovery files that were edited, removed or manually supplemented.
func TestReadbackReceiptRejectsChangedIdentityAndTree(t *testing.T) {
	for _, change := range []string{"snapshot", "source", "deadline", "missing", "edited", "added", "replaced"} {
		t.Run(change, func(t *testing.T) {
			cfg, request, restores := readbackFixture(t)
			if result := brokerReadback(t, cfg, request); result.Outcome != statusSucceeded {
				t.Fatal(result)
			}
			path, _ := scratchPath(cfg.ScratchRoot, request.Destination, request.Point)
			switch change {
			case "snapshot":
				request.Snapshot = "snapshot-other"
			case "source":
				request.Source = "other-host-source"
			case "deadline":
				request.Deadline = time.Now().Add(2 * time.Hour).UTC().Format(time.RFC3339Nano)
			case "missing":
				if err := os.RemoveAll(path); err != nil {
					t.Fatal(err)
				}
			case "edited":
				// The same size, so only the modification time gives it away.
				state := filepath.Join(path, "state")
				if err := os.WriteFile(state, []byte("modified state"), 0o600); err != nil {
					t.Fatal(err)
				}
				later := time.Now().Add(time.Second)
				if err := os.Chtimes(state, later, later); err != nil {
					t.Fatal(err)
				}
			case "added":
				if err := os.WriteFile(filepath.Join(path, "manual"), []byte("keep me"), 0o600); err != nil {
					t.Fatal(err)
				}
			case "replaced":
				if err := os.Rename(path, path+"-original"); err != nil {
					t.Fatal(err)
				}
				if err := os.Mkdir(path, 0o700); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(path, "state"), []byte("retained state"), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			result := brokerReadback(t, cfg, request)
			if result.Outcome != statusFailed || *restores != 1 {
				t.Fatalf("changed recovery input was accepted or extracted again: %+v restores=%d", result, *restores)
			}
		})
	}
}

// Catches: the target's timeout leaves Kopia running and the same expired
// request starts another extraction on its next delivery.
func TestReadbackDeadlineStopsKopiaAndExpiredRedelivery(t *testing.T) {
	for _, phase := range []string{"snapshot", "restore"} {
		t.Run(phase, func(t *testing.T) {
			cfg, request, _ := readbackFixture(t)
			fakeRun := cfg.Run
			realRun := (BrokerConfig{}).withDefaults().RunContext
			commands := 0
			cfg.Run = nil
			cfg.RunContext = func(ctx context.Context, env []string, name string, args ...string) ([]byte, error) {
				if args[2] == phase {
					commands++
					return realRun(ctx, nil, "/bin/sleep", "5")
				}
				return fakeRun(env, name, args...)
			}
			request.Deadline = time.Now().Add(100 * time.Millisecond).UTC().Format(time.RFC3339Nano)
			started := time.Now()
			result := brokerReadback(t, cfg, request)
			if result.Outcome != statusFailed || !strings.Contains(result.Message, "deadline expired") || time.Since(started) > 2*time.Second {
				t.Fatalf("Kopia was not bounded by the operation deadline: %+v", result)
			}
			result = brokerReadback(t, cfg, request)
			if result.Outcome != statusFailed || commands != 1 {
				t.Fatalf("expired delivery restarted work: %+v commands=%d", result, commands)
			}
		})
	}
}

// Catches: a failed or expired extraction leaves its own unreceipted leaf,
// leaking scratch and preventing a deliberately queued operation from retrying.
func TestReadbackFailedExtractionReleasesOnlyItsOwnScratch(t *testing.T) {
	for _, phase := range []string{"restore", "fingerprint", "deadline", "replacement", "pre-existing"} {
		t.Run(phase, func(t *testing.T) {
			cfg, request, restores := readbackFixture(t)
			path, _ := scratchPath(cfg.ScratchRoot, request.Destination, request.Point)
			protected := filepath.Join(filepath.Dir(cfg.ScratchRoot), "live", "caller-file")
			if err := os.MkdirAll(filepath.Dir(protected), 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(protected, []byte("preserve"), 0o600); err != nil {
				t.Fatal(err)
			}
			if phase == "pre-existing" {
				if err := os.MkdirAll(path, 0o700); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(path, "caller-file"), []byte("preserve"), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			run := cfg.Run
			cfg.Run = nil
			cfg.RunContext = func(ctx context.Context, env []string, name string, args ...string) ([]byte, error) {
				out, err := run(env, name, args...)
				if err != nil || args[2] != "restore" {
					return out, err
				}
				path := args[len(args)-1]
				switch phase {
				case "restore":
					if err := os.Symlink(filepath.Dir(protected), filepath.Join(path, "linked-live")); err != nil {
						return nil, err
					}
					return nil, errors.New("fixture extraction failed after writing")
				case "fingerprint":
					return nil, syscall.Mkfifo(filepath.Join(path, "unsupported"), 0o600)
				case "deadline":
					<-ctx.Done()
					return nil, ctx.Err()
				case "replacement":
					if err := os.Rename(path, path+"-original"); err != nil {
						return nil, err
					}
					if err := os.Mkdir(path, 0o700); err != nil {
						return nil, err
					}
					if err := os.WriteFile(filepath.Join(path, "caller-file"), []byte("preserve"), 0o600); err != nil {
						return nil, err
					}
					return nil, errors.New("fixture destination was replaced")
				}
				return out, nil
			}
			if phase == "deadline" {
				request.Deadline = time.Now().Add(100 * time.Millisecond).UTC().Format(time.RFC3339Nano)
			}
			result := brokerReadback(t, cfg, request)
			if result.Outcome != statusFailed {
				t.Fatalf("incomplete extraction succeeded: %+v", result)
			}
			if data, err := os.ReadFile(protected); err != nil || string(data) != "preserve" {
				t.Fatalf("cleanup followed a link into caller data: %v", err)
			}
			if phase == "replacement" || phase == "pre-existing" {
				if phase == "pre-existing" && *restores != 0 {
					t.Fatal("restore ran over a pre-existing caller tree")
				}
				if data, err := os.ReadFile(filepath.Join(path, "caller-file")); err != nil || string(data) != "preserve" {
					t.Fatalf("replacement caller tree was removed: %v", err)
				}
				return
			}
			if _, err := os.Lstat(path); !os.IsNotExist(err) {
				t.Fatalf("failed extraction leaked its leaf: %v", err)
			}
			if _, err := os.Lstat(readbackReceiptPath(cfg, request.Destination, request.Point)); !os.IsNotExist(err) {
				t.Fatalf("failed extraction wrote a receipt: %v", err)
			}
			cfg.RunContext = nil
			cfg.Run = run
			request.Operation = strings.Repeat("c", 32)
			request.Deadline = time.Now().Add(time.Hour).UTC().Format(time.RFC3339Nano)
			if result := brokerReadback(t, cfg, request); result.Outcome != statusSucceeded || *restores != 2 {
				t.Fatalf("deliberate retry remained blocked: %+v", result)
			}
		})
	}
}

// Catches: target restart renews the first journal receipt's twelve-hour
// budget and a timed-out operation keeps its mutation lane running forever.
func TestReadbackJournalDeadlineSurvivesRedelivery(t *testing.T) {
	journal, err := OpenJournal(filepath.Join(t.TempDir(), "journal.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer journal.Close()
	operation := strings.Repeat("b", 32)
	if _, _, err := journal.Receive(operation, "step", OpBackupReadback); err != nil {
		t.Fatal(err)
	}
	original := time.Now().UTC().Truncate(time.Second).Add(-13 * time.Hour)
	if _, err := journal.db.Exec("UPDATE steps SET received_at = ?", original.Format("2006-01-02 15:04:05")); err != nil {
		t.Fatal(err)
	}
	if _, _, err := journal.Receive(operation, "step", OpBackupReadback); err != nil {
		t.Fatal(err)
	}
	deadline, err := journal.ReadbackDeadline(operation)
	if err != nil || !deadline.Equal(original.Add(12*time.Hour)) {
		t.Fatalf("renewed deadline: %v %v", deadline, err)
	}
	payload, _ := json.Marshal(BackupPayload{Source: SourceTetState, Policy: "standard", RunID: strings.Repeat("a", 32),
		RestoreDestination: DestinationMnemosyneSFTP, RestoreSnapshot: "snapshot-a"})
	status, raw, err := RunBackupFamily(context.Background(), Config{BrokerSocket: "unused"}, journal, OpBackupReadback, string(payload), operation)
	if err != nil || status != statusFailed || !strings.Contains(raw, "deadline expired") {
		t.Fatalf("expired operation remained retryable: %s %s %v", status, raw, err)
	}
}

// Catches: shutting down the caller records a terminal failure or drops the
// original operation/deadline when the restarted target reconnects.
func TestReadbackCallerShutdownPreservesRequest(t *testing.T) {
	_, request, _ := readbackFixture(t)
	payload, _ := json.Marshal(BackupPayload{Source: request.Source, Policy: request.Policy, RunID: request.Point,
		RestoreDestination: request.Destination, RestoreSnapshot: request.Snapshot})
	deadline, _ := time.Parse(time.RFC3339Nano, request.Deadline)
	ctx, cancel := context.WithCancel(context.Background())
	seen := make(chan BackupRequest, 2)
	requests := 0
	dial := func(string) (net.Conn, error) {
		client, server := net.Pipe()
		requests++
		number := requests
		go func() {
			defer server.Close()
			line, _ := bufio.NewReader(server).ReadBytes('\n')
			var delivered BackupRequest
			if json.Unmarshal(line, &delivered) != nil {
				return
			}
			seen <- delivered
			if number == 1 {
				cancel()
				return
			}
			result := readbackResult(delivered, time.Now().UTC().Format(time.RFC3339))
			result.Outcome, result.Files, result.CompletedAt = statusSucceeded, 1, result.StartedAt
			_ = writeJSONLine(server, result)
		}()
		return client, nil
	}
	if _, _, err := RunBackupReadback(ctx, "fixture", string(payload), request.Operation, deadline, dial); !errors.Is(err, context.Canceled) {
		t.Fatalf("shutdown was not retryable: %v", err)
	}
	status, _, err := RunBackupReadback(context.Background(), "fixture", string(payload), request.Operation, deadline, dial)
	first, second := <-seen, <-seen
	if err != nil || status != statusSucceeded || first.Operation != second.Operation || first.Deadline != second.Deadline {
		t.Fatalf("restart changed request: %+v %+v %s %v", first, second, status, err)
	}
}

// Catches: a read-back waiting for a capture or a restore that holds the
// broker lock, or running beside another read-back.
func TestReadbackLocksOnlyReadbacks(t *testing.T) {
	cfg, request, restores := readbackFixture(t)
	capturing, err := lockBroker(cfg.LockPath)
	if err != nil {
		t.Fatal(err)
	}
	reading, err := lockBroker(readbackLock(cfg.LockPath))
	if err != nil {
		t.Fatal(err)
	}
	if result := brokerReadback(t, cfg, request); result.Category != CategoryLock || *restores != 0 {
		t.Fatalf("read-back ran beside another one: %+v", result)
	}
	reading()
	if result := brokerReadback(t, cfg, request); result.Outcome != statusSucceeded {
		t.Fatalf("read-back waited for a capture: %+v", result)
	}
	capturing()
}

// Catches: a due capture waiting for an open read-back, or a read-back waiting
// for a claimed capture.
func TestScheduledCaptureRunsBesideReadback(t *testing.T) {
	journal := openTestJournal(t)
	base := time.Date(2026, 9, 13, 23, 0, 0, 0, time.UTC)
	if err := ReconcileSchedules(journal, Bundle{
		Deployment: "memory", Unit: "alder", DesiredSHA: strings.Repeat("a", 40),
		Backups: []BackupCoverage{{ID: "uploads", Volume: "uploads", Policy: "standard", Consistency: "live",
			Captures: []BackupCapture{{Name: "frequent", Schedule: "*-*-* 00:00:00 UTC", Delay: "0s",
				Destinations: []string{DestinationMnemosyneSFTP}}},
		}},
	}, base); err != nil {
		t.Fatal(err)
	}
	dials := 0
	scheduler := Scheduler{Journal: journal, Socket: "fixture", StateDir: t.TempDir(),
		Now: func() time.Time { return base.Add(time.Hour) },
		Dial: func(string) (net.Conn, error) {
			dials++
			client, server := net.Pipe()
			server.Close() // interrupted, so the capture stays claimed
			return client, nil
		}}
	if _, _, err := journal.Receive(strings.Repeat("b", 32), "execute", OpBackupReadback); err != nil {
		t.Fatal(err)
	}
	if open, err := journal.HasOpenStep(); err != nil || open {
		t.Fatalf("a read-back holds the mutating lane: %v %v", open, err)
	}
	scheduler.Pass(context.Background())
	if _, _, claimed, err := journal.ClaimedSchedule(); err != nil || !claimed || dials != 1 {
		t.Fatalf("due capture waited for a read-back: claimed=%v dials=%d err=%v", claimed, dials, err)
	}

	next := step{OperationID: strings.Repeat("c", 32), StepID: "execute", Type: OpBackupReadback, Payload: "{}"}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	lane := newReadbackLane()
	lane.start(ctx, Config{}, journal, nil, next)
	lane.wait()
	if _, err := journal.ReadbackDeadline(next.OperationID); err != nil {
		t.Fatalf("read-back waited for a claimed capture: %v", err)
	}
}
