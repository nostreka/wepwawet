package target

import (
	"bytes"
	"context"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	storepkg "github.com/nostreka/wepwawet/internal/store"
)

// Catches: a database restore sending the retired provider's retrieve envelope
// to the application broker instead of loading the exact Kopia snapshot that
// the recorded backup point binds to its platform-selected destination.
func TestDatabaseRestoreRetrievesRecordedApplicationSnapshotThroughKopia(t *testing.T) {
	dir, pathErr := filepath.EvalSymlinks(t.TempDir())
	if pathErr != nil {
		t.Fatal(pathErr)
	}
	mount := filepath.Join(dir, "staging")
	if err := os.Mkdir(mount, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(mount, stagedDumpFile), []byte("dump"), 0o600); err != nil {
		t.Fatal(err)
	}
	password := filepath.Join(dir, "passphrase")
	if err := os.WriteFile(password, []byte("repository-password\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	const snapshot = "sftp-snapshot"
	const object = "kopia-root-object"
	created := false
	var commands []string
	run := func(_ []string, name string, args ...string) ([]byte, error) {
		command := name + " " + strings.Join(args, " ")
		commands = append(commands, command)
		if name == "docker" && len(args) >= 2 && args[0] == "volume" && args[1] == "ls" {
			return []byte("memory_jamie_application_database\n"), nil
		}
		if name == "docker" && len(args) >= 2 && args[0] == "volume" && args[1] == "inspect" {
			return json.Marshal([]map[string]any{{
				"Name": "memory_jamie_application_database", "Mountpoint": mount,
				"Driver": "local", "Options": map[string]string{},
				"Labels": map[string]string{
					labelDeployment: "memory", labelUnit: "jamie",
					labelBackup: "application-database",
				},
			}})
		}
		joined := strings.Join(args, " ")
		if strings.Contains(joined, " snapshot create ") {
			created = true
			return nil, nil
		}
		if strings.Contains(joined, " snapshot list ") {
			if !created {
				return []byte("[]"), nil
			}
			return json.Marshal([]map[string]any{{
				"id": snapshot, "rootEntry": map[string]string{"obj": object},
				"tags": map[string]string{
					"tag:" + tagPoint:      strings.Repeat("a", 32),
					"tag:" + tagDeployment: "memory",
					"tag:" + tagUnit:       "jamie",
					"tag:" + tagBackup:     "application-database",
				},
			}})
		}
		return nil, nil
	}
	now := time.Date(2026, 8, 31, 12, 0, 0, 0, time.UTC)
	cfg := BrokerConfig{
		KopiaBin: "kopia", Repositories: map[string]string{
			DestinationMnemosyneSFTP: "sftp.config",
			DestinationMnemosyneB2:   "b2.config",
		},
		PasswordFile: password, LockPath: filepath.Join(dir, "kopia.lock"),
		Now: func() time.Time { return now }, Run: run,
		Docker: "docker", ReceiptRoot: filepath.Join(dir, "receipts"), DatabaseJobLockRoot: t.TempDir(),
	}

	capture := BackupRequest{
		Version: backupProtocol, Action: ActionCapture,
		Point: strings.Repeat("a", 32), Kind: KindManual,
		Deployment: "memory", Unit: "jamie", Backup: "application-database",
		Database: "application_database", Policy: "standard",
		Destinations: []string{DestinationMnemosyneSFTP},
	}
	requestBody, _ := json.Marshal(capture)
	var captureBody bytes.Buffer
	if err := ServeBackupBroker(bytes.NewReader(requestBody), &captureBody, cfg); err != nil {
		t.Fatal(err)
	}
	var captured BackupResult
	if err := json.Unmarshal(captureBody.Bytes(), &captured); err != nil {
		t.Fatal(err)
	}
	if captured.Outcome != statusSucceeded || captured.Destinations[0].Snapshot != snapshot {
		t.Fatalf("capture did not produce the expected snapshot: %s", captureBody.String())
	}

	central, err := storepkg.Open(filepath.Join(dir, "central.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer central.Close()
	if _, err := central.RecordBackupPoint(storepkg.BackupPoint{
		PointID: captured.Point, TargetID: "alder", Deployment: captured.Deployment,
		Unit: captured.Unit, Backup: captured.Backup, Database: captured.Database,
		Policy: captured.Policy, RunKind: captured.Kind, Outcome: captured.Outcome,
		StartedAt: captured.StartedAt, CompletedAt: captured.CompletedAt,
		Destinations: []storepkg.BackupPointDestination{{
			Destination: DestinationMnemosyneSFTP, Outcome: statusSucceeded, Snapshot: snapshot,
		}},
	}); err != nil {
		t.Fatal(err)
	}
	recorded, err := central.BackupPointByID(captured.Point)
	if err != nil {
		t.Fatal(err)
	}

	journal := openTestJournal(t)
	job := dumpJob()
	recordActivatedDatabase(t, journal, job)
	payload, _ := json.Marshal(BackupPayload{
		Deployment: recorded.Deployment, Unit: recorded.Unit, Backup: recorded.Backup,
		Database: recorded.Database, Policy: recorded.Policy, RestoreInto: 2,
		RunID: recorded.PointID, RunKind: recorded.RunKind,
		RestoreDestination: recorded.Destinations[0].Destination,
		RestoreSnapshot:    recorded.Destinations[0].Snapshot,
	})
	dial := func(string) (net.Conn, error) {
		client, server := net.Pipe()
		go func() {
			defer server.Close()
			var raw json.RawMessage
			if json.NewDecoder(server).Decode(&raw) != nil {
				return
			}
			var answer bytes.Buffer
			if ServeBackupBroker(bytes.NewReader(raw), &answer, cfg) == nil {
				_, _ = server.Write(answer.Bytes())
			}
		}()
		return client, nil
	}
	// A failed load creates a candidate, but must neither redirect dumps nor prevent a retry.
	restore := func(jobs *fakeJobs) (string, string, error) {
		return RunDatabaseRestore(context.Background(), journal, jobs,
			&fakeSQL{id: "ctr"}, &fakeBao{}, "100.64.0.21", t.TempDir(),
			"/run/wepwawet/backup.sock", string(payload), strings.Repeat("b", 32), dial)
	}
	checkGeneration := func(want int) {
		t.Helper()
		got, err := DatabaseJobFor(journal, job.Deployment, job.Unit, job.Backup, job.Alias)
		if err != nil || got.Generation != want {
			t.Fatalf("dump generation = %d, want %d, err=%v", got.Generation, want, err)
		}
	}
	failed := &fakeJobs{fail: true}
	if status, _, err := restore(failed); err != nil || status != statusFailed || failed.ran != 1 {
		t.Fatalf("load failure = %s, runs=%d, err=%v", status, failed.ran, err)
	}
	checkGeneration(1)
	status, result, err := restore(&fakeJobs{})
	if err != nil {
		t.Fatal(err)
	}
	if status != statusSucceeded || !strings.Contains(result, `"snapshot":"`+snapshot+`"`) {
		t.Fatalf("database restore did not retrieve the recorded snapshot: status=%s result=%s", status, result)
	}
	joined := strings.Join(commands, "\n")
	if !strings.Contains(joined, "kopia --config-file sftp.config restore "+object+" "+mount) {
		t.Fatalf("exact Kopia object was not restored: %s", joined)
	}
	if strings.Contains(strings.ToLower(joined), "legacy-retrieve") {
		t.Fatalf("database restore invoked the retired backend: %s", joined)
	}
	checkGeneration(1)
	job.Generation = 2
	recordActivatedDatabase(t, journal, job)
	checkGeneration(2)
	if status, _, err := restore(&fakeJobs{}); err != nil || status != statusFailed {
		t.Fatalf("restore into active generation = %s, err=%v", status, err)
	}
}
