package target

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"
)

// Catches: reopening a lock changing permissions on another process's file.
func TestDatabaseJobLeavesExistingLockModeAlone(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, databaseJobName("fixture")+".lock")
	if err := os.WriteFile(path, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	release, err := lockDatabaseJob(root, "fixture")
	if err != nil {
		t.Fatal(err)
	}
	release()
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("existing lock mode=%o want 0600", info.Mode().Perm())
	}
}

// Catches: a killed attached CLI or surviving restore broker letting another
// dump/load overwrite staging, including the atomic Docker name race.
func TestDatabaseJobsExcludeOrphansBeforeStagingIsTouched(t *testing.T) {
	if os.Getenv("WEPWAWET_DUMP_DOCKER_HELPER") == "1" {
		runDatabaseDockerFixture()
		return
	}
	dir := t.TempDir()
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("WEPWAWET_DUMP_DOCKER_HELPER", "1")
	t.Setenv("WEPWAWET_DUMP_DOCKER_EXECUTABLE", executable)
	t.Setenv("WEPWAWET_DUMP_DOCKER_DIR", dir)
	t.Setenv("WEPWAWET_DUMP_DOCKER_MODE", "wait")
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	launcher := "#!/bin/sh\nexec \"$WEPWAWET_DUMP_DOCKER_EXECUTABLE\" -test.run=^TestDatabaseJobsExcludeOrphansBeforeStagingIsTouched$ -- \"$@\"\n"
	if err := os.WriteFile(filepath.Join(dir, "docker"), []byte(launcher), 0o700); err != nil {
		t.Fatal(err)
	}
	containers := filepath.Join(dir, "containers")
	if err := os.Mkdir(containers, 0o700); err != nil {
		t.Fatal(err)
	}
	// The resolved volume intentionally differs from the logical name and
	// contains regexp punctuation, so the broker must use its exact identity.
	volume := "staging.fixture"
	name := databaseJobName(volume)
	lockRoot := t.TempDir()
	rt := DockerRuntime{DatabaseJobLockRoot: lockRoot}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- rt.RunJob(ctx, "provider-image", "grant", "", volume, []string{"pg_dump"}) }()
	deadline := time.Now().Add(3 * time.Second)
	for {
		if _, err := os.Stat(filepath.Join(dir, "started")); err == nil {
			break
		}
		if time.Now().After(deadline) {
			cancel()
			t.Fatal("attached job did not start")
		}
		time.Sleep(10 * time.Millisecond)
	}
	if release, err := lockDatabaseJob(lockRoot, volume); !errors.Is(err, errDatabaseJobBusy) {
		if release != nil {
			release()
		}
		t.Fatalf("attached job did not hold the per-volume flock: %v", err)
	}
	cancel()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("job cancellation = %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("attached CLI did not follow its context")
	}
	t.Setenv("WEPWAWET_DUMP_DOCKER_MODE", "")
	if err := rt.RunJob(context.Background(), "provider-image", "grant", "", volume, []string{"pg_restore"}); !errors.Is(err, errDatabaseJobBusy) || !errors.Is(err, errBrokerRetry) {
		t.Fatalf("orphan did not leave the load retryable: %v", err)
	}
	// Similar volume names must not share the exclusion.
	if err := rt.RunJob(context.Background(), "provider-image", "grant", "", "stagingXfixture", []string{"pg_dump"}); err != nil {
		t.Fatalf("another volume was blocked: %v", err)
	}

	staging := filepath.Join(dir, "staging")
	if err := os.Mkdir(staging, 0o700); err != nil {
		t.Fatal(err)
	}
	dump := filepath.Join(staging, stagedDumpFile)
	if err := os.WriteFile(dump, []byte("orphan bytes"), 0o600); err != nil {
		t.Fatal(err)
	}
	password := filepath.Join(dir, "passphrase")
	if err := os.WriteFile(password, []byte("fixture"), 0o600); err != nil {
		t.Fatal(err)
	}
	request := BackupRequest{
		Version: backupProtocol, Action: ActionRestore, Kind: KindManual,
		Point: strings.Repeat("a", 32), Deployment: "memory", Unit: "jamie",
		Backup: "application-database", Database: "application_database", Policy: "standard",
		Destination: DestinationMnemosyneSFTP, Snapshot: "recorded-snapshot",
	}
	restores := 0
	cfg := BrokerConfig{
		Docker: "docker", KopiaBin: "kopia", Now: time.Now,
		DatabaseJobLockRoot: lockRoot,
		PasswordFile:        password, LockPath: filepath.Join(dir, "broker.lock"),
		Repositories: map[string]string{DestinationMnemosyneSFTP: "fixture.config"},
		Run: func(_ []string, binary string, args ...string) ([]byte, error) {
			switch {
			case binary == "docker" && args[0] == "volume" && args[1] == "ls":
				return []byte(volume), nil
			case binary == "docker" && args[0] == "volume" && args[1] == "inspect":
				return json.Marshal([]map[string]any{{
					"Name": volume, "Mountpoint": staging, "Driver": "local",
					"Labels": map[string]string{
						labelDeployment: request.Deployment, labelUnit: request.Unit, labelBackup: request.Backup,
					},
				}})
			case binary == "docker":
				return exec.Command(binary, args...).Output()
			case len(args) >= 4 && args[2] == "snapshot" && args[3] == "list":
				return json.Marshal([]map[string]any{{
					"id": request.Snapshot, "rootEntry": map[string]string{"obj": "recorded-object"},
					"tags": map[string]string{
						"tag:" + tagPoint: request.Point, "tag:" + tagDeployment: request.Deployment,
						"tag:" + tagUnit: request.Unit, "tag:" + tagBackup: request.Backup,
					},
				}})
			case args[2] == "restore":
				// The actual broker must retain the per-volume flock through
				// clear/restore, even after its target context disappeared.
				if err := rt.RunJob(context.Background(), "provider-image", "grant", "", volume, []string{"pg_dump"}); !errors.Is(err, errDatabaseJobBusy) {
					t.Fatalf("job overlapped the broker's retrieval: %v", err)
				}
				restores++
				return nil, os.WriteFile(dump, []byte("retrieved dump"), 0o600)
			default:
				t.Fatalf("unexpected broker command: %s %v", binary, args)
				return nil, nil
			}
		},
	}
	started := time.Now().UTC().Format(time.RFC3339)
	for _, mode := range []string{"", "query-error"} {
		t.Setenv("WEPWAWET_DUMP_DOCKER_MODE", mode)
		answer := restoreSnapshot(request, cfg, started)
		body, err := os.ReadFile(dump)
		if answer.Outcome != statusFailed || restores != 0 || err != nil || string(body) != "orphan bytes" {
			t.Fatalf("broker touched occupied/unchecked staging: %+v bytes=%q err=%v", answer, body, err)
		}
	}
	t.Setenv("WEPWAWET_DUMP_DOCKER_MODE", "race")
	if err := rt.RunJob(context.Background(), "provider-image", "grant", "", volume, []string{"pg_dump"}); !errors.Is(err, errDatabaseJobBusy) {
		t.Fatalf("atomic name conflict was terminal: %v", err)
	}
	if _, err := os.Stat(filepath.Join(containers, name)); err != nil {
		t.Fatal("the orphan was removed")
	}
	// A surviving broker has its own lock lifetime: cancellation of the
	// target and natural exit of its orphan must not release the broker's fd.
	releaseBroker, err := lockDatabaseJob(lockRoot, volume)
	if err != nil {
		t.Fatalf("cancelled target retained its flock: %v", err)
	}
	defer func() {
		if releaseBroker != nil {
			releaseBroker()
		}
	}()
	lockPath := filepath.Join(lockRoot, name+".lock")
	before, err := os.Stat(lockPath)
	if err != nil || before.Mode().Perm() != 0o640 {
		t.Fatalf("persistent lock is not group-readable: %v %v", before, err)
	}
	// Simulate the orphan completing naturally; only disposable fixture state
	// is removed, never a real container.
	if err := os.Remove(filepath.Join(containers, name)); err != nil {
		t.Fatal(err)
	}
	t.Setenv("WEPWAWET_DUMP_DOCKER_MODE", "")
	if err := rt.RunJob(context.Background(), "provider-image", "grant", "", volume, []string{"pg_dump"}); !errors.Is(err, errDatabaseJobBusy) {
		t.Fatalf("new job ignored the surviving broker lock: %v", err)
	}
	if answer := restoreSnapshot(request, cfg, started); answer.Outcome != statusFailed || answer.Category != CategoryLock || restores != 0 {
		t.Fatalf("another restore ignored the surviving broker lock: %+v", answer)
	}
	if body, err := os.ReadFile(dump); err != nil || string(body) != "orphan bytes" {
		t.Fatalf("busy broker staging was cleared: bytes=%q err=%v", body, err)
	}
	releaseBroker()
	releaseBroker = nil
	after, err := os.Stat(lockPath)
	if err != nil || !os.SameFile(before, after) {
		t.Fatalf("release replaced/removed the stable lock inode: %v", err)
	}
	if err := rt.RunJob(context.Background(), "provider-image", "grant", "", volume, []string{"pg_restore"}); err != nil {
		t.Fatalf("finished orphan still blocked the volume: %v", err)
	}
	if answer := restoreSnapshot(request, cfg, started); answer.Outcome != statusSucceeded || restores != 1 {
		t.Fatalf("free staging could not be retrieved: %+v", answer)
	}
	t.Setenv("WEPWAWET_DUMP_DOCKER_MODE", "failure")
	if err := rt.RunJob(context.Background(), "provider-image", "grant", "", volume, []string{"pg_dump"}); err == nil || errors.Is(err, errBrokerRetry) {
		t.Fatalf("real nonzero exit was retryable/successful: %v", err)
	}
	raw, err := os.ReadFile(filepath.Join(dir, "runs"))
	if err != nil {
		t.Fatal(err)
	}
	for _, line := range strings.Split(strings.TrimSpace(string(raw)), "\n") {
		var args []string
		if json.Unmarshal([]byte(line), &args) != nil {
			t.Fatal("unusable job invocation")
		}
		mount := args[slices.Index(args, "--volume")+1]
		staged, _, _ := strings.Cut(mount, ":")
		if !slices.Contains(args, "--rm") || slices.Contains(args, "--detach") || slices.Contains(args, "-d") ||
			args[slices.Index(args, "--name")+1] != databaseJobName(staged) {
			t.Fatalf("job lost its attached volume identity: %v", args)
		}
	}
}

func runDatabaseDockerFixture() {
	args := os.Args[slices.Index(os.Args, "--")+1:]
	dir := os.Getenv("WEPWAWET_DUMP_DOCKER_DIR")
	mode := os.Getenv("WEPWAWET_DUMP_DOCKER_MODE")
	containers := filepath.Join(dir, "containers")
	switch args[0] {
	case "ps":
		if mode == "query-error" {
			os.Exit(1)
		}
		if mode != "race" {
			filter := strings.TrimPrefix(args[slices.Index(args, "--filter")+1], "name=")
			re := regexp.MustCompile(filter)
			held, _ := os.ReadDir(containers)
			for _, container := range held {
				if re.MatchString("/" + container.Name()) {
					fmt.Println(container.Name())
				}
			}
		}
	case "run":
		file, err := os.OpenFile(filepath.Join(dir, "runs"), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
		if err != nil {
			panic(err)
		}
		_ = json.NewEncoder(file).Encode(args)
		_ = file.Close()
		name := args[slices.Index(args, "--name")+1]
		held := filepath.Join(containers, name)
		if err := os.Mkdir(held, 0o700); err != nil {
			fmt.Fprintf(os.Stderr, "Conflict. The container name \"/%s\" is already in use", name)
			os.Exit(125)
		}
		if mode == "wait" {
			_ = os.WriteFile(filepath.Join(dir, "started"), nil, 0o600)
			time.Sleep(time.Hour)
		}
		_ = os.Remove(held)
		if mode == "failure" {
			fmt.Fprintln(os.Stderr, "pg_dump failed")
			os.Exit(1)
		}
	default:
		panic("unexpected Docker command: " + strings.Join(args, " "))
	}
	os.Exit(0)
}
