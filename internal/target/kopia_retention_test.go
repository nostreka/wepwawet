package target

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/nostreka/wepwawet/internal/backuppolicy"
	"github.com/nostreka/wepwawet/internal/contract"
	"github.com/nostreka/wepwawet/internal/store"
)

func TestStableKopiaSourceIdentityForVariablePathSources(t *testing.T) {
	t.Run("fixed-foundation", func(t *testing.T) {
		root := t.TempDir()
		captureRoot := filepath.Join(root, "capture")
		receiptRoot := filepath.Join(root, "receipts")
		if err := os.MkdirAll(captureRoot, 0o700); err != nil {
			t.Fatal(err)
		}
		dbPath := filepath.Join(root, "wepwawet.sqlite")
		database, err := store.Open(dbPath)
		if err != nil {
			t.Fatal(err)
		}
		database.Close()
		pass := filepath.Join(root, "passphrase")
		if err := os.WriteFile(pass, []byte("secret-passphrase\n"), 0o600); err != nil {
			t.Fatal(err)
		}

		var kopiaCalls [][]string
		snapshots := map[string]string{}
		cfg := BrokerConfig{
			KopiaBin:         "kopia",
			Repositories:     map[string]string{DestinationMnemosyneSFTP: "sftp.config"},
			PasswordFile:     pass,
			LockPath:         filepath.Join(root, "kopia.lock"),
			ReceiptRoot:      receiptRoot,
			CaptureRoot:      captureRoot,
			WepwawetDatabase: dbPath,
			Now:              func() time.Time { return time.Date(2026, 12, 27, 12, 0, 0, 0, time.UTC) },
			Run: func(_ []string, name string, args ...string) ([]byte, error) {
				if name != "kopia" {
					return nil, errors.New("unexpected command: " + name)
				}
				kopiaCalls = append(kopiaCalls, append([]string(nil), args...))
				if slices.Contains(args, "create") {
					point := tagValue(args, tagPoint)
					snapshots[point] = "snap-" + point[:8]
					return nil, nil
				}
				if slices.Contains(args, "list") {
					point := tagValue(args, tagPoint)
					if id := snapshots[point]; id != "" {
						return json.Marshal([]map[string]any{{
							"id":        id,
							"rootEntry": map[string]string{"obj": "kobj"},
							"tags": map[string]string{
								kopiaTagPrefix + tagPoint:  point,
								kopiaTagPrefix + tagSource: SourceWepwawetSQLite,
							},
						}})
					}
					return []byte("[]"), nil
				}
				return nil, nil
			},
		}

		staging := filepath.Join(captureRoot, SourceWepwawetSQLite)
		for _, point := range []string{
			"11111111111111111111111111111111",
			"22222222222222222222222222222222",
		} {
			req := BackupRequest{
				Version:      backupProtocol,
				Action:       ActionCapture,
				Point:        point,
				Kind:         KindScheduled,
				Source:       SourceWepwawetSQLite,
				Policy:       contract.PolicyStandard,
				Destinations: []string{DestinationMnemosyneSFTP},
			}
			res := runBrokerCapture(t, req, cfg)
			if res.Outcome != statusSucceeded {
				t.Fatalf("point %s failed: %+v", point, res)
			}
			assertKopiaCreateAndPolicy(t, kopiaCalls, staging+"-frequent", filepath.Join(staging, point))
			var retention []string
			for _, args := range kopiaCalls {
				if slices.Contains(args, "--keep-latest") {
					retention = args
				}
			}
			for flag, want := range map[string]string{"--keep-latest": "inherit", "--keep-daily": "0", "--keep-monthly": "0"} {
				if i := slices.Index(retention, flag); i < 0 || i+1 >= len(retention) || retention[i+1] != want {
					t.Fatalf("frequent retention: expected %s %s in %v", flag, want, retention)
				}
			}
			kopiaCalls = nil
		}
	})

	t.Run("stopped-and-short-sftp", func(t *testing.T) {
		root := t.TempDir()
		captureRoot := filepath.Join(root, "capture")
		receiptRoot := filepath.Join(root, "receipts")
		volPath := filepath.Join(root, "vol")
		for _, dir := range []string{captureRoot, volPath} {
			if err := os.MkdirAll(dir, 0o700); err != nil {
				t.Fatal(err)
			}
		}
		if err := os.WriteFile(filepath.Join(volPath, "state.bin"), []byte("payload"), 0o600); err != nil {
			t.Fatal(err)
		}
		pass := filepath.Join(root, "passphrase")
		if err := os.WriteFile(pass, []byte("secret-passphrase\n"), 0o600); err != nil {
			t.Fatal(err)
		}

		var kopiaCalls [][]string
		snapshots := map[string]string{}
		cfg := BrokerConfig{
			KopiaBin:     "kopia",
			Repositories: map[string]string{DestinationMnemosyneSFTP: "sftp.config"},
			PasswordFile: pass,
			LockPath:     filepath.Join(root, "kopia.lock"),
			ReceiptRoot:  receiptRoot,
			CaptureRoot:  captureRoot,
			Docker:       "docker",
			StageCopy: func(src, dst string) error {
				body, err := os.ReadFile(filepath.Join(src, "state.bin"))
				if err != nil {
					return err
				}
				return os.WriteFile(filepath.Join(dst, "state.bin"), body, 0o600)
			},
			Now: func() time.Time { return time.Date(2026, 12, 27, 12, 0, 0, 0, time.UTC) },
			Run: func(_ []string, name string, args ...string) ([]byte, error) {
				if name == "sync" {
					return nil, nil
				}
				if name == "docker" {
					return fakeDockerForVolume(args, "app", "unit", "data", volPath)
				}
				if name != "kopia" {
					return nil, errors.New("unexpected command: " + name)
				}
				kopiaCalls = append(kopiaCalls, append([]string(nil), args...))
				if slices.Contains(args, "create") {
					point := tagValue(args, tagPoint)
					snapshots[point] = "snap-" + point[:8]
					return nil, nil
				}
				if slices.Contains(args, "list") {
					point := tagValue(args, tagPoint)
					if id := snapshots[point]; id != "" {
						return json.Marshal([]map[string]any{{
							"id":        id,
							"rootEntry": map[string]string{"obj": "kobj"},
							"tags": map[string]string{
								kopiaTagPrefix + tagPoint:      point,
								kopiaTagPrefix + tagDeployment: "app",
								kopiaTagPrefix + tagUnit:       "unit",
								kopiaTagPrefix + tagBackup:     "state",
							},
						}})
					}
					return []byte("[]"), nil
				}
				return nil, nil
			},
		}

		point := "33333333333333333333333333333333"
		req := BackupRequest{
			Version:      backupProtocol,
			Action:       ActionCapture,
			Point:        point,
			Kind:         KindScheduled,
			Deployment:   "app",
			Unit:         "unit",
			Backup:       "state",
			Volume:       "data",
			Policy:       contract.PolicyShortSFTP,
			Consistency:  contract.ConsistencyStopped,
			Destinations: []string{DestinationMnemosyneSFTP},
		}
		res := runBrokerCapture(t, req, cfg)
		if res.Outcome != statusSucceeded {
			t.Fatalf("stopped capture failed: %+v", res)
		}
		wantSource := filepath.Join(captureRoot, stagedCaptureDir, "app", "unit", "state")
		assertKopiaCreateAndPolicy(t, kopiaCalls, wantSource, filepath.Join(wantSource, point))
		foundRetention := false
		for _, call := range kopiaCalls {
			if slices.Contains(call, "policy") && slices.Contains(call, "--keep-latest") {
				foundRetention = true
				if !slices.Contains(call, wantSource) {
					t.Fatalf("short-sftp retention policy did not target stable source %s: %v", wantSource, call)
				}
			}
		}
		if !foundRetention {
			t.Fatalf("expected short-sftp retention policy call, got %v", kopiaCalls)
		}

		// Switching the same declaration back to standard must clear per-source retention overrides.
		kopiaCalls = nil
		pointStandard := "33333333333333333333333333333334"
		reqStandard := req
		reqStandard.Point = pointStandard
		reqStandard.Policy = contract.PolicyStandard
		resStandard := runBrokerCapture(t, reqStandard, cfg)
		if resStandard.Outcome != statusSucceeded {
			t.Fatalf("standard follow-up capture failed: %+v", resStandard)
		}
		assertKopiaCreateAndPolicy(t, kopiaCalls, wantSource, filepath.Join(wantSource, pointStandard))
		foundInherit := false
		for _, call := range kopiaCalls {
			if slices.Contains(call, "policy") && slices.Contains(call, "set") &&
				slices.Contains(call, wantSource) && slices.Contains(call, "inherit") {
				foundInherit = true
			}
		}
		if !foundInherit {
			t.Fatalf("expected standard follow-up capture to restore inherited retention on %s, got %v", wantSource, kopiaCalls)
		}
	})

	t.Run("stalwart", func(t *testing.T) {
		root := t.TempDir()
		volPath := filepath.Join(root, "stalwart-vol")
		receiptRoot := filepath.Join(root, "receipts")
		if err := os.MkdirAll(volPath, 0o700); err != nil {
			t.Fatal(err)
		}
		pass := filepath.Join(root, "passphrase")
		if err := os.WriteFile(pass, []byte("secret-passphrase\n"), 0o600); err != nil {
			t.Fatal(err)
		}

		var kopiaCalls [][]string
		snapshots := map[string]string{}
		cfg := BrokerConfig{
			KopiaBin:     "kopia",
			Repositories: map[string]string{DestinationMnemosyneSFTP: "sftp.config"},
			PasswordFile: pass,
			LockPath:     filepath.Join(root, "kopia.lock"),
			ReceiptRoot:  receiptRoot,
			Docker:       "docker",
			Now:          func() time.Time { return time.Date(2026, 12, 27, 12, 0, 0, 0, time.UTC) },
			Run: func(_ []string, name string, args ...string) ([]byte, error) {
				if name == "docker" {
					if len(args) >= 5 && args[0] == "exec" && args[3] == "--snapshot" {
						snapDir := filepath.Join(volPath, ".snapshots", args[4])
						if err := os.MkdirAll(filepath.Join(snapDir, "blobs"), 0o700); err != nil {
							return nil, err
						}
						return nil, os.WriteFile(filepath.Join(snapDir, "CURRENT"), []byte("MANIFEST-000001\n"), 0o600)
					}
					if len(args) >= 5 && args[0] == "exec" && args[3] == "--snapshot-release" {
						return nil, os.RemoveAll(filepath.Join(volPath, ".snapshots", args[4]))
					}
					return fakeDockerForStalwart(args, "mail", "stalwart", "data", volPath)
				}
				if name != "kopia" {
					return nil, errors.New("unexpected command: " + name)
				}
				kopiaCalls = append(kopiaCalls, append([]string(nil), args...))
				if slices.Contains(args, "create") {
					point := tagValue(args, tagPoint)
					snapshots[point] = "snap-" + point[:8]
					return nil, nil
				}
				if slices.Contains(args, "list") {
					point := tagValue(args, tagPoint)
					if id := snapshots[point]; id != "" {
						return json.Marshal([]map[string]any{{
							"id":        id,
							"rootEntry": map[string]string{"obj": "kobj"},
							"tags": map[string]string{
								kopiaTagPrefix + tagPoint:      point,
								kopiaTagPrefix + tagDeployment: "mail",
								kopiaTagPrefix + tagUnit:       "stalwart",
								kopiaTagPrefix + tagBackup:     "stalwart-v1-data",
							},
						}})
					}
					return []byte("[]"), nil
				}
				return nil, nil
			},
		}

		point := "44444444444444444444444444444444"
		req := BackupRequest{
			Version:      backupProtocol,
			Action:       ActionCapture,
			Point:        point,
			Kind:         KindScheduled,
			Deployment:   "mail",
			Unit:         "stalwart",
			Backup:       "stalwart-v1-data",
			Volume:       "data",
			Policy:       contract.PolicyStandard,
			Consistency:  contract.ConsistencyStalwart,
			Destinations: []string{DestinationMnemosyneSFTP},
		}
		res := runBrokerCapture(t, req, cfg)
		if res.Outcome != statusSucceeded {
			t.Fatalf("stalwart capture failed: %+v", res)
		}
		wantSource := filepath.Join(volPath, ".snapshots")
		assertKopiaCreateAndPolicy(t, kopiaCalls, wantSource, filepath.Join(wantSource, point))
	})

	t.Run("tet-state", func(t *testing.T) {
		root := t.TempDir()
		captureRoot := filepath.Join(root, "capture")
		receiptRoot := filepath.Join(root, "receipts")
		tetState := filepath.Join(root, "tet-state")
		for _, dir := range []string{captureRoot, tetState} {
			if err := os.MkdirAll(dir, 0o700); err != nil {
				t.Fatal(err)
			}
		}
		if err := os.WriteFile(filepath.Join(tetState, "state.json"), []byte(`{"ok":true}`), 0o600); err != nil {
			t.Fatal(err)
		}
		pass := filepath.Join(root, "passphrase")
		if err := os.WriteFile(pass, []byte("secret-passphrase\n"), 0o600); err != nil {
			t.Fatal(err)
		}

		var kopiaCalls [][]string
		snapshots := map[string]string{}
		const serverID = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
		paused := false
		cfg := BrokerConfig{
			KopiaBin:        "kopia",
			Repositories:    map[string]string{DestinationMnemosyneSFTP: "sftp.config"},
			PasswordFile:    pass,
			LockPath:        filepath.Join(root, "kopia.lock"),
			ReceiptRoot:     receiptRoot,
			CaptureRoot:     captureRoot,
			Podman:          "podman",
			TetPodmanSocket: "/run/user/1001/podman/podman.sock",
			TetStateRoot:    tetState,
			StageCopy: func(src, dst string) error {
				body, err := os.ReadFile(filepath.Join(src, "state.json"))
				if err != nil {
					return err
				}
				return os.WriteFile(filepath.Join(dst, "state.json"), body, 0o600)
			},
			Now: func() time.Time { return time.Date(2026, 12, 27, 12, 0, 0, 0, time.UTC) },
			Run: func(_ []string, name string, args ...string) ([]byte, error) {
				if name == "sync" {
					return nil, nil
				}
				if name == "podman" {
					switch {
					case slices.Contains(args, "ps"):
						return []byte(serverID + "\n"), nil
					case slices.Contains(args, "inspect"):
						return json.Marshal([]map[string]any{{
							"Id":   serverID,
							"Name": "/tet-omb",
							"Config": map[string]any{
								"Labels": map[string]string{"re.nos.tet.role": "server"},
							},
							"State": map[string]any{"Running": true, "Paused": paused},
						}})
					case slices.Contains(args, "pause"):
						paused = true
						return nil, nil
					case slices.Contains(args, "unpause"):
						paused = false
						return nil, nil
					}
				}
				if name != "kopia" {
					return nil, errors.New("unexpected command: " + name)
				}
				kopiaCalls = append(kopiaCalls, append([]string(nil), args...))
				if slices.Contains(args, "create") {
					point := tagValue(args, tagPoint)
					snapshots[point] = "snap-" + point[:8]
					return nil, nil
				}
				if slices.Contains(args, "list") {
					point := tagValue(args, tagPoint)
					if id := snapshots[point]; id != "" {
						return json.Marshal([]map[string]any{{
							"id":        id,
							"rootEntry": map[string]string{"obj": "kobj"},
							"tags": map[string]string{
								kopiaTagPrefix + tagPoint:  point,
								kopiaTagPrefix + tagSource: SourceTetState,
							},
						}})
					}
					return []byte("[]"), nil
				}
				return nil, nil
			},
		}

		point := "55555555555555555555555555555555"
		req := BackupRequest{
			Version:      backupProtocol,
			Action:       ActionCapture,
			Point:        point,
			Kind:         KindScheduled,
			Source:       SourceTetState,
			Policy:       contract.PolicyStandard,
			Destinations: []string{DestinationMnemosyneSFTP},
		}
		res := runBrokerCapture(t, req, cfg)
		if res.Outcome != statusSucceeded {
			t.Fatalf("tet-state capture failed: %+v", res)
		}
		wantSource := filepath.Join(captureRoot, SourceTetState)
		assertKopiaCreateAndPolicy(t, kopiaCalls, wantSource, filepath.Join(wantSource, point))
	})

	t.Run("recovery-seed", func(t *testing.T) {
		root := t.TempDir()
		seedRoot := filepath.Join(root, "seed")
		seedInputRoot := filepath.Join(root, "seed-inputs")
		receiptRoot := filepath.Join(root, "receipts")
		for _, dir := range []string{
			seedRoot,
			filepath.Join(seedInputRoot, SeedInputArtifacts),
			filepath.Join(seedInputRoot, SeedInputBootstrap),
			filepath.Join(seedInputRoot, filepath.FromSlash(SeedInputSealed)),
		} {
			if err := os.MkdirAll(dir, 0o700); err != nil {
				t.Fatal(err)
			}
		}
		if err := os.WriteFile(filepath.Join(seedInputRoot, SeedInputArtifacts, "wepwawet.bin"), []byte("binary"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := WriteSeedInputManifest(filepath.Join(seedInputRoot, SeedInputArtifacts)); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(seedInputRoot, SeedInputBootstrap, "README.md"), []byte("bootstrap"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := WriteSeedInputManifest(filepath.Join(seedInputRoot, SeedInputBootstrap)); err != nil {
			t.Fatal(err)
		}
		if err := WriteSyntheticRootOfTrust(filepath.Join(seedInputRoot, filepath.FromSlash(SeedInputSealed))); err != nil {
			t.Fatal(err)
		}

		// Pre-build a retained generation for the point so we don't need to mock
		// restoring all three foundations from SFTP; seedCaptureSource still runs
		// through the exact captureSource construction.
		point := "66666666666666666666666666666666"
		generation := "20261227T120000Z"
		genDir := filepath.Join(seedRoot, seedGenerationsDir, generation)
		prepareValidSeedGeneration(t, genDir, seedInputRoot, point, generation)

		pass := filepath.Join(root, "passphrase")
		if err := os.WriteFile(pass, []byte("secret-passphrase\n"), 0o600); err != nil {
			t.Fatal(err)
		}

		var kopiaCalls [][]string
		snapshots := map[string]string{}
		cfg := BrokerConfig{
			KopiaBin:      "kopia",
			Repositories:  map[string]string{DestinationMnemosyneSFTP: "sftp.config", DestinationMnemosyneB2: "b2.config"},
			PasswordFile:  pass,
			LockPath:      filepath.Join(root, "kopia.lock"),
			ReceiptRoot:   receiptRoot,
			SeedRoot:      seedRoot,
			SeedInputRoot: seedInputRoot,
			Now:           func() time.Time { return time.Date(2026, 12, 27, 12, 0, 0, 0, time.UTC) },
			Run: func(_ []string, name string, args ...string) ([]byte, error) {
				if name != "kopia" {
					return nil, errors.New("unexpected command: " + name)
				}
				kopiaCalls = append(kopiaCalls, append([]string(nil), args...))
				cfgFile := args[1]
				switch {
				case slices.Contains(args, "create"):
					snapshots[cfgFile] = "snap-" + filepath.Base(cfgFile)
					return nil, nil
				case slices.Contains(args, "list"):
					if id := snapshots[cfgFile]; id != "" {
						return json.Marshal([]map[string]any{{
							"id":        id,
							"rootEntry": map[string]string{"obj": "kseed"},
							"tags": map[string]string{
								kopiaTagPrefix + tagPoint:  point,
								kopiaTagPrefix + tagSource: SourceRecoverySeed,
							},
						}})
					}
					return []byte("[]"), nil
				case slices.Contains(args, "restore"):
					body, err := os.ReadFile(filepath.Join(genDir, seedManifestName))
					if err != nil {
						return nil, err
					}
					return nil, os.WriteFile(args[len(args)-1], body, 0o600)
				}
				return nil, nil
			},
		}

		var manifest SeedManifest
		if err := readJSON(genDir, seedManifestName, &manifest); err != nil {
			t.Fatal(err)
		}
		req := BackupRequest{
			Version:      backupProtocol,
			Action:       ActionCapture,
			Point:        point,
			Kind:         KindManual,
			Source:       SourceRecoverySeed,
			Policy:       contract.PolicyStandard,
			Destinations: Destinations,
			References:   manifest.References,
		}
		res := runBrokerCapture(t, req, cfg)
		if res.Outcome != statusSucceeded {
			t.Fatalf("recovery-seed capture failed: %+v", res)
		}
		wantSource := filepath.Join(seedRoot, seedGenerationsDir)
		assertKopiaCreateAndPolicy(t, kopiaCalls, wantSource, genDir)
	})
}

func testKopiaBin(t *testing.T) string {
	t.Helper()
	kopiaBin := os.Getenv("WEPWAWET_TEST_KOPIA_BIN")
	if kopiaBin == "" {
		var err error
		kopiaBin, err = exec.LookPath("kopia")
		if err != nil {
			t.Skip("kopia binary not available; set WEPWAWET_TEST_KOPIA_BIN to run")
		}
	}

	return kopiaBin
}

// TestRealKopiaRetentionAndReadback exercises ServeBackupBroker end-to-end
// against the real Kopia binary on two isolated filesystem repositories. Set
// WEPWAWET_TEST_KOPIA_BIN or have `kopia` on PATH to run it.
func TestRealKopiaRetentionAndReadback(t *testing.T) {
	kopiaBin := testKopiaBin(t)
	root := t.TempDir()
	sftpRepo := filepath.Join(root, "repo-sftp")
	b2Repo := filepath.Join(root, "repo-b2")
	sftpCfg := filepath.Join(root, "sftp.config")
	b2Cfg := filepath.Join(root, "b2.config")
	passFile := filepath.Join(root, "passphrase")
	captureRoot := filepath.Join(root, "capture")
	receiptRoot := filepath.Join(root, "receipts")
	scratchRoot := filepath.Join(root, "scratch")
	for _, dir := range []string{sftpRepo, b2Repo, captureRoot, receiptRoot, scratchRoot} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(passFile, []byte("isolated-test-passphrase\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	env := []string{"KOPIA_PASSWORD=isolated-test-passphrase", "KOPIA_CHECK_FOR_UPDATES=false"}

	for _, pair := range [][2]string{{sftpCfg, sftpRepo}, {b2Cfg, b2Repo}} {
		mustRunKopia(t, env, kopiaBin, "--config-file", pair[0], "repository", "create", "filesystem", "--path", pair[1])
		mustRunKopia(t, env, kopiaBin, "--config-file", pair[0], "policy", "set", "--global",
			"--keep-latest", "2", "--keep-hourly", "0", "--keep-daily", "30",
			"--keep-weekly", "0", "--keep-monthly", "12", "--keep-annual", "0")
	}

	dbPath := filepath.Join(root, "wepwawet.sqlite")
	database, err := store.Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	database.Close()

	cfg := BrokerConfig{
		KopiaBin: kopiaBin,
		Repositories: map[string]string{
			DestinationMnemosyneSFTP: sftpCfg,
			DestinationMnemosyneB2:   b2Cfg,
		},
		PasswordFile:     passFile,
		LockPath:         filepath.Join(root, "kopia.lock"),
		ReceiptRoot:      receiptRoot,
		CaptureRoot:      captureRoot,
		ScratchRoot:      scratchRoot,
		WepwawetDatabase: dbPath,
	}

	// 1. Seed a legacy snapshot (without --override-source, per-point path) in both repositories.
	oldPoint := "00000000000000000000000000000001"
	oldDir, _, err := foundationCaptureTree(oldPoint, SourceWepwawetSQLite, cfg.withDefaults())
	if err != nil {
		t.Fatalf("prepare legacy foundation tree: %v", err)
	}
	oldSnaps := map[string]string{}
	for dest, cfgPath := range cfg.Repositories {
		mustRunKopia(t, env, kopiaBin, "--config-file", cfgPath, "snapshot", "create",
			"--tags", tagPoint+":"+oldPoint, "--tags", tagSource+":"+SourceWepwawetSQLite, oldDir)
		snaps := listKopiaSnapshots(t, env, kopiaBin, cfgPath, "--tags", tagPoint+":"+oldPoint)
		if len(snaps) != 1 {
			t.Fatalf("expected 1 legacy snapshot in %s, got %d", dest, len(snaps))
		}
		oldSnaps[dest] = snaps[0].ID
	}

	// 2. Run 4 new wepwawet-sqlite captures through ServeBackupBroker.
	// Retention is keep-latest=2, so p1 and p2 must expire while p3 and p4 stay under one source.
	points := []string{
		"10000000000000000000000000000001",
		"10000000000000000000000000000002",
		"10000000000000000000000000000003",
		"10000000000000000000000000000004",
	}
	var lastResult BackupResult
	for i, point := range points {
		if i > 0 {
			time.Sleep(1100 * time.Millisecond)
		}
		req := BackupRequest{
			Version:      backupProtocol,
			Action:       ActionCapture,
			Point:        point,
			Kind:         KindScheduled,
			Source:       SourceWepwawetSQLite,
			Policy:       contract.PolicyStandard,
			Destinations: Destinations,
		}
		lastResult = runBrokerCapture(t, req, cfg)
		if lastResult.Outcome != statusSucceeded {
			t.Fatalf("capture %s failed: %+v", point, lastResult)
		}
	}

	wantFoundationSource := filepath.Join(captureRoot, SourceWepwawetSQLite)
	for dest, cfgPath := range cfg.Repositories {
		all := listKopiaSnapshots(t, env, kopiaBin, cfgPath)
		var grouped []kopiaListedSnapshot
		var legacy []kopiaListedSnapshot
		for _, snap := range all {
			switch snap.Source.Path {
			case wantFoundationSource:
				grouped = append(grouped, snap)
			case oldDir:
				legacy = append(legacy, snap)
			}
		}
		if len(grouped) != 2 {
			t.Fatalf("%s: expected 2 retained new snapshots under %s, got %d: %+v", dest, wantFoundationSource, len(grouped), all)
		}
		if len(legacy) != 1 || legacy[0].Tags[kopiaTagPrefix+tagPoint] != oldPoint {
			t.Fatalf("%s: legacy snapshot was disturbed: %+v", dest, legacy)
		}
		keptPoints := []string{grouped[0].Tags[kopiaTagPrefix+tagPoint], grouped[1].Tags[kopiaTagPrefix+tagPoint]}
		if !slices.Contains(keptPoints, points[2]) || !slices.Contains(keptPoints, points[3]) {
			t.Fatalf("%s: expected points %s and %s retained, got %v", dest, points[2], points[3], keptPoints)
		}
	}

	// 3. Prove read-back works for BOTH the legacy point and the newest point from BOTH repositories.
	for _, dest := range Destinations {
		oldRB := runBrokerReadback(t, BackupRequest{
			Version:     backupProtocol,
			Operation:   "a0000000000000000000000000000001",
			Deadline:    time.Now().UTC().Add(time.Hour).Format(time.RFC3339Nano),
			Action:      ActionReadback,
			Point:       oldPoint,
			Source:      SourceWepwawetSQLite,
			Policy:      contract.PolicyStandard,
			Destination: dest,
			Snapshot:    oldSnaps[dest],
		}, cfg)
		if oldRB.Outcome != statusSucceeded {
			t.Fatalf("legacy readback from %s failed: %+v", dest, oldRB)
		}

		var newestSnap string
		for _, d := range lastResult.Destinations {
			if d.Destination == dest {
				newestSnap = d.Snapshot
			}
		}
		newRB := runBrokerReadback(t, BackupRequest{
			Version:     backupProtocol,
			Operation:   "a0000000000000000000000000000002",
			Deadline:    time.Now().UTC().Add(time.Hour).Format(time.RFC3339Nano),
			Action:      ActionReadback,
			Point:       points[3],
			Source:      SourceWepwawetSQLite,
			Policy:      contract.PolicyStandard,
			Destination: dest,
			Snapshot:    newestSnap,
		}, cfg)
		if newRB.Outcome != statusSucceeded {
			t.Fatalf("new readback from %s failed: %+v", dest, newRB)
		}
	}

	// 4. Prove source separation, retry protection, and shared bytes between destinations
	// using a stopped application volume.
	volPath := filepath.Join(root, "app-vol")
	if err := os.MkdirAll(volPath, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(volPath, "app.dat"), []byte("shared-bytes-v1"), 0o600); err != nil {
		t.Fatal(err)
	}
	stageCopies := 0
	stoppedCfg := cfg
	stoppedCfg.Docker = "docker"
	stoppedCfg.StageCopy = func(src, dst string) error {
		stageCopies++
		body, err := os.ReadFile(filepath.Join(src, "app.dat"))
		if err != nil {
			return err
		}
		return os.WriteFile(filepath.Join(dst, "app.dat"), body, 0o600)
	}
	stoppedCfg.Run = func(runEnv []string, name string, args ...string) ([]byte, error) {
		if name == "docker" {
			return fakeDockerForVolume(args, "home", "assistant", "data", volPath)
		}
		cmd := exec.Command(name, args...)
		cmd.Env = append(os.Environ(), runEnv...)
		var out bytes.Buffer
		cmd.Stdout = &out
		err := cmd.Run()
		return out.Bytes(), err
	}
	// First attempt: B2 config is missing -> SFTP succeeds, B2 fails, staged tree stays on disk.
	partialCfg := stoppedCfg
	partialCfg.Repositories = map[string]string{DestinationMnemosyneSFTP: sftpCfg}
	retryPoint := "20000000000000000000000000000001"
	stoppedReq := BackupRequest{
		Version:      backupProtocol,
		Action:       ActionCapture,
		Point:        retryPoint,
		Kind:         KindScheduled,
		Deployment:   "home",
		Unit:         "assistant",
		Backup:       "config",
		Volume:       "data",
		Policy:       contract.PolicyStandard,
		Consistency:  contract.ConsistencyStopped,
		Destinations: Destinations,
	}
	first := runBrokerCapture(t, stoppedReq, partialCfg)
	if first.Outcome != statusFailed || first.Destinations[0].Outcome != statusSucceeded || first.Destinations[1].Outcome != statusFailed {
		t.Fatalf("expected partial failure on first attempt, got %+v", first)
	}
	if stageCopies != 1 {
		t.Fatalf("expected 1 stage copy, got %d", stageCopies)
	}

	// Mutate live volume before retry: retry MUST reuse the retained staged tree,
	// so both destinations receive the exact same bytes ("shared-bytes-v1").
	if err := os.WriteFile(filepath.Join(volPath, "app.dat"), []byte("mutated-after-quiesce"), 0o600); err != nil {
		t.Fatal(err)
	}
	second := runBrokerCapture(t, stoppedReq, stoppedCfg)
	if second.Outcome != statusSucceeded {
		t.Fatalf("retry failed: %+v", second)
	}
	if stageCopies != 1 {
		t.Fatalf("retry must reuse staged tree without re-quiescing, got %d copies", stageCopies)
	}
	if second.Destinations[0].Snapshot != first.Destinations[0].Snapshot {
		t.Fatalf("retry must reuse existing SFTP snapshot %s, got %s", first.Destinations[0].Snapshot, second.Destinations[0].Snapshot)
	}

	// Verify both repositories hold the stopped capture under its own separate source path
	// with identical bytes, and did not affect wepwawet-sqlite snapshots.
	wantStoppedSource := filepath.Join(captureRoot, stagedCaptureDir, "home", "assistant", "config")
	for i, dest := range Destinations {
		cfgPath := cfg.Repositories[dest]
		snaps := listKopiaSnapshots(t, env, kopiaBin, cfgPath, "--tags", tagPoint+":"+retryPoint)
		if len(snaps) != 1 || snaps[0].Source.Path != wantStoppedSource {
			t.Fatalf("%s: expected 1 stopped snapshot at %s, got %+v", dest, wantStoppedSource, snaps)
		}
		rb := runBrokerReadback(t, BackupRequest{
			Version:     backupProtocol,
			Operation:   "b0000000000000000000000000000001",
			Deadline:    time.Now().UTC().Add(time.Hour).Format(time.RFC3339Nano),
			Action:      ActionReadback,
			Point:       retryPoint,
			Deployment:  "home",
			Unit:        "assistant",
			Backup:      "config",
			Volume:      "data",
			Policy:      contract.PolicyStandard,
			Consistency: contract.ConsistencyStopped,
			Destination: dest,
			Snapshot:    second.Destinations[i].Snapshot,
		}, cfg)
		if rb.Outcome != statusSucceeded {
			t.Fatalf("stopped readback from %s failed: %+v", dest, rb)
		}
		restored, err := os.ReadFile(filepath.Join(scratchRoot, dest, retryPoint, "app.dat"))
		if err != nil || string(restored) != "shared-bytes-v1" {
			t.Fatalf("%s: expected shared-bytes-v1, got %q (err=%v)", dest, string(restored), err)
		}
		// Confirm wepwawet-sqlite still has its 2 retained new snapshots.
		all := listKopiaSnapshots(t, env, kopiaBin, cfgPath)
		foundationCount := 0
		for _, s := range all {
			if s.Source.Path == wantFoundationSource {
				foundationCount++
			}
		}
		if foundationCount != 2 {
			t.Fatalf("%s: stopped source interfered with foundation source count=%d", dest, foundationCount)
		}
	}

	// 5. Prove short-sftp per-source retention policy applies to the stable overridden source.
	shortPoint := "30000000000000000000000000000001"
	shortReq := BackupRequest{
		Version:      backupProtocol,
		Action:       ActionCapture,
		Point:        shortPoint,
		Kind:         KindScheduled,
		Deployment:   "home",
		Unit:         "assistant",
		Backup:       "config",
		Volume:       "data",
		Policy:       contract.PolicyShortSFTP,
		Consistency:  contract.ConsistencyStopped,
		Destinations: []string{DestinationMnemosyneSFTP},
	}
	shortRes := runBrokerCapture(t, shortReq, stoppedCfg)
	if shortRes.Outcome != statusSucceeded {
		t.Fatalf("short-sftp capture failed: %+v", shortRes)
	}
	policyOut := mustRunKopia(t, env, kopiaBin, "--config-file", sftpCfg, "policy", "show", "--json", wantStoppedSource)
	var policyDoc struct {
		Retention struct {
			KeepLatest  int `json:"keepLatest"`
			KeepDaily   int `json:"keepDaily"`
			KeepMonthly int `json:"keepMonthly"`
		} `json:"retention"`
	}
	if err := json.Unmarshal(policyOut, &policyDoc); err != nil {
		t.Fatalf("decode policy: %v\n%s", err, string(policyOut))
	}
	if policyDoc.Retention.KeepLatest != backuppolicy.ShortSFTPKeepSixHourly ||
		policyDoc.Retention.KeepDaily != backuppolicy.ShortSFTPKeepDaily ||
		policyDoc.Retention.KeepMonthly != backuppolicy.ShortSFTPKeepMonthly {
		t.Fatalf("unexpected short-sftp retention on %s: %+v", wantStoppedSource, policyDoc.Retention)
	}

	// 6. Switching the same stopped declaration back to standard must restore
	// inherited retention on SFTP without altering the global policy.
	standardPoint := "40000000000000000000000000000001"
	standardReq := BackupRequest{
		Version:      backupProtocol,
		Action:       ActionCapture,
		Point:        standardPoint,
		Kind:         KindScheduled,
		Deployment:   "home",
		Unit:         "assistant",
		Backup:       "config",
		Volume:       "data",
		Policy:       contract.PolicyStandard,
		Consistency:  contract.ConsistencyStopped,
		Destinations: Destinations,
	}
	standardRes := runBrokerCapture(t, standardReq, stoppedCfg)
	if standardRes.Outcome != statusSucceeded {
		t.Fatalf("standard capture after short-sftp failed: %+v", standardRes)
	}
	readRetention := func(target string) struct {
		KeepLatest  int `json:"keepLatest"`
		KeepHourly  int `json:"keepHourly"`
		KeepDaily   int `json:"keepDaily"`
		KeepWeekly  int `json:"keepWeekly"`
		KeepMonthly int `json:"keepMonthly"`
		KeepAnnual  int `json:"keepAnnual"`
	} {
		out := mustRunKopia(t, env, kopiaBin, "--config-file", sftpCfg, "policy", "show", "--json", target)
		var doc struct {
			Retention struct {
				KeepLatest  int `json:"keepLatest"`
				KeepHourly  int `json:"keepHourly"`
				KeepDaily   int `json:"keepDaily"`
				KeepWeekly  int `json:"keepWeekly"`
				KeepMonthly int `json:"keepMonthly"`
				KeepAnnual  int `json:"keepAnnual"`
			} `json:"retention"`
		}
		if err := json.Unmarshal(out, &doc); err != nil {
			t.Fatalf("decode policy for %s: %v\n%s", target, err, string(out))
		}
		return doc.Retention
	}
	globalRetention := readRetention("--global")
	if globalRetention.KeepLatest != 2 || globalRetention.KeepHourly != 0 ||
		globalRetention.KeepDaily != 30 || globalRetention.KeepWeekly != 0 ||
		globalRetention.KeepMonthly != 12 || globalRetention.KeepAnnual != 0 {
		t.Fatalf("global SFTP retention unexpectedly changed: %+v", globalRetention)
	}
	effectiveRetention := readRetention(wantStoppedSource)
	if effectiveRetention != globalRetention {
		t.Fatalf("effective SFTP retention on %s after returning to standard = %+v, want global %+v",
			wantStoppedSource, effectiveRetention, globalRetention)
	}

	t.Run("Seszat keep links", func(t *testing.T) {
		home, _ := seszatLedgerHome(t)
		target := t.TempDir()
		if err := os.Symlink(target, filepath.Join(home, "keep", "assets")); err != nil {
			t.Fatal(err)
		}
		cfg.SeszatExport = func(dir string) error { return exportSeszatHome(home, dir) }
		const point = "50000000000000000000000000000001"
		capture := runBrokerCapture(t, BackupRequest{
			Version: backupProtocol, Action: ActionCapture, Point: point, Kind: KindScheduled,
			Source: SourceSeszatState, Policy: contract.PolicyStandard, Destinations: Destinations,
		}, cfg)
		if capture.Outcome != statusSucceeded {
			t.Fatalf("Seszat capture failed: %+v", capture)
		}
		for _, d := range capture.Destinations {
			read := runBrokerReadback(t, BackupRequest{
				Version: backupProtocol, Action: ActionReadback, Point: point,
				Operation: "c0000000000000000000000000000001", Deadline: time.Now().Add(time.Hour).UTC().Format(time.RFC3339Nano),
				Source: SourceSeszatState, Policy: contract.PolicyStandard, Destination: d.Destination, Snapshot: d.Snapshot,
			}, cfg)
			if read.Outcome != statusSucceeded {
				t.Fatalf("Seszat readback failed: %+v", read)
			}
			path := filepath.Join(scratchRoot, d.Destination, point, "keep", "assets")
			if got, err := os.Readlink(path); err != nil || got != target {
				t.Errorf("%s restored link to %q, want %q: %v", d.Destination, got, target, err)
			}
		}
	})
}

type kopiaListedSnapshot struct {
	ID     string `json:"id"`
	Source struct {
		Path string `json:"path"`
	} `json:"source"`
	Tags map[string]string `json:"tags"`
}

func mustRunKopia(t *testing.T, env []string, bin string, args ...string) []byte {
	t.Helper()
	cmd := exec.Command(bin, args...)
	cmd.Env = append(os.Environ(), env...)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		t.Fatalf("kopia %v failed: %v\nstderr: %s", args, err, stderr.String())
	}
	return stdout.Bytes()
}

func listKopiaSnapshots(t *testing.T, env []string, bin, cfgPath string, extra ...string) []kopiaListedSnapshot {
	t.Helper()
	args := append([]string{"--config-file", cfgPath, "snapshot", "list", "--all", "--json"}, extra...)
	raw := mustRunKopia(t, env, bin, args...)
	var out []kopiaListedSnapshot
	if err := json.Unmarshal(raw, &out); err != nil {
		t.Fatalf("decode kopia snapshot list: %v\n%s", err, string(raw))
	}
	return out
}

func runBrokerCapture(t *testing.T, req BackupRequest, cfg BrokerConfig) BackupResult {
	t.Helper()
	body, err := json.Marshal(req)
	if err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if err := ServeBackupBroker(bytes.NewReader(body), &out, cfg); err != nil {
		t.Fatalf("ServeBackupBroker: %v", err)
	}
	var res BackupResult
	if err := json.Unmarshal(out.Bytes(), &res); err != nil {
		t.Fatalf("decode BackupResult: %v\n%s", err, out.String())
	}
	return res
}

func runBrokerReadback(t *testing.T, req BackupRequest, cfg BrokerConfig) ReadbackResult {
	t.Helper()
	body, err := json.Marshal(req)
	if err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if err := ServeBackupBroker(bytes.NewReader(body), &out, cfg); err != nil {
		t.Fatalf("ServeBackupBroker readback: %v", err)
	}
	var res ReadbackResult
	if err := json.Unmarshal(out.Bytes(), &res); err != nil {
		t.Fatalf("decode ReadbackResult: %v\n%s", err, out.String())
	}
	return res
}

func tagValue(args []string, key string) string {
	prefix := key + ":"
	for i := 0; i+1 < len(args); i++ {
		if args[i] == "--tags" && strings.HasPrefix(args[i+1], prefix) {
			return strings.TrimPrefix(args[i+1], prefix)
		}
	}
	return ""
}

func assertKopiaCreateAndPolicy(t *testing.T, calls [][]string, wantSource, wantStagedPath string) {
	t.Helper()
	sawCreate := false
	sawPolicy := false
	for _, args := range calls {
		if slices.Contains(args, "policy") && slices.Contains(args, "set") {
			sawPolicy = true
			if !slices.Contains(args, wantSource) {
				t.Fatalf("kopia policy set did not target stable source %s: %v", wantSource, args)
			}
			if slices.Contains(args, wantStagedPath) {
				t.Fatalf("kopia policy set targeted per-point path %s: %v", wantStagedPath, args)
			}
		}
		if slices.Contains(args, "snapshot") && slices.Contains(args, "create") {
			sawCreate = true
			idx := slices.Index(args, "--override-source")
			if idx < 0 || idx+1 >= len(args) || args[idx+1] != wantSource {
				t.Fatalf("kopia snapshot create missing --override-source %s: %v", wantSource, args)
			}
			if args[len(args)-1] != wantStagedPath {
				t.Fatalf("kopia snapshot create did not snapshot staged path %s: %v", wantStagedPath, args)
			}
		}
	}
	if !sawPolicy || !sawCreate {
		t.Fatalf("expected both policy set (%v) and snapshot create (%v) calls; got %v", sawPolicy, sawCreate, calls)
	}
}

func fakeDockerForVolume(args []string, deployment, unit, volume, mountpoint string) ([]byte, error) {
	volName := deployment + "_" + unit + "_" + volume
	switch {
	case len(args) >= 2 && args[0] == "volume" && args[1] == "ls":
		return []byte(volName + "\n"), nil
	case len(args) >= 2 && args[0] == "volume" && args[1] == "inspect":
		return json.Marshal([]map[string]any{{
			"Name":       volName,
			"Mountpoint": mountpoint,
			"Driver":     "local",
			"Options":    map[string]string{},
			"Labels": map[string]string{
				labelDeployment: deployment,
				labelUnit:       unit,
				labelVolume:     volume,
			},
		}})
	case len(args) >= 1 && args[0] == "ps":
		return []byte("ctr1\n"), nil
	case len(args) >= 1 && args[0] == "inspect":
		return json.Marshal([]map[string]any{{
			"Id": "ctr1",
			"Config": map[string]any{
				"Image": "app:latest",
				"Labels": map[string]string{
					labelDeployment: deployment,
					labelUnit:       unit,
					labelSHA:        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
				},
			},
			"State": map[string]any{"Running": true},
			"Mounts": []map[string]any{{
				"Type":        "volume",
				"Name":        volName,
				"Source":      mountpoint,
				"Destination": "/data",
				"RW":          true,
			}},
		}})
	case len(args) >= 1 && (args[0] == "stop" || args[0] == "start"):
		return nil, nil
	}
	return nil, errors.New("unexpected docker call: " + strings.Join(args, " "))
}

func fakeDockerForStalwart(args []string, deployment, unit, volume, mountpoint string) ([]byte, error) {
	volName := deployment + "_" + unit + "_" + volume
	if len(args) >= 1 && args[0] == "inspect" {
		return json.Marshal([]map[string]any{{
			"Id": "ctr1",
			"Config": map[string]any{
				"Image": "stalwart:latest",
				"Labels": map[string]string{
					labelDeployment: deployment,
					labelUnit:       unit,
					labelSHA:        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
				},
			},
			"State": map[string]any{"Running": true},
			"Mounts": []map[string]any{{
				"Type":        "volume",
				"Name":        volName,
				"Source":      mountpoint,
				"Destination": stalwartDataPath,
				"RW":          true,
			}},
		}})
	}
	return fakeDockerForVolume(args, deployment, unit, volume, mountpoint)
}

func prepareValidSeedGeneration(t *testing.T, genDir, inputRoot, point, generation string) {
	t.Helper()
	inputs, err := readSeedInputs(inputRoot)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(genDir, seedStateDir), 0o700); err != nil {
		t.Fatal(err)
	}
	for _, file := range inputs.artifacts {
		if err := copyVerified(
			filepath.Join(inputRoot, SeedInputArtifacts, filepath.FromSlash(file.Path)),
			filepath.Join(genDir, SeedInputArtifacts, filepath.FromSlash(file.Path)),
			file.SHA256,
		); err != nil {
			t.Fatal(err)
		}
	}
	for _, file := range inputs.bootstrap {
		if err := copyVerified(
			filepath.Join(inputRoot, SeedInputBootstrap, filepath.FromSlash(file.Path)),
			filepath.Join(genDir, SeedInputBootstrap, filepath.FromSlash(file.Path)),
			file.SHA256,
		); err != nil {
			t.Fatal(err)
		}
	}
	sealedSrc := filepath.Join(inputRoot, filepath.FromSlash(SeedInputSealed))
	sealedDst := filepath.Join(genDir, filepath.FromSlash(SeedInputSealed))
	if err := copyVerified(inputs.sealedManifest, filepath.Join(sealedDst, seedManifestName), inputs.sealedDigest); err != nil {
		t.Fatal(err)
	}
	for _, item := range inputs.sealed.Items {
		if err := copyVerified(filepath.Join(sealedSrc, item.Name), filepath.Join(sealedDst, item.Name), item.SHA256); err != nil {
			t.Fatal(err)
		}
	}

	// Write valid foundation state artifacts.
	wepPath := filepath.Join(genDir, "state", "wepwawet.sqlite")
	db, err := store.Open(wepPath)
	if err != nil {
		t.Fatal(err)
	}
	db.Close()
	hsPath := filepath.Join(genDir, "state", "headscale.sqlite")
	hsDB, err := store.Open(hsPath)
	if err != nil {
		t.Fatal(err)
	}
	hsDB.Close()
	keyPath := filepath.Join(genDir, "state", "headscale-noise-private.key")
	if err := os.WriteFile(keyPath, []byte(strings.Repeat("k", 64)), 0o600); err != nil {
		t.Fatal(err)
	}
	baoPath := filepath.Join(genDir, "state", "openbao.snapshot")
	writeTestOpenBaoSnapshot(t, baoPath)

	var references []PointReference
	var state []ComponentResult
	for idx, src := range FoundationSources {
		ref := PointReference{
			Source: src,
			Point:  strings.Repeat(string(rune('a'+idx)), 32),
			Destinations: []ReferenceSnapshot{
				{Destination: DestinationMnemosyneSFTP, Snapshot: "snap-sftp-" + src},
				{Destination: DestinationMnemosyneB2, Snapshot: "snap-b2-" + src},
			},
		}
		for _, spec := range foundationComponentSpecs[src] {
			comp := ComponentResult{
				Component:  spec.ID,
				Format:     spec.Format,
				Artifact:   spec.Artifact,
				Outcome:    statusSucceeded,
				Validation: spec.Validation,
			}
			if err := populateComponentMetadata(&comp, filepath.Join(genDir, filepath.FromSlash(spec.Artifact))); err != nil {
				t.Fatal(err)
			}
			ref.Components = append(ref.Components, comp)
			state = append(state, comp)
		}
		references = append(references, ref)
	}
	if err := writeJSON(filepath.Join(genDir, filepath.FromSlash(seedReferenceFile)), references); err != nil {
		t.Fatal(err)
	}
	manifest := SeedManifest{
		Format:      SeedManifestFormat,
		Generation:  generation,
		Point:       point,
		AssembledAt: "2026-12-27T12:00:00Z",
		State:       state,
		Artifacts:   inputs.artifacts,
		Bootstrap:   inputs.bootstrap,
		Sealed: SeedSealed{
			ManifestSHA256: inputs.sealedDigest,
			Recipient:      inputs.sealed.Recipient,
			Synthetic:      inputs.sealed.Synthetic,
			Items:          inputs.sealed.Items,
		},
		References: references,
	}
	manifest.ClosureSHA256 = closureDigest(manifest)
	if err := writeJSON(filepath.Join(genDir, seedManifestName), manifest); err != nil {
		t.Fatal(err)
	}
}

func writeTestOpenBaoSnapshot(t *testing.T, path string) {
	t.Helper()
	state := []byte("sealed raft state\n")
	metadata, err := json.Marshal(map[string]any{
		"Configuration": map[string]any{"Servers": []any{}}, "ConfigurationIndex": 1,
		"ID": "bolt-snapshot", "Index": 42, "Peers": []any{}, "Size": len(state), "Term": 3, "Version": 1,
	})
	if err != nil {
		t.Fatal(err)
	}
	stateHash, metadataHash := sha256.Sum256(state), sha256.Sum256(metadata)
	sums := []byte(fmt.Sprintf("%x  state.bin\n%x  meta.json\n", stateHash, metadataHash))
	members := []struct {
		name string
		body []byte
	}{
		{"meta.json", metadata}, {"state.bin", state},
		{"SHA256SUMS", sums}, {"SHA256SUMS.sealed", []byte("sealed checksums\n")},
	}
	file, err := os.OpenFile(path, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	gz := gzip.NewWriter(file)
	archive := tar.NewWriter(gz)
	for _, member := range members {
		if err := archive.WriteHeader(&tar.Header{Name: member.name, Mode: 0o600, Size: int64(len(member.body))}); err != nil {
			t.Fatal(err)
		}
		if _, err := archive.Write(member.body); err != nil {
			t.Fatal(err)
		}
	}
	if err := archive.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	if err := file.Close(); err != nil {
		t.Fatal(err)
	}
}

// The last SFTP capture of a day used to evict the earlier snapshot named
// by the seed. Cross both a day and a month with a one-point latest window.
func TestRealKopiaKeepsDailyOneDevReference(t *testing.T) {
	bin := testKopiaBin(t)
	root := t.TempDir()
	config := filepath.Join(root, "sftp.config")
	repo := filepath.Join(root, "repo")
	forge := filepath.Join(root, SourceOneDevState)
	for _, dir := range []string{repo, forge, filepath.Join(forge, "site", "index")} {
		if err := os.MkdirAll(dir, 0700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(forge, "site", "index", "excluded"), []byte("discard"), 0600); err != nil {
		t.Fatal(err)
	}
	env := []string{"KOPIA_PASSWORD=isolated-test-passphrase", "KOPIA_CHECK_FOR_UPDATES=false"}
	mustRunKopia(t, env, bin, "--config-file", config, "repository", "create", "filesystem", "--path", repo)
	mustRunKopia(t, env, bin, "--config-file", config, "policy", "set", "--global", "--keep-latest=1", "--keep-hourly=0", "--keep-daily=1", "--keep-weekly=0", "--keep-monthly=2", "--keep-annual=0")
	cfg := BrokerConfig{KopiaBin: bin, Repositories: map[string]string{DestinationMnemosyneSFTP: config}}
	source := captureSource{path: forge, ignore: onedevIgnoreRules}
	capture := func(stamp, digit string, dests []string) string {
		t.Helper()
		if err := os.WriteFile(filepath.Join(forge, digit), []byte(digit), 0600); err != nil {
			t.Fatal(err)
		}
		cfg.Run = func(env []string, name string, args ...string) ([]byte, error) {
			if slices.Contains(args, "create") {
				args = append(args, "--start-time", stamp+" UTC")
			}
			return mustRunKopia(t, env, name, args...), nil
		}
		req := BackupRequest{Source: SourceOneDevState, Policy: contract.PolicyStandard, Point: strings.Repeat(digit, 32), Destinations: dests}
		result := captureInto(cfg, env, DestinationMnemosyneSFTP, req, source)
		if result.Outcome != statusSucceeded {
			t.Fatal(result.Message)
		}
		return result.Snapshot
	}
	daily := capture("2026-10-31 00:20:00", "1", Destinations)
	capture("2026-10-31 18:20:00", "2", Destinations[:1])
	next := capture("2026-11-01 00:20:00", "3", Destinations)
	frequent := capture("2026-11-01 06:20:00", "4", Destinations[:1])
	wanted := map[string]string{daily: forge, next: forge, frequent: forge + "-frequent"}
	for _, snap := range listKopiaSnapshots(t, env, bin, config) {
		if snap.Source.Path != wanted[snap.ID] {
			t.Fatalf("unexpected retained snapshot %+v", snap)
		}
		delete(wanted, snap.ID)
	}
	if len(wanted) != 0 {
		t.Fatalf("missing retained snapshots %v", wanted)
	}
	for _, digit := range []string{"1", "4"} {
		snap, err := snapshotByPoint(cfg, env, config, BackupRequest{Source: SourceOneDevState, Point: strings.Repeat(digit, 32)})
		if err != nil || snap.ID == "" {
			t.Fatalf("lookup %s: %v", digit, err)
		}
		restored := filepath.Join(root, "restore-"+digit)
		mustRunKopia(t, env, bin, "--config-file", config, "restore", snap.RootEntry.ObjectID, restored)
		if _, err := os.Stat(filepath.Join(restored, digit)); err != nil {
			t.Fatal(err)
		}
		if _, err := os.Stat(filepath.Join(restored, "site", "index", "excluded")); !os.IsNotExist(err) {
			t.Fatal("OneDev index was included")
		}
	}
}
