package target

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Catches: ordinary cleanup deletes active held recovery, changed/manual
// files, another destination or recent scratch instead of only old owned trees.
func TestBackupScratchCleanupPreservesRecoveryAndUnownedFiles(t *testing.T) {
	for _, scenario := range []string{"old", "held", "young", "changed", "unreceipted", "unusable-receipt"} {
		t.Run(scenario, func(t *testing.T) {
			cfg, request, _ := readbackFixture(t)
			result := brokerReadback(t, cfg, request)
			if result.Outcome != statusSucceeded {
				t.Fatal(result)
			}
			path, _ := scratchPath(cfg.ScratchRoot, request.Destination, request.Point)
			protected := filepath.Join(cfg.ScratchRoot, DestinationMnemosyneB2, "manual", "keep")
			if err := os.MkdirAll(filepath.Dir(protected), 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(protected, []byte("outside owned leaf"), 0o600); err != nil {
				t.Fatal(err)
			}
			completed, _ := time.Parse(time.RFC3339, result.CompletedAt)
			cfg.Now = func() time.Time { return completed.Add(49 * time.Hour) }
			wantState, wantTree := "removed", false
			switch scenario {
			case "held":
				if _, err := MaintainBackupScratch(cfg, "hold", request.Destination, request.Point); err != nil {
					t.Fatal(err)
				}
				wantState, wantTree = "held", true
			case "young":
				cfg.Now = func() time.Time { return completed.Add(47 * time.Hour) }
				wantState, wantTree = "retained", true
			case "changed":
				if err := os.WriteFile(filepath.Join(path, "manually-placed"), []byte("keep this"), 0o600); err != nil {
					t.Fatal(err)
				}
				wantState, wantTree = "changed-tree", true
			case "unreceipted":
				if err := os.Remove(readbackReceiptPath(cfg, request.Destination, request.Point)); err != nil {
					t.Fatal(err)
				}
				wantState, wantTree = "", true
			case "unusable-receipt":
				if err := os.WriteFile(readbackReceiptPath(cfg, request.Destination, request.Point), []byte("invalid receipt"), 0o600); err != nil {
					t.Fatal(err)
				}
				wantState, wantTree = "unusable-receipt", true
			}
			rows, err := MaintainBackupScratch(cfg, "cleanup", "", "")
			if err != nil {
				t.Fatal(err)
			}
			if wantState == "" {
				if len(rows) != 0 {
					t.Fatal(rows)
				}
			} else if len(rows) != 1 || rows[0].State != wantState {
				t.Fatal(rows)
			}
			_, err = os.Stat(path)
			if wantTree != (err == nil) {
				t.Fatalf("wrong tree retention: %v", err)
			}
			if _, err := os.Stat(protected); err != nil {
				t.Fatalf("unrelated destination was touched: %v", err)
			}
		})
	}
}

// Catches: a tree whose receipt predates content-free fingerprints is never
// reclaimed, or is reclaimed after its contents changed.
func TestBackupScratchReclaimsTreesWithContentReceipts(t *testing.T) {
	for _, changed := range []bool{false, true} {
		cfg, request, _ := readbackFixture(t)
		result := brokerReadback(t, cfg, request)
		if result.Outcome != statusSucceeded {
			t.Fatal(result)
		}
		path, _ := scratchPath(cfg.ScratchRoot, request.Destination, request.Point)
		digest, err := fingerprintReadbackTree(t.Context(), path, true)
		if err != nil {
			t.Fatal(err)
		}
		if err := writeReadbackReceipt(cfg, readbackReceipt{Request: request, Result: result, TreeSHA256: digest}); err != nil {
			t.Fatal(err)
		}
		want := "removed"
		if changed {
			want = "changed-tree"
			state := filepath.Join(path, "state")
			info, err := os.Stat(state)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(state, []byte("modified state"), 0o600); err != nil {
				t.Fatal(err)
			}
			if err := os.Chtimes(state, info.ModTime(), info.ModTime()); err != nil {
				t.Fatal(err)
			}
		}
		completed, _ := time.Parse(time.RFC3339, result.CompletedAt)
		cfg.Now = func() time.Time { return completed.Add(49 * time.Hour) }
		rows, err := MaintainBackupScratch(cfg, "cleanup", "", "")
		if err != nil || len(rows) != 1 || rows[0].State != want {
			t.Fatalf("cleanup = %+v %v, want %s", rows, err, want)
		}
	}
}

// Catches: a held tree is cleared by another readback, release never allows
// reclamation, or a deleted tree's historical receipt reports new success.
func TestBackupScratchReleaseAndDeliberateReproduction(t *testing.T) {
	cfg, request, restores := readbackFixture(t)
	first := brokerReadback(t, cfg, request)
	if _, err := MaintainBackupScratch(cfg, "hold", request.Destination, request.Point); err != nil {
		t.Fatal(err)
	}
	other := request
	other.Operation = strings.Repeat("c", 32)
	if result := brokerReadback(t, cfg, other); result.Outcome != statusSucceeded || *restores != 1 {
		t.Fatal(result)
	}
	// A second consumer that believed it held the tree would release it here.
	if _, err := MaintainBackupScratch(cfg, "hold", request.Destination, request.Point); err == nil {
		t.Fatal("a held tree was handed to a second consumer")
	}
	receipt, _, err := readReadbackReceipt(cfg, request.Destination, request.Point)
	if err != nil || !receipt.Held {
		t.Fatalf("readback dropped the hold: %+v %v", receipt, err)
	}
	if _, err := MaintainBackupScratch(cfg, "release", request.Destination, request.Point); err != nil {
		t.Fatal(err)
	}
	completed, _ := time.Parse(time.RFC3339, first.CompletedAt)
	cfg.Now = func() time.Time { return completed.Add(49 * time.Hour) }
	rows, err := MaintainBackupScratch(cfg, "cleanup", "", "")
	if err != nil || len(rows) != 1 || rows[0].State != "removed" {
		t.Fatalf("released tree was retained: %+v %v", rows, err)
	}
	cfg.Now = time.Now
	if result := brokerReadback(t, cfg, other); result.Outcome != statusFailed || *restores != 1 {
		t.Fatalf("absent tree claimed reproduction: %+v", result)
	}
	other.Operation = strings.Repeat("d", 32)
	if result := brokerReadback(t, cfg, other); result.Outcome != statusSucceeded || *restores != 2 {
		t.Fatalf("deliberate fresh readback did not reproduce: %+v", result)
	}
}

// Catches: maintenance races an active read-back, waits for an unrelated
// capture, or follows a restored symlink into a live/unrelated directory while
// deleting completed owned scratch.
func TestBackupScratchSharesReadbackLockAndDoesNotFollowSymlinks(t *testing.T) {
	cfg, request, _ := readbackFixture(t)
	live := filepath.Join(filepath.Dir(cfg.ScratchRoot), "live", "keep")
	if err := os.MkdirAll(filepath.Dir(live), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(live, []byte("live data"), 0o600); err != nil {
		t.Fatal(err)
	}
	run := cfg.Run
	cfg.Run = func(env []string, name string, args ...string) ([]byte, error) {
		out, err := run(env, name, args...)
		if err == nil && args[2] == "restore" {
			err = os.Symlink(filepath.Dir(live), filepath.Join(args[len(args)-1], "linked-live"))
		}
		return out, err
	}
	result := brokerReadback(t, cfg, request)
	if result.Outcome != statusSucceeded {
		t.Fatal(result)
	}
	completed, _ := time.Parse(time.RFC3339, result.CompletedAt)
	cfg.Now = func() time.Time { return completed.Add(49 * time.Hour) }
	capturing, err := lockBroker(cfg.LockPath)
	if err != nil {
		t.Fatal(err)
	}
	defer capturing()
	release, err := lockBroker(readbackLock(cfg.LockPath))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := MaintainBackupScratch(cfg, "cleanup", "", ""); err == nil {
		t.Fatal("cleanup bypassed an active read-back")
	}
	release()
	rows, err := MaintainBackupScratch(cfg, "cleanup", "", "")
	if err != nil || len(rows) != 1 || rows[0].State != "removed" {
		t.Fatalf("cleanup failed: %+v %v", rows, err)
	}
	if contents, err := os.ReadFile(live); err != nil || string(contents) != "live data" {
		t.Fatalf("cleanup followed a live symlink: %v", err)
	}
}
