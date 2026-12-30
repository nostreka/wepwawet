package cli

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"

	"github.com/nostreka/wepwawet/internal/target"
)

// Catches: the root-local cleanup command interprets a malformed selector
// as broad cleanup and removes another point or destination.
func TestBackupScratchRejectsAmbiguousCleanupSelectors(t *testing.T) {
	home := t.TempDir()
	cfg := target.BrokerConfig{ReceiptRoot: filepath.Join(home, "receipts"), ScratchRoot: filepath.Join(home, "recovery"), LockPath: filepath.Join(home, "lock")}
	for _, directory := range []string{cfg.ReceiptRoot, cfg.ScratchRoot} {
		if err := os.MkdirAll(directory, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	keep := filepath.Join(cfg.ScratchRoot, "manual")
	if err := os.WriteFile(keep, []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{{"cleanup", "--point", "arbitrary"}, {"cleanup", "--destination", "mnemosyne-sftp"}, {"cleanup", "unexpected"}, {"hold", "--point", "../manual", "--destination", "mnemosyne-sftp"}} {
		if err := backupScratch(args, &bytes.Buffer{}, cfg); err == nil {
			t.Fatalf("accepted %v", args)
		}
	}
	if err := backupScratch([]string{"cleanup"}, &bytes.Buffer{}, cfg); err != nil {
		t.Fatal(err)
	}
	if data, err := os.ReadFile(keep); err != nil || string(data) != "keep" {
		t.Fatalf("manual state was removed: %v", err)
	}
}
