package target

import (
	"database/sql"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/nostreka/wepwawet/internal/backuppolicy"
	"github.com/nostreka/wepwawet/internal/contract"
	_ "modernc.org/sqlite"
)

func TestVacuumSQLiteLiveWAL(t *testing.T) {
	dir := t.TempDir()
	srcDir := filepath.Join(dir, "src", "connect")
	if err := os.MkdirAll(srcDir, 0o700); err != nil {
		t.Fatal(err)
	}
	dbPath := filepath.Join(srcDir, "connect.sqlite")
	writer, err := sql.Open("sqlite", "file:"+dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer writer.Close()

	if _, err := writer.Exec(`
		PRAGMA journal_mode = WAL;
		PRAGMA wal_autocheckpoint = 0;
		CREATE TABLE items (id INTEGER PRIMARY KEY, val TEXT NOT NULL);
		INSERT INTO items VALUES (1, 'initial');
	`); err != nil {
		t.Fatal(err)
	}
	// Hold a WAL-only committed row while writer stays open and WAL is not checkpointed.
	if _, err := writer.Exec(`INSERT INTO items VALUES (2, 'in-wal-only')`); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(srcDir, "connect.lock"), nil, 0o600); err != nil {
		t.Fatal(err)
	}

	destDir := filepath.Join(dir, "staged")
	if err := os.MkdirAll(destDir, 0o700); err != nil {
		t.Fatal(err)
	}
	count, err := snapshotSQLiteTree(filepath.Join(dir, "src"), destDir)
	if err != nil {
		t.Fatalf("snapshotSQLiteTree failed: %v", err)
	}
	if count != 1 {
		t.Fatalf("expected 1 database, got %d", count)
	}

	// Transient files must be omitted.
	for _, transient := range []string{"connect.sqlite-wal", "connect.sqlite-shm", "connect.lock"} {
		if _, err := os.Stat(filepath.Join(destDir, "connect", transient)); !os.IsNotExist(err) {
			t.Fatalf("expected transient file %s to be omitted", transient)
		}
	}

	// Verify both rows (including the WAL-only row) are present in the standalone copy.
	snapDB, err := sql.Open("sqlite", "file:"+filepath.Join(destDir, "connect", "connect.sqlite")+"?mode=ro")
	if err != nil {
		t.Fatal(err)
	}
	defer snapDB.Close()

	var rows int
	if err := snapDB.QueryRow(`SELECT count(*) FROM items WHERE val IN ('initial', 'in-wal-only')`).Scan(&rows); err != nil {
		t.Fatal(err)
	}
	if rows != 2 {
		t.Fatalf("expected 2 rows in snapshot, got %d", rows)
	}
}

func TestShortSFTPPolicyValidationAndBrokerRequest(t *testing.T) {
	raw := []byte(`
revision: 3
authority: infrastructure/catalog/backup-policies.yml
policies:
  standard:
    kind: standard
    captures:
      frequent:
        schedule: "*-*-* 06,12,18:10:00 UTC"
        randomized_delay: 45m
        destinations: [mnemosyne-sftp]
      daily:
        schedule: "*-*-* 00:10:00 UTC"
        randomized_delay: 45m
        destinations: [mnemosyne-sftp, mnemosyne-b2]
    retention:
      mnemosyne-sftp:
        six_hourly: 28
        daily: 30
        monthly: 12
      mnemosyne-b2:
        six_hourly: 0
        daily: 30
        monthly: 0
  short-sftp:
    kind: short-sftp
    captures:
      frequent:
        schedule: "*-*-* 06,12,18:10:00 UTC"
        randomized_delay: 45m
        destinations: [mnemosyne-sftp]
      daily:
        schedule: "*-*-* 00:10:00 UTC"
        randomized_delay: 45m
        destinations: [mnemosyne-sftp]
    retention:
      mnemosyne-sftp:
        six_hourly: 28
        daily: 14
        monthly: 0
`)
	doc, err := backuppolicy.Parse(raw)
	if err != nil {
		t.Fatalf("expected valid catalog with short-sftp, got: %v", err)
	}
	if len(doc.Policies) != 2 {
		t.Fatalf("expected 2 policies, got %d", len(doc.Policies))
	}

	req := BackupRequest{
		Version:      backupProtocol,
		Action:       ActionCapture,
		Point:        strings.Repeat("a", 32),
		Kind:         KindManual,
		Deployment:   "nostreka-ai",
		Unit:         "shared",
		Backup:       "portal-devices",
		Volume:       "portal-devices",
		Policy:       contract.PolicyShortSFTP,
		Consistency:  contract.ConsistencySQLite,
		Destinations: []string{DestinationMnemosyneSFTP},
	}
	if err := req.Validate(); err != nil {
		t.Fatalf("expected valid short-sftp request, got: %v", err)
	}

	reqWithB2 := req
	reqWithB2.Destinations = []string{DestinationMnemosyneSFTP, DestinationMnemosyneB2}
	if err := reqWithB2.Validate(); err == nil {
		t.Fatalf("expected short-sftp request with B2 to be rejected")
	}

	var gotArgs []string
	cfg := BrokerConfig{
		KopiaBin: "/usr/local/bin/kopia",
		Run: func(_ []string, _ string, args ...string) ([]byte, error) {
			gotArgs = append([]string(nil), args...)
			return nil, nil
		},
	}
	if err := applyShortSFTPRetention(cfg, nil, "/etc/kopia/sftp.config", "/var/lib/wepwawet-broker/captures/application/nostreka-ai/shared/portal-devices/current"); err != nil {
		t.Fatalf("applyShortSFTPRetention failed: %v", err)
	}
	joined := strings.Join(gotArgs, " ")
	for _, want := range []string{"--keep-latest 28", "--keep-daily 14", "--keep-monthly 0"} {
		if !strings.Contains(joined, want) {
			t.Fatalf("expected %q in kopia policy args, got: %s", want, joined)
		}
	}
}
