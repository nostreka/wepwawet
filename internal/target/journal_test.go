package target_test

import (
	"database/sql"
	"os"
	"path/filepath"
	"testing"

	"github.com/nostreka/wepwawet/internal/target"
)

// Catches: a redelivered proof.marker creating a second marker or running the
// typed operation twice after a daemon or server restart.
func TestJournalDedup(t *testing.T) {
	dir := t.TempDir()
	journal, err := target.OpenJournal(filepath.Join(dir, "journal.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer journal.Close()

	first, done, err := journal.Receive("op1", "execute", target.OpMarker)
	if err != nil || done || first.Status != "running" {
		t.Fatalf("first receive: %+v done=%v err=%v", first, done, err)
	}
	status, result, err := target.Execute(dir, target.OpMarker, "op1", "")
	if err != nil || status != "succeeded" {
		t.Fatalf("execute: %s %s %v", status, result, err)
	}
	if err := journal.Finish("op1", "execute", status, result); err != nil {
		t.Fatal(err)
	}

	second, done, err := journal.Receive("op1", "execute", target.OpMarker)
	if err != nil || !done || second.Result != result {
		t.Fatalf("redelivery did not return the stored result: %+v done=%v err=%v", second, done, err)
	}
	if _, _, err := target.Execute(dir, target.OpMarker, "op1", ""); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(filepath.Join(dir, "proof.marker"))
	if err != nil {
		t.Fatal(err)
	}
	if string(raw) != "op1\n" {
		t.Fatalf("marker effect count changed: %q", raw)
	}
}

// Catches: a daemon interruption after migration 7 creates its handoff table
// but before it records the version, leaving every later OpenJournal attempt
// stuck on "table already exists" and requiring direct SQLite repair.
func TestJournalMigrationSevenResumesAfterTableCreation(t *testing.T) {
	path := filepath.Join(t.TempDir(), "journal.db")
	journal, err := target.OpenJournal(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := journal.Close(); err != nil {
		t.Fatal(err)
	}

	db, err := sql.Open("sqlite", "file:"+filepath.Clean(path))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`DELETE FROM schema_migrations WHERE version = 7`); err != nil {
		db.Close()
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}

	journal, err = target.OpenJournal(path)
	if err != nil {
		t.Fatalf("partial migration did not converge: %v", err)
	}
	defer journal.Close()
	handoff := target.IssuerCredentialHandoff{
		Binding:    "memory\x1fjamie\x1fapplication_database\x1fapi",
		Generation: 2,
		LeaseID:    "database/creds/w-role/lease-2",
		Role:       "w-role",
	}
	if err := journal.RecordIssuerCredentialHandoff(handoff); err != nil {
		t.Fatalf("recovered handoff table is unusable: %v", err)
	}
	handoffs, err := journal.IssuerCredentialHandoffs()
	if err != nil || len(handoffs) != 1 || handoffs[0].LeaseID != handoff.LeaseID {
		t.Fatalf("recovered handoffs = %+v err=%v", handoffs, err)
	}
}

// Catches: an interruption after a local migration changes the schema but
// before its version marker is stored leaving the journal unable to reopen.
func TestJournalMigrationRollsBackSchemaWhenVersionMarkerFails(t *testing.T) {
	path := filepath.Join(t.TempDir(), "journal.db")
	db, err := sql.Open("sqlite", "file:"+filepath.Clean(path))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`CREATE TABLE schema_migrations (
        version INTEGER PRIMARY KEY,
        applied_at TEXT NOT NULL,
        CHECK (version != 1)
    )`); err != nil {
		db.Close()
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}

	if journal, err := target.OpenJournal(path); err == nil {
		journal.Close()
		t.Fatal("migration unexpectedly succeeded")
	}
	db, err = sql.Open("sqlite", "file:"+filepath.Clean(path))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	var steps int
	if err := db.QueryRow(`SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = 'steps'`).Scan(&steps); err != nil {
		t.Fatal(err)
	}
	if steps != 0 {
		t.Fatal("migration schema survived without its version marker")
	}
}

// Catches: a step whose effects cannot be repeated being claimed again by the
// process that takes over after an interruption.
func TestJournalStartOnceSurvivesReopen(t *testing.T) {
	path := filepath.Join(t.TempDir(), "journal.db")
	journal, err := target.OpenJournal(path)
	if err != nil {
		t.Fatal(err)
	}
	if first, err := journal.StartOnce("op1", "execute"); err != nil || first {
		t.Fatalf("a step that was never received was claimed: %v, %v", first, err)
	}
	if _, _, err := journal.Receive("op1", "execute", "infra.run"); err != nil {
		t.Fatal(err)
	}
	if first, err := journal.StartOnce("op1", "execute"); err != nil || !first {
		t.Fatalf("first claim = %v, %v", first, err)
	}
	if err := journal.Close(); err != nil {
		t.Fatal(err)
	}
	if journal, err = target.OpenJournal(path); err != nil {
		t.Fatal(err)
	}
	defer journal.Close()
	if _, done, err := journal.Receive("op1", "execute", "infra.run"); err != nil || done {
		t.Fatalf("interrupted step: done=%v err=%v", done, err)
	}
	if first, err := journal.StartOnce("op1", "execute"); err != nil || first {
		t.Fatalf("claim after reopen = %v, %v", first, err)
	}
}
