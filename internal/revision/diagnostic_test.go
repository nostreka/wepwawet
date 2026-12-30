package revision

import (
	"database/sql"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
)

// Catches a lost preflight stage or a leaked underlying error in plan and API diagnostics.
func TestOperatorDiagnostic(t *testing.T) {
	db, err := sql.Open("sqlite", "file:"+filepath.Join(t.TempDir(), "conflict.db")+"?_pragma=journal_mode(WAL)")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.Exec("CREATE TABLE state (v INTEGER)"); err != nil {
		t.Fatal(err)
	}
	tx, err := db.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	var count int
	if err := tx.QueryRow("SELECT count(*) FROM state").Scan(&count); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec("INSERT INTO state VALUES (1)"); err != nil {
		t.Fatal(err)
	}
	_, conflict := tx.Exec("INSERT INTO state VALUES (2)")
	for stage, sample := range map[string]struct {
		cause error
		want  string
	}{
		"store preflight":             {fmt.Errorf("private-value: %w", conflict), "SQLite 517"},
		"load live status for impact": {errors.New("private-value"), "internal failure"},
	} {
		failure := internalFailure(stage, sample.cause)
		msg := failure.OperatorMessage()
		if !strings.Contains(msg, stage) || !strings.Contains(msg, sample.want) ||
			strings.Contains(msg, "private-value") || failure.Error() != "internal error" {
			t.Fatalf("unexpected operator/API diagnostics for %s", stage)
		}
	}
}
