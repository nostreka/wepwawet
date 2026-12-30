package store

import (
	"errors"
	"path/filepath"
	"testing"
	"time"
)

// Catches a CLI write invalidating a server transaction's snapshot between admission and update.
func TestConcurrentControlPlaneWrites(t *testing.T) {
	path := filepath.Join(t.TempDir(), "control.db")
	server, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	if err := server.CreateTarget("alder", []string{"compose"}); err != nil {
		t.Fatal(err)
	}
	cli, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer cli.Close()
	tx, err := server.db.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	var id string
	if err := tx.QueryRow("SELECT id FROM targets").Scan(&id); err != nil {
		t.Fatal(err)
	}
	if _, err := cli.RunningStep(id); !errors.Is(err, ErrNotFound) {
		t.Fatalf("read-only snapshot during write admission: %v", err)
	}
	queued := make(chan error, 1)
	go func() {
		_, err := cli.QueueOperation(id, "proof.marker")
		queued <- err
	}()
	select {
	case err := <-queued:
		t.Fatalf("CLI writer bypassed the server transaction: %v", err)
	case <-time.After(50 * time.Millisecond):
	}
	if _, err := tx.Exec("UPDATE targets SET created_at = ? WHERE id = ?", now(), id); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	if err := <-queued; err != nil {
		t.Fatal(err)
	}
}
