// Package store owns the control plane's durable SQLite state.
package store

import (
	"context"
	"database/sql"
	"embed"
	"errors"
	"fmt"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"

	"modernc.org/sqlite"
	sqlite3 "modernc.org/sqlite/lib"
)

//go:embed migrations/*.sql
var migrations embed.FS

// Store is the SQLite database in WAL mode.
type Store struct {
	db *sql.DB
}

const lockWait = 5 * time.Second

// Open opens or creates the database at path and applies pending migrations.
func Open(path string) (*Store, error) {
	// Reserve the writer before reading. A deferred WAL snapshot invalidated
	// by a concurrent CLI/server commit cannot be upgraded by waiting.
	dsn := fmt.Sprintf("file:%s?_pragma=busy_timeout(%d)&_pragma=journal_mode(WAL)&_pragma=foreign_keys(1)&_txlock=immediate",
		filepath.Clean(path), lockWait.Milliseconds())
	if testing.Testing() {
		// A test database never has to survive a power cut, and waiting for
		// the disk took most of the suite's time on the CI workers.
		dsn += "&_pragma=synchronous(OFF)"
	}
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, err
	}
	// One writer at a time keeps mutations serialized without a second lock.
	db.SetMaxOpenConns(1)
	store := &Store{db: db}
	// SQLite reports busy at once, without its busy timeout, when two processes
	// switch a new database to WAL together.
	deadline := time.Now().Add(lockWait)
	for {
		err = store.migrate()
		if err == nil {
			return store, nil
		}
		if _, busy := SQLiteDiagnostic(err); !busy || time.Now().After(deadline) {
			db.Close()
			return nil, err
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// Close releases the database handle.
func (s *Store) Close() error { return s.db.Close() }

// Read-only snapshots can still run beside another process's writer.
func (s *Store) beginRead() (*sql.Tx, error) {
	return s.db.BeginTx(context.Background(), &sql.TxOptions{ReadOnly: true})
}

// SQLiteDiagnostic reports a static code description and whether the store
// was busy, without including SQL, arguments or the driver's error text.
func SQLiteDiagnostic(err error) (string, bool) {
	var dbErr *sqlite.Error
	if !errors.As(err, &dbErr) {
		return "", false
	}
	code := dbErr.Code()
	primary := code & 0xff
	if primary == sqlite3.SQLITE_BUSY {
		return fmt.Sprintf("control-plane database busy (SQLite %d, lock wait limit %s)", code, lockWait), true
	}
	return fmt.Sprintf("SQLite %d (%s)", code, sqlite.ErrorCodeString[primary]), false
}

// migrationFile is one embedded migration and the version its filename claims.
type migrationFile struct {
	version int
	name    string
}

// migrationPlan orders the embedded migrations by the numeric prefix of their
// filenames and proves the set is a complete 1..N sequence with exactly one
// file per version. Deriving the version from the name rather than from the
// listing position is what keeps a renamed or concurrently added migration
// from silently shifting every later version.
func migrationPlan(names []string) ([]migrationFile, error) {
	files := make([]migrationFile, 0, len(names))
	claimed := make(map[int]string, len(names))
	for _, name := range names {
		prefix, _, found := strings.Cut(name, "_")
		if !found {
			return nil, fmt.Errorf("migration %s: filename has no NNN_ version prefix", name)
		}
		if len(prefix) != 3 || strings.Trim(prefix, "0123456789") != "" {
			return nil, fmt.Errorf("migration %s: version prefix %q is not exactly three decimal digits", name, prefix)
		}
		version, err := strconv.Atoi(prefix)
		if err != nil || version < 1 {
			return nil, fmt.Errorf("migration %s: version prefix %q is not a positive version", name, prefix)
		}
		if other, taken := claimed[version]; taken {
			return nil, fmt.Errorf("migrations %s and %s both claim version %d", other, name, version)
		}
		claimed[version] = name
		files = append(files, migrationFile{version: version, name: name})
	}
	sort.Slice(files, func(a, b int) bool { return files[a].version < files[b].version })
	for index, file := range files {
		if file.version != index+1 {
			return nil, fmt.Errorf("migration version %d is missing: %s follows %d earlier migrations",
				index+1, file.name, index)
		}
	}
	return files, nil
}

func embeddedMigrations() ([]migrationFile, error) {
	entries, err := migrations.ReadDir("migrations")
	if err != nil {
		return nil, err
	}
	names := make([]string, 0, len(entries))
	for _, entry := range entries {
		names = append(names, entry.Name())
	}
	return migrationPlan(names)
}

// pendingMigrations lists the migrations the database still lacks, and refuses
// a database written by a newer release.
func pendingMigrations(db interface {
	Query(query string, args ...any) (*sql.Rows, error)
}, files []migrationFile) ([]migrationFile, error) {
	rows, err := db.Query(`SELECT version FROM schema_migrations`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	applied := map[int]bool{}
	for rows.Next() {
		var version int
		if err := rows.Scan(&version); err != nil {
			return nil, err
		}
		applied[version] = true
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	unknown := make([]int, 0)
	for version := range applied {
		if version < 1 || version > len(files) {
			unknown = append(unknown, version)
		}
	}
	if len(unknown) > 0 {
		sort.Ints(unknown)
		return nil, fmt.Errorf("database has migration versions %v applied, but the embedded schema only defines versions 1..%d",
			unknown, len(files))
	}
	pending := make([]migrationFile, 0, len(files))
	for _, file := range files {
		if !applied[file.version] {
			pending = append(pending, file)
		}
	}
	return pending, nil
}

func (s *Store) migrate() error {
	if _, err := s.db.Exec(`CREATE TABLE IF NOT EXISTS schema_migrations (
        version INTEGER PRIMARY KEY,
        applied_at TEXT NOT NULL
    )`); err != nil {
		return err
	}
	files, err := embeddedMigrations()
	if err != nil {
		return err
	}
	pending, err := pendingMigrations(s.db, files)
	if err != nil || len(pending) == 0 {
		return err
	}
	// One commit covers every pending migration: a new database waits for the
	// disk once instead of once per migration, and a failed upgrade leaves the
	// schema of the release that was running.
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	// Another process may have migrated while this one waited for the writer,
	// as when the CLI runs right after the server's first start.
	if pending, err = pendingMigrations(tx, files); err != nil {
		return err
	}
	for _, file := range pending {
		statements, err := migrations.ReadFile("migrations/" + file.name)
		if err != nil {
			return err
		}
		if _, err := tx.Exec(string(statements)); err != nil {
			return fmt.Errorf("migration %s: %w", file.name, err)
		}
		if _, err := tx.Exec(`INSERT INTO schema_migrations (version, applied_at) VALUES (?, ?)`,
			file.version, time.Now().UTC().Format(time.RFC3339)); err != nil {
			return err
		}
	}
	return tx.Commit()
}
