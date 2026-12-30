// Package target is the outbound daemon, local journal and typed proof operations.
package target

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	_ "modernc.org/sqlite"
)

const (
	statusRunning   = "running"
	statusSucceeded = "succeeded"
	statusFailed    = "failed"
)

// Terminal statuses a separately enrolled executor reports through the same
// journal and result protocol.
const (
	StatusSucceeded = statusSucceeded
	StatusFailed    = statusFailed
)

// EncodeResult renders one value-free operation result.
func EncodeResult(v any) string { return encodeResult(v) }

// Record is the durable receipt of one delivered step.
type Record struct {
	OperationID string
	StepKey     string
	Type        string
	Status      string
	Result      string
}

// Journal is the target-local SQLite store used for at-most-once execution.
type Journal struct {
	db *sql.DB
}

// OpenJournal opens the WAL journal at path.
func OpenJournal(path string) (*Journal, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, err
	}
	dsn := fmt.Sprintf("file:%s?_pragma=journal_mode(WAL)&_pragma=busy_timeout(5000)&_pragma=foreign_keys(1)",
		filepath.Clean(path))
	if testing.Testing() {
		// As in the central store: tests do not need crash durability.
		dsn += "&_pragma=synchronous(OFF)"
	}
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	if _, err := db.Exec(`CREATE TABLE IF NOT EXISTS schema_migrations (
        version INTEGER PRIMARY KEY,
        applied_at TEXT NOT NULL
    )`); err != nil {
		db.Close()
		return nil, err
	}
	if err := applyJournalMigration(db, 1, `CREATE TABLE steps (
            operation_id TEXT NOT NULL,
            step_key TEXT NOT NULL,
            type TEXT NOT NULL,
            status TEXT NOT NULL CHECK (status IN ('running', 'succeeded', 'failed')),
            result TEXT,
            received_at TEXT NOT NULL,
            completed_at TEXT,
            PRIMARY KEY (operation_id, step_key)
        )`); err != nil {
		db.Close()
		return nil, err
	}
	if err := applyJournalMigration(db, 2, `CREATE TABLE allocations (
            unit_key TEXT PRIMARY KEY,
            host_port INTEGER NOT NULL UNIQUE,
            updated_at TEXT NOT NULL
        )`); err != nil {
		db.Close()
		return nil, err
	}
	// The schedule registry is the target's own copy of the applied policy
	// for units it activates; the outbox is the durable record of what it
	// actually ran. Both are value-free.
	if err := applyJournalMigration(db, 3,
		`CREATE TABLE backup_schedules (
                schedule_id     TEXT PRIMARY KEY,
                deployment      TEXT NOT NULL,
                unit            TEXT NOT NULL,
                backup_id       TEXT NOT NULL,
                volume          TEXT NOT NULL,
                policy          TEXT NOT NULL,
                consistency     TEXT NOT NULL,
                archive_calendar TEXT NOT NULL,
                archive_delay   TEXT NOT NULL,
                mirror_calendar TEXT NOT NULL,
                mirror_delay    TEXT NOT NULL,
                desired_sha     TEXT NOT NULL,
                active          INTEGER NOT NULL CHECK (active IN (0, 1)),
                -- The calendar event and the moment it is planned to run are
                -- two different times: the nominal identifies the event, the
                -- planned time is that nominal plus its one deterministic
                -- jitter. Claimed_* is the event currently being executed, so a
                -- crash between claim and completion resumes the same event.
                next_nominal_at    TEXT NOT NULL,
                next_planned_at    TEXT NOT NULL,
                claimed_nominal_at TEXT,
                claimed_planned_at TEXT,
                updated_at      TEXT NOT NULL
            )`,
		`CREATE TABLE backup_runs (
                run_id            TEXT PRIMARY KEY,
                schedule_id       TEXT NOT NULL,
                deployment        TEXT NOT NULL,
                unit              TEXT NOT NULL,
                backup_id         TEXT NOT NULL,
                volume            TEXT NOT NULL,
                policy            TEXT NOT NULL,
                consistency       TEXT NOT NULL,
                desired_sha       TEXT NOT NULL,
                nominal_at        TEXT NOT NULL,
                timing            TEXT NOT NULL CHECK (timing IN ('on-time', 'delayed')),
                started_at        TEXT NOT NULL,
                completed_at      TEXT NOT NULL,
                primary_outcome   TEXT NOT NULL CHECK (primary_outcome IN ('succeeded', 'failed')),
                primary_category  TEXT NOT NULL DEFAULT '',
                mirror_outcome    TEXT NOT NULL CHECK (mirror_outcome IN ('pending', 'succeeded', 'failed', 'not-run')),
                mirror_category   TEXT NOT NULL DEFAULT '',
                version           INTEGER NOT NULL,
                delivered_version INTEGER NOT NULL DEFAULT 0
            )`,
		`CREATE TABLE backup_mirror_state (
                policy      TEXT PRIMARY KEY,
                -- The policy's global mirror schedule lives here, not in process
                -- memory: a restart without any activation keeps the exact next
                -- event, and an unusable row refuses to run rather than looping.
                calendar    TEXT NOT NULL,
                delay       TEXT NOT NULL,
                active      INTEGER NOT NULL CHECK (active IN (0, 1)),
                cursor_at   TEXT NOT NULL,
                next_nominal_at    TEXT NOT NULL,
                next_planned_at    TEXT NOT NULL,
                claimed_nominal_at TEXT,
                claimed_planned_at TEXT,
                updated_at  TEXT NOT NULL
            )`); err != nil {
		db.Close()
		return nil, err
	}
	if err := applyJournalMigration(db, 4,
		`CREATE TABLE issuer_grants (
                identity      TEXT PRIMARY KEY,
                database_name TEXT NOT NULL,
                connection    TEXT NOT NULL,
                bootstrapped_at TEXT NOT NULL
            )`,
		`CREATE TABLE issuer_leases (
                binding       TEXT PRIMARY KEY,
                generation    INTEGER NOT NULL,
                lease_id      TEXT NOT NULL,
                role          TEXT NOT NULL,
                renewed_at    TEXT NOT NULL
            )`); err != nil {
		db.Close()
		return nil, err
	}
	// The logical database identity became the consumer's own — deployment,
	// unit and alias — and gained an explicit generation, so the grant-keyed
	// table it replaces cannot be carried forward: every row in it names an
	// identity that no longer exists. The same is true of the credential
	// keys, which are derived from that identity.
	if err := applyJournalMigration(db, 5,
		`DROP TABLE IF EXISTS issuer_grants`,
		`DELETE FROM issuer_leases`,
		`CREATE TABLE issuer_databases (
                identity         TEXT    NOT NULL,
                generation       INTEGER NOT NULL,
                database_name    TEXT    NOT NULL,
                connection       TEXT    NOT NULL,
                owner_role       TEXT    NOT NULL,
                management_role  TEXT    NOT NULL,
                mode             TEXT    NOT NULL,
                extensions       TEXT    NOT NULL DEFAULT '',
                -- created or reused, so an activation can report honestly
                -- whether it started this generation empty.
                origin           TEXT    NOT NULL,
                -- The provider container coordinates and the consumer's own
                -- attachment to it, so retirement, purge, a dump and a load can
                -- reach the database without a deployment bundle.
                provider_project TEXT    NOT NULL,
                provider_service TEXT    NOT NULL,
                grant_network    TEXT    NOT NULL DEFAULT '',
                provider_alias   TEXT    NOT NULL DEFAULT '',
                provider_port    INTEGER NOT NULL DEFAULT 0,
                bootstrapped_at  TEXT    NOT NULL,
                PRIMARY KEY (identity, generation)
            )`,
		`ALTER TABLE backup_schedules ADD COLUMN source_database TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE backup_runs ADD COLUMN source_database TEXT NOT NULL DEFAULT ''`); err != nil {
		db.Close()
		return nil, err
	}
	if err := applyJournalMigration(db, 6,
		`CREATE TABLE route_withdrawals (
                deployment TEXT NOT NULL,
                unit       TEXT NOT NULL,
                host       TEXT NOT NULL,
                PRIMARY KEY (deployment, unit, host)
            )`); err != nil {
		db.Close()
		return nil, err
	}
	if err := applyJournalMigration(db, 7,
		`CREATE TABLE IF NOT EXISTS issuer_lease_handoffs (
                binding    TEXT PRIMARY KEY,
                generation INTEGER NOT NULL,
                lease_id   TEXT NOT NULL,
                role       TEXT NOT NULL,
                phase      TEXT NOT NULL CHECK (phase IN ('pending', 'revoking')),
                updated_at TEXT NOT NULL
            )`); err != nil {
		db.Close()
		return nil, err
	}
	// The backend-neutral point model does not translate legacy archive
	// and mirror state. Activated standard coverage repopulates schedules;
	// completed application points remain authoritative in the control plane.
	if err := applyJournalMigration(db, 8,
		`DROP TABLE IF EXISTS backup_mirror_state`,
		`DROP TABLE IF EXISTS backup_runs`,
		`DROP TABLE IF EXISTS backup_schedules`,
		`CREATE TABLE backup_schedules (
                schedule_id       TEXT PRIMARY KEY,
                capture_name      TEXT NOT NULL,
                deployment        TEXT NOT NULL,
                unit              TEXT NOT NULL,
                backup_id         TEXT NOT NULL,
                volume            TEXT NOT NULL,
                source_database   TEXT NOT NULL DEFAULT '',
                policy            TEXT NOT NULL,
                consistency       TEXT NOT NULL,
                calendar          TEXT NOT NULL,
                delay             TEXT NOT NULL,
                destinations      TEXT NOT NULL,
                desired_sha       TEXT NOT NULL,
                active            INTEGER NOT NULL CHECK (active IN (0, 1)),
                next_nominal_at    TEXT NOT NULL,
                next_planned_at    TEXT NOT NULL,
                claimed_nominal_at TEXT,
                claimed_planned_at TEXT,
                updated_at         TEXT NOT NULL
            )`,
		`CREATE TABLE backup_runs (
                point_id          TEXT PRIMARY KEY,
                schedule_id       TEXT NOT NULL,
                capture_name      TEXT NOT NULL,
                deployment        TEXT NOT NULL,
                unit              TEXT NOT NULL,
                backup_id         TEXT NOT NULL,
                volume            TEXT NOT NULL,
                source_database   TEXT NOT NULL DEFAULT '',
                policy            TEXT NOT NULL,
                consistency       TEXT NOT NULL,
                desired_sha       TEXT NOT NULL,
                nominal_at        TEXT NOT NULL,
                timing            TEXT NOT NULL CHECK (timing IN ('on-time', 'delayed')),
                outcome           TEXT NOT NULL CHECK (outcome IN ('succeeded', 'failed')),
                category          TEXT NOT NULL DEFAULT '',
                message           TEXT NOT NULL DEFAULT '',
                started_at        TEXT NOT NULL,
                completed_at      TEXT NOT NULL,
                destinations      TEXT NOT NULL,
                delivered         INTEGER NOT NULL DEFAULT 0 CHECK (delivered IN (0, 1))
            )`); err != nil {
		db.Close()
		return nil, err
	}
	if err := applyJournalMigration(db, 9,
		`ALTER TABLE issuer_leases ADD COLUMN renewal_rejected INTEGER NOT NULL DEFAULT 0 CHECK (renewal_rejected IN (0, 1))`); err != nil {
		db.Close()
		return nil, err
	}
	// A database staging volume belongs to the point whose complete dump it
	// holds until that capture is terminal, so a capture resumed after a
	// restart never dumps again over a file its broker may still be reading.
	if err := applyJournalMigration(db, 10,
		`CREATE TABLE staged_dumps (
                staging_volume TEXT PRIMARY KEY,
                point_id       TEXT NOT NULL
            )`); err != nil {
		db.Close()
		return nil, err
	}
	// Set only for a step that must not run again after an interruption.
	if err := applyJournalMigration(db, 11,
		`ALTER TABLE steps ADD COLUMN started_at TEXT`); err != nil {
		db.Close()
		return nil, err
	}
	return &Journal{db: db}, nil
}

func applyJournalMigration(db *sql.DB, version int, statements ...string) error {
	tx, err := db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()

	var applied int
	if err := tx.QueryRow(`SELECT COUNT(*) FROM schema_migrations WHERE version = ?`, version).Scan(&applied); err != nil {
		return err
	}
	if applied != 0 {
		return nil
	}
	for _, statement := range statements {
		if _, err := tx.Exec(statement); err != nil {
			return err
		}
	}
	if _, err := tx.Exec(`INSERT INTO schema_migrations (version, applied_at) VALUES (?, datetime('now'))`, version); err != nil {
		return err
	}
	return tx.Commit()
}

// Close releases the journal.
func (j *Journal) Close() error { return j.db.Close() }

// Receive records that a step was delivered. A stored terminal result is
// returned without executing again.
func (j *Journal) Receive(operationID, stepKey, typ string) (Record, bool, error) {
	tx, err := j.db.Begin()
	if err != nil {
		return Record{}, false, err
	}
	defer tx.Rollback()

	var rec Record
	err = tx.QueryRow(`SELECT operation_id, step_key, type, status, COALESCE(result, '')
        FROM steps WHERE operation_id = ? AND step_key = ?`, operationID, stepKey).Scan(
		&rec.OperationID, &rec.StepKey, &rec.Type, &rec.Status, &rec.Result)
	switch {
	case err == nil:
		return rec, rec.Status == statusSucceeded || rec.Status == statusFailed, tx.Commit()
	case !errors.Is(err, sql.ErrNoRows):
		return Record{}, false, err
	}
	if _, err := tx.Exec(`INSERT INTO steps (operation_id, step_key, type, status, received_at)
        VALUES (?, ?, ?, ?, datetime('now'))`, operationID, stepKey, typ, statusRunning); err != nil {
		return Record{}, false, err
	}
	return Record{OperationID: operationID, StepKey: stepKey, Type: typ, Status: statusRunning}, false, tx.Commit()
}

// StartOnce durably claims the only execution of a received step whose effects
// cannot be repeated. It reports false when an earlier process already claimed
// it, whether or not that process finished.
func (j *Journal) StartOnce(operationID, stepKey string) (bool, error) {
	claimed, err := j.db.Exec(`UPDATE steps SET started_at = datetime('now')
        WHERE operation_id = ? AND step_key = ? AND status = ? AND started_at IS NULL`,
		operationID, stepKey, statusRunning)
	if err != nil {
		return false, err
	}
	rows, err := claimed.RowsAffected()
	return rows == 1, err
}

// ReadbackDeadline uses the first receipt of this operation, including after
// redelivery. No retry or target restart grants another extraction budget.
func (j *Journal) ReadbackDeadline(operationID string) (time.Time, error) {
	var received sql.NullString
	if err := j.db.QueryRow(`SELECT MIN(received_at) FROM steps
        WHERE operation_id = ? AND type = ?`, operationID, OpBackupReadback).Scan(&received); err != nil {
		return time.Time{}, err
	}
	if !received.Valid {
		return time.Time{}, errors.New("the read-back operation has no journal receipt")
	}
	stamp, err := time.Parse("2006-01-02 15:04:05", received.String)
	if err != nil {
		return time.Time{}, errors.New("the read-back journal timestamp is unusable")
	}
	return stamp.Add(brokerTimeout), nil
}

// HasOpenStep reports whether a mutating step is still running locally. The
// scheduler waits for it: one target runs one mutation at a time. A read-back
// mutates nothing the target runs, so it does not count.
func (j *Journal) HasOpenStep() (bool, error) {
	var open int
	err := j.db.QueryRow(`SELECT COUNT(*) FROM steps WHERE status = ? AND type <> ?`,
		statusRunning, OpBackupReadback).Scan(&open)
	return open > 0, err
}

// ComposeHealthExclusions reads the last completed lifecycle of each unit from
// the receipts used for redelivery. Retired units and host-application route
// directories are outside Compose health; host applications are observed by
// their user executor. Failed or unfinished steps cannot change this inventory.
func (j *Journal) ComposeHealthExclusions() (map[string]bool, error) {
	rows, err := j.db.Query(`SELECT type, json_extract(result, '$.deployment'),
        json_extract(result, '$.unit') FROM steps
        WHERE status = ? AND type IN (?, ?, ?, ?)
        ORDER BY completed_at DESC, rowid DESC`, statusSucceeded, OpActivate, OpRetire,
		OpHostRouteActivate, OpHostRouteRetire)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	excluded, seen := make(map[string]bool), make(map[string]bool)
	for rows.Next() {
		var typ string
		var deployment, unit sql.NullString
		if err := rows.Scan(&typ, &deployment, &unit); err != nil {
			return nil, err
		}
		// A historical receipt without an identity cannot exclude a unit.
		if !deployment.Valid || !unit.Valid || deployment.String == "" || unit.String == "" {
			continue
		}
		key := deployment.String + "/" + unit.String
		if seen[key] {
			continue
		}
		seen[key] = true
		if typ != OpActivate {
			excluded[key] = true
		}
	}
	return excluded, rows.Err()
}

// Finish stores the terminal result before the daemon acknowledges the server.
// The same write releases any database staging the operation's capture held.
func (j *Journal) Finish(operationID, stepKey, status, result string) error {
	tx, err := j.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.Exec(`UPDATE steps SET status = ?, result = ?, completed_at = datetime('now')
        WHERE operation_id = ? AND step_key = ?`, status, result, operationID, stepKey); err != nil {
		return err
	}
	if _, err := tx.Exec(`DELETE FROM staged_dumps WHERE point_id = ?`, operationID); err != nil {
		return err
	}
	return tx.Commit()
}

// stagedDump returns the point whose complete dump a database staging volume
// holds for a capture that has not reached its terminal result.
func (j *Journal) stagedDump(volume string) (string, error) {
	var point string
	err := j.db.QueryRow(`SELECT point_id FROM staged_dumps WHERE staging_volume = ?`, volume).Scan(&point)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	return point, err
}

// recordStagedDump makes a free staging volume's complete dump the given point's.
func (j *Journal) recordStagedDump(volume, point string) error {
	_, err := j.db.Exec(`INSERT INTO staged_dumps (staging_volume, point_id) VALUES (?, ?)`, volume, point)
	return err
}

// Get returns a previously allocated host port.
func (j *Journal) Get(key string) (int, bool, error) {
	var port int
	err := j.db.QueryRow(`SELECT host_port FROM allocations WHERE unit_key = ?`, key).Scan(&port)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, false, nil
	}
	return port, err == nil, err
}

// Has reports whether a host port is already allocated.
func (j *Journal) Has(port int) (bool, error) {
	var n int
	if err := j.db.QueryRow(`SELECT COUNT(*) FROM allocations WHERE host_port = ?`, port).Scan(&n); err != nil {
		return false, err
	}
	return n > 0, nil
}

// Keys returns every allocation key under one prefix, in key order. A
// validated deployment or unit identity is lowercase alphanumeric, so a prefix
// built from one carries no LIKE wildcard to escape.
func (j *Journal) Keys(prefix string) ([]string, error) {
	rows, err := j.db.Query(`SELECT unit_key FROM allocations WHERE unit_key LIKE ? || '%' ORDER BY unit_key`, prefix)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var keys []string
	for rows.Next() {
		var key string
		if err := rows.Scan(&key); err != nil {
			return nil, err
		}
		keys = append(keys, key)
	}
	return keys, rows.Err()
}

// Put records a stable host-port allocation.
func (j *Journal) Put(key string, port int) error {
	_, err := j.db.Exec(`INSERT INTO allocations (unit_key, host_port, updated_at) VALUES (?, ?, datetime('now'))`,
		key, port)
	return err
}

// Delete releases a retired unit's stable host-port allocation.
func (j *Journal) Delete(key string) error {
	_, err := j.db.Exec(`DELETE FROM allocations WHERE unit_key = ?`, key)
	return err
}

// Allocations returns every target loopback reservation with the ownership
// identity encoded in its stable key.
func (j *Journal) Allocations() ([]PortAllocation, error) {
	rows, err := j.db.Query(`SELECT unit_key, host_port FROM allocations ORDER BY host_port`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []PortAllocation
	for rows.Next() {
		var key string
		var allocation PortAllocation
		if err := rows.Scan(&key, &allocation.Port); err != nil {
			return nil, err
		}
		parts := strings.Split(key, "/")
		if len(parts) != 4 {
			return nil, fmt.Errorf("allocation key %q is malformed", key)
		}
		allocation.Deployment, allocation.Unit = parts[0], parts[1]
		allocation.Service, allocation.Endpoint = parts[2], parts[3]
		out = append(out, allocation)
	}
	return out, rows.Err()
}

func (j *Journal) recordRouteWithdrawals(deployment, unit string, hosts []string) error {
	for _, host := range hosts {
		if _, err := j.db.Exec(`INSERT INTO route_withdrawals (deployment, unit, host) VALUES (?, ?, ?)
            ON CONFLICT (deployment, unit, host) DO NOTHING`, deployment, unit, host); err != nil {
			return err
		}
	}
	return nil
}

func (j *Journal) routeWithdrawals(deployment, unit string) ([]string, error) {
	rows, err := j.db.Query(`SELECT host FROM route_withdrawals
        WHERE deployment = ? AND unit = ? ORDER BY host`, deployment, unit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var hosts []string
	for rows.Next() {
		var host string
		if err := rows.Scan(&host); err != nil {
			return nil, err
		}
		hosts = append(hosts, host)
	}
	return hosts, rows.Err()
}

func (j *Journal) acknowledgeRouteWithdrawals(deployment, unit string, hosts []string) error {
	for _, host := range hosts {
		if _, err := j.db.Exec(`DELETE FROM route_withdrawals
            WHERE deployment = ? AND unit = ? AND host = ?`, deployment, unit, host); err != nil {
			return err
		}
	}
	return nil
}

func encodeResult(v any) string {
	raw, err := json.Marshal(v)
	if err != nil {
		return `{"ok":false}`
	}
	return string(raw)
}
