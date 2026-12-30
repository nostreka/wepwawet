package target

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"time"

	"modernc.org/sqlite"
)

// seszatLedger is named like a lock, but the Connect listener also keeps the
// host sessions it issued there. A restored host needs them for revocation.
const seszatLedger = "seszat.json.lock"

const seszatTasks = "userdata/secrets/tet/tasks/tasks.db"

var seszatSocket = regexp.MustCompile(`^userdata/secrets/(tet/[a-f0-9]{16}|standalone-library-[a-f0-9]{12})\.sock$`)

var seszatAccountRE = regexp.MustCompile(`^[a-z_][a-z0-9_-]{0,31}$`)

func validSeszatAccount(name string) bool {
	return name != "root" && seszatAccountRE.MatchString(name)
}

// ParseSeszatUsers builds the root broker's fixed map from approved
// seszat-state* backup source identities to distinct local accounts.
// Requests never choose a local account; only accounts explicitly bound in
// root-owned broker configuration may run.
func ParseSeszatUsers(defaultUser, mapping string) (map[string]string, error) {
	users := map[string]string{}
	defaultUser = strings.TrimSpace(defaultUser)
	if defaultUser != "" {
		if !validSeszatAccount(defaultUser) {
			return nil, errors.New("invalid WEPWAWET_SESZAT_USER account")
		}
		users[SourceSeszatState] = defaultUser
	}
	mapping = strings.TrimSpace(mapping)
	if mapping != "" {
		seenSources := map[string]bool{}
		for _, raw := range strings.Split(mapping, ",") {
			entry := strings.TrimSpace(raw)
			source, account, ok := strings.Cut(entry, "=")
			source = strings.TrimSpace(source)
			account = strings.TrimSpace(account)
			if !ok || !IsSeszatStateSource(source) || !validSeszatAccount(account) {
				return nil, errors.New("invalid WEPWAWET_SESZAT_USERS entry")
			}
			if seenSources[source] {
				return nil, errors.New("duplicate source in WEPWAWET_SESZAT_USERS")
			}
			seenSources[source] = true
			if existing, ok := users[source]; ok && existing != account {
				return nil, errors.New("conflicting account for seszat-state")
			}
			users[source] = account
		}
	}
	if len(users) == 0 {
		return nil, nil
	}
	seenAccounts := map[string]bool{}
	for _, account := range users {
		if seenAccounts[account] {
			return nil, errors.New("duplicate local account in Seszat backup configuration")
		}
		seenAccounts[account] = true
	}
	return users, nil
}

// SeszatExporters returns the root broker's fixed per-source exporters. Any
// invalid or conflicting configuration fails closed so unapproved exports
// never run, while leaving unrelated broker sources unaffected.
func SeszatExporters(defaultUser, mapping string) map[string]func(string) error {
	users, err := ParseSeszatUsers(defaultUser, mapping)
	if err != nil || len(users) == 0 {
		return nil
	}
	exporters := make(map[string]func(string) error, len(users))
	for source, account := range users {
		exporters[source] = SeszatExporter(account)
	}
	return exporters
}

// Files in Spaces, attachments and keep are user documents even if their names
// end in .sqlite or .lock. Only interpret database files inside the application.
func seszatDatabaseArea(rel string) bool {
	switch filepath.Dir(rel) {
	case "userdata", "userdata/secrets", "userdata/secrets/tet":
		return true
	}
	return strings.HasPrefix(rel, "userdata/secrets/") && !strings.HasPrefix(rel, "userdata/secrets/tet/")
}

// SeszatExporter runs the reader as the configured owner, with no inherited
// groups, credentials or broker environment. Only its working directory is
// writable inside the broker's private tree.
func SeszatExporter(name string) func(string) error {
	if name == "" {
		return nil
	}
	return func(dir string) error {
		account, err := user.Lookup(name)
		if err != nil {
			return err
		}
		uid, uerr := strconv.Atoi(account.Uid)
		gid, gerr := strconv.Atoi(account.Gid)
		if uerr != nil || gerr != nil || uid <= 0 || gid <= 0 {
			return errors.New("invalid Seszat owner")
		}
		binary, err := os.Executable()
		if err != nil {
			return err
		}
		if err := os.Chown(dir, uid, gid); err != nil {
			return err
		}
		ctx, cancel := context.WithTimeout(context.Background(), stageCopyTimeout)
		defer cancel()
		cmd := exec.CommandContext(ctx, "/usr/bin/setpriv", "--reuid", account.Uid, "--regid", account.Gid, "--clear-groups", "--no-new-privs", binary, "backup-export-seszat")
		cmd.Dir = dir
		cmd.Env = []string{"HOME=" + account.HomeDir, "PATH=/usr/bin:/bin", "TMPDIR=/var/tmp"}
		return cmd.Run()
	}
}

// ExportSeszat is the unprivileged half of the broker. Its input is the
// current account's native installation, never a request-supplied path.
func ExportSeszat() error {
	owner, err := user.Current()
	if err != nil || os.Geteuid() == 0 || !filepath.IsAbs(owner.HomeDir) {
		return errors.New("a local Seszat owner is required")
	}
	if err := exportSeszatHome(owner.HomeDir, "."); err != nil {
		return errors.New("the Seszat owner export failed")
	}
	return nil
}

func exportSeszatHome(home, dest string) error {
	data := filepath.Join(home, ".local/share/nostreka/host/userdata")
	if err := validateBrokerRoot(data); err != nil {
		return err
	}
	if err := checkStagingSpace(data, dest); err != nil {
		return err
	}
	if err := os.Mkdir(filepath.Join(dest, "userdata"), 0700); err != nil {
		return err
	}
	for _, name := range []string{
		"state.sqlite", "environment-id", "secrets", "model-routing.sqlite",
		"settings.json", "settings-sync.json", "settings-sync-state.json", "keybindings.json",
		"local-owner.json", "oidc.json", "nostreka-account.json",
		"conversations", "attachments", "html-versions", "browser-artifacts", "themes",
	} {
		src := filepath.Join(data, name)
		if _, err := os.Lstat(src); os.IsNotExist(err) {
			continue
		} else if err != nil {
			return err
		}
		if err := copySeszatTree(src, dest, filepath.Join("userdata", name)); err != nil {
			return err
		}
	}
	keep := filepath.Join(home, "keep")
	if err := checkStagingSpace(keep, dest); err != nil {
		return err
	}
	return copySeszatTree(keep, dest, "keep")
}

// WalkDir never descends into links. Preserve them only below the real keep
// directory, without resolving their targets in either the home or the backup.
func keepSymlink(rel string, entry fs.DirEntry) bool {
	return entry.Type()&fs.ModeSymlink != 0 && strings.HasPrefix(rel, "keep/")
}

func copySeszatTree(src, dest, prefix string) error {
	return filepath.WalkDir(src, func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(src, path)
		if err != nil {
			return err
		}
		rel = filepath.Join(prefix, rel)
		dst := filepath.Join(dest, rel)
		if entry.IsDir() {
			return os.Mkdir(dst, 0700)
		}
		if keepSymlink(rel, entry) {
			target, err := os.Readlink(path)
			if err != nil {
				return err
			}
			return os.Symlink(target, dst)
		}
		if entry.Type()&fs.ModeSocket != 0 && seszatSocket.MatchString(rel) {
			return nil
		}
		if !entry.Type().IsRegular() {
			return errors.New("unsupported entry in Seszat backup")
		}
		switch rel {
		case "userdata/secrets/" + seszatLedger:
			return copySeszatLedger(path, dst)
		case seszatTasks:
			return copySeszatDatabase(path, dst)
		case seszatTasks + "-wal", seszatTasks + "-shm", seszatTasks + "-journal",
			"userdata/secrets/tet/lock", "userdata/secrets/tet/tasks-local.json",
			"userdata/secrets/tet/tet.log", "userdata/secrets/tet/tet.log.1",
			"userdata/secrets/tasks-bridge.json", "userdata/secrets/standalone-library.json",
			"userdata/secrets/connect.json.peer", "userdata/secrets/seszat.json.peer":
			return nil
		}
		databaseArea := seszatDatabaseArea(rel)
		if databaseArea && (isSQLiteTransient(entry.Name()) || strings.HasSuffix(entry.Name(), ".lock-journal")) {
			return nil
		}
		if databaseArea && strings.HasSuffix(entry.Name(), ".sqlite") {
			return copySeszatDatabase(path, dst)
		}
		return copyRegularFile(path, dst)
	})
}

// The online backup API includes committed WAL pages and preserves page
// layout for deduplication. SQLite needs an absolute, traversable path, so
// finish each database in PrivateTmp before copying into the inherited cwd.
func copySeszatDatabase(path, dest string) error {
	tmp, err := os.MkdirTemp("", "seszat-db-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmp)
	scratch := filepath.Join(tmp, "snapshot.sqlite")
	db, err := sql.Open("sqlite", "file:"+escapeSQLiteURI(path)+"?mode=ro&_pragma=busy_timeout(5000)")
	if err != nil {
		return err
	}
	defer db.Close()
	conn, err := db.Conn(context.Background())
	if err != nil {
		return err
	}
	defer conn.Close()
	err = conn.Raw(func(driver any) error {
		b, err := driver.(interface {
			NewBackup(string) (*sqlite.Backup, error)
		}).NewBackup(scratch)
		if err != nil {
			return err
		}
		_, err = b.Step(-1)
		return errors.Join(err, b.Finish())
	})
	if err != nil {
		return err
	}
	// The private temporary file and the retained point can share a disk.
	if err := checkStagingSpace(scratch, filepath.Dir(dest)); err != nil {
		return err
	}
	return copyRegularFile(scratch, dest)
}

// The listener holds the ledger with locking_mode=EXCLUSIVE, so SQLite cannot
// read it in place. Recover a private copy of the file and its rollback
// journal, then store only the standalone result.
func copySeszatLedger(path, dest string) error {
	main, journal, err := readStableLedger(path, readLedgerFile)
	if err != nil {
		return err
	}
	tmp, err := os.MkdirTemp("", "seszat-db-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmp)
	scratch := filepath.Join(tmp, "ledger.sqlite")
	if err := os.WriteFile(scratch, main, 0600); err != nil {
		return err
	}
	if len(journal) > 0 {
		if err := os.WriteFile(scratch+"-journal", journal, 0600); err != nil {
			return err
		}
	}
	db, err := sql.Open("sqlite", "file:"+escapeSQLiteURI(scratch)+"?mode=rw")
	if err != nil {
		return err
	}
	defer db.Close()
	// The first read rolls back an unfinished transaction.
	if err := checkSeszatDatabase(db); err != nil {
		return err
	}
	// The listener takes its lock before it creates the table.
	if info, err := os.Stat(scratch); err != nil || info.Size() == 0 {
		return err
	}
	if err := checkSeszatSessions(db); err != nil {
		return err
	}
	if err := db.Close(); err != nil {
		return err
	}
	return copyRegularFile(scratch, dest)
}

// readStableLedger returns the file and journal as they were at one instant.
// Interleaving two equal reads of each proves that neither changed between
// the end of the first file read and the start of the second journal read.
func readStableLedger(path string, read func(string) ([]byte, error)) (main, journal []byte, err error) {
	for attempt := range 10 {
		if attempt > 0 {
			time.Sleep(100 * time.Millisecond)
		}
		var reads [4][]byte
		for i, name := range []string{path + "-journal", path, path + "-journal", path} {
			reads[i], err = read(name)
			if err != nil && (name == path || !os.IsNotExist(err)) {
				return nil, nil, err
			}
		}
		if bytes.Equal(reads[0], reads[2]) && bytes.Equal(reads[1], reads[3]) {
			return reads[1], reads[0], nil
		}
	}
	return nil, nil, errors.New("the Connect session ledger kept changing")
}

func readLedgerFile(path string) ([]byte, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	if info, err := f.Stat(); err != nil || !info.Mode().IsRegular() {
		return nil, errors.New("unsupported entry in Seszat backup")
	}
	return io.ReadAll(f)
}

func checkSeszatDatabase(db *sql.DB) error {
	var result string
	if err := db.QueryRow("PRAGMA integrity_check").Scan(&result); err != nil || result != "ok" {
		return errors.New("invalid database")
	}
	return nil
}

func checkSeszatSessions(db *sql.DB) error {
	var tags, routes int
	if err := db.QueryRow("SELECT count(tag), count(route) FROM sessions").Scan(&tags, &routes); err != nil {
		return errors.New("invalid Connect session ledger")
	}
	return nil
}

func checkSeszatTree(root string) error {
	required := []string{"userdata/state.sqlite", "userdata/environment-id"}
	const secrets = "userdata/secrets/"
	binding := secrets + "seszat.json"
	if _, err := os.Lstat(filepath.Join(root, secrets, "tet")); err == nil {
		required = append(required, secrets+"tet/config.json", secrets+"tet/tet.sqlite", seszatTasks)
		if _, err := os.Lstat(filepath.Join(root, binding)); os.IsNotExist(err) {
			binding = secrets + "connect.json"
		} else {
			// A migrated home has a separate contact binding alongside its original agent.
			required = append(required, secrets+"tet/connect.json", secrets+"tet/connect.json.fleet.sqlite")
		}
		required = append(required, binding+".fleet.sqlite")
	} else if !os.IsNotExist(err) {
		return errors.New("cannot inspect the Tet recovery set")
	}
	for _, file := range append(required, binding) {
		path, err := regularFileWithin(root, file)
		if err != nil {
			return errors.New("the Seszat recovery set is incomplete")
		}
		if info, err := os.Stat(path); err != nil || info.Size() == 0 {
			return errors.New("a required Seszat file is empty")
		}
	}
	if info, err := os.Lstat(filepath.Join(root, "keep")); err != nil || !info.IsDir() {
		return errors.New("the Seszat keep directory is missing")
	}
	err := filepath.WalkDir(root, func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if entry.IsDir() {
			return nil
		}
		rel, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}
		if keepSymlink(rel, entry) {
			return nil
		}
		if !entry.Type().IsRegular() {
			return errors.New("unexpected entry in Seszat backup")
		}
		ledger := rel == filepath.Join("userdata/secrets", seszatLedger)
		if !ledger && rel != seszatTasks && (!seszatDatabaseArea(rel) || !strings.HasSuffix(entry.Name(), ".sqlite")) {
			return nil
		}
		if info, err := entry.Info(); err != nil || info.Size() == 0 {
			return errors.New("empty database")
		}
		db, err := sql.Open("sqlite", "file:"+escapeSQLiteURI(path)+"?mode=ro&immutable=1")
		if err != nil {
			return err
		}
		defer db.Close()
		if err := checkSeszatDatabase(db); err != nil || !ledger {
			return err
		}
		return checkSeszatSessions(db)
	})
	if err != nil {
		return errors.New("the Seszat recovery tree failed verification")
	}
	return nil
}

func seszatCaptureSource(request BackupRequest, cfg BrokerConfig) (sourceCapture, error) {
	fail := func(msg string) (sourceCapture, error) {
		return sourceCapture{category: CategoryRuntime}, errors.New(msg)
	}
	export := cfg.seszatExporter(request.Source)
	if export == nil {
		return sourceCapture{category: CategoryOwnership}, errors.New("the Seszat backup source is not configured")
	}
	base := filepath.Clean(cfg.CaptureRoot)
	root := filepath.Join(base, request.Source)
	if filepath.Dir(root) != base || prepareStateDirectory(cfg.CaptureRoot, root) != nil {
		return sourceCapture{category: CategoryOwnership}, errors.New("the Seszat backup source is not configured")
	}
	// Kopia applies retention per source path. Keep a single current tree per
	// source, including on retry after only one repository accepted a point.
	current, marker := filepath.Join(root, "current"), filepath.Join(root, "current.point")
	ready := sourceCapture{source: captureSource{path: current}}
	previous, err := os.ReadFile(marker)
	if err != nil && !os.IsNotExist(err) {
		return fail("the Seszat point marker is unreadable")
	}
	if strings.TrimSpace(string(previous)) == request.Point {
		if err := checkSeszatTree(current); err != nil {
			return fail(err.Error())
		}
		return ready, nil
	}
	if err == nil && os.Remove(marker) != nil {
		return fail("could not retire the previous Seszat point marker")
	}
	if syncDirectory(root) != nil || os.RemoveAll(current) != nil || os.Mkdir(current, 0700) != nil {
		return fail("could not prepare the Seszat staging directory")
	}
	if err := export(current); err != nil {
		return fail("the Seszat owner export failed")
	}
	if err := checkSeszatTree(current); err != nil {
		return fail(err.Error())
	}
	if syncStagedTree(cfg, current) != nil || writeMarkerFile(marker, request.Point) != nil || syncDirectory(root) != nil {
		return fail("could not commit the Seszat export")
	}
	return ready, nil
}
