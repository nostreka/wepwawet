package target

import (
	"database/sql"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/nostreka/wepwawet/internal/backuppolicy"
	_ "modernc.org/sqlite"
)

const sqliteCurrentDir = "current"
const sqlitePointFile = "current.point"

// sqliteCaptureSource prepares an online, WAL-consistent SQLite snapshot of an
// application volume without stopping its running writer. Every snapshot of
// the same coverage is staged at a fixed directory path (`current`) so Kopia
// groups all points under one source identity and per-source retention applies
// cleanly across runs.
func sqliteCaptureSource(request BackupRequest, cfg BrokerConfig) (captureSource, string, error) {
	if err := validateBrokerRoot(cfg.CaptureRoot); err != nil {
		return captureSource{}, CategoryOwnership, errors.New(sanitizeBrokerErr(err, err.Error()))
	}
	owned, err := resolveApplicationVolume(request, cfg)
	if err != nil {
		return captureSource{}, CategoryOwnership, err
	}
	root, err := stagedCaptureRoot(cfg, request)
	if err != nil {
		return captureSource{}, CategoryOwnership, err
	}
	if err := os.MkdirAll(root, 0o700); err != nil {
		return captureSource{}, CategoryOwnership, errors.New("the staged capture root could not be prepared")
	}
	current := filepath.Join(root, sqliteCurrentDir)
	marker := filepath.Join(root, sqlitePointFile)
	if raw, err := os.ReadFile(marker); err == nil && strings.TrimSpace(string(raw)) == request.Point {
		if info, statErr := os.Lstat(current); statErr == nil &&
			info.Mode()&os.ModeSymlink == 0 && info.IsDir() {
			if err := syncDirectory(root); err != nil {
				return captureSource{}, CategoryRuntime, errors.New("the staged SQLite capture tree was not durably committed")
			}
			return captureSource{path: current}, "", nil
		}
	}
	if err := checkStagingSpace(owned.Path, root); err != nil {
		return captureSource{}, CategoryRuntime, err
	}
	staging := filepath.Join(root, "."+request.Point+".tmp")
	if err := os.RemoveAll(staging); err != nil {
		return captureSource{}, CategoryOwnership, errors.New("the SQLite staging tree could not be cleared")
	}
	if err := os.Mkdir(staging, 0o700); err != nil {
		return captureSource{}, CategoryOwnership, errors.New("the SQLite staging tree could not be created")
	}
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.RemoveAll(staging)
		}
	}()
	databases, err := snapshotSQLiteTree(owned.Path, staging)
	if err != nil {
		return captureSource{}, CategoryRuntime, err
	}
	if databases == 0 {
		return captureSource{}, CategoryOwnership, errors.New("the covered volume contains no SQLite database")
	}
	if err := syncStagedTree(cfg, staging); err != nil {
		return captureSource{}, CategoryRuntime, errors.New("the staged SQLite snapshot could not be flushed to disk")
	}
	_ = os.Remove(marker)
	if err := os.RemoveAll(current); err != nil {
		return captureSource{}, CategoryOwnership, errors.New("a superseded SQLite snapshot could not be removed")
	}
	if err := os.Rename(staging, current); err != nil {
		return captureSource{}, CategoryRuntime, errors.New("the staged SQLite snapshot could not be committed")
	}
	cleanup = false
	if err := writeMarkerFile(marker, request.Point); err != nil {
		return captureSource{}, CategoryRuntime, errors.New("the staged SQLite snapshot marker could not be written")
	}
	if err := syncDirectory(root); err != nil {
		return captureSource{}, CategoryRuntime, errors.New("the staged SQLite snapshot commit could not be synced")
	}
	return captureSource{path: current}, "", nil
}

func releaseSQLiteCapture(request BackupRequest, cfg BrokerConfig) error {
	root, err := stagedCaptureRoot(cfg, request)
	if err != nil {
		return err
	}
	_ = os.Remove(filepath.Join(root, sqlitePointFile))
	return os.RemoveAll(filepath.Join(root, sqliteCurrentDir))
}

func snapshotSQLiteTree(sourceRoot, destRoot string) (int, error) {
	databases := 0
	err := filepath.WalkDir(sourceRoot, func(path string, entry fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return errors.New("the covered volume could not be read")
		}
		if path == sourceRoot {
			return nil
		}
		rel, err := filepath.Rel(sourceRoot, path)
		if err != nil || strings.HasPrefix(rel, "..") {
			return errors.New("the covered volume path is unusable")
		}
		if entry.Type()&os.ModeSymlink != 0 {
			return errors.New("the covered volume contains a symbolic link")
		}
		dst := filepath.Join(destRoot, rel)
		if entry.IsDir() {
			return os.MkdirAll(dst, 0o700)
		}
		if !entry.Type().IsRegular() {
			return errors.New("the covered volume contains an unsupported special file")
		}
		name := entry.Name()
		if isSQLiteTransient(name) {
			return nil
		}
		if strings.HasSuffix(name, ".sqlite") {
			if err := vacuumSQLiteFile(path, dst); err != nil {
				return err
			}
			databases++
			return nil
		}
		return copyRegularFile(path, dst)
	})
	return databases, err
}

func isSQLiteTransient(name string) bool {
	return strings.HasSuffix(name, ".sqlite-wal") ||
		strings.HasSuffix(name, ".sqlite-shm") ||
		strings.HasSuffix(name, ".sqlite-journal") ||
		strings.HasSuffix(name, ".lock")
}

// vacuumSQLiteFile produces a standalone, WAL-free, integrity-checked SQLite
// copy using VACUUM INTO over a read-only connection.
func vacuumSQLiteFile(source, destination string) error {
	dsn := fmt.Sprintf("file:%s?mode=ro&_pragma=busy_timeout(5000)",
		escapeSQLiteURI(source))
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return errors.New("the SQLite database could not be opened for online backup")
	}
	defer db.Close()
	if _, err := db.Exec("VACUUM INTO ?", destination); err != nil {
		return errors.New("the SQLite online snapshot did not complete")
	}
	if err := os.Chmod(destination, 0o600); err != nil {
		return errors.New("the SQLite snapshot permissions could not be set")
	}
	checkDSN := fmt.Sprintf("file:%s?mode=ro", escapeSQLiteURI(destination))
	checkDB, err := sql.Open("sqlite", checkDSN)
	if err != nil {
		return errors.New("the SQLite snapshot could not be opened for verification")
	}
	defer checkDB.Close()
	var integrity string
	if err := checkDB.QueryRow("PRAGMA integrity_check").Scan(&integrity); err != nil || integrity != "ok" {
		return errors.New("the SQLite snapshot failed integrity verification")
	}
	return nil
}

func escapeSQLiteURI(path string) string {
	return (&url.URL{Path: path}).EscapedPath()
}

func copyRegularFile(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return errors.New("a volume file could not be read")
	}
	defer in.Close()
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return errors.New("a staged file could not be created")
	}
	if _, err := io.Copy(out, in); err != nil {
		out.Close()
		return errors.New("a staged file could not be copied")
	}
	if err := out.Sync(); err != nil {
		out.Close()
		return errors.New("a staged file could not be synced")
	}
	return out.Close()
}

func writeMarkerFile(path, point string) error {
	tmp := path + ".tmp"
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.WriteString(point + "\n"); err != nil {
		f.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return os.Rename(tmp, path)
}

func applyShortSFTPRetention(cfg BrokerConfig, env []string, config, path string) error {
	args := []string{
		"--config-file", config, "policy", "set", path,
		"--keep-latest", strconv.Itoa(backuppolicy.ShortSFTPKeepSixHourly),
		"--keep-hourly", "0",
		"--keep-daily", strconv.Itoa(backuppolicy.ShortSFTPKeepDaily),
		"--keep-weekly", "0",
		"--keep-monthly", strconv.Itoa(backuppolicy.ShortSFTPKeepMonthly),
		"--keep-annual", "0",
	}
	if _, err := cfg.Run(env, cfg.KopiaBin, args...); err != nil {
		return errors.New("kopia per-source retention policy did not complete")
	}
	return nil
}

// Reset any previous short-sftp overrides. The separate frequent foundation
// stream inherits the global latest count but has no calendar buckets.
func applyStandardRetention(cfg BrokerConfig, env []string, config, path string, latestOnly bool) error {
	calendar := "inherit"
	if latestOnly {
		calendar = "0"
	}
	args := []string{
		"--config-file", config, "policy", "set", path,
		"--keep-latest", "inherit",
		"--keep-hourly", calendar,
		"--keep-daily", calendar,
		"--keep-weekly", calendar,
		"--keep-monthly", calendar,
		"--keep-annual", calendar,
	}
	if _, err := cfg.Run(env, cfg.KopiaBin, args...); err != nil {
		return errors.New("kopia per-source retention policy did not complete")
	}
	return nil
}
