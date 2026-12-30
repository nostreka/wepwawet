package target

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"

	"github.com/nostreka/wepwawet/internal/contract"
	"github.com/nostreka/wepwawet/internal/store"
)

// HostSourceSpec defines one root-configured host-state backup source.
// The broker reads these definitions from a root-owned file on the target
// host; the API selects only a declared source identifier and can never supply
// arbitrary host paths.
type HostSourceSpec struct {
	Ignore          []string                   `json:"ignore,omitempty"`
	RequiredFiles   []string                   `json:"required_files,omitempty"`
	RequiredTrees   []HostSourceTree           `json:"required_trees,omitempty"`
	SQLiteSnapshots []HostSourceSQLiteSnapshot `json:"sqlite_snapshots,omitempty"`
}

// HostSourceTree requires at least one matching regular non-empty file under
// Path inside the captured tree.
type HostSourceTree struct {
	Path            string   `json:"path"`
	Extensions      []string `json:"extensions,omitempty"`
	ExcludePrefixes []string `json:"exclude_prefixes,omitempty"`
}

// HostSourceSQLiteSnapshot takes a consistent online SQLite backup from Input
// (a root-configured host path) and links it at Target inside the source tree
// before Kopia snapshots the tree.
type HostSourceSQLiteSnapshot struct {
	Input  string `json:"input"`
	Target string `json:"target"`
}

// LoadHostSourcesFile reads and validates the root-owned host backup source
// configuration file.
func LoadHostSourcesFile(path string) (map[string]HostSourceSpec, error) {
	cleaned := filepath.Clean(path)
	if !filepath.IsAbs(cleaned) || cleaned == "/" {
		return nil, errors.New("host backup sources path must be an absolute file path")
	}
	info, err := os.Lstat(cleaned)
	if err != nil {
		return nil, fmt.Errorf("host backup sources file is unreadable: %w", err)
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return nil, errors.New("host backup sources path must be a regular non-symlink file")
	}
	if info.Mode().Perm()&0o022 != 0 {
		return nil, errors.New("host backup sources file must not be group- or world-writable")
	}
	if os.Geteuid() == 0 {
		if stat, ok := info.Sys().(*syscall.Stat_t); !ok || stat.Uid != 0 {
			return nil, errors.New("host backup sources file must be owned by root")
		}
	}
	raw, err := os.ReadFile(cleaned)
	if err != nil {
		return nil, fmt.Errorf("host backup sources file could not be read: %w", err)
	}
	var specs map[string]HostSourceSpec
	if err := json.Unmarshal(raw, &specs); err != nil {
		return nil, fmt.Errorf("host backup sources file is not valid JSON: %w", err)
	}
	if err := ValidateHostSources(specs); err != nil {
		return nil, err
	}
	return specs, nil
}

// ValidateHostSources validates every source identifier and path rule.
func ValidateHostSources(specs map[string]HostSourceSpec) error {
	for name, spec := range specs {
		if err := contract.ValidIdent(name); err != nil {
			return fmt.Errorf("host backup source %q: %w", name, err)
		}
		if name == SourceRecoverySeed || ValidFoundationSource(name) || name == SourceTetState || IsSeszatStateSource(name) {
			return fmt.Errorf("host backup source %q collides with a built-in backup source", name)
		}
		for _, rel := range spec.RequiredFiles {
			if err := validateRelativeHostPath(rel); err != nil {
				return fmt.Errorf("host backup source %q required_files %q: %w", name, rel, err)
			}
		}
		for _, tree := range spec.RequiredTrees {
			if err := validateRelativeHostPath(tree.Path); err != nil {
				return fmt.Errorf("host backup source %q required_trees %q: %w", name, tree.Path, err)
			}
		}
		for _, snap := range spec.SQLiteSnapshots {
			if !filepath.IsAbs(snap.Input) || filepath.Clean(snap.Input) != snap.Input {
				return fmt.Errorf("host backup source %q sqlite_snapshots input must be a clean absolute path", name)
			}
			if err := validateRelativeHostPath(snap.Target); err != nil {
				return fmt.Errorf("host backup source %q sqlite_snapshots target %q: %w", name, snap.Target, err)
			}
		}
	}
	return nil
}

func validateRelativeHostPath(rel string) error {
	if rel == "" || rel == "." || strings.HasPrefix(rel, "/") || strings.Contains(rel, "\\") {
		return errors.New("must be a clean relative path")
	}
	cleaned := filepath.ToSlash(filepath.Clean(filepath.FromSlash(rel)))
	if cleaned != rel || !filepath.IsLocal(filepath.FromSlash(rel)) {
		return errors.New("must stay within the source capture root")
	}
	return nil
}

func resolveHostSource(source string, cfg BrokerConfig) (HostSourceSpec, bool, error) {
	if cfg.HostSources != nil {
		if err := ValidateHostSources(cfg.HostSources); err != nil {
			return HostSourceSpec{}, false, err
		}
		spec, ok := cfg.HostSources[source]
		return spec, ok, nil
	}
	if strings.TrimSpace(cfg.HostSourcesFile) == "" {
		return HostSourceSpec{}, false, nil
	}
	specs, err := LoadHostSourcesFile(cfg.HostSourcesFile)
	if err != nil {
		return HostSourceSpec{}, false, err
	}
	spec, ok := specs[source]
	return spec, ok, nil
}

func hostSourceCapture(request BackupRequest, cfg BrokerConfig, spec HostSourceSpec) (sourceCapture, error) {
	root := filepath.Join(filepath.Clean(cfg.CaptureRoot), request.Source)
	if err := checkHostSourceFiles(root, spec); err != nil {
		return sourceCapture{category: CategoryRuntime}, err
	}
	for i, snap := range spec.SQLiteSnapshots {
		retained, err := retainHostSQLiteSnapshot(request.Source, request.Point, i, len(spec.SQLiteSnapshots), snap.Input, cfg)
		if err != nil {
			return sourceCapture{category: CategoryRuntime}, err
		}
		artifact := filepath.Join(root, filepath.FromSlash(snap.Target))
		if err := prepareStateDirectory(root, filepath.Dir(artifact)); err != nil {
			return sourceCapture{category: CategoryOwnership}, fmt.Errorf("the %s SQLite capture directory is unusable", request.Source)
		}
		if err := os.Remove(artifact); err != nil && !os.IsNotExist(err) {
			return sourceCapture{category: CategoryOwnership}, fmt.Errorf("the prior %s SQLite capture could not be replaced", request.Source)
		}
		if err := os.Link(retained, artifact); err != nil {
			return sourceCapture{category: CategoryOwnership}, fmt.Errorf("the %s SQLite capture could not be composed", request.Source)
		}
	}
	if err := checkHostSourceTree(root, spec); err != nil {
		return sourceCapture{category: CategoryRuntime}, err
	}
	return sourceCapture{source: captureSource{path: root, ignore: spec.Ignore}}, nil
}

func checkHostSourceFiles(root string, spec HostSourceSpec) error {
	for _, rel := range spec.RequiredFiles {
		if err := checkRequiredStateFile(root, rel); err != nil {
			return fmt.Errorf("required host backup file %s is absent or empty", rel)
		}
	}
	for _, tree := range spec.RequiredTrees {
		match := func(relative string) bool {
			for _, prefix := range tree.ExcludePrefixes {
				if strings.HasPrefix(relative, prefix) {
					return false
				}
			}
			if len(tree.Extensions) == 0 {
				return true
			}
			ext := filepath.Ext(relative)
			for _, allowed := range tree.Extensions {
				if strings.EqualFold(ext, allowed) {
					return true
				}
			}
			return false
		}
		if err := checkRequiredStateFileTree(root, tree.Path, match); err != nil {
			return fmt.Errorf("required host backup tree %s is absent or empty", tree.Path)
		}
	}
	return nil
}

func checkHostSourceTree(root string, spec HostSourceSpec) error {
	if err := checkHostSourceFiles(root, spec); err != nil {
		return err
	}
	for _, snap := range spec.SQLiteSnapshots {
		database, err := regularFileWithin(root, snap.Target)
		if err != nil || store.IntegrityCheckAt(database) != nil {
			return fmt.Errorf("host backup SQLite database %s is absent or invalid", snap.Target)
		}
	}
	return nil
}

func hostSQLitePointName(point string, index, total int) string {
	if total <= 1 {
		return point + ".sqlite"
	}
	return point + "-" + strconv.Itoa(index) + ".sqlite"
}

func retainHostSQLiteSnapshot(source, point string, index, total int, input string, cfg BrokerConfig) (string, error) {
	if strings.TrimSpace(input) == "" {
		return "", fmt.Errorf("the %s SQLite database input is not configured", source)
	}
	root := filepath.Join(filepath.Clean(cfg.CaptureRoot), source+"-points")
	if err := prepareStateDirectory(cfg.CaptureRoot, root); err != nil {
		return "", fmt.Errorf("the %s SQLite point directory is unusable", source)
	}
	entries, err := os.ReadDir(root)
	if err != nil {
		return "", fmt.Errorf("the %s SQLite point directory could not be read", source)
	}
	for _, entry := range entries {
		if !entry.Type().IsRegular() || !strings.HasSuffix(entry.Name(), ".sqlite") {
			continue
		}
		stem := strings.TrimSuffix(entry.Name(), ".sqlite")
		pointPart := stem
		if cut, _, ok := strings.Cut(stem, "-"); ok && runIDRE.MatchString(cut) {
			pointPart = cut
		}
		if pointPart == point || !runIDRE.MatchString(pointPart) {
			continue
		}
		if err := os.Remove(filepath.Join(root, entry.Name())); err != nil {
			return "", fmt.Errorf("a stale %s SQLite point could not be removed", source)
		}
	}
	artifact := filepath.Join(root, hostSQLitePointName(point, index, total))
	if info, err := os.Lstat(artifact); err == nil {
		if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() || store.IntegrityCheckAt(artifact) != nil {
			return "", fmt.Errorf("the retained %s SQLite point is unusable", source)
		}
		return artifact, nil
	} else if !os.IsNotExist(err) {
		return "", fmt.Errorf("the retained %s SQLite point could not be inspected", source)
	}
	staging := filepath.Join(root, "."+point+"-"+strconv.Itoa(index)+".tmp")
	defer os.Remove(staging)
	if err := cfg.SQLiteSnapshot(input, staging); err != nil {
		return "", fmt.Errorf("the %s SQLite database snapshot failed", source)
	}
	if err := store.IntegrityCheckAt(staging); err != nil {
		return "", fmt.Errorf("the %s SQLite database snapshot is invalid", source)
	}
	if err := os.Rename(staging, artifact); err != nil {
		return "", fmt.Errorf("the %s SQLite database snapshot could not be retained", source)
	}
	return artifact, nil
}

func releaseHostSourceSnapshots(source, point string, cfg BrokerConfig, spec HostSourceSpec) error {
	for i := range spec.SQLiteSnapshots {
		path := filepath.Join(filepath.Clean(cfg.CaptureRoot), source+"-points", hostSQLitePointName(point, i, len(spec.SQLiteSnapshots)))
		if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
			return err
		}
	}
	return nil
}
