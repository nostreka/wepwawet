// Package hostapp materializes and runs Wepwawet-managed host services.
package hostapp

import (
	"fmt"
	"path/filepath"
	"strings"
)

// Executor kinds a user-bound host service can run within.
const (
	KindUserLinux = "user/linux"
	KindUserMacOS = "user/macos"
)

// Layout inside a service root. `current` selects one immutable revision.
const (
	releasesDir  = "releases"
	selectorName = "current"
	receiptName  = ".wepwawet-revision.json"
)

// ReceiptName makes a materialized service revision Wepwawet-owned.
const ReceiptName = receiptName

// ReleasesDir is where immutable revisions are materialized.
func ReleasesDir(root string) string { return filepath.Join(root, releasesDir) }

// RevisionDir is the immutable directory of one exact version.
func RevisionDir(root, version string) string {
	return filepath.Join(root, releasesDir, version)
}

// Selector is the atomically replaced link naming the selected revision.
func Selector(root string) string { return filepath.Join(root, selectorName) }

// ValidVersion reports whether a version is usable as a path element.
func ValidVersion(version string) error {
	if version == "" || version == "." || version == ".." ||
		strings.ContainsAny(version, `/\`) || strings.HasPrefix(version, ".") {
		return fmt.Errorf("revision %q is not a usable directory name", version)
	}
	return nil
}
