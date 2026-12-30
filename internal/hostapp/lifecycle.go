package hostapp

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"
)

// Selected reports the revision the service selector currently names. A missing,
// foreign or unreadable selector is an error rather than an empty selection:
// callers must not treat "nothing is selected" as permission to collect.
func Selected(root string) (string, error) {
	link, err := os.Readlink(Selector(root))
	if err != nil {
		return "", err
	}
	version := strings.TrimPrefix(link, releasesDir+string(os.PathSeparator))
	if version == link || ValidVersion(version) != nil {
		return "", fmt.Errorf("the service selector %s does not name a revision", Selector(root))
	}
	return version, nil
}

// SelectorAdoption names the revision a service's main process executes when
// it reached its program only through the owned selector, as an interpreter
// does: its own command line names the selector executable, the service
// manager started it after the selector was last written, and the selector
// stayed identical while this was observed. Any fact it cannot establish
// exactly reports false; an older revision is never guessed.
func SelectorAdoption(manager ServiceManager, service Service, root string) (string, bool) {
	before, err := selectorIdentity(root)
	if err != nil {
		return "", false
	}
	state, err := manager.Inspect(service)
	if err != nil || !state.Active || state.MainPID <= 0 || state.MainStartedAt.IsZero() {
		return "", false
	}
	raw, err := os.ReadFile(filepath.Join("/proc", strconv.Itoa(state.MainPID), "cmdline"))
	if err != nil || !slices.Contains(strings.Split(string(raw), "\x00"), SelectorExecutable(root)) {
		return "", false
	}
	after, err := selectorIdentity(root)
	if err != nil || after.version != before.version || !after.written.Equal(before.written) ||
		!state.MainStartedAt.After(before.written) {
		return "", false
	}
	return before.version, true
}

type selectorFact struct {
	version string
	written time.Time
}

func selectorIdentity(root string) (selectorFact, error) {
	info, err := os.Lstat(Selector(root))
	if err != nil {
		return selectorFact{}, err
	}
	version, err := Selected(root)
	return selectorFact{version: version, written: info.ModTime()}, err
}

// Retain keeps the selected revision, every running revision and the newest
// remaining fallback, and removes the rest. Only a directory carrying a matching
// receipt whose executable still hashes to the recorded digest is removable, so
// a modified or unowned tree is preserved rather than collected.
//
// A revision that pins images is removed only after the Podman images no
// remaining revision pins are released: its pins are their only record.
// Without images, or while the engine is unavailable or keeps such an image,
// the revision stays. A revision without pins never needs Podman.
func Retain(root, selected string, running []string, images *Podman) ([]string, error) {
	if err := ValidVersion(selected); err != nil {
		return nil, err
	}
	owned, err := ownedRevisions(root)
	if err != nil {
		return nil, err
	}
	keep := map[string]bool{selected: true}
	for _, version := range running {
		keep[version] = true
	}
	if previous := previousRevision(root, selected, owned); previous != "" {
		keep[previous] = true
	}
	var retiring []string
	for version := range owned {
		if !keep[version] {
			retiring = append(retiring, version)
		}
	}
	sort.Strings(retiring)
	var removed []string
	var failures []error
	for _, version := range retiring {
		pins, err := imagePins(root, version)
		if err == nil && len(pins) > 0 {
			if images == nil {
				continue
			}
			var kept, unpinned []string
			if kept, unpinned, err = keptPins(root, keep, retiring); err == nil {
				err = images.release(pins, kept, unpinned)
			}
		}
		if err != nil {
			failures = append(failures, fmt.Errorf("revision %s keeps its images: %w", version, err))
			continue
		}
		if err := os.RemoveAll(RevisionDir(root, version)); err != nil {
			return nil, err
		}
		removed = append(removed, version)
	}
	return removed, errors.Join(failures...)
}

// keptPins reports the pins of every revision that stays, owned or not, and
// which selected, running or fallback revisions embed none.
func keptPins(root string, keep map[string]bool, retiring []string) (pins, unpinned []string, err error) {
	entries, err := os.ReadDir(ReleasesDir(root))
	if err != nil {
		return nil, nil, err
	}
	for _, entry := range entries {
		version := entry.Name()
		if !entry.IsDir() || strings.HasPrefix(version, ".") || slices.Contains(retiring, version) {
			continue
		}
		found, err := imagePins(root, version)
		if err != nil {
			return nil, nil, err
		}
		if keep[version] && len(found) == 0 {
			unpinned = append(unpinned, version)
		}
		pins = append(pins, found...)
	}
	return pins, unpinned, nil
}

// ownedRevisions reports the revisions Wepwawet materialized and still matches
// byte for byte. A revision whose receipt is absent, malformed, names another
// version or no longer describes the executable on disk is left out entirely:
// absent from this set means never collected.
func ownedRevisions(root string) (map[string]string, error) {
	owned := map[string]string{}
	entries, err := os.ReadDir(ReleasesDir(root))
	if errors.Is(err, os.ErrNotExist) {
		return owned, nil
	}
	if err != nil {
		return nil, err
	}
	for _, entry := range entries {
		if !entry.IsDir() || strings.HasPrefix(entry.Name(), ".") {
			continue
		}
		directory := RevisionDir(root, entry.Name())
		files, err := os.ReadDir(directory)
		if err != nil || len(files) != 2 {
			continue
		}
		unmodified := true
		for _, file := range files {
			if !file.Type().IsRegular() || (file.Name() != serviceExecutable && file.Name() != receiptName) {
				unmodified = false
			}
		}
		if !unmodified {
			continue
		}
		artifact, err := readReceipt(directory)
		if err != nil || artifact.Version != entry.Name() {
			continue
		}
		digest, err := executableDigest(directory)
		if err != nil || digest != artifact.Digest {
			continue
		}
		owned[entry.Name()] = artifact.Digest
	}
	return owned, nil
}

// previousRevision names the newest owned revision other than the selected one,
// so one supersession stays reversible without a fresh download.
func previousRevision(root, selected string, owned map[string]string) string {
	previous := ""
	var newest int64
	for version := range owned {
		if version == selected {
			continue
		}
		stamp := int64(0)
		if info, err := os.Stat(RevisionDir(root, version)); err == nil {
			stamp = info.ModTime().UnixNano()
		}
		if previous == "" || stamp > newest || stamp == newest && version > previous {
			previous, newest = version, stamp
		}
	}
	return previous
}

func readReceipt(directory string) (ServiceArtifact, error) {
	raw, err := os.ReadFile(filepath.Join(directory, receiptName))
	if err != nil {
		return ServiceArtifact{}, err
	}
	var receipt struct {
		Artifact ServiceArtifact `json:"artifact"`
	}
	if err := json.Unmarshal(raw, &receipt); err != nil {
		return ServiceArtifact{}, err
	}
	return receipt.Artifact, nil
}

func executableDigest(directory string) (string, error) {
	file, err := os.Open(filepath.Join(directory, serviceExecutable))
	if err != nil {
		return "", err
	}
	defer file.Close()
	hash := sha256.New()
	if _, err := io.Copy(hash, file); err != nil {
		return "", err
	}
	return "sha256:" + hex.EncodeToString(hash.Sum(nil)), nil
}
