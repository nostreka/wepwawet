package apppackage

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
)

// Retain keeps active, the newest fallback revision and every running revision.
// Only directories carrying a matching Wepwawet receipt can be removed.
func Retain(home, application, active string) ([]string, error) {
	if !identifierPattern.MatchString(application) {
		return nil, fmt.Errorf("application %q is not a registry identifier", application)
	}
	if err := validVersion(active); err != nil {
		return nil, err
	}
	root := Root(home, application)
	running, err := observeRunning(root)
	if err != nil {
		return nil, err
	}
	owned, legacy, err := ownedRevisions(root, application)
	if err != nil {
		return nil, err
	}
	if _, err := verifyRevisions(root, owned); err != nil {
		return nil, err
	}
	keep := map[string]bool{active: true}
	for _, version := range running {
		keep[version] = true
	}
	if selected, _, _, selectedErr := selectedRevision(home, root, application); selectedErr == nil && selected != "" {
		keep[selected] = true
	}
	if previous := previousRevision(root, active, owned, legacy); previous != "" {
		keep[previous] = true
	}
	var removed []string
	for version := range owned {
		if !keep[version] {
			removed = append(removed, version)
		}
	}
	sort.Strings(removed)
	destinations := make([]string, 0, len(removed))
	for _, version := range removed {
		destinations = append(destinations, RevisionDir(root, version))
	}
	if err := replaceTransaction(destinations, map[string]string{}); err != nil {
		return nil, err
	}
	return removed, nil
}

func previousRevision(root, active string, owned map[string]revisionReceipt, legacy map[string]legacyRevisionReceipt) string {
	previous, newest := "", ""
	for version, receipt := range owned {
		if version == active {
			continue
		}
		stamp := receipt.MaterializedAt
		if previous == "" || stamp > newest || stamp == newest && version > previous {
			previous, newest = version, stamp
		}
	}
	for version := range legacy {
		if version == active {
			continue
		}
		stamp := ""
		if info, err := os.Stat(filepath.Join(RevisionDir(root, version), legacyRevisionReceiptName)); err == nil {
			stamp = info.ModTime().UTC().Format("2006-01-02T15:04:05.999999999Z07:00")
		}
		if previous == "" || stamp > newest || stamp == newest && version > previous {
			previous, newest = version, stamp
		}
	}
	return previous
}

// Purge removes owned launchers, selectors and package material only when no
// process is observed using any revision. User data and unowned paths remain.
func Purge(home, application string) error {
	if !identifierPattern.MatchString(application) {
		return fmt.Errorf("application %q is not a registry identifier", application)
	}
	root := Root(home, application)
	running, err := observeRunning(root)
	if err != nil {
		return err
	}
	if len(running) != 0 {
		return fmt.Errorf("refusing to purge %s while revisions %v are running", application, running)
	}

	receiptPath := filepath.Join(root, selectionReceiptName)
	receipt, hasReceipt, err := loadSelectionReceipt(receiptPath)
	if err != nil {
		return err
	}
	var destinations []string
	intentPath := filepath.Join(root, restartIntentName)
	intent, err := loadRestartIntent(intentPath)
	if err != nil {
		return err
	}
	if intent.Version != "" {
		destinations = append(destinations, intentPath)
	}
	if hasReceipt {
		if receipt.Application != application {
			return fmt.Errorf("selection receipt belongs to application %q", receipt.Application)
		}
		if err := validateSelectedState(home, root, receipt, true); err != nil {
			return err
		}
		for _, asset := range receipt.Assets {
			destinations = append(destinations, filepath.Join(home, filepath.FromSlash(asset.Path)))
		}
		destinations = append(destinations, Selector(root), receiptPath)
	} else if _, err := os.Lstat(Selector(root)); err == nil {
		if _, err := legacySelected(root, application); err != nil {
			return err
		}
		destinations = append(destinations, Selector(root))
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}

	owned, legacy, err := ownedRevisions(root, application)
	if err != nil {
		return err
	}
	if len(legacy) != 0 {
		return fmt.Errorf("refusing to purge %s: legacy revisions lack a payload ownership fingerprint", application)
	}
	protected, err := verifyRevisions(root, owned)
	if err != nil {
		return err
	}
	if len(protected) != 0 {
		return fmt.Errorf("refusing to purge %s: revisions %v contain adopted, extra or modified material", application, protected)
	}
	versions := make([]string, 0, len(owned))
	for version := range owned {
		versions = append(versions, version)
	}
	sort.Strings(versions)
	for _, version := range versions {
		destinations = append(destinations, RevisionDir(root, version))
	}
	if err := replaceTransaction(destinations, map[string]string{}); err != nil {
		return err
	}
	_ = os.Remove(ReleasesDir(root))
	_ = os.Remove(filepath.Join(root, "launchers"))
	_ = os.Remove(root)
	return nil
}
