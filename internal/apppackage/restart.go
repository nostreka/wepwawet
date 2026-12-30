package apppackage

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
)

var errApplicationClosed = errors.New("application is closed")

const restartIntentName = ".wepwawet-application-restart.json"

type restartIntent struct {
	Version string `json:"version"`
}

// SelectUpdate opts one selection into graceful restart. An intent recorded
// before selection survives an interruption between stopping and launching.
// Ordinary selection and completed replay never acquire a new restart intent.
func SelectUpdate(ctx context.Context, home, application, version string, restart bool) (string, error) {
	if !identifierPattern.MatchString(application) {
		return "", fmt.Errorf("invalid application %q", application)
	}
	if err := validVersion(version); err != nil {
		return "", err
	}
	root := Root(home, application)
	intentPath := filepath.Join(root, restartIntentName)
	if !restart {
		if err := removeRestartIntent(intentPath); err != nil {
			return "", err
		}
		return Select(home, application, version)
	}
	// Check the immutable payload before capturing an obligation to launch it.
	receipt, err := readRevisionReceipt(RevisionDir(root, version))
	if err != nil {
		return "", err
	}
	if receipt.Application != application || receipt.Version != version || (!strings.HasPrefix(receipt.Platform, "darwin/") && !strings.HasPrefix(receipt.Platform, "linux/")) || receipt.Manifest.Restart == "" {
		return "", errors.New("restart_on_update requires a verified Linux or macOS package restart executable")
	}
	if err := validatePayload(RevisionDir(root, version), receipt.Manifest); err != nil {
		return "", err
	}
	pending, err := loadRestartIntent(intentPath)
	if err != nil {
		return "", err
	}
	state, err := Observe(home, application)
	if err != nil {
		return "", err
	}
	// Intent becomes a launch obligation only once its selection succeeded.
	// A failed selection must not later launch an app closed before retry.
	bounded, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	wantsRestart := pending.Version != "" && pending.Version == state.Selected
	if !wantsRestart && state.Selected != version {
		err := applicationRestartCommand(bounded, root, version, "status")
		switch {
		case err == nil:
			wantsRestart = true
		case errors.Is(err, errApplicationClosed):
		default:
			return "", fmt.Errorf("application restart status: %w", err)
		}
	}
	if wantsRestart && pending.Version != version {
		staged, err := stageJSON(intentPath, restartIntent{Version: version})
		if err != nil {
			return "", err
		}
		defer os.Remove(staged)
		if err := os.Rename(staged, intentPath); err != nil {
			return "", err
		}
	}
	previous, err := Select(home, application, version)
	if err != nil {
		return previous, err
	}
	if !wantsRestart {
		return previous, removeRestartIntent(intentPath)
	}
	if err := applicationRestartCommand(bounded, root, version, "restart"); err != nil {
		return previous, fmt.Errorf("version %s selected; application restart incomplete: %w", version, err)
	}
	if err := waitForRunningRevision(bounded, root, version); err != nil {
		return previous, err
	}
	return previous, removeRestartIntent(intentPath)
}

func loadRestartIntent(path string) (restartIntent, error) {
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return restartIntent{}, nil
	}
	if err != nil {
		return restartIntent{}, err
	}
	if !info.Mode().IsRegular() {
		return restartIntent{}, errors.New("application restart intent is not a regular file")
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return restartIntent{}, err
	}
	var intent restartIntent
	if err := json.Unmarshal(raw, &intent); err != nil {
		return restartIntent{}, err
	}
	return intent, validVersion(intent.Version)
}
func removeRestartIntent(path string) error {
	err := os.Remove(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	return err
}

// The only substituted boundary in tests is the operating system's application
// lifecycle. Selection, verified packages and the interrupted intent are real.
var applicationRestartCommand = runPackageRestart
