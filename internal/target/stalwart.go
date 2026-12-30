package target

import (
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
)

const stalwartDataPath = "/var/lib/stalwart"

// stalwartCaptureSource asks the owning process for a native checkpoint.
// Stalwart pins the database files and blobs until explicit release; Kopia
// reads that immutable tree, never the running database. A destination failure
// leaves the point in place, so a retry uploads exactly the same bytes until
// a newer capture of the declaration supersedes it.
func stalwartCaptureSource(request BackupRequest, cfg BrokerConfig) (captureSource, string, error) {
	container, owned, err := stalwartWriter(request, cfg)
	if err != nil {
		return captureSource{}, CategoryOwnership, err
	}
	if err := releaseSupersededStalwartSnapshots(request, cfg, container, owned); err != nil {
		return captureSource{}, CategoryRuntime, err
	}
	if _, err := cfg.Run(nil, cfg.Docker, "exec", container,
		"/usr/local/bin/stalwart", "--snapshot", request.Point); err != nil {
		return captureSource{}, CategoryRuntime, errors.New("Stalwart could not prepare its online snapshot")
	}
	path := filepath.Join(owned.Path, ".snapshots", request.Point)
	if err := validateStalwartSnapshot(path); err != nil {
		return captureSource{}, CategoryOwnership, err
	}
	return captureSource{path: path, sourcePath: filepath.Join(owned.Path, ".snapshots")}, "", nil
}

// Capture holds the broker's exclusive lock throughout preparation and upload.
// As with stopped staging, a different scheduled point supersedes the previous
// retained tree. Release only point-shaped entries in the adapter's namespace;
// Stalwart itself never guesses whether an arbitrary caller still needs a point.
func releaseSupersededStalwartSnapshots(request BackupRequest, cfg BrokerConfig, container string, owned ownedVolume) error {
	root := filepath.Join(owned.Path, ".snapshots")
	if _, err := os.Lstat(root); os.IsNotExist(err) {
		return nil
	}
	if err := validateBrokerRoot(root); err != nil {
		return errors.New("the Stalwart snapshot root is not a regular directory tree")
	}
	entries, err := os.ReadDir(root)
	if err != nil {
		return errors.New("the Stalwart snapshot root could not be read")
	}
	for _, entry := range entries {
		if !runIDRE.MatchString(entry.Name()) || entry.Name() == request.Point {
			continue
		}
		if _, err := cfg.Run(nil, cfg.Docker, "exec", container,
			"/usr/local/bin/stalwart", "--snapshot-release", entry.Name()); err != nil {
			return errors.New("Stalwart could not release a superseded snapshot")
		}
	}
	return nil
}

func releaseStalwartCapture(request BackupRequest, cfg BrokerConfig) error {
	container, _, err := stalwartWriter(request, cfg)
	if err != nil {
		return err
	}
	if _, err := cfg.Run(nil, cfg.Docker, "exec", container,
		"/usr/local/bin/stalwart", "--snapshot-release", request.Point); err != nil {
		return errors.New("Stalwart could not release its archived online snapshot")
	}
	return nil
}

// The fixed adapter only accepts one live writer, with the complete owned
// data volume at Stalwart's standard data path. Neither a manifest nor a
// container response can select a command or a host snapshot path.
func stalwartWriter(request BackupRequest, cfg BrokerConfig) (string, ownedVolume, error) {
	owned, err := resolveApplicationVolume(request, cfg)
	if err != nil {
		return "", owned, err
	}
	writers, err := volumeWriters(cfg, request, owned)
	if err != nil {
		return "", owned, err
	}
	if len(writers) != 1 {
		return "", owned, errors.New("a Stalwart snapshot requires exactly one live writer of the covered volume")
	}
	raw, err := cfg.Run(nil, cfg.Docker, "inspect", writers[0])
	if err != nil {
		return "", owned, errors.New("the container runtime did not answer")
	}
	var reports []quiescedContainer
	if json.Unmarshal(raw, &reports) != nil || len(reports) != 1 ||
		reports[0].ID != writers[0] || !reports[0].State.Running {
		return "", owned, errors.New("the Stalwart writer changed during capture preparation")
	}
	for _, mount := range reports[0].Mounts {
		if mount.Type == "volume" && mount.Name == owned.Name && mount.RW &&
			mount.Destination == stalwartDataPath {
			return writers[0], owned, nil
		}
	}
	return "", owned, errors.New("the covered volume is not the Stalwart data directory")
}

func validateStalwartSnapshot(path string) error {
	if err := validateBrokerRoot(path); err != nil {
		return errors.New("the Stalwart snapshot is not a regular directory tree")
	}
	// Refuse links or special files rather than allowing a service-owned
	// snapshot to make the root broker read outside the covered directory.
	if err := filepath.WalkDir(path, func(_ string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if !entry.IsDir() && !entry.Type().IsRegular() {
			return errors.New("not a regular file")
		}
		return nil
	}); err != nil {
		return errors.New("the Stalwart snapshot contains an unreadable or unsupported entry")
	}
	if info, err := os.Stat(filepath.Join(path, "CURRENT")); err != nil || !info.Mode().IsRegular() {
		return errors.New("the Stalwart snapshot has no RocksDB checkpoint")
	}
	if info, err := os.Stat(filepath.Join(path, "blobs")); err != nil || !info.IsDir() {
		return errors.New("the Stalwart snapshot has no filesystem blobs")
	}
	return nil
}
