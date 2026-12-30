package target

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/nostreka/wepwawet/internal/contract"
)

// The fleet deliberately shares one global Mnemosyne access bundle: the main
// Storage Box identity, one bucket-wide B2 key and one repository passphrase.
// Isolation between targets comes from a deterministic repository location
// derived from the target id, never from a per-target credential.
const (
	// MnemosyneFullMaintenanceInterval is how often each repository runs full
	// maintenance. On B2 that cycle also extends the 30-day COMPLIANCE object
	// locks, so every lock is renewed with more than three weeks of margin.
	MnemosyneFullMaintenanceInterval = "168h"
	// MnemosyneObjectLockMode and MnemosyneObjectLockPeriod are the immutable
	// B2 contract: no operator, including the account root, can shorten or
	// remove retention inside the period.
	MnemosyneObjectLockMode   = "COMPLIANCE"
	MnemosyneObjectLockPeriod = "30d"
)

// MnemosyneRetention is one destination's keep policy, expressed in the
// catalog's classes. Kopia has no six-hourly class: with four points a day the
// six-hourly count is exactly the number of most recent points to keep.
type MnemosyneRetention struct {
	SixHourly int
	Daily     int
	Monthly   int
}

func (r MnemosyneRetention) validate(destination string) error {
	switch destination {
	case DestinationMnemosyneSFTP:
		if r.SixHourly < 1 || r.Daily < 1 || r.Monthly < 1 {
			return fmt.Errorf("%s retention must keep six-hourly, daily and monthly points", destination)
		}
	case DestinationMnemosyneB2:
		if r.SixHourly != 0 || r.Daily < 1 || r.Monthly != 0 {
			return fmt.Errorf("%s retention must keep daily points only", destination)
		}
	}
	return nil
}

// MnemosyneAccess describes both destinations. The value-free fields are
// service configuration; the identity and key fields are completed from the
// delivered bundle. Nothing here is chosen by a deployment, a target daemon or
// a request.
type MnemosyneAccess struct {
	// SFTPRoot is the Storage Box directory that holds one subtree per target.
	// The read-only recovery subaccount is rooted at exactly this directory.
	SFTPRoot string
	SFTPPort int
	// SFTPKeyFile and SFTPKnownHosts are the root-only files the connected
	// repository configuration keeps referring to, so they outlive this
	// process. The provisioner writes them from the bundle.
	SFTPKeyFile    string
	SFTPKnownHosts string
	SFTPHost       string
	SFTPUsername   string

	B2Bucket   string
	B2Endpoint string
	B2Region   string
	// B2KeyID and B2ApplicationKey are the one bucket-wide writer key. They
	// reach Kopia by environment only, which persists them inside the
	// root-only repository configuration; they never touch a file of ours,
	// an argument vector or a log line.
	B2KeyID          string
	B2ApplicationKey string
}

// MnemosyneConfig fixes everything the repository provisioner executes. Like
// both brokers it is entirely root-owned service state.
type MnemosyneConfig struct {
	KopiaBin string
	// TargetID is the enrolled target whose two repositories this provisions.
	// It is the only input the repository locations are derived from.
	TargetID string
	// Repositories maps each destination to the Kopia configuration file this
	// provisioner creates or refreshes for it.
	Repositories map[string]string
	PasswordFile string
	CacheRoot    string
	LockPath     string
	Access       MnemosyneAccess
	Retention    map[string]MnemosyneRetention
	Run          func(env []string, name string, args ...string) ([]byte, error)
}

func (c MnemosyneConfig) withDefaults() MnemosyneConfig {
	if c.KopiaBin == "" {
		c.KopiaBin = "/usr/local/bin/kopia"
	}
	if c.LockPath == "" {
		c.LockPath = DefaultKopiaLock
	}
	if c.Access.SFTPPort == 0 {
		c.Access.SFTPPort = 23
	}
	if c.Access.SFTPRoot == "" {
		c.Access.SFTPRoot = "repository"
	}
	if c.Run == nil {
		c.Run = BrokerConfig{}.withDefaults().Run
	}
	return c
}

// MnemosyneLocation is one target's deterministic repository location beneath
// a destination. It is derived from the target id alone, so the physical
// recovery root can find any target's repository knowing only its name.
func MnemosyneLocation(destination, sftpRoot, targetID string) (string, error) {
	if err := contract.ValidIdent(targetID); err != nil {
		return "", errors.New("the backup target id is not a valid identity")
	}
	switch destination {
	case DestinationMnemosyneSFTP:
		root := strings.Trim(strings.TrimSpace(sftpRoot), "/")
		if root == "" || strings.Contains(root, "..") {
			return "", errors.New("the Storage Box repository root is unusable")
		}
		return path.Join(root, targetID), nil
	case DestinationMnemosyneB2:
		// A trailing slash makes the prefix a bucket directory rather than a
		// name prefix that a differently named target could fall inside.
		return targetID + "/", nil
	}
	return "", errors.New("unknown Mnemosyne destination")
}

// MnemosyneRepositoryStatus is one destination's value-free provisioning
// outcome. It names locations and shape, never a credential.
type MnemosyneRepositoryStatus struct {
	Destination string
	Location    string
	Created     bool
	Retention   MnemosyneRetention
}

// String is the one operator line per destination.
func (s MnemosyneRepositoryStatus) String() string {
	state := "connected"
	if s.Created {
		state = "created"
	}
	line := fmt.Sprintf("%s location=%s state=%s keep-latest=%d keep-daily=%d keep-monthly=%d full-maintenance=%s",
		s.Destination, s.Location, state, s.Retention.SixHourly, s.Retention.Daily,
		s.Retention.Monthly, MnemosyneFullMaintenanceInterval)
	if s.Destination == DestinationMnemosyneB2 {
		line += fmt.Sprintf(" object-lock=%s/%s extend-object-locks=true",
			MnemosyneObjectLockMode, MnemosyneObjectLockPeriod)
	}
	return line
}

// kopiaStorage is the part of `kopia repository status --json` that proves
// which storage a configuration file is actually connected to.
type kopiaStorage struct {
	Storage struct {
		Type   string `json:"type"`
		Config struct {
			Path   string `json:"path"`
			Prefix string `json:"prefix"`
			Bucket string `json:"bucket"`
		} `json:"config"`
	} `json:"storage"`
}

// EnsureMnemosyneRepositories connects this target's two deterministic
// repositories, creating either one that does not exist yet, and applies the
// destination's retention and maintenance shape. It is idempotent: a target
// that already holds both connected repositories only has its shape refreshed.
func EnsureMnemosyneRepositories(cfg MnemosyneConfig) ([]MnemosyneRepositoryStatus, error) {
	cfg = cfg.withDefaults()
	if err := contract.ValidIdent(cfg.TargetID); err != nil {
		return nil, errors.New("the backup target id is not a valid identity")
	}
	env, err := kopiaEnv(BrokerConfig{PasswordFile: cfg.PasswordFile})
	if err != nil {
		return nil, errors.New("the repository passphrase is not readable")
	}
	b2Env, err := mnemosyneB2Env(cfg.Access)
	if err != nil {
		return nil, err
	}
	// Provisioning rewrites the configuration every Kopia command opens, so it
	// races neither a capture nor a read-back.
	for _, path := range []string{cfg.LockPath, readbackLock(cfg.LockPath)} {
		release, err := lockBroker(path)
		if err != nil {
			return nil, errors.New("the Kopia repository lock is held")
		}
		defer release()
	}

	statuses := make([]MnemosyneRepositoryStatus, 0, len(Destinations))
	for _, destination := range Destinations {
		status, err := ensureMnemosyneRepository(cfg, destination, env, b2Env)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", destination, err)
		}
		statuses = append(statuses, status)
	}
	return statuses, nil
}

func ensureMnemosyneRepository(cfg MnemosyneConfig, destination string,
	env, b2Env []string) (MnemosyneRepositoryStatus, error) {
	config := cfg.Repositories[destination]
	if config == "" {
		return MnemosyneRepositoryStatus{}, errors.New("no repository configuration file is configured")
	}
	retention, ok := cfg.Retention[destination]
	if !ok {
		return MnemosyneRepositoryStatus{}, errors.New("no retention is configured for this destination")
	}
	if err := retention.validate(destination); err != nil {
		return MnemosyneRepositoryStatus{}, err
	}
	location, err := MnemosyneLocation(destination, cfg.Access.SFTPRoot, cfg.TargetID)
	if err != nil {
		return MnemosyneRepositoryStatus{}, err
	}
	if destination == DestinationMnemosyneB2 {
		env = append(append([]string(nil), env...), b2Env...)
	}
	status := MnemosyneRepositoryStatus{
		Destination: destination, Location: location, Retention: retention,
	}
	connected, err := mnemosyneConnected(cfg, destination, config, location, env)
	if err != nil {
		return MnemosyneRepositoryStatus{}, err
	}
	// Connecting is both how a repository is opened for the first time and how
	// a rotated storage credential is persisted into the configuration, so it
	// runs every time. Creating an existing repository is refused by Kopia, so
	// an unreachable destination can never silently start a second one.
	if _, err := cfg.Run(env, cfg.KopiaBin, mnemosyneConnectArgs(cfg, destination, config, location)...); err != nil {
		if connected {
			return MnemosyneRepositoryStatus{}, errors.New("the connected repository could not be reopened")
		}
		if _, err := cfg.Run(env, cfg.KopiaBin, mnemosyneCreateArgs(cfg, destination, config, location)...); err != nil {
			return MnemosyneRepositoryStatus{}, errors.New("the repository could neither be connected nor created")
		}
		status.Created = true
	}
	verified, err := mnemosyneConnected(cfg, destination, config, location, env)
	if err != nil {
		return MnemosyneRepositoryStatus{}, err
	}
	if !verified {
		return MnemosyneRepositoryStatus{}, errors.New("the repository did not report its expected location")
	}
	if _, err := cfg.Run(env, cfg.KopiaBin, mnemosyneRetentionArgs(config, retention)...); err != nil {
		return MnemosyneRepositoryStatus{}, errors.New("the repository retention policy could not be applied")
	}
	if _, err := cfg.Run(env, cfg.KopiaBin, mnemosyneMaintenanceArgs(destination, config)...); err != nil {
		return MnemosyneRepositoryStatus{}, errors.New("the repository maintenance shape could not be applied")
	}
	return status, nil
}

// mnemosyneConnected reports whether the configuration file already opens this
// target's own repository. A configuration pointing anywhere else is a hard
// failure rather than something to reconnect over: silently replacing it would
// either abandon captured history or write this target into another one's
// repository.
func mnemosyneConnected(cfg MnemosyneConfig, destination, config, location string,
	env []string) (bool, error) {
	if _, err := os.Stat(config); err != nil {
		return false, nil
	}
	raw, err := cfg.Run(env, cfg.KopiaBin, "--config-file", config, "repository", "status", "--json")
	if err != nil {
		return false, nil
	}
	var status kopiaStorage
	if json.Unmarshal(raw, &status) != nil {
		return false, errors.New("the repository status could not be decoded")
	}
	switch destination {
	case DestinationMnemosyneSFTP:
		if status.Storage.Type != "sftp" || status.Storage.Config.Path != location {
			return false, errors.New("the repository configuration opens another Storage Box location")
		}
	case DestinationMnemosyneB2:
		if status.Storage.Type != "s3" || status.Storage.Config.Bucket != cfg.Access.B2Bucket ||
			status.Storage.Config.Prefix != location {
			return false, errors.New("the repository configuration opens another bucket location")
		}
	}
	return true, nil
}

func mnemosyneStorageArgs(cfg MnemosyneConfig, destination, location string) []string {
	switch destination {
	case DestinationMnemosyneSFTP:
		return []string{"sftp",
			"--host", cfg.Access.SFTPHost,
			"--port", strconv.Itoa(cfg.Access.SFTPPort),
			"--username", cfg.Access.SFTPUsername,
			"--path", location,
			"--keyfile", cfg.Access.SFTPKeyFile,
			"--known-hosts", cfg.Access.SFTPKnownHosts}
	default:
		// B2's native backend cannot hold object locks, so the immutable
		// destination must be reached through its S3-compatible API.
		return []string{"s3",
			"--bucket", cfg.Access.B2Bucket,
			"--endpoint", cfg.Access.B2Endpoint,
			"--region", cfg.Access.B2Region,
			"--prefix", location}
	}
}

func mnemosyneConnectArgs(cfg MnemosyneConfig, destination, config, location string) []string {
	args := []string{"--config-file", config, "repository", "connect"}
	args = append(args, mnemosyneStorageArgs(cfg, destination, location)...)
	return append(args, mnemosyneCacheArgs(cfg, destination)...)
}

func mnemosyneCreateArgs(cfg MnemosyneConfig, destination, config, location string) []string {
	args := []string{"--config-file", config, "repository", "create"}
	args = append(args, mnemosyneStorageArgs(cfg, destination, location)...)
	args = append(args, "--description", "nostreka-mnemosyne-"+cfg.TargetID+"-"+destination)
	if destination == DestinationMnemosyneB2 {
		args = append(args, "--retention-mode", MnemosyneObjectLockMode,
			"--retention-period", MnemosyneObjectLockPeriod)
	}
	return append(args, mnemosyneCacheArgs(cfg, destination)...)
}

// mnemosyneCacheArgs keeps each repository's bounded local cache in its own
// root-owned directory. The cache is never proportional to the protected data.
func mnemosyneCacheArgs(cfg MnemosyneConfig, destination string) []string {
	if cfg.CacheRoot == "" {
		return nil
	}
	return []string{"--cache-directory", path.Join(cfg.CacheRoot, destination)}
}

// mnemosyneRetentionArgs writes the catalog's keep policy onto the repository
// itself, so retention survives without a running Wepwawet instance. The
// SFTP-only foundation histories inherit just the latest count.
func mnemosyneRetentionArgs(config string, retention MnemosyneRetention) []string {
	return []string{"--config-file", config, "policy", "set", "--global",
		"--keep-latest", strconv.Itoa(retention.SixHourly),
		"--keep-hourly", "0",
		"--keep-daily", strconv.Itoa(retention.Daily),
		"--keep-weekly", "0",
		"--keep-monthly", strconv.Itoa(retention.Monthly),
		"--keep-annual", "0"}
}

// mnemosyneMaintenanceArgs claims maintenance for this target's own root, so
// the cycle actually runs beside its captures instead of waiting for an owner
// that never connects.
func mnemosyneMaintenanceArgs(destination, config string) []string {
	args := []string{"--config-file", config, "maintenance", "set",
		"--owner", "me",
		"--enable-quick", "true",
		"--enable-full", "true",
		"--full-interval", MnemosyneFullMaintenanceInterval}
	if destination == DestinationMnemosyneB2 {
		args = append(args, "--extend-object-locks", "true")
	}
	return args
}

// mnemosyneB2Env hands the one bucket-wide writer key to Kopia's S3 backend
// through the environment Kopia documents for it.
func mnemosyneB2Env(access MnemosyneAccess) ([]string, error) {
	if access.B2KeyID == "" || access.B2ApplicationKey == "" {
		return nil, errors.New("the bucket-wide B2 writer key is missing from the delivered bundle")
	}
	return []string{
		"AWS_ACCESS_KEY_ID=" + access.B2KeyID,
		"AWS_SECRET_ACCESS_KEY=" + access.B2ApplicationKey,
	}, nil
}

// The exact fields of the one global Mnemosyne access bundle in OpenBao.
const (
	MnemosyneFieldStorageBoxHost      = "storagebox_host"
	MnemosyneFieldStorageBoxUsername  = "storagebox_username"
	MnemosyneFieldStorageBoxKey       = "storagebox_private_key"
	MnemosyneFieldStorageBoxKnownHost = "storagebox_known_hosts"
	MnemosyneFieldB2KeyID             = "b2_key_id"
	MnemosyneFieldB2ApplicationKey    = "b2_application_key"
	MnemosyneFieldKopiaPassphrase     = "kopia_passphrase"
)

// ApplyMnemosyneBundle completes a configuration from one delivered bundle. It
// writes only the halves that must outlive this process — the Storage Box key
// and its known_hosts, which the connected repository configuration keeps
// referring to, and the passphrase both brokers read on every capture — as
// root-only files. The bucket-wide B2 key stays in memory.
func ApplyMnemosyneBundle(cfg MnemosyneConfig, bundle map[string]string) (MnemosyneConfig, error) {
	for _, field := range []string{
		MnemosyneFieldStorageBoxHost, MnemosyneFieldStorageBoxUsername,
		MnemosyneFieldStorageBoxKey, MnemosyneFieldStorageBoxKnownHost,
		MnemosyneFieldB2KeyID, MnemosyneFieldB2ApplicationKey, MnemosyneFieldKopiaPassphrase,
	} {
		if strings.TrimSpace(bundle[field]) == "" {
			return MnemosyneConfig{}, fmt.Errorf("the delivered bundle has no %s", field)
		}
	}
	cfg.Access.SFTPHost = strings.TrimSpace(bundle[MnemosyneFieldStorageBoxHost])
	cfg.Access.SFTPUsername = strings.TrimSpace(bundle[MnemosyneFieldStorageBoxUsername])
	cfg.Access.B2KeyID = strings.TrimSpace(bundle[MnemosyneFieldB2KeyID])
	cfg.Access.B2ApplicationKey = strings.TrimSpace(bundle[MnemosyneFieldB2ApplicationKey])
	files := []struct {
		path  string
		value string
	}{
		{cfg.Access.SFTPKeyFile, bundle[MnemosyneFieldStorageBoxKey]},
		{cfg.Access.SFTPKnownHosts, bundle[MnemosyneFieldStorageBoxKnownHost]},
		{cfg.PasswordFile, bundle[MnemosyneFieldKopiaPassphrase]},
	}
	for _, file := range files {
		if file.path == "" {
			return MnemosyneConfig{}, errors.New("a root-only bundle file has no configured path")
		}
		if err := writeRootOnlyFile(file.path, file.value); err != nil {
			return MnemosyneConfig{}, errors.New("a root-only bundle file could not be written")
		}
	}
	return cfg, nil
}

// writeRootOnlyFile replaces one root-only file atomically. A reader never sees
// a half-written credential, and the value never passes through argv.
func writeRootOnlyFile(path, value string) error {
	if !strings.HasSuffix(value, "\n") {
		value += "\n"
	}
	dir := filepath.Dir(path)
	temporary, err := os.CreateTemp(dir, ".mnemosyne-")
	if err != nil {
		return err
	}
	temporaryPath := temporary.Name()
	defer os.Remove(temporaryPath)
	if err := temporary.Chmod(0o600); err != nil {
		temporary.Close()
		return err
	}
	if _, err := temporary.WriteString(value); err != nil {
		temporary.Close()
		return err
	}
	if err := temporary.Sync(); err != nil {
		temporary.Close()
		return err
	}
	if err := temporary.Close(); err != nil {
		return err
	}
	return os.Rename(temporaryPath, path)
}
