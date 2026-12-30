package target_test

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"github.com/nostreka/wepwawet/internal/target"
)

// mnemosyneBundle is the exact field set OpenBao holds for the whole fleet.
var mnemosyneBundle = map[string]string{
	"storagebox_host":        "u1.your-storagebox.de",
	"storagebox_username":    "u1",
	"storagebox_private_key": "-----BEGIN OPENSSH PRIVATE KEY-----\nnot-a-real-key\n",
	"storagebox_known_hosts": "u1.your-storagebox.de ssh-ed25519 AAAA",
	"b2_key_id":              "bucket-wide-key-id",
	"b2_application_key":     "bucket-wide-application-key",
	"kopia_passphrase":       "repository-passphrase",
}

func mnemosyneConfig(t *testing.T, dir string) target.MnemosyneConfig {
	t.Helper()
	config := target.MnemosyneConfig{
		KopiaBin: "/usr/local/bin/kopia",
		TargetID: "alder",
		Repositories: map[string]string{
			target.DestinationMnemosyneSFTP: filepath.Join(dir, "mnemosyne-sftp.config"),
			target.DestinationMnemosyneB2:   filepath.Join(dir, "mnemosyne-b2.config"),
		},
		PasswordFile: filepath.Join(dir, "passphrase"),
		CacheRoot:    filepath.Join(dir, "cache"),
		LockPath:     filepath.Join(dir, "kopia.lock"),
		Access: target.MnemosyneAccess{
			SFTPRoot:       "repository",
			SFTPPort:       23,
			SFTPKeyFile:    filepath.Join(dir, "storagebox.key"),
			SFTPKnownHosts: filepath.Join(dir, "storagebox.known-hosts"),
			B2Bucket:       "nostreka-mnemosyne",
			B2Endpoint:     "s3.eu-central-003.backblazeb2.com",
			B2Region:       "eu-central-003",
		},
		Retention: map[string]target.MnemosyneRetention{
			target.DestinationMnemosyneSFTP: {SixHourly: 28, Daily: 30, Monthly: 12},
			target.DestinationMnemosyneB2:   {Daily: 30},
		},
	}
	config, err := target.ApplyMnemosyneBundle(config, mnemosyneBundle)
	if err != nil {
		t.Fatalf("apply bundle: %v", err)
	}
	return config
}

// Catches: a fresh B2 repository created without 30-day COMPLIANCE object
// locks, without the per-target prefix, or without lock-extending full
// maintenance, and a Storage Box repository created outside its target path.
func TestEnsureMnemosyneRepositoriesCreatesDeterministicProtectedRepositories(t *testing.T) {
	dir := t.TempDir()
	config := mnemosyneConfig(t, dir)
	var commands []string
	var b2Credentials bool
	config.Run = func(env []string, _ string, args ...string) ([]byte, error) {
		joined := strings.Join(args, " ")
		commands = append(commands, joined)
		if strings.Contains(joined, "repository status") {
			for _, entry := range env {
				if strings.HasPrefix(entry, "AWS_SECRET_ACCESS_KEY=") {
					b2Credentials = true
				}
			}
			if !strings.Contains(joined, "mnemosyne-b2.config") {
				return json.Marshal(map[string]any{"storage": map[string]any{
					"type": "sftp", "config": map[string]any{"path": "repository/alder"},
				}})
			}
			return json.Marshal(map[string]any{"storage": map[string]any{
				"type": "s3", "config": map[string]any{
					"bucket": "nostreka-mnemosyne", "prefix": "alder/",
				},
			}})
		}
		if strings.Contains(joined, "repository connect") {
			// Neither repository exists yet, so connecting must fail first.
			return nil, errors.New("repository not initialized")
		}
		if strings.Contains(joined, "repository create") {
			if err := os.WriteFile(args[1], []byte("{}"), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		return nil, nil
	}
	statuses, err := target.EnsureMnemosyneRepositories(config)
	if err != nil {
		t.Fatalf("ensure: %v", err)
	}
	if len(statuses) != 2 || !statuses[0].Created || !statuses[1].Created {
		t.Fatalf("both repositories should have been created: %+v", statuses)
	}
	if statuses[0].Location != "repository/alder" || statuses[1].Location != "alder/" {
		t.Fatalf("repository locations are not derived from the target id: %+v", statuses)
	}
	if !b2Credentials {
		t.Fatal("the bucket-wide B2 key never reached kopia through the environment")
	}
	find := func(needle string) string {
		t.Helper()
		for _, command := range commands {
			if strings.Contains(command, needle) {
				return command
			}
		}
		t.Fatalf("no command matched %q in %v", needle, commands)
		return ""
	}
	create := find("repository create s3")
	for _, want := range []string{
		"--prefix alder/", "--bucket nostreka-mnemosyne",
		"--retention-mode COMPLIANCE", "--retention-period 30d",
	} {
		if !strings.Contains(create, want) {
			t.Fatalf("B2 create is missing %q: %s", want, create)
		}
	}
	if sftp := find("repository create sftp"); !strings.Contains(sftp, "--path repository/alder") {
		t.Fatalf("Storage Box create is not rooted at the target path: %s", sftp)
	}
	b2Maintenance := find("mnemosyne-b2.config maintenance set")
	for _, want := range []string{"--full-interval 168h", "--extend-object-locks true", "--owner me"} {
		if !strings.Contains(b2Maintenance, want) {
			t.Fatalf("B2 maintenance is missing %q: %s", want, b2Maintenance)
		}
	}
	sftpRetention := find("mnemosyne-sftp.config policy set")
	for _, want := range []string{"--keep-latest 28", "--keep-daily 30", "--keep-monthly 12"} {
		if !strings.Contains(sftpRetention, want) {
			t.Fatalf("Storage Box retention is missing %q: %s", want, sftpRetention)
		}
	}
	b2Retention := find("mnemosyne-b2.config policy set")
	for _, want := range []string{"--keep-latest 0", "--keep-daily 30", "--keep-monthly 0"} {
		if !strings.Contains(b2Retention, want) {
			t.Fatalf("B2 retention is missing %q: %s", want, b2Retention)
		}
	}
	// A credential value must never appear in an argument vector.
	for _, command := range commands {
		for _, value := range mnemosyneBundle {
			if strings.Contains(command, value) && value != mnemosyneBundle["storagebox_host"] &&
				value != mnemosyneBundle["storagebox_username"] {
				t.Fatalf("a credential value reached argv: %s", command)
			}
		}
	}
	// Only the halves a later capture still needs are on disk, root-only.
	for _, path := range []string{
		config.PasswordFile, config.Access.SFTPKeyFile, config.Access.SFTPKnownHosts,
	} {
		info, err := os.Stat(path)
		if err != nil {
			t.Fatalf("bundle file %s: %v", path, err)
		}
		if info.Mode().Perm() != 0o600 {
			t.Fatalf("bundle file %s is %v, not root-only", path, info.Mode().Perm())
		}
	}
	for _, name := range []string{"b2.key-id", "b2.application-key"} {
		if _, err := os.Stat(filepath.Join(dir, name)); err == nil {
			t.Fatalf("the bucket-wide B2 key was written to %s", name)
		}
	}
}

// Catches: an existing configuration that opens another target's repository is
// silently reused, so one target captures into another target's history.
func TestEnsureMnemosyneRepositoriesRefusesAnotherTargetsRepository(t *testing.T) {
	dir := t.TempDir()
	config := mnemosyneConfig(t, dir)
	if err := os.WriteFile(config.Repositories[target.DestinationMnemosyneSFTP], []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	config.Run = func(_ []string, _ string, args ...string) ([]byte, error) {
		if strings.Contains(strings.Join(args, " "), "repository status") {
			return json.Marshal(map[string]any{"storage": map[string]any{
				"type": "sftp", "config": map[string]any{"path": "repository/dogwood"},
			}})
		}
		return nil, nil
	}
	if _, err := target.EnsureMnemosyneRepositories(config); err == nil {
		t.Fatal("provisioning accepted a configuration opening another target's repository")
	}
}

// Catches: provisioning rewriting a repository configuration while a capture
// or a read-back runs Kopia with it.
func TestMnemosyneProvisioningWaitsForCapturesAndReadbacks(t *testing.T) {
	for _, suffix := range []string{"", ".readback"} {
		cfg := mnemosyneConfig(t, t.TempDir())
		cfg.Run = func([]string, string, ...string) ([]byte, error) {
			t.Fatal("provisioning ran Kopia beside other repository work")
			return nil, nil
		}
		held, err := os.OpenFile(cfg.LockPath+suffix, os.O_CREATE|os.O_RDWR, 0o600)
		if err != nil {
			t.Fatal(err)
		}
		defer held.Close()
		if err := syscall.Flock(int(held.Fd()), syscall.LOCK_EX); err != nil {
			t.Fatal(err)
		}
		if _, err := target.EnsureMnemosyneRepositories(cfg); err == nil || !strings.Contains(err.Error(), "lock is held") {
			t.Fatalf("provisioning with %q held = %v", "lock"+suffix, err)
		}
	}
}
