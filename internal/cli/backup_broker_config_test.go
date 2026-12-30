package cli_test

import (
	"testing"

	"github.com/nostreka/wepwawet/internal/cli"
)

// Catches: the application broker dropping one root-owned Kopia repository or
// accepting repository selection from a deployment payload instead.
func TestBackupBrokerConfigReadsKopiaPlatformState(t *testing.T) {
	t.Setenv("WEPWAWET_KOPIA_BIN", "/usr/local/bin/kopia")
	t.Setenv("WEPWAWET_KOPIA_SFTP_CONFIG", "/etc/wepwawet-kopia/sftp.config")
	t.Setenv("WEPWAWET_KOPIA_B2_CONFIG", "/etc/wepwawet-kopia/b2.config")
	t.Setenv("WEPWAWET_KOPIA_PASSWORD_FILE", "/etc/wepwawet-kopia/passphrase")
	t.Setenv("WEPWAWET_KOPIA_LOCK", "/run/lock/wepwawet-kopia.lock")
	t.Setenv("WEPWAWET_HOST_SOURCES_FILE", "/etc/wepwawet-kopia/host-sources.json")
	cfg := cli.BackupBrokerConfig()
	if cfg.KopiaBin != "/usr/local/bin/kopia" ||
		cfg.Repositories["mnemosyne-sftp"] != "/etc/wepwawet-kopia/sftp.config" ||
		cfg.Repositories["mnemosyne-b2"] != "/etc/wepwawet-kopia/b2.config" ||
		cfg.PasswordFile != "/etc/wepwawet-kopia/passphrase" ||
		cfg.LockPath != "/run/lock/wepwawet-kopia.lock" ||
		cfg.HostSourcesFile != "/etc/wepwawet-kopia/host-sources.json" {
		t.Fatalf("broker config dropped Kopia platform state: %+v", cfg)
	}
}

func TestBackupBrokerConfigSeszatUsers(t *testing.T) {
	t.Run("legacy single user", func(t *testing.T) {
		t.Setenv("WEPWAWET_SESZAT_USER", "jamie")
		t.Setenv("WEPWAWET_SESZAT_USERS", "")
		cfg := cli.BackupBrokerConfig()
		if len(cfg.SeszatExports) != 1 || cfg.SeszatExports["seszat-state"] == nil {
			t.Fatalf("legacy WEPWAWET_SESZAT_USER not loaded: %+v", cfg.SeszatExports)
		}
	})
	t.Run("default plus named source", func(t *testing.T) {
		t.Setenv("WEPWAWET_SESZAT_USER", "jamie")
		t.Setenv("WEPWAWET_SESZAT_USERS", "seszat-state-lee=lee")
		cfg := cli.BackupBrokerConfig()
		if len(cfg.SeszatExports) != 2 || cfg.SeszatExports["seszat-state"] == nil || cfg.SeszatExports["seszat-state-lee"] == nil {
			t.Fatalf("multi-owner Seszat map not loaded: %+v", cfg.SeszatExports)
		}
	})
	t.Run("invalid mapping fails closed", func(t *testing.T) {
		t.Setenv("WEPWAWET_SESZAT_USER", "jamie")
		t.Setenv("WEPWAWET_SESZAT_USERS", "seszat-state-lee=jamie")
		cfg := cli.BackupBrokerConfig()
		if len(cfg.SeszatExports) != 0 || cfg.SeszatExport != nil {
			t.Fatalf("conflicting Seszat user mapping did not fail closed: %+v", cfg.SeszatExports)
		}
	})
}
