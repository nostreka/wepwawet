package target_test

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/nostreka/wepwawet/internal/target"
)

// Catches: an application capture invoking a legacy backend, using a
// request-selected repository, or failing to return one snapshot per required
// standard destination.
func TestApplicationBrokerCapturesStandardDestinationsThroughKopia(t *testing.T) {
	dir, pathErr := filepath.EvalSymlinks(t.TempDir())
	if pathErr != nil {
		t.Fatal(pathErr)
	}
	passphrase := filepath.Join(dir, "passphrase")
	if err := os.WriteFile(passphrase, []byte("repository-password\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	mount := filepath.Join(dir, "volume")
	if err := os.Mkdir(mount, 0o700); err != nil {
		t.Fatal(err)
	}
	created := map[string]bool{}
	var commands []string
	run := func(_ []string, name string, args ...string) ([]byte, error) {
		commands = append(commands, name+" "+strings.Join(args, " "))
		if name == "docker" && len(args) >= 2 && args[0] == "volume" && args[1] == "ls" {
			return []byte("memory_alder_uploads\n"), nil
		}
		if name == "docker" && len(args) >= 2 && args[0] == "volume" && args[1] == "inspect" {
			return json.Marshal([]map[string]any{{
				"Name": "memory_alder_uploads", "Mountpoint": mount, "Driver": "local",
				"Options": map[string]string{},
				"Labels": map[string]string{
					"com.wepwawet.deployment": "memory", "com.wepwawet.unit": "alder",
					"com.wepwawet.volume": "uploads",
				},
			}})
		}
		config := ""
		for index, arg := range args {
			if arg == "--config-file" && index+1 < len(args) {
				config = args[index+1]
			}
		}
		joined := strings.Join(args, " ")
		if strings.Contains(joined, " snapshot create ") {
			created[config] = true
			return nil, nil
		}
		if strings.Contains(joined, " snapshot list ") {
			if !created[config] {
				return []byte("[]"), nil
			}
			id := "sftp-snapshot"
			if config == "b2.config" {
				id = "b2-snapshot"
			}
			return json.Marshal([]map[string]any{{
				"id": id,
				"tags": map[string]string{
					"tag:wepwawet-backup-point": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
					"tag:wepwawet-deployment":   "memory", "tag:wepwawet-unit": "alder",
					"tag:wepwawet-backup": "uploads",
				},
			}})
		}
		return nil, nil
	}
	request := target.BackupRequest{
		Version: 1, Action: target.ActionCapture,
		Point: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", Kind: target.KindManual,
		Deployment: "memory", Unit: "alder", Backup: "uploads", Volume: "uploads",
		Policy: "standard", Consistency: "live",
		Destinations: []string{"mnemosyne-sftp", "mnemosyne-b2"},
	}
	body, _ := json.Marshal(request)
	var output bytes.Buffer
	err := target.ServeBackupBroker(bytes.NewReader(body), &output, target.BrokerConfig{
		KopiaBin: "kopia", Repositories: map[string]string{
			"mnemosyne-sftp": "sftp.config", "mnemosyne-b2": "b2.config",
		},
		PasswordFile: passphrase, LockPath: filepath.Join(dir, "kopia.lock"),
		Now:    func() time.Time { return time.Date(2026, 8, 31, 12, 0, 0, 0, time.UTC) },
		Run:    run,
		Docker: "docker", ReceiptRoot: filepath.Join(dir, "receipts"),
	})
	if err != nil {
		t.Fatal(err)
	}
	var result target.BackupResult
	if err := json.Unmarshal(output.Bytes(), &result); err != nil {
		t.Fatal(err)
	}
	if err := target.ValidateBackupResult(result, request); err != nil {
		t.Fatalf("broker returned an invalid point: %v: %s", err, output.String())
	}
	if result.Outcome != "succeeded" || len(result.Destinations) != 2 ||
		result.Destinations[0].Snapshot != "sftp-snapshot" ||
		result.Destinations[1].Snapshot != "b2-snapshot" {
		t.Fatalf("destination results = %+v", result.Destinations)
	}
	for _, command := range commands {
		if !strings.HasPrefix(command, "docker ") && !strings.HasPrefix(command, "kopia ") {
			t.Fatalf("application path invoked an unexpected backend: %s", command)
		}
	}
}

// Catches: activated coverage accepting a nonstandard policy or losing one of
// the platform-compiled standard capture destination sets.
func TestValidateBundleCoverageAcceptsOnlyCompleteStandardCaptures(t *testing.T) {
	coverage := target.BackupCoverage{
		ID: "application-database", Database: "application_database", Policy: "standard",
		Captures: []target.BackupCapture{
			{Name: "frequent", Schedule: "*-*-* 06,12,18:10:00 UTC", Delay: "45m", Destinations: []string{"mnemosyne-sftp"}},
			{Name: "daily", Schedule: "*-*-* 00:10:00 UTC", Delay: "45m", Destinations: []string{"mnemosyne-sftp", "mnemosyne-b2"}},
		},
	}
	if err := target.ValidateBundleCoverage(target.Bundle{Backups: []target.BackupCoverage{coverage}}); err != nil {
		t.Fatal(err)
	}
	coverage.Policy = "legacy-backend"
	if err := target.ValidateBundleCoverage(target.Bundle{Backups: []target.BackupCoverage{coverage}}); err == nil {
		t.Fatal("a nonstandard executable policy was accepted")
	}
	coverage.Policy = "standard"
	coverage.Captures[1].Destinations = []string{"mnemosyne-sftp"}
	if err := target.ValidateBundleCoverage(target.Bundle{Backups: []target.BackupCoverage{coverage}}); err == nil {
		t.Fatal("daily capture without B2 was accepted")
	}
}
