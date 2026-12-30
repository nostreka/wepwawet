package target_test

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/nostreka/wepwawet/internal/target"
)

func serveStalwartCapture(t *testing.T, h *stoppedHarness, cfg target.BrokerConfig) target.BackupResult {
	t.Helper()
	request := target.BackupRequest{
		Version: 1, Action: target.ActionCapture,
		Point: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", Kind: target.KindManual,
		Deployment: "mail", Unit: "stalwart", Backup: "data", Volume: "data",
		Policy: "standard", Consistency: "stalwart", Containers: h.receipt,
		Destinations: []string{"mnemosyne-sftp", "mnemosyne-b2"},
	}
	body, err := json.Marshal(request)
	if err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if err := target.ServeBackupBroker(bytes.NewReader(body), &out, cfg); err != nil {
		t.Fatal(err)
	}
	var result target.BackupResult
	if err := json.Unmarshal(out.Bytes(), &result); err != nil {
		t.Fatal(err)
	}
	if err := target.ValidateBackupResult(result, request); err != nil {
		t.Fatal(err)
	}
	return result
}

// Catches: a failed destination makes a retry capture newer mail, releases the
// only preserved point too early, falls back to stopping the mail server, or
// refuses a unit whose last deployment replaced only another service.
func TestStalwartCaptureRetainsOnlinePointUntilBothDestinationsSucceed(t *testing.T) {
	h := newStoppedHarness(t)
	h.containers[0]["Mounts"].([]map[string]any)[0]["Destination"] = "/var/lib/stalwart"
	h.receipt = map[string]string{"writer": "writer", "sidecar": "sidecar"}
	h.containers = append(h.containers, h.container("sidecar", true, "mail", "stalwart", "sha-two"))
	cfg := h.config()
	point := filepath.Join(h.mount, ".snapshots", "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
	previous := "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	if err := os.MkdirAll(filepath.Join(h.mount, ".snapshots", previous), 0o700); err != nil {
		t.Fatal(err)
	}
	prepared, released, superseded := 0, 0, 0
	cfg.Run = func(env []string, name string, args ...string) ([]byte, error) {
		if name == "docker" && len(args) == 5 && args[0] == "exec" {
			h.commands = append(h.commands, name+" "+strings.Join(args, " "))
			switch args[3] {
			case "--snapshot":
				if _, err := os.Stat(point); os.IsNotExist(err) {
					prepared++
					if err := os.MkdirAll(filepath.Join(point, "blobs"), 0o700); err != nil {
						t.Fatal(err)
					}
					if err := os.WriteFile(filepath.Join(point, "CURRENT"), []byte("original-point"), 0o600); err != nil {
						t.Fatal(err)
					}
				}
			case "--snapshot-release":
				if args[4] == previous {
					superseded++
					return nil, os.RemoveAll(filepath.Join(h.mount, ".snapshots", previous))
				}
				if !h.created["sftp.config"] || !h.created["b2.config"] {
					t.Fatal("snapshot released before both destinations held it")
				}
				released++
				return nil, os.RemoveAll(point)
			default:
				t.Fatalf("unexpected Stalwart command: %v", args)
			}
			return nil, nil
		}
		if name == "kopia" && strings.Contains(strings.Join(args, " "), " snapshot create ") {
			if args[len(args)-1] != point {
				t.Fatal("Kopia read the live volume instead of the preserved point")
			}
			if contents, err := os.ReadFile(filepath.Join(point, "CURRENT")); err != nil || string(contents) != "original-point" {
				t.Fatal("retry did not preserve the original point")
			}
		}
		return h.run(env, name, args...)
	}
	h.failCreate["b2.config"] = true
	if result := serveStalwartCapture(t, h, cfg); result.Outcome != "failed" {
		t.Fatalf("expected failed destination, got %+v", result)
	}
	if released != 0 {
		t.Fatal("failed destination released the snapshot")
	}
	if err := os.WriteFile(filepath.Join(h.mount, "data.sst"), []byte("new mail"), 0o600); err != nil {
		t.Fatal(err)
	}
	h.failCreate["b2.config"] = false
	if result := serveStalwartCapture(t, h, cfg); result.Outcome != "succeeded" {
		t.Fatalf("retry failed: %+v", result)
	}
	if prepared != 1 || released != 1 || superseded != 1 || h.indexOf("docker stop") >= 0 || h.indexOf("docker start") >= 0 {
		t.Fatalf("unexpected lifecycle: prepared=%d released=%d superseded=%d commands=%v", prepared, released, superseded, h.commands)
	}
}

// Catches: the root backup broker executes a snapshot against the wrong
// volume, ignores another writer, or follows a service-provided symlink.
func TestStalwartCaptureRejectsWrongVolumeAndUnsafeSnapshot(t *testing.T) {
	for _, scenario := range []string{"wrong mount", "other writer", "symlink"} {
		t.Run(scenario, func(t *testing.T) {
			h := newStoppedHarness(t)
			mount := h.containers[0]["Mounts"].([]map[string]any)[0]
			mount["Destination"] = "/var/lib/stalwart"
			if scenario == "wrong mount" {
				mount["Destination"] = "/etc/stalwart"
			}
			if scenario == "other writer" {
				h.containers = append(h.containers, h.binder("outsider", h.mount, true))
			}
			if scenario == "symlink" {
				root := filepath.Join(h.mount, ".snapshots")
				if err := os.MkdirAll(root, 0o700); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink(h.dir, filepath.Join(root, "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")); err != nil {
					t.Fatal(err)
				}
			}
			if result := serveStalwartCapture(t, h, h.config()); result.Outcome != "failed" || result.Category != "ownership" {
				t.Fatalf("unsafe source was not rejected: %+v", result)
			}
			if len(h.created) != 0 || h.indexOf("docker stop") >= 0 {
				t.Fatal("unsafe source caused upload or downtime")
			}
		})
	}
}
