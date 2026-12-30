package target_test

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/nostreka/wepwawet/internal/target"
)

// stoppedHarness stands in for one target running a `consistency: stopped`
// application capture: the owned volume, the live containers the runtime
// reports, and an ordered log of every command the broker issued.
type stoppedHarness struct {
	dir        string
	mount      string
	capture    string
	containers []map[string]any
	receipt    map[string]string
	commands   []string
	created    map[string]bool
	failCreate map[string]bool
	copyErr    error
	copiedInto []string
}

func newStoppedHarness(t *testing.T) *stoppedHarness {
	t.Helper()
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	h := &stoppedHarness{
		dir: dir, mount: filepath.Join(dir, "volume"), capture: filepath.Join(dir, "capture"),
		created: map[string]bool{}, failCreate: map[string]bool{},
	}
	for _, path := range []string{h.mount, h.capture, filepath.Join(dir, "receipts")} {
		if err := os.MkdirAll(path, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(h.mount, "data.sst"), []byte("rocks"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "passphrase"), []byte("repository-password\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	h.containers = []map[string]any{h.container("writer", true, "mail", "stalwart", "sha-one", "stalwart_mail_data")}
	return h
}

// container is one live container report in the shape docker inspect returns.
func (h *stoppedHarness) container(id string, running bool, deployment, unit, sha string, volumes ...string) map[string]any {
	mounts := make([]map[string]any, 0, len(volumes))
	for _, volume := range volumes {
		mounts = append(mounts, map[string]any{"Type": "volume", "Name": volume, "RW": true})
	}
	labels := map[string]string{"com.wepwawet.desired_sha": sha, "com.docker.compose.service": id}
	if deployment != "" {
		labels["com.wepwawet.deployment"] = deployment
	}
	if unit != "" {
		labels["com.wepwawet.unit"] = unit
	}
	return map[string]any{
		"Id":     id,
		"Config": map[string]any{"Image": "stalwart:pinned", "Labels": labels},
		"State":  map[string]any{"Running": running},
		"Mounts": mounts,
	}
}

// binder is one container reaching a host path directly, the way a mounter
// that never names the volume does.
func (h *stoppedHarness) binder(id, source string, rw bool) map[string]any {
	return map[string]any{
		"Id":     id,
		"Config": map[string]any{"Image": "agent:pinned", "Labels": map[string]string{}},
		"State":  map[string]any{"Running": true},
		"Mounts": []map[string]any{{"Type": "bind", "Source": source, "RW": rw}},
	}
}

func (h *stoppedHarness) config() target.BrokerConfig {
	return target.BrokerConfig{
		KopiaBin: "kopia",
		Repositories: map[string]string{
			"mnemosyne-sftp": "sftp.config", "mnemosyne-b2": "b2.config",
		},
		PasswordFile: filepath.Join(h.dir, "passphrase"),
		LockPath:     filepath.Join(h.dir, "lock"),
		ReceiptRoot:  filepath.Join(h.dir, "receipts"),
		CaptureRoot:  h.capture,
		ScratchRoot:  filepath.Join(h.dir, "scratch"),
		StageCopy: func(source, destination string) error {
			h.commands = append(h.commands, "stage-copy "+source+" -> "+destination)
			h.copiedInto = append(h.copiedInto, destination)
			if h.copyErr != nil {
				return h.copyErr
			}
			return os.WriteFile(filepath.Join(destination, "data.sst"), []byte("rocks"), 0o600)
		},
		Run: h.run,
	}
}

func (h *stoppedHarness) run(_ []string, name string, args ...string) ([]byte, error) {
	h.commands = append(h.commands, name+" "+strings.Join(args, " "))
	joined := strings.Join(args, " ")
	if name == "docker" {
		switch {
		case strings.HasPrefix(joined, "volume ls"):
			return []byte("stalwart_mail_data\n"), nil
		case strings.HasPrefix(joined, "volume inspect"):
			return json.Marshal([]map[string]any{{
				"Name": "stalwart_mail_data", "Mountpoint": h.mount, "Driver": "local",
				"Options": map[string]string{},
				"Labels": map[string]string{
					"com.wepwawet.deployment": "mail", "com.wepwawet.unit": "stalwart",
					"com.wepwawet.volume": "data",
				},
			}})
		case strings.HasPrefix(joined, "ps"):
			ids := make([]string, 0, len(h.containers))
			for _, container := range h.containers {
				ids = append(ids, container["Id"].(string))
			}
			return []byte(strings.Join(ids, "\n") + "\n"), nil
		case strings.HasPrefix(joined, "inspect"):
			return json.Marshal(slices.DeleteFunc(slices.Clone(h.containers), func(container map[string]any) bool {
				return !slices.Contains(args[1:], container["Id"].(string))
			}))
		case strings.HasPrefix(joined, "stop"), strings.HasPrefix(joined, "start"):
			return nil, nil
		}
		return nil, nil
	}
	config := ""
	for index, arg := range args {
		if arg == "--config-file" && index+1 < len(args) {
			config = args[index+1]
		}
	}
	if strings.Contains(joined, " snapshot create ") {
		if h.failCreate[config] {
			return nil, errors.New("repository unreachable")
		}
		h.created[config] = true
		return nil, nil
	}
	if strings.Contains(joined, " snapshot list ") {
		if !h.created[config] {
			return []byte("[]"), nil
		}
		id := "sftp-snapshot"
		if config == "b2.config" {
			id = "b2-snapshot"
		}
		return json.Marshal([]map[string]any{{
			"id": id, "rootEntry": map[string]any{"obj": "k" + id},
			"tags": map[string]string{
				"tag:wepwawet-backup-point": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
				"tag:wepwawet-deployment":   "mail", "tag:wepwawet-unit": "stalwart",
				"tag:wepwawet-backup": "data",
			},
		}})
	}
	return nil, nil
}

func (h *stoppedHarness) serve(t *testing.T) target.BackupResult {
	t.Helper()
	request := target.BackupRequest{
		Version: 1, Action: target.ActionCapture,
		Point: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", Kind: target.KindManual,
		Deployment: "mail", Unit: "stalwart", Backup: "data", Volume: "data",
		Policy: "standard", Consistency: "stopped", Containers: h.receipt,
		Destinations: []string{"mnemosyne-sftp", "mnemosyne-b2"},
	}
	body, err := json.Marshal(request)
	if err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if err := target.ServeBackupBroker(bytes.NewReader(body), &out, h.config()); err != nil {
		t.Fatal(err)
	}
	var result target.BackupResult
	if err := json.Unmarshal(out.Bytes(), &result); err != nil {
		t.Fatalf("broker answer is not one result: %v", err)
	}
	if err := target.ValidateBackupResult(result, request); err != nil {
		t.Fatalf("broker answer is not a valid result: %v", err)
	}
	return result
}

// indexOf reports where the first command with the given prefix was issued.
func (h *stoppedHarness) indexOf(prefix string) int {
	return slices.IndexFunc(h.commands, func(command string) bool {
		return strings.HasPrefix(command, prefix)
	})
}

func (h *stoppedHarness) stagedTree() string {
	return filepath.Join(h.capture, "application", "mail", "stalwart", "data",
		"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
}

// Catches: a quiesced capture that uploads while the unit is still down, that
// lets Kopia read the live volume instead of the staged copy, or that stops
// anything other than the one live writer of the covered volume.
func TestStoppedCaptureResumesWritersBeforeAnyUpload(t *testing.T) {
	h := newStoppedHarness(t)
	h.receipt = map[string]string{"writer": "writer", "sidecar": "sidecar"}
	h.containers = append(h.containers,
		h.container("sidecar", true, "mail", "stalwart", "sha-two"),
		h.container("neighbour", true, "memory", "alder", "sha-two", "memory_alder_uploads"))
	result := h.serve(t)
	if result.Outcome != "succeeded" {
		t.Fatalf("expected a succeeded capture, got %s/%s", result.Outcome, result.Message)
	}
	stop, copied := h.indexOf("docker stop"), h.indexOf("stage-copy")
	start, upload := h.indexOf("docker start"), h.indexOf("kopia")
	flush := h.indexOf("sync -f")
	if stop < 0 || copied < 0 || start < 0 || upload < 0 || flush < 0 {
		t.Fatalf("expected a stop, a copy, a start, a flush and an upload, got %v", h.commands)
	}
	if !(stop < copied && copied < start && start < flush && flush < upload) {
		t.Fatalf("expected stop before copy before start before flush before upload, got %v", h.commands)
	}
	if got := h.commands[stop]; got != "docker stop --timeout 30 writer" {
		t.Fatalf("expected only the live writer of the covered volume to stop, got %q", got)
	}
	if got := h.commands[start]; got != "docker start writer" {
		t.Fatalf("expected exactly the stopped writer to start again, got %q", got)
	}
	for _, command := range h.commands {
		if strings.HasPrefix(command, "kopia") && strings.Contains(command, h.mount) {
			t.Fatalf("a repository read the live volume: %q", command)
		}
	}
	if h.indexOf("kopia --config-file sftp.config snapshot create") < 0 {
		t.Fatalf("expected the staged tree to be snapshotted, got %v", h.commands)
	}
	if !strings.Contains(h.commands[h.indexOf("kopia --config-file sftp.config snapshot create")], h.stagedTree()) {
		t.Fatalf("expected the snapshot to name the staged tree, got %v", h.commands)
	}
}

// Catches: a copy that fails leaving the unit stopped, or a failed copy still
// being archived as a backup point.
func TestStoppedCaptureResumesWritersWhenTheCopyFails(t *testing.T) {
	h := newStoppedHarness(t)
	h.copyErr = errors.New("input/output error")
	result := h.serve(t)
	if result.Outcome != "failed" || result.Category != target.CategoryRuntime {
		t.Fatalf("expected a runtime failure, got %s/%s", result.Outcome, result.Category)
	}
	if h.indexOf("docker start") < 0 {
		t.Fatalf("expected the writers to be started again, got %v", h.commands)
	}
	if h.indexOf("kopia") >= 0 {
		t.Fatalf("expected no repository work after a failed copy, got %v", h.commands)
	}
	if _, err := os.Stat(h.stagedTree()); !os.IsNotExist(err) {
		t.Fatal("expected no staged tree to survive a failed copy")
	}
}

// Catches: a capture quiescing this unit while a container outside it keeps
// writing the same bytes — whether it names the volume or binds the directory
// underneath it — and the opposite mistake, refusing or stopping on account of
// a container that cannot write at all.
func TestStoppedCaptureRefusesAForeignLiveWriter(t *testing.T) {
	sample := newStoppedHarness(t)
	cases := []struct {
		name      string
		container map[string]any
		refuses   bool
	}{
		{"unexpected replacement in the same unit", sample.container("replacement", true, "mail", "stalwart", "sha-one", "stalwart_mail_data"), true},
		{"another unit naming the volume", sample.container("sorter", true, "mail", "sorter", "sha-one", "stalwart_mail_data"), true},
		{"no wepwawet labels naming the volume", sample.container("stray", true, "", "", "", "stalwart_mail_data"), true},
		{"binding the owned directory", sample.binder("agent", sample.mount, true), true},
		{"binding inside the owned directory", sample.binder("nested", filepath.Join(sample.mount, "sub"), true), true},
		{"binding a tree that contains it", sample.binder("ancestor", filepath.Dir(sample.mount), true), true},
		{"binding the root directory", sample.binder("root", "/", true), true},
		{"binding the owned directory read-only", sample.binder("observer", sample.mount, false), false},
	}
	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			h := newStoppedHarness(t)
			// The sample harness built the container against its own
			// directory, so re-point this run's volume at the same tree.
			h.mount = sample.mount
			h.receipt = map[string]string{"writer": "writer", "replacement": "original"}
			h.containers = append(h.containers, testCase.container)
			result := h.serve(t)
			if !testCase.refuses {
				if result.Outcome != "succeeded" {
					t.Fatalf("expected a container that cannot write to be ignored, got %s/%s",
						result.Outcome, result.Message)
				}
				return
			}
			if result.Outcome != "failed" || result.Category != target.CategoryOwnership {
				t.Fatalf("expected an ownership refusal, got %s/%s", result.Outcome, result.Category)
			}
			if h.indexOf("docker stop") >= 0 || h.indexOf("stage-copy") >= 0 {
				t.Fatalf("expected nothing to be stopped or copied, got %v", h.commands)
			}
		})
	}
}

// Catches: a capture redelivered after one destination failed taking a second
// outage, or archiving a second, differently-timed copy under one point.
func TestStoppedCaptureReusesTheStagedTreeOnDestinationRetry(t *testing.T) {
	h := newStoppedHarness(t)
	h.failCreate["b2.config"] = true
	if result := h.serve(t); result.Outcome != "failed" {
		t.Fatalf("expected the first capture to fail on its second destination, got %s", result.Outcome)
	}
	if _, err := os.Stat(h.stagedTree()); err != nil {
		t.Fatalf("expected the staged tree to be kept for the retry: %v", err)
	}
	h.failCreate = map[string]bool{}
	h.commands = nil
	h.copiedInto = nil
	if result := h.serve(t); result.Outcome != "succeeded" {
		t.Fatalf("expected the redelivered capture to succeed, got %s", result.Outcome)
	}
	if h.indexOf("docker stop") >= 0 || len(h.copiedInto) != 0 {
		t.Fatalf("expected the retry to reuse the staged tree without a second outage, got %v", h.commands)
	}
	if _, err := os.Stat(h.stagedTree()); !os.IsNotExist(err) {
		t.Fatal("expected a fully archived point to release its staged tree")
	}
}
