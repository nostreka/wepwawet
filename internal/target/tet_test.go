package target_test

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/nostreka/wepwawet/internal/target"
)

type tetRuntimeFake struct {
	containers []map[string]any
	calls      []string
	fail       string
}

func newTetFixture(t *testing.T) (*brokerFixture, *tetRuntimeFake) {
	t.Helper()
	f := newBrokerFixture(t)
	f.cfg.Podman = "/usr/bin/podman"
	f.cfg.TetPodmanSocket = "/run/user/1234/podman/podman.sock"
	f.cfg.TetStateRoot = filepath.Join(f.home, "owner-state")
	writeFile(t, filepath.Join(f.cfg.TetStateRoot, "omb", "pairing-sessions.json"), "private paired session\n", 0o600)
	runtime := &tetRuntimeFake{}
	for i, name := range []string{"tet-omb", "openmausbot-computer", "openmausbot-computer-p1", "openmausbot-computer-p2"} {
		labels := map[string]string{"com.openmausbot.local-vm": "1", "com.openmausbot.workspace": "1"}
		if i == 0 {
			labels = map[string]string{"re.nos.tet.role": "server"}
		}
		runtime.containers = append(runtime.containers, map[string]any{
			"Id": strings.Repeat(string(rune('a'+i)), 64), "Name": name,
			"Config": map[string]any{"Labels": labels},
			"State":  map[string]bool{"Running": i != 2, "Paused": i == 3},
			"Mounts": []map[string]any{{"Type": "bind", "Source": f.cfg.TetStateRoot, "RW": true}},
		})
	}
	baseRun := f.cfg.Run
	f.cfg.Run = func(env []string, name string, args ...string) ([]byte, error) {
		if name == "sync" {
			return nil, nil
		}
		if name != f.cfg.Podman {
			for i := 0; i < 2; i++ {
				if runtime.containers[i]["State"].(map[string]bool)["Paused"] {
					t.Fatal("Kopia ran before Tet resumed")
				}
			}
			return baseRun(env, name, args...)
		}
		if len(args) < 4 || strings.Join(args[:3], " ") != "--remote --url unix:///run/user/1234/podman/podman.sock" {
			t.Fatalf("Podman did not use the dedicated rootless socket: %v", args)
		}
		rest := args[3:]
		switch rest[0] {
		case "ps":
			var ids []string
			for _, container := range runtime.containers {
				ids = append(ids, container["Id"].(string))
			}
			return []byte(strings.Join(ids, "\n")), nil
		case "inspect":
			return json.Marshal(runtime.containers)
		case "pause", "unpause":
			runtime.calls = append(runtime.calls, strings.Join(rest, " "))
			for _, container := range runtime.containers {
				if container["Id"] == rest[1] {
					// Pause errors can be returned after the API applied it.
					if rest[0] != "unpause" || runtime.fail != "unpause" {
						container["State"].(map[string]bool)["Paused"] = rest[0] == "pause"
					}
					if runtime.fail == rest[0] {
						return nil, errors.New("injected runtime failure")
					}
					return nil, nil
				}
			}
		}
		t.Fatalf("unexpected Tet Podman command: %v", rest)
		return nil, nil
	}
	return f, runtime
}

// Catches: a failed/partially applied pause or failed copy leaves Tet frozen,
// or its recovery starts a previously stopped desktop or thaws an owner's pause.
func TestTetCapturePreservesRuntimeStateOnFailure(t *testing.T) {
	for _, failure := range []string{"copy", "pause", "unpause", "interrupted", "foreign-writer"} {
		t.Run(failure, func(t *testing.T) {
			f, runtime := newTetFixture(t)
			if failure == "interrupted" {
				runtime.containers[0]["State"].(map[string]bool)["Paused"] = true
				body, _ := json.Marshal([]string{runtime.containers[0]["Id"].(string)})
				writeFile(t, filepath.Join(f.cfg.CaptureRoot, target.SourceTetState, "resume.json"), string(body), 0o600)
			} else if failure == "foreign-writer" {
				runtime.containers[1]["Config"] = map[string]any{"Labels": map[string]string{}}
			} else {
				runtime.fail = failure
			}
			f.cfg.StageCopy = func(source, destination string) error {
				if failure == "copy" {
					return errors.New("injected copy failure")
				}
				return copyTree(source, destination)
			}
			result := f.capture(t, pointA, target.SourceTetState)
			if failure == "interrupted" {
				if result.Outcome != "succeeded" || !strings.HasPrefix(runtime.calls[0], "unpause ") {
					t.Fatalf("interrupted capture did not first resume its own container: %+v %v", result, runtime.calls)
				}
			} else if result.Outcome != "failed" {
				t.Fatalf("failed Tet capture succeeded: %+v", result)
			}
			if failure == "unpause" {
				if _, err := os.Stat(filepath.Join(f.cfg.CaptureRoot, target.SourceTetState, "resume.json")); err != nil {
					t.Fatal("failed resume lost its obligation")
				}
				runtime.fail = ""
				retried := f.capture(t, pointA, target.SourceTetState)
				if retried.Outcome != "succeeded" {
					t.Fatalf("capture retry did not recover a failed resume: %+v", retried)
				}
			}
			for i, container := range runtime.containers {
				state := container["State"].(map[string]bool)
				if state["Running"] != (i != 2) || state["Paused"] != (i == 3) {
					t.Fatalf("capture changed preexisting runtime state: container %d %+v", i, state)
				}
			}
			for _, call := range runtime.calls {
				if strings.HasSuffix(call, runtime.containers[2]["Id"].(string)) || strings.HasSuffix(call, runtime.containers[3]["Id"].(string)) ||
					(failure == "foreign-writer" && strings.HasSuffix(call, runtime.containers[1]["Id"].(string))) {
					t.Fatalf("capture mutated a container it did not quiesce: %s", call)
				}
			}
		})
	}
}

// Catches: pairing, Codex auth or browser profiles disappear in backup/restore,
// or a destination retry replaces the point with newer owner state.
func TestTetStateRetainsAuthAndOnePointAcrossDestinationRetry(t *testing.T) {
	f, runtime := newTetFixture(t)
	state := f.cfg.TetStateRoot
	files := map[string]string{
		"omb/pairing-sessions.json": "private paired session\n",
		"omb/conversations.db":      "database\n",
		"omb/conversations.db-wal":  "journal\n",
		"codex/auth.json":           "private Codex auth\n",
		"codex/config.toml":         "provider settings\n",
		"omb/vm-homes/shared/.browser-profiles/chromium/Default/Cookies": "browser session\n",
		"omb/vm-homes/shared/work.txt":                                   "owner workspace\n",
	}
	for file, body := range files {
		writeFile(t, filepath.Join(state, file), body, 0o600)
	}
	writeFile(t, filepath.Join(f.home, "podman-storage", "image-cache"), "not owner state", 0o600)
	copies := 0
	f.cfg.StageCopy = func(source, destination string) error {
		copies++
		for i, container := range runtime.containers {
			state := container["State"].(map[string]bool)
			if i != 2 && !state["Paused"] {
				t.Fatal("state copied with a live app or desktop writer")
			}
		}
		return copyTree(source, destination)
	}
	b2 := f.cfg.Repositories[target.DestinationMnemosyneB2]
	f.kopia.createErr[b2] = errors.New("destination unavailable")
	first := f.capture(t, pointA, target.SourceTetState)
	if first.Outcome != "failed" || first.Destinations[0].Outcome != "succeeded" {
		t.Fatalf("did not retain a partially uploaded point: %+v", first)
	}
	writeFile(t, filepath.Join(state, "codex", "auth.json"), "new owner auth", 0o600)
	delete(f.kopia.createErr, b2)
	second := f.capture(t, pointA, target.SourceTetState)
	if second.Outcome != "succeeded" || copies != 1 || len(runtime.calls) != 4 {
		t.Fatalf("retry took another capture or quiesce: %+v copies=%d calls=%v", second, copies, runtime.calls)
	}
	for i, destination := range target.Destinations {
		read := f.readback(t, pointA, target.SourceTetState, destination, second.Destinations[i].Snapshot)
		if read.Outcome != "succeeded" || read.Files != len(files) {
			t.Fatalf("Tet readback failed or restored non-state files: %+v", read)
		}
		for file, expected := range files {
			path := filepath.Join(f.cfg.ScratchRoot, destination, pointA, file)
			body, err := os.ReadFile(path)
			info, statErr := os.Stat(path)
			if err != nil || string(body) != expected || statErr != nil || info.Mode().Perm() != 0o600 {
				t.Fatalf("Tet recovery lost owner bytes or permissions: %s", file)
			}
		}
	}
	if target.ValidFoundationSource(target.SourceTetState) {
		t.Fatal("Tet owner state entered the recovery-seed foundation set")
	}
}
