package target

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type retiringWorkerDocker struct {
	containers map[string]retirementContainer
	removed    []string
	listError  bool
	engine     retirementContainer
	prepared   int
	failRemove bool
}

func (d *retiringWorkerDocker) Run(_ context.Context, host string, args ...string) error {
	if len(args) == 1 && args[0] == "info" {
		return nil
	}
	if args[0] == "run" && host == "" {
		if !containsWorkerEnv(args, "--restart=false") || !containsWorkerEnv(args, "--live-restore=false") || !containsWorkerEnv(args, "--restart=no") {
			return errors.New("retirement restored workloads")
		}
		for i, arg := range args {
			if arg == "dockerd" && args[i-1] != d.engine.Config.Image {
				return errors.New("failed desired image was pulled again instead of opening the installed engine")
			}
		}
		d.prepared++
		d.engine.State.Running = true
		d.containers["/"+oneDevEngineContainer] = d.engine
		return nil
	}
	if len(args) != 3 || args[0] != "rm" || args[1] != "-f" {
		return errors.New("unexpected retirement mutation")
	}
	d.removed = append(d.removed, host+"/"+args[2])
	delete(d.containers, host+"/"+args[2])
	if args[2] == oneDevEngineContainer && d.failRemove {
		d.failRemove = false
		return errors.New("interrupted after engine removal")
	}
	return nil
}

func (d *retiringWorkerDocker) Output(_ context.Context, host string, args ...string) ([]byte, error) {
	if args[0] == "ps" {
		if d.listError {
			return nil, errors.New("Docker unavailable")
		}
		name := strings.TrimSuffix(strings.TrimPrefix(args[len(args)-1], "name=^/"), "$")
		if _, found := d.containers[host+"/"+name]; found {
			return []byte("exact-container-id\n"), nil
		}
		return nil, nil
	}
	if args[0] == "inspect" {
		return json.Marshal(d.containers[host+"/"+args[len(args)-1]])
	}
	return nil, errors.New("unexpected retirement read")
}

// Catches: retirement deleting a same-named unowned runtime or wrong-token
// worker, or a failed image bump or interrupted cleanup blocking retirement
// or losing retained cache data.
func TestOneDevWorkerRetirementOwnsExactRuntimeAndPreservesCache(t *testing.T) {
	for _, scenario := range []string{"owned", "failed image bump", "stopped failed image bump", "fresh host", "stopped engine", "missing engine", "interrupted removal", "wrong token", "wrong target", "unowned cleanup", "provider unavailable"} {
		t.Run(scenario, func(t *testing.T) {
			t.Setenv(EnvOneDevWorkerServerURL, "http://100.64.0.23:6610")
			state := t.TempDir()
			root := oneDevWorkerRoot(state)
			socket := filepath.Join(root, "run", "docker.sock")
			for _, dir := range []string{"config", "docker", "run", "work"} {
				if err := os.MkdirAll(filepath.Join(root, dir), 0700); err != nil {
					t.Fatal(err)
				}
			}
			config := OneDevWorkerStep{Name: "birch", ServerURL: OneDevWorkerServerURL(), Secret: "onedev-worker-birch", Version: 2, AgentImage: "agent-image", EngineImage: "engine-image", CacheMaxAge: "168h", CacheHighWaterBytes: 1000}
			if scenario == "failed image bump" || scenario == "stopped failed image bump" {
				// Apply persisted the new config before its image pull failed;
				// the exact owned runtime still has the previous image names.
				config.AgentImage = "new-agent-image"
				config.EngineImage = "new-engine-image"
			}
			raw, _ := json.Marshal(config)
			if err := os.WriteFile(filepath.Join(root, "config.json"), raw, 0600); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(root, "config", "agent-token"), []byte("expected-token\n"), 0600); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(root, "config", "agent-token.staged"), []byte("expected-token\n"), 0600); err != nil {
				t.Fatal(err)
			}
			cache := filepath.Join(root, "docker", "cache")
			if err := os.WriteFile(cache, []byte("preserved"), 0600); err != nil {
				t.Fatal(err)
			}
			engine := retirementContainer{}
			engine.Config.Image = "engine-image"
			engine.Config.Labels = map[string]string{"wepwawet.owner": "onedev-worker", "onedev.executor.isolated": "true"}
			engine.State.Running = scenario != "stopped engine" && scenario != "stopped failed image bump"
			engine.Mounts = []workerMount{{Source: filepath.Join(root, "docker"), Destination: "/var/lib/docker"}, {Source: filepath.Join(root, "run"), Destination: filepath.Join(root, "run")}, {Source: filepath.Join(root, "config"), Destination: filepath.Join(root, "config")}, {Source: filepath.Join(root, "work"), Destination: filepath.Join(root, "work")}}
			agent := retirementContainer{}
			agent.Config.Image = "agent-image"
			agent.Config.Labels = map[string]string{"wepwawet.owner": "onedev-worker"}
			agent.Config.Env = []string{"agentName=birch", "serverUrl=" + OneDevWorkerServerURL()}
			agent.Mounts = []workerMount{{Source: socket, Destination: "/var/run/docker.sock"}, {Source: filepath.Join(root, "config", "agent-token"), Destination: "/run/secrets/agent-token"}, {Source: filepath.Join(root, "work"), Destination: "/agent/work"}}
			cleanup := retirementContainer{}
			cleanup.Config.Image = "engine-image"
			cleanup.Config.Labels = map[string]string{"wepwawet.owner": "onedev-worker"}
			cleanup.Mounts = []workerMount{{Source: socket, Destination: "/var/run/docker.sock"}, {Source: filepath.Join(root, "config", "cleanup"), Destination: "/usr/local/bin/wepwawet-cleanup"}}
			step := OneDevWorkerRetirementStep{Target: "birch", Name: "birch", TokenID: 6, Secret: "onedev-worker-birch", Version: 2, Token: "expected-token"}
			if scenario == "wrong token" {
				step.Token = "other-token"
			}
			if scenario == "wrong target" {
				step.Target = "sequoia"
			}
			if scenario == "unowned cleanup" {
				cleanup.Config.Labels = map[string]string{"wepwawet.owner": "other"}
			}
			docker := &retiringWorkerDocker{containers: map[string]retirementContainer{"/" + oneDevEngineContainer: engine, "unix://" + socket + "/" + oneDevAgentContainer: agent, "unix://" + socket + "/" + oneDevCleanupContainer: cleanup}, engine: engine, listError: scenario == "provider unavailable", failRemove: scenario == "interrupted removal"}
			if scenario == "missing engine" {
				delete(docker.containers, "/"+oneDevEngineContainer)
			}
			if scenario == "fresh host" {
				docker.containers = map[string]retirementContainer{}
				for _, path := range []string{filepath.Join(root, "config.json"), filepath.Join(root, "config", "agent-token"), filepath.Join(root, "config", "agent-token.staged")} {
					if err := os.Remove(path); err != nil {
						t.Fatal(err)
					}
				}
			}
			payload, _ := json.Marshal(step)
			status, result, err := retireOneDevWorker(context.Background(), docker, state, string(payload))
			if scenario == "interrupted removal" {
				if err == nil || status == statusSucceeded {
					t.Fatal("interrupted removal was reported complete")
				}
				status, result, err = retireOneDevWorker(context.Background(), docker, state, string(payload))
			}
			if scenario != "owned" && scenario != "failed image bump" && scenario != "stopped failed image bump" && scenario != "fresh host" && scenario != "stopped engine" && scenario != "missing engine" && scenario != "interrupted removal" {
				if status == statusSucceeded || len(docker.removed) > 0 {
					t.Fatalf("unsafe retirement: status=%s removed=%v err=%v", status, docker.removed, err)
				}
				return
			}
			removals := 3
			if scenario == "stopped engine" || scenario == "stopped failed image bump" || scenario == "interrupted removal" {
				removals++
			}
			if scenario == "fresh host" {
				removals = 0
			}
			if err != nil || status != statusSucceeded || len(docker.removed) != removals {
				t.Fatalf("retirement failed: %s %s %v removed=%v", status, result, err, docker.removed)
			}
			if strings.Contains(result, step.Token) {
				t.Fatal("retirement receipt leaked token")
			}
			if scenario != "owned" && scenario != "failed image bump" && scenario != "fresh host" && docker.prepared != 1 {
				t.Fatal("retained stopped Docker store was not cleaned without restoration")
			}
			for _, path := range []string{filepath.Join(root, "config.json"), filepath.Join(root, "config", "agent-token"), filepath.Join(root, "config", "agent-token.staged")} {
				if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
					t.Fatalf("runtime file remains: %s %v", path, err)
				}
			}
			if raw, err := os.ReadFile(cache); err != nil || string(raw) != "preserved" {
				t.Fatal("retirement deleted cache")
			}
			status, _, err = retireOneDevWorker(context.Background(), docker, state, string(payload))
			if err != nil || status != statusSucceeded || len(docker.removed) != removals {
				t.Fatalf("replay did not converge: %s %v %v", status, err, docker.removed)
			}
		})
	}
}
