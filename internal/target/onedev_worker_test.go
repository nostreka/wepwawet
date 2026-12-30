package target

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

type recordedWorkerDocker struct {
	calls []workerDockerCall
}

type workerDockerCall struct {
	host string
	args []string
}

func (d *recordedWorkerDocker) Run(_ context.Context, host string, args ...string) error {
	d.calls = append(d.calls, workerDockerCall{host: host, args: append([]string(nil), args...)})
	return nil
}

func (*recordedWorkerDocker) Output(context.Context, string, ...string) ([]byte, error) {
	return nil, nil
}

// Catches: a managed build agent receiving the production host socket, or its
// registration token leaking into the durable value-free runtime receipt.
func TestOneDevWorkerUsesOnlyItsIsolatedDockerSocket(t *testing.T) {
	t.Setenv(EnvOneDevWorkerServerURL, "http://100.64.0.23:6610")
	t.Setenv(EnvOneDevWorkerDNS, "100.64.0.24,100.64.0.8")
	docker := &recordedWorkerDocker{}
	state := t.TempDir()
	payload := `{
        "name":"birch","server_url":"http://100.64.0.23:6610",
        "secret":"onedev-worker-birch","version":1,
        "agent_image":"1dev/agent@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        "engine_image":"docker:dind@sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
        "cache_max_age":"168h","cache_high_water_bytes":53687091200,
        "token":"one-time-agent-token"}`
	status, _, err := applyOneDevWorker(context.Background(), docker, state, payload)
	if err != nil || status != statusSucceeded {
		t.Fatalf("reconcile status=%s err=%v", status, err)
	}
	config, err := os.ReadFile(filepath.Join(oneDevWorkerRoot(state), "config.json"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(config), "one-time-agent-token") {
		t.Fatal("registration token persisted in the value-free worker receipt")
	}
	socket := filepath.Join(oneDevWorkerRoot(state), "run", "docker.sock")
	foundAgent := false
	foundEngine := false
	for _, call := range docker.calls {
		joined := strings.Join(call.args, " ")
		if strings.Contains(joined, "src=/var/run/docker.sock") || strings.Contains(joined, "src=/run/docker.sock") {
			t.Fatalf("worker command mounts the production socket: %s", joined)
		}
		if strings.Contains(joined, "--name "+oneDevAgentContainer) {
			foundAgent = true
			if call.host != "unix://"+socket || !strings.Contains(joined,
				"src="+socket+",dst=/var/run/docker.sock") {
				t.Fatalf("agent does not use only the isolated socket: host=%s args=%s", call.host, joined)
			}
		}
		if strings.Contains(joined, "--name "+oneDevEngineContainer) {
			foundEngine = true
			if !strings.Contains(joined, "--group="+strconv.Itoa(os.Getgid())) {
				t.Fatalf("isolated socket does not use the target service group: %s", joined)
			}
		}
	}
	if !foundAgent {
		t.Fatal("agent container was not reconciled")
	}
	if !foundEngine {
		t.Fatal("isolated engine container was not reconciled")
	}
}

type restoredWorkerContainer struct {
	old           bool
	running       bool
	restartAlways bool
}

// The engine's data root outlives its container. Starting a daemon restores
// restart-always containers even when they were stopped before its restart.
type restoringWorkerDocker struct {
	engineExists    bool
	engineRunning   bool
	engineArgs      []string
	containers      map[string]restoredWorkerContainer
	oldAgentStarts  int
	pruneDuringPull bool
	pulls           int
	failRemoval     bool
	failPull        bool
}

func (d *restoringWorkerDocker) Run(_ context.Context, host string, args ...string) error {
	if host == "" {
		switch args[0] {
		case "pull":
			return nil
		case "rm":
			d.engineExists, d.engineRunning = false, false
			for name, container := range d.containers {
				container.running = false
				d.containers[name] = container
			}
			return nil
		case "run":
			if d.engineExists {
				return errors.New("engine container still exists")
			}
			d.engineExists, d.engineRunning = true, true
			d.engineArgs = append([]string(nil), args...)
			for name, container := range d.containers {
				container.running = container.restartAlways && !slices.Contains(args, "--restart=false")
				if name == oneDevAgentContainer && container.old && container.running {
					d.oldAgentStarts++
				}
				d.containers[name] = container
			}
			return nil
		}
	}
	if !d.engineRunning {
		return errors.New("isolated daemon is unavailable")
	}
	switch args[0] {
	case "info":
		return nil
	case "rm":
		name := args[len(args)-1]
		if d.failRemoval && name == oneDevCleanupContainer {
			return errors.New("cleanup removal refused")
		}
		delete(d.containers, name)
		return nil
	case "pull":
		d.pulls++
		if d.containers[oneDevCleanupContainer].running {
			d.pruneDuringPull = true
			return errors.New("cleanup pruned during runtime image preparation")
		}
		if d.failPull {
			return errors.New("runtime image pull failed")
		}
		return nil
	case "run":
		index := slices.Index(args, "--name")
		if index < 0 || index+1 == len(args) {
			return errors.New("missing container name")
		}
		name := args[index+1]
		if _, exists := d.containers[name]; exists {
			return fmt.Errorf("container %s still exists", name)
		}
		d.containers[name] = restoredWorkerContainer{running: true, restartAlways: slices.Contains(args, "--restart=always")}
		return nil
	}
	return fmt.Errorf("unexpected Docker call: %v", args)
}

func (d *restoringWorkerDocker) Output(_ context.Context, host string, args ...string) ([]byte, error) {
	if host != "" && !d.engineRunning {
		return nil, errors.New("isolated daemon is unavailable")
	}
	if len(args) < 2 || args[0] != "container" || args[1] != "ls" {
		return nil, fmt.Errorf("unexpected Docker output call: %v", args)
	}
	index := slices.Index(args, "--filter")
	if index < 0 || index+1 == len(args) {
		return nil, errors.New("missing exact container filter")
	}
	name := strings.TrimSuffix(strings.TrimPrefix(args[index+1], "name=^/"), "$")
	_, exists := d.containers[name]
	if host == "" {
		exists = name == oneDevEngineContainer && d.engineExists
	}
	if exists {
		return []byte("container-id\n"), nil
	}
	return nil, nil
}

const workerMigrationPayload = `{
        "name":"birch","server_url":"http://100.64.0.23:6610",
        "secret":"onedev-worker-birch","version":1,
        "agent_image":"1dev/agent@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        "engine_image":"docker:dind@sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
        "cache_max_age":"168h","cache_high_water_bytes":53687091200,
        "token":"one-time-agent-token"}`

// Catches: a recreated daemon restarting the old agent and cleanup from the
// retained cache before runtime pulls, including repair of a stopped/missing engine.
func TestOneDevWorkerQuiescesRestoredRuntimesBeforePreparation(t *testing.T) {
	for _, scenario := range []string{"running", "stopped", "missing", "agent-missing", "cleanup-missing", "runtimes-stopped", "new"} {
		t.Run(scenario, func(t *testing.T) {
			docker := &restoringWorkerDocker{
				engineExists:  scenario != "missing" && scenario != "new",
				engineRunning: scenario != "missing" && scenario != "stopped" && scenario != "new",
				containers: map[string]restoredWorkerContainer{
					oneDevAgentContainer:   {old: true, running: scenario == "running", restartAlways: true},
					oneDevCleanupContainer: {old: true, running: scenario == "running", restartAlways: true},
				},
			}
			if scenario == "agent-missing" || scenario == "new" {
				delete(docker.containers, oneDevAgentContainer)
			}
			if scenario == "cleanup-missing" || scenario == "new" {
				delete(docker.containers, oneDevCleanupContainer)
			}
			state := t.TempDir()
			t.Setenv(EnvOneDevWorkerServerURL, "http://100.64.0.23:6610")
			t.Setenv(EnvOneDevWorkerDNS, "100.64.0.24,100.64.0.8")
			cache := filepath.Join(oneDevWorkerRoot(state), "docker", "retained-cache")
			if err := os.MkdirAll(filepath.Dir(cache), 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(cache, []byte("cached build layers"), 0o600); err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithTimeout(context.Background(), time.Second)
			defer cancel()
			status, _, err := applyOneDevWorker(ctx, docker, state, workerMigrationPayload)
			if docker.oldAgentStarts != 0 || docker.pruneDuringPull {
				t.Fatalf("restored runtimes overlapped preparation: old agent starts=%d prune=%t", docker.oldAgentStarts, docker.pruneDuringPull)
			}
			if err != nil || status != statusSucceeded {
				t.Fatalf("reconcile status=%s err=%v", status, err)
			}
			if docker.pulls != 2 || !docker.containers[oneDevAgentContainer].running || !docker.containers[oneDevCleanupContainer].running {
				t.Fatalf("runtime not repaired: pulls=%d containers=%v", docker.pulls, docker.containers)
			}
			if cached, err := os.ReadFile(cache); err != nil || string(cached) != "cached build layers" {
				t.Fatalf("worker cache was changed: %q, %v", cached, err)
			}
			// Reboot with the final engine's installed command, rather than
			// silently leaving automatic runtime restoration disabled.
			if err := docker.Run(ctx, "", "rm", "-f", oneDevEngineContainer); err != nil {
				t.Fatal(err)
			}
			if err := docker.Run(ctx, "", docker.engineArgs...); err != nil {
				t.Fatal(err)
			}
			if !docker.containers[oneDevAgentContainer].running || !docker.containers[oneDevCleanupContainer].running {
				t.Fatal("final engine did not restore its managed runtimes after reboot")
			}
		})
	}
}

// Catches: a refused cleanup removal or failed runtime pull reopening the old
// worker, being blindly retried, or preventing ordinary reconciliation from resuming.
func TestOneDevWorkerPreparationFailureRemainsQuiesced(t *testing.T) {
	for _, failure := range []string{"cleanup-removal", "runtime-pull"} {
		t.Run(failure, func(t *testing.T) {
			docker := &restoringWorkerDocker{engineExists: true, engineRunning: true,
				containers: map[string]restoredWorkerContainer{
					oneDevAgentContainer:   {old: true, running: true, restartAlways: true},
					oneDevCleanupContainer: {old: true, running: true, restartAlways: true},
				},
				failRemoval: failure == "cleanup-removal", failPull: failure == "runtime-pull",
			}
			state := t.TempDir()
			t.Setenv(EnvOneDevWorkerServerURL, "http://100.64.0.23:6610")
			t.Setenv(EnvOneDevWorkerDNS, "100.64.0.24,100.64.0.8")
			ctx, cancel := context.WithTimeout(context.Background(), time.Second)
			defer cancel()
			status, _, err := applyOneDevWorker(ctx, docker, state, workerMigrationPayload)
			if err == nil || status == statusSucceeded {
				t.Fatalf("preparation failure was ignored: status=%s err=%v", status, err)
			}
			expectedPulls := 0
			if failure == "runtime-pull" {
				expectedPulls = 1
			}
			if docker.oldAgentStarts != 0 || docker.pruneDuringPull || docker.pulls != expectedPulls || docker.containers[oneDevAgentContainer].running {
				t.Fatalf("failure reopened or retried preparation: %+v", docker)
			}
			docker.failRemoval, docker.failPull = false, false
			status, _, err = applyOneDevWorker(ctx, docker, state, workerMigrationPayload)
			if err != nil || status != statusSucceeded || docker.oldAgentStarts != 0 || docker.pruneDuringPull {
				t.Fatalf("resume status=%s err=%v docker=%+v", status, err, docker)
			}
		})
	}
}

// Catches: the cleanup leaving docker-container BuildKit caches unbounded (they
// filled birch in nostreka/openwrt#16), or a failed BuildKit prune being
// ignored, or a large build filling the disk between sweeps (ai-runtime#281).
func TestOneDevCleanupPrunesBuildKitContainerCaches(t *testing.T) {
	for _, scenario := range []string{"over high water", "active job", "network lookup fails", "prune fails"} {
		t.Run(scenario, func(t *testing.T) {
			dir := t.TempDir()
			stubs := map[string]string{
				"docker": "echo \"$*\" >> \"$DOCKER_LOG\"\n" +
					"case \"$1\" in ps) echo builder-a; echo builder-b;; exec) [ \"$2\" != \"$FAIL_BUILDER\" ] || exit 7;; " +
					"network) [ \"$NETWORK\" != failed ] || exit 8; echo \"$NETWORK\";; esac\n",
				"du":    "printf '%s\\t/engine-data\\n' 20971520\n",
				"sleep": "[ \"$1\" = 60 ] || exit 10\n[ ! -f \"$DOCKER_LOG.tick\" ] || exit 9\ntouch \"$DOCKER_LOG.tick\"\n",
				"df":    "if [ -n \"$NETWORK\" ]; then echo 'disk 80000000 64000000 16000000'; else echo 'disk 80000000 48000000 32000000'; fi\n",
			}
			for name, body := range stubs {
				if err := os.WriteFile(filepath.Join(dir, name), []byte("#!/bin/sh\n"+body), 0o700); err != nil {
					t.Fatal(err)
				}
			}
			script := filepath.Join(dir, "cleanup")
			if err := os.WriteFile(script, []byte(oneDevCleanupScript("168h", 10737418240)), 0o700); err != nil {
				t.Fatal(err)
			}
			log := filepath.Join(dir, "docker.log")
			command := exec.Command("/bin/sh", script)
			command.Env = append(os.Environ(), "PATH="+dir+":"+os.Getenv("PATH"), "DOCKER_LOG="+log)
			switch scenario {
			case "prune fails":
				command.Env = append(command.Env, "FAIL_BUILDER=builder-a")
			case "active job":
				command.Env = append(command.Env, "NETWORK=linux-84-12-1")
			case "network lookup fails":
				command.Env = append(command.Env, "NETWORK=failed")
			default:
				command.Env = append(command.Env, "NETWORK=")
			}
			err := command.Run()
			calls, _ := os.ReadFile(log)
			var exit *exec.ExitError
			if !errors.As(err, &exit) {
				t.Fatalf("cleanup did not stop: %v", err)
			}
			if scenario == "prune fails" {
				if exit.ExitCode() != 7 || strings.Contains(string(calls), "exec builder-b") {
					t.Fatalf("failed BuildKit prune was ignored: exit=%d calls:\n%s", exit.ExitCode(), calls)
				}
				return
			}
			for _, unsafe := range []string{"system prune", "network prune", "volume prune"} {
				if strings.Contains(string(calls), unsafe) {
					t.Fatalf("job-owned resources may be removed by %s", unsafe)
				}
			}
			for _, operation := range []string{"image prune", "container prune"} {
				if strings.Contains(string(calls), operation) != (scenario == "over high water") {
					t.Fatalf("unexpected %s decision in %s:\n%s", operation, scenario, calls)
				}
			}
			if scenario == "network lookup fails" {
				if exit.ExitCode() != 8 {
					t.Fatalf("network lookup error was ignored: %d", exit.ExitCode())
				}
				return
			}
			for _, builder := range []string{"builder-a", "builder-b"} {
				pressure := "exec " + builder + " buildctl prune --all --free-storage 28000\n"
				if strings.Contains(string(calls), pressure) != (scenario == "active job") {
					t.Fatalf("unexpected disk pressure cleanup: %s", calls)
				}
				for _, want := range []string{"exec " + builder + " buildctl prune --all --keep-duration 168h\n", "exec " + builder + " buildctl prune --all\n"} {
					if !strings.Contains(string(calls), want) {
						t.Fatalf("missing %q; exit=%d calls:\n%s", want, exit.ExitCode(), calls)
					}
				}
			}
			if exit.ExitCode() != 9 {
				t.Fatalf("cleanup failed before its sleep: exit=%d calls:\n%s", exit.ExitCode(), calls)
			}
		})
	}
}
