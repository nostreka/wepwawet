package target

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/nostreka/wepwawet/internal/providerfacts"
)

const (
	// OpOneDevWorkerReconcile installs one Wepwawet-owned isolated OneDev
	// worker. Its durable payload is value-free; Token is poll-only.
	OpOneDevWorkerReconcile = "onedev-worker.reconcile"

	EnvOneDevWorkerServerURL = "WEPWAWET_ONEDEV_WORKER_SERVER_URL"
	EnvOneDevWorkerDNS       = "WEPWAWET_ONEDEV_WORKER_DNS"

	oneDevEngineContainer  = "wepwawet-onedev-engine"
	oneDevAgentContainer   = "onedev-agent"
	oneDevCleanupContainer = "wepwawet-onedev-cleanup"
)

// OneDevWorkerServerURL returns the configured OneDev agent listener URL
// (e.g. a private Tailnet listener bypassing proxy reloads), or "" if unset.
func OneDevWorkerServerURL() string {
	return strings.TrimSpace(os.Getenv(EnvOneDevWorkerServerURL))
}

// OneDevWorkerDNS returns the configured DNS server addresses for the
// isolated OneDev build engine, or nil when unset.
func OneDevWorkerDNS() []string {
	var out []string
	for _, entry := range strings.Split(os.Getenv(EnvOneDevWorkerDNS), ",") {
		if entry = strings.TrimSpace(entry); entry != "" {
			out = append(out, entry)
		}
	}
	return out
}

// OneDevWorkerStep is the closed worker runtime contract. Token never enters
// the central operation payload or target journal.
type OneDevWorkerStep struct {
	Name                string `json:"name"`
	ServerURL           string `json:"server_url"`
	Secret              string `json:"secret"`
	Version             int    `json:"version"`
	AgentImage          string `json:"agent_image"`
	EngineImage         string `json:"engine_image"`
	CacheMaxAge         string `json:"cache_max_age"`
	CacheHighWaterBytes int64  `json:"cache_high_water_bytes"`
	Token               string `json:"token,omitempty"`
}

type workerDocker interface {
	Run(context.Context, string, ...string) error
	Output(context.Context, string, ...string) ([]byte, error)
}

type commandWorkerDocker struct{}

func (commandWorkerDocker) Run(ctx context.Context, host string, args ...string) error {
	_, err := commandWorkerDocker{}.Output(ctx, host, args...)
	return err
}

func (commandWorkerDocker) Output(ctx context.Context, host string, args ...string) ([]byte, error) {
	if host != "" {
		args = append([]string{"--host", host}, args...)
	}
	command := exec.CommandContext(ctx, "docker", args...)
	out, err := command.CombinedOutput()
	if err != nil {
		detail := strings.TrimSpace(string(out))
		if len(detail) > 1000 {
			detail = detail[len(detail)-1000:]
		}
		if detail != "" {
			return nil, fmt.Errorf("docker %s: %s", args[0], detail)
		}
		return nil, fmt.Errorf("docker %s: %w", args[0], err)
	}
	return out, nil
}

func oneDevWorkerRoot(stateDir string) string {
	return filepath.Join(stateDir, "onedev-worker")
}

// ApplyOneDevWorker materializes and reconciles one isolated build engine.
func ApplyOneDevWorker(ctx context.Context, stateDir, payload string) (status, result string, err error) {
	return applyOneDevWorker(ctx, commandWorkerDocker{}, stateDir, payload)
}

func applyOneDevWorker(ctx context.Context, docker workerDocker, stateDir, payload string) (status, result string, err error) {
	var step OneDevWorkerStep
	if json.Unmarshal([]byte(payload), &step) != nil {
		return statusFailed, encodeResult(map[string]string{"error": "malformed OneDev worker payload"}), nil
	}
	if err := validateOneDevWorkerStep(step, true); err != nil {
		return statusFailed, encodeResult(map[string]string{"error": err.Error()}), nil
	}
	root := oneDevWorkerRoot(stateDir)
	paths := map[string]string{
		"config":  filepath.Join(root, "config"),
		"docker":  filepath.Join(root, "docker"),
		"runtime": filepath.Join(root, "run"),
		"work":    filepath.Join(root, "work"),
	}
	for _, path := range paths {
		if err := os.MkdirAll(path, 0o700); err != nil {
			return "", "", err
		}
	}
	tokenPath := filepath.Join(paths["config"], "agent-token")
	if err := replacePrivateFile(tokenPath, []byte(step.Token+"\n"), 0o600); err != nil {
		return "", "", err
	}
	valueFree := step
	valueFree.Token = ""
	config, err := json.Marshal(valueFree)
	if err != nil {
		return "", "", err
	}
	if err := replacePrivateFile(filepath.Join(root, "config.json"), append(config, '\n'), 0o600); err != nil {
		return "", "", err
	}
	cleanup := oneDevCleanupScript(step.CacheMaxAge, step.CacheHighWaterBytes)
	cleanupPath := filepath.Join(paths["config"], "cleanup")
	if err := replacePrivateFile(cleanupPath, []byte(cleanup), 0o700); err != nil {
		return "", "", err
	}

	if err := docker.Run(ctx, "", "pull", step.EngineImage); err != nil {
		return "", "", err
	}
	socket := filepath.Join(paths["runtime"], "docker.sock")
	dnsServers := OneDevWorkerDNS()
	outer := []string{
		"run", "-d", "--name", oneDevEngineContainer, "--hostname", oneDevEngineContainer,
		"--restart=always", "--privileged",
		"--label", "wepwawet.owner=onedev-worker", "--label", "onedev.executor.isolated=true",
	}
	for _, dns := range dnsServers {
		outer = append(outer, "--dns="+dns)
	}
	outer = append(outer,
		"--env", "DOCKER_TLS_CERTDIR=",
		"--mount", "type=bind,src="+paths["docker"]+",dst=/var/lib/docker",
		"--mount", "type=bind,src="+paths["runtime"]+",dst="+paths["runtime"],
		"--mount", "type=bind,src="+paths["config"]+",dst="+paths["config"]+",readonly",
		"--mount", "type=bind,src="+paths["work"]+",dst="+paths["work"],
		"--mount", "type=bind,src=/etc/ssl/certs/ca-certificates.crt,dst=/etc/ssl/certs/ca-certificates.crt,readonly",
		step.EngineImage, "dockerd", "--host=unix://"+socket, "--live-restore=false",
		"--group="+strconv.Itoa(os.Getgid()),
		"--label=onedev.executor.isolated=true", "--bip=10.201.0.1/24",
		"--default-address-pool=base=10.201.0.0/16,size=24",
	)
	for _, dns := range dnsServers {
		outer = append(outer, "--dns="+dns)
	}
	outer = append(outer, "--log-driver=json-file", "--log-opt=max-size=10m", "--log-opt=max-file=3")
	inner := "unix://" + socket
	// Stopping restart-always containers does not stop them being restored by
	// the next daemon. Open the retained store with automatic restart and live
	// restore disabled before removing the old agent and cleanup. This also
	// works when the previous engine is missing or stopped. Do not prune data.
	for _, preparing := range []bool{true, false} {
		if err := removeWorkerContainer(ctx, docker, "", oneDevEngineContainer); err != nil {
			return "", "", err
		}
		engine := outer
		if preparing {
			engine = append(append([]string(nil), outer...), "--restart=false")
		}
		if err := docker.Run(ctx, "", engine...); err != nil {
			return "", "", err
		}
		if err := waitForWorkerDocker(ctx, docker, inner); err != nil {
			return "", "", err
		}
		if preparing {
			for _, name := range []string{oneDevAgentContainer, oneDevCleanupContainer} {
				if err := removeWorkerContainer(ctx, docker, inner, name); err != nil {
					return "", "", err
				}
			}
		}
	}
	// The final daemon keeps normal restart policies for host reboots, but no
	// old worker or cleanup can return while its runtime images are prepared.
	for _, image := range []string{step.AgentImage, step.EngineImage} {
		if err := docker.Run(ctx, inner, "pull", image); err != nil {
			return "", "", err
		}
	}
	agent := []string{
		"run", "-d", "--name", oneDevAgentContainer, "--hostname", step.Name, "--restart=always",
		"--label", "wepwawet.owner=onedev-worker",
		"--env", "serverUrl=" + step.ServerURL, "--env", "agentTokenFile=/run/secrets/agent-token",
		"--env", "agentName=" + step.Name,
		"--mount", "type=bind,src=" + socket + ",dst=/var/run/docker.sock",
		"--mount", "type=bind,src=" + tokenPath + ",dst=/run/secrets/agent-token,readonly",
		"--mount", "type=bind,src=" + paths["work"] + ",dst=/agent/work",
		step.AgentImage,
	}
	if err := docker.Run(ctx, inner, agent...); err != nil {
		return "", "", err
	}
	cleanupContainer := []string{
		"run", "-d", "--name", oneDevCleanupContainer, "--restart=always",
		"--label", "wepwawet.owner=onedev-worker",
		"--mount", "type=bind,src=" + socket + ",dst=/var/run/docker.sock",
		"--mount", "type=bind,src=/var/lib/docker,dst=/engine-data,readonly",
		"--mount", "type=bind,src=" + cleanupPath + ",dst=/usr/local/bin/wepwawet-cleanup,readonly",
		"--entrypoint", "/bin/sh", step.EngineImage, "/usr/local/bin/wepwawet-cleanup",
	}
	if err := docker.Run(ctx, inner, cleanupContainer...); err != nil {
		return "", "", err
	}
	return statusSucceeded, encodeResult(map[string]any{
		"worker": step.Name, "secret": step.Secret, "version": step.Version,
		"agent_image": step.AgentImage, "engine_image": step.EngineImage,
	}), nil
}

func removeWorkerContainer(ctx context.Context, docker workerDocker, host, name string) error {
	// Absence is an ordinary repair case. Other discovery/removal errors must
	// abort preparation rather than let a stale restart policy survive it.
	raw, err := docker.Output(ctx, host, "container", "ls", "--all",
		"--filter", "name=^/"+name+"$", "--format", "{{.ID}}")
	if err != nil {
		return fmt.Errorf("find worker container %s: %w", name, err)
	}
	if strings.TrimSpace(string(raw)) == "" {
		return nil
	}
	if err := docker.Run(ctx, host, "rm", "-f", name); err != nil {
		return fmt.Errorf("remove worker container %s: %w", name, err)
	}
	return nil
}

func validateOneDevWorkerStep(step OneDevWorkerStep, requireToken bool) error {
	if step.Name == "" || strings.ContainsAny(step.Name, " \t\r\n/") {
		return errors.New("OneDev worker name is invalid")
	}
	expectedURL := OneDevWorkerServerURL()
	if expectedURL == "" || step.ServerURL != expectedURL {
		return errors.New("OneDev worker server URL is not approved")
	}
	if step.Secret == "" || step.Version <= 0 || step.AgentImage == "" || step.EngineImage == "" {
		return errors.New("OneDev worker payload is incomplete")
	}
	if requireToken && (step.Token == "" || strings.ContainsAny(step.Token, "\r\n")) {
		return errors.New("OneDev worker token was not delivered")
	}
	age, err := time.ParseDuration(step.CacheMaxAge)
	if err != nil || age < time.Hour || age > 30*24*time.Hour || step.CacheHighWaterBytes <= 0 {
		return errors.New("OneDev worker cache policy is invalid")
	}
	return nil
}

func replacePrivateFile(path string, body []byte, mode os.FileMode) error {
	staged := path + ".staged"
	if err := os.WriteFile(staged, body, mode); err != nil {
		return err
	}
	if err := os.Chmod(staged, mode); err != nil {
		os.Remove(staged)
		return err
	}
	if err := os.Rename(staged, path); err != nil {
		os.Remove(staged)
		return err
	}
	return nil
}

func waitForWorkerDocker(ctx context.Context, docker workerDocker, host string) error {
	ticker := time.NewTicker(500 * time.Millisecond)
	defer ticker.Stop()
	for {
		if err := docker.Run(ctx, host, "info"); err == nil {
			return nil
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("wait for isolated OneDev engine: %w", ctx.Err())
		case <-ticker.C:
		}
	}
}

// oneDevCleanupScript bounds the engine's images and build caches.
// OneDev builds images with a docker-container buildx builder whose cache lives
// in its own BuildKit container, out of reach of `docker builder prune`; prune
// it there with buildctl. BuildKit keeps records held by running builds, so a
// prune during a job can only cost that job cache hits.
func oneDevCleanupScript(maxAge string, highWater int64) string {
	return fmt.Sprintf(`#!/bin/sh
set -eu
prune_buildkit() {
  builders=$(docker ps --quiet --filter 'name=^buildx_buildkit_')
  for builder in $builders; do
    docker exec "$builder" buildctl prune "$@"
  done
}
while true; do
  docker builder prune --all --force --filter 'until=%s'
  prune_buildkit --all --keep-duration '%s'
  used=$(du -sk /engine-data | cut -f1)
  used=$((used * 1024))
  if [ "$used" -gt %d ]; then
    docker builder prune --all --force
    prune_buildkit --all
  fi
  # OneDev owns the job network throughout a build, including image steps
  # with no attached container. Never prune networks or volumes. A failed
  # inventory aborts the pass instead of implying an idle engine.
  networks=$(docker network ls --quiet --filter type=custom)
  if [ -z "$networks" ]; then
    docker container prune --force --filter 'until=%s' --filter 'label!=wepwawet.owner=onedev-worker'
    if [ "$used" -gt %d ]; then
      docker image prune --all --force
    else
      docker image prune --all --force --filter 'until=%s'
    fi
  fi
  # A build and its OCI export can use 17 GiB before BuildKit runs GC.
  # Check free space without walking the engine tree between full sweeps.
  minutes=360
  while [ "$minutes" -gt 0 ]; do
    sleep 60
    minutes=$((minutes - 1))
    free_kib=$(df -kP /engine-data | awk 'END {print $4}')
    case "$free_kib" in ''|*[!0-9]*) exit 1 ;; esac
    if [ "$free_kib" -lt $((24 * 1024 * 1024)) ]; then
      # buildctl takes decimal MB. Leave a margin above the 24 GiB trigger.
      prune_buildkit --all --free-storage 28000
    fi
  done
done
`, maxAge, maxAge, highWater, maxAge, highWater, maxAge)
}

func localOneDevWorkerFacts(ctx context.Context, stateDir string) providerfacts.OneDevWorker {
	facts := providerfacts.OneDevWorker{}
	docker := commandWorkerDocker{}
	probe, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	if err := docker.Run(probe, "", "info"); err != nil {
		return facts
	}
	facts.DockerReady = true
	raw, err := os.ReadFile(filepath.Join(oneDevWorkerRoot(stateDir), "config.json"))
	if err != nil {
		return facts
	}
	var config OneDevWorkerStep
	if json.Unmarshal(raw, &config) != nil || validateOneDevWorkerStep(config, false) != nil {
		return facts
	}
	facts.ServerURL = config.ServerURL
	facts.AgentImage = config.AgentImage
	facts.EngineImage = config.EngineImage
	facts.CacheMaxAge = config.CacheMaxAge
	facts.CacheHighWaterBytes = config.CacheHighWaterBytes
	root := oneDevWorkerRoot(stateDir)
	cleanupPath := filepath.Join(root, "config", "cleanup")
	cleanupScript, err := os.ReadFile(cleanupPath)
	if err != nil || string(cleanupScript) != oneDevCleanupScript(config.CacheMaxAge, config.CacheHighWaterBytes) {
		return facts
	}
	socket := filepath.Join(root, "run", "docker.sock")
	outer, err := inspectWorkerContainer(probe, docker, "", oneDevEngineContainer)
	if err != nil || !outer.Running || outer.Image != config.EngineImage || outer.mountsHostDockerSocket() ||
		!slices.Equal(outer.DNS, OneDevWorkerDNS()) {
		return facts
	}
	agent, err := inspectWorkerContainer(probe, docker, "unix://"+socket, oneDevAgentContainer)
	if err != nil || !agent.Running || agent.Image != config.AgentImage ||
		!agent.hasMount(socket, "/var/run/docker.sock") {
		return facts
	}
	cleanup, err := inspectWorkerContainer(probe, docker, "unix://"+socket, oneDevCleanupContainer)
	if err != nil || !cleanup.Running || cleanup.Image != config.EngineImage ||
		!cleanup.hasMount(socket, "/var/run/docker.sock") ||
		!cleanup.hasReadOnlyMount("/var/lib/docker", "/engine-data") ||
		!cleanup.hasReadOnlyMount(cleanupPath, "/usr/local/bin/wepwawet-cleanup") ||
		len(cleanup.Entrypoint) != 1 || cleanup.Entrypoint[0] != "/bin/sh" ||
		len(cleanup.Command) != 1 || cleanup.Command[0] != "/usr/local/bin/wepwawet-cleanup" {
		return facts
	}
	facts.Ready = true
	return facts
}

type workerContainerInspection struct {
	Running    bool
	Image      string
	Entrypoint []string
	Command    []string
	Mounts     []workerMount
	DNS        []string
}

type workerMount struct {
	Source      string `json:"Source"`
	Destination string `json:"Destination"`
	RW          bool   `json:"RW"`
}

func inspectWorkerContainer(ctx context.Context, docker workerDocker, host, name string) (workerContainerInspection, error) {
	raw, err := docker.Output(ctx, host, "inspect", name)
	if err != nil {
		return workerContainerInspection{}, err
	}
	var reports []struct {
		Config struct {
			Image      string   `json:"Image"`
			Entrypoint []string `json:"Entrypoint"`
			Cmd        []string `json:"Cmd"`
		} `json:"Config"`
		State struct {
			Running bool `json:"Running"`
		} `json:"State"`
		HostConfig struct {
			DNS []string `json:"Dns"`
		} `json:"HostConfig"`
		Mounts []workerMount `json:"Mounts"`
	}
	if json.Unmarshal(raw, &reports) != nil || len(reports) != 1 {
		return workerContainerInspection{}, errors.New("malformed worker container inspection")
	}
	return workerContainerInspection{Running: reports[0].State.Running,
		Image: reports[0].Config.Image, Entrypoint: reports[0].Config.Entrypoint,
		Command: reports[0].Config.Cmd, Mounts: reports[0].Mounts, DNS: reports[0].HostConfig.DNS}, nil
}

func (c workerContainerInspection) hasReadOnlyMount(source, destination string) bool {
	for _, mount := range c.Mounts {
		if mount.Source == source && mount.Destination == destination && !mount.RW {
			return true
		}
	}
	return false
}

func (c workerContainerInspection) hasMount(source, destination string) bool {
	for _, mount := range c.Mounts {
		if mount.Source == source && mount.Destination == destination {
			return true
		}
	}
	return false
}

func (c workerContainerInspection) mountsHostDockerSocket() bool {
	for _, mount := range c.Mounts {
		if mount.Source == "/var/run/docker.sock" || mount.Source == "/run/docker.sock" {
			return true
		}
	}
	return false
}

func workerFingerprint(f providerfacts.OneDevWorker) string {
	return strings.Join([]string{f.AgentImage, f.EngineImage, f.CacheMaxAge,
		strconv.FormatInt(f.CacheHighWaterBytes, 10)}, "|")
}
