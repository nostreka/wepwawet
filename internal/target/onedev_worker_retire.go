package target

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

const OpOneDevWorkerRetire = "onedev-worker.retire"

// The registration value is delivered only during authenticated poll, for an
// exact comparison with the materialized token. It is never journaled.
type OneDevWorkerRetirementStep struct {
	Target  string `json:"target"`
	Name    string `json:"name"`
	TokenID int64  `json:"token_id"`
	Secret  string `json:"secret"`
	Version int    `json:"version"`
	Token   string `json:"token,omitempty"`
}

func RetireOneDevWorker(ctx context.Context, stateDir, payload string) (string, string, error) {
	return retireOneDevWorker(ctx, commandWorkerDocker{}, stateDir, payload)
}

func retireOneDevWorker(ctx context.Context, docker workerDocker, stateDir, payload string) (string, string, error) {
	var step OneDevWorkerRetirementStep
	if json.Unmarshal([]byte(payload), &step) != nil || step.Name == "" ||
		strings.ContainsAny(step.Name, " \t\r\n/") || step.Target != step.Name ||
		step.Secret != "onedev-worker-"+step.Name || step.Version < 0 || step.TokenID < 0 {
		return statusFailed, encodeResult(map[string]string{"error": "invalid OneDev worker retirement identity"}), nil
	}
	root := oneDevWorkerRoot(stateDir)
	configPath := filepath.Join(root, "config.json")
	var config OneDevWorkerStep
	raw, err := os.ReadFile(configPath)
	hasConfig := err == nil
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return "", "", err
	}
	if hasConfig && (json.Unmarshal(raw, &config) != nil || validateOneDevWorkerStep(config, false) != nil || config.Name != step.Name ||
		config.Secret != step.Secret || config.Version != step.Version || config.ServerURL != OneDevWorkerServerURL()) {
		return statusFailed, encodeResult(map[string]string{"error": "worker retirement does not match the local runtime identity"}), nil
	}
	tokenPath := filepath.Join(root, "config", "agent-token")
	for _, path := range []string{tokenPath, tokenPath + ".staged"} {
		materialized, err := os.ReadFile(path)
		if err == nil && (!hasConfig || step.Token == "" || strings.TrimSpace(string(materialized)) != step.Token) {
			return statusFailed, encodeResult(map[string]string{"error": "worker retirement does not match the materialized registration"}), nil
		}
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			return "", "", err
		}
	}
	engine, present, err := retirementWorkerContainer(ctx, docker, "", oneDevEngineContainer)
	if err != nil {
		return "", "", err
	}
	socket := filepath.Join(root, "run", "docker.sock")
	if present {
		if !hasConfig || engine.Config.Labels["wepwawet.owner"] != "onedev-worker" ||
			engine.Config.Labels["onedev.executor.isolated"] != "true" ||
			!engine.hasMount(filepath.Join(root, "docker"), "/var/lib/docker") ||
			!engine.hasMount(filepath.Join(root, "run"), filepath.Join(root, "run")) ||
			!engine.hasReadOnlyMount(filepath.Join(root, "config"), filepath.Join(root, "config")) ||
			!engine.hasMount(filepath.Join(root, "work"), filepath.Join(root, "work")) {
			return statusFailed, encodeResult(map[string]string{"error": "refuse to remove an engine without the exact worker ownership and mounts"}), nil
		}
	}
	// A stopped or absent daemon can still retain restart-always containers in
	// its data store. Open that store without restoring workloads to remove the
	// exact owned runtimes. Never start the stopped engine with its old policy.
	if hasConfig && (!present || !engine.State.Running) {
		coldImage := config.EngineImage
		if present {
			// Use the installed engine's image to open its store after a failed
			// image bump; the newly written desired image may not be available.
			coldImage = engine.Config.Image
			if err := docker.Run(ctx, "", "rm", "-f", oneDevEngineContainer); err != nil {
				return "", "", err
			}
		}
		if err := docker.Run(ctx, "", "run", "-d", "--name", oneDevEngineContainer,
			"--restart=no", "--privileged", "--network=none",
			"--label", "wepwawet.owner=onedev-worker", "--label", "onedev.executor.isolated=true",
			"--env", "DOCKER_TLS_CERTDIR=",
			"--mount", "type=bind,src="+filepath.Join(root, "docker")+",dst=/var/lib/docker",
			"--mount", "type=bind,src="+filepath.Join(root, "run")+",dst="+filepath.Join(root, "run"),
			"--mount", "type=bind,src="+filepath.Join(root, "config")+",dst="+filepath.Join(root, "config")+",readonly",
			"--mount", "type=bind,src="+filepath.Join(root, "work")+",dst="+filepath.Join(root, "work"),
			coldImage, "dockerd", "--host=unix://"+socket,
			"--restart=false", "--live-restore=false", "--group="+strconv.Itoa(os.Getgid())); err != nil {
			return "", "", err
		}
		if err := waitForWorkerDocker(ctx, docker, "unix://"+socket); err != nil {
			return "", "", err
		}
		present = true
	}
	if present {
		var removable []string
		for _, name := range []string{oneDevAgentContainer, oneDevCleanupContainer} {
			inner, found, err := retirementWorkerContainer(ctx, docker, "unix://"+socket, name)
			if err != nil {
				return "", "", err
			}
			if !found {
				continue
			}
			owned := inner.Config.Labels["wepwawet.owner"] == "onedev-worker" && inner.hasMount(socket, "/var/run/docker.sock")
			if name == oneDevAgentContainer {
				owned = owned &&
					inner.hasReadOnlyMount(tokenPath, "/run/secrets/agent-token") &&
					inner.hasMount(filepath.Join(root, "work"), "/agent/work") &&
					containsWorkerEnv(inner.Config.Env, "serverUrl="+config.ServerURL) &&
					containsWorkerEnv(inner.Config.Env, "agentName="+step.Name)
			} else {
				owned = owned &&
					inner.hasReadOnlyMount(filepath.Join(root, "config", "cleanup"), "/usr/local/bin/wepwawet-cleanup")
			}
			if !owned {
				return statusFailed, encodeResult(map[string]string{"error": "refuse to remove a container without the exact worker identity"}), nil
			}
			removable = append(removable, name)
		}
		for _, name := range removable {
			if err := docker.Run(ctx, "unix://"+socket, "rm", "-f", name); err != nil {
				return "", "", err
			}
		}
		if err := docker.Run(ctx, "", "rm", "-f", oneDevEngineContainer); err != nil {
			return "", "", err
		}
	}
	if _, present, err := retirementWorkerContainer(ctx, docker, "", oneDevEngineContainer); err != nil {
		return "", "", err
	} else if present {
		return "", "", errors.New("worker engine remains after retirement")
	}
	for _, path := range []string{tokenPath, tokenPath + ".staged", configPath, configPath + ".staged"} {
		if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
			return "", "", err
		}
		if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
			return "", "", fmt.Errorf("worker runtime file remains: %s", filepath.Base(path))
		}
	}
	return statusSucceeded, encodeResult(map[string]any{"retired": true, "target": step.Target, "worker": step.Name, "token_id": step.TokenID}), nil
}

type retirementContainer struct {
	Config struct {
		Image  string
		Labels map[string]string
		Env    []string
	}
	State  struct{ Running bool }
	Mounts []workerMount
}

func (c retirementContainer) hasMount(source, destination string) bool {
	return (workerContainerInspection{Mounts: c.Mounts}).hasMount(source, destination)
}

func (c retirementContainer) hasReadOnlyMount(source, destination string) bool {
	return (workerContainerInspection{Mounts: c.Mounts}).hasReadOnlyMount(source, destination)
}

func containsWorkerEnv(values []string, expected string) bool {
	for _, value := range values {
		if value == expected {
			return true
		}
	}
	return false
}

// A failed Docker query is never interpreted as absence. List first so a
// missing container is distinct from an unavailable engine or malformed inspect.
func retirementWorkerContainer(ctx context.Context, docker workerDocker, host, name string) (retirementContainer, bool, error) {
	var out retirementContainer
	ids, err := docker.Output(ctx, host, "ps", "-aq", "--filter", "name=^/"+name+"$")
	if err != nil {
		return out, false, err
	}
	if strings.TrimSpace(string(ids)) == "" {
		return out, false, nil
	}
	if len(strings.Fields(string(ids))) != 1 {
		return out, false, errors.New("worker container name is not unique")
	}
	raw, err := docker.Output(ctx, host, "inspect", "--format", "{{json .}}", name)
	if err != nil {
		return out, false, err
	}
	if json.Unmarshal(raw, &out) != nil {
		return out, false, errors.New("malformed worker retirement container inspection")
	}
	return out, true, nil
}
