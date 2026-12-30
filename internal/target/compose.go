package target

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

const operationDiagnosticLimit = 16 << 10

// DockerRuntime drives the host's Docker Compose plugin.
type DockerRuntime struct {
	// AuthDir is the target-owned Docker config directory. Compose sets
	// DOCKER_CONFIG to it only when config.json is present, so an absent
	// credential leaves Docker's default resolution alone.
	AuthDir string
	// BulkRoot is the target's Wepwawet-owned bulk storage root, mapped by
	// Ansible and marked available. Empty means this target serves no bulk
	// placements.
	BulkRoot string
	// DatabaseJobLockRoot is the persistent directory shared with the root
	// backup broker. Empty uses the infrastructure-provisioned default.
	DatabaseJobLockRoot string
}

// BulkStorageRoot reports the configured bulk root (see BulkSource).
func (r DockerRuntime) BulkStorageRoot() string { return r.BulkRoot }

func (DockerRuntime) Inspect(project, service string) (UnitState, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "docker", "ps", "-a", "--filter", "label=com.docker.compose.project="+project,
		"--filter", "label=com.docker.compose.service="+service, "--format", "{{.ID}}")
	out, err := cmd.Output()
	if err != nil {
		return UnitState{}, fmt.Errorf("docker ps: %w", err)
	}
	id := strings.TrimSpace(string(out))
	if id == "" {
		return UnitState{}, nil
	}
	if i := strings.IndexByte(id, '\n'); i >= 0 {
		id = strings.TrimSpace(id[:i])
	}
	reports, err := inspectContainers(ctx, id)
	if err != nil {
		return UnitState{}, err
	}
	if len(reports) != 1 {
		return UnitState{}, fmt.Errorf("docker inspect: malformed report")
	}
	return reports[0].unitState(), nil
}

// containerSnapshot answers any number of inspections from one read of the
// host's Compose containers. Asking Docker about each service separately
// starts two processes per service.
type containerSnapshot struct {
	containers []containerReport
	err        error
}

// snapshotContainers reads every Compose container once. A failed read fails
// each inspection answered from it, exactly as a direct inspection would.
func snapshotContainers() HealthRuntime {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, "docker", "ps", "-a", "--quiet",
		"--filter", "label="+labelComposeProject).Output()
	if err != nil {
		return containerSnapshot{err: fmt.Errorf("docker ps: %w", err)}
	}
	ids := strings.Fields(string(out))
	if len(ids) == 0 {
		return containerSnapshot{}
	}
	containers, err := inspectContainers(ctx, ids...)
	return containerSnapshot{containers: containers, err: err}
}

// Inspect returns the newest container of the service, like DockerRuntime.
func (s containerSnapshot) Inspect(project, service string) (UnitState, error) {
	if s.err != nil {
		return UnitState{}, s.err
	}
	for _, container := range s.containers {
		labels := container.Config.Labels
		if labels[labelComposeProject] == project && labels[labelComposeService] == service {
			return container.unitState(), nil
		}
	}
	return UnitState{}, nil
}

const (
	labelComposeProject = "com.docker.compose.project"
	labelComposeService = "com.docker.compose.service"
)

type containerReport struct {
	Id     string `json:"Id"`
	Config struct {
		Image       string            `json:"Image"`
		StopTimeout *int              `json:"StopTimeout"`
		Labels      map[string]string `json:"Labels"`
	} `json:"Config"`
	State struct {
		Status   string `json:"Status"`
		ExitCode int    `json:"ExitCode"`
		Health   *struct {
			Status string `json:"Status"`
		} `json:"Health"`
	} `json:"State"`
	Mounts          []struct{ Type, Source string } `json:"Mounts"`
	NetworkSettings struct {
		Ports map[string][]struct {
			HostIP   string `json:"HostIp"`
			HostPort string `json:"HostPort"`
		} `json:"Ports"`
	} `json:"NetworkSettings"`
}

// inspectContainers reports the containers in the order of their ids. One that
// was removed since it was listed is left out.
func inspectContainers(ctx context.Context, ids ...string) ([]containerReport, error) {
	raw, err := exec.CommandContext(ctx, "docker", append([]string{"inspect"}, ids...)...).Output()
	var exit *exec.ExitError
	if err != nil && (len(ids) == 1 || !errors.As(err, &exit) || !onlyMissingContainers(exit.Stderr)) {
		return nil, fmt.Errorf("docker inspect: %w", err)
	}
	var reports []containerReport
	if err := json.Unmarshal(raw, &reports); err != nil {
		return nil, fmt.Errorf("docker inspect: malformed report")
	}
	for _, report := range reports {
		if report.Id == "" || report.Config.Image == "" {
			return nil, fmt.Errorf("docker inspect: malformed report")
		}
	}
	return reports, nil
}

func onlyMissingContainers(stderr []byte) bool {
	lines := strings.Split(strings.TrimSpace(string(stderr)), "\n")
	for _, line := range lines {
		if !strings.Contains(strings.ToLower(line), "no such object") {
			return false
		}
	}
	return true
}

func (report containerReport) unitState() UnitState {
	labels := report.Config.Labels
	state := UnitState{
		Present:     true,
		Status:      report.State.Status,
		ExitCode:    report.State.ExitCode,
		ContainerID: report.Id,
		StopTimeout: report.Config.StopTimeout,
		Image:       report.Config.Image,
		SHA:         labels[labelSHA],
		Deployment:  labels[labelDeployment],
		Unit:        labels[labelUnit],
		Generations: labels[labelSecrets],
	}
	for _, mount := range report.Mounts {
		if mount.Type == "bind" {
			state.bindSources = append(state.bindSources, mount.Source)
		}
	}
	if report.State.Health != nil {
		state.Health = report.State.Health.Status
	}
	for exposed, bindings := range report.NetworkSettings.Ports {
		parts := strings.SplitN(exposed, "/", 2)
		container, err := strconv.Atoi(parts[0])
		if err != nil {
			continue
		}
		protocol := "tcp"
		if len(parts) == 2 && parts[1] != "" {
			protocol = parts[1]
		}
		for _, binding := range bindings {
			port, err := strconv.Atoi(binding.HostPort)
			if err != nil {
				continue
			}
			state.Bindings = append(state.Bindings, PortBinding{
				Protocol: protocol, HostIP: binding.HostIP,
				HostPort: port, ContainerPort: container,
			})
			if binding.HostIP != "127.0.0.1" {
				continue
			}
			if state.Ports == nil {
				state.Ports = map[int]int{}
			}
			state.Ports[container] = port
			state.BindIP = binding.HostIP
		}
	}
	return state
}

// InspectVolume reports the live state of one Docker volume by name. A name
// Docker does not know is not an error: it reports Present false, because
// activation has to distinguish a volume that exists from one Compose is about
// to create. Any other runtime failure carries docker's own stderr.
func (DockerRuntime) InspectVolume(name string) (VolumeState, error) {
	cmd := exec.Command("docker", "volume", "inspect", name)
	raw, err := cmd.Output()
	if err != nil {
		if volumeAbsent(err) {
			return VolumeState{}, nil
		}
		msg := err.Error()
		var exit *exec.ExitError
		if errors.As(err, &exit) && len(bytes.TrimSpace(exit.Stderr)) > 0 {
			msg = strings.TrimSpace(string(exit.Stderr))
		}
		return VolumeState{}, fmt.Errorf("docker volume inspect: %s", msg)
	}
	var reports []struct {
		Name    string            `json:"Name"`
		Driver  string            `json:"Driver"`
		Options map[string]string `json:"Options"`
		Labels  map[string]string `json:"Labels"`
	}
	if err := json.Unmarshal(raw, &reports); err != nil || len(reports) != 1 {
		return VolumeState{}, fmt.Errorf("docker volume inspect: malformed report")
	}
	labels := reports[0].Labels
	return VolumeState{
		Present:       true,
		Deployment:    labels[labelDeployment],
		Unit:          labels[labelUnit],
		Volume:        labels[labelVolume],
		Storage:       labels[labelStorage],
		Backing:       labels[labelBacking],
		Driver:        reports[0].Driver,
		DriverOptions: reports[0].Options,
	}, nil
}

// FindVolumeByLabels resolves a volume through the same label query the backup
// broker uses, so activation refuses a correctly labelled volume that sits
// under a different name before Compose creates a second identically labelled
// one.
func (DockerRuntime) FindVolumeByLabels(deployment, unit, volume string) (string, error) {
	cmd := exec.Command("docker", "volume", "ls", "--quiet",
		"--filter", "label="+labelDeployment+"="+deployment,
		"--filter", "label="+labelUnit+"="+unit,
		"--filter", "label="+labelVolume+"="+volume,
	)
	out, err := cmd.Output()
	if err != nil {
		return "", fmt.Errorf("docker volume ls: %w", err)
	}
	var names []string
	for _, line := range strings.Split(string(out), "\n") {
		if name := strings.TrimSpace(line); name != "" {
			names = append(names, name)
		}
	}
	if len(names) > 1 {
		return "", fmt.Errorf("expected at most one owned volume, found %d", len(names))
	}
	if len(names) == 0 {
		return "", nil
	}
	return names[0], nil
}

func volumeAbsent(err error) bool {
	var exit *exec.ExitError
	if !errors.As(err, &exit) {
		return false
	}
	return strings.Contains(strings.ToLower(string(exit.Stderr)), "no such volume")
}

// composeCommand builds one `docker compose` invocation in a unit's project
// directory, with a built environment rather than the daemon's own.
//
// Compose gives the process environment precedence over the .env file Wepwawet
// generates from the unit's inputs, so an inherited environment could silently
// replace every unit's declared input with one value: two owner units of the
// same document would collapse onto whatever the daemon happens to carry, with
// nothing failing. Only what Docker itself needs survives.
//
// PATH so the CLI can exec its credential helpers, HOME so Docker resolves its
// default config when this target has no Wepwawet-owned one, and DOCKER_CONFIG
// so a private-registry pull finds the one it does own. The contract rejects a
// unit input named after any of them, so this environment cannot shadow one.
func (r DockerRuntime) composeCommand(dir, project string, args ...string) *exec.Cmd {
	cmd := exec.Command("docker", append([]string{
		"compose", "-p", project, "-f", "compose.yaml", "-f", "override.yaml"}, args...)...)
	cmd.Dir = dir
	// A nil Env would inherit the daemon's environment, which is the whole
	// thing this avoids, so the slice is always allocated.
	cmd.Env = []string{}
	for _, name := range []string{"PATH", "HOME"} {
		if value, found := os.LookupEnv(name); found {
			cmd.Env = append(cmd.Env, name+"="+value)
		}
	}
	if r.AuthDir != "" {
		if _, err := os.Stat(filepath.Join(r.AuthDir, "config.json")); err == nil {
			cmd.Env = append(cmd.Env, "DOCKER_CONFIG="+r.AuthDir)
		}
	}
	return cmd
}

// Up starts every service of the project without waiting. Compose's --wait
// fails the whole project when any container exits, including a one-shot that
// exited zero, and cannot express the contract's three readiness classes;
// activation instead polls Inspect against the same readiness predicate that
// decides liveness, so there is one definition of ready.
func (r DockerRuntime) Up(dir, project string) error {
	return r.UpServices(dir, project, nil)
}

// UpServices starts the named services, or the whole project when names is empty.
func (r DockerRuntime) UpServices(dir, project string, services []string) error {
	// Reconcile removed services in this unit's Compose project. Compose scopes
	// orphan removal by project label; grant helpers use a separate command path
	// and project, so their proxy containers are unaffected.
	args := []string{"up", "-d", "--remove-orphans"}
	args = append(args, services...)
	cmd := r.composeCommand(dir, project, args...)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		msg := boundedDiagnostic(stderr.String())
		if msg == "" {
			msg = err.Error()
		}
		return fmt.Errorf("docker compose up: %s", msg)
	}
	return nil
}

// Down removes containers and networks while deliberately retaining volumes.
func (r DockerRuntime) Down(dir, project string) error {
	if _, err := os.Stat(filepath.Join(dir, "compose.yaml")); os.IsNotExist(err) {
		return nil
	} else if err != nil {
		return err
	}
	// `down` parses the same document, so it needs the same inputs and the same
	// protection from the daemon's environment that `up` does.
	cmd := r.composeCommand(dir, project, "down")
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		msg := boundedDiagnostic(stderr.String())
		if msg == "" {
			msg = err.Error()
		}
		return fmt.Errorf("docker compose down: %s", msg)
	}
	return nil
}

func boundedDiagnostic(raw string) string {
	message := strings.TrimSpace(raw)
	if len(message) <= operationDiagnosticLimit {
		return message
	}
	omitted := len(message) - operationDiagnosticLimit
	return fmt.Sprintf("[%d earlier bytes omitted]\n%s", omitted, message[len(message)-operationDiagnosticLimit:])
}
