package target

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"syscall"
	"time"
)

var errContainerNetworkSandboxUnavailable = errors.New("container network sandbox is unavailable")

func (DockerRuntime) ListGrantNetworks() ([]GrantNetworkInfo, error) {
	cmd := exec.Command("docker", "network", "ls", "-q", "--filter", "label="+labelGrantKind+"="+grantKindValue)
	out, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("docker network ls: %w", err)
	}
	ids := strings.Fields(string(out))
	if len(ids) == 0 {
		return nil, nil
	}
	inspect := exec.Command("docker", "network", "inspect")
	inspect.Args = append(inspect.Args, ids...)
	raw, err := inspect.Output()
	if err != nil {
		return nil, fmt.Errorf("docker network inspect: %w", err)
	}
	var reports []struct {
		Name   string            `json:"Name"`
		Labels map[string]string `json:"Labels"`
		IPAM   struct {
			Config []struct {
				Subnet string `json:"Subnet"`
			} `json:"Config"`
		} `json:"IPAM"`
		Containers map[string]struct {
			Name        string `json:"Name"`
			IPv4Address string `json:"IPv4Address"`
		} `json:"Containers"`
	}
	if err := json.Unmarshal(raw, &reports); err != nil {
		return nil, fmt.Errorf("docker network inspect: malformed report")
	}
	outNets := make([]GrantNetworkInfo, 0, len(reports))
	for _, report := range reports {
		info := GrantNetworkInfo{Name: report.Name, Labels: report.Labels}
		if len(report.IPAM.Config) > 0 {
			if prefix, err := netip.ParsePrefix(report.IPAM.Config[0].Subnet); err == nil {
				info.Subnet = prefix
			}
		}
		for id := range report.Containers {
			info.Members = append(info.Members, GrantMember{ID: id})
		}
		outNets = append(outNets, info)
	}
	return outNets, nil
}

func (DockerRuntime) CreateGrantNetwork(name, subnet string, labels map[string]string) error {
	args := []string{"network", "create", "--internal", "--subnet", subnet}
	for key, value := range labels {
		args = append(args, "--label", key+"="+value)
	}
	args = append(args, name)
	return runDocker(args...)
}

func (DockerRuntime) RemoveGrantNetwork(name string) error {
	return runDocker("network", "rm", name)
}

func (DockerRuntime) ConnectGrant(network, containerID, alias string) error {
	args := []string{"network", "connect"}
	if alias != "" {
		args = append(args, "--alias", alias)
	}
	args = append(args, network, containerID)
	err, stderr := runDockerOutput(args...)
	if err != nil && !dockerAlready(stderr) {
		message := strings.TrimSpace(stderr)
		if containerNetworkSandboxUnavailable(message) {
			return fmt.Errorf("%w: %s", errContainerNetworkSandboxUnavailable, message)
		}
		return fmt.Errorf("docker network connect: %s", stderr)
	}
	return nil
}

func containerNetworkSandboxUnavailable(message string) bool {
	return strings.HasPrefix(message, "Error response from daemon: network sandbox for container ") &&
		strings.HasSuffix(message, " not found")
}

func (DockerRuntime) DisconnectGrant(network, containerID string) error {
	err, stderr := runDockerOutput("network", "disconnect", network, containerID)
	if err != nil && !dockerAlready(stderr) {
		return fmt.Errorf("docker network disconnect: %s", stderr)
	}
	return nil
}

func (DockerRuntime) ExecSQL(containerID, database, statement string) error {
	cmd := exec.Command("docker", "exec", "-i", containerID, "psql", "-U", "postgres", "-d", database, "-v", "ON_ERROR_STOP=1")
	cmd.Stdin = strings.NewReader(statement)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return sqlExecError(statement, stderr.String())
	}
	return nil
}

// QuerySQL runs one read-only statement and returns its unaligned, untitled
// output. It never carries a credential: bootstrap uses it to ask the live
// cluster who owns a database.
func (DockerRuntime) QuerySQL(containerID, database, statement string) (string, error) {
	cmd := exec.Command("docker", "exec", "-i", containerID, "psql", "-U", "postgres",
		"-d", database, "-v", "ON_ERROR_STOP=1", "-tAq")
	cmd.Stdin = strings.NewReader(statement)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		return "", sqlExecError(statement, stderr.String())
	}
	return strings.TrimSpace(string(out)), nil
}

func sqlExecError(statement, stderr string) error {
	if strings.Contains(strings.ToUpper(statement), "PASSWORD") {
		return errors.New("docker exec psql: statement failed")
	}
	msg := strings.TrimSpace(stderr)
	if msg == "" {
		return errors.New("docker exec psql: statement failed")
	}
	return fmt.Errorf("docker exec psql: %s", msg)
}

func (DockerRuntime) ContainerID(project, service string) (string, error) {
	cmd := exec.Command("docker", "ps", "-a", "--filter", "label=com.docker.compose.project="+project,
		"--filter", "label=com.docker.compose.service="+service, "--format", "{{.ID}}")
	out, err := cmd.Output()
	if err != nil {
		return "", fmt.Errorf("docker ps: %w", err)
	}
	id := strings.TrimSpace(string(out))
	if i := strings.IndexByte(id, '\n'); i >= 0 {
		id = strings.TrimSpace(id[:i])
	}
	return id, nil
}

func runDocker(args ...string) error {
	err, stderr := runDockerOutput(args...)
	if err != nil {
		return fmt.Errorf("docker %s: %s", args[0], stderr)
	}
	return nil
}

func runDockerOutput(args ...string) (error, string) {
	cmd := exec.Command("docker", args...)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	err := cmd.Run()
	return err, strings.TrimSpace(stderr.String())
}

func dockerAlready(stderr string) bool {
	msg := strings.ToLower(stderr)
	return strings.Contains(msg, "already exists") ||
		strings.Contains(msg, "already connected") ||
		strings.Contains(msg, "not connected")
}

func (r DockerRuntime) serviceGrantCompose(dir, project string, args ...string) error {
	if _, err := os.Stat(filepath.Join(dir, "compose.yaml")); os.IsNotExist(err) {
		return nil
	} else if err != nil {
		return err
	}
	cmd := exec.Command("docker", append([]string{"compose", "-p", project, "-f", "compose.yaml"}, args...)...)
	cmd.Dir = dir
	if r.AuthDir != "" {
		if _, err := os.Stat(filepath.Join(r.AuthDir, "config.json")); err == nil {
			cmd.Env = append(os.Environ(), "DOCKER_CONFIG="+r.AuthDir)
		}
	}
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		msg := strings.TrimSpace(stderr.String())
		if msg == "" {
			msg = err.Error()
		}
		return fmt.Errorf("docker compose service grant: %s", msg)
	}
	return nil
}

func (r DockerRuntime) UpServiceGrant(dir, project string, replaceIngress bool) error {
	if err := r.serviceGrantCompose(dir, project, "up", "-d"); err != nil {
		return err
	}
	if replaceIngress {
		return r.serviceGrantCompose(dir, project, "up", "-d", "--force-recreate", "ingress")
	}
	return nil
}

// Recovery may start missing proxies, but only activation may replace a running one.
func (r DockerRuntime) StartServiceGrant(dir, project string) error {
	return r.serviceGrantCompose(dir, project, "up", "-d", "--no-recreate")
}

func (r DockerRuntime) StopServiceGrantIngress(dir, project string) error {
	side, err := os.ReadFile(filepath.Join(dir, "side"))
	if err == nil && strings.TrimSpace(string(side)) == ServiceGrantSideConsumer {
		return nil
	}
	if err != nil && !os.IsNotExist(err) {
		return err
	}
	return r.serviceGrantCompose(dir, project, "stop", "ingress")
}

func (r DockerRuntime) DownServiceGrant(dir, project string) error {
	if err := r.serviceGrantCompose(dir, project, "rm", "--stop", "--force"); err != nil {
		return err
	}
	// These networks belong to this one grant. Revocation removes every exact
	// product attachment before removing the networks, so an old generated
	// override cannot keep direct provider reachability alive.
	networks, err := r.serviceGrantNetworks(project)
	if err != nil {
		return err
	}
	for _, network := range networks {
		for _, member := range network.Members {
			if err := r.DisconnectGrant(network.Name, member.ID); err != nil {
				return err
			}
		}
		if err := r.RemoveGrantNetwork(network.Name); err != nil {
			return err
		}
	}
	return nil
}

func (r DockerRuntime) serviceGrantNetworks(project string) ([]GrantNetworkInfo, error) {
	cmd := exec.Command("docker", "network", "ls", "-q", "--filter", "label=com.docker.compose.project="+project)
	out, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("docker network ls: %w", err)
	}
	ids := strings.Fields(string(out))
	if len(ids) == 0 {
		return nil, nil
	}
	inspect := exec.Command("docker", "network", "inspect")
	inspect.Args = append(inspect.Args, ids...)
	raw, err := inspect.Output()
	if err != nil {
		return nil, fmt.Errorf("docker network inspect: %w", err)
	}
	var reports []struct {
		Name       string `json:"Name"`
		Containers map[string]struct {
			Name string `json:"Name"`
		} `json:"Containers"`
	}
	if err := json.Unmarshal(raw, &reports); err != nil {
		return nil, fmt.Errorf("docker network inspect: malformed report")
	}
	networks := make([]GrantNetworkInfo, 0, len(reports))
	for _, report := range reports {
		network := GrantNetworkInfo{Name: report.Name}
		for id := range report.Containers {
			network.Members = append(network.Members, GrantMember{ID: id})
		}
		networks = append(networks, network)
	}
	return networks, nil
}

func (r DockerRuntime) SignalServiceGrantProxy(project, side string) error {
	if side != "egress" && side != "ingress" {
		return fmt.Errorf("unknown service grant proxy %q", side)
	}
	containerID, err := r.ContainerID(project, side)
	if err != nil {
		return err
	}
	if containerID == "" {
		return fmt.Errorf("service grant %s container is absent", side)
	}
	cmd := exec.Command("docker", "kill", "--signal", "USR1", containerID)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("docker compose service grant reload: %s", strings.TrimSpace(stderr.String()))
	}
	return nil
}

func (r DockerRuntime) ServiceGrantHealth(project, side string) (string, string, error) {
	var egress, ingress UnitState
	var err error
	if side != ServiceGrantSideProvider {
		egress, err = r.Inspect(project, "egress")
		if err != nil {
			return "", "", err
		}
	}
	if side != ServiceGrantSideConsumer {
		ingress, err = r.Inspect(project, "ingress")
		if err != nil {
			return "", "", err
		}
	}
	if (side != ServiceGrantSideProvider && !egress.Present) ||
		(side != ServiceGrantSideConsumer && !ingress.Present) {
		return egress.Status, ingress.Status, fmt.Errorf("proxy container is absent")
	}
	if (side != ServiceGrantSideProvider && egress.Status != "running") ||
		(side != ServiceGrantSideConsumer && ingress.Status != "running") {
		return egress.Status, ingress.Status, fmt.Errorf("proxy container is not running")
	}
	return egress.Status, ingress.Status, nil
}

// ProbeServiceGrant opens the consumer-facing socket and requires the tunnel
// to remain usable long enough to rule out an immediate remote mTLS or routing
// failure. It deliberately speaks no application protocol.
func (r DockerRuntime) ProbeServiceGrant(project string, port int) error {
	containerID, err := r.ContainerID(project, "egress")
	if err != nil {
		return err
	}
	if containerID == "" {
		return errors.New("service grant egress container is absent")
	}
	cmd := exec.Command("docker", "inspect", "--format",
		"{{range .NetworkSettings.Networks}}{{println .IPAddress}}{{end}}", containerID)
	out, err := cmd.Output()
	if err != nil {
		return fmt.Errorf("docker inspect service grant egress: %w", err)
	}
	var last error
	for _, address := range strings.Fields(string(out)) {
		conn, err := net.DialTimeout("tcp", net.JoinHostPort(address, fmt.Sprint(port)), 2*time.Second)
		if err != nil {
			last = err
			continue
		}
		_ = conn.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
		var one [1]byte
		_, readErr := conn.Read(one[:])
		_ = conn.Close()
		if readErr == nil {
			return nil
		}
		if timeout, ok := readErr.(net.Error); ok && timeout.Timeout() {
			return nil
		}
		last = readErr
	}
	if last == nil {
		last = errors.New("egress container has no reachable address")
	}
	return last
}

// ContainerImage reports the image a running container was created from, so a
// dump or load one-shot always uses the provider's own tooling.
func (DockerRuntime) ContainerImage(containerID string) (string, error) {
	cmd := exec.Command("docker", "inspect", "--format", "{{.Config.Image}}", containerID)
	out, err := cmd.Output()
	if err != nil {
		return "", fmt.Errorf("docker inspect: %w", err)
	}
	image := strings.TrimSpace(string(out))
	if image == "" {
		return "", errors.New("docker inspect: the container reports no image")
	}
	return image, nil
}

// EnsureLabelledVolume creates a Wepwawet-owned volume carrying exactly the
// ownership labels the broker resolves it by. Repeating it on an existing
// volume succeeds.
func (DockerRuntime) EnsureLabelledVolume(name string, labels map[string]string) error {
	args := []string{"volume", "create"}
	for _, key := range sortedStringKeys(labels) {
		args = append(args, "--label", key+"="+labels[key])
	}
	args = append(args, name)
	return runDocker(args...)
}

// databaseJobIdle checks the same name Docker reserves atomically at job
// creation. A stopped or created container still owns that name, so it is
// treated as busy too. No orphan is stopped or removed here.
func databaseJobIdle(volume, docker string, run func(string, ...string) ([]byte, error)) error {
	out, err := run(docker, "ps", "--all", "--filter",
		"name=^/"+regexp.QuoteMeta(databaseJobName(volume))+"$", "--format", "{{.Names}}")
	if err != nil {
		return fmt.Errorf("docker database job lookup: %w", err)
	}
	if strings.TrimSpace(string(out)) != "" {
		return errDatabaseJobBusy
	}
	return nil
}

// RunJob runs one attached, removed-on-exit container on a grant network. The
// exact staging volume determines its name, so an orphaned dump or load blocks
// another job on that volume even after this CLI is killed on cancellation.
// The environment file is target-owned and no host path is ever mounted.
func (r DockerRuntime) RunJob(ctx context.Context, image, network, envFile, stagingVolume string, args []string) error {
	release, err := lockDatabaseJob(r.DatabaseJobLockRoot, stagingVolume)
	if err != nil {
		return err
	}
	defer release()
	query := func(name string, args ...string) ([]byte, error) {
		return exec.CommandContext(ctx, name, args...).Output()
	}
	if err := databaseJobIdle(stagingVolume, "docker", query); err != nil {
		return err
	}
	name := databaseJobName(stagingVolume)
	run := []string{"run", "--rm", "--name", name, "--network", network}
	if envFile != "" {
		run = append(run, "--env-file", envFile)
	}
	run = append(run, "--volume", stagingVolume+":"+stagingMount)
	run = append(run, "--entrypoint", args[0], image)
	run = append(run, args[1:]...)
	cmd := exec.CommandContext(ctx, "docker", run...)
	// Let the attached CLI forward shutdown to its container before the
	// bounded forced exit. The reserved name still protects any survivor.
	cmd.Cancel = func() error { return cmd.Process.Signal(syscall.SIGTERM) }
	cmd.WaitDelay = 5 * time.Second
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		// The name also closes the race after the idle check. Recognize its
		// conflict even if the first job exits before a second lookup.
		if strings.Contains(stderr.String(), "The container name \"/"+name+"\" is already in use") {
			return errDatabaseJobBusy
		}
		return fmt.Errorf("docker run: %w: %s", err, strings.TrimSpace(stderr.String()))
	}
	return nil
}

func sortedStringKeys(values map[string]string) []string {
	out := make([]string, 0, len(values))
	for key := range values {
		out = append(out, key)
	}
	sort.Strings(out)
	return out
}
