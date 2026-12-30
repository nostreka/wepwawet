package hostapp

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/nostreka/wepwawet/internal/procnet"
)

const serviceExecutable = "application"

// ServiceArtifact is the exact raw executable a host unit runs.
type ServiceArtifact struct {
	Family  string `json:"family"`
	Version string `json:"version"`
	Variant string `json:"variant"`
	Digest  string `json:"digest"`
}

// Service describes the host service without exposing a shell, host bind
// address, filesystem destination or service-manager fragment to a deployment.
type Service struct {
	Deployment string
	Unit       string
	Executable string
	Arguments  []string
	Endpoint   string
	Port       int
}

// ServiceState is what the user service manager reports. MainPID and
// MainStartedAt name the current main process and when the manager started
// it; they are zero when the manager did not report them exactly.
type ServiceState struct {
	Active bool
	// LoopbackOnly is true when the service runs behind the root-owned IP
	// filter that admits loopback traffic alone.
	LoopbackOnly  bool
	MainPID       int
	MainStartedAt time.Time
}

// SelectorExecutable is the stable path a generated service executes; it
// resolves through the selector to the selected revision when a process starts.
func SelectorExecutable(root string) string {
	return filepath.Join(Selector(root), serviceExecutable)
}

// ServiceManager is the one true varying boundary: production uses the
// host's systemd and tests use an in-memory stand-in.
type ServiceManager interface {
	Activate(Service) error
	// Resume starts an activated service that is not running, as after a boot.
	Resume(Service) error
	Inspect(Service) (ServiceState, error)
	Retire(Service) error
}

// ServiceRoot is the Wepwawet-owned material root of one deployment unit.
func ServiceRoot(home, deployment, unit string) string {
	return filepath.Join(home, ".local", "libexec", "wepwawet-host-applications", deployment, unit)
}

// MaterializeExecutable verifies and atomically installs one raw executable.
func MaterializeExecutable(root string, artifact ServiceArtifact, open func() (io.ReadCloser, error)) error {
	if err := ValidVersion(artifact.Version); err != nil {
		return err
	}
	target := RevisionDir(root, artifact.Version)
	receiptPath := filepath.Join(target, ReceiptName)
	if raw, err := os.ReadFile(receiptPath); err == nil {
		var receipt struct {
			Artifact ServiceArtifact `json:"artifact"`
		}
		if json.Unmarshal(raw, &receipt) == nil && receipt.Artifact == artifact {
			info, err := os.Stat(filepath.Join(target, serviceExecutable))
			if err == nil && info.Mode().IsRegular() && info.Mode().Perm() == 0o755 {
				return nil
			}
		}
		return fmt.Errorf("existing host application revision %s is not the requested executable", target)
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if _, err := os.Stat(target); err == nil {
		return fmt.Errorf("existing host application revision %s has no matching receipt", target)
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if err := os.MkdirAll(ReleasesDir(root), 0o755); err != nil {
		return err
	}
	staging, err := os.MkdirTemp(ReleasesDir(root), "."+artifact.Version+".staging-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(staging)
	body, err := open()
	if err != nil {
		return err
	}
	defer body.Close()
	path := filepath.Join(staging, serviceExecutable)
	file, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o755)
	if err != nil {
		return err
	}
	hash := sha256.New()
	_, copyErr := io.Copy(io.MultiWriter(file, hash), body)
	closeErr := file.Close()
	if copyErr != nil {
		return copyErr
	}
	if closeErr != nil {
		return closeErr
	}
	computed := "sha256:" + hex.EncodeToString(hash.Sum(nil))
	if computed != artifact.Digest {
		return fmt.Errorf("artifact digest mismatch: recorded %s, received %s", artifact.Digest, computed)
	}
	if err := os.Chmod(path, 0o755); err != nil {
		return err
	}
	receipt, err := json.Marshal(struct {
		Artifact ServiceArtifact `json:"artifact"`
	}{artifact})
	if err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(staging, ReceiptName), append(receipt, '\n'), 0o644); err != nil {
		return err
	}
	return os.Rename(staging, target)
}

// SelectService points the stable service executable at one exact revision.
func SelectService(root, version string) error {
	if err := ValidVersion(version); err != nil {
		return err
	}
	for _, path := range []string{ReleasesDir(root), RevisionDir(root, version)} {
		info, err := os.Lstat(path)
		if err != nil {
			return fmt.Errorf("service revision %s is not materialized: %w", version, err)
		}
		if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
			return fmt.Errorf("service revision path %s is not an owned directory", path)
		}
	}
	if _, err := os.Stat(filepath.Join(RevisionDir(root, version), serviceExecutable)); err != nil {
		return fmt.Errorf("service revision %s has no executable: %w", version, err)
	}
	if _, err := os.Stat(filepath.Join(RevisionDir(root, version), ReceiptName)); err != nil {
		return fmt.Errorf("service revision %s has no receipt: %w", version, err)
	}
	selector := Selector(root)
	if info, err := os.Lstat(selector); err == nil && info.Mode()&os.ModeSymlink == 0 {
		return fmt.Errorf("refusing to replace the non-symlink selector %s", selector)
	} else if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	staged := selector + ".selecting"
	_ = os.Remove(staged)
	defer os.Remove(staged)
	link := filepath.Join(releasesDir, version)
	if err := os.Symlink(link, staged); err != nil {
		return err
	}
	if err := os.Rename(staged, selector); err != nil {
		return err
	}
	selected, err := os.Readlink(selector)
	if err != nil {
		return fmt.Errorf("the service selector was written but cannot be read: %w", err)
	}
	if selected != link {
		return fmt.Errorf("the service selector resolves to %s, not %s", selected, link)
	}
	return nil
}

const (
	launchFile = "launch.json"
	// loopbackAllow and loopbackDeny are the networks, sorted, that systemd
	// reports for the template's IPAddressAllow=localhost and IPAddressDeny=any.
	loopbackAllow = "127.0.0.0/8 ::1/128"
	loopbackDeny  = "0.0.0.0/0 ::/0"
)

// Systemd runs each host application as an instance of a root-owned template
// that the platform installs for one executor account. Only the system manager
// can attach the template's IP filter; the account may start and stop
// instances but cannot change what confines them.
type Systemd struct {
	Home string
	// Account is the OS user the executor and its applications run as.
	Account string
	Run     func(string, ...string) ([]byte, error)
}

// launch is everything an instance needs from its deployment. The template is
// shared, so the instance reads this record when it starts.
type launch struct {
	Executable  string   `json:"executable"`
	Arguments   []string `json:"arguments"`
	Environment []string `json:"environment"`
}

func (s Systemd) command(name string, args ...string) ([]byte, error) {
	if s.Run != nil {
		return s.Run(name, args...)
	}
	return exec.Command(name, args...).CombinedOutput()
}

func (s Systemd) systemctl(args ...string) (string, error) {
	output, err := s.command("systemctl", append([]string{"--no-ask-password"}, args...)...)
	if err != nil {
		return "", fmt.Errorf("systemctl %s: %w: %s", strings.Join(args, " "), err, strings.TrimSpace(string(output)))
	}
	return string(output), nil
}

func (s Systemd) serviceName(service Service) string {
	return "wepwawet-host-application-" + s.Account + "@" + service.Deployment + "--" + service.Unit + ".service"
}

func (s Systemd) launchPath(service Service) string {
	return filepath.Join(ServiceRoot(s.Home, service.Deployment, service.Unit), launchFile)
}

func endpointEnvironment(name string, port int) []string {
	key := strings.ToUpper(strings.ReplaceAll(name, "-", "_"))
	return []string{
		"WEPWAWET_ENDPOINT_" + key + "_HOST=127.0.0.1",
		"WEPWAWET_ENDPOINT_" + key + "_PORT=" + strconv.Itoa(port),
		"WEPWAWET_ENDPOINT_" + key + "_URL=http://127.0.0.1:" + strconv.Itoa(port),
	}
}

func (s Systemd) Activate(service Service) error {
	name := s.serviceName(service)
	// Check the boundary before touching a running service: without the
	// template or its filter the application must not start.
	properties, err := s.systemctl("show", name, "--property=LoadState,IPAddressAllow,IPAddressDeny")
	if err != nil {
		return err
	}
	if !loopbackOnly(properties) {
		return fmt.Errorf("the platform has not installed the loopback-only service %s", name)
	}
	encoded, err := json.Marshal(launch{Executable: service.Executable, Arguments: service.Arguments,
		Environment: endpointEnvironment(service.Endpoint, service.Port)})
	if err != nil {
		return err
	}
	path := s.launchPath(service)
	staged := path + ".writing"
	if err := os.WriteFile(staged, append(encoded, '\n'), 0o600); err != nil {
		return err
	}
	if err := os.Rename(staged, path); err != nil {
		os.Remove(staged)
		return err
	}
	_, err = s.systemctl("restart", name)
	return err
}

func (s Systemd) Resume(service Service) error {
	if _, err := os.Stat(s.launchPath(service)); errors.Is(err, os.ErrNotExist) {
		return nil
	} else if err != nil {
		return err
	}
	_, err := s.systemctl("start", s.serviceName(service))
	return err
}

func (s Systemd) Inspect(service Service) (ServiceState, error) {
	output, err := s.systemctl("show", s.serviceName(service),
		"--property=LoadState,ActiveState,MainPID,ExecMainStartTimestamp",
		"--property=IPAddressAllow,IPAddressDeny", "--timestamp=us+utc")
	if err != nil {
		return ServiceState{}, err
	}
	state := parseServiceState(output)
	state.LoopbackOnly = loopbackOnly(output)
	return state, nil
}

func (s Systemd) Retire(service Service) error {
	if _, err := os.Stat(s.launchPath(service)); errors.Is(err, os.ErrNotExist) {
		return nil
	} else if err != nil {
		return err
	}
	if _, err := s.systemctl("stop", s.serviceName(service)); err != nil {
		return err
	}
	return os.Remove(s.launchPath(service))
}

// loopbackOnly reads systemctl show properties of a loaded service.
func loopbackOnly(output string) bool {
	found := map[string]string{}
	for _, line := range strings.Split(output, "\n") {
		key, value, _ := strings.Cut(strings.TrimSpace(line), "=")
		found[key] = value
	}
	networks := func(key string) string {
		list := strings.Fields(found[key])
		sort.Strings(list)
		return strings.Join(list, " ")
	}
	return found["LoadState"] == "loaded" && networks("IPAddressAllow") == loopbackAllow &&
		networks("IPAddressDeny") == loopbackDeny
}

// Launch replaces this process with the application of one template instance.
// It returns only on failure.
func Launch(home, instance string) error {
	deployment, unit, ok := strings.Cut(instance, "--")
	if !ok || !filepath.IsLocal(deployment) || !filepath.IsLocal(unit) || strings.ContainsRune(instance, filepath.Separator) {
		return fmt.Errorf("invalid host application instance %q", instance)
	}
	raw, err := os.ReadFile(filepath.Join(ServiceRoot(home, deployment, unit), launchFile))
	if err != nil {
		return err
	}
	var record launch
	if err := json.Unmarshal(raw, &record); err != nil {
		return fmt.Errorf("host application launch record: %w", err)
	}
	return syscall.Exec(record.Executable, append([]string{record.Executable}, record.Arguments...),
		append(os.Environ(), record.Environment...))
}

// parseServiceState reads systemctl show properties. A start time is kept only
// at the microsecond precision requested, never guessed from a coarser form.
func parseServiceState(output string) ServiceState {
	var state ServiceState
	for _, line := range strings.Split(output, "\n") {
		key, value, _ := strings.Cut(strings.TrimSpace(line), "=")
		switch key {
		case "ActiveState":
			state.Active = value == "active"
		case "MainPID":
			if pid, err := strconv.Atoi(value); err == nil && pid > 0 {
				state.MainPID = pid
			}
		case "ExecMainStartTimestamp":
			if started, err := time.Parse("Mon 2006-01-02 15:04:05.000000 MST", value); err == nil {
				state.MainStartedAt = started
			}
		}
	}
	return state
}

// probeClient is shared by every Probe so the executor's recurring health
// checks reuse one keep-alive connection per endpoint. A client per call would
// leave each call's idle connection pinned in its own transport forever.
var probeClient = &http.Client{
	Transport: &http.Transport{
		Proxy:           nil,
		DialContext:     (&net.Dialer{Timeout: time.Second}).DialContext,
		IdleConnTimeout: 90 * time.Second,
	},
	Timeout: 2 * time.Second,
	CheckRedirect: func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	},
}

var ErrNonLoopback = errors.New("host application port has a non-loopback listener")

// Probe checks the declared port before sending HTTP. A wildcard listener
// also answers on 127.0.0.1. Check the host namespace, since the listener can
// belong to a child or a container started by the service's launcher.
func Probe(ctx context.Context, port int, path string, accepted []int) error {
	if runtime.GOOS == "linux" {
		listeners, err := procnet.Listeners("/proc/self/net", "tcp", "tcp6")
		if err != nil {
			return fmt.Errorf("inspect host application listener: %w", err)
		}
		found := false
		for _, listener := range listeners {
			if listener.Port != port {
				continue
			}
			if !net.ParseIP(listener.Address).IsLoopback() {
				return ErrNonLoopback
			}
			found = found || listener.Address == "127.0.0.1"
		}
		if !found {
			return errors.New("no listener on the declared loopback endpoint")
		}
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet,
		"http://127.0.0.1:"+strconv.Itoa(port)+path, nil)
	if err != nil {
		return err
	}
	response, err := probeClient.Do(req)
	if err != nil {
		return err
	}
	io.Copy(io.Discard, io.LimitReader(response.Body, 64<<10))
	response.Body.Close()
	allowed := append([]int(nil), accepted...)
	sort.Ints(allowed)
	for _, status := range allowed {
		if response.StatusCode == status {
			return nil
		}
	}
	return fmt.Errorf("loopback health returned HTTP %d", response.StatusCode)
}
