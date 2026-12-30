package executor

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/nostreka/wepwawet/internal/infra"
	"github.com/nostreka/wepwawet/internal/target"
)

const (
	infraCatalogInterval = 5 * time.Minute
	infraCatalogTimeout  = 2 * time.Minute
	infraEventInterval   = time.Minute
	infraPostTimeout     = 30 * time.Second

	infraCatalogLimit = 1 << 20
	infraResultLimit  = 64 << 10
	infraEventLimit   = 64 << 10
)

// infraRunTimeout bounds one owner request. It holds the mutating lane, so
// other steps for this executor wait while liveness continues.
var infraRunTimeout = time.Hour

// nosopStopGrace is how long an ending process tree has to clean up, first for
// nosop itself and then for whatever it started, before it is killed.
var nosopStopGrace = 15 * time.Second

var errNosopNotStarted = errors.New("nosop did not start")

// bridgeInfra publishes the nosop catalog and forwards its completed runs,
// beside the mutating lane. The returned stop cancels and joins both.
func bridgeInfra(ctx context.Context, cfg Config, client *http.Client) func() {
	ctx, cancel := context.WithCancel(ctx)
	var workers sync.WaitGroup
	controller := infra.ControllerBoundary()
	if controller != "" && cfg.boundary == controller {
		workers.Go(func() {
			repeat(ctx, infraCatalogInterval, func() { publishInfraCatalog(ctx, cfg, client) })
		})
	}
	if slices.Contains(infra.EventBoundaries(), cfg.boundary) {
		workers.Go(func() {
			unusable := 0
			repeat(ctx, infraEventInterval, func() {
				count := forwardInfraEvents(ctx, cfg, client)
				// Unusable files stay for inspection, so only a change is news.
				if count != unusable && count > 0 {
					cfg.Log.Warn("infrastructure events cannot be forwarded", "files", count)
				}
				unusable = count
			})
		})
	}
	return func() {
		cancel()
		workers.Wait()
	}
}

func repeat(ctx context.Context, every time.Duration, work func()) {
	for ctx.Err() == nil {
		work()
		sleep(ctx, every)
	}
}

func publishInfraCatalog(ctx context.Context, cfg Config, client *http.Client) {
	if !nosopInstalled(cfg.Home) {
		return
	}
	// nosop refuses a second invocation on its checkout instead of waiting, so
	// a refresh must never overlap an owner request.
	unlock := cfg.lockNosop()
	raw, err := runNosop(ctx, cfg.Home, infraCatalogTimeout, infraCatalogLimit, "--cockpit-catalog", nil)
	unlock()
	if ctx.Err() != nil {
		return
	}
	if err != nil {
		cfg.Log.Warn("infrastructure catalog not published", "reason", "nosop did not complete")
		return
	}
	var catalog infra.Catalog
	if json.Unmarshal(raw, &catalog) != nil || catalog.Validate() != nil {
		cfg.Log.Warn("infrastructure catalog not published", "reason", "nosop returned an invalid catalog")
		return
	}
	body, err := json.Marshal(catalog)
	if err != nil || len(body) > infraCatalogLimit {
		cfg.Log.Warn("infrastructure catalog not published", "reason", "catalog exceeds its size limit")
		return
	}
	status, err := postInfra(ctx, client, cfg.API+"/api/v1/infra-catalog", body)
	if ctx.Err() == nil && (err != nil || status != http.StatusOK) {
		cfg.Log.Warn("infrastructure catalog not accepted", "status", status, "error", err)
	}
}

// forwardInfraEvents sends every completed run once and removes it only after
// the server stored it. It returns how many files can never be forwarded.
func forwardInfraEvents(ctx context.Context, cfg Config, client *http.Client) int {
	dir := filepath.Join(cfg.Home, ".local", "state", "nosop", "events")
	if info, err := os.Lstat(dir); err != nil || !info.IsDir() {
		return 0
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		cfg.Log.Warn("infrastructure events not read", "error", err)
		return 0
	}
	unusable := 0
	for _, entry := range entries {
		id, isEvent := strings.CutSuffix(entry.Name(), ".json")
		if !isEvent {
			continue
		}
		path := filepath.Join(dir, entry.Name())
		event, err := readInfraEvent(path)
		if err != nil || event.ID != id {
			unusable++
			continue
		}
		body, err := json.Marshal(event)
		if err != nil {
			unusable++
			continue
		}
		status, err := postInfra(ctx, client, cfg.API+"/api/v1/infra-events", body)
		switch {
		case ctx.Err() != nil:
			return unusable
		case err == nil && status == http.StatusOK:
			if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
				cfg.Log.Warn("forwarded infrastructure event not removed", "event", event.ID)
			}
		case err == nil && (status == http.StatusBadRequest || status == http.StatusConflict ||
			status == http.StatusRequestEntityTooLarge || status == http.StatusUnprocessableEntity):
			// The server refused this event, not the connection; the rest may pass.
			unusable++
		default:
			cfg.Log.Warn("infrastructure events not accepted", "status", status, "error", err)
			return unusable
		}
	}
	return unusable
}

// readInfraEvent returns only the typed projection of a regular file. Links are
// not followed and a pipe cannot block the reader.
func readInfraEvent(path string) (infra.Event, error) {
	file, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return infra.Event{}, err
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return infra.Event{}, err
	}
	if !info.Mode().IsRegular() || info.Size() > infraEventLimit {
		return infra.Event{}, infra.ErrInvalid
	}
	raw, err := io.ReadAll(io.LimitReader(file, infraEventLimit+1))
	if err != nil {
		return infra.Event{}, err
	}
	var event infra.Event
	if len(raw) > infraEventLimit || json.Unmarshal(raw, &event) != nil {
		return infra.Event{}, infra.ErrInvalid
	}
	return event, event.Validate()
}

func postInfra(ctx context.Context, client *http.Client, url string, body []byte) (int, error) {
	ctx, cancel := context.WithTimeout(ctx, infraPostTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		return 0, err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
	return resp.StatusCode, nil
}

// runInfra performs one owner request at most once. An error means the step was
// not settled; every other outcome is a terminal, value-free result.
func runInfra(ctx context.Context, cfg Config, journal *target.Journal, delivered step) (status, result string, err error) {
	controller := infra.ControllerBoundary()
	if controller == "" || cfg.boundary != controller {
		return infraOutcome(infra.Result{Status: "rejected", Reason: "unavailable"})
	}
	var request infra.Request
	if json.Unmarshal([]byte(delivered.Payload), &request) != nil || request.Validate() != nil {
		return infraOutcome(infra.Result{Status: "rejected", Reason: "invalid_input"})
	}
	expires, err := time.Parse(time.RFC3339, request.Expires)
	if err != nil {
		return infraOutcome(infra.Result{Status: "rejected", Reason: "invalid_input"})
	}
	unlock := cfg.lockNosop()
	defer unlock()
	if err := ctx.Err(); err != nil {
		return "", "", err
	}
	first, err := journal.StartOnce(delivered.OperationID, delivered.StepID)
	if err != nil {
		return "", "", err
	}
	// An earlier process started this request and never recorded how it ended.
	// It may have changed hosts, so it is reported as failed, not repeated, and
	// this is decided before any check that would claim nothing ran.
	if !first {
		return infraOutcome(infra.Result{Status: "failed", Reason: "execution_failed"})
	}
	if !time.Now().Before(expires) || !nosopInstalled(cfg.Home) {
		return infraOutcome(infra.Result{Status: "rejected", Reason: "unavailable"})
	}
	// nosop refuses unknown keys, and expiry is this executor's to enforce.
	request.Expires = ""
	if request.Parameters == nil {
		request.Parameters = map[string]string{}
	}
	input, err := json.Marshal(request)
	if err != nil {
		return "", "", err
	}
	raw, err := runNosop(ctx, cfg.Home, infraRunTimeout, infraResultLimit, "--cockpit-run", input)
	if errors.Is(err, errNosopNotStarted) {
		return infraOutcome(infra.Result{Status: "rejected", Reason: "unavailable"})
	}
	var outcome infra.Result
	if json.Unmarshal(raw, &outcome) != nil || outcome.Validate() != nil ||
		err != nil && outcome.Status == "succeeded" {
		return infraOutcome(infra.Result{Status: "failed", Reason: "execution_failed"})
	}
	return infraOutcome(outcome)
}

func infraOutcome(outcome infra.Result) (status, result string, err error) {
	status = target.StatusFailed
	if outcome.Status == "succeeded" {
		status = target.StatusSucceeded
	}
	return status, target.EncodeResult(outcome), nil
}

func (cfg Config) lockNosop() func() {
	if cfg.nosopMu == nil {
		return func() {}
	}
	cfg.nosopMu.Lock()
	return cfg.nosopMu.Unlock
}

func nosopPath(home string) string { return filepath.Join(home, ".local", "bin", "nosop") }

func nosopInstalled(home string) bool { return executable(nosopPath(home)) }

func executable(path string) bool {
	info, err := os.Stat(path)
	return err == nil && info.Mode().IsRegular() && info.Mode().Perm()&0o111 != 0
}

// nosopEnvironment gives nosop the subject's own session and tool paths, but
// nothing else the executor was started with. The agent Git wrapper selects the
// on-disk forge key, which works without a desktop or an unlocked 1Password.
func nosopEnvironment(home string) []string {
	path := filepath.Join(home, ".local", "bin")
	if inherited := os.Getenv("PATH"); inherited != "" {
		path += ":" + inherited
	}
	environment := []string{
		"HOME=" + home,
		"PATH=" + path + ":/usr/local/bin:/usr/bin:/bin",
		"GIT_TERMINAL_PROMPT=0",
	}
	if executable(filepath.Join(home, ".local", "bin", "agent-git-ssh")) {
		environment = append(environment, `GIT_SSH_COMMAND="$HOME/.local/bin/agent-git-ssh"`)
	}
	for _, name := range []string{"USER", "LOGNAME", "SHELL", "LANG", "LC_ALL", "TZ", "TMPDIR",
		"XDG_RUNTIME_DIR", "DBUS_SESSION_BUS_ADDRESS", "SSH_AUTH_SOCK"} {
		if value, set := os.LookupEnv(name); set {
			environment = append(environment, name+"="+value)
		}
	}
	return environment
}

// runNosop returns nosop's bounded standard output. Its standard error is
// discarded because it carries the raw output of whatever nosop runs. When ctx
// or the timeout ends the call, the whole process group is stopped first.
func runNosop(ctx context.Context, home string, timeout time.Duration, limit int, flag string, input []byte) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, nosopPath(home), flag)
	cmd.Dir = home
	cmd.Env = nosopEnvironment(home)
	cmd.Stdin = bytes.NewReader(input)
	output := &boundedOutput{limit: limit}
	cmd.Stdout = output
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error { return syscall.Kill(-cmd.Process.Pid, syscall.SIGTERM) }
	cmd.WaitDelay = nosopStopGrace
	if err := cmd.Start(); err != nil {
		return nil, errNosopNotStarted
	}
	err := cmd.Wait()
	if err != nil && ctx.Err() != nil {
		stopProcessGroup(cmd.Process.Pid)
		return nil, ctx.Err()
	}
	// nosop succeeded, but something it left behind, such as a shared SSH
	// connection, still holds its output.
	if errors.Is(err, exec.ErrWaitDelay) {
		err = nil
	}
	if output.exceeded {
		return nil, fmt.Errorf("nosop output exceeds %d bytes", limit)
	}
	return output.buf.Bytes(), err
}

// stopProcessGroup waits for an already signalled group and kills what remains.
func stopProcessGroup(group int) {
	deadline := time.Now().Add(nosopStopGrace)
	for syscall.Kill(-group, 0) == nil {
		if time.Now().After(deadline) {
			syscall.Kill(-group, syscall.SIGKILL)
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// boundedOutput drops what exceeds its limit but keeps reading: closing the
// pipe instead would kill an operation halfway through.
type boundedOutput struct {
	buf      bytes.Buffer
	limit    int
	exceeded bool
}

func (b *boundedOutput) Write(p []byte) (int, error) {
	if b.exceeded || b.buf.Len()+len(p) > b.limit {
		b.exceeded = true
		return len(p), nil
	}
	return b.buf.Write(p)
}
