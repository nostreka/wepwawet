package apppackage

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// State is the observed package state. Selected and Running can differ until
// the next ordinary launch or an opted-in package restart completes.
type State struct {
	Selected     string   `json:"selected,omitempty"`
	Running      []string `json:"running,omitempty"`
	Present      []string `json:"present,omitempty"`
	Digest       string   `json:"digest,omitempty"`
	SourceCommit string   `json:"source_commit,omitempty"`
	Ingress      Ingress  `json:"runtime_ingress"`
}

// Observe reports selected, running and Wepwawet-owned revisions without
// starting, stopping or signalling any process. It takes its own bounded
// process scan; a caller observing several roots in one sample shares one scan
// through ProcessScan.Observe.
func Observe(home, application string) (State, error) {
	scan, _ := scanNow()
	return scan.Observe(context.Background(), home, application)
}

// Observe reports one application's state against this scan. An incomplete
// scan leaves its running revisions and ingress unknown.
func (s ProcessScan) Observe(ctx context.Context, home, application string) (State, error) {
	if !identifierPattern.MatchString(application) {
		return State{}, fmt.Errorf("application %q is not a registry identifier", application)
	}
	root := Root(home, application)
	state := State{Ingress: Ingress{Status: "unknown"}}
	selected, digest, sourceCommit, err := selectedRevision(home, root, application)
	if err == nil {
		state.Selected, state.Digest, state.SourceCommit = selected, digest, sourceCommit
	} else if !errors.Is(err, os.ErrNotExist) {
		// Invalid or foreign selectors are drift, not selected state. Filesystem
		// failures outside selector validation still surface below while listing.
		state.Selected, state.Digest, state.SourceCommit = "", "", ""
	}
	owned, legacy, err := ownedRevisions(root, application)
	if err != nil {
		return state, err
	}
	for version := range owned {
		state.Present = append(state.Present, version)
	}
	for version := range legacy {
		state.Present = append(state.Present, version)
	}
	sort.Strings(state.Present)
	state.Ingress = s.Ingress(ctx, root)
	if state.Ingress.Processes == nil {
		return state, fmt.Errorf("process observation incomplete")
	}
	state.Running = processVersions(state.Ingress.Processes)
	return state, nil
}

func selectedRevision(home, root, application string) (version, digest, sourceCommit string, err error) {
	receipt, found, err := loadSelectionReceipt(filepath.Join(root, selectionReceiptName))
	if err != nil {
		return "", "", "", err
	}
	if found {
		if receipt.Application != application {
			return "", "", "", fmt.Errorf("selection receipt belongs to %q", receipt.Application)
		}
		if err := validateSelectedState(home, root, receipt, false); err != nil {
			return "", "", "", err
		}
		revision, err := readRevisionReceipt(RevisionDir(root, receipt.Version))
		if err != nil {
			return "", "", "", err
		}
		return receipt.Version, revision.Digest, revision.SourceCommit, nil
	}
	version, err = legacySelected(root, application)
	if err != nil || version == "" {
		return version, "", "", err
	}
	if receipt, receiptErr := readRevisionReceipt(RevisionDir(root, version)); receiptErr == nil {
		return version, receipt.Digest, receipt.SourceCommit, nil
	}
	raw, err := os.ReadFile(filepath.Join(RevisionDir(root, version), legacyRevisionReceiptName))
	if err != nil {
		return "", "", "", err
	}
	var legacyReceipt legacyRevisionReceipt
	if err := json.Unmarshal(raw, &legacyReceipt); err != nil {
		return "", "", "", err
	}
	return version, legacyReceipt.Digest, "", nil
}

// Kept as a variable so the destructive lifecycle contract can be tested
// without depending on unrelated processes on the test host.
var observeRunning = runningRevisions

// RunningRevisions reports which revisions below root user processes are
// executing. Every Wepwawet revision root shares the releases/<version> layout,
// so a host service root observes the same way an application package does.
func RunningRevisions(root string) ([]string, error) { return observeRunning(root) }

func runningRevisions(root string) ([]string, error) {
	scan, err := scanNow()
	if err != nil {
		return nil, err
	}
	return processVersions(scan.processes(root)), nil
}

// ProcessScan is one snapshot of the current user's processes. Listing them is
// host-wide work, so a heartbeat scans once and matches every installation root
// against the same snapshot. The zero value is an incomplete scan: it observes
// nothing, so it can never prove a revision absent.
type ProcessScan struct {
	complete bool
	// paths are executables, mapped files and arguments matched by prefix.
	paths []processText
	// commands are macOS command lines, where a revision path may appear
	// anywhere rather than only as a whole argument.
	commands []processText
}

type processText struct {
	pid  int
	text string
}

// ScanProcesses lists the current user's processes within ctx. On error the
// returned scan is incomplete.
func ScanProcesses(ctx context.Context) (ProcessScan, error) {
	switch runtime.GOOS {
	case "linux":
		return scanProc(ctx)
	case "darwin":
		return scanPS(ctx)
	default:
		return ProcessScan{}, fmt.Errorf("process observation is unsupported on %s", runtime.GOOS)
	}
}

// scanNow takes a one-off scan with the bound callers outside a heartbeat
// sample have always had.
func scanNow() (ProcessScan, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	return ScanProcesses(ctx)
}

// processes reports the processes running revisions below root, or nil when
// the scan is incomplete.
func (s ProcessScan) processes(root string) []Process {
	if !s.complete {
		return nil
	}
	prefix := ReleasesDir(root) + string(os.PathSeparator)
	found := map[Process]bool{}
	for _, path := range s.paths {
		if strings.HasPrefix(path.text, prefix) {
			addProcessVersion(found, path.pid, path.text[len(prefix):])
		}
	}
	for _, command := range s.commands {
		for remainder := command.text; ; {
			position := strings.Index(remainder, prefix)
			if position < 0 {
				break
			}
			rest := remainder[position+len(prefix):]
			addProcessVersion(found, command.pid, rest)
			if len(rest) == 0 {
				break
			}
			end := strings.IndexAny(rest, " \t\r\n")
			if end < 0 {
				break
			}
			remainder = rest[end:]
		}
	}
	return sortedProcesses(found)
}

func scanProc(ctx context.Context) (ProcessScan, error) {
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return ProcessScan{}, err
	}
	var scan ProcessScan
	var uncertain []string
	for _, entry := range entries {
		if err := ctx.Err(); err != nil {
			return ProcessScan{}, err
		}
		if !entry.IsDir() || strings.IndexFunc(entry.Name(), func(r rune) bool { return r < '0' || r > '9' }) >= 0 {
			continue
		}
		info, err := entry.Info()
		if errors.Is(err, os.ErrNotExist) || errors.Is(err, syscall.ESRCH) {
			continue
		}
		if err != nil {
			return ProcessScan{}, err
		}
		stat, ok := info.Sys().(*syscall.Stat_t)
		if !ok {
			return ProcessScan{}, fmt.Errorf("could not read process owner for PID %s", entry.Name())
		}
		if int(stat.Uid) != os.Getuid() {
			continue
		}
		pid, _ := strconv.Atoi(entry.Name())
		executable, err := os.Readlink(filepath.Join("/proc", entry.Name(), "exe"))
		executableDenied := errors.Is(err, os.ErrPermission)
		if err == nil {
			scan.paths = append(scan.paths, processText{pid: pid, text: executable})
		} else if !executableDenied && !(errors.Is(err, os.ErrNotExist) || errors.Is(err, syscall.ESRCH)) {
			return ProcessScan{}, err
		}
		raw, err := os.ReadFile(filepath.Join("/proc", entry.Name(), "cmdline"))
		if errors.Is(err, os.ErrPermission) {
			if executableDenied {
				uncertain = append(uncertain, "PID "+entry.Name()+" executable and command line")
			}
			continue
		}
		if errors.Is(err, os.ErrNotExist) || errors.Is(err, syscall.ESRCH) {
			continue
		}
		if err != nil {
			return ProcessScan{}, err
		}
		for _, argument := range bytes.Split(raw, []byte{0}) {
			scan.paths = append(scan.paths, processText{pid: pid, text: string(argument)})
		}
	}
	if len(uncertain) != 0 {
		return ProcessScan{}, &processObservationError{details: uncertain}
	}
	scan.complete = true
	return scan, nil
}

type processObservationError struct{ details []string }

func (e *processObservationError) Error() string {
	return "process observation is incomplete: permission denied reading " + strings.Join(e.details, ", ")
}

func scanPS(ctx context.Context) (ProcessScan, error) {
	current, err := user.Current()
	if err != nil {
		return ProcessScan{}, err
	}
	raw, err := exec.CommandContext(ctx, "ps", "-ww", "-U", current.Username, "-o", "pid=,command=").Output()
	if err != nil {
		return ProcessScan{}, err
	}
	var scan ProcessScan
	for _, command := range strings.Split(string(raw), "\n") {
		fields := strings.Fields(command)
		if len(fields) < 2 {
			continue
		}
		pid, err := strconv.Atoi(fields[0])
		if err != nil || pid <= 0 {
			return ProcessScan{}, fmt.Errorf("invalid observed process PID")
		}
		scan.commands = append(scan.commands, processText{pid: pid,
			text: strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(command), fields[0]))})
	}
	command := exec.CommandContext(ctx, "/usr/sbin/lsof", "-n", "-a", "-u", current.Username, "-d", "txt", "-Fpn")
	var diagnostics bytes.Buffer
	command.Stderr = &diagnostics
	physical, err := command.Output()
	if err != nil || diagnostics.Len() != 0 {
		return ProcessScan{}, fmt.Errorf("process executable observation incomplete")
	}
	pid := 0
	for _, line := range strings.Split(string(physical), "\n") {
		if strings.HasPrefix(line, "p") {
			pid, err = strconv.Atoi(line[1:])
			if err != nil || pid <= 0 {
				return ProcessScan{}, fmt.Errorf("invalid observed executable PID")
			}
		}
		if strings.HasPrefix(line, "n") {
			if pid <= 0 {
				return ProcessScan{}, fmt.Errorf("observed executable has no process PID")
			}
			scan.paths = append(scan.paths, processText{pid: pid, text: line[1:]})
		}
	}
	scan.complete = true
	return scan, nil
}

func addRunningVersion(found map[string]bool, remainder string) {
	end := strings.IndexAny(remainder, string(os.PathSeparator)+" \t\r\n")
	if end < 0 {
		end = len(remainder)
	}
	version := remainder[:end]
	if validVersion(version) == nil {
		found[version] = true
	}
}

func sortedVersions(found map[string]bool) []string {
	versions := make([]string, 0, len(found))
	for version := range found {
		versions = append(versions, version)
	}
	sort.Strings(versions)
	return versions
}

func addProcessVersion(found map[Process]bool, pid int, remainder string) {
	versions := map[string]bool{}
	addRunningVersion(versions, remainder)
	for version := range versions {
		found[Process{PID: pid, Version: version}] = true
	}
}

func sortedProcesses(found map[Process]bool) []Process {
	out := make([]Process, 0, len(found))
	for process := range found {
		out = append(out, process)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].PID == out[j].PID {
			return out[i].Version < out[j].Version
		}
		return out[i].PID < out[j].PID
	})
	return out
}

func processVersions(processes []Process) []string {
	versions := map[string]bool{}
	for _, process := range processes {
		versions[process.Version] = true
	}
	return sortedVersions(versions)
}
