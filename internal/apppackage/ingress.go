package apppackage

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/nostreka/wepwawet/internal/procnet"
)

type Process struct {
	PID     int    `json:"pid"`
	Version string `json:"version"`
}

type Listener struct {
	PID       int    `json:"pid"`
	Transport string `json:"transport"`
	Address   string `json:"address"`
	Port      int    `json:"port"`
}

// Ingress describes this process snapshot, never an application's permanent
// network contract. Only observed has a completed (possibly empty) listener set.
type Ingress struct {
	Status    string     `json:"status"`
	Processes []Process  `json:"processes"`
	Listeners []Listener `json:"listeners"`
	// LoopbackOnly is a property of the service rather than this snapshot: its
	// manager drops every packet that is not loopback traffic.
	LoopbackOnly bool `json:"loopback_only,omitempty"`
}

func (i Ingress) RunningVersions() []string {
	if i.Processes == nil {
		return nil
	}
	return processVersions(i.Processes)
}

// Ingress reports the processes running revisions below root and their
// listeners. Per-process listener reads stop with ctx.
func (s ProcessScan) Ingress(ctx context.Context, root string) Ingress {
	result := Ingress{Status: "unknown"}
	processes := s.processes(root)
	if processes == nil {
		return result
	}
	result.Processes = processes
	if len(processes) == 0 {
		result.Status = "not-running"
		return result
	}
	listeners := []Listener{}
	seen := map[int]bool{}
	for _, process := range processes {
		// Multiple revision paths in one command cannot bind a socket to one
		// exact revision; retain the running identities but leave ingress unknown.
		if seen[process.PID] {
			return result
		}
		seen[process.PID] = true
		var found []Listener
		var err error
		if runtime.GOOS == "linux" {
			found, err = processListenersFromProc(process.PID)
		} else {
			found, err = processListenersFromLSOF(ctx, process.PID)
		}
		if err != nil {
			return result
		}
		listeners = append(listeners, found...)
	}
	sort.Slice(listeners, func(i, j int) bool {
		a, b := listeners[i], listeners[j]
		if a.PID != b.PID {
			return a.PID < b.PID
		}
		if a.Transport != b.Transport {
			return a.Transport < b.Transport
		}
		if a.Address != b.Address {
			return a.Address < b.Address
		}
		return a.Port < b.Port
	})
	result.Status, result.Listeners = "observed", listeners
	return result
}

func processListenersFromProc(pid int) ([]Listener, error) {
	root := filepath.Join("/proc", strconv.Itoa(pid))
	fds, err := os.ReadDir(filepath.Join(root, "fd"))
	if err != nil {
		return nil, err
	}
	inodes := map[string]bool{}
	for _, fd := range fds {
		link, err := os.Readlink(filepath.Join(root, "fd", fd.Name()))
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, err
		}
		if strings.HasPrefix(link, "socket:[") && strings.HasSuffix(link, "]") {
			inodes[strings.TrimSuffix(strings.TrimPrefix(link, "socket:["), "]")] = true
		}
	}
	sockets, err := procnet.Listeners(filepath.Join(root, "net"), "tcp", "tcp6", "udp", "udp6")
	if err != nil {
		return nil, err
	}
	listeners := []Listener{}
	for _, socket := range sockets {
		if inodes[socket.Inode] {
			listeners = append(listeners, Listener{PID: pid, Transport: socket.Transport, Address: socket.Address, Port: socket.Port})
		}
	}
	// A process disappearing during observation cannot prove an empty set.
	if _, err := os.Stat(root); err != nil {
		return nil, err
	}
	return listeners, nil
}

func processListenersFromLSOF(ctx context.Context, pid int) ([]Listener, error) {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	command := exec.CommandContext(ctx, "/usr/sbin/lsof", "-nP", "-a", "-p", strconv.Itoa(pid), "-FpfPtTn")
	var diagnostics bytes.Buffer
	command.Stderr = &diagnostics
	raw, err := command.Output()
	if err != nil || diagnostics.Len() != 0 {
		return nil, fmt.Errorf("process file observation incomplete")
	}
	listeners := []Listener{}
	family, transport, address, state := "", "", "", ""
	foundPID, foundFD := false, false
	flush := func() error {
		if family != "IPv4" && family != "IPv6" {
			return nil
		}
		if transport != "TCP" && transport != "UDP" {
			return fmt.Errorf("unknown Internet socket protocol")
		}
		if transport == "TCP" && state == "" {
			return fmt.Errorf("TCP state not observed")
		}
		if transport == "TCP" && state != "LISTEN" || strings.Contains(address, "->") {
			return nil
		}
		host, portText, err := net.SplitHostPort(address)
		if err != nil {
			return err
		}
		if portText == "*" || portText == "0" {
			return nil
		}
		if host == "*" {
			if family == "IPv6" {
				host = "::"
			} else {
				host = "0.0.0.0"
			}
		}
		port, err := strconv.Atoi(portText)
		if err != nil {
			return err
		}
		listeners = append(listeners, Listener{PID: pid, Transport: strings.ToLower(transport), Address: host, Port: port})
		return nil
	}
	for _, line := range strings.Split(string(raw), "\n") {
		if line == "" {
			continue
		}
		switch line[0] {
		case 'p':
			foundPID = line[1:] == strconv.Itoa(pid)
		case 'f':
			if err := flush(); err != nil {
				return nil, err
			}
			if line[1:] == "NOFD" {
				return nil, fmt.Errorf("process file descriptors unreadable")
			}
			foundFD = true
			family, transport, address, state = "", "", "", ""
		case 't':
			family = line[1:]
		case 'P':
			transport = line[1:]
		case 'n':
			address = line[1:]
		case 'T':
			if strings.HasPrefix(line, "TST=") {
				state = strings.TrimPrefix(line, "TST=")
			}
		}
	}
	if err := flush(); err != nil {
		return nil, err
	}
	if !foundPID || !foundFD {
		return nil, fmt.Errorf("process file descriptors not observed")
	}
	return listeners, nil
}
