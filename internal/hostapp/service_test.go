package hostapp

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
)

// Catches: connections leak when the executor polls a host application's
// loopback health endpoint (wepwawet#ap3c exhausted Hickory's ports).
func TestProbeReusesOneConnection(t *testing.T) {
	var opened atomic.Int32
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	server.Config.ConnState = func(_ net.Conn, state http.ConnState) {
		if state == http.StateNew {
			opened.Add(1)
		}
	}
	server.Start()
	defer server.Close()
	port, _ := strconv.Atoi(server.URL[strings.LastIndex(server.URL, ":")+1:])
	for range 50 {
		if err := Probe(context.Background(), port, "/healthz", []int{http.StatusOK}); err != nil {
			t.Fatal(err)
		}
	}
	if got := opened.Load(); got != 1 {
		t.Fatalf("50 probes opened %d connections, want 1", got)
	}
}

// Catches: a host-application root colliding with the installed Wepwawet
// executable, an executor running unverified bytes, starting an application
// without the platform's loopback filter, leaving the unfiltered user unit of
// an earlier activation running, or failing repeated retire.
func TestServiceOwnsExactExecutableLifecycle(t *testing.T) {
	home := t.TempDir()
	libexec := filepath.Join(home, ".local", "libexec")
	if err := os.MkdirAll(libexec, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(libexec, "wepwawet"), []byte("binary"), 0o755); err != nil {
		t.Fatal(err)
	}
	root := ServiceRoot(home, "toolbox", "toolbox")
	body := []byte("#!/bin/sh\nexit 0\n")
	digest := sha256.Sum256(body)
	artifact := ServiceArtifact{Family: "toolbox", Version: "1.0.0", Variant: "linux-amd64",
		Digest: "sha256:" + hex.EncodeToString(digest[:])}
	if err := MaterializeExecutable(root, artifact, func() (io.ReadCloser, error) {
		return io.NopCloser(bytes.NewReader(body)), nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := SelectService(root, artifact.Version); err != nil {
		t.Fatal(err)
	}
	var calls []string
	properties := "LoadState=not-found\nIPAddressAllow=\nIPAddressDeny=\n"
	manager := Systemd{Home: home, Account: "jamie", Run: func(name string, args ...string) ([]byte, error) {
		if strings.Contains(strings.Join(args, " "), "show") {
			return []byte(properties), nil
		}
		calls = append(calls, strings.Join(args, " "))
		return nil, nil
	}}
	service := Service{Deployment: "toolbox", Unit: "toolbox",
		Executable: SelectorExecutable(root), Arguments: []string{"serve", "--quiet"},
		Endpoint: "web", Port: 13001}
	if err := manager.Activate(service); err == nil || len(calls) != 0 {
		t.Fatalf("activation without the platform template: err=%v calls=%v", err, calls)
	}
	properties = "LoadState=loaded\nActiveState=active\nIPAddressAllow=::1/128 127.0.0.0/8\nIPAddressDeny=::/0 0.0.0.0/0\n"
	if err := manager.Resume(service); err != nil || len(calls) != 0 {
		t.Fatalf("resume before activation: err=%v calls=%v", err, calls)
	}
	if err := manager.Activate(service); err != nil {
		t.Fatal(err)
	}
	if state, err := manager.Inspect(service); err != nil || !state.Active || !state.LoopbackOnly {
		t.Fatalf("activated service: %+v %v", state, err)
	}
	raw, err := os.ReadFile(manager.launchPath(service))
	if err != nil {
		t.Fatal(err)
	}
	var record launch
	if err := json.Unmarshal(raw, &record); err != nil {
		t.Fatal(err)
	}
	if record.Executable != service.Executable || !slices.Equal(record.Arguments, service.Arguments) ||
		!slices.Contains(record.Environment, "WEPWAWET_ENDPOINT_WEB_PORT=13001") {
		t.Fatalf("launch record: %+v", record)
	}
	if err := manager.Resume(service); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if err := manager.Retire(service); err != nil {
			t.Fatal(err)
		}
	}
	instance := "wepwawet-host-application-jamie@toolbox--toolbox.service"
	if want := []string{
		"--no-ask-password restart " + instance,
		"--no-ask-password start " + instance,
		"--no-ask-password stop " + instance,
	}; !slices.Equal(calls, want) {
		t.Fatalf("systemd calls = %q", calls)
	}
}
