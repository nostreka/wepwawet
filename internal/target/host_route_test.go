package target_test

import (
	"encoding/json"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/nostreka/wepwawet/internal/contract"
	"github.com/nostreka/wepwawet/internal/target"
)

// Catches: a user service being published before readiness, losing its exact
// and wildcard host pair, or leaving either hostname in Caddy after retirement.
func TestHostApplicationRouteLifecycle(t *testing.T) {
	var listener net.Listener
	var err error
	for candidate := contract.HostApplicationPortMin; candidate <= contract.HostApplicationPortMax; candidate++ {
		listener, err = net.Listen("tcp", "127.0.0.1:"+strconv.Itoa(candidate))
		if err == nil {
			break
		}
	}
	if listener == nil {
		t.Fatal("no free host-application loopback port")
	}
	port := listener.Addr().(*net.TCPAddr).Port
	server := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/healthz" {
			http.NotFound(w, r)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})}
	go server.Serve(listener)
	t.Cleanup(func() { server.Close() })

	bundle := target.Bundle{
		Deployment: "toolbox", Unit: "toolbox", Target: "hickory",
		DesiredSHA: strings.Repeat("a", 40),
		HostApplication: &target.HostApplication{
			Name: "toolbox", Executor: "jamie",
			Healthcheck: contract.HostHealthcheck{Endpoint: "web", Path: "/healthz", Responses: []int{204}},
		},
		Services: []target.Service{{Name: "toolbox", Healthcheck: true, Endpoints: []target.Endpoint{{
			Name: "web", Protocol: contract.ProtocolHTTP, ContainerPort: port,
		}}}},
		Routes: []target.Route{{Service: "toolbox", Endpoint: "web",
			Host: "toolbox.example.net", Aliases: []string{"*.toolbox.example.net"},
			Exposure: contract.ExposurePrivate, TLS: contract.TLSPublic}},
	}
	payload, err := json.Marshal(bundle)
	if err != nil {
		t.Fatal(err)
	}
	stateDir := t.TempDir()
	caddyDir := filepath.Join(t.TempDir(), "caddy")
	reloads := 0
	pub := target.Publisher{BindIP: "100.64.0.21", CaddyDir: caddyDir,
		Reload: func() error { reloads++; return nil }}
	status, result, err := target.ActivateHostRoutes(stateDir, string(payload), pub)
	if err != nil || status != target.StatusSucceeded {
		t.Fatalf("activate: status=%s result=%s err=%v", status, result, err)
	}
	fragment, err := os.ReadFile(filepath.Join(caddyDir, "toolbox.example.net.caddy"))
	if err != nil {
		t.Fatal(err)
	}
	text := string(fragment)
	for _, want := range []string{"toolbox.example.net, *.toolbox.example.net", "reverse_proxy 127.0.0.1:" + strconv.Itoa(port)} {
		if !strings.Contains(text, want) {
			t.Fatalf("Caddy fragment lacks %q:\n%s", want, text)
		}
	}
	if strings.Contains(text, "header_up Host") || strings.Contains(strings.ToLower(text), "upgrade") {
		t.Fatalf("route overrides Caddy's Host or WebSocket handling:\n%s", text)
	}

	lifecycle, _ := json.Marshal(target.Lifecycle{Deployment: "toolbox", Unit: "toolbox",
		RouteHosts: bundle.RouteHosts()})
	status, result, err = target.RetireHostRoutes(stateDir, string(lifecycle), pub)
	if err != nil || status != target.StatusSucceeded {
		t.Fatalf("retire: status=%s result=%s err=%v", status, result, err)
	}
	if _, err := os.Stat(filepath.Join(caddyDir, "toolbox.example.net.caddy")); !os.IsNotExist(err) {
		t.Fatalf("route fragment remains after retirement: %v", err)
	}
	if reloads != 2 {
		t.Fatalf("Caddy reloads = %d, want activate and retire", reloads)
	}
}
