package target_test

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/nostreka/wepwawet/internal/target"
)

type lifecycleRuntime struct{ downs int }

func (f *lifecycleRuntime) Down(string, string) error {
	f.downs++
	return nil
}

// Catches: retirement deleting the recoverable bundle or leaving a route,
// container, or materialized secret behind — environment file or file bundle —
// and stateless purge retaining the bundle or its host-port allocation.
func TestRetireThenPurgeStatelessUnit(t *testing.T) {
	stateDir := t.TempDir()
	unitDir := filepath.Join(stateDir, "units", "wepwawet-proof", "alder")
	if err := os.MkdirAll(unitDir, 0o700); err != nil {
		t.Fatal(err)
	}
	for name, contents := range map[string]string{
		"compose.yaml":      "services: {}\n",
		"override.yaml":     "services: {}\n",
		"secrets-proof.env": "PROOF_TOKEN=secret\n",
	} {
		if err := os.WriteFile(filepath.Join(unitDir, name), []byte(contents), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	bundleFile := filepath.Join(unitDir, "secret-bundles", "g-0123456789ab", "proof", "proof-token")
	if err := os.MkdirAll(filepath.Dir(bundleFile), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(bundleFile, []byte("secret"), 0o600); err != nil {
		t.Fatal(err)
	}
	caddyDir := filepath.Join(stateDir, "caddy")
	if err := os.MkdirAll(caddyDir, 0o750); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"wepwawet-proof.example.net.caddy", "wepwawet-proof.example.net.crt", "wepwawet-proof.example.net.key", "portal.example.net.caddy"} {
		if err := os.WriteFile(filepath.Join(caddyDir, name), []byte("owned\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	payload, err := json.Marshal(target.Lifecycle{
		Deployment: "wepwawet-proof", Unit: "alder",
		RouteHosts: []string{"wepwawet-proof.example.net"},
	})
	if err != nil {
		t.Fatal(err)
	}
	runtime := &lifecycleRuntime{}
	reloads := 0
	status, result, err := target.Retire(runtime, stateDir, string(payload), target.Publisher{
		CaddyDir: caddyDir, Reload: func() error { reloads++; return nil },
	})
	if err != nil || status != "succeeded" {
		t.Fatalf("retire: %s %s %v", status, result, err)
	}
	if runtime.downs != 1 || reloads != 1 {
		t.Fatalf("retire effects: downs=%d reloads=%d", runtime.downs, reloads)
	}
	if _, err := os.Stat(filepath.Join(unitDir, "compose.yaml")); err != nil {
		t.Fatalf("retirement removed the recoverable bundle: %v", err)
	}
	if _, err := os.Stat(filepath.Join(unitDir, "secrets-proof.env")); !os.IsNotExist(err) {
		t.Fatal("retirement kept a materialized secret")
	}
	if _, err := os.Stat(filepath.Join(unitDir, "secret-bundles")); !os.IsNotExist(err) {
		t.Fatal("retirement kept a materialized file bundle")
	}
	if _, err := os.Stat(filepath.Join(caddyDir, "wepwawet-proof.example.net.caddy")); !os.IsNotExist(err) {
		t.Fatal("retirement kept the unit route")
	}
	if _, err := os.Stat(filepath.Join(caddyDir, "portal.example.net.caddy")); err != nil {
		t.Fatal("retirement removed another unit's route")
	}

	ports := &memPorts{}
	key := "wepwawet-proof/alder/proof/web"
	if err := ports.Put(key, 12710); err != nil {
		t.Fatal(err)
	}
	status, result, err = target.Purge(ports, stateDir, string(payload))
	if err != nil || status != "succeeded" {
		t.Fatalf("purge: %s %s %v", status, result, err)
	}
	if _, err := os.Stat(unitDir); !os.IsNotExist(err) {
		t.Fatal("purge kept the unit bundle")
	}
	if _, found, err := ports.Get(key); err != nil || found {
		t.Fatalf("purge kept host-port allocation: found=%v err=%v", found, err)
	}
}

// Catches: publications-only retirement failing on a target without Caddy and
// therefore retaining listener/DNS claims forever.
func TestRetirePublicationsOnlyWithoutCaddy(t *testing.T) {
	stateDir := t.TempDir()
	unitDir := filepath.Join(stateDir, "units", "mail", "production")
	if err := os.MkdirAll(unitDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(unitDir, "compose.yaml"), []byte("services: {}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	payload, err := json.Marshal(target.Lifecycle{
		Deployment: "mail", Unit: "production",
		PublicationHosts: []string{"edge.example"},
	})
	if err != nil {
		t.Fatal(err)
	}
	runtime := &lifecycleRuntime{}
	status, result, err := target.Retire(runtime, stateDir, string(payload), target.Publisher{})
	if err != nil || status != "succeeded" {
		t.Fatalf("publications-only retire: %s %s %v", status, result, err)
	}
	if runtime.downs != 1 {
		t.Fatalf("downs=%d", runtime.downs)
	}
	if _, err := os.Stat(filepath.Join(unitDir, "compose.yaml")); err != nil {
		t.Fatalf("retirement removed the recoverable bundle: %v", err)
	}
}

// Catches: retiring an imported oidc_client leaving the ZITADEL app active,
// or purge leaving it registered; repeating either step must stay desired.
func TestRetireThenPurgeDeactivatesAndDeletesOIDCApp(t *testing.T) {
	var deactivated, deleted, created int
	deactivatedIDs := map[string]bool{}
	apps := map[string]map[string]any{
		"app-1": {"id": "app-1", "name": "nostreka-iam-proof--alder--oidc", "oidcConfig": map[string]string{"clientId": "cid-1"}},
		"app-2": {"id": "app-2", "name": "nostreka-iam-proof--willow--oidc", "oidcConfig": map[string]string{"clientId": "cid-2"}},
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasSuffix(r.URL.Path, "/projects/_search"):
			json.NewEncoder(w).Encode(map[string]any{"result": []map[string]string{{"id": "proj-1", "name": "nostreka-iam-proof"}}})
		case strings.HasSuffix(r.URL.Path, "/apps/_search"):
			var result []map[string]any
			for _, app := range apps {
				result = append(result, app)
			}
			json.NewEncoder(w).Encode(map[string]any{"result": result})
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/_deactivate"):
			parts := strings.Split(r.URL.Path, "/")
			deactivatedIDs[parts[len(parts)-2]] = true
			deactivated++
			json.NewEncoder(w).Encode(map[string]any{})
		case r.Method == http.MethodDelete && strings.Contains(r.URL.Path, "/apps/"):
			parts := strings.Split(r.URL.Path, "/")
			delete(apps, parts[len(parts)-1])
			deleted++
			w.WriteHeader(http.StatusOK)
		case strings.HasSuffix(r.URL.Path, "/projects"):
			created++
			http.NotFound(w, r)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	u, _ := url.Parse(srv.URL)
	port, _ := strconv.Atoi(u.Port())

	stateDir := t.TempDir()
	unitDir := filepath.Join(stateDir, "units", "nostreka-iam-proof", "alder")
	if err := os.MkdirAll(unitDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(unitDir, "compose.yaml"), []byte("services: {}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	payload, err := json.Marshal(target.Lifecycle{
		Deployment:  "nostreka-iam-proof",
		Unit:        "alder",
		OIDCClients: []string{"oidc"},
		IAM: &target.IAMActivation{
			Issuer: "nostreka-zitadel", SystemJWT: "jwt",
			Audience: "https://id.example.net", ManagementHost: u.Hostname(), Port: port,
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(payload), "app-1") || strings.Contains(string(payload), "proj-1") {
		t.Fatal("lifecycle payload carries a provider id")
	}
	runtime := &lifecycleRuntime{}
	status, result, err := target.Retire(runtime, stateDir, string(payload), target.Publisher{})
	if err != nil || status != "succeeded" {
		t.Fatalf("retire: %s %s %v", status, result, err)
	}
	if deactivated != 1 {
		t.Fatalf("deactivated=%d", deactivated)
	}
	status, result, err = target.Retire(runtime, stateDir, string(payload), target.Publisher{})
	if err != nil || status != "succeeded" {
		t.Fatalf("retire replay: %s %s %v", status, result, err)
	}
	status, result, err = target.Purge(&memPorts{}, stateDir, string(payload))
	if err != nil || status != "succeeded" {
		t.Fatalf("purge: %s %s %v", status, result, err)
	}
	if deleted != 1 {
		t.Fatalf("deleted=%d", deleted)
	}
	status, result, err = target.Purge(&memPorts{}, stateDir, string(payload))
	if err != nil || status != "succeeded" {
		t.Fatalf("purge replay: %s %s %v", status, result, err)
	}
	if created != 0 {
		t.Fatal("lifecycle created a project")
	}
	if deactivatedIDs["app-2"] || apps["app-2"] == nil {
		t.Fatal("alder lifecycle changed sibling willow application")
	}
}
