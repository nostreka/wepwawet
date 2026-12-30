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

type stageRuntime struct {
	fakeRuntime
	started      [][]string
	loginVersion int
}

func (s *stageRuntime) Inspect(project, service string) (target.UnitState, error) {
	state, err := s.fakeRuntime.Inspect(project, service)
	if state.Present && service == "login" {
		state.Generations = "login-pat=" + strconv.Itoa(s.loginVersion)
	}
	return state, err
}

func (s *stageRuntime) UpServices(_, _ string, services []string) error {
	s.started = append(s.started, append([]string(nil), services...))
	return s.Up("", "")
}

// Catches: Login starting in the same compose up as the backend, so it
// becomes healthy without a catalog-attributed PAT; and a management
// call that omits the issuer Host so ZITADEL looks up the mesh IP.
func TestActivateIssuesPATBeforeLoginStarts(t *testing.T) {
	var listed bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("x-zitadel-instance-host") != "id.example.net" {
			t.Errorf("management call missing issuer host: Host=%q header=%q", r.Host, r.Header.Get("x-zitadel-instance-host"))
		}
		switch {
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/orgs/_search"):
			json.NewEncoder(w).Encode(map[string]any{"result": []map[string]string{{"id": "org-1"}}})
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/users/new"):
			json.NewEncoder(w).Encode(map[string]string{"id": "login"})
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/members"):
			json.NewEncoder(w).Encode(map[string]any{"details": map[string]any{}})
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/pats") && !strings.Contains(r.URL.Path, "search"):
			json.NewEncoder(w).Encode(map[string]string{"tokenId": "tid-1", "token": "pat-secret"})
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/pats/search"):
			listed = true
			json.NewEncoder(w).Encode(map[string]any{"result": []any{}})
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	u, _ := url.Parse(srv.URL)
	port, _ := strconv.Atoi(u.Port())

	dir := t.TempDir()
	const sha = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	rt := &stageRuntime{loginVersion: 1, fakeRuntime: fakeRuntime{afterUp: target.UnitState{
		Present: true, Health: "healthy", Status: "running", ContainerID: "c1",
		SHA: sha, Deployment: "nostreka-zitadel", Unit: "production",
	}}}
	payload, _ := json.Marshal(target.Bundle{
		Deployment: "nostreka-zitadel",
		Unit:       "production",
		DesiredSHA: sha,
		Services: []target.Service{
			{Name: "backend", Image: "git.example.com/nostreka/zitadel/zitadel@sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", Healthcheck: true},
			{Name: "login", Image: "git.example.com/nostreka/zitadel/zitadel-login@sha256:cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc", Healthcheck: true},
		},
		Document: "services: {}\n",
		Secrets: []target.SecretBinding{{
			Secret: "login-pat", Type: "password", Issuer: "oidc", Service: "login",
			Env: "ZITADEL_PAT", RotationInterval: "90d", Version: 1,
		}},
		IAM: &target.IAMActivation{
			SystemJWT: "jwt", Audience: "https://id.example.net",
			PATUserID: "login", PATAlias: "login-pat",
			Management: "backend", Port: port,
		},
	})
	pub := target.Publisher{BindIP: u.Hostname(), Reload: func() error { return nil }}
	status, result, err := target.ActivateRoute(rt, &memPorts{}, dir, string(payload), pub)
	if err != nil || status != "succeeded" {
		t.Fatalf("activate: %s %s %v", status, result, err)
	}
	if !listed {
		t.Fatal("did not list PATs on the management listener")
	}
	if len(rt.started) != 1 || strings.Join(rt.started[0], ",") != "backend" {
		t.Fatalf("stage-1 services = %v", rt.started)
	}
	if rt.ups < 2 {
		t.Fatalf("login was not started after issuance, ups=%d", rt.ups)
	}
}

// Catches: forgetting gen1 deleting the live gen2 PAT cache, so a later
// activate of gen2 revokes the running Login token.
func TestActivateKeepsCurrentPATAcrossGenerationForget(t *testing.T) {
	live := map[string]bool{}
	var created, revoked []string
	next := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/orgs/_search"):
			json.NewEncoder(w).Encode(map[string]any{"result": []map[string]string{{"id": "org-1"}}})
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/users/new"):
			json.NewEncoder(w).Encode(map[string]string{"id": "login"})
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/members"):
			json.NewEncoder(w).Encode(map[string]any{"details": map[string]any{}})
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/pats") && !strings.Contains(r.URL.Path, "search"):
			next++
			id := "tid-" + strconv.Itoa(next)
			live[id] = true
			created = append(created, id)
			json.NewEncoder(w).Encode(map[string]string{"tokenId": id, "token": "pat-" + id})
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/pats/search"):
			var result []map[string]string
			for id := range live {
				result = append(result, map[string]string{"id": id})
			}
			json.NewEncoder(w).Encode(map[string]any{"result": result})
		case r.Method == http.MethodDelete && strings.Contains(r.URL.Path, "/pats/"):
			id := r.URL.Path[strings.LastIndex(r.URL.Path, "/")+1:]
			delete(live, id)
			revoked = append(revoked, id)
			w.WriteHeader(http.StatusOK)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	u, _ := url.Parse(srv.URL)
	port, _ := strconv.Atoi(u.Port())
	dir := t.TempDir()
	const sha = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	activate := func(version int) {
		t.Helper()
		rt := &stageRuntime{loginVersion: version, fakeRuntime: fakeRuntime{afterUp: target.UnitState{
			Present: true, Health: "healthy", Status: "running", ContainerID: "c1",
			SHA: sha, Deployment: "nostreka-zitadel", Unit: "production",
		}}}
		payload, _ := json.Marshal(target.Bundle{
			Deployment: "nostreka-zitadel",
			Unit:       "production",
			DesiredSHA: sha,
			Services: []target.Service{
				{Name: "backend", Image: "git.example.com/nostreka/zitadel/zitadel@sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", Healthcheck: true},
				{Name: "login", Image: "git.example.com/nostreka/zitadel/zitadel-login@sha256:cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc", Healthcheck: true},
			},
			Document: "services: {}\n",
			Secrets: []target.SecretBinding{{
				Secret: "login-pat", Type: "password", Issuer: "oidc", Service: "login",
				Env: "ZITADEL_PAT", RotationInterval: "90d", Version: version,
			}},
			IAM: &target.IAMActivation{
				SystemJWT: "jwt", Audience: "https://id.example.net",
				PATUserID: "login", PATAlias: "login-pat",
				Management: "backend", Port: port,
			},
		})
		pub := target.Publisher{BindIP: u.Hostname(), Reload: func() error { return nil }}
		status, result, err := target.ActivateRoute(rt, &memPorts{}, dir, string(payload), pub)
		if err != nil || status != "succeeded" {
			t.Fatalf("activate gen %d: %s %s %v", version, status, result, err)
		}
	}
	activate(1)
	activate(2)
	afterFirst := append([]string(nil), created...)
	afterRevoke := append([]string(nil), revoked...)
	activate(2)
	if len(created) != 2 || created[0] != "tid-1" || created[1] != "tid-2" {
		t.Fatalf("created = %v, want [tid-1 tid-2]", created)
	}
	if len(revoked) != 1 || revoked[0] != "tid-1" {
		t.Fatalf("revoked = %v, want [tid-1]", revoked)
	}
	if len(afterFirst) != 2 || len(afterRevoke) != 1 {
		t.Fatalf("gen2 first pass created=%v revoked=%v", afterFirst, afterRevoke)
	}
	unitDir := filepath.Join(dir, "units", "nostreka-zitadel", "production")
	if _, err := os.Stat(filepath.Join(unitDir, "iam-pat.json.secret.1")); !os.IsNotExist(err) {
		t.Fatal("gen1 secret cache survived forget")
	}
	raw, err := os.ReadFile(filepath.Join(unitDir, "iam-pat.json.secret.2"))
	if err != nil || strings.TrimSpace(string(raw)) != "pat-tid-2" {
		t.Fatalf("gen2 secret cache = %q %v", raw, err)
	}
}
