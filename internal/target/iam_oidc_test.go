package target

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// Catches: reconciling one unit rewriting a sibling's redirects and rotating
// its secret, rotating the same unit again because app lookup omits secrets, or
// a multi-redirect client reaching the authority with an incomplete URI set or
// with an exact hosted callback resolved as a route reference.
func TestReconcileOIDCClientsIsolatesUnitsAndReusesPlannedGeneration(t *testing.T) {
	type application struct {
		ID         string
		Name       string
		ClientID   string
		Redirects  []string
		PostLogout []string
	}
	apps := map[string]*application{}
	generated := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasSuffix(r.URL.Path, "/orgs/_search"):
			json.NewEncoder(w).Encode(map[string]any{"result": []map[string]string{{"id": "org-1"}}})
		case strings.HasSuffix(r.URL.Path, "/projects/_search"):
			json.NewEncoder(w).Encode(map[string]any{"result": []map[string]string{{"id": "proj-1", "name": "proof"}}})
		case strings.Contains(r.URL.Path, "/roles"):
			json.NewEncoder(w).Encode(map[string]any{})
		case strings.HasSuffix(r.URL.Path, "/apps/_search"):
			var result []map[string]any
			for _, app := range apps {
				result = append(result, map[string]any{"id": app.ID, "name": app.Name,
					"oidcConfig": map[string]string{"clientId": app.ClientID}})
			}
			json.NewEncoder(w).Encode(map[string]any{"result": result})
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/apps/oidc"):
			var body struct {
				Name       string   `json:"name"`
				Redirects  []string `json:"redirectUris"`
				PostLogout []string `json:"postLogoutRedirectUris"`
			}
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
				t.Fatal(err)
			}
			generated++
			id := fmt.Sprintf("app-%d", len(apps)+1)
			clientID := fmt.Sprintf("client-%d", len(apps)+1)
			apps[id] = &application{ID: id, Name: body.Name, ClientID: clientID, Redirects: body.Redirects, PostLogout: body.PostLogout}
			json.NewEncoder(w).Encode(map[string]string{"appId": id, "clientId": clientID,
				"clientSecret": fmt.Sprintf("secret-%d", generated)})
		case r.Method == http.MethodPut && strings.Contains(r.URL.Path, "/oidc_config"):
			parts := strings.Split(r.URL.Path, "/")
			app := apps[parts[len(parts)-2]]
			if app == nil {
				http.NotFound(w, r)
				return
			}
			var body struct {
				Redirects  []string `json:"redirectUris"`
				PostLogout []string `json:"postLogoutRedirectUris"`
			}
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
				t.Fatal(err)
			}
			app.Redirects, app.PostLogout = body.Redirects, body.PostLogout
			json.NewEncoder(w).Encode(map[string]any{})
		case strings.Contains(r.URL.Path, "_generate_client_secret"):
			generated++
			json.NewEncoder(w).Encode(map[string]string{"clientSecret": fmt.Sprintf("secret-%d", generated)})
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	u, _ := url.Parse(srv.URL)
	port, _ := strconv.Atoi(u.Port())
	unitDir := map[string]string{"one": t.TempDir(), "two": t.TempDir()}
	bundle := func(unit, host, postLogout string) Bundle {
		return Bundle{
			Deployment: "proof", Unit: unit,
			IAM:    &IAMActivation{SystemJWT: "jwt", Audience: "https://id.example.net", Port: port},
			Routes: []Route{{Service: "app", Endpoint: "http", Host: host}},
			Secrets: []SecretBinding{{
				Secret: "oidc", Type: "oidc_client", Confidential: true, Version: 1,
				Redirects:  []string{"app.http:/callback", "app.http:/pl/callback", "https://web.example.com/callback"},
				PostLogout: postLogout, Roles: []string{"reader"},
			}},
		}
	}
	first := bundle("one", "one.example", "app.http:/logout")
	if err := reconcileOIDCClients(first, u.Hostname(), unitDir["one"], false); err != nil {
		t.Fatal(err)
	}
	second := bundle("two", "two.example", "https://web.example.com/")
	if err := reconcileOIDCClients(second, u.Hostname(), unitDir["two"], false); err != nil {
		t.Fatal(err)
	}
	repeated := bundle("one", "new-one.example", "app.http:/logout")
	if err := reconcileOIDCClients(repeated, u.Hostname(), unitDir["one"], false); err != nil {
		t.Fatal(err)
	}
	if generated != 2 {
		t.Fatalf("generated %d secrets, want one per unit", generated)
	}
	if repeated.Secrets[0].Password != first.Secrets[0].Password {
		t.Fatal("same planned generation did not reuse the unit's client secret")
	}
	byName := map[string]*application{}
	for _, app := range apps {
		byName[app.Name] = app
	}
	if got := byName["proof--one--oidc"]; got == nil || !slices.Equal(got.Redirects,
		[]string{"https://new-one.example/callback", "https://new-one.example/pl/callback", "https://web.example.com/callback"}) ||
		!slices.Equal(got.PostLogout, []string{"https://new-one.example/logout"}) {
		t.Fatalf("unit one app = %+v", got)
	}
	if got := byName["proof--two--oidc"]; got == nil || !slices.Equal(got.Redirects,
		[]string{"https://two.example/callback", "https://two.example/pl/callback", "https://web.example.com/callback"}) ||
		!slices.Equal(got.PostLogout, []string{"https://web.example.com/"}) {
		t.Fatalf("unit two app = %+v", got)
	}
}

// Catches: native activation resolving a custom-scheme URI as a Web route,
// leaking a provider response secret, or omitting public client metadata.
func TestReconcileOIDCClientsMaterializesPublicNativeParts(t *testing.T) {
	var created struct {
		ApplicationType string   `json:"appType"`
		AuthMethod      string   `json:"authMethodType"`
		Redirects       []string `json:"redirectUris"`
		PostLogout      []string `json:"postLogoutRedirectUris"`
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasSuffix(r.URL.Path, "/orgs/_search"):
			json.NewEncoder(w).Encode(map[string]any{"result": []map[string]string{{"id": "org-1"}}})
		case strings.HasSuffix(r.URL.Path, "/projects/_search"):
			json.NewEncoder(w).Encode(map[string]any{"result": []any{}})
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/projects"):
			json.NewEncoder(w).Encode(map[string]string{"id": "proj-1"})
		case strings.Contains(r.URL.Path, "/roles"):
			json.NewEncoder(w).Encode(map[string]any{})
		case strings.HasSuffix(r.URL.Path, "/apps/_search"):
			json.NewEncoder(w).Encode(map[string]any{"result": []any{}})
		case strings.HasSuffix(r.URL.Path, "/apps/oidc"):
			if err := json.NewDecoder(r.Body).Decode(&created); err != nil {
				t.Fatal(err)
			}
			json.NewEncoder(w).Encode(map[string]string{"appId": "app-1", "clientId": "cid-1", "clientSecret": "s3cret"})
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	u, _ := url.Parse(srv.URL)
	port, _ := strconv.Atoi(u.Port())
	bundle := Bundle{
		Deployment: "nostreka-iam-proof",
		Unit:       "production",
		IAM:        &IAMActivation{SystemJWT: "jwt", Audience: "https://id.example.net", Port: port},
		Secrets: []SecretBinding{{
			Secret: "oidc", Type: "oidc_client", ApplicationType: "native",
			Redirects: []string{"com.nostreka.ai://oidc/callback"}, PostLogout: "com.nostreka.ai://oidc/logout",
			Roles: []string{"reader"}, Version: 1,
		}},
	}
	if err := reconcileOIDCClients(bundle, u.Hostname(), t.TempDir(), false); err != nil {
		t.Fatal(err)
	}
	got := bundle.Secrets[0]
	if got.OIDCIssuer != "https://id.example.net" || got.ClientID != "cid-1" ||
		got.Audience != "proj-1" || got.Password != "" || got.RoleClaim == "" ||
		!strings.Contains(got.Scopes, "openid") {
		t.Fatalf("binding = %+v", got)
	}
	if created.ApplicationType != "OIDC_APP_TYPE_NATIVE" || created.AuthMethod != "OIDC_AUTH_METHOD_TYPE_NONE" ||
		!slices.Equal(created.Redirects, []string{"com.nostreka.ai://oidc/callback"}) ||
		!slices.Equal(created.PostLogout, []string{"com.nostreka.ai://oidc/logout"}) {
		t.Fatalf("created native application = %+v", created)
	}
}

type iamProbe struct{ mutations []string }

// resourceServerAuthority is a management listener holding exactly one project
// with the named applications. Every other call is recorded as a mutation, so a
// test can prove the resource-server path only reads the authority.
func resourceServerAuthority(t *testing.T, apps []map[string]any) (*iamProbe, string, int) {
	probe := &iamProbe{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasSuffix(r.URL.Path, "/orgs/_search"):
			json.NewEncoder(w).Encode(map[string]any{"result": []map[string]string{{"id": "org-1"}}})
		case strings.HasSuffix(r.URL.Path, "/projects/_search"):
			json.NewEncoder(w).Encode(map[string]any{"result": []map[string]string{
				{"id": "proj-ai", "name": "nostreka-ai-runtime"},
			}})
		case strings.HasSuffix(r.URL.Path, "/apps/_search"):
			json.NewEncoder(w).Encode(map[string]any{"result": apps})
		default:
			probe.mutations = append(probe.mutations, r.Method+" "+r.URL.Path)
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	u, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	port, err := strconv.Atoi(u.Port())
	if err != nil {
		t.Fatal(err)
	}
	return probe, u.Hostname(), port
}

func resourceServerBundle(port int) Bundle {
	return Bundle{
		Deployment: "nostreka-hermes",
		IAM:        &IAMActivation{SystemJWT: "jwt", Audience: "https://id.example.net/", Port: port},
		Secrets: []SecretBinding{{
			Secret: "ai-authority", Type: "oidc_client", Version: 1,
			Validates: "deployment/nostreka-ai-runtime/production/oidc",
		}},
	}
}

// Catches: a resource-server activation reconciling a second IAM application,
// delivering a client secret or scopes, or naming a sibling application of the
// same project instead of the exact client it validates.
func TestReconcileResourceServerReadsExistingClient(t *testing.T) {
	probe, host, port := resourceServerAuthority(t, []map[string]any{
		{"id": "app-0", "name": "nostreka-ai-runtime--production--web", "oidcConfig": map[string]string{"clientId": "cid-web"}},
		{"id": "app-1", "name": "nostreka-ai-runtime--production--oidc", "oidcConfig": map[string]string{"clientId": "cid-ai"}},
	})
	bundle := resourceServerBundle(port)
	if err := reconcileOIDCClients(bundle, host, t.TempDir(), false); err != nil {
		t.Fatal(err)
	}
	got := bundle.Secrets[0]
	if got.OIDCIssuer != "https://id.example.net" || got.ClientID != "cid-ai" ||
		got.Audience != "proj-ai" || got.RoleClaim == "" {
		t.Fatalf("binding = %+v", got)
	}
	if got.Password != "" || got.Scopes != "" {
		t.Fatalf("resource-server binding received client credential material: %+v", got)
	}
	if len(probe.mutations) > 0 {
		t.Fatalf("resource server changed the authority: %v", probe.mutations)
	}
}

// Catches: a removed or renamed IAM client leaving the resource server with an
// empty audience instead of stopping the activation.
func TestReconcileResourceServerFailsOnMissingClient(t *testing.T) {
	_, host, port := resourceServerAuthority(t, nil)
	err := reconcileOIDCClients(resourceServerBundle(port), host, t.TempDir(), false)
	if err == nil || !strings.Contains(err.Error(), "deployment/nostreka-ai-runtime/production/oidc") ||
		!strings.Contains(err.Error(), "no application") {
		t.Fatalf("err = %v", err)
	}
}
