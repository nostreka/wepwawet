package iam

import (
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"testing"
)

type oidcAPI struct {
	t              *testing.T
	projects       map[string]string
	apps           map[string]OIDCApp
	roles          map[string]bool
	secrets        int
	deactivated    map[string]bool
	removed        map[string]bool
	noChangeUpdate bool
	configurations []oidcConfiguration
	deactivateCode int
	deactivateBody string
	deleteCode     int
	deleteBody     string
}

type oidcConfiguration struct {
	AppType        string   `json:"appType"`
	AuthMethodType string   `json:"authMethodType"`
	GrantTypes     []string `json:"grantTypes"`
}

func (f *oidcAPI) Do(method, path string, header http.Header, body []byte) (int, []byte, error) {
	if header.Get("Authorization") == "" {
		f.t.Fatal("request missing bearer")
	}
	switch {
	case strings.HasSuffix(path, "/orgs/_search"):
		return http.StatusOK, []byte(`{"result":[{"id":"org-1"}]}`), nil
	case method == http.MethodPost && strings.HasSuffix(path, "/projects/_search"):
		var result []map[string]string
		for name, id := range f.projects {
			result = append(result, map[string]string{"id": id, "name": name})
		}
		resp, _ := json.Marshal(map[string]any{"result": result})
		return http.StatusOK, resp, nil
	case method == http.MethodPost && strings.HasSuffix(path, "/projects"):
		if f.projects == nil {
			f.projects = map[string]string{}
		}
		f.projects["proof"] = "proj-1"
		return http.StatusOK, []byte(`{"id":"proj-1"}`), nil
	case method == http.MethodPost && strings.Contains(path, "/roles"):
		if f.roles == nil {
			f.roles = map[string]bool{}
		}
		f.roles["reader"] = true
		return http.StatusOK, []byte(`{}`), nil
	case method == http.MethodPost && strings.HasSuffix(path, "/apps/_search"):
		var result []map[string]any
		for _, app := range f.apps {
			result = append(result, map[string]any{"id": app.ApplicationID, "name": "oidc", "oidcConfig": map[string]string{"clientId": app.ClientID}})
		}
		resp, _ := json.Marshal(map[string]any{"result": result})
		return http.StatusOK, resp, nil
	case method == http.MethodPost && strings.HasSuffix(path, "/apps/oidc"):
		var request oidcConfiguration
		if err := json.Unmarshal(body, &request); err != nil {
			f.t.Fatal(err)
		}
		f.configurations = append(f.configurations, request)
		if f.apps == nil {
			f.apps = map[string]OIDCApp{}
		}
		app := OIDCApp{ProjectID: "proj-1", ApplicationID: "app-1", ClientID: "client-1", ClientSecret: "first-secret"}
		f.apps[app.ApplicationID] = app
		f.secrets++
		return http.StatusOK, []byte(`{"appId":"app-1","clientId":"client-1","clientSecret":"first-secret"}`), nil
	case method == http.MethodPut && strings.Contains(path, "/oidc_config") && !strings.Contains(path, "generate"):
		var request oidcConfiguration
		if err := json.Unmarshal(body, &request); err != nil {
			f.t.Fatal(err)
		}
		f.configurations = append(f.configurations, request)
		if f.noChangeUpdate {
			return http.StatusBadRequest, []byte(`{"code":9,"message":"No changes (COMMAND-1m88i)"}`), nil
		}
		return http.StatusOK, []byte(`{}`), nil
	case strings.Contains(path, "_generate_client_secret"):
		f.secrets++
		return http.StatusOK, []byte(`{"clientSecret":"rotated-secret"}`), nil
	case method == http.MethodPost && strings.HasSuffix(path, "/_deactivate"):
		if f.deactivateCode != 0 {
			return f.deactivateCode, []byte(f.deactivateBody), nil
		}
		if f.deactivated == nil {
			f.deactivated = map[string]bool{}
		}
		for id := range f.apps {
			f.deactivated[id] = true
		}
		return http.StatusOK, []byte(`{}`), nil
	case method == http.MethodDelete && strings.Contains(path, "/apps/"):
		if f.deleteCode != 0 {
			return f.deleteCode, []byte(f.deleteBody), nil
		}
		if f.removed == nil {
			f.removed = map[string]bool{}
		}
		for id := range f.apps {
			f.removed[id] = true
		}
		f.apps = map[string]OIDCApp{}
		return http.StatusOK, []byte(`{}`), nil
	default:
		return http.StatusNotFound, nil, nil
	}
}

// Catches: native create or update reconciliation retaining the Web application
// type or client authentication, and Web reconciliation changing while native
// support is added. Both clients must keep authorization code and refresh tokens.
func TestReconcileOIDCAppUsesExactWebAndNativeConfigurations(t *testing.T) {
	tests := []struct {
		name            string
		applicationType string
		wantAppType     string
		wantAuthMethod  string
	}{
		{name: "web", applicationType: "web", wantAppType: "OIDC_APP_TYPE_WEB", wantAuthMethod: "OIDC_AUTH_METHOD_TYPE_NONE"},
		{name: "native", applicationType: "native", wantAppType: "OIDC_APP_TYPE_NATIVE", wantAuthMethod: "OIDC_AUTH_METHOD_TYPE_NONE"},
	}
	for _, testCase := range tests {
		t.Run(testCase.name, func(t *testing.T) {
			api := &oidcAPI{t: t}
			client := Client{API: api, Token: "system"}
			app, err := client.ReconcileOIDCApp("proof", "oidc", testCase.applicationType, false,
				[]string{"com.nostreka.ai://oidc/callback"}, []string{"com.nostreka.ai://oidc/logout"}, nil, false)
			if err != nil {
				t.Fatal(err)
			}
			if testCase.applicationType == "native" && app.ClientSecret != "" {
				t.Fatalf("native app returned client secret %q", app.ClientSecret)
			}
			if testCase.applicationType == "web" && app.ClientSecret != "first-secret" {
				t.Fatalf("web app client secret = %q", app.ClientSecret)
			}
			if _, err := client.ReconcileOIDCApp("proof", "oidc", testCase.applicationType, false,
				[]string{"com.nostreka.ai://oidc/callback"}, []string{"com.nostreka.ai://oidc/logout"}, nil, false); err != nil {
				t.Fatal(err)
			}
			if len(api.configurations) != 2 {
				t.Fatalf("recorded %d OIDC configurations, want create and update", len(api.configurations))
			}
			for i, configuration := range api.configurations {
				if configuration.AppType != testCase.wantAppType || configuration.AuthMethodType != testCase.wantAuthMethod {
					t.Fatalf("OIDC configuration %d = %+v", i, configuration)
				}
				if !slices.Contains(configuration.GrantTypes, "OIDC_GRANT_TYPE_AUTHORIZATION_CODE") ||
					!slices.Contains(configuration.GrantTypes, "OIDC_GRANT_TYPE_REFRESH_TOKEN") {
					t.Fatalf("OIDC configuration %d grant types = %v", i, configuration.GrantTypes)
				}
			}
		})
	}
}

// Catches: consumer activate leaving oidc_client parts empty because no
// project/application was created on the issuer.
func TestReconcileOIDCAppCreatesProjectAndApp(t *testing.T) {
	api := &oidcAPI{t: t}
	client := Client{API: api, Token: "system"}
	app, err := client.ReconcileOIDCApp("proof", "oidc", "web", true,
		[]string{"https://proof.example.net/cb"}, []string{"https://proof.example.net/out"}, []string{"reader"}, false)
	if err != nil {
		t.Fatal(err)
	}
	if app.ProjectID != "proj-1" || app.ClientID != "client-1" || app.ClientSecret != "first-secret" {
		t.Fatalf("app = %+v", app)
	}
	parts := Materialize("https://id.example.net", app.ClientID, app.ProjectID, app.ClientSecret)
	if parts.Issuer != "https://id.example.net" || parts.Audience != "proj-1" || parts.ClientID != "client-1" ||
		parts.ClientSecret != "first-secret" || parts.RoleClaim == "" || !strings.Contains(parts.Scopes, "openid") {
		t.Fatalf("parts = %+v", parts)
	}
	if !api.roles["reader"] {
		t.Fatal("role was not created")
	}
}

// Catches: client-secret rotation reusing the previous application secret
// instead of regenerating it in place.
func TestReconcileOIDCAppRotatesSecretInPlace(t *testing.T) {
	api := &oidcAPI{t: t, projects: map[string]string{"proof": "proj-1"},
		apps: map[string]OIDCApp{"app-1": {ProjectID: "proj-1", ApplicationID: "app-1", ClientID: "client-1"}}}
	client := Client{API: api, Token: "system"}
	app, err := client.ReconcileOIDCApp("proof", "oidc", "web", true,
		[]string{"https://proof.example.net/cb"}, []string{"https://proof.example.net/out"}, nil, true)
	if err != nil {
		t.Fatal(err)
	}
	if app.ClientSecret != "rotated-secret" {
		t.Fatalf("secret = %q", app.ClientSecret)
	}
	if api.secrets != 1 {
		t.Fatalf("generated %d secrets, want 1", api.secrets)
	}
}

// Catches: client-secret rotation aborting because ZITADEL returns HTTP 400
// "No changes" when the OIDC config is already the desired config.
func TestReconcileOIDCAppRotatesAfterNoChangeUpdate(t *testing.T) {
	api := &oidcAPI{t: t, projects: map[string]string{"proof": "proj-1"},
		apps:           map[string]OIDCApp{"app-1": {ProjectID: "proj-1", ApplicationID: "app-1", ClientID: "client-1"}},
		noChangeUpdate: true}
	client := Client{API: api, Token: "system"}
	app, err := client.ReconcileOIDCApp("proof", "oidc", "web", true,
		[]string{"https://proof.example.net/cb"}, []string{"https://proof.example.net/out"}, nil, true)
	if err != nil {
		t.Fatal(err)
	}
	if app.ClientSecret != "rotated-secret" {
		t.Fatalf("secret = %q", app.ClientSecret)
	}
}

// Catches: retire/purge looking up a provider application id from consumer
// state, or treating a missing app as failure.
func TestDeactivateAndRemoveOIDCAppAreIdempotent(t *testing.T) {
	api := &oidcAPI{t: t, projects: map[string]string{"proof": "proj-1"},
		apps: map[string]OIDCApp{"app-1": {ProjectID: "proj-1", ApplicationID: "app-1", ClientID: "client-1"}}}
	client := Client{API: api, Token: "system"}
	if err := client.DeactivateOIDCApp("proof", "oidc"); err != nil {
		t.Fatal(err)
	}
	if !api.deactivated["app-1"] {
		t.Fatal("app was not deactivated")
	}
	if err := client.DeactivateOIDCApp("proof", "oidc"); err != nil {
		t.Fatal(err)
	}
	if err := client.RemoveOIDCApp("proof", "oidc"); err != nil {
		t.Fatal(err)
	}
	if !api.removed["app-1"] {
		t.Fatal("app was not removed")
	}
	if err := client.RemoveOIDCApp("proof", "oidc"); err != nil {
		t.Fatal(err)
	}
	if err := client.DeactivateOIDCApp("missing", "oidc"); err != nil {
		t.Fatal(err)
	}
}

// Catches: lifecycle cleanup accepting an unrelated provider error merely
// because its response happens to contain the word "already".
func TestOIDCLifecycleAcceptsOnlyExactAbsentOrDeactivatedResponses(t *testing.T) {
	tests := []struct {
		name       string
		deactivate bool
		status     int
		body       string
		wantErr    bool
	}{
		{name: "already deactivated", deactivate: true, status: http.StatusBadRequest, body: `{"message":"application already deactivated"}`},
		{name: "absent during delete", status: http.StatusNotFound},
		{name: "server failure mentioning deactivated", deactivate: true, status: http.StatusInternalServerError, body: `{"message":"already deactivated"}`, wantErr: true},
		{name: "unrelated conflict", status: http.StatusConflict, body: `{"message":"application already authorized"}`, wantErr: true},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			api := &oidcAPI{t: t, projects: map[string]string{"proof": "proj-1"},
				apps: map[string]OIDCApp{"app-1": {ProjectID: "proj-1", ApplicationID: "app-1", ClientID: "client-1"}}}
			client := Client{API: api, Token: "system"}
			var err error
			if test.deactivate {
				api.deactivateCode, api.deactivateBody = test.status, test.body
				err = client.DeactivateOIDCApp("proof", "oidc")
			} else {
				api.deleteCode, api.deleteBody = test.status, test.body
				err = client.RemoveOIDCApp("proof", "oidc")
			}
			if (err != nil) != test.wantErr {
				t.Fatalf("err = %v, wantErr %v", err, test.wantErr)
			}
		})
	}
}
