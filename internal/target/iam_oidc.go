package target

import (
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strconv"

	"github.com/nostreka/wepwawet/internal/contract"
	"github.com/nostreka/wepwawet/internal/iam"
)

// oidcClientBindings selects the clients of another issuer, or with ownIssuer
// the clients of the unit's own issuer, which can be reconciled only once its
// management subgraph is ready.
func oidcClientBindings(bundle Bundle, ownIssuer bool) []SecretBinding {
	var out []SecretBinding
	for _, binding := range bundle.Secrets {
		if binding.IsOIDCClient() && binding.IsOwnIssuerClient(bundle.Deployment) == ownIssuer {
			out = append(out, binding)
		}
	}
	return out
}

func reconcileOIDCClients(bundle Bundle, bindIP, unitDir string, ownIssuer bool) error {
	clients := oidcClientBindings(bundle, ownIssuer)
	if len(clients) == 0 {
		return nil
	}
	if bundle.IAM == nil || bundle.IAM.SystemJWT == "" {
		return fmt.Errorf("oidc client reconcile needs a System JWT")
	}
	if managementIP(bundle.IAM, bindIP) == "" || bundle.IAM.Port <= 0 {
		return fmt.Errorf("oidc client reconcile needs the management listener")
	}
	client := iamClient(bundle, bindIP)
	for _, binding := range clients {
		if binding.IsResourceServer() {
			if err := bindResourceServer(&bundle, &client, binding); err != nil {
				return err
			}
			continue
		}
		if len(binding.Redirects) == 0 {
			return fmt.Errorf("secret %s imports an oidc issuer but declares neither an interactive client (redirects, post_logout, roles) nor validates", binding.Secret)
		}
		applicationType := binding.ApplicationType
		if applicationType == "" {
			applicationType = contract.OIDCApplicationWeb
		}
		redirects := append([]string(nil), binding.Redirects...)
		postLogout := binding.PostLogout
		if applicationType == contract.OIDCApplicationWeb {
			redirects = make([]string, 0, len(binding.Redirects))
			for _, ref := range binding.Redirects {
				redirect, err := resolveWebOIDCURI(bundle, ref)
				if err != nil {
					return fmt.Errorf("secret %s redirect %s: %w", binding.Secret, ref, err)
				}
				redirects = append(redirects, redirect)
			}
			var err error
			postLogout, err = resolveWebOIDCURI(bundle, binding.PostLogout)
			if err != nil {
				return fmt.Errorf("secret %s post_logout: %w", binding.Secret, err)
			}
		}
		statePath := filepath.Join(unitDir, "iam-oidc-"+binding.Secret+".json")
		state, err := loadOIDCClientState(statePath)
		if err != nil {
			return fmt.Errorf("secret %s state: %w", binding.Secret, err)
		}
		if state.Generation > binding.Version {
			return fmt.Errorf("secret %s planned generation %d precedes materialized generation %d",
				binding.Secret, binding.Version, state.Generation)
		}
		rotate := binding.Confidential &&
			(state.Generation != binding.Version || !state.Confidential || state.ClientSecret == "")
		appName := oidcApplicationName(bundle.Deployment, bundle.Unit, binding.Secret)
		app, err := client.ReconcileOIDCApp(bundle.Deployment, appName, applicationType, binding.Confidential,
			redirects, []string{postLogout}, binding.Roles, rotate)
		if err != nil {
			return fmt.Errorf("secret %s: %w", binding.Secret, err)
		}
		if binding.Confidential && app.ClientSecret == "" {
			if state.Generation == binding.Version && state.Confidential &&
				state.ApplicationID == app.ApplicationID && state.ClientID == app.ClientID {
				app.ClientSecret = state.ClientSecret
			} else {
				app.ClientSecret, err = client.RegenerateOIDCSecret(app.ProjectID, app.ApplicationID)
				if err != nil {
					return fmt.Errorf("secret %s: %w", binding.Secret, err)
				}
			}
		}
		if binding.Confidential && app.ClientSecret == "" {
			return fmt.Errorf("secret %s: confidential client has no secret", binding.Secret)
		}
		if err := saveOIDCClientState(statePath, oidcClientState{
			Generation: binding.Version, Confidential: binding.Confidential,
			ApplicationID: app.ApplicationID, ClientID: app.ClientID, ClientSecret: app.ClientSecret,
		}); err != nil {
			return fmt.Errorf("secret %s state: %w", binding.Secret, err)
		}
		parts := iam.Materialize(bundle.IAM.Audience, app.ClientID, app.ProjectID, app.ClientSecret)
		if err := stampOIDCBinding(&bundle, binding.Secret, parts); err != nil {
			return err
		}
	}
	return nil
}

// bindResourceServer materializes the authority metadata of an existing IAM
// client. It only reads the authority: no application, redirect, post-logout
// URI or client secret is created, and an authority that no longer holds the
// referenced client stops the activation instead of delivering an audience
// nothing issues tokens for.
func bindResourceServer(bundle *Bundle, client *iam.Client, binding SecretBinding) error {
	clientDeployment, clientUnit, alias, err := contract.ParseClientRef(binding.Validates)
	if err != nil {
		return fmt.Errorf("secret %s validates: %w", binding.Secret, err)
	}
	appName := oidcApplicationName(clientDeployment, clientUnit, alias)
	app, err := client.ValidatedClient(clientDeployment, appName)
	if err != nil {
		return fmt.Errorf("secret %s validates deployment/%s/%s/%s: %w",
			binding.Secret, clientDeployment, clientUnit, alias, err)
	}
	return stampOIDCBinding(bundle, binding.Secret,
		iam.MaterializeResourceServer(bundle.IAM.Audience, app.ClientID, app.ProjectID))
}

func oidcApplicationName(deployment, unit, alias string) string {
	return contract.ProjectName(deployment, unit) + "--" + alias
}

type oidcClientState struct {
	Generation    int    `json:"generation"`
	Confidential  bool   `json:"confidential"`
	ApplicationID string `json:"application_id"`
	ClientID      string `json:"client_id"`
	ClientSecret  string `json:"client_secret,omitempty"`
}

func loadOIDCClientState(path string) (oidcClientState, error) {
	raw, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return oidcClientState{}, nil
	}
	if err != nil {
		return oidcClientState{}, err
	}
	var state oidcClientState
	if err := json.Unmarshal(raw, &state); err != nil {
		return oidcClientState{}, err
	}
	return state, nil
}

func saveOIDCClientState(path string, state oidcClientState) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	raw, err := json.Marshal(state)
	if err != nil {
		return err
	}
	staged := path + ".staged"
	if err := os.WriteFile(staged, append(raw, '\n'), 0o600); err != nil {
		return err
	}
	if err := os.Rename(staged, path); err != nil {
		_ = os.Remove(staged)
		return err
	}
	return nil
}

func stampOIDCBinding(bundle *Bundle, alias string, parts iam.MaterializedParts) error {
	found := false
	for index, binding := range bundle.Secrets {
		if binding.Secret != alias || !binding.IsOIDCClient() {
			continue
		}
		bundle.Secrets[index].OIDCIssuer = parts.Issuer
		bundle.Secrets[index].ClientID = parts.ClientID
		bundle.Secrets[index].Audience = parts.Audience
		bundle.Secrets[index].Scopes = parts.Scopes
		bundle.Secrets[index].RoleClaim = parts.RoleClaim
		bundle.Secrets[index].Password = parts.ClientSecret
		found = true
	}
	if !found {
		return fmt.Errorf("secret %s is not an oidc client binding", alias)
	}
	return nil
}

// resolveWebOIDCURI keeps an exact absolute HTTPS URI as declared and resolves
// a route reference against the unit's published routes.
func resolveWebOIDCURI(bundle Bundle, value string) (string, error) {
	absolute, err := contract.WebOIDCURI(value)
	switch {
	case err != nil:
		return "", err
	case absolute:
		return value, nil
	}
	return resolveRouteURL(bundle, value)
}

func resolveRouteURL(bundle Bundle, ref string) (string, error) {
	endpoint, uriPath, err := contract.ParseRouteRef(ref)
	if err != nil {
		return "", err
	}
	service, name, err := contract.ParseEndpointRef(endpoint)
	if err != nil {
		return "", err
	}
	for _, route := range bundle.Routes {
		if route.Service != service || route.Endpoint != name || route.Host == "" {
			continue
		}
		return "https://" + route.Host + uriPath, nil
	}
	return "", fmt.Errorf("no published host for %s", endpoint)
}

func iamClient(bundle Bundle, bindIP string) iam.Client {
	return iamClientFrom(bundle.IAM, bindIP)
}

func iamClientFrom(activation *IAMActivation, bindIP string) iam.Client {
	host := ""
	port := 0
	token := ""
	if activation != nil {
		if parsed, err := url.Parse(activation.Audience); err == nil {
			host = parsed.Hostname()
		}
		port = activation.Port
		token = activation.SystemJWT
	}
	return iam.Client{
		API:   iam.NewHTTPTransport("http://"+managementIP(activation, bindIP)+":"+strconv.Itoa(port), host),
		Token: token,
	}
}

func managementIP(activation *IAMActivation, bindIP string) string {
	if activation != nil && activation.ManagementHost != "" {
		return activation.ManagementHost
	}
	return bindIP
}

// reconcileLoginPolicy makes the issuer's instance login policy match its
// declaration. Only declared settings are compared and written.
func reconcileLoginPolicy(bundle Bundle, bindIP string) error {
	if bundle.LoginPolicy == nil {
		return nil
	}
	if bundle.IAM == nil || bundle.IAM.SystemJWT == "" {
		return fmt.Errorf("login policy reconcile needs a System JWT")
	}
	uri, err := resolveRouteURL(bundle, bundle.LoginPolicy.DefaultRedirect)
	if err != nil {
		return fmt.Errorf("login policy default_redirect: %w", err)
	}
	client := iamClient(bundle, bindIP)
	declared := map[string]any{"defaultRedirectUri": uri}
	if public := bundle.LoginPolicy.PublicRegistration; public != nil {
		declared["allowRegister"] = *public
		if err := client.ReconcilePublicOrgRegistration(*public); err != nil {
			return fmt.Errorf("public registration: %w", err)
		}
	}
	if err := client.ReconcileLoginPolicy(declared); err != nil {
		return fmt.Errorf("login policy: %w", err)
	}
	return nil
}
