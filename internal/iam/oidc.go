package iam

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
)

// OIDCApp is one reconciled confidential or public application.
type OIDCApp struct {
	ProjectID     string
	ApplicationID string
	ClientID      string
	ClientSecret  string
}

// DiscoverOrg sets OrgID from the first instance organization when empty.
func (c *Client) DiscoverOrg() error {
	if c.OrgID != "" {
		return nil
	}
	status, resp, err := c.do(http.MethodPost, "/admin/v1/orgs/_search", []byte(`{"query":{"offset":0,"limit":1,"asc":true}}`))
	if err != nil {
		return err
	}
	if status != http.StatusOK {
		return fmt.Errorf("list orgs: HTTP %d", status)
	}
	var out struct {
		Result []struct {
			ID string `json:"id"`
		} `json:"result"`
	}
	if err := json.Unmarshal(resp, &out); err != nil {
		return err
	}
	if len(out.Result) == 0 || out.Result[0].ID == "" {
		return fmt.Errorf("list orgs: empty")
	}
	c.OrgID = out.Result[0].ID
	return nil
}

// EnsureMachineUser creates the Login machine user with a fixed id when missing.
func (c *Client) EnsureMachineUser(userID, name string) error {
	if err := c.DiscoverOrg(); err != nil {
		return err
	}
	body, err := json.Marshal(map[string]any{
		"organizationId": c.OrgID,
		"userId":         userID,
		"username":       userID,
		"machine":        map[string]string{"name": name},
	})
	if err != nil {
		return err
	}
	status, resp, err := c.do(http.MethodPost, "/v2/users/new", body)
	if err != nil {
		return err
	}
	if status == http.StatusOK || status == http.StatusCreated {
		return nil
	}
	if status == http.StatusConflict || alreadyExists(status, resp) {
		return nil
	}
	if status == http.StatusBadRequest {
		got, _, err := c.do(http.MethodGet, "/v2/users/"+userID, nil)
		if err == nil && got == http.StatusOK {
			return nil
		}
	}
	return fmt.Errorf("create machine user: HTTP %d", status)
}

// EnsureInstanceMember grants an instance role; repeating it is desired state.
func (c *Client) EnsureInstanceMember(userID, role string) error {
	body, err := json.Marshal(map[string]any{"userId": userID, "roles": []string{role}})
	if err != nil {
		return err
	}
	status, resp, err := c.do(http.MethodPost, "/admin/v1/members", body)
	if err != nil {
		return err
	}
	if status == http.StatusOK || status == http.StatusCreated || alreadyExists(status, resp) {
		return nil
	}
	return fmt.Errorf("instance member: HTTP %d", status)
}

// ReconcileOIDCApp creates or updates one application and returns its parts.
// rotateSecret regenerates the client secret of an existing app in place.
func (c *Client) ReconcileOIDCApp(projectName, appName, applicationType string, confidential bool, redirects, postLogout, roles []string, rotateSecret bool) (OIDCApp, error) {
	if applicationType == "native" && confidential {
		return OIDCApp{}, fmt.Errorf("native oidc app cannot use client authentication")
	}
	if err := c.DiscoverOrg(); err != nil {
		return OIDCApp{}, err
	}
	projectID, err := c.ensureProject(projectName)
	if err != nil {
		return OIDCApp{}, err
	}
	for _, role := range roles {
		if err := c.ensureRole(projectID, role); err != nil {
			return OIDCApp{}, err
		}
	}
	app, found, err := c.findApp(projectID, appName)
	if err != nil {
		return OIDCApp{}, err
	}
	if !found {
		app, err = c.addOIDCApp(projectID, appName, applicationType, confidential, redirects, postLogout)
		if err != nil {
			return OIDCApp{}, err
		}
		return app, nil
	}
	if err := c.updateOIDCApp(projectID, app.ApplicationID, applicationType, confidential, redirects, postLogout); err != nil {
		return OIDCApp{}, err
	}
	if confidential && rotateSecret {
		secret, err := c.RegenerateOIDCSecret(projectID, app.ApplicationID)
		if err != nil {
			return OIDCApp{}, err
		}
		app.ClientSecret = secret
	}
	return app, nil
}

// ValidatedClient resolves the provider project and public client id of one
// existing application. It is the whole authority read a resource-server
// binding needs: nothing is created, no secret is read, and a missing or
// non-OIDC object fails closed naming the object the authority does not have.
func (c *Client) ValidatedClient(projectName, appName string) (OIDCApp, error) {
	if err := c.DiscoverOrg(); err != nil {
		return OIDCApp{}, err
	}
	projectID, found, err := c.findProject(projectName)
	if err != nil {
		return OIDCApp{}, err
	}
	if !found {
		return OIDCApp{}, fmt.Errorf("iam project %q does not exist", projectName)
	}
	app, found, err := c.findApp(projectID, appName)
	if err != nil {
		return OIDCApp{}, err
	}
	if !found {
		return OIDCApp{}, fmt.Errorf("iam project %q has no application %q", projectName, appName)
	}
	if app.ClientID == "" {
		return OIDCApp{}, fmt.Errorf("application %q of iam project %q is not an oidc client", appName, projectName)
	}
	return app, nil
}

// RegenerateOIDCSecret replaces the application secret in place.
func (c *Client) RegenerateOIDCSecret(projectID, appID string) (string, error) {
	status, resp, err := c.do(http.MethodPost,
		"/management/v1/projects/"+projectID+"/apps/"+appID+"/oidc_config/_generate_client_secret", []byte(`{}`))
	if err != nil {
		return "", err
	}
	if status != http.StatusOK {
		return "", fmt.Errorf("regenerate client secret: HTTP %d", status)
	}
	var out struct {
		ClientSecret string `json:"clientSecret"`
	}
	if err := json.Unmarshal(resp, &out); err != nil || out.ClientSecret == "" {
		return "", fmt.Errorf("regenerate client secret: empty")
	}
	return out.ClientSecret, nil
}

func (c *Client) findProject(name string) (string, bool, error) {
	status, resp, err := c.do(http.MethodPost, "/management/v1/projects/_search",
		mustJSON(map[string]any{"queries": []map[string]any{{"nameQuery": map[string]string{"name": name, "method": "TEXT_QUERY_METHOD_EQUALS"}}}}))
	if err != nil {
		return "", false, err
	}
	if status != http.StatusOK {
		return "", false, fmt.Errorf("list projects: HTTP %d", status)
	}
	var out struct {
		Result []struct {
			ID   string `json:"id"`
			Name string `json:"name"`
		} `json:"result"`
	}
	if err := json.Unmarshal(resp, &out); err != nil {
		return "", false, err
	}
	for _, project := range out.Result {
		if project.Name == name && project.ID != "" {
			return project.ID, true, nil
		}
	}
	return "", false, nil
}

func (c *Client) ensureProject(name string) (string, error) {
	if id, found, err := c.findProject(name); err != nil {
		return "", err
	} else if found {
		return id, nil
	}
	status, resp, err := c.do(http.MethodPost, "/management/v1/projects",
		mustJSON(map[string]any{"name": name, "projectRoleAssertion": true}))
	if err != nil {
		return "", err
	}
	if status != http.StatusOK && status != http.StatusCreated {
		return "", fmt.Errorf("create project: HTTP %d", status)
	}
	var created struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal(resp, &created); err != nil || created.ID == "" {
		return "", fmt.Errorf("create project: empty id")
	}
	return created.ID, nil
}

// DeactivateOIDCApp stops one application. Missing or already-deactivated is desired.
func (c *Client) DeactivateOIDCApp(projectName, appName string) error {
	app, ok, err := c.lookupOIDCApp(projectName, appName)
	if err != nil || !ok {
		return err
	}
	status, resp, err := c.do(http.MethodPost,
		"/management/v1/projects/"+app.ProjectID+"/apps/"+app.ApplicationID+"/_deactivate", []byte(`{}`))
	if err != nil {
		return err
	}
	if status == http.StatusOK || alreadyDeactivated(status, resp) {
		return nil
	}
	return fmt.Errorf("deactivate app: HTTP %d", status)
}

// RemoveOIDCApp deletes one application. Missing is desired.
func (c *Client) RemoveOIDCApp(projectName, appName string) error {
	app, ok, err := c.lookupOIDCApp(projectName, appName)
	if err != nil || !ok {
		return err
	}
	status, resp, err := c.do(http.MethodDelete,
		"/management/v1/projects/"+app.ProjectID+"/apps/"+app.ApplicationID, nil)
	if err != nil {
		return err
	}
	if status == http.StatusOK || alreadyAbsent(status, resp) {
		return nil
	}
	return fmt.Errorf("remove app: HTTP %d", status)
}

func (c *Client) lookupOIDCApp(projectName, appName string) (OIDCApp, bool, error) {
	projectID, found, err := c.findProject(projectName)
	if err != nil || !found {
		return OIDCApp{}, false, err
	}
	return c.findApp(projectID, appName)
}

func (c *Client) ensureRole(projectID, key string) error {
	status, resp, err := c.do(http.MethodPost, "/management/v1/projects/"+projectID+"/roles",
		mustJSON(map[string]string{"roleKey": key, "displayName": key}))
	if err != nil {
		return err
	}
	if status == http.StatusOK || status == http.StatusCreated || alreadyExists(status, resp) {
		return nil
	}
	return fmt.Errorf("create role: HTTP %d", status)
}

func (c *Client) findApp(projectID, name string) (OIDCApp, bool, error) {
	status, resp, err := c.do(http.MethodPost, "/management/v1/projects/"+projectID+"/apps/_search", []byte(`{}`))
	if err != nil {
		return OIDCApp{}, false, err
	}
	if status != http.StatusOK {
		return OIDCApp{}, false, fmt.Errorf("list apps: HTTP %d", status)
	}
	var out struct {
		Result []struct {
			ID         string `json:"id"`
			Name       string `json:"name"`
			OIDCConfig struct {
				ClientID string `json:"clientId"`
			} `json:"oidcConfig"`
		} `json:"result"`
	}
	if err := json.Unmarshal(resp, &out); err != nil {
		return OIDCApp{}, false, err
	}
	for _, app := range out.Result {
		if app.Name == name && app.ID != "" {
			return OIDCApp{ProjectID: projectID, ApplicationID: app.ID, ClientID: app.OIDCConfig.ClientID}, true, nil
		}
	}
	return OIDCApp{}, false, nil
}

func (c *Client) addOIDCApp(projectID, name, applicationType string, confidential bool, redirects, postLogout []string) (OIDCApp, error) {
	appType, err := zitadelOIDCApplicationType(applicationType)
	if err != nil {
		return OIDCApp{}, err
	}
	auth := "OIDC_AUTH_METHOD_TYPE_NONE"
	if confidential {
		auth = "OIDC_AUTH_METHOD_TYPE_BASIC"
	}
	status, resp, err := c.do(http.MethodPost, "/management/v1/projects/"+projectID+"/apps/oidc",
		mustJSON(map[string]any{
			"name":          name,
			"redirectUris":  redirects,
			"responseTypes": []string{"OIDC_RESPONSE_TYPE_CODE"},
			"grantTypes": []string{
				"OIDC_GRANT_TYPE_AUTHORIZATION_CODE",
				"OIDC_GRANT_TYPE_REFRESH_TOKEN",
			},
			"appType":                  appType,
			"authMethodType":           auth,
			"postLogoutRedirectUris":   postLogout,
			"version":                  "OIDC_VERSION_1_0",
			"devMode":                  false,
			"accessTokenType":          "OIDC_TOKEN_TYPE_JWT",
			"accessTokenRoleAssertion": true,
			"idTokenRoleAssertion":     true,
		}))
	if err != nil {
		return OIDCApp{}, err
	}
	if status != http.StatusOK && status != http.StatusCreated {
		return OIDCApp{}, fmt.Errorf("create oidc app: HTTP %d", status)
	}
	var created struct {
		AppID        string `json:"appId"`
		ClientID     string `json:"clientId"`
		ClientSecret string `json:"clientSecret"`
	}
	if err := json.Unmarshal(resp, &created); err != nil || created.AppID == "" || created.ClientID == "" {
		return OIDCApp{}, fmt.Errorf("create oidc app: empty identity")
	}
	clientSecret := created.ClientSecret
	if applicationType == "native" {
		clientSecret = ""
	}
	if confidential {
		if clientSecret == "" {
			return OIDCApp{}, fmt.Errorf("create oidc app: empty client secret")
		}
	}
	return OIDCApp{ProjectID: projectID, ApplicationID: created.AppID, ClientID: created.ClientID, ClientSecret: clientSecret}, nil
}

func (c *Client) updateOIDCApp(projectID, appID, applicationType string, confidential bool, redirects, postLogout []string) error {
	appType, err := zitadelOIDCApplicationType(applicationType)
	if err != nil {
		return err
	}
	auth := "OIDC_AUTH_METHOD_TYPE_NONE"
	if confidential {
		auth = "OIDC_AUTH_METHOD_TYPE_BASIC"
	}
	status, resp, err := c.do(http.MethodPut, "/management/v1/projects/"+projectID+"/apps/"+appID+"/oidc_config",
		mustJSON(map[string]any{
			"redirectUris":  redirects,
			"responseTypes": []string{"OIDC_RESPONSE_TYPE_CODE"},
			"grantTypes": []string{
				"OIDC_GRANT_TYPE_AUTHORIZATION_CODE",
				"OIDC_GRANT_TYPE_REFRESH_TOKEN",
			},
			"appType":                  appType,
			"authMethodType":           auth,
			"postLogoutRedirectUris":   postLogout,
			"devMode":                  false,
			"accessTokenType":          "OIDC_TOKEN_TYPE_JWT",
			"accessTokenRoleAssertion": true,
			"idTokenRoleAssertion":     true,
		}))
	if err != nil {
		return err
	}
	if status == http.StatusOK || alreadyExists(status, resp) || noChanges(status, resp) {
		return nil
	}
	return fmt.Errorf("update oidc app: HTTP %d", status)
}

func zitadelOIDCApplicationType(applicationType string) (string, error) {
	switch applicationType {
	case "", "web":
		return "OIDC_APP_TYPE_WEB", nil
	case "native":
		return "OIDC_APP_TYPE_NATIVE", nil
	default:
		return "", fmt.Errorf("unsupported oidc application type %q", applicationType)
	}
}

func alreadyExists(status int, resp []byte) bool {
	if status == http.StatusConflict {
		return true
	}
	msg := strings.ToLower(string(resp))
	return strings.Contains(msg, "already exists") || strings.Contains(msg, "already.existing")
}

func noChanges(status int, resp []byte) bool {
	if status != http.StatusBadRequest {
		return false
	}
	msg := strings.ToLower(string(resp))
	return strings.Contains(msg, "no changes")
}

func alreadyAbsent(status int, resp []byte) bool {
	if status == http.StatusNotFound {
		return true
	}
	if status != http.StatusBadRequest && status != http.StatusConflict {
		return false
	}
	msg := strings.ToLower(string(resp))
	return strings.Contains(msg, "application not found") || strings.Contains(msg, "errors.app.notfound")
}

func alreadyDeactivated(status int, resp []byte) bool {
	if alreadyAbsent(status, resp) {
		return true
	}
	if status != http.StatusBadRequest && status != http.StatusConflict {
		return false
	}
	msg := strings.ToLower(string(resp))
	return strings.Contains(msg, "already deactivat") ||
		strings.Contains(msg, "already exists") || strings.Contains(msg, "already.existing")
}

func mustJSON(v any) []byte {
	raw, err := json.Marshal(v)
	if err != nil {
		return []byte("{}")
	}
	return raw
}
