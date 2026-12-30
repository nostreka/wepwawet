package iam

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/mail"
	"net/url"
	"slices"
	"strings"
)

var ErrHumanNotFound = errors.New("human user not found")

// Human contains the non-secret identity facts an operator may persist.
type Human struct {
	UserID     string `json:"userId"`
	Username   string `json:"username"`
	Email      string `json:"email"`
	GivenName  string `json:"givenName"`
	FamilyName string `json:"familyName"`
	State      string `json:"state,omitempty"`
}

type providerUser struct {
	UserID   string `json:"userId"`
	Username string `json:"username"`
	State    string `json:"state"`
	Details  struct {
		ResourceOwner string `json:"resourceOwner"`
	} `json:"details"`
	Human *struct {
		Profile struct {
			GivenName  string `json:"givenName"`
			FamilyName string `json:"familyName"`
		} `json:"profile"`
		Email struct {
			Email string `json:"email"`
		} `json:"email"`
	} `json:"human"`
}

func (c *Client) human(user providerUser) (Human, error) {
	if user.UserID == "" || user.Human == nil || user.Details.ResourceOwner != c.OrgID {
		return Human{}, fmt.Errorf("user is not a human in the selected organization")
	}
	return Human{UserID: user.UserID, Username: user.Username, Email: user.Human.Email.Email, GivenName: user.Human.Profile.GivenName, FamilyName: user.Human.Profile.FamilyName, State: user.State}, nil
}

func (c *Client) HumanByID(id string) (Human, error) {
	if id == "" {
		return Human{}, fmt.Errorf("user id is required")
	}
	status, raw, err := c.do(http.MethodGet, "/v2/users/"+url.PathEscape(id), nil)
	if err != nil {
		return Human{}, err
	}
	if status == http.StatusNotFound {
		return Human{}, ErrHumanNotFound
	}
	if status != http.StatusOK {
		return Human{}, fmt.Errorf("get human: HTTP %d", status)
	}
	var out struct {
		User providerUser `json:"user"`
	}
	if err := json.Unmarshal(raw, &out); err != nil {
		return Human{}, err
	}
	return c.human(out.User)
}

// HumanByEmail returns an exact match for explicit linking, never implicit adoption.
func (c *Client) HumanByEmail(email string) (Human, error) {
	if email == "" {
		return Human{}, fmt.Errorf("email is required")
	}
	body := mustJSON(map[string]any{"query": map[string]any{"limit": 2}, "queries": []any{
		map[string]any{"emailQuery": map[string]string{"emailAddress": email, "method": "TEXT_QUERY_METHOD_EQUALS_IGNORE_CASE"}},
		map[string]any{"organizationIdQuery": map[string]string{"organizationId": c.OrgID}},
	}})
	status, raw, err := c.do(http.MethodPost, "/v2/users", body)
	if err != nil {
		return Human{}, err
	}
	if status != http.StatusOK {
		return Human{}, fmt.Errorf("find human: HTTP %d", status)
	}
	var out struct {
		Result []providerUser `json:"result"`
	}
	if err := json.Unmarshal(raw, &out); err != nil {
		return Human{}, err
	}
	if len(out.Result) == 0 {
		return Human{}, ErrHumanNotFound
	}
	if len(out.Result) != 1 {
		return Human{}, fmt.Errorf("email matches multiple users; link by user id")
	}
	result, err := c.human(out.Result[0])
	if err != nil {
		return Human{}, err
	}
	if !strings.EqualFold(result.Email, email) {
		return Human{}, fmt.Errorf("provider returned a nonmatching email")
	}
	return result, nil
}

// EnsureHuman uses a caller-persisted ID, so a retry after a lost response cannot
// create another identity. Creating the identity deliberately sends no mail.
func (c *Client) EnsureHuman(want Human) (Human, error) {
	if want.UserID == "" || want.Username == "" || want.GivenName == "" || want.FamilyName == "" {
		return Human{}, fmt.Errorf("user id, username, given name and family name are required")
	}
	parsed, err := mail.ParseAddress(want.Email)
	if err != nil || parsed.Address != want.Email {
		return Human{}, fmt.Errorf("a plain valid email address is required")
	}
	verify := func(got Human) (Human, error) {
		if got.Username != want.Username || !strings.EqualFold(got.Email, want.Email) {
			return Human{}, fmt.Errorf("persisted user id belongs to a different identity; no changes made")
		}
		return got, nil
	}
	got, err := c.HumanByID(want.UserID)
	if err == nil {
		return verify(got)
	}
	if !errors.Is(err, ErrHumanNotFound) {
		return Human{}, err
	}
	if existing, err := c.HumanByEmail(want.Email); err == nil {
		return Human{}, fmt.Errorf("email already belongs to user %s; link that identity explicitly", existing.UserID)
	} else if !errors.Is(err, ErrHumanNotFound) {
		return Human{}, err
	}
	body := mustJSON(map[string]any{"organizationId": c.OrgID, "userId": want.UserID, "username": want.Username, "human": map[string]any{
		"profile": map[string]string{"givenName": want.GivenName, "familyName": want.FamilyName, "nickName": want.Username, "displayName": want.GivenName + " " + want.FamilyName, "preferredLanguage": "pl"},
		"email":   map[string]any{"email": want.Email, "returnCode": map[string]any{}},
	}})
	status, _, err := c.do(http.MethodPost, "/v2/users/new", body)
	if err != nil {
		return Human{}, fmt.Errorf("create human outcome unknown; retry the same user id: %w", err)
	}
	if status != http.StatusOK && status != http.StatusCreated && status != http.StatusConflict {
		return Human{}, fmt.Errorf("create human: HTTP %d; retry the same user id", status)
	}
	got, err = c.HumanByID(want.UserID)
	if err != nil {
		return Human{}, err
	}
	return verify(got)
}

type userGrant struct {
	ID        string   `json:"id"`
	UserID    string   `json:"userId"`
	ProjectID string   `json:"projectId"`
	RoleKeys  []string `json:"roleKeys"`
}

func (c *Client) userGrant(userID, projectID string) (userGrant, error) {
	body := mustJSON(map[string]any{"query": map[string]int{"limit": 2}, "queries": []any{
		map[string]any{"userIdQuery": map[string]string{"userId": userID}},
		map[string]any{"projectIdQuery": map[string]string{"projectId": projectID}},
	}})
	status, raw, err := c.do(http.MethodPost, "/management/v1/users/grants/_search", body)
	if err != nil {
		return userGrant{}, err
	}
	if status != http.StatusOK {
		return userGrant{}, fmt.Errorf("list user grants: HTTP %d", status)
	}
	var out struct {
		Result []userGrant `json:"result"`
	}
	if err := json.Unmarshal(raw, &out); err != nil {
		return userGrant{}, err
	}
	if len(out.Result) == 0 {
		return userGrant{UserID: userID, ProjectID: projectID, RoleKeys: []string{}}, nil
	}
	if len(out.Result) != 1 || out.Result[0].UserID != userID || out.Result[0].ProjectID != projectID {
		return userGrant{}, fmt.Errorf("ambiguous user grant")
	}
	return out.Result[0], nil
}

func (c *Client) HumanRoles(userID, projectID string) ([]string, error) {
	grant, err := c.userGrant(userID, projectID)
	return grant.RoleKeys, err
}

// SetHumanRole changes only one role. Other applications' roles are retained.
func (c *Client) SetHumanRole(userID, projectID, role string, enabled bool) ([]string, error) {
	if userID == "" || projectID == "" || role == "" {
		return nil, fmt.Errorf("user, project and role are required")
	}
	if _, err := c.HumanByID(userID); err != nil {
		return nil, err
	}
	grant, err := c.userGrant(userID, projectID)
	if err != nil {
		return nil, err
	}
	has := slices.Contains(grant.RoleKeys, role)
	if has == enabled {
		return grant.RoleKeys, nil
	}
	roles := slices.Clone(grant.RoleKeys)
	if enabled {
		roles = append(roles, role)
	} else {
		roles = slices.DeleteFunc(roles, func(r string) bool { return r == role })
	}
	slices.Sort(roles)
	path := "/management/v1/users/" + url.PathEscape(userID) + "/grants"
	method := http.MethodPost
	body := mustJSON(map[string]any{"projectId": projectID, "roleKeys": roles})
	if grant.ID != "" {
		path += "/" + url.PathEscape(grant.ID)
		method = http.MethodPut
		body = mustJSON(map[string]any{"roleKeys": roles})
		if len(roles) == 0 {
			method = http.MethodDelete
			body = nil
		}
	}
	status, _, err := c.do(method, path, body)
	if err != nil {
		return nil, err
	}
	if status != http.StatusOK && status != http.StatusCreated {
		return nil, fmt.Errorf("change human role: HTTP %d", status)
	}
	got, err := c.HumanRoles(userID, projectID)
	if err != nil {
		return nil, err
	}
	slices.Sort(got)
	if !slices.Equal(got, roles) {
		return nil, fmt.Errorf("role change readback differs from requested roles")
	}
	return got, nil
}

// InviteHuman sends one invitation linking to Login V2 under issuer. The
// operator journals before calling it.
func (c *Client) InviteHuman(id, issuer string) error {
	if _, err := c.HumanByID(id); err != nil {
		return err
	}
	link := strings.TrimSuffix(issuer, "/") + "/ui/v2/login/verify?code={{.Code}}&userId={{.UserID}}&organization={{.OrgID}}&invite=true"
	status, _, err := c.do(http.MethodPost, "/v2/users/"+url.PathEscape(id)+"/invite_code", mustJSON(map[string]any{"sendCode": map[string]string{"applicationName": "Nostreka", "urlTemplate": link}}))
	if err != nil {
		return err
	}
	if status != http.StatusOK {
		return fmt.Errorf("invite human: HTTP %d", status)
	}
	return nil
}

// HumanNeedsInvitation checks authentication methods, not USER_STATE_ACTIVE:
// ZITADEL may mark a passwordless, not-yet-enrolled user active.
func (c *Client) HumanNeedsInvitation(id string) (bool, error) {
	status, raw, err := c.do(http.MethodGet, "/v2/users/"+url.PathEscape(id)+"/authentication_methods", nil)
	if err != nil {
		return false, err
	}
	if status != http.StatusOK {
		return false, fmt.Errorf("get human authentication methods: HTTP %d", status)
	}
	var out struct {
		Types []string `json:"authMethodTypes"`
	}
	if err := json.Unmarshal(raw, &out); err != nil {
		return false, err
	}
	for _, method := range out.Types {
		if slices.Contains([]string{"AUTHENTICATION_METHOD_TYPE_PASSWORD", "AUTHENTICATION_METHOD_TYPE_PASSKEY", "AUTHENTICATION_METHOD_TYPE_IDP"}, method) {
			return false, nil
		}
	}
	return true, nil
}
