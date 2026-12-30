package iam

import (
	"encoding/json"
	"fmt"
	"net/http"
	"sort"
	"strings"
	"time"

	"github.com/nostreka/wepwawet/internal/contract"
)

// OrgHeader is the ZITADEL organization context required by a System user.
const OrgHeader = "x-zitadel-orgid"

// PATExpiration is the command-layer default (9999-12-31T23:59:59Z). User v2
// requires an expiration timestamp.
var PATExpiration = time.Date(9999, time.December, 31, 23, 59, 59, 0, time.UTC)

// Transport is one HTTP call against the management listener.
type Transport interface {
	Do(method, path string, header http.Header, body []byte) (status int, resp []byte, err error)
}

// Catalog records PAT generations so a crash between create and material
// recording can revoke orphans by token id. PATs have no name field.
type Catalog interface {
	JournalPAT(userID, generation string) error
	RecordPAT(userID, generation, tokenID string) error
	Attributed(userID string) (map[string]string, error)
}

// Client talks to official User v2 PAT surfaces.
type Client struct {
	API   Transport
	Token string
	OrgID string
}

// ReconcilePAT implements the crash window: journal intent, revoke every
// token id on the machine user that the catalog does not attribute, then
// create a fresh PAT unless this generation already has one.
func ReconcilePAT(client Client, catalog Catalog, userID, generation string) (token, tokenID string, revoked []string, err error) {
	if userID == "" || generation == "" {
		return "", "", nil, fmt.Errorf("pat reconcile needs a user and a generation")
	}
	attributed, err := catalog.Attributed(userID)
	if err != nil {
		return "", "", nil, err
	}
	if existing := attributed[generation]; existing != "" {
		return "", existing, nil, nil
	}
	if err := catalog.JournalPAT(userID, generation); err != nil {
		return "", "", nil, err
	}
	live, err := client.ListPAT(userID)
	if err != nil {
		return "", "", nil, err
	}
	known := map[string]bool{}
	for _, id := range attributed {
		if id != "" {
			known[id] = true
		}
	}
	for _, id := range live {
		if known[id] {
			continue
		}
		if err := client.RemovePAT(userID, id); err != nil {
			return "", "", revoked, err
		}
		revoked = append(revoked, id)
	}
	token, tokenID, err = client.AddPAT(userID, PATExpiration)
	if err != nil {
		return "", "", revoked, err
	}
	if err := catalog.RecordPAT(userID, generation, tokenID); err != nil {
		return "", "", revoked, err
	}
	return token, tokenID, revoked, nil
}

type addPATRequest struct {
	ExpirationDate string `json:"expirationDate"`
}

type addPATResponse struct {
	TokenID string `json:"tokenId"`
	Token   string `json:"token"`
}

type listPATRequest struct {
	Filters []map[string]any `json:"filters"`
}

type listPATResponse struct {
	Result []struct {
		ID string `json:"id"`
	} `json:"result"`
}

// AddPAT is POST /v2/users/{user_id}/pats.
func (c Client) AddPAT(userID string, expiration time.Time) (token, tokenID string, err error) {
	body, err := json.Marshal(addPATRequest{ExpirationDate: expiration.UTC().Format(time.RFC3339Nano)})
	if err != nil {
		return "", "", err
	}
	status, resp, err := c.do(http.MethodPost, "/v2/users/"+userID+"/pats", body)
	if err != nil {
		return "", "", err
	}
	if status != http.StatusOK {
		return "", "", fmt.Errorf("add pat: HTTP %d", status)
	}
	var out addPATResponse
	if err := json.Unmarshal(resp, &out); err != nil {
		return "", "", err
	}
	if out.Token == "" || out.TokenID == "" {
		return "", "", fmt.Errorf("add pat: empty token")
	}
	return out.Token, out.TokenID, nil
}

// ListPAT is POST /v2/users/pats/search filtered by user id.
func (c Client) ListPAT(userID string) ([]string, error) {
	body, err := json.Marshal(listPATRequest{Filters: []map[string]any{
		{"userIdFilter": map[string]string{"id": userID}},
	}})
	if err != nil {
		return nil, err
	}
	status, resp, err := c.do(http.MethodPost, "/v2/users/pats/search", body)
	if err != nil {
		return nil, err
	}
	if status != http.StatusOK {
		return nil, fmt.Errorf("list pat: HTTP %d", status)
	}
	var out listPATResponse
	if err := json.Unmarshal(resp, &out); err != nil {
		return nil, err
	}
	ids := make([]string, 0, len(out.Result))
	for _, token := range out.Result {
		if token.ID != "" {
			ids = append(ids, token.ID)
		}
	}
	sort.Strings(ids)
	return ids, nil
}

// RemovePAT is DELETE /v2/users/{user_id}/pats/{token_id}. A missing token
// is the desired state (the proto comment claims this; the handler returns
// NotFound, which we treat as success).
func (c Client) RemovePAT(userID, tokenID string) error {
	status, _, err := c.do(http.MethodDelete, "/v2/users/"+userID+"/pats/"+tokenID, nil)
	if err != nil {
		return err
	}
	if status == http.StatusOK || status == http.StatusNotFound {
		return nil
	}
	return fmt.Errorf("remove pat: HTTP %d", status)
}

func (c Client) do(method, path string, body []byte) (int, []byte, error) {
	header := make(http.Header)
	header.Set("Authorization", "Bearer "+c.Token)
	if c.OrgID != "" {
		header.Set(OrgHeader, c.OrgID)
	}
	if body != nil {
		header.Set("Content-Type", "application/json")
	}
	return c.API.Do(method, path, header, body)
}

// MaterializedParts are the provider-neutral oidc_client values.
type MaterializedParts struct {
	Issuer       string
	ClientID     string
	Audience     string
	Scopes       string
	RoleClaim    string
	ClientSecret string
}

// MaterializeResourceServer builds the parts a workload needs to validate
// access tokens issued for an existing client: the authority's issuer, that
// client's public id for an exact client_id or azp check, its project as the
// audience, and the role claim. It carries no scopes to request and no secret,
// because a resource server starts no authorization flow.
func MaterializeResourceServer(issuerURL, clientID, projectID string) MaterializedParts {
	return MaterializedParts{
		Issuer:    strings.TrimRight(issuerURL, "/"),
		ClientID:  clientID,
		Audience:  projectID,
		RoleClaim: contract.RoleClaimProjectRoles,
	}
}

// Materialize builds the consumer parts. audience is the project id;
// scopes request that project as audience. role_claim is the official
// top-level JSON object whose keys are granted roles.
func Materialize(issuerURL, clientID, projectID, clientSecret string) MaterializedParts {
	return MaterializedParts{
		Issuer:       strings.TrimRight(issuerURL, "/"),
		ClientID:     clientID,
		Audience:     projectID,
		Scopes:       contract.ScopeOpenID + " " + fmt.Sprintf(contract.AudienceScopeFormat, projectID),
		RoleClaim:    contract.RoleClaimProjectRoles,
		ClientSecret: clientSecret,
	}
}
