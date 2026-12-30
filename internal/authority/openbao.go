// Package authority is Wepwawet's adapter to the OpenBao secret authority.
// Retrievable secret material lives here; SQLite keeps only verifiers and
// lifecycle metadata.
package authority

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/nostreka/wepwawet/internal/contract"
	"github.com/nostreka/wepwawet/internal/identity"
	"github.com/nostreka/wepwawet/internal/instance"
)

// ErrPathNotFound lets callers distinguish an absent path from a failure.
var ErrPathNotFound = errors.New("authority: not found")

// ErrPathForbidden lets callers distinguish a policy gap from a failure.
var ErrPathForbidden = errors.New("authority: forbidden")

// IsNotFound reports whether the authority answered 404 for a path.
func IsNotFound(err error) bool { return errors.Is(err, ErrPathNotFound) }

// IsForbidden reports whether the authority refused a path under the current
// policy. The platform plan turns this into a typed prerequisite.
func IsForbidden(err error) bool { return errors.Is(err, ErrPathForbidden) }

// Client authenticates with an AppRole and reads and writes KV v2 secrets.
type Client struct {
	Address  string
	RoleID   string
	SecretID string
	HTTP     *http.Client

	mu      sync.Mutex
	token   string
	expires time.Time
}

// New returns a client for one OpenBao address and AppRole.
func New(address, roleID, secretID string) *Client {
	return &Client{
		Address:  strings.TrimRight(address, "/"),
		RoleID:   roleID,
		SecretID: secretID,
		HTTP:     &http.Client{Timeout: 30 * time.Second},
	}
}

// RepositoryPath is the deterministic authority location of a bound
// repository's CI token. It is addressed by the repository's own stable
// identity, so a repository holds its token whether or not a deployment is
// attached, and Wepwawet keeps no second map of arbitrary OpenBao paths.
func RepositoryPath(forge string, projectID int64) string {
	return "wepwawet/repositories/" + forge + "/" + strconv.FormatInt(projectID, 10) + "/ci-token"
}

// PublisherPath is the deterministic authority location of a bound product
// repository's OneDev package publisher. It is addressed by the repository's
// own stable identity, exactly like its submission token, so the two
// credentials of one repository never share a location.
func PublisherPath(forge string, projectID int64) string {
	return "wepwawet/repositories/" + forge + "/" + strconv.FormatInt(projectID, 10) + "/publisher"
}

// PutRepositoryToken stores the retrievable token value of a bound repository.
func (c *Client) PutRepositoryToken(ctx context.Context, forge string, projectID int64,
	tokenID, value string) error {
	return c.PutKV(ctx, RepositoryPath(forge, projectID), map[string]string{
		"token_id": tokenID,
		"token":    value,
	})
}

// RotateRepositoryToken writes the next repository-token generation with CAS.
// The rotation metadata is value-free and lets an interrupted operator command
// recover the exact issued value instead of minting another one.
func (c *Client) RotateRepositoryToken(ctx context.Context, path, rotationID, previousTokenID,
	tokenID, value, overlap string, fromVersion int) (int, error) {
	return c.putKVVersion(ctx, path, map[string]string{
		"rotation_id":       rotationID,
		"previous_token_id": previousTokenID,
		"token_id":          tokenID,
		"token":             value,
		"overlap":           overlap,
	}, fromVersion)
}

// PutSubjectCredential stores one generated provider token as an exact KV
// generation. tokenID is provider identity metadata; token remains the only
// secret field and never enters the central store.
func (c *Client) PutSubjectCredential(ctx context.Context, path string, tokenID int64,
	value string, fromVersion int) (int, error) {
	return c.putKVVersion(ctx, path, map[string]string{
		"token_id":    strconv.FormatInt(tokenID, 10),
		passwordField: value,
	}, fromVersion)
}

// EnsureSubjectCredential writes one planned subject credential or recognizes
// the exact write after an ambiguous response. A different token or value at
// the path is a conflict and is never adopted.
func (c *Client) EnsureSubjectCredential(ctx context.Context, path string, tokenID int64,
	value string, fromVersion int) (int, error) {
	wantedID := strconv.FormatInt(tokenID, 10)
	data, current, err := c.GetKVVersion(ctx, path)
	switch {
	case errors.Is(err, ErrPathNotFound) && fromVersion == 0:
	case err != nil:
		return 0, err
	case current > fromVersion && data["token_id"] == wantedID && data[passwordField] == value:
		return current, nil
	case current != fromVersion:
		return 0, ErrConflict
	case fromVersion == 0:
		return 0, ErrConflict
	}
	version, writeErr := c.PutSubjectCredential(ctx, path, tokenID, value, fromVersion)
	if writeErr == nil {
		return version, nil
	}
	data, current, readErr := c.GetKVVersion(ctx, path)
	if readErr == nil && current > fromVersion && data["token_id"] == wantedID &&
		data[passwordField] == value {
		return current, nil
	}
	return 0, writeErr
}

// PutKV writes a KV v2 secret.
func (c *Client) PutKV(ctx context.Context, path string, data map[string]string) error {
	return c.call(ctx, http.MethodPost, "kv/data/"+path, map[string]any{"data": data}, nil)
}

func (c *Client) putKVVersion(ctx context.Context, path string, data map[string]string, cas int) (int, error) {
	var payload struct {
		Data struct {
			Version int `json:"version"`
		} `json:"data"`
	}
	err := c.call(ctx, http.MethodPost, "kv/data/"+path, map[string]any{
		"data": data, "options": map[string]int{"cas": cas},
	}, &payload)
	if err != nil {
		return 0, err
	}
	if payload.Data.Version <= 0 {
		return 0, errors.New("authority: repository token write returned no version")
	}
	return payload.Data.Version, nil
}

// GetKV reads a KV v2 secret.
func (c *Client) GetKV(ctx context.Context, path string) (map[string]string, error) {
	data, _, err := c.GetKVVersion(ctx, path)
	return data, err
}

// GetKVVersion reads the current fields and generation of one KV v2 secret.
func (c *Client) GetKVVersion(ctx context.Context, path string) (map[string]string, int, error) {
	var payload struct {
		Data struct {
			Data     map[string]string `json:"data"`
			Metadata struct {
				Version int `json:"version"`
			} `json:"metadata"`
		} `json:"data"`
	}
	if err := c.call(ctx, http.MethodGet, "kv/data/"+path, nil, &payload); err != nil {
		return nil, 0, err
	}
	return payload.Data.Data, payload.Data.Metadata.Version, nil
}

// DestroyKVVersion permanently removes one superseded KV v2 generation. A
// missing version is already revoked and therefore succeeds on replay.
func (c *Client) DestroyKVVersion(ctx context.Context, path string, version int) error {
	err := c.call(ctx, http.MethodPost, "kv/destroy/"+path,
		map[string]any{"versions": []int{version}}, nil)
	if errors.Is(err, ErrPathNotFound) {
		return nil
	}
	return err
}

const (
	// TargetRole issues client certificates in the target URI namespace and
	// cannot mint server identities.
	TargetRole = "wepwawet-target"
	// APIRole issues the machine API server certificate.
	APIRole = "wepwawet-api"
	// RouteRole issues private HTTPS server certificates for deployment hosts.
	RouteRole = "wepwawet-route"
	// GrantClientRole and GrantServerRole split EKUs for the two leaves of one
	// workload grant. Neither role can mint the opposite side's identity.
	GrantClientRole = "wepwawet-grant-client"
	GrantServerRole = "wepwawet-grant-server"
	// SSHAgentMount and SSHAgentRole are the dedicated user-certificate signer.
	SSHAgentMount            = "ssh-agent-signer"
	SSHAgentRole             = "nostreka-infra-admin"
	SSHComputerUseRolePrefix = "nostreka-computer-use-"
	// SSHPersonalRolePrefix precedes the owner. Each person has a role whose
	// allowed users are exactly that person's approved source principals.
	SSHPersonalRolePrefix = "nostreka-personal-"
	// SSHHostMount and SSHHostRole issue short-lived certificates only for the
	// exact disposable host principals independently allowed by OpenBao.
	SSHHostMount          = "ssh-wepwawet-host-signer"
	SSHHostRole           = "wepwawet-disposable-hosts"
	SSHHostCertificateTTL = "168h"
)

// SignedSSHCertificate is the public result of signing an executor-owned key.
type SignedSSHCertificate struct {
	SignedKey string
	Serial    string
}

// SignSSHUserKey asks the dedicated SSH secrets engine role to sign one
// executor public key. The fixed principal and extensions are repeated here
// deliberately: a permissive role cannot widen a request Wepwawet never makes.
func (c *Client) SignSSHUserKey(ctx context.Context, publicKey, keyID, binding, owner, ttl string) (SignedSSHCertificate, error) {
	if strings.TrimSpace(publicKey) == "" || strings.TrimSpace(keyID) == "" {
		return SignedSSHCertificate{}, errors.New("authority: SSH public key and key id are required")
	}
	var payload struct {
		Data struct {
			SignedKey string `json:"signed_key"`
			Serial    string `json:"serial_number"`
		} `json:"data"`
	}
	role, principal := SSHAgentRole, "nostreka-infra-admin"
	extensions := map[string]string{"permit-pty": "", "permit-port-forwarding": ""}
	if binding == contract.BindingSSHComputerUse && contract.ValidIdent(owner) == nil {
		role, principal = SSHComputerUseRolePrefix+owner, SSHComputerUseRolePrefix+owner
		extensions = map[string]string{}
	} else if binding == contract.BindingSSHPersonal && contract.ValidIdent(owner) == nil {
		role, principal = SSHPersonalRolePrefix+owner, contract.PersonalSSHPrincipal(owner, keyID)
		extensions = map[string]string{"permit-pty": ""}
	} else if binding != "ssh-infra-admin" || owner != "" {
		return SignedSSHCertificate{}, errors.New("authority: unsupported SSH user certificate profile")
	}
	body := map[string]any{
		"public_key":       publicKey,
		"cert_type":        "user",
		"valid_principals": principal,
		"key_id":           keyID,
		"ttl":              ttl,
		"extensions":       extensions,
	}
	if err := c.call(ctx, http.MethodPost, SSHAgentMount+"/sign/"+role, body, &payload); err != nil {
		return SignedSSHCertificate{}, err
	}
	if payload.Data.SignedKey == "" || payload.Data.Serial == "" {
		return SignedSSHCertificate{}, errors.New("authority: SSH sign returned no certificate")
	}
	return SignedSSHCertificate{SignedKey: payload.Data.SignedKey, Serial: payload.Data.Serial}, nil
}

// SignSSHHostKey asks the dedicated disposable-host role for one host
// certificate. The role is the authority boundary; these checks keep
// Wepwawet's request equally narrow.
func (c *Client) SignSSHHostKey(ctx context.Context, publicKey, principal, ttl string) (SignedSSHCertificate, error) {
	label, ok := strings.CutSuffix(principal, "."+instance.Current().PrivateDomain)
	if strings.TrimSpace(publicKey) == "" || !strings.HasPrefix(strings.TrimSpace(publicKey), "ssh-ed25519 ") ||
		!ok || label == "" || strings.ContainsAny(label, ".,*?[]") {
		return SignedSSHCertificate{}, errors.New("authority: exact Ed25519 SSH host identity under private domain is required")
	}
	if ttl != SSHHostCertificateTTL {
		return SignedSSHCertificate{}, errors.New("authority: SSH host certificate lifetime is not allowed")
	}
	var payload struct {
		Data struct {
			SignedKey string `json:"signed_key"`
			Serial    string `json:"serial_number"`
		} `json:"data"`
	}
	body := map[string]any{
		"public_key":       publicKey,
		"cert_type":        "host",
		"valid_principals": principal,
		"key_id":           principal,
		"ttl":              ttl,
	}
	if err := c.call(ctx, http.MethodPost, SSHHostMount+"/sign/"+SSHHostRole, body, &payload); err != nil {
		return SignedSSHCertificate{}, err
	}
	if payload.Data.SignedKey == "" || payload.Data.Serial == "" {
		return SignedSSHCertificate{}, errors.New("authority: SSH host sign returned no certificate")
	}
	return SignedSSHCertificate{SignedKey: payload.Data.SignedKey, Serial: payload.Data.Serial}, nil
}

// SignedCertificate is a leaf signed by the Nostreka intermediate.
type SignedCertificate struct {
	Certificate string
	CAChain     []string
	Serial      string
	Expiration  int64
}

// GrantURI is the exact workload identity central authorizes for one side.
func GrantURI(grantID, side string) string {
	return instance.Current().GrantURI(grantID, side)
}

// GrantServerName is the stable DNS SAN the egress verifies in addition to the
// exact server URI SAN.
func GrantServerName(grantID string) string {
	return grantID + ".grant.wepwawet.internal"
}

func (c *Client) SignGrantClientCSR(ctx context.Context, csrPEM, grantID, ttl string) (SignedCertificate, error) {
	return c.signGrantCSR(ctx, GrantClientRole, csrPEM, grantID, "client", "", ttl)
}

func (c *Client) SignGrantServerCSR(ctx context.Context, csrPEM, grantID, dnsName, ttl string) (SignedCertificate, error) {
	if dnsName != GrantServerName(grantID) {
		return SignedCertificate{}, fmt.Errorf("authority: invalid grant server name")
	}
	return c.signGrantCSR(ctx, GrantServerRole, csrPEM, grantID, "server", dnsName, ttl)
}

func (c *Client) signGrantCSR(ctx context.Context, role, csrPEM, grantID, side, dnsName, ttl string) (SignedCertificate, error) {
	if !strings.HasPrefix(grantID, "sg-") || len(grantID) != 35 {
		return SignedCertificate{}, fmt.Errorf("authority: invalid workload grant id")
	}
	var payload struct {
		Data struct {
			Certificate string   `json:"certificate"`
			CAChain     []string `json:"ca_chain"`
			Serial      string   `json:"serial_number"`
			Expiration  int64    `json:"expiration"`
		} `json:"data"`
	}
	body := map[string]any{
		"csr": csrPEM, "uri_sans": GrantURI(grantID, side),
		"ttl": ttl, "format": "pem",
	}
	if dnsName != "" {
		body["alt_names"] = dnsName
	}
	if err := c.call(ctx, http.MethodPost, "pki_int/sign/"+role, body, &payload); err != nil {
		return SignedCertificate{}, err
	}
	if payload.Data.Certificate == "" || payload.Data.Serial == "" {
		return SignedCertificate{}, fmt.Errorf("authority: pki sign returned no certificate")
	}
	return SignedCertificate{Certificate: payload.Data.Certificate, CAChain: payload.Data.CAChain,
		Serial: payload.Data.Serial, Expiration: payload.Data.Expiration}, nil
}

// SignCSR submits a target CSR to OpenBao PKI. The private key never leaves
// the target. The URI SAN and a Common Name equal to the target ID travel
// here so OpenBao cert-auth can form a non-empty identity alias.
func (c *Client) SignCSR(ctx context.Context, csrPEM, uriSAN, ttl string) (SignedCertificate, error) {
	var payload struct {
		Data struct {
			Certificate string   `json:"certificate"`
			CAChain     []string `json:"ca_chain"`
			Serial      string   `json:"serial_number"`
			Expiration  int64    `json:"expiration"`
		} `json:"data"`
	}
	targetID, ok := identity.ParseURI(uriSAN)
	if !ok {
		return SignedCertificate{}, fmt.Errorf("authority: refuse to sign a target certificate without a valid URI SAN")
	}
	body := map[string]any{
		"csr":         csrPEM,
		"common_name": targetID,
		"uri_sans":    uriSAN,
		"ttl":         ttl,
		"format":      "pem",
	}
	if err := c.call(ctx, http.MethodPost, "pki_int/sign/"+TargetRole, body, &payload); err != nil {
		return SignedCertificate{}, err
	}
	if payload.Data.Certificate == "" || payload.Data.Serial == "" {
		return SignedCertificate{}, fmt.Errorf("authority: pki sign returned no certificate")
	}
	return SignedCertificate{
		Certificate: payload.Data.Certificate,
		CAChain:     payload.Data.CAChain,
		Serial:      payload.Data.Serial,
		Expiration:  payload.Data.Expiration,
	}, nil
}

// SignExecutorCSR submits a separately enrolled executor's CSR through the
// same constrained target PKI role. The role already scopes every issued leaf
// to the target URI namespace, and the executor URI is one path deeper, so no
// second role and no wider authority appears. The Common Name is value-free
// identity for logs and never authenticates anything.
func (c *Client) SignExecutorCSR(ctx context.Context, csrPEM, uriSAN, ttl string) (SignedCertificate, error) {
	var payload struct {
		Data struct {
			Certificate string   `json:"certificate"`
			CAChain     []string `json:"ca_chain"`
			Serial      string   `json:"serial_number"`
			Expiration  int64    `json:"expiration"`
		} `json:"data"`
	}
	targetID, executorID, ok := identity.ParseExecutorURI(uriSAN)
	if !ok {
		return SignedCertificate{}, fmt.Errorf("authority: refuse to sign an executor certificate without a valid URI SAN")
	}
	body := map[string]any{
		"csr":         csrPEM,
		"common_name": executorID + "@" + targetID,
		"uri_sans":    uriSAN,
		"ttl":         ttl,
		"format":      "pem",
		// The Common Name is value-free identity for logs. Keeping it out of
		// the subject alternative names leaves the leaf carrying exactly the
		// URI SAN the machine API authenticates and nothing else.
		"exclude_cn_from_sans": true,
	}
	if err := c.call(ctx, http.MethodPost, "pki_int/sign/"+TargetRole, body, &payload); err != nil {
		return SignedCertificate{}, err
	}
	if payload.Data.Certificate == "" || payload.Data.Serial == "" {
		return SignedCertificate{}, fmt.Errorf("authority: pki sign returned no certificate")
	}
	return SignedCertificate{
		Certificate: payload.Data.Certificate,
		CAChain:     payload.Data.CAChain,
		Serial:      payload.Data.Serial,
		Expiration:  payload.Data.Expiration,
	}, nil
}

// SignAPICSR submits a CSR for the machine API server certificate.
func (c *Client) SignAPICSR(ctx context.Context, csrPEM, commonName, ipSAN, ttl string) (SignedCertificate, error) {
	var payload struct {
		Data struct {
			Certificate string   `json:"certificate"`
			CAChain     []string `json:"ca_chain"`
			Serial      string   `json:"serial_number"`
			Expiration  int64    `json:"expiration"`
		} `json:"data"`
	}
	body := map[string]any{
		"csr":         csrPEM,
		"common_name": commonName,
		"ttl":         ttl,
		"format":      "pem",
	}
	if ipSAN != "" {
		body["ip_sans"] = ipSAN
	}
	if err := c.call(ctx, http.MethodPost, "pki_int/sign/"+APIRole, body, &payload); err != nil {
		return SignedCertificate{}, err
	}
	if payload.Data.Certificate == "" || payload.Data.Serial == "" {
		return SignedCertificate{}, fmt.Errorf("authority: pki sign returned no certificate")
	}
	return SignedCertificate{
		Certificate: payload.Data.Certificate,
		CAChain:     payload.Data.CAChain,
		Serial:      payload.Data.Serial,
		Expiration:  payload.Data.Expiration,
	}, nil
}

// SignRouteCSR submits a target-generated CSR for one private HTTPS hostname.
// The private key never leaves the target.
func (c *Client) SignRouteCSR(ctx context.Context, csrPEM, commonName, ttl string) (SignedCertificate, error) {
	var payload struct {
		Data struct {
			Certificate string   `json:"certificate"`
			CAChain     []string `json:"ca_chain"`
			Serial      string   `json:"serial_number"`
			Expiration  int64    `json:"expiration"`
		} `json:"data"`
	}
	body := map[string]any{
		"csr":         csrPEM,
		"common_name": commonName,
		"alt_names":   commonName,
		"ttl":         ttl,
		"format":      "pem",
	}
	if err := c.call(ctx, http.MethodPost, "pki_int/sign/"+RouteRole, body, &payload); err != nil {
		return SignedCertificate{}, err
	}
	if payload.Data.Certificate == "" || payload.Data.Serial == "" {
		return SignedCertificate{}, fmt.Errorf("authority: pki sign returned no certificate")
	}
	return SignedCertificate{
		Certificate: payload.Data.Certificate,
		CAChain:     payload.Data.CAChain,
		Serial:      payload.Data.Serial,
		Expiration:  payload.Data.Expiration,
	}, nil
}

// SealStatus is the authority's value-free public identity and seal state.
type SealStatus struct {
	Type        string `json:"type"`
	Initialized bool   `json:"initialized"`
	Sealed      bool   `json:"sealed"`
	Version     string `json:"version"`
	ClusterName string `json:"cluster_name"`
	ClusterID   string `json:"cluster_id"`
}

// SealStatus reads the unauthenticated seal status of the authority.
func (c *Client) SealStatus(ctx context.Context) (SealStatus, error) {
	var status SealStatus
	err := c.request(ctx, http.MethodGet, "sys/seal-status", nil, "", &status)
	return status, err
}

// RaftServer is one member of the authority's Raft configuration.
type RaftServer struct {
	NodeID string `json:"node_id"`
	Voter  bool   `json:"voter"`
	Leader bool   `json:"leader"`
}

// RaftServers reads the authority's current Raft membership.
func (c *Client) RaftServers(ctx context.Context) ([]RaftServer, error) {
	var payload struct {
		Data struct {
			Config struct {
				Servers []RaftServer `json:"servers"`
			} `json:"config"`
		} `json:"data"`
	}
	if err := c.call(ctx, http.MethodGet, "sys/storage/raft/configuration", nil, &payload); err != nil {
		return nil, err
	}
	return payload.Data.Config.Servers, nil
}

// PKIRole reads one pki_int role's value-free configuration.
func (c *Client) PKIRole(ctx context.Context, name string) (map[string]any, error) {
	var payload struct {
		Data map[string]any `json:"data"`
	}
	if err := c.call(ctx, http.MethodGet, "pki_int/roles/"+name, nil, &payload); err != nil {
		return nil, err
	}
	return payload.Data, nil
}

// ACLPolicy reads the complete body of a named ACL policy so the platform
// can compare it against the compiled contract. Policy text is value-free.
func (c *Client) ACLPolicy(ctx context.Context, name string) (string, error) {
	var payload struct {
		Data struct {
			Policy string `json:"policy"`
		} `json:"data"`
	}
	if err := c.call(ctx, http.MethodGet, "sys/policies/acl/"+name, nil, &payload); err != nil {
		return "", err
	}
	return payload.Data.Policy, nil
}

// AppRole reads one AppRole's value-free configuration. Only the role's
// configuration endpoint is read, never its credentials.
func (c *Client) AppRole(ctx context.Context, name string) (map[string]any, error) {
	var payload struct {
		Data map[string]any `json:"data"`
	}
	if err := c.call(ctx, http.MethodGet, "auth/approle/role/"+name, nil, &payload); err != nil {
		return nil, err
	}
	return payload.Data, nil
}

// ProbeValueAuthority proves the Wepwawet KV subtree is mounted and reachable
// under the current policy without reading any stored value: a reserved path
// that never holds data must answer not-found rather than forbidden.
func (c *Client) ProbeValueAuthority(ctx context.Context) error {
	err := c.call(ctx, http.MethodGet, "kv/data/wepwawet/platform/reachability-probe", nil, nil)
	if IsNotFound(err) {
		return nil
	}
	if err == nil {
		return errors.New("authority: the reserved platform probe path must stay empty")
	}
	return err
}

// IssuingCAPEM returns the current pki_int issuer certificate in PEM form.
// That public CA is what OpenBao cert-auth roles need to verify target
// client certificates. It is not a private key.
func (c *Client) IssuingCAPEM(ctx context.Context) (string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.Address+"/v1/pki_int/ca/pem", nil)
	if err != nil {
		return "", err
	}
	token, err := c.login(ctx)
	if err != nil {
		return "", err
	}
	req.Header.Set("X-Vault-Token", token)
	response, err := c.HTTP.Do(req)
	if err != nil {
		return "", err
	}
	defer response.Body.Close()
	if response.StatusCode >= 300 {
		return "", fmt.Errorf("authority: GET pki_int/ca/pem returned HTTP %d", response.StatusCode)
	}
	raw, err := io.ReadAll(response.Body)
	if err != nil {
		return "", err
	}
	pem := string(raw)
	if !strings.Contains(pem, "BEGIN CERTIFICATE") {
		return "", errors.New("authority: pki_int/ca/pem did not return a PEM certificate")
	}
	return pem, nil
}

// CAChainPEM returns the intermediate plus root PEM used to verify targets.
func (c *Client) CAChainPEM(ctx context.Context) (string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.Address+"/v1/pki_int/ca_chain", nil)
	if err != nil {
		return "", err
	}
	token, err := c.login(ctx)
	if err != nil {
		return "", err
	}
	req.Header.Set("X-Vault-Token", token)
	response, err := c.HTTP.Do(req)
	if err != nil {
		return "", err
	}
	defer response.Body.Close()
	if response.StatusCode >= 300 {
		return "", fmt.Errorf("authority: GET pki_int/ca_chain returned HTTP %d", response.StatusCode)
	}
	raw, err := io.ReadAll(response.Body)
	if err != nil {
		return "", err
	}
	return string(raw), nil
}

func (c *Client) login(ctx context.Context) (string, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.token != "" && time.Now().Before(c.expires) {
		return c.token, nil
	}
	var payload struct {
		Auth struct {
			ClientToken   string `json:"client_token"`
			LeaseDuration int    `json:"lease_duration"`
		} `json:"auth"`
	}
	body := map[string]string{"role_id": c.RoleID, "secret_id": c.SecretID}
	if err := c.request(ctx, http.MethodPost, "auth/approle/login", body, "", &payload); err != nil {
		return "", err
	}
	if payload.Auth.ClientToken == "" {
		return "", fmt.Errorf("authority: approle login returned no token")
	}
	c.token = payload.Auth.ClientToken
	lease := time.Duration(payload.Auth.LeaseDuration) * time.Second
	c.expires = time.Now().Add(lease - lease/10)
	return c.token, nil
}

func (c *Client) call(ctx context.Context, method, path string, body, out any) error {
	token, err := c.login(ctx)
	if err != nil {
		return err
	}
	return c.request(ctx, method, path, body, token, out)
}

func (c *Client) request(ctx context.Context, method, path string, body any, token string, out any) error {
	var reader *bytes.Reader
	if body != nil {
		encoded, err := json.Marshal(body)
		if err != nil {
			return err
		}
		reader = bytes.NewReader(encoded)
	} else {
		reader = bytes.NewReader(nil)
	}
	request, err := http.NewRequestWithContext(ctx, method, c.Address+"/v1/"+path, reader)
	if err != nil {
		return err
	}
	request.Header.Set("Accept", "application/json")
	if body != nil {
		request.Header.Set("Content-Type", "application/json")
	}
	if token != "" {
		request.Header.Set("X-Vault-Token", token)
	}
	response, err := c.HTTP.Do(request)
	if err != nil {
		return err
	}
	defer response.Body.Close()
	if response.StatusCode == http.StatusNotFound {
		return fmt.Errorf("%w: %s", ErrPathNotFound, path)
	}
	if response.StatusCode == http.StatusForbidden {
		return fmt.Errorf("%w: %s", ErrPathForbidden, path)
	}
	if response.StatusCode >= 300 {
		return fmt.Errorf("authority: %s %s returned HTTP %d", method, path, response.StatusCode)
	}
	if out == nil {
		return nil
	}
	return json.NewDecoder(response.Body).Decode(out)
}
