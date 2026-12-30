package authority

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

// LeaseCreds is one dynamic database lease. Callers must not log Username or Password.
type LeaseCreds struct {
	Username      string
	Password      string
	LeaseID       string
	LeaseDuration time.Duration
}

// StaticCreds is the current value of one durable issued credential. It has no
// lease: OpenBao owns the underlying role and replaces its password in place,
// so a rotation invalidates the previous value immediately. Callers must not
// log Username or Password.
type StaticCreds struct {
	Username    string
	Password    string
	LastRotated time.Time
}

// PutACLPolicy writes one OpenBao ACL policy. The document is value-free paths.
func (c *Client) PutACLPolicy(ctx context.Context, name, policy string) error {
	return c.call(ctx, http.MethodPut, "sys/policies/acl/"+name, map[string]any{"policy": policy}, nil)
}

// PutCertAuthRole binds a target URI SAN to the policy that covers only that
// target's active issuer and lease paths. OpenBao requires the PEM CA used
// to verify the client certificate on every write; an empty certificate is
// refused here so the authority is never asked to parse nothing.
func (c *Client) PutCertAuthRole(ctx context.Context, name, uriSAN string, policies []string, certificate string) error {
	if !strings.Contains(certificate, "BEGIN CERTIFICATE") {
		return errors.New("authority: cert-auth role requires a PEM CA certificate")
	}
	return c.call(ctx, http.MethodPost, "auth/cert/certs/"+name, map[string]any{
		"certificate":      certificate,
		"allowed_uri_sans": uriSAN,
		"token_policies":   policies,
		"token_period":     "1h",
		"token_type":       "service",
	}, nil)
}

// TargetIssuerPolicy is the OpenBao ACL covering only the supplied paths, plus
// lease renew and revoke. Paths are already deterministic adapter names.
func TargetIssuerPolicy(paths []string) string {
	uniq := append([]string(nil), paths...)
	sort.Strings(uniq)
	var b strings.Builder
	for _, path := range uniq {
		if path == "" {
			continue
		}
		if strings.HasPrefix(path, "sys/leases/") {
			fmt.Fprintf(&b, "path %q { capabilities = [\"update\"] }\n", path)
			continue
		}
		// A static role is withdrawn when its import retires, so the target
		// needs delete on exactly that path and nowhere else.
		if strings.HasPrefix(path, "database/static-roles/") ||
			strings.HasPrefix(path, "database/roles/") ||
			strings.HasPrefix(path, "database/config/") {
			fmt.Fprintf(&b, "path %q { capabilities = [\"create\", \"update\", \"read\", \"delete\"] }\n", path)
			continue
		}
		fmt.Fprintf(&b, "path %q { capabilities = [\"create\", \"update\", \"read\"] }\n", path)
	}
	return b.String()
}

// CertClient authenticates to OpenBao with a target certificate.
type CertClient struct {
	Address string
	HTTP    *http.Client

	mu        sync.Mutex
	tokenFile string
	loaded    bool
	persisted bool
	token     string
	renewAt   time.Time
}

// NewCertClient presents tlsCfg's certificate to OpenBao and keeps the lease
// parent token in tokenFile across daemon restarts. tokenFile is required.
func NewCertClient(address string, tlsCfg *tls.Config, tokenFile string) *CertClient {
	transport := &http.Transport{TLSClientConfig: tlsCfg}
	return &CertClient{
		Address:   strings.TrimRight(address, "/"),
		HTTP:      &http.Client{Timeout: 30 * time.Second, Transport: transport},
		tokenFile: tokenFile,
	}
}

// ConfigureConnection writes the OpenBao database connection. password exists
// only for this call; OpenBao then owns and rotates it.
func (c *CertClient) ConfigureConnection(ctx context.Context, name, connURL, username, password string, roles []string) error {
	body := map[string]any{
		"plugin_name":       "postgresql-database-plugin",
		"connection_url":    connURL,
		"username":          username,
		"password":          password,
		"allowed_roles":     roles,
		"verify_connection": false,
	}
	return c.call(ctx, http.MethodPost, "database/config/"+name, body, nil)
}

// RotateRoot asks OpenBao to replace the management password so the plaintext
// used for the handoff is no longer valid.
func (c *CertClient) RotateRoot(ctx context.Context, name string) error {
	return c.call(ctx, http.MethodPost, "database/rotate-root/"+name, nil, nil)
}

// ResetConnection closes OpenBao's pooled database sessions. The next
// database operation authenticates again with the role's current PostgreSQL
// attributes rather than reusing a session opened before they changed.
func (c *CertClient) ResetConnection(ctx context.Context, name string) error {
	return c.call(ctx, http.MethodPost, "database/reset/"+name, nil, nil)
}

// WriteRole creates or replaces one dynamic database role.
func (c *CertClient) WriteRole(ctx context.Context, name, connection string, creation, revocation []string, ttl, maxTTL string) error {
	return c.call(ctx, http.MethodPost, "database/roles/"+name, map[string]any{
		"db_name":               connection,
		"creation_statements":   creation,
		"revocation_statements": revocation,
		"default_ttl":           ttl,
		"max_ttl":               maxTTL,
	}, nil)
}

// WriteStaticRole configures OpenBao to issue the password for a durable login.
// Wepwawet schedules rotation together with delivery to the consumer.
func (c *CertClient) WriteStaticRole(ctx context.Context, name, connection, username string) error {
	// OpenBao requires a positive period and has no switch to disable its own
	// scheduler. Use its longest representable period so it cannot preempt
	// Wepwawet's operational rotation schedule.
	const providerRotationPeriod = int64(time.Duration(math.MaxInt64) / time.Second)
	return c.call(ctx, http.MethodPost, "database/static-roles/"+name, map[string]any{
		"db_name":         connection,
		"username":        username,
		"rotation_period": providerRotationPeriod,
	}, nil)
}

// ReadStaticCreds returns a static role's current username and password.
func (c *CertClient) ReadStaticCreds(ctx context.Context, name string) (StaticCreds, error) {
	var payload struct {
		Data struct {
			Username    string    `json:"username"`
			Password    string    `json:"password"`
			LastRotated time.Time `json:"last_vault_rotation"`
		} `json:"data"`
	}
	if err := c.call(ctx, http.MethodGet, "database/static-creds/"+name, nil, &payload); err != nil {
		return StaticCreds{}, err
	}
	if payload.Data.Username == "" || payload.Data.Password == "" || payload.Data.LastRotated.IsZero() {
		return StaticCreds{}, fmt.Errorf("authority: static role returned an incomplete credential")
	}
	return StaticCreds(payload.Data), nil
}

// DeleteStaticRole withdraws OpenBao's ownership of the durable credential.
// Repeating it on an absent role succeeds.
func (c *CertClient) DeleteStaticRole(ctx context.Context, name string) error {
	return c.deleteIfPresent(ctx, "database/static-roles/"+name)
}

// ReadCreds issues one lease for a dynamic role.
func (c *CertClient) ReadCreds(ctx context.Context, role string) (LeaseCreds, error) {
	var payload struct {
		LeaseID       string `json:"lease_id"`
		LeaseDuration int    `json:"lease_duration"`
		Data          struct {
			Username string `json:"username"`
			Password string `json:"password"`
		} `json:"data"`
	}
	if err := c.call(ctx, http.MethodGet, "database/creds/"+role, nil, &payload); err != nil {
		return LeaseCreds{}, err
	}
	if payload.Data.Username == "" || payload.Data.Password == "" || payload.LeaseID == "" {
		return LeaseCreds{}, fmt.Errorf("authority: database creds returned no lease")
	}
	return LeaseCreds{
		Username:      payload.Data.Username,
		Password:      payload.Data.Password,
		LeaseID:       payload.LeaseID,
		LeaseDuration: time.Duration(payload.LeaseDuration) * time.Second,
	}, nil
}

// RenewLease extends an existing OpenBao lease. An unreachable authority is
// returned as an error for the caller to log; it is not a reason to stop the unit.
func (c *CertClient) RenewLease(ctx context.Context, leaseID string) error {
	token, err := c.login(ctx)
	if err != nil {
		return err
	}
	status, reason, err := c.probe(ctx, http.MethodPut, "sys/leases/renew/"+leaseID, token)
	switch {
	case err != nil:
		return err
	case status < 300:
		return nil
	case status == http.StatusBadRequest && unknownLeaseResponse(reason):
		return ErrLeaseUnknown
	case status == http.StatusBadRequest && expiredLeaseResponse(reason):
		return ErrLeaseExpired
	case status == http.StatusBadRequest:
		return ErrLeaseRenewalRejected
	default:
		return fmt.Errorf("authority: renewing a database lease returned HTTP %d", status)
	}
}

// ErrLeaseUnknown reports a lease identity the authority does not hold, which
// is the only reason a revocation may be treated as already done.
var ErrLeaseUnknown = errors.New("authority: lease is not held")

// ErrLeaseExpired reports a lease OpenBao still holds but can no longer renew
// because its maximum lifetime elapsed and an earlier revocation failed. The
// target must finish that revocation before forgetting the durable lease id.
var ErrLeaseExpired = errors.New("authority: lease expired with revocation pending")

// ErrLeaseRenewalRejected reports a lease OpenBao still holds but has
// definitively refused to extend. The current credential remains usable until
// its lease expires, so the target must retain it while asking the control
// plane for an ordinary replacement handoff.
var ErrLeaseRenewalRejected = errors.New("authority: renewing a database lease was rejected")

// ErrLeaseRevocationRejected reports a lease OpenBao still holds after its
// database revocation statements failed. The target may retry it through its
// bounded database recovery path without treating unrelated authority errors
// as permission failures.
var ErrLeaseRevocationRejected = errors.New("authority: revoking a database lease was rejected")

// unknownLeaseResponse accepts only the two complete OpenBao error messages
// that mean the requested lease identity is absent. Substring matching is not
// sufficient: an unrelated failed revocation may mention another object that
// was not found and must remain durable retry state.
func unknownLeaseResponse(reason string) bool {
	var response struct {
		Errors []string `json:"errors"`
	}
	if json.Unmarshal([]byte(reason), &response) != nil || len(response.Errors) != 1 {
		return false
	}
	switch response.Errors[0] {
	case "invalid lease ID", "requested lease was not found":
		return true
	default:
		return false
	}
}

func expiredLeaseResponse(reason string) bool {
	var response struct {
		Errors []string `json:"errors"`
	}
	return json.Unmarshal([]byte(reason), &response) == nil && len(response.Errors) == 1 &&
		response.Errors[0] == "lease is expired and has failed previous revocation attempts"
}

// RevokeLease revokes one OpenBao lease. An exactly unknown lease is reported
// distinctly so the target can restore any interrupted management-session
// cleanup before treating the credential as gone.
func (c *CertClient) RevokeLease(ctx context.Context, leaseID string) error {
	token, err := c.login(ctx)
	if err != nil {
		return err
	}
	status, reason, err := c.probe(ctx, http.MethodPut, "sys/leases/revoke/"+leaseID, token)
	switch {
	case err != nil:
		return err
	case status < 300:
		return nil
	case status == http.StatusBadRequest && unknownLeaseResponse(reason):
		return ErrLeaseUnknown
	case status == http.StatusBadRequest:
		// The reason is not carried into the error: a revocation rejection can
		// echo the statement that failed, and this text is journalled.
		return ErrLeaseRevocationRejected
	default:
		return fmt.Errorf("authority: revoking a database lease returned HTTP %d", status)
	}
}

// probe performs one request and returns its status together with a bounded,
// caller-inspected reason. It exists so revocation can tell an unknown lease
// from a failed statement without putting either into an error message.
func (c *CertClient) probe(ctx context.Context, method, path, token string) (int, string, error) {
	request, err := http.NewRequestWithContext(ctx, method, c.Address+"/v1/"+path, bytes.NewReader(nil))
	if err != nil {
		return 0, "", err
	}
	request.Header.Set("Accept", "application/json")
	request.Header.Set("X-Vault-Token", token)
	response, err := c.HTTP.Do(request)
	if err != nil {
		return 0, "", err
	}
	defer response.Body.Close()
	if response.StatusCode < 300 {
		return response.StatusCode, "", nil
	}
	body, err := io.ReadAll(io.LimitReader(response.Body, 4<<10))
	if err != nil {
		return response.StatusCode, "", nil
	}
	return response.StatusCode, string(body), nil
}

// DeleteRole withdraws one dynamic database role. Repeating it on a role the
// authority no longer holds succeeds, so a redelivered purge converges.
func (c *CertClient) DeleteRole(ctx context.Context, name string) error {
	return c.deleteIfPresent(ctx, "database/roles/"+name)
}

// DeleteConnection withdraws one database connection together with the
// management credential the authority held for it.
func (c *CertClient) DeleteConnection(ctx context.Context, name string) error {
	return c.deleteIfPresent(ctx, "database/config/"+name)
}

func (c *CertClient) deleteIfPresent(ctx context.Context, path string) error {
	err := c.call(ctx, http.MethodDelete, path, nil, nil)
	if errors.Is(err, ErrPathNotFound) {
		return nil
	}
	return err
}

func (c *CertClient) call(ctx context.Context, method, path string, body, out any) error {
	token, err := c.login(ctx)
	if err != nil {
		return err
	}
	return c.request(ctx, method, path, body, token, out)
}

// RenewParent uses the same mutex and renewal deadline as foreground requests.
// It never touches an individual database lease.
func (c *CertClient) RenewParent(ctx context.Context) error {
	_, err := c.login(ctx)
	return err
}

func (c *CertClient) login(ctx context.Context) (string, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.loaded {
		if err := c.loadToken(); err != nil {
			return "", err
		}
		c.loaded = true
	}
	if c.token != "" && time.Now().Before(c.renewAt) {
		return c.persistToken()
	}
	if c.token != "" {
		var renewed certAuthPayload
		err := c.request(ctx, http.MethodPost, "auth/token/renew-self", nil, c.token, &renewed)
		if err == nil {
			if renewed.Auth.ClientToken != "" && renewed.Auth.ClientToken != c.token {
				c.token = renewed.Auth.ClientToken
				c.persisted = false
			}
			c.scheduleTokenRenewal(renewed.Auth.LeaseDuration)
			return c.persistToken()
		}
		// A network/server failure says nothing about token validity. Keep the
		// parent, even after its estimated TTL, and retry renewal next time.
		if !errors.Is(err, ErrPathForbidden) {
			return "", err
		}
		c.token = ""
		c.renewAt = time.Time{}
		c.persisted = false
	}
	var payload certAuthPayload
	if err := c.request(ctx, http.MethodPost, "auth/cert/login", map[string]any{}, "", &payload); err != nil {
		return "", err
	}
	if payload.Auth.ClientToken == "" {
		return "", fmt.Errorf("authority: cert login returned no token")
	}
	c.token = payload.Auth.ClientToken
	c.persisted = false
	c.scheduleTokenRenewal(payload.Auth.LeaseDuration)
	return c.persistToken()
}

// Only the token and authority address are durable. A restored token must be
// renewed before use, so neither stale deadlines nor a changed clock can make
// us issue credentials beneath an unchecked parent.
type certTokenState struct {
	Address string `json:"address"`
	Token   string `json:"token"`
}

func (c *CertClient) loadToken() error {
	if c.tokenFile == "" {
		return errors.New("authority: token file is required")
	}
	info, err := os.Lstat(c.tokenFile)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("authority: inspecting token file: %w", err)
	}
	if !info.Mode().IsRegular() || info.Mode().Perm() != 0600 {
		return errors.New("authority: token file must be a regular file with mode 0600")
	}
	data, err := os.ReadFile(c.tokenFile)
	if err != nil {
		return fmt.Errorf("authority: reading token file: %w", err)
	}
	var state certTokenState
	if json.Unmarshal(data, &state) != nil || state.Token == "" || state.Address != c.Address {
		return errors.New("authority: invalid token file or authority address mismatch")
	}
	c.token = state.Token
	c.persisted = true
	return nil
}

// Never return a newly issued token until its file is durable. If writing fails,
// retain it in memory and retry the write on the next call instead of logging in
// again or silently issuing credentials with an unpersisted parent.
func (c *CertClient) persistToken() (string, error) {
	if c.persisted {
		return c.token, nil
	}
	dir := filepath.Dir(c.tokenFile)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return "", fmt.Errorf("authority: creating token directory: %w", err)
	}
	file, err := os.CreateTemp(dir, ".token-*")
	if err != nil {
		return "", fmt.Errorf("authority: creating token file: %w", err)
	}
	defer os.Remove(file.Name())
	defer file.Close()
	if err := json.NewEncoder(file).Encode(certTokenState{Address: c.Address, Token: c.token}); err != nil {
		return "", fmt.Errorf("authority: encoding token file: %w", err)
	}
	if err := file.Sync(); err != nil {
		return "", fmt.Errorf("authority: syncing token file: %w", err)
	}
	if err := file.Close(); err != nil {
		return "", fmt.Errorf("authority: closing token file: %w", err)
	}
	if err := os.Rename(file.Name(), c.tokenFile); err != nil {
		return "", fmt.Errorf("authority: replacing token file: %w", err)
	}
	parent, err := os.Open(dir)
	if err != nil {
		return "", fmt.Errorf("authority: opening token directory: %w", err)
	}
	defer parent.Close()
	if err := parent.Sync(); err != nil {
		return "", fmt.Errorf("authority: syncing token directory: %w", err)
	}
	c.persisted = true
	return c.token, nil
}

type certAuthPayload struct {
	Auth struct {
		ClientToken   string `json:"client_token"`
		LeaseDuration int    `json:"lease_duration"`
	} `json:"auth"`
}

func (c *CertClient) scheduleTokenRenewal(seconds int) {
	lease := time.Duration(seconds) * time.Second
	if lease <= 0 {
		lease = time.Hour
	}
	now := time.Now()
	c.renewAt = now.Add(lease - lease/10)
}

func (c *CertClient) request(ctx context.Context, method, path string, body any, token string, out any) error {
	client := Client{Address: c.Address, HTTP: c.HTTP}
	return client.request(ctx, method, path, body, token, out)
}
