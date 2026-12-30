package target

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net/http"
	"net/url"
	"sync"
	"time"

	"github.com/nostreka/wepwawet/internal/certfile"
	"github.com/nostreka/wepwawet/internal/identity"
)

// Identity is the target mTLS client certificate, hot-reloaded for new handshakes.
type Identity struct {
	mu    sync.RWMutex
	cert  tls.Certificate
	files Files
	// targetID is the machine; executorID names the separately enrolled
	// execution boundary beneath it, empty for the system executor. Renewal
	// asks for exactly the identity the loaded certificate already carries.
	targetID   string
	executorID string
	now        func() time.Time
	window     time.Duration
}

// LoadIdentity reads the enrolled client key pair.
func LoadIdentity(files Files, window time.Duration) (*Identity, error) {
	cert, err := certfile.LoadPair(files.Cert, files.Key)
	if err != nil {
		return nil, err
	}
	if len(cert.Certificate) == 0 {
		return nil, fmt.Errorf("target identity has no certificate")
	}
	parsed, err := x509.ParseCertificate(cert.Certificate[0])
	if err != nil {
		return nil, err
	}
	id, executorID, err := identity.CallerFromCertificate(parsed)
	if err != nil {
		return nil, err
	}
	if window <= 0 {
		window = certfile.DefaultWindow
	}
	return &Identity{
		cert:       cert,
		files:      files,
		targetID:   id,
		executorID: executorID,
		now:        time.Now,
		window:     window,
	}, nil
}

// GetClientCertificate serves the current client leaf on new handshakes.
func (id *Identity) GetClientCertificate(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
	id.mu.RLock()
	defer id.mu.RUnlock()
	cert := id.cert
	return &cert, nil
}

// Boundary returns the authenticated identity already proven by the loaded
// certificate. Executors use it only to label their own constrained requests.
func (id *Identity) Boundary() (targetID, executorID string) {
	id.mu.RLock()
	defer id.mu.RUnlock()
	return id.targetID, id.executorID
}

// Renew replaces the client identity over an already-authenticated connection.
// The new private key is generated locally and never sent. A failed issuance
// leaves the previous pair in place.
func (id *Identity) Renew(ctx context.Context, client *http.Client, api string) (renewed bool, err error) {
	return id.renew(ctx, client, api, false)
}

// ForceRenew issues a replacement even outside the window.
func (id *Identity) ForceRenew(ctx context.Context, client *http.Client, api string) (renewed bool, err error) {
	return id.renew(ctx, client, api, true)
}

func (id *Identity) renew(ctx context.Context, client *http.Client, api string, force bool) (renewed bool, err error) {
	id.mu.RLock()
	current := id.cert
	targetID, executorID := id.targetID, id.executorID
	id.mu.RUnlock()
	if len(current.Certificate) == 0 {
		return false, fmt.Errorf("target identity has no certificate")
	}
	parsed, err := x509.ParseCertificate(current.Certificate[0])
	if err != nil {
		return false, err
	}
	now := time.Now()
	if id.now != nil {
		now = id.now()
	}
	if !force && !certfile.NeedsRenew(parsed, now, id.window) {
		return false, nil
	}
	csrPEM, keyPEM, err := renewalCSR(targetID, executorID)
	if err != nil {
		return false, err
	}
	body, err := json.Marshal(map[string]string{"csr": csrPEM})
	if err != nil {
		return false, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, api+"/api/v1/renew", bytes.NewReader(body))
	if err != nil {
		return false, err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return false, err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		return false, fmt.Errorf("renew: HTTP %d", resp.StatusCode)
	}
	var out EnrollResponse
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return false, err
	}
	if out.Certificate == "" {
		return false, fmt.Errorf("renew returned no certificate")
	}
	certPEM := certfile.BundlePEM(out.Certificate, out.CAChain)
	loaded, err := tls.X509KeyPair([]byte(certPEM), []byte(keyPEM))
	if err != nil {
		return false, err
	}
	newLeaf, err := x509.ParseCertificate(loaded.Certificate[0])
	if err != nil {
		return false, err
	}
	if newLeaf.NotAfter.Before(parsed.NotAfter) {
		return false, fmt.Errorf("authority returned a leaf that does not extend remaining life")
	}
	gotTarget, gotExecutor, err := identity.CallerFromCertificate(newLeaf)
	if err != nil || gotTarget != targetID || gotExecutor != executorID {
		return false, fmt.Errorf("renewed certificate is not for this execution boundary")
	}
	if err := certfile.AtomicReplace(id.files.Cert, id.files.Key, certPEM, keyPEM); err != nil {
		return false, err
	}
	id.mu.Lock()
	id.cert = loaded
	id.mu.Unlock()
	closeIdle(client)
	return true, nil
}

func closeIdle(client *http.Client) {
	if client == nil {
		return
	}
	if tr, ok := client.Transport.(*http.Transport); ok {
		tr.CloseIdleConnections()
	}
}

func renewalCSR(targetID, executorID string) (csrPEM, keyPEM string, err error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return "", "", err
	}
	der, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return "", "", err
	}
	commonName, uri := targetID, identity.URL(targetID)
	if executorID != "" {
		commonName, uri = executorID+"@"+targetID, identity.ExecutorURL(targetID, executorID)
	}
	csrDER, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject: pkix.Name{CommonName: commonName},
		URIs:    []*url.URL{uri},
	}, key)
	if err != nil {
		return "", "", err
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csrDER})),
		string(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der})),
		nil
}
