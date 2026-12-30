package target

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"testing"
	"time"

	"github.com/nostreka/wepwawet/internal/certfile"
	"github.com/nostreka/wepwawet/internal/identity"
)

func writeClientPair(t *testing.T, dir, targetID string, notAfter time.Time) Files {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(3),
		Subject:      pkix.Name{CommonName: targetID},
		URIs:         []*url.URL{identity.URL(targetID)},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     notAfter,
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	files := StateFiles(dir)
	if err := os.MkdirAll(files.Dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(files.Cert, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(files.Key, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}), 0o600); err != nil {
		t.Fatal(err)
	}
	return files
}

func signClientCSR(t *testing.T, csrPEM string, targetID string, notAfter time.Time) string {
	t.Helper()
	block, _ := pem.Decode([]byte(csrPEM))
	csr, err := x509.ParseCertificateRequest(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(9),
		Subject:      pkix.Name{CommonName: targetID},
		URIs:         []*url.URL{identity.URL(targetID)},
		NotBefore:    time.Now().Add(-time.Minute),
		NotAfter:     notAfter,
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, csr.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

// Catches: renewal writing a new private key before the authority has signed,
// so a failed HTTP call leaves the target unable to authenticate.
func TestIdentityRenewKeepsOldKeyOnHTTPFailure(t *testing.T) {
	dir := t.TempDir()
	files := writeClientPair(t, dir, "alder", time.Now().Add(time.Hour))
	oldKey, err := os.ReadFile(files.Key)
	if err != nil {
		t.Fatal(err)
	}
	id, err := LoadIdentity(files, 24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "no", http.StatusBadGateway)
	}))
	defer srv.Close()
	if _, err := id.Renew(context.Background(), srv.Client(), srv.URL); err == nil {
		t.Fatal("failed renew was treated as success")
	}
	got, err := os.ReadFile(files.Key)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != string(oldKey) {
		t.Fatal("live key was replaced after a failed renew")
	}
}

// Catches: a still-fresh client identity being reissued on every poll, which
// would rotate target identity in a loop.
func TestIdentityRenewNoopsOutsideWindow(t *testing.T) {
	dir := t.TempDir()
	files := writeClientPair(t, dir, "alder", time.Now().Add(30*24*time.Hour))
	id, err := LoadIdentity(files, certfile.DefaultWindow)
	if err != nil {
		t.Fatal(err)
	}
	called := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		called++
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()
	renewed, err := id.Renew(context.Background(), srv.Client(), srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	if renewed || called != 0 {
		t.Fatalf("fresh identity hit the API renewed=%v called=%d", renewed, called)
	}
}

// Catches: a successful renew leaving GetClientCertificate on the previous
// keypair so new handshakes keep presenting the near-expiry leaf.
func TestIdentityRenewReplacesPair(t *testing.T) {
	dir := t.TempDir()
	files := writeClientPair(t, dir, "alder", time.Now().Add(time.Hour))
	id, err := LoadIdentity(files, 24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			CSR string `json:"csr"`
		}
		json.NewDecoder(r.Body).Decode(&req)
		cert := signClientCSR(t, req.CSR, "alder", time.Now().Add(30*24*time.Hour))
		json.NewEncoder(w).Encode(EnrollResponse{Certificate: cert, Serial: "9", NotAfter: time.Now().Add(30 * 24 * time.Hour).Format(time.RFC3339)})
	}))
	defer srv.Close()
	renewed, err := id.Renew(context.Background(), srv.Client(), srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	if !renewed {
		t.Fatal("near-expiry identity was not renewed")
	}
	got, err := id.GetClientCertificate(&tls.CertificateRequestInfo{})
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := x509.ParseCertificate(got.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	if parsed.SerialNumber.Text(10) != "9" {
		t.Fatalf("GetClientCertificate serial=%s", parsed.SerialNumber)
	}
}

// Catches: WEPWAWET_CERT_RENEW_ONCE being a no-op because ForceRenew still
// honors the window on a fresh 30-day identity.
func TestIdentityForceRenewOutsideWindow(t *testing.T) {
	dir := t.TempDir()
	files := writeClientPair(t, dir, "alder", time.Now().Add(30*24*time.Hour))
	id, err := LoadIdentity(files, certfile.DefaultWindow)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			CSR string `json:"csr"`
		}
		json.NewDecoder(r.Body).Decode(&req)
		cert := signClientCSR(t, req.CSR, "alder", time.Now().Add(31*24*time.Hour))
		json.NewEncoder(w).Encode(EnrollResponse{Certificate: cert, Serial: "9", NotAfter: time.Now().Add(31 * 24 * time.Hour).Format(time.RFC3339)})
	}))
	defer srv.Close()
	renewed, err := id.ForceRenew(context.Background(), srv.Client(), srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	if !renewed {
		t.Fatal("force renew skipped a fresh identity")
	}
}

func signClientChain(t *testing.T, csrPEM, targetID string, notAfter time.Time) (leafPEM string, chain []string) {
	t.Helper()
	block, _ := pem.Decode([]byte(csrPEM))
	csr, err := x509.ParseCertificateRequest(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	rootKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	rootTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Nostreka Root CA 2026"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(10 * 365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	rootDER, err := x509.CreateCertificate(rand.Reader, rootTmpl, rootTmpl, &rootKey.PublicKey, rootKey)
	if err != nil {
		t.Fatal(err)
	}
	rootCert, err := x509.ParseCertificate(rootDER)
	if err != nil {
		t.Fatal(err)
	}
	intKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	intTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(2),
		Subject:               pkix.Name{CommonName: "Nostreka Intermediate CA 2026"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(5 * 365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	intDER, err := x509.CreateCertificate(rand.Reader, intTmpl, rootCert, &intKey.PublicKey, rootKey)
	if err != nil {
		t.Fatal(err)
	}
	intCert, err := x509.ParseCertificate(intDER)
	if err != nil {
		t.Fatal(err)
	}
	leafTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(9),
		Subject:      pkix.Name{CommonName: targetID},
		URIs:         []*url.URL{identity.URL(targetID)},
		NotBefore:    time.Now().Add(-time.Minute),
		NotAfter:     notAfter,
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, intCert, csr.PublicKey, intKey)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leafDER})),
		[]string{
			string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: intDER})),
			string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: rootDER})),
		}
}

func pemCount(raw []byte) int {
	n := 0
	for {
		var block *pem.Block
		block, raw = pem.Decode(raw)
		if block == nil {
			return n
		}
		if block.Type == "CERTIFICATE" {
			n++
		}
	}
}

// Catches: target renewal writing only the leaf so new handshakes omit the
// intermediate and the machine API cannot verify against the Nostreka root.
func TestIdentityRenewPersistsIntermediate(t *testing.T) {
	dir := t.TempDir()
	files := writeClientPair(t, dir, "alder", time.Now().Add(time.Hour))
	id, err := LoadIdentity(files, 24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			CSR string `json:"csr"`
		}
		json.NewDecoder(r.Body).Decode(&req)
		cert, chain := signClientChain(t, req.CSR, "alder", time.Now().Add(30*24*time.Hour))
		json.NewEncoder(w).Encode(EnrollResponse{Certificate: cert, CAChain: chain, Serial: "9", NotAfter: time.Now().Add(30 * 24 * time.Hour).Format(time.RFC3339)})
	}))
	defer srv.Close()
	renewed, err := id.Renew(context.Background(), srv.Client(), srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	if !renewed {
		t.Fatal("near-expiry identity was not renewed")
	}
	got, err := id.GetClientCertificate(&tls.CertificateRequestInfo{})
	if err != nil {
		t.Fatal(err)
	}
	if len(got.Certificate) < 2 {
		t.Fatal("in-memory tls.Certificate dropped the intermediate")
	}
	parsed, err := x509.ParseCertificate(got.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	if parsed.SerialNumber.Text(10) != "9" {
		t.Fatalf("leaf metadata used chain element 0 serial=%s", parsed.SerialNumber)
	}
	raw, err := os.ReadFile(files.Cert)
	if err != nil {
		t.Fatal(err)
	}
	if pemCount(raw) < 2 {
		t.Fatal("on-disk bundle has no intermediate")
	}
}
