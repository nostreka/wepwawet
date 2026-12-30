package machine

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/nostreka/wepwawet/internal/authority"
	"github.com/nostreka/wepwawet/internal/certfile"
)

type recordingAPI struct {
	signs int
	err   error
	ttl   time.Duration
}

func (r *recordingAPI) SignAPICSR(_ context.Context, csrPEM, _, _, _ string) (authority.SignedCertificate, error) {
	r.signs++
	if r.err != nil {
		return authority.SignedCertificate{}, r.err
	}
	block, _ := pem.Decode([]byte(csrPEM))
	csr, err := x509.ParseCertificateRequest(block.Bytes)
	if err != nil {
		return authority.SignedCertificate{}, err
	}
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return authority.SignedCertificate{}, err
	}
	ttl := r.ttl
	if ttl == 0 {
		ttl = 30 * 24 * time.Hour
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(int64(r.signs) + 10),
		Subject:      pkix.Name{CommonName: "wepwawet.example.net"},
		DNSNames:     []string{"wepwawet.example.net"},
		NotBefore:    time.Now().Add(-time.Minute),
		NotAfter:     time.Now().Add(ttl),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, csr.PublicKey, caKey)
	if err != nil {
		return authority.SignedCertificate{}, err
	}
	return authority.SignedCertificate{
		Certificate: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})),
		Serial:      tmpl.SerialNumber.Text(16),
	}, nil
}

func writeLeafFiles(t *testing.T, dir string, notAfter time.Time) (certPath, keyPath string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "wepwawet.example.net"},
		DNSNames:     []string{"wepwawet.example.net"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     notAfter,
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	certPath = filepath.Join(dir, "tls.crt")
	keyPath = filepath.Join(dir, "tls.key")
	if err := os.WriteFile(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}), 0o600); err != nil {
		t.Fatal(err)
	}
	return certPath, keyPath
}

func servedSerial(t *testing.T, leaf *Leaf) string {
	t.Helper()
	got, err := leaf.GetCertificate(&tls.ClientHelloInfo{})
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := x509.ParseCertificate(got.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	return parsed.SerialNumber.Text(16)
}

// Catches: the machine API continuing to serve a leaf loaded once at start
// after a successful renewal, because tls.Config.Certificates is static.
func TestLeafRenewUpdatesGetCertificate(t *testing.T) {
	dir := t.TempDir()
	certPath, keyPath := writeLeafFiles(t, dir, time.Now().Add(time.Hour))
	signer := &recordingAPI{}
	leaf, err := LoadLeaf(certPath, keyPath, "100.64.0.18", signer, 24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	before := servedSerial(t, leaf)
	renewed, err := leaf.Renew(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if !renewed {
		t.Fatal("near-expiry leaf was not renewed")
	}
	after := servedSerial(t, leaf)
	if after == before {
		t.Fatal("GetCertificate still serves the pre-renewal serial")
	}
}

// Catches: a still-fresh leaf being reissued on every check, which would
// rotate machine identity in a loop.
func TestLeafRenewNoopsOutsideWindow(t *testing.T) {
	dir := t.TempDir()
	certPath, keyPath := writeLeafFiles(t, dir, time.Now().Add(30*24*time.Hour))
	signer := &recordingAPI{}
	leaf, err := LoadLeaf(certPath, keyPath, "100.64.0.18", signer, certfile.DefaultWindow)
	if err != nil {
		t.Fatal(err)
	}
	renewed, err := leaf.Renew(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if renewed || signer.signs != 0 {
		t.Fatalf("fresh leaf was reissued renewed=%v signs=%d", renewed, signer.signs)
	}
}

// Catches: a failed OpenBao sign replacing the live key pair so the next
// handshake or process start has no valid machine certificate.
func TestLeafRenewKeepsOldFilesOnSignFailure(t *testing.T) {
	dir := t.TempDir()
	certPath, keyPath := writeLeafFiles(t, dir, time.Now().Add(time.Hour))
	before, err := os.ReadFile(certPath)
	if err != nil {
		t.Fatal(err)
	}
	signer := &recordingAPI{err: context.DeadlineExceeded}
	leaf, err := LoadLeaf(certPath, keyPath, "100.64.0.18", signer, 24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	oldSerial := servedSerial(t, leaf)
	if _, err := leaf.Renew(context.Background()); err == nil {
		t.Fatal("failed sign was treated as success")
	}
	after, err := os.ReadFile(certPath)
	if err != nil {
		t.Fatal(err)
	}
	if string(after) != string(before) {
		t.Fatal("live certificate file was replaced after a failed sign")
	}
	if servedSerial(t, leaf) != oldSerial {
		t.Fatal("in-memory leaf changed after a failed sign")
	}
}

// Catches: treating a full-TTL reissue as still inside the window after the
// files were already replaced, which loops OpenBao signs when window == TTL.
func TestLeafRenewAcceptsTTLEqualToWindow(t *testing.T) {
	dir := t.TempDir()
	certPath, keyPath := writeLeafFiles(t, dir, time.Now().Add(time.Hour))
	signer := &recordingAPI{ttl: 720 * time.Hour}
	leaf, err := LoadLeaf(certPath, keyPath, "100.64.0.18", signer, 720*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	before := servedSerial(t, leaf)
	renewed, err := leaf.Renew(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if !renewed {
		t.Fatal("leaf inside a TTL-sized window was not renewed")
	}
	if servedSerial(t, leaf) == before {
		t.Fatal("GetCertificate still serves the pre-renewal serial")
	}
}

// Catches: WEPWAWET_CERT_RENEW_ONCE being a no-op because ForceRenew still
// honors the window on a fresh 30-day leaf.
func TestLeafForceRenewOutsideWindow(t *testing.T) {
	dir := t.TempDir()
	certPath, keyPath := writeLeafFiles(t, dir, time.Now().Add(30*24*time.Hour))
	signer := &recordingAPI{}
	leaf, err := LoadLeaf(certPath, keyPath, "100.64.0.18", signer, certfile.DefaultWindow)
	if err != nil {
		t.Fatal(err)
	}
	renewed, err := leaf.ForceRenew(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if !renewed || signer.signs != 1 {
		t.Fatalf("force renew skipped a fresh leaf renewed=%v signs=%d", renewed, signer.signs)
	}
}

// Catches: post-sign validation rejecting a shorter leaf after the on-disk
// pair was already replaced, so the next start has a worse certificate.
func TestLeafRenewRejectsNonExtendingBeforeReplace(t *testing.T) {
	dir := t.TempDir()
	certPath, keyPath := writeLeafFiles(t, dir, time.Now().Add(24*time.Hour))
	beforeCert, err := os.ReadFile(certPath)
	if err != nil {
		t.Fatal(err)
	}
	beforeKey, err := os.ReadFile(keyPath)
	if err != nil {
		t.Fatal(err)
	}
	signer := &recordingAPI{ttl: time.Minute}
	leaf, err := LoadLeaf(certPath, keyPath, "100.64.0.18", signer, 24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := leaf.Renew(context.Background()); err == nil {
		t.Fatal("shorter leaf was accepted")
	}
	afterCert, err := os.ReadFile(certPath)
	if err != nil {
		t.Fatal(err)
	}
	afterKey, err := os.ReadFile(keyPath)
	if err != nil {
		t.Fatal(err)
	}
	if string(afterCert) != string(beforeCert) || string(afterKey) != string(beforeKey) {
		t.Fatal("on-disk pair changed after rejecting a non-extending leaf")
	}
}

type chainAPI struct {
	intPEM  string
	rootPEM string
	intKey  *ecdsa.PrivateKey
}

func newChainAPI(t *testing.T) *chainAPI {
	t.Helper()
	rootKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	rootTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Nostreka Root CA 2026"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(10 * 365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	rootDER, err := x509.CreateCertificate(rand.Reader, rootTmpl, rootTmpl, &rootKey.PublicKey, rootKey)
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
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	rootCert, err := x509.ParseCertificate(rootDER)
	if err != nil {
		t.Fatal(err)
	}
	intDER, err := x509.CreateCertificate(rand.Reader, intTmpl, rootCert, &intKey.PublicKey, rootKey)
	if err != nil {
		t.Fatal(err)
	}
	return &chainAPI{
		intPEM:  string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: intDER})),
		rootPEM: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: rootDER})),
		intKey:  intKey,
	}
}

func (c *chainAPI) SignAPICSR(_ context.Context, csrPEM, _, _, _ string) (authority.SignedCertificate, error) {
	block, _ := pem.Decode([]byte(csrPEM))
	csr, err := x509.ParseCertificateRequest(block.Bytes)
	if err != nil {
		return authority.SignedCertificate{}, err
	}
	intBlock, _ := pem.Decode([]byte(c.intPEM))
	intCert, err := x509.ParseCertificate(intBlock.Bytes)
	if err != nil {
		return authority.SignedCertificate{}, err
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(99),
		Subject:      pkix.Name{CommonName: "wepwawet.example.net"},
		DNSNames:     []string{"wepwawet.example.net"},
		NotBefore:    time.Now().Add(-time.Minute),
		NotAfter:     time.Now().Add(30 * 24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, intCert, csr.PublicKey, c.intKey)
	if err != nil {
		return authority.SignedCertificate{}, err
	}
	return authority.SignedCertificate{
		Certificate: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})),
		CAChain:     []string{c.intPEM, c.rootPEM},
		Serial:      "99",
	}, nil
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

// Catches: renewal writing only the leaf so :443/:9443 omit the intermediate
// and clients that trust only the Nostreka root cannot verify.
func TestLeafRenewPersistsIntermediate(t *testing.T) {
	dir := t.TempDir()
	certPath, keyPath := writeLeafFiles(t, dir, time.Now().Add(time.Hour))
	leaf, err := LoadLeaf(certPath, keyPath, "100.64.0.18", newChainAPI(t), 24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	renewed, err := leaf.Renew(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if !renewed {
		t.Fatal("near-expiry leaf was not renewed")
	}
	got, err := leaf.GetCertificate(&tls.ClientHelloInfo{})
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
	if parsed.SerialNumber.Text(10) != "99" {
		t.Fatalf("leaf metadata used chain element 0 serial=%s", parsed.SerialNumber)
	}
	raw, err := os.ReadFile(certPath)
	if err != nil {
		t.Fatal(err)
	}
	if pemCount(raw) < 2 {
		t.Fatal("on-disk bundle has no intermediate")
	}
}
