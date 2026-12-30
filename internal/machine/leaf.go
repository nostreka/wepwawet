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
	"fmt"
	"net"
	"os"
	"sync"
	"time"

	"github.com/nostreka/wepwawet/internal/authority"
	"github.com/nostreka/wepwawet/internal/certfile"
	"github.com/nostreka/wepwawet/internal/instance"
)

// Leaf is the machine API server certificate, hot-reloaded through GetCertificate.
type Leaf struct {
	mu       sync.RWMutex
	cert     tls.Certificate
	certFile string
	keyFile  string
	ipSAN    string
	issuer   apiSigner
	now      func() time.Time
	window   time.Duration
}

type apiSigner interface {
	SignAPICSR(ctx context.Context, csrPEM, commonName, ipSAN, ttl string) (authority.SignedCertificate, error)
}

// LoadLeaf reads the current machine API key pair from disk.
func LoadLeaf(certFile, keyFile, ipSAN string, issuer apiSigner, window time.Duration) (*Leaf, error) {
	cert, err := certfile.LoadPair(certFile, keyFile)
	if err != nil {
		return nil, err
	}
	if window <= 0 {
		window = certfile.DefaultWindow
	}
	return &Leaf{
		cert:     cert,
		certFile: certFile,
		keyFile:  keyFile,
		ipSAN:    ipSAN,
		issuer:   issuer,
		now:      time.Now,
		window:   window,
	}, nil
}

// GetCertificate serves the current in-memory leaf without restarting the listener.
func (l *Leaf) GetCertificate(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	l.mu.RLock()
	defer l.mu.RUnlock()
	cert := l.cert
	return &cert, nil
}

// Metadata returns value-free identity of the live leaf.
func (l *Leaf) Metadata() (certfile.Metadata, error) {
	l.mu.RLock()
	defer l.mu.RUnlock()
	if len(l.cert.Certificate) == 0 {
		return certfile.Metadata{}, fmt.Errorf("machine leaf has no certificate")
	}
	parsed, err := x509.ParseCertificate(l.cert.Certificate[0])
	if err != nil {
		return certfile.Metadata{}, err
	}
	return certfile.LeafMetadata(parsed), nil
}

// Renew replaces the leaf when it has entered the renew window. A failed
// issuance leaves the previous pair on disk and in memory.
func (l *Leaf) Renew(ctx context.Context) (renewed bool, err error) {
	return l.renew(ctx, false)
}

// ForceRenew issues a replacement even outside the window. Used once to prove
// hot-reload without leaving a permanently aggressive window.
func (l *Leaf) ForceRenew(ctx context.Context) (renewed bool, err error) {
	return l.renew(ctx, true)
}

func (l *Leaf) renew(ctx context.Context, force bool) (renewed bool, err error) {
	if l.issuer == nil {
		return false, nil
	}
	l.mu.RLock()
	current := l.cert
	l.mu.RUnlock()
	if len(current.Certificate) == 0 {
		return false, fmt.Errorf("machine leaf has no certificate")
	}
	parsed, err := x509.ParseCertificate(current.Certificate[0])
	if err != nil {
		return false, err
	}
	now := time.Now()
	if l.now != nil {
		now = l.now()
	}
	if !force && !certfile.NeedsRenew(parsed, now, l.window) {
		return false, nil
	}
	commonName := instance.Current().TLSServerName
	csrPEM, keyPEM, err := apiCSR(commonName, l.ipSAN)
	if err != nil {
		return false, err
	}
	signed, err := l.issuer.SignAPICSR(ctx, csrPEM, commonName, l.ipSAN, "720h")
	if err != nil {
		return false, err
	}
	certPEM := certfile.BundlePEM(signed.Certificate, signed.CAChain)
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
	if err := certfile.AtomicReplace(l.certFile, l.keyFile, certPEM, keyPEM); err != nil {
		return false, err
	}
	l.mu.Lock()
	l.cert = loaded
	l.mu.Unlock()
	return true, nil
}

func apiCSR(commonName, ipSAN string) (csrPEM, keyPEM string, err error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return "", "", err
	}
	der, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return "", "", err
	}
	tmpl := &x509.CertificateRequest{
		Subject:  pkix.Name{CommonName: commonName},
		DNSNames: []string{commonName},
	}
	if ip := net.ParseIP(ipSAN); ip != nil {
		tmpl.IPAddresses = []net.IP{ip}
	}
	csrDER, err := x509.CreateCertificateRequest(rand.Reader, tmpl, key)
	if err != nil {
		return "", "", err
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csrDER})),
		string(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der})),
		nil
}

// TLSConfig terminates and verifies client certificates in process.
// Enrollment may omit a client certificate; every other route requires one.
// When leaf is non-nil, GetCertificate serves it so renewal does not restart
// the listener.
func TLSConfig(certFile, keyFile, clientCAFile string) (*tls.Config, error) {
	certificate, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		return nil, err
	}
	pemBytes, err := os.ReadFile(clientCAFile)
	if err != nil {
		return nil, err
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(pemBytes) {
		return nil, fmt.Errorf("machine: client CA file contained no certificates")
	}
	return &tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{certificate},
		ClientCAs:    pool,
		ClientAuth:   tls.VerifyClientCertIfGiven,
	}, nil
}

// TLSConfigLeaf is TLSConfig with a hot-reloadable server leaf.
func TLSConfigLeaf(leaf *Leaf, clientCAFile string) (*tls.Config, error) {
	pemBytes, err := os.ReadFile(clientCAFile)
	if err != nil {
		return nil, err
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(pemBytes) {
		return nil, fmt.Errorf("machine: client CA file contained no certificates")
	}
	return &tls.Config{
		MinVersion:     tls.VersionTLS13,
		GetCertificate: leaf.GetCertificate,
		ClientCAs:      pool,
		ClientAuth:     tls.VerifyClientCertIfGiven,
	}, nil
}
