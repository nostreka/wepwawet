package target

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/nostreka/wepwawet/internal/authority"
	"github.com/nostreka/wepwawet/internal/contract"
	"github.com/nostreka/wepwawet/internal/dns"
	"github.com/nostreka/wepwawet/internal/identity"
	"github.com/nostreka/wepwawet/internal/instance"
)

type customDomainIssuer struct {
	t *testing.T
}

func (c customDomainIssuer) Sign(host, csrPEM string) (string, string, string, error) {
	c.t.Helper()
	block, _ := pem.Decode([]byte(csrPEM))
	if block == nil {
		c.t.Fatalf("invalid csr pem for %s", host)
	}
	csr, err := x509.ParseCertificateRequest(block.Bytes)
	if err != nil {
		return "", "", "", err
	}
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return "", "", "", err
	}
	now := time.Now().UTC()
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(42),
		Subject:      pkix.Name{CommonName: host},
		DNSNames:     []string{host},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(720 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, csr.PublicKey, caKey)
	if err != nil {
		return "", "", "", err
	}
	certPEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	return certPEM, certPEM, "2a", nil
}

// Proves that Wepwawet works end-to-end with a non-Nostreka domain, registry,
// SPIFFE trust domain, reserved host list, extra wildcard zone, and mesh CIDR:
// from deployment.yaml validation through DNS check to a published Caddy route.
func TestCustomInstanceEndToEndFromDeploymentToRoute(t *testing.T) {
	restore, err := instance.Override(instance.Config{
		PrivateDomain: "corp.example",
		TrustDomain:   "wepwawet.corp.example",
		TLSServerName: "wepwawet.corp.example",
		RegistryHost:  "registry.corp.example",
		ReservedHosts: map[string]string{
			"corp.example":          "apex",
			"wepwawet.corp.example": "bootstrap",
			"bao.corp.example":      "authority",
		},
		ExtraPrivateWildcards: map[string]string{
			"apps.example": "pages",
		},
		MeshPrefixes: []netip.Prefix{
			netip.MustParsePrefix("10.200.0.0/16"),
		},
		HeadscaleURL:                "https://mesh.corp.example",
		ServiceGrantGhostunnelImage: "registry.corp.example/infra/wepwawet/ghostunnel@sha256:" + strings.Repeat("a", 64),
		ServiceGrantEnvoyImage:      "registry.corp.example/infra/wepwawet/envoy@sha256:" + strings.Repeat("b", 64),
	})
	if err != nil {
		t.Fatalf("override instance config: %v", err)
	}
	t.Cleanup(restore)

	doc := `
services:
  web:
    image: registry.corp.example/acme/demo/web@sha256:` + strings.Repeat("1", 64) + `
    healthcheck:
      test: ["CMD", "true"]
x-wepwawet:
  version: 1
  deployment: demo
  services:
    web:
      endpoints:
        http:
          protocol: http
          port: 8080
  units:
    prod:
      target: node-a
      routes:
        web.http:
          host: demo.corp.example
          exposure: private
`
	validated, err := contract.Validate(context.Background(), []byte(doc), "demo")
	if err != nil {
		t.Fatalf("contract.Validate with custom domain and registry failed: %v", err)
	}

	route := validated.Spec.Units["prod"].Routes["web.http"]
	if route.Host != "demo.corp.example" {
		t.Fatalf("unexpected route host: %q", route.Host)
	}

	// Legacy Nostreka domain and registry must be rejected under the custom config.
	if err := contract.ValidPrivateHost("demo.example.net"); err == nil {
		t.Fatal("expected demo.example.net to be rejected under corp.example")
	}
	if err := contract.ValidPrivateHost("bao.corp.example"); err == nil {
		t.Fatal("expected reserved host bao.corp.example to be rejected")
	}
	if err := contract.ValidPrivateRouteHost("*.apps.example"); err != nil {
		t.Fatalf("expected configured extra wildcard *.apps.example to be accepted: %v", err)
	}
	if err := contract.ValidPrivateRouteHost("*.pages.example"); err == nil {
		t.Fatal("expected *.pages.example to be rejected when not configured")
	}

	// DNS record validation must accept the custom domain and mesh IP.
	if err := dns.Check(dns.Record{
		Host:     route.Host,
		Exposure: route.Exposure,
		Answer:   "10.200.0.5",
	}); err != nil {
		t.Fatalf("dns.Check failed: %v", err)
	}

	// Mesh bind must accept 10.200.0.5 and reject Tailscale's default CGNAT range.
	if err := MeshBindAddress("10.200.0.5"); err != nil {
		t.Fatalf("MeshBindAddress(10.200.0.5) failed: %v", err)
	}
	if err := MeshBindAddress("100.64.0.5"); err == nil {
		t.Fatal("expected 100.64.0.5 to be rejected under custom mesh range 10.200.0.0/16")
	}

	// Publish the route to Caddy on the custom mesh IP.
	caddyDir := t.TempDir()
	reloaded := false
	pub := Publisher{
		Issuer:   customDomainIssuer{t: t},
		Reload:   func() error { reloaded = true; return nil },
		BindIP:   "10.200.0.5",
		CaddyDir: caddyDir,
	}
	published, err := publishRoutes(pub, []routeAllocation{{
		Route: Route{
			Service:  "web",
			Endpoint: "http",
			Host:     route.Host,
			Exposure: route.Exposure,
		},
		Port:      18080,
		Container: 8080,
	}})
	if err != nil {
		t.Fatalf("publishRoutes failed: %v", err)
	}
	if !reloaded {
		t.Fatal("expected Caddy reload after route publication")
	}
	if len(published) != 1 || published[0].Host != "demo.corp.example" {
		t.Fatalf("unexpected published routes: %+v", published)
	}
	fragment, err := os.ReadFile(filepath.Join(caddyDir, "demo.corp.example.caddy"))
	if err != nil {
		t.Fatalf("read published Caddy fragment: %v", err)
	}
	for _, want := range []string{"demo.corp.example {", "bind 10.200.0.5", "reverse_proxy 127.0.0.1:18080"} {
		if !strings.Contains(string(fragment), want) {
			t.Errorf("Caddy fragment missing %q:\n%s", want, string(fragment))
		}
	}

	// SPIFFE URIs must use the configured trust domain.
	if got := identity.URI("node-a"); got != "spiffe://wepwawet.corp.example/target/node-a" {
		t.Fatalf("identity.URI = %q", got)
	}
	if got := identity.ExecutorURI("node-a", "alice"); got != "spiffe://wepwawet.corp.example/target/node-a/executor/alice" {
		t.Fatalf("identity.ExecutorURI = %q", got)
	}
	if got := authority.GrantURI("sg-1", "client"); got != "spiffe://wepwawet.corp.example/grant/sg-1/client" {
		t.Fatalf("authority.GrantURI = %q", got)
	}
}
