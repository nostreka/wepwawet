package identity_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"math/big"
	"net/url"
	"testing"
	"time"

	"github.com/nostreka/wepwawet/internal/identity"
)

func cert(t *testing.T, cn string, uris ...string) *x509.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	parsed := make([]*url.URL, 0, len(uris))
	for _, raw := range uris {
		u, err := url.Parse(raw)
		if err != nil {
			t.Fatal(err)
		}
		parsed = append(parsed, u)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: cn},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		URIs:         parsed,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	out, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// Catches: authenticating a target from CN or a foreign URI SAN instead of the
// exact spiffe://wepwawet.example.net/target/<id> SAN.
func TestFromCertificate(t *testing.T) {
	id, err := identity.FromCertificate(cert(t, "ignored", identity.URI("alder")))
	if err != nil || id != "alder" {
		t.Fatalf("exact URI SAN: got %q %v", id, err)
	}

	if _, err := identity.FromCertificate(cert(t, "alder")); !errors.Is(err, identity.ErrNoURI) {
		t.Fatalf("CN-only cert was accepted: %v", err)
	}

	if _, err := identity.FromCertificate(cert(t, "alder", "spiffe://other.dev/target/alder")); !errors.Is(err, identity.ErrNoURI) {
		t.Fatalf("foreign URI SAN was accepted: %v", err)
	}

	if _, err := identity.FromCertificate(cert(t, "", identity.URI("alder"), identity.URI("willow"))); !errors.Is(err, identity.ErrAmbiguousURI) {
		t.Fatalf("two target URIs were accepted: %v", err)
	}

	if identity.ValidTargetID("Alder") || identity.ValidTargetID("") || identity.ValidTargetID("../x") {
		t.Fatal("invalid target ids were accepted")
	}
}
