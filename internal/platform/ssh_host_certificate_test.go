package platform

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

// Catches: an expiring certificate, wrong guest key, extra/wildcard principal,
// or wrong CA being treated as a ready disposable-host identity.
func TestValidateSSHHostCertificateClosesIdentityAndRenewal(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	ca := testSSHRSASigner(t)
	host := testSSHSigner(t)
	other := testSSHSigner(t)
	identity := SSHHostIdentity{
		PublicKey:   strings.TrimSpace(string(ssh.MarshalAuthorizedKey(host.PublicKey()))),
		Fingerprint: ssh.FingerprintSHA256(host.PublicKey()),
	}
	certificate := testHostCertificate(t, ca, host.PublicKey(), []string{"birch.example.net"},
		now.Add(-time.Minute), now.Add(7*24*time.Hour))
	if err := validateSSHHostCertificate(certificate, identity, "birch.example.net",
		ca.PublicKey(), now, 48*time.Hour); err != nil {
		t.Fatal(err)
	}
	for name, candidate := range map[string]string{
		"wrong-key": testHostCertificate(t, ca, other.PublicKey(), []string{"birch.example.net"},
			now.Add(-time.Minute), now.Add(7*24*time.Hour)),
		"extra-principal": testHostCertificate(t, ca, host.PublicKey(),
			[]string{"birch.example.net", "*.example.net"}, now.Add(-time.Minute), now.Add(7*24*time.Hour)),
		"expiring": testHostCertificate(t, ca, host.PublicKey(), []string{"birch.example.net"},
			now.Add(-time.Minute), now.Add(47*time.Hour)),
		"wrong-ca": testHostCertificate(t, other, host.PublicKey(), []string{"birch.example.net"},
			now.Add(-time.Minute), now.Add(7*24*time.Hour)),
	} {
		t.Run(name, func(t *testing.T) {
			if err := validateSSHHostCertificate(candidate, identity, "birch.example.net",
				ca.PublicKey(), now, 48*time.Hour); err == nil {
				t.Fatal("invalid certificate was accepted")
			}
		})
	}
}

func testSSHSigner(t *testing.T) ssh.Signer {
	t.Helper()
	_, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(private)
	if err != nil {
		t.Fatal(err)
	}
	return signer
}

func testSSHRSASigner(t *testing.T) ssh.Signer {
	t.Helper()
	private, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(private)
	if err != nil {
		t.Fatal(err)
	}
	return signer
}

func testHostCertificate(t *testing.T, ca ssh.Signer, key ssh.PublicKey, principals []string,
	validAfter, validBefore time.Time) string {
	t.Helper()
	certificate := &ssh.Certificate{
		Key: key, CertType: ssh.HostCert, KeyId: principals[0], ValidPrincipals: principals,
		ValidAfter: uint64(validAfter.Unix()), ValidBefore: uint64(validBefore.Unix()),
	}
	if err := certificate.SignCert(rand.Reader, ca); err != nil {
		t.Fatal(err)
	}
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(certificate)))
}
