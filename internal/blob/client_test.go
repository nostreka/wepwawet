package blob_test

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"math/big"
	"os"
	"path/filepath"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/nostreka/wepwawet/internal/authority"
	"github.com/nostreka/wepwawet/internal/blob"
	"github.com/nostreka/wepwawet/internal/identity"
)

// Catches: concurrent renewals in the same identity directory replacing the
// certificate and key files under one another, which leaves a handshake with a
// pair that does not match. Independent Leaf values stand in for the boundary
// that matters in production: the long-running server and an operator artifact
// command are separate processes over the same default directory, and only the
// directory lock these share covers that.
func TestConcurrentHandshakesIssueOneClientLeaf(t *testing.T) {
	signer := newCountingSigner(t)
	dir := t.TempDir()
	server, cli := blob.NewLeaf(signer, dir), blob.NewLeaf(signer, dir)

	const handshakes = 8
	certificates := make([]tls.Certificate, handshakes)
	errs := make([]error, handshakes)
	var wg sync.WaitGroup
	for index := range handshakes {
		leaf := server
		if index%2 == 1 {
			leaf = cli
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			certificates[index], errs[index] = leaf.Certificate(context.Background())
		}()
	}
	wg.Wait()

	for index, err := range errs {
		if err != nil {
			t.Fatalf("handshake %d: %v", index, err)
		}
		if len(certificates[index].Certificate) == 0 {
			t.Fatalf("handshake %d received no certificate", index)
		}
		if !bytes.Equal(certificates[index].Certificate[0], certificates[0].Certificate[0]) {
			t.Fatalf("handshake %d received a different leaf than handshake 0", index)
		}
	}
	if issued := signer.count(); issued != 1 {
		t.Fatalf("%d handshakes issued %d leaves, want 1", handshakes, issued)
	}
}

// Catches: waiting for the identity lock inside the kernel, which makes a
// renewal another process is running outlast the cancellation of the command
// that is waiting for it — an interrupted artifact command has to return when
// it is interrupted, not when the other process finishes.
func TestCertificateWaitingForTheIdentityLockHonoursCancellation(t *testing.T) {
	signer := newCountingSigner(t)
	dir := t.TempDir()

	// Stand in for the other process: hold the exclusive lock the whole time.
	holder, err := os.OpenFile(filepath.Join(dir, "registry-client.lock"),
		os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	defer holder.Close()
	if err := syscall.Flock(int(holder.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		t.Fatal(err)
	}
	defer syscall.Flock(int(holder.Fd()), syscall.LOCK_UN)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	waiting := make(chan error, 1)
	go func() {
		_, err := blob.NewLeaf(signer, dir).Certificate(ctx)
		waiting <- err
	}()

	select {
	case err := <-waiting:
		t.Fatalf("the contended call did not wait for the lock: %v", err)
	case <-time.After(100 * time.Millisecond):
	}

	cancel()
	select {
	case err := <-waiting:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("a cancelled wait returned %v, want a context cancellation", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("a cancelled call is still waiting for the lock holder")
	}
	if issued := signer.count(); issued != 0 {
		t.Fatalf("a call that never held the lock issued %d leaves", issued)
	}
}

// countingSigner signs the requested identity with a throwaway CA and counts
// the leaves it issued. The pause widens the window a racing issuance needs.
type countingSigner struct {
	ca    *x509.Certificate
	caKey *ecdsa.PrivateKey
	caPEM string

	mu        sync.Mutex
	issuances int
}

func newCountingSigner(t *testing.T) *countingSigner {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "test-ca"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	ca, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return &countingSigner{ca: ca, caKey: key,
		caPEM: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))}
}

func (s *countingSigner) count() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.issuances
}

func (s *countingSigner) SignCSR(_ context.Context, csrPEM, uriSAN, _ string) (authority.SignedCertificate, error) {
	if uriSAN != identity.RegistryClientURI() {
		return authority.SignedCertificate{}, errors.New("unexpected URI SAN " + uriSAN)
	}
	s.mu.Lock()
	s.issuances++
	serial := int64(s.issuances)
	s.mu.Unlock()
	time.Sleep(20 * time.Millisecond)

	block, _ := pem.Decode([]byte(csrPEM))
	if block == nil {
		return authority.SignedCertificate{}, errors.New("no PEM certificate request")
	}
	csr, err := x509.ParseCertificateRequest(block.Bytes)
	if err != nil {
		return authority.SignedCertificate{}, err
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(serial),
		Subject:      csr.Subject,
		URIs:         csr.URIs,
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(720 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, s.ca, csr.PublicKey, s.caKey)
	if err != nil {
		return authority.SignedCertificate{}, err
	}
	return authority.SignedCertificate{
		Certificate: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})),
		CAChain:     []string{s.caPEM},
	}, nil
}
