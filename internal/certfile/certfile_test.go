package certfile

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func testPair(t *testing.T, notAfter time.Time) (certPEM, keyPEM []byte, leaf *x509.Certificate) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(7),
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
	leaf, err = x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}),
		leaf
}

// Catches: a still-valid leaf being treated as expired, or a leaf inside the
// renew window being left in place until it actually expires.
func TestNeedsRenew(t *testing.T) {
	_, _, fresh := testPair(t, time.Now().Add(30*24*time.Hour))
	if NeedsRenew(fresh, time.Now(), DefaultWindow) {
		t.Fatal("fresh leaf needed renew")
	}
	_, _, near := testPair(t, time.Now().Add(time.Hour))
	if !NeedsRenew(near, time.Now(), 24*time.Hour) {
		t.Fatal("near-expiry leaf skipped renew")
	}
}

// Catches: a failed new pair overwriting the live key so the next process start
// has no usable certificate.
func TestAtomicReplaceKeepsOldOnInvalidPair(t *testing.T) {
	dir := t.TempDir()
	certPath := filepath.Join(dir, "tls.crt")
	keyPath := filepath.Join(dir, "tls.key")
	certPEM, keyPEM, _ := testPair(t, time.Now().Add(30*24*time.Hour))
	if err := os.WriteFile(certPath, certPEM, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, keyPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := AtomicReplace(certPath, keyPath, "not a cert", string(keyPEM)); err == nil {
		t.Fatal("invalid pair was installed")
	}
	got, err := os.ReadFile(certPath)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != string(certPEM) {
		t.Fatal("live certificate was replaced after a failed pair")
	}
	if _, err := os.Stat(certPath + ".new"); !os.IsNotExist(err) {
		t.Fatal("failed replace left a .new certificate")
	}
}

// Catches: a failed rename leaving a mismatched live pair, or read-only backup
// files blocking the next renewal attempt.
func TestAtomicReplaceRestoresOldPairWhenRenameFails(t *testing.T) {
	for _, failAt := range []int{1, 2} {
		t.Run(fmt.Sprint(failAt), func(t *testing.T) {
			dir := t.TempDir()
			certPath := filepath.Join(dir, "tls.crt")
			keyPath := filepath.Join(dir, "tls.key")
			oldCert, oldKey, oldLeaf := testPair(t, time.Now().Add(30*24*time.Hour))
			if err := os.WriteFile(certPath, oldCert, 0o444); err != nil {
				t.Fatal(err)
			}
			if err := os.Chmod(certPath, 0o444); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(keyPath, oldKey, 0o440); err != nil {
				t.Fatal(err)
			}
			if err := os.Chmod(keyPath, 0o440); err != nil {
				t.Fatal(err)
			}
			newCert, newKey, _ := testPair(t, time.Now().Add(40*24*time.Hour))
			n := 0
			renameErr := errors.New("rename failed")
			rename = func(oldpath, newpath string) error {
				n++
				if n == failAt {
					return renameErr
				}
				return os.Rename(oldpath, newpath)
			}
			t.Cleanup(func() { rename = os.Rename })
			if err := AtomicReplace(certPath, keyPath, string(newCert), string(newKey)); !errors.Is(err, renameErr) {
				t.Fatalf("original rename failure was lost: %v", err)
			}
			checkMode(t, certPath, 0o444)
			checkMode(t, keyPath, 0o440)
			loaded, err := tls.LoadX509KeyPair(certPath, keyPath)
			if err != nil {
				t.Fatal(err)
			}
			got, err := x509.ParseCertificate(loaded.Certificate[0])
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(got.Raw, oldLeaf.Raw) {
				t.Fatal("old matching pair was not loadable after interrupted replace")
			}
			for _, p := range []string{certPath + ".new", keyPath + ".new"} {
				if _, err := os.Stat(p); !os.IsNotExist(err) {
					t.Fatalf("interrupted replace left scratch %s", filepath.Base(p))
				}
			}
			if err := AtomicReplace(certPath, keyPath, string(newCert), string(newKey)); err != nil {
				t.Fatalf("retry failed: %v", err)
			}
		})
	}
}

// Catches: an interrupted replace leaving mismatched live files with no way
// to boot from the previous matching pair.
func TestLoadPairFallsBackToPreviousOnMismatch(t *testing.T) {
	dir := t.TempDir()
	certPath := filepath.Join(dir, "tls.crt")
	keyPath := filepath.Join(dir, "tls.key")
	oldCert, oldKey, oldLeaf := testPair(t, time.Now().Add(30*24*time.Hour))
	newCert, newKey, _ := testPair(t, time.Now().Add(40*24*time.Hour))
	if err := os.WriteFile(certPath+".prev", oldCert, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath+".prev", oldKey, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(certPath, newCert, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, oldKey, 0o600); err != nil {
		t.Fatal(err)
	}
	_ = newKey
	loaded, err := LoadPair(certPath, keyPath)
	if err != nil {
		t.Fatal(err)
	}
	got, err := x509.ParseCertificate(loaded.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	if got.SerialNumber.Cmp(oldLeaf.SerialNumber) != 0 {
		t.Fatal("mismatched live pair did not fall back to previous")
	}
}

// Catches: AtomicReplace writing the server key as 0600 so Caddy, which reads
// it as group 0640, can no longer load the shared machine certificate.
func TestAtomicReplacePreservesKeyMode(t *testing.T) {
	dir := t.TempDir()
	certPath := filepath.Join(dir, "tls.crt")
	keyPath := filepath.Join(dir, "tls.key")
	oldCert, oldKey, _ := testPair(t, time.Now().Add(30*24*time.Hour))
	if err := os.WriteFile(certPath, oldCert, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(certPath, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, oldKey, 0o640); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(keyPath, 0o640); err != nil {
		t.Fatal(err)
	}
	// A leftover staging file must not determine the new key's permissions.
	if err := os.WriteFile(keyPath+".new", nil, 0o600); err != nil {
		t.Fatal(err)
	}
	newCert, newKey, _ := testPair(t, time.Now().Add(40*24*time.Hour))
	if err := AtomicReplace(certPath, keyPath, string(newCert), string(newKey)); err != nil {
		t.Fatal(err)
	}
	checkMode(t, certPath, 0o644)
	checkMode(t, keyPath, 0o640)
}

func checkMode(t *testing.T, path string, want os.FileMode) {
	t.Helper()
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != want {
		t.Fatalf("%s mode=%o want %o", path, info.Mode().Perm(), want)
	}
}
