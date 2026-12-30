package blob_test

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"errors"
	"io"
	"log/slog"
	"math/big"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/nostreka/wepwawet/internal/blob"
	"github.com/nostreka/wepwawet/internal/identity"
)

// Catches: bytes accepted under a digest they do not hash to, an unmounted
// root silently filled, and a caller without the registry identity reaching
// the byte store.
func TestBlobStoreVerifiesBytesAndCallers(t *testing.T) {
	root := t.TempDir()
	if _, err := blob.NewStore(root); err == nil {
		t.Fatal("a root without the availability marker was accepted")
	}
	if err := os.WriteFile(filepath.Join(root, blob.MarkerFile), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	store, err := blob.NewStore(root)
	if err != nil {
		t.Fatal(err)
	}

	content := []byte("artifact bytes")
	sum := sha256.Sum256(content)
	digest := "sha256:" + hex.EncodeToString(sum[:])
	wrong := "sha256:" + hex.EncodeToString(bytes.Repeat([]byte{0x11}, 32))

	if _, err := store.Put(wrong, bytes.NewReader(content)); !errors.Is(err, blob.ErrDigestMismatch) {
		t.Fatalf("mismatched bytes returned %v", err)
	}
	if has, _ := store.Has(wrong); has {
		t.Fatal("mismatched bytes were stored")
	}
	created, err := store.Put(digest, bytes.NewReader(content))
	if err != nil || !created {
		t.Fatalf("first put: %t %v", created, err)
	}
	created, err = store.Put(digest, bytes.NewReader(content))
	if err != nil || created {
		t.Fatalf("identical bytes were not deduplicated: %t %v", created, err)
	}
	reader, size, err := store.Open(digest)
	if err != nil || size != int64(len(content)) {
		t.Fatalf("open: %d %v", size, err)
	}
	returned, _ := io.ReadAll(reader)
	reader.Close()
	if !bytes.Equal(returned, content) {
		t.Fatal("stored bytes differ")
	}
	if err := store.Delete(digest); err != nil {
		t.Fatal(err)
	}
	if err := store.Delete(digest); err != nil {
		t.Fatalf("deleting a missing blob failed: %v", err)
	}

	// The handler serves only the reserved registry client identity.
	if _, err := store.Put(digest, bytes.NewReader(content)); err != nil {
		t.Fatal(err)
	}
	handler := blob.Handler(store, slog.New(slog.NewTextHandler(io.Discard, nil)))
	get := func(cert *x509.Certificate) int {
		request := httptest.NewRequest("GET", "/blob/v1/blobs/"+digest, nil)
		if cert != nil {
			request.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{cert}}
		}
		recorder := httptest.NewRecorder()
		handler.ServeHTTP(recorder, request)
		return recorder.Code
	}
	if code := get(nil); code != 401 {
		t.Fatalf("no client certificate returned %d", code)
	}
	if code := get(certificateWithURI(t, identity.URI("alder"))); code != 403 {
		t.Fatalf("a target identity returned %d", code)
	}
	if code := get(certificateWithURI(t, identity.RegistryClientURI())); code != 200 {
		t.Fatalf("the registry client returned %d", code)
	}
}

func certificateWithURI(t *testing.T, raw string) *x509.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	uri, err := url.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "test"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		URIs:         []*url.URL{uri},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return cert
}
