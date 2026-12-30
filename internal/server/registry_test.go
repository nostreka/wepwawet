package server_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"testing"

	"github.com/nostreka/wepwawet/internal/server"
	"github.com/nostreka/wepwawet/internal/store"
	"github.com/nostreka/wepwawet/internal/token"
)

// memoryBlobs is an in-memory registry.BlobStore that verifies digests like
// the real byte store does.
type memoryBlobs struct {
	mu    sync.Mutex
	blobs map[string][]byte
}

func (m *memoryBlobs) Has(_ context.Context, digest string) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	_, ok := m.blobs[digest]
	return ok, nil
}

func (m *memoryBlobs) Put(_ context.Context, digest string, _ int64, body io.Reader) error {
	content, err := io.ReadAll(body)
	if err != nil {
		return err
	}
	sum := sha256.Sum256(content)
	if computed := "sha256:" + hex.EncodeToString(sum[:]); computed != digest {
		return fmt.Errorf("digest mismatch: %s", computed)
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.blobs == nil {
		m.blobs = map[string][]byte{}
	}
	m.blobs[digest] = content
	return nil
}

func (m *memoryBlobs) Open(_ context.Context, digest string) (io.ReadCloser, int64, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	content, ok := m.blobs[digest]
	if !ok {
		return nil, 0, os.ErrNotExist
	}
	return io.NopCloser(bytes.NewReader(content)), int64(len(content)), nil
}

func (m *memoryBlobs) Delete(_ context.Context, digest string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.blobs, digest)
	return nil
}

// Catches: a publication without a successful default-branch build entering
// the registry, an existing version being overwritten with different bytes,
// and a retrieval answering different bytes or digest than were published.
func TestGenericArtifactPublishAndFetch(t *testing.T) {
	database, err := store.Open(filepath.Join(t.TempDir(), "wepwawet.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()

	productToken, err := token.New()
	if err != nil {
		t.Fatal(err)
	}
	product := bindRepository(t, database, "nostreka/seszat", 8, productToken)
	commit := "9d525df00005d8a619a3922d16b3da00fda27c93"
	forgeAPI := &fakeForge{greenBuilds: map[string]bool{
		product.ProjectPath + ":main:" + commit: true,
	}}
	blobs := &memoryBlobs{}
	handler := server.New(database, forgeAPI, &fakeAuthority{},
		slog.New(slog.NewTextHandler(io.Discard, nil))).WithArtifactStore(blobs).Handler()

	content := []byte("seszat linux build")
	sum := sha256.Sum256(content)
	digest := "sha256:" + hex.EncodeToString(sum[:])
	publish := func(bearer, version, digest, commit string, body []byte) *httptest.ResponseRecorder {
		request := httptest.NewRequest(http.MethodPost,
			"/api/v1/registry/seszat/"+version+"/linux-x86-64", bytes.NewReader(body))
		request.Header.Set("Authorization", "Bearer "+bearer)
		request.Header.Set("X-Wepwawet-Digest", digest)
		request.Header.Set("X-Wepwawet-Source-Commit", commit)
		recorder := httptest.NewRecorder()
		handler.ServeHTTP(recorder, request)
		return recorder
	}

	otherCommit := "1111111111111111111111111111111111111111"
	if code := publish(productToken.Value, "1.0.0", digest, otherCommit, content).Code; code != http.StatusUnprocessableEntity {
		t.Fatalf("a commit without a green build returned %d", code)
	}
	first := publish(productToken.Value, "1.0.0", digest, commit, content)
	if first.Code != http.StatusOK {
		t.Fatalf("publication returned %d: %s", first.Code, first.Body.String())
	}
	var record struct {
		Origin     string `json:"origin"`
		Digest     string `json:"digest"`
		Idempotent bool   `json:"idempotent"`
	}
	decode(t, first.Body.Bytes(), &record)
	if record.Origin != store.OriginRepositoryBuild || record.Digest != digest || record.Idempotent {
		t.Fatalf("unexpected record: %+v", record)
	}
	repeat := publish(productToken.Value, "1.0.0", digest, commit, content)
	if repeat.Code != http.StatusOK {
		t.Fatalf("retry returned %d", repeat.Code)
	}
	decode(t, repeat.Body.Bytes(), &record)
	if !record.Idempotent {
		t.Fatal("exact retry was not idempotent")
	}

	tampered := []byte("different bytes")
	tamperedSum := sha256.Sum256(tampered)
	tamperedDigest := "sha256:" + hex.EncodeToString(tamperedSum[:])
	forgeAPI.greenBuilds[product.ProjectPath+":main:"+commit] = true
	if code := publish(productToken.Value, "1.0.0", tamperedDigest, commit, tampered).Code; code != http.StatusConflict {
		t.Fatalf("overwriting a version with different bytes returned %d", code)
	}

	fetch := httptest.NewRequest(http.MethodGet, "/api/v1/registry/seszat/1.0.0/linux-x86-64", nil)
	fetch.Header.Set("Authorization", "Bearer "+productToken.Value)
	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, fetch)
	if recorder.Code != http.StatusOK || !bytes.Equal(recorder.Body.Bytes(), content) {
		t.Fatalf("fetch returned %d with %d bytes", recorder.Code, recorder.Body.Len())
	}
	if got := recorder.Header().Get("X-Wepwawet-Digest"); got != digest {
		t.Fatalf("fetch digest header = %q", got)
	}

	anonymous := httptest.NewRequest(http.MethodGet, "/api/v1/registry/seszat/1.0.0/linux-x86-64", nil)
	recorder = httptest.NewRecorder()
	handler.ServeHTTP(recorder, anonymous)
	if recorder.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated fetch returned %d", recorder.Code)
	}
}

// Catches: a publication into a family another repository owns streaming its
// bytes into the store before the record is refused, which leaves blobs no
// record names and reference-aware retention can never release.
func TestGenericArtifactForeignFamilyStoresNothing(t *testing.T) {
	database, err := store.Open(filepath.Join(t.TempDir(), "wepwawet.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()

	ownerToken, err := token.New()
	if err != nil {
		t.Fatal(err)
	}
	intruderToken, err := token.New()
	if err != nil {
		t.Fatal(err)
	}
	owner := bindRepository(t, database, "nostreka/seszat", 8, ownerToken)
	intruder := bindRepository(t, database, "nostreka/kata", 32, intruderToken)
	commit := "9d525df00005d8a619a3922d16b3da00fda27c93"
	forgeAPI := &fakeForge{greenBuilds: map[string]bool{
		owner.ProjectPath + ":main:" + commit:    true,
		intruder.ProjectPath + ":main:" + commit: true,
	}}
	blobs := &memoryBlobs{}
	handler := server.New(database, forgeAPI, &fakeAuthority{},
		slog.New(slog.NewTextHandler(io.Discard, nil))).WithArtifactStore(blobs).Handler()

	publish := func(bearer, version string, body []byte) *httptest.ResponseRecorder {
		sum := sha256.Sum256(body)
		request := httptest.NewRequest(http.MethodPost,
			"/api/v1/registry/seszat/"+version+"/linux-x86-64", bytes.NewReader(body))
		request.Header.Set("Authorization", "Bearer "+bearer)
		request.Header.Set("X-Wepwawet-Digest", "sha256:"+hex.EncodeToString(sum[:]))
		request.Header.Set("X-Wepwawet-Source-Commit", commit)
		recorder := httptest.NewRecorder()
		handler.ServeHTTP(recorder, request)
		return recorder
	}

	if code := publish(ownerToken.Value, "1.0.0", []byte("owner build")).Code; code != http.StatusOK {
		t.Fatalf("the owning repository could not publish: %d", code)
	}
	foreign := []byte("intruder build")
	if code := publish(intruderToken.Value, "2.0.0", foreign).Code; code != http.StatusForbidden {
		t.Fatalf("publishing into another repository's family returned %d", code)
	}
	foreignSum := sha256.Sum256(foreign)
	stored, err := blobs.Has(context.Background(), "sha256:"+hex.EncodeToString(foreignSum[:]))
	if err != nil {
		t.Fatal(err)
	}
	if stored {
		t.Fatal("the refused publication left its bytes on the store")
	}
}
