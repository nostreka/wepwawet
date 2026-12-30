package server_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"sync"
	"testing"

	"github.com/nostreka/wepwawet/internal/registry"
	"github.com/nostreka/wepwawet/internal/server"
	"github.com/nostreka/wepwawet/internal/store"
	"github.com/nostreka/wepwawet/internal/token"
)

// sweepingBlobs runs the retention sweep from inside Put, which is exactly the
// interval a publication has streamed its bytes but has not yet committed the
// record naming them. The sweep runs on a second store handle, the way the
// operator CLI sweeps from its own process against the same database.
type sweepingBlobs struct {
	mu      sync.Mutex
	blobs   map[string][]byte
	onPut   func()
	putOnce sync.Once
}

func (b *sweepingBlobs) Has(_ context.Context, digest string) (bool, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	_, ok := b.blobs[digest]
	return ok, nil
}

func (b *sweepingBlobs) Put(_ context.Context, digest string, _ int64, body io.Reader) error {
	content, err := io.ReadAll(body)
	if err != nil {
		return err
	}
	sum := sha256.Sum256(content)
	if computed := "sha256:" + hex.EncodeToString(sum[:]); computed != digest {
		return errors.New("digest mismatch: " + computed)
	}
	b.mu.Lock()
	b.blobs[digest] = content
	b.mu.Unlock()
	if b.onPut != nil {
		b.putOnce.Do(b.onPut)
	}
	return nil
}

func (b *sweepingBlobs) Open(_ context.Context, digest string) (io.ReadCloser, int64, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	content, ok := b.blobs[digest]
	if !ok {
		return nil, 0, errors.New("no such blob")
	}
	return io.NopCloser(bytes.NewReader(content)), int64(len(content)), nil
}

func (b *sweepingBlobs) Delete(_ context.Context, digest string) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	delete(b.blobs, digest)
	return nil
}

func (b *sweepingBlobs) has(digest string) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	_, ok := b.blobs[digest]
	return ok
}

// Catches: retention releasing a digest's bytes during the interval in which a
// publication has uploaded them but has not yet committed its record, leaving a
// registry entry whose artifact can never be fetched. The record predicates
// cannot see this publication yet, so only holding the registry across both
// halves keeps the sweep's unreferenced read true when it deletes.
func TestPublicationHoldsRegistryAcrossBytesAndRecord(t *testing.T) {
	path := filepath.Join(t.TempDir(), "wepwawet.db")
	database, err := store.Open(path)
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer database.Close()
	// A second handle on the same database, standing in for the operator CLI
	// process running `wepwawet artifact sweep` at the wrong moment.
	operator, err := store.Open(path)
	if err != nil {
		t.Fatalf("open operator store: %v", err)
	}
	defer operator.Close()

	content := []byte("a payload that is published twice under different names")
	sum := sha256.Sum256(content)
	digest := "sha256:" + hex.EncodeToString(sum[:])
	otherContent := []byte("the runtime that supersedes it")
	otherSum := sha256.Sum256(otherContent)
	otherDigest := "sha256:" + hex.EncodeToString(otherSum[:])

	// These bytes already back a superseded managed-host runtime, so they are a
	// live retention candidate at the moment the new publication reuses them.
	const revisionOne = "1111111111111111111111111111111111111111"
	const revisionTwo = "2222222222222222222222222222222222222222"
	if _, _, err := operator.PromoteHostRuntime(revisionOne, digest, int64(len(content))); err != nil {
		t.Fatalf("promote first runtime: %v", err)
	}
	if _, _, err := operator.PromoteHostRuntime(revisionTwo, otherDigest, int64(len(otherContent))); err != nil {
		t.Fatalf("promote second runtime: %v", err)
	}

	productToken, err := token.New()
	if err != nil {
		t.Fatal(err)
	}
	product := bindRepository(t, database, "nostreka/seszat", 8, productToken)
	commit := "9d525df00005d8a619a3922d16b3da00fda27c93"
	forgeAPI := &fakeForge{greenBuilds: map[string]bool{
		product.ProjectPath + ":main:" + commit: true,
	}}

	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	blobs := &sweepingBlobs{blobs: map[string][]byte{
		digest: content, otherDigest: otherContent,
	}}
	var innerSweepErr error
	blobs.onPut = func() {
		innerSweepErr = registry.Sweep(context.Background(), operator, blobs, log)
	}
	handler := server.New(database, forgeAPI, &fakeAuthority{}, log).
		WithArtifactStore(blobs).Handler()

	request := httptest.NewRequest(http.MethodPost,
		"/api/v1/registry/seszat/1.0.0/linux-x86-64", bytes.NewReader(content))
	request.Header.Set("Authorization", "Bearer "+productToken.Value)
	request.Header.Set("X-Wepwawet-Digest", digest)
	request.Header.Set("X-Wepwawet-Source-Commit", commit)
	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, request)

	if recorder.Code != http.StatusOK {
		t.Fatalf("publication returned %d: %s", recorder.Code, recorder.Body.String())
	}
	// The sweep that ran inside the upload must have been refused by the
	// publication that was in flight, not silently succeeded.
	if !errors.Is(innerSweepErr, store.ErrArtifactRegistryBusy) {
		t.Fatalf("the sweep inside the upload was not excluded by the publication: %v", innerSweepErr)
	}
	artifact, err := database.ArtifactByName("seszat", "1.0.0", "linux-x86-64")
	if err != nil {
		t.Fatalf("read the published record: %v", err)
	}
	if !blobs.has(artifact.Digest) {
		t.Fatalf("published record names digest %s, but retention deleted its bytes", artifact.Digest)
	}

	// Retention still runs once the publication has released the registry, and
	// it now honours the reference the publication created.
	if err := registry.Sweep(context.Background(), operator, blobs, log); err != nil {
		t.Fatalf("sweep after the publication released the registry: %v", err)
	}
	if !blobs.has(digest) {
		t.Fatal("retention released bytes the new publication references")
	}
	if _, err := operator.ArtifactByName(store.HostRuntimeFamily, revisionOne, store.HostRuntimeVariant); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("retention made no progress on the superseded runtime: %v", err)
	}
}
