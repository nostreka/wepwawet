package server_test

import (
	"bytes"
	"crypto/sha256"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/nostreka/wepwawet/internal/apppackage"
	"github.com/nostreka/wepwawet/internal/server"
	"github.com/nostreka/wepwawet/internal/store"
	"github.com/nostreka/wepwawet/internal/token"
)

// Catches: a green pipeline publishing malformed application bytes advances an
// automatic installation stream before the executor can reject the package.
func TestApplicationPublicationRejectsMalformedPackage(t *testing.T) {
	database, err := store.Open(filepath.Join(t.TempDir(), "store.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	bearer, err := token.New()
	if err != nil {
		t.Fatal(err)
	}
	product := bindRepository(t, database, "nostreka/new-tool", 8, bearer)
	commit := "1111111111111111111111111111111111111111"
	forge := &fakeForge{greenBuilds: map[string]bool{product.ProjectPath + ":main:" + commit: true}}
	blobs := &memoryBlobs{}
	handler := server.New(database, forge, &fakeAuthority{}, slog.New(slog.NewTextHandler(io.Discard, nil))).WithArtifactStore(blobs).Handler()
	content := []byte("not an application archive")
	request := httptest.NewRequest(http.MethodPost, "/api/v1/registry/new-tool/v1/application-linux-amd64", bytes.NewReader(content))
	request.Header.Set("Authorization", "Bearer "+bearer.Value)
	request.Header.Set("X-Wepwawet-Source-Commit", commit)
	request.Header.Set("X-Wepwawet-Digest", fmt.Sprintf("sha256:%x", sha256.Sum256(content)))
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusBadRequest {
		t.Fatalf("malformed package publication = %d: %s", response.Code, response.Body.String())
	}
	if _, err := database.ArtifactStreamHead("new-tool", "application-linux-amd64"); err != store.ErrNotFound {
		t.Fatalf("malformed package became stream head: %v", err)
	}
	if len(blobs.blobs) != 0 {
		t.Fatal("malformed package left published bytes")
	}
	// A valid package for a previously unknown product uses the same endpoint.
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "tool"), []byte("#!/bin/sh\necho new-tool\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	var archive bytes.Buffer
	if err := apppackage.Pack(root, apppackage.Manifest{Version: 1, Application: "new-tool", Platform: "linux/amd64", Commands: map[string]string{"new-tool": "tool"}}, &archive); err != nil {
		t.Fatal(err)
	}
	request = httptest.NewRequest(http.MethodPost, "/api/v1/registry/new-tool/v1/application-linux-amd64", bytes.NewReader(archive.Bytes()))
	request.Header.Set("Authorization", "Bearer "+bearer.Value)
	request.Header.Set("X-Wepwawet-Source-Commit", commit)
	digest := fmt.Sprintf("sha256:%x", sha256.Sum256(archive.Bytes()))
	request.Header.Set("X-Wepwawet-Digest", digest)
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("valid package publication = %d: %s", response.Code, response.Body.String())
	}
	head, err := database.ArtifactStreamHead("new-tool", "application-linux-amd64")
	if err != nil || head.Digest != digest || head.SourceCommit != commit {
		t.Fatalf("published package identity = %+v, %v", head, err)
	}

}
