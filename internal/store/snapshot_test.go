package store_test

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/nostreka/wepwawet/internal/store"
)

// Catches: a restored control-plane database missing repository, deployment,
// target or operation identities, and a restore that overwrites an existing
// database.
func TestSnapshotRestoresTheSameIdentities(t *testing.T) {
	root := t.TempDir()
	live := filepath.Join(root, "live", "wepwawet.db")
	if err := os.MkdirAll(filepath.Dir(live), 0o700); err != nil {
		t.Fatal(err)
	}
	database, err := store.Open(live)
	if err != nil {
		t.Fatal(err)
	}
	bound, err := database.BindRepository(store.Binding{
		Forge: "onedev", ProjectPath: "nostreka/homepage/deployment", ProjectID: 42,
		DefaultBranch: "main", TokenID: "tok-1", TokenVerifier: "verifier",
		TokenAuthority: "kv/data/wepwawet/repositories/onedev/42",
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := database.AttachDeployment(bound.ID, "nostreka-homepage"); err != nil {
		t.Fatal(err)
	}
	if err := database.CreateTarget("alder", []string{"compose"}); err != nil {
		t.Fatal(err)
	}
	if _, err := database.QueueOperation("alder", "proof.marker"); err != nil {
		t.Fatal(err)
	}
	source, err := database.Identities()
	if err != nil {
		t.Fatal(err)
	}
	if err := database.Close(); err != nil {
		t.Fatal(err)
	}

	artifact := filepath.Join(root, "staging", store.SnapshotArtifact)
	if err := store.Snapshot(live, artifact); err != nil {
		t.Fatal(err)
	}
	copied, err := store.IdentitiesAt(artifact)
	if err != nil {
		t.Fatal(err)
	}
	if copied != source {
		t.Fatalf("VACUUM INTO identities %+v do not match the live source %+v", copied, source)
	}
	manifest, err := store.WriteManifest(artifact)
	if err != nil {
		t.Fatal(err)
	}
	if manifest.Identities == nil || *manifest.Identities != source {
		t.Fatalf("manifest identities %+v do not describe the live state %+v",
			manifest.Identities, source)
	}
	if _, err := store.ReadManifest(artifact); err != nil {
		t.Fatal(err)
	}

	dest := filepath.Join(root, "disposable", "wepwawet.db")
	if err := store.InstallArtifact(artifact, dest); err != nil {
		t.Fatal(err)
	}
	if err := store.InstallArtifact(artifact, dest); err == nil {
		t.Fatal("install overwrote an existing database")
	}

	opened, err := store.Open(dest)
	if err != nil {
		t.Fatal(err)
	}
	defer opened.Close()
	version, err := opened.SchemaVersion()
	if err != nil {
		t.Fatal(err)
	}
	if version != manifest.SchemaVersion {
		t.Fatalf("restored schema %d, artifact %d", version, manifest.SchemaVersion)
	}
	readBack, err := opened.Identities()
	if err != nil {
		t.Fatal(err)
	}
	if readBack != source {
		t.Fatalf("restored identities %+v differ from the source %+v", readBack, source)
	}
}
