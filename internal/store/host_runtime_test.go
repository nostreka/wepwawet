package store_test

import (
	"errors"
	"fmt"
	"path/filepath"
	"testing"
	"time"

	"github.com/nostreka/wepwawet/internal/store"
)

func importHostRuntime(t *testing.T, database *store.Store, generation int) store.GenericArtifact {
	t.Helper()
	commit := fmt.Sprintf("%040x", generation)
	digest := fmt.Sprintf("sha256:%064x", generation)
	artifact, _, err := database.PromoteHostRuntime(commit, digest, int64(generation+1))
	if err != nil {
		t.Fatal(err)
	}
	return artifact
}

// Catches: invalid release metadata entering the reserved stream, an operation
// retry selecting a newer runtime after restart, or deletion removing its pin.
func TestHostRuntimePinSurvivesPromotionAndRestart(t *testing.T) {
	path := filepath.Join(t.TempDir(), "wepwawet.db")
	database, err := store.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	first := importHostRuntime(t, database, 1)
	if first.Origin != store.OriginExternalImport || first.Vendor != store.HostRuntimeVendor ||
		first.Family != store.HostRuntimeFamily || first.Variant != store.HostRuntimeVariant {
		t.Fatalf("runtime provenance = %+v", first)
	}
	if _, _, err := database.PromoteHostRuntime("short", first.Digest, first.Size); err == nil {
		t.Fatal("short source revision was promoted")
	}
	if _, _, err := database.PromoteHostRuntime(first.Version, "sha256:invalid", first.Size); err == nil {
		t.Fatal("invalid runtime digest was promoted")
	}
	pinned, err := database.PinHostRuntime("operation-1")
	if err != nil || pinned.ID != first.ID {
		t.Fatalf("first pin = %+v, %v", pinned, err)
	}
	second := importHostRuntime(t, database, 2)
	current, err := database.CurrentHostRuntime()
	if err != nil || current.ID != second.ID {
		t.Fatalf("current runtime = %+v, %v", current, err)
	}
	repeated, idempotent, err := database.PromoteHostRuntime(first.Version, first.Digest, first.Size)
	if err != nil || !idempotent || repeated.ID != first.ID {
		t.Fatalf("repeated old promotion = %+v, idempotent=%t, %v", repeated, idempotent, err)
	}
	if current, err = database.CurrentHostRuntime(); err != nil || current.ID != second.ID {
		t.Fatalf("old repeat changed current runtime = %+v, %v", current, err)
	}
	if _, _, err := database.ImportArtifact(store.HostRuntimeFamily, first.Version,
		store.HostRuntimeVariant, first.Digest, first.Size, store.HostRuntimeVendor,
		"", "operator", first.Digest); !errors.Is(err, store.ErrHostRuntimeReserved) {
		t.Fatalf("generic runtime import returned %v", err)
	}
	if _, _, err := database.PublishArtifact(0, "nostreka/wepwawet", first.Version,
		store.HostRuntimeFamily, first.Version, store.HostRuntimeVariant, first.Digest,
		first.Size); !errors.Is(err, store.ErrHostRuntimeReserved) {
		t.Fatalf("repository runtime publication returned %v", err)
	}
	if pinned, err = database.PinHostRuntime("operation-1"); err != nil || pinned.ID != first.ID {
		t.Fatalf("resumed pin = %+v, %v", pinned, err)
	}
	if _, err := database.DeleteImportedArtifact(first.Family, first.Version, first.Variant); !errors.Is(err, store.ErrArtifactReferenced) {
		t.Fatalf("pinned runtime deletion returned %v", err)
	}
	if _, err := database.DeleteImportedArtifact(second.Family, second.Version, second.Variant); !errors.Is(err, store.ErrArtifactReferenced) {
		t.Fatalf("current runtime deletion returned %v", err)
	}
	if err := database.Close(); err != nil {
		t.Fatal(err)
	}

	database, err = store.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	pinned, err = database.HostRuntimePin("operation-1")
	if err != nil || pinned.ID != first.ID {
		t.Fatalf("restored pin = %+v, %v", pinned, err)
	}
	if err := database.ReleaseHostRuntime("operation-1"); err != nil {
		t.Fatal(err)
	}
	if err := database.ReleaseHostRuntime("operation-1"); err != nil {
		t.Fatalf("repeated release: %v", err)
	}
	if _, err := database.HostRuntimePin("operation-1"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("released pin returned %v", err)
	}
}

// Catches: the periodic registry sweep retaining every imported worker runtime
// forever, or deleting the current or operation-pinned revision.
func TestHostRuntimeRetentionKeepsCurrentAndPinned(t *testing.T) {
	database, err := store.Open(filepath.Join(t.TempDir(), "wepwawet.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()

	pinned := importHostRuntime(t, database, 1)
	if _, err := database.PinHostRuntime("replacement-1"); err != nil {
		t.Fatal(err)
	}
	var current store.GenericArtifact
	for generation := 2; generation <= 40; generation++ {
		current = importHostRuntime(t, database, generation)
	}
	unrelated, _, err := database.ImportArtifact("tool", "1.0.0", "linux-amd64",
		"sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", 10,
		"example", "", "operator", "")
	if err != nil {
		t.Fatal(err)
	}

	expired, err := database.ExpiredArtifacts(72 * time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if len(expired) != 38 {
		t.Fatalf("collectible runtimes = %d, want 38", len(expired))
	}
	for _, artifact := range expired {
		if artifact.Family != store.HostRuntimeFamily || artifact.ID == pinned.ID || artifact.ID == current.ID {
			t.Fatalf("unexpected collectible artifact: %+v", artifact)
		}
		if err := database.DeleteExpiredArtifact(artifact.ID); err != nil {
			t.Fatal(err)
		}
	}
	runtimes, err := database.GenericArtifacts(store.HostRuntimeFamily)
	if err != nil || len(runtimes) != 2 || runtimes[0].ID != pinned.ID || runtimes[1].ID != current.ID {
		t.Fatalf("retained runtimes = %+v, %v", runtimes, err)
	}
	if _, err := database.ArtifactByName(unrelated.Family, unrelated.Version, unrelated.Variant); err != nil {
		t.Fatalf("ordinary import was collected: %v", err)
	}

	if err := database.ReleaseHostRuntime("replacement-1"); err != nil {
		t.Fatal(err)
	}
	expired, err = database.ExpiredArtifacts(72 * time.Hour)
	if err != nil || len(expired) != 1 || expired[0].ID != pinned.ID {
		t.Fatalf("released runtime collectible = %+v, %v", expired, err)
	}
}
