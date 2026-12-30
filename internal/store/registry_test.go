package store_test

import (
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/nostreka/wepwawet/internal/authority"
	"github.com/nostreka/wepwawet/internal/store"
	"github.com/nostreka/wepwawet/internal/token"
)

const (
	blobA = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	blobB = "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	blobC = "sha256:cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"
)

// Catches: a named version being overwritten with different bytes, another
// repository publishing into a family it does not own, retention deleting a
// stream head or a blob a record still references, and explicit deletion
// reaching a first-party revision.
func TestGenericArtifactStreamsAndRetention(t *testing.T) {
	database, err := store.Open(filepath.Join(t.TempDir(), "wepwawet.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()

	bind := func(path string, projectID int64) store.Repository {
		issued, err := token.New()
		if err != nil {
			t.Fatal(err)
		}
		bound, err := database.BindRepository(store.Binding{
			Forge: "onedev", ProjectPath: path, ProjectID: projectID, DefaultBranch: "main",
			TokenID: issued.ID, TokenVerifier: issued.Verifier,
			TokenAuthority: authority.RepositoryPath("onedev", projectID),
		})
		if err != nil {
			t.Fatal(err)
		}
		return bound
	}
	seszat := bind("nostreka/seszat", 8)
	other := bind("nostreka/other", 9)
	commit := "9d525df00005d8a619a3922d16b3da00fda27c93"

	first, idempotent, err := database.PublishArtifact(seszat.ID, seszat.ProjectPath, commit,
		"seszat", "1.0.0", "linux-x86-64", blobA, 100)
	if err != nil || idempotent {
		t.Fatalf("first publication: %+v %t %v", first, idempotent, err)
	}
	if _, repeat, err := database.PublishArtifact(seszat.ID, seszat.ProjectPath, commit,
		"seszat", "1.0.0", "linux-x86-64", blobA, 100); err != nil || !repeat {
		t.Fatalf("exact retry was not idempotent: %t %v", repeat, err)
	}
	if _, _, err := database.PublishArtifact(seszat.ID, seszat.ProjectPath, commit,
		"seszat", "1.0.0", "linux-x86-64", blobB, 100); !errors.Is(err, store.ErrArtifactImmutable) {
		t.Fatalf("different bytes under an existing version returned %v", err)
	}
	if _, _, err := database.PublishArtifact(other.ID, other.ProjectPath, commit,
		"seszat", "2.0.0", "linux-x86-64", blobB, 100); !errors.Is(err, store.ErrFamilyOwned) {
		t.Fatalf("foreign repository publication returned %v", err)
	}

	// Imports advance their own stream and never expire; the same name cannot
	// change bytes on import either.
	imported, _, err := database.ImportArtifact("tod", "4.2.1", "linux-amd64", blobB, 50,
		"onedev", "https://example.test/tod", "jamie", blobB)
	if err != nil || imported.Origin != store.OriginExternalImport {
		t.Fatalf("import: %+v %v", imported, err)
	}
	if _, _, err := database.ImportArtifact("tod", "4.2.1", "linux-amd64", blobC, 50,
		"onedev", "", "jamie", ""); !errors.Is(err, store.ErrArtifactImmutable) {
		t.Fatalf("import overwrite returned %v", err)
	}

	// A newer publication supersedes the previous head, which expires after
	// the grace period while the head and the import stay.
	second, _, err := database.PublishArtifact(seszat.ID, seszat.ProjectPath, commit,
		"seszat", "1.0.1", "linux-x86-64", blobC, 120)
	if err != nil || second.Ordinal != 2 {
		t.Fatalf("second publication: %+v %v", second, err)
	}
	expired, err := database.ExpiredArtifacts(-time.Second)
	if err != nil || len(expired) != 1 || expired[0].Version != "1.0.0" {
		t.Fatalf("expired = %+v %v", expired, err)
	}
	if err := database.DeleteExpiredArtifact(expired[0].ID); err != nil {
		t.Fatal(err)
	}
	if _, err := database.ArtifactByName("seszat", "1.0.0", "linux-x86-64"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("expired revision still resolves: %v", err)
	}

	// Blob metadata outlives records only until nothing references the bytes.
	unreferenced, err := database.UnreferencedBlobs()
	if err != nil || len(unreferenced) != 1 || unreferenced[0] != blobA {
		t.Fatalf("unreferenced = %v %v", unreferenced, err)
	}
	if err := database.ForgetBlob(blobC); err == nil {
		t.Fatal("a referenced blob was forgotten")
	}
	if err := database.ForgetBlob(blobA); err != nil {
		t.Fatal(err)
	}

	// Explicit deletion is for imports only.
	if _, err := database.DeleteImportedArtifact("seszat", "1.0.1", "linux-x86-64"); !errors.Is(err, store.ErrArtifactNotImported) {
		t.Fatalf("first-party explicit deletion returned %v", err)
	}
	if _, err := database.DeleteImportedArtifact("tod", "4.2.1", "linux-amd64"); err != nil {
		t.Fatal(err)
	}

	// The registry client identity can never become an enrollable target.
	if err := database.CreateTarget("wepwawet-registry", []string{"proof"}); err == nil {
		t.Fatal("the reserved registry client id was accepted as a target")
	}
}
