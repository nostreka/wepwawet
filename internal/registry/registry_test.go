package registry_test

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/nostreka/wepwawet/internal/registry"
	"github.com/nostreka/wepwawet/internal/store"
)

// windowBlobs is a byte store whose Delete runs one callback at the exact
// moment retention releases the bytes. That callback stands in for another
// process publishing into the window between the sweep's unreferenced read
// and its byte deletion.
type windowBlobs struct {
	present  map[string]bool
	onDelete func(digest string)
}

func (b *windowBlobs) Has(_ context.Context, digest string) (bool, error) {
	return b.present[digest], nil
}

func (b *windowBlobs) Put(_ context.Context, digest string, _ int64, body io.Reader) error {
	if _, err := io.Copy(io.Discard, body); err != nil {
		return err
	}
	b.present[digest] = true
	return nil
}

func (b *windowBlobs) Open(_ context.Context, digest string) (io.ReadCloser, int64, error) {
	if !b.present[digest] {
		return nil, 0, os.ErrNotExist
	}
	return io.NopCloser(strings.NewReader("")), 0, nil
}

func (b *windowBlobs) Delete(_ context.Context, digest string) error {
	if b.onDelete != nil {
		b.onDelete(digest)
	}
	if !b.present[digest] {
		return os.ErrNotExist
	}
	delete(b.present, digest)
	return nil
}

const (
	revisionOne = "1111111111111111111111111111111111111111"
	revisionTwo = "2222222222222222222222222222222222222222"
	digestOne   = "sha256:1111111111111111111111111111111111111111111111111111111111111111"
	digestTwo   = "sha256:2222222222222222222222222222222222222222222222222222222222222222"
)

// Catches: a publication that commits its metadata while the sweep is deleting
// that same digest's bytes leaves a registry record whose artifact can never be
// fetched again. The sweep's reference-aware predicates all re-check the
// database, but the byte deletion is not covered by any of them.
func TestSweepDoesNotStrandBytesOfAConcurrentPublication(t *testing.T) {
	database, err := store.Open(filepath.Join(t.TempDir(), "wepwawet.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer database.Close()

	// A superseded managed-host runtime is collectible with no grace clock, so
	// two promotions are the whole fixture: the first becomes the sweep's
	// retention candidate, the second is the current revision it keeps.
	if _, _, err := database.PromoteHostRuntime(revisionOne, digestOne, 10); err != nil {
		t.Fatalf("promote first runtime: %v", err)
	}
	if _, _, err := database.PromoteHostRuntime(revisionTwo, digestTwo, 10); err != nil {
		t.Fatalf("promote second runtime: %v", err)
	}

	blobs := &windowBlobs{present: map[string]bool{digestOne: true, digestTwo: true}}
	var importErr error
	blobs.onDelete = func(digest string) {
		if digest != digestOne {
			return
		}
		// Another publisher has already streamed these exact bytes and is now
		// committing the record that names them.
		_, _, importErr = database.ImportArtifact("reused-payload", "1.0", "linux-amd64",
			digestOne, 10, "vendor", "", "operator", "")
	}

	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	sweepErr := registry.Sweep(context.Background(), database, blobs, log)

	// The invariant, whichever way the race resolved: a record that survives
	// must still have its bytes. Refusing the publication satisfies it; so does
	// keeping the bytes. Committing the record and deleting the bytes does not.
	if importErr == nil {
		artifact, err := database.ArtifactByName("reused-payload", "1.0", "linux-amd64")
		if err != nil {
			t.Fatalf("read the committed publication: %v", err)
		}
		if !blobs.present[artifact.Digest] {
			t.Fatalf("registry record %s/%s names digest %s, but the sweep deleted its bytes"+
				" (sweep error: %v)", artifact.Family, artifact.Version, artifact.Digest, sweepErr)
		}
		return
	}
	// A refusal is only the right one when it names the running sweep, so this
	// cannot start passing because publication broke for some other reason.
	if !errors.Is(importErr, store.ErrArtifactRegistryBusy) {
		t.Fatalf("publication was refused, but not by retention exclusion: %v", importErr)
	}
	if _, err := database.ArtifactByName("reused-payload", "1.0", "linux-amd64"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("a refused publication left a record behind: %v", err)
	}
}

// Catches: retention silently skipping its work while a publication holds the
// registry, so an operator sees success and the bytes are never released.
func TestSweepCollectsSupersededRuntimeWhenNothingElseRuns(t *testing.T) {
	database, err := store.Open(filepath.Join(t.TempDir(), "wepwawet.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer database.Close()

	if _, _, err := database.PromoteHostRuntime(revisionOne, digestOne, 10); err != nil {
		t.Fatalf("promote first runtime: %v", err)
	}
	if _, _, err := database.PromoteHostRuntime(revisionTwo, digestTwo, 10); err != nil {
		t.Fatalf("promote second runtime: %v", err)
	}

	blobs := &windowBlobs{present: map[string]bool{digestOne: true, digestTwo: true}}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	if err := registry.Sweep(context.Background(), database, blobs, log); err != nil {
		t.Fatalf("sweep: %v", err)
	}
	if blobs.present[digestOne] {
		t.Fatal("the superseded runtime's bytes were not released")
	}
	if !blobs.present[digestTwo] {
		t.Fatal("the current runtime's bytes were released")
	}
	if _, err := database.ArtifactByName(store.HostRuntimeFamily, revisionOne, store.HostRuntimeVariant); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("the superseded runtime record survived: %v", err)
	}
}
