// Package registry carries the generic artifact registry's shared rules: the
// naming grammar, the fixed first-party grace period and the reference-aware
// retention sweep both the server and the operator CLI run.
package registry

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"os"
	"regexp"
	"time"

	"github.com/nostreka/wepwawet/internal/store"
)

// FirstPartyGrace is the fixed period a superseded first-party revision
// remains retrievable after leaving its stream head. Ordinary imports never
// expire; managed-host runtime imports use current/in-flight retention.
const FirstPartyGrace = 72 * time.Hour

var (
	namePattern    = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,63}$`)
	versionPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`)
)

// ValidName reports whether a family or platform-variant name is acceptable.
func ValidName(name string) bool { return namePattern.MatchString(name) }

// ValidVersion reports whether a version name is acceptable.
func ValidVersion(version string) bool { return versionPattern.MatchString(version) }

// BlobStore is the byte transport the registry streams through.
type BlobStore interface {
	Has(ctx context.Context, digest string) (bool, error)
	Put(ctx context.Context, digest string, size int64, body io.Reader) error
	Open(ctx context.Context, digest string) (io.ReadCloser, int64, error)
	Delete(ctx context.Context, digest string) error
}

// Sweep applies retention: ordinary first-party records receive their grace
// period, while managed-host runtimes retain only the current and operation-
// pinned revisions. It then deletes blobs no record references and forgets
// their metadata only after byte deletion succeeds.
func Sweep(ctx context.Context, st *store.Store, blobs BlobStore, log *slog.Logger) error {
	// Byte deletion cannot re-check the database the way the record predicates
	// do: once the bytes are gone a later reference has nothing to fall back
	// on. Excluding publishers for the whole sweep is what keeps the
	// unreferenced read true at the moment each delete acts on it.
	guard, err := st.LockArtifactRetention()
	if err != nil {
		return err
	}
	defer guard.Close()

	expired, err := st.ExpiredArtifacts(FirstPartyGrace)
	if err != nil {
		return err
	}
	for _, artifact := range expired {
		if err := st.DeleteExpiredArtifact(artifact.ID); err != nil {
			return err
		}
		log.Info("artifact collected", "family", artifact.Family, "version", artifact.Version,
			"variant", artifact.Variant, "digest", artifact.Digest)
	}
	unreferenced, err := st.UnreferencedBlobs()
	if err != nil {
		return err
	}
	for _, digest := range unreferenced {
		if err := blobs.Delete(ctx, digest); err != nil && !errors.Is(err, os.ErrNotExist) {
			// A store that cannot be reached leaves the blob row in place; the
			// next sweep retries forward.
			log.Warn("blob deletion failed", "digest", digest, "error", err)
			continue
		}
		if err := st.ForgetBlob(digest); err != nil {
			return err
		}
		log.Info("blob released", "digest", digest)
	}
	return nil
}
