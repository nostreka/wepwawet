package cli

import (
	"context"
	"crypto/sha256"
	"fmt"
	"io"
	"os"
	"strings"
	"testing"

	"github.com/nostreka/wepwawet/internal/registry"
	"github.com/nostreka/wepwawet/internal/store"
)

type runtimeDownloadSource struct {
	registry.BlobStore
	body string
}

func (s runtimeDownloadSource) Open(context.Context, string) (io.ReadCloser, int64, error) {
	return io.NopCloser(strings.NewReader(s.body)), int64(len(s.body)), nil
}

// Catches: a corrupt or truncated runtime reaching SSH installation, or its
// rejected download leaving build-sized temporary files on the controller.
func TestHostRuntimeDownloadVerifiesAndCleansBytes(t *testing.T) {
	const binary = "verified runtime bytes"
	artifact := store.GenericArtifact{Digest: fmt.Sprintf("sha256:%x", sha256.Sum256([]byte(binary))), Size: int64(len(binary))}
	temporary := t.TempDir()
	t.Setenv("TMPDIR", temporary)
	for _, body := range []string{"corrupted runtime data", binary[:5], binary + "extra", binary} {
		path, cleanup, err := downloadRuntimeBytes(context.Background(), runtimeDownloadSource{body: body}, artifact)
		if body == binary {
			if err != nil {
				t.Fatal(err)
			}
			downloaded, err := os.ReadFile(path)
			if err != nil || string(downloaded) != binary {
				t.Fatalf("downloaded %q: %v", downloaded, err)
			}
			cleanup()
		} else if err == nil {
			cleanup()
			t.Fatal("accepted unverified runtime bytes")
		}
		files, err := os.ReadDir(temporary)
		if err != nil || len(files) != 0 {
			t.Fatalf("temporary runtime files remain: %v (%v)", files, err)
		}
	}
}
