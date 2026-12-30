package cli

import (
	"context"
	"crypto/sha256"
	"debug/elf"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"regexp"

	"github.com/nostreka/wepwawet/internal/blob"
	"github.com/nostreka/wepwawet/internal/registry"
	"github.com/nostreka/wepwawet/internal/store"
)

var errHostRuntimeUsage = errors.New("usage: wepwawet host-runtime promote --revision <40hex> --file <linux-amd64-binary> --sha256 <64hex>\n       wepwawet host-runtime status")

// Promotion is an operator command used by the independently managed release
// gateway after it verifies and installs the controller release. Ordinary
// repository tokens cannot publish into this reserved family.
func runHostRuntime(args []string, stdout io.Writer) error {
	if len(args) == 0 {
		return errHostRuntimeUsage
	}
	if args[0] == "status" {
		if len(args) != 1 {
			return errHostRuntimeUsage
		}
		database, err := openStore()
		if err != nil {
			return err
		}
		defer database.Close()
		artifact, err := database.CurrentHostRuntime()
		if err != nil {
			return err
		}
		fmt.Fprintf(stdout, "host-runtime revision=%s variant=%s digest=%s\n", artifact.Version, artifact.Variant, artifact.Digest)
		return nil
	}
	if args[0] != "promote" {
		return errHostRuntimeUsage
	}
	flags := flag.NewFlagSet("host-runtime promote", flag.ContinueOnError)
	revision := flags.String("revision", "", "verified release source commit")
	file := flags.String("file", "", "verified linux-amd64 release binary")
	checksum := flags.String("sha256", "", "release manifest SHA-256")
	if err := flags.Parse(args[1:]); err != nil {
		return err
	}
	if flags.NArg() != 0 || !regexp.MustCompile(`^[0-9a-f]{40}$`).MatchString(*revision) || *file == "" || !blob.ValidDigest("sha256:"+*checksum) {
		return errHostRuntimeUsage
	}
	executable, err := elf.Open(*file)
	if err != nil {
		return fmt.Errorf("host runtime executable: %w", err)
	}
	machine := executable.Machine
	executable.Close()
	if machine != elf.EM_X86_64 {
		return errors.New("host runtime must be a linux-amd64 executable")
	}
	digest, size, err := fileDigest(*file)
	if err != nil {
		return err
	}
	if digest != "sha256:"+*checksum {
		return errors.New("host runtime does not match the verified release manifest")
	}
	ctx, cancel := artifactContext()
	defer cancel()
	database, err := openStore()
	if err != nil {
		return err
	}
	defer database.Close()
	if existing, err := database.ArtifactByName(store.HostRuntimeFamily, *revision, store.HostRuntimeVariant); err == nil {
		if existing.Digest != digest {
			return store.ErrArtifactImmutable
		}
	} else if !errors.Is(err, store.ErrNotFound) {
		return err
	}
	signer, err := openAuthority()
	if err != nil {
		return err
	}
	blobs, err := openBlobClient(ctx, database, signer)
	if err != nil {
		return err
	}
	reader, err := os.Open(*file)
	if err != nil {
		return err
	}
	defer reader.Close()
	// The bytes and the promotion that names them are one publication. The
	// guard is released before the sweep below, which needs the exclusive side.
	registryGuard, err := database.LockArtifactPublication()
	if err != nil {
		return err
	}
	if err := blobs.Put(ctx, digest, size, reader); err != nil {
		registryGuard.Close()
		return err
	}
	_, repeated, err := database.PromoteHostRuntime(*revision, digest, size)
	registryGuard.Close()
	if err != nil {
		return err
	}
	current, err := database.CurrentHostRuntime()
	if err != nil {
		return err
	}
	fmt.Fprintf(stdout, "host-runtime revision=%s variant=%s digest=%s idempotent=%t\n", current.Version, current.Variant, current.Digest, repeated)
	return sweepArtifacts(ctx, database, stdout)
}

// A runtime download lasts for one operation; the durable registry pin keeps
// its source available across retries. No per-build files remain on workers or
// on the controller after the operation ends.
func downloadHostRuntime(ctx context.Context, database *store.Store, artifact store.GenericArtifact) (string, func(), error) {
	signer, err := openAuthority()
	if err != nil {
		return "", nil, err
	}
	blobs, err := openBlobClient(ctx, database, signer)
	if err != nil {
		return "", nil, err
	}
	return downloadRuntimeBytes(ctx, blobs, artifact)
}

func downloadRuntimeBytes(ctx context.Context, blobs registry.BlobStore, artifact store.GenericArtifact) (path string, cleanup func(), err error) {
	body, _, err := blobs.Open(ctx, artifact.Digest)
	if err != nil {
		return "", nil, err
	}
	defer body.Close()
	temp, err := os.CreateTemp("", "wepwawet-host-runtime-*")
	if err != nil {
		return "", nil, err
	}
	cleanup = func() { _ = os.Remove(temp.Name()) }
	defer func() {
		if err != nil {
			cleanup()
		}
	}()
	hash := sha256.New()
	size, err := io.Copy(io.MultiWriter(temp, hash), io.LimitReader(body, artifact.Size+1))
	if closeErr := temp.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return "", cleanup, err
	}
	digest := "sha256:" + hex.EncodeToString(hash.Sum(nil))
	if size != artifact.Size || digest != artifact.Digest {
		return "", cleanup, errors.New("downloaded host runtime differs from its pinned artifact")
	}
	return temp.Name(), cleanup, nil
}
