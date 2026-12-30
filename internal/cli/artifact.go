package cli

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"os/user"
	"strconv"
	"strings"
	"syscall"

	"github.com/nostreka/wepwawet/internal/authority"
	"github.com/nostreka/wepwawet/internal/blob"
	"github.com/nostreka/wepwawet/internal/contract"
	"github.com/nostreka/wepwawet/internal/registry"
	"github.com/nostreka/wepwawet/internal/store"
)

var errArtifactUsage = errors.New("usage: wepwawet artifact import --family <name> --version <name> --variant <name>\n" +
	"           (--from-url <url> | --file <path>) [--vendor <name>] [--upstream-checksum sha256:<64hex>]\n" +
	"       wepwawet artifact fetch --family <name> --version <name> --variant <name> --out <file>\n" +
	"       wepwawet artifact list [--family <name>]\n" +
	"       wepwawet artifact delete --family <name> --version <name> --variant <name> --confirm <family/version/variant>\n" +
	"       wepwawet artifact gc")

func runArtifact(args []string, stdout io.Writer) error {
	if len(args) == 0 {
		return errArtifactUsage
	}
	switch args[0] {
	case "import":
		return runArtifactImport(args[1:], stdout)
	case "fetch":
		return runArtifactFetch(args[1:], stdout)
	case "list":
		return runArtifactList(args[1:], stdout)
	case "delete":
		return runArtifactDelete(args[1:], stdout)
	case "gc":
		return runArtifactGC(args[1:], stdout)
	default:
		return errArtifactUsage
	}
}

// artifactContext bounds an artifact command by operator interruption rather
// than by a deadline: import and fetch stream whole releases, so any total
// timeout wide enough for them would be no bound at all. A wedged artifact
// store is bounded by the blob client's dial, TLS and response-header waits.
func artifactContext() (context.Context, context.CancelFunc) {
	return signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
}

// openBlobClient resolves the artifact-store target's Tailnet address and
// dials it with the control plane's registry client leaf, provisioning or
// renewing the leaf through the authority first.
func openBlobClient(ctx context.Context, database *store.Store, signer *authority.Client) (*blob.Client, error) {
	targetID := env("WEPWAWET_ARTIFACT_TARGET", "")
	if targetID == "" {
		return nil, errors.New("set WEPWAWET_ARTIFACT_TARGET to the artifact-store target id")
	}
	tgt, err := database.TargetByID(targetID)
	if err != nil {
		return nil, fmt.Errorf("artifact target %s: %w", targetID, err)
	}
	if strings.TrimSpace(tgt.Address) == "" {
		return nil, fmt.Errorf("artifact target %s has no private address", targetID)
	}
	caFile := env("WEPWAWET_MACHINE_CLIENT_CA_FILE", "")
	if caFile == "" {
		return nil, errors.New("set WEPWAWET_MACHINE_CLIENT_CA_FILE to the Nostreka CA bundle")
	}
	dir := env("WEPWAWET_REGISTRY_CLIENT_DIR", "/var/lib/wepwawet")
	leaf := blob.NewLeaf(signer, dir)
	getCert := func() (tls.Certificate, error) { return leaf.Certificate(ctx) }
	if _, err := getCert(); err != nil {
		return nil, err
	}
	address := net.JoinHostPort(tgt.Address, strconv.Itoa(contract.ArtifactStorePort))
	return blob.NewClient(address, caFile, getCert)
}

func runArtifactImport(args []string, stdout io.Writer) error {
	flags := flag.NewFlagSet("artifact import", flag.ContinueOnError)
	family := flags.String("family", "", "artifact family")
	version := flags.String("version", "", "artifact version")
	variant := flags.String("variant", "", "platform variant")
	fromURL := flags.String("from-url", "", "download the release from this URL")
	file := flags.String("file", "", "import the release from a local file")
	vendor := flags.String("vendor", "", "upstream vendor name")
	upstream := flags.String("upstream-checksum", "", "checksum the upstream published, if any")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if !registry.ValidName(*family) || !registry.ValidName(*variant) || !registry.ValidVersion(*version) {
		return errors.New("--family, --version and --variant must be acceptable names")
	}
	if *family == store.HostRuntimeFamily {
		return errors.New("use host-runtime promote for the reserved managed-host runtime family")
	}
	if (*fromURL == "") == (*file == "") {
		return errors.New("exactly one of --from-url and --file is required")
	}
	if *upstream != "" && !blob.ValidDigest(*upstream) {
		return errors.New("--upstream-checksum must be sha256:<64hex>")
	}

	ctx, stop := artifactContext()
	defer stop()
	database, err := openStore()
	if err != nil {
		return err
	}
	defer database.Close()
	signer, err := openAuthority()
	if err != nil {
		return err
	}
	blobs, err := openBlobClient(ctx, database, signer)
	if err != nil {
		return err
	}

	source := *file
	originURL := ""
	if *fromURL != "" {
		originURL = *fromURL
		downloaded, cleanup, err := downloadToTemp(ctx, *fromURL)
		if err != nil {
			return err
		}
		defer cleanup()
		source = downloaded
	}
	digest, size, err := fileDigest(source)
	if err != nil {
		return err
	}
	if *upstream != "" && *upstream != digest {
		return fmt.Errorf("the release is %s, not the upstream checksum %s", digest, *upstream)
	}
	// Refuse an immutable name before any bytes are streamed. The record is
	// written after the upload, so a refusal discovered there would strand
	// bytes the registry never learns about and retention can never release.
	// An exact repeat still streams: identical bytes deduplicate in the store.
	if existing, err := database.ArtifactByName(*family, *version, *variant); err == nil {
		if existing.Origin != store.OriginExternalImport || existing.Digest != digest {
			return store.ErrArtifactImmutable
		}
	} else if !errors.Is(err, store.ErrNotFound) {
		return err
	}

	reader, err := os.Open(source)
	if err != nil {
		return err
	}
	defer reader.Close()
	// The bytes and the record that names them are one import, so retention
	// cannot run between them and release a digest this record is about to use.
	registryGuard, err := database.LockArtifactPublication()
	if err != nil {
		return err
	}
	defer registryGuard.Close()
	if err := blobs.Put(ctx, digest, size, reader); err != nil {
		return err
	}
	artifact, idempotent, err := database.ImportArtifact(*family, *version, *variant,
		digest, size, *vendor, originURL, importerName(), *upstream)
	if err != nil {
		return err
	}
	fmt.Fprintf(stdout, "artifact family=%s version=%s variant=%s origin=%s digest=%s size=%d idempotent=%t\n",
		artifact.Family, artifact.Version, artifact.Variant, artifact.Origin,
		artifact.Digest, artifact.Size, idempotent)
	return nil
}

func importerName() string {
	if current, err := user.Current(); err == nil && current.Username != "" {
		return current.Username
	}
	return env("USER", "operator")
}

// downloadToTemp streams one URL into a restrictive temp file.
func downloadToTemp(ctx context.Context, rawURL string) (path string, cleanup func(), err error) {
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return "", nil, err
	}
	response, err := http.DefaultClient.Do(request)
	if err != nil {
		return "", nil, err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return "", nil, fmt.Errorf("download answered HTTP %d", response.StatusCode)
	}
	temp, err := os.CreateTemp("", "wepwawet-import-*")
	if err != nil {
		return "", nil, err
	}
	cleanup = func() { os.Remove(temp.Name()) }
	if err := temp.Chmod(0o600); err != nil {
		temp.Close()
		cleanup()
		return "", nil, err
	}
	if _, err := io.Copy(temp, response.Body); err != nil {
		temp.Close()
		cleanup()
		return "", nil, err
	}
	if err := temp.Close(); err != nil {
		cleanup()
		return "", nil, err
	}
	return temp.Name(), cleanup, nil
}

func fileDigest(path string) (digest string, size int64, err error) {
	file, err := os.Open(path)
	if err != nil {
		return "", 0, err
	}
	defer file.Close()
	hash := sha256.New()
	size, err = io.Copy(hash, file)
	if err != nil {
		return "", 0, err
	}
	return "sha256:" + hex.EncodeToString(hash.Sum(nil)), size, nil
}

func runArtifactFetch(args []string, stdout io.Writer) error {
	flags := flag.NewFlagSet("artifact fetch", flag.ContinueOnError)
	family := flags.String("family", "", "artifact family")
	version := flags.String("version", "", "artifact version")
	variant := flags.String("variant", "", "platform variant")
	out := flags.String("out", "", "destination file")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if *family == "" || *version == "" || *variant == "" || *out == "" {
		return errors.New("--family, --version, --variant and --out are required")
	}
	ctx, stop := artifactContext()
	defer stop()
	database, err := openStore()
	if err != nil {
		return err
	}
	defer database.Close()
	signer, err := openAuthority()
	if err != nil {
		return err
	}
	blobs, err := openBlobClient(ctx, database, signer)
	if err != nil {
		return err
	}
	artifact, err := database.ArtifactByName(*family, *version, *variant)
	if err != nil {
		return err
	}
	body, _, err := blobs.Open(ctx, artifact.Digest)
	if err != nil {
		return err
	}
	defer body.Close()
	destination, err := os.OpenFile(*out, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	hash := sha256.New()
	size, err := io.Copy(io.MultiWriter(destination, hash), body)
	if closeErr := destination.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		os.Remove(*out)
		return err
	}
	computed := "sha256:" + hex.EncodeToString(hash.Sum(nil))
	if computed != artifact.Digest {
		os.Remove(*out)
		return fmt.Errorf("retrieved bytes are %s, not the recorded %s", computed, artifact.Digest)
	}
	fmt.Fprintf(stdout, "artifact family=%s version=%s variant=%s digest=%s size=%d out=%s\n",
		artifact.Family, artifact.Version, artifact.Variant, artifact.Digest, size, *out)
	return nil
}

func runArtifactList(args []string, stdout io.Writer) error {
	flags := flag.NewFlagSet("artifact list", flag.ContinueOnError)
	family := flags.String("family", "", "limit to one family")
	if err := flags.Parse(args); err != nil {
		return err
	}
	database, err := openStore()
	if err != nil {
		return err
	}
	defer database.Close()
	artifacts, err := database.GenericArtifacts(*family)
	if err != nil {
		return err
	}
	for _, artifact := range artifacts {
		provenance := ""
		switch artifact.Origin {
		case store.OriginRepositoryBuild:
			provenance = fmt.Sprintf(" repository=%s source_commit=%s",
				artifact.RepositoryPath, artifact.SourceCommit)
		case store.OriginExternalImport:
			provenance = fmt.Sprintf(" vendor=%s importer=%s", artifact.Vendor, artifact.Importer)
		}
		state := "head"
		if artifact.SupersededAt.Valid {
			state = "superseded"
		}
		fmt.Fprintf(stdout, "artifact family=%s version=%s variant=%s origin=%s ordinal=%d state=%s digest=%s size=%d%s\n",
			artifact.Family, artifact.Version, artifact.Variant, artifact.Origin,
			artifact.Ordinal, state, artifact.Digest, artifact.Size, provenance)
	}
	if len(artifacts) == 0 {
		fmt.Fprintln(stdout, "no artifacts")
	}
	return nil
}

func runArtifactDelete(args []string, stdout io.Writer) error {
	flags := flag.NewFlagSet("artifact delete", flag.ContinueOnError)
	family := flags.String("family", "", "artifact family")
	version := flags.String("version", "", "artifact version")
	variant := flags.String("variant", "", "platform variant")
	confirm := flags.String("confirm", "", "exact family/version/variant confirmation")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if *family == "" || *version == "" || *variant == "" {
		return errors.New("--family, --version and --variant are required")
	}
	if *confirm != *family+"/"+*version+"/"+*variant {
		return errors.New("--confirm must repeat the exact family/version/variant")
	}
	ctx, stop := artifactContext()
	defer stop()
	database, err := openStore()
	if err != nil {
		return err
	}
	defer database.Close()
	artifact, err := database.DeleteImportedArtifact(*family, *version, *variant)
	if err != nil {
		return err
	}
	fmt.Fprintf(stdout, "deleted family=%s version=%s variant=%s digest=%s\n",
		artifact.Family, artifact.Version, artifact.Variant, artifact.Digest)
	return sweepArtifacts(ctx, database, stdout)
}

func runArtifactGC(args []string, stdout io.Writer) error {
	if len(args) != 0 {
		return errArtifactUsage
	}
	database, err := openStore()
	if err != nil {
		return err
	}
	defer database.Close()
	ctx, stop := artifactContext()
	defer stop()
	return sweepArtifacts(ctx, database, stdout)
}

func sweepArtifacts(ctx context.Context, database *store.Store, stdout io.Writer) error {
	return sweepArtifactsWithLogger(ctx, database, slog.New(slog.NewTextHandler(stdout, &slog.HandlerOptions{Level: slog.LevelInfo})))
}

func sweepArtifactsWithLogger(ctx context.Context, database *store.Store, log *slog.Logger) error {
	signer, err := openAuthority()
	if err != nil {
		return err
	}
	blobs, err := openBlobClient(ctx, database, signer)
	if err != nil {
		return err
	}
	return registry.Sweep(ctx, database, blobs, log)
}
