package cli

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/nostreka/wepwawet/internal/platform"
	"github.com/nostreka/wepwawet/internal/store"
)

const (
	platformApplyRuntimePinPrefix       = "platform-apply/"
	platformReplacementRuntimePinPrefix = "platform-replacement/"
	platformReconcileRuntimePinPrefix   = "platform-reconcile/"
)

type platformRuntime struct {
	artifact store.GenericArtifact
	path     string
	cleanup  func()
}

func platformNeedsHostRuntime(document platform.Document) bool {
	for _, host := range document.Hosts {
		if host.AdapterContract == 2 || platform.IsProxmoxProvider(host.Provider) {
			return true
		}
	}
	return false
}

func currentPlatformRuntime(ctx context.Context, database *store.Store) (platformRuntime, error) {
	artifact, err := currentHostRuntimeArtifact(database)
	if err != nil {
		return platformRuntime{}, err
	}
	return materializePlatformRuntime(ctx, database, artifact)
}

func currentHostRuntimeArtifact(database *store.Store) (store.GenericArtifact, error) {
	artifact, err := database.CurrentHostRuntime()
	if err != nil {
		return store.GenericArtifact{}, fmt.Errorf("select promoted host runtime: %w", err)
	}
	return artifact, nil
}

func pinnedHostRuntimeArtifact(database *store.Store, key string) (store.GenericArtifact, error) {
	artifact, err := database.PinHostRuntime(key)
	if err != nil {
		return store.GenericArtifact{}, fmt.Errorf("pin host runtime for %s: %w", key, err)
	}
	return artifact, nil
}

func materializePlatformRuntime(ctx context.Context, database *store.Store, artifact store.GenericArtifact) (platformRuntime, error) {
	digest, ok := strings.CutPrefix(artifact.Digest, "sha256:")
	if !ok || len(digest) != 64 {
		return platformRuntime{}, fmt.Errorf("host runtime artifact %s has invalid digest %q", artifact.Version, artifact.Digest)
	}
	path, cleanup, err := downloadHostRuntime(ctx, database, artifact)
	if err != nil {
		return platformRuntime{}, fmt.Errorf("download host runtime %s: %w", artifact.Version, err)
	}
	return platformRuntime{artifact: artifact, path: path, cleanup: cleanup}, nil
}

func (runtime platformRuntime) bind(document platform.Document) platform.Document {
	digest := strings.TrimPrefix(runtime.artifact.Digest, "sha256:")
	return document.WithHostRuntime(digest)
}

func (runtime platformRuntime) close() {
	if runtime.cleanup != nil {
		runtime.cleanup()
	}
}

func releasePlatformRuntime(database *store.Store, key string) error {
	if key == "" {
		return nil
	}
	if err := database.ReleaseHostRuntime(key); err != nil {
		return fmt.Errorf("release host runtime pin %s: %w", key, err)
	}
	return nil
}

func runtimePinMissing(err error) bool {
	return errors.Is(err, store.ErrNotFound)
}
