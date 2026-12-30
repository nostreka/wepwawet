package server

import (
	"errors"
	"io"
	"net/http"
	"os"
	"strconv"
	"strings"

	"github.com/nostreka/wepwawet/internal/apppackage"
	"github.com/nostreka/wepwawet/internal/registry"
	"github.com/nostreka/wepwawet/internal/store"
	"github.com/nostreka/wepwawet/internal/userconfig"
)

// registryUploadLimit bounds one generic artifact upload.
const registryUploadLimit = 2 << 30

type registryResponse struct {
	Family       string `json:"family"`
	Version      string `json:"version"`
	Variant      string `json:"variant"`
	Origin       string `json:"origin"`
	Digest       string `json:"digest"`
	Size         int64  `json:"size"`
	Repository   string `json:"repository,omitempty"`
	SourceCommit string `json:"source_commit,omitempty"`
	Idempotent   bool   `json:"idempotent"`
}

func registryRecord(artifact store.GenericArtifact, idempotent bool) registryResponse {
	return registryResponse{
		Family: artifact.Family, Version: artifact.Version, Variant: artifact.Variant,
		Origin: artifact.Origin, Digest: artifact.Digest, Size: artifact.Size,
		Repository: artifact.RepositoryPath, SourceCommit: artifact.SourceCommit,
		Idempotent: idempotent,
	}
}

// publishGenericArtifact accepts one first-party publication: metadata in
// headers, the exact bytes as the body. The repository token authorizes the
// publication, the forge confirms a successful default-branch build at the
// claimed source commit, and the blob store verifies the digest while the
// bytes stream through to the artifact target.
func (s *Server) publishGenericArtifact(w http.ResponseWriter, r *http.Request) {
	repository, ok := s.authenticate(r)
	if !ok {
		writeError(w, http.StatusUnauthorized, "unauthorized")
		return
	}
	guard, err := s.store.LockRepositoryUse(repository.ID)
	if err != nil {
		if errors.Is(err, store.ErrRepositoryUseBusy) || errors.Is(err, store.ErrRepositoryUnbinding) || errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusConflict, "repository use is excluded by unbind; retry after it finishes")
		} else {
			writeError(w, http.StatusInternalServerError, "internal error")
		}
		return
	}
	defer guard.Close()

	if isPlatform, err := s.store.IsPlatformRepository(repository.ID); err != nil {
		writeError(w, http.StatusInternalServerError, "internal error")
		return
	} else if isPlatform {
		writeError(w, http.StatusForbidden, "the platform repository may not publish artifacts")
		return
	}
	if !repository.May(store.CapabilityArtifacts) {
		writeError(w, http.StatusForbidden, "this repository may not publish artifacts")
		return
	}
	if s.blobs == nil {
		writeError(w, http.StatusServiceUnavailable, "no artifact store is configured")
		return
	}
	family, version, variant, ok := registryName(w, r)
	if !ok {
		return
	}
	if family == store.HostRuntimeFamily {
		writeError(w, http.StatusForbidden, "the managed-host runtime family is reserved for release promotion")
		return
	}
	digest := strings.ToLower(strings.TrimSpace(r.Header.Get("X-Wepwawet-Digest")))
	commit := strings.ToLower(strings.TrimSpace(r.Header.Get("X-Wepwawet-Source-Commit")))
	if !digestPattern.MatchString(digest) {
		writeError(w, http.StatusBadRequest, "X-Wepwawet-Digest must be an exact sha256 digest")
		return
	}
	if !commitPattern.MatchString(commit) {
		writeError(w, http.StatusBadRequest, "X-Wepwawet-Source-Commit must be a full 40-character hexadecimal SHA")
		return
	}

	// An exact repeat answers from the record alone; different bytes or
	// provenance under an existing name are refused before any streaming.
	if existing, err := s.store.ArtifactByName(family, version, variant); err == nil {
		if existing.Origin == store.OriginRepositoryBuild && existing.Digest == digest &&
			existing.RepositoryID.Int64 == repository.ID && existing.SourceCommit == commit {
			s.reconcilePublishedApplication(existing.Family)
			writeJSON(w, http.StatusOK, registryRecord(existing, true))
			return
		}
		writeError(w, http.StatusConflict, store.ErrArtifactImmutable.Error())
		return
	} else if !errors.Is(err, store.ErrNotFound) {
		writeError(w, http.StatusInternalServerError, "internal error")
		return
	}

	// The first publishing repository owns a family's build stream. Refusing
	// here rather than at insertion keeps a rejected publication from leaving
	// bytes on the store that no record names and retention cannot release.
	if owner, owned, err := s.store.ArtifactFamilyOwner(family); err != nil {
		writeError(w, http.StatusInternalServerError, "internal error")
		return
	} else if owned && owner != repository.ID {
		writeError(w, http.StatusForbidden, store.ErrFamilyOwned.Error())
		return
	}

	green, err := s.forge.SuccessfulBuild(r.Context(), repository.ProjectPath,
		repository.DefaultBranch, commit)
	if err != nil {
		s.log.Error("build verification failed", "repository", repository.ProjectPath, "error", err)
		writeError(w, http.StatusBadGateway, "the forge did not verify the source build")
		return
	}
	if !green {
		writeError(w, http.StatusUnprocessableEntity,
			"no successful "+repository.DefaultBranch+" build exists at that source commit")
		return
	}

	if r.ContentLength < 0 {
		writeError(w, http.StatusLengthRequired, "an artifact upload must carry Content-Length")
		return
	}
	var body io.Reader = http.MaxBytesReader(w, r.Body, registryUploadLimit)
	if strings.HasPrefix(variant, "application-") {
		// The manifest and payload share one digest. Validate before publishing
		// anything that could advance automatic installation selection.
		staged, err := os.CreateTemp("", "wepwawet-application-*")
		if err != nil {
			writeError(w, http.StatusInternalServerError, "cannot stage application package")
			return
		}
		defer os.Remove(staged.Name())
		defer staged.Close()
		n, err := io.Copy(staged, body)
		if err != nil || n != r.ContentLength {
			writeError(w, http.StatusBadRequest, "incomplete application package")
			return
		}
		if _, err := staged.Seek(0, io.SeekStart); err != nil {
			writeError(w, http.StatusInternalServerError, "cannot read application package")
			return
		}
		manifest, err := apppackage.Inspect(staged)
		if err != nil {
			writeError(w, http.StatusBadRequest, "invalid application package: "+err.Error())
			return
		}
		packageVariant, err := apppackage.Variant(manifest.Platform)
		if err != nil || manifest.Application != family || packageVariant != variant {
			writeError(w, http.StatusBadRequest, "application manifest does not match the published family and platform")
			return
		}
		if _, err := staged.Seek(0, io.SeekStart); err != nil {
			writeError(w, http.StatusInternalServerError, "cannot rewind application package")
			return
		}
		body = staged
	}
	if strings.HasPrefix(family, "config-") {
		staged, err := os.CreateTemp("", "wepwawet-user-configuration-*")
		if err != nil {
			writeError(w, http.StatusInternalServerError, "cannot stage user configuration package")
			return
		}
		defer os.Remove(staged.Name())
		defer staged.Close()
		n, err := io.Copy(staged, body)
		if err != nil || n != r.ContentLength {
			writeError(w, http.StatusBadRequest, "incomplete user configuration package")
			return
		}
		if _, err := staged.Seek(0, io.SeekStart); err != nil {
			writeError(w, http.StatusInternalServerError, "cannot read user configuration package")
			return
		}
		manifest, err := userconfig.Inspect(staged)
		if err != nil {
			writeError(w, http.StatusBadRequest, "invalid user configuration package: "+err.Error())
			return
		}
		if manifest.Configuration != strings.TrimPrefix(family, "config-") || manifest.Variant != variant || manifest.SourceCommit != commit {
			writeError(w, http.StatusBadRequest, "user configuration manifest does not match the published family, variant and source commit")
			return
		}
		if _, err := staged.Seek(0, io.SeekStart); err != nil {
			writeError(w, http.StatusInternalServerError, "cannot rewind user configuration package")
			return
		}
		body = staged
	}
	// The bytes and the record that names them are one publication. Holding the
	// registry across both keeps retention from releasing a digest in the
	// window where its bytes exist but its record does not. The guard is
	// released before the sweep below, which needs the exclusive side.
	registryGuard, err := s.store.LockArtifactPublication()
	if errors.Is(err, store.ErrArtifactRegistryBusy) {
		writeError(w, http.StatusConflict, err.Error())
		return
	} else if err != nil {
		s.log.Error("registry lock failed", "repository", repository.ProjectPath, "error", err)
		writeError(w, http.StatusInternalServerError, "internal error")
		return
	}
	if err := s.blobs.Put(r.Context(), digest, r.ContentLength, body); err != nil {
		registryGuard.Close()
		s.log.Error("artifact upload failed", "repository", repository.ProjectPath,
			"digest", digest, "error", err)
		writeError(w, http.StatusBadGateway, "the artifact store did not accept the bytes: "+err.Error())
		return
	}
	size := r.ContentLength

	artifact, idempotent, err := s.store.PublishArtifact(repository.ID, repository.ProjectPath,
		commit, family, version, variant, digest, size)
	registryGuard.Close()
	switch {
	case errors.Is(err, store.ErrArtifactImmutable):
		writeError(w, http.StatusConflict, err.Error())
		return
	case errors.Is(err, store.ErrFamilyOwned):
		writeError(w, http.StatusForbidden, err.Error())
		return
	case err != nil:
		s.log.Error("artifact not persisted", "repository", repository.ProjectPath, "error", err)
		writeError(w, http.StatusInternalServerError, "internal error")
		return
	}
	s.log.Info("artifact published", "repository", repository.ProjectPath,
		"family", artifact.Family, "version", artifact.Version, "variant", artifact.Variant,
		"digest", artifact.Digest, "source_commit", commit, "idempotent", idempotent)
	if err := registry.Sweep(r.Context(), s.store, s.blobs, s.log); err != nil {
		// Retention is repaired by any later sweep; the publication stands.
		s.log.Warn("retention sweep failed", "error", err)
	}
	s.reconcilePublishedApplication(artifact.Family)
	writeJSON(w, http.StatusOK, registryRecord(artifact, idempotent))
}

func (s *Server) reconcilePublishedApplication(family string) {
	s.reconcileInstallations("", family)
}

// fetchGenericArtifact streams one named artifact back with its exact digest.
// Any bound repository may retrieve artifacts; values are not secret and the
// executor read path arrives with host-application installations.
func (s *Server) fetchGenericArtifact(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.authenticate(r); !ok {
		writeError(w, http.StatusUnauthorized, "unauthorized")
		return
	}
	if s.blobs == nil {
		writeError(w, http.StatusServiceUnavailable, "no artifact store is configured")
		return
	}
	family, version, variant, ok := registryName(w, r)
	if !ok {
		return
	}
	artifact, err := s.store.ArtifactByName(family, version, variant)
	if errors.Is(err, store.ErrNotFound) {
		writeError(w, http.StatusNotFound, "unknown artifact")
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal error")
		return
	}
	blob, size, err := s.blobs.Open(r.Context(), artifact.Digest)
	if errors.Is(err, os.ErrNotExist) {
		s.log.Error("artifact bytes missing", "digest", artifact.Digest)
		writeError(w, http.StatusBadGateway, "the artifact store no longer holds these bytes")
		return
	}
	if err != nil {
		s.log.Error("artifact open failed", "digest", artifact.Digest, "error", err)
		writeError(w, http.StatusBadGateway, "the artifact store did not answer")
		return
	}
	defer blob.Close()
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("X-Wepwawet-Digest", artifact.Digest)
	if size >= 0 {
		w.Header().Set("Content-Length", strconv.FormatInt(size, 10))
	}
	if _, err := io.Copy(w, blob); err != nil {
		s.log.Warn("artifact download interrupted", "digest", artifact.Digest, "error", err)
	}
}

func registryName(w http.ResponseWriter, r *http.Request) (family, version, variant string, ok bool) {
	family = r.PathValue("family")
	version = r.PathValue("version")
	variant = r.PathValue("variant")
	if !registry.ValidName(family) || !registry.ValidName(variant) {
		writeError(w, http.StatusBadRequest, "family and variant must be lowercase names")
		return "", "", "", false
	}
	if !registry.ValidVersion(version) {
		writeError(w, http.StatusBadRequest, "version is not an acceptable name")
		return "", "", "", false
	}
	return family, version, variant, true
}

// reconcileInstallations recomputes desired state for the installations a
// change can affect and queues the selections they need. It is best effort by
// design: the revision or publication that triggered it already stands, and any
// later pass repairs what this one could not queue.
func (s *Server) reconcileInstallations(deployment, application string) {
	decisions, err := s.store.ReconcileInstallations(deployment, application, "", false)
	if err != nil {
		s.log.Warn("installation reconciliation failed", "deployment", deployment,
			"application", application, "error", err)
		return
	}
	for _, decision := range decisions {
		s.log.Info("installation reconciled", "deployment", decision.Installation.Deployment,
			"installation", decision.Installation.Name,
			"desired", decision.Installation.DesiredVersion,
			"operation", decision.Operation, "outcome", decision.Reason)
	}
}
