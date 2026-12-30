package target

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"os/exec"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/distribution/reference"
	"github.com/opencontainers/go-digest"
	"golang.org/x/sys/unix"
)

const (
	OpImageGC           = "target.image-gc"
	ImageGCModePreview  = "preview"
	ImageGCModeApply    = "apply"
	imageCleanupTimeout = 2 * time.Minute
)

// ImageRecord groups all tags and digest references by immutable image ID.
// Every container protects its image, including stopped and one-shot ones.
type ImageRecord struct {
	ID           string   `json:"id"`
	Repositories []string `json:"repositories,omitempty"`
	Size         int64    `json:"size"`
	ContainerIDs []string `json:"container_ids,omitempty"`
}

type ImageCleanupRequest struct {
	Mode string `json:"mode"`
}

// CandidateBytes is the sum of logical image sizes, an upper-bound estimate
// because images can share layers. ReclaimedBytes is the observed net decrease
// of used filesystem bytes across the pass, never a sum of image sizes. Other
// writes on the same filesystems can affect it; nil means no measurement.
type ImageCleanupResult struct {
	Mode           string        `json:"mode"`
	Candidates     []ImageRecord `json:"candidates"`
	CandidateCount int           `json:"candidate_count"`
	CandidateBytes int64         `json:"candidate_bytes_upper_bound"`
	Removed        []string      `json:"removed,omitempty"`
	RemovedCount   int           `json:"removed_count"`
	Failed         []string      `json:"failed,omitempty"`
	FailedCount    int           `json:"failed_count"`
	ReclaimedBytes *int64        `json:"reclaimed_bytes"`
	Measurement    string        `json:"measurement,omitempty"`
	ErrorCategory  string        `json:"error_category,omitempty"`
	Truncated      bool          `json:"truncated,omitempty"`
}

// Validate keeps stored diagnostics and unknown fields out of CLI readback.
func (r ImageCleanupResult) Validate() error {
	if r.Mode != ImageGCModePreview && r.Mode != ImageGCModeApply {
		return errors.New("invalid image cleanup mode")
	}
	if r.CandidateBytes < 0 || r.CandidateCount < len(r.Candidates) || r.RemovedCount < len(r.Removed) || r.FailedCount < len(r.Failed) {
		return errors.New("invalid image cleanup counts")
	}
	if r.ReclaimedBytes != nil && (*r.ReclaimedBytes < 0 || r.Measurement != "filesystem-net") {
		return errors.New("invalid reclamation measurement")
	}
	if r.Measurement != "" && r.Measurement != "filesystem-net" {
		return errors.New("invalid measurement")
	}
	switch r.ErrorCategory {
	case "", "request", "inventory", "measurement", "remove":
	default:
		return errors.New("invalid cleanup error category")
	}
	for _, img := range r.Candidates {
		if digest.Digest(img.ID).Validate() != nil || img.Size < 0 || len(img.ContainerIDs) != 0 {
			return errors.New("invalid image record")
		}
		for _, ref := range img.Repositories {
			if _, err := reference.ParseNormalizedNamed(ref); err != nil {
				return errors.New("invalid repository reference")
			}
		}
	}
	for _, id := range append(append([]string(nil), r.Removed...), r.Failed...) {
		if digest.Digest(id).Validate() != nil {
			return errors.New("invalid image id")
		}
	}
	return nil
}

// ImageCacheRuntime owns deletion safety: RemoveImage rechecks all container
// references before every non-force removal and reports true only if the image
// ID disappeared. ImageFilesystems measures physical storage, including the
// separate containerd store used by the managed Docker installation.
type ImageCacheRuntime interface {
	ImageInventory(context.Context) ([]ImageRecord, error)
	RemoveImage(context.Context, string) (bool, error)
	ImageFilesystems(context.Context) ([]string, error)
	ImageFilesystemUsage([]string) (int64, error)
}

func CleanupImagesWhenIdle(ctx context.Context, journal *Journal, rt ImageCacheRuntime) (ImageCleanupResult, bool, error) {
	open, err := journal.HasOpenStep()
	if err != nil || open {
		return ImageCleanupResult{}, false, err
	}
	result, err := CleanupImages(ctx, rt, ImageGCModeApply)
	return result, true, err
}

// Maintenance has no activation status to change. A failed pass is logged and
// the next successful activation or periodic pass retries it.
func maintainImages(ctx context.Context, journal *Journal, rt ImageCacheRuntime, log *slog.Logger) {
	result, ran, err := CleanupImagesWhenIdle(ctx, journal, rt)
	if log == nil {
		return
	}
	if err != nil {
		log.Warn("automatic image cleanup failed", "error", err, "removed", result.RemovedCount)
		return
	}
	if ran {
		var reclaimed any = "unknown"
		if result.ReclaimedBytes != nil {
			reclaimed = *result.ReclaimedBytes
		}
		log.Info("automatic image cleanup completed", "candidates", result.CandidateCount, "removed", result.RemovedCount, "reclaimed_bytes", reclaimed, "measurement", result.Measurement)
	}
}

func CleanupImages(ctx context.Context, rt ImageCacheRuntime, mode string) (result ImageCleanupResult, err error) {
	result = ImageCleanupResult{Mode: mode, Candidates: []ImageRecord{}}
	if mode != ImageGCModePreview && mode != ImageGCModeApply {
		result.ErrorCategory = "request"
		return result, errors.New("image cleanup requires preview or apply")
	}
	ctx, cancel := context.WithTimeout(ctx, imageCleanupTimeout)
	defer cancel()
	inventory, err := rt.ImageInventory(ctx)
	if err != nil {
		result.ErrorCategory = "inventory"
		return result, err
	}
	for _, img := range inventory {
		if len(img.ContainerIDs) != 0 {
			continue
		}
		result.Candidates = append(result.Candidates, img)
		result.CandidateBytes += img.Size
	}
	sort.Slice(result.Candidates, func(i, j int) bool { return result.Candidates[i].ID < result.Candidates[j].ID })
	result.CandidateCount = len(result.Candidates)
	if mode == ImageGCModePreview {
		return result, nil
	}
	paths, err := rt.ImageFilesystems(ctx)
	if err != nil {
		result.ErrorCategory = "measurement"
		return result, err
	}
	before, err := rt.ImageFilesystemUsage(paths)
	if err != nil {
		result.ErrorCategory = "measurement"
		return result, err
	}
	// Retain partial success even when a later image conflicts or fails.
	var failures []error
	for _, img := range result.Candidates {
		removed, removeErr := rt.RemoveImage(ctx, img.ID)
		if removed {
			result.Removed = append(result.Removed, img.ID)
		}
		if removeErr != nil {
			result.Failed = append(result.Failed, img.ID)
			failures = append(failures, removeErr)
		}
		if ctx.Err() != nil {
			break
		}
	}
	result.RemovedCount, result.FailedCount = len(result.Removed), len(result.Failed)
	if len(failures) > 0 {
		result.ErrorCategory = "remove"
	}
	after, measureErr := rt.ImageFilesystemUsage(paths)
	if measureErr != nil {
		result.ErrorCategory = "measurement"
		failures = append(failures, measureErr)
	} else {
		reclaimed := int64(0)
		if result.RemovedCount > 0 {
			reclaimed = max(0, before-after)
		}
		result.ReclaimedBytes, result.Measurement = &reclaimed, "filesystem-net"
	}
	return result, errors.Join(failures...)
}

func RunImageCleanup(ctx context.Context, rt ImageCacheRuntime, payload string) (status, result string, err error) {
	var request ImageCleanupRequest
	if decodeStrict(payload, &request) != nil || (request.Mode != ImageGCModePreview && request.Mode != ImageGCModeApply) {
		return statusFailed, encodeResult(map[string]string{"error_category": "request"}), nil
	}
	report, cleanupErr := CleanupImages(ctx, rt, request.Mode)
	status = statusSucceeded
	if cleanupErr != nil {
		status = statusFailed
	}
	return status, encodeImageCleanup(report), cleanupErr
}

// Bound the value-free receipt so the normal result transport does not replace
// a large inventory with its generic oversized-result envelope. Counts and
// bytes always cover the full pass; only displayed detail can be truncated.
func encodeImageCleanup(report ImageCleanupResult) string {
	for {
		raw := encodeResult(report)
		if len(raw) <= 24<<10 {
			return raw
		}
		report.Truncated = true
		if len(report.Candidates) > 0 {
			report.Candidates = report.Candidates[:len(report.Candidates)/2]
		}
		if len(report.Removed) > 0 {
			report.Removed = report.Removed[:len(report.Removed)/2]
		}
		if len(report.Failed) > 0 {
			report.Failed = report.Failed[:len(report.Failed)/2]
		}
	}
}

func (r DockerRuntime) ImageInventory(ctx context.Context) ([]ImageRecord, error) {
	ids, err := imageDockerLines(ctx, "image", "ls", "-aq", "--no-trunc")
	if err != nil {
		return nil, err
	}
	refs, err := r.containerImageReferences(ctx)
	if err != nil {
		return nil, err
	}
	seen := map[string]bool{}
	var images []ImageRecord
	for _, id := range ids {
		if seen[id] {
			continue
		}
		seen[id] = true
		img, present, err := inspectCachedImage(ctx, id)
		if err != nil {
			return nil, err
		}
		if !present {
			continue
		}
		img.ContainerIDs = refs[img.ID]
		images = append(images, img)
	}
	return images, nil
}

func inspectCachedImage(ctx context.Context, ref string) (ImageRecord, bool, error) {
	var reports []struct {
		ID          string   `json:"Id"`
		RepoTags    []string `json:"RepoTags"`
		RepoDigests []string `json:"RepoDigests"`
		Size        int64    `json:"Size"`
	}
	raw, err := imageDockerOutput(ctx, "image", "inspect", ref)
	if err != nil {
		var exit *exec.ExitError
		if errors.As(err, &exit) && strings.Contains(strings.ToLower(string(exit.Stderr)), "no such image") {
			return ImageRecord{}, false, nil
		}
		return ImageRecord{}, false, err
	}
	if json.Unmarshal(raw, &reports) != nil || len(reports) != 1 || digest.Digest(reports[0].ID).Validate() != nil || reports[0].Size < 0 {
		return ImageRecord{}, false, errors.New("docker image inspect: malformed report")
	}
	img := ImageRecord{ID: reports[0].ID, Size: reports[0].Size}
	for _, ref := range append(reports[0].RepoTags, reports[0].RepoDigests...) {
		if ref != "<none>:<none>" && ref != "<none>@<none>" {
			img.Repositories = append(img.Repositories, ref)
		}
	}
	sort.Strings(img.Repositories)
	return img, true, nil
}

func (r DockerRuntime) containerImageReferences(ctx context.Context) (map[string][]string, error) {
	containers, err := imageDockerLines(ctx, "ps", "-aq", "--no-trunc")
	if err != nil {
		return nil, err
	}
	refs := map[string][]string{}
	if len(containers) == 0 {
		return refs, nil
	}
	// Select only identities, never a container's environment.
	args := append([]string{"container", "inspect", "--format", `{"id":{{json .Id}},"image":{{json .Image}}}`}, containers...)
	raw, err := imageDockerOutput(ctx, args...)
	if err != nil {
		return nil, err
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	for range containers {
		var report struct {
			ID    string `json:"id"`
			Image string `json:"image"`
		}
		if decoder.Decode(&report) != nil || report.ID == "" || digest.Digest(report.Image).Validate() != nil {
			return nil, errors.New("docker container inspect: malformed image reference")
		}
		refs[report.Image] = append(refs[report.Image], report.ID)
	}
	return refs, nil
}

// containerImages lists the configured image reference of every container,
// stopped ones included. One that disappears meanwhile fails the reading, so a
// partial list never passes for a complete one.
func containerImages(ctx context.Context) ([]string, error) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	containers, err := imageDockerLines(ctx, "ps", "-aq", "--no-trunc")
	if err != nil || len(containers) == 0 {
		return []string{}, err
	}
	images, err := imageDockerLines(ctx, append([]string{"container", "inspect", "--format", "{{.Config.Image}}"}, containers...)...)
	if err != nil {
		return nil, err
	}
	if len(images) != len(containers) {
		return nil, errors.New("docker container inspect: incomplete image list")
	}
	slices.Sort(images)
	return slices.Compact(images), nil
}

func (r DockerRuntime) RemoveImage(ctx context.Context, id string) (bool, error) {
	touched := false
	for {
		if err := ctx.Err(); err != nil {
			return false, err
		}
		img, present, err := inspectCachedImage(ctx, id)
		if err != nil || !present {
			return touched && !present && err == nil, err
		}
		// Multiple tags/digests must be untagged individually. Removing by ID
		// with --force would also bypass the stopped-container protection.
		ref := id
		if len(img.Repositories) > 0 {
			ref = img.Repositories[0]
		}
		current, present, err := inspectCachedImage(ctx, ref)
		if err != nil {
			return false, err
		}
		if !present || current.ID != id {
			return false, nil
		}
		refs, err := r.containerImageReferences(ctx)
		if err != nil {
			return false, err
		}
		if len(refs[id]) > 0 {
			return false, nil
		}
		if _, err := imageDockerOutput(ctx, "image", "rm", "--no-prune", ref); err != nil {
			return false, err
		}
		touched = true
	}
}

func (DockerRuntime) ImageFilesystems(ctx context.Context) ([]string, error) {
	raw, err := imageDockerOutput(ctx, "info", "--format", "{{json .DockerRootDir}}")
	if err != nil {
		return nil, err
	}
	var root string
	if json.Unmarshal(raw, &root) != nil || !strings.HasPrefix(root, "/") {
		return nil, errors.New("docker info: invalid storage root")
	}
	paths := []string{root}
	// Managed engines use containerd's standard storage root. It may be a
	// different filesystem from DockerRootDir; account for both exactly once.
	if _, err := os.Stat("/var/lib/containerd"); err == nil {
		paths = append(paths, "/var/lib/containerd")
	} else if !os.IsNotExist(err) {
		return nil, err
	}
	return paths, nil
}

func (DockerRuntime) ImageFilesystemUsage(paths []string) (int64, error) {
	seen := map[unix.Fsid]bool{}
	var used int64
	for _, path := range paths {
		var stat unix.Statfs_t
		if err := unix.Statfs(path, &stat); err != nil {
			return 0, err
		}
		if !seen[stat.Fsid] {
			used += int64(stat.Blocks-stat.Bfree) * int64(stat.Bsize)
			seen[stat.Fsid] = true
		}
	}
	return used, nil
}

func imageDockerLines(ctx context.Context, args ...string) ([]string, error) {
	raw, err := imageDockerOutput(ctx, args...)
	return strings.Fields(string(raw)), err
}

func imageDockerOutput(ctx context.Context, args ...string) ([]byte, error) {
	// The target's host engine is fixed. Neither a CLI context nor an inherited
	// DOCKER_HOST may redirect cache cleanup to an isolated CI engine.
	cmd := exec.CommandContext(ctx, "docker", append([]string{"--host", "unix:///var/run/docker.sock"}, args...)...)
	raw, err := cmd.Output()
	if err != nil {
		detail := err.Error()
		var exit *exec.ExitError
		if errors.As(err, &exit) {
			detail = boundedDiagnostic(string(exit.Stderr))
		}
		return nil, fmt.Errorf("docker %s: %s: %w", args[0], detail, err)
	}
	return raw, nil
}
