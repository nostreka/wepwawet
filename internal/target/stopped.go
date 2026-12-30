package target

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

// stagedCaptureDir is the capture-root subtree that holds quiesced copies of
// application volumes, beside the per-source foundation trees.
const stagedCaptureDir = "application"

// stopGrace is how long Docker may take to terminate one writer gracefully
// before it is killed during a quiesced capture.
const stopGrace = 30 * time.Second

// stageCopyTimeout is the safety valve on one quiesced copy, not a target: it
// bounds how long the unit can stay down when the filesystem stalls. A copy
// that hits it fails the capture, and the writers are started again either way.
const stageCopyTimeout = 30 * time.Minute

// stageFreeSpaceMargin is the fraction of the source size the capture root must
// hold beyond the copy itself, so staging cannot be what fills the disk.
const stageFreeSpaceMargin = 20 // one twentieth, five percent

// stoppedCaptureSource resolves a `consistency: stopped` application volume
// into an immutable per-point tree the repositories read instead of the live
// volume. The unit's running writers of that volume are stopped, the volume is
// copied whole, and they are started again before this returns — so no byte
// leaves the host while the unit is down.
//
// A point whose tree already exists is reused as it stands. That is what makes
// a destination repaired after a partial write cost nothing: the redelivered
// capture archives the copy the quiesced unit already produced and never takes
// a second outage.
func stoppedCaptureSource(request BackupRequest, cfg BrokerConfig) (captureSource, string, error) {
	if err := validateBrokerRoot(cfg.CaptureRoot); err != nil {
		return captureSource{}, CategoryOwnership, errors.New(sanitizeBrokerErr(err, err.Error()))
	}
	owned, err := resolveApplicationVolume(request, cfg)
	if err != nil {
		return captureSource{}, CategoryOwnership, err
	}
	root, err := stagedCaptureRoot(cfg, request)
	if err != nil {
		return captureSource{}, CategoryOwnership, err
	}
	if err := os.MkdirAll(root, 0o700); err != nil {
		return captureSource{}, CategoryOwnership, errors.New("the staged capture root could not be prepared")
	}
	final := filepath.Join(root, request.Point)
	if err := clearSupersededStagedTrees(root, request.Point); err != nil {
		return captureSource{}, CategoryOwnership, err
	}
	if info, err := os.Lstat(final); err == nil {
		if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
			return captureSource{}, CategoryOwnership, errors.New("the retained staged capture tree is unusable")
		}
		// This tree's bytes were flushed before it was ever named, so its
		// presence already implies a complete copy. Flushing the directory
		// entry again is what a run that failed exactly there retries.
		if err := syncDirectory(root); err != nil {
			return captureSource{}, CategoryRuntime, errors.New("the staged capture tree was not durably committed")
		}
		return captureSource{path: final, sourcePath: root}, "", nil
	}
	writers, err := volumeWriters(cfg, request, owned)
	if err != nil {
		return captureSource{}, CategoryOwnership, err
	}
	if err := checkStagingSpace(owned.Path, root); err != nil {
		return captureSource{}, CategoryRuntime, err
	}
	staging := filepath.Join(root, "."+request.Point+".tmp")
	if err := os.RemoveAll(staging); err != nil {
		return captureSource{}, CategoryOwnership, errors.New("the staging tree could not be cleared")
	}
	if err := os.Mkdir(staging, 0o700); err != nil {
		return captureSource{}, CategoryOwnership, errors.New("the staging tree could not be created")
	}
	copyErr, resumeErr := quiesce(cfg, writers, func() error {
		return cfg.StageCopy(owned.Path, staging)
	})
	if resumeErr != nil {
		// The unit is down and this broker could not bring it back. That
		// outranks whatever the copy did: the operator has to know the service
		// did not resume, not that a backup failed.
		os.RemoveAll(staging)
		return captureSource{}, CategoryRuntime, errors.New("the quiesced unit did not resume")
	}
	if copyErr != nil {
		os.RemoveAll(staging)
		return captureSource{}, CategoryRuntime, copyErr
	}
	// The writers are running again, so the durability barrier costs no
	// downtime. It has to close before the rename: the rename is what makes
	// this tree the point, and a point whose bytes are still only in page
	// cache would survive a crash as a directory full of holes that later
	// captures would reuse and archive.
	if err := syncStagedTree(cfg, staging); err != nil {
		os.RemoveAll(staging)
		return captureSource{}, CategoryRuntime, err
	}
	if err := os.Rename(staging, final); err != nil {
		os.RemoveAll(staging)
		return captureSource{}, CategoryOwnership, errors.New("the staged capture tree could not be committed")
	}
	if err := syncDirectory(root); err != nil {
		// The copy itself was flushed before the rename, so this tree is
		// complete and is kept: removing it could fail halfway and leave a
		// partial one the next run would reuse, and re-staging would cost
		// another outage for bytes already on disk. The retry flushes the
		// directory entry again before it reuses the tree.
		return captureSource{}, CategoryRuntime, errors.New("the staged capture tree was not durably committed")
	}
	return captureSource{path: final, sourcePath: root}, "", nil
}

// syncStagedTree flushes the copied bytes to stable storage. The filesystem
// holding the staging tree is synced whole, which is one call instead of a walk
// of every file the copy just wrote.
func syncStagedTree(cfg BrokerConfig, staging string) error {
	if _, err := cfg.Run(nil, "sync", "-f", staging); err != nil {
		return errors.New("the staged copy could not be flushed to disk")
	}
	return nil
}

// syncDirectory makes one directory entry durable, so the presence of the
// committed tree survives a crash exactly as the receipt's does.
func syncDirectory(path string) error {
	directory, err := os.Open(path)
	if err != nil {
		return err
	}
	defer directory.Close()
	return directory.Sync()
}

// stagedCaptureRoot is where one declaration stages its copies:
// <capture>/application/<deployment>/<unit>/<backup>. Every component is a
// validated identifier, and the result is proved to stay under the capture
// root before anything is written or removed there.
func stagedCaptureRoot(cfg BrokerConfig, request BackupRequest) (string, error) {
	base := filepath.Join(filepath.Clean(cfg.CaptureRoot), stagedCaptureDir)
	root := filepath.Join(base, request.Deployment, request.Unit, request.Backup)
	if filepath.Dir(filepath.Dir(filepath.Dir(root))) != base {
		return "", errors.New("refusing a staged capture path outside the capture root")
	}
	return root, nil
}

// clearSupersededStagedTrees keeps at most the point being written. A tree of
// any other point has either been archived already or belongs to a capture
// central will not redeliver, so it is the previous run's disk to reclaim.
func clearSupersededStagedTrees(root, point string) error {
	entries, err := os.ReadDir(root)
	if err != nil {
		return errors.New("the staged capture root could not be read")
	}
	for _, entry := range entries {
		if entry.Name() == point {
			continue
		}
		if err := os.RemoveAll(filepath.Join(root, entry.Name())); err != nil {
			return errors.New("a superseded staged capture tree could not be removed")
		}
	}
	return nil
}

// releaseStagedCapture removes one point's staged tree once every destination
// holds it. A capture that did not reach that outcome keeps its tree.
func releaseStagedCapture(request BackupRequest, cfg BrokerConfig) error {
	root, err := stagedCaptureRoot(cfg, request)
	if err != nil {
		return err
	}
	return os.RemoveAll(filepath.Join(root, request.Point))
}

// quiescedContainer is one Compose container of the covered unit as the
// runtime reports it.
type quiescedContainer struct {
	ID     string `json:"Id"`
	Config struct {
		Image  string            `json:"Image"`
		Labels map[string]string `json:"Labels"`
	} `json:"Config"`
	State struct {
		Running bool `json:"Running"`
	} `json:"State"`
	Mounts []struct {
		Type        string `json:"Type"`
		Name        string `json:"Name"`
		Source      string `json:"Source"`
		Destination string `json:"Destination"`
		RW          bool   `json:"RW"`
	} `json:"Mounts"`
}

// writes reports whether this container can write the covered volume, by the
// named volume or by a bind that reaches the same bytes — the owned directory
// itself, something inside it, or an ancestor that contains it. A read-only
// mount is not a writer and is left alone, which is what keeps an observability
// container that binds a parent tree read-only from blocking every capture.
//
// This is what the container runtime reports about containers. A bare host
// process writing the same directory is outside it, and this capture makes no
// attempt to detect one.
func (c quiescedContainer) writes(volume, path string) bool {
	for _, mount := range c.Mounts {
		if !mount.RW {
			continue
		}
		if mount.Type == "volume" && mount.Name == volume {
			return true
		}
		if mount.Source != "" && pathsOverlap(mount.Source, path) {
			return true
		}
	}
	return false
}

// pathsOverlap reports whether two absolute paths reach any of the same bytes:
// the same directory, or one contained in the other. Both sides are given a
// trailing separator first, which makes one prefix test cover equality, a bind
// of the root directory and any depth of nesting, while still keeping /srv-x
// from matching /srv.
func pathsOverlap(a, b string) bool {
	a, b = withTrailingSeparator(a), withTrailingSeparator(b)
	return strings.HasPrefix(a, b) || strings.HasPrefix(b, a)
}

func withTrailingSeparator(path string) string {
	separator := string(os.PathSeparator)
	return strings.TrimSuffix(filepath.Clean(path), separator) + separator
}

// volumeWriters resolves exactly the containers a quiesced capture may stop.
// The question is asked of the volume, not of the unit: every live container on
// the host is examined and the ones mounting the covered volume decide the
// outcome. Resolving by this unit's ownership labels first would have let a
// container of another unit — or one carrying no Wepwawet label at all — keep
// writing through the copy unseen.
//
// A live mounter that is not this unit's is refused, never stopped: stopping a
// container this capture does not own is outside the boundary, and copying
// underneath one that keeps writing is not a consistent point either, so the
// capture declines and names the conflict.
//
// Every running member must belong to one successful activation. Before
// selective updates, its common revision was the only available evidence.
// A quiesced capture leaves stopped containers alone.
func volumeWriters(cfg BrokerConfig, request BackupRequest, owned ownedVolume) ([]string, error) {
	raw, err := cfg.Run(nil, cfg.Docker, "ps", "--quiet", "--no-trunc")
	if err != nil {
		return nil, errors.New("the container runtime did not answer")
	}
	var ids []string
	for _, line := range strings.Split(string(raw), "\n") {
		if id := strings.TrimSpace(line); id != "" {
			ids = append(ids, id)
		}
	}
	if len(ids) == 0 {
		return nil, errors.New("this unit has no live container to quiesce on this target")
	}
	inspected, err := cfg.Run(nil, cfg.Docker, append([]string{"inspect"}, ids...)...)
	if err != nil {
		return nil, errors.New("the container runtime did not answer")
	}
	var reports []quiescedContainer
	if json.Unmarshal(inspected, &reports) != nil || len(reports) != len(ids) {
		return nil, errors.New("the container runtime returned an unusable container record")
	}
	revision, writers := "", []string(nil)
	live := 0
	for _, report := range reports {
		if report.ID == "" {
			return nil, errors.New("the container runtime returned an unusable container record")
		}
		// docker ps reported these as running; anything else means the report
		// is not the set that was asked for.
		if !report.State.Running {
			return nil, errors.New("the container runtime returned a container that is not live")
		}
		mine := report.Config.Labels[labelDeployment] == request.Deployment &&
			report.Config.Labels[labelUnit] == request.Unit
		if !mine {
			if report.writes(owned.Name, owned.Path) {
				return nil, errors.New("a live container outside this unit can write the covered volume")
			}
			continue
		}
		live++
		if report.Config.Image == "" || report.Config.Labels[labelSHA] == "" {
			return nil, errors.New("a live container of this unit names no image or revision")
		}
		if revision == "" {
			revision = report.Config.Labels[labelSHA]
		}
		if len(request.Containers) != 0 {
			service := report.Config.Labels["com.docker.compose.service"]
			if request.Containers[service] != report.ID {
				return nil, errors.New("a live container does not match the unit's activation record")
			}
		} else if report.Config.Labels[labelSHA] != revision {
			return nil, errors.New("this unit is live on more than one revision")
		}
		if report.writes(owned.Name, owned.Path) {
			writers = append(writers, report.ID)
		}
	}
	if live == 0 {
		return nil, errors.New("this unit has no live container to quiesce on this target")
	}
	return writers, nil
}

// quiesce stops the named writers, runs work, and starts them again on every
// path. The resume outcome is reported separately from the work's, because a
// capture that left the unit down is a different failure from one that only
// failed to copy.
func quiesce(cfg BrokerConfig, writers []string, work func() error) (workErr, resumeErr error) {
	if len(writers) == 0 {
		return work(), nil
	}
	grace := strconv.Itoa(int(stopGrace / time.Second))
	_, stopErr := cfg.Run(nil, cfg.Docker, append([]string{"stop", "--timeout", grace}, writers...)...)
	// Past this line the writers are started again on every path out of this
	// frame — an ordinary error, a stop Docker only partly applied, or a panic
	// unwinding through the copy. Nothing between here and the deferred resume
	// may return early.
	defer func() { resumeErr = startWriters(cfg, writers) }()
	if stopErr != nil {
		return errors.New("the unit's writers could not be stopped"), nil
	}
	return work(), nil
}

// startWriters starts exactly the containers this capture stopped. Health is
// left to the ordinary target health path: a quiesced capture resumes the unit,
// it does not gate on readiness.
func startWriters(cfg BrokerConfig, writers []string) error {
	if _, err := cfg.Run(nil, cfg.Docker, append([]string{"start"}, writers...)...); err != nil {
		return errors.New("the unit's writers could not be started")
	}
	return nil
}

// checkStagingSpace refuses a copy the capture root cannot hold before the unit
// is stopped, so a full disk costs no downtime. The source is measured as it
// stands; a filesystem that can share extents only makes the check pessimistic.
func checkStagingSpace(source, root string) error {
	_, size, err := countTree(source)
	if err != nil {
		return errors.New("the covered volume could not be measured")
	}
	var stat unix.Statfs_t
	if err := unix.Statfs(root, &stat); err != nil {
		return errors.New("the capture root could not be measured")
	}
	available := int64(stat.Bavail) * int64(stat.Bsize)
	if available < size+size/stageFreeSpaceMargin {
		return errors.New("the capture root cannot hold a copy of the covered volume")
	}
	return nil
}

// stageVolumeCopy is the default quiesced copy: one complete independent tree,
// never a link into the live volume, bounded so a stalled filesystem cannot
// hold the unit down indefinitely. Extent sharing is used where the filesystem
// offers it and a full copy is made where it does not.
func stageVolumeCopy(source, destination string) error {
	ctx, cancel := context.WithTimeout(context.Background(), stageCopyTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, "cp", "--archive", "--reflink=auto", "--",
		filepath.Clean(source)+string(os.PathSeparator)+".", filepath.Clean(destination))
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	err := cmd.Run()
	if err == nil {
		return nil
	}
	return errors.New(copyFailureReason(stderr.String(), ctx.Err() != nil))
}

// copyFailureReason keeps why a quiesced copy failed without carrying where.
// A full disk, a read error and a copy that ran out of time are three different
// operator actions, so collapsing them into one message throws away the only
// part worth reporting. The tool's own words are kept and every operand is
// dropped: a token holding a separator, or a quoted one, names a path.
func copyFailureReason(stderr string, timedOut bool) string {
	if timedOut {
		return "the quiesced copy exceeded its time bound"
	}
	lines := strings.Split(strings.TrimSpace(stderr), "\n")
	var kept []string
	for _, field := range strings.Fields(lines[len(lines)-1]) {
		if strings.ContainsAny(field, `/\`) || strings.HasPrefix(field, "'") ||
			strings.HasPrefix(field, `"`) {
			continue
		}
		kept = append(kept, field)
	}
	if reason := strings.Join(kept, " "); reason != "" {
		return "the quiesced copy failed: " + reason
	}
	return "the quiesced volume could not be copied"
}
