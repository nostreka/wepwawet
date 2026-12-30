package target

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"os"
	"os/user"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/nostreka/wepwawet/internal/backuppolicy"
	"github.com/nostreka/wepwawet/internal/contract"
)

// OpBackupRun is one centrally queued capture: a manual application run, a
// centrally planned foundation capture or a recovery-seed publication. The
// operation identity is the backup point.
const OpBackupRun = "backup.run"

// OpBackupReadback is one centrally recorded read-back of a recorded backup
// point from exactly one destination into bounded broker-owned scratch space.
// Proving the other destination is a separate operation into a separate tree,
// so neither repository can stand in for the other.
const OpBackupReadback = "backup.readback"

// BackupCapability is the one approved target capability every brokered
// backup operation needs: application points, foundation points and the
// recovery seed all run through the same root-owned Kopia broker.
const BackupCapability = "backup"

// IsBackupFamilyOp reports whether an operation type is one of the brokered
// backup-family operations the target daemon runs through its root broker.
func IsBackupFamilyOp(typ string) bool {
	switch typ {
	case OpBackupRun, OpBackupReadback, OpDatabaseRestore:
		return true
	}
	return false
}

// Run kinds. A scheduled point carries the nominal calendar event it stands
// for; a manual point carries none.
const (
	KindManual    = "manual"
	KindScheduled = "scheduled"
)

// DefaultBrokerHome is the root-owned broker data directory. Every broker
// tree lives under it, never under the service-user state directory.
const DefaultBrokerHome = "/var/lib/wepwawet-broker"

const brokerPathFailed = "a broker path operation failed"

// Sanitized failure categories. The broker never returns command output.
const (
	CategoryRequest   = "request"
	CategoryOwnership = "ownership"
	CategoryRuntime   = "runtime"
	CategoryKopia     = "kopia"
	CategoryLock      = "lock"
	// CategoryBroker reports that the daemon could not complete an exchange
	// with its root broker. It never names the socket or the reason in detail.
	CategoryBroker = "broker"
)

var backupCategories = map[string]bool{
	CategoryRequest: true, CategoryOwnership: true, CategoryRuntime: true,
	CategoryKopia: true, CategoryLock: true, CategoryBroker: true,
}

func validBackupCategory(category string) bool {
	return category == "" || backupCategories[category]
}

// Fixed ownership labels the activation override writes onto every covered
// volume. The broker resolves a volume only by these, never by a name the
// request supplies.
const (
	labelVolume = "com.wepwawet.volume"
	labelBackup = "com.wepwawet.backup"
)

var runIDRE = regexp.MustCompile(`^[0-9a-f]{32}$`)

// BackupPayload is the sanitized operation payload the control plane queues.
// It names logical identities and, for a restore or read-back, one immutable
// backup point's provider snapshot identity; it never carries a credential,
// repository location or path.
type BackupPayload struct {
	Deployment  string `json:"deployment,omitempty"`
	Unit        string `json:"unit,omitempty"`
	Backup      string `json:"backup,omitempty"`
	Volume      string `json:"volume,omitempty"`
	Policy      string `json:"policy,omitempty"`
	Consistency string `json:"consistency,omitempty"`
	DesiredSHA  string `json:"desired_sha,omitempty"`
	// Database is the imported alias a database source covers. Everything a
	// dump needs beyond it — the export mode, the live generation, the grant
	// network and the provider alias — is the target's own record of what it
	// last activated, so none of it travels in an operation payload.
	Database string `json:"database,omitempty"`
	// Source names a platform foundation or the recovery seed instead of
	// deployment coverage. Capture, NominalAt and PlannedAt describe a
	// centrally planned foundation capture; a manual run carries none.
	Source    string `json:"source,omitempty"`
	Capture   string `json:"capture,omitempty"`
	NominalAt string `json:"nominal_at,omitempty"`
	PlannedAt string `json:"planned_at,omitempty"`
	// Destinations is compiled from the active standard policy. It is platform
	// state, never a deployment field or a provider credential.
	Destinations []string `json:"destinations,omitempty"`
	// References are the confirmed foundation points a recovery-seed capture
	// binds into the generation it publishes.
	References []PointReference `json:"references,omitempty"`
	// RestoreInto is the generation a database retrieval loads into, and
	// Extensions the vetted extensions that generation is created with.
	RestoreInto int      `json:"restore_into,omitempty"`
	Extensions  []string `json:"extensions,omitempty"`
	// RunID and RunKind name the already recorded point a retrieval or
	// read-back reads. RestoreDestination and RestoreSnapshot are copied from
	// that immutable point: they select fixed root-broker platform state,
	// never a repository URL, credential or deployment field.
	RunID              string `json:"run_id,omitempty"`
	RunKind            string `json:"run_kind,omitempty"`
	RestoreDestination string `json:"restore_destination,omitempty"`
	RestoreSnapshot    string `json:"restore_snapshot,omitempty"`
}

// Kind reports the run kind a capture payload stands for: a centrally planned
// calendar event is scheduled, everything else is manual.
func (p BackupPayload) Kind() string {
	if p.Capture != "" {
		return KindScheduled
	}
	return KindManual
}

// RunBackupFamily runs one delivered backup-family operation and always
// reaches a terminal local outcome: a canonical sanitized result for every
// outcome it can actually run — including a broker that cannot be reached or
// answers unusably — and a value-free rejection for a payload this daemon can
// never execute. A step left open would hold the target's single mutating lane
// against its own backup schedule and its issuer lease renewal for ever.
func RunBackupFamily(ctx context.Context, cfg Config, journal *Journal,
	typ, payload, operationID string) (status, result string, retry error) {
	var err error
	switch typ {
	case OpBackupRun:
		status, result, err = RunDatabaseBackup(ctx, journal, DockerRuntime{}, cfg.Issuer,
			cfg.StateDir, cfg.BrokerSocket, payload, operationID, nil)
	case OpDatabaseRestore:
		status, result, err = RunDatabaseRestore(ctx, journal, DockerRuntime{}, DockerRuntime{},
			cfg.Issuer, cfg.Publisher.BindIP, cfg.StateDir, cfg.BrokerSocket,
			payload, operationID, nil)
	case OpBackupReadback:
		deadline, deadlineErr := journal.ReadbackDeadline(operationID)
		if deadlineErr != nil {
			err = deadlineErr
			break
		}
		status, result, err = RunBackupReadback(ctx, cfg.BrokerSocket, payload, operationID, deadline, nil)
	default:
		err = fmt.Errorf("%s is not a backup-family operation", typ)
	}
	if err == nil {
		return status, result, nil
	}
	if errors.Is(err, errBrokerRetry) || errors.Is(err, context.Canceled) {
		return "", "", err
	}
	if cfg.Log != nil {
		cfg.Log.Error("delivered backup payload rejected", "operation", operationID,
			"type", typ, "error", err)
	}
	return statusFailed, EncodeRejectedPayload(err.Error()), nil
}

// errBrokerRetry marks a broker exchange that ended without an answer or
// against a held broker lock. Central redelivers the operation unchanged, so
// the broker resumes it or replays its receipt.
var errBrokerRetry = errors.New("broker exchange is retryable")

// RejectedPayload is the one terminal result of a backup-family step that is
// not coverage. It carries a bounded, path-free reason and nothing else: no
// run, no unit, no destination and no outcome, so central can only record the
// step as failed and never as a backup that happened.
type RejectedPayload struct {
	Reason string `json:"rejected_payload"`
}

// EncodeRejectedPayload renders one rejection envelope with a bounded reason.
func EncodeRejectedPayload(reason string) string {
	encoded, err := json.Marshal(RejectedPayload{Reason: boundedMessage(reason)})
	if err != nil {
		return `{"rejected_payload":"the queued payload is unusable"}`
	}
	return string(encoded)
}

// DecodeRejectedPayload accepts exactly one rejection envelope: a single object
// with no unknown field, nothing after it, and one non-empty reason already in
// the bounded sanitized form. Anything else is not a rejection, so the caller
// falls through to the coverage contract.
func DecodeRejectedPayload(result string) (RejectedPayload, error) {
	var rejected RejectedPayload
	if err := decodeStrict(result, &rejected); err != nil {
		return RejectedPayload{}, errors.New("the reported result is not a rejection envelope")
	}
	if rejected.Reason == "" || rejected.Reason != boundedMessage(rejected.Reason) {
		return RejectedPayload{}, errors.New("a rejection envelope carries one bounded sanitized reason")
	}
	return rejected, nil
}

func isPathError(err error) bool {
	var pathErr *os.PathError
	return err != nil && errors.As(err, &pathErr)
}

func sanitizeBrokerErr(err error, fallback string) string {
	if isPathError(err) {
		return brokerPathFailed
	}
	return fallback
}

func validateBrokerRoot(root string) error {
	cleaned := filepath.Clean(root)
	if !filepath.IsAbs(cleaned) {
		return errors.New("the broker root must be an absolute directory")
	}
	acc := "/"
	for _, part := range strings.Split(cleaned, string(os.PathSeparator)) {
		if part == "" {
			continue
		}
		acc = filepath.Join(acc, part)
		info, err := os.Lstat(acc)
		if err != nil {
			if os.IsNotExist(err) {
				return errors.New("the broker root is missing")
			}
			return err
		}
		if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
			return errors.New("the broker root path is not a regular directory tree")
		}
	}
	if !isBrokerHomePath(cleaned) {
		return nil
	}
	return refuseSubstitutableBrokerPath(cleaned)
}

func isBrokerHomePath(path string) bool {
	home := filepath.Clean(DefaultBrokerHome)
	return path == home || strings.HasPrefix(path, home+string(os.PathSeparator))
}

func refuseSubstitutableBrokerPath(path string) error {
	wepwawetUID, wepwawetGID, ok := wepwawetIDs()
	acc := "/"
	for _, part := range strings.Split(path, string(os.PathSeparator)) {
		if part == "" {
			continue
		}
		acc = filepath.Join(acc, part)
		info, err := os.Lstat(acc)
		if err != nil {
			return err
		}
		stat, okStat := info.Sys().(*syscall.Stat_t)
		if !okStat || stat.Uid != 0 {
			return errors.New("the broker root is not root-owned")
		}
		if info.Mode()&0o002 != 0 {
			return errors.New("the broker root is world-writable")
		}
		if ok && pathWritableBy(info, wepwawetUID, wepwawetGID) {
			return errors.New("the broker root is writable by the service user")
		}
	}
	return nil
}

func wepwawetIDs() (uint32, uint32, bool) {
	account, err := user.Lookup("wepwawet")
	if err != nil {
		return 0, 0, false
	}
	uid, err := strconv.Atoi(account.Uid)
	if err != nil {
		return 0, 0, false
	}
	gid, err := strconv.Atoi(account.Gid)
	if err != nil {
		return 0, 0, false
	}
	return uint32(uid), uint32(gid), true
}

func pathWritableBy(info os.FileInfo, uid, gid uint32) bool {
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return false
	}
	mode := info.Mode()
	if stat.Uid == uid && mode&0o200 != 0 {
		return true
	}
	if stat.Gid == gid && mode&0o020 != 0 {
		return true
	}
	return false
}

// ownedVolume is one resolved covered source: the Docker volume activation
// labelled and the directory its data actually lives in. A stopped capture
// needs both — the name to recognize which containers mount it, the path to
// copy — so the ownership boundary reports them together.
type ownedVolume struct {
	Name string
	Path string
}

// resolveOwnedVolumeSource is the backend-neutral ownership boundary of an
// application capture: the broker resolves a covered volume only by the
// ownership labels activation wrote, never by a name the request supplies.
func resolveOwnedVolumeSource(deployment, unit, backup, volume, database,
	bulkRoot, docker string, run func(name string, args ...string) ([]byte, error)) (ownedVolume, error) {
	source := map[string]string{
		labelDeployment: deployment,
		labelUnit:       unit,
		labelVolume:     volume,
	}
	if database != "" {
		// A database source has no manifest volume: its Wepwawet-owned staging
		// volume carries the declaration identity instead.
		source = map[string]string{
			labelDeployment: deployment,
			labelUnit:       unit,
			labelBackup:     backup,
		}
	}
	args := []string{"volume", "ls", "--quiet"}
	for _, label := range sortedStringKeys(source) {
		args = append(args, "--filter", "label="+label+"="+source[label])
	}
	out, err := run(docker, args...)
	if err != nil {
		return ownedVolume{}, errors.New("the container runtime did not answer")
	}
	var names []string
	for _, line := range strings.Split(string(out), "\n") {
		if name := strings.TrimSpace(line); name != "" {
			names = append(names, name)
		}
	}
	if len(names) != 1 {
		return ownedVolume{}, fmt.Errorf("expected exactly one owned volume, found %d", len(names))
	}
	raw, err := run(docker, "volume", "inspect", names[0])
	if err != nil {
		return ownedVolume{}, errors.New("the container runtime did not answer")
	}
	var reports []struct {
		Name       string            `json:"Name"`
		Mountpoint string            `json:"Mountpoint"`
		Driver     string            `json:"Driver"`
		Options    map[string]string `json:"Options"`
		Labels     map[string]string `json:"Labels"`
	}
	if err := json.Unmarshal(raw, &reports); err != nil || len(reports) != 1 {
		return ownedVolume{}, errors.New("the container runtime returned an unusable volume record")
	}
	report := reports[0]
	if report.Name != names[0] {
		return ownedVolume{}, errors.New("the container runtime returned another volume record")
	}
	for label, want := range source {
		if report.Labels[label] != want {
			return ownedVolume{}, errors.New("the resolved volume does not carry this unit's ownership labels")
		}
	}
	if database != "" {
		// A staging volume is always ordinary default storage owned by
		// Wepwawet; it is never placed and never bind-backed.
		if report.Labels[labelStorage] != "" || report.Labels[labelBacking] != "" ||
			report.Driver != "local" || len(report.Options) != 0 {
			return ownedVolume{}, errors.New("the resolved staging volume has unusable placement metadata")
		}
		if report.Mountpoint == "" || !filepath.IsAbs(report.Mountpoint) {
			return ownedVolume{}, errors.New("the resolved staging volume has no usable data directory")
		}
		return ownedVolume{Name: report.Name, Path: filepath.Clean(report.Mountpoint)}, nil
	}
	if report.Labels[labelStorage] == contract.StorageBulk {
		root, err := markedBulkRoot(bulkRoot)
		if err != nil {
			return ownedVolume{}, errors.New("bulk storage is unavailable on this target")
		}
		backing := filepath.Join(root, deployment, unit, volume)
		wantOptions := map[string]string{"type": "none", "o": "bind", "device": backing}
		if report.Labels[labelBacking] != backing || report.Driver != "local" || !maps.Equal(report.Options, wantOptions) {
			return ownedVolume{}, errors.New("the resolved bulk volume has unusable placement metadata")
		}
		if info, err := os.Stat(backing); err != nil || !info.IsDir() {
			return ownedVolume{}, errors.New("the resolved bulk volume has no usable data directory")
		}
		return ownedVolume{Name: report.Name, Path: filepath.Clean(backing)}, nil
	}
	if report.Labels[labelStorage] != "" {
		return ownedVolume{}, errors.New("the resolved volume has an unsupported storage class")
	}
	if report.Labels[labelBacking] != "" || report.Driver != "local" || len(report.Options) != 0 {
		return ownedVolume{}, errors.New("the resolved default volume has unusable placement metadata")
	}
	if report.Mountpoint == "" || !filepath.IsAbs(report.Mountpoint) {
		return ownedVolume{}, errors.New("the resolved volume has no usable data directory")
	}
	return ownedVolume{Name: report.Name, Path: filepath.Clean(report.Mountpoint)}, nil
}

// brokerTimeout bounds one exchange. A backup can take hours, so this is the
// whole conversation with the broker rather than a step of it.
const brokerTimeout = backuppolicy.CaptureTimeout

// brokerAnswerLimit bounds the answer the daemon will read.
const brokerAnswerLimit = 64 << 10

func boundedMessage(message string) string {
	message = strings.Map(func(r rune) rune {
		if r == '/' || r == '\\' || r == '\n' || r == '\r' {
			return ' '
		}
		return r
	}, message)
	message = strings.Join(strings.Fields(message), " ")
	if len(message) > 100 {
		message = message[:100]
	}
	if message == "" {
		message = "the backup broker exchange failed"
	}
	return message
}

// exchangeRaw is the one connection every root broker exchange uses: one
// encoded request out, one bounded answer in.
func exchangeRaw(socket string, request any, dial func(string) (net.Conn, error)) ([]byte, error) {
	return exchangeRawContext(context.Background(), socket, request, dial)
}

// exchangeRawContext is the daemon-facing broker exchange. Cancelling the
// daemon closes an in-flight socket read so systemd can stop the target
// cleanly while the separately owned root broker finishes its work.
func exchangeRawContext(ctx context.Context, socket string, request any, dial func(string) (net.Conn, error)) ([]byte, error) {
	if socket == "" {
		return nil, errors.New("no broker")
	}
	if err := ctx.Err(); err != nil {
		// A stopping daemon starts no root work it can no longer watch.
		return nil, err
	}
	if dial == nil {
		dial = func(path string) (net.Conn, error) {
			return (&net.Dialer{Timeout: 10 * time.Second}).DialContext(ctx, "unix", path)
		}
	}
	conn, err := dial(socket)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	stopClose := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stopClose()
	if deadline, ok := conn.(interface{ SetDeadline(time.Time) error }); ok {
		until := time.Now().Add(brokerTimeout)
		if readback, ok := request.(BackupRequest); ok && readback.Action == ActionReadback {
			if original, err := time.Parse(time.RFC3339Nano, readback.Deadline); err == nil {
				until = original.Add(readbackResponseMargin)
			}
		}
		if limit, ok := ctx.Deadline(); ok && limit.Before(until) {
			until = limit
		}
		if err := deadline.SetDeadline(until); err != nil {
			return nil, err
		}
	}
	encoded, err := json.Marshal(request)
	if err != nil {
		return nil, err
	}
	if _, err := conn.Write(append(encoded, '\n')); err != nil {
		return nil, err
	}
	if closer, ok := conn.(interface{ CloseWrite() error }); ok {
		closer.CloseWrite()
	}
	raw, err := io.ReadAll(io.LimitReader(conn, brokerAnswerLimit))
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	return raw, err
}

func decodeStrict(raw string, into any) error {
	decoder := json.NewDecoder(strings.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(into); err != nil {
		return err
	}
	if _, err := decoder.Token(); err != io.EOF {
		return errors.New("exactly one object is accepted")
	}
	return nil
}

func validTimestamp(value string) bool {
	_, err := time.Parse(time.RFC3339, value)
	return err == nil
}

func orderedTimestamps(started, completed string) bool {
	from, err := time.Parse(time.RFC3339, started)
	if err != nil {
		return false
	}
	to, err := time.Parse(time.RFC3339, completed)
	if err != nil {
		return false
	}
	return !to.Before(from)
}

// SelectBackupCoverage finds the declaration a manual run names and refuses the
// ones that execute nothing. The compiled bundle is the authority: a run can
// only ever name coverage the unit's own accepted revision declares.
func SelectBackupCoverage(bundle Bundle, id string) (BackupCoverage, error) {
	for _, coverage := range bundle.Backups {
		if coverage.ID != id {
			continue
		}
		if coverage.Policy == contract.PolicyNone {
			return BackupCoverage{}, fmt.Errorf("backup %s declares policy none and executes nothing", id)
		}
		if coverage.Database != "" {
			if err := contract.ValidSecretID(coverage.Database); err != nil {
				return BackupCoverage{}, fmt.Errorf("backup %s: %w", id, err)
			}
			return coverage, nil
		}
		if !contract.ValidVolumeConsistency(coverage.Consistency) {
			return BackupCoverage{}, fmt.Errorf("backup %s does not declare an implemented consistency mode", id)
		}
		if err := contract.ValidVolumeName(coverage.Volume); err != nil {
			return BackupCoverage{}, fmt.Errorf("backup %s: %w", id, err)
		}
		return coverage, nil
	}
	return BackupCoverage{}, fmt.Errorf("no backup declaration %s is compiled for this unit", id)
}
