package target

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
	"time"

	"github.com/nostreka/wepwawet/internal/contract"
	"github.com/nostreka/wepwawet/internal/store"
)

// backupProtocol is the only request/result envelope the root broker accepts.
const backupProtocol = 1

// Broker actions: a fixed enum. A request selects which of the three runs,
// never what it runs.
const (
	ActionCapture  = "capture"
	ActionRestore  = "restore"
	ActionReadback = "readback"
)

// Repository tags. Every snapshot carries the backup point it belongs to and
// its logical source, so a point is discoverable inside either repository on
// its own, with nothing but the Kopia binary, the repository location and the
// passphrase.
const (
	tagPoint          = "wepwawet-backup-point"
	tagSource         = "wepwawet-source"
	tagDeployment     = "wepwawet-deployment"
	tagUnit           = "wepwawet-unit"
	tagBackup         = "wepwawet-backup"
	tagSeedGeneration = "wepwawet-seed-generation"
	tagRootOfTrust    = "wepwawet-root-of-trust"
	kopiaTagPrefix    = "tag:"
)

// Root-owned broker trees. Receipts replay completed capture and read-back
// to a restarted target; the capture root holds one immutable per-point tree
// per fixed foundation source and the composed OneDev tree; scratch isolates
// every read-back point and destination.
const (
	DefaultBackupReceiptRoot = DefaultBrokerHome + "/backup-receipts"
	DefaultCaptureRoot       = DefaultBrokerHome + "/capture"
	DefaultScratchRoot       = DefaultBrokerHome + "/recovery"
	DefaultKopiaLock         = "/run/lock/wepwawet-kopia.lock"
)

// brokerRequestLimit bounds what the root broker reads from the socket. A
// seed request carries the referenced foundation points and their component
// metadata; everything else is a handful of identifiers.
const brokerRequestLimit = 64 << 10

// The two independently operated Mnemosyne repositories. Neither mirrors the
// other: each holds its own encrypted Kopia repository written directly from
// the same capture.
const (
	DestinationMnemosyneSFTP = "mnemosyne-sftp"
	DestinationMnemosyneB2   = "mnemosyne-b2"
)

// Destinations is the complete destination set in its fixed order. A daily
// point writes all of it; a frequent point writes the first entry only.
var Destinations = []string{DestinationMnemosyneSFTP, DestinationMnemosyneB2}

// ValidDestination reports whether a value names one of the two destinations.
func ValidDestination(destination string) bool {
	for _, known := range Destinations {
		if destination == known {
			return true
		}
	}
	return false
}

var (
	// snapshotIDRE bounds the provider snapshot identity the broker reports
	// back. Kopia manifest ids are opaque short tokens; anything that could
	// carry a path, a credential or a separator is not one.
	snapshotIDRE = regexp.MustCompile(`^[0-9a-zA-Z][0-9a-zA-Z_.-]{0,127}$`)
	digestRE     = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

// BrokerConfig fixes everything the root Kopia broker executes. Nothing here
// is influenced by a request: the binary, both repository configurations, the
// passphrase file, the foundation inputs and every tree come from the
// root-only service environment.
type BrokerConfig struct {
	KopiaBin string
	// Repositories maps each destination to its already connected Kopia
	// configuration file. Each file carries that destination's own storage
	// credential and is readable only by root.
	Repositories map[string]string
	// PasswordFile holds the repository passphrase both repositories share. It
	// reaches kopia by environment only, so it never enters argv or a log line.
	PasswordFile string
	LockPath     string
	ReceiptRoot  string
	CaptureRoot  string
	ScratchRoot  string
	BulkRoot     string
	Docker       string
	// DatabaseJobLockRoot shares stable per-volume locks with the target's
	// attached dump/load CLI. Empty uses DefaultDatabaseJobLockRoot.
	DatabaseJobLockRoot string
	// Tet uses its dedicated rootless Podman socket, never the host's Docker
	// store. These inputs are fixed by the root broker's service environment.
	Podman          string
	TetPodmanSocket string
	TetStateRoot    string
	// The broker fixes every local Seszat account. A request can never choose a
	// home or user; SeszatExports maps each approved seszat-state* source id to
	// its exporter, while SeszatExport remains the single-owner shorthand for
	// SourceSeszatState.
	SeszatExport  func(directory string) error
	SeszatExports map[string]func(directory string) error
	// SeedRoot holds the retained seed generations and their shared artifact
	// store; SeedInputRoot holds the manifest-bound inputs the substrate
	// authority delivers for assembly.
	SeedRoot      string
	SeedInputRoot string
	// The foundation inputs are fixed by root-owned service configuration.
	WepwawetDatabase         string
	HeadscaleDatabase        string
	HeadscaleNoisePrivateKey string
	HostSourcesFile          string
	HostSources              map[string]HostSourceSpec
	OpenBaoBin               string
	OpenBaoAddr              string
	OpenBaoTLSServerName     string
	OpenBaoTokenFile         string
	OpenBaoRootCAs           *x509.CertPool
	SQLiteSnapshot           func(source, destination string) error
	// StageCopy makes one complete independent copy of a quiesced volume into
	// the capture root. It is a hook for the same reason SQLiteSnapshot is: the
	// copy is the one step a test must be able to stand in for.
	StageCopy func(source, destination string) error
	Now       func() time.Time
	// Run executes one fixed command with an explicit extra environment and
	// returns its standard output alone. Kopia writes progress and logs to
	// standard error, which must never reach the JSON decoder.
	Run func(env []string, name string, args ...string) ([]byte, error)
	// RunContext bounds read-back commands by the original operation deadline.
	RunContext func(context.Context, []string, string, ...string) ([]byte, error)
}

func (c BrokerConfig) seszatExporter(source string) func(string) error {
	if !IsSeszatStateSource(source) {
		return nil
	}
	if export := c.SeszatExports[source]; export != nil {
		return export
	}
	if source == SourceSeszatState {
		return c.SeszatExport
	}
	return nil
}

func (c BrokerConfig) withDefaults() BrokerConfig {
	if c.KopiaBin == "" {
		c.KopiaBin = "/usr/local/bin/kopia"
	}
	if c.LockPath == "" {
		c.LockPath = DefaultKopiaLock
	}
	if c.ReceiptRoot == "" {
		c.ReceiptRoot = DefaultBackupReceiptRoot
	}
	if c.CaptureRoot == "" {
		c.CaptureRoot = DefaultCaptureRoot
	}
	if c.ScratchRoot == "" {
		c.ScratchRoot = DefaultScratchRoot
	}
	if c.Docker == "" {
		c.Docker = "docker"
	}
	if c.Podman == "" {
		c.Podman = "/usr/bin/podman"
	}
	if c.TetStateRoot == "" {
		c.TetStateRoot = "/var/lib/tet/state"
	}
	if c.SeedRoot == "" {
		c.SeedRoot = DefaultSeedRoot
	}
	if c.SeedInputRoot == "" {
		c.SeedInputRoot = DefaultSeedInputRoot
	}
	if c.OpenBaoBin == "" {
		c.OpenBaoBin = "/usr/bin/bao"
	}
	if c.SQLiteSnapshot == nil {
		c.SQLiteSnapshot = store.Snapshot
	}
	if c.StageCopy == nil {
		c.StageCopy = stageVolumeCopy
	}
	if c.Now == nil {
		c.Now = time.Now
	}
	if c.RunContext == nil {
		if c.Run != nil {
			run := c.Run
			c.RunContext = func(ctx context.Context, env []string, name string, args ...string) ([]byte, error) {
				if err := ctx.Err(); err != nil {
					return nil, err
				}
				out, err := run(env, name, args...)
				if ctx.Err() != nil {
					return nil, ctx.Err()
				}
				return out, err
			}
		} else {
			c.RunContext = func(ctx context.Context, env []string, name string, args ...string) ([]byte, error) {
				// Argument arrays only: no shell, no interpolation.
				cmd := exec.CommandContext(ctx, name, args...)
				cmd.Env = append(os.Environ(), env...)
				var stdout bytes.Buffer
				cmd.Stdout = &stdout
				cmd.Stderr = io.Discard
				err := cmd.Run()
				return stdout.Bytes(), err
			}
		}
	}
	if c.Run == nil {
		run := c.RunContext
		c.Run = func(env []string, name string, args ...string) ([]byte, error) {
			return run(context.Background(), env, name, args...)
		}
	}
	return c
}

// PointReference is one confirmed foundation point a recovery-seed capture
// binds: its identity, the snapshot each repository holds for it and, for a
// fixed source, the validated component metadata the seed state must match.
type PointReference struct {
	Source       string              `json:"source"`
	Point        string              `json:"point"`
	Destinations []ReferenceSnapshot `json:"destinations"`
	Components   []ComponentResult   `json:"components,omitempty"`
}

// ReferenceSnapshot names the snapshot one repository holds for a point.
type ReferenceSnapshot struct {
	Destination string `json:"destination"`
	Snapshot    string `json:"snapshot"`
}

// Validate requires a reference both repositories hold completely, because a
// seed that points at a half-written foundation would send a cold restore to
// a repository that cannot rebuild it.
func (r PointReference) Validate() error {
	if !ValidFoundationSource(r.Source) {
		return errors.New("a seed reference names a foundation source")
	}
	if !runIDRE.MatchString(r.Point) {
		return errors.New("a seed reference names a recorded backup point")
	}
	if len(r.Destinations) != len(Destinations) {
		return errors.New("a seed reference names every destination")
	}
	for i, destination := range r.Destinations {
		if destination.Destination != Destinations[i] || !snapshotIDRE.MatchString(destination.Snapshot) {
			return errors.New("a seed reference names the snapshot each destination holds")
		}
	}
	if err := validateComponents(r.Components, componentSpecsOf(r.Source)); err != nil {
		return err
	}
	if IsFixedFoundation(r.Source) && !completeComponents(r.Components, componentSpecsOf(r.Source)) {
		return errors.New("a seed reference to a fixed foundation carries its validated components")
	}
	return nil
}

func sameReference(a, b PointReference) bool {
	if a.Source != b.Source || a.Point != b.Point || len(a.Destinations) != len(b.Destinations) ||
		len(a.Components) != len(b.Components) {
		return false
	}
	for i := range a.Destinations {
		if a.Destinations[i] != b.Destinations[i] {
			return false
		}
	}
	for i := range a.Components {
		if a.Components[i] != b.Components[i] {
			return false
		}
	}
	return true
}

// validateReferences requires exactly one reference per foundation source.
func validateReferences(references []PointReference) error {
	if len(references) != len(FoundationSources) {
		return errors.New("a seed capture references every foundation source once")
	}
	for i, reference := range references {
		if reference.Source != FoundationSources[i] {
			return errors.New("seed references are not the fixed foundation set in order")
		}
		if err := reference.Validate(); err != nil {
			return err
		}
	}
	return nil
}

// BackupRequest is the complete input the target daemon may give the root
// broker. No field selects a binary, repository, credential, passphrase,
// source path or scratch path: those are fixed by the broker and its root-only
// service environment. It names either deployment coverage or one platform
// source, never both.
type BackupRequest struct {
	Version int `json:"version"`
	// Read-back transport binds the original operation and its journal deadline.
	Operation    string           `json:"operation,omitempty"`
	Deadline     string           `json:"deadline,omitempty"`
	Action       string           `json:"action"`
	Point        string           `json:"point"`
	Kind         string           `json:"kind,omitempty"`
	Deployment   string           `json:"deployment,omitempty"`
	Unit         string           `json:"unit,omitempty"`
	Backup       string           `json:"backup,omitempty"`
	Volume       string           `json:"volume,omitempty"`
	Database     string           `json:"database,omitempty"`
	Policy       string           `json:"policy"`
	Consistency  string           `json:"consistency,omitempty"`
	Source       string           `json:"source,omitempty"`
	Destinations []string         `json:"destinations,omitempty"`
	Destination  string           `json:"destination,omitempty"`
	Snapshot     string           `json:"snapshot,omitempty"`
	References   []PointReference `json:"references,omitempty"`
	// Exact service IDs from the target's successful activation. These
	// constrain the broker's own Docker lookup and never select stop targets.
	Containers map[string]string `json:"containers,omitempty"`
}

// needsActivationRecord reports whether a capture resolves the unit's live
// writer. A deployment replaces only the services it changes, so the revision
// labels of a healthy unit can differ; its activation record names them all.
func needsActivationRecord(consistency string) bool {
	return consistency == contract.ConsistencyStopped || consistency == contract.ConsistencyStalwart
}

// Validate accepts only safe logical identifiers. It runs on both sides: the
// daemon before dialling and the broker before touching any repository.
func (r BackupRequest) Validate() error {
	if len(r.Containers) != 0 && (r.Action != ActionCapture || !needsActivationRecord(r.Consistency)) {
		return errors.New("only a capture that resolves a live writer carries container identities")
	}
	if r.Operation != "" || r.Deadline != "" {
		if r.Action != ActionReadback || !runIDRE.MatchString(r.Operation) || !validTimestamp(r.Deadline) {
			return errors.New("read-back transport needs an operation and absolute deadline")
		}
	}
	if r.Version != backupProtocol {
		return errors.New("unsupported backup request version")
	}
	if !runIDRE.MatchString(r.Point) {
		return errors.New("backup point must be 32 lowercase hexadecimal characters")
	}
	if !contract.ValidExecutableBackupPolicy(r.Policy) {
		return errors.New("backup policy is not supported")
	}
	if err := r.validateIdentity(); err != nil {
		return err
	}
	switch r.Action {
	case ActionCapture:
		if r.Kind != KindManual && r.Kind != KindScheduled {
			return errors.New("unsupported backup run kind")
		}
		if r.Destination != "" || r.Snapshot != "" {
			return errors.New("a capture names no retained snapshot")
		}
		if err := validateDestinations(r.Destinations); err != nil {
			return err
		}
		if r.Policy == contract.PolicyShortSFTP &&
			(len(r.Destinations) != 1 || r.Destinations[0] != DestinationMnemosyneSFTP) {
			return errors.New("short-sftp policy writes mnemosyne-sftp only")
		}
		if r.Source == SourceRecoverySeed {
			if len(r.Destinations) != len(Destinations) {
				return errors.New("a seed capture writes every destination")
			}
			return validateReferences(r.References)
		}
		if len(r.References) != 0 {
			return errors.New("only a seed capture carries references")
		}
		return nil
	case ActionRestore:
		if r.Kind != KindManual && r.Kind != KindScheduled {
			return errors.New("unsupported backup run kind")
		}
		if r.Database == "" || r.Volume != "" || r.Source != "" || r.Consistency != "" ||
			len(r.Destinations) != 0 || len(r.References) != 0 {
			return errors.New("a restore must name one logical database")
		}
		if !ValidDestination(r.Destination) || !snapshotIDRE.MatchString(r.Snapshot) {
			return errors.New("a restore has no recorded provider snapshot")
		}
		return nil
	case ActionReadback:
		if r.Kind != "" || len(r.Destinations) != 0 || len(r.References) != 0 {
			return errors.New("a read-back names only the recorded point and one destination")
		}
		if !ValidDestination(r.Destination) || !snapshotIDRE.MatchString(r.Snapshot) {
			return errors.New("a read-back has no recorded provider snapshot")
		}
		return nil
	default:
		return errors.New("unsupported backup request action")
	}
}

func (r BackupRequest) validateIdentity() error {
	if r.Source != "" {
		if !ValidBackupSource(r.Source) {
			return errors.New("unknown backup source")
		}
		if r.Deployment != "" || r.Unit != "" || r.Backup != "" || r.Volume != "" ||
			r.Database != "" || r.Consistency != "" {
			return errors.New("a platform source carries no deployment coverage")
		}
		return nil
	}
	for _, value := range []string{r.Deployment, r.Unit, r.Backup} {
		if contract.ValidIdent(value) != nil {
			return errors.New("application backup identity is invalid")
		}
	}
	switch {
	case r.Volume != "" && r.Database != "":
		return errors.New("an application backup names exactly one source")
	case r.Database != "":
		if contract.ValidSecretID(r.Database) != nil || r.Consistency != "" {
			return errors.New("database backup source is invalid")
		}
	default:
		if contract.ValidVolumeName(r.Volume) != nil || !contract.ValidVolumeConsistency(r.Consistency) {
			return errors.New("volume backup source is invalid")
		}
	}
	return nil
}

func validateDestinations(destinations []string) error {
	if len(destinations) != 1 && len(destinations) != len(Destinations) {
		return errors.New("backup destinations are not a required set")
	}
	for index, destination := range destinations {
		if destination != Destinations[index] {
			return errors.New("backup destinations are not a required set")
		}
	}
	return nil
}

// DestinationResult is one destination's sanitized outcome. A successful
// result carries exactly one Kopia snapshot identity.
type DestinationResult struct {
	Destination string `json:"destination"`
	Outcome     string `json:"outcome"`
	Snapshot    string `json:"snapshot,omitempty"`
	Category    string `json:"error_category,omitempty"`
	Message     string `json:"error_message,omitempty"`
}

// ComponentResult is one application-consistent artifact inside a foundation
// or seed point. Failed rows deliberately keep their identity, format and
// validation method, which is how an incomplete attempt reports exactly which
// foundation is stale without changing an older verified point.
type ComponentResult struct {
	Component  string `json:"component"`
	Format     string `json:"format"`
	Artifact   string `json:"artifact"`
	Outcome    string `json:"outcome"`
	CapturedAt string `json:"captured_at,omitempty"`
	SizeBytes  int64  `json:"size_bytes,omitempty"`
	SHA256     string `json:"sha256,omitempty"`
	Validation string `json:"validation"`
	Category   string `json:"error_category,omitempty"`
	Message    string `json:"error_message,omitempty"`
}

// BackupResult is one backup point and every required destination. A
// foundation point adds its validated components; a seed point adds the
// generation it published and the digests a printed sheet is bound to.
type BackupResult struct {
	Version           int                 `json:"version"`
	Point             string              `json:"point"`
	Kind              string              `json:"kind"`
	Deployment        string              `json:"deployment,omitempty"`
	Unit              string              `json:"unit,omitempty"`
	Backup            string              `json:"backup,omitempty"`
	Volume            string              `json:"volume,omitempty"`
	Database          string              `json:"database,omitempty"`
	Source            string              `json:"source,omitempty"`
	Policy            string              `json:"policy"`
	Consistency       string              `json:"consistency,omitempty"`
	Outcome           string              `json:"outcome"`
	StartedAt         string              `json:"started_at"`
	CompletedAt       string              `json:"completed_at"`
	Destinations      []DestinationResult `json:"destinations"`
	Components        []ComponentResult   `json:"components,omitempty"`
	Generation        string              `json:"generation,omitempty"`
	ManifestSHA256    string              `json:"manifest_sha256,omitempty"`
	RootOfTrustSHA256 string              `json:"root_of_trust_sha256,omitempty"`
	Synthetic         bool                `json:"synthetic,omitempty"`
	Category          string              `json:"error_category,omitempty"`
	Message           string              `json:"error_message,omitempty"`
}

// RestoreResult is the sanitized result of retrieving one exact recorded
// provider snapshot into its logical database staging volume.
type RestoreResult struct {
	Version     int    `json:"version"`
	Action      string `json:"action"`
	Point       string `json:"point"`
	Kind        string `json:"kind"`
	Deployment  string `json:"deployment"`
	Unit        string `json:"unit"`
	Backup      string `json:"backup"`
	Database    string `json:"database"`
	Policy      string `json:"policy"`
	Destination string `json:"destination"`
	Snapshot    string `json:"snapshot"`
	Outcome     string `json:"outcome"`
	StartedAt   string `json:"started_at"`
	CompletedAt string `json:"completed_at"`
	Category    string `json:"error_category,omitempty"`
	Message     string `json:"error_message,omitempty"`
}

// ReadbackResult is the sanitized result of materializing one recorded point
// from exactly one repository into bounded scratch space and proving it with
// the source-specific check.
type ReadbackResult struct {
	Version        int               `json:"version"`
	Action         string            `json:"action"`
	Point          string            `json:"point"`
	Deployment     string            `json:"deployment,omitempty"`
	Unit           string            `json:"unit,omitempty"`
	Backup         string            `json:"backup,omitempty"`
	Volume         string            `json:"volume,omitempty"`
	Database       string            `json:"database,omitempty"`
	Source         string            `json:"source,omitempty"`
	Policy         string            `json:"policy"`
	Destination    string            `json:"destination"`
	Snapshot       string            `json:"snapshot"`
	Outcome        string            `json:"outcome"`
	StartedAt      string            `json:"started_at"`
	CompletedAt    string            `json:"completed_at"`
	Files          int               `json:"files,omitempty"`
	Bytes          int64             `json:"bytes,omitempty"`
	Components     []ComponentResult `json:"components,omitempty"`
	ManifestSHA256 string            `json:"manifest_sha256,omitempty"`
	Category       string            `json:"error_category,omitempty"`
	Message        string            `json:"error_message,omitempty"`
}

func validOutcome(outcome string) bool {
	return outcome == statusSucceeded || outcome == statusFailed
}

func sanitizedFailure(outcome, category, message string) error {
	if !validBackupCategory(category) {
		return errors.New("failure category is not allowlisted")
	}
	if message != "" && message != boundedMessage(message) {
		return errors.New("failure message is not sanitized")
	}
	if outcome == statusSucceeded && (category != "" || message != "") {
		return errors.New("a succeeded result carries no failure")
	}
	if outcome == statusFailed && category == "" {
		return errors.New("a failed result carries no category")
	}
	return nil
}

// ValidateBackupResult proves that one bounded result is exactly about the
// request and carries the required destination rows in order.
func ValidateBackupResult(result BackupResult, request BackupRequest) error {
	if err := request.Validate(); err != nil {
		return err
	}
	if request.Action != ActionCapture ||
		result.Version != backupProtocol || result.Point != request.Point ||
		result.Kind != request.Kind || result.Deployment != request.Deployment ||
		result.Unit != request.Unit || result.Backup != request.Backup ||
		result.Volume != request.Volume || result.Database != request.Database ||
		result.Source != request.Source ||
		result.Policy != request.Policy || result.Consistency != request.Consistency {
		return errors.New("backup result does not match its request")
	}
	if !validOutcome(result.Outcome) {
		return errors.New("backup result has no honest outcome")
	}
	if !validTimestamp(result.StartedAt) || !validTimestamp(result.CompletedAt) ||
		!orderedTimestamps(result.StartedAt, result.CompletedAt) {
		return errors.New("backup result timestamps are unusable")
	}
	if err := sanitizedFailure(result.Outcome, result.Category, result.Message); err != nil {
		return err
	}
	if len(result.Destinations) != len(request.Destinations) {
		return errors.New("backup result does not record every required destination")
	}
	for index, destination := range result.Destinations {
		if destination.Destination != request.Destinations[index] || !validOutcome(destination.Outcome) {
			return errors.New("backup destination result is unusable")
		}
		if err := sanitizedFailure(destination.Outcome, destination.Category, destination.Message); err != nil {
			return err
		}
		if destination.Outcome == statusSucceeded {
			if !snapshotIDRE.MatchString(destination.Snapshot) {
				return errors.New("successful backup destination has no provider snapshot")
			}
		} else if destination.Snapshot != "" {
			return errors.New("failed backup destination names a snapshot")
		}
	}
	specs := componentSpecsOf(request.Source)
	if err := validateComponents(result.Components, specs); err != nil {
		return err
	}
	if err := validateSeedFacts(result, request.Source == SourceRecoverySeed); err != nil {
		return err
	}
	if result.Outcome != statusSucceeded {
		return nil
	}
	for _, destination := range result.Destinations {
		if destination.Outcome != statusSucceeded {
			return errors.New("successful backup has a failed destination")
		}
	}
	if len(specs) != 0 && !completeComponents(result.Components, specs) {
		return errors.New("a succeeded capture validates every component")
	}
	if request.Source == SourceRecoverySeed && (result.Generation == "" || result.ManifestSHA256 == "" || result.RootOfTrustSHA256 == "") {
		return errors.New("a published seed reports its generation and digests")
	}
	return nil
}

func validateSeedFacts(result BackupResult, seed bool) error {
	if !seed {
		if result.Generation != "" || result.ManifestSHA256 != "" || result.RootOfTrustSHA256 != "" || result.Synthetic {
			return errors.New("only a seed point names a generation")
		}
		return nil
	}
	if result.Generation != "" && !ValidSeedGeneration(result.Generation) {
		return errors.New("the seed generation is unusable")
	}
	if result.ManifestSHA256 != "" && !digestRE.MatchString(result.ManifestSHA256) {
		return errors.New("the seed manifest digest is not a sha-256 digest")
	}
	if result.RootOfTrustSHA256 != "" && !digestRE.MatchString(result.RootOfTrustSHA256) {
		return errors.New("the root-of-trust digest is not a sha-256 digest")
	}
	return nil
}

// ValidateRestoreResult proves that a restore answer is about the exact
// provider snapshot copied from one immutable backup point.
func ValidateRestoreResult(result RestoreResult, request BackupRequest) error {
	if err := request.Validate(); err != nil {
		return err
	}
	if request.Action != ActionRestore ||
		result.Version != backupProtocol || result.Action != request.Action ||
		result.Point != request.Point || result.Kind != request.Kind ||
		result.Deployment != request.Deployment || result.Unit != request.Unit ||
		result.Backup != request.Backup || result.Database != request.Database ||
		result.Policy != request.Policy || result.Destination != request.Destination ||
		result.Snapshot != request.Snapshot {
		return errors.New("restore result does not match its request")
	}
	if !validOutcome(result.Outcome) {
		return errors.New("restore result has no honest outcome")
	}
	if !validTimestamp(result.StartedAt) || !validTimestamp(result.CompletedAt) ||
		!orderedTimestamps(result.StartedAt, result.CompletedAt) {
		return errors.New("restore result timestamps are unusable")
	}
	return sanitizedFailure(result.Outcome, result.Category, result.Message)
}

// ValidateReadbackResult proves that a read-back answer is about the exact
// recorded snapshot of one point in one repository and, on success, carries
// the source-specific proof.
func ValidateReadbackResult(result ReadbackResult, request BackupRequest) error {
	if err := request.Validate(); err != nil {
		return err
	}
	if request.Action != ActionReadback ||
		result.Version != backupProtocol || result.Action != request.Action ||
		result.Point != request.Point || result.Deployment != request.Deployment ||
		result.Unit != request.Unit || result.Backup != request.Backup ||
		result.Volume != request.Volume || result.Database != request.Database ||
		result.Source != request.Source || result.Policy != request.Policy ||
		result.Destination != request.Destination || result.Snapshot != request.Snapshot {
		return errors.New("read-back result does not match its request")
	}
	if !validOutcome(result.Outcome) {
		return errors.New("read-back result has no honest outcome")
	}
	if !validTimestamp(result.StartedAt) || !validTimestamp(result.CompletedAt) ||
		!orderedTimestamps(result.StartedAt, result.CompletedAt) {
		return errors.New("read-back result timestamps are unusable")
	}
	if err := sanitizedFailure(result.Outcome, result.Category, result.Message); err != nil {
		return err
	}
	if result.Files < 0 || result.Bytes < 0 {
		return errors.New("read-back counters are negative")
	}
	if result.ManifestSHA256 != "" && (request.Source != SourceRecoverySeed || !digestRE.MatchString(result.ManifestSHA256)) {
		return errors.New("only a seed read-back reports a manifest digest")
	}
	specs := componentSpecsOf(request.Source)
	if err := validateComponents(result.Components, specs); err != nil {
		return err
	}
	if result.Outcome != statusSucceeded {
		return nil
	}
	if result.Files <= 0 {
		return errors.New("a succeeded read-back materialized nothing")
	}
	if len(specs) != 0 && !completeComponents(result.Components, specs) {
		return errors.New("a succeeded read-back validates every component")
	}
	if request.Source == SourceRecoverySeed && result.ManifestSHA256 == "" {
		return errors.New("a succeeded seed read-back reports the manifest it verified")
	}
	return nil
}

// ValidateBackupStep validates one broker answer against the exact queued
// capture payload and returns its sanitized point.
func ValidateBackupStep(payload, point, status, raw string) (BackupResult, error) {
	var queued BackupPayload
	if err := decodeStrict(payload, &queued); err != nil {
		return BackupResult{}, errors.New("the queued backup payload is unusable")
	}
	request, err := captureRequest(payload, point, queued.Kind())
	if err != nil {
		return BackupResult{}, err
	}
	var result BackupResult
	if err := decodeStrict(raw, &result); err != nil {
		return BackupResult{}, errors.New("the reported backup result is not sanitized")
	}
	if err := ValidateBackupResult(result, request); err != nil {
		return BackupResult{}, err
	}
	if result.Outcome != status {
		return BackupResult{}, errors.New("the reported outcome does not match the step status")
	}
	return result, nil
}

// ValidateRestoreStep validates one database restore answer against the exact
// recorded point binding copied into its queued payload.
func ValidateRestoreStep(payload, status, raw string) (RestoreResult, error) {
	request, err := restoreRequest(payload)
	if err != nil {
		return RestoreResult{}, err
	}
	var result RestoreResult
	if err := decodeStrict(raw, &result); err != nil {
		return RestoreResult{}, errors.New("the reported restore result is not sanitized")
	}
	if err := ValidateRestoreResult(result, request); err != nil {
		return RestoreResult{}, err
	}
	if result.Outcome != status {
		return RestoreResult{}, errors.New("the reported outcome does not match the step status")
	}
	return result, nil
}

// ValidateReadbackStep validates one read-back answer against the exact
// recorded point binding copied into its queued payload.
func ValidateReadbackStep(payload, status, raw string) (ReadbackResult, error) {
	request, err := readbackRequest(payload)
	if err != nil {
		return ReadbackResult{}, err
	}
	var result ReadbackResult
	if err := decodeStrict(raw, &result); err != nil {
		return ReadbackResult{}, errors.New("the reported read-back result is not sanitized")
	}
	if err := ValidateReadbackResult(result, request); err != nil {
		return ReadbackResult{}, err
	}
	if result.Outcome != status {
		return ReadbackResult{}, errors.New("the reported outcome does not match the step status")
	}
	return result, nil
}

func captureRequest(payload, point, kind string) (BackupRequest, error) {
	var queued BackupPayload
	if err := decodeStrict(payload, &queued); err != nil {
		return BackupRequest{}, errors.New("the queued backup payload is unusable")
	}
	if queued.RestoreInto != 0 || len(queued.Extensions) != 0 || queued.RunID != "" ||
		queued.RunKind != "" || queued.RestoreDestination != "" || queued.RestoreSnapshot != "" {
		return BackupRequest{}, errors.New("the queued backup payload is unusable")
	}
	request := BackupRequest{
		Version: backupProtocol, Action: ActionCapture,
		Point: point, Kind: kind, Deployment: queued.Deployment, Unit: queued.Unit,
		Backup: queued.Backup, Volume: queued.Volume, Database: queued.Database,
		Source: queued.Source, Policy: queued.Policy, Consistency: queued.Consistency,
		Destinations: append([]string(nil), queued.Destinations...),
		References:   append([]PointReference(nil), queued.References...),
	}
	if err := request.Validate(); err != nil {
		return BackupRequest{}, errors.New("the queued backup payload is unusable")
	}
	return request, nil
}

func restoreRequest(payload string) (BackupRequest, error) {
	var queued BackupPayload
	if err := decodeStrict(payload, &queued); err != nil {
		return BackupRequest{}, errors.New("the queued restore payload is unusable")
	}
	if queued.Volume != "" || queued.Consistency != "" || len(queued.Destinations) != 0 ||
		queued.Source != "" || len(queued.References) != 0 || queued.RestoreInto <= 0 {
		return BackupRequest{}, errors.New("the queued restore payload is unusable")
	}
	request := BackupRequest{
		Version: backupProtocol, Action: ActionRestore,
		Point: queued.RunID, Kind: queued.RunKind, Deployment: queued.Deployment,
		Unit: queued.Unit, Backup: queued.Backup, Database: queued.Database,
		Policy: queued.Policy, Destination: queued.RestoreDestination,
		Snapshot: queued.RestoreSnapshot,
	}
	if err := request.Validate(); err != nil {
		return BackupRequest{}, errors.New("the queued restore payload is unusable")
	}
	return request, nil
}

func readbackRequest(payload string) (BackupRequest, error) {
	var queued BackupPayload
	if err := decodeStrict(payload, &queued); err != nil {
		return BackupRequest{}, errors.New("the queued read-back payload is unusable")
	}
	if len(queued.Destinations) != 0 || len(queued.References) != 0 || queued.RestoreInto != 0 ||
		len(queued.Extensions) != 0 || queued.Capture != "" || queued.RunKind != "" {
		return BackupRequest{}, errors.New("the queued read-back payload is unusable")
	}
	request := BackupRequest{
		Version: backupProtocol, Action: ActionReadback, Point: queued.RunID,
		Deployment: queued.Deployment, Unit: queued.Unit, Backup: queued.Backup,
		Volume: queued.Volume, Database: queued.Database, Source: queued.Source,
		Policy: queued.Policy, Consistency: queued.Consistency,
		Destination: queued.RestoreDestination, Snapshot: queued.RestoreSnapshot,
	}
	if err := request.Validate(); err != nil {
		return BackupRequest{}, errors.New("the queued read-back payload is unusable")
	}
	return request, nil
}

// ServeBackupBroker reads exactly one request from in, runs it and writes
// exactly one result to out. It is the whole root boundary of the Kopia path:
// one connection, one capture, one restore or one read-back.
func ServeBackupBroker(in io.Reader, out io.Writer, cfg BrokerConfig) error {
	cfg = cfg.withDefaults()
	started := cfg.Now().UTC().Format(time.RFC3339)
	decoder := json.NewDecoder(io.LimitReader(in, brokerRequestLimit))
	decoder.DisallowUnknownFields()
	var request BackupRequest
	if err := decoder.Decode(&request); err != nil {
		return writeJSONLine(out, malformedResult(cfg, started))
	}
	if _, err := decoder.Token(); err != io.EOF || request.Validate() != nil {
		return writeJSONLine(out, malformedResult(cfg, started))
	}
	switch request.Action {
	case ActionRestore:
		return writeJSONLine(out, restoreSnapshot(request, cfg, started))
	case ActionReadback:
		return writeJSONLine(out, runReadback(request, cfg, started))
	}
	return writeJSONLine(out, runCapture(request, cfg, started))
}

func malformedResult(cfg BrokerConfig, started string) BackupResult {
	return BackupResult{
		Version: backupProtocol, Outcome: statusFailed, StartedAt: started,
		CompletedAt: cfg.Now().UTC().Format(time.RFC3339), Category: CategoryRequest,
		Message: "malformed backup request",
	}
}

func writeJSONLine(out io.Writer, value any) error {
	body, err := json.Marshal(value)
	if err != nil {
		return err
	}
	_, err = out.Write(append(body, '\n'))
	return err
}

func failedDestinations(destinations []string, category, message string) []DestinationResult {
	results := make([]DestinationResult, 0, len(destinations))
	for _, destination := range destinations {
		results = append(results, DestinationResult{
			Destination: destination, Outcome: statusFailed, Category: category,
			Message: boundedMessage(message),
		})
	}
	return results
}

// captureSource is what one capture snapshots: the tree on disk, its stable
// Kopia source identity when that tree lives in a per-point directory, its
// declared exclusions, the extra repository tags it carries and an optional
// per-destination proof that runs after the write.
type captureSource struct {
	path       string
	sourcePath string
	ignore     []string
	tags       []string
	verify     func(config string, env []string, held kopiaSnapshot) error
}

func (s captureSource) kopiaSource() string {
	if s.sourcePath != "" {
		return s.sourcePath
	}
	return s.path
}

// runCapture writes one capture independently to every required destination.
// Both destinations are attempted whatever the other did, so a repository
// that is unreachable never denies the capture to its peer, and the point as a
// whole succeeds only when every destination landed.
func runCapture(request BackupRequest, cfg BrokerConfig, started string) BackupResult {
	result := captureResult(request, started)
	fail := func(category, message string) BackupResult {
		result.Outcome = statusFailed
		result.Category = category
		result.Message = boundedMessage(message)
		if len(result.Destinations) == 0 {
			result.Destinations = failedDestinations(request.Destinations, category, message)
		}
		result.CompletedAt = cfg.Now().UTC().Format(time.RFC3339)
		return result
	}
	env, err := kopiaEnv(cfg)
	if err != nil {
		return fail(CategoryOwnership, "the repository passphrase is not readable")
	}
	release, err := lockBroker(cfg.LockPath)
	if err != nil {
		return fail(CategoryLock, "the backup broker lock is held")
	}
	defer release()
	if err := os.MkdirAll(cfg.ReceiptRoot, 0o700); err != nil || validateBrokerRoot(cfg.ReceiptRoot) != nil {
		return fail(CategoryOwnership, "the backup receipt root is unusable")
	}
	if receipt, found, err := loadReceipt(cfg, request); err != nil {
		return fail(CategoryOwnership, "the backup receipt is unusable")
	} else if found {
		return receipt
	}
	var source captureSource
	switch {
	case request.Source == SourceRecoverySeed:
		seed, err := seedCaptureSource(request, cfg, env)
		result.Components = seed.components
		if err != nil {
			return fail(seed.category, err.Error())
		}
		source = seed.source
		result.Generation = seed.generation
		result.ManifestSHA256 = seed.manifestSHA256
		result.RootOfTrustSHA256 = seed.rootOfTrustSHA256
		result.Synthetic = seed.synthetic
	case request.Source != "":
		foundation, err := foundationCaptureSource(request, cfg)
		result.Components = foundation.components
		if err != nil {
			return fail(foundation.category, err.Error())
		}
		source = foundation.source
	case request.Consistency == contract.ConsistencyStopped:
		staged, category, err := stoppedCaptureSource(request, cfg)
		if err != nil {
			return fail(category, err.Error())
		}
		source = staged
	case request.Consistency == contract.ConsistencyStalwart:
		snapshot, category, err := stalwartCaptureSource(request, cfg)
		if err != nil {
			return fail(category, err.Error())
		}
		source = snapshot
	case request.Consistency == contract.ConsistencySQLite:
		snapshot, category, err := sqliteCaptureSource(request, cfg)
		if err != nil {
			return fail(category, err.Error())
		}
		source = snapshot
	default:
		owned, err := resolveApplicationVolume(request, cfg)
		if err != nil {
			return fail(CategoryOwnership, err.Error())
		}
		source = captureSource{path: owned.Path}
	}
	for _, destination := range request.Destinations {
		result.Destinations = append(result.Destinations,
			captureInto(cfg, env, destination, request, source))
	}
	for _, destination := range result.Destinations {
		if destination.Outcome != statusSucceeded {
			return fail(CategoryKopia, "a destination repository did not receive the backup point")
		}
	}
	if request.Source != "" && !ValidFoundationSource(request.Source) && request.Source != SourceRecoverySeed &&
		request.Source != SourceTetState && !IsSeszatStateSource(request.Source) {
		spec, ok, err := resolveHostSource(request.Source, cfg)
		if err != nil {
			return fail(CategoryOwnership, "host backup sources configuration could not be read")
		}
		if ok && len(spec.SQLiteSnapshots) > 0 {
			if err := releaseHostSourceSnapshots(request.Source, request.Point, cfg, spec); err != nil {
				return fail(CategoryOwnership, "the retained host SQLite point could not be released")
			}
		}
	}
	if request.Consistency == contract.ConsistencyStopped {
		// Both repositories hold the point, so the quiesced copy has done its
		// work. Releasing it here keeps at most one staged tree per
		// declaration on disk; a failed capture keeps its tree so the
		// redelivered operation never takes a second outage.
		if err := releaseStagedCapture(request, cfg); err != nil {
			return fail(CategoryOwnership, "the staged capture tree could not be released")
		}
	}
	if request.Consistency == contract.ConsistencyStalwart {
		if err := releaseStalwartCapture(request, cfg); err != nil {
			return fail(CategoryRuntime, err.Error())
		}
	}
	if request.Consistency == contract.ConsistencySQLite {
		if err := releaseSQLiteCapture(request, cfg); err != nil {
			return fail(CategoryOwnership, "the staged SQLite capture tree could not be released")
		}
	}
	result.Outcome = statusSucceeded
	result.CompletedAt = cfg.Now().UTC().Format(time.RFC3339)
	if err := storeReceipt(cfg, request, result); err != nil {
		return fail(CategoryOwnership, "the backup receipt could not be stored")
	}
	return result
}

func captureResult(request BackupRequest, started string) BackupResult {
	return BackupResult{
		Version: backupProtocol, Point: request.Point, Kind: request.Kind,
		Deployment: request.Deployment, Unit: request.Unit, Backup: request.Backup,
		Volume: request.Volume, Database: request.Database, Source: request.Source,
		Policy: request.Policy, Consistency: request.Consistency, StartedAt: started,
	}
}

func restoreResult(request BackupRequest, started string) RestoreResult {
	return RestoreResult{
		Version: backupProtocol, Action: request.Action, Point: request.Point,
		Kind: request.Kind, Deployment: request.Deployment, Unit: request.Unit,
		Backup: request.Backup, Database: request.Database, Policy: request.Policy,
		Destination: request.Destination, Snapshot: request.Snapshot, StartedAt: started,
	}
}

func readbackResult(request BackupRequest, started string) ReadbackResult {
	return ReadbackResult{
		Version: backupProtocol, Action: request.Action, Point: request.Point,
		Deployment: request.Deployment, Unit: request.Unit, Backup: request.Backup,
		Volume: request.Volume, Database: request.Database, Source: request.Source,
		Policy: request.Policy, Destination: request.Destination, Snapshot: request.Snapshot,
		StartedAt: started,
	}
}

// captureInto writes one source to one destination. A point the repository
// already holds is reported as it stands rather than written again, so a
// resumed operation cannot leave two snapshots under one point.
func captureInto(cfg BrokerConfig, env []string, destination string,
	request BackupRequest, source captureSource) DestinationResult {
	reported := DestinationResult{Destination: destination}
	fail := func(message string) DestinationResult {
		reported.Outcome = statusFailed
		reported.Snapshot = ""
		reported.Category = CategoryKopia
		reported.Message = boundedMessage(message)
		return reported
	}
	config := cfg.Repositories[destination]
	if config == "" {
		return fail("this broker has no configured repository for that destination")
	}
	held, err := snapshotByPoint(cfg, env, config, request)
	if err != nil {
		return fail(err.Error())
	}
	if held.ID == "" {
		// Only two-destination points can be referenced by a recovery seed.
		// A later SFTP-only capture must not take their daily/monthly slot.
		frequentFoundation := ValidFoundationSource(request.Source) && len(request.Destinations) == 1
		if frequentFoundation {
			source.sourcePath = source.kopiaSource() + "-frequent"
		}
		policyTarget := source.kopiaSource()
		if err := applyIgnoreRules(cfg, env, config, policyTarget, source.ignore); err != nil {
			return fail(err.Error())
		}
		if IsSeszatStateSource(request.Source) {
			// Clearing the override inherits .kopiaignore again. A slash cannot be a
			// filename, so saved projects cannot exclude their own files from keep.
			if _, err := cfg.Run(env, cfg.KopiaBin, "--config-file", config, "policy", "set", source.path,
				"--compression=zstd", "--splitter=FIXED-128K", "--add-dot-ignore=/", "--ignore-cache-dirs=false"); err != nil {
				return fail("the Seszat storage policy could not be applied")
			}
		}
		if request.Policy == contract.PolicyShortSFTP {
			if err := applyShortSFTPRetention(cfg, env, config, policyTarget); err != nil {
				return fail(err.Error())
			}
		} else {
			if err := applyStandardRetention(cfg, env, config, policyTarget, frequentFoundation); err != nil {
				return fail(err.Error())
			}
		}
		args := []string{"--config-file", config, "snapshot", "create"}
		if source.sourcePath != "" && source.sourcePath != source.path {
			args = append(args, "--override-source", source.sourcePath)
		}
		for _, tag := range pointTags(request) {
			args = append(args, "--tags", tag)
		}
		for _, tag := range source.tags {
			args = append(args, "--tags", tag)
		}
		args = append(args, source.path)
		if _, err := cfg.Run(env, cfg.KopiaBin, args...); err != nil {
			return fail("kopia snapshot create did not complete")
		}
		held, err = snapshotByPoint(cfg, env, config, request)
		if err != nil {
			return fail(err.Error())
		}
	}
	if !snapshotIDRE.MatchString(held.ID) {
		return fail("the repository reported no usable snapshot for the backup point")
	}
	if source.verify != nil {
		if err := source.verify(config, env, held); err != nil {
			return fail(err.Error())
		}
	}
	reported.Outcome = statusSucceeded
	reported.Snapshot = held.ID
	return reported
}

// pointTags are the repository tags every snapshot of a point carries.
func pointTags(request BackupRequest) []string {
	tags := []string{tagPoint + ":" + request.Point}
	if request.Source != "" {
		return append(tags, tagSource+":"+request.Source)
	}
	return append(tags,
		tagDeployment+":"+request.Deployment,
		tagUnit+":"+request.Unit,
		tagBackup+":"+request.Backup)
}

// applyIgnoreRules makes one repository see exactly the declared tree. The
// rules are asserted before every write rather than assumed. Clearing and
// adding are separate invocations on purpose: kopia applies --clear-ignore
// after --add-ignore, so one combined command leaves no rule at all.
func applyIgnoreRules(cfg BrokerConfig, env []string, config, path string, rules []string) error {
	if _, err := cfg.Run(env, cfg.KopiaBin, "--config-file", config,
		"policy", "set", path, "--clear-ignore"); err != nil {
		return errors.New("kopia policy set did not complete")
	}
	if len(rules) == 0 {
		return nil
	}
	args := []string{"--config-file", config, "policy", "set", path}
	for _, rule := range rules {
		args = append(args, "--add-ignore", rule)
	}
	if _, err := cfg.Run(env, cfg.KopiaBin, args...); err != nil {
		return errors.New("kopia policy set did not complete")
	}
	return nil
}

// kopiaSnapshot is the part of a Kopia snapshot manifest this path uses: the
// snapshot's own identity, the directory object a restore reads and its tags.
type kopiaSnapshot struct {
	ID        string `json:"id"`
	RootEntry struct {
		ObjectID string `json:"obj"`
	} `json:"rootEntry"`
	Tags map[string]string `json:"tags"`
}

// snapshotByPoint resolves one backup point inside one repository by its tag:
// the same lookup an offline recovery performs. Exactly one snapshot may carry
// a point, and it must carry the point's own identity tags.
func snapshotByPoint(cfg BrokerConfig, env []string, config string, request BackupRequest) (kopiaSnapshot, error) {
	raw, err := cfg.Run(env, cfg.KopiaBin, "--config-file", config, "snapshot", "list",
		"--json", "--all", "--tags", tagPoint+":"+request.Point)
	if err != nil {
		return kopiaSnapshot{}, errors.New("kopia snapshot list did not complete")
	}
	var listed []kopiaSnapshot
	if json.Unmarshal(raw, &listed) != nil {
		return kopiaSnapshot{}, errors.New("the repository listing could not be decoded")
	}
	if len(listed) == 0 {
		return kopiaSnapshot{}, nil
	}
	if len(listed) != 1 {
		return kopiaSnapshot{}, errors.New("the repository holds more than one snapshot for that backup point")
	}
	held := listed[0]
	for _, tag := range pointTags(request) {
		name, value, _ := strings.Cut(tag, ":")
		if held.Tags[kopiaTagPrefix+name] != value {
			return kopiaSnapshot{}, errors.New("the repository holds that backup point for another source")
		}
	}
	return held, nil
}

// kopiaEnv hands the repository passphrase to kopia by environment only.
func kopiaEnv(cfg BrokerConfig) ([]string, error) {
	if cfg.PasswordFile == "" {
		return nil, errors.New("no repository passphrase file is configured")
	}
	raw, err := os.ReadFile(cfg.PasswordFile)
	if err != nil {
		return nil, err
	}
	password := strings.TrimRight(string(raw), "\r\n")
	if password == "" {
		return nil, errors.New("the repository passphrase file is empty")
	}
	return []string{"KOPIA_PASSWORD=" + password, "KOPIA_CHECK_FOR_UPDATES=false"}, nil
}

// readbackLock is the lock of read-backs and their scratch. It is not the lock
// of captures and restores, because a read-back shares no tree with them and
// Kopia serves concurrent readers and writers of one repository.
func readbackLock(brokerLock string) string { return brokerLock + ".readback" }

func lockBroker(path string) (func(), error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return nil, err
	}
	file, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(file.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		file.Close()
		return nil, err
	}
	return func() {
		syscall.Flock(int(file.Fd()), syscall.LOCK_UN)
		file.Close()
	}, nil
}

func resolveApplicationVolume(request BackupRequest, cfg BrokerConfig) (ownedVolume, error) {
	run := func(name string, args ...string) ([]byte, error) {
		return cfg.Run(nil, name, args...)
	}
	return resolveOwnedVolumeSource(request.Deployment, request.Unit, request.Backup,
		request.Volume, request.Database, cfg.BulkRoot, cfg.Docker, run)
}

// restoreSnapshot retrieves one exact recorded provider snapshot into the
// declaration's staging volume for a database restore.
func restoreSnapshot(request BackupRequest, cfg BrokerConfig, started string) RestoreResult {
	result := restoreResult(request, started)
	fail := func(category, message string) RestoreResult {
		result.Outcome = statusFailed
		result.Category = category
		result.Message = boundedMessage(message)
		result.CompletedAt = cfg.Now().UTC().Format(time.RFC3339)
		return result
	}
	staging, err := resolveApplicationVolume(request, cfg)
	if err != nil {
		return fail(CategoryOwnership, err.Error())
	}
	destination := staging.Path
	config := cfg.Repositories[request.Destination]
	if config == "" {
		return fail(CategoryOwnership, "this broker has no configured repository for that destination")
	}
	env, err := kopiaEnv(cfg)
	if err != nil {
		return fail(CategoryOwnership, "the repository passphrase is not readable")
	}
	release, err := lockBroker(cfg.LockPath)
	if err != nil {
		return fail(CategoryLock, "the backup broker lock is held")
	}
	defer release()
	held, err := snapshotByPoint(cfg, env, config, request)
	if err != nil {
		return fail(CategoryKopia, err.Error())
	}
	if held.ID != request.Snapshot || held.RootEntry.ObjectID == "" {
		return fail(CategoryKopia, "the recorded provider snapshot is not available")
	}
	// The broker resolves the actual volume by ownership labels. Check its
	// exact job name before clearing anything: an earlier load may outlive
	// the target's CLI. The shared per-volume flock excludes new target jobs
	// through the whole retrieval, even if this broker outlives that target.
	// The global broker lock alone only excludes other broker processes.
	releaseJob, err := lockDatabaseJob(cfg.DatabaseJobLockRoot, staging.Name)
	if err != nil {
		if errors.Is(err, errDatabaseJobBusy) {
			return fail(CategoryLock, "a database job still holds the staging volume")
		}
		return fail(CategoryRuntime, "the database staging lock could not be acquired")
	}
	defer releaseJob()
	if err := databaseJobIdle(staging.Name, cfg.Docker, func(name string, args ...string) ([]byte, error) {
		return cfg.Run(nil, name, args...)
	}); err != nil {
		if errors.Is(err, errDatabaseJobBusy) {
			return fail(CategoryLock, "a database job still holds the staging volume")
		}
		return fail(CategoryRuntime, "the database staging job could not be checked")
	}
	if err := clearDirectory(destination); err != nil {
		return fail(CategoryOwnership, "the database staging volume is unusable")
	}
	if _, err := cfg.Run(env, cfg.KopiaBin, "--config-file", config,
		"restore", held.RootEntry.ObjectID, destination); err != nil {
		return fail(CategoryKopia, "kopia restore did not complete")
	}
	result.Outcome = statusSucceeded
	result.CompletedAt = cfg.Now().UTC().Format(time.RFC3339)
	return result
}

// runReadback materializes one recorded point from exactly one repository
// into that destination's bounded scratch leaf and proves what came out with
// the source-specific check. The snapshot is resolved by the point's own tag
// and must be the one the capture recorded there.
func runReadback(request BackupRequest, cfg BrokerConfig, started string) (result ReadbackResult) {
	result = readbackResult(request, started)
	fail := func(category, message string) ReadbackResult {
		result.Outcome = statusFailed
		result.Files, result.Bytes = 0, 0
		result.ManifestSHA256 = ""
		result.Category = category
		result.Message = boundedMessage(message)
		result.CompletedAt = cfg.Now().UTC().Format(time.RFC3339)
		return result
	}
	deadline, err := time.Parse(time.RFC3339Nano, request.Deadline)
	if err != nil || !runIDRE.MatchString(request.Operation) {
		return fail(CategoryRequest, "read-back needs its original operation deadline")
	}
	if !cfg.Now().Before(deadline) {
		return fail(CategoryRuntime, "the read-back deadline expired; queue a deliberate retry")
	}
	if deadline.After(cfg.Now().Add(brokerTimeout)) {
		return fail(CategoryRequest, "the read-back deadline exceeds its twelve-hour budget")
	}
	ctx, cancel := context.WithTimeout(context.Background(), deadline.Sub(cfg.Now()))
	defer cancel()
	run := cfg.RunContext
	cfg.Run = func(env []string, name string, args ...string) ([]byte, error) {
		return run(ctx, env, name, args...)
	}
	if err := validateBrokerRoot(cfg.ScratchRoot); err != nil {
		return fail(CategoryOwnership, sanitizeBrokerErr(err, err.Error()))
	}
	dest, err := scratchPath(cfg.ScratchRoot, request.Destination, request.Point)
	if err != nil {
		return fail(CategoryRequest, err.Error())
	}
	release, err := lockBroker(readbackLock(cfg.LockPath))
	if err != nil {
		return fail(CategoryLock, "another read-back or scratch maintenance is running")
	}
	defer release()
	if err := os.MkdirAll(cfg.ReceiptRoot, 0o700); err != nil || validateBrokerRoot(cfg.ReceiptRoot) != nil {
		return fail(CategoryOwnership, "the read-back receipt root is unusable")
	}
	if err := os.MkdirAll(filepath.Dir(dest), 0o700); err != nil || validateBrokerRoot(filepath.Dir(dest)) != nil {
		return fail(CategoryOwnership, "the scratch destination is unusable")
	}
	if receipt, found, err := readReadbackReceipt(cfg, request.Destination, request.Point); err != nil {
		return fail(CategoryOwnership, "the read-back receipt is unusable")
	} else if found {
		if ValidateReadbackResult(receipt.Result, request) != nil ||
			(receipt.Request.Operation == request.Operation && receipt.Request.Deadline != request.Deadline) {
			return fail(CategoryRequest, "the read-back receipt names another request")
		}
		unchanged := receipt.describes(ctx, dest)
		if ctx.Err() != nil || !cfg.Now().Before(deadline) {
			return fail(CategoryRuntime, "the read-back deadline expired; queue a deliberate retry")
		}
		if unchanged {
			// A newly queued verification may reuse the exact same extraction.
			// Bind its identity too, so a later disconnect cannot renew work.
			if receipt.Request.Operation != request.Operation {
				receipt.Request = request
				receipt.Result.StartedAt = started
				receipt.Result.CompletedAt = cfg.Now().UTC().Format(time.RFC3339)
				if writeReadbackReceipt(cfg, receipt) != nil {
					return fail(CategoryOwnership, "the read-back receipt could not be stored")
				}
			}
			return receipt.Result
		}
		if receipt.Held {
			return fail(CategoryRuntime, "held recovery scratch is missing or changed; release it before a deliberate retry")
		}
		if receipt.Request.Operation == request.Operation {
			return fail(CategoryRuntime, "the completed read-back tree is missing or changed; queue a deliberate retry")
		}
		// Only a fresh deliberate operation may rebuild a removed leaf.
		// Changed trees stay untouched for their owner to inspect or move.
		if _, err := os.Lstat(dest); !os.IsNotExist(err) {
			return fail(CategoryOwnership, "the read-back tree changed; inspect and move it before retrying")
		}
	}
	if _, err := os.Lstat(dest); !os.IsNotExist(err) {
		return fail(CategoryOwnership, "an unreceipted scratch tree already exists; inspect and move it before retrying")
	}
	config := cfg.Repositories[request.Destination]
	if config == "" {
		return fail(CategoryRequest, "this broker has no configured repository for that destination")
	}
	env, err := kopiaEnv(cfg)
	if err != nil {
		return fail(CategoryOwnership, "the repository passphrase is not readable")
	}
	held, err := snapshotByPoint(cfg, env, config, request)
	if err != nil {
		if ctx.Err() != nil {
			return fail(CategoryRuntime, "the read-back deadline expired; queue a deliberate retry")
		}
		return fail(CategoryKopia, err.Error())
	}
	if held.ID != request.Snapshot || held.RootEntry.ObjectID == "" {
		return fail(CategoryKopia, "the recorded provider snapshot is not available")
	}
	// Claim only the absent leaf this invocation will fill. Pre-existing
	// caller trees have already been refused; cleanup stays under the read-back
	// lock and can remove only this exact directory identity on failure.
	if err := os.Mkdir(dest, 0o700); err != nil {
		return fail(CategoryOwnership, "the read-back scratch leaf could not be created")
	}
	ownedLeaf, err := os.Lstat(dest)
	if err != nil {
		return fail(CategoryOwnership, "the new read-back scratch identity could not be recorded")
	}
	keepScratch := false
	defer func() {
		if !keepScratch {
			if err := removeFailedReadbackTree(dest, ownedLeaf); err != nil {
				result = fail(CategoryOwnership, "failed read-back scratch could not be safely removed; inspect the exact leaf")
			}
		}
	}()
	if _, err := cfg.Run(env, cfg.KopiaBin, "--config-file", config,
		"restore", held.RootEntry.ObjectID, dest); err != nil {
		if ctx.Err() != nil {
			return fail(CategoryRuntime, "the read-back deadline expired; queue a deliberate retry")
		}
		return fail(CategoryKopia, "kopia restore did not complete")
	}
	files, total, err := countTree(dest)
	if err != nil {
		return fail(CategoryRuntime, sanitizeBrokerErr(err, "the materialized tree could not be read"))
	}
	result.Files, result.Bytes = files, total
	switch {
	case request.Source == SourceRecoverySeed:
		manifest, components, verifyErr := verifySeedReadback(dest, request.Point, cfg)
		result.Components = components
		if verifyErr != nil {
			return fail(CategoryRuntime, "the restored capsule did not match its manifest")
		}
		result.ManifestSHA256 = manifest
	case IsFixedFoundation(request.Source):
		components, verifyErr := validateFoundationTree(dest, request.Point, request.Source)
		result.Components = components
		if verifyErr != nil {
			return fail(CategoryRuntime, "the restored foundation did not validate")
		}
	case request.Source == SourceOneDevState:
		if err := checkOneDevTree(dest); err != nil {
			return fail(CategoryRuntime, err.Error())
		}
	case IsSeszatStateSource(request.Source):
		if err := checkSeszatTree(dest); err != nil {
			return fail(CategoryRuntime, err.Error())
		}
	case request.Source != "" && request.Source != SourceTetState:
		spec, ok, err := resolveHostSource(request.Source, cfg)
		if err != nil {
			return fail(CategoryOwnership, err.Error())
		}
		if !ok {
			return fail(CategoryRuntime, "backup source is not configured on this host")
		}
		if err := checkHostSourceTree(dest, spec); err != nil {
			return fail(CategoryRuntime, err.Error())
		}
	}
	if files == 0 {
		return fail(CategoryRuntime, "the repository returned an empty tree")
	}
	fingerprint, err := fingerprintReadbackTree(ctx, dest, false)
	if err != nil {
		if ctx.Err() != nil {
			return fail(CategoryRuntime, "the read-back deadline expired; queue a deliberate retry")
		}
		return fail(CategoryRuntime, "the completed read-back tree could not be fingerprinted")
	}
	result.Outcome = statusSucceeded
	result.CompletedAt = cfg.Now().UTC().Format(time.RFC3339)
	if !cfg.Now().Before(deadline) || ctx.Err() != nil {
		return fail(CategoryRuntime, "the read-back deadline expired; queue a deliberate retry")
	}
	if err := writeReadbackReceipt(cfg, readbackReceipt{Request: request, Result: result, TreeStateSHA256: fingerprint}); err != nil {
		return fail(CategoryOwnership, "the read-back receipt could not be stored")
	}
	keepScratch = true
	return result
}

// scratchPath is where one destination materializes one point:
// <scratch>/<destination>/<point>. Both components are validated, so the
// target can only ever be one fixed directory inside the scratch root.
func scratchPath(root, destination, point string) (string, error) {
	dir, err := scratchDestinationDir(root, destination)
	if err != nil {
		return "", err
	}
	if !runIDRE.MatchString(point) {
		return "", errors.New("the backup point is not a recorded operation identity")
	}
	return filepath.Join(dir, point), nil
}

func scratchDestinationDir(root, destination string) (string, error) {
	if !ValidDestination(destination) {
		return "", errors.New("unknown backup destination")
	}
	base := filepath.Clean(root)
	path := filepath.Join(base, destination)
	if filepath.Dir(path) != base {
		return "", errors.New("refusing a path outside the scratch root")
	}
	return path, nil
}

func clearDirectory(root string) error {
	info, err := os.Lstat(root)
	if err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return errors.New("the directory is unusable")
	}
	entries, err := os.ReadDir(root)
	if err != nil {
		return err
	}
	for _, entry := range entries {
		if err := os.RemoveAll(filepath.Join(root, entry.Name())); err != nil {
			return err
		}
	}
	return nil
}

// countTree counts the regular files and bytes beneath one materialized tree.
func countTree(root string) (int, int64, error) {
	files, total := 0, int64(0)
	err := filepath.WalkDir(filepath.Clean(root), func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if entry.Type().IsRegular() {
			info, err := entry.Info()
			if err != nil {
				return err
			}
			files++
			total += info.Size()
		}
		return nil
	})
	return files, total, err
}

func receiptPath(cfg BrokerConfig, point string) string {
	return filepath.Join(filepath.Clean(cfg.ReceiptRoot), point+".json")
}

func loadReceipt(cfg BrokerConfig, request BackupRequest) (BackupResult, bool, error) {
	path := receiptPath(cfg, request.Point)
	info, err := os.Lstat(path)
	if os.IsNotExist(err) {
		return BackupResult{}, false, nil
	}
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0o600 {
		return BackupResult{}, false, errors.New("the backup receipt is unusable")
	}
	body, err := os.ReadFile(path)
	if err != nil || len(body) > brokerAnswerLimit {
		return BackupResult{}, false, errors.New("the backup receipt cannot be read")
	}
	var result BackupResult
	if decodeStrict(string(body), &result) != nil || ValidateBackupResult(result, request) != nil ||
		result.Outcome != statusSucceeded {
		return BackupResult{}, false, errors.New("the backup receipt does not match its request")
	}
	return result, true, nil
}

// storeReceipt persists one successful result before the broker answers, so
// a target restarted mid-exchange replays the exact result instead of asking
// for a second capture under the same point.
func storeReceipt(cfg BrokerConfig, request BackupRequest, result BackupResult) error {
	if existing, found, err := loadReceipt(cfg, request); err != nil {
		return err
	} else if found {
		before, _ := json.Marshal(existing)
		after, _ := json.Marshal(result)
		if !bytes.Equal(before, after) {
			return errors.New("the backup receipt already records another result")
		}
		return nil
	}
	temporary, err := os.CreateTemp(cfg.ReceiptRoot, ".backup-receipt-")
	if err != nil {
		return err
	}
	temporaryPath := temporary.Name()
	defer os.Remove(temporaryPath)
	if err := temporary.Chmod(0o600); err != nil {
		temporary.Close()
		return err
	}
	body, err := json.Marshal(result)
	if err == nil {
		_, err = temporary.Write(append(body, '\n'))
	}
	if err == nil {
		err = temporary.Sync()
	}
	closeErr := temporary.Close()
	if err != nil {
		return err
	}
	if closeErr != nil {
		return closeErr
	}
	if err := os.Rename(temporaryPath, receiptPath(cfg, request.Point)); err != nil {
		return err
	}
	directory, err := os.Open(cfg.ReceiptRoot)
	if err != nil {
		return err
	}
	defer directory.Close()
	return directory.Sync()
}
