package target

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/nostreka/wepwawet/internal/authority"
	"github.com/nostreka/wepwawet/internal/contract"
	"github.com/nostreka/wepwawet/internal/store"
)

// Platform sources. Each one is a typed backup point beside application
// coverage: the small control-plane stores are captured as one immutable
// per-point tree of validated artifacts, the forge is captured as its live
// composed tree, and the recovery seed is assembled from confirmed foundation
// points and published as one capsule.
const (
	SourceWepwawetSQLite  = "wepwawet-sqlite"
	SourceHeadscaleSQLite = "headscale-sqlite"
	SourceOpenBaoRaft     = "openbao-raft"
	SourceOneDevState     = "onedev-state"
	SourceRecoverySeed    = "recovery-seed"
	SourceTetState        = "tet-state"
	SourceSeszatState     = "seszat-state"
)

const sourceSeszatStatePrefix = SourceSeszatState + "-"

// IsSeszatStateSource reports whether a value names the default or a named
// local-owner Seszat host-state backup source.
func IsSeszatStateSource(source string) bool {
	if source == SourceSeszatState {
		return true
	}
	suffix, ok := strings.CutPrefix(source, sourceSeszatStatePrefix)
	return ok && contract.ValidIdent(suffix) == nil
}

// FoundationSources is the fixed foundation set in its fixed order: what a
// recovery seed references and what a cold restore rebuilds from.
var FoundationSources = []string{
	SourceWepwawetSQLite, SourceHeadscaleSQLite, SourceOpenBaoRaft, SourceOneDevState,
}

// ValidFoundationSource reports whether a value names one foundation source.
func ValidFoundationSource(source string) bool {
	for _, known := range FoundationSources {
		if source == known {
			return true
		}
	}
	return false
}

// ValidHostStateSource reports whether a value names a host-state source.
// Host-state points use the platform backup scheduler and broker but
// deliberately stay outside the foundation set assembled into a recovery seed.
// Besides the optional built-in Seszat and Tet sources, any valid identifier
// may name a root-configured host source; the broker refuses any source not
// declared in its root-owned host configuration.
func ValidHostStateSource(source string) bool {
	if source == SourceTetState || IsSeszatStateSource(source) {
		return true
	}
	if source == SourceRecoverySeed || ValidFoundationSource(source) || strings.HasPrefix(source, sourceSeszatStatePrefix) {
		return false
	}
	return contract.ValidIdent(source) == nil
}

// ValidBackupSource reports whether a value names a platform source a backup
// point may carry instead of deployment coverage.
func ValidBackupSource(source string) bool {
	return source == SourceRecoverySeed || ValidFoundationSource(source) || ValidHostStateSource(source)
}

// IsFixedFoundation reports whether a source is captured as an immutable
// per-point tree of validated artifacts rather than read live.
func IsFixedFoundation(source string) bool {
	return source == SourceWepwawetSQLite || source == SourceHeadscaleSQLite || source == SourceOpenBaoRaft
}

// Component identities inside the fixed foundation points.
const (
	ComponentWepwawet          = "wepwawet-sqlite"
	ComponentHeadscale         = "headscale-sqlite"
	ComponentHeadscaleIdentity = "headscale-noise-private-key"
	ComponentOpenBao           = "openbao-raft"
)

type componentSpec struct {
	ID         string
	Format     string
	Artifact   string
	Validation string
}

var foundationComponentSpecs = map[string][]componentSpec{
	SourceWepwawetSQLite: {
		{ComponentWepwawet, store.ArtifactFormat, "state/wepwawet.sqlite", "sqlite-integrity-check"},
	},
	SourceHeadscaleSQLite: {
		{ComponentHeadscale, "headscale-sqlite/1", "state/headscale.sqlite", "sqlite-integrity-check"},
		{ComponentHeadscaleIdentity, "headscale-noise-private-key/1", "state/headscale-noise-private.key", "regular-nonempty-file"},
	},
	SourceOpenBaoRaft: {
		{ComponentOpenBao, store.OpenBaoArtifactFormat, "state/openbao.snapshot", "raft-snapshot-checksums"},
	},
}

// seedStateSpecs is the state a seed generation carries: every fixed
// foundation's artifacts, in foundation order.
var seedStateSpecs = func() []componentSpec {
	var specs []componentSpec
	for _, source := range FoundationSources {
		specs = append(specs, foundationComponentSpecs[source]...)
	}
	return specs
}()

// componentSpecsOf returns the components a source's point carries: none for
// application coverage and the live forge tree.
func componentSpecsOf(source string) []componentSpec {
	if source == SourceRecoverySeed {
		return seedStateSpecs
	}
	return foundationComponentSpecs[source]
}

// validateComponents accepts either no components at all or exactly the
// fixed set, each row complete for its outcome.
func validateComponents(components []ComponentResult, specs []componentSpec) error {
	if len(components) == 0 {
		return nil
	}
	if len(components) != len(specs) {
		return errors.New("components are not the fixed set for this source")
	}
	for i, component := range components {
		spec := specs[i]
		if component.Component != spec.ID || component.Format != spec.Format ||
			component.Artifact != spec.Artifact || component.Validation != spec.Validation {
			return errors.New("a component does not match its fixed contract")
		}
		switch component.Outcome {
		case statusSucceeded:
			if !validTimestamp(component.CapturedAt) || component.SizeBytes <= 0 ||
				!digestRE.MatchString(component.SHA256) || component.Category != "" || component.Message != "" {
				return errors.New("a validated component records complete metadata")
			}
		case statusFailed:
			if component.CapturedAt != "" || component.SizeBytes != 0 || component.SHA256 != "" ||
				!backupCategories[component.Category] {
				return errors.New("a stale component records only its failure")
			}
		default:
			return errors.New("component outcome must be succeeded or failed")
		}
		if component.Message != "" && component.Message != boundedMessage(component.Message) {
			return errors.New("component failure message is not sanitized")
		}
	}
	return nil
}

func completeComponents(components []ComponentResult, specs []componentSpec) bool {
	if len(components) != len(specs) {
		return false
	}
	for i, component := range components {
		if component.Component != specs[i].ID || component.Outcome != statusSucceeded {
			return false
		}
	}
	return true
}

// sourceCapture is what a platform source resolves to before a byte reaches
// a repository: the tree to snapshot, the components it validated and, on
// failure, the category the point reports.
type sourceCapture struct {
	source     captureSource
	components []ComponentResult
	category   string
}

// foundationCaptureSource resolves one platform source. Fixed foundations are
// captured into immutable per-point trees; composed live sources are proved
// complete before Kopia reads them.
func foundationCaptureSource(request BackupRequest, cfg BrokerConfig) (sourceCapture, error) {
	if err := validateBrokerRoot(cfg.CaptureRoot); err != nil {
		return sourceCapture{category: CategoryOwnership}, errors.New(sanitizeBrokerErr(err, err.Error()))
	}
	if request.Source == SourceOneDevState {
		root := filepath.Join(filepath.Clean(cfg.CaptureRoot), SourceOneDevState)
		if err := checkOneDevSource(root, cfg.Now()); err != nil {
			return sourceCapture{category: CategoryRuntime}, err
		}
		return sourceCapture{source: captureSource{path: root, ignore: onedevIgnoreRules}}, nil
	}
	if IsSeszatStateSource(request.Source) {
		return seszatCaptureSource(request, cfg)
	}
	if request.Source == SourceTetState {
		return tetCaptureSource(request, cfg)
	}
	if !ValidFoundationSource(request.Source) {
		spec, ok, err := resolveHostSource(request.Source, cfg)
		if err != nil {
			return sourceCapture{category: CategoryOwnership}, err
		}
		if !ok {
			return sourceCapture{category: CategoryRuntime}, errors.New("backup source is not configured on this host")
		}
		return hostSourceCapture(request, cfg, spec)
	}
	path, components, err := foundationCaptureTree(request.Point, request.Source, cfg)
	if err != nil {
		return sourceCapture{components: components, category: CategoryRuntime}, err
	}
	return sourceCapture{source: captureSource{path: path, sourcePath: filepath.Dir(path)}, components: components}, nil
}

func checkRequiredStateFile(root, relative string) error {
	path, err := regularFileWithin(root, relative)
	if err != nil {
		return err
	}
	info, err := os.Stat(path)
	if err != nil || info.Size() == 0 {
		return errors.New("the required state file is empty")
	}
	return nil
}

func checkRequiredStateFileTree(root, relative string, accept func(string) bool) error {
	clean := filepath.Clean(filepath.FromSlash(relative))
	if clean == "." || filepath.IsAbs(clean) || clean == ".." || strings.HasPrefix(clean, ".."+string(os.PathSeparator)) {
		return errors.New("the required state directory is not bounded")
	}
	path := filepath.Clean(root)
	info, err := os.Lstat(path)
	if err != nil || info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
		return errors.New("the state tree root is not a regular directory")
	}
	for _, part := range strings.Split(clean, string(os.PathSeparator)) {
		path = filepath.Join(path, part)
		info, err = os.Lstat(path)
		if err != nil || info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
			return errors.New("the required state path is not a regular directory tree")
		}
	}
	found := false
	err = filepath.WalkDir(path, func(candidate string, entry os.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if candidate == path || entry.Type()&os.ModeSymlink != 0 || !entry.Type().IsRegular() {
			return nil
		}
		relativeFile, err := filepath.Rel(path, candidate)
		if err != nil {
			return err
		}
		if accept(filepath.ToSlash(relativeFile)) {
			found = true
			return filepath.SkipAll
		}
		return nil
	})
	if err != nil || !found {
		return errors.New("the required state directory contains no retained file")
	}
	return nil
}

func prepareStateDirectory(root, directory string) error {
	info, err := os.Lstat(root)
	if err != nil || info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
		return errors.New("the state tree root is not a regular directory")
	}
	info, err = os.Lstat(directory)
	if os.IsNotExist(err) {
		return os.Mkdir(directory, 0o700)
	}
	if err != nil || info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
		return errors.New("the state capture directory is not a regular directory")
	}
	return nil
}

const foundationManifest = "manifest.json"

type foundationCaptureManifest struct {
	Version    int               `json:"version"`
	Point      string            `json:"point"`
	Source     string            `json:"source"`
	Components []ComponentResult `json:"components"`
}

// foundationCaptureTree creates one immutable per-point tree under
// <capture>/<source>/<point>. A retry reuses that exact tree, so a destination
// that was unavailable receives the same capture its peer already holds; the
// trees of other points are removed first, so the capture root holds at most
// the point being written.
func foundationCaptureTree(point, source string, cfg BrokerConfig) (string, []ComponentResult, error) {
	root := filepath.Join(filepath.Clean(cfg.CaptureRoot), source)
	if err := os.MkdirAll(root, 0o700); err != nil {
		return "", nil, errors.New("the capture root could not be prepared")
	}
	entries, err := os.ReadDir(root)
	if err != nil {
		return "", nil, errors.New("the capture root could not be read")
	}
	for _, entry := range entries {
		if entry.Name() != point {
			if err := os.RemoveAll(filepath.Join(root, entry.Name())); err != nil {
				return "", nil, errors.New("a superseded capture tree could not be removed")
			}
		}
	}
	final := filepath.Join(root, point)
	if info, err := os.Lstat(final); err == nil {
		if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
			return "", nil, errors.New("the retained capture tree is unusable")
		}
		components, err := validateFoundationTree(final, point, source)
		if err != nil {
			return "", components, errors.New("the retained capture tree did not validate")
		}
		return final, components, nil
	}
	staging := filepath.Join(root, "."+point+".tmp")
	if err := os.RemoveAll(staging); err != nil {
		return "", nil, errors.New("the staging tree could not be cleared")
	}
	if err := os.MkdirAll(filepath.Join(staging, "state"), 0o700); err != nil {
		return "", nil, errors.New("the staging tree could not be created")
	}
	defer os.RemoveAll(staging)
	components := captureComponents(staging, foundationComponentSpecs[source], cfg)
	if !completeComponents(components, foundationComponentSpecs[source]) {
		return "", components, errors.New("a foundation component is stale")
	}
	manifest := foundationCaptureManifest{Version: 1, Point: point, Source: source, Components: components}
	body, err := json.MarshalIndent(manifest, "", "  ")
	if err != nil {
		return "", components, err
	}
	if err := os.WriteFile(filepath.Join(staging, foundationManifest), append(body, '\n'), 0o600); err != nil {
		return "", components, errors.New("the capture manifest could not be written")
	}
	if err := os.Rename(staging, final); err != nil {
		return "", components, errors.New("the capture tree could not be committed")
	}
	return final, components, nil
}

// captureComponents captures and validates the requested artifacts into
// staging/state. Each component reports its own outcome, so a stale
// foundation is named rather than hidden behind one failure.
func captureComponents(staging string, specs []componentSpec, cfg BrokerConfig) []ComponentResult {
	components := make([]ComponentResult, 0, len(specs))
	for _, spec := range specs {
		component := ComponentResult{
			Component: spec.ID, Format: spec.Format, Artifact: spec.Artifact,
			Validation: spec.Validation,
		}
		artifact := filepath.Join(staging, filepath.FromSlash(spec.Artifact))
		var captureErr error
		switch spec.ID {
		case ComponentWepwawet:
			if cfg.WepwawetDatabase == "" {
				captureErr = errors.New("the wepwawet database is not configured")
			} else {
				captureErr = store.Snapshot(cfg.WepwawetDatabase, artifact)
			}
		case ComponentHeadscale:
			if cfg.HeadscaleDatabase == "" {
				captureErr = errors.New("the headscale database is not configured")
			} else {
				captureErr = cfg.SQLiteSnapshot(cfg.HeadscaleDatabase, artifact)
			}
		case ComponentHeadscaleIdentity:
			if cfg.HeadscaleNoisePrivateKey == "" {
				captureErr = errors.New("the headscale noise private key is not configured")
			} else {
				captureErr = copyFoundationFile(cfg.HeadscaleNoisePrivateKey, artifact)
			}
		case ComponentOpenBao:
			captureErr = captureOpenBao(cfg, artifact)
		}
		if captureErr == nil {
			artifact, captureErr = regularFileWithin(staging, spec.Artifact)
		}
		if captureErr == nil {
			captureErr = validateFoundationArtifact(spec, artifact)
		}
		if captureErr != nil {
			component.Outcome = statusFailed
			component.Category = CategoryRuntime
			component.Message = boundedMessage("the " + spec.ID + " capture is stale")
		} else if err := populateComponentMetadata(&component, artifact); err != nil {
			component.Outcome = statusFailed
			component.Category = CategoryRuntime
			component.Message = boundedMessage("the " + spec.ID + " capture metadata is stale")
		} else {
			component.Outcome = statusSucceeded
		}
		components = append(components, component)
	}
	return components
}

func captureOpenBao(cfg BrokerConfig, artifact string) error {
	if cfg.OpenBaoAddr == "" || cfg.OpenBaoTokenFile == "" {
		return errors.New("the openbao snapshot source is not configured")
	}
	raw, err := os.ReadFile(cfg.OpenBaoTokenFile)
	if err != nil || len(bytes.TrimSpace(raw)) == 0 {
		return errors.New("the openbao snapshot token is unavailable")
	}
	api, err := url.Parse(cfg.OpenBaoAddr)
	if err != nil || api.Scheme != "https" || api.Hostname() == "" || api.User != nil {
		return errors.New("invalid OpenBao snapshot API address")
	}
	serverName := cfg.OpenBaoTLSServerName
	if serverName == "" {
		serverName = api.Hostname()
	}
	client := authority.New(cfg.OpenBaoAddr, "", "")
	client.HTTP.Transport = &http.Transport{TLSClientConfig: &tls.Config{ServerName: serverName, RootCAs: cfg.OpenBaoRootCAs}}
	client.HTTP.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	defer client.HTTP.CloseIdleConnections()
	api.Host, err = client.LeaderAPIHost(context.Background(), api.Port())
	if err != nil {
		return err
	}
	env := []string{"BAO_ADDR=" + api.String(), "BAO_TLS_SERVER_NAME=" + serverName,
		"BAO_CLIENT_TIMEOUT=300s", "BAO_TOKEN=" + string(bytes.TrimSpace(raw))}
	if _, err := cfg.Run(env, cfg.OpenBaoBin, "operator", "raft", "snapshot", "save", artifact); err != nil {
		return err
	}
	return os.Chmod(artifact, 0o600)
}

// validateFoundationTree proves one per-point tree — captured locally or
// materialized from a repository — against the manifest inside it: the point
// and source it names, every artifact valid for its format and matching its
// recorded size, time and digest.
func validateFoundationTree(root, point, source string) ([]ComponentResult, error) {
	manifestPath, err := regularFileWithin(root, foundationManifest)
	if err != nil {
		return nil, err
	}
	body, err := os.ReadFile(manifestPath)
	if err != nil {
		return nil, err
	}
	var manifest foundationCaptureManifest
	decoder := json.NewDecoder(bytes.NewReader(body))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&manifest); err != nil || manifest.Version != 1 ||
		manifest.Point != point || manifest.Source != source {
		return nil, errors.New("the foundation manifest is unusable")
	}
	if _, err := decoder.Token(); err != io.EOF {
		return nil, errors.New("the foundation manifest is unusable")
	}
	specs := foundationComponentSpecs[source]
	if len(manifest.Components) != len(specs) {
		return manifest.Components, errors.New("the foundation manifest is incomplete")
	}
	for i, spec := range specs {
		component := manifest.Components[i]
		if component.Component != spec.ID || component.Format != spec.Format ||
			component.Artifact != spec.Artifact || component.Validation != spec.Validation ||
			component.Outcome != statusSucceeded {
			return manifest.Components, errors.New("the foundation manifest has an unexpected component")
		}
		artifact, err := regularFileWithin(root, spec.Artifact)
		if err != nil {
			manifest.Components[i] = staleComponent(component, "the restored "+spec.ID+" artifact is stale")
			return manifest.Components, err
		}
		if err := validateFoundationArtifact(spec, artifact); err != nil {
			manifest.Components[i] = staleComponent(component, "the restored "+spec.ID+" artifact is stale")
			return manifest.Components, err
		}
		observed := component
		if err := populateComponentMetadata(&observed, artifact); err != nil ||
			observed.CapturedAt != component.CapturedAt || observed.SizeBytes != component.SizeBytes ||
			observed.SHA256 != component.SHA256 {
			manifest.Components[i] = staleComponent(component, "the restored "+spec.ID+" metadata is stale")
			return manifest.Components, errors.New("a foundation artifact does not match its metadata")
		}
	}
	return manifest.Components, nil
}

// regularFileWithin refuses symlinks in every path segment before a restored
// artifact is opened. Repository contents are untrusted input; validation must
// never follow them from the bounded scratch tree into live host state.
func regularFileWithin(root, relative string) (string, error) {
	clean := filepath.Clean(filepath.FromSlash(relative))
	if clean == "." || filepath.IsAbs(clean) || clean == ".." || strings.HasPrefix(clean, ".."+string(os.PathSeparator)) {
		return "", errors.New("the artifact path is not bounded")
	}
	path := filepath.Clean(root)
	rootInfo, err := os.Lstat(path)
	if err != nil || rootInfo.Mode()&os.ModeSymlink != 0 || !rootInfo.IsDir() {
		return "", errors.New("the tree root is not a regular directory")
	}
	parts := strings.Split(clean, string(os.PathSeparator))
	for i, part := range parts {
		path = filepath.Join(path, part)
		info, err := os.Lstat(path)
		if err != nil || info.Mode()&os.ModeSymlink != 0 {
			return "", errors.New("the artifact path is not a regular file tree")
		}
		if i == len(parts)-1 {
			if !info.Mode().IsRegular() {
				return "", errors.New("the artifact is not a regular file")
			}
		} else if !info.IsDir() {
			return "", errors.New("the artifact parent is not a directory")
		}
	}
	return path, nil
}

func staleComponent(component ComponentResult, message string) ComponentResult {
	component.Outcome = statusFailed
	component.CapturedAt = ""
	component.SizeBytes = 0
	component.SHA256 = ""
	component.Category = CategoryRuntime
	component.Message = boundedMessage(message)
	return component
}

func validateFoundationArtifact(spec componentSpec, artifact string) error {
	switch spec.ID {
	case ComponentWepwawet, ComponentHeadscale:
		return store.IntegrityCheckAt(artifact)
	case ComponentHeadscaleIdentity:
		return validateHeadscaleNoisePrivateKey(artifact)
	case ComponentOpenBao:
		return validateOpenBaoRaftSnapshot(artifact)
	default:
		return errors.New("unknown foundation component")
	}
}

func copyFoundationFile(source, destination string) error {
	before, err := os.Lstat(source)
	if err != nil || before.Mode()&os.ModeSymlink != 0 || !before.Mode().IsRegular() ||
		before.Size() < 32 || before.Size() > 4096 {
		return errors.New("the foundation source is not a regular file")
	}
	in, err := os.Open(source)
	if err != nil {
		return errors.New("the foundation source is unreadable")
	}
	defer in.Close()
	after, err := in.Stat()
	if err != nil || !os.SameFile(before, after) {
		return errors.New("the foundation source changed while opening")
	}
	out, err := os.OpenFile(destination, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	_, copyErr := io.Copy(out, in)
	closeErr := out.Close()
	if copyErr != nil {
		return copyErr
	}
	return closeErr
}

func validateHeadscaleNoisePrivateKey(path string) error {
	info, err := os.Stat(path)
	if err != nil || !info.Mode().IsRegular() || info.Size() < 32 || info.Size() > 4096 {
		return errors.New("the headscale noise private key is unusable")
	}
	return nil
}

// validateOpenBaoRaftSnapshot checks the archive OpenBao itself emits. OpenBao
// has snapshot save/restore commands but no inspect subcommand, so the proof
// validates the fixed archive members, the Raft metadata and the checksums
// stored inside the snapshot without attempting a live restore.
func validateOpenBaoRaftSnapshot(path string) error {
	file, err := os.Open(path)
	if err != nil {
		return errors.New("the openbao snapshot is unreadable")
	}
	defer file.Close()

	gz, err := gzip.NewReader(file)
	if err != nil {
		return errors.New("the openbao snapshot is not a gzip archive")
	}
	gz.Multistream(false)
	defer gz.Close()

	wanted := map[string]bool{
		"meta.json": false, "state.bin": false,
		"SHA256SUMS": false, "SHA256SUMS.sealed": false,
	}
	hashes := map[string][sha256.Size]byte{}
	var metadata, sums []byte
	var stateSize int64
	reader := tar.NewReader(gz)
	for {
		header, err := reader.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return errors.New("the openbao snapshot tar stream is invalid")
		}
		seen, known := wanted[header.Name]
		if !known || seen || (header.Typeflag != tar.TypeReg && header.Typeflag != tar.TypeRegA) || header.Size <= 0 {
			return errors.New("the openbao snapshot has unexpected archive members")
		}
		wanted[header.Name] = true
		switch header.Name {
		case "meta.json", "SHA256SUMS", "SHA256SUMS.sealed":
			if header.Size > 1<<20 {
				return errors.New("the openbao snapshot control member is too large")
			}
			body, err := io.ReadAll(reader)
			if err != nil || int64(len(body)) != header.Size {
				return errors.New("the openbao snapshot control member is truncated")
			}
			switch header.Name {
			case "meta.json":
				metadata = body
				hashes[header.Name] = sha256.Sum256(body)
			case "SHA256SUMS":
				sums = body
			}
		case "state.bin":
			digest := sha256.New()
			written, err := io.Copy(digest, reader)
			if err != nil || written != header.Size {
				return errors.New("the openbao snapshot state is truncated")
			}
			var observed [sha256.Size]byte
			copy(observed[:], digest.Sum(nil))
			hashes[header.Name] = observed
			stateSize = header.Size
		}
	}
	for _, seen := range wanted {
		if !seen {
			return errors.New("the openbao snapshot is incomplete")
		}
	}
	if _, err := io.Copy(io.Discard, gz); err != nil {
		return errors.New("the openbao snapshot gzip checksum is invalid")
	}

	var meta struct {
		Configuration      json.RawMessage `json:"Configuration"`
		ConfigurationIndex uint64          `json:"ConfigurationIndex"`
		ID                 string          `json:"ID"`
		Index              uint64          `json:"Index"`
		Peers              json.RawMessage `json:"Peers"`
		Size               int64           `json:"Size"`
		Term               uint64          `json:"Term"`
		Version            int             `json:"Version"`
	}
	decoder := json.NewDecoder(bytes.NewReader(metadata))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&meta); err != nil || meta.ID == "" || meta.Index == 0 || meta.Term == 0 ||
		meta.Version != 1 || meta.Size != stateSize || len(meta.Configuration) == 0 || len(meta.Peers) == 0 {
		return errors.New("the openbao snapshot metadata is invalid")
	}
	if _, err := decoder.Token(); err != io.EOF {
		return errors.New("the openbao snapshot metadata is invalid")
	}

	expected := map[string][sha256.Size]byte{}
	for _, line := range strings.Split(strings.TrimSpace(string(sums)), "\n") {
		fields := strings.Fields(line)
		if len(fields) != 2 || (fields[1] != "meta.json" && fields[1] != "state.bin") {
			return errors.New("the openbao snapshot checksum manifest is invalid")
		}
		if _, duplicate := expected[fields[1]]; duplicate {
			return errors.New("the openbao snapshot checksum manifest is invalid")
		}
		raw, err := hex.DecodeString(fields[0])
		if err != nil || len(raw) != sha256.Size {
			return errors.New("the openbao snapshot checksum manifest is invalid")
		}
		var digest [sha256.Size]byte
		copy(digest[:], raw)
		expected[fields[1]] = digest
	}
	if len(expected) != 2 || expected["meta.json"] != hashes["meta.json"] || expected["state.bin"] != hashes["state.bin"] {
		return errors.New("the openbao snapshot checksum does not match")
	}
	return nil
}

func populateComponentMetadata(component *ComponentResult, artifact string) error {
	info, err := os.Stat(artifact)
	if err != nil || !info.Mode().IsRegular() || info.Size() <= 0 {
		return errors.New("the captured artifact is unusable")
	}
	digest, err := fileDigest(artifact)
	if err != nil {
		return err
	}
	component.CapturedAt = info.ModTime().UTC().Format(time.RFC3339)
	component.SizeBytes = info.Size()
	component.SHA256 = digest
	return nil
}

func fileDigest(path string) (string, error) {
	file, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer file.Close()
	sum := sha256.New()
	if _, err := io.Copy(sum, file); err != nil {
		return "", err
	}
	return hex.EncodeToString(sum.Sum(nil)), nil
}

// The forge foundation is read live from one composed tree beneath the
// capture root: the root-owned service unit binds OneDev's configuration,
// its site directory with the online database export, and the project store
// read-only under these fixed names, so a capture and a read-back always see
// the same layout and nothing else on the host can enter it. The live embedded
// database is deliberately outside the tree, because a hot copy of it is not
// application-consistent and the online export is the protected copy. Inside
// the trees that do carry protected state, the rebuildable index and cache,
// the project-store link and the disposable build artifacts are excluded.
const (
	onedevConfTree     = "conf"
	onedevSiteTree     = "site"
	onedevProjectsTree = "projects"
	onedevExportDir    = "db-backup"
)

var onedevTrees = []string{onedevConfTree, onedevSiteTree, onedevProjectsTree}

var onedevIgnoreRules = []string{
	"/" + onedevSiteTree + "/index/",
	"/" + onedevSiteTree + "/cache/",
	"/" + onedevSiteTree + "/" + onedevProjectsTree,
	"/" + onedevProjectsTree + "/*/builds/*/*/artifacts/",
}

// onedevExportMaxAge bounds how stale the online database export may be when
// a capture reads it. OneDev writes one every hour; the capture refuses a
// forge whose database copy silently stopped being written.
const onedevExportMaxAge = 3 * time.Hour

// checkOneDevSource proves the composed forge tree really holds a forge before
// one byte reaches a repository. The service unit binds the host trees
// non-fatally, so an absent host tree is an empty mount point here and must
// fail this source rather than be snapshotted as a forge without it.
func checkOneDevSource(root string, now time.Time) error {
	if err := checkOneDevTrees(root); err != nil {
		return err
	}
	if err := checkOneDevExport(filepath.Join(root, onedevSiteTree), onedevExportMaxAge, now); err != nil {
		return err
	}
	return checkOneDevProjects(filepath.Join(root, onedevProjectsTree))
}

// checkOneDevTree proves one materialized tree is a complete forge tree
// rather than whatever the repository happened to return. Age is not checked:
// a backup point is deliberately historical.
func checkOneDevTree(root string) error {
	if err := checkOneDevTrees(root); err != nil {
		return err
	}
	if err := checkOneDevExport(filepath.Join(root, onedevSiteTree), 0, time.Time{}); err != nil {
		return err
	}
	return checkOneDevProjects(filepath.Join(root, onedevProjectsTree))
}

// checkOneDevTrees requires every declared forge tree to be a non-empty
// directory: the composed boundary is exactly conf, site and projects.
func checkOneDevTrees(root string) error {
	for _, tree := range onedevTrees {
		entries, err := os.ReadDir(filepath.Join(root, tree))
		if err != nil || len(entries) == 0 {
			return errors.New("the OneDev " + tree + " tree is absent or empty")
		}
	}
	return nil
}

func checkOneDevExport(site string, maxAge time.Duration, now time.Time) error {
	exports, err := filepath.Glob(filepath.Join(site, onedevExportDir, "*.zip"))
	if err != nil || len(exports) == 0 {
		return errors.New("the OneDev site tree carries no online database export")
	}
	var newest time.Time
	var size int64
	for _, export := range exports {
		info, err := os.Stat(export)
		if err != nil || !info.Mode().IsRegular() {
			continue
		}
		if info.ModTime().After(newest) {
			newest, size = info.ModTime(), info.Size()
		}
	}
	if size == 0 {
		return errors.New("the newest OneDev database export is empty")
	}
	if maxAge > 0 && now.Sub(newest) > maxAge {
		return errors.New("the newest OneDev database export is stale")
	}
	return nil
}

func checkOneDevProjects(projects string) error {
	repositories, err := filepath.Glob(filepath.Join(projects, "*", "git"))
	if err != nil || len(repositories) == 0 {
		return errors.New("the OneDev project store carries no repository")
	}
	return nil
}
