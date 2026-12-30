// Package agentinstall owns the closed user-agent installation layout.
package agentinstall

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/BurntSushi/toml"

	"github.com/nostreka/wepwawet/internal/operationfailure"
)

const (
	Format           = "nostreka-agent-bundle.v1"
	BindingFormat    = "nostreka-agent-bindings.v1"
	SurfaceUserLinux = "user/linux"
	SurfaceUserMacOS = "user/macos"
	VariantUserLinux = "user-linux"
	VariantUserMacOS = "user-macos"
	receiptName      = ".wepwawet-agent-revision.json"
)

// Variant resolves the exact agent bundle stream for one executor kind.
func Variant(kind string) (string, error) {
	switch kind {
	case SurfaceUserLinux:
		return VariantUserLinux, nil
	case SurfaceUserMacOS:
		return VariantUserMacOS, nil
	default:
		return "", fmt.Errorf("agent configuration has no variant for %s", kind)
	}
}

// SurfaceForVariant is the local contract the executor uses to reject a
// bundle built for another user boundary.
func SurfaceForVariant(variant string) (string, error) {
	switch variant {
	case VariantUserLinux:
		return SurfaceUserLinux, nil
	case VariantUserMacOS:
		return SurfaceUserMacOS, nil
	default:
		return "", fmt.Errorf("unknown agent bundle variant %q", variant)
	}
}

type ManagedFile struct {
	Target string `json:"target"`
	Source string `json:"source"`
	SHA256 string `json:"sha256"`
	Mode   uint32 `json:"mode"`
}

type ManagedLink struct {
	Target string `json:"target"`
	Source string `json:"source"`
	SHA256 string `json:"sha256"`
}

type CodexPlugin struct {
	Name    string `json:"name"`
	Version string `json:"version"`
}

const EnvAgentMarketplace = "WEPWAWET_AGENT_MARKETPLACE"

func localMarketplaceName() string {
	return strings.TrimSpace(os.Getenv(EnvAgentMarketplace))
}

func codexLocalCachePath(name string) string {
	return ".codex/plugins/cache/" + name
}

func claudeLocalCachePath(name string) string {
	return ".claude/plugins/cache/" + name
}

func marketplaceForManifest(manifest Manifest, revision string) string {
	if name := localMarketplaceName(); name != "" {
		return name
	}
	for _, managed := range manifest.ManagedLinks {
		parts := strings.Split(managed.Target, "/")
		if len(parts) == 6 && parts[0] == ".claude" && parts[1] == "plugins" && parts[2] == "cache" && parts[3] != "" {
			return parts[3]
		}
	}
	if manifest.Codex != nil && revision != "" {
		raw, err := os.ReadFile(filepath.Join(revision, filepath.FromSlash(manifest.Codex.Source), ".claude-plugin", "marketplace.json"))
		if err == nil {
			var meta struct {
				Name string `json:"name"`
			}
			if json.Unmarshal(raw, &meta) == nil && strings.TrimSpace(meta.Name) != "" {
				return strings.TrimSpace(meta.Name)
			}
		}
	}
	return ""
}

func (plugin CodexPlugin) cachePath(marketplace string) string {
	return filepath.Join(".codex", "plugins", "cache", marketplace, plugin.Name, plugin.Version)
}

type CodexMarketplace struct {
	Source  string        `json:"source"`
	SHA256  string        `json:"sha256"`
	Plugins []CodexPlugin `json:"plugins"`
}

type Manifest struct {
	Format        string            `json:"format"`
	Configuration string            `json:"configuration"`
	Surface       string            `json:"surface"`
	SourceSHA     string            `json:"source_sha"`
	Capabilities  []string          `json:"capabilities"`
	ManagedFiles  []ManagedFile     `json:"managed_files"`
	ManagedLinks  []ManagedLink     `json:"managed_links"`
	Codex         *CodexMarketplace `json:"codex,omitempty"`
	Absent        []string          `json:"absent"`
}

type Request struct {
	Deployment    string
	Installation  string
	Configuration string
	Surface       string
	Version       string
	Digest        string
	SourceCommit  string
	Capabilities  []string
	BindingDigest string
}

type State struct {
	Selected      string
	SourceCommit  string
	Digest        string
	BindingDigest string
}

type receipt struct {
	Version       string   `json:"version"`
	Digest        string   `json:"digest"`
	SourceCommit  string   `json:"source_commit"`
	BindingDigest string   `json:"binding_digest"`
	Manifest      Manifest `json:"manifest"`
}

type bindingSet struct {
	Format   string            `json:"format"`
	Scope    string            `json:"scope"`
	Bindings []json.RawMessage `json:"bindings"`
	Digest   string            `json:"digest,omitempty"`
}

func Root(home, deployment, installation string) string {
	return filepath.Join(home, ".local", "share", "wepwawet", "agent-installations",
		deployment+"--"+installation)
}

// BindingDigest identifies the concrete subject-scoped bindings supplied by
// Wepwawet. The first user/Linux contract supports no such bindings, so the
// exact supported set is deliberately empty. Agent capabilities remain bundle
// policy and are verified separately; they are not service or secret bindings.
func BindingDigest() string {
	body, _ := json.Marshal(bindingSet{
		Format: BindingFormat, Scope: "subject-scoped", Bindings: []json.RawMessage{},
	})
	digest := sha256.Sum256(body)
	return "sha256:" + hex.EncodeToString(digest[:])
}

// Activate proves one closed bundle, prepares all stable managed links, then
// changes the installation through one atomic selector rename.
func Activate(home string, request Request, open func() (io.ReadCloser, error)) (State, error) {
	if !safeElement(request.Deployment) || !safeElement(request.Installation) || !safeElement(request.Version) {
		return State{}, errors.New("agent installation identity contains an unsafe path element")
	}
	if request.BindingDigest != BindingDigest() {
		return State{}, errors.New("binding digest does not match the supported empty binding set")
	}
	root := Root(home, request.Deployment, request.Installation)
	revision := filepath.Join(root, "revisions", request.Version)
	if err := materialize(revision, request, open); err != nil {
		return State{}, err
	}
	recorded, err := readReceipt(revision)
	if err != nil {
		return State{}, err
	}
	changes, err := targetChanges(home, root, recorded.Manifest)
	if err != nil {
		return State{}, err
	}
	if recorded.Manifest.Codex != nil {
		if _, err := codexExecutable(home); err != nil {
			return State{}, err
		}
	}
	if err := preflightRetirements(home, root, recorded.Manifest); err != nil {
		return State{}, err
	}
	for _, change := range changes {
		if err := change.apply(home); err != nil {
			return State{}, err
		}
	}
	// Codex writes real cache directories. Never let it follow a retiring
	// cache link into the revision that is still selected.
	if err := syncCodexPlugins(home, revision, recorded.Manifest); err != nil {
		return State{}, err
	}
	if err := syncClaudeRegistry(home, root, recorded); err != nil {
		return State{}, err
	}
	if err := selectRevision(root, request.Version); err != nil {
		return State{}, err
	}
	if err := syncClaudeMarketplace(home, root, recorded.Manifest); err != nil {
		return State{}, err
	}
	if err := enableClaudePlugins(home, recorded.Manifest); err != nil {
		return State{}, err
	}
	state, err := Observe(home, root)
	if err != nil {
		return State{}, fmt.Errorf("activation readback: %w", err)
	}
	if state.SourceCommit != request.SourceCommit || state.Digest != request.Digest ||
		state.BindingDigest != request.BindingDigest {
		return State{}, errors.New("activation readback differs from the requested revision")
	}
	return state, nil
}

func materialize(revision string, request Request, open func() (io.ReadCloser, error)) error {
	if current, err := readReceipt(revision); err == nil {
		if err := validateReceipt(current, request); err != nil {
			return err
		}
		return validateInstalledRevision(revision, current)
	} else if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("existing agent revision is not adoptable: %w", err)
	}
	if err := os.MkdirAll(filepath.Dir(revision), 0o700); err != nil {
		return err
	}
	stage, err := os.MkdirTemp(filepath.Dir(revision), ".staging-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(stage)
	body, err := open()
	if err != nil {
		return err
	}
	defer body.Close()
	hash := sha256.New()
	if err := extract(io.TeeReader(body, hash), stage); err != nil {
		return err
	}
	if _, err := io.Copy(hash, body); err != nil {
		return err
	}
	received := "sha256:" + hex.EncodeToString(hash.Sum(nil))
	if received != request.Digest {
		return fmt.Errorf("artifact digest mismatch: recorded %s, received %s", request.Digest, received)
	}
	manifest, err := readManifest(stage)
	if err != nil {
		return err
	}
	if err := validateManifest(stage, manifest, request); err != nil {
		return err
	}
	binding := bindingSet{Format: BindingFormat, Scope: "subject-scoped",
		Bindings: []json.RawMessage{}, Digest: request.BindingDigest}
	if err := writeJSON(filepath.Join(stage, ".wepwawet-bindings.json"), binding, 0o600); err != nil {
		return err
	}
	if err := writeJSON(filepath.Join(stage, receiptName), receipt{
		Version: request.Version, Digest: request.Digest, SourceCommit: request.SourceCommit,
		BindingDigest: request.BindingDigest, Manifest: manifest,
	}, 0o600); err != nil {
		return err
	}
	if err := os.Rename(stage, revision); err != nil {
		if current, readErr := readReceipt(revision); readErr == nil {
			return validateReceipt(current, request)
		}
		return err
	}
	return nil
}

func extract(body io.Reader, root string) error {
	compressed, err := gzip.NewReader(body)
	if err != nil {
		return fmt.Errorf("agent bundle gzip: %w", err)
	}
	defer compressed.Close()
	archive := tar.NewReader(compressed)
	seen := map[string]bool{}
	for {
		header, err := archive.Next()
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return fmt.Errorf("agent bundle tar: %w", err)
		}
		name := filepath.ToSlash(filepath.Clean(header.Name))
		if name == "." || strings.HasPrefix(name, "/") || strings.HasPrefix(name, "../") || seen[name] {
			return fmt.Errorf("agent bundle contains unsafe or repeated path %q", header.Name)
		}
		seen[name] = true
		if header.Typeflag != tar.TypeReg {
			return fmt.Errorf("agent bundle entry %q is not a regular file", name)
		}
		mode := fs.FileMode(header.Mode).Perm()
		if mode != 0o600 && mode != 0o700 {
			return fmt.Errorf("agent bundle entry %q has unsupported mode %04o", name, mode)
		}
		destination := filepath.Join(root, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(destination), 0o700); err != nil {
			return err
		}
		file, err := os.OpenFile(destination, os.O_CREATE|os.O_EXCL|os.O_WRONLY, mode)
		if err != nil {
			return err
		}
		_, copyErr := io.Copy(file, archive)
		closeErr := file.Close()
		if copyErr != nil {
			return copyErr
		}
		if closeErr != nil {
			return closeErr
		}
		if err := os.Chmod(destination, mode); err != nil {
			return err
		}
	}
}

func readManifest(root string) (Manifest, error) {
	file, err := os.Open(filepath.Join(root, "manifest.json"))
	if err != nil {
		return Manifest{}, err
	}
	defer file.Close()
	decoder := json.NewDecoder(file)
	decoder.DisallowUnknownFields()
	var manifest Manifest
	if err := decoder.Decode(&manifest); err != nil {
		return Manifest{}, fmt.Errorf("agent bundle manifest: %w", err)
	}
	if decoder.Decode(&struct{}{}) != io.EOF {
		return Manifest{}, errors.New("agent bundle manifest has trailing data")
	}
	return manifest, nil
}

func validateManifest(root string, manifest Manifest, request Request) error {
	if manifest.Format != Format || manifest.Surface != request.Surface ||
		manifest.Configuration != request.Configuration || manifest.SourceSHA != request.SourceCommit {
		return errors.New("agent bundle identity does not match the requested configuration and source")
	}
	if !slices.Equal(manifest.Capabilities, request.Capabilities) {
		return errors.New("agent bundle capabilities do not exactly match the requested agent capabilities")
	}
	expected := map[string]bool{"manifest.json": true}
	targets := map[string]bool{}
	for _, managed := range manifest.ManagedFiles {
		if !safeRelative(managed.Target) || !safeSource(managed.Source) || targets[managed.Target] {
			return errors.New("agent bundle contains an unsafe or repeated managed file")
		}
		targets[managed.Target] = true
		expected[managed.Source] = true
		body, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(managed.Source)))
		if err != nil {
			return fmt.Errorf("managed source %s: %w", managed.Source, err)
		}
		digest := sha256.Sum256(body)
		if hex.EncodeToString(digest[:]) != managed.SHA256 {
			return fmt.Errorf("managed source %s has the wrong digest", managed.Source)
		}
		if managed.Mode != 0o600 && managed.Mode != 0o700 {
			return fmt.Errorf("managed source %s has an unsupported mode", managed.Source)
		}
		info, err := os.Stat(filepath.Join(root, filepath.FromSlash(managed.Source)))
		if err != nil || uint32(info.Mode().Perm()) != managed.Mode {
			return fmt.Errorf("managed source %s has the wrong mode", managed.Source)
		}
	}
	for _, managed := range manifest.ManagedLinks {
		if !safeRelative(managed.Target) || !safeSource(managed.Source) || targets[managed.Target] {
			return errors.New("agent bundle contains an unsafe or repeated managed link")
		}
		targets[managed.Target] = true
		info, err := os.Stat(filepath.Join(root, filepath.FromSlash(managed.Source)))
		if err != nil || !info.IsDir() {
			return fmt.Errorf("managed link source %s is not a directory", managed.Source)
		}
		digest, err := treeDigest(filepath.Join(root, filepath.FromSlash(managed.Source)))
		if err != nil {
			return err
		}
		if digest != managed.SHA256 {
			return fmt.Errorf("managed link source %s has the wrong digest", managed.Source)
		}
	}
	if manifest.Codex != nil {
		if !safeSource(manifest.Codex.Source) || len(manifest.Codex.Plugins) == 0 {
			return errors.New("agent bundle contains an invalid Codex marketplace")
		}
		marketplace := filepath.Join(root, filepath.FromSlash(manifest.Codex.Source))
		info, err := os.Stat(marketplace)
		if err != nil || !info.IsDir() {
			return errors.New("Codex marketplace source is not a directory")
		}
		digest, err := treeDigest(marketplace)
		if err != nil {
			return err
		}
		if digest != manifest.Codex.SHA256 {
			return errors.New("Codex marketplace source has the wrong digest")
		}
		marketplaceName := marketplaceForManifest(manifest, root)
		if marketplaceName == "" {
			return errors.New("Codex local marketplace name is not configured")
		}
		names := map[string]bool{}
		for _, plugin := range manifest.Codex.Plugins {
			if !safeElement(plugin.Name) || !safeElement(plugin.Version) || names[plugin.Name] {
				return errors.New("agent bundle contains an unsafe or repeated Codex plugin")
			}
			names[plugin.Name] = true
			if targets[plugin.cachePath(marketplaceName)] {
				return fmt.Errorf("Codex cache for %s conflicts with a managed path", plugin.Name)
			}
			targets[plugin.cachePath(marketplaceName)] = true
			pluginRoot := filepath.Join(marketplace, plugin.Name)
			if info, err := os.Stat(pluginRoot); err != nil || !info.IsDir() {
				return fmt.Errorf("Codex plugin source %s is not a directory", plugin.Name)
			}
		}
	}
	// Only positive mappings and native cache directories need parents.
	required := slices.Sorted(maps.Keys(targets))
	for _, absent := range manifest.Absent {
		if !safeRelative(absent) || targets[absent] {
			return errors.New("agent bundle contains an unsafe or conflicting absence")
		}
		targets[absent] = true
	}
	// A managed link or an absent path cannot also be a link's parent.
	// Reject this before preparing any paths in the user's home.
	for _, target := range required {
		for dir := filepath.Dir(target); dir != "."; dir = filepath.Dir(dir) {
			if targets[dir] {
				return fmt.Errorf("agent path %s conflicts with its parent %s", target, dir)
			}
		}
	}
	err := filepath.WalkDir(root, func(path string, entry fs.DirEntry, err error) error {
		if err != nil || entry.IsDir() {
			return err
		}
		relative, _ := filepath.Rel(root, path)
		name := filepath.ToSlash(relative)
		if name == receiptName || name == ".wepwawet-bindings.json" {
			return nil
		}
		if expected[name] {
			return nil
		}
		for _, managed := range manifest.ManagedLinks {
			if strings.HasPrefix(name, strings.TrimSuffix(managed.Source, "/")+"/") {
				return nil
			}
		}
		if manifest.Codex != nil && strings.HasPrefix(
			name, strings.TrimSuffix(manifest.Codex.Source, "/")+"/",
		) {
			return nil
		}
		return fmt.Errorf("agent bundle carries undeclared file %s", name)
	})
	return err
}

// Only positive mappings in the selected receipt establish ownership.
// A missing selector means first install. A missing selected receipt is an error.
func previousTargets(root string) (map[string]string, error) {
	revision, err := activeRevision(root)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	recorded, err := readReceipt(revision)
	if err != nil {
		return nil, err
	}
	if recorded.Version != filepath.Base(revision) || recorded.Manifest.Format != Format {
		return nil, errors.New("invalid active agent receipt")
	}
	previous := map[string]string{}
	for _, old := range appendTargets(recorded.Manifest) {
		if !safeRelative(old.Target) || !safeSource(old.Source) || previous[old.Target] != "" {
			return nil, errors.New("invalid active agent mapping")
		}
		previous[old.Target] = filepath.Join(root, "active", filepath.FromSlash(old.Source))
	}
	return previous, nil
}

type targetChange struct {
	target, previous, destination string
	becomesDir, legacy, file      bool
}

// Keep the active receipt until all links are prepared. A retry can find
// the old link, no link, or the exact link prepared last time.
func targetChanges(home, root string, manifest Manifest) ([]targetChange, error) {
	previous, err := previousTargets(root)
	if err != nil {
		return nil, err
	}
	legacy := previous == nil && localPullOwned(home)
	var wanted, changes []targetChange
	parents := map[string]bool{}
	add := func(target, source string, file bool) {
		change := targetChange{target: target, previous: previous[target], legacy: legacy, file: file}
		if source == "" {
			change.becomesDir = true
		} else {
			change.destination = filepath.Join(root, "active", filepath.FromSlash(source))
		}
		wanted = append(wanted, change)
		delete(previous, target)
		for dir := filepath.Dir(target); dir != "."; dir = filepath.Dir(dir) {
			parents[dir] = true
		}
	}
	for _, managed := range manifest.ManagedFiles {
		add(managed.Target, managed.Source, true)
	}
	for _, managed := range manifest.ManagedLinks {
		add(managed.Target, managed.Source, false)
	}
	if manifest.Codex != nil {
		if marketplaceName := marketplaceForManifest(manifest, ""); marketplaceName != "" {
			for _, plugin := range manifest.Codex.Plugins {
				add(plugin.cachePath(marketplaceName), "", false)
			}
		}
	}
	for _, absent := range manifest.Absent {
		changes = append(changes, targetChange{target: absent, previous: previous[absent], legacy: legacy})
		delete(previous, absent)
	}
	for target, link := range previous {
		changes = append(changes, targetChange{target: target, previous: link, becomesDir: parents[target]})
	}
	// Check removals first so preflight never looks through a retiring link
	// when a directory mapping becomes individual file mappings.
	changes = append(changes, wanted...)
	removing := map[string]bool{}
	for _, change := range changes {
		info, err := change.inspect(home, removing)
		if err != nil {
			return nil, err
		}
		if info != nil && change.destination == "" {
			removing[change.target] = true
		}
	}
	return changes, nil
}

func (change targetChange) inspect(home string, removing map[string]bool) (fs.FileInfo, error) {
	target := filepath.Join(home, filepath.FromSlash(change.target))
	dir := ""
	parts := strings.Split(change.target, "/")
	for _, part := range parts[:len(parts)-1] {
		dir = filepath.Join(dir, part)
		info, err := os.Lstat(filepath.Join(home, dir))
		if errors.Is(err, os.ErrNotExist) || removing[dir] {
			return nil, nil
		}
		if err != nil {
			return nil, err
		}
		if !info.IsDir() {
			return nil, fmt.Errorf("refusing to follow non-directory parent %s of agent path %s", dir, target)
		}
	}
	info, err := os.Lstat(target)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if change.becomesDir && info.IsDir() {
		return nil, nil // A retry may already have created the directory.
	}
	if info.Mode()&os.ModeSymlink != 0 {
		link, err := os.Readlink(target)
		if err != nil {
			return nil, err
		}
		if change.destination != "" && link == change.destination {
			return nil, nil
		}
		if change.previous != "" && link == change.previous {
			return info, nil
		}
		if change.legacy && legacySymlink(target, link, home) {
			return info, nil
		}
	}
	if change.legacy && change.destination != "" {
		if change.file && info.Mode().IsRegular() || !change.file && info.IsDir() && adoptLegacyDirectory(change.target) {
			return info, nil
		}
	}
	return nil, fmt.Errorf("refusing to change unmanaged agent path %s", target)
}

func adoptLegacyDirectory(target string) bool {
	parts := strings.Split(target, "/")
	if len(parts) < 5 {
		return false
	}
	if (parts[0] != ".claude" && parts[0] != ".codex") || parts[1] != "plugins" || parts[2] != "cache" || parts[3] == "" {
		return false
	}
	if name := localMarketplaceName(); name != "" {
		return parts[3] == name
	}
	return true
}

func (change targetChange) apply(home string) error {
	path := filepath.Join(home, filepath.FromSlash(change.target))
	info, err := change.inspect(home, nil)
	if err != nil {
		return err
	}
	if change.destination == "" {
		if info == nil {
			return nil
		}
		return os.Remove(path)
	}
	if info == nil {
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			return err
		}
		if link, err := os.Readlink(path); err == nil && link == change.destination {
			return nil
		}
		return os.Symlink(change.destination, path)
	}
	temporary := path + ".wepwawet-linking"
	if err := os.Symlink(change.destination, temporary); err != nil {
		if link, readErr := os.Readlink(temporary); readErr != nil || link != change.destination {
			return err
		}
	}
	if info.IsDir() {
		backup := path + ".wepwawet-adopting"
		if _, err := os.Lstat(backup); err == nil {
			os.Remove(temporary)
			return fmt.Errorf("stale agent adoption path %s requires inspection", backup)
		} else if !errors.Is(err, os.ErrNotExist) {
			os.Remove(temporary)
			return err
		}
		if err := os.Rename(path, backup); err != nil {
			os.Remove(temporary)
			return err
		}
		if err := os.Rename(temporary, path); err != nil {
			_ = os.Rename(backup, path)
			os.Remove(temporary)
			return err
		}
		return os.RemoveAll(backup)
	}
	if err := os.Rename(temporary, path); err != nil {
		os.Remove(temporary)
		return err
	}
	return nil
}

type codexMarketplaceList struct {
	Marketplaces []struct {
		Name string `json:"name"`
		Root string `json:"root"`
	} `json:"marketplaces"`
}

type codexPluginList struct {
	Installed []struct {
		Name            string `json:"name"`
		MarketplaceName string `json:"marketplaceName"`
		Version         string `json:"version"`
		Installed       bool   `json:"installed"`
		Enabled         bool   `json:"enabled"`
		Source          struct {
			Path string `json:"path"`
		} `json:"source"`
		MarketplaceSource struct {
			Source string `json:"source"`
		} `json:"marketplaceSource"`
	} `json:"installed"`
}

func runCodexPlugin(home string, args ...string) ([]byte, error) {
	binary, err := codexExecutable(home)
	if err != nil {
		return nil, err
	}
	command := exec.Command(binary, args...)
	environment := make([]string, 0, len(os.Environ())+1)
	for _, entry := range os.Environ() {
		if !strings.HasPrefix(entry, "CODEX_HOME=") {
			environment = append(environment, entry)
		}
	}
	environment = append(environment, "CODEX_HOME="+filepath.Join(home, ".codex"))
	command.Env = environment
	var output, diagnostics bytes.Buffer
	command.Stdout = &output
	command.Stderr = &diagnostics
	err = command.Run()
	if err != nil {
		return output.Bytes(), fmt.Errorf("Codex %s failed: %w: %s", strings.Join(args, " "), err, strings.TrimSpace(diagnostics.String()))
	}
	return output.Bytes(), nil
}

func codexExecutable(home string) (string, error) {
	if path, err := exec.LookPath("codex"); err == nil {
		return path, nil
	}
	for _, path := range []string{
		filepath.Join(home, ".local", "bin", "codex"),
		"/Applications/ChatGPT.app/Contents/Resources/codex",
		"/Applications/Codex.app/Contents/Resources/codex",
	} {
		if info, err := os.Stat(path); err == nil && info.Mode().IsRegular() && info.Mode().Perm()&0o111 != 0 {
			return path, nil
		}
	}
	return "", operationfailure.ErrCodexInstallerUnavailable
}

// codexLocalMarketplace returns the registered local marketplace root, or "".
func codexLocalMarketplace(home, name string) (string, error) {
	if name == "" {
		return "", nil
	}
	body, err := runCodexPlugin(home, "plugin", "marketplace", "list", "--json")
	if err != nil {
		return "", err
	}
	var listed codexMarketplaceList
	if err := json.Unmarshal(body, &listed); err != nil {
		return "", fmt.Errorf("Codex marketplace list: %w", err)
	}
	for _, candidate := range listed.Marketplaces {
		if candidate.Name == name {
			return candidate.Root, nil
		}
	}
	return "", nil
}

// retireCodex applies when a bundle declares no Codex plugins and maps nothing
// into the platform-owned local marketplace cache.
func retireCodex(home string, manifest Manifest) bool {
	name := localMarketplaceName()
	if name == "" || manifest.Codex != nil {
		return false
	}
	prefix := codexLocalCachePath(name) + "/"
	for _, managed := range appendTargets(manifest) {
		if strings.HasPrefix(managed.Target, prefix) {
			return false
		}
	}
	_, err := os.Lstat(filepath.Join(home, ".codex"))
	return !errors.Is(err, os.ErrNotExist)
}

// codexLocalConfig reads what config.toml still declares for the local
// marketplace. Codex keeps marketplaces and installed plugins there even when
// the marketplace root is gone and its own list commands fail.
func codexLocalConfig(home, name string) (marketplace bool, plugins []string, err error) {
	if name == "" {
		return false, nil, nil
	}
	if err := rejectSymlinkPath(home, ".codex/config.toml"); err != nil {
		return false, nil, err
	}
	path := filepath.Join(home, ".codex", "config.toml")
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil, nil
	}
	if err != nil {
		return false, nil, err
	}
	if !info.Mode().IsRegular() {
		return false, nil, fmt.Errorf("refusing to read non-regular Codex config %s", path)
	}
	body, err := os.ReadFile(path)
	if err != nil {
		return false, nil, err
	}
	var parsed struct {
		Marketplaces map[string]any `toml:"marketplaces"`
		Plugins      map[string]any `toml:"plugins"`
	}
	if _, err := toml.Decode(string(body), &parsed); err != nil {
		return false, nil, fmt.Errorf("Codex config %s: %w", path, err)
	}
	_, marketplace = parsed.Marketplaces[name]
	suffix := "@" + name
	for id := range parsed.Plugins {
		if strings.HasSuffix(id, suffix) {
			plugins = append(plugins, id)
		}
	}
	slices.Sort(plugins)
	return marketplace, plugins, nil
}

// Removing only the marketplace leaves installed entries in config.toml and
// their caches behind, so installed plugins go first. A pruned marketplace
// root breaks Codex's list commands but not its remove commands.
func removeCodexMarketplace(home string) error {
	name := localMarketplaceName()
	if name == "" {
		return nil
	}
	cachePath := codexLocalCachePath(name)
	if err := rejectSymlinkPath(home, cachePath); err != nil {
		return err
	}
	configured, plugins, err := codexLocalConfig(home, name)
	if err != nil {
		return err
	}
	if _, err := codexExecutable(home); err != nil && (configured || len(plugins) > 0) {
		return err // Only Codex can retire what its config still declares.
	} else if err == nil {
		if body, err := runCodexPlugin(home, "plugin", "list", "--marketplace", name, "--json"); err == nil {
			var listed codexPluginList
			if err := json.Unmarshal(body, &listed); err != nil {
				return fmt.Errorf("Codex plugin list: %w", err)
			}
			for _, plugin := range listed.Installed {
				if plugin.Installed {
					plugins = append(plugins, plugin.Name+"@"+name)
				}
			}
		}
		slices.Sort(plugins)
		for _, id := range slices.Compact(plugins) {
			if _, err := runCodexPlugin(home, "plugin", "remove", id, "--json"); err != nil {
				return err
			}
		}
		current, err := codexLocalMarketplace(home, name)
		if err != nil && !configured {
			return err
		}
		if configured || current != "" {
			if _, err := runCodexPlugin(home, "plugin", "marketplace", "remove", name, "--json"); err != nil {
				return err
			}
		}
	}
	return os.RemoveAll(filepath.Join(home, filepath.FromSlash(cachePath)))
}

func syncCodexPlugins(home, revision string, manifest Manifest) error {
	if retireCodex(home, manifest) {
		return removeCodexMarketplace(home)
	}
	if manifest.Codex == nil {
		return nil
	}
	name := marketplaceForManifest(manifest, revision)
	if name == "" {
		return errors.New("Codex local marketplace name is not configured")
	}
	if err := os.MkdirAll(filepath.Join(home, ".codex"), 0o700); err != nil {
		return err
	}
	marketplace := filepath.Join(revision, filepath.FromSlash(manifest.Codex.Source))
	current, err := codexLocalMarketplace(home, name)
	if err != nil {
		return err
	}
	if current != "" && filepath.Clean(current) != filepath.Clean(marketplace) {
		if _, err := runCodexPlugin(home, "plugin", "remove", "agent-memory@"+name, "--json"); err != nil {
			return err
		}
		if _, err := runCodexPlugin(home, "plugin", "marketplace", "remove", name, "--json"); err != nil {
			return err
		}
		current = ""
	}
	if current == "" {
		if _, err := runCodexPlugin(home, "plugin", "marketplace", "add", marketplace, "--json"); err != nil {
			return err
		}
	}
	for _, plugin := range manifest.Codex.Plugins {
		if _, err := runCodexPlugin(home, "plugin", "add", plugin.Name+"@"+name, "--json"); err != nil {
			return err
		}
	}
	return nil
}

func validateCodexPlugins(home, revision string, manifest Manifest) error {
	if retireCodex(home, manifest) {
		name := localMarketplaceName()
		if _, err := os.Lstat(filepath.Join(home, filepath.FromSlash(codexLocalCachePath(name)))); !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("Codex %s plugin cache is still present", name)
		}
		configured, plugins, err := codexLocalConfig(home, name)
		if err != nil {
			return err
		}
		if configured || len(plugins) > 0 {
			return fmt.Errorf("Codex config still declares %s", name)
		}
		if _, err := codexExecutable(home); err != nil {
			return nil
		}
		current, err := codexLocalMarketplace(home, name)
		if err != nil {
			return err
		}
		if current != "" {
			return fmt.Errorf("Codex marketplace %s is still registered", name)
		}
		return nil
	}
	if manifest.Codex == nil {
		return nil
	}
	name := marketplaceForManifest(manifest, revision)
	if name == "" {
		return errors.New("Codex local marketplace name is not configured")
	}
	marketplace := filepath.Join(revision, filepath.FromSlash(manifest.Codex.Source))
	body, err := runCodexPlugin(home, "plugin", "list", "--marketplace", name, "--json")
	if err != nil {
		return err
	}
	var listed codexPluginList
	if err := json.Unmarshal(body, &listed); err != nil {
		return fmt.Errorf("Codex plugin list: %w", err)
	}
	installed := make(map[string]struct {
		Version, Source, Marketplace string
	})
	for _, plugin := range listed.Installed {
		if !plugin.Installed || !plugin.Enabled || plugin.MarketplaceName != name {
			return fmt.Errorf("Codex plugin %s is not installed and enabled", plugin.Name)
		}
		if _, repeated := installed[plugin.Name]; repeated {
			return fmt.Errorf("Codex plugin %s is repeated", plugin.Name)
		}
		installed[plugin.Name] = struct {
			Version, Source, Marketplace string
		}{plugin.Version, plugin.Source.Path, plugin.MarketplaceSource.Source}
	}
	if len(installed) != len(manifest.Codex.Plugins) {
		return errors.New("Codex installed plugin set differs from the bundle")
	}
	for _, plugin := range manifest.Codex.Plugins {
		state, ok := installed[plugin.Name]
		source := filepath.Join(marketplace, plugin.Name)
		if !ok || state.Version != plugin.Version || filepath.Clean(state.Source) != filepath.Clean(source) ||
			filepath.Clean(state.Marketplace) != filepath.Clean(marketplace) {
			return fmt.Errorf("Codex plugin %s does not select the bundle marketplace", plugin.Name)
		}
		cache := filepath.Join(home, plugin.cachePath(name))
		info, err := os.Lstat(cache)
		if err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("Codex plugin %s cache is not an installed directory", plugin.Name)
		}
		want, err := treeDigest(source)
		if err != nil {
			return err
		}
		got, err := treeDigest(cache)
		if err != nil {
			return err
		}
		if got != want {
			return fmt.Errorf("Codex plugin %s cache differs from the bundle", plugin.Name)
		}
	}
	if _, err := os.Lstat(filepath.Join(home, ".codex", "plugins", "cache", name, "agent-memory")); !errors.Is(err, os.ErrNotExist) {
		return errors.New("Codex agent-memory cache is still present")
	}
	return nil
}

type claudePlugin struct {
	Marketplace string
	Name        string
	Version     string
	Target      string
}

func claudePlugins(manifest Manifest) []claudePlugin {
	configured := localMarketplaceName()
	var plugins []claudePlugin
	for _, managed := range manifest.ManagedLinks {
		parts := strings.Split(managed.Target, "/")
		if len(parts) == 6 && parts[0] == ".claude" && parts[1] == "plugins" &&
			parts[2] == "cache" && parts[3] != "" && (configured == "" || parts[3] == configured) {
			plugins = append(plugins, claudePlugin{Marketplace: parts[3], Name: parts[4], Version: parts[5], Target: managed.Target})
		}
	}
	return plugins
}

// Register the stable selector path after activation, so Claude sees the same
// bundle as its installed plugin links without fetching a remote marketplace.
func syncClaudeMarketplace(home, root string, manifest Manifest) error {
	if len(claudePlugins(manifest)) == 0 {
		return nil // Retired before selection by syncClaudeRegistry.
	}
	if validateClaudeMarketplace(home, root, manifest) == nil {
		return nil
	}
	return runClaudePlugin(home, "plugin", "marketplace", "add", filepath.Join(root, "active", "payload", "plugins"))
}

func validateClaudeMarketplace(home, root string, manifest Manifest) error {
	plugins := claudePlugins(manifest)
	if len(plugins) == 0 {
		return validateNoClaudeMarketplace(home)
	}
	name := plugins[0].Marketplace
	type marketplaceSource struct {
		Source string `json:"source"`
		Path   string `json:"path"`
	}
	var marketplaces map[string]struct {
		Source          marketplaceSource `json:"source"`
		InstallLocation string            `json:"installLocation"`
	}
	body, err := os.ReadFile(filepath.Join(home, ".claude", "plugins", "known_marketplaces.json"))
	if err != nil || json.Unmarshal(body, &marketplaces) != nil {
		return errors.New("Claude marketplace registry is not readable")
	}
	marketplace := marketplaces[name]
	want := filepath.Join(root, "active", "payload", "plugins")
	var settings struct {
		ExtraKnownMarketplaces map[string]struct {
			Source marketplaceSource `json:"source"`
		} `json:"extraKnownMarketplaces"`
	}
	body, err = os.ReadFile(filepath.Join(home, ".claude", "settings.json"))
	if err != nil || json.Unmarshal(body, &settings) != nil {
		return errors.New("Claude marketplace settings are not readable")
	}
	declared := settings.ExtraKnownMarketplaces[name].Source
	if declared.Source != "directory" || declared.Path != want {
		return fmt.Errorf("Claude settings marketplace %s does not select active bundle content", name)
	}
	if marketplace.Source.Source != "directory" || marketplace.Source.Path != want || marketplace.InstallLocation != want {
		return fmt.Errorf("Claude marketplace %s does not select active bundle content", name)
	}
	return nil
}

// preflightRetirements validates Codex and Claude retirement prerequisites
// before Activate deletes any managed links or mutates harness state, so an
// unmanaged file or missing CLI never leaves a host half-migrated.
func preflightRetirements(home, root string, manifest Manifest) error {
	if retireCodex(home, manifest) {
		name := localMarketplaceName()
		if err := rejectSymlinkPath(home, codexLocalCachePath(name)); err != nil {
			return err
		}
		configured, plugins, err := codexLocalConfig(home, name)
		if err != nil {
			return err
		}
		if _, err := codexExecutable(home); err != nil && (configured || len(plugins) > 0) {
			return err
		}
	}
	if len(claudePlugins(manifest)) == 0 && localMarketplaceName() != "" {
		if err := inspectClaudeCacheRetirement(home, root); err != nil {
			return err
		}
		for _, relative := range []string{
			".claude/plugins/installed_plugins.json",
			".claude/plugins/known_marketplaces.json",
			".claude/settings.json",
		} {
			if _, _, err := readEditableJSONObject(home, relative); err != nil {
				return err
			}
		}
	}
	return nil
}

func managedClaudePluginLink(root, link string) bool {
	if !filepath.IsAbs(link) || filepath.Clean(link) != link {
		return false
	}
	pluginsRoot := filepath.Join(root, "active", "payload", "plugins")
	relative, err := filepath.Rel(pluginsRoot, link)
	return err == nil && filepath.IsLocal(relative) && relative != "."
}

func inspectClaudeCacheRetirement(home, root string) error {
	name := localMarketplaceName()
	if name == "" {
		return nil
	}
	cachePath := claudeLocalCachePath(name)
	if err := rejectSymlinkPath(home, cachePath); err != nil {
		return err
	}
	return walkClaudeCacheRetirement(filepath.Join(home, filepath.FromSlash(cachePath)), root, false)
}

func walkClaudeCacheRetirement(dir, root string, remove bool) error {
	info, err := os.Lstat(dir)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if info.Mode()&os.ModeSymlink != 0 {
		link, err := os.Readlink(dir)
		if err != nil {
			return err
		}
		if !managedClaudePluginLink(root, link) {
			return fmt.Errorf("refusing to remove unmanaged agent path %s", dir)
		}
		if remove {
			return os.Remove(dir)
		}
		return nil
	}
	if !info.IsDir() {
		return fmt.Errorf("refusing to remove unmanaged agent path %s", dir)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	for _, entry := range entries {
		if err := walkClaudeCacheRetirement(filepath.Join(dir, entry.Name()), root, remove); err != nil {
			return err
		}
	}
	if remove {
		return os.Remove(dir)
	}
	return nil
}

// Drop the platform-owned marketplace once a bundle declares no Claude plugins.
// Stale version symlinks pointing into this installation's active plugins
// directory are cleared alongside empty directories; unmanaged files or foreign
// symlinks stop activation.
func retireClaudePlugins(home, root string) error {
	name := localMarketplaceName()
	if name == "" {
		return nil
	}
	cachePath := claudeLocalCachePath(name)
	if err := rejectSymlinkPath(home, cachePath); err != nil {
		return err
	}
	if err := walkClaudeCacheRetirement(filepath.Join(home, filepath.FromSlash(cachePath)), root, true); err != nil {
		return err
	}
	if err := editJSONObject(home, ".claude/plugins/installed_plugins.json", func(registry map[string]any) bool {
		return deleteLocalPlugins(registry, "plugins", name)
	}); err != nil {
		return err
	}
	if err := editJSONObject(home, ".claude/plugins/known_marketplaces.json", func(marketplaces map[string]any) bool {
		_, present := marketplaces[name]
		delete(marketplaces, name)
		return present
	}); err != nil {
		return err
	}
	return editJSONObject(home, ".claude/settings.json", func(settings map[string]any) bool {
		changed := deleteLocalPlugins(settings, "enabledPlugins", name)
		if marketplaces, ok := settings["extraKnownMarketplaces"].(map[string]any); ok {
			if _, present := marketplaces[name]; present {
				delete(marketplaces, name)
				changed = true
			}
		}
		return changed
	})
}

func validateNoClaudeMarketplace(home string) error {
	name := localMarketplaceName()
	if name == "" {
		return nil
	}
	var marketplaces map[string]json.RawMessage
	if err := readJSONIfPresent(filepath.Join(home, ".claude", "plugins", "known_marketplaces.json"), &marketplaces); err != nil {
		return err
	}
	if _, present := marketplaces[name]; present {
		return fmt.Errorf("Claude marketplace %s is still registered", name)
	}
	var settings struct {
		ExtraKnownMarketplaces map[string]json.RawMessage `json:"extraKnownMarketplaces"`
		EnabledPlugins         map[string]json.RawMessage `json:"enabledPlugins"`
	}
	if err := readJSONIfPresent(filepath.Join(home, ".claude", "settings.json"), &settings); err != nil {
		return err
	}
	if _, present := settings.ExtraKnownMarketplaces[name]; present || hasLocalPlugin(settings.EnabledPlugins, name) {
		return fmt.Errorf("Claude settings still declare %s", name)
	}
	if _, err := os.Lstat(filepath.Join(home, ".claude", "plugins", "cache", name)); !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("Claude %s plugin cache is still present", name)
	}
	return nil
}

func hasLocalPlugin(plugins map[string]json.RawMessage, name string) bool {
	if name == "" {
		return false
	}
	suffix := "@" + name
	for id := range plugins {
		if strings.HasSuffix(id, suffix) {
			return true
		}
	}
	return false
}

// deleteLocalPlugins removes local marketplace plugin ids from object[key].
func deleteLocalPlugins(object map[string]any, key, name string) bool {
	if name == "" {
		return false
	}
	plugins, _ := object[key].(map[string]any)
	changed := false
	suffix := "@" + name
	for id := range plugins {
		if strings.HasSuffix(id, suffix) {
			delete(plugins, id)
			changed = true
		}
	}
	return changed
}

func runClaudePlugin(home string, args ...string) error {
	binary, err := exec.LookPath("claude")
	if err != nil {
		binary = filepath.Join(home, ".local", "bin", "claude")
	}
	command := exec.Command(binary, args...)
	command.Dir = home
	for _, entry := range os.Environ() {
		if !strings.HasPrefix(entry, "CLAUDE_CONFIG_DIR=") {
			command.Env = append(command.Env, entry)
		}
	}
	command.Env = append(command.Env, "CLAUDE_CONFIG_DIR="+filepath.Join(home, ".claude"))
	if output, err := command.CombinedOutput(); err != nil {
		return fmt.Errorf("Claude %s failed: %w: %s", strings.Join(args, " "), err, strings.TrimSpace(string(output)))
	}
	return nil
}

func syncClaudeRegistry(home, root string, recorded receipt) error {
	plugins := claudePlugins(recorded.Manifest)
	if len(plugins) == 0 {
		return retireClaudePlugins(home, root)
	}
	path := filepath.Join(home, ".claude", "plugins", "installed_plugins.json")
	registry := map[string]any{"version": float64(2)}
	if body, err := os.ReadFile(path); err == nil {
		if err := json.Unmarshal(body, &registry); err != nil {
			return fmt.Errorf("Claude plugin registry: %w", err)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	entries, ok := registry["plugins"].(map[string]any)
	if !ok {
		if registry["plugins"] != nil {
			return errors.New("Claude plugin registry has an invalid plugins mapping")
		}
		entries = map[string]any{}
		registry["plugins"] = entries
	}
	stamp := time.Now().UTC().Format(time.RFC3339Nano)
	name := plugins[0].Marketplace
	for _, plugin := range plugins {
		entries[plugin.Name+"@"+plugin.Marketplace] = []any{map[string]any{
			"scope": "user", "version": plugin.Version,
			"installPath":  filepath.Join(home, filepath.FromSlash(plugin.Target)),
			"gitCommitSha": recorded.SourceCommit,
			"installedAt":  stamp, "lastUpdated": stamp,
		}}
	}
	delete(entries, "agent-memory@"+name)
	return writeAtomicJSON(path, registry, 0o600)
}

func validateClaudeRegistry(home string, recorded receipt) error {
	plugins := claudePlugins(recorded.Manifest)
	path := filepath.Join(home, ".claude", "plugins", "installed_plugins.json")
	if len(plugins) == 0 {
		name := localMarketplaceName()
		if name == "" {
			return nil
		}
		var registry struct {
			Plugins map[string]json.RawMessage `json:"plugins"`
		}
		if err := readJSONIfPresent(path, &registry); err != nil {
			return err
		}
		if hasLocalPlugin(registry.Plugins, name) {
			return fmt.Errorf("Claude plugin registry still installs %s plugins", name)
		}
		return nil
	}
	name := plugins[0].Marketplace
	var registry struct {
		Plugins map[string][]struct {
			Scope        string `json:"scope"`
			Version      string `json:"version"`
			InstallPath  string `json:"installPath"`
			GitCommitSHA string `json:"gitCommitSha"`
		} `json:"plugins"`
	}
	body, err := os.ReadFile(path)
	if err != nil || json.Unmarshal(body, &registry) != nil {
		return errors.New("Claude plugin registry is not readable")
	}
	if _, present := registry.Plugins["agent-memory@"+name]; present {
		return errors.New("Claude plugin registry still enables agent-memory")
	}
	for _, plugin := range plugins {
		entries := registry.Plugins[plugin.Name+"@"+plugin.Marketplace]
		want := filepath.Join(home, filepath.FromSlash(plugin.Target))
		if len(entries) != 1 || entries[0].Scope != "user" ||
			entries[0].Version != plugin.Version || entries[0].InstallPath != want ||
			entries[0].GitCommitSHA != recorded.SourceCommit {
			return fmt.Errorf("Claude plugin %s does not select active bundle content", plugin.Name)
		}
	}
	enabled, err := claudeEnabledPlugins(home)
	if err != nil {
		return err
	}
	for _, plugin := range plugins {
		if !enabled[plugin.Name+"@"+plugin.Marketplace] {
			return fmt.Errorf("Claude plugin %s is installed but disabled", plugin.Name)
		}
	}
	return nil
}

func claudeEnabledPlugins(home string) (map[string]bool, error) {
	var settings struct {
		EnabledPlugins map[string]bool `json:"enabledPlugins"`
	}
	body, err := os.ReadFile(filepath.Join(home, ".claude", "settings.json"))
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("Claude settings: %w", err)
	}
	if err := json.Unmarshal(body, &settings); err != nil {
		return nil, fmt.Errorf("Claude settings: %w", err)
	}
	return settings.EnabledPlugins, nil
}

// Let Claude merge its own settings, preserving the owner's unrelated keys.
// This runs after selection so newly installed plugin paths already resolve.
func enableClaudePlugins(home string, manifest Manifest) error {
	plugins := claudePlugins(manifest)
	if len(plugins) == 0 {
		return nil
	}
	enabled, err := claudeEnabledPlugins(home)
	if err != nil {
		return err
	}
	for _, plugin := range plugins {
		id := plugin.Name + "@" + plugin.Marketplace
		if enabled[id] {
			continue
		}
		if err := runClaudePlugin(home, "plugin", "enable", id, "--scope", "user"); err != nil {
			return err
		}
	}
	return nil
}

func localPullOwned(home string) bool {
	markers, _ := filepath.Glob(filepath.Join(home, ".local", "state", "agent-substrate", "targets", "*.json"))
	for _, path := range markers {
		var marker struct {
			Repo       string `json:"repo"`
			Controller string `json:"controller"`
		}
		body, err := os.ReadFile(path)
		if err == nil && json.Unmarshal(body, &marker) == nil &&
			marker.Repo == "agent-substrate" && marker.Controller == "local-pull" {
			return true
		}
	}
	return false
}

func legacySymlink(path, link, home string) bool {
	if !filepath.IsAbs(link) {
		link = filepath.Join(filepath.Dir(path), link)
	}
	relative, err := filepath.Rel(filepath.Join(home, ".local", "share", "agent-substrate"), link)
	return err == nil && filepath.IsLocal(relative)
}

func selectRevision(root, version string) error {
	revision := filepath.Join(root, "revisions", version)
	if _, err := readReceipt(revision); err != nil {
		return err
	}
	if err := os.MkdirAll(root, 0o700); err != nil {
		return err
	}
	active := filepath.Join(root, "active")
	if info, err := os.Lstat(active); err == nil && info.Mode()&os.ModeSymlink == 0 {
		return fmt.Errorf("refusing to replace non-symlink agent selector %s", active)
	}
	temporary := active + ".selecting"
	_ = os.Remove(temporary)
	if err := os.Symlink(filepath.Join("revisions", version), temporary); err != nil {
		return err
	}
	if err := os.Rename(temporary, active); err != nil {
		os.Remove(temporary)
		return err
	}
	return nil
}

func activeRevision(root string) (string, error) {
	link, err := os.Readlink(filepath.Join(root, "active"))
	if err != nil {
		return "", err
	}
	version := filepath.Base(link)
	if !safeElement(version) || link != filepath.Join("revisions", version) {
		return "", errors.New("agent selector escapes its revisions root")
	}
	return filepath.Join(root, link), nil
}

func Observe(home, root string) (State, error) {
	revision, err := activeRevision(root)
	if err != nil {
		return State{}, err
	}
	recorded, err := readReceipt(revision)
	if err != nil {
		return State{}, err
	}
	if recorded.BindingDigest != BindingDigest() {
		return State{}, errors.New("agent binding readback differs from the supported binding contract")
	}
	if err := validateInstalledRevision(revision, recorded); err != nil {
		return State{}, err
	}
	if err := validateClaudeMarketplace(home, root, recorded.Manifest); err != nil {
		return State{}, err
	}
	if err := validateClaudeRegistry(home, recorded); err != nil {
		return State{}, err
	}
	if err := validateCodexPlugins(home, revision, recorded.Manifest); err != nil {
		return State{}, err
	}
	for _, managed := range appendTargets(recorded.Manifest) {
		target := filepath.Join(home, filepath.FromSlash(managed.Target))
		want := filepath.Join(root, "active", filepath.FromSlash(managed.Source))
		got, err := os.Readlink(target)
		if err != nil || got != want {
			return State{}, fmt.Errorf("managed agent target %s does not select active content", target)
		}
	}
	for _, absent := range recorded.Manifest.Absent {
		if _, err := os.Lstat(filepath.Join(home, filepath.FromSlash(absent))); !errors.Is(err, os.ErrNotExist) {
			return State{}, fmt.Errorf("obsolete agent path %s is still present", absent)
		}
	}
	return State{Selected: filepath.Base(revision), SourceCommit: recorded.SourceCommit,
		Digest: recorded.Digest, BindingDigest: recorded.BindingDigest}, nil
}

func validateInstalledRevision(revision string, recorded receipt) error {
	if err := validateManifest(revision, recorded.Manifest, Request{
		Configuration: recorded.Manifest.Configuration, SourceCommit: recorded.SourceCommit,
		Surface: recorded.Manifest.Surface, Capabilities: recorded.Manifest.Capabilities,
	}); err != nil {
		return err
	}
	var binding bindingSet
	body, err := os.ReadFile(filepath.Join(revision, ".wepwawet-bindings.json"))
	if err != nil || json.Unmarshal(body, &binding) != nil || binding.Format != BindingFormat ||
		binding.Scope != "subject-scoped" || len(binding.Bindings) != 0 ||
		binding.Digest != recorded.BindingDigest {
		return errors.New("agent binding file does not match the active receipt")
	}
	return nil
}

func treeDigest(root string) (string, error) {
	var names []string
	err := filepath.WalkDir(root, func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if entry.Type().IsRegular() {
			relative, _ := filepath.Rel(root, path)
			names = append(names, filepath.ToSlash(relative))
		}
		return nil
	})
	if err != nil {
		return "", err
	}
	sort.Strings(names)
	hash := sha256.New()
	for _, name := range names {
		body, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(name)))
		if err != nil {
			return "", err
		}
		leaf := sha256.Sum256(body)
		info, err := os.Stat(filepath.Join(root, filepath.FromSlash(name)))
		if err != nil {
			return "", err
		}
		hash.Write([]byte(name))
		hash.Write([]byte{0})
		hash.Write([]byte(fmt.Sprintf("%04o", info.Mode().Perm())))
		hash.Write([]byte{0})
		hash.Write(leaf[:])
	}
	return hex.EncodeToString(hash.Sum(nil)), nil
}

func appendTargets(manifest Manifest) []ManagedLink {
	result := append([]ManagedLink(nil), manifest.ManagedLinks...)
	for _, managed := range manifest.ManagedFiles {
		result = append(result, ManagedLink{Target: managed.Target, Source: managed.Source})
	}
	return result
}

func readReceipt(revision string) (receipt, error) {
	body, err := os.ReadFile(filepath.Join(revision, receiptName))
	if err != nil {
		return receipt{}, err
	}
	var recorded receipt
	if err := json.Unmarshal(body, &recorded); err != nil {
		return receipt{}, err
	}
	return recorded, nil
}

func validateReceipt(recorded receipt, request Request) error {
	if recorded.Version != request.Version || recorded.Digest != request.Digest ||
		recorded.SourceCommit != request.SourceCommit || recorded.BindingDigest != request.BindingDigest ||
		recorded.Manifest.Configuration != request.Configuration ||
		!slices.Equal(recorded.Manifest.Capabilities, request.Capabilities) {
		return errors.New("existing agent revision names different content or bindings")
	}
	return nil
}

func safeRelative(path string) bool {
	clean := filepath.ToSlash(filepath.Clean(path))
	return filepath.IsLocal(path) && clean == path && path != "."
}

func safeSource(path string) bool {
	return safeRelative(path) && strings.HasPrefix(path, "payload/")
}

func safeElement(value string) bool {
	return value != "" && value != "." && value != ".." &&
		!strings.ContainsAny(value, `/\\`) && !strings.HasPrefix(value, ".")
}

func writeJSON(path string, value any, mode fs.FileMode) error {
	body, err := json.Marshal(value)
	if err != nil {
		return err
	}
	return os.WriteFile(path, append(body, '\n'), mode)
}

func readJSONIfPresent(path string, value any) error {
	body, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err == nil {
		err = json.Unmarshal(body, value)
	}
	if err != nil {
		return fmt.Errorf("%s: %w", path, err)
	}
	return nil
}

// rejectSymlinkPath refuses a home-relative path when an existing component is
// a symlink or a parent is not a directory, so cleanup never leaves the home.
func rejectSymlinkPath(home, relative string) error {
	path := home
	parts := strings.Split(relative, "/")
	for i, part := range parts {
		path = filepath.Join(path, part)
		info, err := os.Lstat(path)
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		if err != nil {
			return err
		}
		if info.Mode()&os.ModeSymlink != 0 || i < len(parts)-1 && !info.IsDir() {
			return fmt.Errorf("refusing to follow agent path %s", path)
		}
	}
	return nil
}

func readEditableJSONObject(home, relative string) (map[string]any, fs.FileMode, error) {
	if err := rejectSymlinkPath(home, relative); err != nil {
		return nil, 0, err
	}
	path := filepath.Join(home, filepath.FromSlash(relative))
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, 0, nil
	}
	if err != nil {
		return nil, 0, err
	}
	if !info.Mode().IsRegular() {
		return nil, 0, fmt.Errorf("refusing to edit non-regular file %s", path)
	}
	body, err := os.ReadFile(path)
	if err != nil {
		return nil, 0, err
	}
	var object map[string]any
	decoder := json.NewDecoder(bytes.NewReader(body))
	decoder.UseNumber()
	if err := decoder.Decode(&object); err != nil {
		return nil, 0, fmt.Errorf("%s: %w", path, err)
	}
	if err := decoder.Decode(&struct{}{}); err != io.EOF {
		return nil, 0, fmt.Errorf("%s: trailing data after the JSON object", path)
	}
	return object, info.Mode().Perm(), nil
}

// editJSONObject rewrites an existing regular JSON file holding one object only
// when edit changes it, keeping every unrelated key and number exactly.
func editJSONObject(home, relative string, edit func(map[string]any) bool) error {
	object, mode, err := readEditableJSONObject(home, relative)
	if err != nil || object == nil {
		return err
	}
	if !edit(object) {
		return nil
	}
	path := filepath.Join(home, filepath.FromSlash(relative))
	return writeAtomicJSON(path, object, mode)
}

func writeAtomicJSON(path string, value any, mode fs.FileMode) error {
	body, err := json.Marshal(value)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	file, err := os.CreateTemp(filepath.Dir(path), ".wepwawet-json-")
	if err != nil {
		return err
	}
	temporary := file.Name()
	defer os.Remove(temporary)
	if err := file.Chmod(mode); err != nil {
		file.Close()
		return err
	}
	if _, err := file.Write(append(body, '\n')); err != nil {
		file.Close()
		return err
	}
	if err := file.Close(); err != nil {
		return err
	}
	return os.Rename(temporary, path)
}

// Retain removes inactive agent revisions and interrupted staging directories.
// Desired history remains in the artifact registry; the executor only needs
// the exact revision selected through its active pointer.
func Retain(root, selected string) ([]string, error) {
	revisions := filepath.Join(root, "revisions")
	entries, err := os.ReadDir(revisions)
	if err != nil {
		return nil, err
	}
	var removed []string
	for _, entry := range entries {
		if entry.Name() == selected {
			continue
		}
		if !entry.IsDir() && !strings.HasPrefix(entry.Name(), ".staging-") {
			continue
		}
		if err := os.RemoveAll(filepath.Join(revisions, entry.Name())); err != nil {
			return removed, err
		}
		removed = append(removed, entry.Name())
	}
	sort.Strings(removed)
	return removed, nil
}
