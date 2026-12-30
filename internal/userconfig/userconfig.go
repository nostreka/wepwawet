// Package userconfig builds, validates and selects ordinary user configuration packages.
package userconfig

import (
	"archive/tar"
	"bufio"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
	"time"
)

const (
	Format           = "wepwawet-user-configuration.v1"
	VariantUserLinux = "user-linux"
	VariantUserMacOS = "user-macos"
	manifestName     = "manifest.json"
	receiptName      = ".wepwawet-user-configuration.json"
	ownershipName    = "ownership.json"
	maxManifestSize  = 1 << 20
	maxEntries       = 100_000
	maxUnpackedSize  = int64(1 << 30)
)

type Mapping struct {
	Target string `json:"target"`
	Source string `json:"source"`
	SHA256 string `json:"sha256"`
	Mode   uint32 `json:"mode"`
}

type Manifest struct {
	Format        string    `json:"format"`
	Configuration string    `json:"configuration"`
	SourceCommit  string    `json:"source_commit"`
	Variant       string    `json:"variant"`
	Files         []Mapping `json:"files"`
	Directories   []Mapping `json:"directories"`
}

type Request struct {
	Deployment    string
	Installation  string
	Configuration string
	Variant       string
	Version       string
	Digest        string
	SourceCommit  string
}

type State struct {
	Selected     string
	SourceCommit string
	Digest       string
}

type receipt struct {
	Version      string   `json:"version"`
	Digest       string   `json:"digest"`
	SourceCommit string   `json:"source_commit"`
	Manifest     Manifest `json:"manifest"`
}

type ownership struct {
	Format      string           `json:"format"`
	Targets     []string         `json:"targets"`
	Directories []ownedDirectory `json:"directories,omitempty"`
}

type ownedDirectory struct {
	Path   string `json:"path"`
	Device uint64 `json:"device"`
	Inode  uint64 `json:"inode"`
}

// Variant resolves the architecture-independent stream for a user executor.
func Variant(kind string) (string, error) {
	switch kind {
	case "user/linux":
		return VariantUserLinux, nil
	case "user/macos":
		return VariantUserMacOS, nil
	default:
		return "", fmt.Errorf("user configuration has no variant for %s", kind)
	}
}

func Root(home, deployment, installation string) string {
	return filepath.Join(home, ".local", "share", "wepwawet", "user-configurations",
		deployment+"--"+installation)
}

// BuildManifest computes modes and content digests so publishers do not need
// to implement the canonical directory digest.
func BuildManifest(root, configuration, sourceCommit, variant string, files, directories map[string]string) (Manifest, error) {
	manifest := Manifest{Format: Format, Configuration: configuration, SourceCommit: sourceCommit,
		Variant: variant, Files: []Mapping{}, Directories: []Mapping{}}
	for _, target := range sortedKeys(files) {
		mapping, err := describe(root, target, files[target], false)
		if err != nil {
			return Manifest{}, err
		}
		manifest.Files = append(manifest.Files, mapping)
	}
	for _, target := range sortedKeys(directories) {
		mapping, err := describe(root, target, directories[target], true)
		if err != nil {
			return Manifest{}, err
		}
		manifest.Directories = append(manifest.Directories, mapping)
	}
	if err := Validate(root, manifest); err != nil {
		return Manifest{}, err
	}
	return manifest, nil
}

func describe(root, target, source string, directory bool) (Mapping, error) {
	full := filepath.Join(root, filepath.FromSlash(source))
	info, err := os.Lstat(full)
	if err != nil {
		return Mapping{}, err
	}
	if info.Mode()&fs.ModeSymlink != 0 || info.IsDir() != directory || (!directory && !info.Mode().IsRegular()) {
		return Mapping{}, fmt.Errorf("source %s has the wrong type", source)
	}
	digest, err := fileDigest(full)
	if directory {
		digest, err = treeDigest(full)
	}
	if err != nil {
		return Mapping{}, err
	}
	return Mapping{Target: target, Source: source, SHA256: digest, Mode: uint32(info.Mode().Perm())}, nil
}

// Pack writes a deterministic tar.gz containing the validated manifest and payload.
func Pack(root string, manifest Manifest, destination io.Writer) (err error) {
	if err := Validate(root, manifest); err != nil {
		return err
	}
	for _, reserved := range []string{manifestName, receiptName} {
		if _, err := os.Lstat(filepath.Join(root, reserved)); err == nil {
			return fmt.Errorf("payload path %s is reserved", reserved)
		} else if !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	raw, err := json.MarshalIndent(manifest, "", "  ")
	if err != nil {
		return err
	}
	raw = append(raw, '\n')
	gz := gzip.NewWriter(destination)
	gz.Header.ModTime, gz.Header.OS = time.Unix(0, 0), 255
	tw := tar.NewWriter(gz)
	defer func() {
		if closeErr := tw.Close(); err == nil {
			err = closeErr
		}
		if closeErr := gz.Close(); err == nil {
			err = closeErr
		}
	}()
	if err := writeTarBytes(tw, manifestName, raw, 0o644); err != nil {
		return err
	}
	return filepath.WalkDir(root, func(filePath string, entry fs.DirEntry, walkErr error) error {
		if walkErr != nil || filePath == root {
			return walkErr
		}
		relative, err := filepath.Rel(root, filePath)
		if err != nil {
			return err
		}
		name := filepath.ToSlash(relative)
		info, err := os.Lstat(filePath)
		if err != nil {
			return err
		}
		header, err := tar.FileInfoHeader(info, "")
		if err != nil {
			return err
		}
		header.Name, header.ModTime = name, time.Unix(0, 0)
		header.AccessTime, header.ChangeTime = time.Time{}, time.Time{}
		header.Uid, header.Gid, header.Uname, header.Gname = 0, 0, "", ""
		if err := tw.WriteHeader(header); err != nil || !info.Mode().IsRegular() {
			return err
		}
		file, err := os.Open(filePath)
		if err != nil {
			return err
		}
		_, copyErr := io.Copy(tw, file)
		return errors.Join(copyErr, file.Close())
	})
}

func writeTarBytes(writer *tar.Writer, name string, body []byte, mode int64) error {
	if err := writer.WriteHeader(&tar.Header{Name: name, Typeflag: tar.TypeReg, Mode: mode,
		Size: int64(len(body)), ModTime: time.Unix(0, 0)}); err != nil {
		return err
	}
	_, err := writer.Write(body)
	return err
}

// Inspect validates an entire archive and returns its manifest.
func Inspect(reader io.Reader) (Manifest, error) {
	staging, err := os.MkdirTemp("", "wepwawet-user-configuration-inspect-")
	if err != nil {
		return Manifest{}, err
	}
	defer os.RemoveAll(staging)
	manifest, err := extract(reader, staging)
	if err != nil {
		return Manifest{}, err
	}
	return manifest, Validate(staging, manifest)
}

// Validate proves identity, mappings, modes, digests, and complete payload coverage.
func Validate(root string, manifest Manifest) error {
	if manifest.Format != Format || !safeElement(manifest.Configuration) || len(manifest.SourceCommit) != 40 ||
		(manifest.Variant != VariantUserLinux && manifest.Variant != VariantUserMacOS) {
		return errors.New("user configuration manifest identity is invalid")
	}
	if manifest.SourceCommit != strings.ToLower(manifest.SourceCommit) {
		return errors.New("user configuration source_commit must be lowercase")
	}
	if _, err := hex.DecodeString(manifest.SourceCommit); err != nil {
		return errors.New("user configuration source_commit must be a 40-character hexadecimal SHA")
	}
	if len(manifest.Files)+len(manifest.Directories) == 0 {
		return errors.New("user configuration manifest has no mappings")
	}
	targets, sources := map[string]bool{}, map[string]bool{}
	for _, typed := range []struct {
		mappings  []Mapping
		directory bool
	}{{manifest.Files, false}, {manifest.Directories, true}} {
		for _, mapping := range typed.mappings {
			if !safeRelative(mapping.Target) || !safeSource(mapping.Source) || targets[mapping.Target] || sources[mapping.Source] {
				return errors.New("user configuration contains an unsafe or repeated mapping")
			}
			for target := range targets {
				if below(target, mapping.Target) || below(mapping.Target, target) {
					return errors.New("user configuration contains overlapping targets")
				}
			}
			for source := range sources {
				if below(source, mapping.Source) || below(mapping.Source, source) {
					return errors.New("user configuration contains overlapping sources")
				}
			}
			targets[mapping.Target], sources[mapping.Source] = true, true
			actual, err := describe(root, mapping.Target, mapping.Source, typed.directory)
			if err != nil {
				return fmt.Errorf("mapping %s: %w", mapping.Target, err)
			}
			if mapping.Mode != actual.Mode || mapping.SHA256 != actual.SHA256 || !supportedMode(mapping.Mode, typed.directory) {
				return fmt.Errorf("mapping %s mode or digest does not match its source", mapping.Target)
			}
		}
	}
	return filepath.WalkDir(root, func(filePath string, entry fs.DirEntry, err error) error {
		if err != nil || filePath == root {
			return err
		}
		relative, err := filepath.Rel(root, filePath)
		if err != nil {
			return err
		}
		name := filepath.ToSlash(relative)
		info, err := os.Lstat(filePath)
		if err != nil {
			return err
		}
		if name == manifestName {
			if !info.Mode().IsRegular() || info.Mode().Perm() != 0o644 {
				return errors.New("manifest.json has the wrong type or mode")
			}
			return nil
		}
		if name == receiptName {
			if !info.Mode().IsRegular() || info.Mode().Perm() != 0o600 {
				return errors.New("user configuration receipt has the wrong type or mode")
			}
			return nil
		}
		covered := false
		for source := range sources {
			if name == source || below(name, source) {
				covered = true
				break
			}
			if below(source, name) && info.IsDir() {
				covered = true
			}
		}
		if !covered {
			return fmt.Errorf("payload path %s is not covered by a mapping", name)
		}
		if info.Mode()&fs.ModeSymlink != 0 || (!info.IsDir() && !info.Mode().IsRegular()) ||
			!supportedMode(uint32(info.Mode().Perm()), info.IsDir()) {
			return fmt.Errorf("payload path %s has unsupported type or mode", name)
		}
		return nil
	})
}

func supportedMode(mode uint32, directory bool) bool {
	if directory {
		return mode == 0o700 || mode == 0o755
	}
	return mode == 0o600 || mode == 0o644
}

func extract(reader io.Reader, destination string) (Manifest, error) {
	source := bufio.NewReader(reader)
	gz, err := gzip.NewReader(source)
	if err != nil {
		return Manifest{}, err
	}
	gz.Multistream(false)
	decoded := &io.LimitedReader{R: gz, N: maxUnpackedSize + maxEntries*1024 + 1}
	tw := tar.NewReader(decoded)
	seen := map[string]bool{}
	var manifest Manifest
	found, entries := false, 0
	var unpacked int64
	for {
		header, nextErr := tw.Next()
		if errors.Is(nextErr, io.EOF) {
			break
		}
		if nextErr != nil {
			return Manifest{}, nextErr
		}
		entries++
		if entries > maxEntries || header.Size < 0 || header.Size > maxUnpackedSize-unpacked {
			return Manifest{}, errors.New("user configuration archive exceeds its limits")
		}
		unpacked += header.Size
		name, err := archivePath(header.Name)
		if err != nil || seen[name] {
			return Manifest{}, fmt.Errorf("unsafe or repeated archive path %q", header.Name)
		}
		seen[name] = true
		if name == receiptName {
			return Manifest{}, fmt.Errorf("archive path %s is reserved", name)
		}
		if header.Typeflag != tar.TypeReg && header.Typeflag != tar.TypeDir {
			return Manifest{}, fmt.Errorf("archive path %s is not a regular file or directory", name)
		}
		mode := fs.FileMode(header.Mode).Perm()
		if !supportedMode(uint32(mode), header.Typeflag == tar.TypeDir) {
			return Manifest{}, fmt.Errorf("archive path %s has unsupported mode %04o", name, mode)
		}
		out := filepath.Join(destination, filepath.FromSlash(name))
		if header.Typeflag == tar.TypeDir {
			if err := os.MkdirAll(out, mode); err != nil {
				return Manifest{}, err
			}
			if err := os.Chmod(out, mode); err != nil {
				return Manifest{}, err
			}
			continue
		}
		if name == manifestName && header.Size > maxManifestSize {
			return Manifest{}, errors.New("user configuration manifest is too large")
		}
		if err := os.MkdirAll(filepath.Dir(out), 0o700); err != nil {
			return Manifest{}, err
		}
		file, err := os.OpenFile(out, os.O_CREATE|os.O_EXCL|os.O_WRONLY, mode)
		if err != nil {
			return Manifest{}, err
		}
		var body strings.Builder
		writer := io.Writer(file)
		if name == manifestName {
			writer = io.MultiWriter(file, &body)
		}
		_, copyErr := io.Copy(writer, tw)
		if err := errors.Join(copyErr, file.Chmod(mode), file.Close()); err != nil {
			return Manifest{}, err
		}
		if name == manifestName {
			decoder := json.NewDecoder(strings.NewReader(body.String()))
			decoder.DisallowUnknownFields()
			if err := decoder.Decode(&manifest); err != nil || decoder.Decode(new(any)) != io.EOF {
				return Manifest{}, errors.New("invalid user configuration manifest")
			}
			found = true
		}
	}
	if !found {
		return Manifest{}, errors.New("user configuration archive has no manifest.json")
	}
	if _, err := io.Copy(io.Discard, decoded); err != nil || decoded.N == 0 {
		return Manifest{}, errors.New("user configuration archive exceeds its limits")
	}
	if err := gz.Close(); err != nil {
		return Manifest{}, err
	}
	if _, err := source.Peek(1); !errors.Is(err, io.EOF) {
		return Manifest{}, errors.New("user configuration archive has trailing data")
	}
	return manifest, nil
}

// Activate materializes verified bytes and reconciles owned paths before selection.
func Activate(home string, request Request, open func() (io.ReadCloser, error)) (State, error) {
	if !safeElement(request.Deployment) || !safeElement(request.Installation) || !safeElement(request.Configuration) ||
		!safeElement(request.Version) || (request.Variant != VariantUserLinux && request.Variant != VariantUserMacOS) {
		return State{}, errors.New("user configuration request identity is invalid")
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
	if err := reconcileTargets(home, root, request.Version, recorded.Manifest); err != nil {
		return State{}, err
	}
	state, err := Observe(home, root)
	if err != nil {
		return State{}, fmt.Errorf("user configuration readback: %w", err)
	}
	if state.SourceCommit != request.SourceCommit || state.Digest != request.Digest {
		return State{}, errors.New("user configuration readback differs from the request")
	}
	return state, nil
}

func materialize(revision string, request Request, open func() (io.ReadCloser, error)) error {
	if current, err := readReceipt(revision); err == nil {
		if err := validateReceipt(current, request); err != nil {
			return err
		}
		if err := Validate(revision, current.Manifest); err == nil {
			return nil
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("existing user configuration revision is not owned: %w", err)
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
	manifest, err := extract(io.TeeReader(body, hash), stage)
	if err != nil {
		return err
	}
	if _, err := io.Copy(hash, body); err != nil {
		return err
	}
	received := "sha256:" + hex.EncodeToString(hash.Sum(nil))
	if received != request.Digest {
		return fmt.Errorf("artifact digest mismatch: recorded %s, received %s", request.Digest, received)
	}
	if manifest.Configuration != request.Configuration || manifest.SourceCommit != request.SourceCommit || manifest.Variant != request.Variant {
		return errors.New("user configuration manifest does not match the requested identity")
	}
	if err := Validate(stage, manifest); err != nil {
		return err
	}
	if err := writeJSON(filepath.Join(stage, receiptName), receipt{Version: request.Version,
		Digest: request.Digest, SourceCommit: request.SourceCommit, Manifest: manifest}, 0o600); err != nil {
		return err
	}
	return replaceRevision(stage, revision)
}

func replaceRevision(stage, revision string) error {
	if _, err := os.Lstat(revision); errors.Is(err, os.ErrNotExist) {
		return os.Rename(stage, revision)
	} else if err != nil {
		return err
	}
	backup := revision + ".replacing"
	if _, err := os.Lstat(backup); err == nil {
		return fmt.Errorf("stale user configuration replacement %s requires inspection", backup)
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if err := os.Rename(revision, backup); err != nil {
		return err
	}
	if err := os.Rename(stage, revision); err != nil {
		_ = os.Rename(backup, revision)
		return err
	}
	return os.RemoveAll(backup)
}

func reconcileTargets(home, root, version string, manifest Manifest) (err error) {
	owned, err := readOwnership(root)
	if err != nil {
		return err
	}
	targets := targetSet(owned.Targets)
	// Keep every completed removal, recognized link and newly created parent even
	// when a later step fails. An interrupted, unsaved creation remains unknown.
	defer func() {
		owned.Targets = make([]string, 0, len(targets))
		for target := range targets {
			owned.Targets = append(owned.Targets, target)
		}
		sort.Strings(owned.Targets)
		err = errors.Join(err, writeAtomicJSON(filepath.Join(root, ownershipName), owned, 0o600))
	}()
	current := map[string]bool{}
	for _, mapping := range mappings(manifest) {
		current[mapping.Target] = true
	}
	// A retired directory link must be gone before checking its new descendants.
	for _, name := range owned.Targets {
		if current[name] {
			continue
		}
		target := filepath.Join(home, filepath.FromSlash(name))
		info, checkErr := os.Lstat(target)
		// Absence needs no mutation, including descendants of a file or dangling link.
		if errors.Is(checkErr, os.ErrNotExist) || errors.Is(checkErr, syscall.ENOTDIR) {
			delete(targets, name)
			continue
		}
		if checkErr == nil {
			if info.Mode()&fs.ModeSymlink == 0 || !managedLink(target, root) {
				checkErr = fmt.Errorf("refusing to remove unmanaged retired user configuration path %s", target)
			} else if checkErr = confinedParent(home, root, target); checkErr == nil {
				checkErr = os.Remove(target)
			}
		}
		if checkErr != nil {
			err = errors.Join(err, checkErr)
		} else {
			delete(targets, name)
		}
	}
	err = errors.Join(err, cleanupParents(home, root, current, targets, &owned))
	if err != nil {
		return err
	}
	if err := validateTargets(home, root, manifest); err != nil {
		return err
	}
	if err := selectRevision(root, version); err != nil {
		return err
	}
	for _, mapping := range mappings(manifest) {
		target := filepath.Join(home, filepath.FromSlash(mapping.Target))
		if err := createParents(home, root, target, &owned); err != nil {
			return err
		}
		want := filepath.Join(root, "active", filepath.FromSlash(mapping.Source))
		if got, err := os.Readlink(target); err == nil && linkDestination(target, got) == want {
			targets[mapping.Target] = true
			continue
		}
		if info, err := os.Lstat(target); err == nil {
			if info.Mode()&fs.ModeSymlink == 0 || !managedLink(target, root) {
				return fmt.Errorf("refusing to replace unmanaged user configuration path %s", target)
			}
			if err := os.Remove(target); err != nil {
				return err
			}
		} else if !errors.Is(err, os.ErrNotExist) {
			return err
		}
		// Symlink refuses EEXIST; it must never overwrite a user replacement.
		if err := os.Symlink(want, target); err != nil {
			return err
		}
		targets[mapping.Target] = true
	}
	return nil
}

func validateTargets(home, root string, manifest Manifest) error {
	for _, mapping := range mappings(manifest) {
		target := filepath.Join(home, filepath.FromSlash(mapping.Target))
		if err := confinedParent(home, root, target); err != nil {
			return err
		}
		info, err := os.Lstat(target)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return err
		}
		if info.Mode()&fs.ModeSymlink == 0 || !managedLink(target, root) {
			return fmt.Errorf("refusing to replace unmanaged user configuration path %s", target)
		}
	}
	return nil
}

func createParents(home, root, target string, owned *ownership) error {
	if err := confinedParent(home, root, target); err != nil {
		return err
	}
	var missing []string
	for parent := filepath.Dir(target); ; parent = filepath.Dir(parent) {
		if _, err := os.Lstat(parent); err == nil {
			break
		} else if !errors.Is(err, os.ErrNotExist) {
			return err
		}
		missing = append(missing, parent)
	}
	for i := len(missing) - 1; i >= 0; i-- {
		parent := missing[i]
		if err := confinedParent(home, root, parent); err != nil {
			return err
		}
		if err := os.Mkdir(parent, 0o700); errors.Is(err, os.ErrExist) {
			continue // Created by someone else; never claim it.
		} else if err != nil {
			return err
		}
		info, err := os.Lstat(parent)
		if err != nil {
			return err
		}
		stat, ok := info.Sys().(*syscall.Stat_t)
		if !info.IsDir() || !ok {
			return fmt.Errorf("cannot record created user configuration parent %s", parent)
		}
		relative, err := filepath.Rel(home, parent)
		if err != nil {
			return err
		}
		directory := ownedDirectory{Path: filepath.ToSlash(relative), Device: uint64(stat.Dev), Inode: uint64(stat.Ino)}
		found := false
		for i := range owned.Directories {
			if owned.Directories[i].Path == directory.Path {
				owned.Directories[i], found = directory, true
				break
			}
		}
		if !found {
			owned.Directories = append(owned.Directories, directory)
		}
	}
	return confinedParent(home, root, target)
}

func cleanupParents(home, root string, current, targets map[string]bool, owned *ownership) (err error) {
	sort.Slice(owned.Directories, func(i, j int) bool {
		return strings.Count(owned.Directories[i].Path, "/") > strings.Count(owned.Directories[j].Path, "/")
	})
	kept := make([]ownedDirectory, 0, len(owned.Directories))
	for _, directory := range owned.Directories {
		parent := filepath.Join(home, filepath.FromSlash(directory.Path))
		info, checkErr := os.Lstat(parent)
		if errors.Is(checkErr, os.ErrNotExist) || errors.Is(checkErr, syscall.ENOTDIR) {
			continue
		}
		needed := false
		for _, names := range []map[string]bool{current, targets} {
			for name := range names {
				if below(name, directory.Path) {
					needed = true
					break
				}
			}
		}
		if needed {
			kept = append(kept, directory)
			continue
		}
		if checkErr == nil {
			checkErr = confinedParent(home, root, parent)
		}
		if checkErr == nil {
			stat, ok := info.Sys().(*syscall.Stat_t)
			if !info.IsDir() || !ok || uint64(stat.Dev) != directory.Device || uint64(stat.Ino) != directory.Inode {
				// This directory identity is gone. Its replacement belongs to the user.
				continue
			}
			entries, readErr := os.ReadDir(parent)
			checkErr = readErr
			if checkErr == nil && len(entries) == 0 {
				checkErr = os.Remove(parent)
				if checkErr == nil {
					continue
				}
			}
		}
		err = errors.Join(err, checkErr)
		kept = append(kept, directory)
	}
	owned.Directories = kept
	return err
}

func selectRevision(root, version string) error {
	if err := os.MkdirAll(root, 0o700); err != nil {
		return err
	}
	active := filepath.Join(root, "active")
	if info, err := os.Lstat(active); err == nil && info.Mode()&fs.ModeSymlink == 0 {
		return fmt.Errorf("refusing to replace non-symlink user configuration selector %s", active)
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

// Observe validates selected bytes and every managed target. Any error is
// reported by the executor as an empty observation, which queues drift repair.
func Observe(home, root string) (State, error) {
	link, err := os.Readlink(filepath.Join(root, "active"))
	if err != nil {
		return State{}, err
	}
	revision := filepath.Clean(filepath.Join(root, link))
	if filepath.Dir(revision) != filepath.Join(root, "revisions") {
		return State{}, errors.New("user configuration selector escapes its revisions root")
	}
	recorded, err := readReceipt(revision)
	if err != nil {
		return State{}, err
	}
	if err := Validate(revision, recorded.Manifest); err != nil {
		return State{}, err
	}
	owned, err := readOwnership(root)
	if err != nil {
		return State{}, err
	}
	managed := mappings(recorded.Manifest)
	targets := targetSet(owned.Targets)
	if len(targets) != len(managed) {
		return State{}, errors.New("user configuration ownership differs from the active manifest")
	}
	for _, mapping := range managed {
		target := filepath.Join(home, filepath.FromSlash(mapping.Target))
		if err := confinedParent(home, root, target); err != nil {
			return State{}, err
		}
		want := filepath.Join(root, "active", filepath.FromSlash(mapping.Source))
		got, err := os.Readlink(target)
		if err != nil || linkDestination(target, got) != want || !targets[mapping.Target] {
			return State{}, fmt.Errorf("managed user configuration target %s does not select active content", target)
		}
	}
	return State{Selected: filepath.Base(revision), SourceCommit: recorded.SourceCommit, Digest: recorded.Digest}, nil
}

// Retain removes superseded revisions after a successful selection.
func Retain(root, selected string) ([]string, error) {
	directory := filepath.Join(root, "revisions")
	entries, err := os.ReadDir(directory)
	if err != nil {
		return nil, err
	}
	var removed []string
	for _, entry := range entries {
		if entry.Name() == selected || (!entry.IsDir() && !strings.HasPrefix(entry.Name(), ".staging-")) {
			continue
		}
		if err := os.RemoveAll(filepath.Join(directory, entry.Name())); err != nil {
			return removed, err
		}
		removed = append(removed, entry.Name())
	}
	sort.Strings(removed)
	return removed, nil
}

func mappings(manifest Manifest) []Mapping {
	return append(append([]Mapping(nil), manifest.Files...), manifest.Directories...)
}

func readOwnership(root string) (ownership, error) {
	body, err := os.ReadFile(filepath.Join(root, ownershipName))
	if errors.Is(err, os.ErrNotExist) {
		return ownership{Format: Format}, nil
	}
	if err != nil {
		return ownership{}, err
	}
	var recorded ownership
	if json.Unmarshal(body, &recorded) != nil || recorded.Format != Format {
		return ownership{}, errors.New("user configuration ownership record is invalid")
	}
	targets := map[string]bool{}
	for _, target := range recorded.Targets {
		if !safeRelative(target) || targets[target] {
			return ownership{}, errors.New("user configuration ownership record contains an invalid target")
		}
		targets[target] = true
	}
	directories := map[string]bool{}
	for _, directory := range recorded.Directories {
		if !safeRelative(directory.Path) || directories[directory.Path] || directory.Inode == 0 {
			return ownership{}, errors.New("user configuration ownership record contains an invalid directory")
		}
		directories[directory.Path] = true
	}
	return recorded, nil
}

func targetSet(targets []string) map[string]bool {
	result := make(map[string]bool, len(targets))
	for _, target := range targets {
		result[target] = true
	}
	return result
}

func linkDestination(target, link string) string {
	if !filepath.IsAbs(link) {
		link = filepath.Join(filepath.Dir(target), link)
	}
	return filepath.Clean(link)
}

func managedLink(target, root string) bool {
	link, err := os.Readlink(target)
	if err != nil {
		return false
	}
	// Inspect the link text, not its referent: retired links can be dangling.
	resolved := linkDestination(target, link)
	return resolved == root || strings.HasPrefix(resolved, root+string(os.PathSeparator))
}

func confinedParent(home, root, target string) error {
	homeResolved, err := filepath.EvalSymlinks(home)
	if err != nil {
		return err
	}
	configurations, err := filepath.EvalSymlinks(filepath.Dir(root))
	if err != nil {
		return err
	}
	rootResolved, err := filepath.EvalSymlinks(root)
	if err != nil {
		return err
	}
	for parent := filepath.Dir(target); ; parent = filepath.Dir(parent) {
		_, err := os.Lstat(parent)
		if errors.Is(err, os.ErrNotExist) && parent != home && parent != filepath.Dir(parent) {
			continue
		}
		if err != nil {
			return fmt.Errorf("managed target %s parent: %w", target, err)
		}
		resolved, err := filepath.EvalSymlinks(parent)
		if err != nil {
			return fmt.Errorf("managed target %s parent: %w", target, err)
		}
		relative, err := filepath.Rel(homeResolved, resolved)
		if err != nil || relative == ".." || strings.HasPrefix(relative, ".."+string(os.PathSeparator)) {
			return fmt.Errorf("managed target %s has a parent outside the executor home", target)
		}
		for _, storage := range []string{configurations, rootResolved} {
			if resolved == storage || strings.HasPrefix(resolved, storage+string(os.PathSeparator)) {
				return fmt.Errorf("managed target %s has a parent inside immutable user configuration storage", target)
			}
		}
		info, err := os.Stat(parent)
		if err != nil {
			return fmt.Errorf("managed target %s parent: %w", target, err)
		}
		if !info.IsDir() {
			return fmt.Errorf("managed target %s has a non-directory parent %s", target, parent)
		}
		return nil
	}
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
		recorded.SourceCommit != request.SourceCommit || recorded.Manifest.Configuration != request.Configuration ||
		recorded.Manifest.Variant != request.Variant {
		return errors.New("existing user configuration revision names different content")
	}
	return nil
}

func fileDigest(name string) (string, error) {
	file, err := os.Open(name)
	if err != nil {
		return "", err
	}
	hash := sha256.New()
	_, copyErr := io.Copy(hash, file)
	if err := errors.Join(copyErr, file.Close()); err != nil {
		return "", err
	}
	return "sha256:" + hex.EncodeToString(hash.Sum(nil)), nil
}

func treeDigest(root string) (string, error) {
	var names []string
	if err := filepath.WalkDir(root, func(name string, entry fs.DirEntry, err error) error {
		if err != nil || name == root {
			return err
		}
		relative, err := filepath.Rel(root, name)
		if err != nil {
			return err
		}
		names = append(names, filepath.ToSlash(relative))
		return nil
	}); err != nil {
		return "", err
	}
	sort.Strings(names)
	hash := sha256.New()
	for _, name := range names {
		full := filepath.Join(root, filepath.FromSlash(name))
		info, err := os.Lstat(full)
		if err != nil {
			return "", err
		}
		kind := byte('f')
		leaf := ""
		if info.IsDir() {
			kind = 'd'
		} else {
			leaf, err = fileDigest(full)
			if err != nil {
				return "", err
			}
		}
		fmt.Fprintf(hash, "%s\x00%c\x00%04o\x00%s\x00", name, kind, info.Mode().Perm(), leaf)
	}
	return "sha256:" + hex.EncodeToString(hash.Sum(nil)), nil
}

func archivePath(name string) (string, error) {
	name = strings.TrimSuffix(name, "/")
	if name == "" || strings.Contains(name, `\`) || path.IsAbs(name) || path.Clean(name) != name ||
		name == "." || strings.HasPrefix(name, "../") {
		return "", errors.New("archive path is not confined")
	}
	return name, nil
}

func safeRelative(name string) bool {
	return name != "" && !strings.Contains(name, `\`) && !path.IsAbs(name) && path.Clean(name) == name &&
		name != "." && !strings.HasPrefix(name, "../")
}

func safeSource(name string) bool { return safeRelative(name) && strings.HasPrefix(name, "payload/") }

func safeElement(value string) bool {
	return value != "" && value != "." && value != ".." && !strings.ContainsAny(value, `/\\`) && !strings.HasPrefix(value, ".")
}

func below(name, parent string) bool { return strings.HasPrefix(name, parent+"/") }

func sortedKeys(values map[string]string) []string {
	keys := make([]string, 0, len(values))
	for key := range values {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	return keys
}

func writeJSON(name string, value any, mode fs.FileMode) error {
	body, err := json.Marshal(value)
	if err != nil {
		return err
	}
	return os.WriteFile(name, append(body, '\n'), mode)
}

func writeAtomicJSON(name string, value any, mode fs.FileMode) error {
	body, err := json.Marshal(value)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(name), 0o700); err != nil {
		return err
	}
	file, err := os.CreateTemp(filepath.Dir(name), ".wepwawet-json-")
	if err != nil {
		return err
	}
	temporary := file.Name()
	defer os.Remove(temporary)
	if err := file.Chmod(mode); err != nil {
		file.Close()
		return err
	}
	_, writeErr := file.Write(append(body, '\n'))
	if err := errors.Join(writeErr, file.Close()); err != nil {
		return err
	}
	return os.Rename(temporary, name)
}
