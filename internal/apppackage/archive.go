package apppackage

import (
	"archive/tar"
	"bufio"
	"compress/gzip"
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
	"time"
)

const (
	manifestName        = "manifest.json"
	revisionReceiptName = ".wepwawet-application-package.json"
	maxManifestSize     = 1 << 20
	maxArchiveEntries   = 100_000
	maxUnpackedSize     = int64(8 << 30)
)

// Pack writes a deterministic tar.gz package containing manifest and root's payload.
func Pack(root string, manifest Manifest, destination io.Writer) (err error) {
	if err := Validate(manifest); err != nil {
		return err
	}
	if err := validatePayload(root, manifest); err != nil {
		return err
	}
	rawManifest, err := json.MarshalIndent(manifest, "", "  ")
	if err != nil {
		return err
	}
	rawManifest = append(rawManifest, '\n')

	gz := gzip.NewWriter(destination)
	gz.Header.ModTime = time.Unix(0, 0)
	gz.Header.OS = 255
	tw := tar.NewWriter(gz)
	defer func() {
		if closeErr := tw.Close(); err == nil {
			err = closeErr
		}
		if closeErr := gz.Close(); err == nil {
			err = closeErr
		}
	}()
	if err := writeTarBytes(tw, manifestName, rawManifest, 0o644); err != nil {
		return err
	}
	return filepath.WalkDir(root, func(filePath string, entry fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		relative, err := filepath.Rel(root, filePath)
		if err != nil || relative == "." {
			return err
		}
		name := filepath.ToSlash(relative)
		if err := validPackagePath(name); err != nil {
			return err
		}
		if name == manifestName || name == revisionReceiptName {
			return fmt.Errorf("payload path %q is reserved", name)
		}
		info, err := os.Lstat(filePath)
		if err != nil {
			return err
		}
		link := ""
		if info.Mode()&fs.ModeSymlink != 0 {
			link, err = os.Readlink(filePath)
			if err != nil {
				return err
			}
			if err := validLinkTarget(name, filepath.ToSlash(link)); err != nil {
				return err
			}
		} else if !info.IsDir() && !info.Mode().IsRegular() {
			return fmt.Errorf("payload path %s has unsupported mode %v", name, info.Mode())
		}
		header, err := tar.FileInfoHeader(info, filepath.ToSlash(link))
		if err != nil {
			return err
		}
		header.Name = name
		header.ModTime = time.Unix(0, 0)
		header.AccessTime = time.Time{}
		header.ChangeTime = time.Time{}
		header.Uid, header.Gid = 0, 0
		header.Uname, header.Gname = "", ""
		if err := tw.WriteHeader(header); err != nil {
			return err
		}
		if !info.Mode().IsRegular() {
			return nil
		}
		file, err := os.Open(filePath)
		if err != nil {
			return err
		}
		_, copyErr := io.Copy(tw, file)
		closeErr := file.Close()
		if copyErr != nil {
			return copyErr
		}
		return closeErr
	})
}

func writeTarBytes(writer *tar.Writer, name string, body []byte, mode int64) error {
	if err := writer.WriteHeader(&tar.Header{Name: name, Typeflag: tar.TypeReg, Mode: mode, Size: int64(len(body)), ModTime: time.Unix(0, 0)}); err != nil {
		return err
	}
	_, err := writer.Write(body)
	return err
}

// Inspect validates every archive entry and returns its manifest.
func Inspect(reader io.Reader) (Manifest, error) {
	staging, err := os.MkdirTemp("", "wepwawet-apppackage-inspect-")
	if err != nil {
		return Manifest{}, err
	}
	defer os.RemoveAll(staging)
	return extract(reader, staging)
}

type pendingLink struct {
	name   string
	target string
	mode   fs.FileMode
}

func extract(reader io.Reader, destination string) (Manifest, error) {
	source := bufio.NewReader(reader)
	gz, err := gzip.NewReader(source)
	if err != nil {
		return Manifest{}, err
	}
	gz.Multistream(false)
	// Bound all decompression, including tar metadata and zero padding.
	decoded := &io.LimitedReader{R: gz, N: maxUnpackedSize + maxArchiveEntries*1024 + 1}
	tw := tar.NewReader(decoded)
	seen := map[string]bool{}
	var manifest Manifest
	manifestFound := false
	var links []pendingLink
	entries := 0
	var unpackedSize int64
	for {
		header, nextErr := tw.Next()
		if errors.Is(nextErr, io.EOF) {
			break
		}
		if nextErr != nil {
			return Manifest{}, nextErr
		}
		entries++
		if entries > maxArchiveEntries {
			return Manifest{}, fmt.Errorf("archive exceeds %d entries", maxArchiveEntries)
		}
		if header.Typeflag == tar.TypeReg {
			if header.Size < 0 || header.Size > maxUnpackedSize-unpackedSize {
				return Manifest{}, fmt.Errorf("archive exceeds %d bytes unpacked", maxUnpackedSize)
			}
			unpackedSize += header.Size
		}
		name, err := canonicalArchivePath(header.Name)
		if err != nil {
			return Manifest{}, err
		}
		if seen[name] {
			return Manifest{}, fmt.Errorf("archive path %q appears more than once", name)
		}
		seen[name] = true
		if name == revisionReceiptName {
			return Manifest{}, fmt.Errorf("archive path %q is reserved", name)
		}
		destinationPath := filepath.Join(destination, filepath.FromSlash(name))
		switch header.Typeflag {
		case tar.TypeDir:
			if err := os.MkdirAll(destinationPath, fs.FileMode(header.Mode).Perm()|0o700); err != nil {
				return Manifest{}, err
			}
		case tar.TypeReg:
			if err := os.MkdirAll(filepath.Dir(destinationPath), 0o755); err != nil {
				return Manifest{}, err
			}
			if name == manifestName && header.Size > maxManifestSize {
				return Manifest{}, fmt.Errorf("manifest exceeds %d bytes", maxManifestSize)
			}
			file, err := os.OpenFile(destinationPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, fs.FileMode(header.Mode).Perm())
			if err != nil {
				return Manifest{}, err
			}
			var content io.Writer = file
			var manifestBody strings.Builder
			if name == manifestName {
				content = io.MultiWriter(file, &manifestBody)
			}
			_, copyErr := io.Copy(content, tw)
			closeErr := file.Close()
			if copyErr != nil {
				return Manifest{}, copyErr
			}
			if closeErr != nil {
				return Manifest{}, closeErr
			}
			if name == manifestName {
				decoder := json.NewDecoder(strings.NewReader(manifestBody.String()))
				decoder.DisallowUnknownFields()
				if err := decoder.Decode(&manifest); err != nil {
					return Manifest{}, fmt.Errorf("invalid manifest: %w", err)
				}
				if decoder.Decode(&struct{}{}) != io.EOF {
					return Manifest{}, fmt.Errorf("manifest contains trailing JSON")
				}
				manifestFound = true
			}
		case tar.TypeSymlink:
			if err := validLinkTarget(name, header.Linkname); err != nil {
				return Manifest{}, err
			}
			links = append(links, pendingLink{name: name, target: header.Linkname, mode: fs.FileMode(header.Mode).Perm()})
		default:
			return Manifest{}, fmt.Errorf("archive path %q has unsupported type %q", name, header.Typeflag)
		}
	}
	if !manifestFound {
		return Manifest{}, fmt.Errorf("archive has no %s", manifestName)
	}
	if err := Validate(manifest); err != nil {
		return Manifest{}, err
	}
	if err := validateLinkHierarchy(seen, links); err != nil {
		return Manifest{}, err
	}
	sort.Slice(links, func(i, j int) bool { return links[i].name < links[j].name })
	for _, link := range links {
		linkPath := filepath.Join(destination, filepath.FromSlash(link.name))
		if err := os.MkdirAll(filepath.Dir(linkPath), 0o755); err != nil {
			return Manifest{}, err
		}
		if err := os.Symlink(filepath.FromSlash(link.target), linkPath); err != nil {
			return Manifest{}, err
		}
	}
	if err := validatePayload(destination, manifest); err != nil {
		return Manifest{}, err
	}
	if _, err := io.Copy(zeroWriter{}, decoded); err != nil {
		return Manifest{}, err
	}
	if decoded.N == 0 {
		return Manifest{}, fmt.Errorf("archive exceeds the decompression limit")
	}
	if err := gz.Close(); err != nil {
		return Manifest{}, err
	}
	if _, err := source.Peek(1); !errors.Is(err, io.EOF) {
		if err != nil {
			return Manifest{}, err
		}
		return Manifest{}, fmt.Errorf("archive has trailing compressed data")
	}
	return manifest, nil
}

type zeroWriter struct{}

func (zeroWriter) Write(body []byte) (int, error) {
	for _, value := range body {
		if value != 0 {
			return 0, fmt.Errorf("archive has data after its end marker")
		}
	}
	return len(body), nil
}

func canonicalArchivePath(name string) (string, error) {
	if strings.HasSuffix(name, "/") {
		name = strings.TrimSuffix(name, "/")
	}
	if err := validPackagePath(name); err != nil {
		return "", fmt.Errorf("archive entry: %w", err)
	}
	return name, nil
}

func validLinkTarget(name, target string) error {
	if target == "" || strings.Contains(target, `\`) || path.IsAbs(target) {
		return fmt.Errorf("symlink %q has invalid target %q", name, target)
	}
	resolved := path.Clean(path.Join(path.Dir(name), target))
	if resolved == ".." || strings.HasPrefix(resolved, "../") {
		return fmt.Errorf("symlink %q leaves the package tree", name)
	}
	return nil
}

func validateLinkHierarchy(entries map[string]bool, links []pendingLink) error {
	for _, link := range links {
		prefix := link.name + "/"
		for name := range entries {
			if strings.HasPrefix(name, prefix) {
				return fmt.Errorf("archive path %q is nested below symlink %q", name, link.name)
			}
		}
	}
	return nil
}

func validatePayload(root string, manifest Manifest) error {
	rootInfo, err := os.Stat(root)
	if err != nil {
		return err
	}
	if !rootInfo.IsDir() {
		return fmt.Errorf("payload root %s is not a directory", root)
	}
	err = filepath.WalkDir(root, func(filePath string, entry fs.DirEntry, walkErr error) error {
		if walkErr != nil || filePath == root {
			return walkErr
		}
		relative, err := filepath.Rel(root, filePath)
		if err != nil {
			return err
		}
		name := filepath.ToSlash(relative)
		if err := validPackagePath(name); err != nil {
			return err
		}
		if entry.Type()&fs.ModeSymlink == 0 {
			return nil
		}
		target, err := os.Readlink(filePath)
		if err != nil {
			return err
		}
		return validLinkTarget(name, filepath.ToSlash(target))
	})
	if err != nil {
		return err
	}
	for name, executable := range manifest.Commands {
		if err := requirePayloadExecutable(root, executable); err != nil {
			return fmt.Errorf("command %q: %w", name, err)
		}
	}
	if manifest.Restart != "" {
		if err := requirePayloadExecutable(root, manifest.Restart); err != nil {
			return fmt.Errorf("restart executable: %w", err)
		}
	}
	if manifest.Desktop == nil {
		return nil
	}
	if manifest.Desktop.Executable != "" {
		if err := requirePayloadExecutable(root, manifest.Desktop.Executable); err != nil {
			return fmt.Errorf("desktop executable: %w", err)
		}
	}
	if manifest.Desktop.Bundle != "" {
		info, err := confinedPayloadStat(root, manifest.Desktop.Bundle)
		if err != nil {
			return fmt.Errorf("desktop bundle: %w", err)
		}
		if !info.IsDir() {
			return fmt.Errorf("desktop bundle %q is not a directory", manifest.Desktop.Bundle)
		}
	}
	if manifest.Desktop.Icon != "" {
		info, err := confinedPayloadStat(root, manifest.Desktop.Icon)
		if err != nil {
			return fmt.Errorf("desktop icon: %w", err)
		}
		if !info.Mode().IsRegular() {
			return fmt.Errorf("desktop icon %q is not a regular file", manifest.Desktop.Icon)
		}
	}
	return nil
}

func requirePayloadExecutable(root, name string) error {
	info, err := confinedPayloadStat(root, name)
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() || info.Mode().Perm()&0o111 == 0 {
		return fmt.Errorf("payload path %q is not an executable file", name)
	}
	return nil
}

func confinedPayloadStat(root, name string) (fs.FileInfo, error) {
	rootPath, err := filepath.EvalSymlinks(root)
	if err != nil {
		return nil, err
	}
	candidate := filepath.Join(root, filepath.FromSlash(name))
	resolved, err := filepath.EvalSymlinks(candidate)
	if err != nil {
		return nil, err
	}
	relative, err := filepath.Rel(rootPath, resolved)
	if err != nil || relative == ".." || strings.HasPrefix(relative, ".."+string(os.PathSeparator)) {
		return nil, fmt.Errorf("payload path %q resolves outside the package tree", name)
	}
	return os.Stat(candidate)
}
