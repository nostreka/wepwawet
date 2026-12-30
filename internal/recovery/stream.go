package recovery

import (
	"archive/tar"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/nostreka/wepwawet/internal/target"
)

// The host boundary is a set of named artifact types, each with one
// direction. There is no general file transfer: a type either enters the
// workspace through Receive or leaves it through Send, and the plaintext
// trees - material, identity, sheet inputs - have no type at all. The sheet
// leaves only through the print path, once.
type streamType struct {
	name    string
	receive func(w *Workspace, r io.Reader) (string, error)
	send    func(w *Workspace, out io.Writer) (string, error)
	// tarred reports whether the host side handles a directory (tar stream)
	// rather than a single file.
	tarred bool
}

var streamTypes = []streamType{
	{name: "sealed-set", tarred: true, receive: receiveSealedSet},
	{name: "image-manifest", receive: receiveImageManifest},
	{name: "candidate", tarred: true, send: sendCandidate},
	{name: "sheet", send: sendSheet},
}

// StreamTypeNames lists the named types for usage text.
func StreamTypeNames(direction string) []string {
	var names []string
	for _, typ := range streamTypes {
		if (direction == "import" && typ.receive != nil) || (direction == "export" && typ.send != nil) {
			names = append(names, typ.name)
		}
	}
	return names
}

// StreamTypeTarred reports whether a type crosses as a directory.
func StreamTypeTarred(name string) bool {
	for _, typ := range streamTypes {
		if typ.name == name {
			return typ.tarred
		}
	}
	return false
}

// Receive imports one named artifact into the workspace from r.
func (w *Workspace) Receive(name string, r io.Reader) (string, error) {
	for _, typ := range streamTypes {
		if typ.name == name && typ.receive != nil {
			return typ.receive(w, r)
		}
	}
	return "", fmt.Errorf("%q is not an importable artifact type (%s)", name, strings.Join(StreamTypeNames("import"), ", "))
}

// Send exports one named artifact from the workspace to out. Plaintext types
// do not exist here, so they cannot be named.
func (w *Workspace) Send(name string, out io.Writer) (string, error) {
	for _, typ := range streamTypes {
		if typ.name == name && typ.send != nil {
			return typ.send(w, out)
		}
	}
	return "", fmt.Errorf("%q is not an exportable artifact type (%s); plaintext never crosses the host boundary", name, strings.Join(StreamTypeNames("export"), ", "))
}

func receiveSealedSet(w *Workspace, r io.Reader) (string, error) {
	staging := w.path(dirSealedSet + ".tmp")
	_ = removeAll(staging)
	if err := os.Mkdir(staging, 0o700); err != nil {
		return "", err
	}
	if err := untarFlat(r, staging); err != nil {
		return "", err
	}
	if _, err := target.ReadRootOfTrustSet(staging); err != nil {
		_ = removeAll(staging)
		return "", fmt.Errorf("the imported sealed set is not a complete root-of-trust set: %w", err)
	}
	_ = removeAll(w.path(dirSealedSet))
	if err := os.Rename(staging, w.path(dirSealedSet)); err != nil {
		return "", err
	}
	return w.path(dirSealedSet), nil
}

func receiveImageManifest(w *Workspace, r io.Reader) (string, error) {
	body, err := io.ReadAll(io.LimitReader(r, 1<<20))
	if err != nil {
		return "", err
	}
	var manifest ImageManifest
	if err := json.Unmarshal(body, &manifest); err != nil || manifest.Format != ImageManifestFormat ||
		manifest.Version == "" || manifest.Image == "" || !digestRE.MatchString(manifest.CompressedSHA256) {
		return "", errors.New("not a wepwawet-recovery-image/1 manifest with version, image and compressed_sha256")
	}
	if err := os.WriteFile(w.path(fileImageInfo), body, 0o600); err != nil {
		return "", err
	}
	return w.path(fileImageInfo), nil
}

// sendCandidate streams the candidate directory: the manifest, the candidate
// description and exactly the five envelopes, each proved to be an age file
// matching the manifest. Anything else in the directory refuses the export.
func sendCandidate(w *Workspace, out io.Writer) (string, error) {
	candidate, err := w.LoadCandidate()
	if err != nil {
		return "", err
	}
	dir := w.path(dirCandidate)
	manifest, err := target.ReadRootOfTrustSetWith(dir, []string{fileCandidate})
	if err != nil {
		return "", fmt.Errorf("refusing to export the candidate: %w", err)
	}
	names := []string{fileManifest, fileCandidate}
	for _, item := range manifest.Items {
		path := filepath.Join(dir, item.Name)
		if !isAgeFile(path) {
			return "", fmt.Errorf("refusing to export the candidate: %s is not ciphertext", item.Name)
		}
		names = append(names, item.Name)
	}
	if err := tarFiles(out, dir, names); err != nil {
		return "", err
	}
	return candidate.Generation, nil
}

// sendSheet streams the rendered sheet once and destroys it: the deliberate
// plaintext crossing of the ceremony, never a saved artifact.
func sendSheet(w *Workspace, out io.Writer) (string, error) {
	path := w.path(dirSheet, fileSheetPDF)
	body, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return "", errors.New("no rendered sheet; run `sheet render` first (a sheet prints once)")
		}
		return "", err
	}
	if _, err := out.Write(body); err != nil {
		return "", err
	}
	return path, os.Remove(path)
}

// tarFiles writes named files of one directory as a flat tar stream.
func tarFiles(out io.Writer, dir string, names []string) error {
	tw := tar.NewWriter(out)
	for _, name := range names {
		body, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			return err
		}
		if err := tw.WriteHeader(&tar.Header{Name: name, Mode: 0o600, Size: int64(len(body))}); err != nil {
			return err
		}
		if _, err := tw.Write(body); err != nil {
			return err
		}
	}
	return tw.Close()
}

// TarDirectory streams the regular files of one directory, flat, for the
// host side of an import.
func TarDirectory(out io.Writer, dir string) error {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	var names []string
	for _, entry := range entries {
		if entry.Type().IsRegular() {
			names = append(names, entry.Name())
		}
	}
	return tarFiles(out, dir, names)
}

// untarFlat extracts a flat tar stream of regular files into dir, refusing
// paths, links and anything but plain files.
func untarFlat(r io.Reader, dir string) error {
	tr := tar.NewReader(r)
	for {
		header, err := tr.Next()
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return err
		}
		if header.Typeflag != tar.TypeReg || header.Name != filepath.Base(header.Name) || header.Name == "." || header.Name == ".." {
			return fmt.Errorf("the stream holds a non-file entry %q", header.Name)
		}
		body, err := io.ReadAll(io.LimitReader(tr, 64<<20))
		if err != nil {
			return err
		}
		if err := os.WriteFile(filepath.Join(dir, header.Name), body, 0o600); err != nil {
			return err
		}
	}
}

// UntarFlat is untarFlat for the host side of an export.
func UntarFlat(r io.Reader, dir string) error { return untarFlat(r, dir) }
