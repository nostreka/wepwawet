// Package blob is the narrow content-addressed artifact byte store and its
// transport. The store owns only deduplicated bytes under one root: no stream
// head, no metadata, no credential. Authorization, naming and retention live
// in the central registry on the control plane, which streams bytes through this package's
// client to a target's mTLS listener.
package blob

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

// MarkerFile is the Ansible-installed availability marker inside the blob
// root. Like the bulk-storage marker it proves the backing mount is present,
// so an unmounted path is refused instead of silently filled.
const MarkerFile = ".wepwawet-artifacts"

var digestPattern = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)

// ValidDigest reports whether digest is an exact lowercase sha256 form.
func ValidDigest(digest string) bool { return digestPattern.MatchString(digest) }

// Store is the filesystem CAS: one file per digest, written through a
// same-directory temp file and an atomic rename.
type Store struct {
	root string
}

// NewStore verifies the root and its availability marker.
func NewStore(root string) (*Store, error) {
	info, err := os.Stat(filepath.Join(root, MarkerFile))
	if err != nil || !info.Mode().IsRegular() {
		return nil, fmt.Errorf("artifact storage is unavailable: %s is missing under %s", MarkerFile, root)
	}
	return &Store{root: root}, nil
}

func (s *Store) path(digest string) string {
	sum := strings.TrimPrefix(digest, "sha256:")
	return filepath.Join(s.root, "blobs", sum[:2], sum)
}

// Has reports whether the exact blob is stored.
func (s *Store) Has(digest string) (bool, error) {
	if !ValidDigest(digest) {
		return false, fmt.Errorf("invalid digest %q", digest)
	}
	info, err := os.Stat(s.path(digest))
	if os.IsNotExist(err) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return info.Mode().IsRegular(), nil
}

// Put streams one blob in, verifies the computed SHA-256 against the claimed
// digest and commits it atomically. Existing identical content is kept as is,
// which is the whole of deduplication.
func (s *Store) Put(digest string, body io.Reader) (created bool, err error) {
	if !ValidDigest(digest) {
		return false, fmt.Errorf("invalid digest %q", digest)
	}
	final := s.path(digest)
	if err := os.MkdirAll(filepath.Dir(final), 0o700); err != nil {
		return false, err
	}
	temp, err := os.CreateTemp(filepath.Dir(final), ".upload-*")
	if err != nil {
		return false, err
	}
	defer func() {
		temp.Close()
		os.Remove(temp.Name())
	}()
	hash := sha256.New()
	if _, err := io.Copy(io.MultiWriter(temp, hash), body); err != nil {
		return false, err
	}
	computed := "sha256:" + hex.EncodeToString(hash.Sum(nil))
	if computed != digest {
		return false, fmt.Errorf("%w: body is %s, not %s", ErrDigestMismatch, computed, digest)
	}
	if _, err := os.Stat(final); err == nil {
		return false, nil
	}
	if err := temp.Sync(); err != nil {
		return false, err
	}
	if err := temp.Chmod(0o600); err != nil {
		return false, err
	}
	if err := os.Rename(temp.Name(), final); err != nil {
		return false, err
	}
	return true, nil
}

// ErrDigestMismatch refuses bytes whose computed digest differs from the name
// they were sent under.
var ErrDigestMismatch = fmt.Errorf("digest mismatch")

// Open returns the stored blob and its size.
func (s *Store) Open(digest string) (io.ReadSeekCloser, int64, error) {
	if !ValidDigest(digest) {
		return nil, 0, fmt.Errorf("invalid digest %q", digest)
	}
	file, err := os.Open(s.path(digest))
	if err != nil {
		return nil, 0, err
	}
	info, err := file.Stat()
	if err != nil {
		file.Close()
		return nil, 0, err
	}
	return file, info.Size(), nil
}

// Delete removes one blob. A missing blob is success.
func (s *Store) Delete(digest string) error {
	if !ValidDigest(digest) {
		return fmt.Errorf("invalid digest %q", digest)
	}
	err := os.Remove(s.path(digest))
	if os.IsNotExist(err) {
		return nil
	}
	return err
}
