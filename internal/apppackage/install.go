package apppackage

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"syscall"
	"time"
)

var (
	digestPattern = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
	commitPattern = regexp.MustCompile(`^[0-9a-f]{40}$`)
)

const legacyRevisionReceiptName = ".wepwawet-revision.json"

// Revision identifies one exact application package artifact.
type Revision struct {
	Application  string `json:"application"`
	Version      string `json:"version"`
	Digest       string `json:"digest"`
	Platform     string `json:"platform"`
	SourceCommit string `json:"source_commit,omitempty"`
}

type revisionReceipt struct {
	Revision
	Manifest       Manifest `json:"manifest"`
	PayloadDigest  string   `json:"payload_digest"`
	MaterializedAt string   `json:"materialized_at"`
}

// transferAttempts bounds how often one materialization opens its artifact
// stream. Only a stream the network cut short is reopened; an invalid archive
// or a digest mismatch fails on the attempt that found it.
const transferAttempts = 3

// Materialize verifies the complete artifact stream and atomically installs
// its payload as one immutable revision. Each attempt streams into fresh
// staging and must match the whole recorded digest before anything is kept.
func Materialize(root string, revision Revision, open func() (io.ReadCloser, error)) error {
	if err := validateRevision(revision); err != nil {
		return err
	}
	if err := ensureOwnedDirectory(root, true); err != nil {
		return err
	}
	if err := ensureOwnedDirectory(ReleasesDir(root), true); err != nil {
		return err
	}
	for attempt := 1; ; attempt++ {
		interrupted, err := materializeOnce(root, revision, open)
		if err == nil || !interrupted || attempt == transferAttempts {
			return err
		}
	}
}

// materializeOnce reports whether a failure came from the stream being cut
// short, the only failure a fresh transfer can repair.
func materializeOnce(root string, revision Revision, open func() (io.ReadCloser, error)) (bool, error) {
	staging, err := os.MkdirTemp(ReleasesDir(root), "."+revision.Version+".staging-")
	if err != nil {
		return false, err
	}
	defer os.RemoveAll(staging)

	body, err := open()
	if err != nil {
		return false, err
	}
	stream := &artifactStream{Reader: body}
	digest := sha256.New()
	manifest, archiveErr := extract(io.TeeReader(stream, digest), staging)
	_, drainErr := io.Copy(digest, stream)
	closeErr := body.Close()
	interrupted := stream.interrupted
	if archiveErr != nil {
		return interrupted, archiveErr
	}
	if drainErr != nil {
		return interrupted, drainErr
	}
	if closeErr != nil {
		return false, closeErr
	}
	computed := "sha256:" + hex.EncodeToString(digest.Sum(nil))
	if computed != revision.Digest {
		return false, fmt.Errorf("artifact digest mismatch: recorded %s, received %s", revision.Digest, computed)
	}
	if manifest.Application != revision.Application {
		return false, fmt.Errorf("manifest application %q does not match revision application %q", manifest.Application, revision.Application)
	}
	if manifest.Platform != revision.Platform {
		return false, fmt.Errorf("manifest platform %q does not match revision platform %q", manifest.Platform, revision.Platform)
	}
	payloadDigest, err := treeDigest(staging, "")
	if err != nil {
		return false, err
	}

	target := RevisionDir(root, revision.Version)
	if info, err := os.Lstat(target); err == nil {
		if !info.IsDir() || info.Mode()&fs.ModeSymlink != 0 {
			return false, fmt.Errorf("revision path %s is not an owned directory", target)
		}
		receipt, err := readRevisionReceipt(target)
		if err != nil || receipt.Revision != revision || !manifestsEqual(receipt.Manifest, manifest) {
			return false, fmt.Errorf("existing revision %s has no matching application-package receipt", target)
		}
		installedDigest, err := treeDigest(target, revisionReceiptName)
		if err != nil {
			return false, err
		}
		if payloadDigest != receipt.PayloadDigest || payloadDigest != installedDigest {
			return false, fmt.Errorf("existing revision %s no longer matches its verified package", target)
		}
		return false, nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return false, err
	}

	receipt := revisionReceipt{
		Revision: revision, Manifest: manifest,
		PayloadDigest:  payloadDigest,
		MaterializedAt: time.Now().UTC().Format(time.RFC3339Nano),
	}
	if err := writeJSON(filepath.Join(staging, revisionReceiptName), receipt, 0o644); err != nil {
		return false, err
	}
	return false, os.Rename(staging, target)
}

// artifactStream records whether the transport itself cut the stream short,
// which tells an interrupted transfer apart from an archive that is truncated
// at its source. A timeout or cancellation is the caller's bound and never
// counts as an interruption.
type artifactStream struct {
	io.Reader
	interrupted bool
}

func (s *artifactStream) Read(body []byte) (int, error) {
	n, err := s.Reader.Read(body)
	if errors.Is(err, io.ErrUnexpectedEOF) || errors.Is(err, syscall.ECONNRESET) {
		s.interrupted = true
	}
	return n, err
}

func validateRevision(revision Revision) error {
	if !identifierPattern.MatchString(revision.Application) {
		return fmt.Errorf("application %q is not a registry identifier", revision.Application)
	}
	if err := validVersion(revision.Version); err != nil {
		return err
	}
	if !digestPattern.MatchString(revision.Digest) {
		return fmt.Errorf("digest %q is not a canonical SHA-256 digest", revision.Digest)
	}
	if err := validPlatform(revision.Platform); err != nil {
		return err
	}
	if revision.SourceCommit != "" && !commitPattern.MatchString(revision.SourceCommit) {
		return fmt.Errorf("source commit must be a full lowercase hexadecimal SHA")
	}
	return nil
}

func ensureOwnedDirectory(directory string, create bool) error {
	info, err := os.Lstat(directory)
	if errors.Is(err, os.ErrNotExist) && create {
		return os.MkdirAll(directory, 0o755)
	}
	if err != nil {
		return err
	}
	if !info.IsDir() || info.Mode()&fs.ModeSymlink != 0 {
		return fmt.Errorf("installation path %s is not a real directory", directory)
	}
	return nil
}

func readRevisionReceipt(directory string) (revisionReceipt, error) {
	raw, err := os.ReadFile(filepath.Join(directory, revisionReceiptName))
	if err != nil {
		return revisionReceipt{}, err
	}
	var receipt revisionReceipt
	if err := json.Unmarshal(raw, &receipt); err != nil {
		return revisionReceipt{}, err
	}
	if err := validateRevision(receipt.Revision); err != nil {
		return revisionReceipt{}, err
	}
	if err := Validate(receipt.Manifest); err != nil {
		return revisionReceipt{}, err
	}
	if receipt.Application != receipt.Manifest.Application || receipt.Platform != receipt.Manifest.Platform {
		return revisionReceipt{}, fmt.Errorf("revision receipt does not match its manifest")
	}
	if len(receipt.PayloadDigest) != 64 {
		return revisionReceipt{}, fmt.Errorf("revision receipt has invalid payload digest")
	}
	if _, err := hex.DecodeString(receipt.PayloadDigest); err != nil {
		return revisionReceipt{}, fmt.Errorf("revision receipt has invalid payload digest")
	}
	return receipt, nil
}

type legacyRevisionReceipt struct {
	Application string   `json:"application"`
	Version     string   `json:"version"`
	Digest      string   `json:"digest"`
	Adopted     bool     `json:"adopted"`
	Extra       []string `json:"extra,omitempty"`
}

func readLegacyRevisionReceipt(directory, application, version string) (legacyRevisionReceipt, error) {
	raw, err := os.ReadFile(filepath.Join(directory, legacyRevisionReceiptName))
	if err != nil {
		return legacyRevisionReceipt{}, err
	}
	var receipt legacyRevisionReceipt
	if err := json.Unmarshal(raw, &receipt); err != nil {
		return legacyRevisionReceipt{}, err
	}
	if receipt.Application != application || receipt.Version != version || !digestPattern.MatchString(receipt.Digest) {
		return legacyRevisionReceipt{}, fmt.Errorf("legacy revision receipt does not prove %s/%s", application, version)
	}
	return receipt, nil
}

func manifestsEqual(left, right Manifest) bool {
	leftRaw, _ := json.Marshal(left)
	rightRaw, _ := json.Marshal(right)
	return string(leftRaw) == string(rightRaw)
}

func writeJSON(path string, value any, mode fs.FileMode) error {
	body, err := json.MarshalIndent(value, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, append(body, '\n'), mode)
}

func treeDigest(root, excludedBase string) (string, error) {
	digest := sha256.New()
	err := filepath.WalkDir(root, func(filePath string, entry fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		relative, err := filepath.Rel(root, filePath)
		if err != nil || relative == "." {
			return err
		}
		if excludedBase != "" && relative == excludedBase {
			return nil
		}
		info, err := os.Lstat(filePath)
		if err != nil {
			return err
		}
		writeHashString(digest, filepath.ToSlash(relative))
		writeHashString(digest, info.Mode().String())
		switch {
		case info.Mode()&fs.ModeSymlink != 0:
			target, err := os.Readlink(filePath)
			if err != nil {
				return err
			}
			writeHashString(digest, filepath.ToSlash(target))
		case info.Mode().IsRegular():
			writeHashString(digest, fmt.Sprint(info.Size()))
			file, err := os.Open(filePath)
			if err != nil {
				return err
			}
			_, copyErr := io.Copy(digest, file)
			closeErr := file.Close()
			if copyErr != nil {
				return copyErr
			}
			return closeErr
		}
		return nil
	})
	if err != nil {
		return "", err
	}
	return hex.EncodeToString(digest.Sum(nil)), nil
}

func writeHashString(digest hash.Hash, value string) {
	digest.Write([]byte(fmt.Sprintf("%d:", len(value))))
	digest.Write([]byte(value))
}

// ownedRevisions reads inventory receipts; heartbeats never rehash all retained
// application payloads. Destructive callers separately verify current bytes.
func ownedRevisions(root, application string) (map[string]revisionReceipt, map[string]legacyRevisionReceipt, error) {
	owned := map[string]revisionReceipt{}
	legacy := map[string]legacyRevisionReceipt{}
	entries, err := os.ReadDir(ReleasesDir(root))
	if errors.Is(err, os.ErrNotExist) {
		return owned, legacy, nil
	}
	if err != nil {
		return nil, nil, err
	}
	for _, entry := range entries {
		if !entry.IsDir() || strings.HasPrefix(entry.Name(), ".") {
			continue
		}
		directory := RevisionDir(root, entry.Name())
		if receipt, err := readRevisionReceipt(directory); err == nil && receipt.Application == application && receipt.Version == entry.Name() {
			owned[entry.Name()] = receipt
			continue
		}
		if receipt, err := readLegacyRevisionReceipt(directory, application, entry.Name()); err == nil {
			legacy[entry.Name()] = receipt
		}
	}
	return owned, legacy, nil
}

// verifyRevisions removes modified trees from the deletable set. Legacy
// receipts have no payload fingerprint and never authorize deleting material.
func verifyRevisions(root string, revisions map[string]revisionReceipt) ([]string, error) {
	var protected []string
	for version, receipt := range revisions {
		actual, err := treeDigest(RevisionDir(root, version), revisionReceiptName)
		if err != nil {
			return nil, err
		}
		if actual != receipt.PayloadDigest {
			protected = append(protected, version)
			delete(revisions, version)
		}
	}
	sort.Strings(protected)
	return protected, nil
}
