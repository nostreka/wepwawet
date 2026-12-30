// Package certfile handles lifetime checks and pair-safe replacement of TLS files.
package certfile

import (
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"
)

var rename = os.Rename

const (
	// DefaultWindow is how long before NotAfter a certificate should be replaced.
	DefaultWindow = 7 * 24 * time.Hour
	// MaxTTL is the OpenBao requested/max leaf lifetime in this build.
	MaxTTL = 720 * time.Hour
)

// Metadata is the value-free view of a leaf certificate.
type Metadata struct {
	Serial      string
	Fingerprint string
	NotAfter    time.Time
}

// NeedsRenew reports whether leaf should be replaced at now.
func NeedsRenew(leaf *x509.Certificate, now time.Time, window time.Duration) bool {
	if leaf == nil {
		return true
	}
	if window <= 0 {
		window = DefaultWindow
	}
	return !now.Before(leaf.NotAfter.Add(-window))
}

// ParseLeaf decodes the first certificate in PEM data.
func ParseLeaf(pemBytes []byte) (*x509.Certificate, error) {
	block, _ := pem.Decode(pemBytes)
	if block == nil {
		return nil, errors.New("certfile: no PEM certificate")
	}
	return x509.ParseCertificate(block.Bytes)
}

// FileMetadata reads serial, fingerprint and NotAfter from a certificate file.
func FileMetadata(path string) (Metadata, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return Metadata{}, err
	}
	leaf, err := ParseLeaf(raw)
	if err != nil {
		return Metadata{}, err
	}
	return LeafMetadata(leaf), nil
}

// LeafMetadata returns value-free identity of a parsed leaf.
func LeafMetadata(leaf *x509.Certificate) Metadata {
	sum := sha256.Sum256(leaf.Raw)
	return Metadata{
		Serial:      fmt.Sprintf("%x", leaf.SerialNumber),
		Fingerprint: hex.EncodeToString(sum[:]),
		NotAfter:    leaf.NotAfter.UTC(),
	}
}

// LoadPair loads the live TLS pair, or the previous matching pair if the live
// files no longer match after an interrupted replace.
func LoadPair(certPath, keyPath string) (tls.Certificate, error) {
	cert, err := tls.LoadX509KeyPair(certPath, keyPath)
	if err == nil {
		return cert, nil
	}
	prev, perr := tls.LoadX509KeyPair(certPath+".prev", keyPath+".prev")
	if perr != nil {
		return tls.Certificate{}, err
	}
	fmt.Fprintf(os.Stderr, "certfile: live pair %s does not match; using previous pair\n", certPath)
	return prev, nil
}

// BundlePEM concatenates the leaf with issuing certificates from ca_chain.
// Self-signed roots and duplicates of the leaf are omitted.
func BundlePEM(leaf string, chain []string) string {
	var out strings.Builder
	leaf = strings.TrimSpace(leaf)
	if leaf != "" {
		out.WriteString(leaf)
		out.WriteByte('\n')
	}
	seen := map[string]bool{}
	if parsed, err := ParseLeaf([]byte(leaf)); err == nil {
		seen[string(parsed.Raw)] = true
	}
	for _, part := range chain {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		cert, err := ParseLeaf([]byte(part))
		if err != nil {
			continue
		}
		if seen[string(cert.Raw)] {
			continue
		}
		if string(cert.RawIssuer) == string(cert.RawSubject) {
			continue
		}
		seen[string(cert.Raw)] = true
		out.WriteString(part)
		out.WriteByte('\n')
	}
	return out.String()
}

// RootPEM returns the one self-signed CA from an authoritative ca_chain.
func RootPEM(chain []string) (string, error) {
	roots := make([]string, 0, 1)
	for i, part := range chain {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		block, rest := pem.Decode([]byte(part))
		if block == nil || block.Type != "CERTIFICATE" || len(strings.TrimSpace(string(rest))) != 0 {
			return "", fmt.Errorf("certfile: ca_chain[%d] is not exactly one PEM certificate", i)
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return "", fmt.Errorf("certfile: parse ca_chain[%d]: %w", i, err)
		}
		if string(cert.RawIssuer) != string(cert.RawSubject) || cert.CheckSignatureFrom(cert) != nil {
			continue
		}
		roots = append(roots, part+"\n")
	}
	if len(roots) != 1 {
		return "", fmt.Errorf("certfile: ca_chain has %d self-signed roots, want exactly 1", len(roots))
	}
	return roots[0], nil
}

// AtomicReplace writes a validated key pair beside the live files, keeps a
// previous matching pair across the two renames, and restores that pair if a
// rename fails. Two-file replace is not a single filesystem atomic.
func AtomicReplace(certPath, keyPath, certPEM, keyPEM string) error {
	if _, err := tls.X509KeyPair([]byte(certPEM), []byte(keyPEM)); err != nil {
		return fmt.Errorf("certfile: new pair is not a usable TLS key pair: %w", err)
	}
	certNew, keyNew := certPath+".new", keyPath+".new"
	certPrev, keyPrev := certPath+".prev", keyPath+".prev"
	if err := writeLike(keyPath, keyNew, []byte(keyPEM), 0o600); err != nil {
		return err
	}
	if err := writeLike(certPath, certNew, []byte(certPEM), 0o644); err != nil {
		os.Remove(keyNew)
		return err
	}
	if _, err := tls.LoadX509KeyPair(certNew, keyNew); err != nil {
		os.Remove(certNew)
		os.Remove(keyNew)
		return fmt.Errorf("certfile: written pair could not be loaded: %w", err)
	}
	if _, err := os.Stat(certPath); err == nil {
		if err := cloneFile(certPath, certPrev); err != nil {
			os.Remove(certNew)
			os.Remove(keyNew)
			return err
		}
		if err := cloneFile(keyPath, keyPrev); err != nil {
			os.Remove(certNew)
			os.Remove(keyNew)
			os.Remove(certPrev)
			return err
		}
	}
	if err := rename(keyNew, keyPath); err != nil {
		os.Remove(certNew)
		os.Remove(keyNew)
		os.Remove(certPrev)
		os.Remove(keyPrev)
		return err
	}
	if err := rename(certNew, certPath); err != nil {
		// Restore the preserved files without opening read-only live files for writing.
		err = errors.Join(err, os.Rename(certPrev, certPath), os.Rename(keyPrev, keyPath))
		os.Remove(certNew)
		os.Remove(keyNew)
		return err
	}
	os.Remove(certPrev)
	os.Remove(keyPrev)
	os.Remove(certNew)
	os.Remove(keyNew)
	return nil
}

func writeLike(livePath, dest string, data []byte, fallback os.FileMode) error {
	info, err := os.Stat(livePath)
	if errors.Is(err, os.ErrNotExist) {
		return os.WriteFile(dest, data, fallback)
	}
	if err != nil {
		return err
	}
	return writeWithMetadata(dest, data, info)
}

func cloneFile(src, dst string) error {
	data, err := os.ReadFile(src)
	if err != nil {
		return err
	}
	info, err := os.Stat(src)
	if err != nil {
		return err
	}
	return writeWithMetadata(dst, data, info)
}

// Set ownership before restoring group access, on a fresh inode even if
// a previous attempt left a read-only .new or .prev file behind.
func writeWithMetadata(dest string, data []byte, info os.FileInfo) error {
	f, err := os.CreateTemp(filepath.Dir(dest), filepath.Base(dest)+"-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	_, err = f.Write(data)
	if stat, ok := info.Sys().(*syscall.Stat_t); ok && err == nil {
		err = f.Chown(int(stat.Uid), int(stat.Gid))
	}
	if err == nil {
		err = f.Chmod(info.Mode().Perm())
	}
	if err := errors.Join(err, f.Close()); err != nil {
		return err
	}
	return os.Rename(f.Name(), dest)
}
