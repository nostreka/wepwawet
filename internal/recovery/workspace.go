// Package recovery is the recovery workbench: the ceremony that prepares,
// validates and seals the five fundamental recovery materials inside the
// official ephemeral VM, builds the candidate physical recovery root, renders
// the printed sheet, and the host launcher that boots the VM and streams named
// artifacts across its loopback SSH boundary.
//
// Everything plaintext lives under one memory-backed workspace that dies with
// the VM. Nothing here talks to the control plane; it records and
// activates candidates through its own commands. OpenBao, GCP and the two
// Kopia repositories are reached only to prove real inputs before they are
// sealed or printed (verify.go).
package recovery

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
)

// DefaultWorkspace is the guest's memory-backed secret workspace: /run is a
// tmpfs on the recovery image, so nothing written here reaches the overlay.
const DefaultWorkspace = "/run/wepwawet-recovery"

// Workspace subdirectories and files. Plaintext only ever exists under
// material, identity, sheet and verify; everything else is ciphertext or
// public metadata, which is what the named export types enforce.
const (
	dirMaterial      = "material"
	dirEnvelopes     = "envelopes"
	dirSealedSet     = "sealed-set"
	dirCandidate     = "candidate"
	dirSheet         = "sheet"
	dirIdentity      = "identity"
	dirVerify        = "verify"
	fileIdentity     = "recovery.key"
	fileImageInfo    = "image-manifest.json"
	fileSheetIn      = "inputs.json"
	fileSheetPDF     = "recovery-sheet.pdf"
	fileCandidate    = "candidate.json"
	fileManifest     = "manifest.json"
	filePreflight    = "preflight.json"
	fileOpenBaoToken = "openbao-token"
	// fileRootGeneration records a share proof from just before the share is
	// submitted until its outcome is settled: by revoking exactly the token
	// OpenBao answered with, or by the operator.
	fileRootGeneration = "root-generation.json"
)

// Workspace is one opened workspace root.
type Workspace struct {
	Root string
}

// WorkspaceCapacity reports the filesystem limit and the space an operator
// can still use for a restore and Kopia's bounded cache.
type WorkspaceCapacity struct {
	TotalBytes     uint64
	AvailableBytes uint64
}

// Open proves the workspace root is a private directory this user owns on a
// memory-backed filesystem and returns it. It creates the root when it does
// not exist, because the image provisions only the tmpfs it lives on.
func Open(root string) (*Workspace, error) {
	return openWorkspace(root, "/proc/swaps")
}

func openWorkspace(root, swapStatusPath string) (*Workspace, error) {
	if root == "" {
		root = os.Getenv("WEPWAWET_RECOVERY_WORKSPACE")
	}
	if root == "" {
		root = DefaultWorkspace
	}
	if err := os.MkdirAll(root, 0o700); err != nil {
		return nil, err
	}
	if err := requirePrivateDir(root); err != nil {
		return nil, fmt.Errorf("workspace %s: %w", root, err)
	}
	if err := requireMemoryBacked(root); err != nil {
		return nil, fmt.Errorf("workspace %s: %w", root, err)
	}
	if err := requireNoSwap(swapStatusPath); err != nil {
		return nil, err
	}
	return &Workspace{Root: root}, nil
}

func (w *Workspace) path(parts ...string) string {
	return filepath.Join(append([]string{w.Root}, parts...)...)
}

// Capacity returns usable bytes on the workspace's memory-backed filesystem.
func (w *Workspace) Capacity() (WorkspaceCapacity, error) {
	return workspaceCapacity(w.Root)
}

// ensureDir creates one private subdirectory.
func (w *Workspace) ensureDir(parts ...string) (string, error) {
	dir := w.path(parts...)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", err
	}
	if err := requirePrivateDir(dir); err != nil {
		return "", fmt.Errorf("%s: %w", dir, err)
	}
	return dir, nil
}

// requirePrivateDir refuses a directory that is not a real directory owned by
// this user with mode 0700, or that is reached through a symlink.
func requirePrivateDir(dir string) error {
	info, err := os.Lstat(dir)
	if err != nil {
		return err
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return errors.New("is a symlink")
	}
	if !info.IsDir() {
		return errors.New("is not a directory")
	}
	if info.Mode().Perm() != 0o700 {
		return fmt.Errorf("mode is %04o, not 0700", info.Mode().Perm())
	}
	if !ownedByCaller(info) {
		return errors.New("is not owned by the current user")
	}
	return nil
}

// requirePrivateFile refuses a regular file that is not owned by this user
// with mode 0600, or that is empty.
func requirePrivateFile(path string) error {
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return errors.New("is a symlink")
	}
	if !info.Mode().IsRegular() {
		return errors.New("is not a regular file")
	}
	if info.Mode().Perm() != 0o600 {
		return fmt.Errorf("mode is %04o, not 0600", info.Mode().Perm())
	}
	if !ownedByCaller(info) {
		return errors.New("is not owned by the current user")
	}
	if info.Size() == 0 {
		return errors.New("is empty")
	}
	return nil
}

// removeAll destroys one workspace subtree. The workspace is memory-backed,
// so unlinking is the destruction; there is no disk to scrub.
func removeAll(path string) error {
	return os.RemoveAll(path)
}
