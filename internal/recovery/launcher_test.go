package recovery

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"testing"
)

// Catches: the host-side shell silently falling back to a non-interactive SSH
// connection that cannot operate the recovery workbench comfortably.
func TestSessionInteractiveSSHArgsRequestsPTY(t *testing.T) {
	args := (Session{Port: 22022, KeyFile: "/run/session-key"}).InteractiveSSHArgs()
	if !slices.Contains(args, "-tt") {
		t.Fatalf("interactive SSH args do not force a PTY: %v", args)
	}
	if got := args[len(args)-1]; got != "recovery@127.0.0.1" {
		t.Fatalf("interactive SSH target = %q, want recovery@127.0.0.1", got)
	}
}

// Catches: a tampered decompressed base in the cache being reused when the
// operator has only the sheet's compressed digest, and a cached base that
// does not match a manifest's image digest being reused.
func TestDecompressImageNeverTrustsAnUnverifiableCache(t *testing.T) {
	if _, err := exec.LookPath("zstd"); err != nil {
		t.Skip("zstd is not installed")
	}
	dir := t.TempDir()
	genuine := []byte("QFI\xfb genuine base image bytes")
	raw := filepath.Join(dir, "genuine.qcow2")
	os.WriteFile(raw, genuine, 0o600)
	compressed := raw + ".zst"
	if out, err := exec.Command("zstd", "-q", raw, "-o", compressed).CombinedOutput(); err != nil {
		t.Fatalf("zstd: %v %s", err, out)
	}
	compressedDigest, _ := fileSHA256(compressed)
	genuineDigest, _ := fileSHA256(raw)
	cache := filepath.Join(dir, "cache")
	os.MkdirAll(cache, 0o700)
	opts := LaunchOptions{CacheDir: cache, Stdout: &bytes.Buffer{}}
	cached := filepath.Join(cache, compressedDigest+".qcow2")

	// Fallback mode: only the compressed digest is known.
	os.WriteFile(cached, []byte("tampered"), 0o600)
	base, err := decompressImage(compressed, ImageManifest{CompressedSHA256: compressedDigest}, opts)
	if err != nil {
		t.Fatal(err)
	}
	if body, _ := os.ReadFile(base); !bytes.Equal(body, genuine) {
		t.Fatal("a tampered cached base was reused in fallback mode")
	}
	// Manifest mode: a cached base that is not image_sha256 is rebuilt.
	os.WriteFile(cached, []byte("tampered again"), 0o600)
	base, err = decompressImage(compressed, ImageManifest{CompressedSHA256: compressedDigest, ImageSHA256: genuineDigest}, opts)
	if err != nil {
		t.Fatal(err)
	}
	if body, _ := os.ReadFile(base); !bytes.Equal(body, genuine) {
		t.Fatal("a cached base not matching image_sha256 was reused")
	}
	// Manifest mode with a genuine cache: reused without rebuilding.
	os.Remove(compressed)
	if _, err := decompressImage(compressed, ImageManifest{CompressedSHA256: compressedDigest, ImageSHA256: genuineDigest}, opts); err != nil {
		t.Fatalf("a verified cached base was not reused: %v", err)
	}
}

// Catches: an Apple Silicon operator host trying to use same-architecture HVF
// for the amd64 recovery image instead of cross-architecture TCG emulation.
func TestMacOSAccelerator(t *testing.T) {
	if got := macOSAccelerator("arm64"); got != "tcg" {
		t.Fatalf("arm64 macOS accelerator = %q, want tcg", got)
	}
	if got := macOSAccelerator("amd64"); got != "hvf" {
		t.Fatalf("amd64 macOS accelerator = %q, want hvf", got)
	}
}
