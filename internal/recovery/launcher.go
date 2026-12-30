package recovery

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"

	"golang.org/x/crypto/ssh"
)

// The launcher runs on the operator machine. It locates the official image,
// proves its digest, boots it under QEMU as a read-only base with an
// overlay that lives in memory and dies with the session, and forwards the
// guest's SSH service to one loopback port. A fresh ed25519 key generated for
// the session enters the guest as an SMBIOS OEM string (QEMU `-smbios
// type=11`), which the guest reads with dmidecode and needs no kernel module,
// so the image itself carries no credential and the channel exists only for
// this launcher.
const guestUser = "recovery"

// LaunchOptions is everything the launcher needs.
type LaunchOptions struct {
	Image    string // path or https URL of the qcow2.zst
	Manifest string // path or https URL of the image manifest, or empty
	SHA256   string // expected compressed digest when no manifest is given
	CacheDir string
	Session  string
	MemoryMB int
	CPUs     int
	Stdout   io.Writer
}

// Session is the launcher's record of one running workbench, for the
// import, export and print commands running beside it.
type Session struct {
	Name    string `json:"name"`
	Port    int    `json:"port"`
	KeyFile string `json:"key_file"`
	PID     int    `json:"pid"`
	Image   string `json:"image_sha256"`
	Started string `json:"started_at"`
}

// SessionDir is where sessions are recorded: the runtime directory, which is
// memory-backed on Linux desktops.
func SessionDir() string {
	if dir := os.Getenv("XDG_RUNTIME_DIR"); dir != "" {
		return filepath.Join(dir, "wepwawet-recovery")
	}
	return filepath.Join(os.TempDir(), "wepwawet-recovery-"+strconv.Itoa(os.Getuid()))
}

// Launch runs one workbench session in the foreground until the guest shuts
// down, then destroys the overlay and the session key.
func Launch(opts LaunchOptions) error {
	for _, tool := range []string{"qemu-system-x86_64", "qemu-img", "zstd", "ssh"} {
		if _, err := exec.LookPath(tool); err != nil {
			return fmt.Errorf("%s is required on this machine", tool)
		}
	}
	if opts.CacheDir == "" {
		base, err := os.UserCacheDir()
		if err != nil {
			return err
		}
		opts.CacheDir = filepath.Join(base, "wepwawet", "recovery")
	}
	if err := os.MkdirAll(opts.CacheDir, 0o700); err != nil {
		return err
	}
	manifest, err := resolveManifest(opts)
	if err != nil {
		return err
	}
	compressed, err := locateImage(opts, manifest)
	if err != nil {
		return err
	}
	base, err := decompressImage(compressed, manifest, opts)
	if err != nil {
		return err
	}
	if err := os.Chmod(base, 0o400); err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	sessionDir := filepath.Join(SessionDir(), opts.Session)
	if existing, err := LoadSession(opts.Session); err == nil && processAlive(existing.PID) {
		return fmt.Errorf("session %s is already running (pid %d)", opts.Session, existing.PID)
	}
	_ = os.RemoveAll(sessionDir)
	if err := os.MkdirAll(sessionDir, 0o700); err != nil {
		return err
	}
	defer os.RemoveAll(sessionDir)
	overlayDir := sessionDir
	if info, err := os.Stat("/dev/shm"); err == nil && info.IsDir() {
		overlayDir, err = os.MkdirTemp("/dev/shm", "wepwawet-recovery-")
		if err != nil {
			return err
		}
		defer os.RemoveAll(overlayDir)
	}
	overlay := filepath.Join(overlayDir, "overlay.qcow2")
	create := exec.Command("qemu-img", "create", "-q", "-f", "qcow2", "-b", base, "-F", "qcow2", overlay)
	create.Stderr = os.Stderr
	if err := create.Run(); err != nil {
		return fmt.Errorf("the ephemeral overlay could not be created: %w", err)
	}
	keyFile, pubFile, err := writeSessionKey(sessionDir)
	if err != nil {
		return err
	}
	port, err := freePort()
	if err != nil {
		return err
	}
	session := Session{Name: opts.Session, Port: port, KeyFile: keyFile, PID: os.Getpid(),
		Image: manifest.CompressedSHA256, Started: time.Now().UTC().Format(time.RFC3339)}
	body, _ := json.Marshal(session)
	if err := os.WriteFile(filepath.Join(sessionDir, "session.json"), body, 0o600); err != nil {
		return err
	}
	args := []string{
		"-machine", "q35,accel=" + accelerator(), "-cpu", cpuModel(), "-m", strconv.Itoa(opts.MemoryMB), "-smp", strconv.Itoa(opts.CPUs),
		"-nographic", "-no-reboot",
		"-drive", "file=" + overlay + ",if=virtio,format=qcow2,cache=unsafe",
		"-netdev", fmt.Sprintf("user,id=n0,hostfwd=tcp:127.0.0.1:%d-:22", port),
		"-device", "virtio-net-pci,netdev=n0",
		"-smbios", "type=11,path=" + pubFile,
	}
	fmt.Fprintf(opts.Stdout, "workbench image=%s sha256=%s session=%s ssh_port=%d overlay=%s\n",
		manifest.Version, manifest.CompressedSHA256, opts.Session, port, overlay)
	fmt.Fprintln(opts.Stdout, "console: boot log and fallback; use `wepwawet recovery shell` in another terminal for the interactive PTY")
	fmt.Fprintln(opts.Stdout, "shutdown: `sudo poweroff` in the shell (or `wepwawet recovery poweroff` beside it) destroys the workspace, overlay and session key")
	qemu := exec.CommandContext(ctx, "qemu-system-x86_64", args...)
	qemu.Stdin, qemu.Stdout, qemu.Stderr = os.Stdin, os.Stdout, os.Stderr
	err = qemu.Run()
	if removeErr := os.Remove(overlay); removeErr != nil && !os.IsNotExist(removeErr) {
		return fmt.Errorf("the overlay could not be destroyed: %w", removeErr)
	}
	fmt.Fprintln(opts.Stdout, "workbench ended; overlay and session key destroyed")
	return err
}

// LoadSession returns one recorded session.
func LoadSession(name string) (Session, error) {
	body, err := os.ReadFile(filepath.Join(SessionDir(), name, "session.json"))
	if err != nil {
		return Session{}, fmt.Errorf("no workbench session %q is running", name)
	}
	var session Session
	if err := json.Unmarshal(body, &session); err != nil {
		return Session{}, err
	}
	return session, nil
}

// SSHArgs is the fixed way the host reaches the guest: this session's key,
// this loopback port, the recovery user, no host-key persistence (the guest
// regenerates host keys on every ephemeral boot).
func (s Session) SSHArgs(command ...string) []string {
	args := []string{"-p", strconv.Itoa(s.Port), "-i", s.KeyFile, "-o", "IdentitiesOnly=yes",
		"-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null", "-o", "LogLevel=ERROR",
		"-o", "ConnectTimeout=5", guestUser + "@127.0.0.1"}
	return append(args, command...)
}

// InteractiveSSHArgs opens the same isolated session as a shell and forces a
// PTY even when the launcher command is reached through another terminal.
func (s Session) InteractiveSSHArgs() []string {
	return append([]string{"-tt"}, s.SSHArgs()...)
}

// WaitReady blocks until the guest gateway answers the readiness operation,
// which also proves its invariants (memory-backed workspace, no swap), or the
// timeout passes. The last refusal is reported so a failed invariant is
// named rather than looking like a slow boot.
func (s Session) WaitReady(timeout time.Duration) (string, error) {
	deadline := time.Now().Add(timeout)
	var last string
	for {
		out, err := exec.Command("ssh", s.SSHArgs(GatewayReady)...).CombinedOutput()
		if err == nil {
			return strings.TrimSpace(string(out)), nil
		}
		if refusal := strings.TrimSpace(string(out)); refusal != "" {
			last = refusal
		}
		if time.Now().After(deadline) {
			if last != "" {
				return "", fmt.Errorf("the workbench is not ready: %s", last)
			}
			return "", errors.New("the workbench did not answer in time")
		}
		time.Sleep(2 * time.Second)
	}
}

func resolveManifest(opts LaunchOptions) (ImageManifest, error) {
	if opts.Manifest == "" {
		if !digestRE.MatchString(opts.SHA256) {
			return ImageManifest{}, errors.New("--manifest or --sha256 (from the sheet) is required to verify the image")
		}
		return ImageManifest{CompressedSHA256: opts.SHA256, Image: filepath.Base(opts.Image)}, nil
	}
	body, err := fetch(opts.Manifest, 1<<20)
	if err != nil {
		return ImageManifest{}, err
	}
	var manifest ImageManifest
	if err := json.Unmarshal(body, &manifest); err != nil || manifest.Format != ImageManifestFormat ||
		!digestRE.MatchString(manifest.CompressedSHA256) || manifest.Image == "" {
		return ImageManifest{}, errors.New("the image manifest is not a wepwawet-recovery-image/1 record")
	}
	if opts.SHA256 != "" && opts.SHA256 != manifest.CompressedSHA256 {
		return ImageManifest{}, errors.New("the manifest names another image than --sha256")
	}
	return manifest, nil
}

// locateImage returns a local path to the compressed image whose digest is
// the expected one, downloading it into the cache when a URL was given.
func locateImage(opts LaunchOptions, manifest ImageManifest) (string, error) {
	path := opts.Image
	if isURL(path) {
		path = filepath.Join(opts.CacheDir, manifest.CompressedSHA256+".qcow2.zst")
		if _, err := os.Stat(path); err != nil {
			fmt.Fprintf(opts.Stdout, "downloading %s\n", opts.Image)
			if err := download(opts.Image, path); err != nil {
				return "", err
			}
		}
	}
	digest, err := fileSHA256(path)
	if err != nil {
		return "", err
	}
	if digest != manifest.CompressedSHA256 {
		return "", fmt.Errorf("%s has sha256 %s, expected %s: not the official image", path, digest, manifest.CompressedSHA256)
	}
	return path, nil
}

// decompressImage returns the verified decompressed base. With a manifest the
// cached base is reused only when its digest is the manifest's image_sha256.
// With nothing but the printed compressed digest there is no independent fact
// to check a cached base against, so it is never trusted: the base is rebuilt
// from the compressed image that was just verified, every launch.
func decompressImage(compressed string, manifest ImageManifest, opts LaunchOptions) (string, error) {
	base := filepath.Join(opts.CacheDir, manifest.CompressedSHA256+".qcow2")
	if _, err := os.Stat(base); err == nil {
		if manifest.ImageSHA256 != "" {
			if digest, err := fileSHA256(base); err == nil && digest == manifest.ImageSHA256 {
				return base, nil
			}
		}
		if err := os.Remove(base); err != nil {
			return "", fmt.Errorf("the untrusted cached base could not be removed: %w", err)
		}
	}
	fmt.Fprintf(opts.Stdout, "decompressing %s\n", filepath.Base(compressed))
	tmp := base + ".tmp"
	_ = os.Chmod(tmp, 0o600)
	_ = os.Remove(tmp)
	unzstd := exec.Command("zstd", "-d", "-q", compressed, "-o", tmp)
	unzstd.Stderr = os.Stderr
	if err := unzstd.Run(); err != nil {
		return "", err
	}
	if manifest.ImageSHA256 != "" {
		digest, err := fileSHA256(tmp)
		if err != nil {
			return "", err
		}
		if digest != manifest.ImageSHA256 {
			_ = os.Remove(tmp)
			return "", errors.New("the decompressed image does not match the manifest's image_sha256")
		}
	}
	return base, os.Rename(tmp, base)
}

func writeSessionKey(dir string) (string, string, error) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return "", "", err
	}
	block, err := ssh.MarshalPrivateKey(priv, "wepwawet recovery session")
	if err != nil {
		return "", "", err
	}
	sshPub, err := ssh.NewPublicKey(pub)
	if err != nil {
		return "", "", err
	}
	keyFile := filepath.Join(dir, "session-key")
	pubFile := keyFile + ".pub"
	if err := os.WriteFile(keyFile, pem.EncodeToMemory(block), 0o600); err != nil {
		return "", "", err
	}
	// One line, no comment, no newline: exactly the OEM string the guest reads.
	if err := os.WriteFile(pubFile, bytes.TrimSpace(ssh.MarshalAuthorizedKey(sshPub)), 0o600); err != nil {
		return "", "", err
	}
	return keyFile, pubFile, nil
}

func accelerator() string {
	if runtime.GOOS == "darwin" {
		return macOSAccelerator(runtime.GOARCH)
	}
	if _, err := os.Stat("/dev/kvm"); err == nil {
		if file, err := os.OpenFile("/dev/kvm", os.O_RDWR, 0); err == nil {
			file.Close()
			return "kvm"
		}
	}
	return "tcg"
}

func macOSAccelerator(goarch string) string {
	if goarch == "amd64" {
		return "hvf"
	}
	return "tcg"
}

func cpuModel() string {
	if accelerator() == "tcg" {
		return "max"
	}
	return "host"
}

func freePort() (int, error) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return 0, err
	}
	defer listener.Close()
	return listener.Addr().(*net.TCPAddr).Port, nil
}

func processAlive(pid int) bool {
	if pid <= 0 {
		return false
	}
	process, err := os.FindProcess(pid)
	if err != nil {
		return false
	}
	return process.Signal(syscall.Signal(0)) == nil
}

func isURL(s string) bool { return strings.HasPrefix(s, "https://") || strings.HasPrefix(s, "http://") }

func fetch(source string, limit int64) ([]byte, error) {
	if !isURL(source) {
		return os.ReadFile(source)
	}
	resp, err := http.Get(source)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%s: %s", source, resp.Status)
	}
	return io.ReadAll(io.LimitReader(resp.Body, limit))
}

func download(url, path string) error {
	resp, err := http.Get(url)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("%s: %s", url, resp.Status)
	}
	tmp := path + ".part"
	file, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	if _, err := io.Copy(file, resp.Body); err != nil {
		file.Close()
		return err
	}
	if err := file.Close(); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

func fileSHA256(path string) (string, error) {
	file, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer file.Close()
	hash := sha256.New()
	if _, err := io.Copy(hash, file); err != nil {
		return "", err
	}
	return hex.EncodeToString(hash.Sum(nil)), nil
}
