package apppackage

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"
	"time"
)

func packageOpener(body []byte) func() (io.ReadCloser, error) {
	return func() (io.ReadCloser, error) { return io.NopCloser(bytes.NewReader(body)), nil }
}

func packageDigest(body []byte) string {
	sum := sha256.Sum256(body)
	return "sha256:" + hex.EncodeToString(sum[:])
}

type failedPackageStream struct {
	io.Reader
	readErr  error
	closeErr error
}

func (s failedPackageStream) Read(body []byte) (int, error) {
	n, err := s.Reader.Read(body)
	if errors.Is(err, io.EOF) && s.readErr != nil {
		return n, s.readErr
	}
	return n, err
}

func (s failedPackageStream) Close() error { return s.closeErr }

// Catches: interrupted or failed package transport being misreported as an
// integrity failure because the partial-stream digest is compared first.
func TestMaterializeReportsStreamFailureBeforeDigestMismatch(t *testing.T) {
	body := buildPackage(t, Manifest{Version: 1, Application: "demo", Platform: "linux/amd64",
		Commands: map[string]string{"demo": "bin/demo"}}, map[string]string{"bin/demo": "cli"}, "bin/demo")
	transportErr := errors.New("package connection interrupted")
	for _, failure := range []struct {
		name   string
		stream failedPackageStream
	}{
		{"truncated-read", failedPackageStream{Reader: bytes.NewReader(body[:len(body)/2]), readErr: transportErr}},
		{"failed-close", failedPackageStream{Reader: bytes.NewReader(body), closeErr: transportErr}},
	} {
		t.Run(failure.name, func(t *testing.T) {
			root := Root(t.TempDir(), "demo")
			err := Materialize(root, Revision{Application: "demo", Version: "one", Platform: "linux/amd64",
				Digest: "sha256:" + strings.Repeat("0", 64)}, func() (io.ReadCloser, error) { return failure.stream, nil })
			if !errors.Is(err, transportErr) {
				t.Fatalf("stream failure was hidden by integrity checking: %v", err)
			}
			if _, err := os.Lstat(RevisionDir(root, "one")); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("failed stream published a revision: %v", err)
			}
		})
	}
}

func buildPackage(t *testing.T, manifest Manifest, files map[string]string, executable ...string) []byte {
	t.Helper()
	root := t.TempDir()
	for name, content := range files {
		path := filepath.Join(root, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		mode := os.FileMode(0o644)
		for _, candidate := range executable {
			if candidate == name {
				mode = 0o755
			}
		}
		if err := os.WriteFile(path, []byte(content), mode); err != nil {
			t.Fatal(err)
		}
	}
	var body bytes.Buffer
	if err := Pack(root, manifest, &body); err != nil {
		t.Fatal(err)
	}
	return body.Bytes()
}

// Catches: an archive traversal or digest mismatch installing bytes outside
// the immutable revision while inspection still reports a valid manifest.
func TestPackageRoundTripRejectsUntrustedArchiveBytes(t *testing.T) {
	manifest := Manifest{
		Version: 1, Application: "demo", Platform: "linux/amd64",
		Commands: map[string]string{"demo": "bin/demo"},
		Desktop:  &Desktop{Name: "Demo", Executable: "Demo.AppImage", Icon: "icons/demo.png"},
	}
	body := buildPackage(t, manifest, map[string]string{
		"bin/demo": "cli", "Demo.AppImage": "gui", "icons/demo.png": "png",
	}, "bin/demo", "Demo.AppImage")
	inspected, err := Inspect(bytes.NewReader(body))
	if err != nil || !reflect.DeepEqual(inspected, manifest) {
		t.Fatalf("inspect = %#v, %v", inspected, err)
	}

	home := t.TempDir()
	revision := Revision{Application: "demo", Version: "1.0.0", Digest: packageDigest(body), Platform: "linux/amd64"}
	if err := Materialize(Root(home, "demo"), revision, packageOpener(body)); err != nil {
		t.Fatal(err)
	}
	installed, err := os.ReadFile(filepath.Join(RevisionDir(Root(home, "demo"), "1.0.0"), "bin", "demo"))
	if err != nil || string(installed) != "cli" {
		t.Fatalf("installed CLI = %q, %v", installed, err)
	}

	bad := maliciousPackage(t, manifest)
	if _, err := Inspect(bytes.NewReader(bad)); err == nil {
		t.Fatal("Inspect accepted an archive traversal")
	}
	if err := Materialize(Root(home, "demo"), Revision{
		Application: "demo", Version: "bad", Digest: packageDigest(bad), Platform: "linux/amd64",
	}, packageOpener(bad)); err == nil {
		t.Fatal("Materialize accepted an archive traversal")
	}
	if _, err := os.Stat(filepath.Join(home, "escaped")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("archive wrote outside its revision: %v", err)
	}
	if _, err := Inspect(bytes.NewReader(oversizedPackage(t))); err == nil {
		t.Fatal("Inspect accepted an archive larger than the unpacked size bound")
	}
	if err := Materialize(Root(home, "demo"), Revision{
		Application: "demo", Version: "wrong-digest", Digest: "sha256:" + strings.Repeat("0", 64), Platform: "linux/amd64",
	}, packageOpener(body)); err == nil {
		t.Fatal("Materialize accepted the wrong digest")
	}
}

func oversizedPackage(t *testing.T) []byte {
	t.Helper()
	var body bytes.Buffer
	gz := gzip.NewWriter(&body)
	tw := tar.NewWriter(gz)
	err := tw.WriteHeader(&tar.Header{Name: "huge", Typeflag: tar.TypeReg, Mode: 0o644, Size: maxUnpackedSize + 1})
	if err != nil {
		t.Fatal(err)
	}
	// Inspection rejects the header before trying to read the declared body.
	_ = tw.Close()
	_ = gz.Close()
	return body.Bytes()
}

func maliciousPackage(t *testing.T, manifest Manifest) []byte {
	t.Helper()
	var body bytes.Buffer
	gz := gzip.NewWriter(&body)
	tw := tar.NewWriter(gz)
	raw, err := json.Marshal(manifest)
	if err != nil {
		t.Fatal(err)
	}
	for name, content := range map[string][]byte{"manifest.json": raw, "../../escaped": []byte("bad")} {
		if err := tw.WriteHeader(&tar.Header{Name: name, Typeflag: tar.TypeReg, Mode: 0o644, Size: int64(len(content))}); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write(content); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	return body.Bytes()
}

// Catches: selection overwriting an unmanaged command, or purge deleting a
// revision a live process still uses instead of failing closed.
func TestSelectionOwnershipRetentionAndPurge(t *testing.T) {
	home := t.TempDir()
	manifest := Manifest{
		Version: 1, Application: "demo", Platform: "linux/amd64",
		Commands: map[string]string{"demo": "bin/demo"},
		Desktop:  &Desktop{Name: "Demo", Executable: "Demo.AppImage"},
	}
	for _, version := range []string{"one", "two", "three"} {
		body := buildPackage(t, manifest, map[string]string{"bin/demo": version, "Demo.AppImage": version}, "bin/demo", "Demo.AppImage")
		if err := Materialize(Root(home, "demo"), Revision{
			Application: "demo", Version: version, Digest: packageDigest(body), Platform: manifest.Platform,
		}, packageOpener(body)); err != nil {
			t.Fatal(err)
		}
	}

	command := filepath.Join(home, ".local", "bin", "demo")
	if err := os.MkdirAll(filepath.Dir(command), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(command, []byte("mine"), 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := Select(home, "demo", "one"); err == nil {
		t.Fatal("Select replaced an unmanaged command")
	}
	if _, err := os.Lstat(Selector(Root(home, "demo"))); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("failed selection still changed the selector: %v", err)
	}
	if err := os.Remove(command); err != nil {
		t.Fatal(err)
	}
	if previous, err := Select(home, "demo", "three"); err != nil || previous != "" {
		t.Fatalf("select = %q, %v", previous, err)
	}
	if target, err := os.Readlink(command); err != nil || !strings.Contains(target, filepath.Join("demo", "launchers", "demo")) {
		t.Fatalf("command target = %q, %v", target, err)
	}
	launcher, err := os.ReadFile(filepath.Join(Root(home, "demo"), "launchers", "demo"))
	if err != nil || !strings.Contains(string(launcher), `exec "$root/releases/$version/"'bin/demo' "$@"`) {
		t.Fatalf("generated launcher does not execute an immutable revision path: %v\n%s", err, launcher)
	}
	state, err := Observe(home, "demo")
	if err != nil || state.Selected != "three" {
		t.Fatalf("state = %#v, %v", state, err)
	}

	if err := os.Remove(Selector(Root(home, "demo"))); err != nil {
		t.Fatal(err)
	}
	if previous, err := Select(home, "demo", "two"); err != nil || previous != "" {
		t.Fatalf("repair missing selector = %q, %v", previous, err)
	}
	if err := os.Remove(Selector(Root(home, "demo"))); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(t.TempDir(), Selector(Root(home, "demo"))); err != nil {
		t.Fatal(err)
	}
	if _, err := Select(home, "demo", "three"); err == nil {
		t.Fatal("Select replaced a foreign selector")
	}
	if err := os.Remove(Selector(Root(home, "demo"))); err != nil {
		t.Fatal(err)
	}
	if _, err := Select(home, "demo", "three"); err != nil {
		t.Fatal(err)
	}
	ownedLauncher := filepath.Join(Root(home, "demo"), "launchers", "demo")
	if err := os.Remove(ownedLauncher); err != nil {
		t.Fatal(err)
	}
	if _, err := Select(home, "demo", "three"); err != nil {
		t.Fatalf("repair missing owned launcher: %v", err)
	}
	originalObserve := observeRunning
	observeRunning = func(string) ([]string, error) { return nil, nil }
	t.Cleanup(func() { observeRunning = originalObserve })
	removed, err := Retain(home, "demo", "three")
	if err != nil || len(removed) != 1 || removed[0] != "one" {
		t.Fatalf("retain removed %v, %v", removed, err)
	}
	if err := os.WriteFile(filepath.Join(Root(home, "demo"), restartIntentName), []byte(`{"version":"three"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := Purge(home, "demo"); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(command); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("owned command remains after purge: %v", err)
	}
	if _, err := os.Lstat(Root(home, "demo")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("owned restart intent/root remains after purge: %v", err)
	}
}

// Catches: a command launched through its stable link disappearing after a
// later selection because process observation sees argv but not its physical executable.
func TestGeneratedLauncherRetainsARealRunningRevision(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("physical executable observation is exercised through Linux /proc")
	}
	sleep, err := os.ReadFile("/bin/sleep")
	if err != nil {
		t.Skipf("/bin/sleep is unavailable: %v", err)
	}
	home := t.TempDir()
	manifest := Manifest{Version: 1, Application: "runner", Platform: "linux/amd64", Commands: map[string]string{"runner": "bin/sleep"}}
	for _, version := range []string{"one", "two", "three"} {
		payload := t.TempDir()
		if err := os.MkdirAll(filepath.Join(payload, "bin"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(payload, "bin", "sleep"), sleep, 0o755); err != nil {
			t.Fatal(err)
		}
		var archive bytes.Buffer
		if err := Pack(payload, manifest, &archive); err != nil {
			t.Fatal(err)
		}
		body := append([]byte(nil), archive.Bytes()...)
		if err := Materialize(Root(home, "runner"), Revision{
			Application: "runner", Version: version, Digest: packageDigest(body), Platform: manifest.Platform,
		}, packageOpener(body)); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := Select(home, "runner", "one"); err != nil {
		t.Fatal(err)
	}
	command := exec.Command(filepath.Join(home, ".local", "bin", "runner"), "30")
	if err := command.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if command.Process != nil {
			_ = command.Process.Kill()
			_ = command.Wait()
		}
	})
	deadline := time.Now().Add(2 * time.Second)
	for {
		state, err := Observe(home, "runner")
		if err != nil {
			t.Fatal(err)
		}
		if reflect.DeepEqual(state.Running, []string{"one"}) {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("running revision was not physically observed: %v", state.Running)
		}
		time.Sleep(20 * time.Millisecond)
	}
	if _, err := Select(home, "runner", "two"); err != nil {
		t.Fatal(err)
	}
	if _, err := Select(home, "runner", "three"); err != nil {
		t.Fatal(err)
	}
	if removed, err := Retain(home, "runner", "three"); err != nil || len(removed) != 0 {
		t.Fatalf("retention removed a needed revision: %v, %v", removed, err)
	}
	if _, err := os.Stat(RevisionDir(Root(home, "runner"), "one")); err != nil {
		t.Fatalf("running revision disappeared: %v", err)
	}
	if err := Purge(home, "runner"); err == nil {
		t.Fatal("purge accepted a physically running revision")
	}
}
