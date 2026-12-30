package cli

import (
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"github.com/nostreka/wepwawet/internal/store"
)

// Catches: a second operator process entering platform mutation while the first
// is still running, or a crashed operator leaving platform execution locked.
func TestPlatformCommandsExcludeAnotherProcess(t *testing.T) {
	if path := os.Getenv("WEPWAWET_TEST_PLATFORM_LOCK"); path != "" {
		file, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0600)
		if err != nil {
			t.Fatal(err)
		}
		defer file.Close()
		if err := syscall.Flock(int(file.Fd()), syscall.LOCK_EX); err != nil {
			t.Fatal(err)
		}
		os.Stdout.Write([]byte("ready\n"))
		io.Copy(io.Discard, os.Stdin)
		return
	}
	path := filepath.Join(t.TempDir(), "wepwawet.db")
	t.Setenv("WEPWAWET_DATABASE", path)
	child := exec.Command(os.Args[0], "-test.run=^TestPlatformCommandsExcludeAnotherProcess$")
	child.Env = append(os.Environ(), "WEPWAWET_TEST_PLATFORM_LOCK="+path+".platform.lock")
	input, err := child.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	output, err := child.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	child.Stderr = os.Stderr
	if err := child.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { input.Close(); child.Wait() })
	ready := make([]byte, len("ready\n"))
	if _, err := io.ReadFull(output, ready); err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{
		{"apply", "--revision", strings.Repeat("1", 40)},
		{"recover", "--operation", "review", "--confirm", "review"},
		{"replace", "--resource", "host/review", "--confirm", "host/review"},
		{"purge", "--resource", "host/review", "--confirm", "host/review"},
	} {
		if err := runPlatform(args, io.Discard); err == nil || !strings.Contains(err.Error(), "platform mutation is already running") {
			t.Fatalf("%s entered while another process held execution: %v", args[0], err)
		}
	}
	database, err := openStore()
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	if _, err := database.AcceptPlatformRevision(1, strings.Repeat("2", 40), "digest", "{}", nil); !errors.Is(err, store.ErrPlatformMutationBusy) {
		t.Fatalf("revision acceptance entered while another process held execution: %v", err)
	}
	if err := child.Process.Kill(); err != nil {
		t.Fatal(err)
	}
	child.Wait()
	if err := runPlatform([]string{"apply", "--revision", strings.Repeat("1", 40)}, io.Discard); err != nil && strings.Contains(err.Error(), "platform mutation is already running") {
		t.Fatalf("crashed process kept execution locked: %v", err)
	}
}
