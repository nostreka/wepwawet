package apppackage

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

// Catches: replaying a completed update bounces a live application again, or
// an interruption after graceful shutdown loses the obligation to relaunch it.
func TestUpdateRestartResumesWithoutBouncingCurrentApplication(t *testing.T) {
	for _, platform := range []string{"darwin/amd64", "linux/amd64"} {
		t.Run(platform, func(t *testing.T) {
			testUpdateRestart(t, platform)
		})
	}
}

func testUpdateRestart(t *testing.T, platform string) {
	home := t.TempDir()
	root := Root(home, "demo")
	manifest := Manifest{Version: 1, Application: "demo", Platform: platform, Commands: map[string]string{}, Desktop: &Desktop{Name: "Demo", Bundle: "Demo.app"}, Restart: "restart"}
	if platform == "linux/amd64" {
		manifest.Desktop = nil
		manifest.Commands["demo"] = "Demo.app/Contents/MacOS/demo"
	}
	body := buildPackage(t, manifest, map[string]string{"Demo.app/Contents/MacOS/demo": "fixture", "restart": "#!/bin/sh\nexit 0\n"}, "Demo.app/Contents/MacOS/demo", "restart")
	for _, version := range []string{"one", "two", "three", "four"} {
		if err := Materialize(root, Revision{Application: "demo", Version: version, Digest: packageDigest(body), Platform: manifest.Platform}, packageOpener(body)); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := Select(home, "demo", "one"); err != nil {
		t.Fatal(err)
	}
	oldObserve, oldRestart := observeRunning, applicationRestartCommand
	t.Cleanup(func() { observeRunning, applicationRestartCommand = oldObserve, oldRestart })
	running := []string{"one"}
	calls := 0
	open := true
	interrupt := true
	observeRunning = func(string) ([]string, error) { return running, nil }
	applicationRestartCommand = func(_ context.Context, r, v, action string) error {
		if action == "status" {
			if !open {
				return errApplicationClosed
			}
			return nil
		}
		calls++
		selected, err := filepath.EvalSymlinks(Selector(r))
		if err != nil || filepath.Base(selected) != v {
			t.Fatalf("restart before successful selection: %s %v", selected, err)
		}
		if interrupt {
			running = nil
			open = false
			return errors.New("interrupted after shutdown")
		}
		running = []string{v}
		open = true
		return nil
	}
	if _, err := SelectUpdate(context.Background(), home, "demo", "two", true); err == nil {
		t.Fatal("interrupted restart reported success")
	}
	interrupt = false
	if _, err := SelectUpdate(context.Background(), home, "demo", "two", true); err != nil {
		t.Fatal(err)
	}
	if calls != 2 || len(running) != 1 || running[0] != "two" {
		t.Fatalf("restart did not resume: %d %v", calls, running)
	}
	if _, err := SelectUpdate(context.Background(), home, "demo", "two", true); err != nil {
		t.Fatal(err)
	}
	if calls != 2 {
		t.Fatal("completed replay restarted application")
	}
	open = false
	running = []string{"two"} // An old CLI proxy is not the primary application.
	if _, err := SelectUpdate(context.Background(), home, "demo", "three", true); err != nil {
		t.Fatal(err)
	}
	if calls != 2 {
		t.Fatal("closed application was launched")
	}
	running = []string{"three"}
	open = true
	if _, err := SelectUpdate(context.Background(), home, "demo", "four", false); err != nil {
		t.Fatal(err)
	}
	if calls != 2 || running[0] != "three" {
		t.Fatal("opted-out application was restarted")
	}
	if _, err := SelectUpdate(context.Background(), home, "demo", "missing", true); err == nil {
		t.Fatal("missing package selected")
	}
	if calls != 2 {
		t.Fatal("failed selection restarted application")
	}
	// A failed selection never reached lifecycle effects. Closing the app
	// before retry must therefore discard that preliminary restart intent.
	if manifest.Desktop != nil {
		manifest.Desktop.Name = "Other"
	} else {
		manifest.Commands["other"] = "Demo.app/Contents/MacOS/demo"
	}
	body = buildPackage(t, manifest, map[string]string{"Demo.app/Contents/MacOS/demo": "fixture", "restart": "#!/bin/sh\nexit 0\n"}, "Demo.app/Contents/MacOS/demo", "restart")
	if err := Materialize(root, Revision{Application: "demo", Version: "five", Digest: packageDigest(body), Platform: manifest.Platform}, packageOpener(body)); err != nil {
		t.Fatal(err)
	}
	collision := filepath.Join(home, "Applications", "Other.app")
	if manifest.Desktop == nil {
		collision = filepath.Join(home, ".local", "bin", "other")
	}
	if err := os.Mkdir(collision, 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := SelectUpdate(context.Background(), home, "demo", "five", true); err == nil {
		t.Fatal("foreign launcher was replaced")
	}
	running = nil
	open = false
	if err := os.Remove(collision); err != nil {
		t.Fatal(err)
	}
	if _, err := SelectUpdate(context.Background(), home, "demo", "five", true); err != nil {
		t.Fatal(err)
	}
	if calls != 2 {
		t.Fatal("failed selection intent launched an application closed before retry")
	}
}
