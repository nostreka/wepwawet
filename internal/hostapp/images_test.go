package hostapp

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"
	"testing"
	"time"
)

type exitStatus int

func (e exitStatus) Error() string { return fmt.Sprintf("exit status %d", int(e)) }
func (e exitStatus) ExitCode() int { return int(e) }

type storedImage struct {
	names      []string
	containers int
}

// fakePodman keeps libimage's non-force rules: an image a container uses is
// refused, and so is removal by ID while the image carries several names.
type fakePodman struct {
	images  map[string]*storedImage
	removed []string
}

func (f *fakePodman) run(_ context.Context, args ...string) ([]byte, error) {
	if len(args) < 4 || args[0] != "--remote" || args[2] != "unix:///run/user/1001/podman/podman.sock" {
		return nil, fmt.Errorf("podman was not pinned to the user's socket: %v", args)
	}
	args = args[3:]
	lookup := func(pin string) string {
		for id, image := range f.images {
			if slices.Contains(image.names, pin) {
				return id
			}
		}
		return ""
	}
	switch strings.Join(args[:2], " ") {
	case "image exists":
		if lookup(args[2]) == "" {
			return nil, exitStatus(1)
		}
		return nil, nil
	case "image inspect":
		if args[3] == "{{.Id}}" {
			return []byte(lookup(args[4]) + "\n"), nil
		}
		tags := []string{}
		for _, name := range f.images[args[4]].names {
			if !strings.Contains(name, "@") {
				tags = append(tags, name)
			}
		}
		return json.Marshal(tags)
	case "image rm":
		image := f.images[args[2]]
		if image.containers > 0 || len(image.names) > 1 {
			return nil, exitStatus(125)
		}
		delete(f.images, args[2])
		f.removed = append(f.removed, args[2])
		return nil, nil
	}
	if args[0] == "untag" {
		image := f.images[args[1]]
		image.names = slices.DeleteFunc(image.names, func(name string) bool { return slices.Contains(args[2:], name) })
		return nil, nil
	}
	return nil, fmt.Errorf("unexpected podman call %v", args)
}

func imageID(name string) string { return strings.Repeat(name, 64)[:64] }

func pin(repository, name string) string {
	return "git.example.com/nostreka/tet/" + repository + "@sha256:" + imageID(name)
}

// materializeLauncher installs a Tet-shaped launcher embedding its release pins.
func materializeLauncher(t *testing.T, root, version, app, desktop string) {
	t.Helper()
	release, _ := json.Marshal(map[string]any{"source_commit": version, "app": app, "desktop": desktop,
		"desktop_tag": "localhost/openmausbot/cua-local-vm:driver-0.20.0-v5"})
	body := []byte("#!/usr/bin/python3\nRELEASE = json.loads(r'''" + string(release) + "''')\n")
	sum := sha256.Sum256(body)
	artifact := ServiceArtifact{Family: "tet", Version: version, Variant: "linux-amd64",
		Digest: "sha256:" + hex.EncodeToString(sum[:])}
	if err := MaterializeExecutable(root, artifact, func() (io.ReadCloser, error) {
		return io.NopCloser(bytes.NewReader(body)), nil
	}); err != nil {
		t.Fatal(err)
	}
}

// Catches: retention deleting the current desktop that no container uses
// (alone or shared with a retiring release), a retained fallback's images or
// an image a stopped container still uses; collecting a revision whose image
// Podman refused, whose engine was unreachable, or in a pass that is not a
// promotion, which would orphan its images or delete a reused preload; and
// releasing images when the selected launcher no longer embeds readable pins.
func TestRetainReleasesOnlyImagesOfRetiredRevisions(t *testing.T) {
	root := ServiceRoot(t.TempDir(), "nostreka-tet", "tet")
	revisions := [][3]string{
		{"r0", "", ""},
		{"r1", pin("app", "1"), pin("desktop", "5")},
		{"r2", pin("app", "2"), pin("desktop", "7")},
		{"r3", pin("app", "3"), pin("desktop", "6")},
		{"r4", pin("app", "4"), pin("desktop", "7")},
	}
	base := time.Now().Add(-time.Hour)
	for offset, revision := range revisions {
		if revision[1] == "" {
			materialize(t, root, revision[0])
		} else {
			materializeLauncher(t, root, revision[0], revision[1], revision[2])
		}
		stamp := base.Add(time.Duration(offset) * time.Minute)
		if err := os.Chtimes(RevisionDir(root, revision[0]), stamp, stamp); err != nil {
			t.Fatal(err)
		}
	}
	store := &fakePodman{images: map[string]*storedImage{
		imageID("1"): {names: []string{pin("app", "1")}},
		// An older launcher's desktop tag survived on its own desktop.
		imageID("5"): {names: []string{pin("desktop", "5"), "localhost/openmausbot/cua-local-vm:driver-0.19.0-v1"}},
		imageID("2"): {names: []string{pin("app", "2")}, containers: 1},
		imageID("3"): {names: []string{pin("app", "3")}},
		imageID("6"): {names: []string{pin("desktop", "6")}},
		imageID("4"): {names: []string{pin("app", "4")}, containers: 1},
		// The current desktop, shared with r2 and used by no container.
		imageID("7"): {names: []string{pin("desktop", "7"), "localhost/openmausbot/cua-local-vm:driver-0.20.0-v5"}},
	}}
	podman := &Podman{Socket: "/run/user/1001/podman/podman.sock", Run: store.run}

	// A periodic pass releases no images: an operator may already have
	// preloaded a reused one for the next revision. Only r0, without pins, goes.
	removed, err := Retain(root, "r4", nil, nil)
	if err != nil || !slices.Equal(removed, []string{"r0"}) || !present(t, root, "r1") || !present(t, root, "r2") {
		t.Fatalf("removed %v (%v); r1 and r2 must wait for a promotion", removed, err)
	}
	// A stopped socket is not an empty store.
	unreachable := &Podman{Socket: podman.Socket, Run: func(context.Context, ...string) ([]byte, error) {
		return nil, exitStatus(125)
	}}
	removed, err = Retain(root, "r4", nil, unreachable)
	if err == nil || len(removed) != 0 || !present(t, root, "r1") || !present(t, root, "r2") {
		t.Fatalf("removed %v (%v); r1 and r2 must wait for their engine", removed, err)
	}

	removed, err = Retain(root, "r4", nil, podman)
	if err == nil || !slices.Equal(removed, []string{"r1"}) || !present(t, root, "r2") {
		t.Fatalf("removed %v (%v); r1 must go and r2 must wait for its stopped container", removed, err)
	}
	if !slices.Equal(store.removed, []string{imageID("1"), imageID("5")}) {
		t.Fatalf("released images %v, want only r1's app and desktop", store.removed)
	}

	store.images[imageID("2")].containers = 0
	removed, err = Retain(root, "r4", nil, podman)
	if err != nil || !slices.Equal(removed, []string{"r2"}) ||
		!slices.Equal(store.removed, []string{imageID("1"), imageID("5"), imageID("2")}) {
		t.Fatalf("removed %v (%v); r2's app must go on retry while the current desktop stays", removed, err)
	}

	// A selected launcher without readable pins can no longer tell which of a
	// retiring revision's images it shares, so nothing is released or collected.
	materialize(t, root, "r5")
	removed, err = Retain(root, "r5", nil, podman)
	if err == nil || len(removed) != 0 || !present(t, root, "r3") ||
		store.images[imageID("3")] == nil || store.images[imageID("6")] == nil {
		t.Fatalf("removed %v (%v); r3 and its images must stay", removed, err)
	}
}
