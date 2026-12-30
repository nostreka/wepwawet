package hostapp

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func materialize(t *testing.T, root, version string) {
	t.Helper()
	body := []byte("#!/bin/sh\nexit 0 # " + version + "\n")
	sum := sha256.Sum256(body)
	artifact := ServiceArtifact{Family: "toolbox", Version: version, Variant: "linux-amd64",
		Digest: "sha256:" + hex.EncodeToString(sum[:])}
	if err := MaterializeExecutable(root, artifact, func() (io.ReadCloser, error) {
		return io.NopCloser(bytes.NewReader(body)), nil
	}); err != nil {
		t.Fatal(err)
	}
}

func present(t *testing.T, root, version string) bool {
	t.Helper()
	_, err := os.Stat(RevisionDir(root, version))
	return err == nil
}

// Catches: host service retention deleting a revision that is running, that a
// deployment may still need as its fallback, whose bytes no longer match its
// receipt, or that Wepwawet never materialized at all -- and a repeated pass
// removing anything it already collected.
func TestRetainCollectsOnlySupersededOwnedRevisions(t *testing.T) {
	home := t.TempDir()
	root := ServiceRoot(home, "toolbox", "toolbox")
	for _, version := range []string{"1.0.0", "2.0.0", "3.0.0", "4.0.0", "5.0.0"} {
		materialize(t, root, version)
	}
	if err := SelectService(root, "4.0.0"); err != nil {
		t.Fatal(err)
	}

	// 5.0.0 stops matching its receipt, so it is drift the executor must keep.
	modified := filepath.Join(RevisionDir(root, "5.0.0"), serviceExecutable)
	if err := os.WriteFile(modified, []byte("#!/bin/sh\nexit 1\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	materialize(t, root, "6.0.0")
	if err := os.WriteFile(filepath.Join(RevisionDir(root, "6.0.0"), "operator-note"), []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	// A directory Wepwawet never materialized is never collected.
	unowned := RevisionDir(root, "manual")
	if err := os.MkdirAll(unowned, 0o755); err != nil {
		t.Fatal(err)
	}

	// 3.0.0 is the newest revision other than the selected one, so it is the
	// fallback; 1.0.0 and 2.0.0 are older, and 2.0.0 is still running.
	base := time.Now().Add(-time.Hour)
	for offset, version := range []string{"1.0.0", "2.0.0", "3.0.0"} {
		stamp := base.Add(time.Duration(offset) * time.Minute)
		if err := os.Chtimes(RevisionDir(root, version), stamp, stamp); err != nil {
			t.Fatal(err)
		}
	}

	selected, err := Selected(root)
	if err != nil {
		t.Fatal(err)
	}
	if selected != "4.0.0" {
		t.Fatalf("selected revision is %q, want 4.0.0", selected)
	}

	removed, err := Retain(root, selected, []string{"2.0.0"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(removed) != 1 || removed[0] != "1.0.0" {
		t.Fatalf("removed %v, want [1.0.0]", removed)
	}
	for _, version := range []string{"2.0.0", "3.0.0", "4.0.0", "5.0.0", "6.0.0", "manual"} {
		if !present(t, root, version) {
			t.Fatalf("revision %s was collected but must be preserved", version)
		}
	}
	if present(t, root, "1.0.0") {
		t.Fatal("revision 1.0.0 was reported removed but is still on disk")
	}

	// A retry after the collection is a no-op rather than a second deletion.
	removed, err = Retain(root, selected, []string{"2.0.0"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(removed) != 0 {
		t.Fatalf("a repeated retention pass removed %v, want nothing", removed)
	}
}

// Catches: a missing or foreign selector reading as "nothing is selected" and
// authorizing retention to collect every revision of a live service.
func TestRetentionRefusesWithoutASelectedRevision(t *testing.T) {
	home := t.TempDir()
	root := ServiceRoot(home, "toolbox", "toolbox")
	materialize(t, root, "1.0.0")

	if _, err := Selected(root); err == nil {
		t.Fatal("an absent selector must not report a selected revision")
	}
	if err := os.Symlink("/etc", Selector(root)); err != nil {
		t.Fatal(err)
	}
	if _, err := Selected(root); err == nil {
		t.Fatal("a selector outside releases/ must not report a selected revision")
	}
	if _, err := Retain(root, "", nil, nil); err == nil {
		t.Fatal("retention must refuse an empty selection")
	}
	if !present(t, root, "1.0.0") {
		t.Fatal("a refused retention pass must leave every revision on disk")
	}
}
