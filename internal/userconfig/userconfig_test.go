package userconfig

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Catches: damaged owned bytes or links remaining broken when the same immutable revision is reconciled again.
// Catches: stale ownership deleting adjacent or user-recreated paths.
func TestActivateRepairsOwnedDriftWithoutDestroyingContentBeforeDownload(t *testing.T) {
	home := t.TempDir()
	archive, request := packageFixture(t, map[string]string{
		"payload/starship.toml": "format = '$directory'\n",
		"payload/nvim/init.lua": "vim.opt.number = true\n",
	}, map[string]string{".config/starship.toml": "payload/starship.toml"},
		map[string]string{".config/nvim": "payload/nvim"}, strings.Repeat("1", 40))
	starship := filepath.Join(home, ".config", "starship.toml")
	adjacent := starship + ".wepwawet-linking"
	if err := os.MkdirAll(filepath.Dir(adjacent), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(adjacent, []byte("unmanaged adjacent\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	open := func() (io.ReadCloser, error) { return io.NopCloser(bytes.NewReader(archive)), nil }
	if _, err := Activate(home, request, open); err != nil {
		t.Fatal(err)
	}
	if body, err := os.ReadFile(adjacent); err != nil || string(body) != "unmanaged adjacent\n" {
		t.Fatalf("unmanaged adjacent path changed: %q, %v", body, err)
	}
	if err := os.WriteFile(starship, []byte("damaged\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := Activate(home, request, func() (io.ReadCloser, error) {
		return nil, errors.New("offline")
	}); err == nil {
		t.Fatal("repair unexpectedly succeeded without package bytes")
	}
	if body, err := os.ReadFile(starship); err != nil || string(body) != "damaged\n" {
		t.Fatalf("failed repair destroyed selected content: %q, %v", body, err)
	}
	if _, err := Activate(home, request, open); err != nil {
		t.Fatal(err)
	}
	if body, err := os.ReadFile(starship); err != nil || string(body) != "format = '$directory'\n" {
		t.Fatalf("owned bytes were not repaired: %q, %v", body, err)
	}
	nvim := filepath.Join(home, ".config", "nvim")
	if err := os.Remove(nvim); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(nvim, 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := Activate(home, request, open); err == nil || !strings.Contains(err.Error(), nvim) {
		t.Fatalf("user directory replacement was not refused: %v", err)
	}
	if info, err := os.Lstat(nvim); err != nil || !info.IsDir() {
		t.Fatalf("user directory replacement changed: %v, %v", info, err)
	}
	if err := os.Remove(nvim); err != nil {
		t.Fatal(err)
	}
	if _, err := Activate(home, request, open); err != nil {
		t.Fatal(err)
	}
	if info, err := os.Lstat(nvim); err != nil || info.Mode()&os.ModeSymlink == 0 {
		t.Fatalf("removed directory blocker was not repaired: %v, %v", info, err)
	}
	if err := os.Remove(starship); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(starship, []byte("user replacement\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	archive2, request2 := packageFixture(t, map[string]string{
		"payload/nvim/init.lua": "vim.opt.number = false\n",
	}, nil, map[string]string{".config/nvim": "payload/nvim"}, strings.Repeat("2", 40))
	request2.Deployment, request2.Installation = request.Deployment, request.Installation
	if _, err := activateFixture(home, request2, archive2); err == nil || !strings.Contains(err.Error(), starship) {
		t.Fatalf("retired user file replacement was not refused: %v", err)
	}
	if body, err := os.ReadFile(starship); err != nil || string(body) != "user replacement\n" {
		t.Fatalf("retired user-recreated path changed: %q, %v", body, err)
	}
	root := Root(home, request.Deployment, request.Installation)
	owned, err := readOwnership(root)
	if err != nil || !targetSet(owned.Targets)[".config/starship.toml"] {
		t.Fatalf("unresolved retired ownership was lost: %+v, %v", owned, err)
	}
	if _, err := Observe(home, root); err == nil {
		t.Fatal("observation accepted ownership outside the active manifest")
	}
	if _, err := activateFixture(home, request2, archive2); err == nil || !strings.Contains(err.Error(), starship) {
		t.Fatalf("retry forgot the retired conflict: %v", err)
	}
	if body, err := os.ReadFile(starship); err != nil || string(body) != "user replacement\n" {
		t.Fatalf("stale retired ownership removed user-recreated path: %q, %v", body, err)
	}
	if err := os.Remove(starship); err != nil {
		t.Fatal(err)
	}
	if state, err := activateFixture(home, request2, archive2); err != nil || state.Selected != request2.Version {
		t.Fatalf("explicitly removed retired blocker did not reconcile: %+v, %v", state, err)
	}
}

// Catches: first activation silently replacing an existing user-owned configuration path.
func TestActivateRefusesUnmanagedTarget(t *testing.T) {
	home := t.TempDir()
	target := filepath.Join(home, ".config", "starship.toml")
	if err := os.MkdirAll(filepath.Dir(target), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(target, []byte("personal\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	archive, request := packageFixture(t, map[string]string{"payload/starship.toml": "managed\n"},
		map[string]string{".config/starship.toml": "payload/starship.toml"}, nil, strings.Repeat("3", 40))
	_, err := Activate(home, request, func() (io.ReadCloser, error) {
		return io.NopCloser(bytes.NewReader(archive)), nil
	})
	if err == nil || !strings.Contains(err.Error(), "unmanaged") {
		t.Fatalf("activation error = %v", err)
	}
	if body, err := os.ReadFile(target); err != nil || string(body) != "personal\n" {
		t.Fatalf("unmanaged target changed: %q, %v", body, err)
	}
}

// Catches: removal or directory-to-descendant delivery leaving dangling links,
// mutating old payloads, or leaking empty delivery-owned parents across re-adds.
// Includes withdrawing absent descendants after a user replaces their parent.
func TestActivateReconcilesRemovedAndReshapedMappings(t *testing.T) {
	home := t.TempDir()
	config := filepath.Join(home, ".config")
	legacy := filepath.Join(config, "legacy")
	if err := os.MkdirAll(legacy, 0o700); err != nil {
		t.Fatal(err)
	}
	archive, request := packageFixture(t, map[string]string{
		"payload/fish/config.fish": "old fish\n",
		"payload/mail":             "mail\n",
		"payload/absolute":         "absolute\n",
		"payload/relative":         "relative\n",
		"payload/legacy":           "legacy\n",
		"payload/keep":             "keep\n",
		"payload/foo":              "foo\n",
		"payload/foo-deep":         "foo deep\n",
		"payload/dangling":         "dangling\n",
		"payload/dangling-deep":    "dangling deep\n",
	}, map[string]string{
		".config/mail/deep/prefs":     "payload/mail",
		".config/absolute":            "payload/absolute",
		".config/relative":            "payload/relative",
		".config/legacy/file":         "payload/legacy",
		".config/keep":                "payload/keep",
		".config/foo/bar":             "payload/foo",
		".config/foo/deep/other":      "payload/foo-deep",
		".config/dangling/bar":        "payload/dangling",
		".config/dangling/deep/other": "payload/dangling-deep",
	}, map[string]string{".config/fish": "payload/fish"}, strings.Repeat("4", 40))
	if _, err := activateFixture(home, request, archive); err != nil {
		t.Fatal(err)
	}
	root := Root(home, request.Deployment, request.Installation)
	oldRevision := filepath.Join(root, "revisions", request.Version)
	relative := filepath.Join(config, "relative")
	if err := os.Remove(relative); err != nil {
		t.Fatal(err)
	}
	dangling, err := filepath.Rel(config, filepath.Join(root, "revisions", "missing", "payload", "relative"))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(dangling, relative); err != nil {
		t.Fatal(err)
	}
	foo := filepath.Join(config, "foo")
	danglingParent := filepath.Join(config, "dangling")
	for _, name := range []string{"foo", "dangling"} {
		if err := os.Rename(filepath.Join(config, name), filepath.Join(home, "saved-"+name)); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(foo, []byte("user parent replacement\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	missingParent := filepath.Join(home, "missing-parent")
	if err := os.Symlink(missingParent, danglingParent); err != nil {
		t.Fatal(err)
	}

	archive2, request2 := packageFixture(t, map[string]string{
		"payload/fish-config": "new fish\n", "payload/keep": "keep\n",
	}, map[string]string{
		".config/fish/config.fish": "payload/fish-config", ".config/keep": "payload/keep",
	}, nil, strings.Repeat("5", 40))
	if _, err := Activate(home, request2, func() (io.ReadCloser, error) {
		return nil, errors.New("offline")
	}); err == nil {
		t.Fatal("new revision unexpectedly downloaded")
	}
	for _, name := range []string{"fish", "absolute", "relative"} {
		if _, err := os.Readlink(filepath.Join(config, name)); err != nil {
			t.Fatalf("failed download removed %s: %v", name, err)
		}
	}
	if state, err := activateFixture(home, request2, archive2); err != nil || state.Selected != request2.Version {
		t.Fatalf("reshape failed: %+v, %v", state, err)
	}
	if body, err := os.ReadFile(foo); err != nil || string(body) != "user parent replacement\n" {
		t.Fatalf("ordinary parent replacement changed: %q, %v", body, err)
	}
	if got, err := os.Readlink(danglingParent); err != nil || got != missingParent {
		t.Fatalf("dangling parent replacement changed: %q, %v", got, err)
	}
	withdrawn, err := readOwnership(root)
	if err != nil || len(withdrawn.Targets) != 2 {
		t.Fatalf("absent descendants retained ownership: %+v, %v", withdrawn, err)
	}
	for _, directory := range withdrawn.Directories {
		if directory.Path == ".config/foo" || below(directory.Path, ".config/foo") ||
			directory.Path == ".config/dangling" || below(directory.Path, ".config/dangling") {
			t.Fatalf("absent or replaced parent retained ownership: %+v", directory)
		}
	}
	if body, err := os.ReadFile(filepath.Join(config, "fish", "config.fish")); err != nil || string(body) != "new fish\n" {
		t.Fatalf("descendant mapping = %q, %v", body, err)
	}
	if body, err := os.ReadFile(filepath.Join(oldRevision, "payload", "fish", "config.fish")); err != nil || string(body) != "old fish\n" {
		t.Fatalf("reshape changed old payload: %q, %v", body, err)
	}
	old, err := readReceipt(oldRevision)
	if err != nil {
		t.Fatal(err)
	}
	if err := Validate(oldRevision, old.Manifest); err != nil {
		t.Fatalf("old revision no longer validates: %v", err)
	}
	for _, name := range []string{"absolute", "relative", "mail", "legacy/file"} {
		if _, err := os.Lstat(filepath.Join(config, filepath.FromSlash(name))); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("retired path %s remains: %v", name, err)
		}
	}
	if info, err := os.Stat(legacy); err != nil || !info.IsDir() {
		t.Fatalf("pre-existing empty user directory was removed: %v, %v", info, err)
	}

	archive3, request3 := packageFixture(t, map[string]string{"payload/keep": "keep\n"},
		map[string]string{".config/keep": "payload/keep"}, nil, strings.Repeat("6", 40))
	if _, err := activateFixture(home, request3, archive3); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(filepath.Join(config, "fish")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("empty owned fish parent remains: %v", err)
	}
	for _, parent := range []string{foo, danglingParent} {
		if err := os.Remove(parent); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := activateFixture(home, request, archive); err != nil {
		t.Fatalf("removed mappings could not be re-added: %v", err)
	}
	if info, err := os.Lstat(filepath.Join(config, "fish")); err != nil || info.Mode()&os.ModeSymlink == 0 {
		t.Fatalf("re-added directory mapping = %v, %v", info, err)
	}
	// Older records contain no directory provenance, even for empty parents.
	owned, err := readOwnership(root)
	if err != nil {
		t.Fatal(err)
	}
	owned.Directories = nil
	if err := writeAtomicJSON(filepath.Join(root, ownershipName), owned, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := activateFixture(home, request3, archive3); err != nil {
		t.Fatal(err)
	}
	if info, err := os.Stat(filepath.Join(config, "mail", "deep")); err != nil || !info.IsDir() {
		t.Fatalf("legacy unowned parent was removed: %v, %v", info, err)
	}
}

// Catches: foreign replacements being deleted or forgotten on retry, and
// descendant delivery following a user alias into an immutable revision.
func TestActivatePreservesForeignReplacementsAndOwnershipOnRetry(t *testing.T) {
	home := t.TempDir()
	archive, request := packageFixture(t, map[string]string{
		"payload/keep": "keep\n", "payload/retired": "retired\n",
		"payload/removable": "removable\n", "payload/replaced": "replaced\n",
	}, map[string]string{
		".config/keep": "payload/keep", ".config/retired": "payload/retired",
		".config/removable/deep/file":  "payload/removable",
		".config/replaced-parent/file": "payload/replaced",
	}, nil, strings.Repeat("7", 40))
	if _, err := activateFixture(home, request, archive); err != nil {
		t.Fatal(err)
	}
	config := filepath.Join(home, ".config")
	keep := filepath.Join(config, "keep")
	retired := filepath.Join(config, "retired")
	foreign := filepath.Join(home, "personal")
	if err := os.WriteFile(foreign, []byte("personal\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{keep, retired} {
		if err := os.Remove(name); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink(foreign, keep); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(retired, 0o700); err != nil {
		t.Fatal(err)
	}
	replacedParent := filepath.Join(config, "replaced-parent")
	if err := os.Rename(replacedParent, filepath.Join(home, "saved-parent")); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(replacedParent, 0o700); err != nil {
		t.Fatal(err)
	}
	archive2, request2 := packageFixture(t, map[string]string{
		"payload/keep": "new keep\n", "payload/new": "new\n",
	}, map[string]string{".config/keep": "payload/keep", ".config/new/target": "payload/new"},
		nil, strings.Repeat("8", 40))
	root := Root(home, request.Deployment, request.Installation)
	for attempt := 0; attempt < 2; attempt++ {
		if _, err := activateFixture(home, request2, archive2); err == nil || !strings.Contains(err.Error(), retired) {
			t.Fatalf("retired foreign directory not reported on attempt %d: %v", attempt, err)
		}
		owned, err := readOwnership(root)
		if err != nil {
			t.Fatal(err)
		}
		targets := targetSet(owned.Targets)
		if !targets[".config/retired"] || !targets[".config/keep"] || targets[".config/removable/deep/file"] || targets[".config/new/target"] {
			t.Fatalf("partial reconciliation lost ownership or claimed an uninstalled link: %+v", owned)
		}
		if _, err := Observe(home, root); err == nil {
			t.Fatal("observation accepted unresolved replacements")
		}
	}
	if _, err := os.Lstat(filepath.Join(config, "removable")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("partial removal did not clean owned parents: %v", err)
	}
	if info, err := os.Stat(replacedParent); err != nil || !info.IsDir() {
		t.Fatalf("different parent identity was removed: %v, %v", info, err)
	}
	if err := os.Remove(retired); err != nil {
		t.Fatal(err)
	}
	if _, err := activateFixture(home, request2, archive2); err == nil || !strings.Contains(err.Error(), keep) {
		t.Fatalf("active foreign link was not refused: %v", err)
	}
	if got, err := os.Readlink(keep); err != nil || got != foreign {
		t.Fatalf("foreign link changed: %q, %v", got, err)
	}
	if body, err := os.ReadFile(foreign); err != nil || string(body) != "personal\n" {
		t.Fatalf("foreign bytes changed: %q, %v", body, err)
	}
	if got, err := os.Readlink(filepath.Join(root, "active")); err != nil || filepath.Base(got) != request.Version {
		t.Fatalf("conflicting activation selected new bytes: %q, %v", got, err)
	}
	if err := os.Remove(keep); err != nil {
		t.Fatal(err)
	}
	if _, err := activateFixture(home, request2, archive2); err != nil {
		t.Fatalf("explicitly removed replacements still block activation: %v", err)
	}
	owned, err := readOwnership(root)
	if err != nil || !targetSet(owned.Targets)[".config/new/target"] {
		t.Fatalf("installed new link was not recorded: %+v, %v", owned, err)
	}

	oldRevision := filepath.Join(root, "revisions", request.Version)
	alias := filepath.Join(config, "alias")
	if err := os.Symlink(filepath.Join(oldRevision, "payload"), alias); err != nil {
		t.Fatal(err)
	}
	archive3, request3 := packageFixture(t, map[string]string{
		"payload/keep": "keep\n", "payload/child": "child\n",
	}, map[string]string{".config/keep": "payload/keep", ".config/alias/nested/file": "payload/child"},
		nil, strings.Repeat("9", 40))
	if _, err := activateFixture(home, request3, archive3); err == nil || !strings.Contains(err.Error(), "immutable") || !strings.Contains(err.Error(), ".config/alias/nested/file") {
		t.Fatalf("payload parent alias was not refused: %v", err)
	}
	old, err := readReceipt(oldRevision)
	if err != nil {
		t.Fatal(err)
	}
	if err := Validate(oldRevision, old.Manifest); err != nil {
		t.Fatalf("foreign alias allowed writes to immutable payload: %v", err)
	}
	if _, err := os.Readlink(alias); err != nil {
		t.Fatalf("foreign parent alias was removed: %v", err)
	}
}

func activateFixture(home string, request Request, archive []byte) (State, error) {
	return Activate(home, request, func() (io.ReadCloser, error) {
		return io.NopCloser(bytes.NewReader(archive)), nil
	})
}

func packageFixture(t *testing.T, contents, files, directories map[string]string, commit string) ([]byte, Request) {
	t.Helper()
	root := t.TempDir()
	for name, body := range contents {
		full := filepath.Join(root, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	manifest, err := BuildManifest(root, "dotfiles", commit, VariantUserLinux, files, directories)
	if err != nil {
		t.Fatal(err)
	}
	var archive bytes.Buffer
	if err := Pack(root, manifest, &archive); err != nil {
		t.Fatal(err)
	}
	if _, err := Inspect(bytes.NewReader(archive.Bytes())); err != nil {
		t.Fatalf("packed archive does not inspect: %v", err)
	}
	digest := sha256.Sum256(archive.Bytes())
	request := Request{Deployment: "dotfiles", Installation: "home", Configuration: "dotfiles",
		Variant: VariantUserLinux, Version: commit, SourceCommit: commit,
		Digest: "sha256:" + hex.EncodeToString(digest[:])}
	return archive.Bytes(), request
}
