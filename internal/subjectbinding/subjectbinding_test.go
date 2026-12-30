package subjectbinding_test

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/nostreka/wepwawet/internal/subjectbinding"
)

// Catches: a supported subject binding fails to materialize, or a retired/unknown
// binding is accepted by the local closed binding adapter.
func TestMaterializeSupportsOnlyKnownCredentialIdentities(t *testing.T) {
	state, err := subjectbinding.Materialize(t.TempDir(), subjectbinding.OneDev, 1, "credential")
	if err != nil {
		t.Fatal(err)
	}
	if state.Binding != subjectbinding.OneDev || state.Generation != 1 {
		t.Fatalf("state = %+v", state)
	}
	for _, retired := range []string{"kata-agent", "kata-seszat"} {
		if _, err := subjectbinding.Materialize(t.TempDir(), retired, 1, "credential"); err == nil {
			t.Fatalf("retired binding %q was accepted", retired)
		}
	}
}

// Catches: a rotated credential overwriting an unmanaged file, becoming
// selected before its mode-0600 generation is complete, or cleanup deleting a
// path Wepwawet does not own.
func TestMaterializeRotateAndRemove(t *testing.T) {
	home := t.TempDir()
	first, err := subjectbinding.Materialize(home, subjectbinding.OneDev, 1, "first-token")
	if err != nil {
		t.Fatal(err)
	}
	if first.Generation != 1 || first.Path != subjectbinding.TokenPath(home, subjectbinding.OneDev) {
		t.Fatalf("first state = %+v", first)
	}
	assertToken := func(want string) {
		t.Helper()
		body, err := os.ReadFile(subjectbinding.TokenPath(home, subjectbinding.OneDev))
		if err != nil || string(body) != want+"\n" {
			t.Fatalf("token = %q (%v)", body, err)
		}
		info, err := os.Stat(subjectbinding.TokenPath(home, subjectbinding.OneDev))
		if err != nil || info.Mode().Perm() != 0o600 {
			t.Fatalf("token mode = %v (%v)", info.Mode().Perm(), err)
		}
	}
	assertToken("first-token")

	rotated, err := subjectbinding.Materialize(home, subjectbinding.OneDev, 2, "second-token")
	if err != nil || rotated.Generation != 2 {
		t.Fatalf("rotation = %+v (%v)", rotated, err)
	}
	assertToken("second-token")
	if err := os.Chmod(subjectbinding.TokenPath(home, subjectbinding.OneDev), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := subjectbinding.Materialize(home, subjectbinding.OneDev, 2, "second-token"); err == nil {
		t.Fatal("credential with widened mode was accepted")
	}
	if err := os.Chmod(subjectbinding.TokenPath(home, subjectbinding.OneDev), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(subjectbinding.Root(home, subjectbinding.OneDev), "generations", "1")); !os.IsNotExist(err) {
		t.Fatalf("superseded generation remains: %v", err)
	}
	outside := filepath.Join(home, "outside")
	if err := os.Mkdir(outside, 0o700); err != nil {
		t.Fatal(err)
	}
	sentinel := filepath.Join(outside, "keep")
	if err := os.WriteFile(sentinel, []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	generations := filepath.Join(subjectbinding.Root(home, subjectbinding.OneDev), "generations")
	if err := os.RemoveAll(generations); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, generations); err != nil {
		t.Fatal(err)
	}
	if _, err := subjectbinding.Materialize(home, subjectbinding.OneDev, 3, "third-token"); err == nil {
		t.Fatal("symlinked generation directory was accepted")
	}
	if body, err := os.ReadFile(sentinel); err != nil || string(body) != "keep" {
		t.Fatalf("outside path changed: %q (%v)", body, err)
	}
	if err := subjectbinding.Remove(home, subjectbinding.OneDev); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(subjectbinding.Root(home, subjectbinding.OneDev)); !os.IsNotExist(err) {
		t.Fatalf("binding remains after removal: %v", err)
	}

	unmanaged := subjectbinding.Root(home, subjectbinding.OneDev)
	if err := os.MkdirAll(unmanaged, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(unmanaged, "personal"), []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := subjectbinding.Remove(home, subjectbinding.OneDev); err == nil {
		t.Fatal("unmanaged binding root was removed")
	}
}
