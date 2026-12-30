package agentinstall

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/nostreka/wepwawet/internal/operationfailure"
)

// Catches: a failed bundle replacing the previous live selector, executable
// helpers losing their mode, or local drift passing exact readback.
func TestActivatePreservesLiveAndReadsBackExactState(t *testing.T) {
	home := t.TempDir()
	// Catches: an installed plugin remains disabled, making its MCP tools absent.
	fakeHarnesses(t)
	capabilities := []string{"work", "infra-read"}
	commit1 := "1111111111111111111111111111111111111111"
	bundle1, digest1 := testBundle(t, commit1, capabilities)
	oldPlugin := filepath.Join(home, ".local", "share", "agent-substrate", "craft")
	if err := os.MkdirAll(oldPlugin, 0o700); err != nil {
		t.Fatal(err)
	}
	markerDir := filepath.Join(home, ".local", "state", "agent-substrate", "targets")
	if err := os.MkdirAll(markerDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(markerDir, "hickory.json"),
		[]byte(`{"repo":"agent-substrate","controller":"local-pull"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(home, ".agents", "plugins"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(oldPlugin, filepath.Join(home, ".agents", "plugins", "craft")); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(home, ".agents", "plugins", "agent-memory"), nil, 0o600); err == nil {
		// Absence only adopts the previous controller's link, never arbitrary data.
		if err := os.Remove(filepath.Join(home, ".agents", "plugins", "agent-memory")); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(oldPlugin, filepath.Join(home, ".agents", "plugins", "agent-memory")); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.MkdirAll(filepath.Join(home, ".codex"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(home, ".codex", "AGENTS.md"), []byte("old local-pull output\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	claudeCache := filepath.Join(home, ".claude", "plugins", "cache", "jamie-local", "craft", "0.1.0")
	if err := os.MkdirAll(claudeCache, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(claudeCache, "stale"), []byte("old cache\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	codexCache := filepath.Join(home, ".codex", "plugins", "cache", "jamie-local", "craft", "0.1.0")
	if err := os.MkdirAll(codexCache, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(codexCache, "stale"), []byte("old cache\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	request1 := Request{Deployment: "agent-platform", Installation: "hickory",
		Configuration: "jamie-infra-operator", Surface: SurfaceUserLinux,
		Version: commit1, Digest: digest1,
		SourceCommit: commit1, Capabilities: capabilities, BindingDigest: BindingDigest()}
	state, err := Activate(home, request1, bytesOpen(bundle1))
	if err != nil {
		t.Fatal(err)
	}
	if state.Selected != commit1 || state.SourceCommit != commit1 || state.Digest != digest1 {
		t.Fatalf("state = %+v", state)
	}
	if _, err := os.Lstat(filepath.Join(home, ".agents", "plugins", "agent-memory")); !os.IsNotExist(err) {
		t.Fatal("obsolete Memory link was not removed")
	}
	helper := filepath.Join(home, ".agents", "plugins", "craft", "scripts", "helper")
	if info, err := os.Stat(helper); err != nil || info.Mode().Perm() != 0o700 {
		t.Fatalf("executable helper mode = %v, %v", info, err)
	}
	if info, err := os.Lstat(claudeCache); err != nil || info.Mode()&os.ModeSymlink == 0 {
		t.Fatalf("Claude cache was not linked to the active bundle: %v, %v", info, err)
	}
	if info, err := os.Lstat(codexCache); err != nil || info.Mode()&os.ModeSymlink == 0 {
		t.Fatalf("Codex cache was not linked to the active bundle: %v, %v", info, err)
	}
	registry, err := os.ReadFile(filepath.Join(home, ".claude", "plugins", "installed_plugins.json"))
	if err != nil || !bytes.Contains(registry, []byte(commit1)) || bytes.Contains(registry, []byte("agent-memory")) {
		t.Fatalf("Claude registry does not select the active bundle: %s, %v", registry, err)
	}
	settings := filepath.Join(home, ".claude", "settings.json")
	if err := os.WriteFile(settings, []byte(`{"enabledPlugins":{"craft@jamie-local":false}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Observe(home, Root(home, request1.Deployment, request1.Installation)); err == nil {
		t.Fatal("disabled managed Claude plugin passed readback")
	}
	if _, err := Activate(home, request1, bytesOpen(bundle1)); err != nil {
		t.Fatalf("reactivate disabled Claude plugin: %v", err)
	}

	commit2 := "2222222222222222222222222222222222222222"
	bundle2, digest2 := testBundle(t, commit2, []string{"work"})
	request2 := request1
	request2.Version, request2.SourceCommit, request2.Digest = commit2, commit2, digest2
	if _, err := Activate(home, request2, bytesOpen(bundle2)); err == nil {
		t.Fatal("accepted a bundle whose capabilities differ from the requested agent capabilities")
	}
	root := Root(home, request1.Deployment, request1.Installation)
	state, err = Observe(home, root)
	if err != nil || state.Selected != commit1 {
		t.Fatalf("failed activation changed live: %+v %v", state, err)
	}

	if err := os.Remove(filepath.Join(home, ".codex", "AGENTS.md")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("/tmp/not-managed", filepath.Join(home, ".codex", "AGENTS.md")); err != nil {
		t.Fatal(err)
	}
	if _, err := Observe(home, root); err == nil {
		t.Fatal("target drift passed exact readback")
	}
}

// Catches: a leftover local-pull marker allowing Wepwawet to delete an
// unmanaged directory outside the harness plugin caches it replaces.
func TestActivateOnlyAdoptsLegacyHarnessCacheDirectories(t *testing.T) {
	home := t.TempDir()
	markerDir := filepath.Join(home, ".local", "state", "agent-substrate", "targets")
	if err := os.MkdirAll(markerDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(markerDir, "hickory.json"),
		[]byte(`{"repo":"agent-substrate","controller":"local-pull"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	plugin := filepath.Join(home, ".agents", "plugins", "craft")
	if err := os.MkdirAll(plugin, 0o700); err != nil {
		t.Fatal(err)
	}
	sentinel := filepath.Join(plugin, "keep")
	if err := os.WriteFile(sentinel, []byte("unmanaged\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	commit := "1111111111111111111111111111111111111111"
	capabilities := []string{"work", "infra-read"}
	bundle, digest := testBundle(t, commit, capabilities)
	request := Request{Deployment: "agent-platform", Installation: "hickory",
		Configuration: "jamie-infra-operator", Surface: SurfaceUserLinux,
		Version: commit, Digest: digest,
		SourceCommit: commit, Capabilities: capabilities, BindingDigest: BindingDigest()}
	if _, err := Activate(home, request, bytesOpen(bundle)); err == nil {
		t.Fatal("adopted an unmanaged directory outside a legacy harness cache")
	}
	if body, err := os.ReadFile(sentinel); err != nil || string(body) != "unmanaged\n" {
		t.Fatalf("unmanaged directory changed: %q, %v", body, err)
	}
}

// Catches: bundle activation leaves Claude plugins without their local marketplace,
// including replacement of an obsolete source and subsequent revision selection.
func TestActivateRegistersClaudeMarketplace(t *testing.T) {
	fakeHarnesses(t)
	home := t.TempDir()
	root := Root(home, "agent-platform", "hickory")
	path := filepath.Join(home, ".claude", "plugins", "known_marketplaces.json")
	for _, commit := range []string{"1111111111111111111111111111111111111111", "2222222222222222222222222222222222222222"} {
		if commit[0] == '2' {
			if err := os.WriteFile(path, []byte(`{"jamie-local":{"source":{"source":"git","url":"https://retired.invalid/repo"}},"owner":{"source":{"source":"directory","path":"/owner"}}}`), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		bundle, digest := testBundle(t, commit, []string{"work"})
		request := Request{Deployment: "agent-platform", Installation: "hickory", Configuration: "jamie-infra-operator", Surface: SurfaceUserLinux, Version: commit, Digest: digest, SourceCommit: commit, Capabilities: []string{"work"}, BindingDigest: BindingDigest()}
		if _, err := Activate(home, request, bytesOpen(bundle)); err != nil {
			t.Fatal(err)
		}
		body, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		var registry map[string]struct {
			Source struct {
				Source string `json:"source"`
				Path   string `json:"path"`
			} `json:"source"`
		}
		if err := json.Unmarshal(body, &registry); err != nil {
			t.Fatal(err)
		}
		source := registry["jamie-local"].Source
		if source.Source != "directory" || source.Path != filepath.Join(root, "active", "payload", "plugins") {
			t.Fatalf("wrong marketplace: %s", body)
		}
		if registry["owner"].Source.Path != "/owner" {
			t.Fatalf("owner marketplace lost: %s", body)
		}
	}
}

// Catches: missing or redirected Claude marketplace registration still reports healthy.
func TestObserveRejectsClaudeMarketplaceDrift(t *testing.T) {
	fakeHarnesses(t)
	home := t.TempDir()
	commit := "1111111111111111111111111111111111111111"
	bundle, digest := testBundle(t, commit, []string{"work"})
	request := Request{Deployment: "agent-platform", Installation: "hickory", Configuration: "jamie-infra-operator", Surface: SurfaceUserLinux, Version: commit, Digest: digest, SourceCommit: commit, Capabilities: []string{"work"}, BindingDigest: BindingDigest()}
	if _, err := Activate(home, request, bytesOpen(bundle)); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(home, ".claude", "plugins", "known_marketplaces.json")
	want := filepath.Join(Root(home, request.Deployment, request.Installation), "active", "payload", "plugins")
	// A stale user declaration can override a correct installed registry.
	settings := filepath.Join(home, ".claude", "settings.json")
	validSettings, err := os.ReadFile(settings)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(settings, []byte(`{"enabledPlugins":{"craft@jamie-local":true},"extraKnownMarketplaces":{"jamie-local":{"source":{"source":"directory","path":"/old-local-pull"}}}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Observe(home, Root(home, request.Deployment, request.Installation)); err == nil {
		t.Fatal("stale Claude settings marketplace passed readback")
	}
	if err := os.WriteFile(settings, validSettings, 0o600); err != nil {
		t.Fatal(err)
	}
	for _, body := range []string{`{}`, fmt.Sprintf(`{"jamie-local":{"source":{"source":"directory","path":"/stale"},"installLocation":%q}}`, want), fmt.Sprintf(`{"jamie-local":{"source":{"source":"git","path":%q},"installLocation":%q}}`, want, want)} {
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := Observe(home, Root(home, request.Deployment, request.Installation)); err == nil {
			t.Fatalf("marketplace drift passed readback: %s", body)
		}
	}
}

func prepareUpdate(t *testing.T, edit func(*Manifest)) (string, string, func() (State, error)) {
	t.Helper()
	home := t.TempDir()
	t.Setenv("HOME", home)
	fakeHarnesses(t)
	request := Request{Deployment: "agent-platform", Installation: "test", Configuration: "jamie-infra-operator",
		Surface: SurfaceUserLinux, Version: "one", SourceCommit: "one", BindingDigest: BindingDigest()}
	bundle, digest := testBundle(t, "one", nil)
	request.Digest = digest
	if _, err := Activate(home, request, bytesOpen(bundle)); err != nil {
		t.Fatal(err)
	}
	root := Root(home, request.Deployment, request.Installation)
	bundle, digest = testBundle(t, "two", nil, edit)
	request.Version, request.SourceCommit, request.Digest = "two", "two", digest
	return home, root, func() (State, error) { return Activate(home, request, bytesOpen(bundle)) }
}

// Catches retired links surviving an update or a retry writing through a former directory link into the old revision.
func TestActivateRetiresAndReshapesLinksOnRetry(t *testing.T) {
	home, root, activate := prepareUpdate(t, func(m *Manifest) {
		m.ManagedFiles[0].Target = ".agents/plugins/craft/SKILL.md"
		m.ManagedLinks = m.ManagedLinks[2:]
	})
	// Fail after link preparation but before the selector moves.
	registry := filepath.Join(home, ".claude/plugins/installed_plugins.json")
	if err := os.WriteFile(registry, []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := activate(); err == nil || !strings.Contains(err.Error(), "Claude plugin registry") {
		t.Fatalf("expected registry failure, got %v", err)
	}
	if link, err := os.Readlink(filepath.Join(root, "active")); err != nil || link != "revisions/one" {
		t.Fatalf("interrupted selection = %q, %v", link, err)
	}
	if err := os.Remove(registry); err != nil {
		t.Fatal(err)
	}
	if state, err := activate(); err != nil || state.Selected != "two" {
		t.Fatalf("retry = %+v, %v", state, err)
	}
	for _, path := range []string{".codex/AGENTS.md", ".codex/plugins/cache/jamie-local/craft/0.1.0"} {
		if _, err := os.Lstat(filepath.Join(home, path)); !os.IsNotExist(err) {
			t.Fatalf("retired link %s remains: %v", path, err)
		}
	}
	if body, err := os.ReadFile(filepath.Join(root, "revisions/one/payload/plugins/craft/SKILL.md")); err != nil || string(body) != "skill\n" {
		t.Fatalf("old revision changed: %q, %v", body, err)
	}
}

// Catches retirement treating a regular file or a link to another managed source as owned.
func TestActivateRefusesForeignRetiredTargets(t *testing.T) {
	home, root, activate := prepareUpdate(t, func(m *Manifest) { m.ManagedLinks = m.ManagedLinks[1:] })
	path := filepath.Join(home, ".agents/plugins/craft")
	expectConflict := func(path string) {
		t.Helper()
		if _, err := activate(); err == nil || !strings.Contains(err.Error(), path) {
			t.Fatalf("expected conflict at %s, got %v", path, err)
		}
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	expectConflict(path)
	if body, err := os.ReadFile(path); err != nil || string(body) != "keep" {
		t.Fatalf("file changed: %q, %v", body, err)
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	for _, conflict := range []struct{ path, link string }{
		{path, filepath.Join(root, "active/payload/instructions/codex.md")},
		{path, root + "/active/payload/plugins/../plugins/craft"},
		// This path was only ever listed as absent.
		{filepath.Join(home, ".agents/plugins/agent-memory"), filepath.Join(root, "active/payload/plugins/craft")},
	} {
		if err := os.Symlink(conflict.link, conflict.path); err != nil {
			t.Fatal(err)
		}
		expectConflict(conflict.path)
		if got, err := os.Readlink(conflict.path); err != nil || got != conflict.link {
			t.Fatalf("link changed: %q, %v", got, err)
		}
		if err := os.Remove(conflict.path); err != nil {
			t.Fatal(err)
		}
	}
}

// Catches: a bundle that drops its jamie-local plugins leaving the retired
// marketplaces, registrations or caches behind (also after the marketplace root
// was pruned), moving the selector over unmanaged cache files or without the
// Codex that must retire its configured entries, or the cleanup
// touching the owner's entries.
func TestActivateRetiresLocalMarketplaces(t *testing.T) {
	t.Setenv(EnvAgentMarketplace, "jamie-local")
	home, root, activate := prepareUpdate(t, func(m *Manifest) { m.ManagedLinks = m.ManagedLinks[:1] })
	write := func(path, body string) {
		t.Helper()
		dir := strings.HasSuffix(path, "/")
		path = filepath.Join(home, path)
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if dir {
			if err := os.Mkdir(path, 0o700); err != nil {
				t.Fatal(err)
			}
			return
		}
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	// What the harness CLIs leave behind for the plugins this update retires,
	// with the old marketplace root already pruned.
	write(".codex/.fake-pruned", "")
	write(".codex/config.toml", "[plugins.\"tool@owner\"]\n[plugins.\"craft@jamie-local\"]\n[marketplaces.owner]\n[marketplaces.jamie-local]\n")
	write(".codex/plugins/cache/jamie-local/memory/1.0.0/SKILL.md", "cached\n")
	write(".codex/plugins/cache/owner/tool/1.0.0/SKILL.md", "owner\n")
	write(".claude/plugins/installed_plugins.json", `{"version":2,"plugins":{"craft@jamie-local":[{"scope":"user"}],"tool@owner":[{"scope":"user","installedAt":1734567890123}]}}`)
	write(".claude/settings.json", `{"model":"opus","permissions":{"allow":["Bash(ls)"]},"enabledPlugins":{"craft@jamie-local":true,"tool@owner":true},"extraKnownMarketplaces":{"jamie-local":{"source":{"source":"directory","path":"/old"}},"owner":{"source":{"source":"directory","path":"/owner"}}}}`)
	path := os.Getenv("PATH")
	t.Setenv("PATH", t.TempDir())
	if _, err := codexExecutable(home); err == nil {
		t.Log("a system Codex is installed; skipping the missing-Codex check")
	} else if _, err := activate(); !errors.Is(err, operationfailure.ErrCodexInstallerUnavailable) {
		t.Fatalf("expected missing Codex failure, got %v", err)
	}
	t.Setenv("PATH", path)
	if link, err := os.Readlink(filepath.Join(root, "active")); err != nil || link != "revisions/one" {
		t.Fatalf("selector moved without Codex: %q, %v", link, err)
	}
	// Stale version symlinks pointing into this installation's active plugins
	// directory must be cleared alongside empty cache directories on retirement.
	staleLink := filepath.Join(home, ".claude/plugins/cache/jamie-local/craft/0.0.1")
	if err := os.Symlink(filepath.Join(root, "active/payload/plugins/craft"), staleLink); err != nil {
		t.Fatal(err)
	}
	staleOldPluginDir := filepath.Join(home, ".claude/plugins/cache/jamie-local/retired-plugin")
	if err := os.MkdirAll(staleOldPluginDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(root, "active/payload/plugins/retired-plugin"), filepath.Join(staleOldPluginDir, "0.2.0")); err != nil {
		t.Fatal(err)
	}
	write(".claude/plugins/cache/jamie-local/notes.txt", "unmanaged\n")
	if _, err := activate(); err == nil || !strings.Contains(err.Error(), "notes.txt") {
		t.Fatalf("expected unmanaged cache failure, got %v", err)
	}
	if link, err := os.Readlink(filepath.Join(root, "active")); err != nil || link != "revisions/one" {
		t.Fatalf("selector moved over unmanaged cache: %q, %v", link, err)
	}
	// Preflight must reject unmanaged cache content before mutating managed links or Codex state.
	if _, err := os.Lstat(filepath.Join(home, ".claude/plugins/cache/jamie-local/craft/0.1.0")); err != nil {
		t.Fatalf("managed link mutated despite preflight failure: %v", err)
	}
	if body, err := os.ReadFile(filepath.Join(home, ".codex/config.toml")); err != nil || !strings.Contains(string(body), "craft@jamie-local") {
		t.Fatalf("Codex state mutated despite preflight failure: %s, %v", body, err)
	}
	if err := os.Remove(filepath.Join(home, ".claude/plugins/cache/jamie-local/notes.txt")); err != nil {
		t.Fatal(err)
	}
	if state, err := activate(); err != nil || state.Selected != "two" {
		t.Fatalf("activate = %+v, %v", state, err)
	}
	for path, want := range map[string]string{
		".codex/config.toml":                      "[plugins.\"tool@owner\"]\n[marketplaces.owner]",
		".claude/settings.json":                   `{"enabledPlugins":{"tool@owner":true},"extraKnownMarketplaces":{"owner":{"source":{"path":"/owner","source":"directory"}}},"model":"opus","permissions":{"allow":["Bash(ls)"]}}`,
		".claude/plugins/known_marketplaces.json": `{"owner":{"source":{"path":"/owner","source":"directory"}}}`,
		".claude/plugins/installed_plugins.json":  `{"plugins":{"tool@owner":[{"installedAt":1734567890123,"scope":"user"}]},"version":2}`,
	} {
		if body, err := os.ReadFile(filepath.Join(home, path)); err != nil || strings.TrimSpace(string(body)) != want {
			t.Fatalf("%s = %s, %v", path, body, err)
		}
	}
	for _, path := range []string{".codex/plugins/cache/jamie-local", ".claude/plugins/cache/jamie-local"} {
		if _, err := os.Lstat(filepath.Join(home, path)); !os.IsNotExist(err) {
			t.Fatalf("retired %s remains: %v", path, err)
		}
	}
	if _, err := os.Stat(filepath.Join(home, ".codex/plugins/cache/owner/tool/1.0.0/SKILL.md")); err != nil {
		t.Fatalf("owner Codex cache lost: %v", err)
	}
	// Observe must reject each stale entry, and activation must clear it again.
	if err := os.Remove(filepath.Join(home, ".codex/.fake-pruned")); err != nil {
		t.Fatal(err)
	}
	for _, stale := range []struct {
		path, body string
		noCodex    bool
	}{
		{".codex/config.toml", "[marketplaces.jamie-local]\n", false},
		{".codex/config.toml", "[plugins.'craft@jamie-local']\n", true},
		{".codex/config.toml", "[plugins]\n\"craft@jamie-local\" = { enabled = true }\n", false},
		{".codex/config.toml", "[plugins]\n\"craft@jamie-local\" = { enabled = true }\n", true},
		{".codex/config.toml", "plugins.'craft@jamie-local'.enabled = true\n", true},
		{".codex/config.toml", "plugins = { \"craft@jamie-local\" = { enabled = true } }\n", true},
		{".codex/config.toml", "marketplaces = { jamie-local = { source = \"/old\" } }\n", false},
		{".codex/config.toml", "[marketplaces]\njamie-local = { source = \"/old\" }\n", false},
		{".codex/plugins/cache/jamie-local/craft/0.1.0/SKILL.md", "cached\n", false},
		{".claude/plugins/cache/jamie-local/craft/0.1.0/", "", false},
		{".claude/plugins/installed_plugins.json", `{"version":2,"plugins":{"craft@jamie-local":[]}}`, false},
		{".claude/plugins/known_marketplaces.json", `{"jamie-local":{}}`, false},
		{".claude/settings.json", `{"enabledPlugins":{"craft@jamie-local":true}}`, false},
		{".claude/settings.json", `{"extraKnownMarketplaces":{"jamie-local":{}}}`, false},
	} {
		write(stale.path, stale.body)
		if stale.noCodex {
			t.Setenv("PATH", t.TempDir())
		}
		if _, err := Observe(home, root); err == nil {
			t.Fatalf("stale %s %s passed readback", stale.path, stale.body)
		}
		t.Setenv("PATH", path)
		if _, err := activate(); err != nil {
			t.Fatalf("clear stale %s %s: %v", stale.path, stale.body, err)
		}
	}
}

// Catches: retirement following a symlinked cache, config or settings path out
// of the home, or dropping data trailing a settings object, instead of refusing.
func TestActivateRefusesUnsafeRetirementPaths(t *testing.T) {
	t.Setenv(EnvAgentMarketplace, "jamie-local")
	home, root, activate := prepareUpdate(t, func(m *Manifest) { m.ManagedLinks = m.ManagedLinks[:1] })
	if _, err := activate(); err != nil {
		t.Fatal(err)
	}
	for _, unsafe := range []struct{ path, kept, body string }{
		{".codex/plugins/cache/jamie-local", "cache/keep", "keep\n"},
		{".claude/plugins/cache/jamie-local", "cache/keep", "keep\n"},
		{".claude/plugins/cache/jamie-local/craft/0.0.1", "cache/keep", "keep\n"},
		{".codex/config.toml", "config.toml", "[plugins.\"craft@jamie-local\"]\n"},
		{".claude/settings.json", "settings.json", `{"enabledPlugins":{"craft@jamie-local":true}}`},
		{".claude/settings.json", "", `{"model":"opus"}{"enabledPlugins":{"craft@jamie-local":true}}`},
	} {
		path := filepath.Join(home, unsafe.path)
		if err := os.RemoveAll(path); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		kept := path
		if unsafe.kept != "" {
			outside := t.TempDir()
			kept = filepath.Join(outside, unsafe.kept)
			if err := os.MkdirAll(filepath.Dir(kept), 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(filepath.Join(outside, strings.Split(unsafe.kept, "/")[0]), path); err != nil {
				t.Fatal(err)
			}
		}
		if err := os.WriteFile(kept, []byte(unsafe.body), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := activate(); err == nil {
			t.Fatalf("retirement accepted unsafe %s", unsafe.path)
		}
		if body, err := os.ReadFile(kept); err != nil || string(body) != unsafe.body {
			t.Fatalf("unsafe %s changed: %q, %v", unsafe.path, body, err)
		}
		if err := os.RemoveAll(path); err != nil {
			t.Fatal(err)
		}
		if strings.HasPrefix(unsafe.path, ".claude/plugins/cache/jamie-local/") {
			if err := os.RemoveAll(filepath.Join(home, ".claude/plugins/cache/jamie-local")); err != nil {
				t.Fatal(err)
			}
		}
	}
	// A traversal symlink inside the Claude cache pointing outside active/payload/plugins must also be refused.
	traversal := filepath.Join(home, ".claude/plugins/cache/jamie-local/craft/0.0.2")
	if err := os.MkdirAll(filepath.Dir(traversal), 0o700); err != nil {
		t.Fatal(err)
	}
	traversalTarget := root + "/active/payload/plugins/../instructions/codex.md"
	if err := os.Symlink(traversalTarget, traversal); err != nil {
		t.Fatal(err)
	}
	if _, err := activate(); err == nil {
		t.Fatalf("retirement accepted traversal symlink %s", traversalTarget)
	}
	if got, err := os.Readlink(traversal); err != nil || got != traversalTarget {
		t.Fatalf("traversal symlink changed: %q, %v", got, err)
	}
}

func fakeHarnesses(t *testing.T) {
	t.Helper()
	bin := t.TempDir()
	// Codex keeps marketplaces and installed plugins in config.toml, where any
	// line naming them belongs to their entry; with the marketplace root pruned
	// its list commands fail while removal still works.
	if err := os.WriteFile(filepath.Join(bin, "codex"), []byte(`#!/bin/sh
set -eu
config="$CODEX_HOME/config.toml"
has() { grep -v "$2" "$config" 2>/dev/null | grep -qF "$1"; }
drop() { grep -vF "$1" "$config" > "$config.tmp" || true; mv "$config.tmp" "$config"; }
if has jamie-local @ && test -e "$CODEX_HOME/.fake-pruned" && test "$2" != remove && test "$3" != remove; then
 echo 'marketplace root does not contain a supported manifest' >&2
 exit 1
fi
case "$*" in
"plugin marketplace list --json")
 if has jamie-local @; then
  printf '{"marketplaces":[{"name":"owner","root":"/owner"},{"name":"jamie-local","root":"/old"}]}\n'
 else
  printf '{"marketplaces":[{"name":"owner","root":"/owner"}]}\n'
 fi ;;
"plugin list --marketplace jamie-local --json")
 if has craft@jamie-local '^$'; then
  printf '{"installed":[{"name":"craft","marketplaceName":"jamie-local","installed":true,"enabled":true}]}\n'
 else
  printf '{"installed":[]}\n'
 fi ;;
"plugin remove craft@jamie-local --json") drop craft@jamie-local ;;
"plugin marketplace remove jamie-local --json")
 if grep -qF '@jamie-local' "$config"; then exit 1; fi
 drop jamie-local ;;
*) exit 1 ;;
esac
`), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(bin, "claude"), []byte(`#!/bin/sh
set -eu
if test "$1 $2 $3" = "plugin marketplace add"; then
 test -f "$4/.claude-plugin/marketplace.json"
 printf '{"extraKnownMarketplaces":{"jamie-local":{"source":{"source":"directory","path":"%s"}}},"enabledPlugins":{"craft@jamie-local":false}}\n' "$4" > "$CLAUDE_CONFIG_DIR/settings.json"
 printf '{"jamie-local":{"source":{"source":"directory","path":"%s"},"installLocation":"%s"},"owner":{"source":{"source":"directory","path":"/owner"}}}\n' "$4" "$4" > "$CLAUDE_CONFIG_DIR/plugins/known_marketplaces.json"
 exit 0
fi
test "$1 $2 $3 $4 $5" = "plugin enable craft@jamie-local --scope user"
test -f "$CLAUDE_CONFIG_DIR/plugins/cache/jamie-local/craft/0.1.0/.claude-plugin/plugin.json"
sed 's/"craft@jamie-local":false/"craft@jamie-local":true/' "$CLAUDE_CONFIG_DIR/settings.json" > "$CLAUDE_CONFIG_DIR/settings.tmp"
mv "$CLAUDE_CONFIG_DIR/settings.tmp" "$CLAUDE_CONFIG_DIR/settings.json"
`), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
}

func testBundle(t *testing.T, commit string, capabilities []string, edit ...func(*Manifest)) ([]byte, string) {
	t.Helper()
	files := map[string][]byte{
		"payload/plugins/.claude-plugin/marketplace.json":  []byte(`{"name":"jamie-local","plugins":[{"name":"craft","source":"./craft"}]}`),
		"payload/instructions/codex.md":                    []byte("instructions\n"),
		"payload/plugins/craft/.claude-plugin/plugin.json": []byte(`{"name":"craft","version":"0.1.0"}`),
		"payload/plugins/craft/SKILL.md":                   []byte("skill\n"),
		"payload/plugins/craft/scripts/helper":             []byte("#!/bin/sh\n"),
	}
	tree := sha256.New()
	for _, entry := range []struct {
		name string
		mode string
	}{{".claude-plugin/plugin.json", "0600"}, {"SKILL.md", "0600"}, {"scripts/helper", "0700"}} {
		leaf := sha256.Sum256(files["payload/plugins/craft/"+entry.name])
		tree.Write([]byte(entry.name))
		tree.Write([]byte{0})
		tree.Write([]byte(entry.mode))
		tree.Write([]byte{0})
		tree.Write(leaf[:])
	}
	marketplace := sha256.Sum256(files["payload/plugins/.claude-plugin/marketplace.json"])
	instructions := sha256.Sum256(files["payload/instructions/codex.md"])
	manifest := Manifest{Format: Format, Configuration: "jamie-infra-operator", Surface: SurfaceUserLinux,
		SourceSHA: commit, Capabilities: capabilities,
		ManagedFiles: []ManagedFile{{Target: ".codex/AGENTS.md", Source: "payload/instructions/codex.md",
			SHA256: hex.EncodeToString(instructions[:]), Mode: 0o600},
			{Target: ".agents/plugins/.claude-plugin/marketplace.json", Source: "payload/plugins/.claude-plugin/marketplace.json", SHA256: hex.EncodeToString(marketplace[:]), Mode: 0o600}},
		ManagedLinks: []ManagedLink{
			{Target: ".agents/plugins/craft", Source: "payload/plugins/craft",
				SHA256: hex.EncodeToString(tree.Sum(nil))},
			{Target: ".codex/plugins/cache/jamie-local/craft/0.1.0", Source: "payload/plugins/craft",
				SHA256: hex.EncodeToString(tree.Sum(nil))},
			{Target: ".claude/plugins/cache/jamie-local/craft/0.1.0", Source: "payload/plugins/craft",
				SHA256: hex.EncodeToString(tree.Sum(nil))},
		},
		Absent: []string{".agents/plugins/agent-memory"},
	}
	for _, change := range edit {
		change(&manifest)
	}
	files["manifest.json"], _ = json.Marshal(manifest)
	var output bytes.Buffer
	compressed := gzip.NewWriter(&output)
	archive := tar.NewWriter(compressed)
	for _, name := range []string{"manifest.json", "payload/plugins/.claude-plugin/marketplace.json", "payload/instructions/codex.md", "payload/plugins/craft/.claude-plugin/plugin.json", "payload/plugins/craft/SKILL.md", "payload/plugins/craft/scripts/helper"} {
		body := files[name]
		mode := int64(0o600)
		if name == "payload/plugins/craft/scripts/helper" {
			mode = 0o700
		}
		if err := archive.WriteHeader(&tar.Header{Name: name, Mode: mode, Size: int64(len(body))}); err != nil {
			t.Fatal(err)
		}
		if _, err := archive.Write(body); err != nil {
			t.Fatal(err)
		}
	}
	if err := archive.Close(); err != nil {
		t.Fatal(err)
	}
	if err := compressed.Close(); err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(output.Bytes())
	return output.Bytes(), "sha256:" + hex.EncodeToString(digest[:])
}

func bytesOpen(body []byte) func() (io.ReadCloser, error) {
	return func() (io.ReadCloser, error) { return io.NopCloser(bytes.NewReader(body)), nil }
}
