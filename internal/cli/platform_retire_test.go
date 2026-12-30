package cli

import (
	"bytes"
	"database/sql"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/nostreka/wepwawet/internal/backuppolicy"
	"github.com/nostreka/wepwawet/internal/platform"
	"github.com/nostreka/wepwawet/internal/providerfacts"
	"github.com/nostreka/wepwawet/internal/store"
)

const offlineAlderDocument = `version: 1
instance: nostreka
hosts:
  alder:
    provider: prepared-ubuntu
    adapter_contract: 1
    state: active
    capabilities: [backup, caddy, compose]
  dogwood:
    provider: prepared-ubuntu
    adapter_contract: 1
    state: active
    capabilities: [backup, caddy, compose]
modules:
  ingress-alder:
    provider: caddy
    adapter_contract: 1
    state: active
    placement: alder
  mesh-alder:
    provider: tailscale
    adapter_contract: 1
    state: active
    placement: alder
    endpoint: mesh.example.com
  backup:
    provider: kopia
    adapter_contract: 1
    state: active
    policy: standard
`

// Catches: a permanently offline machine blocking every platform apply because
// retiring its host and modules still demands the heartbeat it can never send,
// or that tolerance leaking to modules that stay active.
func TestPlatformRetiresAnOfflineHostWithItsModules(t *testing.T) {
	path := filepath.Join(t.TempDir(), "wepwawet.db")
	credential := filepath.Join(t.TempDir(), "credential")
	if err := os.WriteFile(credential, []byte("unused"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("WEPWAWET_DATABASE", path)
	t.Setenv("WEPWAWET_AUTHORITY_ROLE_ID_FILE", credential)
	t.Setenv("WEPWAWET_AUTHORITY_SECRET_ID_FILE", credential)
	database, err := store.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	if err := database.InitializePlatform("nostreka"); err != nil {
		t.Fatal(err)
	}
	repository, err := database.BindRepository(store.Binding{
		Forge: "onedev", ProjectPath: "platform", ProjectID: 7, DefaultBranch: "main",
		TokenID: "token", TokenVerifier: "verifier", TokenAuthority: "authority",
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := database.BindPlatformRepository(repository.ID); err != nil {
		t.Fatal(err)
	}
	catalog, err := backuppolicy.Parse([]byte(`revision: 1
policies:
  standard:
    kind: standard
    captures:
      frequent: {schedule: "*-*-* 06,12,18:10:00 UTC", randomized_delay: 45m, destinations: [mnemosyne-sftp]}
      daily: {schedule: "*-*-* 00:10:00 UTC", randomized_delay: 45m, destinations: [mnemosyne-sftp, mnemosyne-b2]}
    retention:
      mnemosyne-sftp: {six_hourly: 28, daily: 30, monthly: 12}
      mnemosyne-b2: {six_hourly: 0, daily: 30, monthly: 0}
`))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := database.ApplyBackupPolicyCatalog(catalog, strings.Repeat("a", 40)); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"alder", "dogwood"} {
		if err := database.CreateTarget(name, []string{"backup", "caddy", "compose"}); err != nil {
			t.Fatal(err)
		}
		if err := database.MarkEnrolled(name, name, "2099-01-01T00:00:00Z"); err != nil {
			t.Fatal(err)
		}
		if err := database.TouchTarget(name, "ubuntu", "26.04", "amd64", "", "", providerfacts.Facts{}); err != nil {
			t.Fatal(err)
		}
	}
	images := []string{"registry/app@sha256:abc"}
	if err := database.RecordContainerImages("alder", images); err != nil {
		t.Fatal(err)
	}
	raw, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	if _, err := raw.Exec(`UPDATE targets SET last_seen_at = '2020-01-01T00:00:00Z' WHERE id = 'alder'`); err != nil {
		t.Fatal(err)
	}

	accept := func(commit, content string) store.PlatformRevision {
		t.Helper()
		document, err := platform.Parse([]byte(content), "nostreka")
		if err != nil {
			t.Fatal(err)
		}
		detail, err := json.Marshal(document)
		if err != nil {
			t.Fatal(err)
		}
		var resources []store.PlatformResource
		for _, resource := range document.Resources() {
			resources = append(resources, store.PlatformResource{Kind: resource.Kind, Name: resource.Name,
				Provider: resource.Provider, Contract: resource.Contract, State: resource.State})
		}
		revision, err := database.AcceptPlatformRevision(repository.ID, strings.Repeat(commit, 40), commit, string(detail), resources)
		if err != nil {
			t.Fatal(err)
		}
		return revision
	}
	plan := func(commit string) string {
		t.Helper()
		var out bytes.Buffer
		if err := runPlatform([]string{"plan", "--revision", strings.Repeat(commit, 40)}, &out); err != nil {
			t.Fatal(err)
		}
		return out.String()
	}

	// Everything was adopted while the machine still answered.
	identities := map[string]string{
		"host/alder": "target/alder", "host/dogwood": "target/dogwood",
		"module/ingress-alder": "target/alder/caddy", "module/mesh-alder": "headscale/key/node/7",
		"module/backup": "kopia:mnemosyne-sftp+mnemosyne-b2",
	}
	active := accept("1", offlineAlderDocument)
	var steps []store.PlatformStep
	for resource := range identities {
		steps = append(steps, store.PlatformStep{Position: len(steps), Resource: resource, Action: "adopt"})
	}
	operation, err := database.BeginPlatformApply(active.ID, steps)
	if err != nil {
		t.Fatal(err)
	}
	for _, step := range operation.Steps {
		if err := database.CompletePlatformStep(operation.ID, step.Position, identities[step.Resource], "{}"); err != nil {
			t.Fatal(err)
		}
	}
	if err := database.CompletePlatformApply(operation.ID, nil); err != nil {
		t.Fatal(err)
	}
	blocked := plan("1")
	for _, resource := range []string{"module/ingress-alder", "module/mesh-alder", "module/backup"} {
		if !strings.Contains(blocked, resource+" prerequisite") {
			t.Fatalf("active %s accepted an offline machine:\n%s", resource, blocked)
		}
	}

	retired := offlineAlderDocument
	for _, declaration := range []string{"  alder:\n    provider: prepared-ubuntu\n", "    provider: caddy\n", "    provider: tailscale\n"} {
		before := declaration + "    adapter_contract: 1\n    state: active"
		if strings.Count(retired, before) != 1 {
			t.Fatalf("fixture declaration %q is not unique", declaration)
		}
		retired = strings.Replace(retired, before, strings.Replace(before, "state: active", "state: retired", 1), 1)
	}
	accept("2", retired)
	if text := plan("2"); strings.Contains(text, "prerequisite") || strings.Contains(text, "blocked") ||
		strings.Count(text, "[retire]") != 3 {
		t.Fatalf("offline retirement plan:\n%s", text)
	}
	if err := runPlatform([]string{"apply", "--revision", strings.Repeat("2", 40)}, io.Discard); err != nil {
		t.Fatal(err)
	}
	bindings, err := database.PlatformBindings()
	if err != nil {
		t.Fatal(err)
	}
	for resource, identity := range identities {
		if binding := bindings[resource]; binding.LiveState.String != binding.State || binding.ProviderIdentity.String != identity {
			t.Fatalf("%s after apply = %+v", resource, binding)
		}
	}
	if text := plan("2"); strings.Contains(text, "[retire]") || strings.Contains(text, "blocked") {
		t.Fatalf("retirement did not converge:\n%s", text)
	}
	// Registry cleanup still protects what the machine last reported running.
	protection, err := database.RegistryProtection("dogwood")
	if err != nil {
		t.Fatal(err)
	}
	if got := protection.Containers["alder"].Images; len(got) != 1 || got[0] != images[0] {
		t.Fatalf("retirement lost the container inventory: %v", got)
	}
}
