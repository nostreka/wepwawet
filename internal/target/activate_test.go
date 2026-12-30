package target_test

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"testing"

	"github.com/compose-spec/compose-go/v2/dotenv"
	"gopkg.in/yaml.v3"

	"github.com/nostreka/wepwawet/internal/bundle"
	"github.com/nostreka/wepwawet/internal/contract"
	"github.com/nostreka/wepwawet/internal/target"
)

type memPorts struct {
	byKey map[string]int
	used  map[int]bool
	// onDelete observes each release, so a test can pin what must already have
	// happened by the time a port is handed back.
	onDelete func(key string)
}

func (m *memPorts) Get(key string) (int, bool, error) {
	port, ok := m.byKey[key]
	return port, ok, nil
}

func (m *memPorts) Has(port int) (bool, error) { return m.used[port], nil }

func (m *memPorts) Keys(prefix string) ([]string, error) {
	var keys []string
	for key := range m.byKey {
		if strings.HasPrefix(key, prefix) {
			keys = append(keys, key)
		}
	}
	sort.Strings(keys)
	return keys, nil
}

func (m *memPorts) Put(key string, port int) error {
	if m.byKey == nil {
		m.byKey = map[string]int{}
		m.used = map[int]bool{}
	}
	m.byKey[key] = port
	m.used[port] = true
	return nil
}

func (m *memPorts) Delete(key string) error {
	if m.onDelete != nil {
		m.onDelete(key)
	}
	port, ok := m.byKey[key]
	if ok {
		delete(m.byKey, key)
		delete(m.used, port)
	}
	return nil
}

type fakeRuntime struct {
	state   target.UnitState
	afterUp target.UnitState
	ups     int
	failUp  bool
	volumes map[string]target.VolumeState
	// upVolumes names the logical covered volumes Compose would create during
	// up. Up materializes them at their derived names with this unit's
	// ownership labels, so a post-up inspection can no longer tell a freshly
	// created volume from a reused one.
	upVolumes []string
}

func (f *fakeRuntime) Inspect(string, string) (target.UnitState, error) { return f.state, nil }

func (f *fakeRuntime) InspectVolume(name string) (target.VolumeState, error) {
	if f.volumes == nil {
		return target.VolumeState{}, nil
	}
	return f.volumes[name], nil
}

func (f *fakeRuntime) Up(string, string) error {
	f.ups++
	if f.failUp {
		return errors.New("compose up failed")
	}
	if f.upVolumes != nil && f.volumes == nil {
		f.volumes = map[string]target.VolumeState{}
	}
	for _, volume := range f.upVolumes {
		name := target.VolumeName(f.afterUp.Deployment, f.afterUp.Unit, volume)
		f.volumes[name] = target.VolumeState{
			Present: true, Deployment: f.afterUp.Deployment,
			Unit: f.afterUp.Unit, Volume: volume, Driver: "local",
		}
	}
	f.state = f.afterUp
	return nil
}

func proofBundle(sha string) string {
	body, _ := json.Marshal(target.Bundle{
		Deployment: "wepwawet-proof",
		Unit:       "alder",
		DesiredSHA: sha,
		Services: []target.Service{{
			Name:        "proof",
			Image:       "git.example.com/nostreka/wepwawet-tracer/image@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
			Endpoints:   []target.Endpoint{{Name: "web", Protocol: "http", ContainerPort: 8080}},
			Healthcheck: true,
		}},
		Document: "services: {}\n",
	})
	return string(body)
}

// Catches: replaying a completed activation recreating a healthy unit.
func TestActivateIdempotentReplay(t *testing.T) {
	dir := t.TempDir()
	const sha = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	rt := &fakeRuntime{afterUp: target.UnitState{
		Present:     true,
		Health:      "healthy",
		ContainerID: "c1",
		SHA:         sha,
		Deployment:  "wepwawet-proof",
		Unit:        "alder",
		Ports:       map[int]int{8080: 12710},
		BindIP:      "127.0.0.1",
	}}
	ports := &memPorts{}
	status, result, err := target.Activate(rt, ports, dir, proofBundle(sha))
	if err != nil || status != "succeeded" {
		t.Fatalf("first activate: %s %s %v", status, result, err)
	}
	if rt.ups != 1 {
		t.Fatalf("first activate ups=%d", rt.ups)
	}
	status, result, err = target.Activate(rt, ports, dir, proofBundle(sha))
	if err != nil || status != "succeeded" {
		t.Fatalf("replay: %s %s %v", status, result, err)
	}
	if rt.ups != 1 {
		t.Fatalf("replay recreated the unit, ups=%d", rt.ups)
	}
	var body struct {
		Reused   bool `json:"reused"`
		Services []struct {
			Service     string `json:"service"`
			ContainerID string `json:"container_id"`
		} `json:"services"`
	}
	if err := json.Unmarshal([]byte(result), &body); err != nil {
		t.Fatal(err)
	}
	if !body.Reused || len(body.Services) != 1 || body.Services[0].ContainerID != "c1" {
		t.Fatalf("replay result: %+v", body)
	}
}

// Catches: inline config content being handed to Docker Compose unchanged,
// which makes Compose reject a service with a read-only root filesystem.
func TestActivateMaterializesInlineConfig(t *testing.T) {
	dir := t.TempDir()
	const sha = "abababababababababababababababababababab"
	bundle := target.Bundle{
		Deployment: "wepwawet-proof",
		Unit:       "alder",
		DesiredSHA: sha,
		Services: []target.Service{{
			Name:  "proxy",
			Image: "git.example.com/nostreka/wepwawet-tracer/image@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
		}},
		Document: `services:
  proxy:
    image: git.example.com/nostreka/wepwawet-tracer/image@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
    read_only: true
    configs:
      - source: nginx
        target: /etc/nginx/conf.d/default.conf
        mode: 0555
configs:
  nginx:
    content: |
      server {}
`,
		InlineConfigs: []target.InlineConfig{{Name: "nginx", Content: "server {}\n", Mode: 0o555}},
	}
	payload, err := json.Marshal(bundle)
	if err != nil {
		t.Fatal(err)
	}
	rt := &fakeRuntime{afterUp: target.UnitState{
		Present: true, Status: "running", ContainerID: "proxy-1", SHA: sha,
		Deployment: "wepwawet-proof", Unit: "alder",
	}}
	status, result, err := target.Activate(rt, &memPorts{}, dir, string(payload))
	if err != nil || status != "succeeded" {
		t.Fatalf("activate: %s %s %v", status, result, err)
	}

	unitDir := filepath.Join(dir, "units", "wepwawet-proof", "alder")
	body, err := os.ReadFile(filepath.Join(unitDir, "compose.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	var rendered struct {
		Services map[string]struct {
			ReadOnly bool `yaml:"read_only"`
			Configs  []struct {
				Source string `yaml:"source"`
				Target string `yaml:"target"`
				Mode   int    `yaml:"mode"`
			} `yaml:"configs"`
		} `yaml:"services"`
		Configs map[string]struct {
			File    string `yaml:"file"`
			Content string `yaml:"content"`
		} `yaml:"configs"`
	}
	if err := yaml.Unmarshal(body, &rendered); err != nil {
		t.Fatalf("generated compose is not valid YAML: %v\n%s", err, body)
	}
	proxy := rendered.Services["proxy"]
	if !proxy.ReadOnly || len(proxy.Configs) != 1 || proxy.Configs[0].Target != "/etc/nginx/conf.d/default.conf" || proxy.Configs[0].Mode != 0o555 {
		t.Fatalf("service config reference changed: %+v", proxy)
	}
	config := rendered.Configs["nginx"]
	if config.File == "" || config.Content != "" {
		t.Fatalf("top-level config was not converted to a file: %+v\n%s", config, body)
	}
	materialized, err := os.ReadFile(filepath.Join(unitDir, filepath.FromSlash(strings.TrimPrefix(config.File, "./"))))
	if err != nil {
		t.Fatal(err)
	}
	if got, want := string(materialized), "server {}\n"; got != want {
		t.Fatalf("materialized config = %q, want %q", got, want)
	}
	if info, err := os.Stat(filepath.Join(unitDir, filepath.FromSlash(strings.TrimPrefix(config.File, "./")))); err != nil {
		t.Fatal(err)
	} else if info.Mode().Perm() != 0o555 {
		t.Fatalf("materialized config mode = %04o, want 0555", info.Mode().Perm())
	}

	// A failed forward activation publishes a separate generation and leaves
	// the file mounted by the still-live container intact. Retrying the same
	// bundle reuses that generation; only a healthy result prunes the old one.
	const nextSHA = "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd"
	next := bundle
	next.DesiredSHA = nextSHA
	next.Document = strings.Replace(next.Document, "server {}", "server { listen 80; }", 1)
	next.InlineConfigs = []target.InlineConfig{{Name: "nginx", Content: "server { listen 80; }\n", Mode: 0o555}}
	nextPayload, err := json.Marshal(next)
	if err != nil {
		t.Fatal(err)
	}
	rt.failUp = true
	if status, _, err = target.Activate(rt, &memPorts{}, dir, string(nextPayload)); err != nil || status != "failed" {
		t.Fatalf("failed forward activation: %s %v", status, err)
	}
	if _, err := os.Stat(filepath.Join(unitDir, filepath.FromSlash(strings.TrimPrefix(config.File, "./")))); err != nil {
		t.Fatalf("failed activation removed the live config: %v", err)
	}
	entries, err := os.ReadDir(filepath.Join(unitDir, "config-bundles"))
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 2 {
		t.Fatalf("failed activation kept %d config generations, want live and candidate", len(entries))
	}

	rt.failUp = false
	rt.afterUp.SHA = nextSHA
	if status, result, err = target.Activate(rt, &memPorts{}, dir, string(nextPayload)); err != nil || status != "succeeded" {
		t.Fatalf("forward retry: %s %s %v", status, result, err)
	}
	entries, err = os.ReadDir(filepath.Join(unitDir, "config-bundles"))
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 {
		t.Fatalf("healthy retry kept obsolete config generations: %v", entries)
	}
}

// Catches: an unhealthy container reported as a successful activation.
func TestActivateUnhealthyIsFailed(t *testing.T) {
	dir := t.TempDir()
	rt := &fakeRuntime{afterUp: target.UnitState{
		Present:    true,
		Health:     "unhealthy",
		Deployment: "wepwawet-proof",
		Unit:       "alder",
		SHA:        "cccccccccccccccccccccccccccccccccccccccc",
	}}
	status, result, err := target.Activate(rt, &memPorts{}, dir, proofBundle("cccccccccccccccccccccccccccccccccccccccc"))
	if err != nil || status != "failed" {
		t.Fatalf("unhealthy activate: %s %s %v", status, result, err)
	}
	if !strings.Contains(result, "healthcheck") {
		t.Fatalf("expected a healthcheck error, got %s", result)
	}
}

func rotatedBundle(sha string, version int, value string) string {
	var bundle target.Bundle
	json.Unmarshal([]byte(proofBundle(sha)), &bundle)
	if value == "" {
		value = "generation-" + strconv.Itoa(version)
	}
	bundle.Secrets = []target.SecretBinding{{
		Secret: "proof-token", Scope: "unit", Service: "proof",
		Env: "PROOF_TOKEN", Version: version,
	}}
	bundle.Values = map[string]string{"proof-token": value}
	body, _ := json.Marshal(bundle)
	return string(body)
}

// Catches: an explicit rotation silently skipping the declared redeploy because
// the desired SHA did not change, a secret value reaching the operation result
// or override, a world-readable environment materialization, and ordinary
// password characters ($ , space-hash, quotes, trailing spaces, backslash,
// single quote) not surviving Compose dotenv round-trip as the container env.
func TestActivateRedeploysOnRotation(t *testing.T) {
	dir := t.TempDir()
	const sha = "dddddddddddddddddddddddddddddddddddddddd"
	healthy := target.UnitState{
		Present: true, Health: "healthy", ContainerID: "c1", SHA: sha,
		Deployment: "wepwawet-proof", Unit: "alder", Ports: map[int]int{8080: 12710}, BindIP: "127.0.0.1",
	}
	rt := &fakeRuntime{afterUp: healthy}
	ports := &memPorts{}

	// First activation materializes generation 1.
	healthy.Generations = "proof-token=1"
	rt.afterUp = healthy
	if status, result, err := target.Activate(rt, ports, dir, rotatedBundle(sha, 1, "")); err != nil || status != "succeeded" {
		t.Fatalf("first activate: %s %s %v", status, result, err)
	}
	if rt.ups != 1 {
		t.Fatalf("first activate ups=%d", rt.ups)
	}

	// The same generation is not recreated.
	if status, _, err := target.Activate(rt, ports, dir, rotatedBundle(sha, 1, "")); err != nil || status != "succeeded" {
		t.Fatalf("replay: %s %v", status, err)
	}
	if rt.ups != 1 {
		t.Fatalf("replay recreated the unit, ups=%d", rt.ups)
	}

	// The rotated generation must redeploy even though the SHA is unchanged.
	// Value exercises dotenv traps: $, " #", quotes, trailing space, \, '.
	const special = `p$a #ss"wo\rd' x `
	healthy.Generations = "proof-token=2"
	rt.afterUp = healthy
	status, result, err := target.Activate(rt, ports, dir, rotatedBundle(sha, 2, special))
	if err != nil || status != "succeeded" {
		t.Fatalf("rotation activate: %s %s %v", status, result, err)
	}
	if rt.ups != 2 {
		t.Fatalf("rotation did not redeploy the unit, ups=%d", rt.ups)
	}
	if strings.Contains(result, special) || strings.Contains(result, "generation-2") {
		t.Fatal("the operation result carries secret material")
	}
	if !strings.Contains(result, `"version":2`) {
		t.Fatalf("the operation result lost the generation metadata: %s", result)
	}

	unitDir := filepath.Join(dir, "units", "wepwawet-proof", "alder")
	info, err := os.Stat(filepath.Join(unitDir, "secrets-proof.env"))
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("environment materialization mode = %v", info.Mode().Perm())
	}
	materialized, err := os.ReadFile(filepath.Join(unitDir, "secrets-proof.env"))
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := dotenv.Parse(bytes.NewReader(materialized))
	if err != nil {
		t.Fatalf("compose dotenv parse: %v\nfile=%q", err, materialized)
	}
	if got := parsed["PROOF_TOKEN"]; got != special {
		t.Fatalf("dotenv round-trip = %q, want %q (file=%q)", got, special, materialized)
	}
	override, err := os.ReadFile(filepath.Join(unitDir, "override.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(override), `com.wepwawet.secret_generations: "proof-token=2"`) {
		t.Fatalf("override lost the generation label:\n%s", override)
	}
	if strings.Contains(string(override), special) || strings.Contains(string(override), "generation-2") {
		t.Fatal("the generated override carries secret material")
	}
}

func fileBundleBundle(sha string, version int, value string, bound bool) string {
	var bundle target.Bundle
	json.Unmarshal([]byte(proofBundle(sha)), &bundle)
	if bound {
		bundle.Secrets = []target.SecretBinding{{
			Secret: "proof-token", Scope: "deployment", Service: "proof",
			Sink: target.SinkFile, Directory: "/run/secrets/app", Version: version,
		}}
		bundle.Values = map[string]string{"proof-token": value}
	}
	body, _ := json.Marshal(bundle)
	return string(body)
}

// generationDirs lists the materialized secret generations of a unit.
func generationDirs(t *testing.T, unitDir string) []string {
	t.Helper()
	entries, err := os.ReadDir(filepath.Join(unitDir, "secret-bundles"))
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		t.Fatal(err)
	}
	var out []string
	for _, entry := range entries {
		out = append(out, entry.Name())
	}
	sort.Strings(out)
	return out
}

// overrideMount parses the generated override and returns the single bind the
// named service mounts. Parsing rather than matching text keeps the assertion
// honest about the YAML Compose actually reads.
func overrideMount(t *testing.T, unitDir, service string) struct {
	Source   string `yaml:"source"`
	Target   string `yaml:"target"`
	Type     string `yaml:"type"`
	ReadOnly bool   `yaml:"read_only"`
} {
	t.Helper()
	body, err := os.ReadFile(filepath.Join(unitDir, "override.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	var override struct {
		Services map[string]struct {
			Volumes []struct {
				Source   string `yaml:"source"`
				Target   string `yaml:"target"`
				Type     string `yaml:"type"`
				ReadOnly bool   `yaml:"read_only"`
			} `yaml:"volumes"`
		} `yaml:"services"`
	}
	if err := yaml.Unmarshal(body, &override); err != nil {
		t.Fatalf("generated override is not valid YAML: %v\n%s", err, body)
	}
	volumes := override.Services[service].Volumes
	if len(volumes) != 1 {
		t.Fatalf("service %s mounts %d binds, want 1:\n%s", service, len(volumes), body)
	}
	return volumes[0]
}

// Catches: a file-bundle generation that is not mounted read-only from
// target-owned state; a rotated generation overwriting the material the live
// container still mounts; a failed redeploy destroying the previous generation
// or leaving a partial one; a successful retry not switching the mount and not
// removing the superseded generation; reuse of an already healthy unit leaving
// superseded or abandoned material on the host forever; and a removed binding
// dropping its mount or its material before the removal redeploy is actually
// healthy.
func TestActivateFileBundleKeepsLiveGenerationUntilHealthy(t *testing.T) {
	dir := t.TempDir()
	const sha = "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee"
	// A file bundle carries the delivered bytes unchanged, including newlines
	// the single-line environment sink rejects.
	const first = "generation-one\nsecond-line"
	const second = "generation-two\nsecond-line"
	healthy := target.UnitState{
		Present: true, Health: "healthy", ContainerID: "c1", SHA: sha,
		Deployment: "wepwawet-proof", Unit: "alder", Ports: map[int]int{8080: 12710}, BindIP: "127.0.0.1",
	}
	healthy.Generations = "proof-token=1"
	rt := &fakeRuntime{afterUp: healthy}
	ports := &memPorts{}
	unitDir := filepath.Join(dir, "units", "wepwawet-proof", "alder")

	// Generation 1 is materialized under target-owned state and mounted read-only.
	status, result, err := target.Activate(rt, ports, dir, fileBundleBundle(sha, 1, first, true))
	if err != nil || status != "succeeded" {
		t.Fatalf("first activate: %s %s %v", status, result, err)
	}
	generations := generationDirs(t, unitDir)
	if len(generations) != 1 {
		t.Fatalf("first activation generations = %v", generations)
	}
	firstGen := generations[0]
	mount := overrideMount(t, unitDir, "proof")
	if mount.Source != "./secret-bundles/"+firstGen+"/proof/proof-token" {
		t.Fatalf("generated bind source = %q", mount.Source)
	}
	if mount.Target != "/run/secrets/app/proof-token" || mount.Type != "bind" || !mount.ReadOnly {
		t.Fatalf("generated mount = %+v", mount)
	}
	materialized := filepath.Join(unitDir, filepath.FromSlash(mount.Source))
	body, err := os.ReadFile(materialized)
	if err != nil {
		t.Fatal(err)
	}
	if string(body) != first {
		t.Fatalf("materialized bytes = %q, want %q", body, first)
	}
	info, err := os.Stat(materialized)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o444 {
		t.Fatalf("file bundle mode = %v", info.Mode().Perm())
	}
	if info, err = os.Stat(filepath.Dir(materialized)); err != nil {
		t.Fatal(err)
	} else if info.Mode().Perm() != 0o700 {
		t.Fatalf("file bundle directory mode = %v", info.Mode().Perm())
	}
	override, err := os.ReadFile(filepath.Join(unitDir, "override.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(override), first) || strings.Contains(result, first) ||
		strings.Contains(result, dir) {
		t.Fatal("the override or result carries secret material or a host path")
	}

	// A failed redeploy stages the next generation without touching the one the
	// live container still mounts.
	rt.failUp = true
	status, _, err = target.Activate(rt, ports, dir, fileBundleBundle(sha, 2, second, true))
	if err != nil || status != "failed" {
		t.Fatalf("failed redeploy: %s %v", status, err)
	}
	if body, err = os.ReadFile(materialized); err != nil || string(body) != first {
		t.Fatalf("failed redeploy damaged generation 1: %q %v", body, err)
	}
	if got := generationDirs(t, unitDir); len(got) != 2 {
		t.Fatalf("failed redeploy generations = %v, want both kept", got)
	}

	// The retry completes the same desired generation and only then drops the
	// superseded material.
	rt.failUp = false
	healthy.Generations = "proof-token=2"
	rt.afterUp = healthy
	status, result, err = target.Activate(rt, ports, dir, fileBundleBundle(sha, 2, second, true))
	if err != nil || status != "succeeded" {
		t.Fatalf("retry: %s %s %v", status, result, err)
	}
	generations = generationDirs(t, unitDir)
	if len(generations) != 1 || generations[0] == firstGen {
		t.Fatalf("retry generations = %v, want only the new one", generations)
	}
	mount = overrideMount(t, unitDir, "proof")
	if mount.Source != "./secret-bundles/"+generations[0]+"/proof/proof-token" || !mount.ReadOnly {
		t.Fatalf("retry mount = %+v", mount)
	}
	if body, err = os.ReadFile(filepath.Join(unitDir, filepath.FromSlash(mount.Source))); err != nil ||
		string(body) != second {
		t.Fatalf("retry materialization = %q %v", body, err)
	}
	if _, err := os.Stat(filepath.Join(unitDir, "secret-bundles", firstGen)); !os.IsNotExist(err) {
		t.Fatalf("superseded generation survived a healthy redeploy: %v", err)
	}

	// An earlier run can fail after its redeploy was already healthy, leaving a
	// superseded generation and an abandoned staging directory behind. Reusing
	// the healthy unit completes that cleanup instead of keeping the material
	// forever, and touches neither the live generation nor the container.
	for _, abandoned := range []string{
		filepath.Join(unitDir, "secret-bundles", "g-000000000000", "proof"),
		filepath.Join(unitDir, "secret-bundles", ".staging-2481632"),
	} {
		if err := os.MkdirAll(abandoned, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(abandoned, "proof-token"), []byte("stale"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	ups := rt.ups
	status, result, err = target.Activate(rt, ports, dir, fileBundleBundle(sha, 2, second, true))
	if err != nil || status != "succeeded" {
		t.Fatalf("reuse activate: %s %s %v", status, result, err)
	}
	if rt.ups != ups {
		t.Fatalf("reuse recreated the unit, ups=%d", rt.ups)
	}
	if !strings.Contains(result, `"reused":true`) {
		t.Fatalf("reuse result did not reuse the healthy unit: %s", result)
	}
	if got := generationDirs(t, unitDir); len(got) != 1 || got[0] != generations[0] {
		t.Fatalf("reuse left obsolete or abandoned material: %v", got)
	}
	if body, err = os.ReadFile(filepath.Join(unitDir, filepath.FromSlash(mount.Source))); err != nil ||
		string(body) != second {
		t.Fatalf("reuse damaged the live generation: %q %v", body, err)
	}
	if reused := overrideMount(t, unitDir, "proof"); reused != mount {
		t.Fatalf("reuse changed the generated mount: %+v", reused)
	}

	// Removing the binding keeps the material until its redeploy is healthy.
	rt.failUp = true
	if status, _, err = target.Activate(rt, ports, dir, fileBundleBundle(sha, 0, "", false)); err != nil || status != "failed" {
		t.Fatalf("failed removal redeploy: %s %v", status, err)
	}
	if got := generationDirs(t, unitDir); len(got) != 1 {
		t.Fatalf("failed removal deleted material the live container mounts: %v", got)
	}
	rt.failUp = false
	healthy.Generations = ""
	rt.afterUp = healthy
	if status, result, err = target.Activate(rt, ports, dir, fileBundleBundle(sha, 0, "", false)); err != nil || status != "succeeded" {
		t.Fatalf("removal redeploy: %s %s %v", status, result, err)
	}
	if got := generationDirs(t, unitDir); len(got) != 0 {
		t.Fatalf("removal kept obsolete material: %v", got)
	}
	if override, err = os.ReadFile(filepath.Join(unitDir, "override.yaml")); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(override), "secret-bundles") || strings.Contains(string(override), "volumes:") {
		t.Fatalf("override still mounts a removed binding:\n%s", override)
	}
}

// graphRuntime answers per service, so a unit whose services are in different
// states can be exercised.
type graphRuntime struct {
	state   map[string]target.UnitState
	afterUp map[string]target.UnitState
	ups     int
}

func (g *graphRuntime) Inspect(_, service string) (target.UnitState, error) {
	return g.state[service], nil
}

func (g *graphRuntime) InspectVolume(string) (target.VolumeState, error) {
	return target.VolumeState{}, nil
}

func (g *graphRuntime) Up(string, string) error {
	g.ups++
	g.state = g.afterUp
	return nil
}

// Catches a one-service change rewriting a sibling's Compose labels, dropping
// its live identity on replay or leaving a mixed-revision project unhealthy.
func TestSelectiveActivationRetainsUnchangedService(t *testing.T) {
	const doc = `x-wepwawet:
  version: 1
  deployment: proof
  units:
    production: {target: alder}
services:
  api:
    image: git.example.com/nostreka/proof/api@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
  worker:
    image: git.example.com/nostreka/proof/worker@sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb
`
	prior, err := bundle.Compile(t.Context(), []byte(doc), "proof", "production", "old")
	if err != nil {
		t.Fatal(err)
	}
	live, _ := json.Marshal(prior)
	updated := []byte(strings.Replace(doc, "sha256:a", "sha256:c", 1))
	v, err := contract.Validate(t.Context(), updated, "proof")
	if err != nil {
		t.Fatal(err)
	}
	next, scope, err := bundle.CompileUpdate(t.Context(), v, updated, "production", "new", string(live), nil)
	if err != nil || !slices.Equal(scope.Recreate, []string{"api"}) || len(scope.Restart) != 0 {
		t.Fatalf("scope = %+v, %v", scope, err)
	}
	rt := &graphRuntime{state: map[string]target.UnitState{}}
	for _, svc := range prior.Services {
		rt.state[svc.Name] = target.UnitState{Present: true, Status: "running", ContainerID: svc.Name, SHA: "old", Image: svc.Image, Deployment: "proof", Unit: "production"}
	}
	api := rt.state["api"]
	api.ContainerID, api.SHA, api.Image = "replacement", "new", next.Services[0].Image
	rt.afterUp = map[string]target.UnitState{"api": api, "worker": rt.state["worker"]}
	dir := t.TempDir()
	request, _ := json.Marshal(next)
	for range 2 {
		status, result, err := target.Activate(rt, &memPorts{}, dir, string(request))
		if err != nil || status != "succeeded" || decodeActivation(t, result).Services[1].ContainerID != "worker" {
			t.Fatalf("activate = %s %s, %v", status, result, err)
		}
	}
	data, err := os.ReadFile(filepath.Join(dir, "units", "proof", "production", "override.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	var override struct {
		Services map[string]struct{ Labels map[string]string }
	}
	if err := yaml.Unmarshal(data, &override); err != nil {
		t.Fatal(err)
	}
	if rt.ups != 1 || override.Services["api"].Labels["com.wepwawet.desired_sha"] != "new" || override.Services["worker"].Labels["com.wepwawet.desired_sha"] != "old" {
		t.Fatal("unexpected replay or service labels")
	}
	health, err := target.InspectCurrentHealth(dir, rt, nil)
	if err != nil || len(health) != 1 || health[0].Status != "healthy" || health[0].LiveSHA != "new" {
		t.Fatalf("health=%+v, %v", health, err)
	}
}

func graphBundle(sha string) string {
	body, _ := json.Marshal(target.Bundle{
		Deployment: "memory",
		Unit:       "alder",
		DesiredSHA: sha,
		Services: []target.Service{
			{
				Name:        "api",
				Image:       "git.example.com/nostreka/memory/api@sha256:1111111111111111111111111111111111111111111111111111111111111111",
				Endpoints:   []target.Endpoint{{Name: "web", Protocol: "http", ContainerPort: 8080}},
				Healthcheck: true,
			},
			{
				Name:  "worker",
				Image: "git.example.com/nostreka/memory/worker@sha256:3333333333333333333333333333333333333333333333333333333333333333",
			},
		},
		Routes: []target.Route{{
			Service: "api", Endpoint: "web", Host: "memory-graph.example.net", Exposure: "private",
			Analytics: "umami", AnalyticsScriptURL: "https://analytics.example.com/script.js",
			AnalyticsWebsiteID: "d5ad95ad-5142-4470-97ff-4f31b1503d22",
		}},
		Document: "services: {}\n",
	})
	return string(body)
}

// activationResult is the reported shape of one completed activation.
type activationResult struct {
	Services []struct {
		Service     string `json:"service"`
		ContainerID string `json:"container_id"`
		State       string `json:"state"`
		Endpoints   []struct {
			Endpoint      string `json:"endpoint"`
			HostPort      int    `json:"host_port"`
			ContainerPort int    `json:"container_port"`
		} `json:"endpoints"`
	} `json:"services"`
	Routes []struct {
		Host     string `json:"host"`
		Exposure string `json:"exposure"`
	} `json:"routes"`
}

func decodeActivation(t *testing.T, result string) activationResult {
	t.Helper()
	var body activationResult
	if err := json.Unmarshal([]byte(result), &body); err != nil {
		t.Fatal(err)
	}
	return body
}

// Catches: an activation that inspects and reports only one service of a
// multi-service unit, leaves the other service's container without the
// ownership labels its own state is judged by, publishes a loopback port for an
// unrouted service, leaves a long-lived service without a restart policy, or
// passes the health gate while a service that declares an endpoint is
// unhealthy, or materializes analytics values onto a service other than the
// one serving the opted-in route.
func TestActivateStartsAndReportsEveryService(t *testing.T) {
	dir := t.TempDir()
	const sha = "4444444444444444444444444444444444444444"
	healthy := func(id string) target.UnitState {
		return target.UnitState{
			Present: true, Health: "healthy", ContainerID: id, SHA: sha,
			Deployment: "memory", Unit: "alder",
		}
	}
	running := func(id string) target.UnitState {
		return target.UnitState{
			Present: true, Status: "running", ContainerID: id, SHA: sha,
			Deployment: "memory", Unit: "alder",
		}
	}
	pub := target.Publisher{
		Issuer: &fakeIssuer{}, CaddyDir: filepath.Join(dir, "caddy"),
		BindIP: "100.64.0.21", Reload: func() error { return nil },
	}
	rt := &graphRuntime{afterUp: map[string]target.UnitState{
		"api": healthy("c-api"), "worker": running("c-worker"),
	}}
	status, result, err := target.ActivateRoute(rt, &memPorts{}, dir, graphBundle(sha), pub)
	if err != nil || status != "succeeded" {
		t.Fatalf("graph activate: %s %s %v", status, result, err)
	}

	body := decodeActivation(t, result)
	if len(body.Services) != 2 {
		t.Fatalf("result reported %d services: %s", len(body.Services), result)
	}
	if body.Services[0].Service != "api" || body.Services[0].ContainerID != "c-api" ||
		body.Services[0].State != "healthy" || len(body.Services[0].Endpoints) != 1 ||
		body.Services[0].Endpoints[0].ContainerPort != 8080 || body.Services[0].Endpoints[0].HostPort == 0 {
		t.Fatalf("routed service state = %+v", body.Services[0])
	}
	if body.Services[1].Service != "worker" || body.Services[1].ContainerID != "c-worker" ||
		body.Services[1].State != "running" || len(body.Services[1].Endpoints) != 0 {
		t.Fatalf("unrouted service state = %+v", body.Services[1])
	}

	raw, err := os.ReadFile(filepath.Join(dir, "units", "memory", "alder", "override.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	var override struct {
		Services map[string]struct {
			Restart     string            `yaml:"restart"`
			Ports       []string          `yaml:"ports"`
			Labels      map[string]string `yaml:"labels"`
			Environment map[string]string `yaml:"environment"`
		} `yaml:"services"`
	}
	if err := yaml.Unmarshal(raw, &override); err != nil {
		t.Fatalf("generated override is not valid YAML: %v\n%s", err, raw)
	}
	if len(override.Services) != 2 {
		t.Fatalf("override does not carry the whole graph:\n%s", raw)
	}
	for _, service := range []string{"api", "worker"} {
		if override.Services[service].Labels["com.wepwawet.unit"] != "alder" ||
			override.Services[service].Labels["com.wepwawet.desired_sha"] != sha {
			t.Fatalf("service %s is not labelled as owned:\n%s", service, raw)
		}
	}
	if override.Services["api"].Environment[contract.AnalyticsScriptURLEnv] != "https://analytics.example.com/script.js" ||
		override.Services["api"].Environment[contract.AnalyticsWebsiteIDEnv] != "d5ad95ad-5142-4470-97ff-4f31b1503d22" ||
		len(override.Services["worker"].Environment) != 0 {
		t.Fatalf("analytics environment reached the wrong service: %+v", override.Services)
	}
	if len(override.Services["worker"].Ports) != 0 {
		t.Fatalf("an unrouted service was published on the host:\n%s", raw)
	}
	// A long-lived service with no endpoint — a database — must survive a host
	// reboot just as much as a routed one.
	if override.Services["worker"].Restart != "unless-stopped" {
		t.Fatalf("the endpointless long-lived service has no restart policy:\n%s", raw)
	}
	if override.Services["api"].Restart != "unless-stopped" {
		t.Fatalf("the routed service lost its restart policy:\n%s", raw)
	}
	if ports := override.Services["api"].Ports; len(ports) != 1 ||
		!strings.HasPrefix(ports[0], "127.0.0.1:") || !strings.HasSuffix(ports[0], ":8080") {
		t.Fatalf("routed publication = %v:\n%s", ports, raw)
	}

	// A service that declares an endpoint is gated on its healthcheck.
	unhealthy := healthy("c-api")
	unhealthy.Health = "unhealthy"
	rt.state = map[string]target.UnitState{"api": unhealthy, "worker": running("c-worker")}
	rt.afterUp = rt.state
	status, result, err = target.ActivateRoute(rt, &memPorts{}, dir, graphBundle(sha), pub)
	if err != nil || status != "failed" {
		t.Fatalf("unhealthy route activate: %s %s %v", status, result, err)
	}
	if !strings.Contains(result, "api") || !strings.Contains(result, "healthcheck") {
		t.Fatalf("failure did not name the unhealthy endpoint service: %s", result)
	}
}

// Catches: a declared one-shot being looped by a generated restart policy or
// blocked by the gate once it has completed, a failed migration passing
// activation, and an exited service that is not a declared one-shot — exit
// status zero included — being silently treated as successful.
func TestActivateClassifiesOneShots(t *testing.T) {
	dir := t.TempDir()
	const sha = "8888888888888888888888888888888888888888"
	services := []target.Service{
		{
			Name:        "api",
			Image:       "git.example.com/nostreka/memory/api@sha256:1111111111111111111111111111111111111111111111111111111111111111",
			Endpoints:   []target.Endpoint{{Name: "web", Protocol: "http", ContainerPort: 8080}},
			Healthcheck: true,
		},
		{
			Name:    "migrate",
			Image:   "git.example.com/nostreka/memory/api@sha256:1111111111111111111111111111111111111111111111111111111111111111",
			OneShot: true,
		},
	}
	bundle := func(services ...target.Service) string {
		body, _ := json.Marshal(target.Bundle{
			Deployment: "memory", Unit: "alder", DesiredSHA: sha,
			Services: services, Document: "services: {}\n",
		})
		return string(body)
	}
	healthyAPI := target.UnitState{
		Present: true, Health: "healthy", ContainerID: "c-api", SHA: sha,
		Deployment: "memory", Unit: "alder",
	}
	migrated := func(exitCode int) target.UnitState {
		return target.UnitState{
			Present: true, Status: "exited", ExitCode: exitCode,
			ContainerID: "c-migrate", SHA: sha, Deployment: "memory", Unit: "alder",
		}
	}

	// A migration that completed successfully satisfies its dependency and is
	// not required to remain running; no generated restart policy may loop it.
	rt := &graphRuntime{afterUp: map[string]target.UnitState{
		"api": healthyAPI, "migrate": migrated(0),
	}}
	status, result, err := target.ActivateRoute(rt, &memPorts{}, dir, bundle(services...), target.Publisher{})
	if err != nil || status != "succeeded" {
		t.Fatalf("one-shot activate: %s %s %v", status, result, err)
	}
	body := decodeActivation(t, result)
	if body.Services[1].Service != "migrate" || body.Services[1].State != "exited 0" {
		t.Fatalf("completed one-shot reported as %+v", body.Services[1])
	}
	raw, err := os.ReadFile(filepath.Join(dir, "units", "memory", "alder", "override.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	var override struct {
		Services map[string]struct {
			Restart string `yaml:"restart"`
		} `yaml:"services"`
	}
	if err := yaml.Unmarshal(raw, &override); err != nil {
		t.Fatalf("generated override is not valid YAML: %v\n%s", err, raw)
	}
	if override.Services["migrate"].Restart != "" {
		t.Fatalf("the one-shot was given a restart policy:\n%s", raw)
	}
	if override.Services["api"].Restart != "unless-stopped" {
		t.Fatalf("the long-lived service lost its restart policy:\n%s", raw)
	}

	// The completed graph is live: replay recognises it without redeploying.
	ups := rt.ups
	status, result, err = target.ActivateRoute(rt, &memPorts{}, dir, bundle(services...), target.Publisher{})
	if err != nil || status != "succeeded" {
		t.Fatalf("one-shot replay: %s %s %v", status, result, err)
	}
	if rt.ups != ups || !strings.Contains(result, `"reused":true`) {
		t.Fatalf("a completed one-shot forced a redeploy, ups=%d: %s", rt.ups, result)
	}

	// A migration that exits nonzero fails activation and names the status.
	rt.afterUp["migrate"] = migrated(1)
	status, result, err = target.ActivateRoute(rt, &memPorts{}, dir, bundle(services...), target.Publisher{})
	if err != nil || status != "failed" {
		t.Fatalf("failed migration: %s %s %v", status, result, err)
	}
	if !strings.Contains(result, "migrate") || !strings.Contains(result, "exited 1") {
		t.Fatalf("failure did not name the failed migration: %s", result)
	}

	// An exited service that is not a declared one-shot is not silently
	// successful, exit status zero included.
	plain := slices.Clone(services)
	plain[1].OneShot = false
	rt.afterUp["migrate"] = migrated(0)
	status, result, err = target.ActivateRoute(rt, &memPorts{}, dir, bundle(plain...), target.Publisher{})
	if err != nil || status != "failed" {
		t.Fatalf("undeclared exit: %s %s %v", status, result, err)
	}
	if !strings.Contains(result, "not a declared one-shot") {
		t.Fatalf("failure did not explain the undeclared exit: %s", result)
	}
}

// Catches: the platform registry credential landing in a unit env or file
// bundle, a world-readable docker config, or the value appearing in the
// operation result.
func TestRegistryAuthMaterializesRootOnlyDockerConfig(t *testing.T) {
	dir := t.TempDir()
	const sha = "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee"
	const login = "puller:test-token"
	rt := &fakeRuntime{afterUp: target.UnitState{
		Present: true, Health: "healthy", ContainerID: "c1", SHA: sha,
		Deployment: "wepwawet-proof", Unit: "alder", Ports: map[int]int{8080: 12710}, BindIP: "127.0.0.1",
	}}
	var bundle target.Bundle
	if err := json.Unmarshal([]byte(proofBundle(sha)), &bundle); err != nil {
		t.Fatal(err)
	}
	bundle.RegistryAuth = &target.RegistryCredential{Secret: contract.RegistryPullID, Version: 1}
	bundle.RegistryValue = login
	payload, err := json.Marshal(bundle)
	if err != nil {
		t.Fatal(err)
	}

	status, result, err := target.Activate(rt, &memPorts{}, dir, string(payload))
	if err != nil || status != "succeeded" {
		t.Fatalf("activate: %s %s %v", status, result, err)
	}
	if strings.Contains(result, login) || strings.Contains(result, "test-token") {
		t.Fatal("operation result carries registry credential material")
	}
	if !strings.Contains(result, `"registry_version":1`) {
		t.Fatalf("result omitted the registry generation: %s", result)
	}

	configPath := filepath.Join(dir, "docker", "config.json")
	info, err := os.Stat(configPath)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("config.json mode=%o, want 0600", info.Mode().Perm())
	}
	dirInfo, err := os.Stat(filepath.Join(dir, "docker"))
	if err != nil {
		t.Fatal(err)
	}
	if dirInfo.Mode().Perm() != 0o700 {
		t.Fatalf("docker dir mode=%o, want 0700", dirInfo.Mode().Perm())
	}
	assertDockerLogin(t, configPath, login)

	unitDir := filepath.Join(dir, "units", "wepwawet-proof", "alder")
	envFiles, err := filepath.Glob(filepath.Join(unitDir, "secrets-*.env"))
	if err != nil {
		t.Fatal(err)
	}
	if len(envFiles) != 0 {
		t.Fatal("registry credential materialized as a unit environment file")
	}
	if _, err := os.Stat(filepath.Join(unitDir, "secret-bundles")); !os.IsNotExist(err) {
		t.Fatal("registry credential materialized as a unit file bundle")
	}

	const rotated = "puller:rotated-token"
	rotatedPayload, err := json.Marshal(target.RegistryAuthStep{
		Secret: contract.RegistryPullID, Version: 2, Value: rotated,
	})
	if err != nil {
		t.Fatal(err)
	}
	status, result, err = target.ApplyRegistryAuth(dir, string(rotatedPayload))
	if err != nil || status != "succeeded" {
		t.Fatalf("rotate auth: %s %s %v", status, result, err)
	}
	if strings.Contains(result, rotated) || strings.Contains(result, "rotated-token") {
		t.Fatal("rotation result carries registry credential material")
	}
	assertDockerLogin(t, configPath, rotated)
}

func assertDockerLogin(t *testing.T, path, login string) {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), login) {
		t.Fatal("docker config stored the login in plaintext")
	}
	var cfg struct {
		Auths map[string]struct {
			Auth string `json:"auth"`
		} `json:"auths"`
	}
	if err := json.Unmarshal(raw, &cfg); err != nil {
		t.Fatal(err)
	}
	entry, ok := cfg.Auths[contract.RegistryHost()]
	if !ok {
		t.Fatal("docker config has no git.example.com auth")
	}
	decoded, err := base64.StdEncoding.DecodeString(entry.Auth)
	if err != nil {
		t.Fatal(err)
	}
	if string(decoded) != login {
		t.Fatal("docker auth did not store the adopted credential")
	}
}

func routedBundle(sha string, routes ...target.Route) string {
	body, _ := json.Marshal(target.Bundle{
		Deployment: "memory",
		Unit:       "jamie",
		DesiredSHA: sha,
		Services: []target.Service{{
			Name:  "api",
			Image: "git.example.com/nostreka/memory/api@sha256:1111111111111111111111111111111111111111111111111111111111111111",
			Endpoints: []target.Endpoint{
				{Name: "admin", Protocol: "http", ContainerPort: 7070},
				{Name: "metrics", Protocol: "http", ContainerPort: 9090},
				{Name: "web", Protocol: "http", ContainerPort: 8080},
			},
			Healthcheck: true,
		}},
		Routes:   routes,
		Document: "services: {}\n",
	})
	return string(body)
}

func coverageBundle(sha string, volumes ...string) string {
	coverages := make([]target.BackupCoverage, 0, len(volumes))
	for _, volume := range volumes {
		coverages = append(coverages, target.BackupCoverage{
			ID: volume, Volume: volume, Policy: contract.PolicyNone,
		})
	}
	body, _ := json.Marshal(target.Bundle{
		Deployment: "wepwawet-proof",
		Unit:       "alder",
		DesiredSHA: sha,
		Services: []target.Service{{
			Name:        "proof",
			Image:       "git.example.com/nostreka/wepwawet-tracer/image@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
			Endpoints:   []target.Endpoint{{Name: "web", Protocol: "http", ContainerPort: 8080}},
			Healthcheck: true,
		}},
		Document: "services: {}\n",
		Backups:  coverages,
	})
	return string(body)
}

var (
	metricsRoute = target.Route{Service: "api", Endpoint: "metrics",
		Host: "metrics.memory.example.net", Exposure: "private"}
	webRoute = target.Route{Service: "api", Endpoint: "web",
		Host: "memory.jamie.example.net", Exposure: "private"}
	adminRoute = target.Route{Service: "api", Endpoint: "admin",
		Host: "admin.memory.example.net", Exposure: "private"}
)

// Catches: two routed endpoints of one unit collapsing onto one loopback port,
// one generated `ports:` entry or one Caddy site block, or a site block sending
// its host to the other endpoint's port — each of which leaves one published
// host unreachable or answered by the wrong listener.
func TestActivatePublishesEveryRoutedEndpoint(t *testing.T) {
	dir := t.TempDir()
	caddyDir := filepath.Join(dir, "caddy")
	const sha = "5555555555555555555555555555555555555555"
	rt := &fakeRuntime{afterUp: target.UnitState{
		Present: true, Health: "healthy", ContainerID: "c-api", SHA: sha,
		Deployment: "memory", Unit: "jamie",
	}}
	pub := target.Publisher{
		Issuer: &fakeIssuer{}, CaddyDir: caddyDir,
		BindIP: "100.64.0.21", Reload: func() error { return nil },
	}
	status, result, err := target.ActivateRoute(rt, &memPorts{}, dir,
		routedBundle(sha, metricsRoute, webRoute), pub)
	if err != nil || status != "succeeded" {
		t.Fatalf("activate: %s %s %v", status, result, err)
	}

	body := decodeActivation(t, result)
	if len(body.Routes) != 2 || body.Routes[0].Host != metricsRoute.Host || body.Routes[1].Host != webRoute.Host {
		t.Fatalf("published routes = %+v", body.Routes)
	}
	if len(body.Services) != 1 || len(body.Services[0].Endpoints) != 2 {
		t.Fatalf("reported endpoints = %+v", body.Services)
	}
	hostPorts := map[string]int{}
	for _, endpoint := range body.Services[0].Endpoints {
		hostPorts[endpoint.Endpoint] = endpoint.HostPort
	}
	if hostPorts["metrics"] == 0 || hostPorts["web"] == 0 || hostPorts["metrics"] == hostPorts["web"] {
		t.Fatalf("routed endpoints share a loopback port: %+v", body.Services[0].Endpoints)
	}

	raw, err := os.ReadFile(filepath.Join(dir, "units", "memory", "jamie", "override.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	var override struct {
		Services map[string]struct {
			Ports []string `yaml:"ports"`
		} `yaml:"services"`
	}
	if err := yaml.Unmarshal(raw, &override); err != nil {
		t.Fatalf("generated override is not valid YAML: %v\n%s", err, raw)
	}
	published := override.Services["api"].Ports
	sort.Strings(published)
	want := []string{
		fmt.Sprintf("127.0.0.1:%d:9090", hostPorts["metrics"]),
		fmt.Sprintf("127.0.0.1:%d:8080", hostPorts["web"]),
	}
	sort.Strings(want)
	if len(published) != 2 || published[0] != want[0] || published[1] != want[1] {
		t.Fatalf("published listeners = %v, want %v:\n%s", published, want, raw)
	}

	for host, port := range map[string]int{
		metricsRoute.Host: hostPorts["metrics"], webRoute.Host: hostPorts["web"],
	} {
		fragment, err := os.ReadFile(filepath.Join(caddyDir, host+".caddy"))
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(fragment), fmt.Sprintf("reverse_proxy 127.0.0.1:%d", port)) {
			t.Fatalf("%s is not served from its own backend:\n%s", host, fragment)
		}
	}
}

// Catches: a binding dropped by a revision leaving its Caddy fragment serving
// and its loopback port held until the unit is retired, the freed port being
// handed to another endpoint while the withdrawn hostname still points at it, a
// kept route losing its stable port because another binding was dropped, a
// replayed withdrawal reporting or undoing itself twice, and a purge that
// releases only what the purged document still declares.
func TestDroppedRouteIsWithdrawnAndItsPortReused(t *testing.T) {
	dir := t.TempDir()
	caddyDir := filepath.Join(dir, "caddy")
	ports := &memPorts{}
	const both = "6666666666666666666666666666666666666666"
	const swapped = "7777777777777777777777777777777777777777"
	rt := &fakeRuntime{afterUp: target.UnitState{
		Present: true, Health: "healthy", ContainerID: "c-api", SHA: both,
		Deployment: "memory", Unit: "jamie",
	}}
	pub := target.Publisher{
		Issuer: &fakeIssuer{}, CaddyDir: caddyDir,
		BindIP: "100.64.0.21", Reload: func() error { return nil },
	}
	if status, result, err := target.ActivateRoute(rt, ports, dir,
		routedBundle(both, metricsRoute, webRoute), pub); err != nil || status != "succeeded" {
		t.Fatalf("both routes: %s %s %v", status, result, err)
	}
	dropped, found, err := ports.Get("memory/jamie/api/metrics")
	if err != nil || !found {
		t.Fatalf("metrics allocation: found=%v err=%v", found, err)
	}
	kept, found, err := ports.Get("memory/jamie/api/web")
	if err != nil || !found {
		t.Fatalf("web allocation: found=%v err=%v", found, err)
	}

	// The next revision drops api.metrics and binds api.admin instead.
	rt.afterUp.SHA = swapped
	status, result, err := target.ActivateRoute(rt, ports, dir,
		routedBundle(swapped, webRoute, adminRoute), pub)
	if err != nil || status != "succeeded" {
		t.Fatalf("swapped routes: %s %s %v", status, result, err)
	}
	if !strings.Contains(result, `"withdrawn":["`+metricsRoute.Host+`"]`) {
		t.Fatalf("activation did not report the withdrawal: %s", result)
	}
	for _, suffix := range []string{".caddy", ".crt", ".key"} {
		if _, err := os.Stat(filepath.Join(caddyDir, metricsRoute.Host+suffix)); !os.IsNotExist(err) {
			t.Fatalf("withdrawn route kept its %s (err=%v)", suffix, err)
		}
	}
	if _, found, err := ports.Get("memory/jamie/api/metrics"); err != nil || found {
		t.Fatalf("withdrawn route kept its loopback port: found=%v err=%v", found, err)
	}
	if port, found, err := ports.Get("memory/jamie/api/web"); err != nil || !found || port != kept {
		t.Fatalf("kept route moved to port %d (found=%v err=%v), want %d", port, found, err, kept)
	}
	admin, found, err := ports.Get("memory/jamie/api/admin")
	if err != nil || !found || admin != dropped {
		t.Fatalf("new binding took port %d (found=%v err=%v), want the freed %d", admin, found, err, dropped)
	}
	fragment, err := os.ReadFile(filepath.Join(caddyDir, adminRoute.Host+".caddy"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(fragment), fmt.Sprintf("reverse_proxy 127.0.0.1:%d", admin)) {
		t.Fatalf("%s is not served from the reused port:\n%s", adminRoute.Host, fragment)
	}

	// A replay of the same revision withdraws nothing a second time and moves
	// no port the revision still binds.
	status, result, err = target.ActivateRoute(rt, ports, dir,
		routedBundle(swapped, webRoute, adminRoute), pub)
	if err != nil || status != "succeeded" {
		t.Fatalf("replayed activation: %s %s %v", status, result, err)
	}
	if strings.Contains(result, `"withdrawn"`) {
		t.Fatalf("replayed activation withdrew a second time: %s", result)
	}
	held, err := ports.Keys("memory/jamie/")
	if err != nil || len(held) != 2 {
		t.Fatalf("replay left allocations %v (err=%v)", held, err)
	}
	if port, _, _ := ports.Get("memory/jamie/api/web"); port != kept {
		t.Fatalf("replay moved the kept route to port %d, want %d", port, kept)
	}

	// Purge releases what the unit holds, which is what it publishes and no
	// document it was ever activated with.
	payload, err := json.Marshal(target.Lifecycle{Deployment: "memory", Unit: "jamie"})
	if err != nil {
		t.Fatal(err)
	}
	if status, result, err := target.Purge(ports, dir, string(payload)); err != nil || status != "succeeded" {
		t.Fatalf("purge: %s %s %v", status, result, err)
	}
	held, err = ports.Keys("memory/jamie/")
	if err != nil || len(held) != 0 {
		t.Fatalf("purge kept allocations %v (err=%v)", held, err)
	}
}

// Catches: an activation failing after Caddy withdrawal losing the hostname,
// so the next successful round cannot release its central DNS record and claim.
func TestInterruptedWithdrawalIsReportedByNextActivation(t *testing.T) {
	dir := t.TempDir()
	journal, err := target.OpenJournal(filepath.Join(dir, "journal.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer journal.Close()
	const both = "abababababababababababababababababababab"
	const single = "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd"
	rt := &fakeRuntime{afterUp: target.UnitState{
		Present: true, Status: "running", Health: "healthy", ContainerID: "c-api", SHA: both,
		Deployment: "memory", Unit: "jamie",
	}}
	pub := routedPublisher(dir)
	if status, result, err := target.ActivateRoute(rt, journal, dir,
		routedBundle(both, metricsRoute, webRoute), pub); err != nil || status != "succeeded" {
		t.Fatalf("initial activation: %s %s %v", status, result, err)
	}

	rt.afterUp.SHA = single
	rt.failUp = true
	if status, _, err := target.ActivateRoute(rt, journal, dir,
		routedBundle(single, webRoute), pub); err != nil || status != "failed" {
		t.Fatalf("interrupted activation: %s %v", status, err)
	}
	rt.failUp = false
	status, result, err := target.ActivateRoute(rt, journal, dir,
		routedBundle(single, webRoute), pub)
	if err != nil || status != "succeeded" {
		t.Fatalf("reconciled activation: %s %s %v", status, result, err)
	}
	if !strings.Contains(result, `"withdrawn":["`+metricsRoute.Host+`"]`) {
		t.Fatalf("reconciled activation lost the interrupted withdrawal: %s", result)
	}
}

func healthyProof(sha string) target.UnitState {
	return target.UnitState{
		Present: true, Health: "healthy", ContainerID: "c1", SHA: sha,
		Deployment: "wepwawet-proof", Unit: "alder", Ports: map[int]int{8080: 12710}, BindIP: "127.0.0.1",
	}
}

// Catches: a withdrawal whose Caddy reload failed handing the loopback port to
// another endpoint on the next activation. The fragment is already gone from
// disk, but Caddy serves what it was last told to serve, so the withdrawn
// hostname would answer from whichever backend took the port.
func TestWithdrawnPortWaitsForASuccessfulReload(t *testing.T) {
	dir := t.TempDir()
	ports := &memPorts{}
	const both = "8888888888888888888888888888888888888888"
	const single = "9999999999999999999999999999999999999999"
	rt := &fakeRuntime{afterUp: target.UnitState{
		Present: true, Status: "running", Health: "healthy", ContainerID: "c-api", SHA: both,
		Deployment: "memory", Unit: "jamie",
	}}
	reloads, refuse := 0, false
	pub := target.Publisher{
		Issuer: &fakeIssuer{}, CaddyDir: filepath.Join(dir, "caddy"),
		BindIP: "100.64.0.21",
		Reload: func() error {
			if refuse {
				return errors.New("caddy refused the configuration")
			}
			reloads++
			return nil
		},
	}
	if status, result, err := target.ActivateRoute(rt, ports, dir,
		routedBundle(both, metricsRoute, webRoute), pub); err != nil || status != "succeeded" {
		t.Fatalf("both routes: %s %s %v", status, result, err)
	}

	// The revision drops api.metrics and Caddy refuses the reload that would
	// stop it answering the withdrawn hostname.
	rt.afterUp.SHA = single
	refuse = true
	if status, _, err := target.ActivateRoute(rt, ports, dir,
		routedBundle(single, webRoute), pub); err != nil || status != "failed" {
		t.Fatalf("refused reload reported %s (err=%v), want failed", status, err)
	}
	if _, found, err := ports.Get("memory/jamie/api/metrics"); err != nil || !found {
		t.Fatalf("port released while Caddy still answers the hostname: found=%v err=%v", found, err)
	}

	// The retry finds nothing left to unlink and must still prove Caddy forgot
	// the site block before the port is free for another endpoint.
	refuse = false
	reloads = 0
	reloadsAtRelease := 0
	ports.onDelete = func(string) { reloadsAtRelease = reloads }
	if status, result, err := target.ActivateRoute(rt, ports, dir,
		routedBundle(single, webRoute), pub); err != nil || status != "succeeded" {
		t.Fatalf("retried activation: %s %s %v", status, result, err)
	}
	if _, found, err := ports.Get("memory/jamie/api/metrics"); err != nil || found {
		t.Fatalf("retry kept the withdrawn port held: found=%v err=%v", found, err)
	}
	if reloadsAtRelease == 0 {
		t.Fatal("withdrawn port was released without a reload proving Caddy stopped serving it")
	}
}

// Catches: activation adopting a covered volume labelled for another unit,
// which would silently attach someone else's data (or leave this unit's copy
// unused) instead of stopping the way a foreign Compose project already does.
func TestActivateRefusesForeignVolume(t *testing.T) {
	const sha = "ffffffffffffffffffffffffffffffffffffffff"
	name := target.VolumeName("wepwawet-proof", "alder", "uploads")
	rt := &fakeRuntime{
		afterUp: healthyProof(sha),
		volumes: map[string]target.VolumeState{
			name: {Present: true, Deployment: "wepwawet-proof", Unit: "willow", Volume: "uploads"},
		},
	}
	status, result, err := target.Activate(rt, &memPorts{}, t.TempDir(), coverageBundle(sha, "uploads"))
	if err != nil || status != "failed" {
		t.Fatalf("foreign volume activate: %s %s %v", status, result, err)
	}
	if rt.ups != 0 {
		t.Fatalf("foreign volume was adopted, ups=%d", rt.ups)
	}
	if !strings.Contains(result, name) || !strings.Contains(result, "not owned by this unit") {
		t.Fatalf("failure did not name the foreign volume: %s", result)
	}
}

// Catches: activation reusing an unlabelled volume sitting at the derived name.
// Compose never labels a volume it did not create and Docker cannot label an
// existing one, so such a volume can only be repaired by recreating it — and
// reused as-is it would report healthy forever while the backup broker found
// zero owned volumes and backups silently never ran.
func TestActivateRefusesUnlabelledVolume(t *testing.T) {
	const sha = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	name := target.VolumeName("wepwawet-proof", "alder", "uploads")
	rt := &fakeRuntime{
		afterUp: healthyProof(sha),
		volumes: map[string]target.VolumeState{
			name: {Present: true},
		},
	}
	status, result, err := target.Activate(rt, &memPorts{}, t.TempDir(), coverageBundle(sha, "uploads"))
	if err != nil || status != "failed" {
		t.Fatalf("unlabelled volume activate: %s %s %v", status, result, err)
	}
	if rt.ups != 0 {
		t.Fatalf("unlabelled volume was adopted, ups=%d", rt.ups)
	}
	if !strings.Contains(result, name) || !strings.Contains(result, "not owned by this unit") {
		t.Fatalf("failure did not name the unlabelled volume: %s", result)
	}
}

// Catches: activation and the backup broker disagreeing on ownership — a
// volume at the derived name labelled for another logical volume passes a
// deployment+unit comparison as reused, then the broker finds zero volumes for
// this one and backups silently never run.
func TestActivateRefusesWrongVolumeLabel(t *testing.T) {
	const sha = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	name := target.VolumeName("wepwawet-proof", "alder", "uploads")
	rt := &fakeRuntime{
		afterUp: healthyProof(sha),
		volumes: map[string]target.VolumeState{
			name: {Present: true, Deployment: "wepwawet-proof", Unit: "alder", Volume: "cache"},
		},
	}
	status, result, err := target.Activate(rt, &memPorts{}, t.TempDir(), coverageBundle(sha, "uploads"))
	if err != nil || status != "failed" {
		t.Fatalf("wrong volume label activate: %s %s %v", status, result, err)
	}
	if rt.ups != 0 {
		t.Fatalf("mismatched volume was adopted, ups=%d", rt.ups)
	}
	if !strings.Contains(result, name) || !strings.Contains(result, "not owned by this unit") {
		t.Fatalf("failure did not name the mismatched volume: %s", result)
	}
}

// findingRuntime answers InspectVolume by name and resolves ownership labels
// to a volume under a different name, the way a real runtime would when an
// operator renamed a correctly labelled volume.
type findingRuntime struct {
	fakeRuntime
	found string
}

func (f *findingRuntime) FindVolumeByLabels(deployment, unit, volume string) (string, error) {
	if deployment == "wepwawet-proof" && unit == "alder" && volume == "uploads" {
		return f.found, nil
	}
	return "", nil
}

// Catches: a correctly labelled volume sitting under a different name, which
// would otherwise make Compose create a second identically labelled volume and
// the backup broker find two.
func TestActivateRefusesRelabelledName(t *testing.T) {
	const sha = "cccccccccccccccccccccccccccccccccccccccc"
	rt := &findingRuntime{
		fakeRuntime: fakeRuntime{afterUp: healthyProof(sha)},
		found:       "wepwawet-proof--alder_data",
	}
	status, result, err := target.Activate(rt, &memPorts{}, t.TempDir(), coverageBundle(sha, "uploads"))
	if err != nil || status != "failed" {
		t.Fatalf("relabelled activate: %s %s %v", status, result, err)
	}
	if rt.ups != 0 {
		t.Fatalf("misnamed volume was adopted, ups=%d", rt.ups)
	}
	if !strings.Contains(result, "already carries this unit's ownership labels") {
		t.Fatalf("failure did not explain the misnamed volume: %s", result)
	}
}

// Catches: activation reporting a pre-existing owned volume as created (so an
// empty newly-created volume would look like the operator's copy had landed)
// or a missing volume as reused. The fake's Up creates every covered volume
// the way Compose does, so this also fails if inspection ever moves after Up:
// both volumes would then look reused.
func TestActivateReportsCoveredVolumeState(t *testing.T) {
	const sha = "1234567890abcdef1234567890abcdef12345678"
	owned := target.VolumeName("wepwawet-proof", "alder", "uploads")
	rt := &fakeRuntime{
		afterUp:   healthyProof(sha),
		upVolumes: []string{"uploads", "cache"},
		volumes: map[string]target.VolumeState{
			owned: {Present: true, Deployment: "wepwawet-proof", Unit: "alder", Volume: "uploads", Driver: "local"},
		},
	}
	status, result, err := target.Activate(rt, &memPorts{}, t.TempDir(), coverageBundle(sha, "uploads", "cache"))
	if err != nil || status != "succeeded" {
		t.Fatalf("activate: %s %s %v", status, result, err)
	}
	if rt.ups != 1 {
		t.Fatalf("ups=%d, want 1", rt.ups)
	}
	var body struct {
		Volumes []struct {
			Volume string `json:"volume"`
			State  string `json:"state"`
		} `json:"volumes"`
	}
	if err := json.Unmarshal([]byte(result), &body); err != nil {
		t.Fatal(err)
	}
	if len(body.Volumes) != 2 {
		t.Fatalf("volumes = %+v", body.Volumes)
	}
	byName := map[string]string{}
	for _, volume := range body.Volumes {
		byName[volume.Volume] = volume.State
	}
	if byName["uploads"] != "reused" {
		t.Fatalf("existing owned volume reported as %q", byName["uploads"])
	}
	if byName["cache"] != "created" {
		t.Fatalf("missing volume reported as %q", byName["cache"])
	}
}

func routedPublisher(dir string) target.Publisher {
	return target.Publisher{
		Issuer: &fakeIssuer{}, CaddyDir: filepath.Join(dir, "caddy"),
		BindIP: "100.64.0.21", Reload: func() error { return nil },
	}
}

// Catches: an activation result omitting target-wide loopback occupancy, so an
// operator cannot see how full 12710-12799 has become from the receipt they
// already have — including reservations another unit still holds.
func TestActivateReportsPortPoolOccupancy(t *testing.T) {
	dir := t.TempDir()
	const sha = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	ports := &memPorts{}
	if err := ports.Put("other/unit/api/web", 12798); err != nil {
		t.Fatal(err)
	}
	if err := ports.Put("other/unit/api/metrics", 12799); err != nil {
		t.Fatal(err)
	}
	rt := &fakeRuntime{afterUp: target.UnitState{
		Present: true, Health: "healthy", ContainerID: "c-api", SHA: sha,
		Deployment: "memory", Unit: "jamie",
	}}
	status, result, err := target.ActivateRoute(rt, ports, dir,
		routedBundle(sha, metricsRoute, webRoute), routedPublisher(dir))
	if err != nil || status != "succeeded" {
		t.Fatalf("activate: %s %v", status, err)
	}
	var body struct {
		PortPool struct {
			Allocated int `json:"allocated"`
			Remaining int `json:"remaining"`
		} `json:"port_pool"`
	}
	if err := json.Unmarshal([]byte(result), &body); err != nil {
		t.Fatal(err)
	}
	if body.PortPool.Allocated != 4 {
		t.Fatalf("allocated = %d, want 4", body.PortPool.Allocated)
	}
	if body.PortPool.Remaining != 86 {
		t.Fatalf("remaining = %d, want 86", body.PortPool.Remaining)
	}
}

// Catches: pool exhaustion collapsing into the listen-refusal error, so an
// operator cannot tell that purging a retired unit is what frees reservations.
func TestActivateExhaustedPortPoolNamesPurge(t *testing.T) {
	dir := t.TempDir()
	const sha = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	ports := &memPorts{}
	for port := 12710; port <= 12799; port++ {
		if err := ports.Put(fmt.Sprintf("retired/unit/api/ep%d", port), port); err != nil {
			t.Fatal(err)
		}
	}
	rt := &fakeRuntime{afterUp: target.UnitState{
		Present: true, Health: "healthy", SHA: sha,
		Deployment: "memory", Unit: "jamie",
	}}
	status, result, err := target.ActivateRoute(rt, ports, dir,
		routedBundle(sha, webRoute), routedPublisher(dir))
	if err != nil || status != "failed" {
		t.Fatalf("exhausted activate: %s %v", status, err)
	}
	if rt.ups != 0 {
		t.Fatalf("exhausted pool still started the unit, ups=%d", rt.ups)
	}
	if !strings.Contains(result, "loopback port pool 12710-12799 is exhausted") {
		t.Fatal("exhaustion did not name the pool and range")
	}
	if !strings.Contains(result, "purge a retired unit to free reservations") {
		t.Fatal("exhaustion did not say purge frees reservations")
	}
	if strings.Contains(result, "no free loopback port") {
		t.Fatal("exhaustion used the listen-refusal error")
	}
	if _, found, err := ports.Get("retired/unit/api/ep12710"); err != nil || !found {
		t.Fatalf("exhaustion released a reservation: found=%v err=%v", found, err)
	}
}

// bulkRuntime is a fakeRuntime whose target maps a bulk root.
type bulkRuntime struct {
	fakeRuntime
	root string
}

func (b *bulkRuntime) BulkStorageRoot() string { return b.root }

// Catches: activation starting Compose with a bulk-placed volume when the
// target's marked root or mapping is absent, when an existing volume's class,
// backing directory or driver options would have to be reinterpreted instead
// of refused, or when the declared owner cannot be established on the backing
// directory — including the redeploy of a unit whose owner already matches or
// whose entrypoint has chmod'ed its own volume root, neither of which the
// daemon may write a second time.
func TestActivateBulkVolumePlacement(t *testing.T) {
	const sha = "6161616161616161616161616161616161616161"
	name := target.VolumeName("wepwawet-proof", "alder", "uploads")
	bulkBundle := func(owner string) string {
		body, _ := json.Marshal(target.Bundle{
			Deployment: "wepwawet-proof",
			Unit:       "alder",
			DesiredSHA: sha,
			Services: []target.Service{{
				Name:        "proof",
				Image:       "git.example.com/nostreka/wepwawet-tracer/image@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
				Endpoints:   []target.Endpoint{{Name: "web", Protocol: "http", ContainerPort: 8080}},
				Healthcheck: true,
			}},
			Document: "services: {}\n",
			Backups: []target.BackupCoverage{{
				ID: "uploads", Volume: "uploads", Policy: contract.PolicyNone,
			}},
			Volumes: []target.VolumePlacement{{Volume: "uploads", Storage: "bulk", Owner: owner}},
		})
		return string(body)
	}

	t.Run("without a marker fails before Compose Up", func(t *testing.T) {
		root := t.TempDir()
		rt := &bulkRuntime{fakeRuntime: fakeRuntime{afterUp: healthyProof(sha)}, root: root}
		status, result, err := target.Activate(rt, &memPorts{}, t.TempDir(), bulkBundle(""))
		if err != nil || status != "failed" {
			t.Fatalf("unmarked bulk root: %s %s %v", status, result, err)
		}
		if rt.ups != 0 {
			t.Fatalf("Compose ran without the availability marker, ups=%d", rt.ups)
		}
		if !strings.Contains(result, ".wepwawet-bulk") {
			t.Fatalf("failure did not name the availability marker: %s", result)
		}
	})

	t.Run("without a target mapping fails before Compose Up", func(t *testing.T) {
		rt := &bulkRuntime{fakeRuntime: fakeRuntime{afterUp: healthyProof(sha)}}
		status, result, err := target.Activate(rt, &memPorts{}, t.TempDir(), bulkBundle(""))
		if err != nil || status != "failed" || rt.ups != 0 {
			t.Fatalf("unmapped bulk storage: %s %s %v ups=%d", status, result, err, rt.ups)
		}
		if !strings.Contains(result, "not configured") {
			t.Fatalf("failure did not explain the missing target mapping: %s", result)
		}
	})

	t.Run("with a marked root backs the volume there and refuses a class switch", func(t *testing.T) {
		stateDir := t.TempDir()
		root := t.TempDir()
		if err := os.WriteFile(filepath.Join(root, ".wepwawet-bulk"), nil, 0o600); err != nil {
			t.Fatal(err)
		}
		backing := filepath.Join(root, "wepwawet-proof", "alder", "uploads")
		rt := &bulkRuntime{
			fakeRuntime: fakeRuntime{
				afterUp: healthyProof(sha),
				volumes: map[string]target.VolumeState{
					name: {Present: true, Deployment: "wepwawet-proof", Unit: "alder", Volume: "uploads"},
				},
			},
			root: root,
		}
		status, result, err := target.Activate(rt, &memPorts{}, stateDir, bulkBundle(""))
		if err != nil || status != "failed" {
			t.Fatalf("class switch: %s %s %v", status, result, err)
		}
		if rt.ups != 0 {
			t.Fatalf("existing default volume was moved to bulk, ups=%d", rt.ups)
		}
		if !strings.Contains(result, "cannot be moved") {
			t.Fatalf("failure did not refuse the class switch: %s", result)
		}

		rt = &bulkRuntime{
			fakeRuntime: fakeRuntime{
				afterUp: healthyProof(sha),
				volumes: map[string]target.VolumeState{
					name: {
						Present: true, Deployment: "wepwawet-proof", Unit: "alder", Volume: "uploads",
						Storage: "bulk", Backing: backing, Driver: "local",
						DriverOptions: map[string]string{"type": "none", "o": "bind", "device": backing + "-wrong"},
					},
				},
			},
			root: root,
		}
		status, result, err = target.Activate(rt, &memPorts{}, stateDir, bulkBundle(""))
		if err != nil || status != "failed" || rt.ups != 0 || !strings.Contains(result, "driver options") {
			t.Fatalf("wrong backing device was accepted: %s %s %v ups=%d", status, result, err, rt.ups)
		}

		rt = &bulkRuntime{
			fakeRuntime: fakeRuntime{
				afterUp: healthyProof(sha),
				volumes: map[string]target.VolumeState{
					name: {
						Present: true, Deployment: "wepwawet-proof", Unit: "alder", Volume: "uploads",
						Storage: "bulk", Backing: backing, Driver: "local",
						DriverOptions: map[string]string{"type": "none", "o": "bind", "device": backing},
					},
				},
			},
			root: root,
		}
		status, result, err = target.Activate(rt, &memPorts{}, stateDir, bulkBundle(""))
		if err != nil || status != "failed" || rt.ups != 0 || !strings.Contains(result, "no usable bulk backing directory") {
			t.Fatalf("missing backing directory was recreated: %s %s %v ups=%d", status, result, err, rt.ups)
		}

		rt = &bulkRuntime{fakeRuntime: fakeRuntime{afterUp: healthyProof(sha)}, root: root}
		status, result, err = target.Activate(rt, &memPorts{}, stateDir, bulkBundle(""))
		if err != nil || status != "succeeded" {
			t.Fatalf("bulk activation: %s %s %v", status, result, err)
		}
		if rt.ups != 1 {
			t.Fatalf("ups=%d, want 1", rt.ups)
		}
		info, err := os.Stat(backing)
		if err != nil || !info.IsDir() {
			t.Fatalf("backing directory was not created at %s: %v", backing, err)
		}
		if info.Mode().Perm() != 0o755 {
			t.Fatalf("backing directory mode=%o, want 755 so non-root containers can traverse it", info.Mode().Perm())
		}
		override, err := os.ReadFile(filepath.Join(stateDir, "units",
			"wepwawet-proof", "alder", "override.yaml"))
		if err != nil {
			t.Fatal(err)
		}
		for _, expected := range []string{
			"driver: local",
			`device: "` + backing + `"`,
			"com.wepwawet.storage",
			"com.wepwawet.backing",
		} {
			if !strings.Contains(string(override), expected) {
				t.Fatalf("override.yaml lacks %q:\n%s", expected, override)
			}
		}
	})

	t.Run("hands the backing directory to the declared owner or refuses", func(t *testing.T) {
		stateDir := t.TempDir()
		root := t.TempDir()
		if err := os.WriteFile(filepath.Join(root, ".wepwawet-bulk"), nil, 0o600); err != nil {
			t.Fatal(err)
		}
		backing := filepath.Join(root, "wepwawet-proof", "alder", "uploads")
		mine := fmt.Sprintf("%d:%d", os.Getuid(), os.Getgid())

		rt := &bulkRuntime{fakeRuntime: fakeRuntime{afterUp: healthyProof(sha)}, root: root}
		status, result, err := target.Activate(rt, &memPorts{}, stateDir, bulkBundle(mine))
		if err != nil || status != "succeeded" || rt.ups != 1 {
			t.Fatalf("owned bulk activation: %s %s %v ups=%d", status, result, err, rt.ups)
		}
		info, err := os.Stat(backing)
		if err != nil {
			t.Fatal(err)
		}
		stat, ok := info.Sys().(*syscall.Stat_t)
		if !ok || int(stat.Uid) != os.Getuid() || int(stat.Gid) != os.Getgid() {
			t.Fatalf("backing directory owner is not %s", mine)
		}
		if info.Mode().Perm() != 0o755 {
			t.Fatalf("backing directory mode=%o, want 755 so the container runtime can traverse it", info.Mode().Perm())
		}

		// Once the directory is the unit's, its root mode is the unit's
		// business: an entrypoint that tightens it must not strand every later
		// activation, because the daemon has CAP_CHOWN but not CAP_FOWNER.
		// A redeploy must equally not rewrite an owner that already matches.
		if err := os.Chmod(backing, 0o700); err != nil {
			t.Fatal(err)
		}
		rt = &bulkRuntime{fakeRuntime: fakeRuntime{afterUp: healthyProof(sha)}, root: root}
		status, result, err = target.Activate(rt, &memPorts{}, stateDir, bulkBundle(mine))
		if err != nil || status != "succeeded" || rt.ups != 1 {
			t.Fatalf("redeploy after the unit changed its volume root mode: %s %s %v ups=%d", status, result, err, rt.ups)
		}
		if info, err = os.Stat(backing); err != nil || info.Mode().Perm() != 0o700 {
			t.Fatalf("redeploy reconciled a handed-over directory's mode: %o %v", info.Mode().Perm(), err)
		}

		if os.Getuid() == 0 {
			t.Skip("running as root: every owner is establishable, so the refusal cannot be observed")
		}
		rt = &bulkRuntime{fakeRuntime: fakeRuntime{afterUp: healthyProof(sha)}, root: root}
		status, result, err = target.Activate(rt, &memPorts{}, stateDir, bulkBundle("0:0"))
		if err != nil || status != "failed" || rt.ups != 0 {
			t.Fatalf("unestablishable owner: %s %s %v ups=%d", status, result, err, rt.ups)
		}
		if !strings.Contains(result, "0:0") {
			t.Fatalf("failure did not name the owner it could not establish: %s", result)
		}
	})
}

// Catches: a publication compiled onto 0.0.0.0/::, status echoing undeclared
// bind addresses, an update false-refusing this unit's own live listener, or
// starting over an unmanaged live listener instead of binding exactly the
// declared public addresses and failing closed before compose up.
func TestPublicationBindsDeclaredAddressesAndPreflights(t *testing.T) {
	restore := target.SetListenProbe(func(string, string) error { return nil })
	defer restore()

	dir := t.TempDir()
	const sha = "5555555555555555555555555555555555555555"
	const next = "6666666666666666666666666666666666666666"
	binds := []string{"192.0.2.10", "2001:db8::10"}
	pub := target.Publisher{
		PublicBind: binds,
		Reload:     func() error { return nil },
	}
	liveBindings := []target.PortBinding{
		{Protocol: "tcp", HostIP: "192.0.2.10", HostPort: 25, ContainerPort: 25},
		{Protocol: "tcp", HostIP: "2001:db8::10", HostPort: 25, ContainerPort: 25},
		{Protocol: "udp", HostIP: "192.0.2.10", HostPort: 5353, ContainerPort: 5353},
		{Protocol: "udp", HostIP: "2001:db8::10", HostPort: 5353, ContainerPort: 5353},
	}
	rt := &fakeRuntime{afterUp: target.UnitState{
		Present: true, Health: "healthy", ContainerID: "c-gw", SHA: sha,
		Deployment: "mail", Unit: "production", Bindings: liveBindings,
	}}
	status, result, err := target.ActivateRoute(rt, &memPorts{}, dir, publicationBundle(sha), pub)
	if err != nil || status != "succeeded" {
		t.Fatalf("publication activate: %s %s %v", status, result, err)
	}
	if rt.ups != 1 {
		t.Fatalf("ups=%d", rt.ups)
	}
	raw, err := os.ReadFile(filepath.Join(dir, "units", "mail", "production", "override.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	var override struct {
		Services map[string]struct {
			Ports []string `yaml:"ports"`
		} `yaml:"services"`
	}
	if err := yaml.Unmarshal(raw, &override); err != nil {
		t.Fatalf("override: %v\n%s", err, raw)
	}
	want := []string{
		"192.0.2.10:25:25/tcp",
		"[2001:db8::10]:25:25/tcp",
		"192.0.2.10:5353:5353/udp",
		"[2001:db8::10]:5353:5353/udp",
	}
	if got := override.Services["gateway"].Ports; !slices.Equal(got, want) {
		t.Fatalf("publication mappings = %v, want %v\n%s", got, want, raw)
	}
	if !strings.Contains(result, `"endpoint":"gateway.relay"`) ||
		!strings.Contains(result, `"protocol":"tcp"`) ||
		!strings.Contains(result, `"port":25`) ||
		!strings.Contains(result, "192.0.2.10") ||
		!strings.Contains(result, "2001:db8::10") {
		t.Fatalf("result omitted observed publication state: %s", result)
	}

	rt.state.Bindings = []target.PortBinding{
		{Protocol: "tcp", HostIP: "192.0.2.10", HostPort: 25, ContainerPort: 25},
		{Protocol: "udp", HostIP: "192.0.2.10", HostPort: 5353, ContainerPort: 5353},
	}
	status, result, err = target.ActivateRoute(rt, &memPorts{}, dir, publicationBundle(sha), pub)
	if err != nil || status != "succeeded" || rt.ups != 1 {
		t.Fatalf("reuse: %s %s %v ups=%d", status, result, err, rt.ups)
	}
	if strings.Contains(result, "2001:db8::10") {
		t.Fatalf("reuse claimed an address that was not bound: %s", result)
	}
	if !strings.Contains(result, "192.0.2.10") {
		t.Fatalf("reuse omitted the bound address: %s", result)
	}

	restore()
	target.SetListenProbe(func(network, address string) error {
		return &net.OpError{Op: "listen", Net: network, Addr: nil, Err: syscall.EADDRINUSE}
	})
	t.Cleanup(func() { target.SetListenProbe(nil) })
	rt.state.SHA = sha
	rt.state.Bindings = liveBindings
	rt.afterUp.SHA = next
	rt.afterUp.Bindings = liveBindings
	status, result, err = target.ActivateRoute(rt, &memPorts{}, dir, publicationBundle(next), pub)
	if err != nil || status != "succeeded" || rt.ups != 2 {
		t.Fatalf("update over own listener: %s %s %v ups=%d", status, result, err, rt.ups)
	}

	fresh := &fakeRuntime{afterUp: target.UnitState{
		Present: true, Health: "healthy", ContainerID: "c-gw", SHA: sha,
		Deployment: "mail", Unit: "production",
	}}
	status, result, err = target.ActivateRoute(fresh, &memPorts{}, t.TempDir(), publicationBundle(sha), pub)
	if err != nil || status != "failed" || fresh.ups != 0 {
		t.Fatalf("unmanaged listener: %s %s %v ups=%d", status, result, err, fresh.ups)
	}
	if !strings.Contains(result, "tcp/25") || !strings.Contains(result, "192.0.2.10") ||
		!strings.Contains(result, "does not manage") {
		t.Fatalf("failure did not name the refused listener: %s", result)
	}
}

// Catches: a private raw listener is accidentally published on a target's
// public addresses, or its activation/readback disagree about the mesh bind.
func TestPrivatePublicationBindsOnlyMeshAddress(t *testing.T) {
	var probed []string
	restore := target.SetListenProbe(func(_ string, address string) error {
		probed = append(probed, address)
		return nil
	})
	defer restore()

	const sha = "7777777777777777777777777777777777777777"
	const mesh = "100.64.0.24"
	rt := &fakeRuntime{afterUp: target.UnitState{
		Present: true, Health: "healthy", ContainerID: "c-dns", SHA: sha,
		Deployment: "dns", Unit: "willow", Bindings: []target.PortBinding{
			{Protocol: "tcp", HostIP: mesh, HostPort: 53, ContainerPort: 53},
			{Protocol: "udp", HostIP: mesh, HostPort: 53, ContainerPort: 53},
		},
	}}
	pub := target.Publisher{
		BindIP: mesh, PublicBind: []string{"192.0.2.10", "2001:db8::10"},
		Reload: func() error { return nil },
	}
	dir := t.TempDir()
	status, result, err := target.ActivateRoute(rt, &memPorts{}, dir, privatePublicationBundle(sha), pub)
	if err != nil || status != "succeeded" {
		t.Fatalf("private publication activate: %s %s %v", status, result, err)
	}
	if !slices.Equal(probed, []string{mesh + ":53", mesh + ":53"}) {
		t.Fatalf("preflight addresses = %v", probed)
	}
	raw, err := os.ReadFile(filepath.Join(dir, "units", "dns", "willow", "override.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(raw, []byte(mesh+":53:53/tcp")) || !bytes.Contains(raw, []byte(mesh+":53:53/udp")) {
		t.Fatalf("private mappings missing from override:\n%s", raw)
	}
	if bytes.Contains(raw, []byte("192.0.2.10")) || bytes.Contains(raw, []byte("2001:db8::10")) {
		t.Fatalf("private publication used a public bind:\n%s", raw)
	}
	if !strings.Contains(result, `"addresses":["`+mesh+`"]`) {
		t.Fatalf("result omitted the private bind: %s", result)
	}
}

func publicationBundle(sha string) string {
	body, _ := json.Marshal(target.Bundle{
		Deployment: "mail",
		Unit:       "production",
		DesiredSHA: sha,
		Services: []target.Service{{
			Name: "gateway",
			Image: "git.example.com/nostreka/example/image@sha256:" +
				"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
			Endpoints: []target.Endpoint{
				{Name: "relay", Protocol: "tcp", ContainerPort: 25},
				{Name: "discovery", Protocol: "udp", ContainerPort: 5353},
			},
			Healthcheck: true,
		}},
		Publications: []target.Publication{
			{Service: "gateway", Endpoint: "relay", Host: "edge.example",
				Exposure: "public", Protocol: "tcp", Port: 25},
			{Service: "gateway", Endpoint: "discovery", Host: "edge.example",
				Exposure: "public", Protocol: "udp", Port: 5353},
		},
		Document: "services: {}\n",
	})
	return string(body)
}

func privatePublicationBundle(sha string) string {
	body, _ := json.Marshal(target.Bundle{
		Deployment: "dns",
		Unit:       "willow",
		DesiredSHA: sha,
		Services: []target.Service{{
			Name: "resolver",
			Image: "git.example.com/nostreka/example/image@sha256:" +
				"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
			Endpoints: []target.Endpoint{
				{Name: "tcp", Protocol: "tcp", ContainerPort: 53},
				{Name: "udp", Protocol: "udp", ContainerPort: 53},
			},
			Healthcheck: true,
		}},
		Publications: []target.Publication{
			{Service: "resolver", Endpoint: "tcp", Host: "dns-willow.example.net",
				Exposure: "private", Protocol: "tcp", Port: 53},
			{Service: "resolver", Endpoint: "udp", Host: "dns-willow.example.net",
				Exposure: "private", Protocol: "udp", Port: 53},
		},
		Document: "services: {}\n",
	})
	return string(body)
}
