package target_test

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/nostreka/wepwawet/internal/contract"
	"github.com/nostreka/wepwawet/internal/target"
)

// pairRuntime answers per Compose project the way Docker does: two units of
// one deployment are two projects whose containers and volumes never share a
// name, even when they run on the same daemon state.
type pairRuntime struct {
	state   map[string]target.UnitState
	ready   map[string]target.UnitState
	volumes map[string]target.VolumeState
	covered []string
	ups     map[string]int
	downs   map[string]int
}

func (p *pairRuntime) Inspect(project, service string) (target.UnitState, error) {
	return p.state[project+"/"+service], nil
}

func (p *pairRuntime) InspectVolume(name string) (target.VolumeState, error) {
	return p.volumes[name], nil
}

func (p *pairRuntime) Up(_ string, project string) error {
	if p.ups == nil {
		p.ups = map[string]int{}
	}
	p.ups[project]++
	deployment, unit, _ := strings.Cut(project, "--")
	for _, volume := range p.covered {
		if p.volumes == nil {
			p.volumes = map[string]target.VolumeState{}
		}
		p.volumes[target.VolumeName(deployment, unit, volume)] = target.VolumeState{
			Present: true, Deployment: deployment, Unit: unit, Volume: volume, Driver: "local",
		}
	}
	for key, after := range p.ready {
		if strings.HasPrefix(key, project+"/") {
			if p.state == nil {
				p.state = map[string]target.UnitState{}
			}
			p.state[key] = after
		}
	}
	return nil
}

func (p *pairRuntime) Down(_ string, project string) error {
	if p.downs == nil {
		p.downs = map[string]int{}
	}
	p.downs[project]++
	return nil
}

const pairSHA = "2222222222222222222222222222222222222222"

// ownerBundle is one unit's slice of the shared two-owner document: the same
// service graph, its own route host, its own covered volume and — for
// scope: unit — its own generation of session_key.
func ownerBundle(unit string, version int, value string) string {
	bundle := target.Bundle{
		Deployment: "memory",
		Unit:       unit,
		DesiredSHA: pairSHA,
		Document:   "services:\n  api:\n    volumes:\n      - uploads:/data\nvolumes:\n  uploads:\n",
		Services: []target.Service{{
			Name:        "api",
			Image:       "git.example.com/nostreka/memory/api@sha256:1111111111111111111111111111111111111111111111111111111111111111",
			Endpoints:   []target.Endpoint{{Name: "web", Protocol: "http", ContainerPort: 8080}},
			Healthcheck: true,
		}},
		Routes: []target.Route{{Service: "api", Endpoint: "web",
			Host: "memory." + unit + ".example.net", Exposure: contract.ExposurePrivate}},
		Backups:    []target.BackupCoverage{{ID: "uploads", Volume: "uploads", Policy: contract.PolicyNone}},
		ComposeEnv: map[string]string{"INSTANCE": unit},
	}
	if version > 0 {
		bundle.Secrets = []target.SecretBinding{{
			Secret: "session_key", Scope: contract.ScopeUnit, Service: "api",
			Env: "SESSION_KEY", Version: version,
		}}
		bundle.Values = map[string]string{"session_key": value}
	}
	body, _ := json.Marshal(bundle)
	return string(body)
}

type pairResult struct {
	Deployment string `json:"deployment"`
	Unit       string `json:"unit"`
	Project    string `json:"project"`
	DesiredSHA string `json:"desired_sha"`
	Reused     bool   `json:"reused"`
}

func decodePair(t *testing.T, result string) pairResult {
	t.Helper()
	var body pairResult
	if err := json.Unmarshal([]byte(result), &body); err != nil {
		t.Fatal(err)
	}
	return body
}

// pairHarness activates jamie and lee — the contract's own two-owner
// shape — against one shared daemon state directory, port store, Caddy
// directory and runtime, which is the strictest form of the ticket: even
// co-located, the units must not touch each other.
type pairHarness struct {
	dir      string
	caddyDir string
	rt       *pairRuntime
	ports    *memPorts
	pub      target.Publisher
}

func newPairHarness(t *testing.T) *pairHarness {
	t.Helper()
	dir := t.TempDir()
	h := &pairHarness{
		dir:      dir,
		caddyDir: filepath.Join(dir, "caddy"),
		rt:       &pairRuntime{covered: []string{"uploads"}},
		ports:    &memPorts{},
		pub: target.Publisher{
			Issuer: &fakeIssuer{}, CaddyDir: filepath.Join(dir, "caddy"),
			BindIP: "100.64.0.21", Reload: func() error { return nil },
		},
	}
	return h
}

func (h *pairHarness) activate(t *testing.T, unit string, version int, value string) pairResult {
	t.Helper()
	project := target.ProjectName("memory", unit)
	h.rt.ready = map[string]target.UnitState{project + "/api": {
		Present: true, Health: "healthy", ContainerID: "c-" + unit, SHA: pairSHA,
		Deployment: "memory", Unit: unit,
		Generations: fmt.Sprintf("session_key=%d", version),
	}}
	status, result, err := target.ActivateRoute(h.rt, h.ports, h.dir,
		ownerBundle(unit, version, value), h.pub)
	if err != nil || status != "succeeded" {
		t.Fatalf("activate %s: %s %v", unit, status, err)
	}
	return decodePair(t, result)
}

func (h *pairHarness) envFile(t *testing.T, unit string) string {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(h.dir, "units", "memory", unit, "secrets-api.env"))
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

// Catches: two owner units of one deployment collapsing onto each other's
// Compose project, loopback port, covered volume or unit-scoped secret
// material — including a rotation of one unit's secret redeploys or rewriting
// the other's material.
func TestTwoOwnerUnitsStayIsolated(t *testing.T) {
	h := newPairHarness(t)

	jamie := h.activate(t, "jamie", 1, "gen-jamie-1")
	if jamie.Project != "memory--jamie" || jamie.DesiredSHA != pairSHA ||
		jamie.Deployment != "memory" || jamie.Unit != "jamie" {
		t.Fatalf("jamie activation reported %+v", jamie)
	}
	lee := h.activate(t, "lee", 1, "gen-lee-1")
	if lee.Project != "memory--lee" || lee.Unit != "lee" {
		t.Fatalf("lee activation reported %+v", lee)
	}

	jamiePort, found, err := h.ports.Get("memory/jamie/api/web")
	if err != nil || !found {
		t.Fatalf("jamie web allocation missing (found=%v err=%v)", found, err)
	}
	leePort, found, err := h.ports.Get("memory/lee/api/web")
	if err != nil || !found {
		t.Fatalf("lee web allocation missing (found=%v err=%v)", found, err)
	}
	if leePort == jamiePort {
		t.Fatalf("both units publish on loopback port %d", jamiePort)
	}

	for _, unit := range []string{"jamie", "lee"} {
		name := target.VolumeName("memory", unit, "uploads")
		volume, ok := h.rt.volumes[name]
		if !ok || !volume.Present {
			t.Fatalf("unit %s has no covered volume at %s", unit, name)
		}
		if volume.Deployment != "memory" || volume.Unit != unit || volume.Volume != "uploads" {
			t.Fatalf("volume %s carries ownership %+v", name, volume)
		}
	}

	if got := h.envFile(t, "jamie"); !strings.Contains(got, "gen-jamie-1") ||
		strings.Contains(got, "gen-lee-1") {
		t.Fatal("jamie's environment materialization is not exclusively its own generation")
	}
	if got := h.envFile(t, "lee"); !strings.Contains(got, "gen-lee-1") ||
		strings.Contains(got, "gen-jamie-1") {
		t.Fatal("lee's environment materialization is not exclusively its own generation")
	}
	for _, unit := range []string{"jamie", "lee"} {
		if _, err := os.Stat(filepath.Join(h.caddyDir, "memory."+unit+".example.net.caddy")); err != nil {
			t.Fatalf("unit %s route fragment missing: %v", unit, err)
		}
	}

	// Rotating jamie's unit-scoped secret redeploys jamie alone.
	if _, err := os.Stat(filepath.Join(h.caddyDir, "memory.lee.example.net.caddy")); err != nil {
		t.Fatal(err)
	}
	h.activate(t, "jamie", 2, "gen-jamie-2")
	if h.rt.ups["memory--jamie"] != 2 {
		t.Fatalf("rotation did not redeploy jamie, ups=%d", h.rt.ups["memory--jamie"])
	}
	if h.rt.ups["memory--lee"] != 1 {
		t.Fatalf("jamie's rotation redeployed lee, ups=%d", h.rt.ups["memory--lee"])
	}
	if got := h.envFile(t, "jamie"); !strings.Contains(got, "gen-jamie-2") ||
		strings.Contains(got, "gen-jamie-1") {
		t.Fatal("jamie's material did not move to the rotated generation")
	}
	if got := h.envFile(t, "lee"); !strings.Contains(got, "gen-lee-1") ||
		strings.Contains(got, "gen-jamie") {
		t.Fatal("jamie's rotation changed lee's material")
	}
	if port, found, err := h.ports.Get("memory/lee/api/web"); err != nil || !found || port != leePort {
		t.Fatalf("lee lost its loopback allocation: port=%d found=%v err=%v", port, found, err)
	}

	// Replaying lee at its own generation recognises the live unit.
	replay := h.activate(t, "lee", 1, "gen-lee-1")
	if !replay.Reused || h.rt.ups["memory--lee"] != 1 {
		t.Fatalf("lee replay reused=%v ups=%d", replay.Reused, h.rt.ups["memory--lee"])
	}
}

// Catches: retiring one owner unit destroying the other unit's secret
// materialization or published route, or leaving the survivor unable to
// recognize its own live state.
func TestRetiringOneOwnerUnitLeavesTheOtherLive(t *testing.T) {
	h := newPairHarness(t)
	h.activate(t, "jamie", 1, "gen-jamie-1")
	h.activate(t, "lee", 1, "gen-lee-1")

	payload, err := json.Marshal(target.Lifecycle{
		Deployment: "memory", Unit: "jamie",
		RouteHosts: []string{"memory.jamie.example.net"},
	})
	if err != nil {
		t.Fatal(err)
	}
	status, _, err := target.Retire(h.rt, h.dir, string(payload), h.pub)
	if err != nil || status != "succeeded" {
		t.Fatalf("retire jamie: %s %v", status, err)
	}
	if h.rt.downs["memory--jamie"] != 1 || h.rt.downs["memory--lee"] != 0 {
		t.Fatalf("retirement stopped the wrong projects: downs=%v", h.rt.downs)
	}
	for _, suffix := range []string{".caddy", ".crt", ".key"} {
		if _, err := os.Stat(filepath.Join(h.caddyDir, "memory.jamie.example.net"+suffix)); !os.IsNotExist(err) {
			t.Fatalf("retired unit kept its route %s (err=%v)", suffix, err)
		}
	}
	if _, err := os.Stat(filepath.Join(h.caddyDir, "memory.lee.example.net.caddy")); err != nil {
		t.Fatalf("surviving unit lost its route fragment: %v", err)
	}
	if _, err := os.Stat(filepath.Join(h.dir, "units", "memory", "jamie", "secrets-api.env")); !os.IsNotExist(err) {
		t.Fatalf("retired unit kept its secret material (err=%v)", err)
	}
	if got := h.envFile(t, "lee"); !strings.Contains(got, "gen-lee-1") {
		t.Fatal("retiring jamie damaged lee's secret material")
	}

	replay := h.activate(t, "lee", 1, "gen-lee-1")
	if !replay.Reused || h.rt.ups["memory--lee"] != 1 {
		t.Fatalf("surviving unit was not recognized as live: reused=%v ups=%d",
			replay.Reused, h.rt.ups["memory--lee"])
	}
}
