package platform

import (
	"context"
	"path/filepath"
	"strings"
	"testing"

	"github.com/nostreka/wepwawet/internal/providerfacts"
	"github.com/nostreka/wepwawet/internal/store"
)

type fixedAdapter struct {
	snapshot Snapshot
}

func (a fixedAdapter) Inspect(context.Context, Resource) (Snapshot, error) {
	return a.snapshot, nil
}

func (fixedAdapter) Apply(context.Context, Resource, []Change) error { return nil }
func (fixedAdapter) Retire(context.Context, Resource) error          { return nil }
func (fixedAdapter) Activate(context.Context, Resource) error        { return nil }
func (fixedAdapter) Purge(context.Context, Resource) error           { return nil }

// Catches: platform revisions accepting provider paths, image pins, unknown
// contract fields, or silently treating owned, observed and immutable provider
// fields as the same kind of drift.
func TestPlatformDocumentPlansTypedDrift(t *testing.T) {
	document := []byte(`version: 1
instance: nostreka
hosts:
  willow:
    provider: prepared-ubuntu
    adapter_contract: 1
    state: active
    capabilities: [compose, caddy]
  dogwood:
    provider: prepared-ubuntu
    adapter_contract: 1
    state: active
    capabilities: [compose, caddy, public-ingress]
  birch:
    provider: prepared-ubuntu
    adapter_contract: 1
    state: active
    capabilities: [onedev-worker]
modules:
  forge:
    provider: onedev
    adapter_contract: 3
    state: active
    placement: dogwood
    endpoint: git.example.com
    executors:
      linux:
        agents: [alder, birch, dogwood]
        concurrency: 2
        run_options: --dns 100.64.0.8 --dns 100.64.0.24
    workers:
      birch:
        target: birch
        agent_image: 1dev/agent@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
        engine_image: docker:dind@sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb
        cache_max_age: 168h
        cache_high_water_bytes: 53687091200
  mesh-control:
    provider: headscale
    adapter_contract: 1
    state: active
    placement: willow
    endpoint: headscale.example.org
  mesh-willow:
    provider: tailscale
    adapter_contract: 1
    state: active
    placement: willow
    endpoint: headscale.example.org
  ingress-willow:
    provider: caddy
    adapter_contract: 1
    state: active
    placement: willow
  deployment-dns:
    provider: cloudflare
    adapter_contract: 1
    state: active
    placement: willow
`)

	doc, err := Parse(document, "nostreka")
	if err != nil {
		t.Fatal(err)
	}
	plan, err := BuildPlan(context.Background(), doc, map[string]Binding{
		"host/willow": {
			ProviderIdentity: "target/willow",
			State:            StateActive,
		},
		"host/dogwood": {
			ProviderIdentity: "target/dogwood",
			State:            StateActive,
		},
		"module/forge": {
			ProviderIdentity: "SHA256:old",
			State:            StateActive,
		},
	}, map[string]Adapter{
		"prepared-ubuntu": fixedAdapter{snapshot: Snapshot{
			ProviderIdentity: "target/willow",
			Owned:            map[string]string{"capabilities": "compose"},
			Observed:         map[string]string{"connected": "yes"},
			Immutable:        map[string]string{"target_id": "willow"},
		}},
		"onedev": fixedAdapter{snapshot: Snapshot{
			ProviderIdentity: "SHA256:new",
			Observed:         map[string]string{"version": "16.5.4"},
			Immutable:        map[string]string{"endpoint": "git.example.com"},
		}},
		"headscale": fixedAdapter{snapshot: Snapshot{
			ProviderIdentity: "headscale/mkey:control",
			Immutable:        map[string]string{"endpoint": "headscale.example.org", "placement": "willow"},
		}},
		"tailscale": fixedAdapter{snapshot: Snapshot{
			ProviderIdentity: "headscale/mkey:control/node/25",
			Immutable:        map[string]string{"endpoint": "headscale.example.org", "placement": "willow"},
		}},
		"caddy": fixedAdapter{snapshot: Snapshot{
			ProviderIdentity: "target/willow/caddy",
			Immutable:        map[string]string{"placement": "willow"},
		}},
		"cloudflare": fixedAdapter{snapshot: Snapshot{
			ProviderIdentity: "terraform-state/state-lineage",
			Immutable:        map[string]string{"placement": "willow"},
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(plan.String(), "owned capabilities: compose -> caddy,compose") {
		t.Fatalf("owned drift was not corrective: %s", plan.String())
	}
	if !strings.Contains(plan.String(), "observed version=16.5.4") {
		t.Fatalf("observed state was not reported: %s", plan.String())
	}
	if !strings.Contains(plan.String(), "immutable provider_identity: SHA256:old -> SHA256:new") || !plan.Blocked() {
		t.Fatalf("immutable drift did not block: %s", plan.String())
	}

	for name, invalid := range map[string]string{
		"forge path": string(document) + "    project: nostreka/onedev\n",
		"image pin":  string(document) + "    image: git.example.com/nostreka/onedev/server@sha256:deadbeef\n",
		"secret":     string(document) + "    token: secret-value\n",
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := Parse([]byte(invalid), "nostreka"); err == nil {
				t.Fatal("invalid platform field was accepted")
			}
		})
	}
}

// Catches: two logical modules adopting the same target-local provider
// resource under different names.
func TestPlatformRejectsDuplicateActiveProviderScope(t *testing.T) {
	_, err := Parse([]byte(`
version: 1
instance: nostreka
hosts:
  willow:
    provider: prepared-ubuntu
    adapter_contract: 1
    state: active
    capabilities: [caddy]
modules:
  ingress-primary:
    provider: caddy
    adapter_contract: 1
    state: active
    placement: willow
  ingress-duplicate:
    provider: caddy
    adapter_contract: 1
    state: active
    placement: willow
`), "nostreka")
	if err == nil || !strings.Contains(err.Error(), "same caddy/willow scope") {
		t.Fatalf("duplicate provider scope accepted: %v", err)
	}
}

// Catches: mesh, ingress or deployment-DNS adoption binding a replacement
// control plane, node or Terraform state under an existing logical resource.
func TestTypedInfrastructureAdaptersPreserveProviderIdentity(t *testing.T) {
	database, err := store.Open(filepath.Join(t.TempDir(), "wepwawet.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	if err := database.CreateTarget("willow", []string{"caddy", "compose"}); err != nil {
		t.Fatal(err)
	}
	if err := database.MarkEnrolled("willow", "01", "2030-01-01T00:00:00Z"); err != nil {
		t.Fatal(err)
	}
	if err := database.TouchTarget("willow", "ubuntu", "26.04", "amd64", "", "", providerfacts.Facts{
		Mesh: providerfacts.Mesh{
			NodeID:     "25",
			ControlURL: "https://headscale.example.org",
			Ready:      true,
		},
		Caddy: providerfacts.Caddy{Version: "2.11.4", Ready: true},
		Headscale: providerfacts.Headscale{
			PublicKey: "mkey:control",
			Ready:     true,
		},
	}); err != nil {
		t.Fatal(err)
	}

	key := func(context.Context, string) (string, error) { return "mkey:control", nil }
	state := func(context.Context) (TerraformState, error) {
		return TerraformState{
			Version:          4,
			TerraformVersion: "1.15.8",
			Serial:           15,
			Lineage:          "state-lineage",
			Resources: []TerraformResource{{
				Mode:     "managed",
				Provider: `provider["registry.terraform.io/cloudflare/cloudflare"]`,
			}},
		}, nil
	}
	tests := []struct {
		name     string
		resource Resource
		adapter  Adapter
		identity string
	}{
		{"mesh control", Resource{Kind: "module", Name: "mesh-control", Provider: "headscale", Placement: "willow", Endpoint: "headscale.example.org"}, HeadscaleAdapter{Store: database, PublicKey: key}, "headscale/mkey:control"},
		{"mesh member", Resource{Kind: "module", Name: "mesh-willow", Provider: "tailscale", Placement: "willow", Endpoint: "headscale.example.org"}, TailscaleAdapter{Store: database, PublicKey: key}, "headscale/mkey:control/node/25"},
		{"ingress", Resource{Kind: "module", Name: "ingress-willow", Provider: "caddy", Placement: "willow"}, CaddyAdapter{Store: database}, "target/willow/caddy"},
		{"deployment DNS", Resource{Kind: "module", Name: "deployment-dns", Provider: "cloudflare", Placement: "willow"}, DeploymentDNSAdapter{State: state, Hostname: func() (string, error) { return "willow", nil }}, "terraform-state/state-lineage"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			snapshot, err := test.adapter.Inspect(context.Background(), test.resource)
			if err != nil {
				t.Fatal(err)
			}
			if snapshot.ProviderIdentity != test.identity || len(snapshot.Prerequisites) != 0 {
				t.Fatalf("snapshot identity=%q prerequisites=%v", snapshot.ProviderIdentity, snapshot.Prerequisites)
			}
			if snapshot.Immutable["placement"] != "willow" {
				t.Fatalf("placement was not proved: %+v", snapshot.Immutable)
			}
		})
	}

	moved, err := (HeadscaleAdapter{Store: database, PublicKey: func(context.Context, string) (string, error) {
		return "mkey:replacement", nil
	}}).Inspect(context.Background(), tests[0].resource)
	if err != nil {
		t.Fatal(err)
	}
	if moved.ProviderIdentity != "" || !strings.Contains(strings.Join(moved.Prerequisites, "\n"), "public and target-local Headscale identities must match") {
		t.Fatalf("replacement Headscale was accepted: %+v", moved)
	}
}
