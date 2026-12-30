package bundle_test

import (
	"context"
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/nostreka/wepwawet/internal/bundle"
	"github.com/nostreka/wepwawet/internal/contract"
	"github.com/nostreka/wepwawet/internal/target"
)

// graphDocument declares three Compose services — two with endpoints, one with
// no x-wepwawet metadata at all — and two units binding the endpoints they
// publish: alder publishes both of the first service's endpoints, hickory
// publishes only api.web, on its own host.
const graphDocument = `x-wepwawet:
  version: 1
  deployment: memory

  services:
    api:
      endpoints:
        metrics:
          protocol: http
          port: 9090
        web:
          protocol: http
          port: 8080
    worker:
      endpoints:
        health:
          protocol: http
          port: 7000

  units:
    alder:
      target: alder
      routes:
        api.web:
          host: memory-graph.example.net
          exposure: private
          analytics: umami
        api.metrics:
          host: metrics.memory.example.net
          exposure: private
    hickory:
      target: hickory
      routes:
        api.web:
          host: memory-lee.example.net
          exposure: private

services:
  api:
    image: git.example.com/nostreka/memory/api@sha256:1111111111111111111111111111111111111111111111111111111111111111
    healthcheck:
      test: ["CMD", "true"]
      interval: 2s
      timeout: 1s
      retries: 3
  cache:
    image: git.example.com/nostreka/memory/cache@sha256:2222222222222222222222222222222222222222222222222222222222222222
  worker:
    image: git.example.com/nostreka/memory/worker@sha256:3333333333333333333333333333333333333333333333333333333333333333
    healthcheck:
      test: ["CMD", "true"]
      interval: 2s
      timeout: 1s
      retries: 3
`

// Catches: a compiled bundle dropping a service or an endpoint of a
// multi-service document, dropping a unit's second route, or binding a route to
// the wrong endpoint's container port.
func TestCompileCarriesTheWholeGraph(t *testing.T) {
	compiled, err := bundle.Compile(context.Background(), []byte(graphDocument),
		"memory", "alder", "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
	if err != nil {
		t.Fatal(err)
	}
	if len(compiled.Services) != 3 {
		t.Fatalf("compiled graph = %+v", compiled.Services)
	}
	for index, want := range []struct {
		name      string
		image     string
		endpoints []string
	}{
		{"api", "git.example.com/nostreka/memory/api@sha256:1111111111111111111111111111111111111111111111111111111111111111", []string{"metrics", "web"}},
		{"cache", "git.example.com/nostreka/memory/cache@sha256:2222222222222222222222222222222222222222222222222222222222222222", nil},
		{"worker", "git.example.com/nostreka/memory/worker@sha256:3333333333333333333333333333333333333333333333333333333333333333", []string{"health"}},
	} {
		service := compiled.Services[index]
		if service.Name != want.name || service.Image != want.image {
			t.Fatalf("service %d = %+v", index, service)
		}
		if len(service.Endpoints) != len(want.endpoints) {
			t.Fatalf("service %s endpoints = %+v", service.Name, service.Endpoints)
		}
		for position, name := range want.endpoints {
			if service.Endpoints[position].Name != name {
				t.Fatalf("service %s endpoints = %+v", service.Name, service.Endpoints)
			}
		}
	}

	// Both of alder's bindings travel, each resolving to its own listener.
	if len(compiled.Routes) != 2 {
		t.Fatalf("compiled routes = %+v", compiled.Routes)
	}
	for _, want := range []struct {
		endpoint  string
		host      string
		container int
	}{
		{"metrics", "metrics.memory.example.net", 9090},
		{"web", "memory-graph.example.net", 8080},
	} {
		var found bool
		for _, route := range compiled.Routes {
			if route.Endpoint != want.endpoint {
				continue
			}
			found = true
			if route.Service != "api" || route.Host != want.host || route.Exposure != "private" {
				t.Fatalf("compiled route = %+v", route)
			}
			routed, ok := compiled.RoutedEndpoint(route)
			if !ok || routed.ContainerPort != want.container {
				t.Fatalf("routed endpoint = %+v (found=%v), want port %d", routed, ok, want.container)
			}
		}
		if !found {
			t.Fatalf("route on api.%s was dropped: %+v", want.endpoint, compiled.Routes)
		}
	}
	if compiled.Routes[1].Endpoint != "web" || compiled.Routes[1].Analytics != "umami" {
		t.Fatalf("analytics opt-in was not compiled onto api.web: %+v", compiled.Routes)
	}

	// The other unit publishes the same declared endpoint on its own host.
	other, err := bundle.Compile(context.Background(), []byte(graphDocument),
		"memory", "hickory", "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
	if err != nil {
		t.Fatal(err)
	}
	if len(other.Routes) != 1 || other.Routes[0].Endpoint != "web" ||
		other.Routes[0].Host != "memory-lee.example.net" {
		t.Fatalf("second unit routes = %+v", other.Routes)
	}
}

// Catches: a global source being compiled as a deployment-owned authority
// object, which would mint a per-application copy instead of reading the
// platform generation.
func TestCompileCarriesGlobalSecretIdentity(t *testing.T) {
	document := `x-wepwawet:
  version: 1
  deployment: mail
  secrets:
    dns:
      type: password
      source:
        kind: global
        id: cloudflare-dns
  services:
    stalwart:
      secrets:
        - use: dns
          as:
            env: CLOUDFLARE_API_TOKEN
          on_change: redeploy
  units:
    production:
      target: willow
services:
  stalwart:
    image: git.example.com/nostreka/mail/stalwart@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
`
	compiled, err := bundle.Compile(context.Background(), []byte(document), "mail", "production",
		"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
	if err != nil {
		t.Fatal(err)
	}
	if len(compiled.Secrets) != 1 {
		t.Fatalf("bindings = %+v", compiled.Secrets)
	}
	binding := compiled.Secrets[0]
	if binding.Secret != "dns" || binding.GlobalSecret != "cloudflare-dns" ||
		binding.AuthorityDeployment != "" || binding.AuthoritySecret != "" {
		t.Fatalf("global binding = %+v", binding)
	}
}

// inputDocument serves two units from one document through Compose's own
// interpolation, which is the shape a per-owner deployment uses.
const inputDocument = `x-wepwawet:
  version: 1
  deployment: memory

  units:
    jamie:
      target: alder
      compose_env:
        INSTANCE: jamie
    lee:
      target: dogwood
      compose_env:
        INSTANCE: lee

services:
  api:
    image: git.example.com/nostreka/memory/api@sha256:1111111111111111111111111111111111111111111111111111111111111111
    environment:
      INSTANCE: ${INSTANCE:?unit must define INSTANCE}
`

// Catches: a unit's inputs not reaching the target, which would activate a
// document that only renders with them without them, or reaching it with
// another unit's values — and a derived runtime mechanic leaking into them,
// which the Compose loader does by writing COMPOSE_PROJECT_NAME back into the
// environment map it is handed.
func TestCompileCarriesTheUnitsOwnInputs(t *testing.T) {
	for _, unit := range []string{"jamie", "lee"} {
		compiled, err := bundle.Compile(context.Background(), []byte(inputDocument),
			"memory", unit, "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
		if err != nil {
			t.Fatalf("unit %s: %v", unit, err)
		}
		if len(compiled.ComposeEnv) != 1 || compiled.ComposeEnv["INSTANCE"] != unit {
			t.Fatalf("unit %s compiled with inputs %+v, want only its own INSTANCE", unit, compiled.ComposeEnv)
		}
	}
}

// Catches: inline Compose config content reaching the target unrendered or not
// reaching it at all, which makes Docker Compose try to create the config
// inside a read-only container instead of mounting a target-owned file.
func TestCompileCarriesRenderedInlineConfigs(t *testing.T) {
	document := strings.Replace(inputDocument, "    environment:\n", `    configs:
      - source: application
        target: /usr/local/bin/start
        mode: 0555
    environment:
`, 1) + `
configs:
  application:
    content: |-
      instance=${INSTANCE:?unit must define INSTANCE}
      upstream=$$http_host
`
	compiled, err := bundle.Compile(context.Background(), []byte(document),
		"memory", "jamie", "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
	if err != nil {
		t.Fatal(err)
	}
	if len(compiled.InlineConfigs) != 1 || compiled.InlineConfigs[0].Name != "application" {
		t.Fatalf("compiled configs = %+v", compiled.InlineConfigs)
	}
	if got, want := compiled.InlineConfigs[0].Content, "instance=jamie\nupstream=$http_host"; got != want {
		t.Fatalf("compiled config content = %q, want %q", got, want)
	}
	if got, want := compiled.InlineConfigs[0].Mode, uint32(0o555); got != want {
		t.Fatalf("compiled config mode = %04o, want %04o", got, want)
	}
}

// Catches a config mode change recreating an unlisted second consumer or
// a sibling update resetting its service revision.
func TestCompileUpdateUsesSharedConfigMode(t *testing.T) {
	first := strings.Replace(inputDocument, "    environment:", `    configs:
      - source: shared
        target: /etc/shared
        mode: 0444
    environment:`, 1) + `
  worker:
    image: git.example.com/nostreka/memory/worker@sha256:2222222222222222222222222222222222222222222222222222222222222222
    configs:
      - source: shared
        target: /etc/shared
configs:
  shared:
    content: hello
`
	live, err := bundle.Compile(t.Context(), []byte(first), "memory", "jamie", strings.Repeat("a", 40))
	if err != nil {
		t.Fatal(err)
	}
	payload, err := json.Marshal(live)
	if err != nil {
		t.Fatal(err)
	}
	for _, mode := range []bool{false, true} {
		next := strings.Replace(first, "111111", "333333", 1)
		want := []string{"api"}
		if mode {
			next = strings.Replace(next, "mode: 0444", "mode: 0555", 1)
			want = append(want, "worker")
		}
		validated, err := contract.Validate(t.Context(), []byte(next), "memory")
		if err != nil {
			t.Fatal(err)
		}
		compiled, scope, err := bundle.CompileUpdate(t.Context(), validated, []byte(next), "jamie", strings.Repeat("b", 40), string(payload), nil)
		if err != nil || !slices.Equal(scope.Recreate, want) {
			t.Fatalf("mode changed=%v, got %+v (%v), want recreate=%v", mode, scope, err, want)
		}
		for _, service := range compiled.Services {
			if (service.Revision == "") != slices.Contains(want, service.Name) {
				t.Fatalf("wrong retained revision for %s", service.Name)
			}
		}
	}
}

// readinessDocument adds a migrate service that api depends on through
// condition: service_completed_successfully.
const readinessDocument = `x-wepwawet:
  version: 1
  deployment: memory

  services:
    api:
      endpoints:
        web:
          protocol: http
          port: 8080

  units:
    alder:
      target: alder
      routes:
        api.web:
          host: memory-readiness.example.net
          exposure: private

services:
  api:
    image: git.example.com/nostreka/memory/api@sha256:1111111111111111111111111111111111111111111111111111111111111111
    depends_on:
      migrate:
        condition: service_completed_successfully
    healthcheck:
      test: ["CMD", "true"]
      interval: 2s
      timeout: 1s
      retries: 3
  migrate:
    image: git.example.com/nostreka/memory/api@sha256:1111111111111111111111111111111111111111111111111111111111111111
  db:
    image: git.example.com/nostreka/memory/db@sha256:2222222222222222222222222222222222222222222222222222222222222222
    healthcheck:
      disable: true
`

// Catches: the compiler projecting the readiness classification wrongly — a
// lost one-shot or healthcheck flag would silently disable the activation
// gate for that whole class of services, and a disabled check classified as
// a real one would wait forever for a health Docker never reports.
func TestCompileProjectsReadinessClasses(t *testing.T) {
	compiled, err := bundle.Compile(context.Background(), []byte(readinessDocument),
		"memory", "alder", "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
	if err != nil {
		t.Fatal(err)
	}
	byName := map[string]target.Service{}
	for _, service := range compiled.Services {
		byName[service.Name] = service
	}
	if migrate := byName["migrate"]; !migrate.OneShot || migrate.Healthcheck {
		t.Fatalf("migrate = %+v", migrate)
	}
	if api := byName["api"]; api.OneShot || !api.Healthcheck {
		t.Fatalf("api = %+v", api)
	}
	if db := byName["db"]; db.OneShot || db.Healthcheck {
		t.Fatalf("db = %+v", db)
	}
}
