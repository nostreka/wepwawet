package contract_test

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/nostreka/wepwawet/internal/bundle"
	"github.com/nostreka/wepwawet/internal/contract"
)

// Catches: a contract rule silently stops being enforced and a document that is
// not a self-contained Compose deployment becomes desired state.
func TestValidate(t *testing.T) {
	valid, err := os.ReadFile("testdata/valid.yaml")
	if err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		name     string
		document string
		wantErr  string
	}{
		{name: "the proof deployment", document: string(valid)},
		{
			name: "computer-use credential with isolated consumer",
			document: `x-wepwawet:
  version: 1
  deployment: proof
  credentials:
    computer-use-jamie:
      binding: ssh-computer-use
      owner: jamie
      target: alder
      executor: jamie
      consumer:
        unit: jamie
        service: runtime
        target: /home/jamie/.config/wepwawet/bindings/ssh-computer-use
  services:
    runtime: {}
  units:
    jamie:
      target: alder
services:
  runtime:
    image: git.example.com/nostreka/example/image@sha256:0000000000000000000000000000000000000000000000000000000000000000
`,
		},
		{
			name: "computer-use credential overlaps authored service volume",
			document: `x-wepwawet:
  version: 1
  deployment: proof
  credentials:
    computer-use-jamie:
      binding: ssh-computer-use
      owner: jamie
      target: alder
      executor: jamie
      consumer:
        unit: jamie
        service: runtime
        target: /home/jamie/.config/wepwawet/bindings/ssh-computer-use
  services:
    runtime: {}
  backups:
    home:
      source:
        volume: home
      policy: none
  units:
    jamie:
      target: alder
services:
  runtime:
    image: git.example.com/nostreka/example/image@sha256:0000000000000000000000000000000000000000000000000000000000000000
    volumes:
      - home:/home/jamie
volumes:
  home:
`,
			wantErr: "consumer.target overlaps an authored service volume",
		},
		{
			name: "personal SSH credential for a named person",
			document: withSpec(`  credentials:
    lee-elm: {binding: ssh-personal, owner: lee, target: hickory-b, executor: lee}
`),
		},
		{
			name: "personal SSH credential without a person",
			document: withSpec(`  credentials:
    lee-elm: {binding: ssh-personal, target: hickory-b, executor: lee}
`),
			wantErr: "lee-elm.owner",
		},
		{
			name: "personal SSH credential handed to a service",
			document: withSpec(`  credentials:
    lee-elm:
      binding: ssh-personal
      owner: lee
      target: hickory-b
      executor: lee
      consumer: {unit: proof, service: proof, target: /home/x/.config/wepwawet/bindings/ssh-personal}
`),
			wantErr: "consumer is not valid with ssh-personal",
		},
		{
			name:     "no x-wepwawet",
			document: "services:\n  api:\n    image: example@sha256:abc\n",
			wantErr:  "x-wepwawet is missing",
		},
		{
			name: "agent installation with OneDev binding",
			document: withSpec(`  installations:
    agent:
      configuration: jamie-coding-agent
      capabilities: [work]
      bindings: [onedev]
      target: juniper
      executor: jamie
`),
		},
		{
			name: "agent installation with SSH operator binding",
			document: withSpec(`  installations:
    agent:
      configuration: jamie-infra-operator
      capabilities: [infra-admin]
      bindings: [ssh-infra-admin]
      target: hickory
      executor: jamie
`),
		},
		{
			name: "host application following a grouped release",
			document: withSpec(`  releases:
    kata:
      source_repository: nostreka/example
      promotion: manual
      group: true
      artifacts:
        image:
          service: api
  installations:
    kata:
      application: kata
      release: kata
      target: hickory
      executor: jamie
`),
		},
		{
			name: "host application following an ungrouped release",
			document: withSpec(`  releases:
    kata:
      source_repository: nostreka/example
      promotion: manual
      artifacts:
        image:
          service: api
  installations:
    kata:
      application: kata
      release: kata
      target: hickory
      executor: jamie
`),
			wantErr: "must name a grouped release",
		},
		{
			name: "retired Kata agent binding is rejected",
			document: withSpec(`  installations:
    agent:
      configuration: jamie-coding-agent
      capabilities: [work]
      bindings: [kata-agent]
      target: juniper
      executor: jamie
`),
			wantErr: "unsupported binding",
		},
		{
			name: "retired Kata Seszat binding is rejected",
			document: withSpec(`  installations:
    seszat:
      application: seszat
      bindings: [kata-seszat]
      target: juniper
      executor: jamie
`),
			wantErr: "unsupported binding",
		},
		{
			name: "agent binding is not a host application identity",
			document: withSpec(`  installations:
    seszat:
      application: seszat
      bindings: [onedev]
      target: juniper
      executor: jamie
`),
			wantErr: "not valid for host application",
		},
		{
			name: "unknown agent subject binding",
			document: withSpec(`  installations:
    agent:
      configuration: jamie-coding-agent
      capabilities: [work]
      bindings: [github]
      target: juniper
      executor: jamie
`),
			wantErr: "unsupported binding",
		},
		{
			name: "release without a source repository",
			document: withSpec(`  releases:
    application:
      promotion: automatic
`),
			wantErr: "source_repository",
		},
		{
			name: "generated secret without a scope",
			document: withSpec(`  secrets:
    session_key:
      type: password
      source:
        kind: generated
      rotation: manual
  services:
    api:
      secrets:
        - use: session_key
          as:
            env: SESSION_KEY
          on_change: redeploy
`),
			wantErr: "explicit scope",
		},
		{
			name: "binding without on_change",
			document: withSpec(`  secrets:
    session_key:
      type: password
      scope: unit
      source:
        kind: generated
      rotation: manual
  services:
    api:
      secrets:
        - use: session_key
          as:
            env: SESSION_KEY
`),
			wantErr: "explicit on_change",
		},
		{
			name: "top-level compose secrets",
			document: withSpec("") + `
secrets:
  from_file:
    file: ./secret.txt
`,
			wantErr: "top-level Compose secrets are rejected",
		},
		{
			name: "repository-relative compose config",
			document: withSpec("") + `
configs:
  settings:
    file: ./settings.conf
`,
			wantErr: "must use inline content",
		},
		{
			name:     "explicit container name",
			document: withSpec("") + "    container_name: fixed\n",
			wantErr:  "sets container_name",
		},
		{
			name: "x-wepwawet service is not a compose service",
			document: withSpec(`  services:
    absent:
      endpoints:
        web:
          protocol: http
          port: 8080
`),
			wantErr: "does not name a Compose service",
		},
		{
			name: "unit without a target",
			document: withSpec(`  units:
    one: {}
`),
			wantErr: "has no target",
		},
		{
			name:     "unit with an invalid target identity",
			document: strings.Replace(routeDoc("wepwawet-proof.example.net", "private"), "target: alder", "target: Alder", 1),
			wantErr:  "target: identity",
		},
		{
			name: "unit with a full target identity",
			document: strings.Replace(routeDoc("wepwawet-proof.example.net", "private"),
				"target: alder", "target: edge--"+strings.Repeat("a", 57), 1),
		},
		{
			name:     "another deployment identity",
			document: strings.Replace(withSpec(""), "deployment: proof", "deployment: other", 1),
			wantErr:  "does not match the registered deployment",
		},
		{
			name: "unit supplying its required input",
			document: inputDoc(`      compose_env:
        INSTANCE: one
`),
		},
		{
			name:     "unit omitting a required input",
			document: inputDoc(""),
			wantErr:  "required variable INSTANCE is missing a value: unit must define INSTANCE",
		},
		{
			name: "unit input carrying a bound secret's environment name",
			document: withSpec(`  secrets:
    session_key:
      type: password
      scope: unit
      source:
        kind: generated
      rotation: manual
  services:
    api:
      secrets:
        - use: session_key
          as:
            env: SESSION_KEY
          on_change: redeploy
  units:
    one:
      target: alder
      compose_env:
        SESSION_KEY: not-a-secret-honest
`),
			wantErr: "cannot carry a secret value",
		},
		{
			name: "unit input shadowed by the runtime environment",
			document: withSpec(`  units:
    one:
      target: alder
      compose_env:
        HOME: /somewhere-else
`),
			wantErr: "environment Wepwawet runs Compose in",
		},
		{
			name: "unit input overriding a derived runtime mechanic",
			document: withSpec(`  units:
    one:
      target: alder
      compose_env:
        COMPOSE_PROJECT_NAME: someone-elses-unit
`),
			wantErr: "Wepwawet derives runtime mechanics",
		},
		{
			name:     "interpolation inside the wepwawet extension",
			document: strings.Replace(routeDoc("wepwawet-proof.example.net", "private"), "target: alder", "target: ${TARGET}", 1),
			wantErr:  "x-wepwawet must not use Compose interpolation",
		},
		{
			name:     "host bind mount",
			document: withSpec("") + "    volumes:\n      - /:/host\n",
			wantErr:  "bind-mounts a host path",
		},
		{
			name:     "host network mode",
			document: withSpec("") + "    network_mode: host\n",
			wantErr:  "network_mode host",
		},
		{
			name:     "isolated network mode",
			document: withSpec("") + "    network_mode: none\n",
		},
		{
			name:     "namespace-sharing network mode",
			document: netModeDoc("service:browser"),
		},
		{
			name:     "VPN gateway network access",
			document: vpnGatewayDoc(),
		},
		{
			name: "VPN gateway with an extra capability",
			document: strings.Replace(vpnGatewayDoc(), "      - NET_ADMIN\n", `      - NET_ADMIN
      - SYS_ADMIN
`, 1),
			wantErr: "outside the exact VPN gateway shape",
		},
		{
			name:     "VPN gateway with a different host device",
			document: strings.Replace(vpnGatewayDoc(), "/dev/net/tun:/dev/net/tun", "/dev/sda:/dev/sda", 1),
			wantErr:  "outside the exact VPN gateway shape",
		},
		{
			name: "VPN network access without a namespace-sharing client",
			document: strings.Replace(vpnGatewayDoc(), `    network_mode: service:vpn
`, "", 1),
			wantErr: "outside the exact VPN gateway shape",
		},
		{
			name: "host pid namespace on a VPN gateway",
			document: strings.Replace(vpnGatewayDoc(), `      - /dev/net/tun:/dev/net/tun
`, `      - /dev/net/tun:/dev/net/tun
    pid: host
`, 1),
			wantErr: "sets pid",
		},
		{
			name:     "unsupported network mode",
			document: netModeDoc("container:attacker"),
			wantErr:  "unsupported network_mode",
		},
		{
			name:     "host pid namespace alongside an accepted network mode",
			document: withSpec("") + "    network_mode: none\n    pid: host\n",
			wantErr:  "sets pid",
		},
		{
			name:     "endpoint on a namespace-sharing service",
			document: sharedNetDoc("browser"),
			wantErr:  `shares the network namespace of service "browser"`,
		},
		{
			name:     "foreign image path",
			document: strings.Replace(withSpec(""), "git.example.com/nostreka/example/image@", "git.example.com/nostreka/example@", 1),
			wantErr:  "git.example.com/<workspace>/<product>/<package> digest pin",
		},
		{
			name:     "a host published by each unit, and a second endpoint",
			document: perUnitRouteDoc("memory.jamie.example.net", "memory.lee.example.net", "metrics.memory.example.net"),
		},
		{
			name:     "one host routed by two units",
			document: perUnitRouteDoc("memory.jamie.example.net", "memory.jamie.example.net", "metrics.memory.example.net"),
			wantErr:  "is already routed by",
		},
		{
			name:     "private host with a non-canonical identity",
			document: perUnitRouteDoc("memory.jamie.example.net", "Memory.Jamie.Example.Net", "metrics.memory.example.net"),
			wantErr:  "lower-case",
		},
		{
			name:     "reserved bootstrap hostname",
			document: routeDoc("wepwawet.example.net", "private"),
			wantErr:  "reserved",
		},
		{
			name:     "unsupported exposure",
			document: routeDoc("wepwawet-proof.example.net", "internal"),
			wantErr:  "unsupported exposure",
		},
		{
			name:     "unknown endpoint protocol",
			document: strings.Replace(routeDoc("wepwawet-proof.example.net", "private"), "protocol: http", "protocol: grpc", 1),
			wantErr:  "protocol must be http, h2c, tcp or udp",
		},
		{
			name:     "h2c route",
			document: strings.Replace(routeDoc("wepwawet-proof.example.net", "private"), "protocol: http", "protocol: h2c", 1),
		},
		// Catches: a route probe override being rejected or silently ignored by
		// strict contract decoding.
		{
			name: "route monitor override",
			document: strings.Replace(routeDoc("wepwawet-proof.example.net", "private"),
				"exposure: private", "exposure: private\n          monitor:\n            path: /ready\n            responses: [200, 204]", 1),
		},
		{
			name: "route monitor responses with default path",
			document: strings.Replace(routeDoc("wepwawet-proof.example.net", "private"),
				"exposure: private", "exposure: private\n          monitor:\n            responses: [204]", 1),
		},
		{
			name: "invalid route monitor response",
			document: strings.Replace(routeDoc("wepwawet-proof.example.net", "private"),
				"exposure: private", "exposure: private\n          monitor:\n            path: /ready\n            responses: [700]", 1),
			wantErr: "monitor response 700 must be an HTTP status from 100 to 599",
		},
		{
			name:     "path-scoped same-host routes",
			document: pathScopedDoc(),
		},
		{
			name: "route path containing Caddyfile syntax",
			document: strings.Replace(routeDoc("wepwawet-proof.example.net", "private"),
				"exposure: private", "exposure: private\n          path: '/safe { respond 200'", 1),
			wantErr: "URL path characters",
		},
		// Catches: a host with only /ui/v2/login and no remainder becoming
		// desired state, so unmatched requests have nowhere to go.
		{
			name:     "a lone path binding without a pathless remainder",
			document: lonePathDoc(),
			wantErr:  "needs one pathless binding",
		},
		// Catches: two path-scoped public bindings of one host publishing
		// different alias sets, so site addresses depend on allocation order.
		{
			name:     "shared-host bindings with different aliases",
			document: mismatchedAliasDoc(),
			wantErr:  "must declare the same aliases",
		},
		{
			name:     "two pathless routes on one host",
			document: twoPathlessDoc(),
			wantErr:  "is already routed by",
		},
		{
			name:     "tls public on a private route",
			document: strings.Replace(routeDoc("id.example.net", "private"), "exposure: private", "exposure: private\n          tls: public", 1),
		},
		{
			name:     "tls public on a public route",
			document: strings.Replace(routeDoc("jamie.example", "public"), "exposure: public", "exposure: public\n          tls: public", 1),
			wantErr:  "tls: public is only valid on a private route",
		},
		{
			name:     "tcp endpoint bound as a route",
			document: strings.Replace(routeDoc("wepwawet-proof.example.net", "private"), "protocol: http", "protocol: tcp", 1),
			wantErr:  "can only bind an http or h2c endpoint",
		},
		{
			name:     "h2c endpoint bound as a publication",
			document: strings.Replace(publicationDoc(), "protocol: tcp", "protocol: h2c", 1),
			wantErr:  "can only bind a tcp or udp endpoint",
		},
		{
			name:     "retired declaration does not block a replacement listener",
			document: retiredReplacementDoc(),
		},
		{
			name:     "product-authored compose ports",
			document: withSpec("") + "    ports:\n      - \"25:25\"\n",
			wantErr:  "publishes its own host port",
		},
		{
			name:     "public tcp and udp publications sharing a hostname with one route",
			document: publicationDoc(),
		},
		{
			name:     "private tcp and udp publications sharing an exact hostname",
			document: strings.ReplaceAll(dualProtocolDoc(), "exposure: public", "exposure: private"),
		},
		{
			name:     "http endpoint bound as a publication",
			document: strings.Replace(publicationDoc(), "protocol: tcp", "protocol: http", 1),
			wantErr:  "can only bind a tcp or udp endpoint",
		},
		{
			name:     "reserved ssh listener",
			document: publicationPortDoc(22, "tcp"),
			wantErr:  "reserved (administrative SSH)",
		},
		{
			name:     "reserved http provider tcp 443",
			document: publicationPortDoc(443, "tcp"),
			wantErr:  "reserved (host HTTP provider)",
		},
		{
			name:     "reserved http provider udp 443",
			document: publicationPortDoc(443, "udp"),
			wantErr:  "reserved (host HTTP provider)",
		},
		{
			name:     "same port under both protocols",
			document: dualProtocolDoc(),
		},
		{
			name:     "public route with same-backend aliases",
			document: routeDoc("jamie.example", "public", "portfolio.example", "www.portfolio.example"),
		},
		{
			name:     "routed user host application with exact and wildcard host",
			document: hostApplicationDoc("toolbox.example.net", `          aliases: ["*.toolbox.example.net"]`),
		},
		{
			name:     "zone-wide private wildcard",
			document: hostApplicationDoc("*.example.net", ""),
			wantErr:  "single-label wildcard above a deployable private hostname",
		},
		{
			name:     "household app wildcard claimed by another deployment",
			document: hostApplicationDoc("*.pages.example", ""),
			wantErr:  "belongs to deployment nostreka-pages",
		},
		{
			name:     "exact private host in the household app zone",
			document: hostApplicationDoc("login.pages.example", ""),
			wantErr:  "must be a example.net subdomain",
		},
		{
			name:     "embedded private wildcard",
			document: hostApplicationDoc("item.*.toolbox.example.net", ""),
			wantErr:  "must be a example.net subdomain",
		},
		{
			name:     "wildcard sibling without public TLS",
			document: strings.Replace(hostApplicationDoc("toolbox.example.net", `          aliases: ["*.toolbox.example.net"]`), "          tls: public\n", "", 1),
			wantErr:  "wildcard route requires tls: public",
		},
		{
			name:     "public route with a wildcard alias in another zone",
			document: routeDoc("ai.example.com", "public", `"*.link.example.org"`),
		},
		{
			name:     "public route with a canonical wildcard",
			document: routeDoc(`"*.link.example.org"`, "public"),
		},
		{
			name:     "zone-wide public wildcard",
			document: routeDoc("ai.example.com", "public", `"*.example.org"`),
			wantErr:  "at least three labels",
		},
		{
			name:     "top-level public wildcard",
			document: routeDoc(`"*.org"`, "public"),
			wantErr:  "must be a lower-case public DNS name",
		},
		{
			name:     "embedded public wildcard",
			document: routeDoc("a.*.link.example.org", "public"),
			wantErr:  "must be a lower-case public DNS name",
		},
		{
			name:     "multi-label public wildcard",
			document: routeDoc(`"*.*.link.example.org"`, "public"),
			wantErr:  "exactly one leading wildcard label",
		},
		{
			name:     "public wildcard above a reserved host",
			document: routeDoc(`"*.mail.example.net"`, "public"),
			wantErr:  "is reserved",
		},
		{
			name:     "wildcard publication host",
			document: strings.ReplaceAll(dualProtocolDoc(), "host: edge.example.net", `host: "*.link.example.org"`),
			wantErr:  "must be a lower-case public DNS name",
		},
		{
			name: "public route with Umami analytics and aliases",
			document: strings.Replace(routeDoc("jamie.example", "public", "www.jamie.example"),
				"exposure: public", "exposure: public\n          analytics: umami", 1),
		},
		{
			name: "unsupported route analytics provider",
			document: strings.Replace(routeDoc("jamie.example", "public"),
				"exposure: public", "exposure: public\n          analytics: plausible", 1),
			wantErr: "analytics must be umami",
		},
		{
			name:     "application owns reserved analytics environment",
			document: withSpec("") + "    environment:\n      WEPWAWET_ANALYTICS_WEBSITE_ID: copied\n",
			wantErr:  "reserved for Wepwawet analytics",
		},
		{
			name: "later unit renders a reserved analytics environment",
			document: `x-wepwawet:
  version: 1
  deployment: proof
  units:
    one:
      target: alder
      compose_env:
        SETTING_NAME: APPLICATION_SETTING
    two:
      target: hickory
      compose_env:
        SETTING_NAME: WEPWAWET_ANALYTICS_WEBSITE_ID
services:
  api:
    image: git.example.com/nostreka/example/image@sha256:0000000000000000000000000000000000000000000000000000000000000000
    environment:
      - ${SETTING_NAME}=copied
`,
			wantErr: "reserved for Wepwawet analytics",
		},
		{
			name:     "alias on a reserved platform host",
			document: routeDoc("jamie.example", "public", "mail.example.net"),
			wantErr:  "reserved",
		},
		{
			name:     "alias repeats the canonical host",
			document: routeDoc("jamie.example", "public", "jamie.example"),
			wantErr:  "already routed",
		},
		{
			name: "deployment-owned secret named registry-pull",
			document: withSpec(`  secrets:
    registry-pull:
      type: password
      scope: deployment
      source:
        kind: generated
      rotation: manual
  services:
    api:
      secrets:
        - use: registry-pull
          as:
            env: REGISTRY
          on_change: redeploy
`),
		},
		{
			name: "generated password carrying oidc client fields",
			document: withSpec(`  secrets:
    session-key:
      type: password
      scope: unit
      source:
        kind: generated
      rotation: manual
      roles: [admin]
  services:
    api:
      secrets:
        - use: session-key
          as:
            env: SESSION_KEY
          on_change: redeploy
`),
			wantErr: "roles is only valid on an oidc client import",
		},
		{
			name: "rotation mapping with an unknown key",
			document: strings.Replace(databaseIssuerDoc("database"),
				"before_expiry: 1h", "before_expiry: 1h\n        max_age: 30d", 1),
			wantErr: "rotation mapping contains unknown key \"max_age\"",
		},
		{
			name: "platform registry secret imported",
			document: withSpec(`  secrets:
    pull:
      source:
        kind: import
        id: global/registry-pull
  services:
    api:
      secrets:
        - use: pull
          as:
            env: REGISTRY
          on_change: redeploy
`),
			wantErr: "platform-owned",
		},
		{
			name: "global Cloudflare DNS credential",
			document: withSpec(`  secrets:
    dns:
      type: password
      source:
        kind: global
        id: cloudflare-dns
  services:
    api:
      secrets:
        - use: dns
          as:
            env: CLOUDFLARE_API_TOKEN
          on_change: redeploy
`),
		},
		{
			name: "unknown global credential",
			document: withSpec(`  secrets:
    dns:
      type: password
      source:
        kind: global
        id: arbitrary-openbao-path
  services:
    api:
      secrets:
        - use: dns
          as:
            env: TOKEN
          on_change: redeploy
`),
			wantErr: "is not an installed global secret",
		},
		{
			name: "fleet export of a deployment password",
			document: withSpec(`  secrets:
    app-password:
      type: password
      scope: deployment
      source:
        kind: generated
      rotation: manual
      export:
        locality: fleet
  services:
    api:
      secrets:
        - use: app-password
          as:
            env: APP_PASSWORD
          on_change: redeploy
`),
		},
		{
			name: "import alias without type scope or rotation",
			document: withSpec(`  secrets:
    db:
      source:
        kind: import
        id: deployment/producer/app-password
  services:
    api:
      secrets:
        - use: db
          as:
            env: DB_PASSWORD
          on_change: redeploy
`),
		},
		{
			name: "import must not repeat type",
			document: withSpec(`  secrets:
    db:
      type: password
      source:
        kind: import
        id: deployment/producer/app-password
  services:
    api:
      secrets:
        - use: db
          as:
            env: DB_PASSWORD
          on_change: redeploy
`),
			wantErr: "must not declare type",
		},
		{
			name: "malformed import id",
			document: withSpec(`  secrets:
    db:
      source:
        kind: import
        id: producer/app-password
  services:
    api:
      secrets:
        - use: db
          as:
            env: DB_PASSWORD
          on_change: redeploy
`),
			wantErr: "deployment/<deployment>/<secret-id>",
		},
		{
			name: "unit-scoped password takes a fleet export, one instance per unit",
			document: withSpec(`  secrets:
    app-password:
      type: password
      scope: unit
      source:
        kind: generated
      rotation: manual
      export:
        locality: fleet
  services:
    api:
      secrets:
        - use: app-password
          as:
            env: APP_PASSWORD
          on_change: redeploy
`),
		},
		{
			name: "unit-scoped service endpoint cannot take a fleet export",
			document: withSpec(`  secrets:
    api-endpoint:
      type: service_endpoint
      scope: unit
      source:
        kind: generated
      rotation: manual
      endpoint: api.web
      export:
        locality: fleet
  services:
    api:
      endpoints:
        web:
          protocol: http
          port: 8080
`),
			wantErr: "fleet-local export requires scope: deployment",
		},
		{
			name: "password target-local export is not implemented",
			document: withSpec(`  secrets:
    app-password:
      type: password
      scope: deployment
      source:
        kind: generated
      rotation: manual
      export:
        locality: target
  services:
    api:
      secrets:
        - use: app-password
          as:
            env: APP_PASSWORD
          on_change: redeploy
`),
			wantErr: "not implemented for a password",
		},
		{
			name:     "target-local service_endpoint export",
			document: endpointExportDoc("api.web", "target"),
		},
		{
			name:     "service_endpoint fleet export",
			document: strings.Replace(endpointExportDoc("api.web", "fleet"), "scope: unit", "scope: deployment", 1),
		},
		{
			name: "import of structured parts",
			document: withSpec(`  secrets:
    memory:
      source:
        kind: import
        id: deployment/memory/agent
  services:
    api:
      secrets:
        - use: memory
          parts: [host, port]
          as:
            env:
              host: MEMORY_HOST
              port: MEMORY_PORT
          on_change: redeploy
`),
		},
		{
			name: "file bundle sink on an owned password",
			document: withSpec(`  secrets:
    app-password:
      type: password
      scope: deployment
      source:
        kind: generated
      rotation: manual
  services:
    api:
      secrets:
        - use: app-password
          as:
            file_bundle:
              directory: /run/secrets/app
          on_change: redeploy
`),
		},
		{
			name: "file bundle sink on an import",
			document: withSpec(`  secrets:
    db:
      source:
        kind: import
        id: deployment/producer/app-password
  services:
    api:
      secrets:
        - use: db
          as:
            file_bundle:
              directory: /run/secrets/db
          on_change: redeploy
`),
		},
		{
			name: "file bundle directory must be absolute",
			document: withSpec(`  secrets:
    app-password:
      type: password
      scope: deployment
      source:
        kind: generated
      rotation: manual
  services:
    api:
      secrets:
        - use: app-password
          as:
            file_bundle:
              directory: run/secrets/app
          on_change: redeploy
`),
			wantErr: "absolute container path",
		},
		{
			name: "file bundle directory must not traverse",
			document: withSpec(`  secrets:
    app-password:
      type: password
      scope: deployment
      source:
        kind: generated
      rotation: manual
  services:
    api:
      secrets:
        - use: app-password
          as:
            file_bundle:
              directory: /run/secrets/../../etc
          on_change: redeploy
`),
			wantErr: "must be clean",
		},
		{
			name: "file bundle directory must not be the container root",
			document: withSpec(`  secrets:
    app-password:
      type: password
      scope: deployment
      source:
        kind: generated
      rotation: manual
  services:
    api:
      secrets:
        - use: app-password
          as:
            file_bundle:
              directory: /
          on_change: redeploy
`),
			wantErr: "container root",
		},
		{
			name: "one binding cannot declare both sinks",
			document: withSpec(`  secrets:
    app-password:
      type: password
      scope: deployment
      source:
        kind: generated
      rotation: manual
  services:
    api:
      secrets:
        - use: app-password
          as:
            env: APP_PASSWORD
            file_bundle:
              directory: /run/secrets/app
          on_change: redeploy
`),
			wantErr: "exactly one sink",
		},
		{
			name: "two bindings cannot write the same container file",
			document: withSpec(`  secrets:
    app-password:
      type: password
      scope: deployment
      source:
        kind: generated
      rotation: manual
  services:
    api:
      secrets:
        - use: app-password
          as:
            file_bundle:
              directory: /run/secrets/app
          on_change: redeploy
        - use: app-password
          as:
            file_bundle:
              directory: /run/secrets/app
          on_change: redeploy
`),
			wantErr: "twice in the same service",
		},
		{
			name: "a binding needs a sink",
			document: withSpec(`  secrets:
    app-password:
      type: password
      scope: deployment
      source:
        kind: generated
      rotation: manual
  services:
    api:
      secrets:
        - use: app-password
          as: {}
          on_change: redeploy
`),
			wantErr: "as.file_bundle.directory",
		},
		{
			name: "backup coverage for a named volume",
			document: withVolumes(`  backups:
    uploads:
      source:
        volume: uploads
      policy: standard
      consistency: live
`, "uploads"),
		},
		{
			name: "explicit no-backup coverage",
			document: withVolumes(`  backups:
    uploads:
      source:
        volume: uploads
      policy: none
`, "uploads"),
		},
		{
			name:     "durable volume without a declaration",
			document: withVolumes("", "uploads"),
			wantErr:  "has no backup declaration",
		},
		{
			name: "two declarations covering one volume",
			document: withVolumes(`  backups:
    uploads:
      source:
        volume: uploads
      policy: none
    uploads-again:
      source:
        volume: uploads
      policy: none
`, "uploads"),
			wantErr: "exactly one declaration",
		},
		{
			name: "declaration naming a volume that does not exist",
			document: withVolumes(`  backups:
    uploads:
      source:
        volume: uploads
      policy: none
    archive:
      source:
        volume: archive
      policy: none
`, "uploads"),
			wantErr: "is not a top-level Compose volume",
		},
		{
			// Compose creates only mounted volumes, so an unmounted covered
			// volume would report created on every activation forever.
			name: "covered volume no service mounts",
			document: withSpec(`  backups:
    uploads:
      source:
        volume: uploads
      policy: none
`) + "volumes:\n  uploads:\n",
			wantErr: "never mounted by a service",
		},
		{
			name: "unsupported consistency mode",
			document: withVolumes(`  backups:
    uploads:
      source:
        volume: uploads
      policy: standard
      consistency: job
`, "uploads"),
			wantErr: "needs consistency: live, stopped, stalwart or sqlite",
		},
		{
			// Catches: the quiesced mode being rejected by the document that
			// has to declare it, or admitted on a database source, whose only
			// mode is an online logical dump and which nothing quiesces.
			name: "backup coverage for a quiesced named volume",
			document: withVolumes(`  backups:
    uploads:
      source:
        volume: uploads
      policy: standard
      consistency: stopped
`, "uploads"),
		},
		{
			// Catches: native Stalwart coverage being rejected before its
			// online capture can reach the target broker.
			name: "backup coverage for a Stalwart snapshot",
			document: withVolumes(`  backups:
    uploads:
      source:
        volume: uploads
      policy: standard
      consistency: stalwart
`, "uploads"),
		},
		{
			name: "quiesced consistency on a database source",
			document: withSpec(`  secrets:
    database-import:
      source:
        kind: import
        id: deployment/postgres/application_access
  backups:
    application:
      source:
        database: database-import
      policy: standard
      consistency: stopped
`),
			wantErr: "must not declare consistency",
		},
		{
			name: "quiesced consistency on an explicit no-backup declaration",
			document: withVolumes(`  backups:
    uploads:
      source:
        volume: uploads
      policy: none
      consistency: stopped
`, "uploads"),
			wantErr: "must not declare consistency",
		},
		{
			name: "consistency on an explicit no-backup declaration",
			document: withVolumes(`  backups:
    uploads:
      source:
        volume: uploads
      policy: none
      consistency: live
`, "uploads"),
			wantErr: "must not declare consistency",
		},
		{
			name: "anonymous service volume",
			document: withSpec(`  backups: {}
`) + "    volumes:\n      - /var/lib/app\n",
			wantErr: "anonymous volume",
		},
		{
			name: "unknown field inside a declaration",
			document: withVolumes(`  backups:
    uploads:
      source:
        volume: uploads
        mount: /data
      policy: none
`, "uploads"),
			wantErr: "not accepted by this contract version",
		},
		{
			name:     "a one-shot service",
			document: oneShotDoc(false),
		},
		{
			name:     "endpoint on a one-shot service",
			document: oneShotDoc(true),
			wantErr:  "cannot also declare endpoints",
		},
		{
			name: "restart policy on a one-shot service",
			document: strings.Replace(oneShotDoc(false),
				"\n  migrate:\n", "\n  migrate:\n    restart: always\n", 1),
			wantErr: "cannot declare a restart policy",
		},
		{
			name:     "disabled healthcheck on an endpoint-declaring service",
			document: endpointHealthDoc("    healthcheck:\n      disable: true\n"),
			wantErr:  "native Compose healthcheck",
		},
		{
			name:     "NONE healthcheck probe on an endpoint-declaring service",
			document: endpointHealthDoc("    healthcheck:\n      test: [NONE]\n"),
			wantErr:  "native Compose healthcheck",
		},
		{
			name:     "target-local database issuer export",
			document: databaseIssuerDoc("database"),
		},
		{
			name:     "unknown database issuer adapter",
			document: databaseIssuerDoc("mysql"),
			wantErr:  "not installed",
		},
		{
			name: "dynamic issuer must not declare scope",
			document: strings.Replace(databaseIssuerDoc("database"),
				"      source:\n        kind: dynamic\n        issuer: database\n",
				"      scope: unit\n      source:\n        kind: dynamic\n        issuer: database\n", 1),
			wantErr: "must not declare scope",
		},
		// Catches: an oidc issuer with target locality, empty system_user or an
		// empty public_key becoming desired state, so the fleet has no single
		// consumable authority.
		{
			name:     "issued oidc_client export",
			document: oidcIssuerDoc(testIssuerPublicKey(), "wepwawet"),
		},
		{
			name: "issued oidc_client target-local export",
			document: strings.Replace(oidcIssuerDoc(testIssuerPublicKey(), "wepwawet"),
				"locality: fleet", "locality: target", 1),
			wantErr: "export.locality must be fleet",
		},
		{
			name:     "issued oidc_client without system_user",
			document: oidcIssuerDoc(testIssuerPublicKey(), ""),
			wantErr:  "system_user: is required",
		},
		{
			name:     "issued oidc_client without public_key",
			document: oidcIssuerDoc("", "wepwawet"),
			wantErr:  "public_key: must be a PEM RSA public key or X.509 certificate",
		},
		// Catches: a well-formed same-unit Login PAT being rejected, which
		// would block two-stage activation of Login after the backend is ready.
		{
			name:     "login PAT is accepted",
			document: loginPATDoc(),
		},
		// Catches: a consumer repeating issuer public_key, which would be a
		// second, unenforced statement of adapter authority.
		{
			name: "import must not declare public_key",
			document: withSpec(`  secrets:
    client:
      source:
        kind: import
        id: deployment/nostreka-zitadel/clients
      public_key: |
        ` + strings.ReplaceAll(testIssuerPublicKey(), "\n", "\n        ") + `
  services:
    api:
      secrets:
        - use: client
          parts: [issuer, client_id]
          as:
            env:
              issuer: OIDC_ISSUER
              client_id: OIDC_CLIENT_ID
          on_change: redeploy
`),
			wantErr: "must not declare system_user or public_key",
		},
		// Catches: a resource-server import silently keeping interactive client
		// parameters, which would make activation reconcile a second
		// application instead of only reading the referenced authority.
		{
			name:     "resource-server import of an existing client",
			document: resourceServerDoc("", "          parts: [issuer, client_id, audience, role_claim]\n"),
		},
		{
			name: "resource-server import declaring client parameters",
			document: resourceServerDoc(`      confidential: true
      redirects: [api.http:/callback]
`, "          parts: [issuer, audience, role_claim]\n"),
			wantErr: "must not declare confidential, redirects, post_logout or roles",
		},
		// Catches: an interactive client losing a locale-prefixed callback, or
		// accepting a redirect list that is empty, malformed, or repeated.
		{
			name:     "oidc client import with several redirects",
			document: oidcClientDoc("      redirects: [app.http:/callback, app.http:/pl/callback]\n"),
		},
		{
			name: "explicit web oidc client import",
			document: strings.Replace(oidcClientDoc("      redirects: [app.http:/callback]\n"),
				"      confidential: true\n", "      application_type: web\n      confidential: true\n", 1),
		},
		// Catches: a shared Web app hosted outside the consumer unit losing its
		// exact callback, or the route-reference form being displaced by it.
		{
			name: "web oidc client with exact hosted callbacks",
			document: strings.Replace(oidcClientDoc("      redirects: [app.http:/callback, https://web.example.com/auth/callback]\n"),
				"      post_logout: app.http:/", "      post_logout: https://web.example.com/", 1),
		},
		{
			name:     "public native oidc client import",
			document: nativeOIDCClientDoc("com.nostreka.ai://oidc/callback", "com.nostreka.ai://oidc/logout", false),
		},
		{
			name:     "native oidc client with a web redirect",
			document: nativeOIDCClientDoc("https://ai.example.com/oidc/callback", "com.nostreka.ai://oidc/logout", false),
			wantErr:  "must use a private custom scheme",
		},
		{
			name:     "native oidc client with a wildcard redirect",
			document: nativeOIDCClientDoc("com.nostreka.ai://oidc/*", "com.nostreka.ai://oidc/logout", false),
			wantErr:  "must not contain a wildcard",
		},
		{
			name:     "confidential native oidc client",
			document: nativeOIDCClientDoc("com.nostreka.ai://oidc/callback", "com.nostreka.ai://oidc/logout", true),
			wantErr:  "native oidc client must be public",
		},
		{
			name: "native oidc client requesting a secret",
			document: strings.Replace(nativeOIDCClientDoc("com.nostreka.ai://oidc/callback", "com.nostreka.ai://oidc/logout", false),
				"parts: [issuer, client_id, audience, scopes, role_claim]", "parts: [issuer, client_id, audience, scopes, role_claim, client_secret]", 1),
			wantErr: `part "client_secret" is not delivered to a native oidc client`,
		},
		{
			name:     "oidc client import with the removed scalar redirect",
			document: oidcClientDoc("      redirect: app.http:/callback\n"),
			wantErr:  "field redirect not found",
		},
		{
			name:     "oidc client import repeating a redirect",
			document: oidcClientDoc("      redirects: [app.http:/callback, app.http:/callback]\n"),
			wantErr:  `redirects lists "app.http:/callback" twice`,
		},
		{
			name:     "oidc client import with a pathless redirect",
			document: oidcClientDoc("      redirects: [app.http]\n"),
			wantErr:  "redirects: \"app.http\" must be service.endpoint:/path",
		},
		{
			name:     "oidc client import with an empty redirect list",
			document: oidcClientDoc("      redirects: []\n"),
			wantErr:  "needs redirects, post_logout and roles",
		},
		// Catches: a product client declared without roles being accepted, which
		// would open it to every signed-in person. Only the issuer's own client
		// import may omit roles.
		{
			name: "product oidc client import without roles",
			document: strings.Replace(oidcClientDoc("      redirects: [app.http:/callback]\n"),
				"      roles: [user]\n", "", 1),
			wantErr: "needs redirects, post_logout and roles",
		},
		{
			name:     "resource-server binding requesting a client credential",
			document: resourceServerDoc("", "          parts: [issuer, audience, client_secret]\n"),
			wantErr:  `part "client_secret" is not delivered to a resource-server binding`,
		},
		{
			name: "the issued database export",
			document: databaseStaticDoc(`      rotation:
        interval: 90d
`),
		},
		{
			name: "issued database export without an interval",
			document: databaseStaticDoc(`      rotation:
        before_expiry: 1h
`),
			wantErr: "needs rotation.interval",
		},
		{
			name: "issued database export with a lease block",
			document: databaseStaticDoc(`      rotation:
        interval: 90d
      lease:
        ttl: 8h
        max_ttl: 72h
`),
			wantErr: "must not declare lease",
		},
		{
			name: "import requesting an extension outside the allowlist",
			document: importDoc(`      extensions: [postgres_fdw]
`, `  backups:
    application-database:
      source:
        database: application_database
      policy: none
`),
			wantErr: "not a vetted extension",
		},
		{
			name: "database coverage of an alias that is not an import",
			document: importDoc("", `  backups:
    other:
      source:
        database: not_declared
      policy: none
`),
			wantErr: "is not an imported secret alias",
		},
		{
			name: "two database declarations for one alias",
			document: importDoc("", `  backups:
    first:
      source:
        database: application_database
      policy: none
    second:
      source:
        database: application_database
      policy: none
`),
			wantErr: "exactly one declaration",
		},
		{
			name: "database coverage declaring a consistency mode",
			document: importDoc("", `  backups:
    application-database:
      source:
        database: application_database
      policy: none
      consistency: live
`),
			wantErr: "must not declare consistency",
		},
		{
			name: "import of database_credentials parts",
			document: withSpec(`  secrets:
    application_database:
      source:
        kind: import
        id: deployment/postgres/application_access
  services:
    api:
      secrets:
        - use: application_database
          parts: [host, port, database, username, password]
          as:
            env:
              host: DATABASE_HOST
              port: DATABASE_PORT
              database: DATABASE_NAME
              username: DATABASE_USERNAME
              password: DATABASE_PASSWORD
          on_change: redeploy
`),
		},
	}

	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			deployment := "proof"
			if testCase.name == "the proof deployment" {
				deployment = "wepwawet-proof"
			}
			_, err := contract.Validate(context.Background(), []byte(testCase.document), deployment)
			switch {
			case testCase.wantErr == "" && err != nil:
				t.Fatalf("expected the document to validate, got %v", err)
			case testCase.wantErr != "" && err == nil:
				t.Fatalf("expected an error containing %q", testCase.wantErr)
			case testCase.wantErr != "" && !strings.Contains(err.Error(), testCase.wantErr):
				t.Fatalf("expected an error containing %q, got %v", testCase.wantErr, err)
			}
		})
	}
}

// Catches: a host-application route validating against a same-named Compose
// endpoint that is absent from the host application's compiled bundle.
func TestValidateRejectsComposeAndHostApplicationNameCollision(t *testing.T) {
	document := strings.Replace(hostApplicationDoc("toolbox.example.net", ""),
		"  host_applications:", `  services:
    toolbox:
      endpoints:
        web:
          protocol: http
          port: 8080
  host_applications:`, 1)
	document = strings.Replace(document, "services: {}", `services:
  toolbox:
    image: git.example.com/nostreka/example/image@sha256:0000000000000000000000000000000000000000000000000000000000000000
    healthcheck:
      test: ["CMD", "true"]`, 1)
	if _, err := contract.Validate(context.Background(), []byte(document), "proof"); err == nil ||
		!strings.Contains(err.Error(), "also declared as a Compose service") {
		t.Fatalf("name collision validation error = %v", err)
	}
}

// Catches: an explicitly declared zero-value import field disappearing before
// producer type resolution, so store acceptance cannot reject the wrong shape.
func TestImportShapePresenceSurvivesZeroValues(t *testing.T) {
	validated, err := contract.Validate(context.Background(), []byte(withSpec(`  secrets:
    login:
      source:
        kind: import
        id: deployment/producer/login
      confidential: false
  services:
    api:
      secrets:
        - use: login
          as:
            env: LOGIN
          on_change: redeploy
`)), "proof")
	if err != nil {
		t.Fatal(err)
	}
	result := validated.Result
	if len(result.Secrets) != 1 || !result.Secrets[0].OIDCParameters {
		t.Fatalf("import shape presence was lost: %+v", result.Secrets)
	}
}

// Catches: restart-on-update being accepted for a configuration installation,
// or disappearing from the validated desired-state summary for an application.
func TestInstallationRestartOnUpdate(t *testing.T) {
	for _, testCase := range []struct {
		name     string
		document string
		wantErr  string
	}{
		{
			name: "application",
			document: withSpec(`  installations:
    desktop:
      application: seszat-desktop
      restart_on_update: true
      target: juniper
      executor: jamie
`),
		},
		{
			name: "agent configuration",
			document: withSpec(`  installations:
    agent:
      configuration: jamie-coding-agent
      capabilities: [work]
      restart_on_update: true
      target: juniper
      executor: jamie
`),
			wantErr: "restart_on_update is only valid with application",
		},
		{
			name: "user configuration",
			document: withSpec(`  installations:
    config:
      user_configuration: terminal
      restart_on_update: true
      target: juniper
      executor: jamie
`),
			wantErr: "restart_on_update is only valid with application",
		},
	} {
		t.Run(testCase.name, func(t *testing.T) {
			validated, err := contract.Validate(context.Background(), []byte(testCase.document), "proof")
			if testCase.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), testCase.wantErr) {
					t.Fatalf("validation error = %v, want %q", err, testCase.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if len(validated.Result.Installations) != 1 || !validated.Result.Installations[0].RestartOnUpdate {
				t.Fatalf("restart-on-update result = %+v", validated.Result.Installations)
			}
		})
	}
}

// Catches: the value-free desired-state summary classifying a platform
// capability as a cross-deployment import, which would break global rotation
// discovery and grant semantics.
func TestGlobalSecretIdentityStaysDistinctFromImport(t *testing.T) {
	validated, err := contract.Validate(context.Background(), []byte(withSpec(`  secrets:
    dns:
      type: password
      source:
        kind: global
        id: cloudflare-dns
  services:
    api:
      secrets:
        - use: dns
          as:
            env: CLOUDFLARE_API_TOKEN
          on_change: redeploy
`)), "proof")
	if err != nil {
		t.Fatal(err)
	}
	result := validated.Result
	if len(result.Secrets) != 1 || result.Secrets[0].GlobalID != contract.CloudflareDNSID ||
		result.Secrets[0].ImportID != "" {
		t.Fatalf("global declaration summary = %+v", result.Secrets)
	}
}

// Catches: an explicit zero-value import field inherited through a YAML merge
// disappearing before producer type resolution accepts or rejects its shape.
func TestImportShapePresenceSurvivesYAMLMerge(t *testing.T) {
	validated, err := contract.Validate(context.Background(), []byte(withSpec(`  secrets:
    anchored: &shape
      source:
        kind: import
        id: deployment/producer/login
      confidential: false
    merged:
      <<: *shape
  services:
    api:
      secrets:
        - use: anchored
          as:
            env: ANCHORED_LOGIN
          on_change: redeploy
        - use: merged
          as:
            env: MERGED_LOGIN
          on_change: redeploy
`)), "proof")
	if err != nil {
		t.Fatal(err)
	}
	result := validated.Result
	for _, declared := range result.Secrets {
		if declared.ID == "merged" {
			if !declared.OIDCParameters {
				t.Fatalf("merged import shape presence was lost: %+v", declared)
			}
			return
		}
	}
	t.Fatalf("merged import is missing from validation result: %+v", result.Secrets)
}

// Catches: a normative deployment example in the operator documentation
// drifting into syntax or semantics the production contract rejects.
func TestDocumentationExamplesValidate(t *testing.T) {
	paths, err := filepath.Glob("../../docs/operator/examples/*.yaml")
	if err != nil {
		t.Fatal(err)
	}
	if len(paths) == 0 {
		t.Fatal("no normative deployment examples found")
	}
	for _, path := range paths {
		document, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		spec, err := contract.Decode(document)
		if err != nil {
			t.Errorf("%s: decode: %v", path, err)
			continue
		}
		if _, err := contract.Validate(context.Background(), document, spec.Deployment); err != nil {
			t.Errorf("%s: validate: %v", path, err)
		}
	}
}

// Catches: deployment feedback regressing to one semantic error per submission,
// forcing authors to merge repeatedly to discover independent secret mistakes.
func TestValidateReportsIndependentSemanticErrors(t *testing.T) {
	document := `x-wepwawet:
  version: 1
  deployment: proof
  secrets:
    published-password:
      type: password
      source:
        kind: generated
      export:
        locality: target
    imported-password:
      scope: unit
      source:
        kind: import
        id: deployment/other/password
      state: retired
  units: {}
services: {}
`
	_, err := contract.Validate(context.Background(), []byte(document), "proof")
	if err == nil {
		t.Fatal("expected semantic validation errors")
	}
	for _, want := range []string{
		"published-password needs an explicit scope",
		"published-password needs an explicit rotation policy",
		"published-password.export.locality target is not implemented",
		"imported-password must not declare scope",
	} {
		if !strings.Contains(err.Error(), want) {
			t.Fatalf("validation omitted %q:\n%s", want, err)
		}
	}
}

// Catches: artifact promotion treating an accepted YAML image alias as a
// missing image, or expanding only one use instead of updating the shared pin.
func TestPromoteImageUpdatesAliasedDigestAnchor(t *testing.T) {
	const oldDigest = "1111111111111111111111111111111111111111111111111111111111111111"
	const newDigest = "2222222222222222222222222222222222222222222222222222222222222222"
	document := []byte(`x-wepwawet:
  version: 1
  deployment: proof
  releases:
    application:
      source_repository: nostreka/proof
      promotion: manual
      artifacts:
        image:
          service: api
  units: {}
x-image: &image git.example.com/nostreka/proof/image@sha256:` + oldDigest + `
services:
  api:
    image: *image
  worker:
    image: *image
`)
	promoted, err := contract.PromoteImage(document, "api",
		"git.example.com/nostreka/proof/image@sha256:"+newDigest)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Count(string(promoted), "*image") != 2 || strings.Count(string(promoted), newDigest) != 1 || strings.Contains(string(promoted), oldDigest) {
		t.Fatalf("promotion did not update only the shared anchor:\n%s", promoted)
	}
}

// withSpec returns a minimal valid document with extra x-wepwawet content and a
// service body that callers may extend.
// withVolumes builds a document whose service mounts one top-level named
// volume, which is the shape exact backup coverage governs.
func withVolumes(extra, volume string) string {
	return withSpec(extra) +
		"    volumes:\n      - " + volume + ":/data\n" +
		"volumes:\n  " + volume + ":\n"
}

// databaseStaticDoc is the runtime document declaring the issued sibling of the
// dynamic database export, with the rotation block under test substituted in.
func databaseStaticDoc(rotation string) string {
	return `x-wepwawet:
  version: 1
  deployment: proof
  secrets:
    database-static:
      type: database_credentials
      source:
        kind: issued
        issuer: database
` + rotation + `      endpoint: postgres.sql
      export:
        locality: target
  services:
    postgres:
      endpoints:
        sql:
          protocol: tcp
          port: 5432
services:
  postgres:
    image: git.example.com/nostreka/example/image@sha256:0000000000000000000000000000000000000000000000000000000000000000
    healthcheck:
      test: ["CMD", "true"]
`
}

// importDoc is a consumer document importing one database export, with optional
// extra declaration lines on the import and an optional backups block.
func importDoc(extra, backups string) string {
	return withSpec(`  secrets:
    application_database:
      source:
        kind: import
        id: deployment/postgres/database
` + extra + backups + `  services:
    api:
      secrets:
        - use: application_database
          parts: [host, port, database, username, password]
          as:
            env:
              host: DATABASE_HOST
              port: DATABASE_PORT
              database: DATABASE_NAME
              username: DATABASE_USERNAME
              password: DATABASE_PASSWORD
          on_change: redeploy
`)
}

func withSpec(extra string) string {
	return `x-wepwawet:
  version: 1
  deployment: proof
` + extra + `
services:
  api:
    image: git.example.com/nostreka/example/image@sha256:0000000000000000000000000000000000000000000000000000000000000000
`
}

func hostApplicationDoc(host, aliases string) string {
	return `x-wepwawet:
  version: 1
  deployment: proof
  host_applications:
    toolbox:
      artifact:
        family: toolbox
        version: 1.0.0
        variant: linux-amd64
        digest: sha256:0000000000000000000000000000000000000000000000000000000000000000
      arguments: [serve]
      endpoints:
        web:
          protocol: http
          port: 13001
      healthcheck:
        endpoint: web
        path: /healthz
        responses: [200]
  units:
    toolbox:
      target: hickory
      executor: jamie
      host_application: toolbox
      routes:
        toolbox.web:
          host: "` + host + `"
          exposure: private
          tls: public
` + aliases + `
services: {}
`
}

// inputDoc builds a document whose service reads a required unit input through
// Compose's own interpolation, with the given unit body supplying it or not.
func inputDoc(inputs string) string {
	return `x-wepwawet:
  version: 1
  deployment: proof
  units:
    one:
      target: alder
` + inputs + `
services:
  api:
    image: git.example.com/nostreka/example/image@sha256:0000000000000000000000000000000000000000000000000000000000000000
    environment:
      INSTANCE: ${INSTANCE:?unit must define INSTANCE}
`
}

// netModeDoc builds a document whose api service sets the given Compose
// network_mode alongside a second service it may name.
func netModeDoc(mode string) string {
	return withSpec("") + "    network_mode: " + mode + `
  browser:
    image: git.example.com/nostreka/example/image@sha256:0000000000000000000000000000000000000000000000000000000000000000
`
}

// vpnGatewayDoc is the exact Compose topology a VPN gateway needs: the client
// joins the gateway's network namespace, while only the gateway may administer
// that namespace and access the host's tunnel device.
func vpnGatewayDoc() string {
	return `x-wepwawet:
  version: 1
  deployment: proof
services:
  client:
    image: git.example.com/nostreka/example/image@sha256:0000000000000000000000000000000000000000000000000000000000000000
    network_mode: service:vpn
  vpn:
    image: git.example.com/nostreka/example/image@sha256:0000000000000000000000000000000000000000000000000000000000000000
    cap_add:
      - NET_ADMIN
    devices:
      - /dev/net/tun:/dev/net/tun
`
}

// databaseIssuerDoc builds a document that exports a target-local PostgreSQL issuer.
func databaseIssuerDoc(issuer string) string {
	return `x-wepwawet:
  version: 1
  deployment: proof
  secrets:
    application_access:
      type: database_credentials
      source:
        kind: dynamic
        issuer: ` + issuer + `
      lease:
        ttl: 8h
        max_ttl: 72h
      rotation:
        before_expiry: 1h
      endpoint: postgres.sql
      export:
        locality: target
  services:
    postgres:
      endpoints:
        sql:
          protocol: tcp
          port: 5432
services:
  postgres:
    image: git.example.com/nostreka/example/image@sha256:0000000000000000000000000000000000000000000000000000000000000000
    healthcheck:
      test: ["CMD", "true"]
      interval: 2s
      timeout: 1s
      retries: 1
`
}

// endpointExportDoc builds a document that exports api.web as a service_endpoint.
func endpointExportDoc(endpoint, locality string) string {
	return `x-wepwawet:
  version: 1
  deployment: proof
  secrets:
    agent:
      type: service_endpoint
      scope: unit
      source:
        kind: generated
      rotation: manual
      endpoint: ` + endpoint + `
      export:
        locality: ` + locality + `
  services:
    api:
      endpoints:
        web:
          protocol: http
          port: 19741
services:
  api:
    image: git.example.com/nostreka/example/image@sha256:0000000000000000000000000000000000000000000000000000000000000000
    healthcheck:
      test: ["CMD", "true"]
      interval: 2s
      timeout: 1s
      retries: 1
`
}

// sharedNetDoc builds a document whose api service declares an endpoint while
// sharing the network namespace of the named owner service.
func sharedNetDoc(owner string) string {
	return `x-wepwawet:
  version: 1
  deployment: proof
  services:
    api:
      endpoints:
        web:
          protocol: http
          port: 8080
services:
  api:
    image: git.example.com/nostreka/example/image@sha256:0000000000000000000000000000000000000000000000000000000000000000
    network_mode: service:` + owner + `
    healthcheck:
      test: ["CMD", "true"]
      interval: 2s
      timeout: 1s
      retries: 1
  ` + owner + `:
    image: git.example.com/nostreka/example/image@sha256:0000000000000000000000000000000000000000000000000000000000000000
`
}

// perUnitRouteDoc is the shape of a deployment whose units each bind the
// declared endpoints they publish: two units publishing api.web on their own
// host, one of them publishing api.metrics as well.
func perUnitRouteDoc(jamie, lee, metrics string) string {
	return `x-wepwawet:
  version: 1
  deployment: proof
  services:
    api:
      endpoints:
        metrics:
          protocol: http
          port: 9090
        web:
          protocol: http
          port: 8080
  units:
    jamie:
      target: alder
      routes:
        api.web:
          host: ` + jamie + `
          exposure: private
        api.metrics:
          host: ` + metrics + `
          exposure: private
    lee:
      target: hickory
      routes:
        api.web:
          host: ` + lee + `
          exposure: private
services:
  api:
    image: git.example.com/nostreka/example/image@sha256:0000000000000000000000000000000000000000000000000000000000000000
    healthcheck:
      test: ["CMD", "true"]
      interval: 2s
      timeout: 1s
      retries: 1
`
}

func twoPathlessDoc() string {
	return strings.Replace(pathScopedDoc(),
		"          path: /ui/v2/login\n", "", 1)
}

func lonePathDoc() string {
	return strings.Replace(pathScopedDoc(),
		`        backend.api:
          host: id.example.net
          exposure: private
          tls: public
`, "", 1)
}

func mismatchedAliasDoc() string {
	return `x-wepwawet:
  version: 1
  deployment: proof
  services:
    backend:
      endpoints:
        api:
          protocol: http
          port: 8080
    login:
      endpoints:
        http:
          protocol: http
          port: 3000
  units:
    production:
      target: alder
      routes:
        login.http:
          host: jamie.example
          aliases: [www.jamie.example]
          exposure: public
          path: /ui/v2/login
        backend.api:
          host: jamie.example
          aliases: [app.jamie.example]
          exposure: public
services:
  backend:
    image: git.example.com/nostreka/zitadel/zitadel@sha256:0000000000000000000000000000000000000000000000000000000000000000
    healthcheck:
      test: ["CMD", "true"]
      interval: 2s
      timeout: 1s
      retries: 1
  login:
    image: git.example.com/nostreka/zitadel/zitadel-login@sha256:0000000000000000000000000000000000000000000000000000000000000000
    healthcheck:
      test: ["CMD", "true"]
      interval: 2s
      timeout: 1s
      retries: 1
`
}

func testIssuerPublicKey() string {
	return `-----BEGIN PUBLIC KEY-----
MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA2WmMOhG5SVJH5H2wISSx
HFp/lshZGxJrgW2pL3avJ8S9P3qApjImcPvTj7kgn2IXEY7MElOixrluWR4FPUCS
Ate6hI1ITO4zoekxCfGFL43zQtERA5nfXp0TlIaFC3EL8ehJImeNXlgP3GU8uQTU
AHUyM6CMqAiyIrE8hF8/lqoBeitcrceVHfWGWn58rORmycMY63XqLnh3BsmRM4R5
Zb03QYWKspLYPruYSEknoJ9RRCeu1LNFqSUmDEUTHujvpMoJH+AizlYX4p8YjpZH
DkIwosnbg8GPGnDA7apFXvSrFGyInoolAJyXcrVFnUmKkWnVDzw9kSWejNfKc2zH
eQIDAQAB
-----END PUBLIC KEY-----`
}

func oidcIssuerDoc(publicKey, systemUser string) string {
	authority := ""
	if systemUser != "" {
		authority += "      system_user: " + systemUser + "\n"
	}
	if publicKey != "" {
		authority += "      public_key: |\n        " + strings.ReplaceAll(publicKey, "\n", "\n        ") + "\n"
	}
	return `x-wepwawet:
  version: 1
  deployment: proof
  secrets:
    clients:
      type: oidc_client
      source:
        kind: issued
        issuer: oidc
      rotation:
        interval: 90d
      endpoint: backend.api
` + authority + `      export:
        locality: fleet
  units:
    production:
      target: alder
  services:
    backend:
      endpoints:
        api:
          protocol: h2c
          port: 8080
services:
  backend:
    image: git.example.com/nostreka/zitadel/zitadel@sha256:0000000000000000000000000000000000000000000000000000000000000000
    healthcheck:
      test: ["CMD", "true"]
      interval: 2s
      timeout: 1s
      retries: 1
`
}

// resourceServerDoc builds a consumer that only validates access tokens of
// another deployment's existing IAM client, with extra declaration lines and a
// requested part list under its own control.
func resourceServerDoc(extra, parts string) string {
	names := map[string]string{
		"issuer": "OIDC_ISSUER", "client_id": "OIDC_CLIENT_ID", "audience": "OIDC_AUDIENCE",
		"role_claim": "OIDC_ROLE_CLAIM", "client_secret": "OIDC_CLIENT_SECRET",
	}
	mapped := ""
	for _, part := range []string{"issuer", "client_id", "audience", "role_claim", "client_secret"} {
		if strings.Contains(parts, part) {
			mapped += "              " + part + ": " + names[part] + "\n"
		}
	}
	return `x-wepwawet:
  version: 1
  deployment: proof
  secrets:
    ai-authority:
      source:
        kind: import
        id: deployment/nostreka-zitadel/clients
      validates: deployment/nostreka-ai-runtime/production/oidc
` + extra + `  services:
    api:
      secrets:
        - use: ai-authority
` + parts + `          as:
            env:
` + mapped + `          on_change: redeploy
services:
  api:
    image: git.example.com/nostreka/example/image@sha256:0000000000000000000000000000000000000000000000000000000000000000
`
}

// oidcClientDoc builds an interactive consumer of another deployment's issuer
// with the given redirect declaration lines under test.
func oidcClientDoc(redirects string) string {
	return `x-wepwawet:
  version: 1
  deployment: proof
  secrets:
    oidc:
      source:
        kind: import
        id: deployment/nostreka-zitadel/clients
      confidential: true
` + redirects + `      post_logout: app.http:/
      roles: [user]
  units:
    production:
      target: alder
  services:
    app:
      endpoints:
        http:
          protocol: http
          port: 8080
      secrets:
        - use: oidc
          parts: [issuer, client_id, client_secret]
          as:
            env:
              issuer: OIDC_ISSUER
              client_id: OIDC_CLIENT_ID
              client_secret: OIDC_CLIENT_SECRET
          on_change: redeploy
services:
  app:
    image: git.example.com/nostreka/example/image@sha256:0000000000000000000000000000000000000000000000000000000000000000
    healthcheck:
      test: ["CMD", "true"]
      interval: 2s
      timeout: 1s
      retries: 1
`
}

func nativeOIDCClientDoc(redirect, postLogout string, confidential bool) string {
	document := oidcClientDoc("      redirects: [" + redirect + "]\n")
	document = strings.Replace(document, "      confidential: true\n",
		fmt.Sprintf("      application_type: native\n      confidential: %t\n", confidential), 1)
	document = strings.Replace(document, "      post_logout: app.http:/", "      post_logout: "+postLogout, 1)
	document = strings.Replace(document, "parts: [issuer, client_id, client_secret]",
		"parts: [issuer, client_id, audience, scopes, role_claim]", 1)
	document = strings.Replace(document, "              client_secret: OIDC_CLIENT_SECRET\n",
		"              audience: OIDC_AUDIENCE\n              scopes: OIDC_SCOPES\n              role_claim: OIDC_ROLE_CLAIM\n", 1)
	return document
}

func loginPATDoc() string {
	return `x-wepwawet:
  version: 1
  deployment: proof
  secrets:
    login-pat:
      type: password
      scope: unit
      source:
        kind: issued
        issuer: oidc
      rotation:
        interval: 90d
  services:
    login:
      secrets:
        - use: login-pat
          as:
            env: ZITADEL_PAT
          on_change: redeploy
      endpoints:
        http:
          protocol: http
          port: 3000
services:
  login:
    image: git.example.com/nostreka/zitadel/zitadel-login@sha256:0000000000000000000000000000000000000000000000000000000000000000
    healthcheck:
      test: ["CMD", "true"]
      interval: 2s
      timeout: 1s
      retries: 1
`
}

func pathScopedDoc() string {
	return `x-wepwawet:
  version: 1
  deployment: proof
  services:
    backend:
      endpoints:
        api:
          protocol: h2c
          port: 8080
    login:
      endpoints:
        http:
          protocol: http
          port: 3000
  units:
    production:
      target: alder
      routes:
        login.http:
          host: id.example.net
          exposure: private
          tls: public
          path: /ui/v2/login
        backend.api:
          host: id.example.net
          exposure: private
          tls: public
services:
  backend:
    image: git.example.com/nostreka/zitadel/zitadel@sha256:0000000000000000000000000000000000000000000000000000000000000000
    healthcheck:
      test: ["CMD", "true"]
      interval: 2s
      timeout: 1s
      retries: 1
  login:
    image: git.example.com/nostreka/zitadel/zitadel-login@sha256:0000000000000000000000000000000000000000000000000000000000000000
    healthcheck:
      test: ["CMD", "true"]
      interval: 2s
      timeout: 1s
      retries: 1
`
}

func routeDoc(host, exposure string, aliases ...string) string {
	declared := ""
	for _, alias := range aliases {
		declared += "\n            - " + alias
	}
	if declared != "" {
		declared = "\n          aliases:" + declared
	}
	return `x-wepwawet:
  version: 1
  deployment: proof
  services:
    api:
      endpoints:
        web:
          protocol: http
          port: 8080
  units:
    one:
      target: alder
      routes:
        api.web:
          host: ` + host + declared + `
          exposure: ` + exposure + `
services:
  api:
    image: git.example.com/nostreka/example/image@sha256:0000000000000000000000000000000000000000000000000000000000000000
    healthcheck:
      test: ["CMD", "true"]
      interval: 2s
      timeout: 1s
      retries: 1
`
}

// endpointHealthDoc builds a document whose api service declares an endpoint
// and defines the given Compose healthcheck, which may be an ineffective one.
func endpointHealthDoc(health string) string {
	return `x-wepwawet:
  version: 1
  deployment: proof
  services:
    api:
      endpoints:
        web:
          protocol: http
          port: 8080
services:
  api:
    image: git.example.com/nostreka/example/image@sha256:0000000000000000000000000000000000000000000000000000000000000000
` + health
}

// oneShotDoc builds a document whose api service depends on a migrate service
// through condition: service_completed_successfully. With endpoints the
// migration also declares an endpoint, which contradicts its own completion.
func oneShotDoc(endpoints bool) string {
	declared := ""
	if endpoints {
		declared = `
    migrate:
      endpoints:
        web:
          protocol: http
          port: 8080`
	}
	return `x-wepwawet:
  version: 1
  deployment: proof
  services:` + declared + `
    api:
      endpoints:
        web:
          protocol: http
          port: 8080
services:
  api:
    image: git.example.com/nostreka/example/image@sha256:0000000000000000000000000000000000000000000000000000000000000000
    depends_on:
      migrate:
        condition: service_completed_successfully
    healthcheck:
      test: ["CMD", "true"]
      interval: 2s
      timeout: 1s
      retries: 1
  migrate:
    image: git.example.com/nostreka/example/image@sha256:0000000000000000000000000000000000000000000000000000000000000000
`
}

// Catches: a typo'd storage class, a volume Wepwawet cannot own, or a
// malformed or misplaced `owner` silently becoming desired state, so data
// meant for the target's bulk disk lands on default storage (or nowhere), or
// its backing directory is handed to an identity nobody meant, and either is
// only discovered after activation.
func TestValidateBulkVolumePlacement(t *testing.T) {
	placement := func(storage string) string {
		return withVolumes(fmt.Sprintf(`  volumes:
    data:
      %s
  backups:
    data:
      source:
        volume: data
      policy: none
`, storage), "data")
	}
	const owned = "storage: bulk\n      owner: \"1000:1000\""
	for name, accepted := range map[string]string{
		"bulk placement":            placement("storage: bulk"),
		"bulk placement with owner": placement(owned),
		"root owner":                placement("storage: bulk\n      owner: \"0:0\""),
		// An owner nobody filled in is no owner, exactly like omitting the key.
		"unfilled owner": placement("storage: bulk\n      owner: \"\""),
	} {
		if _, err := contract.Validate(context.Background(), []byte(accepted), "proof"); err != nil {
			t.Fatalf("%s rejected: %v", name, err)
		}
	}
	document := strings.Replace(placement(owned), "services:\n", `  units:
    one:
      target: alder
services:
`, 1)
	compiled, err := bundle.Compile(context.Background(), []byte(document), "proof", "one",
		"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
	if err != nil {
		t.Fatalf("compile bulk placement: %v", err)
	}
	logical, err := json.Marshal(compiled.Volumes)
	if err != nil {
		t.Fatal(err)
	}
	if string(logical) != `[{"volume":"data","storage":"bulk","owner":"1000:1000"}]` {
		t.Fatalf("bundle placement metadata = %s, want only logical volume, class and owner", logical)
	}
	defaultPlacement := withVolumes(`  backups:
    data:
      source:
        volume: data
      policy: none
`, "data")
	for name, document := range map[string]string{
		"unknown class":           placement("storage: hot"),
		"missing class":           placement(""),
		"unknown placement field": placement("storage: bulk\n      path: /srv/foreign"),
		"unknown volume": `x-wepwawet:
  version: 1
  deployment: proof
  volumes:
    ghost:
      storage: bulk
services:
  api:
    image: git.example.com/nostreka/example/image@sha256:0000000000000000000000000000000000000000000000000000000000000000
`,
		"external volume": strings.Replace(placement("storage: bulk"),
			"volumes:\n  data:\n", "volumes:\n  data:\n    external: true\n", 1),
		"manifest driver options": strings.Replace(placement("storage: bulk"),
			"volumes:\n  data:\n", "volumes:\n  data:\n    driver_opts:\n      device: /srv/foreign\n", 1),
		"default manifest driver options": strings.Replace(defaultPlacement,
			"volumes:\n  data:\n", "volumes:\n  data:\n    driver_opts:\n      device: /srv/foreign\n", 1),
		"reserved volume metadata": strings.Replace(placement("storage: bulk"),
			"volumes:\n  data:\n", "volumes:\n  data:\n    labels:\n      com.wepwawet.storage: bulk\n", 1),
		"owner without a bulk class": placement("storage: hot\n      owner: \"1000:1000\""),
		"owner without any class":    placement(`owner: "1000:1000"`),
		"owner without a gid":        placement(`storage: bulk` + "\n" + `      owner: "1000"`),
		"owner by name":              placement(`storage: bulk` + "\n" + `      owner: "app:app"`),
		"negative owner":             placement(`storage: bulk` + "\n" + `      owner: "-1:0"`),
		"padded owner":               placement(`storage: bulk` + "\n" + `      owner: "01:0"`),
		"spaced owner":               placement(`storage: bulk` + "\n" + `      owner: "1000 : 1000"`),
		"reserved owner":             placement(`storage: bulk` + "\n" + `      owner: "4294967295:0"`),
		"out of range owner":         placement(`storage: bulk` + "\n" + `      owner: "4294967296:0"`),
	} {
		if _, err := contract.Validate(context.Background(), []byte(document), "proof"); err == nil {
			t.Fatalf("%s: expected the placement to be rejected", name)
		}
	}
}

func publicationDoc() string {
	return `x-wepwawet:
  version: 1
  deployment: proof
  services:
    gateway:
      endpoints:
        relay:
          protocol: tcp
          port: 25
        discovery:
          protocol: udp
          port: 5353
        admin:
          protocol: http
          port: 8080
  units:
    one:
      target: willow
      publications:
        gateway.relay:
          host: edge.example.net
          exposure: public
        gateway.discovery:
          host: edge.example.net
          exposure: public
      routes:
        gateway.admin:
          host: edge.example.net
          exposure: public
services:
  gateway:
    image: git.example.com/nostreka/example/image@sha256:0000000000000000000000000000000000000000000000000000000000000000
    healthcheck:
      test: ["CMD", "true"]
      interval: 2s
      timeout: 1s
      retries: 1
`
}

func publicationPortDoc(port int, protocol string) string {
	return fmt.Sprintf(`x-wepwawet:
  version: 1
  deployment: proof
  services:
    gateway:
      endpoints:
        relay:
          protocol: %s
          port: %d
  units:
    one:
      target: willow
      publications:
        gateway.relay:
          host: edge.example.net
          exposure: public
services:
  gateway:
    image: git.example.com/nostreka/example/image@sha256:0000000000000000000000000000000000000000000000000000000000000000
    healthcheck:
      test: ["CMD", "true"]
      interval: 2s
      timeout: 1s
      retries: 1
`, protocol, port)
}

func dualProtocolDoc() string {
	return `x-wepwawet:
  version: 1
  deployment: proof
  services:
    dns:
      endpoints:
        tcp:
          protocol: tcp
          port: 53
        udp:
          protocol: udp
          port: 53
  units:
    one:
      target: willow
      publications:
        dns.tcp:
          host: edge.example.net
          exposure: public
        dns.udp:
          host: edge.example.net
          exposure: public
services:
  dns:
    image: git.example.com/nostreka/example/image@sha256:0000000000000000000000000000000000000000000000000000000000000000
    healthcheck:
      test: ["CMD", "true"]
      interval: 2s
      timeout: 1s
      retries: 1
`
}

func retiredReplacementDoc() string {
	return `x-wepwawet:
  version: 1
  deployment: proof
  services:
    gateway:
      endpoints:
        relay:
          protocol: tcp
          port: 25
  units:
    old:
      state: retired
      target: willow
      publications:
        gateway.relay:
          host: old.example
          exposure: public
    new:
      target: willow
      publications:
        gateway.relay:
          host: new.example
          exposure: public
services:
  gateway:
    image: git.example.com/nostreka/example/image@sha256:0000000000000000000000000000000000000000000000000000000000000000
    healthcheck:
      test: ["CMD", "true"]
      interval: 2s
      timeout: 1s
      retries: 1
`
}

// Catches: a supplied password reaching the generated activation path through
// a service binding, an installation binding a secret Wepwawet would mint, or
// a non-application installation receiving credentials.
func TestSuppliedPasswordBindsOnlyToApplicationAndAgentInstallations(t *testing.T) {
	supplied := `  secrets:
    icloud-elder:
      type: password
      scope: deployment
      rotation: manual
      source: {kind: supplied}
`
	for _, testCase := range []struct {
		name     string
		document string
		wantErr  string
	}{
		{
			name: "fleet export for other installations",
			document: withSpec(supplied + `      export: {locality: fleet}
  installations:
    agent:
      configuration: jamie-coding-agent
      capabilities: [work]
      secrets: {icloud: icloud-elder}
      target: elder
      executor: jdoe
`),
		},
		{
			name:     "target export",
			document: withSpec(supplied + "      export: {locality: target}\n"),
			wantErr:  "export.locality must be fleet",
		},
		{
			name: "application installation alias",
			document: withSpec(supplied + `  installations:
    elder:
      application: thunderbird
      secrets:
        icloud: icloud-elder
      target: elder
      executor: jdoe
`),
		},
		{
			name: "service binding",
			document: withSpec(supplied + `  services:
    api:
      secrets:
        - use: icloud-elder
          as:
            env: ICLOUD
          on_change: redeploy
`),
			wantErr: "a supplied password that is delivered only to installations",
		},
		{
			name: "generated secret bound to an installation",
			document: withSpec(`  secrets:
    minted:
      type: password
      scope: deployment
      rotation: manual
      source: {kind: generated}
  installations:
    elder:
      application: thunderbird
      secrets:
        minted: minted
      target: elder
      executor: jdoe
`),
			wantErr: "neither a supplied password nor an imported one",
		},
		{
			name: "agent configuration",
			document: withSpec(supplied + `  installations:
    agent:
      configuration: jamie-coding-agent
      capabilities: [work]
      secrets:
        icloud: icloud-elder
      target: elder
      executor: jdoe
`),
		},
		{
			name: "user configuration",
			document: withSpec(supplied + `  installations:
    dotfiles:
      user_configuration: dotfiles
      secrets:
        icloud: icloud-elder
      target: elder
      executor: jdoe
`),
			wantErr: "secrets is only valid with application or configuration",
		},
		{
			name:     "unbound",
			document: withSpec(supplied),
			wantErr:  "has no binding",
		},
	} {
		t.Run(testCase.name, func(t *testing.T) {
			validated, err := contract.Validate(context.Background(), []byte(testCase.document), "proof")
			if testCase.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), testCase.wantErr) {
					t.Fatalf("validation error = %v, want %q", err, testCase.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if len(validated.Result.Installations) != 1 || validated.Result.Installations[0].Secrets["icloud"] != "icloud-elder" {
				t.Fatalf("installation secrets = %+v", validated.Result.Installations)
			}
			if len(validated.Result.Secrets) != 1 || validated.Result.Secrets[0].Source != contract.SourceSupplied {
				t.Fatalf("declaration = %+v", validated.Result.Secrets)
			}
		})
	}
}

// Catches: an absolute Web callback loosening IAM's exact-match redirect check
// through a scheme, host, query, fragment, wildcard or traversal the issuer
// would compare literally but the browser would normalize or redirect.
func TestWebOIDCURIRejectsLooseAbsoluteURIs(t *testing.T) {
	for _, value := range []string{
		"http://web.example.com/callback",
		"https://web.example.com",
		"https://*.example.com/callback",
		"https://web.example.com/callback/*",
		"https://user@web.example.com/callback",
		"https://Web.example.com/callback",
		"https://web.example.com./callback",
		"https://web.example.com:443/callback",
		"https://127.0.0.1/callback",
		"https://web.example.com/callback?next=/",
		"https://web.example.com/callback#done",
		"https://web.example.com/a/../callback",
		"https://web.example.com/a/%2e%2e/callback",
		"https://web.example.com/a%2Fcallback",
		"https://web.example.com//callback",
		"https://web.example.com/callback/",
		"https:/web.example.com/callback",
	} {
		if _, err := contract.WebOIDCURI(value); err == nil {
			t.Errorf("%s was accepted", value)
		}
	}
}

func TestValidateHouseholdAppRoute(t *testing.T) {
	document := strings.Replace(hostApplicationDoc("*.pages.example", ""), "deployment: proof", "deployment: nostreka-pages", 1)
	if _, err := contract.Validate(context.Background(), []byte(document), "nostreka-pages"); err != nil {
		t.Fatalf("household app route: %v", err)
	}
	document = strings.Replace(document, "          tls: public\n", "", 1)
	if _, err := contract.Validate(context.Background(), []byte(document), "nostreka-pages"); err == nil ||
		!strings.Contains(err.Error(), "wildcard route requires tls: public") {
		t.Fatalf("household app route without public TLS = %v", err)
	}
}
