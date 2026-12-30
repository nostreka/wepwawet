# Deployment contract

`deployment.yaml` is a self-contained Docker Compose document with one strict
`x-wepwawet` extension. Compose describes the container graph. `x-wepwawet`
describes the identities, bindings, placement, resources, and lifecycle that
Wepwawet owns around that graph.

This page documents contract version `1` in the current build. Unknown
`x-wepwawet` fields and unsupported Compose features are rejected rather than
ignored. A field planned elsewhere does not exist until the production parser
accepts it and this page describes it.

## Normative examples

- [Minimal deployment](examples/minimal-deployment.yaml) contains one unit and
  one immutable service image.
- [Routed service](examples/routed-service.yaml) adds an HTTP endpoint, native
  readiness, a private route, and a unit-scoped generated password binding.
- [Routed user host application](examples/routed-host-application.yaml) pins a
  raw executable, assigns it to a user executor, and declares its exact and
  wildcard private HTTP names.

Repository tests load every YAML file in `docs/operator/examples`, decode its
real `x-wepwawet.deployment`, and pass the document through the production
`contract.Validate` path. The example digests prove grammar only; they are not
expected to exist in OneDev and therefore do not prove server-side revision
acceptance.

## Validation boundaries

Validation happens in two layers:

1. **Document validation** parses strict `x-wepwawet`, renders the Compose
   project once per unit, and proves everything decidable from the document.
2. **Revision preflight or acceptance** adds current control-plane facts:
   repository identity, existence of image digests, target and listener state,
   lifecycle history, grants, installations, and the applied backup-policy
   catalog.

A documentation example proves the first layer. CI preflight proves both layers
against the state at that moment. See
[Repositories, revisions, and delivery](repositories-revisions-and-delivery.md)
for the difference between preflight and acceptance.

## Document shape

```yaml
x-wepwawet:
  version: 1
  deployment: <registered-deployment>
  releases: {}
  secrets: {}
  services: {}
  host_applications: {}
  backups: {}
  volumes: {}
  units: {}
  installations: {}

services: {}
configs: {}
volumes: {}
```

Only `version` and `deployment` are required under `x-wepwawet`; omitted maps
decode as empty. A document with no units can establish scaffolding and desired
declarations but has no unit to activate. It must still be a valid self-contained
Compose document.

The `include` key is not part of version 1. `deployment.yaml` is the only source
document fetched from the deployment repository.

## Names and immutable inputs

Deployment, unit, release, package, backup, installation, target, executor, and
capability identifiers use the Wepwawet identifier grammar when their field
requires an identifier: 1–30 lower-case characters, beginning with a letter,
with lower-case letters, digits, and single hyphen separators. Individual
fields impose additional grammar where noted.

- The declared deployment must exactly equal the identity attached to the
  submitting repository.
- Secret aliases allow single `_` or `-` separators and are limited to 30
  characters because they can become file names.
- Compose volume keys use the Docker name grammar and are limited to 64
  characters.
- Endpoint references are exactly `service.endpoint`.
- Import and IAM client references are exactly
  `deployment/<deployment>/<local-alias>`.
- Durations use positive Go duration syntax such as `30m` or `8h`; issued
  rotation intervals additionally accept whole days such as `90d`.

Every Compose service image must be a plain immutable pin with this shape:

```text
git.example.com/<workspace>/<product>/<package>@sha256:<64-lowercase-hex>
```

Document validation checks the shape. Repository preflight and acceptance use
the bound product package verifier to prove the exact manifest or index digest
exists at that package path.

## Compose boundary

Wepwawet loads the document through Compose and preserves ordinary Compose
behavior that stays inside the deployment boundary. It adds these closed
constraints.

### Self-contained inputs

- Top-level Compose `secrets` and service-native secret mounts are rejected;
  managed values enter only through `x-wepwawet.services.<service>.secrets`.
- Top-level `configs` are accepted only with inline `content`. File,
  environment, external, driver-backed, and template-driver configs are
  rejected. Rendered inline content is bundled to the target.
- `include`, service `extends`, service `build`, and `env_file` are rejected.
- Every service must declare an immutable image pin from the configured registry.

### Host and runtime isolation

- `container_name`, `privileged`, host PID, Docker API socket access, and
  `network_mode: host` are rejected. Added capabilities and host devices are
  also rejected except for the exact VPN gateway and rclone VFS shapes. A VPN gateway is a service that owns its
  network namespace, has at least one other service joining it through
  `network_mode: service:<gateway>`, declares the literal
  `cap_add: [NET_ADMIN]`, and maps only `/dev/net/tun` to the same container
  path with `rwm` permissions.
- An in-container rclone VFS mount opts in with service extension
  `x-wepwawet-rclone-vfs: true`, exactly `cap_add: [SYS_ADMIN]`, exactly
  `devices: [/dev/fuse:/dev/fuse:rwm]` and exactly
  `security_opt: [apparmor:unconfined]`, optionally also
  `no-new-privileges:true` (recommended). It owns its network namespace.
  The image must supervise rclone and preserve its VFS cache on a named volume;
  consumers run inside that same container. No mount propagation or host bind
  is added. The AppArmor exception is required for FUSE mount operations on
  Docker's default profile; this is an explicit trusted-service allowance,
  not a sandbox for untrusted tenants. Privileged mode and other host access
  remain rejected. VFS cache limits are targets, not quotas or write admission.
- `network_mode: none` and `network_mode: service:<service>` are accepted.
  The named service must be in the same document. A namespace-sharing service
  owns no separate network stack and cannot declare an endpoint.
- Product-authored Compose `ports` are rejected. HTTP/H2C listeners come from
  Wepwawet routes; TCP/UDP listeners come from publications.
- Host bind mounts and anonymous durable volumes are rejected. A durable mount
  must name a top-level Compose volume. `tmpfs` remains non-durable and needs no
  backup declaration.

### Service readiness

A Compose service becomes a one-shot when another service depends on it with
`condition: service_completed_successfully`. A one-shot cannot declare an
endpoint or restart policy.

Every service declaring an `x-wepwawet` endpoint must define an effective native
Compose healthcheck. `disable: true`, no probe, and a `NONE` probe do not count.
Other long-running services need only remain running for unit readiness.

## Compose interpolation and unit inputs

`x-wepwawet` is parsed before Compose interpolation and must not contain `${...}`.
Targets, routes, secret metadata, and lifecycle cannot be hidden behind a unit
variable.

Compose values may use interpolation. Wepwawet renders the whole Compose model
separately for every unit using only that unit's `compose_env` plus the derived
Compose project name. It does not read the server process environment. A
required variable must therefore be supplied by every unit that renders it.

`compose_env` keys must be upper-case environment names. They cannot:

- begin with `COMPOSE_` or `DOCKER_`;
- be `PATH` or `HOME`;
- collide with any environment variable used as a managed secret sink.

The Compose project name is always `<deployment>--<unit>` and cannot be
overridden. `compose_env` carries non-secret product input, never runtime
mechanics or a second secret-delivery channel.

## Releases

`x-wepwawet.releases` maps independently reported product packages to Compose
services:

```yaml
releases:
  <release-id>:
    source_repository: <workspace>/<product>
    promotion: manual | automatic
    group: true # optional: all artifacts share one source commit
    artifacts:
      <package>:
        service: <compose-service>
        unit: <unit> # optional, together with input
        input: <COMPOSE_ENV_NAME>
        release_job: <OneDev job or GitHub workflow file> # only for automatic unit promotions
```

Each release needs at least one artifact. A product package may be followed
only once across the document. The mapped Compose service must exist and its
image must already use that exact source repository and package. Without
`group`, every package promotes independently. With `group: true`, only one
multi-artifact report containing exactly the declared package set promotes the
release, in one pull request. The assertion constrains automatic promotion;
hand-authored desired revisions may still pin only part of the group, which
status reports as skew.

Without `unit`, a promotion edits the service image that every unit shares, and
all units must render the same pins. When each unit has its own image in
`compose_env`, name the `unit` and the `input` that holds its image:

```yaml
releases:
  production:
    source_repository: example/site
    promotion: manual
    artifacts:
      production: {service: app, unit: production, input: APP_IMAGE}
units:
  production:
    target: alder
    compose_env:
      APP_IMAGE: git.example.com/example/site/production@sha256:<digest>
```

The promotion then changes that one value. Validation tries such a change and
renders every unit, and it refuses the document when:

- the input does not hold the whole image of the mapped service;
- the value is a YAML alias, comes from a merge, or is anchored for another
  unit, even when both units start from the same digest;
- any other unit would render differently.

Because a package has one target in a document, units that promote separately
need separate packages, for example `production` and `development`. All
packages of a group name the same unit or none. For `promotion: automatic` each artifact
with `unit` must name its exact `release_job`. Omit that field for manual
promotions and shared service images. Only a verified release from `main`
qualifies for automatic merging.

Promotion policy controls OneDev pull-request behavior, not unit activation.
See [Repositories, revisions, and delivery](repositories-revisions-and-delivery.md#promotion-reconciliation).

## Services and endpoints

`x-wepwawet.services` extends selected Compose services:

```yaml
services:
  <compose-service>:
    endpoints:
      <endpoint>:
        protocol: http | h2c | tcp | udp
        port: <1-65535>
    secrets:
      - use: <secret-alias>
        units: [<unit-name>]
        capabilities: [<capability>]
        parts: [<structured-part>]
        as:
          env: <ENV_NAME-or-part-map>
          # or: file_bundle: {directory: /absolute/container/path}
        on_change: redeploy
```

Every extended service must exist in Compose. A Compose service needs no
`x-wepwawet.services` entry if it declares neither endpoint nor managed secret
binding. Every service in the Compose graph travels with every unit; units do
not select a service subset.

Endpoint protocol determines its legal external binding:

- `http` and `h2c` can be bound by a route;
- `tcp` and `udp` can be bound by a publication;
- any non-UDP endpoint may also be the basis of an exported service endpoint,
  subject to its locality and capability rules.

### Managed secret binding

`use` names one declaration from `x-wepwawet.secrets`. Every binding must choose
exactly one sink and declare `on_change: redeploy`. Optional `units` lists
one or more distinct Compose units declared in the document. An omitted list
allows every unit. When both an import and its binding specify `units`, the
binding applies only to their intersection, which must contain at least one unit.

- A scalar value uses one environment name or one file under the file-bundle
  directory named after the local alias.
- A structured value lists `parts` and maps every part to a distinct
  environment name, or writes one file per part in the bundle directory.
- An absolute file-bundle directory must already be clean, cannot be `/`, and
  names a container path only; Wepwawet derives the host materialization path.
- A service can use the same environment variable or file destination in
  different units. Each destination can be claimed only once within a unit.
- `capabilities` is valid only when importing a `service_endpoint` export.

Current structured parts are `host`, `port`, `database`, `username`,
`password`, `issuer`, `client_id`, `audience`, `scopes`, `role_claim`, and
`client_secret`. The declared resource kind further restricts which parts make
sense. Detailed resource combinations belong to the focused secrets reference.

## Units

`x-wepwawet.units` places the complete Compose graph:

```yaml
units:
  <unit>:
    state: active | retired       # omitted means active
    target: <target-id>
    freeze:                      # optional; an intentional version hold
      revision: <40-character-current-live-SHA>
      reason: <why this unit must keep its version>
    compose_env:
      <NAME>: <value>
    routes: {}
    publications: {}
```

Every unit needs a target. Once the unit exists, revisions cannot change
its target. A retired unit remains fully validated but no longer claims
hostname or listener occupancy in a new document. Runtime retirement and
purge are separate explicit transitions described by the unit-lifecycle
reference.

### Frozen versions

`freeze` protects an active unit's complete, already-live revision, including
images, configuration, initialization and migration commands. Accepting a
freeze does not activate or restart the unit. The revision must match current
live state, and the reason must be nonempty. A freeze cannot select an arbitrary
older revision or move an existing hold to another SHA.

An explicit `unit activate` refuses a frozen unit before preparing credentials.
Remove the freeze through an accepted repository change before upgrading or
retiring it. Removing the freeze makes pending effective changes eligible for
automatic delivery. There is no force flag or automatic expiration. Other units may continue developing newer versions.

Backup and credential maintenance continue using the frozen application
revision. Existing active secret declarations and backup coverage from the
pinned revision are protected conservatively across the deployment; changing
one is refused even when the intended consumer is a sibling. New declarations
may be added. Frozen service bindings, placement, listeners and analytics must
remain compatible, and queued activation payloads cannot bypass the hold.
Status and planning expose the pinned revision and reason; a healthy unit at
its frozen revision is intentional state, not an unfinished rollout. An
unhealthy frozen unit still requires diagnosis.

### User host applications

A unit may replace the Compose graph with one pinned long-running executable:

```yaml
host_applications:
  toolbox:
    artifact:
      family: toolbox
      version: 1.0.0
      variant: linux-amd64
      digest: sha256:<64-lower-case-hex>
    arguments: [serve]
    endpoints:
      web: {protocol: http, port: 13001}
    healthcheck:
      endpoint: web
      path: /healthz
      responses: [200, 204]

units:
  toolbox:
    target: hickory
    executor: jamie
    host_application: toolbox
    routes: {}
```

The executor must be enrolled as `user/linux` with the `host-application`
capability. The artifact names one existing generic-registry record exactly;
there is no stream-head resolution or mutable command. `arguments` are passed
directly without a shell. Exactly one `http` endpoint is required, on the
reserved loopback range `13000–13999`, and its healthcheck names that endpoint.
The unit cannot declare Compose inputs or public raw publications. Its target,
executor, runtime kind, and stable loopback port remain reserved for the unit
identity through retirement and are released when the purged declaration is
removed.

### Routes

A route key is the `service.endpoint` of an `http` or `h2c` endpoint:

```yaml
routes:
  api.web:
    host: app.example.net
    exposure: private
    tls: public
    monitor:
      path: /ready
      responses: [200, 204]
    analytics: umami
```

- Private hosts must be non-reserved `example.net` subdomains. They may use a
  single leading wildcard label above an otherwise valid private hostname,
  such as `*.toolbox.example.net`; `*.example.net`, embedded wildcards, and
  multiple wildcard labels are rejected. An exact private host may declare
  only its corresponding wildcard sibling as an alias. A wildcard private
  route requires `tls: public` so Caddy obtains the certificate through its
  configured DNS-01 issuer.
- `*.pages.example` is the one private host outside `example.net`. It carries the
  household's own pages, whose cookies must not reach infrastructure services.
  Only the deployment `nostreka-pages` may declare it, also with `tls: public`.
- Public hosts and aliases must be lower-case public DNS names and must not be
  reserved Wepwawet or infrastructure names. Either may use a single leading
  wildcard label above a valid public name of at least three labels, such as
  `*.link.example.org`; `*.example.org`, embedded wildcards, and multiple
  wildcard labels are rejected. A public wildcard needs no sibling and may
  belong to another DNS zone than the canonical host. Prefer it as an alias of
  a concrete host: availability probes and URLs derived from the route, such as
  OIDC redirects, need a concrete canonical name. Publications do not accept
  wildcards.
- `path`, when present, is a clean absolute prefix other than `/`. Prefixes are
  matched, not stripped. Any host with a path-scoped route also needs one
  pathless binding for unmatched requests.
- Multiple path bindings for one host must remain in one unit, use distinct
  prefixes, and declare the same alias set, exposure, TLS policy, and monitor.
- `tls: public` is the only explicit TLS override and is valid only on a private
  route that requires a publicly trusted certificate.
- Monitor edits on the same live route binding apply when the revision is
  accepted, independently of application activation; removing `monitor` resets
  its defaults. Route and publication existence still follow successful live
  activation payloads (see [availability](routes-publications-and-service-grants.md#availability-and-route-analytics)).
- `monitor.path` is an optional clean absolute probe path; the default is `/`.
  `monitor.responses` contains unique HTTP statuses from 100 to 599; omitting it
  accepts 200–399.
- `analytics`, when present, must be `umami`. Only one route of a Compose
  service may enable it, and application configuration cannot claim the
  reserved `WEPWAWET_ANALYTICS_SCRIPT_URL` or
  `WEPWAWET_ANALYTICS_WEBSITE_ID` environment names.
- Another active unit cannot claim the same canonical host or alias.

### Publications

A publication key is the `service.endpoint` of a `tcp` or `udp` endpoint:

```yaml
publications:
  gateway.smtp:
    host: smtp.example.com
    exposure: public
  resolver.dns:
    host: dns.example.net
    exposure: private
```

`private` binds only the target's registered mesh address and accepts an exact
private `example.net` hostname. `public` binds the target's registered public
addresses and accepts a public hostname. The publication uses the endpoint's
declared port; there is no separate host-port field. The same target may expose
one active owner of a protocol/port pair. Administrative SSH, the host HTTP
provider, the machine API, and artifact blob store reserve TCP 22, TCP 80,
TCP/UDP 443, TCP 9443, and TCP 9444 respectively.

A unit may share one public hostname across its routes and publications when
their exposure is compatible. Another unit may not claim it.

## Secrets and managed resources

`x-wepwawet.secrets` is a strict resource declaration map. `state` is `active`
by default or explicitly `retired`. An active ordinary resource needs a service
or installation binding. A retired resource must have none. Producer exports such as a
service endpoint, database issuer, or OIDC issuer are consumed through imports
and cannot be bound on their producer.

The source/type combinations currently accepted are:

| `source.kind` | Current type | Meaning |
|---|---|---|
| `generated` | `password` | owned deployment- or unit-scoped password, `rotation: manual` |
| `generated` | `service_endpoint` | exported endpoint identity derived from `endpoint: service.endpoint` |
| `dynamic` | `database_credentials` | target-local database lease issuer with `lease` and `rotation.before_expiry` |
| `issued` | `database_credentials` | target-local durable database credential with `rotation.interval` |
| `issued` | `oidc_client` | fleet OIDC issuer with exactly one active unit, `rotation.interval` and issuer public material |
| `issued` | `password` | same-unit Login PAT with `scope: unit` and `rotation.interval` |
| `import` | inherited from export | local alias for `deployment/<producer>/<resource>`, or `deployment/<producer>/<unit>/<resource>` for a unit-scoped password export |
| `global` | `password` | local alias for an allowlisted platform credential such as `cloudflare-dns` |
| `supplied` | `password` | operator-supplied deployment-scoped password with `rotation: manual`; bound only by installations |

Fields are conditional, not freely composable:

- `scope` is `deployment` or `unit` for owned passwords and service endpoints;
  imports inherit it, dynamic resources are per binding, and issued database or
  OIDC resources are per consumer unit.
- `rotation` accepts scalar `manual`, mapping `{before_expiry: <duration>}`, or
  mapping `{interval: <duration>}` only where the resource kind requires it.
- `lease` contains positive `ttl` and `max_ttl` with `ttl <= max_ttl` for a
  dynamic database issuer.
- `export.locality` is `target` or `fleet`; the resource type and scope restrict
  which is valid. A password may be exported `fleet` at either scope; every
  other exported resource remains deployment-scoped. Optional export capabilities form a unique identifier list
  and apply only to HTTP/H2C service endpoints.
- `endpoint` is a declared `service.endpoint` for service endpoint, database,
  and OIDC issuer resources.
- Imports declare `source.id` and do not repeat producer-owned type, scope,
  rotation, lease, export, or endpoint fields. A unit-scoped password export has
  one value per producer unit, so its import names the unit it consumes:
  `deployment/<producer>/<unit>/<secret>`. Naming a unit is valid only for that
  case. The producer, unit and secret an import names are immutable while the
  alias exists. Optional `units` limits an import to the named Compose units
  and makes the alias unavailable to installations. Within one deployment,
  a unit may import a generated, unit-scoped password that an active sibling
  unit binds and exports. The effective bindings must exclude the producer
  unit. The export and import can be declared in the same revision.
- Global aliases declare only `type: password` and the installed `source.id`.
  They do not own lifecycle, scope, rotation, export, or authority material;
  removing the binding withdraws only that deployment's reference.
- A supplied password declares `type: password`, `scope: deployment`,
  `rotation: manual` and `source: {kind: supplied}`. Only application and
  agent installations can bind it. An optional `export: {locality: fleet}`
  lets installations in other deployments import the same generation. Service
  bindings are refused even through an import. Wepwawet never generates it.
- Database imports may request only compiled extensions: `citext`, `pg_trgm`,
  `pgcrypto`, `postgis`, and `vector`.
- OIDC imports may declare interactive client parameters (`application_type`,
  `confidential`, non-empty unique `redirects`, `post_logout`, and non-empty
  unique `roles`) or `validates` for a resource-server binding, but not both.
  An issuer may import its own issued `oidc_client` export and omit `roles`
  on that import.
  `application_type` is `web` or `native`; omitted means `web` so existing
  declarations retain their behavior. Web URIs are `service.endpoint:/path`
  references or exact canonical `https://host/path` URIs: lower-case DNS host,
  clean path, and no port, userinfo, query, fragment, wildcard or encoded
  separator. Native clients are public and use exact absolute private
  custom-scheme URIs without wildcards. A validation reference is
  `deployment/<deployment>/<unit>/<client-alias>`.
- Issued OIDC producers declare lower-case `system_user` and PEM RSA
  `public_key` or certificate, and optionally `login_policy.default_redirect`
  as a `service.endpoint:/path` reference, with
  `login_policy.public_registration: false` to require an invitation; consumers
  declare application parameters.

For example, in deployment `bridge` the `worker` service of unit `alpha`
receives the password from unit `beta`:

```yaml
x-wepwawet:
  secrets:
    beta-token:
      type: password
      scope: unit
      source: {kind: generated}
      rotation: manual
      export: {locality: fleet}
    peer-token:
      source: {kind: import, id: deployment/bridge/beta/beta-token}
      units: [alpha]
  services:
    worker:
      secrets:
        - use: beta-token
          units: [beta]
          as: {env: INBOUND_TOKEN}
          on_change: redeploy
        - use: peer-token
          as: {env: OUTBOUND_TOKEN}
          on_change: redeploy
```

The only workload-global identity in this build is `cloudflare-dns`.
`global/registry-pull` remains target infrastructure and cannot be declared or
imported by a deployment. Documents cannot name arbitrary global identities,
provider paths, or credentials, and cannot expose a secret value in
`compose_env`.

This page defines the accepted shape. Resource ownership, activation, rotation,
grant, lease, restore, and retirement behavior belongs to the focused secrets,
databases, and IAM reference.

## Volumes and backup coverage

Every durable top-level named Compose volume must be mounted by a service and
covered exactly once by `x-wepwawet.backups`. External volumes, custom Compose
volume names, non-local drivers, driver options, and reserved
`com.wepwawet.*` labels are rejected.

Optional `x-wepwawet.volumes` placement applies deployment-wide to every unit:

```yaml
volumes:
  data:
    storage: bulk
    owner: "1000:1000"
```

The key must name a top-level non-external volume. `bulk` is the only storage
class. `owner`, when present, is an exact decimal `UID:GID` without padding;
the reserved uint32 value `4294967295` is invalid. The document never names a
host path.

A backup declaration covers exactly one source:

```yaml
backups:
  application-data:
    source:
      volume: data
      # or: database: application-database
    policy: standard
    consistency: live
```

- A volume policy other than `none` is a Wepwawet identifier and requires
  `consistency: live`, `consistency: stopped`, or `consistency: stalwart`. `policy: none` explicitly
  accounts for the volume and must omit consistency.
- `consistency: live` asserts that reading the volume during normal writes
  produces a valid backup. `consistency: stopped` asserts the opposite: the
  target stops the unit's live containers that mount that volume, copies it
  whole and starts them again before a byte leaves the host. Every capture of
  the declaration then takes a short outage — see
  [Backups and restore](backups-and-restore.md#quiesced-volume-trees) for what
  that costs and what it refuses to do.
- `consistency: stalwart` asks the running Nostreka Stalwart fork for a native
  RocksDB checkpoint and preserved filesystem blobs. It requires exactly one
  live writer with the covered volume mounted at `/var/lib/stalwart`. The
  broker uploads the immutable snapshot and releases it only after every
  destination succeeds. It never stops or restarts the server. See
  [Online Stalwart snapshots](backups-and-restore.md#online-stalwart-snapshots).
- A database source names a local imported-secret alias and must omit
  consistency because its only mode is an online logical dump.
- The document validates policy ID syntax. Revision acceptance checks that a
  non-`none` policy exists in the applied backup-policy catalog.

The `mount` source and arbitrary application backup commands are not implemented.

## Installations

`x-wepwawet.installations` selects immutable user-boundary material:

```yaml
installations:
  <installation>:
    state: active | retired       # omitted means active
    application: <application-id> # package family
    release: <grouped-release>    # optional; application only
    restart_on_update: true       # optional; application only, Linux or macOS user executor required
    # Or replace application with both fields below:
    # configuration: <agent-config>
    # capabilities: [<capability>]
    # Or replace application with one ordinary user configuration:
    # user_configuration: <configuration-id>
    # bindings: [onedev, ssh-infra-admin] # optional; closed per-kind identities
    # secrets: {<alias>: <password-secret-id>} # optional; application or agent configuration
    target: <target-id>
    executor: <executor-id>
```

Exactly one of `application`, `configuration`, or `user_configuration` is
required. An application is a Wepwawet identifier matching the family and
manifest of a [declarative application package](application-packages.md). The
executor's OS and architecture select its `application-<os>-<arch>` variant.
Package metadata supplies CLI commands and optional desktop integration; the
deployment does not specify install paths or commands. An agent configuration
is a Wepwawet identifier and must request at least one unique capability. It may
request the closed `onedev` and `ssh-infra-admin` subject bindings. `ssh-infra-admin` is
explicit: the `infra-admin` capability does not imply an SSH credential. Unknown
bindings, host-application bindings, and repeated bindings are
rejected. Application installations cannot declare capabilities. An ordinary
user configuration is a Wepwawet identifier. It follows the `config-<id>`
repository-build stream and cannot declare capabilities, bindings, or a
release. See [User configurations](user-configurations.md).

An application may name a release declared with `group: true`. Its client then
follows the exact source repository and commit proven by every currently
accepted member of that release, rather than the generic artifact stream head.
Missing provenance, release skew, or a missing client artifact from that source
fails closed. Agent and ordinary user configurations cannot name a release.

An application or agent configuration may bind `secrets`: a map from a local
alias to a `supplied` password declared in the same document, or to an imported
password another deployment exports. Aliases follow
secret-identifier rules. An import that resolves to any other type is refused
at submission, because a credential directory holds scalar values only. The
executor of that installation, and no other, receives exactly the bound aliases
under its own credential directory; an agent installation also gets a stable
alias to it. See [installation secrets](targets-executors-and-installations.md#installation-secrets).
Ordinary user configurations cannot bind secrets.

An application may opt into `restart_on_update: true`. This policy is supported
for Linux and macOS user executors and applies when a later application update is
selected. Its verified package manifest must provide a restart executable; a
missing hook fails that selection with an actionable error. The hook receives
`status` (read-only: exit 0 running, 3 closed) or `restart` (graceful,
idempotent). It runs from the selected immutable revision directory with a
shared 30-second deadline and discarded output. Wepwawet provides no generic
quit fallback or application-specific behavior: the package owns graceful
lifecycle. Changing the policy alone does not queue work or restart an already
running application, and unchanged or closed applications are not bounced.
Agent and ordinary user configurations cannot declare it.

The document chooses application, agent configuration, or ordinary user
configuration and its target/executor placement. It never carries artifact
version, digest, operating-system variant, installation path, or process
command. Wepwawet derives those from the enrolled executor and either the
immutable artifact stream or the named accepted release.
Placement and typed installation identity become immutable while the
installation identity exists. Each application has one owner per executor.
Retire an application, purge its material, then remove its declaration before
reusing that ownership.

## Unsupported fields and safe authoring

Strict `x-wepwawet` decoding means a typo is an error. It also means fields from
plans or older design notes—such as `export.protected` or backup `move`—are
rejected by the current build. Do not add an ignored placeholder to make a
future manifest look complete.

When authoring a change:

1. start from a parser-validated example or the current accepted document;
2. edit only the capability being changed;
3. run repository CI preflight on the exact proposed commit;
4. read all returned validation errors before revising the document;
5. remember that a passing preflight does not reserve state or activate a unit.

Exact API requests and CLI flags remain in `wepwawet --help` and the
[repository delivery reference](repositories-revisions-and-delivery.md).
