# Routes, publications, and service grants

Wepwawet exposes application traffic through three different mechanisms:

| Mechanism | Endpoint protocols | Data path | Exposure |
|---|---|---|---|
| route | `http`, `h2c` | target Caddy to a stable unit-local loopback port | private or public |
| publication | `tcp`, `udp` | direct Compose bind on the target's selected mesh or public addresses | private or public |
| service grant | `http`, `h2c`, `tcp` | authenticated per-grant proxies and isolated Docker networks | target-local or fleet |

They do not substitute for one another. A route is hostname-based HTTP
ingress, a publication is an unauthenticated raw public listener, and a service
grant is one workload's private authority to reach one exported endpoint.

Read the [deployment contract](deployment-contract.md) for exact declaration
grammar and [unit lifecycle](unit-lifecycle.md) for activation ordering and
live-state semantics.

## Endpoints are the source of listener facts

A service endpoint declares protocol and container port once under
`x-wepwawet.services`. Routes, publications, and exported service endpoints
refer to it by `service.endpoint`; they do not repeat its port.

The protocol closes the available surfaces:

- `http` and `h2c` may be bound by routes and exported through service grants;
- `tcp` may be bound by a publication and exported through a service grant;
- `udp` may be bound by a publication, but the current workload service-grant
  proxy does not implement UDP;
- an endpoint cannot be both routed or published twice.

`h2c` means cleartext HTTP/2 between Wepwawet's HTTP proxy and the application
endpoint. It is not TLS and is never a raw publication protocol.

## HTTP routes

A route gives one HTTP/H2C endpoint a canonical hostname, exposure, and
optional path prefix. Public routes may add aliases, including a [public
wildcard](#public-wildcards). A private exact host may
add its deliberately constrained single-label wildcard sibling; that shape
requires `tls: public`. A route may override its availability probe with
`monitor` and may opt into `analytics: umami`.

Several routes in one unit may share a hostname when their non-empty paths are
distinct and one pathless route receives every unmatched request. A prefix is
matched but not stripped. Every binding of that canonical host must use the
same exposure, TLS policy, and alias set. Aliases add names for the same site;
they do not define redirects or middleware.

### Target compilation

Compose activation gives every routed endpoint a stable TCP port from the target's
loopback pool and writes a Compose override that binds:

```text
127.0.0.1:<allocated> -> <container endpoint port>
```

The allocation identity is deployment, unit, service, and endpoint. It is
reused across activations and, when the local allocation journal is incomplete,
recovered from a correctly owned running container. Retirement retains these
reservations; purge releases all reservations of that unit. Pool exhaustion is
therefore a lifecycle problem, not a reason to edit application ports.

After the entire Compose graph passes readiness, Wepwawet writes one Caddy site
fragment per canonical hostname and reloads Caddy. Path-scoped bindings for the
same host become ordered handlers in that fragment. A route is not published
merely because its application container started. A reload keeps open WebSockets
and other streams on every route for up to 24 hours. They end sooner when their
own upstream stops.

A routed user host application instead declares one stable port from the
separate `13000–13999` range. Its service receives only the
loopback endpoint address and must pass its declared HTTP healthcheck there
before the system target writes the same Caddy fragment. Caddy's ordinary
`reverse_proxy` handling preserves the original Host header and WebSocket
upgrade; the host application receives no arbitrary host bind address.

On Linux the executor and the system target check the host's TCP socket
tables before probing the endpoint. The declared port must listen on
`127.0.0.1` and have no wildcard or non-loopback listener, including IPv6.
A failed check blocks activation or publication. After activation it reports
degraded health on the next observation.

The service itself is confined to loopback. The platform installs a root-owned
systemd template, `wepwawet-host-application-<account>@.service`, and activation
fails when it is missing or lacks its filter. The filter drops every packet
that does not travel between loopback addresses, on every port and for every
child process, so the application can neither accept a connection from another
address nor connect out. It can still reach other services on `127.0.0.1`. The
template also hides container engines and the account's service manager, which
would start processes outside the filter. A host application therefore cannot
start containers through them.

The application still runs as the executor's own account and can write that
account's files. The filter contains a mistaken or compromised listener. It is
not a sandbox against code that sets out to escape through that account.

While the executor currently reports the filter, the fleet view judges a host
application's exposure by its claims, as for Compose. Otherwise it stays
`unknown` unless a claim is public.

A target with any route needs `caddy`. A public route also needs
`public-ingress`, locally configured public bind addresses, and centrally
registered public IPv4 and IPv6 addresses for DNS finalization. A private route
needs a valid configured mesh address. The target binds only its explicit local
addresses, never a wildcard.

## Availability and route analytics

When a local availability provider is configured — Gatus (`WEPWAWET_GATUS_DIR`
and `WEPWAWET_GATUS_URL`), Khnum (`WEPWAWET_KHNUM_PROBE_LIST` and
`WEPWAWET_KHNUM_LOADED_LIST`), or both in parallel — every live canonical
route host and concrete alias receives an HTTPS GET probe. A wildcard is not a
probeable URL: a wildcard alias relies on the probe of its canonical route, and
a route with only a wildcard host has no probe. The default path is `/` and
the default accepted response range is 200–399; `monitor.path` and exact
`monitor.responses` replace those defaults. A live TCP publication receives a
connect probe. UDP publications do not receive a black-box probe.

The background reconciler derives probes from successful live activation
payloads, including activations created before monitoring existed. These payloads
remain authoritative for route/publication existence and destination. For a live
route binding with the same deployment, unit, endpoint, canonical host, path
prefix and probed hostname in the accepted revision, the reconciler uses that
revision's `monitor` settings immediately, without application activation.
Each host has one probe: one matching binding is sufficient, even if other live
path bindings were removed from the accepted revision. Removing `monitor`
restores the default path and responses. New, removed or
replaced bindings keep their live probes until activation; accepted aliases
cannot start or remove probes by themselves.

Accepted summaries created before this behavior was introduced contain no route
settings. Rerun the deployment repository’s CI revision-submission job for the
same accepted SHA (`POST /api/v1/revisions`) after upgrading to retain those
settings; this refreshes the summary without activating the application. Other
deployments keep their live payload’s probes and need no refresh to preserve
monitoring.

For Gatus, the reconciler declares probes in the single configuration fragment
it owns in that directory. Every endpoint carries the `Wepwawet` group and
names its owner with `~` wherever the owner has `/` or `.`, so
`route/app.example.test` appears as `route~app~example~test`: Gatus folds those
characters when it derives an endpoint key and refuses an entire configuration
whose keys repeat. The reconciler replaces the fragment atomically, and only
when the file drifts from desired state; the separate Gatus base configuration
and every endpoint declared outside the owned fragment stay untouched.
Generated endpoints are dashboard-only and do not select a notification
provider. Alerting must be enabled explicitly outside Wepwawet's derived probe
fragment; Wepwawet never reads or writes those credentials. Each pass reads the
fragment back and asks Gatus which endpoints it has loaded, allowing for the
reload a rewrite triggers. During that reload only, connection failures and
HTTP 5xx responses are retried every five seconds for up to 45 seconds within
the caller's deadline. A pass that finds an exact fragment Gatus is not serving
signals it once more, because Gatus compares modification times by whole second
and can miss a rewrite that lands inside the second of its last load.

For Khnum, the reconciler writes one owned version-1 JSON probe list atomically
to `WEPWAWET_KHNUM_PROBE_LIST` with runner name `WEPWAWET_KHNUM_RUNNER`
(default `wepwawet`) and a content-derived `revision`, only when the rendered
list changes. Each check carries its stable owner ID (`route/<host>` or
`publication/<host>:<port>`), target machine, unit, deployment, URL, compact
HTTP status ranges (omitted for TCP), and probe timings (`10s` timeout, `60s`
interval, `3m` validity). Each pass reads the written list back and confirms
the runner's `<db>.loaded.json` at `WEPWAWET_KHNUM_LOADED_LIST` for matching
runner, revision, and check definitions, waiting briefly after a rewrite for
the runner's two-second poll. Khnum facts are recorded under `khnum/<owner>`
and `backend/availability/khnum` so Khnum and Gatus can run side by side
without overwriting each other's status or problems.

Provider keys, desired presence, `ready` or `failed` state, bounded detail, and
reconciliation time appear in status and scoped views. A backend-wide or
per-probe failure becomes a durable problem and is retried; it never blocks
revision acceptance or unit activation, and a failure in one provider does not
prevent another configured provider from reconciling. With no availability
provider configured, Wepwawet performs no availability-provider reconciliation.

`analytics: umami` gives the route binding one retained Umami website identity.
Aliases share that website. The serving Compose service receives
`WEPWAWET_ANALYTICS_SCRIPT_URL` and `WEPWAWET_ANALYTICS_WEBSITE_ID`; the
application chooses whether and how to load the tracker. Wepwawet reconciles
creation and canonical-domain drift through the configured platform provider
without exposing its credential to the deployment.

Wepwawet creates new websites in the Umami team `Wepwawet`, owned by its
provider account, and moves that account's existing managed websites into the
same team without changing their IDs or history. Every instance administrator
is a team manager, so the team and its websites appear in normal navigation;
refresh the Umami login after the first membership update. Each reconciliation
repairs this membership and removes managed-team access from users who are no
longer instance administrators. The provider credential must therefore be an
Umami administrator. Team creation and membership failures use the existing
analytics problem/retry path. The team is provider-managed; do not add manual
members or rename it. Adopted websites owned by another account retain that
ownership.

A route that already has an Umami website from before Wepwawet managed it
keeps that history through the explicit `analytics adopt` operation. The
operator names the accepted deployment, unit and route plus the exact provider
website id; Wepwawet derives the service and canonical host from the accepted
route and refuses an absent website, a website serving another domain, a route
or identity that is already retained, and a mapping being purged. The adopted
mapping starts detached, so nothing reconciles it until the route declares
`analytics: umami`; that acceptance then reuses the adopted id instead of
allocating a new one. Automatic matching by domain and provider ids inside
deployment documents are deliberately absent.

Removing the declaration stops analytics materialization and reconciliation
but retains the mapping and Umami history. Permanent deletion is the explicit
`analytics purge` operation with the exact binding confirmation and
`--destroy-history`; inspect the current binary help for its exact flags.
Provider reconciliation runs independently from activation, so an activation
can succeed while analytics status still reports pending or failed. Repair the
provider prerequisite and let reconciliation converge; use purge only when the
retained website and history are intentionally being destroyed.

## Route exposure, DNS, and TLS

Private and public exposure select different address and certificate
boundaries:

| Route | Listener bind | DNS answer | Certificate owner |
|---|---|---|---|
| private, default TLS | target mesh address | registered private target address | Wepwawet private route issuer |
| private, `tls: public` | target mesh address | registered private target address | Caddy automatic HTTPS using the configured public issuer |
| public | target daemon's configured public bind addresses | centrally registered public IPv4 and IPv6 | Caddy automatic HTTPS |

With `WEPWAWET_DNS_TERRAFORM`, all route records are published through
Cloudflare. A private route deliberately
publishes the target's Tailnet address as an unproxied A record; the visible
hostname and address metadata do not make the listener reachable outside the
Tailnet. Wepwawet never writes private routes into a resolver-specific rewrite
API.

The target creates private-route keys locally and requests only the exact
authorized hostname through its authenticated machine channel. Private leaves
are reconsidered near expiry without requiring unit activation. A private
route using `tls: public` deliberately removes an old private keypair from the
site and lets Caddy own public certificate issuance and renewal.

DNS is not authored by the target. After target runtime readiness, the control
plane validates all candidate records, claims the route names, reconciles listener
and publication readback, and applies the complete stored DNS set through its
configured adapter. With `WEPWAWET_DNS=external` there is no provider: the server
checks and claims the same records, logs the names and addresses that have to
resolve, and leaves creating them to the operator. Public routes still wait until
their name resolves to the target. The environment repository owns concrete zones, addresses,
provider configuration, and operational DNS runbooks; this reference does not.

The target daemon's bind values and the control plane's `target address`/`target
ingress` records are configured separately. Public binds may be private addresses
behind forwarding; they need not equal public DNS addresses. Their owning
environment configuration must provide the forwarding between registered ingress
and actual listeners. Publication readback shows the addresses the target bound.

### Public wildcards

One public route can serve every name one label beneath a wildcard:

```yaml
routes:
  portal.http:
    host: app.example.com
    aliases: ["*.link.example.org"]
    exposure: public
```

The endpoint is bound once; the application separates the names by the `Host`
header, which Caddy passes unchanged. Wepwawet writes one wildcard A and AAAA
record into the longest matching zone in `WEPWAWET_DNS_PUBLIC_ZONES`, separately
for each name, so the central DNS credential must cover both zones.

Caddy requests one certificate for the wildcard itself. That requires a DNS-01
issuer in the target's global Caddy configuration (`acme_dns`) whose credential
covers the wildcard's zone; without one, issuance fails. The generated site never
enables on-demand TLS, so individual names do not reach certificate transparency
logs.

The generated site has no access log. Caddy's error log still records the
request host and path when the upstream fails, for example with a 502 while the
application restarts. Where the names are secret, the target's global Caddy
configuration must exclude or redact those entries.

## TCP and UDP publications

A publication maps the endpoint's own port directly on addresses selected by
its exposure:

```text
private: <mesh address>:<endpoint port> -> <container endpoint port>
public:  <public address>:<endpoint port> -> <container endpoint port>
```

For public exposure, every configured public bind receives the mapping:

```text
<public IPv4>:<endpoint port> -> <container endpoint port>
[<public IPv6>]:<endpoint port> -> <container endpoint port>
```

There is no dynamic host port and no Caddy hop. A private publication needs
`private-ingress`; a public publication needs `public-ingress`; neither needs
`caddy`. Private DNS receives the centrally registered mesh address, while
public DNS receives the registered public IPv4 and IPv6. Wepwawet does not
terminate TLS or add application identity on a raw TCP/UDP publication. Any
application-layer encryption and authentication belongs to the published
service.

The listener identity is target, protocol, and port. TCP and UDP on the same
number are different identities; two units cannot hold the same identity on
one target. Wepwawet reserves host administration and platform listener ports,
including TCP 22, TCP 80, TCP/UDP 443, TCP 9443, and TCP 9444.

Revision acceptance claims desired publication listeners centrally. Before
Compose starts, the target probes every selected address unless its own
existing project already owns the exact bind. A socket held by an unmanaged
process is refused rather than taken over.

Direct publication mappings are installed as part of Compose `up`, before the
whole graph finishes readiness. The socket can therefore exist, or even answer,
while activation is still running or later fails readiness. Wepwawet records a
publication as live only after target success and central finalization. Do not
use an answering port as a substitute for operation and live status.

## Readiness and finalization

The traffic boundary completes in stages:

```text
target prerequisites
  -> Compose mappings and graph readiness
  -> Caddy route publication
  -> journaled target runtime receipt
  -> central ownership, publication readback, and DNS apply
  -> bounded public-route DNS and trusted TLS observation, when applicable
  -> operation succeeded and unit live
```

Routes are installed after graph readiness. Publications can bind during
Compose startup, but activation does not succeed until the same graph readiness
rules pass. Service grants add their own proxy health checks before the
participant reports success.

If central DNS finalization fails after runtime readiness, the target's journaled
result is redelivered and finalization retries without repeating target work.
The route or publication may already be serving while the operation remains
non-terminal and live SHA has not advanced. Repair the DNS/provider failure and
let the same result finalize; do not queue another unit mutation into its busy
lane.

For `unit.activate` and `host-route.activate` with public HTTP routes, `/results`
returns HTTP 202 after successful central finalization. Its instruction contains
only the queued public routes' canonical names and aliases and the target's
centrally registered public IPv4/IPv6. The operation remains running until the
target reports a terminal `public_tls` outcome in its original activation receipt.
Private-only routes and raw TCP/UDP publications use the ordinary final ACK.
An authenticated, validated TLS receipt resumes or completes without repeating
central preparation. Losing the initial 202 leaves no such receipt, so the same
runtime result repeats idempotent preparation. `/results` waits up to six minutes
for the server's existing five-minute finalization budget; other machine requests
retain their ordinary timeout. Pending TLS reports are additionally bounded by
their persisted recovery deadline.

The target starts one durable two-minute budget on that first instruction. It
checks that every name's A and AAAA answers match registered public ingress,
then probes every configured local public bind with SNI and a trusted certificate
for each name. A wildcard is observed through the fixed name `wepwawet-probe`
beneath it, which the application should not hand out. This avoids requiring the target to hairpin through forwarding to
its own public address. These observations prove DNS identity and local TLS
readiness; they do not prove external forwarding, firewall access or end-to-end
application availability.

If DNS matches but TLS is not ready, the target records one reload intent before
requesting Caddy's forced graceful configuration reload. This interrupts early
ACME NXDOMAIN/fallback backoff without restarting Caddy or the owner application.
Already-ready TLS skips the reload. Cancellation and redelivery retain the
original deadline and reload intent, resume only observation, and never repeat
Compose. A crash between the intent write and reload can lose that one attempt;
observation still ends within the original budget. Exhaustion reports
`failed`, `public-tls-recovery`, and `deadline-exceeded` instead of advancing live
SHA. A terminal receipt and ACK replay stay unchanged.
If TLS metadata makes the receipt exceed the existing `/results` envelope limit,
the target freezes a failed outcome before compact transport, retaining the full
receipt locally so subsequent ACK retries cannot change the stored result.

Hostname ownership is also claimed during this finalization, not during
document validation. A hostname another live deployment already owns can
therefore fail after the target has published it. The current build exposes no
operation-cancel command: release the legitimate prior owner so the same
finalization can proceed, or treat an activation whose payload must never own
that name as an administrative/code repair. Do not work around the conflict by
editing DNS or target state independently.

If target activation fails before central preparation, central finalization never
runs. A public TLS failure happens after preparation, so its ownership, DNS and
publication effects remain applied. In either case some runtime changes may
already exist, and the previous live SHA is cleared. Apply the forward-repair
procedure from the unit lifecycle and repeat activation after fixing the first
failed boundary.

## Withdrawal and ownership

When a new activation drops a route, the target removes its owned Caddy
fragment and reloads Caddy before releasing the loopback allocation. A failed
reload leaves the allocation held, so a surviving fragment cannot point to a
port reassigned to another endpoint.

Target-side withdrawal happens before the new graph is activated. Central host
and listener ownership is released only when the successful target result is
finalized. This intentionally prefers a temporarily stale central claim over
allowing another unit to take a name or port that may still be served.

Publication hostname withdrawal is read from the unit's target-local record;
Compose reconciliation owns the actual direct bind. The result can release
only names this target owns and cannot release a name the new bundle still
publishes.

Unit retirement stops and removes its Compose project, withdraws owned Caddy
and grant data planes, then finalizes central hostname, DNS, listener, and live
publication removal. Repeating retirement is the supported repair for partial
cleanup. Purge later releases retained loopback allocations; it is not needed
to release successfully retired publication listeners.

## Service endpoint exports and imports

A service grant begins with an exported `service_endpoint` and a consumer
import bound by one service. The producer declares endpoint, locality, and the
maximum HTTP capability vocabulary. The consumer requests a subset on its
binding. It never chooses a provider target, proxy address, listener port,
certificate, or grant ID.

Wepwawet resolves one durable grant identity for the concrete producer export
and consumer deployment, unit, service, and alias. The current grant ID has the
form `sg-<random identity>`. Consumer binding parts receive a derived egress
hostname and the producer endpoint port; application configuration never sees
the fleet transport address or a private key.

HTTP/H2C ingress verifies the exact client workload certificate and overwrites
these request headers before proxying:

- `X-Wepwawet-Caller`: consumer deployment/unit/service;
- `X-Wepwawet-Grant`: durable grant ID;
- `X-Wepwawet-Capabilities`: sorted consumer-requested subset.

TCP grants provide the same per-grant mTLS identity at the transport boundary
but do not support HTTP capability headers, so TCP bindings cannot request a
capability list.

### Workload certificate identity

Grant private keys are generated and retained on the target side that uses
them. Central authorizes only the exact target and side to obtain a leaf:

```text
spiffe://wepwawet.example.net/grant/<grant-id>/client
spiffe://wepwawet.example.net/grant/<grant-id>/server
<grant-id>.grant.wepwawet.internal     server DNS SAN
```

The consumer egress verifies both server identities; provider ingress admits
only the exact client URI. Leaves are renewed locally before expiry and the
affected proxy is reloaded without a product activation. Each renewal pass
attempts every grant the target holds: one grant's failure is logged without
leaving the others to expire. A reload that fails after its leaf was written
stays pending and is retried by the following passes. Central status is the
last applied serial/expiry readback, so a later background renewal may not be
visible there until another activation reports it.

## Target-local service grants

`locality: target` requires producer and consumer units on the same target.
Provider resolution chooses the only active producer unit there, or the active
producer whose unit name matches the consumer unit when several exist. It
refuses ambiguity rather than guessing.

Wepwawet creates per-grant internal Docker networks and both proxy sides on
that target. The producer service and only the bound consumer service join
their respective isolated networks. No host listener or target address is used
for the data path.

This is ordinary unit work, not a fleet run. A provider container must be
available for attachment when the grant is reconciled. A missing provider,
proxy health failure, certificate failure, or network ownership conflict fails
activation visibly and is repaired by correcting the prerequisite and
reactivating the affected unit.

## Fleet service grants

`locality: fleet` requires exactly one active provider unit across the producer
deployment. The provider and consumer may live on different targets.

Wepwawet allocates one stable TCP listener from the provider target's registered
M2M range and binds it only on that target's registered mesh address. This
listener is transport for the per-grant mTLS tunnel, not the producer's
application port. It participates in the same target/protocol/port ownership
table as public listeners, so collisions and range exhaustion fail before
unsafe reuse.

Activating a consumer with a fleet grant creates one durable ordered run:

```text
provider activation(s) -> consumer activation
```

Only the first provider is initially queued. Provider activation prepares the
server side, attaches the producer, and proves proxy health. Each success queues
the next participant. Consumer activation creates its client side and performs
an end-to-end transport probe before it can succeed. A failed participant stops
the run without rolling successful providers back; use the retry semantics in
[Unit lifecycle](unit-lifecycle.md#ordinary-and-fleet-activation).

While a fleet run is activating, a new desired revision that could invalidate
its compiled grant snapshot is refused.

## Proxy recovery

Each target uses the latest successful activation receipt and the matching
local project to identify applied grants. About once a
minute, between central steps, the target daemon inspects them and starts any
that Docker left stopped or removed, as can happen after a host reboot. It
runs Compose with `--no-recreate` inside the grant's own project. Provider
and consumer containers keep running. A proxy that Docker
is already restarting, and a grant whose revocation has started, are left
alone.

Recovery needs no central connection. A proxy that still does not run is
reported as a [problem](problems.md) until it does.

## Updating proxy images

Wepwawet owns the built-in Envoy and Ghostunnel pins in its target runtime.
Copy the selected stable upstream image to `git.example.com/nostreka/wepwawet`
before changing its pin, preserve the upstream platform manifests, and verify
the destination digest. Release the digest-pinned change through Wepwawet's
ordinary pull-request, main build and infrastructure promotion path.

A binary release alone leaves existing proxies running. Activate each affected
consumer unit through Wepwawet to reconcile its grants; fleet grants also
activate their providers in order. This is ordinary unit activation and carries
the unit's full activation impact and freeze rules. Confirm the new proxy image
on every affected target, grant health and an end-to-end request before calling
the update live.

## Service-grant readback

Deployment status reports active and retiring grants involving that deployment:

- durable grant ID and whether it is still desired;
- consumer caller and producer export identities;
- protocol, locality, provider and consumer targets;
- requested capabilities;
- fleet listener target and port, when allocated;
- desired and applied ingress/egress generations;
- provider and consumer proxy health;
- last recorded client/server certificate expiry.

Proxy health is reported for each side separately. Its owning target observes
the proxy container with every heartbeat, so the value is one of:

| Health | Meaning |
| --- | --- |
| `running` | The target observed the proxy running within two minutes. |
| `exited`, `absent`, `restarting`, or another container state | The target observed the proxy in that state; the granted data path is down. |
| `stale` | The side's target has reported no observation within two minutes. The last recorded state proves nothing. |
| `pending` | The grant's desired generations are not applied yet. |
| `withdrawn` | The grant is no longer desired. |

Application readiness does not cover grant proxies: a consumer can stay healthy
while its granted data path is down. `wepwawet problems` therefore reports a
live grant whose side is not running as `service_grant_proxy_not_running`, and
one whose side is stale as `service_grant_proxy_stale`. Both appear under the
consumer deployment and name the side and its target. Scoped status carries the
same per-side values as `ingress_status` and `egress_status`, with
`ingress_observed_at` and `egress_observed_at`.

Read generations side by side. `desired=true` with an applied generation behind
desired, pending health, or an unfinished fleet participant is not a live grant.
Certificate serials and expiry are readback metadata, never credentials.

Fleet status also reports the parent run and ordered provider/consumer
participants with their individual operation identities and states. Diagnose
the first participant that did not succeed; later participants are expected to
remain pending.

## Revocation and retirement

Removing a consumer binding or retiring the relevant resource records the grant
as no longer desired; it does not silently erase historical identity. Target
reconciliation stops provider ingress first, removes proxy containers and
networks, and then removes retained grant material.

For a target-local grant, this cleanup occurs through ordinary activation or
retirement on the shared target. For a fleet grant, provider activations apply
revocation before consumer activation or retirement. The M2M listener remains
claimed until every provider-side participant has stopped accepting that grant,
then it is released before the consumer participant runs.

Provider retirement is refused while a fleet grant is still desired. Correct
the producer or consumer declarations and complete their ordered transitions;
do not free a listener or delete grant material manually.

Partial revocation remains forward-retryable. A revocation marks the grant's
retained material before it stops anything, so proxy recovery and leaf renewal
never revive a grant that is only half removed. Earlier provider changes are not
rolled back, and central readback may show different applied generations while
the run is incomplete. Repair the failed participant and repeat the explicit
consumer lifecycle operation. Environment routing, firewall, mesh ACL, address,
and DNS procedures remain in the repositories that own those facts.
