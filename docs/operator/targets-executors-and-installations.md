# Targets, executors, and installations

Wepwawet separates machine authority from user authority. A target is one
logical machine and its system execution lane. A user executor is a separately
enrolled execution boundary beneath that target, with its own certificate,
capabilities, state directory, journal, and operation lane.

Application, agent, and ordinary user-configuration installations and user
host-application units run only through user executors. Installations select
verified material; a host-application unit also owns one loopback-only service.
Neither gives that subject the target's system authority.

Read the [operating model](model.md) for desired, operation, live, and observed
state, and the [deployment contract](deployment-contract.md) for installation
declaration grammar.

## Execution boundaries

| Boundary | Stable identity | Authority | Current capabilities |
|---|---|---|---|
| target system executor | target ID | machine-level operations and provider adapters approved for that target | operator-defined strings such as `compose`, `caddy`, `private-ingress`, `public-ingress`, `backup`, or `artifact-store` |
| user executor | target ID plus executor ID | package and configuration materialization inside its OS subject | only `host-application`, `agent-installation`, and `user-configuration` |

A target may intentionally have no system capabilities. This is the normal
shape for a workstation that only hosts separately enrolled user executors.
Target capabilities and executor capabilities are independent; granting a
capability to one never grants it to the other.

The current `target grant` and `executor grant` commands are additive and
idempotent. No general capability-revoke command is exposed. Review a grant as
an authority expansion before applying it; do not use an unrelated capability
as a temporary workaround.

## Identity and enrollment

Clean platform-owned Ubuntu hosts use `prepared-ubuntu` adapter contract 2 and
are enrolled by `platform apply`; do not pre-create their target or run the
manual token transfer below. The apply verifies the declared administrative
SSH recovery lane, installs the pinned target runtime, and then switches to the
target's outbound mTLS lane. Repeating the same revision resumes the durable
platform operation and the same logical target.

The commands below remain the path for contract-1 adopted targets and separate
user executors.

Create records authority before enrolling software:

1. create the target with its approved system capabilities;
2. for each user boundary, create an executor beneath that target with its
   exact kind, OS subject, and approved user capabilities;
3. issue a one-use enrollment token to a mode-`0600` file;
4. transfer that file through the environment's approved bootstrap path;
5. run the matching enroll command on the boundary itself;
6. start the target or executor daemon from its owning service definition;
7. confirm certificate metadata and a fresh heartbeat in status.

This is a capability reference, not a machine-bootstrap runbook. Use
`wepwawet --help` for the installed build's exact flags and the environment
repository for paths, services, and host-specific facts.

### Enrollment-token boundary

An enrollment token:

- is bound to the exact target and, for an executor, exact executor ID;
- expires after one hour in the current build;
- is written to the requested file and never printed to standard output;
- stores only a verifier centrally;
- can be consumed once.

The private key and CSR originate on the enrolling boundary. The consumed
grant, not a caller-supplied identity, decides which certificate URI may be
signed. A token for a user executor therefore cannot enroll as its target.

Enrollment may consume the token before a later signing or local-write failure.
Do not expect the same token to be reusable. Inspect the recorded enrollment
and local certificate files, then issue a new exact-boundary token if the
boundary was not successfully enrolled.

### Exact mTLS roles

The certificate URI is the authenticated identity:

```text
spiffe://wepwawet.example.net/target/<target>
spiffe://wepwawet.example.net/target/<target>/executor/<executor>
```

Common name and request parameters are ignored for caller identity. The
machine API accepts only the exact verified URI and a registered corresponding
record. A user-executor URI can poll and report only its own lane and use the
separately enrolled executor surface. Machine-authority endpoints require the
bare target URI and reject a user executor.

Certificate renewal happens over an already authenticated connection. The
daemon generates a new private key locally, requests the same exact URI,
atomically replaces the local pair only after validating it, and hot-loads the
new certificate for later handshakes. Failed renewal leaves the prior pair in
place. The current defaults reconsider certificates every six hours and renew
inside a seven-day remaining-lifetime window; those timings can be configured
and are implementation facts rather than environment policy.

## Target metadata

Target placement alone does not define how traffic reaches the machine.
Operator-owned target metadata is registered separately from deployment
documents:

- `target address` records the private Tailnet address used by private routing,
  private publications, and related target-local services;
- `target ingress` records both public IPv4 and IPv6 addresses and requires the
  target to hold `public-ingress`;
- `target m2m-range` reserves an inclusive port range from `1024` through
  `65535` for fleet service-grant listeners.

Deployment authors do not choose M2M ports from that range. Wepwawet allocates
and owns them. Public ingress requires valid addresses of both families. The
current private-address setter only rejects an empty value; downstream target
components still reject wildcard, loopback, non-mesh, or otherwise unusable
bind addresses. Record the actual Tailnet address rather than relying on that
minimal setter validation.

Target daemons also report authenticated, value-free host facts such as OS,
architecture, provider readiness, and backup destination identities. These are
observations, not permission to add a capability or change operator-owned
addresses.

## Durable operation lanes

Every target system executor and every user executor has a separate durable
lane:

```text
target A / system          queued -> running -> terminal
target A / executor alice  queued -> running -> terminal
target A / executor bob    queued -> running -> terminal
```

Ordinary queue admission refuses new work while that lane already has a queued
or running mutation. A daemon still claims and executes only one step from its
exact lane at a time. Work in another lane on the same machine does not block
it. Loss of connectivity leaves work durable, and the same running step is
returned again when the boundary reconnects. Ordered fleet operations may
already have centrally planned follow-up work; their participant order remains
the authority for what becomes runnable next.

Before executing, each daemon records operation and step identity in its local
SQLite journal. It stores the terminal result before acknowledging the control
plane. Redelivery of that operation and step replays the stored result instead
of repeating the mutation. A different boundary cannot claim or complete the
step because target and executor identity are part of both predicates, and that
ownership is proven before a reported result reaches any central effect. A stale
or copied operation identity — from a cloned machine or a duplicated state
directory — therefore changes no shared state, DNS record, publication, or
authority material; it is refused as not belonging to that target.

Operation results are bounded JSON and must remain value-free. If a target
result would exceed the machine API limit, the daemon replaces it with a small
failed result that reports truncation metadata. Capability-specific results may
have stricter validation; backup results, for example, are strict-parsed and
canonicalized before persistence. Status reports operation identity and state,
not a secret-bearing transcript. Treat any credential in a payload, result, or
log as a security defect.

## Target and executor status

Use the focused status commands to answer boundary questions:

- `target status` reports approved capabilities, private and public addresses,
  M2M range, OS and architecture, enrollment and certificate metadata, a
  five-minute connected verdict with exact last-seen time, and the latest
  system-lane operation;
- `executor status` reports target/executor identity, kind, OS subject,
  capabilities, observed OS and architecture, certificate expiry, and
  last-seen time;
- global `status` keeps target and executor certificate facts visible beside
  deployment state.

`connected=no` is not proof that queued work was lost. Read `last_seen`, the
certificate expiry, daemon logs, and lane state separately. Conversely,
`connected=yes` proves a recent authenticated contact, not that every declared
capability or installed application is healthy.

Target health excludes a retained unit when its last successful journaled
lifecycle operation was retirement. Failed or pending activation does not undo
that retirement; a later successful activation restores normal health checks.
Retained bundles and port reservations stay available for recovery and purge.

User executors send fresh observations on their own thirty-second cadence,
including during a long artifact download or installation. Each sample spends
at most twenty seconds observing and keeps ten seconds for its delivery, and
stops with the daemon. One process scan per sample serves every application
package and host service. An incomplete scan leaves process state unknown.
An interrupted health check leaves the previous report to expire. Operations,
retention and credential renewal remain serialized in the executor's mutation
lane. To keep silent connections from blocking that work, the executor
abandons a TLS handshake after ten seconds and any
control-plane request, including the twenty-five-second long poll, unanswered
after one minute, then retries on a fresh connection. Only an artifact body
keeps the thirty-minute download budget. Observation delivery and terminal step results are ordered so an older sample
cannot overwrite the completed selection. A result may wait for one sample;
its own response wait is also limited to thirty seconds.

## Installation declaration and placement

The deployment contract declares exactly one installation kind:

- an `application` identifier matching its package family; or
- an agent `configuration` with its requested agent capabilities and optional
  closed subject bindings; or
- a `user_configuration` identifier matching an ordinary configuration stream.

Only typed installations that explicitly allow bindings may request them; the
contract rejects a credential identity meant for another consumer.

It also names target, executor, and lifecycle state. It does not declare a
version, registry family, platform variant, filesystem root, or launch command.
Wepwawet derives the platform from the enrolled executor. Application launchers
come from the verified package manifest.
An application may additionally name a grouped release in the same deployment.
That couples its source commit to accepted server desired state without putting
a version or digest in the installation declaration.

Placement and typed installation identity are immutable while an installation
identity exists. One application or ordinary user configuration can have only
one installation on an executor, including retired declarations awaiting
removal. The executor must exist, must report its architecture, and must hold
`host-application`, `agent-installation`, or `user-configuration` as appropriate.

## Revision selection and reconciliation

For an active installation, Wepwawet resolves desired material rather than
accepting an operator-selected version:

1. executor kind chooses the user surface; application variants additionally
   use observed architecture;
2. the typed family and variant select the current registry head: applications
   use their ID and `application-<os>-<arch>`, agents use `agent-<id>`, and
   ordinary configuration uses `config-<id>` with `user-linux` or `user-macos`;
   a named application release instead selects its accepted source commit;
3. every installation requires repository-build provenance and an exact source
   commit; agent configurations also require the current binding digest;
4. Wepwawet records the resolved identity as desired and queues an operation
   when desired and live differ.

Resolution fails closed for an unsupported platform, missing artifact or
executor observation, missing capability, invalid provenance, or an unresolved
release. It does not fall back to another platform or to imported binaries.

Reconciliation is best effort after:

- deployment revision acceptance;
- publication of a new matching artifact;
- reconciliation of a product report with accepted release provenance;
- executor heartbeat;
- completion of an executor operation.

One executor lane serializes all installations on that boundary. A pass may
therefore queue one selection and report the remaining ones as already having
selection work in flight. Completion triggers another reconciliation against
the then-current stream heads, so an executor returning after downtime moves
straight toward current desired state instead of replaying every intermediate
version.

## What activation changes

All three installation kinds fetch
artifact bytes through the executor's mTLS connection. The executor may read
only the exact desired, live, or currently queued artifacts referenced by its
own installations. It receives no generic registry credential.

Application selection validates the package manifest and SHA-256 digest,
materializes a revision under `~/.local/libexec/<application>/releases/<version>`,
and atomically points `current` at that revision directory. The package names
its CLI commands and optional Linux AppImage or macOS `.app` launcher. See
[Application packages](application-packages.md) for the format and publishing
workflow. Adding an application requires no product-specific Wepwawet code.

Selection checks launcher ownership before replacing anything. It preserves
the selected revision, a previous revision, and revisions observed running.
It never replaces the bytes of an executing revision.

For an agent configuration, the adapter additionally validates the closed
bundle manifest, source commit, surface, requested capabilities, file modes,
managed paths, content digests, and binding digest. On update it removes
retired home links only when they still point exactly to the source recorded
for that path in the active revision. An `absent` entry alone does not establish
ownership. A replacement file or foreign link blocks activation and stays
untouched. The adapter removes retired directory links before preparing new
file links beneath them or letting Codex install a native plugin directory
at the same path. It keeps the old selector until the links are ready,
so an interrupted update can retry against the same ownership record, then
switches revisions with an atomic rename.

For an ordinary user configuration, the executor validates the manifest,
source commit, platform variant, every mapped file or directory, modes and
content digests. Stable home paths link through one atomic active selector.
Initial unmanaged targets are refused. Once recorded as owned, missing or
modified bytes and links are observed as drift and repaired from the exact
artifact without signaling a process.

Installations remain file-only selection by default. A Linux or macOS application may
opt into `restart_on_update: true`, which applies only when a later application
update is selected; changing that policy alone does not restart an existing
application. The optional restart executable belongs to verified application
package metadata and is required when this policy is enabled; a deployment can
only select the policy and never supplies a shell command. Wepwawet invokes the
hook with `status` (read-only: exit 0 running, 3 closed) or `restart`
(graceful, idempotent) from the selected immutable revision directory, allows
30 seconds total, and discards its output. It has no generic quit fallback or
application-specific behavior. A missing hook is a selection failure. Agent
and ordinary user-configuration selection never starts, stops, restarts,
reloads, or signals a host application process. A
`host_applications` unit is the separate process-owning contract. For that
unit the Linux user executor runs an instance of the platform's loopback-only
systemd template, activates and replaces the exact executable, probes its
declared loopback endpoint, reports current health, retires the service, and
removes retained material on purge. Superseded revisions are collected together
with the Podman images only they
pin; see [host application image pins](unit-lifecycle.md#host-application-revisions-and-image-pins).

## Subject credential bindings

An active agent installation may declare `bindings: [onedev]`. Wepwawet
resolves every active declaration on the same target/executor to one shared
credential owned by the OneDev account approved for that executor:

```sh
wepwawet executor onedev-account --target <target> --id <executor> --account <login>
```

There is no default account. Without an approval nothing is issued, and
`subject-binding status` reports `problem=no-approved-onedev-account`. Replacing
an approved account needs `--replace <current login>`; the next reconciliation
then rotates to the new account. A replacement is refused until the executor
confirms its current credential. `--withdraw <current login>` works at any time
and revokes the credential while the installation stays declared; another
account can be approved once that revocation is done. The command changes only
Wepwawet's approval, never an account or role in OneDev. The security boundary is the enrolled executor, not an agent bundle revision:
changing or rotating the credential does not change the agent artifact binding
digest.

An agent installation may separately declare `ssh-infra-admin`. Wepwawet
queues one credential operation for its exact target/executor boundary. The
executor creates and retains an Ed25519 private key locally, sends only the
public key over its authenticated mTLS lane, and receives a user certificate
from the dedicated OpenBao `ssh-agent-signer/nostreka-infra-admin` role. The
certificate is valid for at most 24 hours, names only the
`nostreka-infra-admin` principal, permits PTY and port forwarding, and omits
agent and X11 forwarding. Its audit key ID is `<executor>@<target>`.

For hosts explicitly marked `authentication: dedicated-key`, the same binding
also manages separate executor-local device keys. See [fleet SSH policy](ssh-policy.md#appliances-with-dedicated-keys)
for bootstrap, replacement and remote revocation boundaries.

The selected files are local to the executor:

```text
~/.config/wepwawet/bindings/ssh-infra-admin/id_ed25519
~/.config/wepwawet/bindings/ssh-infra-admin/current/id_ed25519-cert.pub
~/.config/wepwawet/bindings/ssh-infra-admin/current/agent-ca.pub
~/.config/wepwawet/bindings/ssh-infra-admin/current/ssh_config
```

The credential fragment is rendered from the selected fleet SSH policy and
adds only local identity and certificate paths. Renewal starts during the final
six hours and is reconsidered every thirty minutes, so a failed signing attempt
still has retries before the certificate expires. The current certificate stays
usable until it actually expires: a due renewal alone does not withhold it from
activation. A failed signing attempt leaves all selected files untouched;
retirement stops signing authorization and queues removal of the owned local
directory.

A deployment may also request `ssh-personal`, which connects one person's own
accounts across their devices with the same key, renewal and retirement
lifecycle. Its certificate permits only a PTY and names one person on one
executor. See [personal access](ssh-policy.md#personal-access-between-a-persons-own-devices).

The controller reads each account's issuer credential from
`wepwawet/forge/onedev-subject-issuers/<login>` in OpenBao. Its `username` must
equal the approved account, and OneDev must report that same account for its
token. This credential is separate from Wepwawet's repository-management
account because OneDev permits a user to manage its own access tokens without
granting that authority to another service account.

Every credential generation records the account that issued it, including the
previous and pending ones during rotation, and is revoked only through that
account. A failure on one binding is reported without holding up the others.

Credentials issued before executors had their own accounts all came from one
account, the one that `WEPWAWET_ONDEV_SUBJECT_OWNER` names.
Its issuer credential stays at `wepwawet/forge/onedev-subject-issuer`. The first
reconciliation after the upgrade finds each such token at that account, records
the issuer and approves the account for the executor, without replacing the
credential. A token it cannot find there is left alone and reported. Until the
issuer is verified, `executor onedev-account` refuses every change for that
executor.

Wepwawet creates an owner-permissions OneDev access token, stores its value only
as a generated OpenBao generation, and persists only provider identity and
generation metadata. The exact executor receives the value only while claiming
its mTLS operation. It materializes the mode-`0600` stable path:

```text
~/.config/wepwawet/bindings/onedev/current/token
```

`subject-binding status` reports consumer count, desired and live generation,
rotation and retirement state without the value. `subject-binding rotate`
mints and delivers a new generation; the previous token remains valid until
the executor reports selecting that exact generation, then Wepwawet revokes it
and destroys the superseded OpenBao generation. Issuance and rotation use a
durable phase and deterministic provider token name. OneDev can return an
existing value; for any one-time provider, Wepwawet commits the plaintext to
OpenBao before central state so a retry recovers that generation or revokes an
uncommitted orphan before issuing its replacement.

Automatic reconciliation runs once at server start and then at the configured
interval, one minute by default. It does not repeat an identical failed local
operation automatically. After fixing the cause, use `subject-binding
reconcile --force` to retry it.

## Installation secrets

An application or agent installation may bind local aliases to `supplied` passwords of
its own deployment, or to passwords another deployment exports, including
`supplied` passwords. An import is delivered through the grant the accepted revision
recorded, so the executor receives the producer's own generation from the
producer's authority location. To take ownership separately, see
[adopting an installation import](secrets-databases-and-iam.md#adopting-an-installation-import).
When the export is unit-scoped,
the import names the producer unit whose instance it consumes, and a sibling
unit's value is never a fallback. The installation secret controller runs with
subject binding reconciliation: it compares each bound alias's catalogued authority
generation with the generation the executor last reported and queues one
`installation-secrets.materialize` operation on that exact executor lane when
they differ. The step payload names aliases, authority paths and generations;
the machine API attaches values only while the owning executor claims it, and
the result reports generations only.

An alias whose secret has no generation yet is skipped and reported as
`absent` — an unadopted supplied password, or an import whose producer has not
generated one. The remaining aliases are delivered, and the installation itself
is selected and usable without them. A replaced value advances the generation
and is delivered the same way, whether it came from `secret rotate` on a
supplied password or from the producer rotating an export; no application is
restarted, and the consumer imports the new value on its next start.

The selected files are local to the executor:

```text
~/.config/wepwawet/installations/<deployment>/<installation>/secrets/
  .wepwawet-secrets.json          ownership receipt
  generations/<n>/<alias>         mode 0600, value and one trailing newline
  generations/<n>/manifest.json   value-free index
  current -> generations/<n>      atomic selector
```

Every directory is mode `0700`. A delivery writes all aliases into one new
generation, swaps `current`, then prunes superseded generations; an unchanged
request keeps the selected generation. `manifest.json` carries `schema`,
`deployment`, `installation`, the local `generation` and, per alias, `file`,
the declared `secret` and its `authority_generation`, so a consumer can skip
an unchanged credential and notice an alias rebound to another secret:

```json
{"schema":1,"deployment":"nostreka-thunderbird","installation":"elder","generation":2,
 "secrets":{"icloud":{"file":"icloud","secret":"icloud-elder","authority_generation":2}}}
```

An agent bundle is one artifact for every host, so it cannot name its
installation. Delivery to an agent installation therefore also selects
`~/.config/wepwawet/agent-secrets`, a relative link to that installation's
`secrets` root, and the bundle reads `agent-secrets/current/<alias>`. The link
assumes one agent installation per executor: delivery refuses to replace a
path that is not a link or that selects another installation, before writing
any generation. An unchanged request still restores a missing link. Removal
unlinks it only while it selects the removed installation.

Desired and live state are compared as whole alias sets, each alias by secret
identity and generation. A request still queued for an executor that has not
claimed it is superseded whenever it no longer matches desired state, so an
executor returning from downtime never materializes a withdrawn alias; a step
already claimed is left to report and the next pass converges from its
readback. A supplied secret's declaration cannot be removed while any
installation still holds it or a delivery naming it is pending, exactly as a
unit-delivered secret cannot.

Retiring the installation or dropping every alias queues
`installation-secrets.remove`, which deletes the whole root and then the
delivery record. `installation status` prints one `secret alias=` line per
alias the installation binds or still holds, with desired and live secret and
generation; `--exact` requires the two sets to be identical and every alias
adopted, so withdrawn material still on disk is as inexact as a missing one.

## Desired, live, selected, and running

Installation status reports these facts separately:

| Field | Meaning |
|---|---|
| `desired` | artifact identity currently resolved from declaration, executor variant, and stream head |
| `live` | selection operation Wepwawet successfully accepted |
| `selected` | selector the executor most recently observed on disk |
| `running` | host-application revision most recently observed in process command lines |

All installations report desired, live, and observed source commit and artifact
digest. Agent installations additionally report binding digest. These must
agree for an exact selection.

Use `installation status --target <target> [--executor <executor>]` for a machine
view. These filters combine with `--deployment`, `--installation`, and `--exact`.

`installation status --exact` requires fresh executor and installation
observations, desired/live/selected version agreement, and the applicable
digest and bundle-binding agreement. Every requested token binding must also
have no issuance, rotation, or retirement in progress, no superseded token
awaiting revocation, and equal authority and live generations. An
`ssh-infra-admin` binding must have equal desired, live, and locally observed
policy digests; the observed key ID, principal, and exact permissions must
match the closed contract; and its certificate must still be valid, whether or
not its renewal is due. The current freshness window is one minute. It does
**not** require `running` to equal `selected`: process adoption is outside
Wepwawet's selection contract. A newly selected host application can therefore
be exactly live while an existing process still runs the previous revision.

## Failure and drift repair

A failed selection leaves the new resolved revision desired and the previous
successful revision live. Automatic reconciliation does not retry the same
failed desired version on every heartbeat, because that would hide one failure
under repeated operations.

Use `installation activate` as the explicit forward repair. It recomputes the
current desired selection and queues it even when the same version failed or
Wepwawet already records it as live. It may target one named installation or
all active installations of a deployment. Fix the underlying executor,
artifact, ownership, or adapter error first, then activate and inspect exact
status.

When a fresh observation reports a missing or different selector, Wepwawet
treats that as drift and queues repair. It repairs owned selection toward
desired state; it does not adopt the observed selector as desired. A stale or
absent observation is uncertainty, not drift proof, which is why exact status
requires fresh heartbeats.

## Retirement and removal

An active installation cannot disappear from a deployment document. First
accept a revision that keeps it declared with `state: retired`. Retirement
stops future desired-version resolution and reconciliation; it does not cancel
an executor operation already in flight and does not remove selected or
materialized files.

Retiring the final active consumer of a subject binding revokes its provider
token immediately. Its OpenBao path is destroyed at once unless an already
queued or running delivery still needs the exact generation; in that case it
is retained only until the delivery becomes terminal, so the executor lane is
not stranded. The executor receives a value-free cleanup operation when it next
connects; the central binding record remains visibly retiring until that local
removal succeeds.

For `ssh-infra-admin`, retirement immediately denies further signing requests.
The already selected certificate remains useful only until its at-most-24-hour
expiry, and the same value-free cleanup lane removes the executor-owned key and
certificate directory when it next connects.

For an application, explicitly purge retained material before removing a
retired declaration that has resolved a revision:

```sh
wepwawet installation purge --deployment <deployment> --installation <name> \
  --confirm <deployment>/<name> --wait --timeout 5m
```

Purge is queued in the assigned executor's lane. It refuses a running
application, failed process observation, or unowned launcher replacement.
Successful purge removes owned package revisions and launchers, forgets the
executor's observation inventory, and clears resolved and observed content in
the central record. It preserves application user data. The declaration stays
retired until a later accepted revision removes it. An in-flight purge blocks
revision changes to that deployment.

Agent configuration purge remains unsupported. Removing its retired declaration
does not uninstall managed configuration or remove its local material; any such
cleanup needs the environment-owned procedure for that configuration.

### Abandoning a gone executor

Purge and binding cleanup run in the executor's lane, so they cannot finish once
its machine is gone. After accepting `state: retired` for every installation
and credential on that executor, forget it:

```sh
wepwawet executor abandon --target <target> --id <executor> \
  --confirm <target>/<executor>
```

It refuses while the executor has reported within the current-health window,
or while it holds a unit, an active installation or credential, an unrevoked
subject binding, a running operation, or a pending secret rotation. It then
deletes, in one transaction, the executor, its enrollment tokens, its lane's
queued and historical operations, and the retired installations, credentials
and bindings placed on it. It also forgets the target once that target has
no capabilities, never enrolled itself, and has no executors, units or
operations left. Nothing on the machine is touched. The
`executor_abandonments` table keeps a value-free record of what was forgotten.
Afterwards, an accepted revision drops the declarations without a purge.
