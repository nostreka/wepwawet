# Platform plane

The platform plane binds one dedicated OneDev repository to one immutable
Wepwawet instance, accepts an exact `platform.yaml` revision, inspects existing
provider resources, and records their identities and lifecycle. It is an
explicit provisioning, adoption, and reconciliation boundary, not a general
platform bootstrapper.

Use `wepwawet platform --help` and the subcommand help for exact CLI syntax.
This page explains what the current commands mean and which provider behavior
is actually implemented.

## Safety model

Keep these distinctions intact:

- `platform.yaml` is desired state. Accepting it does not inspect or change a
  provider.
- `platform plan` performs live reads but no provider or Wepwawet state
  mutation.
- `platform apply` inspects again, performs the compiled corrections and
  lifecycle actions, verifies the result, and then records each completed
  resource.
- `--adopt` is exact consent to bind one observed provider identity. It is not
  a credential, a provider configuration, or permission to create a provider.
- `platform recover` reads the providers of an interrupted operation back and
  then closes it. It performs no provider mutation, undoes nothing, and closes
  nothing it could not read.
- `platform replace --resource host/<name> --confirm host/<name>` records exact
  authorization to rebuild one already-bound, desired-active disposable host.
  The background reconciler performs the durable replacement phases.
- `platform purge` removes Wepwawet's durable binding after retirement. The
  Proxmox adapter allows it only when the provider reports the VM absent. No
  current adapter deletes the external service or its data.

An apply is not a transaction across providers. If some steps completed before
a later step failed, keep those results and repair forward from a fresh live
plan. Do not infer rollback from a failed operation.

Only one platform mutation executes at a time, including background host
reconciliation. A concurrent operator command reports that a platform mutation
is already running; revision submission returns a conflict until that execution
finishes. If the executing process exits, the execution lock releases
automatically; retry the interrupted operation's revision to resume its durable
progress.

## Bind the platform repository

`platform bind` takes an immutable instance slug and an existing OneDev project
path. Wepwawet resolves and stores the project's stable forge identity and
default branch, and verifies that the current branch head can be resolved. The
caller must have repository-manager access to the project.

The command also provisions or reconciles the repository token and OneDev job
secret used to submit revisions. Repeating the command for the same binding
refreshes the repository path and default branch and restores the job secret
from the value authority. A refresh first proves that the stored forge project
id still resolves to the recorded project path. If a deleted project's id was
reused, the bind is refused instead of handing the existing bearer, role, and
job secret to the project that holds the id now; unbind that identity first.

Every refusal above runs before the first write, including the one that pins
the instance slug. A run that names the wrong project or misspells `--instance`
leaves no repository, no token, and no initialized instance behind.

The repository has a deliberately separate role:

- an instance has at most one platform repository;
- the instance slug cannot be changed after initialization;
- a deployment repository cannot become the platform repository;
- a product repository with a package publisher cannot become the platform
  repository;
- a platform repository cannot publish OCI or generic artifacts and cannot
  preflight deployment documents.

This separation prevents platform desired state from silently acquiring the
delivery powers of product and deployment repositories.

## Accept an exact revision

The bound platform repository submits a full 40-character OneDev commit SHA
through the normal revision endpoint. Wepwawet accepts it only when it is the
current head of the repository's current default branch. It fetches
`platform.yaml` from that exact commit, parses it against the bound instance,
and stores both the commit and document digest.

Acceptance is idempotent when that commit is already desired. It is refused
while a platform apply is running. It is also refused when:

- the document is invalid;
- a previously applied, non-purged resource disappears from the document; or
- a resource already marked purged is declared active again.

Acceptance validates desired state only. Provider prerequisites and drift are
first discovered by `platform plan` or `platform apply`.

`platform plan --revision` may inspect any accepted revision still present in
Wepwawet. `platform apply --revision` is stricter: that accepted revision must
still be the current desired revision. This prevents applying a historical plan
after desired state has moved on.

## The strict document

`platform.yaml` is a closed, single-document YAML contract. Unknown fields,
additional YAML documents, invalid identifiers, and unsupported adapter
contracts are rejected. The top level is:

```yaml
version: 1
instance: example-platform

hosts:
  control-1:
    provider: prepared-ubuntu
    adapter_contract: 1
    state: active
    capabilities: [backup, caddy, compose]
  worker-1:
    provider: prepared-ubuntu
    adapter_contract: 1
    state: active
    capabilities: [onedev-worker]

modules:
  forge:
    provider: onedev
    adapter_contract: 3
    state: active
    placement: control-1
    endpoint: forge.example.invalid
    executors:
      linux:
        agents: [worker-1, worker-2]
        concurrency: 2
        run_options: --dns 192.0.2.53
        projects: [platform, products]
      linux-large:
        agents: [worker-2]
        concurrency: 1
        run_options: --dns 192.0.2.53
        projects: [platform, products]
    workers:
      worker-1:
        target: worker-1
        agent_image: 1dev/agent@sha256:<64-lowercase-hex>
        engine_image: docker:dind@sha256:<64-lowercase-hex>
        cache_max_age: 168h
        cache_high_water_bytes: 53687091200

  secrets:
    provider: openbao
    adapter_contract: 1
    state: active
    endpoint: secrets.example.invalid
    voters: [bao-1]

  backup:
    provider: kopia
    adapter_contract: 1
    state: active
    policy: standard
```

The example demonstrates syntax, not an environment topology. Environment
repositories remain authoritative for real hosts, endpoints, policy names, and
Raft node IDs.

Every document must declare at least one host. Host and module map keys, host
capabilities, policy names, and OpenBao Raft member IDs use lowercase
hyphenated identifiers. Every resource explicitly selects `active` or
`retired`; there is no implicit lifecycle default. Host capabilities must be
non-empty and unique.

### Compiled contracts

The current binary accepts only these contract-version pairs:

| Resource | Provider | Contract | Provider-specific document fields |
|---|---|---:|---|
| host | `prepared-ubuntu` | 1 | `capabilities` |
| host | `prepared-ubuntu` | 2 | `capabilities`, `recovery_ssh`, optional `presence` |
| host | `prepared-debian` | 1 | `capabilities` |
| host | `proxmox-oak`, `proxmox-aspen` | 1 | `capabilities`, `proxmox`, `recovery_ssh`, optional `recovery_user_executor` |
| module | `onedev` | 3 | `placement`, `endpoint`, `executors`, `workers` |
| module | `openbao` | 1 | `endpoint`, non-empty `voters`, optional `nonvoters` |
| module | `kopia` | 1 | `policy` |
| module | `headscale` | 1 | `placement`, `endpoint` |
| module | `tailscale` | 1 | `placement`, `endpoint` |
| module | `caddy` | 1 | `placement` |
| module | `cloudflare` | 1 | `placement` |

`prepared-debian` contract 1 is the adopted Debian 12 ARM64 boundary. It owns
the enrolled target's exact capabilities but does not bootstrap or reinstall
the host.

Provider-specific fields are closed: for example, `kopia` cannot declare
an endpoint or placement, and `caddy` and `cloudflare` cannot declare an
endpoint. The parser requires OneDev placement to name a declared host and
requires an active OneDev module to be placed on an active host. Other placed
module adapters resolve and validate their target during live inspection.

Only one active module may select a provider, except that active `caddy` and
`tailscale` modules are unique per placement. An active `kopia` module also
requires at least one active host with the `backup` capability. Which
platform foundations each host captures is not a document field: the host's
root broker declares them and the module observes them.

The document cannot contain secrets, scripts, filesystem paths, destination
credentials, or raw provider configuration. The OneDev worker cache age and
high-water mark are the exception because they are owned runtime policy, not a
credential or provider path. Secret values stay in their existing authorities.

A contract-2 host declares one exact administrative lane:

```yaml
hosts:
  worker-oak:
    provider: prepared-ubuntu
    adapter_contract: 2
    state: active
    capabilities: [onedev-worker]
    recovery_ssh:
      endpoint: 192.0.2.10:22
      user: recovery
      host_key_sha256: SHA256:<base64-fingerprint>
```

A contract-2 host whose only capability is `onedev-worker` may declare
`presence: intermittent` when it is powered off on purpose. Wepwawet does not
power it on or off. Without the field a host must keep reporting, and a missing
heartbeat keeps blocking exactly as before. The declaration changes only how an
enrolled host that stopped reporting is planned, as described under the prepared
Ubuntu and OneDev adapters below; first contact still needs the host running.

Hosts do not pin Wepwawet binaries in `platform.yaml`. For each host operation,
the control plane resolves the current promoted release to one exact SHA-256
digest and keeps that digest for the operation. A promotion that happens while
the operation runs therefore cannot change the binary it installs. New and
replacement hosts use the release current when their operation starts; enrolled
hosts converge to a later promotion through the same managed runtime path.

The SSH private key, runtime artifact, API endpoint and Nostreka root remain
control-plane configuration. They are never document values. A legacy
`runtime` host field is rejected as an unknown field.

A provider named `proxmox-<name>` creates one guest on the Proxmox server whose
API is configured in `WEPWAWET_PROXMOX_<NAME>_*`. The examples here use the
guests Birch on Oak (`proxmox-oak`) and Sequoia on Aspen (`proxmox-aspen`).
Birch illustrates the closed host shape:

```yaml
hosts:
  birch:
    provider: proxmox-oak
    adapter_contract: 1
    state: active
    capabilities: [onedev-worker]
    proxmox:
      authority: oak
      node: pve-oak
      vm_id: 103
      name: birch
      image: ubuntu-26.04-server-cloudimg-amd64-20260731
      os: ubuntu
      os_version: "26.04"
      architecture: amd64
      vcpus: 8
      memory_mib: 8192
      disk_gib: 80
      disk_datastore: vmdata
      ipv4: 10.30.0.13/24
      ipv4_gateway: 10.30.0.1
      ipv6: 2001:db8:602:311::13/64
      ipv6_gateway: 2001:db8:602:3ff:ff:ff:ff:ff
      disposition: disposable
    recovery_ssh:
      endpoint: "[2001:db8:602:311::13]:22"
      user: recovery
    recovery_user_executor: recovery
```

These values are closed rather than scheduler inputs. The Proxmox API token,
token secret, provider endpoint, exact image file ID, vendor-data file ID,
recovery private key, and recovery public key are separately configured. Only
the public recovery key may be projected into the guest. A separate public-only
authorized-keys file supplies the fixed human and break-glass keys. Wepwawet
checks and restores those keys in the recovery account through its pinned
recovery SSH lane; existing guests do not need replacement.

The same operator-access reconciliation installs the fleet public user CA from
the controller's `/etc/ssh/nostreka-agent-ca.pub`. The selected
SSH policy must name the guest's recovery account as its administrative user
and select certificate authentication. That account accepts the existing
`nostreka-infra-admin` principal through root-owned authorized-principal files,
using the same server settings as the Ansible-managed fleet. When the selected
policy publishes `maintenance_observer`, the account also maps
`nostreka-maintenance-observer` with `restrict,command=` to
`/usr/local/libexec/nostreka-maintenance-observer`, installed root-owned with
mode 0755 and the exact published bytes, as `ssh_fleet` does elsewhere. The
observer needs no other permission: like the fleet's administrative accounts,
the recovery account reads packages directly and Docker through `sudo -n`.
Host certificate issuance and renewal retain their separate online Host CA and
exact-name scope.

Operator access is configured only when the declared keys, user CA, principals,
observer bytes and effective sshd settings match, so the background host repair
installs a newly published observer and every replacement guest receives it. Missing user trust is a repair of the
existing guest. Changes are validated before reloading sshd; an interrupted
reload remains pending for retry. The independent recovery and human keys are
preserved. The host-certificate probe uses the recovery key and proves server
identity only; exercise ordinary SSH from an enrolled executor to verify client
certificate authentication.

When `recovery_user_executor: recovery` is declared, the Proxmox
contract prepares that account with Starship 1.26.0, Neovim 0.12.5,
tree-sitter CLI 0.26.9 and their fixed build/runtime prerequisites. It enrolls
`<host>/recovery` as a `user/linux` executor with only the
`user-configuration` capability. The field accepts no other identity, kind,
capability or installation hook. The platform owns that identity and
`user-configuration` only: a capability added later with `wepwawet executor
grant`, such as `host-application` for an application installation on the
recovery account, stays in place. A wrong kind or subject, or a missing
`user-configuration`, blocks the plan in every phase. Configuration selection
remains an ordinary deployment installation and is not host or OneDev-worker
readiness.

## Resources and plan changes

Hosts become resources such as `host/control-1`; modules become resources such
as `module/forge`. `platform plan` inspects every declared resource using the
adapter compiled into the current binary. Inspection can use HTTP, SSH, target
state, the value authority, the applied backup catalog, or `terraform state
pull`, depending on the provider.

The plan reports six kinds of information:

| Class | Meaning | Apply behavior |
|---|---|---|
| `prerequisite` | A required provider, host, authority contract, or live condition is absent or unsupported. | Blocks the whole apply; fix it through its owning path. |
| `immutable` | The observed provider identity or immutable declared fact differs from the stored binding. | Blocks the whole apply; Wepwawet does not replace it. |
| `owned` | A field the adapter promises to reconcile differs from desired state. | Apply corrects it and verifies the result. |
| `deferred` | An owned field differs or cannot be read because its declared intermittent host is offline. | Neither corrected nor verified; the rest of the apply proceeds. |
| `observed` | Value-free provider readback useful for understanding current state. | Reported and recorded, never corrected. |
| `lifecycle` | A resource needs adoption, activation, or retirement. | Requires exact adoption consent where applicable, then runs the adapter lifecycle action. |

A plan containing a prerequisite or immutable change ends with
`apply=blocked`; deferred lines never block. Observed lines alone do not indicate drift requiring a
correction. A plan is only a read snapshot: apply repeats inspection and may
find that the provider changed after the plan was printed.

The platform plane currently has no dedicated `platform status` command. Use a
fresh plan for current provider readback and retain the operation and
per-resource lines printed by apply. A failed or interrupted operation is
durable in Wepwawet's store. Use `operation show <id>` for its recorded
per-resource progress without changing it. `platform recover` reads providers
back and closes the interrupted operation.

## Exact adoption

An unbound resource with a complete provider identity produces an `adopt`
change. Apply requires one exact selector for every adoption in the live plan:

```text
--adopt resource-kind/name=provider-identity
```

The resource key and identity must exactly match the re-inspected plan. Missing,
extra, stale, and duplicate selectors are rejected. Provider identities are
value-free stable boundaries such as a target ID, SSH host-key fingerprint,
cluster identity, Terraform state lineage, or backup destination boundary.

Adoption records an exact provider identity rather than accepting a guessed
name. Contract-2 prepared hosts then use that accepted SSH host-key identity
for their closed first-contact installation; other adapters do not build,
configure, migrate, or recover what they adopt. When inspection cannot
establish the identity because a prerequisite is missing, adoption remains
blocked.

An exact absent `proxmox-oak` or `proxmox-aspen` guest produces a `create` change and
needs no adoption selector. If the provider ownership marker exists after an
interrupted create, the same deterministic identity resumes that create path.
An exact pre-existing guest without the marker remains an explicit adoption.
An already bound guest that becomes absent remains blocked in an ordinary
manual plan: `platform apply` never interprets absence as destructive consent.
The background reconciler separately recognizes authoritative provider absence
for a bound disposable host and resumes its durable replacement state.

## Explicit identity migration

An already-bound provider identity remains immutable unless its adapter opts
in to one inspectable migration. Such a plan reports `rebind` and apply
requires the exact old and new identities printed by that same fresh plan:

```text
--rebind resource-kind/name=old-provider-identity,new-provider-identity
```

Rebinding changes only Wepwawet's verified binding after the adapter reads the
new provider successfully; it neither copies nor deletes provider data. The
Kopia adapter admits the legacy Storage Box + B2 boundary to Mnemosyne
transition. It does not admit a later Kopia repository replacement. A missing,
extra, stale, or duplicate selector is rejected, and adapters without this
explicit opt-in keep reporting immutable drift.

## Apply ordering, verification, and recovery

Apply allows only one running platform operation. Build-up steps run in typed
dependency order:

1. hosts;
2. ordinary modules;
3. `kopia`, after the forge and secrets modules whose foundations it protects.

Retirement steps run in reverse dependency order, so the backup module retires
before its anchors. For each resource, apply runs the adapter correction and
lifecycle action, inspects the provider again, and verifies:

- the exact adopted or already-bound provider identity;
- absence of prerequisites;
- equality of every owned field; and
- equality of every immutable field.

Only a verified step updates the stored identity, observed snapshot, and live
state. If an error is recorded, the step and operation become failed; the next
attempt creates a new operation from a fresh plan. That is forward
reconciliation, not resumption of a failed operation.

A resource whose only changes are deferred gets no step. A resource that also
has applicable changes runs them and verifies every field except the deferred
ones; a host that goes offline between plan and readback is deferred the same
way. Apply prints `status=deferred` for each such resource and does not record
the revision as applied to it; a later apply after the host reports again plans
and corrects those fields normally.

Accepting another desired revision is blocked while an apply remains running,
so resumed steps cannot be reinterpreted against a different document.

### Recovering an interrupted apply

A killed process leaves its operation running, because only a live process can
record a failure. Recovery has two paths, in this order:

1. **Repeat `platform apply --revision` for that operation's own revision.**
   This is the ordinary fix. It resumes the same operation: recorded steps are
   skipped and only the unfinished ones run. Prefer it whenever the interrupted
   revision is still the correction you want.
2. **Supersede the operation, if the correction needs a different revision.**
   Acceptance refuses a new revision while an operation runs, and the refusal
   names the operation id. Then:

   ```text
   wepwawet platform recover --operation <id> --confirm <id>
   ```

   Recovery inspects every resource whose step was never recorded, stores that
   value-free observation, prints it per resource, and closes the operation.
   Steps already recorded keep their result; the rest become failed with the
   recovery detail.

   Every unrecorded step must read back. A resource whose provider cannot be
   read is exactly the one whose effect may have landed before the process
   died, so recovery refuses, names it, and leaves the operation running.
   Repair that provider path and run the same command again, or resume the
   operation's own revision. Closing the operation over an unreadable step
   would let a later revision drop the resource while Wepwawet still holds no
   identity for it, leaving a provider object nobody can find again.

Recovery never claims a transition it did not verify: it leaves provider
identity and live state untouched, so an adoption or lifecycle change still
needs an ordinary apply with its own exact consent. It also mutates no
provider and rolls nothing back. After it, accept the corrected revision and
apply it: the fresh plan is built from live inspection, so effects the
interrupted operation did land are reconciled forward.

## Current adapter behavior

The adapters below describe this build, not a future platform design. Most of
them inspect and bind infrastructure provisioned elsewhere. Each Proxmox
adapter may create and replace its one compiled disposable guest; other
adapters do not delete provider objects.

### Prepared Ubuntu host

Contract 1 retains the adopted-host behavior: the host name is the target ID,
the provider identity is `target/<host-name>`, and an already enrolled target
must report Ubuntu 24.04 or 26.04 on `amd64` or `arm64`. The adapter owns its
capability set.

Contract 2 is the clean Ubuntu 26.04 x86_64 first-contact path. A plan proves
the exact SSH host key with the separately configured recovery credential and
binds `target/<host-name>/ssh/<fingerprint>`. Apply installs the operation's
selected binary digest and root trust, creates the same logical target
idempotently, transfers one exact-bound one-use grant, and starts the target
service. The target creates its private key locally. A lost response is retried
with the same pending CSR and returns the same recorded public certificate
response.

Status observations use `phase=preparation`, `phase=enrollment`, then
`phase=target` with `target_health=healthy|unreachable|unsupported`, or
`offline` for an intermittent host as described below. Once the
prepared record and first authenticated heartbeat exist, ordinary inspection
uses target mTLS state and does not open SSH. Changing the runtime digest
for an already enrolled host transfers only the verified binary, atomically
installs it, and starts `wepwawet-target.service` when inactive or restarts only
that service when its running executable differs. The adapter verifies the
running executable and records the new preparation digest without changing
target identity, trust, environment, host prerequisites, Docker, or OneDev
processes. For contract-2 `onedev-worker` hosts, including the Proxmox-backed
Birch and Sequoia workers, the adapter separately owns an 8 GiB `/swapfile`
with `vm.swappiness=10`; it observes and repairs that field through the root SSH
recovery lane without rerunning Docker prerequisites or restarting the target.
Changing the recovery host-key changes the provider identity and
blocks apply; no adapter path automatically replaces a durable host. A stale
target heartbeat attempts recovery through this SSH lane and never authorizes
deletion. Retirement, activation, and purge do not remove the host.

For a `presence: intermittent` host that has enrolled under its recorded
recovery lane, a heartbeat older than five minutes means offline, not failed.
Inspection then opens no SSH. It reports `target_health=offline`, reads the
runtime from the recorded preparation and reports swap as `unknown`. Every owned
difference, including a newly promoted runtime, is `deferred`. The bound
identity, preparation record and target enrollment are unchanged. An interrupted
apply resumed while the host is offline still fails that host's step honestly.

### Birch on Oak and Sequoia on Aspen

Each Proxmox adapter addresses one declared guest:

| Provider | Provider identity | Resource pool | Logical target |
|---|---|---|---|
| `proxmox-oak` | `proxmox/oak/nodes/pve-oak/qemu/103` | `wepwawet-oak` | `birch` |
| `proxmox-aspen` | `proxmox/aspen/nodes/pve-aspen/qemu/113` | `wepwawet-aspen` | `sequoia` |

Readback reports `provider_state=absent|stopped|running` and the ownership
marker. Creation uses the declared VM shape in its persistent resource pool,
starts a stopped VM, reads its generated SSH host key through the guest agent,
and hands the host to the contract-2 prepared-host adapter under its logical
target. Pool membership is immutable provider readback: a guest outside its
pool cannot be adopted or treated as managed.

The persistent pool boundary, VM ownership marker, deterministic VMID, durable
provider identity, host preparation record, and idempotent target enrollment
make an interrupted apply or replacement safe to repeat without a second VM or
target. The guest generates its target private key locally; Wepwawet does not
receive it. Deletion exists only inside the durable disposable-host replacement
controller and repeats provider ownership and immutable-shape readback before
it clears protection or removes the VM. Purge deletes nothing; see
[Remove a Proxmox host for good](#remove-a-proxmox-host-for-good).

### OneDev

The provider identity is the SHA-256 fingerprint of the SSH host key at the
declared endpoint. The adapter also requires the OneDev API to answer and
observes its version. The endpoint is immutable. `placement` identifies the
existing forge host but is not a Wepwawet-managed installation field.

Contract 3 owns the exact agent selection, concurrency and run options of each
named global `RemoteDockerExecutor` under `executors`, plus the registrations
and isolated runtimes listed under `workers`. Executors it does not declare,
such as `macos`, keep their settings and position. A declared executor that
OneDev does not have yet is created as a copy of the global `linux` executor,
inserted right after it, so it inherits linux's container and job settings
before its owned fields are written. A same-named executor of another type is a
prerequisite.

`projects` lists the root projects whose trees may run jobs on the executor.
Wepwawet writes it as OneDev's applicable jobs, so a job in any other project
cannot use the executor, even when its build spec names it. When `projects` is
left out, an existing executor keeps its current applicable jobs and a new one
inherits linux's. Declare the list on every executor when some projects on the
server are not trusted with the shared workers.

Concurrency is 1 to 16. OneDev reserves it per agent and
executor and counts each job service as one more slot, so a job with N services
needs N+1 slots.

One agent may be selected by several executors, for example a large worker in
both `linux` and `linux-large`. Their concurrency is counted independently:
neither executor reserves the agent from the other, and Wepwawet adds no
scheduling across them. Every managed worker must be selected by at least one
executor and its target must be active and declare only `onedev-worker`.
Transitional agents may remain selected without transferring their credentials
into this module. This is how Alder and Dogwood can stay in the Linux pool
while Birch is proved.

A worker whose host declares intermittent presence stays in its executors'
selections while it is offline; OneDev schedules only on online agents. Its plan
reports `worker/<name>/runtime=offline` and compares the runtime the target last
reported. If that matches the declaration and the credential is active, the
worker is current. Any other difference is `deferred`, and no worker operation
is queued for the offline target.

For each managed worker, Wepwawet records a token-creation boundary before it
asks OneDev to create anything, then records only the resulting remote ID. If
the server stops after remote creation but before that ID is durable, retry
reports the unbound post-boundary token IDs and refuses to mint or adopt
anything until the interrupted token is revoked. The value is adopted into
`kv/wepwawet/global/onedev-worker-<target>` and materialized only during the
target's typed reconciliation operation. The target runs a privileged,
host-Docker-managed DIND container. The OneDev agent and cleanup loop run inside
that engine and mount only its socket; neither gets the host production socket.
Cleanup applies both the declared age and high-water policies within the
worker's isolated Docker store.

For a registered worker with an active credential, fresh, ready runtime facts
matching the declaration keep the worker current even while OneDev reports
`worker/<name>/agent=offline`. Neither platform apply nor background reconciliation
replaces that engine during a reconnect, even when paused and drained.
Fresh matching runtime facts and an online agent complete an interrupted
installation readback without queuing another runtime operation.
An unhealthy or unavailable readiness observation, or an offline agent, is
not permission to replace a registered worker. Before queuing reconciliation,
Wepwawet requires the agent to be paused and proves that no running builds or
workspaces remain, using the same provider checks as retirement. For a desired
runtime change, click **Pause** on the named agent page, let it drain, then retry
the same accepted `wepwawet platform apply --revision <accepted-sha>`. After
the update succeeds, resume the agent on that page. A transient observation or
reconnect normally clears on the next observation without runtime replacement.
First installation has no registration to drain; disposable-host replacement
can reuse an offline registration for its first installation once its controller
has proved the old VM absent and reached the recreating phase. Any retry after
an installation has been queued in the new enrollment requires the same drain.

After that guard, worker reconciliation opens the retained Docker store with daemon
automatic restart and live restore disabled, removes the old agent and cleanup
containers, then recreates the normal engine before pulling runtime images.
Only after those pulls does it start the replacement agent and cleanup. Cache
data is retained; a missing or stopped engine follows the same repair path.
Discovery or removal failures abort preparation, and a failed pull is reported
without retrying it or clearing the cache. The final engine retains normal
restart policies, so host reboots still restore its managed runtimes.

Every six hours the cleaner prunes unused Docker and BuildKit cache records
older than the configured maximum age. Above the high-water mark it also
reclaims newer unused cache records. Between sweeps it checks free space once
a minute. Below 24 GiB it asks BuildKit to release unused cache until the
filesystem has 28 GB free or there are no eligible records left. Active builds
keep their leased records. An isolated engine with any custom network is busy,
even if the network is empty between OneDev steps. Only an
idle engine can prune aged stopped containers and unused images. A failed
network inventory aborts that pass. The cleaner never prunes networks or
volumes.

Deliberate worker retirement is an accepted omission from `workers` and from
every executor's `agents`; it does not require a new worker lifecycle field.
Retiring the forge module retires every managed worker and disables its
declared executors. Apply reconciles a declared successor and selects it in its
executors before asking to pause the old worker. Before switching an executor
away from a retiring worker, apply requires at least one online, unpaused agent
in its new selection. If none is available, retry apply after one returns.
An executor whose selection becomes empty keeps its old selection until the
final retirement completes and is then disabled instead of selecting every agent.
Accepted intent blocks stale credential delivery, and a durable retirement
checkpoint prevents host repair or a later declaration from reviving the
worker. Use a new logical identity for a new worker after retirement.

OneDev 16.5.4 exposes neither Pause nor agent Remove through REST. Apply names
the exact agent page and accepted revision to retry. First click **Pause** at
`https://git.example.com/~administration/agents/<name>` and retry
`wepwawet platform apply --revision <accepted-sha>`. Wepwawet preserves the
runtime until the dedicated global worker operator proves no running builds
and no workspaces remain. Blocking provider IDs are reported; resolve them
through their existing OneDev workflow without automatic cancellation or
workspace deletion. An unavailable or denied provider never proves a drain.
These drain queries run only while the registration exists: OneDev rejects an
unknown agent name. After verified registration absence, a retry continues
runtime and credential cleanup without repeating those queries.

Wepwawet then removes only the exact owned agent, cleanup and isolated engine
containers and materialized token/config, retaining cache and disk data. Once
the runtime is proved retired and the agent is offline, click **Remove** on
the same page and retry the same apply. Remove deletes the registration and
its token; token deletion through REST is used only for agentless tokens.
Wepwawet verifies provider absence, destroys all secret generations, and clears
live credential/materialization records. Interrupted retries follow the same
target operation and repeat only idempotent cleanup; a partial handoff is not
live-retired.

Runtime ownership is established by exact labels, names, mounts, registration
token, server URL and agent name. Image equality is not an ownership check:
an interrupted image pull can leave the previous runtime with a newly written
config. A stopped or absent engine is opened without automatic workload
restart to remove its owned containers from the retained Docker store.

Routine host replacement remains separate: the registration token belongs to
the logical worker rather than one disposable VM. Replacement blocks the old
target, stops its exact provider-owned VM and observes the agent offline, then
preserves the registration and OpenBao generation for the successor. Host
power, replacement and Wepwawet-runtime repair continue after worker omission;
the successor host skips installation of an omitted or retirement-marked
worker. Replacement never retires a worker, edits OneDev's database or uses
browser automation.

Global agent-token and executor APIs use the dedicated
`kv/wepwawet/forge/onedev-worker-operator` service credential. It is separate
from the project-scoped forge account and is never escrowed in 1Password.

### Caddy

The placed target must have reported within five minutes, have the approved
`caddy` capability, and report a ready target-local Caddy with a version. The
provider identity is `target/<placement>/caddy`; placement is immutable. The
adapter does not install, configure, activate, or delete Caddy.

### Headscale

The placed target must have a fresh heartbeat, `caddy` and `compose`
capabilities, and a ready target-local Headscale identity. The public endpoint
must expose the same Headscale public key. Placement and endpoint are
immutable; the public key forms the provider identity. The adapter performs no
provider mutation.

### Tailscale node

The placed target must have a fresh heartbeat and report a connected mesh node
whose control URL is exactly the declared HTTPS endpoint. Wepwawet reads the
Headscale public key and combines it with the reported node ID for the provider
identity. Placement and endpoint are immutable. The adapter does not enroll,
reconfigure, disconnect, or delete the node.

### Cloudflare deployment DNS state

This adapter binds the Terraform state used for deployment DNS, not every
Cloudflare resource. Inspection must run on the host named by `placement`, from
the configured Terraform root. It performs `terraform state pull` and requires
a version-4 state with a lineage and at least one managed Cloudflare resource.

The state lineage is the provider identity. Managed-resource count, state
serial, and Terraform version are observed; placement is immutable. The
adapter never runs Terraform apply or destroys DNS resources.

### OpenBao

The adapter uses the configured control-plane AppRole and never reads secret
values or recovery material. The declared endpoint must match the configured
authority address. Inspection requires an initialized, unsealed cluster and
proves a provider identity composed from the OpenBao cluster ID and root CA
SPKI fingerprint.

It also verifies the CA chain, exact declared Raft voter and nonvoter node IDs,
compiled ACL policy bodies, AppRole settings, PKI role invariants, and the
value-authority boundary. Raft IDs are provider node IDs, not platform host
references. Every discrepancy is a prerequisite to repair through the host or
provisioner path; the adapter owns no correctable field.

Retirement and purge are refused while any repository or enrolled target still
consumes the authority. Purge removes only the binding and never deletes the
cluster, stored values, or recovery material.

### Kopia application backup

The adapter adopts the applied standard policy and the declared backup-capable
fleet. Each host must be enrolled and have reported an authenticated heartbeat
within five minutes. Repository selection is platform state, so targets do not
report provider locations or credentials. The provider identity is the fixed
logical boundary `kopia:mnemosyne-sftp+mnemosyne-b2`; observed facts include the
catalog revision, compiled captures, the fleet and, as `foundation/<source>`,
the target each declared platform source is captured on.

The adapter does not own credentials, repository configuration, schedules or
retention. Retirement is refused while executable deployment coverage exists.
Purge repeats that check and also refuses while backup points are retained.
External repositories and snapshots survive purge. See
[Backups and restore](backups-and-restore.md) for the capture contract.

## Retire, purge, and replace

Top-level resource retirement is a desired-state transition (the managed
OneDev worker omission contract is described above):

1. keep the resource in `platform.yaml` with `state: retired`;
2. accept the exact revision;
3. inspect the plan and apply it;
4. confirm that provider-specific consumer guards allow retirement;
5. purge with an exact matching resource and confirmation only if the binding
   should be forgotten;
6. omit the resource in a later revision only after purge.

A retired `caddy`, `tailscale` or `kopia` module is read from its recorded
provider identity, and a retired contract-1 host from its recorded target
state. They can therefore be retired after their machine is permanently off.
Retiring a host also removes it from the fleet an active `kopia` module
requires. Retirement leaves the target record and its last reported facts and
container inventory in place, and does not retire units declared on it.

Purge requires the binding to be live-retired and the current desired document
to still declare it retired. Both are checked before the adapter is called, so
a resource a later revision returned to `active` cannot be purged while its
provider happens to be retired — purge is permanent, and every revision naming
that key afterwards would be refused. It calls the adapter's safety guard,
marks the resource purged, and clears the stored provider identity and observed
snapshot.

A purged resource key can never become active again. If a genuinely new
provider object replaces it, declare it under a new host or module name. This
keeps a former identity from being silently rebound to unrelated
infrastructure.

### Remove a Proxmox host for good

Purge needs the hypervisor's own answer, so finish these steps while its API
still works:

1. Accept a revision that sets the host to `state: retired` and omits its
   OneDev worker from `workers` and every executor's `agents`. Apply it with
   the VM still running: the forge step drains and retires the worker first,
   and the host retires last. A VM deleted before this apply blocks the plan.
2. Delete the VM at the provider. The background reconciler ignores a retired
   host and does not recreate it.
3. Run `platform purge`. It refuses while the VM is present in its resource
   pool or the provider cannot be read.
4. Accept a revision without the host. Plans then no longer contact that
   hypervisor, and its endpoint and credentials can be removed from the server
   configuration.

Between steps 2 and 4 the plan is blocked for the whole fleet, so do them
together. The target and executor records remain as history and report no
problems.

### Disposable host replacement

The server reconciles only already-bound, desired-active provider hosts. It
starts a stopped guest and retries the prepared-host recovery lane before it
considers replacement. Provider errors and stale target heartbeat are visible
repair failures, not deletion evidence.

An exact `platform replace` confirmation forces a rebuild for an exercise or a
known-bad disposable guest. Authoritative provider readback that the exact
bound disposable VM is absent starts the same workflow automatically. The
durable phases are:

1. reject new machine-API calls from the old target and wait for any target
   operation to finish;
2. stop the exact managed VM, observe its OneDev agent offline, revoke the old
   offline Headscale node, preserve the known OneDev token and OpenBao
   generation, and clear replaceable target runtime state;
3. delete only the exact owner-marked disposable VM and confirm provider
   absence;
4. recreate the same VMID, prepare and enroll a fresh target key, restore the
   declared recovery user executor under its same logical identity, and
   reconcile the OneDev worker under the same logical name and registration.

Each provider or prerequisite failure records a bounded exponential retry.
Only one replacement may run per hypervisor authority, and ordinary
`platform apply` is refused while a replacement is open. A process restart
resumes the recorded phase; clearing Proxmox protection is accepted only as an
interrupted deletion step for the otherwise exact managed guest.

## Deliberate limits

This page does not define general bootstrap, scheduling, autoscaling,
migration, or disaster-recovery behavior. Apart from Proxmox guests,
the current platform plane does not create provider installations, apply
Terraform, distribute credentials, infer environment topology, or replace
durable hosts. Those workflows remain with their owning repositories and
operational authorities until they have been exercised end to end and can be
documented without guesswork.
