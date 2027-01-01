# Repositories, revisions, and delivery

Wepwawet binds exact OneDev repository identities and derives their authority
from repository role. A product repository reports immutable OCI artifacts. Its
one attached `deployment` child preflights and submits desired revisions. A
repository token proves which repository is calling; current Wepwawet state
decides what that repository may do.

This page describes OneDev. An installation on GitHub differs in topology,
credentials and image origin; [GitHub and GHCR](github.md) covers that.

Read the [operating model](model.md) first. Revision acceptance changes desired
state; the server then automatically delivers effective changes to active,
unfrozen units through durable activation operations.

## Repository topology and identity

The only product topology Wepwawet can attach as a deployment is closed:

```text
<workspace>/<product>             product repository
└── deployment                    deployment repository
```

- The stable repository identity is `repository/onedev/<project-id>`.
- Project path and default branch are forge metadata, not identity.
- The deployment child must be the direct child named `deployment`; an
  arbitrary repository cannot be attached as desired state.
- Its deployment identity is derived as `<workspace>-<product>` and is never an
  operator-supplied alias.
- A product owns at most one attached deployment child in this build. A bound
  repository outside this shape may have product artifact capability, but it
  cannot carry an attached deployment identity.

Repository roles are mutually distinct:

| Repository state | Repository capability |
|---|---|
| bound product | report product OCI artifacts |
| bound but unattached deployment child | none |
| attached deployment child | preflight and submit deployment revisions |
| administratively bound platform repository | submit platform revisions only |

The platform repository is not a product and cannot be rebound through the
product path described here.

## Binding a repository

`repository bind` adopts an existing OneDev project; it does not create the
project. Before its first write, Wepwawet resolves the project ID, default
branch, and branch head. Binding a product also requires the configured forge
account to hold the exact repository-management role on that project.

Wepwawet cannot grant itself that role, and the grant must exist before bind.
The forge account's project access is granted outside Wepwawet, by
whatever administers OneDev. Before binding a new product, grant the account
the Repository Manager role on it, and after `deployment create` also on the
new `<product>/deployment` child.

Apply refuses any grant the list does not declare before it changes anything.
Reconcile the declarations with the access the account legitimately holds;
never remove a live grant merely to satisfy the check. Revoking access is a
separate change the operator requests explicitly.

A new binding:

1. generates a repository-specific bearer token;
2. stores the retrievable value in the secret authority under the stable
   repository identity;
3. stores only its verifier and lifecycle metadata in Wepwawet;
4. materializes the value as the repository CI job secret;
5. for a product, enables OneDev package management on that exact project,
   provisions its scoped package publisher, and reconciles the shared registry
   reader used by Wepwawet delivery.

The registry reader retains `Package Reader` on `nostreka/wepwawet` for the
built-in proxy images independently of the platform repository binding, plus
the bound product repositories. Unbinding a product preserves that built-in
image access.

Product binding checks `packManagement` and enables it through the existing
exact-project management grant, preserving every other project field and all
grants. If the setting cannot be read, enabled, or verified, binding reports
the project and unmet prerequisite instead of reporting a ready publisher.
Enable Packages in that project's settings, resolve any reported access error,
then repeat bind. Repeated binding leaves an already enabled setting unchanged.

A deployment child receives the submission identity but no package publisher.
Its job-secret authorization admits its own branch builds and same-project pull
request builds so CI can call the non-mutating preflight endpoint; it does not
admit external pull requests.

Repeating bind is reconciliation, not a second identity. Wepwawet proves that
the supplied project and recorded project refer to the same forge ID, refreshes
path and default-branch metadata, re-materializes the existing repository
token, and reconciles the product publisher and registry reader. It refuses an
apparently reused project ID rather than handing the old identity and token to
a different project.

By default the product repository and publisher job secrets are authorized only
on the current default branch. A product with independent release tracks can
set the complete allowed branch list while binding:

```sh
wepwawet repository bind --project jamie/example \
  --release-branches main,develop
```

The list must include the current default branch and every named branch must
already exist. Wepwawet stores only the additional branches, so a later default
branch rename follows the repository metadata while keeping the explicit
release tracks. Omitting the flag preserves the recorded policy; passing only
the default branch removes every additional branch. The same policy is restored
by ordinary bind reconciliation and publisher rotation. It controls which
branch jobs receive both the repository token used to report artifacts and the
package-only publisher; the product workflow remains responsible for deciding
which successful builds report immutable artifacts.

### Partial failure and repair

Binding crosses the store, secret authority, and forge. Later steps can fail
after the stable binding or some authority material exists. The error reports
which part is already current. Fix the reported dependency and repeat the same
bind; do not create a second credential by hand.

Status reports repository path, stable identity, optional deployment, and the
derived `artifacts`, `revisions`, or `none` capability. It never reports the
bearer or publisher value.

## Rotating repository credentials

`repository rotate-token` replaces the repository bearer used by CI. It writes
the new value to the existing OneDev job secret, accepts both verifiers for one
bounded overlap, then removes the old verifier and destroys its authority
generation. The returned rotation identity resumes an interrupted operation;
replaying a completed identity returns its stored value-free result rather than
issuing another token.

The default overlap is one minute and the accepted range is greater than zero
through ten minutes. The command waits through that window. Once it begins, a
replay uses the recorded deadline and cannot extend the overlap. If the command
is interrupted after the job secret changes, resume the printed rotation
identity; do not restore the old token or start a manual second rotation.

`repository rotate-publisher` replaces a Wepwawet-owned product publisher with
another identity of exactly the same package-only scope. It proves the new
publisher can write the product package namespace and materializes it before
revoking the old OneDev token and destroying the superseded authority
generation. Repeating by project continues the handoff already in flight, and
repeating by rotation identity replays it. Deployment children and the shared
read-only registry credential are outside this operation.

These commands rotate credentials Wepwawet already owns. Use
`repository replace-publisher` only for the separate one-time adoption of a
manually owned publisher.

## Creating and attaching a deployment repository

`deployment create` is the supported path for a new child. The product must
already be bound. Wepwawet:

1. creates the direct child `<product>/deployment`;
2. gives the child its own branch rule, writes a minimal `deployment.yaml`
   and OneDev build specification on `main`, then requires fresh PR preflight
   and the shared `ci-policy` job on changes to the build specification;
3. sets that branch as default;
4. binds the child submission identity;
5. attaches the derived deployment identity.

The namespace must have the digest-pinned OneDev checker property that
your build specs refer to, when your installation uses one. Check the namespace
before creation and the child after creation, including after any interrupted
setup. Never apply the product's required job names to a deployment child.

Create deliberately refuses an existing child before mutation. It never
adopts or overwrites one because the existing project may be unrelated or may
be the visible remainder of an interrupted run. If creation stops after the
child exists, its error identifies the partial state. Inspect the project,
finish it forward with repository bind and deployment attach when it is the
intended initialized child, or remove it deliberately before trying create
again.

`deployment attach` adopts only an already bound direct deployment child whose
product repository is also bound. It derives the deployment identity from the
path. Detaching and later reattaching the same deployment reuses its durable
identity and history; it does not create a new logical deployment.

## Detach and unbind

Detach and unbind remove different relationships:

- `deployment detach` removes the deployment attachment and clears its desired
  revision pointer. The repository binding and deployment history remain.
- `repository unbind` revokes and removes the repository binding. It does not
  delete the OneDev project.

### Detach preconditions

Detach refuses while the deployment has queued or running work or any unit
that has not completed purge. This is stricter than merely removing all units
from the latest document. A successful retry of an already detached repository
is harmless.

### Unbind preconditions and effects

Unbind refuses an attached repository, in-flight deployment work, a product
with a bound deployment child, and artifact relationships still owned by
another product. Unbind the detached deployment child first and its product
second: the product's own artifact reports do not hold the child back. A platform repository referenced by the instance or its
revision history also refuses unbind. Satisfy those ownership and lifecycle
conditions first.

Once eligible, unbind:

- durably marks the binding unavailable for new use;
- reconciles the shared registry reader without the departing product;
- revokes the Wepwawet-owned package publisher and both identities retained by
  an interrupted publisher rotation, when present;
- destroys Wepwawet-owned publisher and repository-token authority material;
- removes the corresponding OneDev job secrets when the project still exists;
- deletes the active repository binding and its owned product-artifact rows.

The project, its Git history, packages, and manually owned forge resources are
not deleted. A missing binding is an idempotent success.

An active repository-token overlap refuses unbind because it is a bounded
running operation. Resume that rotation first. An interrupted publisher
handoff is instead cleaned as part of unbind because its durable state names
both publisher identities exactly.

Unbind excludes credential handoffs and artifact publication across its remote
calls. If one is already running, retry when it finishes. It also refuses new
attachments, deployment children and artifact references once revocation starts.
Other repository mutations briefly return a retryable busy error while an
unbind attempt holds the shared repository execution boundary.

If unbind fails partway, `status` reports `unbind=pending`; the repository no
longer authenticates and cannot be rebound or rotated. Inspect the explicit
error and repeat the same `repository unbind --project ...` after fixing that
dependency. The reservation survives a process exit and retries finish forward,
including when an earlier remote deletion succeeded but its reply was lost.
Other bindings remain usable between attempts. Do not restore a revoked
credential value into a job secret.

## Replacing a manually owned product publisher

`repository replace-publisher` is a one-time handoff from a manually owned
product publisher to a Wepwawet-issued publisher. It is not rotation of a
publisher Wepwawet already owns.

The command requires the exact product confirmation and names the prior OneDev
job secret and access token. Wepwawet never reads or imports the prior token
value. The prior access token must belong to the configured forge account so
Wepwawet can prove it can revoke that external identity.

The handoff is ordered:

1. validate all preconditions and record the replacement;
2. issue and materialize the new publisher;
3. prove the repository can write its package through the new publisher;
4. revoke the prior access token;
5. remove the prior job secret if it did not use the replacement secret name.

The old publisher remains live if proof of the replacement fails. Every stage
is recorded, so repeating the exact command resumes instead of issuing another
publisher. Success reports credential names, authority generation, and that the
old escrowed copy is safe to delete, but reports no value.

## Revision preflight

The repository API endpoint `POST /api/v1/revisions/preflight` is a CI contract
for the attached deployment child. Its request names one full 40-character
commit SHA; Wepwawet fetches `deployment.yaml` at that exact commit itself.

Preflight runs the same current-build checks used before acceptance:

- strict document and Compose validation;
- deployment identity and cross-field semantics;
- existence of every immutable OCI digest through the bound product package
  verifier;
- current store invariants such as immutable unit placement, valid lifecycle
  transitions, listeners, grants, backup policy, and installation placement.

Preflight does not require the commit to be the current default-branch head.
That allows a same-project pull request build to validate its exact proposed
merge commit. It creates no durable revision or rejection, changes no desired
or live state, queues no operation, and destroys no secret authority material.
Repeating it is safe.

A passing preflight proves that the commit is acceptable against the state
observed during that call. It does not reserve that state and does not make the
commit desired.

## Scoped views and exact-revision impact

Authenticated agents read repository-scoped status, problems, impact, and
bounded history through four repository API endpoints:

| Method and path | Result |
|---|---|
| `GET /api/v1/views/status` | Value-free desired, live, and runtime facts. |
| `GET /api/v1/views/problems` | The currently represented actionable diagnostics, with stable codes and sanitized facts. |
| `GET /api/v1/views/history` | Bounded revision, operation, rotation, and lifecycle events without operation payloads or results. |
| `POST /api/v1/views/impact` | Exact-revision preflight and desired/live comparison without acceptance. |

The repository bearer is the authorization boundary. At repository scope the
response contains the authenticated repository plus facts attached to that
exact binding, such as product artifact reports or deployment telemetry. An
attached deployment token can select its deployment and may narrow it with
exactly one of `unit` or `resource`; it cannot name another deployment. Unit
and resource selectors are invalid without `deployment`. History defaults to
50 events and accepts a `limit` from 1 through 100.

Status keeps desired, live, and observed/runtime facts distinct. Problems is a
derived list of known coded conditions such as missing or drifting live units,
current-health failures, failed operations, secret or installation drift, and
availability or analytics reconciliation failures. An empty list means none of
those represented conditions is present; it is not an independent endpoint or
container probe.

Impact evaluates an exact deployment-repository commit through the same parser,
image verification, and transactionally rolled-back acceptance preflight used
by the real boundary. `wepwawet plan --deployment <name> --revision <sha>`
renders that result locally and accepts the same optional unit-or-resource
narrowing. The API request body carries only the full commit SHA. Neither form
accepts the revision, reserves resources, queues work, or guarantees that the
same preconditions will still hold at later acceptance.

The local plan reports which internal stage failed and a bounded diagnostic.
For example, a busy store during preflight includes the SQLite code and the
five-second writer wait limit. Retry that plan after the competing write.
Readers can still take a snapshot while a writer is active. The repository
API keeps internal failures generic.

Deployment and unit plans show the expected Compose interruption for each
active, unfrozen Compose unit relative to its last successful live activation.
For example, a single image update can produce the following line.

```text
compose unit=production recreate=[stalwart] restart=[] create=[] remove=[] run=[]
```

`recreate` replaces containers. `restart` names dependents Compose restarts
in place. `create` and `remove` describe changes to the service list, and
`run` lists one-shot work. The impact API exposes the same lists under
`compose` by unit, omitting empty lists. The comparison uses the unit's
interpolated service configuration, bindings and known generation changes.
A historical document that cannot be compared causes a full reconciliation.
Plan does not inspect Docker or issue credentials. Runtime drift, target-local
credential replacement and changes after planning can alter the actual scope.

## Fleet read view

One consumer deployment may read a value-free projection of the whole fleet
through `GET /api/v1/views/fleet`. It exists for a portal or dashboard that
must show fleet health without an owner session, a repository bearer, or shell
access to the control-plane host.

The credential is the consumer's own declared secret: an active `generated`
password with `scope: deployment`, bound into its service like any other
secret. The operator grants exactly that declaration:

```sh
wepwawet reader grant --deployment nostreka-homepage --secret wepwawet-fleet-read
wepwawet reader list
wepwawet reader revoke --deployment nostreka-homepage
```

A request presents the delivered value as `Authorization: Bearer <value>`;
Wepwawet compares it in constant time with the secret's current authority
generation, so delivery and rotation remain `unit activate` and
`secret rotate`. A grant stores no value. Retiring the declaration, revoking
the grant, or an authority without a live generation all stop authentication.
Repository bearers, machine certificates, and owner sessions never authorize
this view, and a reader gains nothing else: it cannot select a deployment,
submit, activate, or read scoped views.

On the control-plane host, `wepwawet reader view` prints the identical
document from the local database. Its authority is local database access as
the service account (for example `sudo -u wepwawet wepwawet reader view`), so
a host observer needs no reader password.

The response is the same local readback the operator already sees:

- `targets` and their `executors` with enrollment, last authenticated
  heartbeat and `connected` within the two-minute heartbeat window; a
  revoked target is omitted and a never-enrolled one carries `enrolled_at: null`;
- `deployments` with desired revision and, per unit, its live and effective
  desired revision (`desired_sha` honors a freeze), `revision_drift`, freeze
  and effective `current_health`, plus:
  - `desired_images` and `live_images`: the image pins of those revisions'
    accepted summaries with any `release_group` and every reported product
    `sources` entry for that exact digest (`[]` when none was reported, `null`
    when the revision has no summary). For a followed package, `current: true`
    identifies the report selected by this deployment's promotion ledger, including
    other services of the same scope using the same pin. Historical reports remain listed. A frozen
    revision behind the accepted head or a live unit with revision drift receives
    no selection from that head. `declared_routes` comes from the desired summary;
  - `routes`, the route and publication hostnames its activation claimed,
    `publications`, its live raw listeners, and `exposure`: `public` when any
    claim is public; for Compose, otherwise `private` or `none`, because
    Compose cannot bind host ports or the host network; `unknown` for a unit
    that is not live. A host application is judged like Compose while its
    executor currently reports `loopback_only` in `runtime_ingress`, and is
    otherwise `unknown` without a public claim. Exposure covers Wepwawet-managed
    ingress only, not a tunnel a workload opens itself;
  - `host_application` for that runtime: the pinned and last activated
    artifact beside the executor's observed `selected_version` and
    `running_versions`;
- each installation's kind, application, release, configuration, stream
  (`family`/`variant`), `restart_on_update`, desired and live identity and
  `blocker`, plus the executor-observed `selected_*` file identity and
  `running_versions`;
- for both, `selected_source_project`, the registry repository of the
  observed selected identity (`""` when it is no repository build; a host
  application also carries that record's `selected_source_commit`), and
  `stream_head`, the newest publication of the exact `family`/`variant` stream
  that installation resolution may select (a repository build with an exact
  source commit); `null` when there is none, with any resulting `blocker`
  explaining why. A release-coupled installation or a pinned host application
  can stay behind its stream head until its pin moves;
- for both observations, `observed_at` and `observation`: `current` within the
  two-minute window, `stale`, or `absent`. `running_versions` is `null` unless
  the executor completed its process observation, so only a current, non-null
  value establishes which revision a process adopted. A host service whose
  process does not execute below its root, such as an interpreter running the
  selected script, is attributed to the selected revision only when its main
  process's own command line names the selector executable, systemd started it
  after the selector was last written, and the selector stayed unchanged while
  observed; otherwise it stays `null`;
- `problems`, the fleet list of `wepwawet problems`, minus the delivery facts
  returned separately as `notices`: `unit_revision_drift`,
  `unit_retirement_pending` and `installation_revision_drift`. An accepted
  revision that is not live yet is visible but is not an outage; a selector
  that stopped matching the finalized installation remains a problem;
- `backups`, the latest recorded copy per source and destination of every
  active unit and unrevoked platform source, with its outcome, category and
  timestamps beside `last_success_at`, so a failed copy is not hidden by an
  older success or by a sibling destination;
- `backup_coverage`, one row for every copy the live desired state requires: a
  source and one destination of its policy. A copy that was never made has an
  empty `outcome` and null times, and a declaration that is no longer live has
  no row. `last_verified_at` is the newest read-back that reproduced a copy
  from that destination, `last_readback_at` and `last_readback_outcome` the
  newest finished attempt, which may have failed since.

The view carries no secret values, operation payloads, provider output or
commands beyond the same suggested next commands `wepwawet problems` prints.

The same credential reads `GET /api/v1/views/operations`, the infrastructure
operations described in [Operator cockpit](cockpit.md#ansible-and-terraform).
It is `404` until the controller reports a catalog, and it cannot review,
confirm or start anything:

- `revision` and `catalog_at`, the commit of the catalog and when the
  controller last reported it. The cockpit stops accepting work once that is
  fifteen minutes old;
- `operations`, which the cockpit lists, and `procedures`, which are done by
  hand or in a shell. `hosts` names every machine of `target`, also of a group,
  and is absent when the catalog describes the target in words. Each step has
  its `mode`, its `inputs` and, when it cannot run from the cockpit, `blocked`
  with a `reason` code;
- `latest_runs`, the newest run per operation `name` or `playbook` and `mode`.
  A direct playbook run carries only its `playbook`, which several operations
  can share. A run without `hosts` named no exact machines. A missing entry
  means that no run was recorded, not that none happened. A successful run does
  not prove current health. `requested_by` names the deployment behind a run of
  origin `service`.

## Requested checks

A deployment can also be allowed to start a check and read its result, for
example for a dashboard that offers **Check now**. This is a separate grant for
one operation in `check` or `verify` mode. It never covers `apply`, which needs
[its own grant](#requested-apply), and a fleet reader gains nothing here. The credential is a declared secret of the
same kind as for the fleet read view:

```sh
wepwawet requester grant --deployment example-panel --secret wepwawet-checks --operation disk-health --mode verify
wepwawet requester list
wepwawet requester revoke --deployment example-panel --operation disk-health --mode verify
```

The requester chooses a new UUID and sends the request under it:

```http
PUT /api/v1/checks/3f0c1f2e-7c55-4f0e-9a51-0f1f6f3c2b11
Authorization: Bearer <value>

{"revision":"<40hex>","name":"disk-health","mode":"verify",
 "parameters":{"NOSOP_LIMIT":"node1"},"expires":"2027-01-01T12:05:00Z"}
```

`revision` and the allowed `parameters` come from the operations view. `expires`
is at most fifteen minutes ahead. The executor does not start a check after it.
`PUT` and `GET /api/v1/checks/<id>` return the same document: the request,
`requested_by`, `requested_at`, `finished_at`, `status`, `reason` and the change
counts the tool reported. It never contains command output.

If an answer is lost, send the same request again or read it with `GET`. The
same ID with the same content never starts a second run, also after it expired.
Use a new ID for a new check.

| `status` | Meaning |
|---|---|
| `queued`, `running` | Not finished yet. |
| `succeeded` | Every command of the step succeeded. |
| `failed` | It started and failed or was interrupted. What it did is not known from here. |
| `rejected` | Nothing ran. `reason` is `revision_changed`, `invalid_input`, `access_revoked` or `unavailable`, which includes an expired request and a checkout in use by the CLI. |

Refused requests leave no record:

| HTTP | Cause |
|---|---|
| `400` | Malformed request, unknown field or parameter, or `expires` too far ahead |
| `401`, `403` | No grant for this credential, or none for this operation and mode |
| `404` | No such check of this deployment, or no catalog yet |
| `409` | The ID belongs to a different request |
| `410` | Already expired |
| `412` | The catalog has another revision or is older than fifteen minutes |
| `422` | The catalog does not allow the mode or the parameters |
| `503` | The controller runs something else, or credentials cannot be verified; try again |

Revoking a grant also rejects a request that no executor has taken yet. One that
is already running finishes. A deployment without any grant left cannot read
its earlier checks. They stay in the cockpit's run history.

### Requested apply

A deployment can be allowed to start one exact change. The grant names the
operation, the catalog revision and the one host it may touch:

```sh
wepwawet requester grant --deployment example-panel --secret wepwawet-checks --operation disk-health --mode apply --revision <40hex> --host NOSOP_LIMIT=node1
wepwawet requester revoke --deployment example-panel --operation disk-health --mode apply
```

The current catalog must have that revision, allow the apply and declare the
host as its only input. An operation with further inputs cannot be granted. A
deployment holds one apply grant per operation, and a new one replaces it. The
grant allows repeated requests until you revoke it or the catalog gets another
revision. It does not include `check` or `verify`.

The request is the same `PUT` with `"mode":"apply"`, the granted revision and
exactly the granted parameter. Anything else gets `403`. When the executor asks
for the work, the grant and the catalog are checked again. A withdrawn or
replaced grant rejects the waiting request with `access_revoked`, a changed or
outdated catalog with `revision_changed`.

After the grant was revoked or replaced, sending an old request again gets
`403` even if it ran. Read its result with `GET`, which works while the
deployment holds any grant. A `failed` apply may have changed the host.

## Registry protection view

The host that holds the forge deletes old container images from its registry.
Before it does, it reads `GET /api/v1/registry-protection` on the machine API.
Only a system target that declares the `onedev-state` backup source may read
it, with its own machine certificate. The view is one snapshot of:

- `pins`, the images of every deployment's accepted revision, which a detached
  deployment no longer has, and `promotions`, those of promotions that are
  open, set to merge automatically, or merged but not accepted yet;
- `compose_targets` with an active Compose unit and `retired_deployments`,
  whose units are all retired;
- `containers`, the image reference of every container on each host, stopped
  ones included, with its own `observed_at`. Every heartbeat carries this list.
  A host that cannot list its containers completely sends none, so the time of
  its last complete list ages;
- `backup_started_at`, the start of the newest `onedev-state` point that
  succeeded at both Mnemosyne destinations, or an empty string.

Wepwawet reports these facts and deletes nothing. The retention job in
The infrastructure repository decides which hosts must be present and how old a fact may be.

## Follow one change

`wepwawet reader change` tells what became of one change at every unit and
installation it concerns. Run it on the control-plane host with local database
access. It reads OneDev and local records and writes nothing.

```sh
wepwawet reader change --deployment example-app --revision <40hex>
wepwawet reader change --project example/app --source-commit <40hex>
```

The first form takes a commit of the deployment repository, such as a merge.
It is compared with its first parent, or with `--base` when a change has several
commits. The second form takes a product commit and follows the images and
registry artifacts it reported. `--package` narrows it to one full package
path. `--unit`, `--installation` and `--target` narrow either form.

The answer is one JSON document with `request`, `observed_at`, `outcome`,
`reason` and a list of `destinations`. A revision query also returns
`accepted_revision`. Each destination has its own `outcome` and `reason`,
its desired and live revision, health, and expected and live images or
installed versions. `affected: false` marks one that the change does not touch.
The overall outcome is the worst among the affected ones, in the order
`blocked`, `unknown`, `waiting`, `superseded`, `live`, `no_rollout`.

| Outcome | Meaning |
|---|---|
| `live` | The unit has the requested effect and is healthy now, or the executor currently sees the expected package installed and selected and holds the credentials the change added. |
| `no_rollout` | Accepted, with nothing to run. A unit is `retired` or `purged` by its lifecycle record. An installation or standalone credential is `retired` once its executor removed the credentials and secrets nothing else on it requests. Installed files stay until a purge. |
| `waiting` | It is not done yet, for example acceptance, an activation or an offline host. An open manual promotion and a pending retirement still need their operator step. |
| `blocked` | Something must change first, such as a freeze, a failed activation, an unhealthy unit or a missing release mapping. |
| `superseded` | A later accepted change reverted or replaced the effect. `replaced_by` names it when known. |
| `unknown` | The records do not decide it. Treat it as unconfirmed. |

A unit is compared by what its activation executes, the same identity automatic
delivery uses. A later revision that keeps the changed values still confirms
them. One that reverts them does not. The compared values can be sensitive, so
only the result leaves the command.

Some facts are not recorded per change and stay `unknown`:

- a list that was edited again after the change (`changed_again`);
- a document this build can no longer read (`history_unreadable`,
  `live_revision_unreadable`);
- changed capabilities of an existing installation (`access_not_tracked`);
- a commit without any report (`not_reported`).

For installations, `installed_version`, `selected_version` and
`running_versions` are separate facts. `live` covers the first two. It also
needs a restart when the installation declares `restart_on_update` and an older
version still runs. The other installations report `running_versions` only.

A unit that already runs a reported image does not settle the others. While its
promotion is unfinished, the units of the owning deployment that use the
promoted service stay affected. Only that service's pin counts there, even when
another service in the unit uses the same package. Units elsewhere, or with an own pin once no
promotion is pending, report `other_version_pinned` and are not affected.
When the release entry names a `unit`, the other units of that deployment
report `other_unit_promoted` and never affect the outcome, whatever they run.

A report that nothing follows ends as `mapping_missing`. `detail` names the
deployment repository and the needed entry. It is `blocked` when an active unit
uses the package, otherwise `unknown`, because the image may be meant for
publication only.

A failed read exits with an error and prints no JSON. Consumers ignore unknown
fields and treat unknown outcomes as unconfirmed.

## Revision acceptance

The repository API endpoint `POST /api/v1/revisions` is the desired-state
boundary for an attached deployment child. Except for an idempotent repeat of
the already desired commit, the submitted SHA must be the current head of the
recorded default branch.

Wepwawet fetches the document and verifies it authoritatively; CI uploads
neither the document nor a package-verifier credential. After validation, one
store transition records the revision, document digest, units, resources,
bindings, backup coverage, artifact pins, and installations as desired.

Acceptance makes active, unfrozen units eligible for [automatic delivery](unit-lifecycle.md#automatic-delivery).
The periodic controller queues the same typed work as `unit activate`; acceptance
is not proof of live state. Acceptance also has these effects:

- accepted monitor settings on matching live routes are picked up by the
  availability worker independently of application activation;

- it best-effort reconciles declared installations after the revision is
  already accepted; a reconciliation error is repaired by a later pass;
- when a previously retired owned secret is correctly removed, Wepwawet
  destroys its owned authority material before committing the revision, and
  reserves the exact instances for the duration so a concurrent revision cannot
  declare them again across that window. A failed destruction, or a catalog that
  moved under the removal while it ran, prevents the desired-state commit so the
  same revision can be retried forward; the reservation stands until it does.

An exact resubmission of the currently desired commit refetches and revalidates
that immutable document, refreshes its retained route summary, and returns
idempotent success without repeating installation or secret transitions. This
also lets a deployment CI submission job be rerun after a Wepwawet upgrade to
refresh monitor settings from an already accepted SHA. A rejected valid document
changes no desired state. Contract rejections returned as unprocessable with a
known document digest are recorded for status; lifecycle conflicts and
transient forge, registry, or authority failures are reported without becoming
desired state.

Common conflict classes include moving an existing unit or installation,
removing an active or not-yet-purged resource, changing immutable secret
identity, declaring a secret whose material an accepted removal is destroying,
unresolved consumers, unknown backup policy, listener ownership, or work still
in flight. Correct the declared lifecycle or prerequisite and submit
the new default-branch head; do not force the store past the conflict.

The success response contains deployment, commit, desired SHA, document SHA-256,
and whether the result was idempotent. Status remains the authority for later
operation and live state.

## Product OCI reports

The product CI endpoint `POST /api/v1/artifacts` records an immutable OCI
artifact report. The authenticated product repository supplies:

- a full source commit SHA;
- either one exact package path and immutable `sha256` manifest or index digest;
- or an `artifacts` list containing several unique package paths and digests
  built from that same source commit.

Wepwawet uses the product package verifier to prove every digest exists at its
exact package path before recording any member. The verifier remains behind the secret
authority; product CI never receives it through this API. A deployment or
platform repository cannot report product artifacts, and a product cannot
report a package outside its own repository.

The immutable ledger key is product repository, source commit, package path,
and digest. Repeating the exact report returns the existing row as an
idempotent success.

This endpoint verifies package identity and digest. The current implementation
does not use the report itself to prove a source commit is the default-branch
head or that a specific CI build was green; those policies remain with the
product repository workflow that calls it.

### Public inputs

An image assembled from public release assets can say which ones it contains.
The optional `public_inputs` field sits beside the `package_path` and `digest`
it describes. Include it at the top level of a single-image report or in each
member of an `artifacts` list.

```json
{
  "source_commit": "<private build commit>",
  "artifacts": [
    {
      "package_path": "git.example.com/<workspace>/<product>/<image>",
      "digest": "sha256:<image digest>",
      "public_inputs": [
        {
          "component": "seszat",
          "repository": "github.com/nostreka/seszat",
          "source_commit": "<commit that produced the asset>",
          "version": "v1.2.84",
          "asset": "seszat-server-1.2.84.tgz",
          "asset_digest": "sha256:<asset checksum>"
        }
      ]
    }
  ]
}
```

| Field | Rule |
|---|---|
| `component` | lowercase hyphen-separated name, at most 30 characters |
| `repository` | `github.com/<owner>/<name>` only |
| `source_commit` | full lowercase SHA, omitted when the producing commit is unknown |
| `version` | release tag, at most 128 characters |
| `asset` | release asset file name, at most 255 characters |
| `asset_digest` | lowercase `sha256:` digest of that asset |

One image carries at most 32 inputs and lists each combination of component,
repository, version and asset once. A report carries at most 128 images and
128 KiB.

Wepwawet verifies the private image digest as before. It records public inputs
as the publisher's declaration and does not check them against GitHub. They
belong to the exact report. Another source commit that produced the same
bytes has its own inputs.

Every successful response returns the recorded `public_inputs` of each member,
sorted by component, repository, version and asset, and repeats them at the top
level when the report had one image. The field is absent when none are recorded.
A server without this feature ignores it, so a publisher confirms support by
finding its inputs in the response.

A repeated report can supply missing facts.

- Omitting `public_inputs`, or one `source_commit` inside it, keeps what is
  recorded.
- Declaring inputs for a report that had none, or a commit that was unknown,
  records them and returns `idempotent: false`.
- Any other difference, including an added or missing input, returns `409` and
  records nothing from the whole report. Correct attribution needs a new source
  commit.

## Promotion reconciliation

After recording a report, Wepwawet looks for the attached deployment child and
reads its current default-branch `deployment.yaml`. If that document follows
the reported product package through an `x-wepwawet.releases` entry, Wepwawet
reconciles only the mapped service image digest. An entry with `unit` and
`input` changes that unit's `compose_env` value and leaves other units alone.

A release may declare `group: true`, asserting that its packages are produced
from one source commit. Only a multi-artifact report carrying exactly that set
promotes the group. A missing or mismatched member records the report as
`incomplete` without changing a branch, pull request, or desired state. A
complete group uses one stable `wepwawet/release-<release>` branch and one pull
request that updates every member digest. Releases without `group: true` keep
their independent per-service promotion behavior.

When the default branch already pins the digest, Wepwawet records the report
as `current`. Otherwise it updates the digest on
`wepwawet/promote-<service>`, `wepwawet/unit-<unit>/promote-<service>` for an
entry with `unit`, or the group's branch. A newer report for the same unit and
service supersedes the older one. A `manual` promotion waits for the
operator to merge it. An `automatic` promotion uses OneDev auto-merge and
waits for the repository's merge checks.

For an automatic promotion scoped to a unit, publish each image under
the full source commit tag in the configured `release_job`. Use a dedicated
job without build parameters. Send the artifact report from a dependent job
after publication succeeds. A report during publication opens a manual
proposal. Repeat the same report after completion to request verification.

Wepwawet checks each package against the build OneDev attributes it to.
The build must belong to this product, match the configured job and source
commit, and have succeeded on the current `main` head outside a pull request.
The tag must resolve to the reported digest and the publication must remain
unchanged across the lookup. Missing or ambiguous evidence, a stale commit,
or a failed provenance read leaves the proposal for explicit merge. This
also applies on refresh. The initial registry check is still required to
accept a report. `ship` never merges unit proposals itself.

Wepwawet reuses the pull request while its base is current. When the base
moves, the next report replaces the request and rebuilds the branch from the
new head. The replacement gets a new number and contains only the requested
pin changes. Wepwawet checks the submitter and branch history first. It leaves
drafts, other people's requests and unrecognized commits alone.

Accepting a new deployment head refreshes open automatic promotions so OneDev
can test a fresh merge preview, including after a buildspec-only change.
Pausing auto-merge in OneDev skips this refresh. A new unit report still
updates the proposed image and description while keeping the pause. Manual promotions
refresh only after a managed sibling lands and keep their manual policy.
Refresh skips any target whose pin has changed since its base.
If OneDev fails between discard and
replacement, repeat the product's artifact report to recreate the request.

A merged promotion becomes `current` when the deployment revision with that
package and digest is accepted. Removing its target supersedes its promotions.
Reverting the document can restore the newest matching report to `current`.
An unrelated report with the same bytes does not acquire that provenance.

On startup and every minute, Wepwawet reads OneDev to reconcile merged and
discarded requests and fill in missing project-scoped numbers in batches.
This check never writes to OneDev.

Hand-authored accepted revisions may move only part of a release group. Status
therefore follows every accepted service digest, reports an unreported digest
with unknown provenance, and sets `skew=true` until a complete group promotion
realigns the source commits. It never leaves an older attributed artifact
looking current merely because the replacement digest was not reported.

Promotion state is value-free:

| State | Meaning |
|---|---|
| `unmatched` | recorded report has no reconciled release mapping |
| `incomplete` | verified release-group member whose report did not carry the whole group |
| `open` | manual promotion pull request is open |
| `auto_merge` | automatic promotion is waiting on ordinary merge checks |
| `merged` | OneDev reports the request merged, but its deployment revision is not yet accepted as desired |
| `discarded` | OneDev reports the promotion pull request closed without merge |
| `current` | an accepted deployment revision selects this attributed report |
| `superseded` | a newer open or current report replaced this one, or its service pin was removed from accepted desired state |

The report is persisted before promotion reconciliation. If reading or editing
the deployment repository fails, the API explicitly reports that the artifact
was recorded but promotion could not be reconciled. Fix the dependency and
repeat the exact report; ledger idempotence prevents a duplicate and gives
promotion another pass.

`wepwawet status` lists the newest report of each package, the current one and
those whose promotion is still under way. Older superseded, discarded and
unmatched reports remain in repository-scoped status. Each line has the source
commit, package, digest, promotion state,
deployment repository, service, unit when the entry names one, release group, and the project-scoped pull
request reference (`#<number>`) and link (`pull_request_url`) when known, or
`pull_request=absent`. It never reports OneDev's internal pull request id,
repository bearer, or package publisher value.

## Safe interpretation

```text
product report -> promotion pull request -> accepted deployment revision
                                              |
                                              v
                                     automatic unit activation
                                              |
                                              v
                                             live
```

These are four different transitions. Do not describe a reported artifact as
deployed, a merged promotion as desired, an accepted revision as activated, or
an activated operation as live until the corresponding readback says so.

See [Deployment contract](deployment-contract.md) for the declaration boundary
and [Unit lifecycle](unit-lifecycle.md) for the runtime transition.
