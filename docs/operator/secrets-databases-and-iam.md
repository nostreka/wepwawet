# Secrets, databases, and IAM

Wepwawet manages credentials as logical resources. A deployment document names
the resource, its owner, lifecycle, and delivery sink; it never contains the
secret value or a provider-specific authority path.

Read the [deployment contract](deployment-contract.md) for the exact YAML
grammar and [routes, publications, and service grants](routes-publications-and-service-grants.md)
for the network boundary created by an imported endpoint or database grant.

## The value boundary

The control plane stores identities, generations, grants, leases, operation
state, and value-free activation payloads. Secret values are fetched or issued
only while materializing a concrete target:

- an owned generated value lives under a deterministic authority identity;
- a database credential is issued by the target-local PostgreSQL adapter;
- an OIDC client secret or Login PAT is issued by the IAM adapter on the issuer target;
- a value reaches only the target and workload that hold the corresponding
  declaration and grant;
- status, operation results, logs, manifests, and stored step payloads remain
  value-free.

The OIDC issuer's `public_key` is deliberately public verification material,
not a credential. Private keys, System JWTs, PostgreSQL administrator
credentials, OpenBao paths, and generated values do not belong in
`deployment.yaml`.

Do not use `compose_env`, top-level Compose secrets, host paths, or command-line
arguments as alternate secret channels. The strict document rejects the first
two; the latter two bypass the managed ownership and cleanup model.

## Implemented resource families

| Source and type | Logical owner | Concrete materialization |
|---|---|---|
| `generated` `password` | producer deployment or producer unit | one scalar authority generation |
| imported password export | producer deployment | the producer generation delivered to an authorized consumer |
| `dynamic` `database_credentials` | consumer binding | expiring PostgreSQL login for one service binding |
| `issued` `database_credentials` | consumer unit and alias | durable PostgreSQL owner login, rotated in place |
| `issued` `oidc_client` export and import | consumer unit and alias | OIDC application, roles, metadata, and optional client secret |
| `issued` `password` with `issuer: oidc` | issuer unit | Login PAT for that same unit |
| OIDC import with `validates` | referenced client trust domain | issuer, client id, audience, and role-claim metadata; no application or credential |
| `global` `password` | Wepwawet platform | one shared authority generation delivered only to opted-in workloads |
| `supplied` `password` | declaring deployment | operator-supplied generations delivered to the application and agent installations that bind an alias |

`service_endpoint` also uses the secret declaration and grant machinery, but
it carries endpoint identity rather than a secret value. Its runtime behavior
is documented with service grants.

An existing alias cannot be rebound to a different source, import target, type,
or scope. Retire and remove the old identity first. The one implemented
exception is a retired database import moving between matching dynamic and
issued sibling exports from the same provider; that preserves the
consumer-derived logical database while changing its credential mode.

## Owned passwords and adoption

A generated password declares an explicit `scope` (`deployment` or `unit`) and
`rotation: manual`. The first activation creates generation 1 only when the
logical authority identity has no value. Ordinary reconciliation therefore
does not replace a password.

To initialize the same identity from an existing value, adopt it before the
first activation:

```sh
wepwawet secret adopt --deployment <name> --secret <id> [--unit <name>] < value-file
```

The command reads one non-empty, single-line value from standard input. It does
not print the value. Adopting the value the identity already holds is
idempotent and reports its current generation; a different value is rejected
rather than overwritten. Replace an existing generation by
[rotating](#rotation) it with `--value-stdin`. `--unit` is required for a
unit-scoped resource and invalid for a deployment-scoped one.

A `supplied` password uses the same adoption command for its first generation
and is never generated: until it is adopted, status reports the bound alias as
`absent` and the installation stays installable without it. Replacement reads
the next value the same way:

```sh
wepwawet secret rotate --deployment <name> --secret <id> < value-file
```

This writes the stdin value as the next authority generation and catalogs it.
Empty input is refused before the authority is touched, and the command never
falls back to a generated value. There is no durable rotation plan because a
supplied password has no unit participants; the installation secret controller
delivers the new generation to every bound installation on its next pass, and
nothing is restarted.

`wepwawet secret adopt --global cloudflare-dns` initializes the shared workload
DNS credential once. A deployment may bind it through a local alias whose
source is `kind: global`, `id: cloudflare-dns`; it cannot name another global
identity or authority path. The separate `global/registry-pull` credential is
target infrastructure and is never a workload binding. Adoption records the
generation only; it never activates or redeploys a workload.

### Adopting an installation import

Before retiring a unit that supplies installation passwords, declare a private
`supplied` password in the consumer deployment. Bind it under a second alias
on the installations that already receive the unit import. Keep their existing
aliases. Check the accepted consumer SHA and the live producer and installation
generations, then run the local operator command once per password.

```sh
wepwawet secret adopt-import --deployment <consumer> --revision <accepted-sha> \
  --from <import-id> --generation <live-version> --secret <supplied-id>
```

`--from` names the consumer's declaration. Its active grant selects the producer
unit. Every destination installation must already hold the requested generation
under a retained alias on its current executor. The authority adapter checks
the source version and initializes the destination without exposing either
value. The catalog checks the grant, revision, deliveries and rotation state
again before publishing generation 1. On interruption, inspect both sides.
The same value at generation 1 permits a retry. A different value or later
generation stops adoption.

Check delivery of both aliases before switching the stable alias. The two
identities rotate independently, so keep the source stable during the move.
For other installation consumers, export the new password with `locality: fleet`
after adoption and use new import IDs. These imports cannot bind to services.
Check the consumers before retiring their old imports.

## Bindings and live generations

An ordinary active resource needs a service or installation binding. Each service
binding chooses exactly one destination and can limit delivery to named Compose units
using `units`. An import can restrict all its bindings with its own `units`
list. See the [deployment contract](deployment-contract.md#managed-secret-binding)
for how the two lists combine.

- a scalar environment variable or one scalar file inside a file bundle; or
- a complete mapping of requested structured parts to environment variables or
  files.

Every service binding declares `on_change: redeploy`. The target writes material to a
mode-0600 file under its mode-0700 unit state, replaces generations atomically,
and derives the Compose override. The deployment document names only the
container destination.

`wepwawet status` reports both `version` and `live_version` for each concrete
secret instance. `version` is the desired authority generation. `live_version`
is the generation a successful activation reported materializing; `absent`
means there is no confirmed live materialization. A desired version must not be
treated as evidence that a workload is using it.

## Rotation

Start a manual rotation by logical identity:

```sh
wepwawet secret rotate --deployment <name> --secret <id> [--unit <name>]
```

A deployment-scoped rotation includes the declaring deployment's own units and
the active consumers importing its export. A unit-scoped rotation includes only
the named authority instance. An ordinary import is rotated at its producer; an
imported OIDC client is the exception, because the consumer owns its issued
application credential: it is rotated at the importing deployment, which
reconciles the client on every active unit that binds the alias. A
resource-server binding holds no credential and cannot be rotated.

Before changing authority state, Wepwawet records one durable rotation with a
fixed `from_version`, `to_version`, and participant set. It then advances the
authority generation and queues participant activations, at most one at a time
per available target lane. A second open rotation of the same producer identity
is refused.

The automatic delivery pass settles open rotations every minute. A participant
whose target lane was busy is queued once the lane is free, so several
rotations on one target converge on their own. A participant whose unit's
latest successful activation already delivered `to_version`, for example
through an ordinary upgrade, succeeds without another redeploy, including one
whose own activation failed earlier. Settlement never writes a generation.

Status exposes the rotation id, overall state, generations, and participant
counts. If an activation fails, the rotation becomes `failed` and no later
participant is started automatically. `wepwawet problems` lists a failed
rotation as `rotation_failed` and an open one without a queued participant, for
example behind a payload whose desired revision has moved, as
`rotation_stalled`. A pending or queued participant also refuses a freeze of
its unit. Repair the underlying cause and resume the same plan:

```sh
wepwawet secret rotate --rotation <rotation-id>
```

For deployment-owned secrets, resume recompiles unfinished participants from
current desired state but keeps the original target generation. It never
advances to a third value. Completed or no-longer-active participants are reused
or skipped. A successful replay of a completed rotation only reports its stored
result.

An owned generated password can instead take its next generation from an
externally provisioned value, such as a service account password set outside
Wepwawet:

```sh
wepwawet secret rotate --deployment <name> --secret <id> [--unit <name>] --value-stdin < value-file
```

This uses the same durable plan and participants and writes the single-line
stdin value to the authority as `to_version`; it never appears in output,
operation records or SQLite. The plan records that its value is supplied.
Resuming it with `--rotation` observes the authority only: while it is still at
`from_version`, resume refuses and asks for the value instead of generating
one. Rerun the same command to continue that plan. A retry after the value
already landed reuses its generation, and a different value is refused. An open
generated rotation cannot be continued with `--value-stdin`, nor a
supplied-value rotation without it. Any other secret type rejects the flag.

Global platform credentials accept their next value through stdin:

```sh
wepwawet secret rotate --global <id> < value-file
```

Rotating `global/cloudflare-dns` records a durable participant for every active
unit whose last successful activation binds it, then queues ordinary redeploys.
Each participant replays that last proven bundle, so a pending desired revision
is not activated as a side effect. Busy targets remain pending, and a failed
redeploy resumes the same participant even though failed activation withdraws
the unit's live-SHA claim. Inert units remain inert. Status reports the platform
generation and each consumer alias's desired and live generations.
`global/registry-pull` instead follows its target-level Docker-auth path.

## Imports, exports, and grants

An export makes a producer-owned logical resource importable. A consumer names
it as `deployment/<producer>/<resource>` under its own local alias, or as
`deployment/<producer>/<unit>/<resource>` when the export is a unit-scoped
password and the consumer must say which instance it consumes. It does not
repeat producer-owned type, scope, rotation, lease, endpoint, or export fields.
The producer, unit and resource an import names are its identity: moving an
existing alias to another instance is an identity change, not an edit.

The import creates a value-free grant, which is the record delivery follows.
Target-local resources require a resolvable provider unit on each consuming
unit's target. A unit-scoped fleet password export is authorized per instance.
Its producer must be active. Within the same deployment, bind the generated
password on its producer unit and deliver the alias only to other units.
Either sibling can initialize the shared generation during activation, so
mutual imports work on the first deploy. Rotating an instance reaches its
consumers. That instance cannot be
retired or dropped until the consumer removes its import alias. Retiring the
alias suspends its grant; that grant still protects the producer instance until
removal confirms that live and pending delivery has been withdrawn. Consumer
retirement and removal remain available even if the producer already withdrew. A fleet OIDC issuer additionally requires exactly one
active provider unit across the fleet. An application or agent installation can
consume an unscoped password import from another deployment. It receives the
producer's generation in its own credential directory. An existing OIDC issuer may move
monotonically from `target` to `fleet` without detaching its consumers when its
identity, endpoint, issuer and public material stay unchanged. Other locality
changes remain blocked while grants exist. An export cannot be retired, removed
or lose an in-use capability while consumer grants still exist.
Consumers must retire and remove their imports first.

Retiring an import withdraws delivery and the runtime grant but does not destroy
the producer's authority material. Retiring an owned resource stops new
delivery while retaining its authority material for the second lifecycle step.

## PostgreSQL resources

A target-local PostgreSQL provider can expose two sibling credential modes for
the same adapter endpoint:

| Mode | Credential owner | Lifetime and replacement |
|---|---|---|
| dynamic | one consumer service binding | lease with `ttl` and `max_ttl`; replacement begins at `rotation.before_expiry` |
| issued | one consumer unit and imported alias | non-expiring login shared by bindings of that alias; password changes at `rotation.interval` |

The first activation of either mode creates or reuses one database for the
stable identity `<consumer deployment>/<unit>/<alias>`, plus a stable owner
role. Wepwawet records whether the live generation was `created` or `reused`;
it never guesses from the catalog. Consumer-requested extensions are
limited to the compiled allowlist and are installed by the provider adapter,
not by granting the application elevated rights.

In dynamic mode, each binding receives a separately revocable login. The target
renews and replaces leases directly against its narrowly scoped authority
policy. Central records lease generation and timing metadata without usernames
or passwords. OpenBao revokes a dynamic login in one PostgreSQL transaction.
The management role temporarily inherits that login’s privileges to transfer
owned objects to the durable owner. It cannot switch into the login.
Dropping the login removes the grant, and a failed transaction rolls it back.
The same rule covers dump and load jobs.

In issued mode, one durable owner login belongs to the unit and alias,
and all bindings of that alias materialize its current generation. Wepwawet
schedules the rotation and asks OpenBao to replace the password as part of
activating the consumer. The target reads the last rotation time from the
active OpenBao node before requesting rotation there. It connects to the
cluster IP on the configured API port, keeping the API hostname for TLS.
If leadership changes during the read, activation stops. After rotation
the target waits up to ten seconds for a newer rotation time. While
an OpenBao standby catches up it repeats only the read. An unconfirmed
credential stops activation before Compose starts the new containers.
Failed scheduled deliveries retry the pending
generation. Wepwawet repeats a failed automatic replacement of any database
credential five minutes later. After twelve failed activations in a row it
waits 30 minutes between attempts. Accepting a repaired revision or activating
the unit explicitly does not wait.

The target retains its OpenBao parent token in `authority/token.json` beneath
its state directory, with mode `0600`. While dynamic leases exist, the target
checks the parent renewal deadline once per minute even during a long backup.
Database lease changes remain serialized with activation. After a restart the
target renews the same token before use. Transient authority failures preserve
the session for retry.
The token must be saved before credentials can be issued. An expired or revoked
parent requires a new login and replacement of its affected dynamic leases.

Retirement revokes leases or disables the issued login, but retains the logical
database and owner role. This lets a retired import be activated against its
matching sibling mode without copying data. A consumer database is destroyed
only by purging its retired unit. A PostgreSQL provider unit cannot be retired
or purged while it still holds unpurged consumer databases.

### Database generations and restore

The live database starts at generation 1. Status reports the alias, generation,
recorded origin, and derived database and owner names. Restore reserves the
next generation and queues a recorded backup to be loaded beside the live
database:

```sh
wepwawet restore database \
  --deployment <name> --unit <unit> --backup <declaration> --run <run-id>
```

The operation requires an active unit, a backup-capable target, a recorded
successful run belonging to that declaration, and database coverage. Retrying
an interrupted load reuses the reserved generation and completes its missing
proof; a later restore of the same alias takes that reservation over, so only
the operation currently holding it can prove a load. Reservation happens before
the load, so status reports
`reserved_generation=<n> loaded=false` until the exact `database.restore`
operation completes successfully; only then does it read `loaded=true`. A
successful load still does not switch the consumer, and the current generation
remains live.

Switch only after the load is proved and the restored database has been
inspected by the applicable environment procedure:

```sh
wepwawet restore switch \
  --deployment <name> --unit <unit> --alias <database-alias> \
  --confirm <name>/<unit>/<database-alias>
wepwawet unit activate --deployment <name> --unit <unit>
```

The switch refuses a generation that is only reserved, so a failed queue, a
failed load or a still-running restore cannot move a consumer. It changes the
desired database generation and may interrupt service; the following activation
materializes its connection parts. The switch command alone does not prove the
workload has moved.

## OIDC clients, resource servers, and Login PATs

An OIDC issuer export declares the management endpoint, a lowercase
`system_user`, public RSA verification material, target locality, and an issued
rotation interval. The private System-user key remains platform configuration.

The issuer export may also declare its instance login policy.
`login_policy.default_redirect` is a route reference such as
`account.http:/account` for where a sign-in without an application lands.
The optional `login_policy.public_registration` says whether a visitor may
create an account or a whole organization without an invitation. ZITADEL keeps
these as two settings, `allowRegister` in the login policy and
`disallowPublicOrgRegistration` in the instance restrictions, and the
declaration sets both. Whoever registers an organization becomes its owner, so
an invitation-only issuer declares `false`.
Once the issuer unit is ready, its activation reads these settings and writes
nothing when they already match; otherwise it writes the policy exactly as read
with only the declared fields changed and verifies the readback. Settings the
declaration does not name stay as the instance has them.

An interactive consumer import declares `application_type`, `confidential`, one
or more `redirects`, a `post_logout`, and at least one role. `web` is the default
application type, preserving declarations that omit the field. A Web URI is
either a route reference, which activation resolves against the consumer unit's
published routes, or an exact canonical `https://` URI, which activation
registers as declared. The absolute form serves a Web app the unit does not
publish itself, such as one shared hosted Web that signs in to clients of
several deployments; each deployment keeps its own IAM project, audience and
roles. A `native` application is public and uses exact absolute private
custom-scheme URIs. Wildcards, Web schemes and platform-owned schemes are not
accepted for native callbacks. Activation reconciles the consumer deployment's
IAM project and one application per unit and local alias with the complete URI
set, including its roles. Changing the list updates the existing application in
place and does not rotate its client secret.
It materializes `issuer`, `client_id`, `audience`, `scopes`, `role_claim`, and
for a confidential Web application `client_secret`. A native application uses
authorization-code PKCE and refresh tokens with no client authentication or
client secret. Rotating a confidential Web import regenerates its issued
application secret and activates its ordinary bindings.

The issuer deployment may import its own client export for a surface of the
identity system itself, such as Account. That self-import alone may declare no
roles, because it serves every signed-in person and authorizes no product;
every other interactive client must name its roles. No other export of a
deployment is importable by that deployment. The issuer's activation reconciles
such a client the way it issues the Login PAT: the services binding it start
only after the rest of the unit is ready and the client exists.

The consumer deployment's IAM project is the authorization trust domain. Its
clients share an audience and role authority. Separate deployments, rather
than `client_id` or `azp`, are the boundary when clients must not share
authorization authority.

A resource server imports the same issuer but sets
`validates: deployment/<deployment>/<unit>/<client-alias>` and no interactive client
fields. It receives only `issuer`, `client_id`, `audience`, and `role_claim`:
`client_id` is the public identifier of exactly the referenced application, for
a resource server that checks a token's `client_id` or `azp` and for a public
bootstrap that hands that client to native apps. It never receives `scopes` or
a client secret. Wepwawet proves that the referenced alias is an active
interactive client at revision acceptance and again resolves it at activation;
it creates no application and holds no credential to rotate.

A Login PAT is an issued scalar password with `issuer: oidc`, `scope: unit`, no
export, and an interval. Activation starts the issuer management subgraph,
journals and issues the PAT, materializes it, and only then starts the dependent
Login service. Old attributed PATs are revoked as generations advance. Its
generation is adapter-owned; it does not use the generated-password authority
path.

Unit retirement deactivates the interactive OIDC applications named by its
cleanup revision; unit purge removes those applications. Resource-server
retirement does not alter its referenced client. If the authority no longer
contains a referenced client, activation fails rather than materializing
unusable validation metadata.

Current limitation: retiring or removing only an OIDC import while its unit
remains active withdraws the binding material but does not deactivate or delete
the already-created application in the IAM provider. Unit lifecycle cleanup
can act only on applications still named by the revision it compiles. Do not
interpret declaration removal as provider-side deletion; account for the
retained application through the owning environment procedure.

## Retirement and destructive cleanup

Resource withdrawal is two-stage:

1. remove every binding, set `state: retired`, submit the revision, and activate
   every affected unit so live materialization and grants are withdrawn;
2. remove the declaration in a later revision.

An active declaration cannot disappear. A retired declaration cannot disappear
while any unit still reports it materialized or an older queued activation can
still write it. An exported resource cannot disappear while grants remain.

Removing an imported alias deletes only consumer catalog and grant ownership.
Removing an owned password destroys its deterministic authority generations
before the revision commits. The exact instances are reserved first, and while
that reservation stands no revision may declare those secrets and no activation
may catalogue a generation for them, so nothing brings back a declaration whose
material is disappearing. If destruction fails, or the removed set changed while
it ran, revision acceptance fails and leaves the declaration retired and still
reserved; repair the authority and resubmit the same removal, which destroys
idempotently, commits and releases the reservation. Declaring such a secret
again before the removal completes is refused as a conflict.
Database contents and OIDC applications follow unit retirement/purge semantics
described above, not generated-password deletion.

## Reading failures safely

- A successful revision changes desired declarations; it does not materialize
  them. Check the participant operation and live generation.
- A failed activation clears the unit's live SHA and does not advance the
  participant's live secret generation. Repair forward and resume the recorded
  operation or rotation.
- A pending or failed rotation is intentional durable state. Do not start a new
  rotation or manually replace the authority value.
- A present restored database generation is not selected or live. Switch and
  activate are separate, explicit steps.
- An answering provider endpoint does not prove a grant, lease, IAM application,
  or binding is live. Use Wepwawet's value-free status and operation state.

Concrete provider addresses, credentials, authority paths, and recovery
approval procedures belong to the owning environment repository. This page
documents the implemented Wepwawet boundary only.
