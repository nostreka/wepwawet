# Operating model

Wepwawet separates intent, work, execution, and readback. An operator must keep
those states separate: a valid accepted document is not proof that work was
queued, and a queued operation is not proof that its requested state is live.

## Authorities

| Question | Authority |
|---|---|
| What behavior does this build implement? | repository code, strict parsers, and tests at the running revision |
| What is the exact CLI syntax? | `wepwawet --help` from that build |
| What state does Wepwawet want and observe now? | central Wepwawet store and its scoped status/readback |
| What secret value exists? | the configured secret authority or constrained target-side delivery boundary; never status or the central store |
| What should exist in an environment? | the repository that owns that environment's desired state |
| What is a strict environment fact or critical runbook? | the environment catalog or runbook repository |
| What may be built later? | planning records; these are not current operator instructions |

## Identities

Wepwawet acts on exact identities rather than convenient display names:

- a bound repository has a stable forge/project identity; its path and default
  branch are refreshed forge metadata;
- a deployment is attached to the expected repository relationship rather
  than inferred from an arbitrary path;
- a unit is identified by deployment and unit and is placed on one target;
  changing that target in place is rejected;
- a target or executor authenticates with an exact enrolled mTLS URI identity
  and may receive only work allowed for its role and capabilities;
- artifacts are selected by immutable digest and their bound source identity;
- secret, database, IAM, route, and grant status carries logical identity,
  ownership, generation, and lease metadata, never a secret value.

Confirmation arguments on destructive commands are identity checks, not
ceremony. Match them to the object status reports before proceeding.

## State layers

### Desired

Desired state is the latest accepted intent persisted by the control plane. A
deployment revision becomes desired only after Wepwawet fetches the exact
repository commit and passes strict contract and store validation.

An active unit may declare a [version freeze](deployment-contract.md#frozen-versions)
at its exact current live revision with a reason. The latest accepted document
then explicitly wants that unit to retain the pinned revision, even while a
sibling develops newer code. A different deployment SHA is not by itself an
unfinished rollout or authorization to upgrade every unit.

After revision acceptance, the server automatically compiles and queues real
changes to active, unfrozen units. `unit activate` remains the explicit retry
and immediate activation path. Metadata-only differences do not restart units
or rewrite successful live provenance. Acceptance also has other lifecycle effects: it best-effort reconciles declared installations,
and removing a correctly retired owned secret can remove its authority
material. Treat submission as a real desired-state mutation, not a dry run.

### Operation

A mutation crossing a machine or provider boundary is represented as durable,
typed work. Target operations use `queued`, `running`, `succeeded`, or `failed`
states. Multi-step operations preserve ordering where one participant or
resource depends on another.

Targets and executors long-poll the machine API. Each records delivered
operation and step identity in a local journal. Redelivery of a completed step
returns its stored result instead of repeating the mutation.

### Live and observed

Live means a requested runtime transition completed and Wepwawet accepted its
readiness result. It is not synonymous with desired or succeeded-at-one-step.
A failed unit activation leaves desired unchanged and can clear the previous
live SHA because containers may already have changed.

Observed state is readback from a target, executor, or provider. It reports
what Wepwawet could establish without turning observation into authority.
Status may therefore show all three at once:

```text
desired revision -> operation state -> live or observed state
```

Read from left to right when diagnosing a discrepancy. Do not infer a missing
middle transition from a desired SHA, or infer current desired intent from an
old live SHA.

The server periodically requests current unit health from targets and stores
the latest value-free observation separately from activation results. Units
activated before this capability was introduced remain observable because the
target can derive their health definition from its owned Compose state. Route,
publication, and listener readback likewise carries the owning unit and current
availability facts. These observations can reveal drift; they do not silently
change desired state or queue repair work.

Agent-facing scoped views preserve the same separation. `status` presents
desired, live, and runtime facts; `problems` reduces them to coded
actionable diagnostics; `history` is bounded and excludes operation payloads
and results; and `impact` evaluates an exact candidate revision through the
ordinary acceptance preflight without committing it.

## Drift and repair

Drift is a difference between persisted desired/bound state and a current
runtime or provider observation. It is not automatically an error: observed
fields may be informative, while owned fields are corrected and immutable
identity differences are blocked.

The normal repair model is a forward fix:

1. identify which layer first disagrees;
2. correct desired input or the missing prerequisite;
3. repeat the explicit operation;
4. confirm the new terminal result and readback.

Wepwawet does not provide one rollback transaction spanning repositories,
secret authorities, Docker, DNS, storage, and external providers. Do not
describe a failed attempt as rolled back unless the relevant capability
explicitly guarantees that result.

## Retirement and purge

Retirement and purge are separate lifecycle boundaries.

- **Retirement** removes an object from active use while retaining enough
  identity and state for safe dependency checks and deliberate cleanup.
- **Purge** removes retained Wepwawet-owned runtime or provider state and is
  explicit, preconditioned, and exactly confirmed.

For units, the document must first desire retirement; `unit retire` crosses the
runtime boundary, and `unit purge` is available only after the retirement and
dependency conditions hold. Platform resources similarly have active,
retired, and explicit purge states. Installation retirement is declarative. `installation purge` removes owned
application packages after retirement, refuses running material, and preserves
user data. Agent configuration purge is unsupported.

Removing a declaration is not a general-purpose shortcut around retirement.
Follow the capability's current lifecycle checks and read status after every
terminal transition.

## Secret-value boundary

The central store, target bundles, operation metadata, logs, and status must
remain value-free. They may contain logical identifiers, generations, leases,
digests, or constrained references needed to obtain a value at its delivery
boundary. If an operator-facing output appears to contain a credential or
secret value, treat that as a security defect rather than useful readback.
