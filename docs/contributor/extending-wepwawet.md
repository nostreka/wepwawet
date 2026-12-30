# Extending Wepwawet

Use these maps to find the smallest complete change. Not every change touches
every layer, but public behavior is incomplete if its declared input, durable
transition, execution, finalization, or readback is missing.

## Operator CLI command

Add dispatch and exact help text in `internal/cli`, then compose the owning
store or adapter behavior. Ordinary unit activation belongs in
`internal/activation`, shared with other operator surfaces. Keep lifecycle
rules out of CLI glue. Update the
relevant operator capability page when public behavior changes; exact flags
remain authoritative in `wepwawet --help`.

## Deployment-contract capability

Start at strict types and validation in `internal/contract`. Carry an accepted
declaration only through the layers it requires:

```text
contract -> revision persistence -> bundle -> typed target work
         -> result finalization -> status
```

Add a store migration only if persisted shape changes. A field must not be
accepted before its runtime and readback semantics exist. Validate normative
examples with the production parser.

## Target or executor operation

Define a stable type and payload, queue it durably, expose it only to the
correct role, dispatch it behind the local journal, return a sanitized
structured result, and finalize it in `internal/machine` and `internal/store`.
The same operation and step identity must return the journaled terminal result
instead of repeating mutation.

The system target and user executor are distinct closed lanes. Do not add an
operation to both merely because they share polling and journal mechanics.

## Platform adapter

Extend the strict platform document and resource projection, implement
`platform.Adapter`, and wire the concrete adapter in the CLI composition root.
Preserve owned, observed, immutable, and prerequisite field classes. Planning
must remain read-only, apply resumable, adoption exact, and retirement ordered
opposite to dependencies. `Inspect` must stay side-effect free: recovery calls
it on an interrupted operation's resources before closing it.

## Store migration

Append the next embedded migration as `NNN_name.sql`; do not edit historical
migrations. The three-digit prefix is the migration version, so the embedded
set must stay a gapless `1..N` sequence with exactly one file per version —
opening the database refuses a prefix that is duplicated, skipped, or not
exactly three decimal digits, and refuses a database that already applied a
version this build does not define. Keep store
opening compatible with the existing WAL, foreign-key, and serialized-writer
model. Add upgrade coverage only for the realistic persisted-data regression
introduced by the change.

## Status projection

Read through the owning store query or sanitized observation. Do not contact a
target or secret authority ad hoc while rendering status. Keep desired,
operation, and live/observed fields visibly distinct, and never expose a secret
value.

Agent-facing views use the same projections behind an authenticated repository
scope. Add a logical identity once, then make status, problems, history, and
impact narrow it consistently. Keep operation payloads/results and provider
credentials out of all four surfaces. Impact must reuse production validation
inside a rolled-back transaction rather than maintaining a weaker parser.

## Background provider reconciliation

Derive provider-independent desired resources from durable accepted or live
state, reconcile through a focused adapter, verify readback, and store a
sanitized receipt or coded problem. Run this outside revision acceptance and
unit activation so an unavailable monitoring or analytics provider degrades
observability without blocking delivery. Destructive provider cleanup remains
an exact, explicit lifecycle operation.

## Verification

Choose representative tests at the seam you changed, then run the repository
checks from [CONTRIBUTING.md](../../CONTRIBUTING.md). For an end-to-end public
change, useful existing evidence usually spans its parser or store transition
and its final execution/readback boundary; it does not require testing every
private helper.
