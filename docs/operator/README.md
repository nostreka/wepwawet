# Operator documentation

This documentation describes the supported behavior of the current Wepwawet
build. Start with the [operating model](model.md): most costly mistakes come
from treating desired state, queued work, and live state as if they were the
same thing.

Use these authorities when references disagree:

1. the current binary and strict parsers define implemented behavior;
2. `wepwawet --help` defines exact commands and flags;
3. these pages explain concepts, capability contracts, failure boundaries, and
   safe interpretation;
4. environment repositories own environment-specific facts and critical
   runbooks;
5. planning documents do not describe current operator behavior unless it has
   landed here.

## Capability index

The index accounts for every implemented operator capability. Use
`wepwawet --help` for exact syntax and the focused reference for behavior,
failure boundaries, and safe interpretation.

| Capability boundary | Includes | Focused reference |
|---|---|---|
| Owner cockpit | independent passkey login, fleet diagnosis, reviewed unit activation, repeat installation and configured backup, durable submissions | [Operator cockpit](cockpit.md) |
| Operating model and status | authorities, identities, desired/operation/live state, drift, forward repair, retirement, purge, value-free status and health | [Operating model](model.md) |
| Current problems | concise fleet or deployment diagnostics, execution-lane blockers and suggested next commands | [Current problems](problems.md) |
| Operation tracking | inspect and wait for durable work, ordered fleet and host-application progress, activation waiting | [Operation tracking](operations.md) |
| Repositories, revisions, and delivery | repository binding and credential rotation, deployment create/attach/detach, scoped agent views, granted fleet read view, preflight, revision impact/acceptance, product artifact reporting and grouped promotion | [Repositories, revisions, and delivery](repositories-revisions-and-delivery.md) |
| GitHub and GHCR | installation on GitHub instead of OneDev, signed Actions identity, image origin, setup | [GitHub and GHCR](github.md) |
| Deployment contract | strict Compose and `x-wepwawet`, release groups, services, units, resources, volumes, routes, monitoring, analytics, backups, installations, validation | [Deployment contract](deployment-contract.md) |
| Unit lifecycle | activation and readiness, fleet activation, live and current-health readback, retirement, purge, volume inspection | [Unit lifecycle](unit-lifecycle.md) |
| Targets, executors, and installations | enrollment, capability grants, addresses, durable operations, user executors, application packages, agent installation and ordinary user configuration | [Targets, executors, and installations](targets-executors-and-installations.md) |
| Application packages | package manifest, CLI and desktop launchers, build and publication | [Application packages](application-packages.md) |
| User configurations | ordinary file and directory mappings, package publication, safe ownership transfer, selection and drift repair | [User configurations](user-configurations.md) |
| Routes, publications, and service grants | HTTP/H2C routes, TCP/UDP listeners, DNS/TLS, availability, analytics, readiness, target and fleet connectivity | [Routes, publications, and service grants](routes-publications-and-service-grants.md) |
| Secrets, databases, and IAM | owned/imported/exported/issued resources, rotation, PostgreSQL resources and OIDC/PAT adapters | [Secrets, databases, and IAM](secrets-databases-and-iam.md) |
| Human IAM | stable human provisioning, explicit invitation, exact application role grant/revoke | [Human IAM operations](iam-humans.md) |
| Artifacts | OCI product reports and promotion, generic artifact publication/import, retention, selection, fetch, deletion and garbage collection | [Artifacts](artifacts.md) |
| Backups and restore | policy catalog, coverage, scheduled/manual/planned captures, foundation and recovery-seed points, read-back proofs, application database restore generations | [Backups and restore](backups-and-restore.md) |
| Fleet SSH policy | revisioned host identity and route catalog, selected-policy status and deterministic OpenSSH client rendering | [Fleet SSH policy](ssh-policy.md) |
| Recovery workbench | the official ephemeral recovery VM: launcher, named host boundary, live input verification, material sealing, candidate physical recovery root, sheet, activation | [Recovery workbench](recovery-workbench.md) |
| Platform plane | platform repository, strict document, compiled adapters, plan, apply, adoption, interrupted-apply recovery, retirement and purge | [Platform plane](platform-plane.md) |

## Reference scope

These are capability references, not end-to-end deployment runbooks. Runbooks
will be added after their workflows have been exercised from start to finish
and the operational choices are known rather than guessed.
