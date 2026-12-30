# Contributor documentation

Wepwawet is easiest to change safely when followed as a flow rather than read
as a directory tree.

1. Read [Architecture](architecture.md) for runtime roles, authority boundaries,
   durable stores, and the deployment-to-readback path.
2. Use [Extending Wepwawet](extending-wepwawet.md) to find the layers a public
   change normally crosses.
3. Read the relevant [operator capability](../operator/README.md) before
   changing its behavior.
4. Follow [CONTRIBUTING.md](../../CONTRIBUTING.md) for worktree setup and checks.

The package layout is a wayfinding aid, not the architecture. Stable design
lives at seams: strict input, durable state transition, value-free compilation,
typed execution, sanitized result finalization, and readback.

## Quick source map

| Responsibility | Current source |
|---|---|
| binary and composition root | `cmd/wepwawet`, `internal/cli` |
| repository-facing API | `internal/server` |
| owner browser, passkeys and reviewed actions | `internal/cockpit`, `internal/ownerauth`, `internal/operatoraction` |
| target/executor mTLS API | `internal/machine` |
| deployment and platform contracts | `internal/contract`, `internal/platform` |
| central durable state | `internal/store` |
| unit activation preparation and queueing | `internal/activation` |
| configured backup resolution and queueing | `internal/backup` |
| target payload compilation | `internal/bundle` |
| system execution lane | `internal/target` |
| user execution lane | `internal/executor`, `internal/hostapp`, `internal/agentinstall` |
| scoped views and value-free projections | `internal/server`, `internal/store` |
| external authority and telemetry adapters | `internal/authority`, `forge`, `dns`, `registry`, `iam`, `blob`, `backuppolicy`, `availability`, `analytics` |

Do not maintain a more detailed package catalog here. Source imports, package
comments, and representative tests stay current more reliably than a duplicate
file inventory.
