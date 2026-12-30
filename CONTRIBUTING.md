# Contributing to Wepwawet

Wepwawet is a young control plane. Changes should preserve its authority,
identity, lifecycle, and secret-value boundaries even when the code change is
small.

Start with:

- [Contributor documentation](docs/contributor/README.md) for the code map.
- [Architecture](docs/contributor/architecture.md) for stable boundaries and
  end-to-end flows.
- [Extending Wepwawet](docs/contributor/extending-wepwawet.md) for common change
  paths.
- [Operator documentation](docs/operator/README.md) for current public
  behavior.

## Prepare a worktree

Work from a separate worktree cut from a freshly fetched `origin/main`. Run the setup script once in the
new worktree:

```sh
scripts/setup-worktree.sh
```

It requires the Go version in `go.mod` and downloads the module graph. The repository has no local
environment file, generated source, service, fixed port, or secret bootstrap
step.

## Make the change

- Keep lifecycle rules in their owning contract, store, or execution module;
  do not duplicate them in CLI glue.
- Update the relevant operator page in the same change when public behavior
  changes. Keep exact command flags in `wepwawet --help`.
- Describe only behavior implemented by the current build. Plans and future
  behavior are not operator documentation.
- Validate normative `deployment.yaml` examples through the production parser.
- Add a store migration only by appending the next ordered migration as
  `NNN_name.sql`, whose three-digit prefix is its version; never rewrite
  migration history.

## Verify

Run the repository checks from its root:

```sh
go test ./...
go vet ./...
go build ./...
```

Every green `main` is released: `scripts/build-release.sh` cross-compiles
`linux/amd64`, `linux/arm64` and `darwin/arm64` from the exact commit and binds
each binary to its SHA-256 digest in one manifest.

Use reserved example domains, documentation address ranges and made-up names in
tests and docs. Details of a real installation belong in its own configuration.
