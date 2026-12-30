# Agent instructions

Wepwawet is developed in public at `github.com/nostreka/wepwawet`. Everything
about one installation, such as its domains, hosts, people and addresses,
belongs in that installation's private configuration. Use the reserved example
domains, documentation address ranges and made-up names in code, tests and docs.

## Worktree setup

Work in a separate worktree cut from a freshly fetched `origin/main` and run
`scripts/setup-worktree.sh` once. It downloads the module graph with the Go
toolchain selected by `go.mod` and is safe to run again.

The build writes only to Go's external caches unless an explicit `-o` path is
given. The repository has no local environment file, generated source, service,
fixed port or secret bootstrap step.

## Checks

Run from the repository root:

```sh
go test ./...
go vet ./...
go build ./...
```

Every green `main` is released by `.github/workflows/ci.yml`: one binary each
for `linux/amd64`, `linux/arm64` and `darwin/arm64`, built by
`scripts/build-release.sh`, and a manifest that binds them to the commit.
Read [CONTRIBUTING.md](CONTRIBUTING.md) before changing behavior.
