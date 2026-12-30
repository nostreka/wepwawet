# GitHub and GHCR

An installation binds its repositories on one forge. `WEPWAWET_FORGE` selects
it: `onedev`, the default, or `github`. With `github`, images come from
`ghcr.io`, and this page replaces what the other references say about OneDev
projects, tokens, job secrets and roles. The delivery model is the same:
preflight, acceptance of the default branch, artifact reports and promotion
pull requests. See
[Repositories, revisions, and delivery](repositories-revisions-and-delivery.md).

## How the parts map

| OneDev | GitHub |
|---|---|
| `<workspace>/<product>/deployment` | `<owner>/<product>-deployment` |
| repository token in a job secret | the identity token GitHub signs for each Actions job |
| package publisher per product | the job's built-in `GITHUB_TOKEN` |
| managed registry reader | a registry login you adopt, needed only for private packages |
| build recorded on the image | workflow, commit and branch from the signed identity |
| branch protection with a required job | a ruleset that requires `preflight-revision` |

Wepwawet therefore stores no secret in GitHub, and `repository rotate-token`,
`rotate-publisher` and `replace-publisher` have nothing to do there. The
platform plane, which manages hosts and OneDev workers, needs OneDev.

## Setting up

1. Set `WEPWAWET_FORGE=github` for the server and the operator CLI, and
   `WEPWAWET_REGISTRY_HOST=ghcr.io` there and on every target.
2. Store a GitHub token as field `token` at `kv/wepwawet/forge/github`. A
   fine-grained token of the repositories' owner needs write access to
   Contents, Pull requests, Workflows and Administration, and read access to
   Actions. Administration and Workflows are used only by `deployment create`.
   Promotion commits and pull requests carry this account's name.
3. For private packages, create a classic token with only `read:packages`,
   because GHCR accepts no fine-grained ones. Targets receive this login, so
   never reuse the first token:

   ```sh
   printf '%s:%s' '<github-user>' "$TOKEN" | wepwawet secret adopt --global registry-pull
   ```

4. Bind the product and create its deployment repository:

   ```sh
   wepwawet repository bind --project example/shop
   wepwawet deployment create --product example/shop
   ```

`deployment create` makes a private repository with a minimal
`deployment.yaml`, the workflow `.github/workflows/deployment.yml` and the
ruleset. GitHub has no rulesets for private repositories on its free plan. The
command then prints a notice, and `automatic` promotions of this deployment
fail with an explanation until such a rule exists. Manual ones work.

The runner must reach Wepwawet. When the server is on a private network, use a
self-hosted runner there or connect the runner to that network in the workflow.

## Who may do what

A job requests its identity token for the audience
`https://<WEPWAWET_TLS_SERVER_NAME>` and sends it as the bearer. Wepwawet
checks GitHub's signature and reads the repository ID, commit, branch, event
and workflow from it.

- A product is heard only from its default branch.
- A deployment repository is heard from every branch, so pull requests can be
  preflighted. GitHub gives jobs of a fork's pull request no such token. Only a
  run of the default branch may submit, and only the commit it was started for.
- The repository ID is the identity. After a rename, bind the new name again.
  The former name counts as absent.

## Where an image comes from

All repositories of an owner share one GHCR namespace, and GitHub does not
tell which repository a private package belongs to. A path below
`ghcr.io/example/shop/` alone proves nothing. Wepwawet accepts a digest in
`deployment.yaml` only after the product reported it, from a job on its default
branch, for the commit that job runs on. Preflight refuses any other digest and
says that its origin is unknown.

So release the product once before its first deployment pull request. The image
path has three parts, `ghcr.io/<owner>/<product>/<package>`:

```yaml
name: release
on:
  push:
    branches: [main]
jobs:
  publish:
    runs-on: ubuntu-latest
    permissions: {contents: read, packages: write}
    outputs:
      digest: ${{ steps.build.outputs.digest }}
    steps:
      - uses: actions/checkout@v6
      - uses: docker/login-action@v3
        with:
          registry: ghcr.io
          username: ${{ github.actor }}
          password: ${{ github.token }}
      - id: build
        uses: docker/build-push-action@v6
        with:
          push: true
          tags: ghcr.io/example/shop/web:${{ github.sha }}
  report:
    needs: publish
    runs-on: ubuntu-latest
    permissions: {id-token: write}
    steps:
      - env:
          ORIGIN: https://deploy.example.com
          REPORT: >-
            {"source_commit":"${{ github.sha }}",
            "package_path":"ghcr.io/example/shop/web",
            "digest":"${{ needs.publish.outputs.digest }}"}
        run: |
          umask 077
          header() { printf 'header = "Authorization: Bearer %s"\n' "$1" > "$RUNNER_TEMP/curl.conf"; }
          header "$ACTIONS_ID_TOKEN_REQUEST_TOKEN"
          header "$(curl -fsS --config "$RUNNER_TEMP/curl.conf" \
            "$ACTIONS_ID_TOKEN_REQUEST_URL&audience=$ORIGIN" | jq -er .value)"
          curl --fail-with-body -sS --config "$RUNNER_TEMP/curl.conf" \
            -H 'Content-Type: application/json' --data "$REPORT" "$ORIGIN/api/v1/artifacts"
```

For an automatic promotion of one unit, `release_job` names the workflow file,
for example `release.yml`. The report has to come from that file on a push to
the default branch, and its commit has to be the current head of `main`.
Anything else opens a pull request that waits for a person.
