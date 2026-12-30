# Wepwawet

Wepwawet is a single-binary Go deployment control plane for a handful of Linux
servers running Docker Compose, OpenBao, and Caddy — without Kubernetes.

It was built for self-hosted infrastructure where both people and AI agents
deploy and diagnose services. Even if you never run it, the codebase is meant to
be read for its patterns:

- **One `deployment.yaml`** declares containers, secrets, PostgreSQL databases,
  OIDC clients, HTTPS routes, availability probes, and backups.
- **Agent-safe scoped views** (`status`, `problems`, `history`, `impact`) let an
  agent deploy and diagnose a service without ever seeing secret values.
- **Service grants** wire one workload to one endpoint of another over mTLS.
- **Desired state, durable operations, and live readback** are stored as
  separate facts, and backups are proved by read-back.

## Required vs optional

| Component | Status | Role |
|---|---|---|
| Linux + Docker Engine & Compose plugin | **Required** | Runs container units on target hosts |
| OpenBao | **Required** | KV v2 secrets, PKI (`pki_int`), AppRole |
| Caddy | **Required** | Reverse proxy reloaded via its admin socket |
| DNS for routes | **Required** | Your own records (`WEPWAWET_DNS=external`), or a Terraform root for Cloudflare |
| GitHub + GHCR **or** OneDev | **Required** | Source forge and container registry (`WEPWAWET_FORGE`) |
| Tailscale / Headscale mesh | Optional | Any private CIDR works for `WEPWAWET_MESH_PREFIXES` |
| Owner WebAuthn cockpit | Optional | Browser UI for diagnosis and reviewed actions |
| Gatus / Khnum | Optional | Declarative availability probes |
| Umami | Optional | Self-hosted web analytics |
| ZITADEL | Optional | Managed OIDC clients and human IAM |
| Kopia backup broker | Optional | Scheduled backups and read-back verification |
| User executors & host apps | Optional | Non-container user-level packages and configs |
| Proxmox & platform plane | Optional | Disposable hosts and platform reconciliation (OneDev only) |
| Recovery workbench | Optional | Offline recovery root management |

## When to choose Komodo or doco-cd instead

Wepwawet is intentionally opinionated and does not chase feature parity with
general-purpose Compose tools:

- **Choose [doco-cd](https://github.com/kimdre/doco-cd)** if you want
  lightweight Git-to-Docker-Compose polling with minimal prerequisites and no
  secret authority or PKI.
- **Choose [Komodo](https://komo.do)** if you want a broad web UI, multi-server
  Docker management, and flexible build/deploy workflows without strict
  manifest contracts or OpenBao.
- **Use or borrow from Wepwawet** if you want digest-pinned deployments from
  bound repositories, a central store that never holds secret values, automatic
  mTLS target enrollment and per-route TLS, or a reference architecture for
  giving AI agents safe deployment diagnostics.

---

## Quickstart: first service on a clean Linux machine

This walkthrough runs the server and one target on a single clean Linux machine
using GitHub and GHCR, deploying [`examples/hello-service`](examples/hello-service)
with a generated secret and a private HTTPS route.

Two rules to know up front:

1. **Every image must come from a bound product repository.** Wepwawet rejects
   unreported digests. If a deployment needs a third-party image such as
   PostgreSQL, publish your own copy from a bound product repository.
2. **The GitHub Actions runner must reach the Wepwawet server.** On a public
   server, expose `https://<WEPWAWET_TLS_SERVER_NAME>` through Caddy. On a
   private machine, run a self-hosted runner on that machine (or connect the
   runner to your private network in the workflow).

### Prerequisites

- Linux with Docker Engine + `docker compose` plugin, Go 1.26+, `bao`
  ([OpenBao](https://openbao.org)), `caddy` ([Caddy](https://caddyserver.com)),
  `jq`, and `curl`.
- A GitHub account and a fine-grained personal access token for the repository
  owner with write access to **Contents**, **Pull requests**, **Workflows**, and
  **Administration**, and read access to **Actions**. (Administration and
  Workflows are used only by `wepwawet deployment create`.)

**Use a disposable machine that holds nothing else.** This tryout runs OpenBao
in dev mode with a known root token, next to your GitHub tokens. If you also run
a self-hosted Actions runner there, every workflow it accepts can take over the
machine and those credentials, whichever user the runner runs as. So keep both
repositories private, let only people you trust change their workflows, and
[clean up](#6-clean-up-the-tryout) afterwards. For lasting use, run the runner on
a separate machine that only reaches `https://<WEPWAWET_TLS_SERVER_NAME>`.

Run the whole quickstart in one root shell (`sudo -i`), from the directory
cloned in step 1. The server and the target keep root-only credentials. In every
further terminal, load `. /etc/wepwawet/env` first, and set `BAO_ADDR` and
`BAO_TOKEN` from step 2 before using `bao`.

### 1. Build Wepwawet and pick your instance identity

```sh
git clone https://github.com/nostreka/wepwawet && cd wepwawet
go build -o /usr/local/bin/wepwawet ./cmd/wepwawet
```

Wepwawet refuses to bind its machine API (`:9443`) or private routes to
loopback (`127.0.0.1`) or `0.0.0.0`. Pick a private IP on your host (for
example a Tailscale/WireGuard IP, your LAN IP, or on a single test machine add a
private address to `lo`):

```sh
ip addr add 10.99.0.1/32 dev lo   # skip if you already have a private/mesh IP
```

Create `/etc/wepwawet/env` with your instance settings (replace `example.test`
and `10.99.0.1` with your own domain and IP):

```sh
mkdir -p /etc/wepwawet /var/lib/wepwawet /var/lib/wepwawet-target /var/lib/caddy/wepwawet

cat <<'EOF' | tee /etc/wepwawet/env >/dev/null
export WEPWAWET_PRIVATE_DOMAIN=example.test
export WEPWAWET_TRUST_DOMAIN=example.test
export WEPWAWET_TLS_SERVER_NAME=deploy.example.test
export WEPWAWET_FORGE=github
export WEPWAWET_REGISTRY_HOST=ghcr.io
export WEPWAWET_MESH_PREFIXES=10.99.0.0/24
export WEPWAWET_DNS=external

export WEPWAWET_DATABASE=/var/lib/wepwawet/wepwawet.db
export WEPWAWET_LISTEN=127.0.0.1:9440
export WEPWAWET_MACHINE_LISTEN=10.99.0.1:9443
export WEPWAWET_MACHINE_CERT_FILE=/var/lib/wepwawet/api.crt
export WEPWAWET_MACHINE_KEY_FILE=/var/lib/wepwawet/api.key
export WEPWAWET_MACHINE_CLIENT_CA_FILE=/var/lib/wepwawet/ca.pem

export WEPWAWET_AUTHORITY_ADDR=http://127.0.0.1:8200
export WEPWAWET_AUTHORITY_ROLE_ID_FILE=/etc/wepwawet/approle-role-id
export WEPWAWET_AUTHORITY_SECRET_ID_FILE=/etc/wepwawet/approle-secret-id

export WEPWAWET_API=https://10.99.0.1:9443
export WEPWAWET_TARGET_STATE=/var/lib/wepwawet-target
export WEPWAWET_TAILNET_IP=10.99.0.1
export WEPWAWET_CADDY_DIR=/var/lib/caddy/wepwawet
export WEPWAWET_CADDY_ADMIN=unix//var/lib/caddy/admin.sock
export WEPWAWET_CADDY_CONFIG=/etc/caddy/Caddyfile
EOF

. /etc/wepwawet/env
```

`WEPWAWET_DNS=external` means that you create the DNS records for your routes
yourself. The server logs every name and the address it has to resolve to. To let
Wepwawet write Cloudflare records instead, set `WEPWAWET_DNS_TERRAFORM` to a
Terraform root that consumes its generated `routes.auto.tfvars.json`.

### 2. Start and configure OpenBao

For a quick tryout, start OpenBao in dev mode (for production, run OpenBao with
Raft or file storage and proper unseal keys):

```sh
bao server -dev -dev-root-token-id=dev-root -dev-listen-address=127.0.0.1:8200 &
export BAO_ADDR=http://127.0.0.1:8200
export BAO_TOKEN=dev-root
```

Enable KV v2, root and intermediate PKI, and AppRole:

```sh
bao secrets enable -path=kv kv-v2
bao secrets enable pki
bao secrets tune -max-lease-ttl=87600h pki
bao write -field=certificate pki/root/generate/internal \
  common_name="Wepwawet Root CA" ttl=87600h >/dev/null

bao secrets enable -path=pki_int pki
bao secrets tune -max-lease-ttl=43800h pki_int
bao write -format=json pki_int/intermediate/generate/internal \
  common_name="Wepwawet Intermediate CA" \
  | jq -r '.data.csr' > /tmp/pki_int.csr
bao write -format=json pki/root/sign-intermediate csr=@/tmp/pki_int.csr \
  format=pem_bundle ttl=43800h \
  | jq -r '.data.certificate' > /tmp/pki_int.pem
bao write pki_int/intermediate/set-signed certificate=@/tmp/pki_int.pem
rm -f /tmp/pki_int.csr /tmp/pki_int.pem
```

Create the three PKI roles Wepwawet uses (machine API, targets, and private
routes):

```sh
bao write pki_int/roles/wepwawet-api \
  allowed_domains="$WEPWAWET_TLS_SERVER_NAME" \
  allow_bare_domains=true allow_subdomains=false allow_ip_sans=true \
  server_flag=true client_flag=false require_cn=true \
  use_csr_common_name=true use_csr_sans=false \
  key_type=ec key_bits=256 ttl=720h max_ttl=720h

bao write pki_int/roles/wepwawet-target \
  allow_any_name=true enforce_hostnames=false require_cn=false \
  use_csr_common_name=false use_csr_sans=false \
  allowed_uri_sans="spiffe://${WEPWAWET_TRUST_DOMAIN}/target/*" \
  allow_ip_sans=false client_flag=true server_flag=false \
  key_type=ec key_bits=256 ttl=720h max_ttl=720h

bao write pki_int/roles/wepwawet-route \
  allowed_domains="$WEPWAWET_PRIVATE_DOMAIN" \
  allow_bare_domains=false allow_subdomains=true allow_ip_sans=false \
  enforce_hostnames=true server_flag=true client_flag=false \
  require_cn=true use_csr_common_name=false use_csr_sans=false \
  key_type=ec key_bits=256 ttl=720h max_ttl=720h
```

Create the `wepwawet-server` policy and AppRole, write its credentials, and store
your GitHub token:

```sh
bao policy write wepwawet-server - <<'EOF'
path "kv/data/wepwawet/*"           { capabilities = ["create", "read", "update", "delete"] }
path "kv/destroy/wepwawet/*"        { capabilities = ["update"] }
path "kv/metadata/wepwawet/*"       { capabilities = ["read", "list", "delete"] }
path "pki_int/sign/wepwawet-api"    { capabilities = ["update"] }
path "pki_int/sign/wepwawet-target" { capabilities = ["update"] }
path "pki_int/sign/wepwawet-route"  { capabilities = ["update"] }
path "pki_int/ca_chain"             { capabilities = ["read"] }
path "pki_int/cert/ca_chain"        { capabilities = ["read"] }
path "pki_int/ca/pem"               { capabilities = ["read"] }
EOF

bao auth enable approle
bao write auth/approle/role/wepwawet-server \
  token_policies=wepwawet-server token_ttl=1h token_max_ttl=24h \
  secret_id_num_uses=0 secret_id_ttl=0

(
  umask 077
  bao read -field=role_id auth/approle/role/wepwawet-server/role-id \
    > "$WEPWAWET_AUTHORITY_ROLE_ID_FILE"
  bao write -f -field=secret_id auth/approle/role/wepwawet-server/secret-id \
    > "$WEPWAWET_AUTHORITY_SECRET_ID_FILE"
)

# Store your GitHub token in OpenBao (never in env files or SQLite):
read -rsp 'GitHub token: ' GITHUB_TOKEN
printf '%s' "${GITHUB_TOKEN:?}" | bao kv put kv/wepwawet/forge/github token=-
unset GITHUB_TOKEN
```

Issue the initial machine API server certificate and save the CA chain:

```sh
(
  umask 077
  tmp=$(mktemp -d)
  trap 'rm -rf "$tmp"' EXIT
  bao write -format=json pki_int/issue/wepwawet-api \
    common_name="$WEPWAWET_TLS_SERVER_NAME" ip_sans="$WEPWAWET_TAILNET_IP" ttl=720h > "$tmp/api.json"
  jq -r '[.data.certificate, (.data.ca_chain // [])[]] | join("\n")' "$tmp/api.json" > "$WEPWAWET_MACHINE_CERT_FILE"
  jq -r '.data.private_key' "$tmp/api.json" > "$WEPWAWET_MACHINE_KEY_FILE"
  jq -r '(.data.ca_chain // []) | join("\n")' "$tmp/api.json" > "$WEPWAWET_MACHINE_CLIENT_CA_FILE"
)
```

### 3. Configure and start Caddy

Write `/etc/caddy/Caddyfile` so Caddy exposes its admin socket, proxies the
Wepwawet repository API (`127.0.0.1:9440`), and imports Wepwawet-managed route
fragments:

```sh
mkdir -p /etc/caddy /var/lib/caddy/wepwawet

cat <<EOF | tee /etc/caddy/Caddyfile >/dev/null
{
	admin ${WEPWAWET_CADDY_ADMIN}
}

${WEPWAWET_TLS_SERVER_NAME} {
	bind ${WEPWAWET_TAILNET_IP}
	tls ${WEPWAWET_MACHINE_CERT_FILE} ${WEPWAWET_MACHINE_KEY_FILE}
	reverse_proxy ${WEPWAWET_LISTEN}
}

import ${WEPWAWET_CADDY_DIR}/*.caddy
EOF

caddy run --config /etc/caddy/Caddyfile &
```

If you are using a private domain like `example.test` with a local self-hosted
runner, map the API hostname in `/etc/hosts` and trust the private CA on the
host so workflow `curl` calls verify TLS without changes:

```sh
echo "${WEPWAWET_TAILNET_IP} ${WEPWAWET_TLS_SERVER_NAME}" | tee -a /etc/hosts >/dev/null
bao read -field=certificate pki/cert/ca | tee /usr/local/share/ca-certificates/wepwawet-root.crt >/dev/null
update-ca-certificates
```

### 4. Start the Wepwawet server and enroll a target

Start the server:

```sh
. /etc/wepwawet/env
wepwawet server &
```

Create, enroll, and start the target daemon on the same machine. A target needs
the `caddy` capability to serve routes:

```sh
wepwawet target create --id node1 --capability compose --capability caddy
wepwawet target address --id node1 --address "$WEPWAWET_TAILNET_IP"
wepwawet target enroll-token --id node1 --out /tmp/node1.token

wepwawet target enroll \
  --id node1 \
  --token-file /tmp/node1.token \
  --api "$WEPWAWET_API" \
  --ca-file "$WEPWAWET_MACHINE_CLIENT_CA_FILE" \
  --state "$WEPWAWET_TARGET_STATE"
rm -f /tmp/node1.token

wepwawet target &
```

Confirm the target is enrolled and connected (the first connection takes a few
seconds):

```sh
wepwawet target status --id node1
# Expect: enrolled=yes ... connected=yes
```

### 5. Deploy the example service

1. Create a private GitHub repository `<owner>/hello-wepwawet` containing
   `examples/hello-service/main.go` and `examples/hello-service/Dockerfile` on
   `main`.

2. Bind the product and create its deployment repository:

   ```sh
   wepwawet repository bind --project <owner>/hello-wepwawet
   wepwawet deployment create --product <owner>/hello-wepwawet
   ```

   Note the `deployment=<name>` printed by `deployment create` (it uses
   `<owner>-<product>`, for example `alice-hello-wepwawet`). The command creates
   `<owner>/hello-wepwawet-deployment` with a minimal `deployment.yaml` and
   `.github/workflows/deployment.yml`.

   If Wepwawet runs on a private network without a public URL, register
   [self-hosted GitHub Actions runner(s)](https://docs.github.com/en/actions/how-tos/manage-runners/self-hosted-runners/add-runners)
   on this machine (on a personal GitHub account without org-level runners,
   register one for `<owner>/hello-wepwawet` and one for
   `<owner>/hello-wepwawet-deployment`). Mind the warning under
   [Prerequisites](#prerequisites): use private repositories and trusted
   workflows only. A runner started as root needs `RUNNER_ALLOW_RUNASROOT=1`.
   Then set `runs-on: self-hosted` on both jobs in
   `.github/workflows/deployment.yml` and merge that through a pull request from
   a branch of the same repository. The merge submits the still empty deployment,
   which is expected.

3. If your GHCR package is private, adopt a classic GitHub token with only
   `read:packages` (GHCR does not accept fine-grained tokens). Wepwawet uses
   this credential both on the server when verifying reported digests
   (`POST /api/v1/artifacts`) and on targets when pulling images:

   ```sh
   read -rsp 'GHCR read token: ' GHCR_READ_TOKEN
   printf '%s:%s' '<github-user>' "${GHCR_READ_TOKEN:?}" \
     | wepwawet secret adopt --global registry-pull
   unset GHCR_READ_TOKEN
   ```

4. Copy `examples/hello-service/release.workflow.yml` to
   `.github/workflows/release.yml` in `<owner>/hello-wepwawet`, set `ORIGIN` to
   `https://<WEPWAWET_TLS_SERVER_NAME>` (and if using a self-hosted runner,
   change `runs-on` on the `report` job only — `publish` only talks to GHCR and
   can stay on `ubuntu-latest`), then push to `main`. The workflow builds and
   pushes `ghcr.io/<owner>/hello-wepwawet/web:<sha>` and reports the immutable
   digest to `POST /api/v1/artifacts`. Once the `report` job is green, read the
   digest back:

   ```sh
   wepwawet reader artifacts --project <owner>/hello-wepwawet --source-commit <full-commit-sha>
   ```

5. Update `deployment.yaml` in `<owner>/hello-wepwawet-deployment` using
   [`examples/hello-service/deployment.example.yaml`](examples/hello-service/deployment.example.yaml),
   keeping the `x-wepwawet.deployment` name written by `deployment create` and
   substituting your reported `ghcr.io/<owner>/hello-wepwawet/web@sha256:...`
   digest, `target: node1`, and `host: hello.<WEPWAWET_PRIVATE_DOMAIN>`.

6. Open a pull request from a branch of `<owner>/hello-wepwawet-deployment` and
   merge it once `preflight-revision` is green. `deployment create` makes that
   check required, also for the owner, so a direct push to `main` is refused. It
   works only where `deployment create` reported that your GitHub plan offers no
   rulesets for private repositories. The merge submits the revision. Wepwawet
   accepts it, generates `app-secret` in OpenBao, pulls the image, starts the
   container with `APP_SECRET`, issues a TLS certificate for
   `hello.<WEPWAWET_PRIVATE_DOMAIN>`, reloads Caddy, and verifies the
   healthcheck.

7. Verify (using the `<deployment>` name from step 2). The service is live when
   `live_sha` equals `desired_sha`; `current_health` can say `stale` for about
   half a minute until the first observation, and `wepwawet problems` reports the
   same. If it does not get there, run `wepwawet problems` and read the server
   and target logs. `--resolve` stands in for the DNS record here:

   ```sh
   wepwawet status --deployment <deployment>
   curl --cacert "$WEPWAWET_MACHINE_CLIENT_CA_FILE" \
     --resolve "hello.${WEPWAWET_PRIVATE_DOMAIN}:443:${WEPWAWET_TAILNET_IP}" \
     "https://hello.${WEPWAWET_PRIVATE_DOMAIN}/"
   # {"secret_configured":true,"secret_sha256_prefix":"...","service":"hello-wepwawet"}
   ```

### 6. Clean up the tryout

- Remove the self-hosted runners in each repository under **Settings → Actions →
  Runners**.
- Revoke the fine-grained token and the `read:packages` token on GitHub.
- Delete the machine. If you keep it, stop the runners, Wepwawet, Caddy, the
  service containers and OpenBao, and remove the `Wepwawet Root CA` certificate
  from the system trust store.

See [GitHub and GHCR](docs/operator/github.md) for rulesets, automatic
promotions, and OIDC identity details.

---

## How and why Wepwawet is built this way

If you — or your agent — are reading this repository for architectural ideas,
these are the core decisions behind it:

### Four roles in one binary, pull-only targets

`wepwawet` compiles into one Go binary with four runtime roles: **server**,
**operator CLI**, **system target**, and **user executor**. Targets open no
inbound port and accept no arbitrary shell commands. Each target authenticates
with a SPIFFE URI mTLS certificate (`spiffe://<trust-domain>/target/<id>`),
long-polls a closed set of typed operations, and journals every step locally so
redelivery returns the recorded result instead of repeating a mutation.

### Value-free central state

The central SQLite database stores desired declarations, operation state,
digests, secret generations, and health readback — never secret values. OpenBao
holds retrievable values, and secret material is materialized only at the
delivery boundary that needs it. Because central state is value-free, Wepwawet
can expose repository-scoped read views (`status`, `problems`, `history`,
`impact`) to CI jobs and AI agents without risking secret leaks.

### Separate desired, operation, live, and observed state

Accepting a commit in `deployment.yaml` records desired state; it does not mean
the change is live. Each transition queues a durable typed operation, and live
state advances only after the target reports readiness for that exact SHA.
Periodic health observations run on a separate read-only lane so slow mutations
never blind monitoring, and observations never silently rewrite desired state.
Repairs move forward after fixing the input or prerequisite rather than
pretending a cross-provider rollback is atomic.

### Strict contracts and image provenance

`deployment.yaml` is a strict subset of Docker Compose plus `x-wepwawet`.
Unknown fields and mutable image tags are rejected. Every container image must
be pinned by digest and belong to a bound product repository. On GitHub, where
an owner's repositories share one GHCR namespace and private packages do not
attest their source repository on free/team plans, a digest becomes deployable
only after the product's own default-branch Actions run reports it with a
signed OIDC token.

### Service grants over mTLS

When service A needs one endpoint of service B across hosts, `deployment.yaml`
declares a service grant rather than opening a broad network port. Wepwawet
mints distinct client and server SPIFFE certificates (`wepwawet-grant-client`
and `wepwawet-grant-server`) and wires mTLS sidecars bound only to the private
mesh.

---

## Documentation and development

- [Operator documentation](docs/operator/README.md) — state model, deployment
  contract, routes, secrets, GitHub/GHCR, and lifecycle references.
- [Architecture](docs/contributor/architecture.md) and
  [Contributing](CONTRIBUTING.md) — internal boundaries and change rules.
- `wepwawet --help` — exact CLI commands and environment variables for the
  current build.

### Build and test

Wepwawet requires Go 1.26+:

```sh
go test ./...
go vet ./...
go build ./...
```

## License

[MIT](LICENSE). Each release carries the licenses of the Go modules in its
binaries as `THIRD_PARTY_NOTICES.txt`.
