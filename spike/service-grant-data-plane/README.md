# Service-grant data-plane falsification spike (wepwawet#nyee)

Disposable prototype that exercised the Ghostunnel + Envoy per-grant data
plane selected in the m2m-service-grants proposal, before milestone 3 builds
it for real. Nothing here is product code; the measured results and the
go/no-go conclusion live in the governing proposal
(Nostreka Work `wepwawet/m2m-service-grants-proposal`, "Prototype results").

## Layout

- `pki/gen.sh` — throwaway CA issuing per-grant client/server leaves with the
  proposal's SPIFFE URI SANs (plus an `intruder` client under the same CA for
  the exact-SAN refusal test). Run it first; output is git-ignored.
- `http/` — target-local HTTP grant: consumer → Ghostunnel egress → mTLS →
  Envoy ingress → jmalloc/echo-server. Envoy overwrites the three reserved
  headers, preserves `Host`, enables WebSocket upgrade; server leaf is
  file-SDS-watched for live rotation.
- `grpc/` — same shape with the upstream pinned h2c (`http2_protocol_options`),
  grpcbin provider; `compose.h2c-web.yaml` + `h2c-web/` swap the provider for
  an h2c nginx to show HTTP/1.1 and HTTP/2 consumers of one h2c backend.
- `cdp/` — linuxserver/chromium with the estate's product-side nginx CDP
  compatibility proxy (copied verbatim from the live browser deployment)
  behind an HTTP grant.
- `tcp/` — byte-transparent grant: Ghostunnel client → Ghostunnel server →
  socat echo.
- `fleet/` — the same HTTP declaration across two enrolled targets:
  `provider.compose.yaml` on dogwood (Envoy ingress published only on the
  target's Tailnet address), `consumer.compose.yaml` on alder (egress on an
  internal consumer network plus the routable `wepwawet-m2m-egress` network).

## Images

Mirrored, pinned:

- `git.example.com/nostreka/wepwawet/envoy:v1.38.3`
  `@sha256:5f3e2f88bbeabefcdbc871f976529334aba158a3ffb17be021904f9d4c81f1c8`
- `git.example.com/nostreka/wepwawet/ghostunnel:v1.11.3`
  `@sha256:58f0a9216acf2155db5cd523785f166209bec80bed20b11194fc11eb74be37d1`

## Running

Each grant directory is an ordinary Compose project: `./pki/gen.sh`, then
`docker compose up -d` inside a grant directory. The fleet pair is copied to
its two hosts with `pki/` beside the compose files. Rotation is exercised by
rewriting `sds/server-cert.yaml` (Envoy watches the directory) and by
overwriting the client leaf files and sending `SIGUSR1` to the egress.
