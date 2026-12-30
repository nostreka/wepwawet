#!/usr/bin/env bash
# Disposable spike CA. Issues per-grant client/server leaves with SPIFFE URI
# SANs, mirroring the identities the real OpenBao roles will sign. Never used
# outside this prototype.
set -euo pipefail
cd "$(dirname "$0")"

TRUST_DOMAIN="wepwawet.example.net"

ca() { # ca <name>
  local name=$1
  [ -f "$name.key" ] && return 0
  openssl ecparam -name prime256v1 -genkey -noout -out "$name.key"
  openssl req -new -x509 -key "$name.key" -out "$name.crt" -days 30 \
    -subj "/CN=wepwawet-spike-$name" \
    -addext "basicConstraints=critical,CA:TRUE,pathlen:0" \
    -addext "keyUsage=critical,keyCertSign,cRLSign"
}

leaf() { # leaf <grant-id> <side:client|server> <gen> [dns-san]
  local grant=$1 side=$2 gen=$3 dns=${4:-}
  local dir="grants/$grant"
  mkdir -p "$dir"
  local base="$dir/$side-g$gen"
  local eku san
  if [ "$side" = client ]; then eku=clientAuth; else eku=serverAuth; fi
  san="URI:spiffe://$TRUST_DOMAIN/grant/$grant/$side"
  [ -n "$dns" ] && san="$san,DNS:$dns"
  openssl ecparam -name prime256v1 -genkey -noout -out "$base.key"
  openssl req -new -key "$base.key" -subj "/CN=grant-$grant-$side" -out "$base.csr"
  openssl x509 -req -in "$base.csr" -CA ca.crt -CAkey ca.key -CAcreateserial \
    -out "$base.crt" -days 30 \
    -extfile <(printf 'basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=%s\nsubjectAltName=%s\n' "$eku" "$san")
  rm "$base.csr"
  chmod 0644 "$base.key" "$base.crt"   # spike-only; real path is 0400 root
}

ca ca

# One grant per prototype flow, two generations each (rotation test), plus a
# valid-CA-but-wrong-grant client used to prove exact URI SAN enforcement.
for g in http cdp grpc tcp fleet; do
  leaf "$g" client 1
  leaf "$g" client 2
  leaf "$g" server 1 "g-$g-ingress"
  leaf "$g" server 2 "g-$g-ingress"
done
leaf intruder client 1

echo "PKI generated under $(pwd)/grants"
