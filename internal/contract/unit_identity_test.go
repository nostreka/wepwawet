package contract_test

import (
	"context"
	"strings"
	"testing"

	"github.com/nostreka/wepwawet/internal/contract"
)

const activationDoc = `x-tetra-family:
  tier: core

x-wepwawet:
  version: 1
  deployment: proof
  secrets:
    token:
      type: password
      scope: unit
      source:
        kind: generated
      rotation: manual
  services:
    web:
      endpoints:
        http:
          protocol: http
          port: 8080
      secrets:
        - use: token
          as:
            env: TOKEN
          on_change: redeploy
  backups:
    data:
      source:
        volume: data
      policy: standard
      consistency: live
  installations:
    desktop:
      application: seszat
      target: alder
      executor: jamie
  units:
    alder:
      target: alder
      freeze:
        revision: aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
        reason: Keep stable
      compose_env:
        MODE: production
        UNUSED: one
      routes:
        web.http:
          host: proof.example.net
          exposure: private
    aspen:
      target: aspen
      compose_env:
        MODE: staging

services:
  web:
    image: git.example.com/nostreka/proof/web@sha256:cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc
    environment:
      MODE: ${MODE}
    volumes:
      - data:/data
    healthcheck:
      test: ["CMD", "true"]

volumes:
  data: {}
`

type documentEdit struct{ name, from, to string }

func activationDigest(t *testing.T, edit documentEdit) string {
	t.Helper()
	if !strings.Contains(activationDoc, edit.from) {
		t.Fatalf("fixture lacks %q", edit.from)
	}
	document := strings.Replace(activationDoc, edit.from, edit.to, 1)
	validated, err := contract.Validate(context.Background(), []byte(document), "proof")
	if err != nil {
		t.Fatal(err)
	}
	digest, err := validated.UnitActivationDigest("alder")
	if err != nil {
		t.Fatal(err)
	}
	return digest
}

// Catches: a metadata-only revision (freeze reason, sibling unit, installation,
// x- metadata, an input nothing interpolates, a monitor or formatting) moving
// the digest, so automatic delivery restarts an unchanged unit.
func TestUnitActivationDigestIgnoresMetadataOnlyChanges(t *testing.T) {
	base := activationDigest(t, documentEdit{})
	for _, edit := range []documentEdit{
		{"freeze reason", "reason: Keep stable", "reason: Still stable"},
		{"x-tetra-family", "tier: core", "tier: edge"},
		{"sibling unit", "MODE: staging", "MODE: testing\n      routes:\n        web.http:\n          host: proof-aspen.example.net\n          exposure: private"},
		{"installation", "executor: jamie", "executor: jdoe"},
		{"unused compose_env", "UNUSED: one", "UNUSED: two"},
		{"route monitor", "exposure: private", "exposure: private\n          monitor:\n            path: /healthz"},
		{"formatting", `test: ["CMD", "true"]`, "# probe\n      test:\n        - CMD\n        - \"true\""},
	} {
		if activationDigest(t, edit) != base {
			t.Errorf("%s moved the activation digest", edit.name)
		}
	}
}

// Catches: a shared runtime, secret or storage change that alters what the
// unit runs leaving the digest unchanged, so automatic delivery misses it.
func TestUnitActivationDigestTracksRuntimeChanges(t *testing.T) {
	base := activationDigest(t, documentEdit{})
	for _, edit := range []documentEdit{
		{"shared image", "sha256:c", "sha256:d"},
		{"used compose_env", "MODE: production", "MODE: debug"},
		{"secret sink", "env: TOKEN", "env: API_TOKEN"},
		{"secret declaration", "scope: unit", "scope: deployment"},
		{"backup policy", "policy: standard\n      consistency: live", "policy: none"},
		{"volume placement", "  units:", "  volumes:\n    data:\n      storage: bulk\n  units:"},
		{"route host", "host: proof.example.net", "host: proof-web.example.net"},
		{"route analytics", "exposure: private", "exposure: private\n          analytics: umami"},
	} {
		if activationDigest(t, edit) == base {
			t.Errorf("%s left the activation digest unchanged", edit.name)
		}
	}
}
