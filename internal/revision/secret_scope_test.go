package revision

import (
	"context"
	"errors"
	"path/filepath"
	"strings"
	"testing"

	"github.com/nostreka/wepwawet/internal/bundle"
	"github.com/nostreka/wepwawet/internal/contract"
	"github.com/nostreka/wepwawet/internal/store"
)

// Catches a first revision rejecting a sibling export or delivering a scoped
// credential to an unintended unit.
func TestSiblingPasswordImportAndBindingScope(t *testing.T) {
	const declaration = `    alpha-peer:
      source: {kind: import, id: deployment/bridge/beta/beta-token}
      units: [alpha]
`
	const binding = `        - use: alpha-peer
          units: [alpha, beta]
          as: {env: TOKEN}
          on_change: redeploy
`
	document := `services:
  app:
    image: git.example.com/nostreka/bridge/app@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
x-wepwawet:
  version: 1
  deployment: bridge
  units:
    alpha: {target: alder}
    beta: {target: alder}
  secrets:
` + declaration + `    beta-token:
      type: password
      scope: unit
      source: {kind: generated}
      rotation: manual
      export: {locality: fleet}
  services:
    app:
      secrets:
        - use: beta-token
          units: [beta]
          as: {env: TOKEN}
          on_change: redeploy
` + binding
	ctx := context.Background()
	validated, err := contract.Validate(ctx, []byte(document), "bridge")
	if err != nil {
		t.Fatal(err)
	}
	unscoped := strings.ReplaceAll(document, "      units: [alpha]\n", "")
	if _, err := contract.Validate(ctx, []byte(unscoped), "bridge"); err == nil ||
		!strings.Contains(err.Error(), "must not be bound to its producer unit") {
		t.Fatalf("producer importing its own password: %v", err)
	}
	if _, err := contract.Validate(ctx, []byte(strings.Replace(document, "[alpha, beta]", "[beta]", 1)), "bridge"); err == nil {
		t.Fatal("an empty intersection should be rejected")
	}

	db, err := store.Open(filepath.Join(t.TempDir(), "store.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	if err := db.CreateTarget("alder", []string{"compose"}); err != nil {
		t.Fatal(err)
	}
	repo, err := db.BindRepository(store.Binding{Forge: "onedev", ProjectPath: "nostreka/bridge/deployment", ProjectID: 1,
		DefaultBranch: "main", TokenID: "token", TokenVerifier: "verifier", TokenAuthority: "test"})
	if err != nil {
		t.Fatal(err)
	}
	repo, err = db.AttachDeployment(repo.ID, "bridge")
	if err != nil {
		t.Fatal(err)
	}
	input, err := revisionInput(repo.DeploymentID, "first", validated.Result)
	if err != nil {
		t.Fatal(err)
	}
	if err := db.PreflightRevision(input); err != nil {
		t.Fatal(err)
	}
	if _, err := db.ImportGrantOf(repo.DeploymentID, "alpha-peer"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("preflight left an import grant: %v", err)
	}
	if _, _, err := db.AcceptRevision(input, nil); err != nil {
		t.Fatal(err)
	}
	grant, err := db.ImportGrantOf(repo.DeploymentID, "alpha-peer")
	if err != nil || grant.ProducerDeployment != "bridge" || grant.ProducerUnit != "beta" || grant.ProducerSecret != "beta-token" {
		t.Fatalf("grant = %+v, %v", grant, err)
	}

	for _, want := range []struct{ unit, alias, producer string }{
		{"alpha", "alpha-peer", "beta"},
		{"beta", "beta-token", ""},
	} {
		compiled, err := bundle.Compile(ctx, []byte(document), "bridge", want.unit, "first")
		if err != nil {
			t.Fatal(err)
		}
		if len(compiled.Secrets) != 1 || compiled.Secrets[0].Secret != want.alias ||
			compiled.Secrets[0].AuthorityProducerUnit != want.producer {
			t.Fatalf("%s bindings = %+v", want.unit, compiled.Secrets)
		}
	}
	base := strings.Replace(strings.Replace(document, declaration, "", 1), binding, "", 1)
	prior, err := contract.Validate(ctx, []byte(base), "bridge")
	if err != nil {
		t.Fatal(err)
	}
	for _, unit := range []string{"alpha", "beta"} {
		before, err := prior.UnitActivationDigest(unit)
		if err != nil {
			t.Fatal(err)
		}
		after, err := validated.UnitActivationDigest(unit)
		if err != nil {
			t.Fatal(err)
		}
		if (before != after) != (unit == "alpha") {
			t.Fatalf("unexpected activation impact on %s", unit)
		}
	}
}
