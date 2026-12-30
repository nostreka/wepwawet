package server_test

import (
	"io"
	"log/slog"
	"net/http"
	"path/filepath"
	"strings"
	"testing"

	"github.com/golang-jwt/jwt/v5"

	"github.com/nostreka/wepwawet/internal/forge"
	"github.com/nostreka/wepwawet/internal/forge/forgetest"
	"github.com/nostreka/wepwawet/internal/instance"
	"github.com/nostreka/wepwawet/internal/instance/instancetest"
	"github.com/nostreka/wepwawet/internal/server"
	"github.com/nostreka/wepwawet/internal/store"
)

func gitHubDeployment(digest string) []byte {
	return []byte(`x-wepwawet:
  version: 1
  deployment: example-shop
  releases:
    production:
      source_repository: example/shop
      promotion: automatic
      artifacts:
        web: {service: web, unit: production, input: WEB_IMAGE, release_job: release.yml}
  units:
    production:
      target: box
      compose_env:
        WEB_IMAGE: ghcr.io/example/shop/web@` + digest + `
services:
  web:
    image: ${WEB_IMAGE}
`)
}

func TestGitHubDeploysOnlyWhatTheProductsOwnWorkflowReported(t *testing.T) {
	config := instancetest.Fixture()
	config.Forge, config.RegistryHost = "github", "ghcr.io"
	restore, err := instance.Override(config)
	if err != nil {
		t.Fatal(err)
	}
	defer restore()
	database, err := store.Open(filepath.Join(t.TempDir(), "wepwawet.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	if err := database.CreateTarget("box", []string{"compose"}); err != nil {
		t.Fatal(err)
	}
	bind := func(path string, id int64) store.Repository {
		bound, err := database.BindRepository(store.Binding{Forge: forge.GitHubName, ProjectPath: path,
			ProjectID: id, DefaultBranch: "main", TokenID: path})
		if err != nil {
			t.Fatal(err)
		}
		return bound
	}
	bind("example/shop", 7)
	if _, err := database.AttachDeployment(bind("example/shop-deployment", 8).ID, "example-shop"); err != nil {
		t.Fatal(err)
	}

	zero, main := "sha256:"+strings.Repeat("0", 64), strings.Repeat("a", 40)
	fake := &fakeForge{
		packages: map[string]bool{"example/shop:web:" + zero: true, "example/shop:web:" + artifactDigest1: true},
		branches: map[string]string{forgeKey(8, "main"): main, forgeKey(7, "main"): forgetest.Commit},
		files:    map[string][]byte{forgeKey(8, main) + ":deployment.yaml": gitHubDeployment(zero)},
	}
	actions := forgetest.NewActions(t, "https://deploy.example.test")
	// The real GitHub adapter has no VerifiedRelease either.
	handler := server.New(database, struct{ server.Forge }{fake}, &fakeAuthority{},
		slog.New(slog.NewTextHandler(io.Discard, nil))).WithActions(actions.Actions).Handler()
	product := func(change func(jwt.MapClaims)) string {
		claims := forgetest.Claims(7, "example/shop", "release.yml")
		change(claims)
		return actions.Sign(claims)
	}
	report := func(bearer, digest string) (int, string) {
		response := reportArtifact(t, handler, bearer, forgetest.Commit, "ghcr.io/example/shop/web", digest)
		return response.Code, response.Body.String()
	}
	same := func(jwt.MapClaims) {}

	for name, refused := range map[string]struct {
		bearer string
		code   int
	}{
		"another repository": {product(func(c jwt.MapClaims) { c["repository_id"] = "9" }), http.StatusUnauthorized},
		"another branch":     {product(func(c jwt.MapClaims) { c["ref"] = "refs/heads/feature" }), http.StatusUnauthorized},
		"another commit":     {product(func(c jwt.MapClaims) { c["sha"] = strings.Repeat("f", 40) }), http.StatusForbidden},
		"the deployment":     {product(func(c jwt.MapClaims) { c["repository_id"] = "8" }), http.StatusForbidden},
	} {
		if code, body := report(refused.bearer, artifactDigest1); code != refused.code {
			t.Errorf("a report from %s returned %d: %s", name, code, body)
		}
	}

	deployment := actions.Sign(forgetest.Claims(8, "example/shop-deployment", "deployment.yml"))
	if response := preflight(t, handler, deployment, main); response.Code != http.StatusUnprocessableEntity ||
		!strings.Contains(response.Body.String(), "origin is unknown") {
		t.Fatalf("an image nobody reported: %d %s", response.Code, response.Body.String())
	}

	// A report from another workflow proves the origin but not the release job.
	if code, body := report(product(func(c jwt.MapClaims) {
		c["workflow_ref"] = "example/shop/.github/workflows/test.yml@refs/heads/main"
	}), artifactDigest1); code != http.StatusOK {
		t.Fatalf("report returned %d: %s", code, body)
	}
	if last := fake.autoMergeEnabled[len(fake.autoMergeEnabled)-1]; last {
		t.Fatal("a promotion from another workflow was set to merge by itself")
	}
	if code, body := report(product(same), artifactDigest1); code != http.StatusOK {
		t.Fatalf("report returned %d: %s", code, body)
	}
	if last := fake.autoMergeEnabled[len(fake.autoMergeEnabled)-1]; !last {
		t.Fatal("a promotion from the release workflow does not merge by itself")
	}

	next := strings.Repeat("b", 40)
	fake.branches[forgeKey(8, "main")] = next
	fake.files[forgeKey(8, next)+":deployment.yaml"] = gitHubDeployment(artifactDigest1)
	run := func(ref, commit string) string {
		claims := forgetest.Claims(8, "example/shop-deployment", "deployment.yml")
		claims["ref"], claims["sha"] = ref, commit
		return actions.Sign(claims)
	}
	pullRequest := run("refs/pull/1/merge", next)
	if response := preflight(t, handler, pullRequest, next); response.Code != http.StatusOK {
		t.Fatalf("preflight of a pull request returned %d: %s", response.Code, response.Body.String())
	}
	refuse := func() {
		t.Helper()
		for name, bearer := range map[string]string{"a pull request": pullRequest, "another commit": run("refs/heads/main", main)} {
			if response := submit(t, handler, bearer, next); response.Code != http.StatusForbidden {
				t.Fatalf("a submission from %s returned %d: %s", name, response.Code, response.Body.String())
			}
		}
	}
	refuse()
	if response := submit(t, handler, run("refs/heads/main", next), next); response.Code != http.StatusOK {
		t.Fatalf("acceptance returned %d: %s", response.Code, response.Body.String())
	}
	refuse() // also once the commit is accepted
}
