package forge_test

import (
	"context"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"

	"github.com/nostreka/wepwawet/internal/forge"
	"github.com/nostreka/wepwawet/internal/forge/forgetest"
)

func TestActionsTrustsOnlyWhatGitHubSignedForThisServer(t *testing.T) {
	gitHub := forgetest.NewActions(t, "https://deploy.example.test")
	good := func() jwt.MapClaims { return forgetest.Claims(7, "Example/Shop", "release.yml") }
	with := func(name string, value any) jwt.MapClaims { claims := good(); claims[name] = value; return claims }

	run, err := gitHub.Verify(context.Background(), gitHub.Sign(good()))
	want := forge.ActionsRun{RepositoryID: 7, Commit: forgetest.Commit, Ref: "refs/heads/main", Event: "push", Workflow: "release.yml"}
	if err != nil || run != want {
		t.Fatalf("Verify = %+v, %v; want %+v", run, err, want)
	}

	run, err = gitHub.Verify(context.Background(), gitHub.Sign(with("workflow_ref", "Example/Other/.github/workflows/release.yml@refs/heads/main")))
	if err != nil || run.Workflow != "" {
		t.Fatalf("a workflow of another repository: %+v, %v", run, err)
	}

	stranger := forgetest.NewActions(t, "https://deploy.example.test")
	for name, token := range map[string]string{
		"another audience":  gitHub.Sign(with("aud", "https://other.example.test")),
		"another issuer":    gitHub.Sign(with("iss", "https://evil.example.test")),
		"an expired token":  gitHub.Sign(with("exp", time.Now().Add(-time.Hour).Unix())),
		"no expiry":         gitHub.Sign(with("exp", nil)),
		"no repository":     gitHub.Sign(with("repository_id", "")),
		"another key":       stranger.Sign(good()),
		"a stored token":    "abcdefgh.secret",
		"an empty identity": "",
	} {
		if run, err := gitHub.Verify(context.Background(), token); err == nil {
			t.Errorf("%s was accepted: %+v", name, run)
		}
	}
}
