package cli_test

import (
	"bytes"
	"path/filepath"
	"strings"
	"testing"

	"github.com/nostreka/wepwawet/internal/cli"
	"github.com/nostreka/wepwawet/internal/store"
	"github.com/nostreka/wepwawet/internal/token"
)

// Catches: status printing every artifact ever reported again, or hiding the
// deployed or a waiting one behind a newer report of its package.
func TestStatusLeavesOutFinishedArtifactHistory(t *testing.T) {
	path := filepath.Join(t.TempDir(), "wepwawet.db")
	t.Setenv("WEPWAWET_DATABASE", path)
	database := openTestStore(t, path)
	issued, err := token.New()
	if err != nil {
		t.Fatal(err)
	}
	repository := bindDeployment(t, database, "site", "jamie/site/deployment", 9, issued)
	report := func(commit, packagePath, state string) {
		t.Helper()
		artifact, _, err := database.RecordArtifact(repository.ID, commit, packagePath, "sha256:"+strings.Repeat("0", 64))
		if err != nil {
			t.Fatal(err)
		}
		if state == store.PromotionUnmatched {
			return
		}
		if _, err := database.SetArtifactPromotion(artifact.ID, repository.ID, "", filepath.Base(packagePath), state, "", nil); err != nil {
			t.Fatal(err)
		}
	}
	const app, worker = "git.example.com/jamie/site/app", "git.example.com/jamie/site/worker"
	report("hidden-superseded", app, store.PromotionSuperseded)
	report("shown-current", app, store.PromotionCurrent)
	report("hidden-discarded", app, store.PromotionDiscarded)
	report("shown-open", app, store.PromotionOpen)
	report("hidden-unmatched", app, store.PromotionUnmatched)
	report("shown-newest", app, store.PromotionUnmatched)
	report("shown-other-package", worker, store.PromotionSuperseded)

	for _, args := range [][]string{{"status"}, {"status", "--deployment", "site"}} {
		var out bytes.Buffer
		if code := cli.Run(args, &out, &out); code != 0 {
			t.Fatalf("%v exit %d: %s", args, code, out.String())
		}
		if strings.Contains(out.String(), "source_commit=hidden-") {
			t.Errorf("%v prints finished history:\n%s", args, out.String())
		}
		want := []string{"shown-current", "shown-open"}
		if len(args) == 1 {
			want = append(want, "shown-newest", "shown-other-package")
		}
		for _, commit := range want {
			if !strings.Contains(out.String(), "source_commit="+commit+" ") {
				t.Errorf("%v hides %s:\n%s", args, commit, out.String())
			}
		}
	}
}

func TestStatusUnknownDeploymentFails(t *testing.T) {
	path := filepath.Join(t.TempDir(), "wepwawet.db")
	t.Setenv("WEPWAWET_DATABASE", path)
	_ = openTestStore(t, path)

	var stdout, stderr bytes.Buffer
	code := cli.Run([]string{"status", "--deployment", "does-not-exist"}, &stdout, &stderr)
	if code == 0 {
		t.Fatalf("expected non-zero exit for unknown deployment, got 0 (stdout=%q)", stdout.String())
	}
	if !strings.Contains(stderr.String(), `deployment "does-not-exist" not found`) {
		t.Fatalf("expected not-found error on stderr, got %q", stderr.String())
	}
}
