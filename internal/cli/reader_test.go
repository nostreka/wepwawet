package cli_test

import (
	"bytes"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"

	"github.com/nostreka/wepwawet/internal/cli"
	"github.com/nostreka/wepwawet/internal/store"
	"github.com/nostreka/wepwawet/internal/token"
)

// Catches a sibling product, a different build, or an internal PR id being
// mistaken for this commit's promotion. Unmatched reports must survive the join.
func TestReaderArtifacts(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.db")
	t.Setenv("WEPWAWET_DATABASE", path)
	bindProduct(t, path)
	db := openTestStore(t, path)
	product, err := db.RepositoryByProject("onedev", parentProjectID)
	if err != nil {
		t.Fatal(err)
	}
	issued, err := token.New()
	if err != nil {
		t.Fatal(err)
	}
	child := bindDeployment(t, db, "jamie-site", product.ProjectPath+"/deployment", childProjectID, issued)
	other, err := db.BindRepository(store.Binding{Forge: "onedev", ProjectID: 901, ProjectPath: "other/product", DefaultBranch: "main"})
	if err != nil {
		t.Fatal(err)
	}
	commit := strings.Repeat("a", 40)
	digest := "sha256:" + strings.Repeat("b", 64)
	record := func(repo store.Repository, sha, name string) store.Artifact {
		t.Helper()
		report, _, err := db.RecordArtifact(repo.ID, sha, "git.example.com/"+repo.ProjectPath+"/"+name, digest)
		if err != nil {
			t.Fatal(err)
		}
		return report
	}
	record(other, commit, "api")
	record(product, strings.Repeat("c", 40), "api")
	record(product, commit, "web")
	api := record(product, commit, "api")
	input := store.PublicInput{
		Component: "web", Repository: "github.com/example/web", Version: "v1",
		SourceCommit: strings.Repeat("e", 40), Asset: "web.tar.gz", AssetDigest: digest,
	}
	if _, err := db.RecordArtifacts(product.ID, commit, []store.ArtifactReport{{
		PackagePath: api.PackagePath, Digest: digest, PublicInputs: []store.PublicInput{input},
	}}); err != nil {
		t.Fatal(err)
	}
	if _, err := db.SetArtifactPromotion(api.ID, child.ID, "", "app", store.PromotionOpen, "suite",
		&store.PullRequestRef{ID: 98765, Number: 12}); err != nil {
		t.Fatal(err)
	}

	read := func(sha string) []map[string]any {
		t.Helper()
		var out, stderr bytes.Buffer
		if cli.Run([]string{"reader", "artifacts", "--project", product.ProjectPath, "--source-commit", sha}, &out, &stderr) != 0 {
			t.Fatal(stderr.String())
		}
		var result struct {
			Repository   string           `json:"repository"`
			SourceCommit string           `json:"source_commit"`
			Artifacts    []map[string]any `json:"artifacts"`
		}
		if err := json.Unmarshal(out.Bytes(), &result); err != nil {
			t.Fatal(err)
		}
		if result.Repository != product.ProjectPath || result.SourceCommit != strings.ToLower(sha) || result.Artifacts == nil {
			t.Fatal("missing query identity or artifacts array")
		}
		return result.Artifacts
	}
	items := read(strings.ToUpper(commit))
	if len(items) != 2 || items[0]["package_path"] != api.PackagePath || items[0]["digest"] != digest ||
		items[0]["promotion"] != "open" || items[0]["service"] != "app" || items[0]["release_group"] != "suite" ||
		items[0]["deployment_repository"] != child.ProjectPath || items[0]["pull_request"] != float64(12) ||
		items[0]["pull_request_url"] != "https://git.example.com/jamie/site/deployment/~pulls/12" ||
		items[1]["promotion"] != "unmatched" || items[1]["pull_request"] != nil || items[1]["public_inputs"] != nil {
		t.Fatal("wrong reports or promotion identity")
	}
	inputs, _ := items[0]["public_inputs"].([]any)
	if len(inputs) != 1 || inputs[0].(map[string]any)["source_commit"] != input.SourceCommit {
		t.Fatal("CLI lost the public source")
	}
	view, err := db.ScopedStatus(product, store.ViewSubject{Kind: store.SubjectRepository})
	if err != nil {
		t.Fatal(err)
	}
	found := 0
	for _, resource := range view.Resources {
		if declared, ok := resource.Desired["public_inputs"].([]store.PublicInput); ok {
			found++
			if len(declared) != 1 || declared[0] != input || resource.Desired["source_commit"] != commit ||
				resource.Desired["package_path"] != api.PackagePath {
				t.Fatal("scoped status attributed the wrong report")
			}
		}
	}
	if found != 1 {
		t.Fatalf("got %d attributed reports, want 1", found)
	}
	if len(read(strings.Repeat("d", 40))) != 0 {
		t.Fatal("unknown commit matched reports")
	}
	if err := db.InitializePlatform("example"); err != nil {
		t.Fatal(err)
	}
	if err := db.BindPlatformRepository(other.ID); err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{
		{"--project", product.ProjectPath}, {"--source-commit", commit},
		{"--project", product.ProjectPath, "--source-commit", commit[:7]},
		{"--project", product.ProjectPath, "--source-commit", strings.Repeat("z", 40)},
		{"--project", "missing/project", "--source-commit", commit},
		{"--project", child.ProjectPath, "--source-commit", commit},
		{"--project", other.ProjectPath, "--source-commit", commit},
	} {
		var out, stderr bytes.Buffer
		if cli.Run(append([]string{"reader", "artifacts"}, args...), &out, &stderr) == 0 || out.Len() != 0 || stderr.Len() == 0 {
			t.Errorf("wanted an error and no JSON for %v", args)
		}
	}
}

// Catches: an incomplete or mixed selector being answered with JSON.
func TestReaderChangeSelectors(t *testing.T) {
	t.Setenv("WEPWAWET_DATABASE", filepath.Join(t.TempDir(), "state.db"))
	commit := strings.Repeat("a", 40)
	for _, args := range [][]string{
		{}, {"--deployment", "example"}, {"--revision", commit}, {"--deployment", "example", "--revision", commit[:7]},
		{"--project", "example/product"}, {"--deployment", "example", "--revision", commit, "--project", "example/product"},
		{"--project", "example/product", "--source-commit", commit, "--base", commit},
		{"--deployment", "example", "--revision", commit, "--unit", "a", "--installation", "b"},
	} {
		var out, stderr bytes.Buffer
		if cli.Run(append([]string{"reader", "change"}, args...), &out, &stderr) == 0 || out.Len() != 0 ||
			!strings.Contains(stderr.String(), "usage:") {
			t.Errorf("%v = %q %q", args, out.String(), stderr.String())
		}
	}
}
