package store

import (
	"database/sql"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

// Catches: upgrading a populated schema-93 database losing its pins or an open
// promotion, and narrowing its mapping to one unit later leaving the accepted
// image without a source.
func TestSchema93KeepsOpenPromotionsDeploymentWide(t *testing.T) {
	entries, err := migrations.ReadDir("migrations")
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, entry := range entries {
		names = append(names, entry.Name())
	}
	sort.Strings(names)
	if len(names) < 94 || names[93] != "094_artifact_promotion_unit.sql" {
		t.Fatalf("migration 94 missing or misordered: %v", names[len(names)-3:])
	}
	path := filepath.Join(t.TempDir(), "wepwawet.db")
	db, err := sql.Open("sqlite", "file:"+path+"?_pragma=synchronous(OFF)")
	if err != nil {
		t.Fatal(err)
	}
	exec := func(query string, args ...any) {
		t.Helper()
		if _, err := db.Exec(query, args...); err != nil {
			t.Fatalf("%s: %v", query, err)
		}
	}
	exec(`CREATE TABLE schema_migrations (version INTEGER PRIMARY KEY, applied_at TEXT NOT NULL)`)
	for index, name := range names[:93] {
		raw, err := migrations.ReadFile("migrations/" + name)
		if err != nil {
			t.Fatal(err)
		}
		exec(string(raw))
		exec(`INSERT INTO schema_migrations (version, applied_at) VALUES (?, 'now')`, index+1)
	}
	const image = "git.example.com/jamie/site/image"
	zero, one, two := "sha256:"+strings.Repeat("0", 64), "sha256:"+strings.Repeat("1", 64), "sha256:"+strings.Repeat("2", 64)
	exec(`INSERT INTO deployments (id, name, created_at) VALUES (1, 'jamie-site', 'now')`)
	exec(`INSERT INTO repositories (id, deployment_id, forge, project_path, project_id, default_branch, token_id,
		token_verifier, token_authority, token_issued_at, created_at) VALUES
		(1, 1, 'onedev', 'jamie/site/deployment', 52, 'main', 'd', 'v', 'a', 'now', 'now'),
		(2, NULL, 'onedev', 'jamie/site', 51, 'main', 'p', 'v', 'b', 'now', 'now')`)
	exec(`INSERT INTO deployment_artifact_pins (deployment_id, package_path, digest, service, release_group)
		VALUES (1, ?, ?, 'app', '')`, image, zero)
	exec(`INSERT INTO product_artifacts (repository_id, source_commit, package_path, digest, reported_at,
		deployment_repository_id, service, pull_request_id, pull_request_number, promotion_state, updated_at) VALUES
		(2, 'c0', ?, ?, 'now', 1, 'app', NULL, NULL, 'current', 'now'),
		(2, 'c1', ?, ?, 'now', 1, 'app', 401, 7, 'open', 'now')`, image, zero, image, one)
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}

	database, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	states := func() map[string]Artifact {
		t.Helper()
		artifacts, err := database.Artifacts("jamie-site")
		if err != nil {
			t.Fatal(err)
		}
		out := map[string]Artifact{}
		for _, artifact := range artifacts {
			out[artifact.SourceCommit] = artifact
		}
		return out
	}
	accept := func(pins ...ArtifactPin) {
		t.Helper()
		tx, err := database.db.Begin()
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Rollback()
		if err := reconcileCurrentArtifacts(tx, 1, pins); err != nil {
			t.Fatal(err)
		}
		if err := tx.Commit(); err != nil {
			t.Fatal(err)
		}
	}
	if got := states(); got["c0"].PromotionState != PromotionCurrent || got["c1"].PromotionState != PromotionOpen ||
		got["c1"].Unit != "" || got["c1"].PullRequestNumber.Int64 != 7 {
		t.Fatalf("after upgrade: %+v", got)
	}
	wide := ArtifactPin{PackagePath: image, Digest: one, Service: "app"}
	if pending, err := database.MatchesPendingPromotion(1, []ArtifactPin{wide}); err != nil || !pending {
		t.Fatalf("open promotion from before the upgrade: pending=%t, %v", pending, err)
	}
	accept(wide)
	if got := states(); got["c0"].PromotionState != PromotionSuperseded || got["c1"].PromotionState != PromotionCurrent {
		t.Fatalf("after merging it: %+v", got)
	}
	// The same image is now followed in production alone.
	accept(ArtifactPin{PackagePath: image, Digest: one, Service: "app", Unit: "production"})
	if got := states()["c1"]; got.PromotionState != PromotionCurrent || got.Unit != "production" {
		t.Fatalf("after narrowing: %+v", got)
	}

	// Two units promote a service of the same name independently.
	other := image + "-dev"
	accept(ArtifactPin{PackagePath: image, Digest: one, Service: "app", Unit: "production"},
		ArtifactPin{PackagePath: other, Digest: one, Service: "app", Unit: "development"})
	for commit, target := range map[string][2]string{"c2": {image, "production"}, "c3": {other, "development"}} {
		artifact, _, err := database.RecordArtifact(2, commit, target[0], two)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := database.SetArtifactPromotion(artifact.ID, 1, target[1], "app", PromotionOpen, "", &PullRequestRef{ID: 500 + artifact.ID, Number: artifact.ID}); err != nil {
			t.Fatal(err)
		}
	}
	accept(ArtifactPin{PackagePath: image, Digest: two, Service: "app", Unit: "production"},
		ArtifactPin{PackagePath: other, Digest: one, Service: "app", Unit: "development"})
	if got := states(); got["c1"].PromotionState != PromotionSuperseded || got["c2"].PromotionState != PromotionCurrent ||
		got["c3"].PromotionState != PromotionOpen {
		t.Fatalf("after production merged: %+v", got)
	}
}
