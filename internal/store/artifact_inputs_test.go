package store

import (
	"database/sql"
	"errors"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"testing"
)

// Catches: upgrading a populated schema-92 ledger changing a recorded report,
// inventing public inputs for it, or a late declaration moving the event time
// that provenance selection orders reports by.
func TestSchema92LedgerAcceptsPublicInputs(t *testing.T) {
	entries, err := migrations.ReadDir("migrations")
	if err != nil {
		t.Fatal(err)
	}
	names := make([]string, 0, len(entries))
	for _, entry := range entries {
		names = append(names, entry.Name())
	}
	sort.Strings(names)
	if len(names) < 93 || names[92] != "093_artifact_public_inputs.sql" {
		t.Fatalf("migration 93 missing or misordered: %v", names[len(names)-3:])
	}

	path := filepath.Join(t.TempDir(), "wepwawet.db")
	db, err := sql.Open("sqlite", "file:"+path+"?_pragma=synchronous(OFF)")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`CREATE TABLE schema_migrations (
        version INTEGER PRIMARY KEY, applied_at TEXT NOT NULL)`); err != nil {
		t.Fatal(err)
	}
	for index, name := range names[:92] {
		statements, err := migrations.ReadFile("migrations/" + name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := db.Exec(string(statements)); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if _, err := db.Exec(`INSERT INTO schema_migrations (version, applied_at) VALUES (?, 'now')`,
			index+1); err != nil {
			t.Fatal(err)
		}
	}
	commit := strings.Repeat("a", 40)
	image, digest := "git.example.com/nostreka/proof/api", "sha256:"+strings.Repeat("1", 64)
	if _, err := db.Exec(`INSERT INTO repositories
		(id, forge, project_path, project_id, default_branch, token_id,
		 token_verifier, token_authority, token_issued_at, created_at)
		VALUES
		(1, 'onedev', 'nostreka/proof', 4, 'main', 'product', 'verifier', 'product-auth', 'now', 'now'),
		(2, 'onedev', 'nostreka/proof/deployment', 5, 'main', 'child', 'verifier', 'child-auth', 'now', 'now')`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO product_artifacts
		(id, repository_id, source_commit, package_path, digest, reported_at, deployment_repository_id,
		 service, pull_request_id, pull_request_number, promotion_state, updated_at, release_group)
		VALUES (7, 1, ?, ?, ?, 'reported', 2, 'app', 401, 12, 'current', 'updated', 'application')`,
		commit, image, digest); err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}

	database, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	want := Artifact{
		ID: 7, RepositoryID: 1, RepositoryPath: "nostreka/proof", SourceCommit: commit,
		PackagePath: image, Digest: digest, ReportedAt: "reported",
		DeploymentRepositoryID:   sql.NullInt64{Int64: 2, Valid: true},
		DeploymentRepositoryPath: "nostreka/proof/deployment", Service: "app",
		PullRequestID:     sql.NullInt64{Int64: 401, Valid: true},
		PullRequestNumber: sql.NullInt64{Int64: 12, Valid: true},
		PromotionState:    PromotionCurrent, ReleaseGroup: "application", UpdatedAt: "updated",
	}
	artifacts, err := database.Artifacts("")
	if err != nil {
		t.Fatal(err)
	}
	if len(artifacts) != 1 || !reflect.DeepEqual(artifacts[0], want) {
		t.Fatalf("report after upgrade = %+v", artifacts)
	}
	if artifact, idempotent, err := database.RecordArtifact(1, commit, image, digest); err != nil ||
		!idempotent || !reflect.DeepEqual(artifact, want) {
		t.Fatalf("retry by a publisher without inputs = %+v %t %v", artifact, idempotent, err)
	}

	want.PublicInputs = []PublicInput{{
		Component: "seszat", Repository: "github.com/nostreka/seszat", SourceCommit: strings.Repeat("b", 40),
		Version: "v1.2.84", Asset: "seszat.tar.gz", AssetDigest: "sha256:" + strings.Repeat("2", 64),
	}}
	recorded, err := database.RecordArtifacts(1, commit,
		[]ArtifactReport{{PackagePath: image, Digest: digest, PublicInputs: want.PublicInputs}})
	if err != nil {
		t.Fatal(err)
	}
	if recorded[0].Idempotent || !reflect.DeepEqual(recorded[0].Artifact, want) {
		t.Fatalf("explicit declaration = %+v", recorded[0])
	}
	if artifacts, err = database.Artifacts(""); err != nil || !reflect.DeepEqual(artifacts, []Artifact{want}) {
		t.Fatalf("stored declaration = %+v %v", artifacts, err)
	}
}

// Catches: an unknown commit erasing a proven one or refusing to be completed,
// and a declaration that disagrees on any recorded fact being accepted.
func TestMergePublicInputs(t *testing.T) {
	proven := PublicInput{
		Component: "seszat", Repository: "github.com/nostreka/seszat", SourceCommit: strings.Repeat("b", 40),
		Version: "v1.2.84", Asset: "seszat.tar.gz", AssetDigest: "sha256:" + strings.Repeat("2", 64),
	}
	unknown := proven
	unknown.SourceCommit = ""
	other := proven
	other.Component = "ntsk"
	change := func(edit func(*PublicInput)) []PublicInput {
		changed := proven
		edit(&changed)
		return []PublicInput{changed}
	}
	for name, test := range map[string]struct {
		recorded, reported, want []PublicInput
		conflict                 bool
	}{
		"nothing declared":      {},
		"omitted list":          {recorded: []PublicInput{proven}, want: []PublicInput{proven}},
		"first declaration":     {reported: []PublicInput{proven, other}, want: []PublicInput{other, proven}},
		"other order":           {recorded: []PublicInput{other, proven}, reported: []PublicInput{proven, other}, want: []PublicInput{other, proven}},
		"commit omitted later":  {recorded: []PublicInput{proven}, reported: []PublicInput{unknown}, want: []PublicInput{proven}},
		"commit proven later":   {recorded: []PublicInput{unknown}, reported: []PublicInput{proven}, want: []PublicInput{proven}},
		"different commit":      {recorded: []PublicInput{proven}, reported: change(func(i *PublicInput) { i.SourceCommit = strings.Repeat("c", 40) }), conflict: true},
		"different version":     {recorded: []PublicInput{proven}, reported: change(func(i *PublicInput) { i.Version = "v1.2.85" }), conflict: true},
		"different asset bytes": {recorded: []PublicInput{proven}, reported: change(func(i *PublicInput) { i.AssetDigest = "sha256:" + strings.Repeat("3", 64) }), conflict: true},
		"input added":           {recorded: []PublicInput{proven}, reported: []PublicInput{proven, other}, conflict: true},
		"input dropped":         {recorded: []PublicInput{other, proven}, reported: []PublicInput{proven}, conflict: true},
	} {
		t.Run(name, func(t *testing.T) {
			got, compatible := mergePublicInputs(test.recorded, test.reported)
			if compatible == test.conflict || !reflect.DeepEqual(got, test.want) {
				t.Fatalf("merge = %+v compatible=%t", got, compatible)
			}
		})
	}
}

// Catches: a contradiction in the last member of a report leaving an earlier
// member inserted or newly attributed.
func TestPublicInputsConflictRollsBackWholeReport(t *testing.T) {
	database, err := Open(filepath.Join(t.TempDir(), "wepwawet.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	product, err := database.BindRepository(Binding{
		Forge: "onedev", ProjectPath: "nostreka/proof", ProjectID: 4, DefaultBranch: "main",
		TokenID: "token", TokenVerifier: "verifier", TokenAuthority: "authority",
	})
	if err != nil {
		t.Fatal(err)
	}
	commit := strings.Repeat("a", 40)
	input := PublicInput{
		Component: "seszat", Repository: "github.com/nostreka/seszat",
		Version: "v1.2.84", Asset: "seszat.tar.gz", AssetDigest: "sha256:" + strings.Repeat("2", 64),
	}
	report := func(image string, inputs ...PublicInput) ArtifactReport {
		return ArtifactReport{PackagePath: image, Digest: "sha256:" + strings.Repeat("1", 64), PublicInputs: inputs}
	}
	if _, err := database.RecordArtifacts(product.ID, commit,
		[]ArtifactReport{report("api"), report("web", input)}); err != nil {
		t.Fatal(err)
	}
	before, err := database.Artifacts("")
	if err != nil {
		t.Fatal(err)
	}

	changed := input
	changed.Version = "v1.2.85"
	_, err = database.RecordArtifacts(product.ID, commit,
		[]ArtifactReport{report("admin", input), report("api", input), report("web", changed)})
	var conflict *ArtifactInputsConflictError
	if !errors.As(err, &conflict) || conflict.PackagePath != "web" || conflict.SourceCommit != commit {
		t.Fatalf("contradicting report = %v", err)
	}
	after, err := database.Artifacts("")
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(before, after) {
		t.Fatalf("refused report changed the ledger:\nbefore=%+v\nafter=%+v", before, after)
	}
}
