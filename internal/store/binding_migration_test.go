package store

import (
	"database/sql"
	"errors"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

// Catches: the separation migration losing a conforming repository's token or
// desired revision, retaining the deleted proof binding, carrying Homepage's
// old deployment identity onto the product repository after its runtime is gone,
// or rejecting either pilot's completed purge because its audit row remains.
func TestSeparationMigrationCoordinatesKnownBindings(t *testing.T) {
	const desired = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	path := legacyDatabase(t, []legacyBinding{
		{deployment: "jamie-site", projectPath: "jamie/site/deployment", projectID: 77, desired: desired},
		{deployment: "homepage", projectPath: "nostreka/homepage-deployment", projectID: 10, desired: desired,
			unit: "alder", unitPurged: true},
		{deployment: "wepwawet-proof", projectPath: "nostreka/wepwawet-proof-deployment", projectID: 5, desired: desired,
			unit: "alder", unitPurged: true},
	})

	database, err := Open(path)
	if err != nil {
		t.Fatalf("coordinated bindings did not migrate: %v", err)
	}
	defer database.Close()

	repository, err := database.RepositoryByDeployment("jamie-site")
	if err != nil {
		t.Fatalf("the conforming deployment lost its repository: %v", err)
	}
	if repository.ProjectID != 77 || repository.DefaultBranch != "main" {
		t.Fatalf("migrated repository is %+v", repository)
	}
	if repository.TokenAuthority != "wepwawet/repositories/jamie-site/ci-token" {
		t.Fatalf("the migration moved the token authority path to %q", repository.TokenAuthority)
	}
	if !repository.May(CapabilityRevisions) {
		t.Fatal("a migrated deployment child may no longer submit revisions")
	}
	revision, err := database.DesiredRevision(repository.DeploymentID)
	if err != nil || revision.CommitSHA != desired {
		t.Fatalf("desired state after migration is %+v (%v)", revision, err)
	}

	if _, err := database.RepositoryByDeployment("homepage"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("Homepage's old deployment remained attached: %v", err)
	}
	homepage, err := database.RepositoryByProject("onedev", 10)
	if err != nil {
		t.Fatalf("Homepage's product repository was not retained: %v", err)
	}
	if homepage.DeploymentID != 0 || homepage.ProjectPath != "nostreka/homepage-deployment" ||
		!homepage.May(CapabilityArtifacts) {
		t.Fatalf("migrated Homepage repository is %+v", homepage)
	}
	if _, err := database.RepositoryByProject("onedev", 5); !errors.Is(err, ErrNotFound) {
		t.Fatalf("the deleted proof project remained bound: %v", err)
	}
}

// Catches: the one-time Homepage exception detaching a deployment that still
// owns runtime, or turning an unknown nonconforming binding into accepted state.
func TestSeparationMigrationRefusesUnsafeBindings(t *testing.T) {
	for _, test := range []struct {
		name    string
		binding legacyBinding
	}{
		{
			name: "Homepage still has a unit",
			binding: legacyBinding{deployment: "homepage", projectPath: "nostreka/homepage-deployment",
				projectID: 10, desired: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", unit: "alder"},
		},
		{
			name: "deleted proof has a retired unpurged unit",
			binding: legacyBinding{deployment: "wepwawet-proof", projectPath: "nostreka/wepwawet-proof-deployment",
				projectID: 5, desired: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", unit: "alder", unitRetired: true},
		},
		{
			name: "unknown nonconforming binding",
			binding: legacyBinding{deployment: "legacy", projectPath: "nostreka/legacy-deployment",
				projectID: 88, desired: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"},
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			path := legacyDatabase(t, []legacyBinding{test.binding})
			if database, err := Open(path); err == nil {
				database.Close()
				t.Fatal("an unsafe binding was silently migrated")
			} else if !strings.Contains(err.Error(), "019_repository_binding.sql") {
				t.Fatalf("the refusal does not name the migration: %v", err)
			}
		})
	}
}

type legacyBinding struct {
	deployment  string
	projectPath string
	projectID   int64
	desired     string
	unit        string
	unitRetired bool
	unitPurged  bool
}

// legacyDatabase writes a database in the schema that preceded the separation.
func legacyDatabase(t *testing.T, bindings []legacyBinding) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "wepwawet.db")
	db, err := sql.Open("sqlite", "file:"+path+"?_pragma=foreign_keys(1)&_pragma=synchronous(OFF)")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	entries, err := migrations.ReadDir("migrations")
	if err != nil {
		t.Fatal(err)
	}
	names := make([]string, 0, len(entries))
	for _, entry := range entries {
		names = append(names, entry.Name())
	}
	sort.Strings(names)
	if _, err := db.Exec(`CREATE TABLE schema_migrations (
        version INTEGER PRIMARY KEY, applied_at TEXT NOT NULL)`); err != nil {
		t.Fatal(err)
	}
	for index, name := range names {
		if strings.HasPrefix(name, "019_") {
			break
		}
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

	for index, binding := range bindings {
		id := int64(index + 1)
		if _, err := db.Exec(`INSERT INTO deployments (id, name, created_at) VALUES (?, ?, 'now')`,
			id, binding.deployment); err != nil {
			t.Fatal(err)
		}
		if _, err := db.Exec(`INSERT INTO deployment_revisions
        (id, deployment_id, commit_sha, document_sha256, validation_status, validation_detail, submitted_at)
        VALUES (?, ?, ?, 'doc', 'valid', '{}', 'now')`, id, id, binding.desired); err != nil {
			t.Fatal(err)
		}
		if _, err := db.Exec(`UPDATE deployments SET desired_revision_id = ? WHERE id = ?`, id, id); err != nil {
			t.Fatal(err)
		}
		if _, err := db.Exec(`INSERT INTO repositories
        (id, deployment_id, forge, project_path, project_id, default_branch, token_id,
         token_verifier, token_authority, token_issued_at, created_at)
        VALUES (?, ?, 'onedev', ?, ?, 'main', ?, 'verifier', ?, 'now', 'now')`,
			id, id, binding.projectPath, binding.projectID, "token-"+binding.deployment,
			"wepwawet/repositories/"+binding.deployment+"/ci-token"); err != nil {
			t.Fatal(err)
		}
		if binding.unit != "" {
			if _, err := db.Exec(`INSERT INTO units
			(deployment_id, name, target, live_revision_id, state, stateless)
			VALUES (?, ?, 'alder', ?, 'active', 1)`, id, binding.unit, id); err != nil {
				t.Fatal(err)
			}
			if binding.unitRetired || binding.unitPurged {
				purgedAt := any(nil)
				if binding.unitPurged {
					purgedAt = "now"
				}
				if _, err := db.Exec(`UPDATE units SET state = 'retired', live_revision_id = NULL,
				retired_revision_id = ?, retired_at = 'now', purged_at = ?
				WHERE deployment_id = ? AND name = ?`, id, purgedAt, id, binding.unit); err != nil {
					t.Fatal(err)
				}
			}
		}
	}
	return path
}
