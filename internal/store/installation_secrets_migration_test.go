package store

import (
	"database/sql"
	"path/filepath"
	"testing"
)

// Catches: the source column swap in migration 080 losing catalogued sources,
// so every import would be read back as generated and rotation, grants and
// removal would act on the wrong resource kind.
func TestMigration080KeepsDeclarationSourcesAndAcceptsSupplied(t *testing.T) {
	path := filepath.Join(t.TempDir(), "wepwawet.db")
	db, err := sql.Open("sqlite", "file:"+path+"?_pragma=foreign_keys(1)&_pragma=synchronous(OFF)")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`CREATE TABLE schema_migrations (version INTEGER PRIMARY KEY, applied_at TEXT NOT NULL)`); err != nil {
		t.Fatal(err)
	}
	files, err := embeddedMigrations()
	if err != nil {
		t.Fatal(err)
	}
	for _, file := range files {
		if file.version >= 80 {
			break
		}
		statements, err := migrations.ReadFile("migrations/" + file.name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := db.Exec(string(statements)); err != nil {
			t.Fatalf("%s: %v", file.name, err)
		}
		if _, err := db.Exec(`INSERT INTO schema_migrations (version, applied_at) VALUES (?, 'x')`, file.version); err != nil {
			t.Fatal(err)
		}
	}
	for _, statement := range []string{
		`INSERT INTO deployments (id, name, created_at) VALUES (1, 'producer', 'x'), (2, 'consumer', 'x')`,
		`INSERT INTO secret_declarations (deployment_id, secret_id, source, scope, state, created_at, updated_at)
			VALUES (1, 'db', 'generated', 'deployment', 'active', 'x', 'x'),
			       (2, 'db', 'import', 'deployment', 'active', 'x', 'x')`,
		`INSERT INTO secret_grants (consumer_deployment_id, consumer_alias, producer_deployment_id, producer_secret_id, state, created_at, updated_at)
			VALUES (2, 'db', 1, 'db', 'active', 'x', 'x')`,
	} {
		if _, err := db.Exec(statement); err != nil {
			t.Fatalf("%s: %v", statement, err)
		}
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}

	database, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	sources := map[int64]string{}
	rows, err := database.db.Query(`SELECT deployment_id, source FROM secret_declarations`)
	if err != nil {
		t.Fatal(err)
	}
	for rows.Next() {
		var id int64
		var source string
		if err := rows.Scan(&id, &source); err != nil {
			t.Fatal(err)
		}
		sources[id] = source
	}
	rows.Close()
	if sources[1] != SecretSourceGenerated || sources[2] != SecretSourceImport {
		t.Fatalf("sources after migration = %v", sources)
	}
	var violations int
	if err := database.db.QueryRow(`SELECT COUNT(*) FROM pragma_foreign_key_check('secret_grants')`).Scan(&violations); err != nil {
		t.Fatal(err)
	}
	if violations != 0 {
		t.Fatalf("grant no longer resolves its producer declaration: %d violations", violations)
	}
	if _, err := database.db.Exec(`INSERT INTO secret_declarations (deployment_id, secret_id, source, scope, state, created_at, updated_at)
		VALUES (1, 'icloud', 'supplied', 'deployment', 'active', 'x', 'x')`); err != nil {
		t.Fatalf("supplied source is still refused: %v", err)
	}
}
