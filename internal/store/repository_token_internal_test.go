package store

import (
	"path/filepath"
	"testing"
)

// Catches: a repository bearer authenticating fail-open, or operator
// diagnostics reporting no problem, when durable rotation state cannot be read
// and Wepwawet therefore cannot prove that the old bearer's deadline is safe.
func TestRepositoryTokenRotationReadFailureIsFailClosed(t *testing.T) {
	database, err := Open(filepath.Join(t.TempDir(), "wepwawet.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	repository, err := database.BindRepository(Binding{
		Forge: "onedev", ProjectPath: "owner/product", ProjectID: 1,
		DefaultBranch: "main", TokenID: "old-id", TokenVerifier: "old-verifier",
		TokenAuthority: "wepwawet/repositories/onedev/1",
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := database.db.Exec(`DROP TABLE repository_token_rotations`); err != nil {
		t.Fatal(err)
	}

	if authenticated, err := database.RepositoryByTokenID("old-id"); err == nil {
		t.Fatalf("rotation read failure authenticated repository %+v", authenticated)
	}
	if problems, err := database.ScopedProblems(repository,
		ViewSubject{Kind: SubjectRepository}); err == nil {
		t.Fatalf("rotation read failure returned diagnostics %+v without an error", problems)
	}
}
