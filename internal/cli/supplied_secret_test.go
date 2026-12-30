package cli_test

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/nostreka/wepwawet/internal/authority"
	"github.com/nostreka/wepwawet/internal/cli"
	"github.com/nostreka/wepwawet/internal/store"
)

// Catches: rotating a supplied password minting a random generation instead of
// the stdin value, or empty stdin advancing the authority at all.
func TestSuppliedSecretRotatesFromStdinOnly(t *testing.T) {
	env := setupDeploymentCreate(t, newFakeForge())
	database := openTestStore(t, env.database)
	repository, err := database.BindRepository(store.Binding{Forge: "onedev", ProjectID: 77,
		ProjectPath: "nostreka/thunderbird/deployment", DefaultBranch: "main", TokenID: "t", TokenVerifier: "v"})
	if err != nil {
		t.Fatal(err)
	}
	attached, err := database.AttachDeployment(repository.ID, "nostreka-thunderbird")
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := database.AcceptRevision(store.RevisionInput{
		DeploymentID: attached.DeploymentID, CommitSHA: "r1", DocumentSHA: "doc", Detail: `{}`,
		Secrets: []store.SecretDeclaration{{SecretID: "icloud-elder", Source: store.SecretSourceSupplied,
			Type: store.SecretTypePassword, Scope: store.ScopeDeployment, State: store.SecretActive}},
	}, func([]store.SecretAuthority) error { return nil }); err != nil {
		t.Fatal(err)
	}
	path := authority.SecretPath("nostreka-thunderbird", "icloud-elder", "")
	env.vault.seed(path, map[string]string{"password": "apple-one"})
	if err := database.RecordSecretGeneration(attached.DeploymentID, "icloud-elder", store.ScopeDeployment, "", 1); err != nil {
		t.Fatal(err)
	}
	database.Close()

	rotate := func(stdin string) (int, string) {
		t.Helper()
		inputPath := filepath.Join(t.TempDir(), "value")
		if err := os.WriteFile(inputPath, []byte(stdin), 0o600); err != nil {
			t.Fatal(err)
		}
		input, err := os.Open(inputPath)
		if err != nil {
			t.Fatal(err)
		}
		defer input.Close()
		priorStdin := os.Stdin
		os.Stdin = input
		defer func() { os.Stdin = priorStdin }()
		var stdout, stderr bytes.Buffer
		code := cli.Run([]string{"secret", "rotate", "--deployment", "nostreka-thunderbird", "--secret", "icloud-elder"},
			&stdout, &stderr)
		return code, stdout.String() + stderr.String()
	}

	if code, output := rotate(""); code == 0 || !strings.Contains(output, "must not be empty") {
		t.Fatalf("empty stdin rotated: code=%d output=%s", code, output)
	}
	if entry, _ := env.vault.entry(path); entry.version != 1 || entry.data["password"] != "apple-one" {
		t.Fatalf("empty stdin changed the authority: %+v", entry)
	}

	code, output := rotate("apple-two\n")
	if code != 0 || !strings.Contains(output, "from_version=1 to_version=2") || strings.Contains(output, "apple-two") {
		t.Fatalf("rotate: code=%d output=%s", code, output)
	}
	if entry, _ := env.vault.entry(path); entry.version != 2 || entry.data["password"] != "apple-two" {
		t.Fatalf("authority after rotation = %+v", entry)
	}
	instance, err := openTestStore(t, env.database).SecretInstanceOf(attached.DeploymentID, "icloud-elder", "")
	if err != nil || instance.AuthorityVersion != 2 {
		t.Fatalf("catalog = %+v (%v)", instance, err)
	}
}
