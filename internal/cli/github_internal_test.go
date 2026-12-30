package cli

import (
	"bytes"
	"errors"
	"path/filepath"
	"strings"
	"testing"

	"github.com/nostreka/wepwawet/internal/forge"
	"github.com/nostreka/wepwawet/internal/instance"
	"github.com/nostreka/wepwawet/internal/instance/instancetest"
	"github.com/nostreka/wepwawet/internal/store"
)

func TestGitHubInstallationNeedsNoIssuedCredentials(t *testing.T) {
	config := instancetest.Fixture()
	config.Forge, config.RegistryHost, config.TLSServerName = "github", "ghcr.io", "deploy.example.test"
	restore, err := instance.Override(config)
	if err != nil {
		t.Fatal(err)
	}
	defer restore()

	workflow, err := renderCI()
	if err != nil || !bytes.Contains(workflow, []byte(`"https://deploy.example.test"`)) || bytes.Contains(workflow, []byte("__WEPWAWET")) {
		t.Fatalf("workflow of a new deployment: %v\n%s", err, workflow)
	}

	path := filepath.Join(t.TempDir(), "wepwawet.db")
	t.Setenv("WEPWAWET_DATABASE", path)
	database, err := store.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	if _, err := recordGitHubBinding(database, "example/shop", 7, "main"); err != nil {
		t.Fatal(err)
	}
	// No authority and no forge is configured here, so unbinding asks neither.
	var out strings.Builder
	if err := runRepositoryUnbind([]string{"--project", "Example/Shop"}, &out); err != nil {
		t.Fatal(err)
	}
	if _, err := database.RepositoryByProject(forge.GitHubName, 7); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("after unbind: %v", err)
	}
	if _, err := openOneDev(t.Context(), nil); err == nil {
		t.Fatal("a OneDev command runs on a GitHub installation")
	}
}
