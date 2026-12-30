package cli

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/nostreka/wepwawet/internal/store"
)

// Catches: a database migration withdrawing a route while the generated
// Terraform input keeps publishing the stale hostname after a server restart.
func TestMaterializeDNSInputReplacesStaleRoutes(t *testing.T) {
	database, err := store.Open(filepath.Join(t.TempDir(), "wepwawet.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	if err := database.CreateTarget("alder", []string{"caddy"}); err != nil {
		t.Fatal(err)
	}
	if err := database.SetAddress("alder", "100.64.0.21"); err != nil {
		t.Fatal(err)
	}
	if err := database.ClaimRouteRecords("alder", "portal", "portal",
		[]string{"portal.example.net"}, "private", true); err != nil {
		t.Fatal(err)
	}

	dir := t.TempDir()
	path := filepath.Join(dir, "routes.auto.tfvars.json")
	if err := os.WriteFile(path, []byte(`{"routes":{"id.example.net":{"answer":"100.64.0.21"}}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := materializeDNSInput(database, dir, []string{"example.com", "example.net"}); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), "id.example.net") || !strings.Contains(string(raw), "portal.example.net") {
		t.Fatalf("materialized routes do not match the database: %s", raw)
	}
}
