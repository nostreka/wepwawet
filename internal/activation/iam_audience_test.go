package activation

import (
	"path/filepath"
	"testing"

	"github.com/nostreka/wepwawet/internal/store"
)

// Catches: the issuer URL becoming the first private host on the consumer
// target — a lexically earlier co-located host, or a consumer on another
// target with no issuer route of its own.
func TestProducerAudienceUsesIssuerOwnedHost(t *testing.T) {
	database, err := store.Open(filepath.Join(t.TempDir(), "wepwawet.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	for _, id := range []string{"alder", "dogwood"} {
		if err := database.CreateTarget(id, []string{"compose"}); err != nil {
			t.Fatal(err)
		}
	}
	if err := database.SetAddress("alder", "100.64.0.21"); err != nil {
		t.Fatal(err)
	}
	if err := database.SetAddress("dogwood", "100.64.0.22"); err != nil {
		t.Fatal(err)
	}
	if err := database.ClaimRouteRecords("alder", "other-app", "alder", []string{"aaa.example.net"}, "private", true); err != nil {
		t.Fatal(err)
	}
	if err := database.ClaimRouteRecords("alder", "nostreka-zitadel", "alder", []string{"id.example.net"}, "private", true); err != nil {
		t.Fatal(err)
	}
	got, err := producerAudience(database, "nostreka-zitadel")
	if err != nil {
		t.Fatal(err)
	}
	if got != "https://id.example.net" {
		t.Fatalf("audience = %q", got)
	}
}
