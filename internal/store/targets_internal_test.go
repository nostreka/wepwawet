package store

import "testing"

// A placement record alone must never let a target take over another target's DNS claim.
func TestRouteClaimCannotFollowPlacementAcrossTargets(t *testing.T) {
	db, err := Open(t.TempDir() + "/store.db")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	for _, host := range []string{"alder", "willow"} {
		if err := db.CreateTarget(host, []string{"caddy", "public-ingress"}); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := db.db.Exec(`INSERT INTO deployments(id,name,created_at) VALUES (1,'nostreka-zitadel','now');
		INSERT INTO units(deployment_id,name,target) VALUES (1,'production','willow')`); err != nil {
		t.Fatal(err)
	}
	claim := func(host string) error {
		return db.ClaimRouteRecords(host, "nostreka-zitadel", "production", []string{"id.example.com"}, "public", true)
	}
	if err := claim("alder"); err != nil {
		t.Fatal(err)
	}
	if err := claim("willow"); err == nil {
		t.Fatal("placement silently transferred an existing route")
	}
	if ok, err := db.HasRoute("alder", "id.example.com", "public"); err != nil || !ok {
		t.Fatalf("original route lost: %v", err)
	}
}
