package store_test

import (
	"path/filepath"
	"testing"

	"github.com/nostreka/wepwawet/internal/store"
)

// Catches: opt-out or host drift losing the assigned UUID, an unrelated
// revision resetting exact state, or purge racing a provider reconciliation
// and allowing it to recreate a website after destructive deletion.
func TestAnalyticsIdentitySurvivesOptOutAndHostChange(t *testing.T) {
	database, err := store.Open(filepath.Join(t.TempDir(), "wepwawet.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	deployment := registerDeployment(t, database, "memory", 51)
	if err := database.CreateTarget("alder", []string{"compose"}); err != nil {
		t.Fatal(err)
	}
	units := []store.Unit{{Name: "production", Target: "alder", State: store.UnitActive}}
	declared := []store.AnalyticsDeclaration{{
		Unit: "production", Route: "api.web", Service: "api", CanonicalHost: "memory.example.com",
	}}
	accept := func(commit string, analytics []store.AnalyticsDeclaration) {
		t.Helper()
		if _, _, err := database.AcceptRevision(store.RevisionInput{
			DeploymentID: deployment.DeploymentID,
			CommitSHA:    commit,
			DocumentSHA:  "doc",
			Detail:       `{}`,
			Units:        units,
			Analytics:    analytics,
		}, refuseDestruction); err != nil {
			t.Fatal(err)
		}
	}

	accept("r1", declared)
	first, err := database.AnalyticsWebsite("memory", "production", "api.web")
	if err != nil {
		t.Fatal(err)
	}
	if first.WebsiteID == "" || !first.Desired {
		t.Fatalf("first allocation = %+v", first)
	}
	exactLease := int64(1 << 61)
	if claimed, err := database.BeginAnalyticsReconciliation(first, exactLease); err != nil || !claimed {
		t.Fatalf("claim reconciliation: claimed=%t err=%v", claimed, err)
	}
	if err := database.RecordAnalyticsExact(first, exactLease); err != nil {
		t.Fatal(err)
	}
	accept("r2", declared)
	unchanged, err := database.AnalyticsWebsite("memory", "production", "api.web")
	if err != nil || unchanged.Reconciliation != store.AnalyticsExact {
		t.Fatalf("unchanged allocation = %+v, err=%v", unchanged, err)
	}
	raceLease := int64(1 << 62)
	if claimed, err := database.BeginAnalyticsReconciliation(unchanged, raceLease); err != nil || !claimed {
		t.Fatalf("claim racing reconciliation: claimed=%t err=%v", claimed, err)
	}
	accept("r3", nil)
	retained, err := database.AnalyticsWebsite("memory", "production", "api.web")
	if err != nil || retained.WebsiteID != first.WebsiteID || retained.Desired {
		t.Fatalf("retained allocation = %+v, err=%v", retained, err)
	}
	if _, err := database.BeginAnalyticsPurge("memory", "production", "api.web"); err == nil {
		t.Fatal("purge raced an in-flight provider reconciliation")
	}
	if err := database.RecordAnalyticsExact(unchanged, raceLease); err != nil {
		t.Fatal(err)
	}
	declared[0].CanonicalHost = "memory.example.net"
	accept("r4", declared)
	reenabled, err := database.AnalyticsWebsite("memory", "production", "api.web")
	if err != nil || reenabled.WebsiteID != first.WebsiteID || !reenabled.Desired ||
		reenabled.CanonicalHost != "memory.example.net" {
		t.Fatalf("re-enabled allocation = %+v, err=%v", reenabled, err)
	}
	accept("r5", nil)
	if _, err := database.BeginAnalyticsPurge("memory", "production", "api.web"); err != nil {
		t.Fatal(err)
	}
	if _, _, err := database.AcceptRevision(store.RevisionInput{
		DeploymentID: deployment.DeploymentID,
		CommitSHA:    "r6",
		DocumentSHA:  "doc",
		Detail:       `{}`,
		Units:        units,
		Analytics:    declared,
	}, refuseDestruction); err == nil {
		t.Fatal("route was re-enabled while its retained website history was being purged")
	}
}

// Catches: an adopted website losing its identity when the route later declares
// analytics: umami, which would create a duplicate website and orphan the
// migrated history, or adoption silently replacing a mapping that is already
// retained for the route or the identity.
func TestAdoptedAnalyticsIdentityIsReusedByLaterDeclaration(t *testing.T) {
	const adopted = "d5ad95ad-5142-4470-97ff-4f31b1503d22"
	database, err := store.Open(filepath.Join(t.TempDir(), "wepwawet.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	deployment := registerDeployment(t, database, "jdoe", 52)
	if err := database.CreateTarget("willow", []string{"compose"}); err != nil {
		t.Fatal(err)
	}
	units := []store.Unit{{Name: "production", Target: "willow", State: store.UnitActive}}
	mapping := store.AnalyticsWebsite{
		Deployment: "jdoe", Unit: "production", Route: "web.http", Service: "web",
		WebsiteID: adopted, CanonicalHost: "jamie.example",
	}
	if err := database.AdoptAnalyticsWebsite(mapping); err != nil {
		t.Fatal(err)
	}
	retained, err := database.AnalyticsWebsite("jdoe", "production", "web.http")
	if err != nil || retained.WebsiteID != adopted || retained.Desired || retained.Purging ||
		retained.Reconciliation != store.AnalyticsPending {
		t.Fatalf("adopted mapping = %+v, err=%v", retained, err)
	}
	replacement := mapping
	replacement.WebsiteID = "2f3f2f2a-4a8e-4c8b-9d1a-7c0f5f9b6f11"
	if err := database.AdoptAnalyticsWebsite(replacement); err == nil {
		t.Fatal("a second adoption replaced the identity the route already retains")
	}
	elsewhere := mapping
	elsewhere.Route = "web.admin"
	if err := database.AdoptAnalyticsWebsite(elsewhere); err == nil {
		t.Fatal("one website was retained by two routes")
	}

	declared := []store.AnalyticsDeclaration{{
		Unit: "production", Route: "web.http", Service: "web", CanonicalHost: "jamie.example",
	}}
	if _, _, err := database.AcceptRevision(store.RevisionInput{
		DeploymentID: deployment.DeploymentID,
		CommitSHA:    "r1",
		DocumentSHA:  "doc",
		Detail:       `{}`,
		Units:        units,
		Analytics:    declared,
	}, refuseDestruction); err != nil {
		t.Fatal(err)
	}
	desired, err := database.AnalyticsWebsite("jdoe", "production", "web.http")
	if err != nil || desired.WebsiteID != adopted || !desired.Desired ||
		desired.CanonicalHost != "jamie.example" || desired.Reconciliation != store.AnalyticsPending {
		t.Fatalf("declared mapping = %+v, err=%v", desired, err)
	}
}
