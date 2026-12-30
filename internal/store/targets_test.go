package store_test

import (
	"path/filepath"
	"testing"
	"time"

	"github.com/nostreka/wepwawet/internal/store"
	"github.com/nostreka/wepwawet/internal/token"
)

// Catches: a replayed enrollment token authenticating a second certificate,
// or a redelivered step executing twice on the server.
func TestEnrollmentAndStepPersistence(t *testing.T) {
	database, err := store.Open(filepath.Join(t.TempDir(), "wepwawet.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()

	if err := database.CreateTarget("alder", []string{"proof"}); err != nil {
		t.Fatal(err)
	}
	issued, err := token.NewEnrollment()
	if err != nil {
		t.Fatal(err)
	}
	if err := database.SaveEnrollmentToken(issued.ID, "alder", issued.Verifier, time.Hour); err != nil {
		t.Fatal(err)
	}
	_, secret, ok := token.SplitEnrollment(issued.Value)
	if !ok {
		t.Fatal("issued enrollment token did not split")
	}
	targetID, executorID, err := database.ConsumeEnrollmentToken(issued.ID, secret, token.Verify)
	if err != nil || targetID != "alder" || executorID != "" {
		t.Fatalf("first consume: %q %q %v", targetID, executorID, err)
	}
	if _, _, err := database.ConsumeEnrollmentToken(issued.ID, secret, token.Verify); err != store.ErrConsumed {
		t.Fatalf("reuse returned %v, want consumed", err)
	}

	queued, err := database.QueueOperation("alder", "proof.marker")
	if err != nil {
		t.Fatal(err)
	}
	if queued.Status != store.StatusQueued {
		t.Fatalf("queued status %s", queued.Status)
	}
	first, err := database.ClaimNextStep("alder")
	if err != nil || first.Status != store.StatusRunning {
		t.Fatalf("claim: %+v %v", first, err)
	}
	again, err := database.ClaimNextStep("alder")
	if err != nil || again.OperationID != first.OperationID || again.Status != store.StatusRunning {
		t.Fatalf("redelivery changed the step: %+v %v", again, err)
	}
	if err := database.CompleteStepForTarget("alder", first.OperationID, first.StepKey, store.StatusSucceeded, `{"ok":true}`); err != nil {
		t.Fatal(err)
	}
	if err := database.CompleteStepForTarget("alder", first.OperationID, first.StepKey, store.StatusSucceeded, `{"ok":true}`); err != nil {
		t.Fatalf("identical result replay failed: %v", err)
	}
	latest, err := database.LatestOperation("alder")
	if err != nil || latest.Status != store.StatusSucceeded {
		t.Fatalf("latest: %+v %v", latest, err)
	}
}

// Catches: retrying a successful user-executor report creating a second
// system-target route operation for the same application lifecycle step.
func TestExecutorHandoffIsIdempotent(t *testing.T) {
	database, err := store.Open(filepath.Join(t.TempDir(), "wepwawet.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	if err := database.CreateTarget("hickory", []string{"caddy"}); err != nil {
		t.Fatal(err)
	}
	if err := database.CreateExecutor("hickory", "jamie", store.KindUserLinux, "jamie",
		[]string{store.CapabilityHostApplication}); err != nil {
		t.Fatal(err)
	}
	source, err := database.QueueExecutorOperation("hickory", "jamie",
		store.OpHostApplicationActivate, `{"deployment":"toolbox","unit":"toolbox"}`)
	if err != nil {
		t.Fatal(err)
	}
	step, err := database.ClaimNextExecutorStep("hickory", "jamie")
	if err != nil {
		t.Fatal(err)
	}
	if err := database.CompleteStepForExecutor("hickory", "jamie", source.ID,
		step.StepKey, store.StatusSucceeded, `{"healthy":true}`); err != nil {
		t.Fatal(err)
	}
	first, err := database.EnsureHandoffOperation(source.ID, "hickory",
		"host-route.activate", source.Step.Payload)
	if err != nil {
		t.Fatal(err)
	}
	second, err := database.EnsureHandoffOperation(source.ID, "hickory",
		"host-route.activate", source.Step.Payload)
	if err != nil {
		t.Fatal(err)
	}
	if first.ID != second.ID {
		t.Fatalf("handoff replay created %s after %s", second.ID, first.ID)
	}
}

// Catches: a second public route taking over one alias after partially claiming
// its other hostnames, or a deployment adopting an operator-owned hostname.
func TestPublicRouteHostsAreClaimedAtomically(t *testing.T) {
	database, err := store.Open(filepath.Join(t.TempDir(), "wepwawet.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	for _, id := range []string{"dogwood", "alder"} {
		if err := database.CreateTarget(id, []string{"caddy", "public-ingress"}); err != nil {
			t.Fatal(err)
		}
	}
	if err := database.AddRouteRecords("dogwood", []string{"jamie.example", "portfolio.example"}, "public"); err != nil {
		t.Fatal(err)
	}
	if err := database.AddRouteRecords("alder", []string{"new.example", "portfolio.example"}, "public"); err == nil {
		t.Fatal("conflicting alias was accepted")
	}
	owned, err := database.HasRoute("alder", "new.example", "public")
	if err != nil {
		t.Fatal(err)
	}
	if owned {
		t.Fatal("failed claim left partial route ownership")
	}
	if err := database.ClaimRouteRecords("dogwood", "portfolio", "site", []string{"jamie.example"}, "public", true); err == nil {
		t.Fatal("deployment adopted an operator-owned route")
	}
}

// Catches: an OIDC consumer signing for a stale private issuer after the
// producer moved to a public origin, or for a wildcard alias, which is no origin.
func TestIssuerHostPrefersPublicOrigin(t *testing.T) {
	database, err := store.Open(filepath.Join(t.TempDir(), "wepwawet.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	if err := database.CreateTarget("alder", []string{"caddy", "public-ingress"}); err != nil {
		t.Fatal(err)
	}
	if err := database.ClaimRouteRecords("alder", "nostreka-zitadel", "alder", []string{"id.example.net"}, "private", true); err != nil {
		t.Fatal(err)
	}
	if err := database.ClaimRouteRecords("alder", "nostreka-zitadel", "alder", []string{"id.example.com"}, "public", true); err != nil {
		t.Fatal(err)
	}
	if err := database.ClaimRouteRecords("alder", "nostreka-zitadel", "alder", []string{"*.link.example.org"}, "public", true); err != nil {
		t.Fatal(err)
	}
	host, err := database.IssuerHost("nostreka-zitadel")
	if err != nil {
		t.Fatal(err)
	}
	if host != "id.example.com" {
		t.Fatalf("issuer host %q, want public origin", host)
	}
}

// Catches: a failed step, then an immediate requeue, completing the new
// operation as 409/wedge because results authorized via LatestOperation.
func TestImmediateRequeueCompletesNewOperation(t *testing.T) {
	database, err := store.Open(filepath.Join(t.TempDir(), "wepwawet.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()

	if err := database.CreateTarget("alder", []string{"proof"}); err != nil {
		t.Fatal(err)
	}
	failed, err := database.QueueOperation("alder", "proof.fail")
	if err != nil {
		t.Fatal(err)
	}
	claimed, err := database.ClaimNextStep("alder")
	if err != nil {
		t.Fatal(err)
	}
	if err := database.CompleteStepForTarget("alder", claimed.OperationID, claimed.StepKey, store.StatusFailed, "boom"); err != nil {
		t.Fatal(err)
	}
	next, err := database.QueueOperation("alder", "proof.noop")
	if err != nil {
		t.Fatal(err)
	}
	if next.ID == failed.ID {
		t.Fatal("requeue returned the failed operation")
	}
	running, err := database.ClaimNextStep("alder")
	if err != nil || running.OperationID != next.ID {
		t.Fatalf("claim requeue: %+v %v", running, err)
	}
	if err := database.CompleteStepForTarget("alder", running.OperationID, running.StepKey, store.StatusSucceeded, `{"ok":true}`); err != nil {
		t.Fatalf("requeued result: %v", err)
	}
	latest, err := database.LatestOperation("alder")
	if err != nil || latest.ID != next.ID || latest.Status != store.StatusSucceeded {
		t.Fatalf("latest after requeue: %+v %v", latest, err)
	}
}
