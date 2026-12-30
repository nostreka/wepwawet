package store

// A white-box test, for the same reason as the destruction boundary: only the
// *sql.DB behind the Store can tell a test that the competing call is really
// queued for the store's only connection rather than still on its way there.

import (
	"context"
	"errors"
	"path/filepath"
	"testing"

	"github.com/nostreka/wepwawet/internal/authority"
	"github.com/nostreka/wepwawet/internal/token"
)

// Catches: checking the unbind guard outside the transaction that deletes the
// binding. Between them the store's only connection is free, so an attach
// queued behind the check receives it and commits, and the binding is then
// deleted while it owns a deployment — leaving the deployment attached to a
// repository row that no longer exists, which is exactly what
// ErrRepositoryAttached exists to refuse.
func TestQueuedAttachCannotCommitBetweenUnbindCheckAndDelete(t *testing.T) {
	// Both calls are queued for the only connection before either can run, so
	// the pool decides which goes first and this test does not guess. If the
	// attach goes first the unbind simply refuses an attached repository; if
	// the unbind goes first the attach is left queued at exactly the unbind
	// boundary, which is the case being proved.
	for attempt := range 12 {
		if unbindBoundaryAttempt(t, attempt) {
			return
		}
	}
	t.Fatal("the connection was never handed to the unbind before the queued attach")
}

func unbindBoundaryAttempt(t *testing.T, attempt int) bool {
	t.Helper()
	database, bound := unbindBoundaryBinding(t, attempt)

	// Holding the only connection is what makes both calls provably queued
	// rather than merely started.
	held, err := database.db.Conn(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	queued := database.db.Stats().WaitCount

	unbind := make(chan error, 1)
	go func() { unbind <- database.UnbindRepository(bound.ID) }()
	waitForWaiters(t, database, queued+1)

	attach := make(chan error, 1)
	go func() {
		_, err := database.AttachDeployment(bound.ID, "wepwawet-proof")
		attach <- err
	}()
	waitForWaiters(t, database, queued+2)

	if err := held.Close(); err != nil {
		t.Fatal(err)
	}
	attachErr, unbindErr := <-attach, <-unbind

	switch {
	case unbindErr == nil && attachErr == nil:
		t.Fatal("the binding was deleted while an attach committed a deployment onto it")
	case errors.Is(attachErr, ErrNotFound):
		// The unbind went first, so the attach waited at the boundary and
		// found the binding already gone.
		if unbindErr != nil {
			t.Fatalf("the unbind failed: %v", unbindErr)
		}
		if _, err := database.RepositoryByID(bound.ID); !errors.Is(err, ErrNotFound) {
			t.Fatalf("the unbound binding survived: %v", err)
		}
		return true
	case attachErr == nil && errors.Is(unbindErr, ErrRepositoryAttached):
		// The attach went first: the repository owns a deployment, so the
		// unbind refuses it. Try for the other order.
		return false
	default:
		t.Fatalf("attach = %v, unbind = %v", attachErr, unbindErr)
	}
	return false
}

// unbindBoundaryBinding leaves one bound repository with no deployment
// attached: the unbind guard passes and the next attach makes it fail.
func unbindBoundaryBinding(t *testing.T, attempt int) (*Store, Repository) {
	t.Helper()
	database, err := Open(filepath.Join(t.TempDir(), "wepwawet.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { database.Close() })
	issued, err := token.New()
	if err != nil {
		t.Fatal(err)
	}
	projectID := int64(41 + attempt)
	bound, err := database.BindRepository(Binding{
		Forge: "onedev", ProjectPath: "wepwawet/proof", ProjectID: projectID,
		DefaultBranch: "main", TokenID: issued.ID, TokenVerifier: issued.Verifier,
		TokenAuthority: authority.RepositoryPath("onedev", projectID),
	})
	if err != nil {
		t.Fatal(err)
	}
	return database, bound
}
