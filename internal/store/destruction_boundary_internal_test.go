package store

// A white-box test: it has to watch the connection pool itself, because what
// it proves is that an acceptance already queued for the store's
// only connection cannot receive it between the plan that authorizes a
// destruction and the reservation that guards it, and only the *sql.DB behind
// the Store can tell a test that the competing call is really queued.

import (
	"context"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/nostreka/wepwawet/internal/authority"
	"github.com/nostreka/wepwawet/internal/token"
)

// Catches: planning a removal and reserving its authority instances in two
// separate transactions. Between them the store's only connection is free, so a
// reactivation queued behind the plan receives it, commits, and the removal
// goes on to destroy the material of a secret that is active desired state
// again — the orphaned declaration the reservation exists to prevent.
func TestQueuedReactivationCannotCommitBetweenPlanAndReservation(t *testing.T) {
	// Both calls are queued for the only connection before either can run, so
	// the pool decides which goes first and this test does not guess. If the
	// reactivation goes first the removal simply refuses to drop an active
	// secret; if the removal goes first the reactivation is left queued at
	// exactly the destruction boundary, which is the case being proved. Each
	// attempt reports which it produced, and only the second one asserts.
	for attempt := range 12 {
		if boundaryAttempt(t, attempt) {
			return
		}
	}
	t.Fatal("the connection was never handed to the removal before the queued reactivation")
}

func boundaryAttempt(t *testing.T, attempt int) bool {
	t.Helper()
	database, repository := boundaryDeployment(t, attempt)
	units := []Unit{{Name: "alder", Target: "alder", State: UnitActive, Stateless: true}}
	active := []SecretDeclaration{{SecretID: "proof-token", Scope: ScopeUnit, State: SecretActive}}

	// Holding the only connection is what makes both calls provably queued
	// rather than merely started.
	held, err := database.db.Conn(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	queued := database.db.Stats().WaitCount

	var destroyed []SecretAuthority
	removal := make(chan error, 1)
	go func() {
		_, _, err := database.AcceptRevision(RevisionInput{
			DeploymentID: repository.DeploymentID,
			CommitSHA:    "removed",
			DocumentSHA:  "doc3",
			Detail:       `{}`,
			Units:        units,
		}, func(instances []SecretAuthority) error {
			destroyed = append(destroyed, instances...)
			return nil
		})
		removal <- err
	}()
	waitForWaiters(t, database, queued+1)

	reactivation := make(chan error, 1)
	go func() {
		_, _, err := database.AcceptRevision(RevisionInput{
			DeploymentID: repository.DeploymentID,
			CommitSHA:    "reactivated",
			DocumentSHA:  "doc4",
			Detail:       `{}`,
			Units:        units,
			Secrets:      active,
		}, nil)
		reactivation <- err
	}()
	waitForWaiters(t, database, queued+2)

	if err := held.Close(); err != nil {
		t.Fatal(err)
	}
	reactivationErr, removalErr := <-reactivation, <-removal

	switch {
	case reactivationErr == nil && len(destroyed) > 0:
		t.Fatalf("a reactivation committed while %+v was being destroyed; the removal then failed with %v",
			destroyed, removalErr)
	case errors.Is(reactivationErr, ErrSecretDestroying):
		// The removal went first, so the reactivation waited at the boundary
		// and found the reservation already durable.
		if removalErr != nil {
			t.Fatalf("the removal failed: %v", removalErr)
		}
		want := SecretAuthority{SecretID: "proof-token", Scope: ScopeUnit, Unit: "alder"}
		if len(destroyed) != 1 || destroyed[0] != want {
			t.Fatalf("destroyed authority instances = %+v, want [%+v]", destroyed, want)
		}
		declarations, err := database.SecretDeclarations(repository.DeploymentID)
		if err != nil {
			t.Fatal(err)
		}
		if len(declarations) != 0 {
			t.Fatalf("the removed declaration survived as %+v", declarations)
		}
		revision, err := database.DesiredRevision(repository.DeploymentID)
		if err != nil {
			t.Fatal(err)
		}
		if revision.CommitSHA != "removed" {
			t.Fatalf("desired state is %s, want the removal", revision.CommitSHA)
		}
		return true
	case reactivationErr == nil && errors.Is(removalErr, ErrActiveSecretRemoval):
		// The reactivation went first: the secret is active again, so the
		// removal refuses it and destroys nothing. Try for the other order.
		return false
	default:
		t.Fatalf("reactivation = %v, removal = %v, destroyed = %+v",
			reactivationErr, removalErr, destroyed)
	}
	return false
}

// boundaryDeployment leaves one deployment with a retired unit-scoped secret
// that owns exactly one authority generation: the next revision to drop it
// removes it and destroys that instance.
func boundaryDeployment(t *testing.T, attempt int) (*Store, Repository) {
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
	projectID := int64(5 + attempt)
	bound, err := database.BindRepository(Binding{
		Forge: "onedev", ProjectPath: "wepwawet/proof/deployment", ProjectID: projectID,
		DefaultBranch: "main", TokenID: issued.ID, TokenVerifier: issued.Verifier,
		TokenAuthority: authority.RepositoryPath("onedev", projectID),
	})
	if err != nil {
		t.Fatal(err)
	}
	repository, err := database.AttachDeployment(bound.ID, "wepwawet-proof")
	if err != nil {
		t.Fatal(err)
	}
	if err := database.CreateTarget("alder", []string{"compose"}); err != nil {
		t.Fatal(err)
	}
	units := []Unit{{Name: "alder", Target: "alder", State: UnitActive, Stateless: true}}
	if _, _, err := database.AcceptRevision(RevisionInput{
		DeploymentID: repository.DeploymentID,
		CommitSHA:    "active",
		DocumentSHA:  "doc1",
		Detail:       `{}`,
		Units:        units,
		Secrets:      []SecretDeclaration{{SecretID: "proof-token", Scope: ScopeUnit, State: SecretActive}},
	}, nil); err != nil {
		t.Fatal(err)
	}
	if err := database.RecordSecretGeneration(repository.DeploymentID, "proof-token",
		ScopeUnit, "alder", 1); err != nil {
		t.Fatal(err)
	}
	if _, _, err := database.AcceptRevision(RevisionInput{
		DeploymentID: repository.DeploymentID,
		CommitSHA:    "retired",
		DocumentSHA:  "doc2",
		Detail:       `{}`,
		Units:        units,
		Secrets:      []SecretDeclaration{{SecretID: "proof-token", Scope: ScopeUnit, State: SecretRetired}},
	}, nil); err != nil {
		t.Fatal(err)
	}
	return database, repository
}

// waitForWaiters blocks until the pool has recorded the expected number of
// waits, which is how this test knows a call is queued for the connection it
// holds rather than still on its way there.
func waitForWaiters(t *testing.T, database *Store, want int64) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for database.db.Stats().WaitCount < want {
		if time.Now().After(deadline) {
			t.Fatalf("only %d of %d calls queued for the store's connection",
				database.db.Stats().WaitCount, want)
		}
		time.Sleep(50 * time.Microsecond)
	}
}
