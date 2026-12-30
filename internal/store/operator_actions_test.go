package store_test

import (
	"encoding/json"
	"errors"
	"path/filepath"
	"sync"
	"testing"

	"github.com/nostreka/wepwawet/internal/store"
)

// Catches: concurrent confirmations creating two durable submissions for one
// reviewed action, or a restart silently rerunning preparation whose response was lost.
func TestOperatorActionSubmissionIsSingleAndRecoverable(t *testing.T) {
	database, err := store.Open(filepath.Join(t.TempDir(), "wepwawet.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	if err := database.CreateTarget("alder", []string{"compose"}); err != nil {
		t.Fatal(err)
	}
	repository, err := database.BindRepository(store.Binding{
		Forge: "onedev", ProjectID: 6, ProjectPath: "proof/deployment", DefaultBranch: "main",
		TokenID: "token", TokenVerifier: "verifier",
	})
	if err != nil {
		t.Fatal(err)
	}
	repository, err = database.AttachDeployment(repository.ID, "proof")
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := database.AcceptRevision(store.RevisionInput{
		DeploymentID: repository.DeploymentID, CommitSHA: "one", DocumentSHA: "doc",
		Detail: `{}`, Units: []store.Unit{{Name: "alder", Target: "alder", State: store.UnitActive}},
	}, nil); err != nil {
		t.Fatal(err)
	}
	request := store.OperatorActionRequest{Kind: store.OperatorActionUnitActivate, Deployment: "proof", Unit: "alder"}
	guard, err := database.OperatorActionGuard(request)
	if err != nil {
		t.Fatal(err)
	}
	requestJSON, _ := json.Marshal(request)

	review, err := database.CreateOperatorActionReview(store.OperatorActionReview{
		Kind: store.OperatorActionUnitActivate, Subject: "proof/alder",
		RequestJSON:    string(requestJSON),
		GuardJSON:      guard,
		IdentitiesJSON: `[]`, EffectsJSON: `[]`, BlockersJSON: `[]`,
	})
	if err != nil {
		t.Fatal(err)
	}

	const confirmations = 8
	results := make(chan store.OperatorActionSubmission, confirmations)
	errorsSeen := make(chan error, confirmations)
	var group sync.WaitGroup
	for range confirmations {
		group.Add(1)
		go func() {
			defer group.Done()
			submission, _, err := database.BeginOperatorActionSubmission(review.ID, review.GuardJSON)
			results <- submission
			errorsSeen <- err
		}()
	}
	group.Wait()
	close(results)
	close(errorsSeen)
	for err := range errorsSeen {
		if err != nil {
			t.Fatal(err)
		}
	}
	var submissionID string
	for submission := range results {
		if submissionID == "" {
			submissionID = submission.ID
		}
		if submission.ID != submissionID {
			t.Fatalf("confirmations produced %q and %q", submissionID, submission.ID)
		}
	}
	if err := database.RecoverInterruptedOperatorActions(); err != nil {
		t.Fatal(err)
	}
	recovered, err := database.OperatorActionSubmissionByID(submissionID)
	if err != nil {
		t.Fatal(err)
	}
	if recovered.Status != store.OperatorActionFailed || recovered.Failure != store.OperatorActionInterrupted {
		t.Fatalf("recovered submission = %+v", recovered)
	}
}

// Catches: activation preparation returning a bundle from a different snapshot,
// or accepted state changing during preparation, then queueing work outside review.
func TestReviewedOperationQueueRejectsChangedInputs(t *testing.T) {
	database, err := store.Open(filepath.Join(t.TempDir(), "wepwawet.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	if err := database.CreateTarget("alder", []string{"compose"}); err != nil {
		t.Fatal(err)
	}
	repository, err := database.BindRepository(store.Binding{
		Forge: "onedev", ProjectID: 7, ProjectPath: "proof/deployment", DefaultBranch: "main",
		TokenID: "token", TokenVerifier: "verifier",
	})
	if err != nil {
		t.Fatal(err)
	}
	repository, err = database.AttachDeployment(repository.ID, "proof")
	if err != nil {
		t.Fatal(err)
	}
	accept := func(sha string) {
		t.Helper()
		if _, _, err := database.AcceptRevision(store.RevisionInput{
			DeploymentID: repository.DeploymentID, CommitSHA: sha, DocumentSHA: "doc-" + sha,
			Detail: `{}`, Units: []store.Unit{{Name: "alder", Target: "alder", State: store.UnitActive}},
		}, nil); err != nil {
			t.Fatal(err)
		}
	}
	accept("one")
	request := store.OperatorActionRequest{Kind: store.OperatorActionUnitActivate, Deployment: "proof", Unit: "alder"}
	guard, err := database.OperatorActionGuard(request)
	if err != nil {
		t.Fatal(err)
	}
	requestJSON, _ := json.Marshal(request)
	review, err := database.CreateOperatorActionReview(store.OperatorActionReview{
		Kind: request.Kind, Subject: "proof/alder", RequestJSON: string(requestJSON), GuardJSON: guard,
		IdentitiesJSON: `[]`, EffectsJSON: `[]`, BlockersJSON: `[]`,
	})
	if err != nil {
		t.Fatal(err)
	}
	submission, _, err := database.BeginOperatorActionSubmission(review.ID, guard)
	if err != nil {
		t.Fatal(err)
	}
	mismatchedPayload := `{"deployment":"proof","unit":"alder","target":"alder","desired_sha":"two"}`
	if _, err := database.QueueOperatorActionOperation(submission.ID, "alder", "", "unit.activate", mismatchedPayload); !errors.Is(err, store.ErrOperatorActionStale) {
		t.Fatalf("queue payload from another snapshot = %v", err)
	}
	if err := database.FailOperatorActionSubmission(submission.ID, "stale"); err != nil {
		t.Fatal(err)
	}
	review, err = database.CreateOperatorActionReview(store.OperatorActionReview{
		Kind: request.Kind, Subject: "proof/alder", RequestJSON: string(requestJSON), GuardJSON: guard,
		IdentitiesJSON: `[]`, EffectsJSON: `[]`, BlockersJSON: `[]`,
	})
	if err != nil {
		t.Fatal(err)
	}
	submission, _, err = database.BeginOperatorActionSubmission(review.ID, guard)
	if err != nil {
		t.Fatal(err)
	}
	accept("two")
	payload := `{"deployment":"proof","unit":"alder","target":"alder","desired_sha":"one"}`
	if _, err := database.QueueOperatorActionOperation(submission.ID, "alder", "", "unit.activate", payload); !errors.Is(err, store.ErrOperatorActionStale) {
		t.Fatalf("queue after revision change = %v", err)
	}
	stored, err := database.OperatorActionSubmissionByID(submission.ID)
	if err != nil {
		t.Fatal(err)
	}
	if stored.OperationID != "" {
		t.Fatalf("stale submission linked operation %s", stored.OperationID)
	}
}
