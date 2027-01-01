package store_test

import (
	"encoding/json"
	"errors"
	"path/filepath"
	"testing"

	"github.com/nostreka/wepwawet/internal/store"
	"github.com/nostreka/wepwawet/internal/target"
	"github.com/nostreka/wepwawet/internal/token"
)

// Catches: detach while a unit is still live or an operation is running, and
// a completed detach leaving desired attachment, protected registry images or a
// new deployment identity on reattach.
func TestDetachRefusesUnpurgedUnitAndReusesIdentity(t *testing.T) {
	database, err := store.Open(filepath.Join(t.TempDir(), "wepwawet.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()

	issued, err := token.New()
	if err != nil {
		t.Fatal(err)
	}
	attached := bindDeployment(t, database, "jamie-site", "jamie/site/deployment", 24, issued)
	if err := database.CreateTarget("dogwood", []string{"compose"}); err != nil {
		t.Fatal(err)
	}
	unit := store.Unit{Name: "proof", Target: "dogwood", State: store.UnitActive, Stateless: true}
	if _, _, err := database.AcceptRevision(store.RevisionInput{
		DeploymentID: attached.DeploymentID,
		CommitSHA:    "live",
		DocumentSHA:  "doc1",
		Detail:       `{}`,
		Units:        []store.Unit{unit},
	}, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := database.DetachDeployment(attached.ID); !errors.Is(err, store.ErrUnitsNotPurgedForDetach) {
		t.Fatalf("detach with a live unit: %v", err)
	}

	unit.State = store.UnitRetired
	if _, _, err := database.AcceptRevision(store.RevisionInput{
		DeploymentID: attached.DeploymentID,
		CommitSHA:    "retired",
		DocumentSHA:  "doc2",
		Detail:       `{}`,
		Units:        []store.Unit{unit},
		Artifacts:    []store.ArtifactPin{{PackagePath: "git.example.com/jamie/site/image", Digest: "sha256:1", Service: "web"}},
	}, nil); err != nil {
		t.Fatal(err)
	}
	payload, err := json.Marshal(target.Lifecycle{Deployment: "jamie-site", Unit: "proof"})
	if err != nil {
		t.Fatal(err)
	}
	retire, err := database.QueueOperationPayload("dogwood", target.OpRetire, string(payload))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := database.DetachDeployment(attached.ID); !errors.Is(err, store.ErrDeploymentBusy) {
		t.Fatalf("detach with an in-flight retire: %v", err)
	}
	if _, err := database.ClaimNextStep("dogwood"); err != nil {
		t.Fatal(err)
	}
	if err := database.CompleteStepForTarget("dogwood", retire.ID, "execute", store.StatusSucceeded, `{"ok":true}`); err != nil {
		t.Fatal(err)
	}
	purge, err := database.QueueOperationPayload("dogwood", target.OpPurge, string(payload))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := database.ClaimNextStep("dogwood"); err != nil {
		t.Fatal(err)
	}
	if err := database.CompleteStepForTarget("dogwood", purge.ID, "execute", store.StatusSucceeded, `{"ok":true}`); err != nil {
		t.Fatal(err)
	}

	pins := func() int {
		t.Helper()
		view, err := database.RegistryProtection("dogwood")
		if err != nil {
			t.Fatal(err)
		}
		return len(view.Pins)
	}
	if got := pins(); got != 1 {
		t.Fatalf("attached deployment protects %d images, want 1", got)
	}
	detached, err := database.DetachDeployment(attached.ID)
	if err != nil {
		t.Fatal(err)
	}
	if detached.DeploymentID != 0 || detached.May(store.CapabilityRevisions) {
		t.Fatalf("detach left submission attached: %+v", detached)
	}
	if got := pins(); got != 0 {
		t.Fatalf("detached deployment still protects %d images", got)
	}
	again, err := database.DetachDeployment(attached.ID)
	if err != nil || again.ID != detached.ID {
		t.Fatalf("idempotent detach: %+v %v", again, err)
	}
	rows, err := database.Status("jamie-site")
	if err != nil || len(rows) != 1 || rows[0].DesiredSHA.Valid {
		t.Fatalf("history after detach: %+v %v", rows, err)
	}

	reattached, err := database.AttachDeployment(attached.ID, "jamie-site")
	if err != nil {
		t.Fatal(err)
	}
	if reattached.DeploymentID != attached.DeploymentID {
		t.Fatalf("reattach created identity %d, want %d", reattached.DeploymentID, attached.DeploymentID)
	}
}
