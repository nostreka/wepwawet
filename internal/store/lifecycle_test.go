package store_test

import (
	"encoding/json"
	"errors"
	"path/filepath"
	"testing"

	"github.com/nostreka/wepwawet/internal/authority"
	"github.com/nostreka/wepwawet/internal/store"
	"github.com/nostreka/wepwawet/internal/target"
	"github.com/nostreka/wepwawet/internal/token"
)

// Catches: an active or merely retired unit disappearing from desired state
// without the explicit retirement and purge operations completing first, and
// the store treating free-form revision detail as a hidden typed contract.
func TestUnitRemovalRequiresRetirementAndPurge(t *testing.T) {
	database, err := store.Open(filepath.Join(t.TempDir(), "wepwawet.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()

	issued, err := token.New()
	if err != nil {
		t.Fatal(err)
	}
	bindDeployment(t, database, "wepwawet-proof", "wepwawet/proof/deployment", 5, issued)
	repository, err := database.RepositoryByDeployment("wepwawet-proof")
	if err != nil {
		t.Fatal(err)
	}
	if err := database.CreateTarget("alder", []string{"compose"}); err != nil {
		t.Fatal(err)
	}
	active := store.Unit{Name: "alder", Target: "alder", State: store.UnitActive, Stateless: true}
	if _, _, err := database.AcceptRevision(store.RevisionInput{
		DeploymentID: repository.DeploymentID,
		CommitSHA:    "active",
		DocumentSHA:  "doc1",
		Detail:       "free-form validation detail",
		Units:        []store.Unit{active},
	}, nil); err != nil {
		t.Fatal(err)
	}
	if _, _, err := database.AcceptRevision(store.RevisionInput{
		DeploymentID: repository.DeploymentID,
		CommitSHA:    "removed-active",
		DocumentSHA:  "doc2",
		Detail:       `{}`,
	}, nil); !errors.Is(err, store.ErrActiveUnitRemoval) {
		t.Fatalf("active removal error = %v", err)
	}

	retired := active
	retired.State = store.UnitRetired
	if _, _, err := database.AcceptRevision(store.RevisionInput{
		DeploymentID: repository.DeploymentID,
		CommitSHA:    "retired",
		DocumentSHA:  "doc3",
		Detail:       `{}`,
		Units:        []store.Unit{retired},
	}, nil); err != nil {
		t.Fatal(err)
	}
	if _, _, err := database.AcceptRevision(store.RevisionInput{
		DeploymentID: repository.DeploymentID,
		CommitSHA:    "removed-unpurged",
		DocumentSHA:  "doc4",
		Detail:       `{}`,
	}, nil); !errors.Is(err, store.ErrUnitNotPurged) {
		t.Fatalf("unpurged removal error = %v", err)
	}

	payload, err := json.Marshal(target.Lifecycle{
		Deployment: "wepwawet-proof", Unit: "alder",
	})
	if err != nil {
		t.Fatal(err)
	}
	retire, err := database.QueueOperationPayload("alder", target.OpRetire, string(payload))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := database.ClaimNextStep("alder"); err != nil {
		t.Fatal(err)
	}
	if err := database.CompleteStepForTarget("alder", retire.ID, "execute", store.StatusSucceeded, `{"ok":true}`); err != nil {
		t.Fatal(err)
	}
	purge, err := database.QueueOperationPayload("alder", target.OpPurge, string(payload))
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := database.AcceptRevision(store.RevisionInput{
		DeploymentID: repository.DeploymentID,
		CommitSHA:    "reactivated-during-purge",
		DocumentSHA:  "doc5",
		Detail:       `{}`,
		Units:        []store.Unit{active},
	}, nil); !errors.Is(err, store.ErrUnitPurgeStarted) {
		t.Fatalf("reactivation during purge error = %v", err)
	}
	changedRetired := retired
	changedRetired.Stateless = false
	if _, _, err := database.AcceptRevision(store.RevisionInput{
		DeploymentID: repository.DeploymentID,
		CommitSHA:    "changed-during-purge",
		DocumentSHA:  "doc6",
		Detail:       `{}`,
		Units:        []store.Unit{changedRetired},
	}, nil); !errors.Is(err, store.ErrUnitPurgeStarted) {
		t.Fatalf("retired declaration change during purge error = %v", err)
	}
	if _, err := database.ClaimNextStep("alder"); err != nil {
		t.Fatal(err)
	}
	if err := database.CompleteStepForTarget("alder", purge.ID, "execute", store.StatusSucceeded, `{"ok":true}`); err != nil {
		t.Fatal(err)
	}
	if _, _, err := database.AcceptRevision(store.RevisionInput{
		DeploymentID: repository.DeploymentID,
		CommitSHA:    "removed",
		DocumentSHA:  "doc7",
		Detail:       `{}`,
	}, nil); err != nil {
		t.Fatal(err)
	}
	status, err := database.Status("wepwawet-proof")
	if err != nil {
		t.Fatal(err)
	}
	if len(status) != 1 || len(status[0].Units) != 0 {
		t.Fatalf("removed unit remains in status: %+v", status)
	}
}

// Catches: removing volumes from a later retired declaration relabelling a unit
// with retained durable data as stateless and allowing no-data purge.
func TestStatefulUnitCannotBecomeStateless(t *testing.T) {
	database, err := store.Open(filepath.Join(t.TempDir(), "wepwawet.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	issued, err := token.New()
	if err != nil {
		t.Fatal(err)
	}
	bindDeployment(t, database, "database", "nostreka/database/deployment", 9, issued)
	repository, err := database.RepositoryByDeployment("database")
	if err != nil {
		t.Fatal(err)
	}
	if err := database.CreateTarget("alder", []string{"compose"}); err != nil {
		t.Fatal(err)
	}
	stateful := store.Unit{Name: "production", Target: "alder", State: store.UnitActive, Stateless: false}
	if _, _, err := database.AcceptRevision(store.RevisionInput{
		DeploymentID: repository.DeploymentID,
		CommitSHA:    "stateful",
		DocumentSHA:  "doc1",
		Detail:       `{}`,
		Units:        []store.Unit{stateful},
	}, nil); err != nil {
		t.Fatal(err)
	}
	stateful.State = store.UnitRetired
	stateful.Stateless = true
	if _, _, err := database.AcceptRevision(store.RevisionInput{
		DeploymentID: repository.DeploymentID,
		CommitSHA:    "edited-retired",
		DocumentSHA:  "doc2",
		Detail:       `{}`,
		Units:        []store.Unit{stateful},
	}, nil); err != nil {
		t.Fatal(err)
	}
	placed, _, err := database.UnitPlacement("database", "production")
	if err != nil {
		t.Fatal(err)
	}
	if placed.Stateless {
		t.Fatal("a formerly stateful unit became eligible for no-data purge")
	}
}

// bindDeployment binds a deployment child repository with an issued token and
// attaches the deployment it owns, which is what an operator's repository bind
// and deployment attach do.
func bindDeployment(t *testing.T, database *store.Store, deployment, projectPath string,
	projectID int64, issued token.Token) store.Repository {
	t.Helper()
	bound, err := database.BindRepository(store.Binding{
		Forge: "onedev", ProjectPath: projectPath, ProjectID: projectID, DefaultBranch: "main",
		TokenID: issued.ID, TokenVerifier: issued.Verifier,
		TokenAuthority: authority.RepositoryPath("onedev", projectID),
	})
	if err != nil {
		t.Fatal(err)
	}
	attached, err := database.AttachDeployment(bound.ID, deployment)
	if err != nil {
		t.Fatal(err)
	}
	return attached
}
