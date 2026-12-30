package store

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/nostreka/wepwawet/internal/contract"
)

// Catches: a held production revision is reported as an upgrade problem, its
// sibling's image is shown as its desired image, or the hold hides real failure.
func TestFrozenUnitViewsRetainHealthAndPinnedImage(t *testing.T) {
	db, repo := diagnosticFixture(t)
	oldSHA, nextSHA := strings.Repeat("a", 40), strings.Repeat("b", 40)
	result := contract.Result{Deployment: repo.Deployment,
		Units:   []contract.Placement{{Name: "live", Target: "alder", State: UnitActive, Runtime: "compose", Stateless: true}, {Name: "old", Target: "alder", State: UnitActive, Runtime: "compose", Stateless: true}},
		Images:  []contract.ImagePin{{Unit: "live", Service: "api", PackagePath: "image", Digest: "stable"}, {Unit: "old", Service: "api", PackagePath: "image", Digest: "stable"}},
		Secrets: []contract.Declaration{{ID: "password", Type: contract.TypePassword, Source: "generated", Scope: ScopeDeployment, State: SecretActive}},
		Backups: []contract.Coverage{{ID: "stable-data", Volume: "stable-data", Policy: contract.PolicyNone}},
	}
	input := RevisionInput{DeploymentID: repo.DeploymentID, CommitSHA: oldSHA, DocumentSHA: "doc",
		Units:   []Unit{{Name: "live", Target: "alder", Runtime: "compose", State: UnitActive, Stateless: true}, {Name: "old", Target: "alder", Runtime: "compose", State: UnitActive, Stateless: true}},
		Secrets: []SecretDeclaration{{SecretID: "password", Type: SecretTypePassword, Source: SecretSourceGenerated, Scope: ScopeDeployment, State: SecretActive}},
		Backups: []BackupDeclaration{{ID: "stable-data", SourceVolume: "stable-data", Policy: contract.PolicyNone}},
	}
	raw, _ := json.Marshal(result)
	input.Detail = string(raw)
	id, _, err := db.AcceptRevision(input, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.db.Exec(`UPDATE units SET live_revision_id=?,current_health_status='healthy',current_health_at=?,current_health_services='[]' WHERE deployment_id=?`, id, now(), repo.DeploymentID); err != nil {
		t.Fatal(err)
	}
	if _, err := db.db.Exec(`UPDATE targets SET last_seen_at=?`, now()); err != nil {
		t.Fatal(err)
	}
	freeze := &contract.Freeze{Revision: oldSHA, Reason: "Production waits for the tested migration"}
	input.CommitSHA = nextSHA
	input.Units[0].Freeze = freeze
	result.Units[0].Freeze = freeze
	input.Backups = append(input.Backups, BackupDeclaration{ID: "new-data", SourceVolume: "new-data", Policy: contract.PolicyNone})
	result.Backups = append(result.Backups, contract.Coverage{ID: "new-data", Volume: "new-data", Policy: contract.PolicyNone})
	for i := range result.Images {
		result.Images[i].Digest = "development"
	}
	raw, _ = json.Marshal(result)
	input.Detail = string(raw)
	if _, _, err := db.AcceptRevision(input, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := backupOperatorActionGuard(db.db, OperatorActionRequest{
		Kind: OperatorActionBackupRun, Deployment: repo.Deployment, Unit: "live", Backup: "stable-data",
	}); err != nil {
		t.Fatalf("pinned coverage was not resolved: %v", err)
	}
	if _, err := backupOperatorActionGuard(db.db, OperatorActionRequest{
		Kind: OperatorActionBackupRun, Deployment: repo.Deployment, Unit: "live", Backup: "new-data",
	}); !errors.Is(err, ErrNotFound) {
		t.Fatalf("sibling coverage leaked into frozen unit: %v", err)
	}
	subject := ViewSubject{Kind: SubjectUnit, Deployment: repo.Deployment, Unit: "live"}
	problems, err := db.ScopedProblems(repo, subject)
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range problems {
		if p.Code == "unit_revision_drift" {
			t.Fatalf("held version alarms: %+v", p)
		}
	}
	view, err := db.ScopedStatus(repo, ViewSubject{Kind: SubjectDeployment, Deployment: repo.Deployment})
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, resource := range view.Resources {
		if resource.Identity == "service/live/api" {
			found = true
			if resource.Desired["digest"] != "stable" {
				t.Fatalf("sibling image leaked: %+v", resource)
			}
		}
	}
	if !found {
		t.Fatal("pinned service omitted")
	}
	if _, err := db.db.Exec(`UPDATE units SET current_health_status='degraded' WHERE name='live'`); err != nil {
		t.Fatal(err)
	}
	problems, err = db.ScopedProblems(repo, subject)
	if err != nil {
		t.Fatal(err)
	}
	found = false
	for _, p := range problems {
		if p.Code == "current_health_degraded" {
			found = true
		}
	}
	if !found {
		t.Fatalf("freeze hid health failure: %+v", problems)
	}
}
