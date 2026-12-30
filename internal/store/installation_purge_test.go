package store

import (
	"encoding/json"
	"errors"
	"path/filepath"
	"strings"
	"testing"
)

// Catches: a busy executor lane partially beginning a purge, or an
// unconfirmed purge forgetting content that still exists on the machine.
func TestInstallationPurgeQueueAndPromotionAreGuarded(t *testing.T) {
	database, err := Open(filepath.Join(t.TempDir(), "wepwawet.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	if err := database.CreateTarget("hickory", []string{"proof"}); err != nil {
		t.Fatal(err)
	}
	if err := database.CreateExecutor("hickory", "jamie", KindUserLinux, "jamie",
		[]string{CapabilityHostApplication}); err != nil {
		t.Fatal(err)
	}
	repository, err := database.BindRepository(Binding{
		Forge: "onedev", ProjectID: 8, ProjectPath: "proof/deployment",
		DefaultBranch: "main", TokenID: "token", TokenVerifier: "verifier",
	})
	if err != nil {
		t.Fatal(err)
	}
	attached, err := database.AttachDeployment(repository.ID, "proof")
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := database.AcceptRevision(RevisionInput{
		DeploymentID: attached.DeploymentID, CommitSHA: "retired", DocumentSHA: "doc", Detail: `{}`,
		Installations: []Installation{{
			Name: "desktop", Application: "seszat", TargetID: "hickory",
			ExecutorID: "jamie", State: InstallationRetired,
		}},
	}, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := database.db.Exec(`UPDATE installations SET family = 'seszat', variant = 'linux-amd64',
		desired_version = 'v2', desired_digest = 'sha256:desired', desired_source_commit = 'desired-source',
		desired_binding_digest = 'desired-binding', desired_at = 'now', live_version = '',
		live_digest = 'sha256:live', live_source_commit = 'live-source', live_binding_digest = 'live-binding',
		live_at = 'now', selected_version = 'v1', running_version = 'v1', observed_at = 'now',
		observed_source_commit = 'observed-source', observed_digest = 'sha256:observed',
		observed_binding_digest = 'observed-binding'`); err != nil {
		t.Fatal(err)
	}
	if _, _, err := database.AcceptRevision(RevisionInput{
		DeploymentID: attached.DeploymentID, CommitSHA: "remove-desired-only", DocumentSHA: "doc", Detail: `{}`,
	}, nil); err == nil || !strings.Contains(err.Error(), "purge it before removing") {
		t.Fatalf("desired-only removal = %v", err)
	}
	if _, err := database.db.Exec(`UPDATE installations SET live_version = 'v1'`); err != nil {
		t.Fatal(err)
	}

	held, err := database.QueueExecutorOperation("hickory", "jamie", "proof.held", `{}`)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := database.QueueInstallationPurge("proof", "desktop"); !errors.Is(err, ErrBusy) {
		t.Fatalf("queue on busy lane = %v, want %v", err, ErrBusy)
	}
	if _, err := database.ClaimNextExecutorStep("hickory", "jamie"); err != nil {
		t.Fatal(err)
	}
	if err := database.CompleteStepForExecutor("hickory", "jamie", held.ID, "execute", StatusSucceeded, `{}`); err != nil {
		t.Fatal(err)
	}
	queued, err := database.QueueInstallationPurge("proof", "desktop")
	if err != nil {
		t.Fatal(err)
	}
	if queued.Type != OpInstallationPurge || queued.TargetID != "hickory" || queued.ExecutorID != "jamie" {
		t.Fatalf("queued purge = %+v", queued)
	}
	stale, err := database.InstallationsOf("proof")
	if err != nil || len(stale) != 1 {
		t.Fatalf("stale snapshot = %+v, %v", stale, err)
	}
	stale[0].State = InstallationActive
	for commit, installations := range map[string][]Installation{
		"reactivate-during-purge": {{
			Name: "desktop", Application: "seszat", TargetID: "hickory",
			ExecutorID: "jamie", State: InstallationActive,
		}},
		"remove-during-purge": nil,
	} {
		if _, _, err := database.AcceptRevision(RevisionInput{
			DeploymentID: attached.DeploymentID, CommitSHA: commit, DocumentSHA: "doc", Detail: `{}`,
			Installations: installations,
		}, nil); !errors.Is(err, ErrBusy) {
			t.Fatalf("%s = %v, want %v", commit, err, ErrBusy)
		}
	}
	if _, err := database.ClaimNextExecutorStep("hickory", "jamie"); err != nil {
		t.Fatal(err)
	}
	if err := database.CompleteStepForExecutor("hickory", "jamie", queued.ID, "execute",
		StatusSucceeded, `{"purged":false}`); err == nil {
		t.Fatal("unconfirmed purge promoted")
	}
	installations, err := database.InstallationsOf("proof")
	if err != nil || len(installations) != 1 || installations[0].LiveVersion != "v1" {
		t.Fatalf("unconfirmed purge changed content: %+v, %v", installations, err)
	}

	if err := database.CompleteStepForExecutor("hickory", "jamie", queued.ID, "execute",
		StatusSucceeded, `{"purged":true}`); err != nil {
		t.Fatal(err)
	}
	installations, err = database.InstallationsOf("proof")
	if err != nil || len(installations) != 1 {
		t.Fatalf("installations = %+v, %v", installations, err)
	}
	got := installations[0]
	if got.State != InstallationRetired || got.Application != "seszat" || got.Family != "" || got.Variant != "" ||
		got.DesiredVersion != "" || got.DesiredDigest != "" || got.DesiredSourceCommit != "" || got.DesiredBindingDigest != "" || got.DesiredAt.Valid ||
		got.LiveVersion != "" || got.LiveDigest != "" || got.LiveSourceCommit != "" || got.LiveBindingDigest != "" || got.LiveAt.Valid ||
		got.SelectedVersion != "" || got.RunningVersion != "" || got.ObservedSourceCommit != "" || got.ObservedDigest != "" ||
		got.ObservedBindingDigest != "" || got.ObservedAt.Valid {
		t.Fatalf("purged installation retained content or lost declaration: %+v", got)
	}
	payload, err := json.Marshal(SelectionStep{
		Deployment: stale[0].Deployment, Installation: stale[0].Name, Application: stale[0].Application,
		Family: stale[0].Family, Variant: stale[0].Variant, Version: stale[0].DesiredVersion,
		Digest: stale[0].DesiredDigest, SourceCommit: stale[0].DesiredSourceCommit,
		BindingDigest: stale[0].DesiredBindingDigest,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := database.queueInstallationSelection(stale[0], OpInstallationSelect, string(payload)); !errors.Is(err, ErrBusy) {
		t.Fatalf("stale selection queue = %v, want %v", err, ErrBusy)
	}
	if _, _, err := database.AcceptRevision(RevisionInput{
		DeploymentID: attached.DeploymentID, CommitSHA: "removed-after-purge", DocumentSHA: "doc", Detail: `{}`,
	}, nil); err != nil {
		t.Fatalf("remove after purge: %v", err)
	}
	if installations, err := database.InstallationsOf("proof"); err != nil || len(installations) != 0 {
		t.Fatalf("removed installations = %+v, %v", installations, err)
	}
}

// Catches: a resolved selection reservation surviving a restart-policy change,
// so its stale payload could restart an application contrary to the accepted declaration.
func TestQueueInstallationSelectionRejectsChangedRestartPolicy(t *testing.T) {
	database, err := Open(filepath.Join(t.TempDir(), "wepwawet.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	if err := database.CreateTarget("juniper", []string{"proof"}); err != nil {
		t.Fatal(err)
	}
	if err := database.CreateExecutor("juniper", "jamie", KindUserMacOS, "jamie",
		[]string{CapabilityHostApplication}); err != nil {
		t.Fatal(err)
	}
	if err := database.TouchExecutor("juniper", "jamie", "darwin", "27.0", "arm64"); err != nil {
		t.Fatal(err)
	}
	repository, err := database.BindRepository(Binding{
		Forge: "onedev", ProjectID: 9, ProjectPath: "proof/deployment",
		DefaultBranch: "main", TokenID: "token", TokenVerifier: "verifier",
	})
	if err != nil {
		t.Fatal(err)
	}
	attached, err := database.AttachDeployment(repository.ID, "proof")
	if err != nil {
		t.Fatal(err)
	}
	installation := Installation{Name: "desktop", Application: "seszat-desktop", RestartOnUpdate: true,
		TargetID: "juniper", ExecutorID: "jamie", State: InstallationActive}
	if _, _, err := database.AcceptRevision(RevisionInput{
		DeploymentID: attached.DeploymentID, CommitSHA: "one", DocumentSHA: "doc", Detail: `{}`,
		Installations: []Installation{installation},
	}, nil); err != nil {
		t.Fatal(err)
	}
	if _, _, err := database.PublishArtifact(repository.ID, repository.ProjectPath, strings.Repeat("1", 40),
		"seszat-desktop", "v1", "application-darwin-arm64", "sha256:one", 1); err != nil {
		t.Fatal(err)
	}
	resolved, err := database.ResolveInstallation("proof", "desktop")
	if err != nil || resolved.Blocker != "" {
		t.Fatalf("resolve = %+v, %v", resolved, err)
	}
	if _, err := database.db.Exec(`UPDATE installations SET family = ?, variant = ?, desired_version = ?, desired_digest = ?,
		desired_source_commit = ?, desired_binding_digest = ? WHERE deployment_id = ? AND name = ?`,
		resolved.Installation.Family, resolved.Installation.Variant, resolved.Installation.DesiredVersion,
		resolved.Installation.DesiredDigest, resolved.Installation.DesiredSourceCommit,
		resolved.Installation.DesiredBindingDigest, attached.DeploymentID, installation.Name); err != nil {
		t.Fatal(err)
	}
	installation.RestartOnUpdate = false
	if _, _, err := database.AcceptRevision(RevisionInput{
		DeploymentID: attached.DeploymentID, CommitSHA: "two", DocumentSHA: "doc", Detail: `{}`,
		Installations: []Installation{installation},
	}, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := database.queueInstallationSelection(resolved.Installation, resolved.Operation, resolved.Payload); !errors.Is(err, ErrBusy) {
		t.Fatalf("queue after restart policy change = %v, want %v", err, ErrBusy)
	}
}
