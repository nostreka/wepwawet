package store_test

import (
	"encoding/json"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/nostreka/wepwawet/internal/apppackage"
	"github.com/nostreka/wepwawet/internal/registry"
	"github.com/nostreka/wepwawet/internal/store"
)

// Catches: a release-coupled installation following a newer artifact stream
// head instead of the source commit accepted for the server release.
func TestReleaseCoupledInstallationUsesMatchingSourceCommit(t *testing.T) {
	database, err := store.Open(filepath.Join(t.TempDir(), "wepwawet.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()

	if err := database.CreateTarget("hickory", []string{"proof"}); err != nil {
		t.Fatal(err)
	}
	if err := database.CreateExecutor("hickory", "jamie", store.KindUserLinux, "jamie",
		[]string{store.CapabilityHostApplication}); err != nil {
		t.Fatal(err)
	}
	if err := database.TouchExecutor("hickory", "jamie", "ubuntu", "24.04", "amd64"); err != nil {
		t.Fatal(err)
	}
	product, err := database.BindRepository(store.Binding{
		Forge: "onedev", ProjectID: 8, ProjectPath: "nostreka/kata",
		DefaultBranch: "main", TokenID: "product-token", TokenVerifier: "product-verifier",
	})
	if err != nil {
		t.Fatal(err)
	}
	deploymentRepository, err := database.BindRepository(store.Binding{
		Forge: "onedev", ProjectID: 9, ProjectPath: "nostreka/kata/deployment",
		DefaultBranch: "main", TokenID: "deployment-token", TokenVerifier: "deployment-verifier",
	})
	if err != nil {
		t.Fatal(err)
	}
	attached, err := database.AttachDeployment(deploymentRepository.ID, "nostreka-kata")
	if err != nil {
		t.Fatal(err)
	}

	releaseCommit := strings.Repeat("1", 40)
	newerCommit := strings.Repeat("2", 40)
	serverDigest := "sha256:" + strings.Repeat("a", 64)
	report, _, err := database.RecordArtifact(product.ID, releaseCommit,
		"git.example.com/nostreka/kata/image", serverDigest)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := database.SetArtifactPromotion(report.ID, deploymentRepository.ID, "", "kata",
		store.PromotionMerged, "kata", nil); err != nil {
		t.Fatal(err)
	}
	variant, err := apppackage.Variant("linux/amd64")
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := database.PublishArtifact(product.ID, product.ProjectPath, releaseCommit,
		"kata", releaseCommit, variant, "sha256:release-client", 10); err != nil {
		t.Fatal(err)
	}
	if _, _, err := database.PublishArtifact(product.ID, product.ProjectPath, newerCommit,
		"kata", newerCommit, variant, "sha256:newer-client", 10); err != nil {
		t.Fatal(err)
	}
	if _, _, err := database.AcceptRevision(store.RevisionInput{
		DeploymentID: attached.DeploymentID,
		CommitSHA:    "r1",
		DocumentSHA:  "doc",
		Detail:       `{}`,
		Artifacts: []store.ArtifactPin{{
			PackagePath: "git.example.com/nostreka/kata/image", Digest: serverDigest,
			Service: "kata", ReleaseGroup: "kata",
		}},
		Installations: []store.Installation{{
			Name: "kata-hickory", Application: "kata", Release: "kata",
			TargetID: "hickory", ExecutorID: "jamie", State: store.InstallationActive,
		}},
	}, refuseDestruction); err != nil {
		t.Fatal(err)
	}

	decisions, err := database.ReconcileInstallations("nostreka-kata", "kata", "", false)
	if err != nil || len(decisions) != 1 || decisions[0].Operation == "" {
		t.Fatalf("reconcile = %+v, %v", decisions, err)
	}
	if got := decisions[0].Installation.DesiredSourceCommit; got != releaseCommit {
		t.Fatalf("desired source commit = %q, want accepted release %q", got, releaseCommit)
	}
}

// Catches: a user executor's selection waiting behind the machine's own system
// step, an artifact a live installation still needs being expired by
// retention, or a superseded installation revision advancing live before its
// executor reported the selection.
func TestInstallationLaneDesiredAndRetention(t *testing.T) {
	database, err := store.Open(filepath.Join(t.TempDir(), "wepwawet.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()

	if err := database.CreateTarget("hickory", []string{"proof"}); err != nil {
		t.Fatal(err)
	}
	if err := database.CreateExecutor("hickory", "jamie", store.KindUserLinux, "jamie",
		[]string{store.CapabilityHostApplication}); err != nil {
		t.Fatal(err)
	}
	if err := database.TouchExecutor("hickory", "jamie", "ubuntu", "24.04", "amd64"); err != nil {
		t.Fatal(err)
	}
	repository, err := database.BindRepository(store.Binding{
		Forge: "onedev", ProjectID: 8, ProjectPath: "nostreka/seszat/deployment",
		DefaultBranch: "main", TokenID: "t", TokenVerifier: "v",
	})
	if err != nil {
		t.Fatal(err)
	}
	attached, err := database.AttachDeployment(repository.ID, "nostreka-seszat")
	if err != nil {
		t.Fatal(err)
	}
	declared := []store.Installation{{
		Name: "hickory", Application: "seszat", TargetID: "hickory",
		ExecutorID: "jamie", State: store.InstallationActive,
	}}
	if _, _, err := database.AcceptRevision(store.RevisionInput{
		DeploymentID:  attached.DeploymentID,
		CommitSHA:     "r1",
		DocumentSHA:   "doc",
		Detail:        `{}`,
		Installations: declared,
	}, refuseDestruction); err != nil {
		t.Fatal(err)
	}
	variant, err := apppackage.Variant("linux/amd64")
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := database.PublishArtifact(repository.ID, repository.ProjectPath, strings.Repeat("1", 40),
		"seszat", "v1", variant, "sha256:one", 10); err != nil {
		t.Fatal(err)
	}

	// The machine's own lane is busy; the executor's lane must not be.
	if _, err := database.QueueOperation("hickory", "proof.marker"); err != nil {
		t.Fatal(err)
	}
	decisions, err := database.ReconcileInstallations("nostreka-seszat", "", "", false)
	if err != nil || len(decisions) != 1 || decisions[0].Operation == "" {
		t.Fatalf("reconcile queued nothing: %+v %v", decisions, err)
	}
	step, err := database.ClaimNextExecutorStep("hickory", "jamie")
	if err != nil || step.Type != store.OpInstallationSelect {
		t.Fatalf("executor claim: %+v %v", step, err)
	}

	// A newer publication supersedes v1, but the installation still needs it
	// until the selection it is running completes.
	if _, _, err := database.PublishArtifact(repository.ID, repository.ProjectPath, strings.Repeat("2", 40),
		"seszat", "v2", variant, "sha256:two", 10); err != nil {
		t.Fatal(err)
	}
	expired, err := database.ExpiredArtifacts(-time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	for _, artifact := range expired {
		if artifact.Version == "v1" {
			t.Fatal("retention expired the revision an installation still names")
		}
	}

	result, err := json.Marshal(store.SelectionResult{Selected: "v1", Running: "v0", Digest: "sha256:one", SourceCommit: strings.Repeat("1", 40)})
	if err != nil {
		t.Fatal(err)
	}
	if err := database.CompleteStepForExecutor("hickory", "jamie", step.OperationID,
		step.StepKey, store.StatusSucceeded, string(result)); err != nil {
		t.Fatal(err)
	}
	installations, err := database.InstallationsOf("nostreka-seszat")
	if err != nil || len(installations) != 1 {
		t.Fatalf("installations = %+v %v", installations, err)
	}
	// Live is what Wepwawet selected; the selector and the running revision are
	// separate observed facts, and running still lags because selection never
	// restarts the application.
	if installations[0].LiveVersion != "v1" || installations[0].SelectedVersion != "v1" ||
		installations[0].RunningVersion != "v0" {
		t.Fatalf("live=%q selected=%q running=%q", installations[0].LiveVersion,
			installations[0].SelectedVersion, installations[0].RunningVersion)
	}
	if installations[0].DesiredVersion != "v1" {
		t.Fatalf("desired = %q", installations[0].DesiredVersion)
	}
	decisions, err = database.ReconcileInstallations("", "seszat", "", false)
	if err != nil || len(decisions) != 1 || decisions[0].Operation == "" {
		t.Fatalf("newest head not queued: %+v %v", decisions, err)
	}
	if decisions[0].Installation.DesiredVersion != "v2" {
		t.Fatalf("desired after publication = %q", decisions[0].Installation.DesiredVersion)
	}

	// A failed selection stays visible instead of being retried on every
	// heartbeat; the operator's forward fix is what repeats it.
	step, err = database.ClaimNextExecutorStep("hickory", "jamie")
	if err != nil {
		t.Fatal(err)
	}
	if err := database.CompleteStepForExecutor("hickory", "jamie", step.OperationID,
		step.StepKey, store.StatusFailed, `{"error":"disk full"}`); err != nil {
		t.Fatal(err)
	}
	decisions, err = database.ReconcileInstallations("", "seszat", "", false)
	if err != nil || len(decisions) != 1 || decisions[0].Operation != "" {
		t.Fatalf("a failed selection was repeated: %+v %v", decisions, err)
	}
	decisions, err = database.ReconcileInstallations("", "seszat", "", true)
	if err != nil || len(decisions) != 1 || decisions[0].Operation == "" {
		t.Fatalf("forced retry queued nothing: %+v %v", decisions, err)
	}
	installations, err = database.InstallationsOf("nostreka-seszat")
	if err != nil || installations[0].LiveVersion != "v1" {
		t.Fatalf("a failed selection changed live: %+v %v", installations, err)
	}
	_ = registry.FirstPartyGrace
}

// Catches: a selector changed or removed on the executor staying unrepaired
// because the control plane trusts its own last successful selection.
func TestObservedSelectorDriftIsRepaired(t *testing.T) {
	database, err := store.Open(filepath.Join(t.TempDir(), "wepwawet.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	if err := database.CreateTarget("hickory", []string{"proof"}); err != nil {
		t.Fatal(err)
	}
	if err := database.CreateExecutor("hickory", "jamie", store.KindUserLinux, "jamie",
		[]string{store.CapabilityHostApplication}); err != nil {
		t.Fatal(err)
	}
	if err := database.TouchExecutor("hickory", "jamie", "ubuntu", "24.04", "amd64"); err != nil {
		t.Fatal(err)
	}
	repository, err := database.BindRepository(store.Binding{
		Forge: "onedev", ProjectID: 8, ProjectPath: "nostreka/seszat/deployment",
		DefaultBranch: "main", TokenID: "t", TokenVerifier: "v",
	})
	if err != nil {
		t.Fatal(err)
	}
	attached, err := database.AttachDeployment(repository.ID, "nostreka-seszat")
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := database.AcceptRevision(store.RevisionInput{
		DeploymentID: attached.DeploymentID,
		CommitSHA:    "r1",
		DocumentSHA:  "doc",
		Detail:       `{}`,
		Installations: []store.Installation{{
			Name: "hickory", Application: "seszat", TargetID: "hickory",
			ExecutorID: "jamie", State: store.InstallationActive,
		}},
	}, refuseDestruction); err != nil {
		t.Fatal(err)
	}
	variant, err := apppackage.Variant("linux/amd64")
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := database.PublishArtifact(repository.ID, repository.ProjectPath, strings.Repeat("1", 40),
		"seszat", "v1", variant, "sha256:one", 10); err != nil {
		t.Fatal(err)
	}
	if _, err := database.ReconcileInstallations("nostreka-seszat", "", "", false); err != nil {
		t.Fatal(err)
	}
	step, err := database.ClaimNextExecutorStep("hickory", "jamie")
	if err != nil {
		t.Fatal(err)
	}
	result, err := json.Marshal(store.SelectionResult{Selected: "v1", Running: "v1", Digest: "sha256:one", SourceCommit: strings.Repeat("1", 40)})
	if err != nil {
		t.Fatal(err)
	}
	if err := database.CompleteStepForExecutor("hickory", "jamie", step.OperationID,
		step.StepKey, store.StatusSucceeded, string(result)); err != nil {
		t.Fatal(err)
	}
	decisions, err := database.ReconcileInstallations("nostreka-seszat", "", "", false)
	if err != nil || len(decisions) != 1 || decisions[0].Operation != "" {
		t.Fatalf("a live installation was reselected: %+v %v", decisions, err)
	}

	// The selector is changed underneath the control plane; the next heartbeat
	// reports it and the installation stops being live.
	if err := database.RecordObservedInstallation("hickory", "jamie", "nostreka-seszat",
		"hickory", "v0", "v1", true, "", ""); err != nil {
		t.Fatal(err)
	}
	decisions, err = database.ReconcileInstallations("nostreka-seszat", "", "", false)
	if err != nil || len(decisions) != 1 || decisions[0].Operation == "" {
		t.Fatalf("selector drift was not repaired: %+v %v", decisions, err)
	}
	step, err = database.ClaimNextExecutorStep("hickory", "jamie")
	if err != nil {
		t.Fatal(err)
	}
	if err := database.CompleteStepForExecutor("hickory", "jamie", step.OperationID,
		step.StepKey, store.StatusSucceeded, string(result)); err != nil {
		t.Fatal(err)
	}

	// A selector that is gone entirely is drift too, and an executor that has
	// simply never reported yet is not.
	if err := database.RecordObservedInstallation("hickory", "jamie", "nostreka-seszat",
		"hickory", "", "v1", true, "", ""); err != nil {
		t.Fatal(err)
	}
	decisions, err = database.ReconcileInstallations("nostreka-seszat", "", "", false)
	if err != nil || len(decisions) != 1 || decisions[0].Operation == "" {
		t.Fatalf("a removed selector was not repaired: %+v %v", decisions, err)
	}
}

// Catches: the restart policy being lost before the executor receives a later
// application update, changing only that policy reselecting a live app, or a
// reviewed activation surviving a policy flip into a process-mutating action.
func TestInstallationRestartOnUpdatePersistsForFutureSelection(t *testing.T) {
	for _, platform := range []struct {
		kind string
		os   string
	}{{store.KindUserMacOS, "darwin"}, {store.KindUserLinux, "linux"}} {
		t.Run(platform.kind, func(t *testing.T) {
			testInstallationRestartOnUpdate(t, platform.kind, platform.os)
		})
	}
}

func testInstallationRestartOnUpdate(t *testing.T, kind, operatingSystem string) {
	database, err := store.Open(filepath.Join(t.TempDir(), "wepwawet.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	if err := database.CreateTarget("juniper", []string{"proof"}); err != nil {
		t.Fatal(err)
	}
	if err := database.CreateExecutor("juniper", "jamie", kind, "jamie",
		[]string{store.CapabilityHostApplication}); err != nil {
		t.Fatal(err)
	}
	if err := database.TouchExecutor("juniper", "jamie", operatingSystem, "27.0", "arm64"); err != nil {
		t.Fatal(err)
	}
	repository, err := database.BindRepository(store.Binding{
		Forge: "onedev", ProjectID: 8, ProjectPath: "nostreka/seszat/deployment",
		DefaultBranch: "main", TokenID: "t", TokenVerifier: "v",
	})
	if err != nil {
		t.Fatal(err)
	}
	attached, err := database.AttachDeployment(repository.ID, "nostreka-seszat")
	if err != nil {
		t.Fatal(err)
	}
	installation := store.Installation{Name: "desktop", Application: "seszat-desktop", TargetID: "juniper",
		ExecutorID: "jamie", State: store.InstallationActive}
	if _, _, err := database.AcceptRevision(store.RevisionInput{
		DeploymentID: attached.DeploymentID, CommitSHA: "r1", DocumentSHA: "doc", Detail: `{}`,
		Installations: []store.Installation{installation},
	}, refuseDestruction); err != nil {
		t.Fatal(err)
	}
	if _, _, err := database.PublishArtifact(repository.ID, repository.ProjectPath, strings.Repeat("1", 40),
		"seszat-desktop", "v1", "application-"+operatingSystem+"-arm64", "sha256:one", 10); err != nil {
		t.Fatal(err)
	}
	decisions, err := database.ReconcileInstallations("nostreka-seszat", "", "", false)
	if err != nil || len(decisions) != 1 || decisions[0].Operation == "" {
		t.Fatalf("initial reconcile = %+v, %v", decisions, err)
	}
	step, err := database.ClaimNextExecutorStep("juniper", "jamie")
	if err != nil {
		t.Fatal(err)
	}
	var initial store.SelectionStep
	if err := json.Unmarshal([]byte(step.Payload), &initial); err != nil {
		t.Fatal(err)
	}
	if initial.RestartOnUpdate {
		t.Fatalf("default restart_on_update = true")
	}
	result, err := json.Marshal(store.SelectionResult{Selected: "v1", Running: "v1", Digest: "sha256:one", SourceCommit: strings.Repeat("1", 40)})
	if err != nil {
		t.Fatal(err)
	}
	if err := database.CompleteStepForExecutor("juniper", "jamie", step.OperationID, step.StepKey, store.StatusSucceeded, string(result)); err != nil {
		t.Fatal(err)
	}
	request := store.OperatorActionRequest{
		Kind: store.OperatorActionInstallationActivate, Deployment: "nostreka-seszat", Installation: "desktop",
	}
	guard, err := database.OperatorActionGuard(request)
	if err != nil {
		t.Fatal(err)
	}
	requestJSON, err := json.Marshal(request)
	if err != nil {
		t.Fatal(err)
	}
	review, err := database.CreateOperatorActionReview(store.OperatorActionReview{
		Kind: request.Kind, Subject: "nostreka-seszat/desktop", RequestJSON: string(requestJSON), GuardJSON: guard,
		IdentitiesJSON: `[]`, EffectsJSON: `[]`, BlockersJSON: `[]`,
	})
	if err != nil {
		t.Fatal(err)
	}
	installation.RestartOnUpdate = true
	if _, _, err := database.AcceptRevision(store.RevisionInput{
		DeploymentID: attached.DeploymentID, CommitSHA: "r2", DocumentSHA: "doc", Detail: `{}`,
		Installations: []store.Installation{installation},
	}, refuseDestruction); err != nil {
		t.Fatal(err)
	}
	installations, err := database.InstallationsOf("nostreka-seszat")
	if err != nil || len(installations) != 1 || !installations[0].RestartOnUpdate {
		t.Fatalf("persisted installation = %+v, %v", installations, err)
	}
	if _, _, err := database.BeginOperatorActionSubmission(review.ID, review.GuardJSON); !errors.Is(err, store.ErrOperatorActionStale) {
		t.Fatalf("reviewed activation after policy change = %v, want %v", err, store.ErrOperatorActionStale)
	}
	decisions, err = database.ReconcileInstallations("nostreka-seszat", "", "", false)
	if err != nil || len(decisions) != 1 || decisions[0].Operation != "" || decisions[0].Reason != "live" {
		t.Fatalf("policy-only reconcile = %+v, %v", decisions, err)
	}
	if _, _, err := database.PublishArtifact(repository.ID, repository.ProjectPath, strings.Repeat("2", 40),
		"seszat-desktop", "v2", "application-"+operatingSystem+"-arm64", "sha256:two", 10); err != nil {
		t.Fatal(err)
	}
	decisions, err = database.ReconcileInstallations("nostreka-seszat", "", "", false)
	if err != nil || len(decisions) != 1 || decisions[0].Operation == "" {
		t.Fatalf("updated reconcile = %+v, %v", decisions, err)
	}
	step, err = database.ClaimNextExecutorStep("juniper", "jamie")
	if err != nil {
		t.Fatal(err)
	}
	var updated store.SelectionStep
	if err := json.Unmarshal([]byte(step.Payload), &updated); err != nil {
		t.Fatal(err)
	}
	if !updated.RestartOnUpdate {
		t.Fatalf("updated restart_on_update = false")
	}
}

// Catches: retention releasing the bytes an executor is in the middle of
// materializing, because desired state moved on while its selection was still
// running and nothing else named that revision any more.
func TestInFlightSelectionKeepsItsArtifact(t *testing.T) {
	database, err := store.Open(filepath.Join(t.TempDir(), "wepwawet.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	if err := database.CreateTarget("hickory", []string{"proof"}); err != nil {
		t.Fatal(err)
	}
	if err := database.CreateExecutor("hickory", "jamie", store.KindUserLinux, "jamie",
		[]string{store.CapabilityHostApplication}); err != nil {
		t.Fatal(err)
	}
	if err := database.TouchExecutor("hickory", "jamie", "ubuntu", "24.04", "amd64"); err != nil {
		t.Fatal(err)
	}
	repository, err := database.BindRepository(store.Binding{
		Forge: "onedev", ProjectID: 8, ProjectPath: "nostreka/seszat/deployment",
		DefaultBranch: "main", TokenID: "t", TokenVerifier: "v",
	})
	if err != nil {
		t.Fatal(err)
	}
	attached, err := database.AttachDeployment(repository.ID, "nostreka-seszat")
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := database.AcceptRevision(store.RevisionInput{
		DeploymentID: attached.DeploymentID,
		CommitSHA:    "r1",
		DocumentSHA:  "doc",
		Detail:       `{}`,
		Installations: []store.Installation{{
			Name: "hickory", Application: "seszat", TargetID: "hickory",
			ExecutorID: "jamie", State: store.InstallationActive,
		}},
	}, refuseDestruction); err != nil {
		t.Fatal(err)
	}
	variant, err := apppackage.Variant("linux/amd64")
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := database.PublishArtifact(repository.ID, repository.ProjectPath, strings.Repeat("1", 40),
		"seszat", "v1", variant, "sha256:one", 10); err != nil {
		t.Fatal(err)
	}
	if _, err := database.ReconcileInstallations("nostreka-seszat", "", "", false); err != nil {
		t.Fatal(err)
	}
	if _, err := database.ClaimNextExecutorStep("hickory", "jamie"); err != nil {
		t.Fatal(err)
	}

	// v2 supersedes v1 and becomes desired while the v1 selection is still
	// running, so no installation names v1 any more. The operation does.
	if _, _, err := database.PublishArtifact(repository.ID, repository.ProjectPath, strings.Repeat("2", 40),
		"seszat", "v2", variant, "sha256:two", 10); err != nil {
		t.Fatal(err)
	}
	if _, err := database.ReconcileInstallations("nostreka-seszat", "", "", false); err != nil {
		t.Fatal(err)
	}
	installations, err := database.InstallationsOf("nostreka-seszat")
	if err != nil || installations[0].DesiredVersion != "v2" || installations[0].LiveVersion != "" {
		t.Fatalf("installation = %+v %v", installations, err)
	}
	expired, err := database.ExpiredArtifacts(-time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	for _, artifact := range expired {
		if artifact.Version == "v1" {
			t.Fatal("retention expired the revision an in-flight selection carries")
		}
	}
	held, err := database.ArtifactByName("seszat", "v1", variant)
	if err != nil {
		t.Fatal(err)
	}
	if err := database.DeleteExpiredArtifact(held.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := database.ArtifactByName("seszat", "v1", variant); err != nil {
		t.Fatalf("an in-flight artifact was deleted anyway: %v", err)
	}
}

// Catches: an agent operation becoming live without exact source, artifact and
// subject-scoped binding readback, or drift in any of those facts being ignored.
func TestAgentInstallationRequiresExactReadback(t *testing.T) {
	database, err := store.Open(filepath.Join(t.TempDir(), "wepwawet.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	if err := database.CreateTarget("juniper", []string{"proof"}); err != nil {
		t.Fatal(err)
	}
	if err := database.CreateExecutor("juniper", "jamie", store.KindUserMacOS, "jamie",
		[]string{store.CapabilityHostApplication}); err != nil {
		t.Fatal(err)
	}
	if changed, err := database.GrantExecutorCapability("juniper", "jamie",
		store.CapabilityAgentInstallation); err != nil || !changed {
		t.Fatalf("grant agent-installation = %t %v", changed, err)
	}
	if err := database.TouchExecutor("juniper", "jamie", "darwin", "27.0", "arm64"); err != nil {
		t.Fatal(err)
	}
	repository, err := database.BindRepository(store.Binding{
		Forge: "onedev", ProjectID: 9, ProjectPath: "nostreka/agent-platform",
		DefaultBranch: "main", TokenID: "t", TokenVerifier: "v",
	})
	if err != nil {
		t.Fatal(err)
	}
	attached, err := database.AttachDeployment(repository.ID, "agent-platform")
	if err != nil {
		t.Fatal(err)
	}
	capabilities := []string{"work", "infra-read"}
	if _, _, err := database.AcceptRevision(store.RevisionInput{
		DeploymentID: attached.DeploymentID,
		CommitSHA:    "r1",
		DocumentSHA:  "doc",
		Detail:       `{}`,
		Installations: []store.Installation{{
			Name: "juniper", Configuration: "jamie-coding-agent",
			RequestedCapabilities: capabilities, TargetID: "juniper", ExecutorID: "jamie",
			State: store.InstallationActive,
		}},
	}, refuseDestruction); err != nil {
		t.Fatal(err)
	}
	commit := "1111111111111111111111111111111111111111"
	digest := "sha256:1111111111111111111111111111111111111111111111111111111111111111"
	if _, _, err := database.PublishArtifact(repository.ID, repository.ProjectPath, commit,
		"agent-jamie-coding-agent", commit, "user-macos", digest, 10); err != nil {
		t.Fatal(err)
	}
	decisions, err := database.ReconcileInstallations("agent-platform", "", "", false)
	if err != nil || len(decisions) != 1 || decisions[0].Operation == "" {
		t.Fatalf("agent reconcile queued nothing: %+v %v", decisions, err)
	}
	step, err := database.ClaimNextExecutorStep("juniper", "jamie")
	if err != nil || step.Type != store.OpAgentReconcile {
		t.Fatalf("executor claim: %+v %v", step, err)
	}
	var requested store.SelectionStep
	if err := json.Unmarshal([]byte(step.Payload), &requested); err != nil {
		t.Fatal(err)
	}
	result, _ := json.Marshal(store.SelectionResult{Selected: commit, SourceCommit: commit,
		Digest: digest, BindingDigest: requested.BindingDigest})
	if err := database.CompleteStepForExecutor("juniper", "jamie", step.OperationID,
		step.StepKey, store.StatusSucceeded, string(result)); err != nil {
		t.Fatal(err)
	}
	installations, err := database.InstallationsOf("agent-platform")
	if err != nil || installations[0].LiveSourceCommit != commit ||
		installations[0].LiveDigest != digest || installations[0].LiveBindingDigest != requested.BindingDigest {
		t.Fatalf("agent installation = %+v %v", installations, err)
	}
	if err := database.RecordObservedAgentInstallation("juniper", "jamie", "agent-platform",
		"juniper", commit, commit, digest, "sha256:drift"); err != nil {
		t.Fatal(err)
	}
	decisions, err = database.ReconcileInstallations("agent-platform", "", "", false)
	if err != nil || decisions[0].Operation == "" {
		t.Fatalf("agent binding drift was not repaired: %+v %v", decisions, err)
	}
}
