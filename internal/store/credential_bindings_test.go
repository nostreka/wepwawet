package store_test

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/nostreka/wepwawet/internal/store"
	"github.com/nostreka/wepwawet/internal/token"
)

// Catches: deriving a GUI credential owner from the executor account, allowing
// a second deployment to claim it, or mutating its owner in place.
func TestComputerUseCredentialHasOneImmutableAuthority(t *testing.T) {
	database, err := store.Open(filepath.Join(t.TempDir(), "wepwawet.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	if err := database.CreateTarget("elder", nil); err != nil {
		t.Fatal(err)
	}
	if err := database.CreateExecutor("elder", "jdoe", store.KindUserLinux, "jdoe", []string{store.CapabilityHostApplication}); err != nil {
		t.Fatal(err)
	}
	firstToken, _ := token.New()
	secondToken, _ := token.New()
	first := bindDeployment(t, database, "agent-platform", "nostreka/agent-platform/deployment", 901, firstToken)
	second := bindDeployment(t, database, "runtime", "nostreka/runtime/deployment", 902, secondToken)
	credential := store.CredentialBinding{Name: "elder-jamie", Binding: "ssh-computer-use", Owner: "jamie",
		TargetID: "elder", ExecutorID: "jdoe", State: store.InstallationActive}
	if _, _, err := database.AcceptRevision(store.RevisionInput{DeploymentID: first.DeploymentID,
		CommitSHA: "one", DocumentSHA: "one", Detail: `{}`, Credentials: []store.CredentialBinding{credential}}, nil); err != nil {
		t.Fatal(err)
	}
	bindings, err := database.CredentialBindings()
	if err != nil || len(bindings) != 1 || bindings[0].Owner != "jamie" || bindings[0].ExecutorID != "jdoe" {
		t.Fatalf("bindings=%+v err=%v", bindings, err)
	}
	if _, _, err := database.AcceptRevision(store.RevisionInput{DeploymentID: second.DeploymentID,
		CommitSHA: "two", DocumentSHA: "two", Detail: `{}`, Credentials: []store.CredentialBinding{credential}}, nil); err == nil ||
		!strings.Contains(err.Error(), "authoritative declaration") {
		t.Fatalf("duplicate authority error=%v", err)
	}
	credential.Owner = "lee"
	if _, _, err := database.AcceptRevision(store.RevisionInput{DeploymentID: first.DeploymentID,
		CommitSHA: "three", DocumentSHA: "three", Detail: `{}`, Credentials: []store.CredentialBinding{credential}}, nil); err == nil ||
		!strings.Contains(err.Error(), "cannot change") {
		t.Fatalf("owner mutation error=%v", err)
	}
	admin, err := database.EnsureSSHSubjectBinding("elder", "jdoe", "ssh-infra-admin", "", "policy")
	if err != nil {
		t.Fatal(err)
	}
	computerUse, err := database.EnsureSSHSubjectBinding("elder", "jdoe", "ssh-computer-use", "jamie", "policy")
	if err != nil {
		t.Fatal(err)
	}
	for _, binding := range []store.SSHSubjectBinding{admin, computerUse} {
		if _, queued, err := database.QueueSSHCredentialOperation(binding, false, false); err != nil || !queued {
			t.Fatalf("queue %s: queued=%t err=%v", binding.Binding, queued, err)
		}
		step, err := database.ClaimNextExecutorStep("elder", "jdoe")
		if err != nil {
			t.Fatal(err)
		}
		if err := database.CompleteStepForExecutor("elder", "jdoe", step.OperationID, step.StepKey, store.StatusFailed, `{}`); err != nil {
			t.Fatal(err)
		}
	}
	if _, queued, err := database.QueueSSHCredentialOperation(admin, false, false); err != nil || queued {
		t.Fatalf("admin failure dedup after computer-use failure: queued=%t err=%v", queued, err)
	}
	if err := database.CreateTarget("hickory", nil); err != nil {
		t.Fatal(err)
	}
	if err := database.CreateExecutor("hickory", "jamie", store.KindUserLinux, "jamie", []string{store.CapabilityHostApplication}); err != nil {
		t.Fatal(err)
	}
	other := store.CredentialBinding{Name: "hickory-jamie", Binding: "ssh-computer-use", Owner: "jamie",
		TargetID: "hickory", ExecutorID: "jamie", State: store.InstallationActive}
	if _, _, err := database.AcceptRevision(store.RevisionInput{DeploymentID: second.DeploymentID,
		CommitSHA: "four", DocumentSHA: "four", Detail: `{}`, Credentials: []store.CredentialBinding{other}}, nil); err != nil {
		t.Fatal(err)
	}
	status, err := database.Status("agent-platform")
	if err != nil || len(status) != 1 || len(status[0].Credentials) != 1 ||
		status[0].Credentials[0].Owner != "jamie" || status[0].Credentials[0].TargetID != "elder" {
		t.Fatalf("deployment credential status=%+v err=%v", status, err)
	}
}
