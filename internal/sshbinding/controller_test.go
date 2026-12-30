package sshbinding_test

import (
	"context"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/nostreka/wepwawet/internal/contract"
	"github.com/nostreka/wepwawet/internal/sshbinding"
	"github.com/nostreka/wepwawet/internal/sshpolicy"
	"github.com/nostreka/wepwawet/internal/store"
)

// Catches: an unenrolled or retired executor remaining authorized to request
// SSH certificates, or key/certificate material entering the durable queue.
func TestControllerQueuesOnlyTheDesiredExecutorLifecycle(t *testing.T) {
	database, err := store.Open(filepath.Join(t.TempDir(), "wepwawet.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	if err := database.CreateTarget("hickory", []string{"proof"}); err != nil {
		t.Fatal(err)
	}
	if err := database.CreateExecutor("hickory", "operator", store.KindUserLinux, "jamie",
		[]string{store.CapabilityAgentInstallation}); err != nil {
		t.Fatal(err)
	}
	repository, err := database.BindRepository(store.Binding{Forge: "onedev", ProjectID: 91,
		ProjectPath: "nostreka/agent-platform/deployment", DefaultBranch: "main", TokenID: "t", TokenVerifier: "v"})
	if err != nil {
		t.Fatal(err)
	}
	attached, err := database.AttachDeployment(repository.ID, "agent-platform")
	if err != nil {
		t.Fatal(err)
	}
	installation := store.Installation{Name: "infra", Configuration: "jamie-infra-operator",
		RequestedCapabilities: []string{"infra-admin"}, RequestedBindings: []string{contract.BindingSSHInfraAdmin},
		TargetID: "hickory", ExecutorID: "operator", State: store.InstallationActive}
	accept := func(revision string, state string) {
		installation.State = state
		if _, _, err := database.AcceptRevision(store.RevisionInput{
			DeploymentID:  attached.DeploymentID,
			CommitSHA:     revision,
			DocumentSHA:   "doc",
			Detail:        `{}`,
			Installations: []store.Installation{installation},
		}, func([]store.SecretAuthority) error { return nil }); err != nil {
			t.Fatal(err)
		}
	}
	accept("r1", store.InstallationActive)
	doc := sshpolicy.Document{Revision: 1, Hosts: map[string]sshpolicy.Host{
		"hickory": {CanonicalName: "hickory.example.net", Signer: sshpolicy.SignerOffline,
			TailnetIPv4: "100.64.0.18", User: "jamie", Port: 22},
	}}
	if _, err := database.ApplySSHPolicyCatalog(doc, strings.Repeat("a", 40)); err != nil {
		t.Fatal(err)
	}
	controller := sshbinding.NewController(database)
	if err := controller.Reconcile(context.Background(), false); err != nil {
		t.Fatal(err)
	}
	if bindings, _ := database.SSHSubjectBindings(); len(bindings) != 0 {
		t.Fatal("unenrolled executor received an SSH binding")
	}
	if err := database.MarkExecutorEnrolled("hickory", "operator", "serial", "2099-01-01T00:00:00Z"); err != nil {
		t.Fatal(err)
	}
	if err := controller.Reconcile(context.Background(), false); err != nil {
		t.Fatal(err)
	}
	step, err := database.ClaimNextExecutorStep("hickory", "operator")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(step.Payload, "private") || strings.Contains(step.Payload, "certificate") ||
		strings.Contains(step.Payload, "public_key") {
		t.Fatalf("durable SSH operation contains key material: %s", step.Payload)
	}
	now := time.Now().UTC()
	result := store.SSHCredentialResult{Binding: contract.BindingSSHInfraAdmin,
		PolicyDigest: doc.Digest(), KeyFingerprint: "SHA256:key", CAFingerprint: "SHA256:ca", Serial: "1",
		KeyID: "operator@hickory", Principal: "nostreka-infra-admin", Permissions: "permit-port-forwarding,permit-pty",
		ValidAfter: now.Add(-time.Minute).Format(time.RFC3339), ValidBefore: now.Add(24 * time.Hour).Format(time.RFC3339),
		MaterializedPath: "/home/jamie/.config/wepwawet/bindings/ssh-infra-admin"}
	raw, _ := json.Marshal(result)
	if err := database.CompleteStepForExecutor("hickory", "operator", step.OperationID, step.StepKey,
		store.StatusSucceeded, string(raw)); err != nil {
		t.Fatal(err)
	}
	if binding, err := database.SSHSubjectBinding("hickory", "operator", contract.BindingSSHInfraAdmin); err != nil || !binding.Usable(now) {
		t.Fatalf("live binding=%+v err=%v", binding, err)
	}
	accept("r2", store.InstallationRetired)
	if database.SSHCredentialAuthorized("hickory", "operator", contract.BindingSSHInfraAdmin, "", doc.Digest()) {
		t.Fatal("retired installation remained authorized before reconciliation")
	}
	if err := controller.Reconcile(context.Background(), false); err != nil {
		t.Fatal(err)
	}
	remove, err := database.ClaimNextExecutorStep("hickory", "operator")
	if err != nil || remove.Type != store.OpSSHCredentialRemove {
		t.Fatalf("remove step=%+v err=%v", remove, err)
	}
	removed, _ := json.Marshal(store.SSHCredentialResult{Binding: contract.BindingSSHInfraAdmin,
		PolicyDigest: doc.Digest(), Removed: true})
	if err := database.CompleteStepForExecutor("hickory", "operator", remove.OperationID, remove.StepKey,
		store.StatusSucceeded, string(removed)); err != nil {
		t.Fatal(err)
	}
	if binding, err := database.SSHSubjectBinding("hickory", "operator", contract.BindingSSHInfraAdmin); err != nil || binding.Phase != "removed" {
		t.Fatalf("removed binding=%+v err=%v", binding, err)
	}
}
