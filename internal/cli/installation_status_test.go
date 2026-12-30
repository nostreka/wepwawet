package cli_test

import (
	"bytes"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"

	"github.com/nostreka/wepwawet/internal/cli"
	"github.com/nostreka/wepwawet/internal/store"
)

// Catches: status selectors showing another installation, or deployment status
// hiding a standalone credential's owner and native binding state.
func TestInstallationStatusCombinesSelectors(t *testing.T) {
	path := filepath.Join(t.TempDir(), "wepwawet.db")
	t.Setenv("WEPWAWET_DATABASE", path)
	database, err := store.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, targetID := range []string{"hickory", "juniper"} {
		if err := database.CreateTarget(targetID, []string{"proof"}); err != nil {
			t.Fatal(err)
		}
		if err := database.CreateExecutor(targetID, "jamie", store.KindUserLinux, "jamie",
			[]string{store.CapabilityHostApplication}); err != nil {
			t.Fatal(err)
		}
	}
	if err := database.CreateExecutor("hickory", "other", store.KindUserLinux, "other",
		[]string{store.CapabilityHostApplication}); err != nil {
		t.Fatal(err)
	}
	repository, err := database.BindRepository(store.Binding{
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
	if _, _, err := database.AcceptRevision(store.RevisionInput{
		DeploymentID: attached.DeploymentID, CommitSHA: "revision", DocumentSHA: "doc", Detail: `{}`,
		Installations: []store.Installation{
			{Name: "wanted", Application: "seszat", TargetID: "hickory", ExecutorID: "jamie"},
			{Name: "wrong-executor", Application: "seszat", TargetID: "hickory", ExecutorID: "other"},
			{Name: "wrong-target", Application: "seszat", TargetID: "juniper", ExecutorID: "jamie"},
		},
		Credentials: []store.CredentialBinding{{Name: "computer-use-jamie", Binding: "ssh-computer-use",
			Owner: "jamie", TargetID: "hickory", ExecutorID: "jamie", State: store.InstallationActive}},
	}, nil); err != nil {
		t.Fatal(err)
	}
	binding, err := database.EnsureSSHSubjectBinding("hickory", "jamie", "ssh-computer-use", "jamie", "policy")
	if err != nil {
		t.Fatal(err)
	}
	if _, queued, err := database.QueueSSHCredentialOperation(binding, false, false); err != nil || !queued {
		t.Fatalf("queue credential: queued=%t err=%v", queued, err)
	}
	step, err := database.ClaimNextExecutorStep("hickory", "jamie")
	if err != nil {
		t.Fatal(err)
	}
	result, _ := json.Marshal(store.SSHCredentialResult{Binding: "ssh-computer-use", PolicyDigest: "policy",
		KeyFingerprint: "SHA256:key", CAFingerprint: "SHA256:ca", Serial: "1", KeyID: "jamie@hickory",
		Principal: "nostreka-computer-use-jamie", Permissions: "restricted",
		ValidAfter: "2026-01-01T00:00:00Z", ValidBefore: "2099-01-01T00:00:00Z",
		MaterializedPath: "/home/jamie/.config/wepwawet/bindings/ssh-computer-use"})
	if err := database.CompleteStepForExecutor("hickory", "jamie", step.OperationID, step.StepKey,
		store.StatusSucceeded, string(result)); err != nil {
		t.Fatal(err)
	}
	if err := database.Close(); err != nil {
		t.Fatal(err)
	}

	var stdout, stderr bytes.Buffer
	code := cli.Run([]string{"installation", "status", "--deployment", "proof", "--installation", "wanted",
		"--target", "hickory", "--executor", "jamie"}, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("status: code=%d stderr=%q", code, stderr.String())
	}
	if got := stdout.String(); !strings.Contains(got, "installation=proof/wanted") ||
		strings.Contains(got, "wrong-executor") || strings.Contains(got, "wrong-target") {
		t.Fatalf("filtered status = %q", got)
	}
	stdout.Reset()
	stderr.Reset()
	if code := cli.Run([]string{"status", "--deployment", "proof"}, &stdout, &stderr); code != 0 {
		t.Fatalf("deployment status: code=%d stderr=%q", code, stderr.String())
	}
	credentialLine := "credential=computer-use-jamie binding=ssh-computer-use owner=jamie target=hickory executor=jamie state=active consumer=absent binding_phase=live binding_state=live principal=nostreka-computer-use-jamie expires_at=2099-01-01T00:00:00Z path=/home/jamie/.config/wepwawet/bindings/ssh-computer-use"
	if !strings.Contains(stdout.String(), credentialLine) {
		t.Fatalf("deployment status omitted credential state: %q", stdout.String())
	}
}
