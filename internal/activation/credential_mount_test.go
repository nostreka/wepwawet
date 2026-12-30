package activation

import (
	"encoding/json"
	"path/filepath"
	"testing"
	"time"

	"github.com/nostreka/wepwawet/internal/authority"
	"github.com/nostreka/wepwawet/internal/contract"
	"github.com/nostreka/wepwawet/internal/store"
	"github.com/nostreka/wepwawet/internal/target"
	"github.com/nostreka/wepwawet/internal/token"
)

// Catches: a unit refusing to activate for the last hours of every certificate
// day because its still-valid, exactly scoped SSH credential is due for
// renewal, while an expired or superseded one must stay refused.
func TestCredentialMountAcceptsValidCertificateWhileRenewalIsDue(t *testing.T) {
	database, err := store.Open(filepath.Join(t.TempDir(), "wepwawet.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	if err := database.CreateTarget("alder", nil); err != nil {
		t.Fatal(err)
	}
	if err := database.CreateExecutor("alder", "jamie", store.KindUserLinux, "jamie", []string{store.CapabilityAgentInstallation}); err != nil {
		t.Fatal(err)
	}
	issued, err := token.New()
	if err != nil {
		t.Fatal(err)
	}
	bound, err := database.BindRepository(store.Binding{Forge: "onedev", ProjectPath: "nostreka/runtime/deployment",
		ProjectID: 911, DefaultBranch: "main", TokenID: issued.ID, TokenVerifier: issued.Verifier,
		TokenAuthority: authority.RepositoryPath("onedev", 911)})
	if err != nil {
		t.Fatal(err)
	}
	attached, err := database.AttachDeployment(bound.ID, "nostreka-ai-runtime")
	if err != nil {
		t.Fatal(err)
	}
	credential := store.CredentialBinding{Name: "computer-use-jamie", Binding: contract.BindingSSHComputerUse,
		Owner: "jamie", TargetID: "alder", ExecutorID: "jamie", State: store.InstallationActive,
		ConsumerUnit: "jamie", ConsumerService: "runtime",
		ConsumerTarget: "/home/agent/.config/wepwawet/bindings/" + contract.BindingSSHComputerUse}
	if _, _, err := database.AcceptRevision(store.RevisionInput{DeploymentID: attached.DeploymentID,
		CommitSHA: "one", DocumentSHA: "one", Detail: `{}`, Credentials: []store.CredentialBinding{credential}}, nil); err != nil {
		t.Fatal(err)
	}

	// The executor materialized this certificate yesterday; it stays valid for
	// four more hours and its renewal window is already open.
	now := time.Now().UTC()
	live := materializeComputerUseCredential(t, database, now.Add(-20*time.Hour), now.Add(4*time.Hour))

	bundle := target.Bundle{}
	if err := attachCredentialMounts(database, "nostreka-ai-runtime", "jamie", "alder", &bundle); err != nil {
		t.Fatalf("valid credential inside its renewal window blocked activation: %v", err)
	}
	if len(bundle.Credentials) != 1 || bundle.Credentials[0].Binding != contract.BindingSSHComputerUse ||
		bundle.Credentials[0].Source != "/home/jamie/.config/wepwawet/bindings/"+contract.BindingSSHComputerUse ||
		bundle.Credentials[0].Target != credential.ConsumerTarget {
		t.Fatalf("resolved mounts = %+v", bundle.Credentials)
	}

	for _, refused := range []struct {
		name        string
		observation store.SSHCredentialObservation
	}{
		{"expired", withValidity(live, now.Add(-25*time.Hour), now.Add(-time.Hour))},
		{"superseded", withDigest(live, "another-policy")},
		{"invalid", withPrincipal(live, "nostreka-infra-admin")},
	} {
		if err := database.RecordSSHCredentialObservation("alder", "jamie", refused.observation); err != nil {
			t.Fatal(err)
		}
		if err := attachCredentialMounts(database, "nostreka-ai-runtime", "jamie", "alder", &target.Bundle{}); err == nil {
			t.Fatalf("%s credential was accepted for activation", refused.name)
		}
	}
}

func materializeComputerUseCredential(t *testing.T, database *store.Store, after, before time.Time) store.SSHCredentialResult {
	t.Helper()
	binding, err := database.EnsureSSHSubjectBinding("alder", "jamie", contract.BindingSSHComputerUse, "jamie", "policy")
	if err != nil {
		t.Fatal(err)
	}
	if _, queued, err := database.QueueSSHCredentialOperation(binding, false, false); err != nil || !queued {
		t.Fatalf("queue materialize: queued=%t err=%v", queued, err)
	}
	step, err := database.ClaimNextExecutorStep("alder", "jamie")
	if err != nil {
		t.Fatal(err)
	}
	result := store.SSHCredentialResult{Binding: contract.BindingSSHComputerUse, PolicyDigest: "policy",
		KeyFingerprint: "SHA256:key", CAFingerprint: "SHA256:ca", Serial: "1", KeyID: "jamie@alder",
		Principal: "nostreka-computer-use-jamie", Permissions: "restricted",
		ValidAfter: after.Format(time.RFC3339), ValidBefore: before.Format(time.RFC3339),
		MaterializedPath: "/home/jamie/.config/wepwawet/bindings/" + contract.BindingSSHComputerUse}
	raw, err := json.Marshal(result)
	if err != nil {
		t.Fatal(err)
	}
	if err := database.CompleteStepForExecutor("alder", "jamie", step.OperationID, step.StepKey,
		store.StatusSucceeded, string(raw)); err != nil {
		t.Fatal(err)
	}
	return result
}

func withValidity(observed store.SSHCredentialResult, after, before time.Time) store.SSHCredentialObservation {
	observed.ValidAfter, observed.ValidBefore = after.Format(time.RFC3339), before.Format(time.RFC3339)
	return observed
}

func withDigest(observed store.SSHCredentialResult, digest string) store.SSHCredentialObservation {
	observed.PolicyDigest = digest
	return observed
}

func withPrincipal(observed store.SSHCredentialResult, principal string) store.SSHCredentialObservation {
	observed.Principal = principal
	return observed
}
