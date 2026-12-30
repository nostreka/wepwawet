package installationsecret_test

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/nostreka/wepwawet/internal/installationsecret"
	"github.com/nostreka/wepwawet/internal/store"
)

// Catches: a replaced password leaving the old file selected, a repeated
// delivery skipping interrupted cleanup or creating a new generation, an alias rebound
// to another secret at the same generation being kept as is, or removal
// leaving credential bytes behind.
func TestMaterializeReplaceAndRemove(t *testing.T) {
	home := t.TempDir()
	first, err := installationsecret.Materialize(home, "nostreka-thunderbird", "elder", false, map[string]installationsecret.Secret{
		"icloud":   {ID: "icloud-elder", Generation: 1, Value: "apple-one"},
		"nostreka": {ID: "stalwart-elder", Generation: 1, Value: "stalwart-one"},
	})
	if err != nil {
		t.Fatal(err)
	}
	root := installationsecret.Root(home, "nostreka-thunderbird", "elder")
	if first.Generation != 1 || first.Path != root {
		t.Fatalf("first state = %+v", first)
	}
	assertFile(t, filepath.Join(root, "current", "icloud"), "apple-one\n")
	assertFile(t, filepath.Join(root, "current", "nostreka"), "stalwart-one\n")
	for _, dir := range []string{root, filepath.Join(root, "generations"), filepath.Join(root, "generations", "1")} {
		info, err := os.Lstat(dir)
		if err != nil || !info.IsDir() || info.Mode().Perm() != 0o700 {
			t.Fatalf("%s mode = %v (%v)", dir, info, err)
		}
	}
	var manifest installationsecret.Manifest
	body, err := os.ReadFile(filepath.Join(root, "current", "manifest.json"))
	if err != nil || json.Unmarshal(body, &manifest) != nil {
		t.Fatalf("manifest unreadable: %v", err)
	}
	if manifest.Schema != 1 || manifest.Generation != 1 || manifest.Secrets["icloud"].AuthorityGeneration != 1 ||
		manifest.Secrets["icloud"].Secret != "icloud-elder" || manifest.Secrets["nostreka"].File != "nostreka" ||
		strings.Contains(string(body), "apple-one") {
		t.Fatalf("manifest = %s", body)
	}

	again, err := installationsecret.Materialize(home, "nostreka-thunderbird", "elder", false, map[string]installationsecret.Secret{
		"icloud":   {ID: "icloud-elder", Generation: 1, Value: "apple-one"},
		"nostreka": {ID: "stalwart-elder", Generation: 1, Value: "stalwart-one"},
	})
	if err != nil || again.Generation != 1 {
		t.Fatalf("unchanged delivery produced generation %d (%v)", again.Generation, err)
	}

	replaced, err := installationsecret.Materialize(home, "nostreka-thunderbird", "elder", false, map[string]installationsecret.Secret{
		"icloud":   {ID: "icloud-elder", Generation: 2, Value: "apple-two"},
		"nostreka": {ID: "stalwart-elder", Generation: 1, Value: "stalwart-one"},
	})
	if err != nil || replaced.Generation != 2 || replaced.Secrets["icloud"] != (installationsecret.Selection{Secret: "icloud-elder", Generation: 2}) {
		t.Fatalf("replacement state = %+v (%v)", replaced, err)
	}
	assertFile(t, filepath.Join(root, "current", "icloud"), "apple-two\n")
	if _, err := os.Lstat(filepath.Join(root, "generations", "1")); !os.IsNotExist(err) {
		t.Fatal("superseded generation was retained")
	}

	// Recreate the state after the selector moved but before cleanup finished.
	old := filepath.Join(root, "generations", "1")
	if err := os.Mkdir(old, 0o700); err != nil {
		t.Fatal(err)
	}
	for name, content := range map[string]string{"manifest.json": string(body), "icloud": "apple-one\n", "nostreka": "stalwart-one\n"} {
		if err := os.WriteFile(filepath.Join(old, name), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	foreign := filepath.Join(root, "generations", "owner-file")
	if err := os.WriteFile(foreign, []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	again, err = installationsecret.Materialize(home, "nostreka-thunderbird", "elder", false, map[string]installationsecret.Secret{
		"icloud":   {ID: "icloud-elder", Generation: 2, Value: "apple-two"},
		"nostreka": {ID: "stalwart-elder", Generation: 1, Value: "stalwart-one"},
	})
	if err != nil || again.Generation != 2 {
		t.Fatalf("replayed replacement = %+v (%v)", again, err)
	}
	if _, err := os.Lstat(old); !os.IsNotExist(err) {
		t.Fatal("replay left obsolete secret material on disk")
	}
	assertFile(t, foreign, "keep")
	assertFile(t, filepath.Join(root, "current", "icloud"), "apple-two\n")

	rebound, err := installationsecret.Materialize(home, "nostreka-thunderbird", "elder", false, map[string]installationsecret.Secret{
		"icloud":   {ID: "icloud-elder", Generation: 2, Value: "apple-two"},
		"nostreka": {ID: "stalwart-elder-2", Generation: 1, Value: "stalwart-other"},
	})
	if err != nil || rebound.Generation != 3 {
		t.Fatalf("rebound alias at an equal generation was not rewritten: %+v (%v)", rebound, err)
	}
	assertFile(t, filepath.Join(root, "current", "nostreka"), "stalwart-other\n")
	assertFile(t, foreign, "keep")
	if err := os.Remove(foreign); err != nil {
		t.Fatal(err)
	}

	if err := installationsecret.Remove(home, "nostreka-thunderbird", "elder"); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(filepath.Join(home, ".config", "wepwawet", "installations", "nostreka-thunderbird")); !os.IsNotExist(err) {
		t.Fatal("removal left the installation directory behind")
	}
	if err := installationsecret.Remove(home, "nostreka-thunderbird", "elder"); err != nil {
		t.Fatalf("repeated removal: %v", err)
	}
}

// Catches: an unchanged redelivery returning before a missing agent alias is
// restored, a second agent installation or an unmanaged path being taken over,
// or removal deleting an alias that selects another installation.
func TestAgentAliasSelectsOnlyItsOwnInstallation(t *testing.T) {
	home := t.TempDir()
	alias := installationsecret.AgentAlias(home)
	secrets := map[string]installationsecret.Secret{
		"opencode-go": {ID: "opencode-go-api-key", Generation: 1, Value: "key-one"},
	}
	if _, err := installationsecret.Materialize(home, "nostreka-agent-platform", "hickory", true, secrets); err != nil {
		t.Fatal(err)
	}
	assertFile(t, filepath.Join(alias, "current", "opencode-go"), "key-one\n")

	if err := os.Remove(alias); err != nil {
		t.Fatal(err)
	}
	again, err := installationsecret.Materialize(home, "nostreka-agent-platform", "hickory", true, secrets)
	if err != nil || again.Generation != 1 {
		t.Fatalf("unchanged delivery = %+v (%v)", again, err)
	}
	assertFile(t, filepath.Join(alias, "current", "opencode-go"), "key-one\n")

	if _, err := installationsecret.Materialize(home, "nostreka-agent-platform", "elder", true, secrets); err == nil {
		t.Fatal("another agent installation took over the alias")
	}
	if _, err := os.Lstat(installationsecret.Root(home, "nostreka-agent-platform", "elder")); !os.IsNotExist(err) {
		t.Fatal("a refused installation still wrote its credential directory")
	}
	if err := installationsecret.Remove(home, "nostreka-agent-platform", "elder"); err != nil {
		t.Fatal(err)
	}
	assertFile(t, filepath.Join(alias, "current", "opencode-go"), "key-one\n")

	if err := installationsecret.Remove(home, "nostreka-agent-platform", "hickory"); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(alias); !os.IsNotExist(err) {
		t.Fatal("removal left the agent alias behind")
	}

	if err := os.WriteFile(alias, []byte("owner"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := installationsecret.Materialize(home, "nostreka-agent-platform", "hickory", true, secrets); err == nil {
		t.Fatal("an unmanaged alias path was replaced")
	}
	assertFile(t, alias, "owner")
}

// Catches: an agent installation being skipped by an application-only kind or
// host-application capability guard, or its step losing the agent flag that
// makes the executor create the stable alias.
func TestControllerDeliversToAnAgentInstallation(t *testing.T) {
	f := newFixture(t)
	if err := f.database.CreateTarget("hickory", nil); err != nil {
		t.Fatal(err)
	}
	if err := f.database.CreateExecutor("hickory", "jamie", store.KindUserLinux, "jamie",
		[]string{store.CapabilityAgentInstallation}); err != nil {
		t.Fatal(err)
	}
	if err := f.database.MarkExecutorEnrolled("hickory", "jamie", "serial-agent", "2099-01-01T00:00:00Z"); err != nil {
		t.Fatal(err)
	}
	f.secrets = f.secrets[:1]
	f.installation = store.Installation{Name: "hickory", Configuration: "jamie-infra-operator",
		RequestedCapabilities: []string{"work"}, TargetID: "hickory", ExecutorID: "jamie",
		RequestedSecrets: map[string]string{"opencode-go": "icloud-elder"}, State: store.InstallationActive}
	if err := f.accept(t, "r1"); err != nil {
		t.Fatal(err)
	}
	f.generation(t, "icloud-elder", 1)
	f.reconcile(t, installationsecret.NewController(f.database))

	step, err := f.database.ClaimNextExecutorStep("hickory", "jamie")
	if err != nil || step.Type != store.OpInstallationSecretsMaterialize {
		t.Fatalf("claimed %+v (%v)", step, err)
	}
	var request store.InstallationSecretsStep
	if err := json.Unmarshal([]byte(step.Payload), &request); err != nil {
		t.Fatal(err)
	}
	if !request.Agent || request.Installation != "hickory" || request.Secrets["opencode-go"].Generation != 1 {
		t.Fatalf("agent step = %s", step.Payload)
	}
}

func assertFile(t *testing.T, path, want string) {
	t.Helper()
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0o600 {
		t.Fatalf("%s mode = %v (%v)", path, info, err)
	}
	body, err := os.ReadFile(path)
	if err != nil || string(body) != want {
		t.Fatalf("%s = %q (%v)", path, body, err)
	}
}

type fixture struct {
	database     *store.Store
	deploymentID int64
	secrets      []store.SecretDeclaration
	installation store.Installation
}

// newFixture prepares two enrolled host-application executors, one deployment
// with two supplied secrets and one installation binding both on elder.
func newFixture(t *testing.T) *fixture {
	t.Helper()
	database, err := store.Open(filepath.Join(t.TempDir(), "wepwawet.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { database.Close() })
	for target, executor := range map[string]string{"elder": "jdoe", "juniper": "jamie"} {
		if err := database.CreateTarget(target, nil); err != nil {
			t.Fatal(err)
		}
		if err := database.CreateExecutor(target, executor, store.KindUserLinux, executor,
			[]string{store.CapabilityHostApplication}); err != nil {
			t.Fatal(err)
		}
		if err := database.MarkExecutorEnrolled(target, executor, "serial", "2099-01-01T00:00:00Z"); err != nil {
			t.Fatal(err)
		}
	}
	repository, err := database.BindRepository(store.Binding{Forge: "onedev", ProjectID: 12,
		ProjectPath: "nostreka/thunderbird/deployment", DefaultBranch: "main", TokenID: "t", TokenVerifier: "v"})
	if err != nil {
		t.Fatal(err)
	}
	attached, err := database.AttachDeployment(repository.ID, "nostreka-thunderbird")
	if err != nil {
		t.Fatal(err)
	}
	f := &fixture{database: database, deploymentID: attached.DeploymentID}
	for _, id := range []string{"icloud-elder", "stalwart-elder"} {
		f.secrets = append(f.secrets, store.SecretDeclaration{SecretID: id, Source: store.SecretSourceSupplied,
			Type: store.SecretTypePassword, Scope: store.ScopeDeployment, State: store.SecretActive})
	}
	f.installation = store.Installation{Name: "elder", Application: "thunderbird", TargetID: "elder", ExecutorID: "jdoe",
		RequestedSecrets: map[string]string{"icloud": "icloud-elder", "nostreka": "stalwart-elder"},
		State:            store.InstallationActive}
	return f
}

func (f *fixture) accept(t *testing.T, commit string) error {
	t.Helper()
	_, _, err := f.database.AcceptRevision(store.RevisionInput{
		DeploymentID: f.deploymentID, CommitSHA: commit, DocumentSHA: "doc-" + commit, Detail: `{}`,
		Secrets: f.secrets, Installations: []store.Installation{f.installation},
	}, func([]store.SecretAuthority) error { return nil })
	return err
}

func (f *fixture) generation(t *testing.T, secret string, version int) {
	t.Helper()
	if err := f.database.RecordSecretGeneration(f.deploymentID, secret, store.ScopeDeployment, "", version); err != nil {
		t.Fatal(err)
	}
}

func (f *fixture) reconcile(t *testing.T, controller *installationsecret.Controller) {
	t.Helper()
	if err := controller.Reconcile(context.Background(), false); err != nil {
		t.Fatal(err)
	}
}

func (f *fixture) noStep(t *testing.T, target, executor, why string) {
	t.Helper()
	if step, err := f.database.ClaimNextExecutorStep(target, executor); err == nil {
		t.Fatalf("%s: %s %s", why, step.Type, step.Payload)
	}
}

func (f *fixture) claim(t *testing.T, typ string) (store.Step, store.InstallationSecretsStep) {
	t.Helper()
	step, err := f.database.ClaimNextExecutorStep("elder", "jdoe")
	if err != nil {
		t.Fatal(err)
	}
	if step.Type != typ {
		t.Fatalf("claimed %s, want %s", step.Type, typ)
	}
	if strings.Contains(step.Payload, `"value"`) {
		t.Fatalf("persisted step carries a value: %s", step.Payload)
	}
	var request store.InstallationSecretsStep
	if err := json.Unmarshal([]byte(step.Payload), &request); err != nil {
		t.Fatal(err)
	}
	return step, request
}

func (f *fixture) complete(t *testing.T, step store.Step, result store.InstallationSecretsResult) {
	t.Helper()
	body, _ := json.Marshal(result)
	if err := f.database.CompleteStepForExecutor("elder", "jdoe", step.OperationID, step.StepKey,
		store.StatusSucceeded, string(body)); err != nil {
		t.Fatal(err)
	}
}

func state(secret string, generation int) store.InstallationSecretState {
	return store.InstallationSecretState{Secret: secret, Generation: generation}
}

// Catches: delivering an alias whose secret was never adopted, sending a
// queued step to another executor, persisting a value in the step or result,
// accepting readback that does not match the request, or retirement leaving
// the executor's directory in place.
func TestControllerDeliversOnlyAdoptedAliasesToTheOwningExecutor(t *testing.T) {
	f := newFixture(t)
	if err := f.accept(t, "r1"); err != nil {
		t.Fatal(err)
	}
	controller := installationsecret.NewController(f.database)

	// Nothing adopted yet: the installation stays installable and no step is queued.
	f.reconcile(t, controller)
	f.noStep(t, "elder", "jdoe", "a step was queued before any generation existed")
	desired, err := installationsecret.DesiredInstallationSecrets(f.database)
	if err != nil || len(desired) != 1 || len(desired[0].Missing) != 2 {
		t.Fatalf("desired = %+v (%v)", desired, err)
	}

	// One adopted alias is delivered alone, to the declared executor only.
	f.generation(t, "icloud-elder", 1)
	f.reconcile(t, controller)
	f.noStep(t, "juniper", "jamie", "another executor received the step")
	step, request := f.claim(t, store.OpInstallationSecretsMaterialize)
	if len(request.Secrets) != 1 || request.Secrets["icloud"].Generation != 1 || request.Secrets["icloud"].Secret != "icloud-elder" {
		t.Fatalf("persisted step = %s", step.Payload)
	}
	f.complete(t, step, store.InstallationSecretsResult{Generation: 1,
		Secrets: map[string]store.InstallationSecretState{"icloud": state("icloud-elder", 1)}})
	f.reconcile(t, controller)
	f.noStep(t, "elder", "jdoe", "an exact delivery was repeated")

	// Replacement and late adoption converge in one further step.
	f.generation(t, "icloud-elder", 2)
	f.generation(t, "stalwart-elder", 1)
	f.reconcile(t, controller)
	step, request = f.claim(t, store.OpInstallationSecretsMaterialize)
	if request.Secrets["icloud"].Generation != 2 || request.Secrets["nostreka"].Generation != 1 {
		t.Fatalf("replacement step = %s", step.Payload)
	}
	mismatch, _ := json.Marshal(store.InstallationSecretsResult{Generation: 2,
		Secrets: map[string]store.InstallationSecretState{"icloud": state("icloud-elder", 1), "nostreka": state("stalwart-elder", 1)}})
	if err := f.database.CompleteStepForExecutor("elder", "jdoe", step.OperationID, step.StepKey,
		store.StatusSucceeded, string(mismatch)); err == nil {
		t.Fatal("mismatched readback was accepted")
	}
	f.complete(t, step, store.InstallationSecretsResult{Generation: 2,
		Secrets: map[string]store.InstallationSecretState{"icloud": state("icloud-elder", 2), "nostreka": state("stalwart-elder", 1)}})
	live, err := f.database.InstallationSecrets()
	if err != nil || len(live) != 1 || live[0].LiveGeneration != 2 || live[0].LiveSecrets["icloud"] != state("icloud-elder", 2) {
		t.Fatalf("live = %+v (%v)", live, err)
	}

	// Retirement removes the directory and then the delivery record.
	f.installation.State = store.InstallationRetired
	if err := f.accept(t, "r2"); err != nil {
		t.Fatal(err)
	}
	f.reconcile(t, controller)
	step, _ = f.claim(t, store.OpInstallationSecretsRemove)
	f.complete(t, step, store.InstallationSecretsResult{Removed: true})
	if live, err := f.database.InstallationSecrets(); err != nil || len(live) != 0 {
		t.Fatalf("delivery record survived removal: %+v (%v)", live, err)
	}
}

// Catches: an alias rebound to another secret at an equal generation being
// reported live and exact without any delivery.
func TestControllerDeliversARebindingAtTheSameGeneration(t *testing.T) {
	f := newFixture(t)
	f.secrets = append(f.secrets, store.SecretDeclaration{SecretID: "stalwart-elder-2", Source: store.SecretSourceSupplied,
		Type: store.SecretTypePassword, Scope: store.ScopeDeployment, State: store.SecretActive})
	f.installation.RequestedSecrets = map[string]string{"nostreka": "stalwart-elder"}
	if err := f.accept(t, "r1"); err != nil {
		t.Fatal(err)
	}
	f.generation(t, "stalwart-elder", 1)
	f.generation(t, "stalwart-elder-2", 1)
	controller := installationsecret.NewController(f.database)
	f.reconcile(t, controller)
	step, _ := f.claim(t, store.OpInstallationSecretsMaterialize)
	f.complete(t, step, store.InstallationSecretsResult{Generation: 1,
		Secrets: map[string]store.InstallationSecretState{"nostreka": state("stalwart-elder", 1)}})

	f.installation.RequestedSecrets = map[string]string{"nostreka": "stalwart-elder-2"}
	if err := f.accept(t, "r2"); err != nil {
		t.Fatal(err)
	}
	f.reconcile(t, controller)
	step, request := f.claim(t, store.OpInstallationSecretsMaterialize)
	if request.Secrets["nostreka"] != (store.InstallationSecretRequest{Secret: "stalwart-elder-2",
		AuthorityPath: "wepwawet/deployments/nostreka-thunderbird/secrets/stalwart-elder-2", Generation: 1}) {
		t.Fatalf("rebinding step = %s", step.Payload)
	}
	// Readback naming the old secret at the same generation is not this request.
	stale, _ := json.Marshal(store.InstallationSecretsResult{Generation: 2,
		Secrets: map[string]store.InstallationSecretState{"nostreka": state("stalwart-elder", 1)}})
	if err := f.database.CompleteStepForExecutor("elder", "jdoe", step.OperationID, step.StepKey,
		store.StatusSucceeded, string(stale)); err == nil {
		t.Fatal("readback of the previous secret identity was accepted")
	}
}

// Catches: a delivery queued for an offline executor surviving alias
// withdrawal and later materializing the withdrawn alias; a failure body
// carrying credential fields reaching the durable store; and declaration
// removal destroying authority while a delivery is still pending or live.
func TestPendingDeliveryIsWithdrawnBeforeItsSecretCanDisappear(t *testing.T) {
	f := newFixture(t)
	if err := f.accept(t, "r1"); err != nil {
		t.Fatal(err)
	}
	f.generation(t, "icloud-elder", 1)
	f.generation(t, "stalwart-elder", 1)
	controller := installationsecret.NewController(f.database)
	f.reconcile(t, controller)
	first, err := f.database.LatestOperation("elder")
	if err != nil || first.Type != store.OpInstallationSecretsMaterialize || first.Status != store.StatusQueued {
		t.Fatalf("queued delivery = %+v (%v)", first, err)
	}

	// The executor is offline; the operator withdraws one alias and retires
	// its secret. The queued request now names a withdrawn alias.
	f.installation.RequestedSecrets = map[string]string{"nostreka": "stalwart-elder"}
	f.secrets[0].State = store.SecretRetired
	if err := f.accept(t, "r2"); err != nil {
		t.Fatal(err)
	}
	// Removing the declaration is refused while that request is pending.
	withdrawn := f.secrets[1:]
	kept := f.secrets
	f.secrets = withdrawn
	if err := f.accept(t, "r3"); !errors.Is(err, store.ErrSecretNotRetired) {
		t.Fatalf("declaration removal with a pending delivery = %v, want ErrSecretNotRetired", err)
	}
	f.secrets = kept

	f.reconcile(t, controller)
	step, request := f.claim(t, store.OpInstallationSecretsMaterialize)
	if _, still := request.Secrets["icloud"]; still || len(request.Secrets) != 1 {
		t.Fatalf("the returning executor would materialize a withdrawn alias: %s", step.Payload)
	}
	stale, err := f.database.OperationByID(first.ID)
	var result store.InstallationSecretsResult
	if err != nil || stale.Status != store.StatusFailed || json.Unmarshal([]byte(stale.Step.Result), &result) != nil || !result.Superseded {
		t.Fatalf("stale queued request was not superseded: %+v (%v)", stale, err)
	}

	// A failure report is stored value-free regardless of what the executor sent.
	if err := f.database.CompleteStepForExecutor("elder", "jdoe", step.OperationID, step.StepKey,
		store.StatusFailed, `{"error":"disk full","value":"stalwart-one"}`); err != nil {
		t.Fatal(err)
	}
	failed, err := f.database.OperationByID(step.OperationID)
	if err != nil || strings.Contains(failed.Step.Result, "stalwart-one") || strings.Contains(failed.Step.Result, "disk full") ||
		!strings.Contains(failed.Step.Result, `"nostreka"`) {
		t.Fatalf("failure result = %q (%v)", failed.Step.Result, err)
	}

	// Once delivered, the live alias keeps its declaration removable only
	// after the installation stops holding it.
	f.reconcile(t, controller)
	f.noStep(t, "elder", "jdoe", "an identical failed delivery was repeated without force")
	if err := controller.Reconcile(context.Background(), true); err != nil {
		t.Fatal(err)
	}
	step, _ = f.claim(t, store.OpInstallationSecretsMaterialize)
	f.complete(t, step, store.InstallationSecretsResult{Generation: 1,
		Secrets: map[string]store.InstallationSecretState{"nostreka": state("stalwart-elder", 1)}})
	f.secrets = withdrawn
	if err := f.accept(t, "r4"); err != nil {
		t.Fatalf("withdrawn secret could not be removed after delivery converged: %v", err)
	}
	f.secrets = kept[1:]
	f.installation.RequestedSecrets = nil
	f.secrets[0].State = store.SecretRetired
	if err := f.accept(t, "r5"); err != nil {
		t.Fatal(err)
	}
	f.secrets = nil
	if err := f.accept(t, "r6"); !errors.Is(err, store.ErrSecretNotRetired) {
		t.Fatalf("declaration removal with a live alias = %v, want ErrSecretNotRetired", err)
	}
}

// Catches: a first-ever delivery queued for an offline executor staying
// claimable after every alias is dropped or the installation is retired,
// when no desired or live row remains for the controller to walk.
func TestQueuedOnlyRequestIsWithdrawnWithItsInstallation(t *testing.T) {
	f := newFixture(t)
	if err := f.accept(t, "r1"); err != nil {
		t.Fatal(err)
	}
	f.generation(t, "icloud-elder", 1)
	f.generation(t, "stalwart-elder", 1)
	controller := installationsecret.NewController(f.database)
	expectSuperseded := func(commit string) {
		t.Helper()
		f.reconcile(t, controller)
		queued, err := f.database.LatestOperation("elder")
		if err != nil || queued.Status != store.StatusQueued {
			t.Fatalf("%s: queued delivery = %+v (%v)", commit, queued, err)
		}
		if err := f.accept(t, commit); err != nil {
			t.Fatal(err)
		}
		f.reconcile(t, controller)
		f.noStep(t, "elder", "jdoe", commit+": a withdrawn installation's request stayed claimable")
		stale, err := f.database.OperationByID(queued.ID)
		var result store.InstallationSecretsResult
		if err != nil || stale.Status != store.StatusFailed || json.Unmarshal([]byte(stale.Step.Result), &result) != nil || !result.Superseded {
			t.Fatalf("%s: queued request was not superseded: %+v (%v)", commit, stale, err)
		}
	}

	// Every alias dropped while the first delivery waits.
	f.installation.RequestedSecrets = nil
	expectSuperseded("r2")

	// Aliases bound again, then the installation retired while it waits.
	f.installation.RequestedSecrets = map[string]string{"icloud": "icloud-elder", "nostreka": "stalwart-elder"}
	if err := f.accept(t, "r3"); err != nil {
		t.Fatal(err)
	}
	f.installation.State = store.InstallationRetired
	expectSuperseded("r4")
}

// Catches: the identical-failure skip rolling back the supersession of a
// newer queued request, which would leave that request claimable after
// desired state returned to the already failed one.
func TestIdenticalFailureSkipStillSupersedesTheNewerRequest(t *testing.T) {
	f := newFixture(t)
	f.installation.RequestedSecrets = map[string]string{"icloud": "icloud-elder"}
	if err := f.accept(t, "r1"); err != nil {
		t.Fatal(err)
	}
	f.generation(t, "icloud-elder", 1)
	f.generation(t, "stalwart-elder", 1)
	controller := installationsecret.NewController(f.database)
	f.reconcile(t, controller)
	step, _ := f.claim(t, store.OpInstallationSecretsMaterialize)
	if err := f.database.CompleteStepForExecutor("elder", "jdoe", step.OperationID, step.StepKey,
		store.StatusFailed, `{"error":"disk full"}`); err != nil {
		t.Fatal(err)
	}

	// A wider request B is queued, then desired state returns to the failed A.
	f.installation.RequestedSecrets = map[string]string{"icloud": "icloud-elder", "nostreka": "stalwart-elder"}
	if err := f.accept(t, "r2"); err != nil {
		t.Fatal(err)
	}
	f.reconcile(t, controller)
	wider, err := f.database.LatestOperation("elder")
	if err != nil || wider.Status != store.StatusQueued {
		t.Fatalf("wider request = %+v (%v)", wider, err)
	}
	f.installation.RequestedSecrets = map[string]string{"icloud": "icloud-elder"}
	if err := f.accept(t, "r3"); err != nil {
		t.Fatal(err)
	}
	f.reconcile(t, controller)
	f.noStep(t, "elder", "jdoe", "the superseded wider request was restored by the identical-failure skip")
	stale, err := f.database.OperationByID(wider.ID)
	var result store.InstallationSecretsResult
	if err != nil || stale.Status != store.StatusFailed || json.Unmarshal([]byte(stale.Step.Result), &result) != nil || !result.Superseded {
		t.Fatalf("wider request was not superseded: %+v (%v)", stale, err)
	}
	if err := controller.Reconcile(context.Background(), true); err != nil {
		t.Fatal(err)
	}
	_, request := f.claim(t, store.OpInstallationSecretsMaterialize)
	if len(request.Secrets) != 1 || request.Secrets["icloud"].Secret != "icloud-elder" {
		t.Fatalf("forced retry request = %+v", request.Secrets)
	}
}
