package subjectbinding_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"testing"

	secretAuthority "github.com/nostreka/wepwawet/internal/authority"
	"github.com/nostreka/wepwawet/internal/contract"
	"github.com/nostreka/wepwawet/internal/forge"
	"github.com/nostreka/wepwawet/internal/store"
	"github.com/nostreka/wepwawet/internal/subjectbinding"
)

type fakeIssuer struct {
	next            int64
	values          map[int64]string
	names           map[string]int64
	deleted         []int64
	ambiguousCreate bool
}

func (f *fakeIssuer) Create(_ context.Context, name string) (int64, string, error) {
	if name == "" {
		return 0, "", errors.New("invalid token name")
	}
	f.next++
	if f.values == nil {
		f.values = map[int64]string{}
		f.names = map[string]int64{}
	}
	f.values[f.next] = fmt.Sprintf("token-%d", f.next)
	f.names[name] = f.next
	if f.ambiguousCreate {
		f.ambiguousCreate = false
		return 0, "", errors.New("response lost after create")
	}
	return f.next, f.values[f.next], nil
}
func (f *fakeIssuer) Find(_ context.Context, name string) (int64, error) {
	if id := f.names[name]; id != 0 {
		return id, nil
	}
	return 0, forge.ErrNotFound
}
func (f *fakeIssuer) Value(_ context.Context, id int64) (string, error) {
	return f.values[id], nil
}
func (f *fakeIssuer) Revoke(_ context.Context, id int64) error {
	f.deleted = append(f.deleted, id)
	delete(f.values, id)
	for name, candidate := range f.names {
		if candidate == id {
			delete(f.names, name)
		}
	}
	return nil
}

func providers(provider subjectbinding.Provider) subjectbinding.Providers {
	return func(context.Context, string, string) (subjectbinding.Provider, error) { return provider, nil }
}

type fakeBindingAuthority struct {
	current   map[string]int
	values    map[string]map[int]string
	tokenIDs  map[string]map[int]int64
	destroyed []string
}

func (f *fakeBindingAuthority) PutSubjectCredential(_ context.Context, path string, tokenID int64,
	value string, cas int) (int, error) {
	if f.current == nil {
		f.current = map[string]int{}
		f.values = map[string]map[int]string{}
		f.tokenIDs = map[string]map[int]int64{}
	}
	if f.current[path] != cas {
		return 0, errors.New("cas mismatch")
	}
	version := cas + 1
	f.current[path] = version
	if f.values[path] == nil {
		f.values[path] = map[int]string{}
		f.tokenIDs[path] = map[int]int64{}
	}
	f.values[path][version] = value
	f.tokenIDs[path][version] = tokenID
	return version, nil
}
func (f *fakeBindingAuthority) EnsureSubjectCredential(ctx context.Context, path string, tokenID int64,
	value string, cas int) (int, error) {
	if current := f.current[path]; current > cas && f.values[path][current] == value {
		return current, nil
	}
	return f.PutSubjectCredential(ctx, path, tokenID, value, cas)
}
func (f *fakeBindingAuthority) GetKVVersion(_ context.Context, path string) (map[string]string, int, error) {
	version := f.current[path]
	if version == 0 {
		return nil, 0, secretAuthority.ErrPathNotFound
	}
	return map[string]string{"password": f.values[path][version], "token_id": fmt.Sprintf("%d", f.tokenIDs[path][version])}, version, nil
}
func (f *fakeBindingAuthority) DestroyKVVersion(_ context.Context, path string, version int) error {
	delete(f.values[path], version)
	return nil
}
func (f *fakeBindingAuthority) DestroyGenerated(_ context.Context, path string) error {
	f.destroyed = append(f.destroyed, path)
	delete(f.current, path)
	delete(f.values, path)
	delete(f.tokenIDs, path)
	return nil
}

// Catches: two consumers receiving duplicate credentials, rotation revoking
// the old token before executor readback, or retirement leaving a live OneDev
// token/authority generation after the final consumer disappears.
func TestControllerLifecycleIsExecutorScopedAndValueFree(t *testing.T) {
	database, err := store.Open(filepath.Join(t.TempDir(), "wepwawet.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	if err := database.CreateTarget("juniper", []string{"proof"}); err != nil {
		t.Fatal(err)
	}
	if err := database.CreateExecutor("juniper", "jamie", store.KindUserMacOS, "jamie",
		[]string{store.CapabilityAgentInstallation}); err != nil {
		t.Fatal(err)
	}
	if _, err := database.SetExecutorOneDevAccount("juniper", "jamie", "jamie-agent", ""); err != nil {
		t.Fatal(err)
	}
	repository, err := database.BindRepository(store.Binding{
		Forge: "onedev", ProjectID: 9, ProjectPath: "nostreka/agent-platform/deployment",
		DefaultBranch: "main", TokenID: "t", TokenVerifier: "v",
	})
	if err != nil {
		t.Fatal(err)
	}
	attached, err := database.AttachDeployment(repository.ID, "agent-platform")
	if err != nil {
		t.Fatal(err)
	}
	installations := []store.Installation{
		{Name: "coding", Configuration: "jamie-coding-agent", RequestedCapabilities: []string{"work"},
			RequestedBindings: []string{contract.BindingOneDev}, TargetID: "juniper", ExecutorID: "jamie", State: store.InstallationActive},
		{Name: "infra", Configuration: "jamie-infra-operator", RequestedCapabilities: []string{"infra-read"},
			RequestedBindings: []string{contract.BindingOneDev}, TargetID: "juniper", ExecutorID: "jamie", State: store.InstallationActive},
	}
	if _, _, err := database.AcceptRevision(store.RevisionInput{
		DeploymentID:  attached.DeploymentID,
		CommitSHA:     "r1",
		DocumentSHA:   "doc",
		Detail:        `{}`,
		Installations: installations,
	}, func([]store.SecretAuthority) error { return nil }); err != nil {
		t.Fatal(err)
	}
	issuer := &fakeIssuer{ambiguousCreate: true}
	authority := &fakeBindingAuthority{}
	issued := subjectbinding.NewIssuer(authority, providers(issuer))
	controller := subjectbinding.NewController(database, issued, authority, "legacy")
	ctx := context.Background()
	if err := controller.Reconcile(ctx, false); err != nil {
		t.Fatal(err)
	}
	if issuer.next != 0 {
		t.Fatal("an unenrolled executor received a OneDev credential")
	}
	if err := database.MarkExecutorEnrolled("juniper", "jamie", "serial", "2099-01-01T00:00:00Z"); err != nil {
		t.Fatal(err)
	}
	if err := controller.Reconcile(ctx, false); err != nil {
		t.Fatal(err)
	}
	bindings, err := database.SubjectBindings()
	if err != nil || len(bindings) != 1 || issuer.next != 1 {
		t.Fatalf("bindings = %+v, issued=%d (%v)", bindings, issuer.next, err)
	}
	completeBindingStep(t, database, "juniper", "jamie", 1, false)
	if err := controller.Reconcile(ctx, false); err != nil {
		t.Fatal(err)
	}
	if err := controller.Rotate(ctx, "juniper", "jamie", contract.BindingOneDev); err != nil {
		t.Fatal(err)
	}
	if len(issuer.deleted) != 0 {
		t.Fatal("rotation revoked the prior token before executor readback")
	}
	completeBindingStep(t, database, "juniper", "jamie", 2, false)
	if err := controller.Reconcile(ctx, false); err != nil {
		t.Fatal(err)
	}
	if len(issuer.deleted) != 1 || issuer.deleted[0] != 1 || authority.values[bindings[0].AuthorityPath][1] != "" {
		t.Fatalf("superseded credential was not destroyed: deleted=%v values=%v", issuer.deleted, authority.values)
	}

	for index := range installations {
		installations[index].State = store.InstallationRetired
	}
	if _, _, err := database.AcceptRevision(store.RevisionInput{
		DeploymentID:  attached.DeploymentID,
		CommitSHA:     "r2",
		DocumentSHA:   "doc2",
		Detail:        `{}`,
		Installations: installations,
	}, func([]store.SecretAuthority) error { return nil }); err != nil {
		t.Fatal(err)
	}
	if err := controller.Reconcile(ctx, false); err != nil {
		t.Fatal(err)
	}
	if len(issuer.deleted) != 2 || len(authority.destroyed) != 1 {
		t.Fatalf("retirement did not revoke current credential: deleted=%v destroyed=%v", issuer.deleted, authority.destroyed)
	}
	completeBindingStep(t, database, "juniper", "jamie", 2, true)
	if err := controller.Reconcile(ctx, false); err != nil {
		t.Fatal(err)
	}
	if remaining, err := database.SubjectBindings(); err != nil || len(remaining) != 0 {
		t.Fatalf("retired binding remains: %+v (%v)", remaining, err)
	}
}

// Catches: retiring a binding destroying its authority while an already queued
// delivery still needs that exact generation.
func TestRetirementLetsQueuedDeliveryFinishAfterImmediateRevocation(t *testing.T) {
	database, err := store.Open(filepath.Join(t.TempDir(), "wepwawet.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	if err := database.CreateTarget("juniper", []string{"proof"}); err != nil {
		t.Fatal(err)
	}
	if err := database.CreateExecutor("juniper", "jamie", store.KindUserMacOS, "jamie",
		[]string{store.CapabilityAgentInstallation}); err != nil {
		t.Fatal(err)
	}
	if _, err := database.SetExecutorOneDevAccount("juniper", "jamie", "jamie-agent", ""); err != nil {
		t.Fatal(err)
	}
	if err := database.MarkExecutorEnrolled("juniper", "jamie", "serial", "2099-01-01T00:00:00Z"); err != nil {
		t.Fatal(err)
	}
	repository, err := database.BindRepository(store.Binding{Forge: "onedev", ProjectID: 10,
		ProjectPath: "nostreka/agent-platform/deployment", DefaultBranch: "main",
		TokenID: "t", TokenVerifier: "v"})
	if err != nil {
		t.Fatal(err)
	}
	attached, err := database.AttachDeployment(repository.ID, "agent-platform")
	if err != nil {
		t.Fatal(err)
	}
	installation := store.Installation{Name: "coding", Configuration: "jamie-coding-agent",
		RequestedBindings: []string{contract.BindingOneDev}, TargetID: "juniper",
		ExecutorID: "jamie", State: store.InstallationActive}
	accept := func(revision string, declared store.Installation) {
		t.Helper()
		if _, _, err := database.AcceptRevision(store.RevisionInput{
			DeploymentID:  attached.DeploymentID,
			CommitSHA:     revision,
			DocumentSHA:   "doc-" + revision,
			Detail:        `{}`,
			Installations: []store.Installation{declared},
		}, func([]store.SecretAuthority) error { return nil }); err != nil {
			t.Fatal(err)
		}
	}
	accept("r1", installation)
	issuer := &fakeIssuer{}
	authority := &fakeBindingAuthority{}
	issued := subjectbinding.NewIssuer(authority, providers(issuer))
	controller := subjectbinding.NewController(database, issued, authority, "legacy")
	if err := controller.Reconcile(context.Background(), false); err != nil {
		t.Fatal(err)
	}
	installation.State = store.InstallationRetired
	accept("r2", installation)
	if err := controller.Reconcile(context.Background(), false); err != nil {
		t.Fatal(err)
	}
	if len(issuer.deleted) != 1 || len(authority.destroyed) != 0 {
		t.Fatalf("retirement revoke/destroy = %v/%v", issuer.deleted, authority.destroyed)
	}
	completeBindingStep(t, database, "juniper", "jamie", 1, false)
	if err := controller.Reconcile(context.Background(), false); err != nil {
		t.Fatal(err)
	}
	if len(authority.destroyed) != 1 {
		t.Fatalf("authority was not destroyed after delivery terminal: %v", authority.destroyed)
	}
	completeBindingStep(t, database, "juniper", "jamie", 1, true)
	if err := controller.Reconcile(context.Background(), false); err != nil {
		t.Fatal(err)
	}
	if remaining, err := database.SubjectBindings(); err != nil || len(remaining) != 0 {
		t.Fatalf("retired binding remains: %+v (%v)", remaining, err)
	}
}

func completeBindingStep(t *testing.T, database *store.Store, target, executor string,
	generation int, removed bool) {
	t.Helper()
	step, err := database.ClaimNextExecutorStep(target, executor)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(step.Payload, "token-") || strings.Contains(step.Payload, `"value"`) {
		t.Fatalf("persisted step contains credential material: %s", step.Payload)
	}
	result := store.SubjectBindingResult{Binding: contract.BindingOneDev, Generation: generation,
		Removed: removed}
	body, _ := json.Marshal(result)
	if err := database.CompleteStepForExecutor(target, executor, step.OperationID, step.StepKey,
		store.StatusSucceeded, string(body)); err != nil {
		t.Fatal(err)
	}
}
