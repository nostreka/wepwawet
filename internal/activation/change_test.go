package activation

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/nostreka/wepwawet/internal/agentinstall"
	"github.com/nostreka/wepwawet/internal/apppackage"
	"github.com/nostreka/wepwawet/internal/contract"
	"github.com/nostreka/wepwawet/internal/providerfacts"
	"github.com/nostreka/wepwawet/internal/store"
)

type changeUnit struct{ image, level, extra, state, freeze string }

// changeDoc renders two environments of one app, each with its own image and settings.
func changeDoc(alpha, beta changeUnit, spec string) string {
	unit := func(name, target string, u changeUnit) string {
		out := "    " + name + ":\n      target: " + target + "\n"
		if u.state != "" {
			out += "      state: " + u.state + "\n"
		}
		if u.freeze != "" {
			out += "      freeze: {revision: " + u.freeze + ", reason: test}\n"
		}
		return out + "      compose_env:\n        APP_IMAGE: git.example.com/nostreka/example/app@sha256:" + strings.Repeat(u.image, 64) +
			"\n        LEVEL: \"" + u.level + "\"\n        EXTRA: \"" + u.extra + "\"\n"
	}
	return `name: example
services:
  app:
    image: ${APP_IMAGE}
    environment:
      LEVEL: ${LEVEL}
      EXTRA: ${EXTRA}
x-wepwawet:
  version: 1
  deployment: nostreka-example
` + spec + "  units:\n" + unit("alpha", "alder", alpha) + unit("beta", "dogwood", beta)
}

func (f *automaticFixture) healthy(status string) {
	f.t.Helper()
	for unit, target := range map[string]string{"alpha": "alder", "beta": "dogwood"} {
		placed, _, err := f.db.UnitPlacement(f.repo.Deployment, unit)
		if err != nil {
			f.t.Fatal(err)
		}
		if !placed.LiveSHA.Valid {
			continue
		}
		if err := f.db.RecordCurrentHealth(target, []store.CurrentHealthReport{{Deployment: f.repo.Deployment, Unit: unit,
			LiveSHA: placed.LiveSHA.String, Status: status,
			Services: []store.CurrentHealthService{{Service: "app", Status: status, Reason: "test"}}}}); err != nil {
			f.t.Fatal(err)
		}
	}
}

func (f *automaticFixture) change(request ChangeRequest) (ChangeReport, map[string]ChangeDestination) {
	f.t.Helper()
	if request.Project == "" {
		request.Deployment = f.repo.Deployment
	}
	report, err := f.service.Change(context.Background(), request)
	if err != nil {
		f.t.Fatal(err)
	}
	found := map[string]ChangeDestination{}
	for _, destination := range report.Destinations {
		found[destination.Name] = destination
	}
	return report, found
}

func (f *automaticFixture) expect(revision, outcome, reason string) (ChangeReport, map[string]ChangeDestination) {
	f.t.Helper()
	report, found := f.change(ChangeRequest{Revision: revision})
	if report.Outcome != outcome || report.Reason != reason {
		f.t.Fatalf("%s = %s/%s, want %s/%s: %+v", revision, report.Outcome, report.Reason, outcome, reason, report.Destinations)
	}
	return report, found
}

func (f *automaticFixture) run(target, typ, unit string) {
	f.t.Helper()
	payload, _ := json.Marshal(map[string]string{"deployment": f.repo.Deployment, "unit": unit})
	if _, err := f.db.QueueOperationPayload(target, typ, string(payload)); err != nil {
		f.t.Fatal(err)
	}
	f.finish(target)
}

// Catches: a setting without an image change being invisible, a later commit
// that keeps it counting as its loss, one that reverts it counting as its
// delivery, and the setting itself leaving the control plane.
func TestChangeFollowsASettingThroughSuccessors(t *testing.T) {
	t.Parallel()
	f := newAutomaticFixture(t)
	beta := changeUnit{image: "a", level: "one"}
	f.accept("one", changeDoc(changeUnit{image: "a", level: "one"}, beta, ""))
	f.activateAll()
	f.healthy(store.HealthHealthy)
	f.accept("two", changeDoc(changeUnit{image: "a", level: "private-setting"}, beta, ""))
	f.expect("two", ChangeWaiting, "activation_pending")
	f.accept("kept", changeDoc(changeUnit{image: "b", level: "private-setting", extra: "x"}, beta, ""))
	f.expect("two", ChangeWaiting, "activation_pending")
	f.reconcile()
	f.expect("two", ChangeWaiting, "operation_running")
	f.finish("alder")
	f.expect("two", ChangeUnknown, "health_stale")
	f.healthy(store.HealthDegraded)
	f.expect("two", ChangeBlocked, "unhealthy")
	f.healthy(store.HealthHealthy)
	report, units := f.expect("two", ChangeLive, "healthy")
	if units["alpha"].LiveRevision != "kept" || units["beta"].Affected {
		t.Fatalf("wrong scope: %+v", units)
	}
	if body, _ := json.Marshal(report); strings.Contains(string(body), "private-setting") {
		t.Fatal("report carries a compared value")
	}

	f.accept("three", changeDoc(changeUnit{image: "b", level: "three", extra: "x"}, beta, ""))
	f.accept("reverted", changeDoc(changeUnit{image: "b", level: "private-setting", extra: "x"}, beta, ""))
	f.accept("later", changeDoc(changeUnit{image: "b", level: "private-setting", extra: "y"}, beta, ""))
	_, units = f.expect("three", ChangeSuperseded, "reverted")
	if units["alpha"].ReplacedBy != "reverted" {
		t.Fatalf("replaced by %q", units["alpha"].ReplacedBy)
	}
	// Leaving the setting alone delivers nothing that "later" did not ask for.
	f.expect("later", ChangeWaiting, "activation_pending")
}

// Catches: one environment waiting for the other to take a change that was
// never meant for it, and an old image passing for the requested one.
func TestChangeOfOneEnvironmentAndOfNone(t *testing.T) {
	t.Parallel()
	f := newAutomaticFixture(t)
	f.accept("one", changeDoc(changeUnit{image: "a"}, changeUnit{image: "a"}, ""))
	f.activateAll()
	production := changeDoc(changeUnit{image: "b"}, changeUnit{image: "a"}, "")
	f.accept("production", production)
	f.accept("ci-only", production)
	f.healthy(store.HealthHealthy)
	_, units := f.expect("production", ChangeWaiting, "activation_pending")
	if units["alpha"].LiveImages[0].Digest == units["alpha"].ExpectedImages[0].Digest {
		t.Fatal("old image reported as the expected one")
	}
	f.reconcile()
	f.finish("alder")
	f.healthy(store.HealthHealthy)
	_, units = f.expect("production", ChangeLive, "healthy")
	if units["beta"].Affected || units["beta"].LiveRevision != "one" {
		t.Fatalf("sibling: %+v", units["beta"])
	}
	f.expect("ci-only", ChangeNoRollout, "document_unchanged")
	f.accept("metadata", "x-note: text\n"+production)
	f.expect("metadata", ChangeNoRollout, "no_runtime_effect")

	report, _ := f.change(ChangeRequest{Revision: "production", Unit: "beta"})
	if report.Outcome != ChangeNoRollout || len(report.Destinations) != 1 {
		t.Fatalf("narrowed: %+v", report)
	}
	report, _ = f.change(ChangeRequest{Revision: "production", Target: "elsewhere"})
	if report.Outcome != ChangeUnknown {
		t.Fatalf("missing destination: %+v", report)
	}
}

// Catches: an unknown commit or an unaccepted one reported as delivered.
func TestChangeOutsideAcceptedState(t *testing.T) {
	t.Parallel()
	f := newAutomaticFixture(t)
	f.accept("one", changeDoc(changeUnit{image: "a"}, changeUnit{image: "a"}, ""))
	f.commit("pending", changeDoc(changeUnit{image: "b"}, changeUnit{image: "a"}, ""))
	f.expect("pending", ChangeWaiting, "acceptance_pending")
	if err := f.db.RecordRejection(f.repo.DeploymentID, "pending", "", "invalid"); err != nil {
		t.Fatal(err)
	}
	f.expect("pending", ChangeBlocked, "revision_rejected")
	for _, request := range []ChangeRequest{{Revision: "missing"}, {Revision: "one", Base: "pending"}} {
		request.Deployment = f.repo.Deployment
		if report, err := f.service.Change(context.Background(), request); err == nil {
			t.Fatalf("%+v answered %+v", request, report)
		}
	}
}

// Catches: the requested state "retired" passing for a finished retirement,
// and a cleanup after purge waiting for a live revision forever.
func TestChangeConfirmsRetirementFromLifecycle(t *testing.T) {
	t.Parallel()
	f := newAutomaticFixture(t)
	alpha := changeUnit{image: "a"}
	f.accept("one", changeDoc(alpha, changeUnit{image: "a"}, ""))
	f.activateAll()
	f.accept("raised", changeDoc(alpha, changeUnit{image: "b"}, ""))
	retired := changeDoc(alpha, changeUnit{image: "b", state: "retired"}, "")
	f.accept("retired", retired)
	f.expect("raised", ChangeSuperseded, "retired")
	f.expect("retired", ChangeWaiting, "retirement_pending")
	f.run("dogwood", "unit.retire", "beta")
	f.expect("retired", ChangeNoRollout, "retired")
	f.run("dogwood", "unit.purge", "beta")
	f.expect("retired", ChangeNoRollout, "purged")
	f.accept("cleanup", retired[:strings.Index(retired, "    beta:")])
	f.expect("retired", ChangeNoRollout, "purged")
	f.expect("cleanup", ChangeNoRollout, "no_runtime_effect")
}

// Catches: a change held by a freeze, or by an absent host, looking delivered
// or merely slow.
func TestChangeHeldByFreezeOrOfflineTarget(t *testing.T) {
	t.Parallel()
	f := newAutomaticFixture(t)
	beta, first := changeUnit{image: "a"}, strings.Repeat("1", 40)
	f.accept(first, changeDoc(changeUnit{image: "a"}, beta, ""))
	f.activateAll()
	f.accept("freeze", changeDoc(changeUnit{image: "a", freeze: first}, beta, ""))
	f.accept("held", changeDoc(changeUnit{image: "b", freeze: first}, beta, ""))
	f.healthy(store.HealthHealthy)
	f.expect("freeze", ChangeNoRollout, "no_runtime_effect")
	f.expect("held", ChangeBlocked, "frozen")
	f.accept("thaw", changeDoc(changeUnit{image: "b"}, beta, ""))
	f.expect("thaw", ChangeWaiting, "activation_pending")
	f.reconcile()
	f.finish("alder")
	f.healthy(store.HealthHealthy)
	f.expect("held", ChangeLive, "healthy")
	f.expect("thaw", ChangeLive, "healthy")

	if err := f.db.CreateTarget("offline", []string{"compose"}); err != nil {
		t.Fatal(err)
	}
	f.accept("gamma", changeDoc(changeUnit{image: "b"}, beta, "")+"    gamma:\n      target: offline\n      compose_env: {APP_IMAGE: \"git.example.com/nostreka/example/app@sha256:"+
		strings.Repeat("a", 64)+"\", LEVEL: \"\", EXTRA: \"\"}\n")
	f.expect("gamma", ChangeWaiting, "target_offline")
}

// Catches: a document this build can no longer read being guessed at.
func TestChangeAcrossUnreadableHistory(t *testing.T) {
	t.Parallel()
	f := newAutomaticFixture(t)
	beta := changeUnit{image: "a"}
	f.accept("one", changeDoc(changeUnit{image: "a", level: "one"}, beta, ""))
	f.activateAll()
	f.healthy(store.HealthHealthy)
	f.accept("setting", changeDoc(changeUnit{image: "a", level: "two"}, beta, ""))
	f.accept("image", changeDoc(changeUnit{image: "b", level: "two"}, beta, ""))
	f.docs["one"] = strings.Replace(f.docs["one"], "version: 1", "version: 1\n  removed_field: true", 1)
	f.expect("setting", ChangeUnknown, "history_unreadable")
	f.expect("image", ChangeWaiting, "activation_pending")
	f.accept("image", changeDoc(changeUnit{image: "a", level: "two"}, beta, ""))
	report, _ := f.change(ChangeRequest{Revision: "image", Base: "setting"})
	if report.Outcome != ChangeNoRollout {
		t.Fatalf("same document: %+v", report)
	}
	f.commit("level", changeDoc(changeUnit{image: "a", level: "three"}, beta, ""))
	f.accept("level", f.docs["level"])
	f.expect("level", ChangeUnknown, "live_revision_unreadable")
}

// Catches: a list edited again after the change being called either kept or lost.
func TestEffectOf(t *testing.T) {
	base := map[string]string{"image": "1", "ports": "[1]", "gone": "x"}
	want := map[string]string{"image": "2", "ports": "[1,2]"}
	for _, test := range []struct {
		now  map[string]string
		want string
	}{
		{map[string]string{"image": "2", "ports": "[1,2]", "other": "y"}, effectKept},
		{map[string]string{"image": "1", "ports": "[1,2]"}, effectReverted},
		{map[string]string{"image": "3", "ports": "[1]"}, effectReplaced},
		{map[string]string{"image": "2", "ports": "[1,2,3]"}, effectUnclear},
		{map[string]string{"image": "2", "ports": "[1,2]", "gone": "x"}, effectReverted},
	} {
		if got := effectOf(base, want, test.now); got != test.want {
			t.Errorf("%v = %s, want %s", test.now, got, test.want)
		}
	}
}

// Catches: installations sharing a host answering for each other, an absent
// computer hidden behind a present one, and a retired installation awaited.
func TestChangeOfInstallationsOnSharedHosts(t *testing.T) {
	t.Parallel()
	f := newAutomaticFixture(t)
	for _, target := range []string{"alder", "dogwood"} {
		if err := f.db.CreateExecutor(target, "jamie", store.KindUserLinux, "jamie", []string{store.CapabilityHostApplication}); err != nil {
			t.Fatal(err)
		}
	}
	if err := f.db.TouchExecutor("alder", "jamie", "ubuntu", "26.04", "amd64"); err != nil {
		t.Fatal(err)
	}
	if err := f.db.TouchExecutor("dogwood", "jamie", "ubuntu", "26.04", "amd64"); err != nil {
		t.Fatal(err)
	}
	product, err := f.db.BindRepository(store.Binding{Forge: "onedev", ProjectPath: "nostreka/example", ProjectID: 990,
		DefaultBranch: "main", TokenID: "p", TokenVerifier: "p", TokenAuthority: "test"})
	if err != nil {
		t.Fatal(err)
	}
	variant, err := apppackage.Variant("linux/amd64")
	if err != nil {
		t.Fatal(err)
	}
	publish := func(commit, family string) string {
		t.Helper()
		if _, _, err := f.db.PublishArtifact(product.ID, product.ProjectPath, commit, family, commit, variant, "sha256:"+family+commit, 1); err != nil {
			t.Fatal(err)
		}
		return commit
	}
	tool, app := publish(strings.Repeat("1", 40), "tool"), publish(strings.Repeat("2", 40), "desk")
	selected := func(target, name, family, commit string) {
		t.Helper()
		if _, err := f.db.ReconcileInstallations("", family, name, false); err != nil {
			t.Fatal(err)
		}
		step, err := f.db.ClaimNextExecutorStep(target, "jamie")
		if err != nil {
			t.Fatal(err)
		}
		result, _ := json.Marshal(store.SelectionResult{Selected: commit, SourceCommit: commit, Digest: "sha256:" + family + commit})
		if err := f.db.CompleteStepForExecutor(target, "jamie", step.OperationID, step.StepKey, store.StatusSucceeded, string(result)); err != nil {
			t.Fatal(err)
		}
	}
	installation := func(name, application, target, state string) string {
		return "    " + name + ": {application: " + application + ", target: " + target + ", executor: jamie, state: " + state + "}\n"
	}
	unit := changeUnit{image: "a"}
	f.accept("one", changeDoc(unit, unit, "  installations:\n"+installation("tool-alder", "tool", "alder", "active")))
	selected("alder", "tool-alder", "tool", tool)
	f.accept("two", changeDoc(unit, unit, "  installations:\n"+installation("tool-alder", "tool", "alder", "active")+
		installation("desk-alder", "desk", "alder", "active")+installation("tool-dogwood", "tool", "dogwood", "active")))
	selected("alder", "desk-alder", "desk", app)

	_, found := f.expect("two", ChangeWaiting, "installation_pending")
	if found["tool-alder"].Affected || found["desk-alder"].Outcome != ChangeLive || found["tool-dogwood"].Outcome != ChangeWaiting {
		t.Fatalf("installations: %+v", found)
	}
	report, found := f.change(ChangeRequest{Project: product.ProjectPath, SourceCommit: tool})
	if report.Outcome != ChangeWaiting || len(found) != 2 || found["tool-alder"].Outcome != ChangeLive {
		t.Fatalf("by source: %+v", report)
	}
	report, _ = f.change(ChangeRequest{Project: product.ProjectPath, SourceCommit: tool, Target: "alder"})
	if report.Outcome != ChangeLive {
		t.Fatalf("requested computer: %+v", report)
	}
	publish(strings.Repeat("3", 40), "tool")
	_, found = f.change(ChangeRequest{Project: product.ProjectPath, SourceCommit: tool})
	if found["tool-alder"].Outcome != ChangeLive || found["tool-dogwood"].Outcome != ChangeSuperseded {
		t.Fatalf("newer publication: %+v", found)
	}

	f.accept("three", changeDoc(unit, unit, "  installations:\n"+installation("tool-alder", "tool", "alder", "retired")+
		installation("desk-alder", "desk", "alder", "active")+installation("tool-dogwood", "tool", "dogwood", "active")))
	f.expect("three", ChangeNoRollout, "retired")
}

// executorStep finishes the next step of alder/jamie with the given result.
func (f *automaticFixture) executorStep(status string, result any) {
	f.t.Helper()
	step, err := f.db.ClaimNextExecutorStep("alder", "jamie")
	if err != nil {
		f.t.Fatal(err)
	}
	raw, _ := json.Marshal(result)
	if err := f.db.CompleteStepForExecutor("alder", "jamie", step.OperationID, step.StepKey, status, string(raw)); err != nil {
		f.t.Fatal(err)
	}
}

func (f *automaticFixture) deliverSSH(name, owner, principal, permissions string) {
	f.t.Helper()
	binding, err := f.db.EnsureSSHSubjectBinding("alder", "jamie", name, owner, "policy")
	if err != nil {
		f.t.Fatal(err)
	}
	if _, queued, err := f.db.QueueSSHCredentialOperation(binding, false, true); err != nil || !queued {
		f.t.Fatalf("queue %s: %v %v", name, queued, err)
	}
	moment := time.Now().UTC()
	f.executorStep(store.StatusSucceeded, store.SSHCredentialResult{Binding: name, PolicyDigest: "policy",
		KeyFingerprint: "SHA256:key", CAFingerprint: "SHA256:ca", Serial: "1", KeyID: "jamie@alder",
		Principal: principal, Permissions: permissions, MaterializedPath: "/bindings/" + name,
		ValidAfter: moment.Add(-time.Hour).Format(time.RFC3339), ValidBefore: moment.Add(20 * time.Hour).Format(time.RFC3339)})
}

// Catches: a new computer whose agent, access and standalone credential all
// arrived staying unknown forever, a missing one passing as delivered, and a
// retirement declared finished while the credentials are still on the computer.
func TestChangeFollowsAccessOfANewComputer(t *testing.T) {
	t.Parallel()
	f := newAutomaticFixture(t)
	if err := f.db.CreateExecutor("alder", "jamie", store.KindUserLinux, "jamie",
		[]string{store.CapabilityHostApplication, store.CapabilityAgentInstallation}); err != nil {
		t.Fatal(err)
	}
	if err := f.db.TouchExecutor("alder", "jamie", "ubuntu", "26.04", "amd64"); err != nil {
		t.Fatal(err)
	}
	product, err := f.db.BindRepository(store.Binding{Forge: "onedev", ProjectPath: "nostreka/example", ProjectID: 990,
		DefaultBranch: "main", TokenID: "p", TokenVerifier: "p", TokenAuthority: "test"})
	if err != nil {
		t.Fatal(err)
	}
	commit, family := strings.Repeat("1", 40), "agent-jamie-infra-operator"
	if _, _, err := f.db.PublishArtifact(product.ID, product.ProjectPath, commit, family, commit,
		agentinstall.VariantUserLinux, "sha256:agent", 1); err != nil {
		t.Fatal(err)
	}
	unit := changeUnit{image: "a"}
	computer := func(state, capabilities string) string {
		return changeDoc(unit, unit, "  credentials:\n    computer-use:\n      {binding: ssh-computer-use, owner: jamie, target: alder, executor: jamie, state: "+state+
			"}\n  installations:\n    agent:\n      {configuration: jamie-infra-operator, capabilities: ["+capabilities+
			"], bindings: [onedev, ssh-infra-admin], target: alder, executor: jamie, state: "+state+"}\n")
	}
	f.accept("one", changeDoc(unit, unit, ""))
	f.accept("added", computer("active", "infra-admin"))
	f.expect("added", ChangeWaiting, "installation_pending")
	if _, err := f.db.ReconcileInstallations("", family, "agent", false); err != nil {
		t.Fatal(err)
	}
	f.executorStep(store.StatusSucceeded, store.SelectionResult{Selected: commit, SourceCommit: commit, Digest: "sha256:agent",
		BindingDigest: agentinstall.BindingDigest()})
	f.expect("added", ChangeWaiting, "credential_pending")

	if err := f.db.CreateSubjectBinding(store.SubjectBinding{TargetID: "alder", ExecutorID: "jamie", Binding: "onedev",
		AuthorityPath: "path", TokenName: "token", Phase: "issuing"}); err != nil {
		t.Fatal(err)
	}
	if err := f.db.CompleteSubjectBindingIssue("alder", "jamie", "onedev", 5, 1); err != nil {
		t.Fatal(err)
	}
	oneDev := func(remove bool) {
		t.Helper()
		binding, err := f.db.SubjectBinding("alder", "jamie", "onedev")
		if err != nil {
			t.Fatal(err)
		}
		if _, queued, err := f.db.QueueSubjectBindingOperation(binding, remove, true); err != nil || !queued {
			t.Fatalf("queue onedev: %v %v", queued, err)
		}
	}
	oneDev(false)
	f.executorStep(store.StatusFailed, map[string]string{})
	_, found := f.expect("added", ChangeBlocked, "credential_failed")
	if found["agent"].Detail != "onedev" {
		t.Fatalf("agent: %+v", found["agent"])
	}
	oneDev(false)
	f.executorStep(store.StatusSucceeded, store.SubjectBindingResult{Binding: "onedev", Generation: 1})
	f.deliverSSH("ssh-infra-admin", "", "nostreka-infra-admin", "permit-port-forwarding,permit-pty")
	_, found = f.expect("added", ChangeWaiting, "credential_pending")
	if found["agent"].Outcome != ChangeLive || found["computer-use"].Outcome != ChangeWaiting {
		t.Fatalf("access: %+v", found)
	}
	f.deliverSSH("ssh-computer-use", "jamie", "nostreka-computer-use-jamie", "restricted")
	_, found = f.expect("added", ChangeLive, found["agent"].Reason)
	if found["computer-use"].Reason != "credential_delivered" {
		t.Fatalf("credential: %+v", found["computer-use"])
	}
	f.accept("capability", computer("active", "infra-admin, work"))
	f.expect("capability", ChangeUnknown, "access_not_tracked")

	secrets := store.InstallationSecretsStep{Deployment: f.repo.Deployment, Installation: "agent", Agent: true,
		Secrets: map[string]store.InstallationSecretRequest{"token": {Secret: "token", AuthorityPath: "path", Generation: 1}}}
	if _, queued, err := f.db.QueueInstallationSecretsOperation("alder", "jamie", secrets, false, true); err != nil || !queued {
		t.Fatalf("queue secrets: %v %v", queued, err)
	}
	f.executorStep(store.StatusSucceeded, store.InstallationSecretsResult{Generation: 1,
		Secrets: map[string]store.InstallationSecretState{"token": {Secret: "token", Generation: 1}}})

	f.accept("retired", computer("retired", "infra-admin, work"))
	f.expect("added", ChangeSuperseded, "retired")
	_, found = f.expect("retired", ChangeWaiting, "retirement_pending")
	if found["agent"].Detail != "onedev" || found["computer-use"].Outcome != ChangeWaiting {
		t.Fatalf("retirement: %+v", found)
	}
	if _, err := f.db.BeginSubjectBindingRetirement("alder", "jamie", "onedev"); err != nil {
		t.Fatal(err)
	}
	if err := f.db.MarkSubjectBindingRevoked("alder", "jamie", "onedev"); err != nil {
		t.Fatal(err)
	}
	oneDev(true)
	f.executorStep(store.StatusSucceeded, store.SubjectBindingResult{Binding: "onedev", Generation: 1, Removed: true})
	for _, name := range []string{"ssh-infra-admin", "ssh-computer-use"} {
		f.expect("retired", ChangeWaiting, "retirement_pending")
		binding, err := f.db.BeginSSHSubjectBindingRetirement("alder", "jamie", name)
		if err != nil {
			t.Fatal(err)
		}
		if _, queued, err := f.db.QueueSSHCredentialOperation(binding, true, true); err != nil || !queued {
			t.Fatalf("queue removal: %v %v", queued, err)
		}
		f.executorStep(store.StatusSucceeded, store.SSHCredentialResult{Binding: name, PolicyDigest: "policy", Removed: true})
	}
	_, found = f.expect("retired", ChangeWaiting, "retirement_pending")
	if found["computer-use"].Outcome != ChangeNoRollout {
		t.Fatalf("removed credential: %+v", found["computer-use"])
	}
	secrets.Secrets = nil
	if _, queued, err := f.db.QueueInstallationSecretsOperation("alder", "jamie", secrets, true, true); err != nil || !queued {
		t.Fatalf("queue secret removal: %v %v", queued, err)
	}
	f.executorStep(store.StatusSucceeded, store.InstallationSecretsResult{Removed: true})
	f.expect("retired", ChangeNoRollout, "retired")
}

// Catches: a report without a mapping blamed on, or confirmed by, a different
// build, and the environments of a shared package confused with each other.
func TestChangeOfReportedImage(t *testing.T) {
	t.Parallel()
	f := newAutomaticFixture(t)
	product, err := f.db.BindRepository(store.Binding{Forge: "onedev", ProjectPath: "nostreka/example", ProjectID: 990,
		DefaultBranch: "main", TokenID: "p", TokenVerifier: "p", TokenAuthority: "test"})
	if err != nil {
		t.Fatal(err)
	}
	commit := func(digit string) string { return strings.Repeat(digit, 40) }
	report := func(digit, name string) store.Artifact {
		t.Helper()
		artifact, _, err := f.db.RecordArtifact(product.ID, commit(digit), contract.RegistryHost()+"/nostreka/example/"+name,
			"sha256:"+strings.Repeat(digit, 64))
		if err != nil {
			t.Fatal(err)
		}
		return artifact
	}
	ask := func(digit string) (ChangeReport, map[string]ChangeDestination) {
		t.Helper()
		return f.change(ChangeRequest{Project: product.ProjectPath, SourceCommit: commit(digit)})
	}
	f.accept("one", changeDoc(changeUnit{image: "a"}, changeUnit{image: "b"}, ""))
	f.activateAll()
	f.healthy(store.HealthHealthy)
	report("a", "app")
	report("c", "app")
	report("d", "helper")
	got, found := ask("a")
	if got.Outcome != ChangeLive || found["alpha"].Outcome != ChangeLive || found["beta"].Affected {
		t.Fatalf("pinned build: %+v", got)
	}
	got, found = ask("c")
	if got.Outcome != ChangeBlocked || got.Reason != "mapping_missing" || !strings.Contains(found["alpha"].Detail, "nostreka/example/deployment") {
		t.Fatalf("unmapped build: %+v", got)
	}
	if got, _ = ask("d"); got.Outcome != ChangeUnknown || got.Reason != "mapping_missing" {
		t.Fatalf("publication nobody uses: %+v", got)
	}
	if got, _ = ask("e"); got.Outcome != ChangeUnknown || got.Reason != "not_reported" {
		t.Fatalf("missing report: %+v", got)
	}

	mapped := strings.Replace(f.document("a", ""), "  units:", "  releases:\n    app:\n      source_repository: nostreka/example\n"+
		"      promotion: manual\n      artifacts:\n        app: {service: app}\n  units:", 1)
	f.accept("mapped", mapped)
	if got, _ = ask("c"); got.Outcome != ChangeWaiting || got.Reason != "promotion_pending" {
		t.Fatalf("unfinished reconciliation: %+v", got)
	}
	artifact := report("c", "app")
	if _, err := f.db.SetArtifactPromotion(artifact.ID, f.repo.ID, "", "app", store.PromotionOpen, "", &store.PullRequestRef{ID: 7, Number: 3}); err != nil {
		t.Fatal(err)
	}
	got, found = ask("c")
	if got.Reason != "promotion_open" || found["alpha"].Promotion.PullRequest != 3 || found["alpha"].Promotion.Policy != "manual" {
		t.Fatalf("open promotion: %+v", got)
	}
	f.accept("promoted", strings.ReplaceAll(mapped, strings.Repeat("a", 64), strings.Repeat("c", 64)))
	if got, _ = ask("c"); got.Outcome != ChangeWaiting || got.Reason != "activation_pending" {
		t.Fatalf("accepted promotion: %+v", got)
	}
	for _, target := range []string{"alder", "dogwood"} {
		if err := f.db.TouchTarget(target, "linux", "", "amd64", "", "", providerfacts.Facts{}); err != nil {
			t.Fatal(err)
		}
		f.reconcile()
		f.finish(target)
	}
	f.healthy(store.HealthHealthy)
	if got, _ = ask("c"); got.Outcome != ChangeLive {
		t.Fatalf("delivered promotion: %+v", got)
	}
}

// Catches: one unit pinned by hand to a reported image hiding that the
// promotion of the same image to its sibling is still open.
func TestChangeOfImageWithAnUnfinishedPromotion(t *testing.T) {
	t.Parallel()
	f := newAutomaticFixture(t)
	product, err := f.db.BindRepository(store.Binding{Forge: "onedev", ProjectPath: "nostreka/example", ProjectID: 990,
		DefaultBranch: "main", TokenID: "p", TokenVerifier: "p", TokenAuthority: "test"})
	if err != nil {
		t.Fatal(err)
	}
	f.accept("one", changeDoc(changeUnit{image: "c"}, changeUnit{image: "a"}, ""))
	f.activateAll()
	f.healthy(store.HealthHealthy)
	commit := strings.Repeat("c", 40)
	artifact, _, err := f.db.RecordArtifact(product.ID, commit, contract.RegistryHost()+"/nostreka/example/app", "sha256:"+strings.Repeat("c", 64))
	if err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct{ state, outcome, sibling string }{
		{store.PromotionOpen, ChangeWaiting, "promotion_open"},
		{store.PromotionIncomplete, ChangeBlocked, "release_group_incomplete"},
		{store.PromotionDiscarded, ChangeLive, "other_version_pinned"},
	} {
		if _, err := f.db.SetArtifactPromotion(artifact.ID, f.repo.ID, "", "app", test.state, "", &store.PullRequestRef{ID: 7, Number: 3}); err != nil {
			t.Fatal(err)
		}
		report, found := f.change(ChangeRequest{Project: product.ProjectPath, SourceCommit: commit})
		if report.Outcome != test.outcome || found["alpha"].Outcome != ChangeLive || found["beta"].Reason != test.sibling {
			t.Errorf("%s: %+v", test.state, report)
		}
		want := test.outcome
		if want == ChangeLive {
			want = ChangeNoRollout
		}
		if report, _ = f.change(ChangeRequest{Project: product.ProjectPath, SourceCommit: commit, Unit: "beta"}); report.Outcome != want {
			t.Errorf("%s narrowed: %+v", test.state, report)
		}
	}
}

// Catches: a second service with its own pin of the same package, in the same
// unit, passing for the service the open promotion is for.
func TestChangeOfImagePromotedToOneOfTwoServices(t *testing.T) {
	t.Parallel()
	f := newAutomaticFixture(t)
	product, err := f.db.BindRepository(store.Binding{Forge: "onedev", ProjectPath: "nostreka/example", ProjectID: 990,
		DefaultBranch: "main", TokenID: "p", TokenVerifier: "p", TokenAuthority: "test"})
	if err != nil {
		t.Fatal(err)
	}
	image := func(digit string) string {
		return contract.RegistryHost() + "/nostreka/example/app@sha256:" + strings.Repeat(digit, 64)
	}
	document := func(app string) string {
		return strings.NewReplacer("x-wepwawet:", "  worker:\n    image: "+image("c")+"\nx-wepwawet:",
			"  units:", "  releases:\n    app:\n      source_repository: nostreka/example\n"+
				"      promotion: manual\n      artifacts:\n        app: {service: app}\n  units:").Replace(f.document(app, ""))
	}
	for _, target := range []string{"alder", "dogwood"} {
		if err := f.db.TouchTarget(target, "linux", "", "amd64", "", "", providerfacts.Facts{ServiceRevisions: true}); err != nil {
			t.Fatal(err)
		}
	}
	f.accept("one", document("a"))
	f.activateAll()
	f.healthy(store.HealthHealthy)
	commit := strings.Repeat("c", 40)
	artifact, _, err := f.db.RecordArtifact(product.ID, commit, contract.RegistryHost()+"/nostreka/example/app", "sha256:"+strings.Repeat("c", 64))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.db.SetArtifactPromotion(artifact.ID, f.repo.ID, "", "app", store.PromotionOpen, "", &store.PullRequestRef{ID: 7, Number: 3}); err != nil {
		t.Fatal(err)
	}
	expect := func(outcome, reason string) {
		t.Helper()
		for _, unit := range []string{"", "alpha"} {
			report, _ := f.change(ChangeRequest{Project: product.ProjectPath, SourceCommit: commit, Unit: unit})
			if report.Outcome != outcome || report.Reason != reason {
				t.Fatalf("unit %q = %s/%s, want %s/%s", unit, report.Outcome, report.Reason, outcome, reason)
			}
		}
	}
	expect(ChangeWaiting, "promotion_open")
	f.accept("two", document("c"))
	expect(ChangeWaiting, "activation_pending")
	f.activateAll()
	f.healthy(store.HealthHealthy)
	expect(ChangeLive, "healthy")
}

// Catches: a promotion for one unit reported as also waiting in another unit
// that runs the same package.
func TestChangeOfImagePromotedToOneUnit(t *testing.T) {
	t.Parallel()
	f := newAutomaticFixture(t)
	product, err := f.db.BindRepository(store.Binding{Forge: "onedev", ProjectPath: "nostreka/example", ProjectID: 990,
		DefaultBranch: "main", TokenID: "p", TokenVerifier: "p", TokenAuthority: "test"})
	if err != nil {
		t.Fatal(err)
	}
	for _, target := range []string{"alder", "dogwood"} {
		if err := f.db.TouchTarget(target, "linux", "", "amd64", "", "", providerfacts.Facts{ServiceRevisions: true}); err != nil {
			t.Fatal(err)
		}
	}
	const mapping = "  releases:\n    app:\n      source_repository: nostreka/example\n      promotion: manual\n" +
		"      artifacts:\n        app: {service: app, unit: alpha, input: APP_IMAGE}\n"
	f.accept("one", changeDoc(changeUnit{image: "a"}, changeUnit{image: "b"}, mapping))
	f.activateAll()
	f.healthy(store.HealthHealthy)
	commit := strings.Repeat("c", 40)
	artifact, _, err := f.db.RecordArtifact(product.ID, commit, contract.RegistryHost()+"/nostreka/example/app", "sha256:"+strings.Repeat("c", 64))
	if err != nil {
		t.Fatal(err)
	}
	expect := func(outcome, reason string) {
		t.Helper()
		report, found := f.change(ChangeRequest{Project: product.ProjectPath, SourceCommit: commit})
		if report.Outcome != outcome || found["alpha"].Reason != reason || found["alpha"].Promotion.Unit != "alpha" ||
			!found["alpha"].Affected || found["beta"].Affected || found["beta"].Outcome != ChangeNoRollout {
			t.Fatalf("want %s/%s: %+v", outcome, reason, report)
		}
	}
	expect(ChangeWaiting, "promotion_pending")
	for _, test := range []struct{ state, outcome, reason string }{
		{store.PromotionOpen, ChangeWaiting, "promotion_open"},
		{store.PromotionDiscarded, ChangeBlocked, "promotion_discarded"},
	} {
		if _, err := f.db.SetArtifactPromotion(artifact.ID, f.repo.ID, "alpha", "app", test.state, "", &store.PullRequestRef{ID: 7, Number: 3}); err != nil {
			t.Fatal(err)
		}
		expect(test.outcome, test.reason)
	}
	// Beta pinned to the same image by hand delivers nothing for alpha.
	f.accept("beta", changeDoc(changeUnit{image: "a"}, changeUnit{image: "c"}, mapping))
	f.activateAll()
	f.healthy(store.HealthHealthy)
	expect(ChangeBlocked, "promotion_discarded")
	if report, _ := f.change(ChangeRequest{Project: product.ProjectPath, SourceCommit: commit}); report.Reason != "promotion_discarded" {
		t.Fatalf("report reason = %s", report.Reason)
	}
	f.accept("two", changeDoc(changeUnit{image: "c"}, changeUnit{image: "b"}, mapping))
	f.activateAll()
	f.healthy(store.HealthHealthy)
	expect(ChangeLive, "healthy")
}

// Catches: a deployment of credentials alone reporting "nothing to run" when
// the change could not be compared at all.
func TestChangeOfCredentialsAcrossUnreadableHistory(t *testing.T) {
	t.Parallel()
	f := newAutomaticFixture(t)
	if err := f.db.CreateExecutor("alder", "jamie", store.KindUserLinux, "jamie", []string{store.CapabilityHostApplication}); err != nil {
		t.Fatal(err)
	}
	if err := f.db.TouchExecutor("alder", "jamie", "ubuntu", "26.04", "amd64"); err != nil {
		t.Fatal(err)
	}
	empty := "services: {}\nx-wepwawet:\n  version: 1\n  deployment: nostreka-example\n"
	added := empty + "  credentials:\n    computer-use: {binding: ssh-computer-use, owner: jamie, target: alder, executor: jamie}\n"
	f.commit("one", empty)
	f.accept("two", added)
	f.accept("same", added)
	f.expect("two", ChangeWaiting, "credential_pending")
	f.docs["one"] = strings.Replace(empty, "version: 1", "version: 1\n  removed_field: true", 1)
	f.expect("two", ChangeUnknown, "history_unreadable")
	f.docs["two"], f.docs["same"] = f.docs["one"], f.docs["one"]
	f.expect("same", ChangeNoRollout, "document_unchanged")
}
