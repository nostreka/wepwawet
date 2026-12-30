package cli_test

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/nostreka/wepwawet/internal/authority"
	"github.com/nostreka/wepwawet/internal/cli"
	"github.com/nostreka/wepwawet/internal/contract"
	"github.com/nostreka/wepwawet/internal/forge"
	"github.com/nostreka/wepwawet/internal/store"
	"github.com/nostreka/wepwawet/internal/target"
	"github.com/nostreka/wepwawet/internal/token"

	_ "modernc.org/sqlite"
)

// Catches: deleting an attached deployment project stranding a live stateful
// unit forever because ordinary retirement needs the missing document and
// ordinary purge refuses to release retained target ownership.
func TestAbandonedStatefulUnitCanRetireAndPurgeWhileKeepingVolumes(t *testing.T) {
	fake := newFakeForge()
	fake.childExists = true
	env := setupDeploymentCreate(t, fake)
	database := openTestStore(t, env.database)
	issued, err := token.New()
	if err != nil {
		t.Fatal(err)
	}
	repository := bindDeployment(t, database, "jamie-site", "jamie/site/deployment",
		childProjectID, issued)
	if err := database.CreateTarget("alder", []string{"compose", "caddy", "public-ingress"}); err != nil {
		t.Fatal(err)
	}
	unit := store.Unit{Name: "production", Target: "alder", State: store.UnitActive, Stateless: false}
	if _, _, err := database.AcceptRevision(store.RevisionInput{
		DeploymentID: repository.DeploymentID,
		CommitSHA:    strings.Repeat("a", 40),
		DocumentSHA:  "doc",
		Detail:       `{}`,
		Units:        []store.Unit{unit},
	}, nil); err != nil {
		t.Fatal(err)
	}
	bundle, err := json.Marshal(target.Bundle{
		Deployment: "jamie-site", Unit: "production", Target: "alder",
		DesiredSHA: strings.Repeat("a", 40),
		Routes:     []target.Route{{Host: "example.invalid", Aliases: []string{"www.example.invalid"}}},
	})
	if err != nil {
		t.Fatal(err)
	}
	activation, err := database.QueueOperationPayload("alder", target.OpActivate, string(bundle))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := database.ClaimNextStep("alder"); err != nil {
		t.Fatal(err)
	}
	if err := database.CompleteStepForTarget("alder", activation.ID, "execute", store.StatusSucceeded, `{}`); err != nil {
		t.Fatal(err)
	}
	var stdout, stderr bytes.Buffer
	identity := "jamie-site/production"
	if code := cli.Run([]string{"unit", "retire", "--deployment", "jamie-site", "--unit", "production",
		"--abandon", "--confirm", identity}, &stdout, &stderr); code == 0 ||
		!strings.Contains(stderr.String(), "still exists") {
		t.Fatalf("abandonment accepted an existing forge project: code=%d stdout=%q stderr=%q",
			code, stdout.String(), stderr.String())
	}
	fake.missingPaths["jamie/site/deployment"] = true
	fake.deletedProjectIDs[childProjectID] = true

	stdout.Reset()
	stderr.Reset()
	if code := cli.Run([]string{"unit", "retire", "--deployment", "jamie-site", "--unit", "production",
		"--abandon", "--confirm", identity}, &stdout, &stderr); code != 0 {
		t.Fatalf("abandoned retire exited %d: %s", code, stderr.String())
	}
	retire, err := database.ClaimNextStep("alder")
	if err != nil {
		t.Fatal(err)
	}
	var cleanup target.Lifecycle
	if err := json.Unmarshal([]byte(retire.Payload), &cleanup); err != nil {
		t.Fatal(err)
	}
	if !cleanup.Abandon || !slices.Equal(cleanup.RouteHosts, []string{"example.invalid", "www.example.invalid"}) {
		t.Fatalf("abandoned cleanup payload = %+v", cleanup)
	}
	if err := database.CompleteStepForTarget("alder", retire.OperationID, "execute", store.StatusSucceeded, `{}`); err != nil {
		t.Fatal(err)
	}
	placed, _, err := database.UnitPlacement("jamie-site", "production")
	if err != nil || placed.State != store.UnitRetired || !placed.RetiredAt.Valid {
		t.Fatalf("unit after abandoned retirement = %+v, %v", placed, err)
	}
	stdout.Reset()
	stderr.Reset()
	if code := cli.Run([]string{"unit", "retire", "--deployment", "jamie-site", "--unit", "production",
		"--abandon", "--confirm", identity}, &stdout, &stderr); code != 0 ||
		!strings.Contains(stdout.String(), "replayed=true") {
		t.Fatalf("abandoned retirement replay: code=%d stdout=%q stderr=%q", code, stdout.String(), stderr.String())
	}

	stdout.Reset()
	stderr.Reset()
	if code := cli.Run([]string{"unit", "purge", "--deployment", "jamie-site", "--unit", "production",
		"--retain-volumes", "--confirm", identity}, &stdout, &stderr); code != 0 {
		t.Fatalf("retained-volume purge exited %d: %s", code, stderr.String())
	}
	if !strings.Contains(stdout.String(), "data=volumes-retained") {
		t.Fatalf("purge did not report retained volumes: %q", stdout.String())
	}
	purge, err := database.ClaimNextStep("alder")
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal([]byte(purge.Payload), &cleanup); err != nil {
		t.Fatal(err)
	}
	if !cleanup.RetainVolumes {
		t.Fatalf("purge payload did not retain volumes: %+v", cleanup)
	}
	if err := database.CompleteStepForTarget("alder", purge.OperationID, "execute", store.StatusSucceeded, `{}`); err != nil {
		t.Fatal(err)
	}
	placed, _, err = database.UnitPlacement("jamie-site", "production")
	if err != nil || !placed.PurgedAt.Valid {
		t.Fatalf("unit after retained-volume purge = %+v, %v", placed, err)
	}
	stdout.Reset()
	stderr.Reset()
	if code := cli.Run([]string{"deployment", "detach", "--project", "jamie/site/deployment"},
		&stdout, &stderr); code != 0 {
		t.Fatalf("detach after cleanup exited %d: %s", code, stderr.String())
	}
}

// Catches: deleting a host-application deployment project leaving its user
// service running because abandonment checks Compose or queues the system lane.
func TestAbandonedHostApplicationRetiresOnUserExecutor(t *testing.T) {
	fake := newFakeForge()
	fake.childExists = true
	env := setupDeploymentCreate(t, fake)
	database := openTestStore(t, env.database)
	issued, err := token.New()
	if err != nil {
		t.Fatal(err)
	}
	repository := bindDeployment(t, database, "jamie-site", "jamie/site/deployment",
		childProjectID, issued)
	if err := database.CreateTarget("hickory", []string{"caddy"}); err != nil {
		t.Fatal(err)
	}
	if err := database.CreateExecutor("hickory", "jamie", store.KindUserLinux, "jamie",
		[]string{store.CapabilityHostApplication}); err != nil {
		t.Fatal(err)
	}
	const digest = "sha256:0000000000000000000000000000000000000000000000000000000000000000"
	if _, _, err := database.ImportArtifact("toolbox", "1.0.0", "linux-amd64", digest, 1,
		"test", "https://example.invalid/toolbox", "test", digest); err != nil {
		t.Fatal(err)
	}
	const desiredSHA = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	unit := store.Unit{
		Name: "toolbox", Target: "hickory", Executor: "jamie", Runtime: "host-application",
		HostApplication: "toolbox", HostFamily: "toolbox", HostVersion: "1.0.0",
		HostVariant: "linux-amd64", HostDigest: digest, HostPort: 13001, State: store.UnitActive,
		Stateless: true,
	}
	if _, _, err := database.AcceptRevision(store.RevisionInput{
		DeploymentID: repository.DeploymentID,
		CommitSHA:    desiredSHA,
		DocumentSHA:  "doc",
		Detail:       `{}`,
		Units:        []store.Unit{unit},
	}, nil); err != nil {
		t.Fatal(err)
	}
	bundle, err := json.Marshal(target.Bundle{
		Deployment: "jamie-site", Unit: "toolbox", Target: "hickory", DesiredSHA: desiredSHA,
		Services: []target.Service{{Name: "toolbox", Healthcheck: true,
			Endpoints: []target.Endpoint{{Name: "web", Protocol: contract.ProtocolHTTP, ContainerPort: 13001}}}},
		Routes: []target.Route{{Service: "toolbox", Endpoint: "web", Host: "toolbox.example.net",
			Aliases: []string{"*.toolbox.example.net"}, Exposure: contract.ExposurePrivate, TLS: contract.TLSPublic}},
		HostApplication: &target.HostApplication{Name: "toolbox", Executor: "jamie",
			Artifact:    contract.HostArtifact{Family: "toolbox", Version: "1.0.0", Variant: "linux-amd64", Digest: digest},
			Healthcheck: contract.HostHealthcheck{Endpoint: "web", Path: "/healthz"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	activation, err := database.QueueExecutorOperation("hickory", "jamie",
		store.OpHostApplicationActivate, string(bundle))
	if err != nil {
		t.Fatal(err)
	}
	executorStep, err := database.ClaimNextExecutorStep("hickory", "jamie")
	if err != nil {
		t.Fatal(err)
	}
	if err := database.CompleteStepForExecutor("hickory", "jamie", activation.ID,
		executorStep.StepKey, store.StatusSucceeded, `{}`); err != nil {
		t.Fatal(err)
	}
	handoff, err := database.EnsureHandoffOperation(activation.ID, "hickory",
		target.OpHostRouteActivate, string(bundle))
	if err != nil {
		t.Fatal(err)
	}
	systemStep, err := database.ClaimNextStep("hickory")
	if err != nil {
		t.Fatal(err)
	}
	if err := database.CompleteStepForTarget("hickory", handoff.ID, systemStep.StepKey,
		store.StatusSucceeded, `{}`); err != nil {
		t.Fatal(err)
	}

	fake.missingPaths["jamie/site/deployment"] = true
	fake.deletedProjectIDs[childProjectID] = true
	var stdout, stderr bytes.Buffer
	identity := "jamie-site/toolbox"
	if code := cli.Run([]string{"unit", "retire", "--deployment", "jamie-site", "--unit", "toolbox",
		"--abandon", "--confirm", identity}, &stdout, &stderr); code != 0 {
		t.Fatalf("abandoned host-application retire exited %d: %s", code, stderr.String())
	}
	retire, err := database.ClaimNextExecutorStep("hickory", "jamie")
	if err != nil {
		t.Fatal(err)
	}
	if retire.Type != store.OpHostApplicationRetire {
		t.Fatalf("abandoned host-application operation type = %q", retire.Type)
	}
	var cleanup target.Lifecycle
	if err := json.Unmarshal([]byte(retire.Payload), &cleanup); err != nil {
		t.Fatal(err)
	}
	if cleanup.Executor != "jamie" || !cleanup.Abandon ||
		!slices.Equal(cleanup.RouteHosts, []string{"toolbox.example.net", "*.toolbox.example.net"}) {
		t.Fatalf("abandoned host-application cleanup payload = %+v", cleanup)
	}
}

// Catches: deployment create reaching outside the child it owns — resolving,
// writing files into, or setting a job secret on the product project — and the
// created child not being the initialized, bound repository the contract wants,
// including writing through the inherited product rule or leaving the child
// without strict preflight after the initial writes.
func TestDeploymentCreateOnlyMutatesTheChildProject(t *testing.T) {
	fake := newFakeForge()
	env := setupDeploymentCreate(t, fake)

	var stdout, stderr bytes.Buffer
	code := cli.Run([]string{"deployment", "create", "--product", "jamie/site"}, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("deployment create exited %d: %s", code, stderr.String())
	}

	// The product project is read to resolve the parent and never mutated;
	// every mutation lands on the child, or creates it.
	for _, call := range fake.calls() {
		if call.method == http.MethodGet {
			continue
		}
		if call.path == "/~api/projects" {
			continue
		}
		if !strings.Contains(call.path, fmt.Sprintf("/%d/", childProjectID)) {
			t.Fatalf("deployment create mutated something other than the child project: %s %s",
				call.method, call.path)
		}
	}
	if fake.created != 1 {
		t.Fatalf("expected exactly one created project, got %d", fake.created)
	}
	if fake.parentOfChild != parentProjectID {
		t.Fatalf("child created under project %d, want the product project %d",
			fake.parentOfChild, parentProjectID)
	}

	document := fake.files["deployment.yaml"]
	if !strings.Contains(document, "deployment: jamie-site") ||
		!strings.Contains(document, "version: 1") {
		t.Fatalf("placeholder deployment.yaml does not claim the deployment identity: %q", document)
	}
	if _, err := contract.Validate(context.Background(), []byte(document), "jamie-site"); err != nil {
		t.Fatalf("placeholder deployment.yaml is not valid desired state: %v", err)
	}
	buildspec := fake.files[".onedev-buildspec.yml"]
	if len(fake.rules) != 1 || fake.rules[0]["requireStrictBuilds"] != true ||
		fmt.Sprint(fake.rules[0]["jobNames"]) != "[preflight-revision]" ||
		!strings.Contains(fmt.Sprint(fake.rules[0]["fileProtections"]), "ci-policy") ||
		!strings.Contains(buildspec, "- name: ci-policy") {
		t.Fatalf("deployment CI protection missing after bootstrap: %v", fake.rules)
	}
	if !strings.Contains(buildspec, "@secret:wepwawet-token@") ||
		!strings.Contains(buildspec, "@commit_hash@") ||
		!strings.Contains(buildspec, "/api/v1/revisions/preflight") ||
		!strings.Contains(buildspec, "type: PullRequestUpdateTrigger") ||
		!strings.Contains(buildspec, "branches: main") {
		t.Fatalf("buildspec does not preflight the exact pull-request commit: %q", buildspec)
	}
	if fake.defaultBranch != "main" {
		t.Fatalf("default branch is %q, want main", fake.defaultBranch)
	}
	if secret, ok := fake.secret("wepwawet-token"); !ok {
		t.Fatalf("the child holds job secrets %v, want wepwawet-token", fake.secretNames())
	} else if secret.authorization != `on branch "**"` {
		t.Fatalf("the child token is authorized %q, want same-project pull requests", secret.authorization)
	}
	// A deployment child submits revisions and publishes nothing, so binding it
	// provisions no publishing identity at all.
	if fake.createdTokens != 0 {
		t.Fatalf("binding the deployment child created %d publishing identities", fake.createdTokens)
	}

	repository, err := openTestStore(t, env.database).RepositoryByDeployment("jamie-site")
	if err != nil {
		t.Fatalf("deployment create did not bind the deployment: %v", err)
	}
	if repository.ProjectPath != "jamie/site/deployment" || repository.ProjectID != childProjectID {
		t.Fatalf("bound %s (%d), want jamie/site/deployment (%d)",
			repository.ProjectPath, repository.ProjectID, childProjectID)
	}
}

// Catches: a rerun after an interrupted create silently adopting or
// overwriting the existing child project, or binding a deployment whose
// repository it never initialized.
func TestDeploymentCreateRefusesAnExistingChild(t *testing.T) {
	fake := newFakeForge()
	fake.childExists = true
	env := setupDeploymentCreate(t, fake)

	var stdout, stderr bytes.Buffer
	if code := cli.Run([]string{"deployment", "create", "--product", "jamie/site"},
		&stdout, &stderr); code == 0 {
		t.Fatalf("deployment create adopted an existing child project: %s", stdout.String())
	}
	if !strings.Contains(stderr.String(), "jamie/site/deployment already exists") {
		t.Fatalf("the failure does not name the existing project: %q", stderr.String())
	}
	for _, call := range fake.calls() {
		if call.method != http.MethodGet {
			t.Fatalf("a refused create still mutated the forge: %s %s", call.method, call.path)
		}
	}
	if _, err := openTestStore(t, env.database).RepositoryByDeployment("jamie-site"); err == nil {
		t.Fatal("a refused create still bound the deployment")
	}
}

// Catches: a OneDev rename leaving path-derived repository capabilities and the
// existing job secret's branch authorization pinned to stale forge metadata.
func TestRepositoryBindRefreshesAnExistingProject(t *testing.T) {
	fake := newFakeForge()
	fake.reportedBranch = "trunk"
	env := setupDeploymentCreate(t, fake)

	var stdout, stderr bytes.Buffer
	if code := cli.Run([]string{"repository", "bind", "--project", "jamie/site-renamed"},
		&stdout, &stderr); code != 0 {
		t.Fatalf("repository refresh exited %d: %s", code, stderr.String())
	}
	repository, err := openTestStore(t, env.database).RepositoryByProject("onedev", parentProjectID)
	if err != nil {
		t.Fatal(err)
	}
	if repository.ProjectPath != "jamie/site-renamed" || repository.DefaultBranch != "trunk" {
		t.Fatalf("refreshed repository is %+v", repository)
	}
	if secret, ok := fake.secret("wepwawet-token"); !ok || secret.authorization != `on branch "trunk"` {
		t.Fatalf("wepwawet-token is authorized %q (present=%t)", secret.authorization, ok)
	}
	if !strings.Contains(stdout.String(), "refreshed repository=jamie/site-renamed") {
		t.Fatalf("refresh output is %q", stdout.String())
	}
}

// Catches: repository-token rotation failing to materialize the new value,
// retaining the old authority generation, leaking either value, or minting a
// third value when its durable rotation id is replayed.
func TestRepositoryTokenRotationIsDurableAndValueFree(t *testing.T) {
	fake := newFakeForge()
	env := setupDeploymentCreate(t, fake)
	path := authority.RepositoryPath("onedev", parentProjectID)
	before, ok := env.vault.entry(path)
	if !ok {
		t.Fatal("repository token is absent before rotation")
	}
	oldValue := before.data["token"]

	var first, stderr bytes.Buffer
	if code := cli.Run([]string{"repository", "rotate-token", "--project", "jamie/site",
		"--overlap", "1ms"}, &first, &stderr); code != 0 {
		t.Fatalf("rotate-token exited %d: %s", code, stderr.String())
	}
	secret, ok := fake.secret(forge.JobSecretName)
	if !ok || secret.value == "" || secret.value == oldValue {
		t.Fatalf("rotation did not materialize a distinct job secret: present=%t", ok)
	}
	newValue := secret.value
	if strings.Contains(first.String(), oldValue) || strings.Contains(first.String(), newValue) ||
		strings.Contains(stderr.String(), oldValue) || strings.Contains(stderr.String(), newValue) {
		t.Fatal("rotation output exposed a bearer value")
	}
	after, ok := env.vault.entry(path)
	if !ok || after.version != 2 {
		t.Fatalf("authority generation after rotation = %+v (present=%t)", after, ok)
	}
	if !slices.Equal(env.vault.destroyedVersions(path), []int{1}) {
		t.Fatalf("destroyed authority versions = %v", env.vault.destroyedVersions(path))
	}

	rotationID := reportField(first.String(), "rotation")
	if rotationID == "" {
		t.Fatalf("rotation output has no durable id: %q", first.String())
	}
	var replay bytes.Buffer
	stderr.Reset()
	if code := cli.Run([]string{"repository", "rotate-token", "--rotation", rotationID},
		&replay, &stderr); code != 0 {
		t.Fatalf("rotate-token replay exited %d: %s", code, stderr.String())
	}
	firstLines := strings.Split(strings.TrimSpace(first.String()), "\n")
	if replay.String() != firstLines[len(firstLines)-1]+"\n" {
		t.Fatalf("replay result differs from the stored terminal result:\nfirst:  %s\nreplay: %s",
			first.String(), replay.String())
	}
	final, _ := env.vault.entry(path)
	if final.version != 2 {
		t.Fatalf("replay minted authority generation %d", final.version)
	}
	replayedSecret, _ := fake.secret(forge.JobSecretName)
	if replayedSecret.value != newValue {
		t.Fatal("replay changed the job secret")
	}
}

// Catches: resuming an overdue repository-token handoff issuing another bearer,
// failing to promote the recorded replacement, or leaving the superseded
// authority generation readable after the original operator process died.
func TestRepositoryTokenRotationResumeConvergesAnOverdueHandoff(t *testing.T) {
	fake := newFakeForge()
	env := setupDeploymentCreate(t, fake)
	database := openTestStore(t, env.database)
	repository, err := database.RepositoryByProject("onedev", parentProjectID)
	if err != nil {
		t.Fatal(err)
	}
	oldEntry, ok := env.vault.entry(repository.TokenAuthority)
	if !ok {
		t.Fatal("repository token authority record is absent")
	}
	oldValue := oldEntry.data["token"]
	oldToken, err := token.FromValue(oldValue)
	if err != nil {
		t.Fatal(err)
	}
	newToken, err := token.New()
	if err != nil {
		t.Fatal(err)
	}
	const rotationID = "rr-interrupted"
	env.vault.mu.Lock()
	env.vault.data[repository.TokenAuthority] = kvEntry{version: 2, data: map[string]string{
		"rotation_id": rotationID, "previous_token_id": oldToken.ID,
		"token_id": newToken.ID, "token": newToken.Value, "overlap": "1ms",
	}}
	env.vault.mu.Unlock()
	rotation, err := database.BeginRepositoryTokenRotation(store.RepositoryTokenRotation{
		ID: rotationID, RepositoryID: repository.ID,
		PreviousTokenID: oldToken.ID, PreviousTokenVerifier: oldToken.Verifier,
		PreviousAuthorityVersion: 1, TokenID: newToken.ID,
		TokenVerifier: newToken.Verifier, AuthorityVersion: 2,
		OverlapDuration: time.Millisecond,
	})
	if err != nil {
		t.Fatal(err)
	}
	rotation, err = database.StartRepositoryTokenOverlap(rotation.ID)
	if err != nil {
		t.Fatal(err)
	}
	deadline, err := time.Parse(time.RFC3339Nano, rotation.OverlapUntil)
	if err != nil {
		t.Fatal(err)
	}
	if delay := time.Until(deadline); delay > 0 {
		time.Sleep(delay + time.Millisecond)
	}

	var stdout, stderr bytes.Buffer
	if code := cli.Run([]string{"repository", "rotate-token", "--rotation", rotationID},
		&stdout, &stderr); code != 0 {
		t.Fatalf("resume exited %d: %s", code, stderr.String())
	}
	finished, err := database.RepositoryTokenRotationByID(rotationID)
	if err != nil {
		t.Fatal(err)
	}
	if finished.RevokedAt == "" || finished.CompletedAt == "" {
		t.Fatalf("resumed rotation is not terminal: %+v", finished)
	}
	promoted, err := database.RepositoryByID(repository.ID)
	if err != nil {
		t.Fatal(err)
	}
	if promoted.TokenID != newToken.ID || promoted.TokenVerifier != newToken.Verifier {
		t.Fatalf("repository still authenticates the prior token: %+v", promoted)
	}
	if !slices.Equal(env.vault.destroyedVersions(repository.TokenAuthority), []int{1}) {
		t.Fatalf("destroyed authority versions = %v", env.vault.destroyedVersions(repository.TokenAuthority))
	}
	secret, ok := fake.secret(forge.JobSecretName)
	if !ok || secret.value != newToken.Value {
		t.Fatalf("job secret did not converge to the planned bearer: %+v (present=%t)", secret, ok)
	}
	if strings.Contains(stdout.String(), oldValue) || strings.Contains(stdout.String(), newToken.Value) ||
		strings.Contains(stderr.String(), oldValue) || strings.Contains(stderr.String(), newToken.Value) {
		t.Fatal("resume output exposed a bearer value")
	}

	stdout.Reset()
	if code := cli.Run([]string{"repository", "rotate-token", "--rotation", rotationID},
		&stdout, &stderr); code != 0 {
		t.Fatalf("second resume exited %d: %s", code, stderr.String())
	}
	if !slices.Equal(env.vault.destroyedVersions(repository.TokenAuthority), []int{1}) {
		t.Fatalf("idempotent replay repeated authority cleanup: %v",
			env.vault.destroyedVersions(repository.TokenAuthority))
	}
}

// Catches: retrying a global-secret rotation after OpenBao committed the write
// but lost its response either producing an opaque CAS conflict, advancing to a
// duplicate generation, or persisting/reporting the supplied value.
func TestGlobalSecretRotationRepairsAnAmbiguousAuthorityWrite(t *testing.T) {
	fake := newFakeForge()
	env := setupDeploymentCreate(t, fake)
	path := authority.GlobalSecretPath(contract.RegistryPullID)
	env.vault.seed(path, map[string]string{"password": "reader:prior-registry-secret"})
	database := openTestStore(t, env.database)
	if err := database.RecordPlatformSecret(contract.RegistryPullID, 1); err != nil {
		t.Fatal(err)
	}

	const value = "reader:rotated-registry-secret"
	inputPath := filepath.Join(t.TempDir(), "registry-login")
	if err := os.WriteFile(inputPath, []byte(value+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	input, err := os.Open(inputPath)
	if err != nil {
		t.Fatal(err)
	}
	defer input.Close()
	priorStdin := os.Stdin
	os.Stdin = input
	defer func() { os.Stdin = priorStdin }()

	env.vault.commitThenFailWrite = true
	var stdout, stderr bytes.Buffer
	args := []string{"secret", "rotate", "--global", contract.RegistryPullID}
	if code := cli.Run(args, &stdout, &stderr); code == 0 {
		t.Fatalf("ambiguous first write reported success: %s", stdout.String())
	}
	entry, ok := env.vault.entry(path)
	if !ok || entry.version != 2 || entry.data["password"] != value {
		t.Fatalf("ambiguous write left authority at %+v (present=%t)", entry, ok)
	}
	platform, err := database.PlatformSecretOf(contract.RegistryPullID)
	if err != nil || platform.AuthorityVersion != 1 {
		t.Fatalf("failed first run changed the catalog to %+v (%v)", platform, err)
	}
	if _, err := input.Seek(0, 0); err != nil {
		t.Fatal(err)
	}
	stdout.Reset()
	stderr.Reset()
	if code := cli.Run(args, &stdout, &stderr); code != 0 {
		t.Fatalf("retry exited %d: %s", code, stderr.String())
	}
	entry, _ = env.vault.entry(path)
	if entry.version != 2 || entry.data["password"] != value {
		t.Fatalf("retry rewrote the authority as generation %d", entry.version)
	}
	platform, err = database.PlatformSecretOf(contract.RegistryPullID)
	if err != nil || platform.AuthorityVersion != 2 {
		t.Fatalf("retry did not repair the catalog: %+v (%v)", platform, err)
	}
	if strings.Contains(stdout.String(), value) || strings.Contains(stderr.String(), value) {
		t.Fatal("global rotation output exposed the secret value")
	}
	for _, databasePath := range []string{env.database, env.database + "-wal"} {
		body, readErr := os.ReadFile(databasePath)
		if readErr != nil && !errors.Is(readErr, os.ErrNotExist) {
			t.Fatal(readErr)
		}
		if bytes.Contains(body, []byte(value)) {
			t.Fatalf("global secret value entered SQLite at %s", databasePath)
		}
	}
}

// Catches: the workload-global Cloudflare credential being rejected as a
// registry-only platform secret, parsed as docker login, or exposed by the
// adoption command.
func TestAdoptGlobalCloudflareDNSCredential(t *testing.T) {
	fake := newFakeForge()
	env := setupDeploymentCreate(t, fake)
	const value = "cloudflare-shared-dns-token"
	inputPath := filepath.Join(t.TempDir(), "cloudflare-token")
	if err := os.WriteFile(inputPath, []byte(value+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	input, err := os.Open(inputPath)
	if err != nil {
		t.Fatal(err)
	}
	defer input.Close()
	priorStdin := os.Stdin
	os.Stdin = input
	defer func() { os.Stdin = priorStdin }()

	var stdout, stderr bytes.Buffer
	if code := cli.Run([]string{"secret", "adopt", "--global", contract.CloudflareDNSID},
		&stdout, &stderr); code != 0 {
		t.Fatalf("adopt exited %d: %s", code, stderr.String())
	}
	path := authority.GlobalSecretPath(contract.CloudflareDNSID)
	entry, ok := env.vault.entry(path)
	if !ok || entry.version != 1 || entry.data["password"] != value {
		t.Fatalf("global Cloudflare authority entry = %+v (present=%t)", entry, ok)
	}
	platform, err := openTestStore(t, env.database).PlatformSecretOf(contract.CloudflareDNSID)
	if err != nil || platform.AuthorityVersion != 1 {
		t.Fatalf("global Cloudflare catalog = %+v (%v)", platform, err)
	}
	if strings.Contains(stdout.String(), value) || strings.Contains(stderr.String(), value) {
		t.Fatal("global Cloudflare adoption output exposed the token")
	}
	for _, databasePath := range []string{env.database, env.database + "-wal"} {
		body, readErr := os.ReadFile(databasePath)
		if readErr != nil && !errors.Is(readErr, os.ErrNotExist) {
			t.Fatal(readErr)
		}
		if bytes.Contains(body, []byte(value)) {
			t.Fatalf("global Cloudflare token entered SQLite at %s", databasePath)
		}
	}
}

func reportField(report, name string) string {
	for _, field := range strings.Fields(report) {
		if value, ok := strings.CutPrefix(field, name+"="); ok {
			return value
		}
	}
	return ""
}

// Catches: a first platform bind treating repository zero as an existing
// binding, then trying to read an empty authority path instead of issuing the
// submission-only repository token and attaching it to the platform instance.
func TestPlatformBindCreatesSubmissionOnlyRepository(t *testing.T) {
	const platformProjectID = int64(42)
	fake := newFakeForge()
	fake.extraIDs["platform"] = platformProjectID
	fake.userAuthorizations[platformProjectID] = []userAuthorization{{
		UserID: selfUserID, RoleID: managerRoleID,
	}}
	env := setupDeploymentCreate(t, fake)

	var stdout, stderr bytes.Buffer
	if code := cli.Run([]string{"platform", "bind", "--instance", "nostreka", "--project", "platform"},
		&stdout, &stderr); code != 0 {
		t.Fatalf("platform bind exited %d: %s", code, stderr.String())
	}

	database := openTestStore(t, env.database)
	repository, err := database.RepositoryByProject("onedev", platformProjectID)
	if err != nil {
		t.Fatalf("platform project was not bound: %v", err)
	}
	_, repositoryID, err := database.PlatformInstance()
	if err != nil || repositoryID != repository.ID {
		t.Fatalf("platform repository is %d, want %d (%v)", repositoryID, repository.ID, err)
	}
	if _, err := database.PublisherOf(repository.ID); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("platform bind created a publisher: %v", err)
	}
	if fake.createdTokens != 0 {
		t.Fatalf("platform bind created %d publishing identities", fake.createdTokens)
	}
	if names := fake.secretNames(); len(names) != 1 || names[0] != forge.JobSecretName {
		t.Fatalf("platform project holds job secrets %v, want only %s", names, forge.JobSecretName)
	}
	if _, ok := env.vault.entry(authority.RepositoryPath("onedev", platformProjectID)); !ok {
		t.Fatal("platform submission token was not stored in the authority")
	}
}

// Catches: platform bind handing an existing repository's bearer, role and job
// secret to a forge project id that now belongs to a different project, and
// pinning the instance slug before the checks that can still refuse the bind.
func TestPlatformBindRefusesAReusedProjectBeforeWriting(t *testing.T) {
	fake := newFakeForge()
	// The bound repository's recorded path is gone from the forge and its
	// project id resolves under another path: the reuse this bind must refuse.
	fake.missingPaths["jamie/site"] = true
	env := setupDeploymentCreate(t, fake)

	var stdout, stderr bytes.Buffer
	if code := cli.Run([]string{"platform", "bind", "--instance", "nostreka",
		"--project", "jamie/site-renamed"}, &stdout, &stderr); code == 0 {
		t.Fatalf("platform bind adopted a reused forge project id: %s", stdout.String())
	}
	if !strings.Contains(stderr.String(), "was reused") {
		t.Fatalf("the failure does not name the reused identity: %q", stderr.String())
	}
	for _, call := range fake.calls() {
		if call.method != http.MethodGet {
			t.Fatalf("a refused platform bind still mutated the forge: %s %s", call.method, call.path)
		}
	}
	database := openTestStore(t, env.database)
	if _, _, err := database.PlatformInstance(); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("a refused platform bind pinned the instance slug: %v", err)
	}
	repository, err := database.RepositoryByProject("onedev", parentProjectID)
	if err != nil {
		t.Fatal(err)
	}
	if repository.ProjectPath != "jamie/site" {
		t.Fatalf("a refused platform bind refreshed the repository to %s", repository.ProjectPath)
	}
}

// Catches: a run stopped after the authority took the registry login but before
// it was recorded revoking that stored token, or never converging again.
func TestRegistryCredentialResumesTheLoginACrashLeftUnrecorded(t *testing.T) {
	fake := newFakeForge()
	env := setupDeploymentCreate(t, fake)
	database := openTestStore(t, env.database)
	const storedTokenID = 77
	fake.ownedTokens[storedTokenID] = "wepwawet-registry-pull"
	if err := database.RecordRegistryCredential(contract.RegistryPullID, storedTokenID,
		"wepwawet-registry-pull"); err != nil {
		t.Fatal(err)
	}
	path := authority.GlobalSecretPath(contract.RegistryPullID)
	env.vault.seed(path, map[string]string{"password": "wepwawet:" + tokenValue(storedTokenID)})

	bindWithPublisher(t, env)
	registry, err := database.RegistryCredentialOf(contract.RegistryPullID)
	if err != nil || registry.ForgeTokenID != storedTokenID ||
		registry.State != store.RegistryCredentialActive {
		t.Fatalf("the resumed registry reader is %+v (%v)", registry, err)
	}
	entry, _ := env.vault.entry(path)
	if entry.version != 1 || fake.ownedTokens[storedTokenID] == "" {
		t.Fatalf("the resumed run replaced the stored login: generation %d, tokens %v",
			entry.version, fake.ownedTokens)
	}
}

// Catches: a bound product repository not receiving its own scoped publishing
// identity, or receiving one that is not isolated — a token carrying its
// owner's permissions, an authorization on another project or another role, a
// value kept anywhere but the authority, or a job secret not restricted to the
// branch that may publish. It also catches the shared registry reader missing
// this product or the separate Wepwawet project that carries the built-in
// ghostunnel and Envoy service-grant images, and a repeated bind issuing
// either identity again.
func TestRepositoryBindProvisionsTheProductPublisher(t *testing.T) {
	const platformProjectID = int64(42)
	fake := newFakeForge()
	fake.extraIDs["platform"] = platformProjectID
	env := setupDeploymentCreate(t, fake)
	database := openTestStore(t, env.database)
	platformToken, err := token.New()
	if err != nil {
		t.Fatal(err)
	}
	platformRepository, err := database.BindRepository(store.Binding{
		Forge: "onedev", ProjectPath: "platform", ProjectID: platformProjectID,
		DefaultBranch: "main", TokenID: platformToken.ID, TokenVerifier: platformToken.Verifier,
		TokenAuthority: authority.RepositoryPath("onedev", platformProjectID),
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := database.InitializePlatform("nostreka"); err != nil {
		t.Fatal(err)
	}
	if err := database.BindPlatformRepository(platformRepository.ID); err != nil {
		t.Fatal(err)
	}
	// Production may still carry the externally adopted login from before the
	// registry token became part of repository lifecycle. The first product
	// reconcile replaces it only after the managed token has its full scope.
	env.vault.seed(authority.GlobalSecretPath(contract.RegistryPullID),
		map[string]string{"password": "jamie:legacy-registry-token"})
	if err := database.RecordPlatformSecret(contract.RegistryPullID, 1); err != nil {
		t.Fatal(err)
	}

	// An interrupted run recorded the registry token and lost its value, which
	// the forge does not show again. This run has to replace that token.
	const lostTokenID = 77
	fake.ownedTokens[lostTokenID] = "wepwawet-registry-pull"
	if err := database.RecordRegistryCredential(contract.RegistryPullID, lostTokenID,
		"wepwawet-registry-pull"); err != nil {
		t.Fatal(err)
	}

	var stdout, stderr bytes.Buffer
	if code := cli.Run([]string{"repository", "bind", "--project", "jamie/site"},
		&stdout, &stderr); code != 0 {
		t.Fatalf("repository bind exited %d: %s", code, stderr.String())
	}

	if fake.createdTokens != 2 || fake.createdTokenLog[0].Name != "wepwawet-publisher-12" ||
		fake.createdTokenLog[1].Name != "wepwawet-registry-pull" {
		t.Fatalf("bind created identities %+v", fake.createdTokenLog)
	}
	publisherToken := fake.createdTokenLog[0]
	if publisherToken.HasOwnerPermissions || publisherToken.OwnerID != selfUserID ||
		publisherToken.ExpireDate != nil {
		t.Fatalf("the publisher is not an owner-permission-free standing token: %+v",
			publisherToken)
	}
	if !slices.Equal(fake.deletedTokens, []int64{lostTokenID}) {
		t.Fatalf("the lost registry token was not replaced: revoked %v", fake.deletedTokens)
	}
	publisherTokenID := fake.tokenID("wepwawet-publisher-12")
	registryTokenID := fake.tokenID("wepwawet-registry-pull")
	want := []tokenAuthorization{
		{TokenID: publisherTokenID, ProjectID: parentProjectID, RoleID: publisherRoleID},
		{TokenID: registryTokenID, ProjectID: wepwawetProjectID, RoleID: readerRoleID},
		{TokenID: registryTokenID, ProjectID: parentProjectID, RoleID: readerRoleID},
		{TokenID: registryTokenID, ProjectID: platformProjectID, RoleID: readerRoleID},
	}
	if !slices.Equal(fake.authorizations, want) {
		t.Fatalf("the product grants are %+v, want %+v", fake.authorizations, want)
	}

	// The value materializes in exactly two places: the authority, and the
	// repository's own job secret on the branch that may publish.
	value := tokenValue(publisherTokenID)
	entry, ok := env.vault.entry(authority.PublisherPath("onedev", parentProjectID))
	if !ok || entry.data["password"] != value {
		t.Fatalf("the authority holds %v for the publisher", entry.data)
	}
	secret, ok := fake.secret(forge.PublisherSecretName)
	if !ok || secret.value != value || secret.authorization != `on branch "main"` {
		t.Fatalf("the publisher job secret is %+v (present=%t)", secret, ok)
	}
	if strings.Contains(stdout.String(), value) {
		t.Fatalf("the result exposes the publisher value: %q", stdout.String())
	}

	repository, err := openTestStore(t, env.database).RepositoryByProject("onedev", parentProjectID)
	if err != nil {
		t.Fatal(err)
	}
	publisher, err := openTestStore(t, env.database).PublisherOf(repository.ID)
	if err != nil {
		t.Fatalf("bind recorded no publisher: %v", err)
	}
	if publisher.ForgeTokenID != publisherTokenID || publisher.TokenName != "wepwawet-publisher-12" ||
		publisher.AuthorityVersion != 1 ||
		publisher.AuthorityPath != authority.PublisherPath("onedev", parentProjectID) {
		t.Fatalf("the recorded publisher is %+v", publisher)
	}
	registry, err := openTestStore(t, env.database).RegistryCredentialOf(contract.RegistryPullID)
	if err != nil || registry.ForgeTokenID != registryTokenID ||
		registry.State != store.RegistryCredentialActive {
		t.Fatalf("the recorded registry reader is %+v (%v)", registry, err)
	}
	global, ok := env.vault.entry(authority.GlobalSecretPath(contract.RegistryPullID))
	if !ok || global.version != 2 ||
		global.data["password"] != "wepwawet:"+tokenValue(registryTokenID) {
		t.Fatal("the authority does not hold the managed registry login")
	}
	platform, err := openTestStore(t, env.database).PlatformSecretOf(contract.RegistryPullID)
	if err != nil || platform.AuthorityVersion != 2 {
		t.Fatalf("the managed registry generation is %+v (%v)", platform, err)
	}
	if strings.Contains(stdout.String(), tokenValue(registryTokenID)) {
		t.Fatalf("the result exposes the registry token value: %q", stdout.String())
	}

	// Binding Wepwawet itself must not duplicate its built-in image scope when
	// another product is reconciled again.
	issued, err := token.New()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := database.BindRepository(store.Binding{
		Forge: "onedev", ProjectPath: "nostreka/wepwawet", ProjectID: wepwawetProjectID,
		DefaultBranch: "main", TokenID: issued.ID, TokenVerifier: issued.Verifier,
		TokenAuthority: authority.RepositoryPath("onedev", wepwawetProjectID),
	}); err != nil {
		t.Fatal(err)
	}
	// Repairing lost reader grants must recreate each project scope once.
	fake.authorizations = slices.DeleteFunc(fake.authorizations, func(grant tokenAuthorization) bool {
		return grant.TokenID == registryTokenID
	})
	// Binding again resumes from that record: same identity, no second token.
	stdout.Reset()
	if code := cli.Run([]string{"repository", "bind", "--project", "jamie/site"},
		&stdout, &stderr); code != 0 {
		t.Fatalf("the second bind exited %d: %s", code, stderr.String())
	}
	if fake.createdTokens != 2 {
		t.Fatalf("a repeated bind issued %d credential identities", fake.createdTokens)
	}
	if !slices.Equal(fake.authorizations, want) {
		t.Fatalf("a repeated bind changed the product grants to %+v, want %+v", fake.authorizations, want)
	}
	again, err := openTestStore(t, env.database).PublisherOf(repository.ID)
	if err != nil || again != publisher {
		t.Fatalf("a repeated bind changed the publisher to %+v (%v)", again, err)
	}
	if secret, ok := fake.secret(forge.PublisherSecretName); !ok || secret.value != value {
		t.Fatalf("a repeated bind left the publisher job secret as %+v", secret)
	}
}

// Catches: a product with a develop release track receiving either credential
// only on main, or losing that explicit branch policy on ordinary bind.
func TestRepositoryBindConfiguresProductReleaseBranches(t *testing.T) {
	fake := newFakeForge()
	env := setupDeploymentCreate(t, fake)
	bindWithPublisher(t, env)

	var stdout, stderr bytes.Buffer
	args := []string{"repository", "bind", "--project", "jamie/site",
		"--release-branches", "main,develop"}
	if code := cli.Run(args, &stdout, &stderr); code != 0 {
		t.Fatalf("configure release branches exited %d: %s", code, stderr.String())
	}
	secret, ok := fake.secret(forge.PublisherSecretName)
	if !ok || secret.authorization != `on branch "main" or on branch "develop"` {
		t.Fatalf("the publisher job secret is %+v (present=%t)", secret, ok)
	}
	repositorySecret, ok := fake.secret(forge.JobSecretName)
	if !ok || repositorySecret.authorization != `on branch "main" or on branch "develop"` {
		t.Fatalf("the repository job secret is %+v (present=%t)", repositorySecret, ok)
	}
	if !strings.Contains(stdout.String(), "release_branches=main,develop") {
		t.Fatalf("the configured branches are absent from %q", stdout.String())
	}

	database := openTestStore(t, env.database)
	repository, err := database.RepositoryByProject("onedev", parentProjectID)
	if err != nil {
		t.Fatal(err)
	}
	publisher, err := database.PublisherOf(repository.ID)
	if err != nil || publisher.ExtraReleaseBranches != "develop" {
		t.Fatalf("the recorded publisher is %+v (%v)", publisher, err)
	}

	stdout.Reset()
	stderr.Reset()
	if code := cli.Run([]string{"repository", "bind", "--project", "jamie/site"},
		&stdout, &stderr); code != 0 {
		t.Fatalf("repeated bind exited %d: %s", code, stderr.String())
	}
	secret, _ = fake.secret(forge.PublisherSecretName)
	if secret.authorization != `on branch "main" or on branch "develop"` {
		t.Fatalf("repeated bind narrowed the publisher to %+v", secret)
	}
	repositorySecret, _ = fake.secret(forge.JobSecretName)
	if repositorySecret.authorization != `on branch "main" or on branch "develop"` {
		t.Fatalf("repeated bind narrowed the repository token to %+v", repositorySecret)
	}

	stdout.Reset()
	stderr.Reset()
	if code := cli.Run([]string{"repository", "bind", "--project", "jamie/site",
		"--release-branches", "main"}, &stdout, &stderr); code != 0 {
		t.Fatalf("restore default-only policy exited %d: %s", code, stderr.String())
	}
	secret, _ = fake.secret(forge.PublisherSecretName)
	if secret.authorization != `on branch "main"` {
		t.Fatalf("default-only policy left publisher authorization %+v", secret)
	}
	repositorySecret, _ = fake.secret(forge.JobSecretName)
	if repositorySecret.authorization != `on branch "main"` {
		t.Fatalf("default-only policy left repository authorization %+v", repositorySecret)
	}
}

// Catches: a forge that cannot answer about the managed registry token being
// reported as a missing or wrong identity, which sends the operator to delete
// the healthy token every target pulls its images with; and bind or unbind
// silently dropping built-in image access when its project cannot be resolved.
func TestRegistryTokenLookupFailureKeepsTheForgeError(t *testing.T) {
	fake := newFakeForge()
	env := setupDeploymentCreate(t, fake)

	var stdout, stderr bytes.Buffer
	if code := cli.Run([]string{"repository", "bind", "--project", "jamie/site"},
		&stdout, &stderr); code != 0 {
		t.Fatalf("bind exited %d: %s", code, stderr.String())
	}
	recorded, err := openTestStore(t, env.database).RegistryCredentialOf(contract.RegistryPullID)
	if err != nil {
		t.Fatal(err)
	}

	fake.refuseTokenListing = true
	stdout.Reset()
	stderr.Reset()
	if code := cli.Run([]string{"repository", "bind", "--project", "jamie/site"},
		&stdout, &stderr); code == 0 {
		t.Fatalf("an unreadable forge reconciled the registry token: %s", stdout.String())
	}
	if !strings.Contains(stderr.String(), "read the forge identity of the registry token") ||
		strings.Contains(stderr.String(), "absent") {
		t.Fatalf("the forge failure reads as a verdict on the token: %q", stderr.String())
	}

	fake.refuseTokenListing = false
	fake.missingPaths["nostreka/wepwawet"] = true
	grants := slices.Clone(fake.authorizations)
	for _, command := range []string{"bind", "unbind"} {
		stdout.Reset()
		stderr.Reset()
		if code := cli.Run([]string{"repository", command, "--project", "jamie/site"},
			&stdout, &stderr); code == 0 {
			t.Fatalf("%s ignored the unresolved built-in image project: %s", command, stdout.String())
		}
		if !strings.Contains(stderr.String(), "resolve the built-in service image project nostreka/wepwawet") ||
			!strings.Contains(stderr.String(), forge.ErrNotFound.Error()) {
			t.Fatalf("%s lost the built-in project lookup error: %q", command, stderr.String())
		}
		if !slices.Equal(fake.authorizations, grants) {
			t.Fatalf("%s changed registry scope on a failed project lookup: %+v", command, fake.authorizations)
		}
	}
	again, err := openTestStore(t, env.database).RegistryCredentialOf(contract.RegistryPullID)
	if err != nil || again != recorded {
		t.Fatalf("the recorded registry token changed to %+v (%v)", again, err)
	}
}

// Catches: binding a product repository before the prerequisite grant exists —
// or on a grant that is merely some managing role rather than the exact one the
// design names — and doing it in a way that leaves half-issued credentials
// behind; and a rerun after an interrupted provisioning adopting or overwriting
// a publisher that already exists instead of refusing.
func TestRepositoryBindRefusesBeforeMutating(t *testing.T) {
	// A grant nobody has made yet is the ordinary state of a project nobody has
	// bound, so the refusal has to come before every write.
	t.Run("without the manager grant", func(t *testing.T) {
		fake := newFakeForge()
		fake.userAuthorizations = map[int64][]userAuthorization{}
		assertRefusedBeforeMutating(t, fake, setupDeploymentCreate(t, fake))
	})

	// Project Owner manages the project too. It is still not the role the
	// binding's authority is defined as, so it does not satisfy the check.
	t.Run("with another managing role granted instead", func(t *testing.T) {
		fake := newFakeForge()
		fake.userAuthorizations = map[int64][]userAuthorization{
			parentProjectID: {{UserID: selfUserID, RoleID: projectOwnerRole}},
		}
		assertRefusedBeforeMutating(t, fake, setupDeploymentCreate(t, fake))
	})

	t.Run("with a publisher that already exists", func(t *testing.T) {
		fake := newFakeForge()
		fake.jobSecrets[forge.PublisherSecretName] = jobSecret{"hand-made", `on branch "main"`}
		env := setupDeploymentCreate(t, fake)

		var stdout, stderr bytes.Buffer
		if code := cli.Run([]string{"repository", "bind", "--project", "jamie/site"},
			&stdout, &stderr); code == 0 {
			t.Fatalf("bind adopted an existing publisher: %s", stdout.String())
		}
		if !strings.Contains(stderr.String(),
			"already defines the job secret "+forge.PublisherSecretName) {
			t.Fatalf("the failure does not name the existing publisher: %q", stderr.String())
		}
		if fake.createdTokens != 0 || len(fake.authorizations) != 0 {
			t.Fatalf("a refused bind still created %d identities and %d authorizations",
				fake.createdTokens, len(fake.authorizations))
		}
		if secret, _ := fake.secret(forge.PublisherSecretName); secret.value != "hand-made" {
			t.Fatalf("a refused bind overwrote the existing publisher job secret: %+v", secret)
		}
		assertNoPublisherState(t, env)
	})
}

// assertRefusedBeforeMutating proves a bind that names the unmet prerequisite
// changed nothing at all: no forge mutation, and no publisher anywhere.
func assertRefusedBeforeMutating(t *testing.T, fake *fakeForge, env deploymentEnv) {
	t.Helper()
	var stdout, stderr bytes.Buffer
	if code := cli.Run([]string{"repository", "bind", "--project", "jamie/site"},
		&stdout, &stderr); code == 0 {
		t.Fatalf("bind proceeded without the prerequisite grant: %s", stdout.String())
	}
	if !strings.Contains(stderr.String(), "does not hold the "+forge.ManagerRole+" role") {
		t.Fatalf("the failure does not name the missing prerequisite: %q", stderr.String())
	}
	for _, call := range fake.calls() {
		if call.method != http.MethodGet {
			t.Fatalf("a refused bind still mutated the forge: %s %s", call.method, call.path)
		}
	}
	if fake.createdTokens != 0 || len(fake.authorizations) != 0 || len(fake.secretNames()) != 0 {
		t.Fatalf("a refused bind created %d identities, %d authorizations and the job secrets %v",
			fake.createdTokens, len(fake.authorizations), fake.secretNames())
	}
	assertNoPublisherState(t, env)
}

// assertNoPublisherState proves no publisher material survives a refusal.
func assertNoPublisherState(t *testing.T, env deploymentEnv) {
	t.Helper()
	if _, ok := env.vault.entry(authority.PublisherPath("onedev", parentProjectID)); ok {
		t.Fatal("a refused bind still wrote publisher material to the authority")
	}
	repository, err := openTestStore(t, env.database).RepositoryByProject("onedev", parentProjectID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := openTestStore(t, env.database).PublisherOf(repository.ID); !errors.Is(err,
		store.ErrNotFound) {
		t.Fatalf("a refused bind recorded a publisher: %v", err)
	}
}

const (
	parentProjectID   = int64(12)
	childProjectID    = int64(77)
	wepwawetProjectID = int64(4)
	selfUserID        = int64(3)
	publisherRoleID   = int64(9)
	readerRoleID      = int64(7)
	managerRoleID     = int64(8)
	projectOwnerRole  = int64(1)
)

// userAuthorization is one user-and-role grant OneDev holds on a project.
type userAuthorization struct {
	UserID int64 `json:"userId"`
	RoleID int64 `json:"roleId"`
}

// jobSecret is one materialized job secret as OneDev holds it.
type jobSecret struct {
	value         string
	authorization string
}

// accessToken is the create request the publisher identity is made from.
type accessToken struct {
	Name                string  `json:"description"`
	OwnerID             int64   `json:"ownerId"`
	HasOwnerPermissions bool    `json:"hasOwnerPermissions"`
	ExpireDate          *string `json:"expireDate"`
}

// tokenAuthorization is one token-project-role grant.
type tokenAuthorization struct {
	TokenID   int64 `json:"tokenId"`
	ProjectID int64 `json:"projectId"`
	RoleID    int64 `json:"roleId"`
}

type forgeCall struct {
	method string
	path   string
}

// fakeForge is the subset of the OneDev API deployment create uses, plus a
// record of every request so a test can prove what was mutated. It answers for
// any project id on purpose: reaching outside the child has to be caught by the
// recorded calls, not by a route the fake happens not to serve.
type fakeForge struct {
	mu       sync.Mutex
	recorded []forgeCall
	files    map[string]string
	// documents answers an exact-revision read, keyed "<projectID>/<path>". The
	// real forge serves any revision; a test seeds the one its store accepted.
	documents           map[string]string
	childExists         bool
	created             int
	parentOfChild       int64
	defaultBranch       string
	reportedBranch      string
	jobSecrets          map[string]jobSecret
	rules               []map[string]any
	projectDocuments    map[int64]map[string]json.RawMessage
	refuseProjectWrites bool

	// The publisher identity surface: tokens the account owns, what a create
	// asked for, what was granted and what was revoked.
	// The grants an owner has already made on each project, which a product
	// binding requires before it writes anything.
	userAuthorizations map[int64][]userAuthorization

	ownedTokens     map[int64]string
	createdTokens   int
	createdToken    accessToken
	createdTokenLog []accessToken
	lastTokenID     int64
	authorizations  []tokenAuthorization
	deletedTokens   []int64

	// publishProbes records every OCI upload a publication proof opened, which
	// is how a test sees what was proved and when.
	publishProbes []string

	// refuseSettingWrites makes job secret writes fail, which is how a test
	// interrupts a credential handoff exactly where it is most dangerous.
	refuseSettingWrites bool

	// refuseTokenListing makes the account's access tokens unreadable, which is
	// how a test reproduces a forge that cannot answer about an identity.
	refuseTokenListing bool
	// refusePublish fails the proof that a fresh identity may publish.
	refusePublish bool

	missingPaths      map[string]bool
	extraIDs          map[string]int64
	deletedProjectIDs map[int64]bool
}

func newFakeForge() *fakeForge {
	return &fakeForge{
		files:          map[string]string{},
		documents:      map[string]string{},
		reportedBranch: "main",
		jobSecrets:     map[string]jobSecret{},
		projectDocuments: map[int64]map[string]json.RawMessage{
			parentProjectID: {"packManagement": json.RawMessage("true")},
		},
		ownedTokens: map[int64]string{},
		userAuthorizations: map[int64][]userAuthorization{
			parentProjectID: {{UserID: selfUserID, RoleID: managerRoleID}},
		},
		missingPaths:      map[string]bool{},
		extraIDs:          map[string]int64{"nostreka/wepwawet": wepwawetProjectID},
		deletedProjectIDs: map[int64]bool{},
	}
}

func (f *fakeForge) secret(name string) (jobSecret, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	secret, ok := f.jobSecrets[name]
	return secret, ok
}

func (f *fakeForge) secretNames() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	names := make([]string, 0, len(f.jobSecrets))
	for name := range f.jobSecrets {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}

func (f *fakeForge) calls() []forgeCall {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]forgeCall(nil), f.recorded...)
}

func (f *fakeForge) tokenID(name string) int64 {
	f.mu.Lock()
	defer f.mu.Unlock()
	for id, tokenName := range f.ownedTokens {
		if tokenName == name {
			return id
		}
	}
	return 0
}

func (f *fakeForge) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.recorded = append(f.recorded, forgeCall{r.Method, r.URL.Path})

	switch {
	case r.URL.Path == fmt.Sprintf("/~api/projects/%d", parentProjectID) ||
		r.URL.Path == fmt.Sprintf("/~api/projects/%d", childProjectID):
		id, _ := strconv.ParseInt(strings.TrimPrefix(r.URL.Path, "/~api/projects/"), 10, 64)
		if r.Method == http.MethodGet {
			_ = json.NewEncoder(w).Encode(f.projectDocuments[id])
			return
		}
		if r.Method != http.MethodPost {
			http.Error(w, "unexpected method", http.StatusMethodNotAllowed)
			return
		}
		if f.refuseProjectWrites {
			http.Error(w, "not authorized to manage project", http.StatusForbidden)
			return
		}
		var document map[string]json.RawMessage
		decode(w, r, &document)
		f.projectDocuments[id] = document
	case strings.HasPrefix(r.URL.Path, "/~api/projects/ids/"):
		name := strings.TrimPrefix(r.URL.Path, "/~api/projects/ids/")
		if f.missingPaths[name] {
			http.Error(w, "not found", http.StatusNotFound)
			return
		}
		if id, ok := f.extraIDs[name]; ok {
			fmt.Fprint(w, id)
			return
		}
		if name == "jamie/site" || name == "jamie/site-renamed" {
			fmt.Fprint(w, parentProjectID)
			return
		}
		if name == "jamie/site/deployment" {
			if !f.childExists {
				http.Error(w, "not found", http.StatusNotFound)
				return
			}
			fmt.Fprint(w, childProjectID)
			return
		}
		http.Error(w, "not found", http.StatusNotFound)
	case r.URL.Path == "/~api/projects" && r.Method == http.MethodPost:
		var body struct {
			ParentID            int64          `json:"parentId"`
			CodeIndexingSetting map[string]any `json:"codeIndexingSetting"`
		}
		decode(w, r, &body)
		if body.CodeIndexingSetting == nil {
			http.Error(w, "codeIndexingSetting is required", http.StatusBadRequest)
			return
		}
		f.created++
		f.parentOfChild = body.ParentID
		fmt.Fprint(w, childProjectID)
	case strings.HasSuffix(r.URL.Path, "/files") && r.Method == http.MethodGet:
		rest := strings.TrimPrefix(r.URL.Path, "/~api/repositories/")
		id := strings.TrimSuffix(rest, "/files")
		path := r.URL.Query().Get("file")
		document, found := f.documents[id+"/"+path]
		if !found {
			http.Error(w, "not found", http.StatusNotFound)
			return
		}
		fmt.Fprintf(w, `{"path":%q,"base64Content":%q}`, path,
			base64.StdEncoding.EncodeToString([]byte(document)))
	case strings.Contains(r.URL.Path, "/files/main/"):
		if f.created == 1 && (len(f.rules) != 1 || fmt.Sprint(f.rules[0]["jobNames"]) != "[]") {
			http.Error(w, "inherited product rule requires a build", http.StatusForbidden)
			return
		}
		var body struct {
			Base64Content string `json:"base64Content"`
		}
		decode(w, r, &body)
		content, err := base64.StdEncoding.DecodeString(body.Base64Content)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		_, name, _ := strings.Cut(r.URL.Path, "/files/main/")
		f.files[name] = string(content)
		fmt.Fprint(w, `{"commitHash":"`+strings.Repeat("a", 40)+`"}`)
	case strings.HasSuffix(r.URL.Path, "/default-branch"):
		idText := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/~api/repositories/"), "/default-branch")
		id, _ := strconv.ParseInt(idText, 10, 64)
		if f.deletedProjectIDs[id] {
			http.Error(w, "not found", http.StatusNotFound)
			return
		}
		if r.Method == http.MethodGet {
			fmt.Fprintf(w, "%q", f.reportedBranch)
			return
		}
		var branch string
		decode(w, r, &branch)
		f.defaultBranch = branch
		f.reportedBranch = branch
	case strings.Contains(r.URL.Path, "/branches/"):
		fmt.Fprintf(w, `{"refName":%q,"commitHash":%q}`, "refs/heads/"+f.reportedBranch, strings.Repeat("a", 40))
	case r.URL.Path == "/~api/users/me":
		fmt.Fprintf(w, `{"id":%d}`, selfUserID)
	case r.URL.Path == fmt.Sprintf("/~api/users/%d/access-tokens", selfUserID):
		if f.refuseTokenListing {
			http.Error(w, "internal error", http.StatusInternalServerError)
			return
		}
		listed := make([]map[string]any, 0, len(f.ownedTokens))
		for id, name := range f.ownedTokens {
			listed = append(listed, map[string]any{"id": id, "description": name})
		}
		_ = json.NewEncoder(w).Encode(listed)
	case r.URL.Path == "/~api/roles/ids/"+forge.PublisherRole:
		fmt.Fprint(w, publisherRoleID)
	case r.URL.Path == "/~api/roles/ids/"+forge.RegistryReaderRole:
		fmt.Fprint(w, readerRoleID)
	case r.URL.Path == "/~api/roles/ids/"+forge.ManagerRole:
		fmt.Fprint(w, managerRoleID)
	case strings.HasSuffix(r.URL.Path, "/user-authorizations"):
		id, err := strconv.ParseInt(strings.TrimSuffix(strings.TrimPrefix(r.URL.Path,
			"/~api/projects/"), "/user-authorizations"), 10, 64)
		if err != nil {
			http.Error(w, "not found", http.StatusNotFound)
			return
		}
		granted := f.userAuthorizations[id]
		if granted == nil {
			granted = []userAuthorization{}
		}
		_ = json.NewEncoder(w).Encode(granted)
	case r.URL.Path == "/~api/access-tokens" && r.Method == http.MethodPost:
		var body accessToken
		decode(w, r, &body)
		f.createdTokens++
		f.createdToken = body
		f.createdTokenLog = append(f.createdTokenLog, body)
		f.lastTokenID = int64(100 + f.createdTokens)
		f.ownedTokens[f.lastTokenID] = body.Name
		// OneDev 17.2 stores only a hash: the value is in this response and nowhere else.
		fmt.Fprintf(w, `{"id":%d,"value":%q}`, f.lastTokenID, tokenValue(f.lastTokenID))
	case strings.HasPrefix(r.URL.Path, "/~api/access-tokens/") &&
		strings.HasSuffix(r.URL.Path, "/authorizations"):
		idText := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path,
			"/~api/access-tokens/"), "/authorizations")
		id, err := strconv.ParseInt(idText, 10, 64)
		if err != nil || f.ownedTokens[id] == "" {
			http.Error(w, "not found", http.StatusNotFound)
			return
		}
		listed := make([]map[string]any, 0)
		for index, authorization := range f.authorizations {
			if authorization.TokenID == id {
				listed = append(listed, map[string]any{
					"id": index + 1, "tokenId": authorization.TokenID,
					"projectId": authorization.ProjectID, "roleId": authorization.RoleID,
				})
			}
		}
		_ = json.NewEncoder(w).Encode(listed)
	case strings.HasPrefix(r.URL.Path, "/~api/access-tokens/"):
		id, err := strconv.ParseInt(strings.TrimPrefix(r.URL.Path, "/~api/access-tokens/"), 10, 64)
		if err != nil || f.ownedTokens[id] == "" {
			http.Error(w, "not found", http.StatusNotFound)
			return
		}
		if r.Method == http.MethodDelete {
			f.deletedTokens = append(f.deletedTokens, id)
			delete(f.ownedTokens, id)
			return
		}
		fmt.Fprintf(w, `{"id":%d}`, id)
	case r.URL.Path == "/~api/access-token-authorizations" && r.Method == http.MethodPost:
		var body tokenAuthorization
		decode(w, r, &body)
		f.authorizations = append(f.authorizations, body)
		fmt.Fprint(w, len(f.authorizations))
	case strings.HasPrefix(r.URL.Path, "/~api/access-token-authorizations/") && r.Method == http.MethodDelete:
		id, err := strconv.Atoi(strings.TrimPrefix(r.URL.Path, "/~api/access-token-authorizations/"))
		if err != nil || id < 1 || id > len(f.authorizations) {
			http.Error(w, "not found", http.StatusNotFound)
			return
		}
		f.authorizations = append(f.authorizations[:id-1], f.authorizations[id:]...)
	case strings.HasSuffix(r.URL.Path, "/setting"):
		id, err := strconv.ParseInt(strings.TrimSuffix(strings.TrimPrefix(r.URL.Path,
			"/~api/projects/"), "/setting"), 10, 64)
		if err == nil && f.deletedProjectIDs[id] {
			http.Error(w, "not found", http.StatusNotFound)
			return
		}
		if r.Method == http.MethodPost && f.refuseSettingWrites {
			http.Error(w, "refused", http.StatusInternalServerError)
			return
		}
		if r.Method == http.MethodGet {
			secrets := make([]map[string]any, 0, len(f.jobSecrets))
			for name, secret := range f.jobSecrets {
				secrets = append(secrets, map[string]any{"name": name,
					"value": secret.value, "authorization": secret.authorization})
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"branchProtections": f.rules,
				"buildSetting":      map[string]any{"jobSecrets": secrets}})
			return
		}
		var body struct {
			Rules        []map[string]any `json:"branchProtections"`
			BuildSetting struct {
				JobSecrets []struct {
					Name          string `json:"name"`
					Value         string `json:"value"`
					Authorization string `json:"authorization"`
				} `json:"jobSecrets"`
			} `json:"buildSetting"`
		}
		decode(w, r, &body)
		f.rules = body.Rules
		f.jobSecrets = map[string]jobSecret{}
		for _, secret := range body.BuildSetting.JobSecrets {
			f.jobSecrets[secret.Name] = jobSecret{secret.Value, secret.Authorization}
		}
	case strings.HasPrefix(r.URL.Path, "/v2/"):
		// The OCI publication proof: a blob upload opened against one project's
		// package path, then cancelled. Only a credential actually authorized to
		// write packages on that project may open it.
		if r.Method != http.MethodPost {
			w.WriteHeader(http.StatusAccepted)
			return
		}
		f.publishProbes = append(f.publishProbes, r.URL.Path)
		if f.refusePublish {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		_, value, _ := r.BasicAuth()
		if !f.mayPublish(r.URL.Path, value) {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		w.Header().Set("Location", "/v2/uploads/1")
		w.WriteHeader(http.StatusAccepted)
	default:
		http.Error(w, "unexpected "+r.Method+" "+r.URL.Path, http.StatusNotFound)
	}
}

// mayPublish reports whether value is an access token authorized to write
// packages on the project the OCI path addresses. It is deliberately not
// satisfied by mere authentication: a token with no authorization on that
// project is refused, so a proof that only logs in cannot pass.
func (f *fakeForge) mayPublish(path, value string) bool {
	if !strings.HasPrefix(path, "/v2/jamie/site/") {
		return false
	}
	for id := range f.ownedTokens {
		if tokenValue(id) != value {
			continue
		}
		for _, granted := range f.authorizations {
			if granted.TokenID == id && granted.ProjectID == parentProjectID &&
				granted.RoleID == publisherRoleID {
				return true
			}
		}
	}
	return false
}

// tokenValue is the value OneDev generates for one access token id.
func tokenValue(id int64) string { return fmt.Sprintf("onedev-token-%d", id) }

func decode(w http.ResponseWriter, r *http.Request, out any) {
	if err := json.NewDecoder(r.Body).Decode(out); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
	}
}

type deploymentEnv struct {
	database string
	vault    *fakeAuthority
}

// kvEntry is one KV v2 path: its current fields and its generation.
type kvEntry struct {
	data    map[string]string
	version int
}

// fakeAuthority is a KV v2 backend that honours the create-only write, so a
// test proves that material is stored and never silently replaced.
type fakeAuthority struct {
	mu        sync.Mutex
	data      map[string]kvEntry
	destroyed map[string][]int
	// commitThenFailWrite makes the next data write land and still report
	// failure, which is what a crash at a write/record boundary looks like.
	commitThenFailWrite bool
	// failWrite makes the next data write fail before it lands, which is what
	// an interruption before the authority write looks like.
	failWrite bool
}

func newFakeAuthority() *fakeAuthority {
	return &fakeAuthority{data: map[string]kvEntry{}, destroyed: map[string][]int{}}
}

func (a *fakeAuthority) seed(path string, data map[string]string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.data[path] = kvEntry{data: data, version: 1}
}

// holds reports whether any generation currently stores value, which is how a
// test proves a credential was never ingested.
func (a *fakeAuthority) holds(value string) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	for _, entry := range a.data {
		for _, stored := range entry.data {
			if stored == value {
				return true
			}
		}
	}
	return false
}

func (a *fakeAuthority) entry(path string) (kvEntry, bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	entry, ok := a.data[path]
	return entry, ok
}

func (a *fakeAuthority) destroyedVersions(path string) []int {
	a.mu.Lock()
	defer a.mu.Unlock()
	return append([]int(nil), a.destroyed[path]...)
}

func (a *fakeAuthority) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	switch {
	case r.URL.Path == "/v1/auth/approle/login":
		fmt.Fprint(w, `{"auth":{"client_token":"test","lease_duration":600}}`)
	case strings.HasPrefix(r.URL.Path, "/v1/kv/destroy/"):
		var body struct {
			Versions []int `json:"versions"`
		}
		decode(w, r, &body)
		a.mu.Lock()
		defer a.mu.Unlock()
		path := strings.TrimPrefix(r.URL.Path, "/v1/kv/destroy/")
		a.destroyed[path] = append(a.destroyed[path], body.Versions...)
	case strings.HasPrefix(r.URL.Path, "/v1/kv/metadata/"):
		a.mu.Lock()
		defer a.mu.Unlock()
		delete(a.data, strings.TrimPrefix(r.URL.Path, "/v1/kv/metadata/"))
	case strings.HasPrefix(r.URL.Path, "/v1/kv/data/"):
		path := strings.TrimPrefix(r.URL.Path, "/v1/kv/data/")
		a.mu.Lock()
		defer a.mu.Unlock()
		entry, exists := a.data[path]
		if r.Method == http.MethodGet {
			if !exists {
				http.Error(w, "not found", http.StatusNotFound)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{
				"data":     entry.data,
				"metadata": map[string]any{"version": entry.version},
			}})
			return
		}
		var body struct {
			Data    map[string]string `json:"data"`
			Options struct {
				CAS *int `json:"cas"`
			} `json:"options"`
		}
		decode(w, r, &body)
		if body.Options.CAS != nil {
			have := 0
			if exists {
				have = entry.version
			}
			if *body.Options.CAS != have {
				http.Error(w, "cas mismatch", http.StatusBadRequest)
				return
			}
		}
		if a.failWrite {
			a.failWrite = false
			http.Error(w, "the authority is unavailable", http.StatusServiceUnavailable)
			return
		}
		entry.version++
		entry.data = body.Data
		a.data[path] = entry
		if a.commitThenFailWrite {
			a.commitThenFailWrite = false
			http.Error(w, "the response was lost", http.StatusInternalServerError)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"data": map[string]any{"version": entry.version}})
	// Dynamic database issuer authorization of a consumer target.
	case strings.HasPrefix(r.URL.Path, "/v1/sys/policies/acl/wepwawet-target-"),
		strings.HasPrefix(r.URL.Path, "/v1/auth/cert/certs/wepwawet-target-"):
		w.WriteHeader(http.StatusNoContent)
	case r.URL.Path == "/v1/pki_int/ca/pem":
		fmt.Fprint(w, "-----BEGIN CERTIFICATE-----\nfake\n-----END CERTIFICATE-----\n")
	default:
		http.Error(w, "unexpected "+r.URL.Path, http.StatusNotFound)
	}
}

// setupDeploymentCreate points the CLI at a fake forge and a fake authority.
func setupDeploymentCreate(t *testing.T, fake *fakeForge) deploymentEnv {
	t.Helper()
	forgeServer := httptest.NewServer(fake)
	t.Cleanup(forgeServer.Close)

	dir := t.TempDir()
	role := filepath.Join(dir, "role-id")
	secret := filepath.Join(dir, "secret-id")
	for path, value := range map[string]string{role: "role-id", secret: "secret-id"} {
		if err := os.WriteFile(path, []byte(value), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	database := filepath.Join(dir, "wepwawet.db")
	t.Setenv("WEPWAWET_DATABASE", database)
	productToken := bindProduct(t, database)

	vault := newFakeAuthority()
	vault.seed("wepwawet/forge/onedev", map[string]string{
		"username": "wepwawet", "token": "forge-token"})
	vault.seed(authority.RepositoryPath("onedev", parentProjectID), map[string]string{
		"token_id": productToken.ID, "token": productToken.Value})
	authorityServer := httptest.NewServer(vault)
	t.Cleanup(authorityServer.Close)

	t.Setenv("WEPWAWET_FORGE_URL", forgeServer.URL)
	t.Setenv("WEPWAWET_AUTHORITY_ADDR", authorityServer.URL)
	t.Setenv("WEPWAWET_AUTHORITY_ROLE_ID_FILE", role)
	t.Setenv("WEPWAWET_AUTHORITY_SECRET_ID_FILE", secret)
	return deploymentEnv{database: database, vault: vault}
}

// bindProduct binds the product repository beneath which the deployment child
// is created. Binding the product is the precondition create refuses without.
func bindProduct(t *testing.T, path string) token.Token {
	t.Helper()
	issued, err := token.New()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := openTestStore(t, path).BindRepository(store.Binding{
		Forge: "onedev", ProjectPath: "jamie/site", ProjectID: parentProjectID,
		DefaultBranch: "main", TokenID: issued.ID, TokenVerifier: issued.Verifier,
		TokenAuthority: authority.RepositoryPath("onedev", parentProjectID),
	}); err != nil {
		t.Fatal(err)
	}
	return issued
}

func openTestStore(t *testing.T, path string) *store.Store {
	t.Helper()
	database, err := store.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { database.Close() })
	return database
}
