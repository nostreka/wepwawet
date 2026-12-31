package cli_test

import (
	"bytes"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/nostreka/wepwawet/internal/authority"
	"github.com/nostreka/wepwawet/internal/cli"
	"github.com/nostreka/wepwawet/internal/store"
	"github.com/nostreka/wepwawet/internal/token"
)

// Catches: an attach, foreign reference or credential handoff entering during
// remote unbind revocation, including after a partially successful attempt exits.
func TestUnbindExcludesNewUseAcrossPartialRevocationAndRetry(t *testing.T) {
	fake := newFakeForge()
	env := setupDeploymentCreate(t, fake)
	run := func(args ...string) (int, string) {
		var out, err bytes.Buffer
		code := cli.Run(args, &out, &err)
		return code, err.String()
	}
	if code, err := run("repository", "bind", "--project", "jamie/site"); code != 0 {
		t.Fatal(err)
	}
	database := openTestStore(t, env.database)
	repository, err := database.RepositoryByProject("onedev", parentProjectID)
	if err != nil {
		t.Fatal(err)
	}
	// An already running publisher must finish before revocation can start.
	use, err := database.LockRepositoryUse(repository.ID)
	if err != nil {
		t.Fatal(err)
	}
	code, message := run("repository", "unbind", "--project", repository.ProjectPath)
	use.Close()
	if code == 0 || !strings.Contains(message, store.ErrRepositoryUseBusy.Error()) {
		t.Fatalf("unbind entered an existing handoff: code=%d error=%s", code, message)
	}
	if current, err := database.RepositoryByID(repository.ID); err != nil || current.UnbindingAt != "" {
		t.Fatalf("busy refusal reserved an unbind: %+v %v", current, err)
	}
	if err := database.CreateTarget("alder", []string{"proof"}); err != nil {
		t.Fatal(err)
	}
	issued, err := token.New()
	if err != nil {
		t.Fatal(err)
	}
	other, err := database.BindRepository(store.Binding{Forge: "onedev", ProjectID: 901,
		ProjectPath: "elsewhere/product", DefaultBranch: "main", TokenID: issued.ID,
		TokenVerifier: issued.Verifier, TokenAuthority: "test/other"})
	if err != nil {
		t.Fatal(err)
	}
	artifact, _, err := database.RecordArtifact(other.ID, strings.Repeat("a", 40), "image", strings.Repeat("b", 64))
	if err != nil {
		t.Fatal(err)
	}
	entered, release := make(chan struct{}), make(chan struct{})
	var releaseOnce sync.Once
	unpause := func() { releaseOnce.Do(func() { close(release) }) }
	defer unpause()
	var failOnce sync.Once
	interruptedAuthority := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fail := false
		if r.Method == http.MethodDelete && r.URL.Path == "/v1/kv/metadata/"+authority.PublisherPath("onedev", parentProjectID) {
			failOnce.Do(func() { fail = true })
		}
		if fail {
			env.vault.mu.Lock()
			delete(env.vault.data, authority.PublisherPath("onedev", parentProjectID))
			env.vault.mu.Unlock()
			close(entered)
			<-release
			http.Error(w, "lost reply after destroying authority", http.StatusServiceUnavailable)
			return
		}
		env.vault.ServeHTTP(w, r)
	}))
	defer func() { unpause(); interruptedAuthority.Close() }()
	t.Setenv("WEPWAWET_AUTHORITY_ADDR", interruptedAuthority.URL)
	done := make(chan int, 1)
	go func() { code, _ := run("repository", "unbind", "--project", repository.ProjectPath); done <- code }()
	select {
	case <-entered:
	case <-time.After(10 * time.Second):
		t.Fatal("unbind did not reach remote revocation")
	}
	assertExcluded := func(db *store.Store) {
		t.Helper()
		if _, err := db.QueueOperationPayload("alder", "proof.noop", `{"deployment":"jamie-site"}`); err == nil {
			t.Error("prepared deployment work was queued after remote revocation began")
		}
		if _, err := db.AttachDeployment(repository.ID, "jamie-site"); err == nil {
			t.Error("attach committed after remote revocation began")
		}
		if _, err := db.SetArtifactPromotion(artifact.ID, repository.ID, "", "web", store.PromotionCurrent, "", nil); err == nil {
			t.Error("a foreign reference committed after remote revocation began")
		}
		if _, err := db.BindRepository(store.Binding{Forge: "onedev", ProjectID: childProjectID,
			ProjectPath: repository.ProjectPath + "/deployment", TokenID: "child", TokenVerifier: "child",
			TokenAuthority: "test/child"}); err == nil {
			t.Error("a deployment child was bound after remote revocation began")
		}
		if code, _ := run("repository", "rotate-token", "--project", repository.ProjectPath, "--overlap", "1ns"); code == 0 {
			t.Error("a credential handoff succeeded after remote revocation began")
		}
	}
	assertExcluded(database)
	unpause()
	if code := <-done; code == 0 {
		t.Fatal("partial revocation unexpectedly succeeded")
	}
	// A separate store instance proves that process-local state is not what
	// protects an interrupted unbind. Retrying is the only way forward.
	reopened := openTestStore(t, env.database)
	assertExcluded(reopened)
	if _, err := reopened.RepositoryByTokenID(repository.TokenID); err == nil {
		t.Error("the interrupted repository still authenticates")
	}
	if code, _ := run("repository", "bind", "--project", repository.ProjectPath); code == 0 {
		t.Error("bind revived the interrupted repository")
	}
	if code, err := run("repository", "unbind", "--project", repository.ProjectPath); code != 0 {
		t.Fatalf("retry did not finish revocation: %s", err)
	}
	if _, err := reopened.RepositoryByID(repository.ID); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("binding survived retry: %v", err)
	}
	if code, err := run("repository", "unbind", "--project", repository.ProjectPath); code != 0 {
		t.Fatalf("completed retry is not idempotent: %s", err)
	}
}

// Catches: unbind leaving repository or publisher authority in place; bind
// adopting a reused OneDev project id; unbind nulling another repository's
// artifact promotion pointer; product unbind missing a child whose path
// drifted after rename; unbind failing when the OneDev project is gone; and
// unbind revoking the registry reader's built-in service image access.
func TestUnbindRevokesAuthoritiesAndBindRefusesReusedForgeID(t *testing.T) {
	fake := newFakeForge()
	env := setupDeploymentCreate(t, fake)

	var stdout, stderr bytes.Buffer
	if code := cli.Run([]string{"repository", "bind", "--project", "jamie/site"}, &stdout, &stderr); code != 0 {
		t.Fatalf("bind exited %d: %s", code, stderr.String())
	}
	if _, ok := env.vault.entry(authority.PublisherPath("onedev", parentProjectID)); !ok {
		t.Fatal("bind did not store publisher authority")
	}
	if _, ok := fake.secret("wepwawet-publisher"); !ok {
		t.Fatal("bind did not materialize the publisher job secret")
	}

	fake.missingPaths["jamie/site"] = true
	fake.extraIDs["jamie/other"] = parentProjectID
	stdout.Reset()
	stderr.Reset()
	if code := cli.Run([]string{"repository", "bind", "--project", "jamie/other"}, &stdout, &stderr); code == 0 {
		t.Fatalf("bind adopted a reused forge id: %s", stdout.String())
	}
	if !strings.Contains(stderr.String(), "reused") {
		t.Fatalf("reuse refusal: %q", stderr.String())
	}
	bound, err := openTestStore(t, env.database).RepositoryByProject("onedev", parentProjectID)
	if err != nil || bound.ProjectPath != "jamie/site" {
		t.Fatalf("reuse mutated the recorded path: %+v %v", bound, err)
	}

	delete(fake.missingPaths, "jamie/site")
	fake.childExists = true
	stdout.Reset()
	stderr.Reset()
	if code := cli.Run([]string{"repository", "bind", "--project", "jamie/site/deployment"}, &stdout, &stderr); code != 0 {
		t.Fatalf("child bind exited %d: %s", code, stderr.String())
	}
	database := openTestStore(t, env.database)
	child, err := database.RepositoryByProject("onedev", childProjectID)
	if err != nil {
		t.Fatal(err)
	}
	artifact, _, err := database.RecordArtifact(bound.ID, strings.Repeat("a", 40), "image", strings.Repeat("b", 64))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := database.SetArtifactPromotion(artifact.ID, child.ID, "", "web", store.PromotionCurrent, "", nil); err != nil {
		t.Fatal(err)
	}
	// Catches: a product that ever promoted a build being impossible to unbind,
	// its report blocking the child and the bound child blocking the product.
	if err := database.CheckUnbind(child.ID); err != nil {
		t.Fatalf("child unbind with its own product's artifact: %v", err)
	}
	other, err := database.BindRepository(store.Binding{
		Forge: "onedev", ProjectPath: "jamie/other", ProjectID: 9001, DefaultBranch: "main",
		TokenID: "other", TokenVerifier: "other", TokenAuthority: "other",
	})
	if err != nil {
		t.Fatal(err)
	}
	foreign, _, err := database.RecordArtifact(other.ID, strings.Repeat("c", 40), "image", strings.Repeat("d", 64))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := database.SetArtifactPromotion(foreign.ID, child.ID, "", "worker", store.PromotionCurrent, "", nil); err != nil {
		t.Fatal(err)
	}
	if err := database.CheckUnbind(child.ID); !errors.Is(err, store.ErrBindingHasDependents) {
		t.Fatalf("child unbind with a foreign artifact: %v", err)
	}
	if err := database.UnbindRepository(other.ID); err != nil {
		t.Fatal(err)
	}

	stdout.Reset()
	stderr.Reset()
	if code := cli.Run([]string{"repository", "bind", "--project", "jamie/site-renamed"}, &stdout, &stderr); code != 0 {
		t.Fatalf("rename refresh exited %d: %s", code, stderr.String())
	}
	bound, err = openTestStore(t, env.database).RepositoryByProject("onedev", parentProjectID)
	if err != nil || bound.ProjectPath != "jamie/site-renamed" {
		t.Fatalf("rename did not refresh metadata: %+v %v", bound, err)
	}
	if err := openTestStore(t, env.database).CheckUnbind(bound.ID); !errors.Is(err, store.ErrBindingHasDependents) {
		t.Fatalf("product unbind after path drift: %v", err)
	}
	stdout.Reset()
	stderr.Reset()
	if code := cli.Run([]string{"repository", "unbind", "--project", "jamie/site/deployment"}, &stdout, &stderr); code != 0 {
		t.Fatalf("child unbind exited %d: %s", code, stderr.String())
	}
	artifacts, err := openTestStore(t, env.database).ArtifactsBySource(bound.ID, strings.Repeat("a", 40))
	if err != nil || len(artifacts) != 1 || artifacts[0].PromotionState != store.PromotionSuperseded {
		t.Fatalf("child unbind did not settle the product's report: %+v %v", artifacts, err)
	}

	fake.missingPaths["jamie/site-renamed"] = true
	fake.deletedProjectIDs[parentProjectID] = true
	stdout.Reset()
	stderr.Reset()
	if code := cli.Run([]string{"repository", "unbind", "--project", "jamie/site-renamed"}, &stdout, &stderr); code != 0 {
		t.Fatalf("unbind of a deleted project exited %d: %s", code, stderr.String())
	}
	if _, err := openTestStore(t, env.database).RepositoryByProject("onedev", parentProjectID); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("unbind left the binding: %v", err)
	}
	if _, ok := env.vault.entry(authority.RepositoryPath("onedev", parentProjectID)); ok {
		t.Fatal("unbind left the repository token in the authority")
	}
	if _, ok := env.vault.entry(authority.PublisherPath("onedev", parentProjectID)); ok {
		t.Fatal("unbind left the publisher in the authority")
	}
	registryTokenID := fake.tokenID("wepwawet-registry-pull")
	want := tokenAuthorization{TokenID: registryTokenID, ProjectID: wepwawetProjectID, RoleID: readerRoleID}
	readerGrants := 0
	for _, authorization := range fake.authorizations {
		if authorization.TokenID != registryTokenID {
			continue
		}
		readerGrants++
		if authorization != want {
			t.Fatalf("unbind left registry reader grant %+v, want only %+v", authorization, want)
		}
	}
	if readerGrants != 1 {
		t.Fatalf("unbind left %d built-in image reader grants, want one", readerGrants)
	}

	stdout.Reset()
	stderr.Reset()
	if code := cli.Run([]string{"repository", "unbind", "--project", "jamie/site-renamed"}, &stdout, &stderr); code != 0 {
		t.Fatalf("idempotent unbind exited %d: %s", code, stderr.String())
	}
}
