package subjectbinding_test

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/nostreka/wepwawet/internal/contract"
	"github.com/nostreka/wepwawet/internal/forge"
	"github.com/nostreka/wepwawet/internal/store"
	"github.com/nostreka/wepwawet/internal/subjectbinding"
)

const legacyAccount = "jamie-ai-agent"

// household is one forge with several accounts. Like OneDev, it lets an account
// see and revoke only its own tokens and shows a value once.
type household struct {
	next    int64
	tokens  map[int64]heldToken
	revoked []string
	down    map[string]bool
}

type heldToken struct{ account, name string }

func (h *household) open(_ context.Context, _, account string) (subjectbinding.Provider, error) {
	if h.down[account] {
		return nil, fmt.Errorf("issuer of %s is unavailable", account)
	}
	return householdAccount{h, account}, nil
}

func (h *household) held() []string {
	out := []string{}
	for _, token := range h.tokens {
		out = append(out, token.account)
	}
	slices.Sort(out)
	return out
}

type householdAccount struct {
	*household
	account string
}

func (a householdAccount) Find(_ context.Context, name string) (int64, error) {
	for id, token := range a.tokens {
		if token == (heldToken{a.account, name}) {
			return id, nil
		}
	}
	return 0, forge.ErrNotFound
}

func (a householdAccount) Create(_ context.Context, name string) (int64, string, error) {
	a.next++
	a.tokens[a.next] = heldToken{a.account, name}
	return a.next, fmt.Sprintf("token-%d", a.next), nil
}

func (a householdAccount) Value(context.Context, int64) (string, error) {
	return "", subjectbinding.ErrValueUnavailable
}

func (a householdAccount) Revoke(_ context.Context, id int64) error {
	token, ok := a.tokens[id]
	if !ok {
		return nil
	}
	if token.account != a.account {
		return fmt.Errorf("%s may not revoke a token of %s", a.account, token.account)
	}
	delete(a.tokens, id)
	a.revoked = append(a.revoked, token.account)
	return nil
}

type householdFixture struct {
	t          *testing.T
	path       string
	db         *store.Store
	forge      *household
	controller *subjectbinding.Controller
	deployment int64
	revision   int
	states     map[string]string
}

// newHousehold enrolls one executor per person on a shared machine, each with
// an active installation that asks for a OneDev credential.
func newHousehold(t *testing.T, people ...string) *householdFixture {
	t.Helper()
	path := filepath.Join(t.TempDir(), "wepwawet.db")
	database, err := store.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { database.Close() })
	f := &householdFixture{t: t, path: path, db: database,
		forge: &household{tokens: map[int64]heldToken{}, down: map[string]bool{}}, states: map[string]string{}}
	authority := &fakeBindingAuthority{}
	f.controller = subjectbinding.NewController(database,
		subjectbinding.NewIssuer(authority, f.forge.open), authority, legacyAccount)
	f.must(database.CreateTarget("elm", []string{"proof"}))
	for _, person := range people {
		f.must(database.CreateExecutor("elm", person, store.KindUserLinux, person,
			[]string{store.CapabilityAgentInstallation}))
		f.must(database.MarkExecutorEnrolled("elm", person, "serial-"+person, "2099-01-01T00:00:00Z"))
	}
	repository, err := database.BindRepository(store.Binding{Forge: "onedev", ProjectID: 9,
		ProjectPath: "nostreka/agent-platform/deployment", DefaultBranch: "main", TokenID: "t", TokenVerifier: "v"})
	f.must(err)
	attached, err := database.AttachDeployment(repository.ID, "agent-platform")
	f.must(err)
	f.deployment = attached.DeploymentID
	f.declare(store.InstallationActive, people...)
	return f
}

func (f *householdFixture) must(err error) {
	f.t.Helper()
	if err != nil {
		f.t.Fatal(err)
	}
}

func (f *householdFixture) declare(state string, people ...string) {
	f.t.Helper()
	for _, person := range people {
		f.states[person] = state
	}
	installations := []store.Installation{}
	for person, state := range f.states {
		installations = append(installations, store.Installation{Name: person, Configuration: "coding-agent",
			RequestedBindings: []string{contract.BindingOneDev}, TargetID: "elm", ExecutorID: person, State: state})
	}
	f.revision++
	_, _, err := f.db.AcceptRevision(store.RevisionInput{DeploymentID: f.deployment,
		CommitSHA: fmt.Sprintf("r%d", f.revision), DocumentSHA: fmt.Sprintf("d%d", f.revision),
		Detail: `{}`, Installations: installations}, func([]store.SecretAuthority) error { return nil })
	f.must(err)
}

func (f *householdFixture) approve(person, account, current string) {
	f.t.Helper()
	_, err := f.db.SetExecutorOneDevAccount("elm", person, account, current)
	f.must(err)
}

func (f *householdFixture) reconcile() {
	f.t.Helper()
	f.must(f.controller.Reconcile(context.Background(), false))
}

func (f *householdFixture) binding(person string) store.SubjectBinding {
	f.t.Helper()
	binding, err := f.db.SubjectBinding("elm", person, contract.BindingOneDev)
	f.must(err)
	return binding
}

func (f *householdFixture) expectTokens(accounts ...string) {
	f.t.Helper()
	if held := f.forge.held(); !slices.Equal(held, accounts) {
		f.t.Fatalf("live tokens belong to %v, want %v", held, accounts)
	}
}

// makeLegacy rewrites the store to what the previous release recorded.
func (f *householdFixture) makeLegacy(statements ...string) {
	f.t.Helper()
	raw, err := sql.Open("sqlite", f.path)
	f.must(err)
	defer raw.Close()
	for _, statement := range append([]string{
		`UPDATE executors SET onedev_account = ''`,
		`UPDATE subject_bindings SET issuer = '', pending_issuer = '', previous_issuer = ''`,
	}, statements...) {
		_, err := raw.Exec(statement)
		f.must(err)
	}
}

// Catches: one person's executor receiving, rotating or revoking a credential
// through another person's account.
func TestTwoPeopleKeepSeparateIssuersThroughTheWholeLifecycle(t *testing.T) {
	f := newHousehold(t, "erin", "lee")
	f.approve("erin", "erin-agent", "")
	f.approve("lee", "lee-agent", "")
	f.reconcile()
	f.expectTokens("erin-agent", "lee-agent")
	completeBindingStep(t, f.db, "elm", "erin", 1, false)
	completeBindingStep(t, f.db, "elm", "lee", 1, false)
	f.reconcile()
	f.expectTokens("erin-agent", "lee-agent")

	f.must(f.controller.Rotate(context.Background(), "elm", "erin", contract.BindingOneDev))
	f.expectTokens("erin-agent", "erin-agent", "lee-agent")
	completeBindingStep(t, f.db, "elm", "erin", 2, false)
	f.reconcile()
	f.expectTokens("erin-agent", "lee-agent")

	f.declare(store.InstallationRetired, "erin")
	f.reconcile()
	f.expectTokens("lee-agent")
	if !slices.Equal(f.forge.revoked, []string{"erin-agent", "erin-agent"}) {
		t.Fatalf("revoked = %v", f.forge.revoked)
	}
}

// Catches: a missing assignment falling back to the operator's account, or one
// broken issuer holding up another person's issuance and revocation.
func TestOneBindingFailureLeavesOthersRunning(t *testing.T) {
	f := newHousehold(t, "dana", "erin", "lee", "tara")
	f.approve("erin", "erin-agent", "")
	f.approve("lee", "lee-agent", "")
	f.approve("tara", "tara-agent", "")
	f.forge.down["lee-agent"] = true
	err := f.controller.Reconcile(context.Background(), false)
	if err == nil || !strings.Contains(err.Error(), "elm/dana/onedev: the executor has no approved OneDev account") ||
		!strings.Contains(err.Error(), "elm/lee/onedev: issuer of lee-agent is unavailable") {
		t.Fatalf("reconcile = %v", err)
	}
	f.expectTokens("erin-agent", "tara-agent")

	f.forge.down = map[string]bool{"erin-agent": true}
	f.approve("erin", "", "erin-agent")
	f.approve("tara", "", "tara-agent")
	if err := f.controller.Reconcile(context.Background(), false); err == nil {
		t.Fatal("a failed revocation was not reported")
	}
	f.expectTokens("erin-agent", "lee-agent")
	f.forge.down = nil
	_ = f.controller.Reconcile(context.Background(), false)
	f.expectTokens("lee-agent")
}

// Catches: a mistaken assignment silently moving an executor to another
// person, or an intended replacement revoking through the new account.
func TestReplacingAnAccountIsExplicitAndRevokesThroughTheOldOne(t *testing.T) {
	f := newHousehold(t, "lee")
	f.approve("lee", "lee-agent", "")
	f.reconcile()
	completeBindingStep(t, f.db, "elm", "lee", 1, false)
	if _, err := f.db.SetExecutorOneDevAccount("elm", "lee", "erin-agent", ""); err == nil {
		t.Fatal("an approved account was replaced without naming it")
	}
	f.reconcile()
	f.expectTokens("lee-agent")

	f.approve("lee", "lee-bot", "lee-agent")
	f.reconcile()
	binding := f.binding("lee")
	if binding.Issuer != "lee-bot" || binding.PreviousIssuer != "lee-agent" {
		t.Fatalf("issuers = %q, previous %q", binding.Issuer, binding.PreviousIssuer)
	}
	f.expectTokens("lee-agent", "lee-bot")
	completeBindingStep(t, f.db, "elm", "lee", 2, false)
	f.reconcile()
	f.expectTokens("lee-bot")
}

// Catches: the upgrade replacing a working credential, losing track of a
// rotation that was under way, or treating the old issuer as a default for an
// executor that never had a credential.
func TestUpgradeIdentifiesTheIssuerOfExistingCredentials(t *testing.T) {
	f := newHousehold(t, "jamie", "lee")
	f.approve("jamie", legacyAccount, "")
	_ = f.controller.Reconcile(context.Background(), false)
	completeBindingStep(t, f.db, "elm", "jamie", 1, false)
	f.must(f.controller.Rotate(context.Background(), "elm", "jamie", contract.BindingOneDev))
	f.makeLegacy()

	err := f.controller.Reconcile(context.Background(), false)
	if err == nil || !strings.Contains(err.Error(), "elm/lee/onedev") || strings.Contains(err.Error(), "elm/jamie") {
		t.Fatalf("reconcile = %v", err)
	}
	binding := f.binding("jamie")
	if binding.Issuer != legacyAccount || binding.PreviousIssuer != legacyAccount || binding.AuthorityVersion != 2 {
		t.Fatalf("upgraded binding = %+v", binding)
	}
	executor, err := f.db.ExecutorByID("elm", "jamie")
	f.must(err)
	if executor.OneDevAccount != legacyAccount {
		t.Fatalf("existing executor keeps account %q", executor.OneDevAccount)
	}
	completeBindingStep(t, f.db, "elm", "jamie", 2, false)
	_ = f.controller.Reconcile(context.Background(), false)
	f.expectTokens(legacyAccount)
	if f.forge.next != 2 {
		t.Fatalf("the upgrade issued %d tokens, want the original 2", f.forge.next)
	}
}

// Catches: a rotation interrupted before the upgrade finishing without its
// issuer, which would leave its token impossible to revoke later.
func TestUpgradeFinishesAnInterruptedRotation(t *testing.T) {
	f := newHousehold(t, "jamie")
	f.approve("jamie", legacyAccount, "")
	f.reconcile()
	completeBindingStep(t, f.db, "elm", "jamie", 1, false)
	name := strings.TrimSuffix(f.binding("jamie").TokenName, "-1") + "-2"
	_, err := f.db.BeginSubjectBindingRotation("elm", "jamie", contract.BindingOneDev, name, legacyAccount)
	f.must(err)
	f.makeLegacy()
	f.reconcile()
	binding := f.binding("jamie")
	if binding.Issuer != legacyAccount || binding.PreviousIssuer != legacyAccount || binding.Phase != "" {
		t.Fatalf("resumed binding = %+v", binding)
	}
	completeBindingStep(t, f.db, "elm", "jamie", 2, false)
	f.reconcile()
	f.expectTokens(legacyAccount)
}

// Catches: recording the old global account for a token it does not hold.
func TestUpgradeRefusesACredentialOfUnknownIssuer(t *testing.T) {
	f := newHousehold(t, "lee")
	f.approve("lee", "lee-agent", "")
	f.reconcile()
	f.makeLegacy()
	err := f.controller.Reconcile(context.Background(), false)
	if err == nil || !strings.Contains(err.Error(), "its issuer is unknown") {
		t.Fatalf("reconcile = %v", err)
	}
	if issuer := f.binding("lee").Issuer; issuer != "" {
		t.Fatalf("recorded issuer = %q", issuer)
	}
	f.expectTokens("lee-agent")
}

// Catches: a replaced account's token still being delivered because the change
// was accepted before the executor confirmed the current generation.
func TestReplacementWaitsForDeliveryButWithdrawalDoesNot(t *testing.T) {
	f := newHousehold(t, "lee")
	f.approve("lee", "lee-agent", "")
	f.reconcile()
	refused := func() {
		t.Helper()
		if _, err := f.db.SetExecutorOneDevAccount("elm", "lee", "lee-bot", "lee-agent"); err == nil ||
			!strings.Contains(err.Error(), "has not confirmed its current credential") {
			t.Fatalf("replacement before readback = %v", err)
		}
	}
	refused()
	completeBindingStep(t, f.db, "elm", "lee", 1, false)
	f.reconcile()
	f.must(f.controller.Rotate(context.Background(), "elm", "lee", contract.BindingOneDev))
	refused()

	f.approve("lee", "", "lee-agent")
	if _, err := f.db.SetExecutorOneDevAccount("elm", "lee", "lee-bot", ""); err == nil {
		t.Fatal("another account was approved before the withdrawal revoked the credential")
	}
	f.reconcile()
	f.expectTokens()
	f.approve("lee", "lee-bot", "")
}

// Catches: a mistyped or unprepared account starting a rotation that can never
// finish, which would block both its correction and a withdrawal.
func TestReplacementWithABrokenIssuerCanBeCorrected(t *testing.T) {
	for _, correction := range []string{"lee-agent", "lee-bot"} {
		f := newHousehold(t, "lee")
		f.approve("lee", "lee-agent", "")
		f.reconcile()
		completeBindingStep(t, f.db, "elm", "lee", 1, false)
		f.forge.down["krzystof-agent"] = true
		f.approve("lee", "krzystof-agent", "lee-agent")
		if err := f.controller.Reconcile(context.Background(), false); err == nil {
			t.Fatal("an unavailable issuer was not reported")
		}
		if err := f.controller.Rotate(context.Background(), "elm", "lee", contract.BindingOneDev); err == nil {
			t.Fatal("a rotation through an unavailable issuer was accepted")
		}
		f.expectTokens("lee-agent")
		if binding := f.binding("lee"); !binding.ExactlyLive() || binding.PendingIssuer != "" {
			t.Fatalf("binding after a failed replacement = %+v", binding)
		}

		f.approve("lee", correction, "krzystof-agent")
		f.reconcile()
		if correction != "lee-agent" {
			completeBindingStep(t, f.db, "elm", "lee", 2, false)
			f.reconcile()
		}
		f.expectTokens(correction)
	}
}

// Catches: a withdrawal reported as done, or an account exchanged, before the
// upgrade could verify who issued the existing credential.
func TestUpgradeRefusesAccountChangesUntilTheIssuerIsVerified(t *testing.T) {
	for _, rotating := range []bool{false, true} {
		f := newHousehold(t, "jamie")
		f.approve("jamie", legacyAccount, "")
		f.reconcile()
		completeBindingStep(t, f.db, "elm", "jamie", 1, false)
		if rotating {
			f.must(f.controller.Rotate(context.Background(), "elm", "jamie", contract.BindingOneDev))
		}
		f.makeLegacy()
		f.forge.down[legacyAccount] = true
		if err := f.controller.Reconcile(context.Background(), false); err == nil {
			t.Fatal("an unavailable issuer was not reported")
		}
		for _, change := range [][2]string{{"", legacyAccount}, {"erin-agent", ""}, {legacyAccount, ""}} {
			if _, err := f.db.SetExecutorOneDevAccount("elm", "jamie", change[0], change[1]); err == nil ||
				!strings.Contains(err.Error(), "issuer is not verified yet") {
				t.Fatalf("change %q before verification = %v", change, err)
			}
		}
		f.forge.down = nil
		f.reconcile()
		f.approve("jamie", "", legacyAccount)
		f.reconcile()
		f.expectTokens()
	}
}

// Catches: an old issuance that created no token blocking the first assignment
// or being finished through the operator's account.
func TestUpgradeAllowsAFirstAssignmentAfterAnEmptyIssuance(t *testing.T) {
	f := newHousehold(t, "lee")
	f.must(f.db.CreateSubjectBinding(store.SubjectBinding{TargetID: "elm", ExecutorID: "lee",
		Binding: contract.BindingOneDev, AuthorityPath: "path", TokenName: "planned", Phase: "issuing"}))
	if _, err := f.db.SetExecutorOneDevAccount("elm", "lee", "lee-agent", ""); err == nil {
		t.Fatal("an account was approved before the missing token was confirmed")
	}
	f.reconcile()
	f.expectTokens()
	f.approve("lee", "lee-agent", "")
	f.reconcile()
	f.expectTokens("lee-agent")
}

// Catches: exchanged issuer credentials issuing a token for the wrong person.
func TestOneDevProviderRefusesACredentialOfAnotherAccount(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/~api/users/me" {
			t.Errorf("unexpected request %s %s", r.Method, r.URL.Path)
		}
		fmt.Fprint(w, `{"id": 7, "name": "erin-agent"}`)
	}))
	defer server.Close()
	provider := subjectbinding.NewOneDevProvider(forge.New(server.URL, "lee-agent", "token"), "lee-agent")
	ctx := context.Background()
	_, findErr := provider.Find(ctx, "name")
	_, _, createErr := provider.Create(ctx, "name")
	for _, err := range []error{findErr, createErr, provider.Revoke(ctx, 1)} {
		if err == nil || errors.Is(err, forge.ErrNotFound) || !strings.Contains(err.Error(), `authenticates as "erin-agent"`) {
			t.Fatalf("exchanged credential = %v", err)
		}
	}
}
