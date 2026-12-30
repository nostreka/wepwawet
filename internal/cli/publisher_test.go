package cli_test

import (
	"bytes"
	"net/http"
	"strings"
	"testing"

	"github.com/nostreka/wepwawet/internal/authority"
	"github.com/nostreka/wepwawet/internal/cli"
	"github.com/nostreka/wepwawet/internal/forge"
	"github.com/nostreka/wepwawet/internal/store"

	_ "modernc.org/sqlite"
)

// priorPublisher is the manually owned publishing identity the live estate has
// today: one hand-made OneDev access token, materialized as a job secret whose
// name Wepwawet does not own, and escrowed in 1Password.
const (
	priorSecretName = "access-token"
	priorTokenName  = "onedev-image-publisher"
	priorTokenID    = int64(42)
	priorValue      = "hand-made"
)

// strandedTokenID is the publisher of a replacement interrupted between
// recording the identity and materializing it.
const strandedTokenID = int64(55)

// Catches: a replacement that revokes the prior external identity before the
// new publisher is proven able to publish — which strands the product with no
// working publisher — and one that reaches for the prior value instead of
// naming the identity it replaces.
func TestReplacePublisherProvesTheNewIdentityBeforeRevoking(t *testing.T) {
	fake := newFakeForge()
	fake.jobSecrets[priorSecretName] = jobSecret{priorValue, `on branch "main"`}
	fake.ownedTokens[priorTokenID] = priorTokenName
	env := setupDeploymentCreate(t, fake)

	var stdout, stderr bytes.Buffer
	if code := cli.Run(replaceArgs(), &stdout, &stderr); code != 0 {
		t.Fatalf("replace-publisher exited %d: %s", code, stderr.String())
	}

	// Exactly one fresh publisher, scoped the way a bound product's publisher is.
	if fake.createdTokens != 1 || fake.createdToken.Name != "wepwawet-publisher-12" ||
		fake.createdToken.HasOwnerPermissions || fake.createdToken.OwnerID != selfUserID {
		t.Fatalf("the replacement issued %d identities, last %+v", fake.createdTokens,
			fake.createdToken)
	}
	want := tokenAuthorization{TokenID: fake.lastTokenID, ProjectID: parentProjectID,
		RoleID: publisherRoleID}
	if len(fake.authorizations) != 1 || fake.authorizations[0] != want {
		t.Fatalf("the replacement authorized %+v, want exactly %+v", fake.authorizations, want)
	}

	// The publication proof exercises the new credential on this project alone,
	// and it happens before the prior identity is revoked.
	if len(fake.publishProbes) != 1 ||
		!strings.HasPrefix(fake.publishProbes[0], "/v2/jamie/site/") {
		t.Fatalf("the replacement proved publication as %v", fake.publishProbes)
	}
	proved, revoked := -1, -1
	for index, call := range fake.calls() {
		switch {
		case call.method == http.MethodPost && strings.HasPrefix(call.path, "/v2/"):
			proved = index
		case call.method == http.MethodDelete && call.path == "/~api/access-tokens/42":
			revoked = index
		}
	}
	if proved < 0 || revoked < 0 || revoked < proved {
		t.Fatalf("proof happened at call %d and revocation at %d", proved, revoked)
	}

	// The prior identity is gone, and so is the job secret that carried it.
	if _, ok := fake.secret(priorSecretName); ok {
		t.Fatal("the job secret that carried the prior publisher survived the replacement")
	}
	value := tokenValue(fake.lastTokenID)
	if secret, ok := fake.secret(forge.PublisherSecretName); !ok || secret.value != value ||
		secret.authorization != `on branch "main"` {
		t.Fatalf("the replacement job secret is %+v (present=%t)", secret, ok)
	}

	// The prior value is never ingested: the authority holds the new publisher
	// and has never seen the old one.
	entry, ok := env.vault.entry(authority.PublisherPath("onedev", parentProjectID))
	if !ok || entry.data["password"] != value {
		t.Fatalf("the authority holds %v for the replacement publisher", entry.data)
	}
	if env.vault.holds(priorValue) {
		t.Fatal("the replacement wrote the prior publisher value into the authority")
	}
	out := stdout.String()
	if strings.Contains(out, value) || strings.Contains(out, priorValue) {
		t.Fatalf("the result exposes a credential value: %q", out)
	}
	for _, want := range []string{
		"replaced repository=jamie/site", "identity=repository/onedev/12",
		"prior_secret=" + priorSecretName, "prior_token=" + priorTokenName, "prior=revoked",
		"publisher_token=wepwawet-publisher-12", "publisher_generation=1", "escrow=deletable",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("the result does not report %s: %q", want, out)
		}
	}

	// A prior identity the runtime account does not own cannot be revoked
	// through any OneDev API it has, and guessing is worse than refusing. The
	// refusal has to come before anything is issued.
	t.Run("without a prior identity the runtime account owns", func(t *testing.T) {
		fake := newFakeForge()
		fake.jobSecrets[priorSecretName] = jobSecret{priorValue, `on branch "main"`}
		env := setupDeploymentCreate(t, fake)

		var stdout, stderr bytes.Buffer
		if code := cli.Run(replaceArgs(), &stdout, &stderr); code == 0 {
			t.Fatalf("the replacement revoked an identity it cannot own: %s", stdout.String())
		}
		if !strings.Contains(stderr.String(), "owns no access token named "+priorTokenName) {
			t.Fatalf("the failure does not name the divergence: %q", stderr.String())
		}
		for _, call := range fake.calls() {
			if call.method != http.MethodGet {
				t.Fatalf("a refused replacement still mutated the forge: %s %s",
					call.method, call.path)
			}
		}
		if fake.createdTokens != 0 {
			t.Fatalf("a refused replacement issued %d identities", fake.createdTokens)
		}
		if _, ok := env.vault.entry(authority.PublisherPath("onedev", parentProjectID)); ok {
			t.Fatal("a refused replacement wrote publisher material to the authority")
		}
		if secret, _ := fake.secret(priorSecretName); secret.value != priorValue {
			t.Fatalf("a refused replacement disturbed the prior job secret: %+v", secret)
		}
	})

	// Provisioning records the identity before it materializes it, so a crash
	// in between leaves a recorded publisher whose value has reached the
	// authority and not the repository. Resuming there must install the value
	// it is about to prove: the worst shape is a prior credential occupying
	// Wepwawet's own job secret name, where skipping materialization proves and
	// revokes while CI still holds the old value under that very name.
	t.Run("resuming a replacement recorded before it was materialized", func(t *testing.T) {
		fake := newFakeForge()
		fake.jobSecrets[forge.PublisherSecretName] = jobSecret{priorValue, `on branch "main"`}
		fake.ownedTokens[priorTokenID] = priorTokenName
		env := setupDeploymentCreate(t, fake)

		// What the interrupted run had already done: the identity exists and is
		// authorized, its value is in the authority, both rows are written --
		// and the job secret still carries the prior publisher.
		fake.ownedTokens[strandedTokenID] = "wepwawet-publisher-12"
		fake.authorizations = append(fake.authorizations, tokenAuthorization{
			TokenID: strandedTokenID, ProjectID: parentProjectID, RoleID: publisherRoleID})
		authorityPath := authority.PublisherPath("onedev", parentProjectID)
		env.vault.seed(authorityPath, map[string]string{"password": tokenValue(strandedTokenID)})

		database := openTestStore(t, env.database)
		repository, err := database.RepositoryByProject("onedev", parentProjectID)
		if err != nil {
			t.Fatal(err)
		}
		if err := database.RecordPublisher(store.Publisher{RepositoryID: repository.ID,
			ForgeTokenID: strandedTokenID, TokenName: "wepwawet-publisher-12",
			AuthorityPath: authorityPath, AuthorityVersion: 1}); err != nil {
			t.Fatal(err)
		}
		if err := database.BeginPublisherReplacement(store.PublisherReplacement{
			RepositoryID: repository.ID, PriorSecret: forge.PublisherSecretName,
			PriorTokenName: priorTokenName}); err != nil {
			t.Fatal(err)
		}

		var stdout, stderr bytes.Buffer
		code := cli.Run([]string{"repository", "replace-publisher", "--project", "jamie/site",
			"--prior-secret", forge.PublisherSecretName, "--prior-token", priorTokenName,
			"--confirm", "jamie/site"}, &stdout, &stderr)
		if code != 0 {
			t.Fatalf("the resumed replacement exited %d: %s", code, stderr.String())
		}
		if fake.createdTokens != 0 {
			t.Fatalf("the resumed replacement issued %d publishing identities", fake.createdTokens)
		}

		// The value that was proved and the value CI holds are the same one.
		value := tokenValue(strandedTokenID)
		if secret, ok := fake.secret(forge.PublisherSecretName); !ok || secret.value != value ||
			secret.authorization != `on branch "main"` {
			t.Fatalf("the resumed replacement left the publisher job secret as %+v (present=%t)",
				secret, ok)
		}
		materialized, proved, revoked := -1, -1, -1
		for index, call := range fake.calls() {
			switch {
			case call.method == http.MethodPost && call.path == "/~api/projects/12/setting":
				materialized = index
			case call.method == http.MethodPost && strings.HasPrefix(call.path, "/v2/"):
				proved = index
			case call.method == http.MethodDelete && call.path == "/~api/access-tokens/42":
				revoked = index
			}
		}
		if materialized < 0 || proved < materialized || revoked < proved {
			t.Fatalf("materialization happened at call %d, proof at %d and revocation at %d",
				materialized, proved, revoked)
		}
		if env.vault.holds(priorValue) {
			t.Fatal("the resumed replacement wrote the prior publisher value into the authority")
		}
	})
}

// Catches: retrying a completed replacement issuing a second publishing
// identity, or re-revoking rather than reporting the result it already reached.
func TestReplacePublisherRetryReturnsTheCompletedResult(t *testing.T) {
	fake := newFakeForge()
	fake.jobSecrets[priorSecretName] = jobSecret{priorValue, `on branch "main"`}
	fake.ownedTokens[priorTokenID] = priorTokenName
	setupDeploymentCreate(t, fake)

	var first, stderr bytes.Buffer
	if code := cli.Run(replaceArgs(), &first, &stderr); code != 0 {
		t.Fatalf("replace-publisher exited %d: %s", code, stderr.String())
	}
	probes, deleted := len(fake.publishProbes), len(fake.deletedTokens)
	written := settingWrites(fake)

	var second bytes.Buffer
	if code := cli.Run(replaceArgs(), &second, &stderr); code != 0 {
		t.Fatalf("the retried replacement exited %d: %s", code, stderr.String())
	}
	if fake.createdTokens != 1 {
		t.Fatalf("a retried replacement issued %d publishing identities", fake.createdTokens)
	}
	if len(fake.publishProbes) != probes || len(fake.deletedTokens) != deleted ||
		settingWrites(fake) != written {
		t.Fatalf("a retried replacement re-ran the handoff: %d probes, %d revocations, "+
			"%d job secret writes", len(fake.publishProbes), len(fake.deletedTokens),
			settingWrites(fake))
	}
	if second.String() != first.String() {
		t.Fatalf("the retry reported %q, want the existing result %q", second.String(),
			first.String())
	}
}

// settingWrites counts the job secret writes the forge has taken, which is how
// a test sees a completed replacement leaving the repository alone.
func settingWrites(fake *fakeForge) int {
	written := 0
	for _, call := range fake.calls() {
		if call.method == http.MethodPost && strings.HasSuffix(call.path, "/setting") {
			written++
		}
	}
	return written
}

func replaceArgs() []string {
	return []string{"repository", "replace-publisher", "--project", "jamie/site",
		"--prior-secret", priorSecretName, "--prior-token", priorTokenName,
		"--confirm", "jamie/site"}
}
