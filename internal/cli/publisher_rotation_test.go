package cli_test

import (
	"bytes"
	"net/http"
	"strconv"
	"strings"
	"testing"

	"github.com/nostreka/wepwawet/internal/authority"
	"github.com/nostreka/wepwawet/internal/cli"
	"github.com/nostreka/wepwawet/internal/forge"
	"github.com/nostreka/wepwawet/internal/store"

	_ "modernc.org/sqlite"
)

// rotatedTokenName is the identity the first rotation of project 12's publisher
// issues: the publisher a binding provisions is identity 1 and unsuffixed.
const rotatedTokenName = "wepwawet-publisher-12-2"

// Catches: a rotation that revokes the current publisher before CI holds the
// fresh one — which strands the product with no working publisher — or that
// widens the new identity's scope, disturbs the repository binding, or lets a
// credential value into the result.
func TestRotatePublisherMaterializesBeforeRevoking(t *testing.T) {
	fake := newFakeForge()
	env := setupDeploymentCreate(t, fake)
	provisioned := bindWithPublisher(t, env)
	issuedBefore := fake.createdTokens
	authorizationsBefore := len(fake.authorizations)

	var stdout, stderr bytes.Buffer
	if code := cli.Run(rotateArgs(), &stdout, &stderr); code != 0 {
		t.Fatalf("rotate-publisher exited %d: %s", code, stderr.String())
	}

	// Exactly one fresh identity, scoped the way a bound product's publisher is.
	if fake.createdTokens != issuedBefore+1 || fake.createdToken.Name != rotatedTokenName ||
		fake.createdToken.HasOwnerPermissions || fake.createdToken.OwnerID != selfUserID {
		t.Fatalf("the rotation issued %d identities in all, last %+v", fake.createdTokens,
			fake.createdToken)
	}
	want := tokenAuthorization{TokenID: fake.lastTokenID, ProjectID: parentProjectID,
		RoleID: publisherRoleID}
	if len(fake.authorizations) != authorizationsBefore+1 ||
		fake.authorizations[authorizationsBefore] != want {
		t.Fatalf("the rotation authorized %+v, want exactly one more grant %+v",
			fake.authorizations, want)
	}

	// CI holds the fresh value before the identity it replaces is revoked, and
	// the fresh value is proved able to publish to this product before either.
	value := tokenValue(fake.lastTokenID)
	proved, materialized, revoked := -1, -1, -1
	for index, call := range fake.calls() {
		switch {
		case call.method == http.MethodPost && strings.HasPrefix(call.path, "/v2/"):
			proved = index
		case call.method == http.MethodPost && call.path == "/~api/projects/12/setting":
			materialized = index
		case call.method == http.MethodDelete &&
			call.path == "/~api/access-tokens/"+itoa(provisioned.ForgeTokenID):
			revoked = index
		}
	}
	if proved < 0 || materialized < proved || revoked < materialized {
		t.Fatalf("proof happened at call %d, materialization at %d and revocation at %d",
			proved, materialized, revoked)
	}
	if secret, ok := fake.secret(forge.PublisherSecretName); !ok || secret.value != value ||
		secret.authorization != `on branch "main"` {
		t.Fatalf("the publisher job secret is %+v (present=%t)", secret, ok)
	}
	if _, live := fake.ownedTokens[provisioned.ForgeTokenID]; live {
		t.Fatal("the identity the rotation replaced is still a live access token")
	}
	// The revoked identity is kept nowhere: not at the forge, and not as a
	// readable generation of the authority path that carried it.
	if destroyed := env.vault.destroyedVersions(
		authority.PublisherPath("onedev", parentProjectID)); len(destroyed) != 1 ||
		destroyed[0] != provisioned.AuthorityVersion {
		t.Fatalf("the rotation destroyed generations %v, want only %d", destroyed,
			provisioned.AuthorityVersion)
	}
	// The repository's own Wepwawet bearer is a different credential and stays
	// exactly where it was.
	if secret, ok := fake.secret(forge.JobSecretName); !ok {
		t.Fatalf("the rotation removed the repository job secret; %v remain", fake.secretNames())
	} else if secret.value == value {
		t.Fatal("the rotation wrote the publisher value into the repository job secret")
	}

	// The authority carries the fresh value as the next generation of the same
	// identity, and the store names it without changing the binding.
	entry, ok := env.vault.entry(authority.PublisherPath("onedev", parentProjectID))
	if !ok || entry.data["password"] != value || entry.version != 2 {
		t.Fatalf("the authority holds generation %d of the publisher", entry.version)
	}
	database := openTestStore(t, env.database)
	repository, err := database.RepositoryByProject("onedev", parentProjectID)
	if err != nil {
		t.Fatal(err)
	}
	if repository.ProjectPath != "jamie/site" || repository.ProjectID != parentProjectID ||
		repository.TokenID == "" || repository.DefaultBranch != "main" {
		t.Fatalf("the rotation changed the repository binding: %+v", repository)
	}
	publisher, err := database.PublisherOf(repository.ID)
	if err != nil {
		t.Fatal(err)
	}
	if publisher.TokenName != rotatedTokenName || publisher.ForgeTokenID != fake.lastTokenID ||
		publisher.AuthorityVersion != 2 || publisher.AuthorityPath != provisioned.AuthorityPath {
		t.Fatalf("the recorded publisher is %+v", publisher)
	}

	out := stdout.String()
	if strings.Contains(out, value) || strings.Contains(out, tokenValue(provisioned.ForgeTokenID)) {
		t.Fatalf("the result exposes a credential value: %q", out)
	}
	for _, want := range []string{
		"rotated repository=jamie/site", "identity=repository/onedev/12",
		"publisher_token=" + rotatedTokenName, "publisher_generation=2",
		"prior_token=" + provisioned.TokenName, "prior=revoked",
		"job_secret=" + forge.PublisherSecretName,
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("the result does not report %s: %q", want, out)
		}
	}

	// A rotation is an operation identity: replaying the one that finished
	// reports what it reached rather than starting another handoff.
	t.Run("replaying the rotation that finished", func(t *testing.T) {
		rotation, err := database.PublisherRotationByID(rotationID(t, out))
		if err != nil {
			t.Fatal(err)
		}
		if rotation.RevokedAt == "" || rotation.IssuedAt == "" {
			t.Fatalf("the completed rotation is recorded as %+v", rotation)
		}
		probes, deleted, written := len(fake.publishProbes), len(fake.deletedTokens),
			settingWrites(fake)

		var replayed, stderr bytes.Buffer
		if code := cli.Run([]string{"repository", "rotate-publisher", "--rotation", rotation.ID},
			&replayed, &stderr); code != 0 {
			t.Fatalf("the replayed rotation exited %d: %s", code, stderr.String())
		}
		if replayed.String() != out {
			t.Fatalf("the replay reported %q, want the stored result %q", replayed.String(), out)
		}
		if fake.createdTokens != issuedBefore+1 || len(fake.publishProbes) != probes ||
			len(fake.deletedTokens) != deleted || settingWrites(fake) != written {
			t.Fatalf("the replay re-ran the handoff: %d identities, %d probes, %d revocations, "+
				"%d job secret writes", fake.createdTokens, len(fake.publishProbes),
				len(fake.deletedTokens), settingWrites(fake))
		}
	})
}

// Catches: a rotation interrupted between storing the fresh identity and
// handing it to CI either revoking the identity CI still holds, or issuing a
// second publisher when the operator runs the same command again.
func TestRotatePublisherResumesAnInterruptedHandoff(t *testing.T) {
	fake := newFakeForge()
	env := setupDeploymentCreate(t, fake)
	provisioned := bindWithPublisher(t, env)
	issuedBefore := fake.createdTokens

	fake.refuseSettingWrites = true
	var stdout, stderr bytes.Buffer
	if code := cli.Run(rotateArgs(), &stdout, &stderr); code == 0 {
		t.Fatalf("a rotation that could not hand the value over reported success: %s",
			stdout.String())
	}
	// The interruption has to land after the fresh identity exists, or the
	// resume below would prove nothing about not issuing a second one.
	if fake.createdTokens != issuedBefore+1 {
		t.Fatalf("the interrupted rotation stopped before issuing: %d identities in all",
			fake.createdTokens)
	}
	if _, live := fake.ownedTokens[provisioned.ForgeTokenID]; !live {
		t.Fatal("the interrupted rotation revoked the identity CI still holds")
	}
	if secret, _ := fake.secret(forge.PublisherSecretName); secret.value !=
		tokenValue(provisioned.ForgeTokenID) {
		t.Fatal("the interrupted rotation left the publisher job secret unusable")
	}

	fake.refuseSettingWrites = false
	stdout.Reset()
	if code := cli.Run(rotateArgs(), &stdout, &stderr); code != 0 {
		t.Fatalf("the resumed rotation exited %d: %s", code, stderr.String())
	}
	if fake.createdTokens != issuedBefore+1 {
		t.Fatalf("the resumed rotation issued %d identities in all", fake.createdTokens)
	}
	if secret, ok := fake.secret(forge.PublisherSecretName); !ok ||
		secret.value != tokenValue(fake.lastTokenID) {
		t.Fatalf("the resumed rotation left the publisher job secret as %+v (present=%t)",
			secret, ok)
	}
	if _, live := fake.ownedTokens[provisioned.ForgeTokenID]; live {
		t.Fatal("the resumed rotation left the identity it replaced live")
	}
	if !strings.Contains(stdout.String(), "publisher_token="+rotatedTokenName) {
		t.Fatalf("the resumed rotation reported %q", stdout.String())
	}
}

// Catches: a rotation stopped after minting but before storing the value being
// stuck forever, because the forge never shows that value again.
func TestRotatePublisherMintsAgainWhenTheValueWasLost(t *testing.T) {
	fake := newFakeForge()
	env := setupDeploymentCreate(t, fake)
	provisioned := bindWithPublisher(t, env)

	fake.refusePublish = true
	var stdout, stderr bytes.Buffer
	if code := cli.Run(rotateArgs(), &stdout, &stderr); code == 0 {
		t.Fatalf("a rotation that could not publish reported success: %s", stdout.String())
	}
	lost := fake.lastTokenID

	fake.refusePublish = false
	if code := cli.Run(rotateArgs(), &stdout, &stderr); code != 0 {
		t.Fatalf("the resumed rotation exited %d: %s", code, stderr.String())
	}
	if fake.lastTokenID == lost || fake.ownedTokens[lost] != "" ||
		fake.ownedTokens[provisioned.ForgeTokenID] != "" {
		t.Fatalf("the resumed rotation left the tokens %v", fake.ownedTokens)
	}
	if secret, ok := fake.secret(forge.PublisherSecretName); !ok ||
		secret.value != tokenValue(fake.lastTokenID) {
		t.Fatalf("the resumed rotation left the publisher job secret as %+v (present=%t)", secret, ok)
	}
}

// Catches: a rotation replayed across the OpenBao-write/SQLite-record crash
// boundary writing the same credential again — which strands the pre-crash
// generation as a readable copy that no record names and no later revocation
// destroys.
func TestRotatePublisherRecognizesTheGenerationACrashLeftUnrecorded(t *testing.T) {
	fake := newFakeForge()
	env := setupDeploymentCreate(t, fake)
	provisioned := bindWithPublisher(t, env)
	issuedBefore := fake.createdTokens

	// The authority write lands while its record does not, which is the crash
	// boundary: the rotated value is live in the authority and the store still
	// names the prior generation.
	env.vault.commitThenFailWrite = true
	var stdout, stderr bytes.Buffer
	if code := cli.Run(rotateArgs(), &stdout, &stderr); code == 0 {
		t.Fatalf("a rotation that could not record its write reported success: %s", stdout.String())
	}
	if entry, _ := env.vault.entry(provisioned.AuthorityPath); entry.version != 2 {
		t.Fatalf("the interruption left the authority at generation %d, want the unrecorded 2",
			entry.version)
	}

	stdout.Reset()
	if code := cli.Run(rotateArgs(), &stdout, &stderr); code != 0 {
		t.Fatalf("the resumed rotation exited %d: %s", code, stderr.String())
	}
	// Recognized rather than rewritten: the rotated value still lives at the
	// generation the interrupted run wrote, the prior generation is destroyed,
	// and no third generation carries a second copy of either credential.
	entry, _ := env.vault.entry(provisioned.AuthorityPath)
	if entry.version != 2 || entry.data["password"] != tokenValue(fake.lastTokenID) {
		t.Fatalf("the resumed rotation left the authority at generation %d", entry.version)
	}
	if destroyed := env.vault.destroyedVersions(provisioned.AuthorityPath); len(destroyed) != 1 ||
		destroyed[0] != provisioned.AuthorityVersion {
		t.Fatalf("the resumed rotation destroyed generations %v, want only %d", destroyed,
			provisioned.AuthorityVersion)
	}
	if fake.createdTokens != issuedBefore+1 {
		t.Fatalf("the resumed rotation issued %d identities in all", fake.createdTokens)
	}
	if _, live := fake.ownedTokens[provisioned.ForgeTokenID]; live {
		t.Fatal("the resumed rotation left the identity it replaced live")
	}
	if secret, ok := fake.secret(forge.PublisherSecretName); !ok ||
		secret.value != tokenValue(fake.lastTokenID) {
		t.Fatalf("the resumed rotation left the publisher job secret as %+v (present=%t)",
			secret, ok)
	}
	database := openTestStore(t, env.database)
	repository, err := database.RepositoryByProject("onedev", parentProjectID)
	if err != nil {
		t.Fatal(err)
	}
	publisher, err := database.PublisherOf(repository.ID)
	if err != nil {
		t.Fatal(err)
	}
	if publisher.TokenName != rotatedTokenName || publisher.AuthorityVersion != 2 {
		t.Fatalf("the recorded publisher is %+v", publisher)
	}
}

// Catches: rotation reaching a repository that holds no publisher — a
// deployment child submits revisions and publishes nothing — and mutating the
// forge on the way to finding that out.
func TestRotatePublisherRefusesADeploymentChild(t *testing.T) {
	fake := newFakeForge()
	fake.childExists = true
	setupDeploymentCreate(t, fake)

	var stdout, stderr bytes.Buffer
	if code := cli.Run([]string{"repository", "rotate-publisher", "--project",
		"jamie/site/deployment"}, &stdout, &stderr); code == 0 {
		t.Fatalf("rotate-publisher accepted a deployment child: %s", stdout.String())
	}
	if !strings.Contains(stderr.String(), "holds no publisher to rotate") {
		t.Fatalf("the failure does not name the reason: %q", stderr.String())
	}
	for _, call := range fake.calls() {
		if call.method != http.MethodGet {
			t.Fatalf("a refused rotation still mutated the forge: %s %s", call.method, call.path)
		}
	}
}

// bindWithPublisher binds the product through the ordinary command, which is
// what provisions the publishing identity a rotation later replaces.
func bindWithPublisher(t *testing.T, env deploymentEnv) store.Publisher {
	t.Helper()
	var stdout, stderr bytes.Buffer
	if code := cli.Run([]string{"repository", "bind", "--project", "jamie/site"},
		&stdout, &stderr); code != 0 {
		t.Fatalf("repository bind exited %d: %s", code, stderr.String())
	}
	database := openTestStore(t, env.database)
	repository, err := database.RepositoryByProject("onedev", parentProjectID)
	if err != nil {
		t.Fatal(err)
	}
	publisher, err := database.PublisherOf(repository.ID)
	if err != nil {
		t.Fatal(err)
	}
	return publisher
}

func rotateArgs() []string {
	return []string{"repository", "rotate-publisher", "--project", "jamie/site"}
}

// rotationID reads the operation identity out of a rotation result line, which
// is the only place an operator learns the id a replay names.
func rotationID(t *testing.T, result string) string {
	t.Helper()
	for _, field := range strings.Fields(result) {
		if id, ok := strings.CutPrefix(field, "rotation="); ok {
			return id
		}
	}
	t.Fatalf("the result names no rotation: %q", result)
	return ""
}

func itoa(id int64) string { return strconv.FormatInt(id, 10) }
