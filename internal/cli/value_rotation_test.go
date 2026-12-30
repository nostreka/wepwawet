package cli_test

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/nostreka/wepwawet/internal/authority"
	"github.com/nostreka/wepwawet/internal/cli"
	"github.com/nostreka/wepwawet/internal/store"
)

const valueRotationProjectID = 94

// Catches: a --value-stdin rotation minting a random generation when it was
// interrupted before the authority write and is then resumed; a retry after the
// value landed advancing to a third generation or accepting a different value;
// an open plan switching between generated and supplied-value mode; the flag
// writing into a secret that is not an owned generated password; and the value
// reaching output or SQLite.
func TestOwnedPasswordRotatesToSuppliedValueWithoutGenerating(t *testing.T) {
	fake := newFakeForge()
	env := setupDeploymentCreate(t, fake)
	database := openTestStore(t, env.database)
	repository, err := database.BindRepository(store.Binding{Forge: "onedev", ProjectID: valueRotationProjectID,
		ProjectPath: "nostreka/runtime/deployment", DefaultBranch: "main", TokenID: "t", TokenVerifier: "v"})
	if err != nil {
		t.Fatal(err)
	}
	attached, err := database.AttachDeployment(repository.ID, "runtime")
	if err != nil {
		t.Fatal(err)
	}
	fake.documents[fmt.Sprintf("%d/deployment.yaml", valueRotationProjectID)] = valueRotationDocument
	if err := database.CreateTarget("alder", []string{"compose"}); err != nil {
		t.Fatal(err)
	}
	password := func(id, scope, source string) store.SecretDeclaration {
		return store.SecretDeclaration{SecretID: id, Source: source, Type: store.SecretTypePassword,
			Scope: scope, State: store.SecretActive}
	}
	if _, _, err := database.AcceptRevision(store.RevisionInput{
		DeploymentID: attached.DeploymentID, CommitSHA: valueRotationSHA, DocumentSHA: "doc", Detail: `{}`,
		Units: []store.Unit{{Name: "dana", Target: "alder", State: store.UnitActive, Stateless: true}},
		Secrets: []store.SecretDeclaration{
			password("cloud-password", store.ScopeUnit, store.SecretSourceGenerated),
			password("session-key", store.ScopeDeployment, store.SecretSourceGenerated),
			password("icloud", store.ScopeDeployment, store.SecretSourceSupplied),
		},
	}, func([]store.SecretAuthority) error { return nil }); err != nil {
		t.Fatal(err)
	}
	cloud := authority.SecretPath("runtime", "cloud-password", "dana")
	env.vault.seed(cloud, map[string]string{"password": "generated-before-adoption"})
	session := authority.SecretPath("runtime", "session-key", "")
	env.vault.seed(session, map[string]string{"password": "generated-session"})
	if err := database.RecordSecretGeneration(attached.DeploymentID, "cloud-password", store.ScopeUnit, "dana", 1); err != nil {
		t.Fatal(err)
	}
	if err := database.RecordSecretGeneration(attached.DeploymentID, "session-key", store.ScopeDeployment, "", 1); err != nil {
		t.Fatal(err)
	}
	// session-key already has an open generated rotation.
	if _, err := database.PlanSecretRotation("runtime", "session-key", "", 1, []store.RotationParticipantSpec{{
		Deployment: "runtime", Unit: "dana", TargetID: "alder", Role: store.RotationRoleProducer, Payload: `{}`,
	}}); err != nil {
		t.Fatal(err)
	}
	database.Close()

	const supplied = "escrowed-cloud-password"
	run := func(stdin string, args ...string) (int, string) {
		t.Helper()
		inputPath := filepath.Join(t.TempDir(), "value")
		if err := os.WriteFile(inputPath, []byte(stdin), 0o600); err != nil {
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
		code := cli.Run(append([]string{"secret", "rotate"}, args...), &stdout, &stderr)
		output := stdout.String() + stderr.String()
		if strings.Contains(output, supplied) {
			t.Fatal("rotation output exposed the supplied value")
		}
		return code, output
	}
	authorityAt := func(path string, version int, value string) {
		t.Helper()
		entry, _ := env.vault.entry(path)
		if entry.version != version || entry.data["password"] != value {
			t.Fatalf("%s is at generation %d, want generation %d with the expected value", path, entry.version, version)
		}
	}
	rotateCloud := []string{"--deployment", "runtime", "--secret", "cloud-password", "--unit", "dana", "--value-stdin"}

	if code, output := run(supplied, "--deployment", "runtime", "--secret", "icloud", "--value-stdin"); code == 0 ||
		!strings.Contains(output, "supplied secret") {
		t.Fatalf("supplied secret accepted --value-stdin: code=%d output=%s", code, output)
	}
	if code, output := run(supplied, "--deployment", "runtime", "--secret", "session-key", "--value-stdin"); code == 0 ||
		!strings.Contains(output, "generates its value") {
		t.Fatalf("open generated rotation continued with a supplied value: code=%d output=%s", code, output)
	}
	authorityAt(session, 1, "generated-session")

	// Interrupted before the authority write: resume refuses to mint, and a
	// generated rotation cannot take the open plan over.
	env.vault.failWrite = true
	if code, output := run(supplied, rotateCloud...); code == 0 {
		t.Fatalf("failed authority write reported success: %s", output)
	}
	authorityAt(cloud, 1, "generated-before-adoption")
	var planned store.Rotation
	open, err := openTestStore(t, env.database).ListOpenRotations("runtime")
	if err != nil {
		t.Fatal(err)
	}
	for _, rotation := range open {
		if rotation.SecretID == "cloud-password" {
			planned = rotation
		}
	}
	if !planned.SuppliedValue || planned.AuthorityUnit != "dana" || planned.FromVersion != 1 || planned.ToVersion != 2 {
		t.Fatalf("interrupted plan = %+v", planned)
	}
	if code, output := run("", "--rotation", planned.ID); code == 0 || !strings.Contains(output, "--value-stdin") {
		t.Fatalf("resume without the value: code=%d output=%s", code, output)
	}
	if code, output := run("", "--deployment", "runtime", "--secret", "cloud-password", "--unit", "dana"); code == 0 {
		t.Fatalf("generated rotation took over the supplied-value plan: %s", output)
	}
	authorityAt(cloud, 1, "generated-before-adoption")

	// The value lands but the response is lost; a different value is refused
	// and the same value reuses generation 2.
	env.vault.commitThenFailWrite = true
	if code, output := run(supplied, rotateCloud...); code == 0 {
		t.Fatalf("lost authority response reported success: %s", output)
	}
	authorityAt(cloud, 2, supplied)
	if code, output := run("another-value", rotateCloud...); code == 0 {
		t.Fatalf("different value replaced the landed generation: %s", output)
	}
	authorityAt(cloud, 2, supplied)
	code, output := run(supplied, rotateCloud...)
	if code != 0 || !strings.Contains(output, "from_version=1 to_version=2") {
		t.Fatalf("same-value retry: code=%d output=%s", code, output)
	}
	authorityAt(cloud, 2, supplied)

	reader := openTestStore(t, env.database)
	instance, err := reader.SecretInstanceOf(attached.DeploymentID, "cloud-password", "dana")
	if err != nil || instance.AuthorityVersion != 2 {
		t.Fatalf("catalog = %+v (%v)", instance, err)
	}
	rotation, err := reader.RotationByID(planned.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(rotation.Participants) != 1 || rotation.Participants[0].Status != store.ParticipantQueued {
		t.Fatalf("participants = %+v, want runtime/dana queued", rotation.Participants)
	}
	for _, databasePath := range []string{env.database, env.database + "-wal"} {
		body, readErr := os.ReadFile(databasePath)
		if readErr != nil && !errors.Is(readErr, os.ErrNotExist) {
			t.Fatal(readErr)
		}
		if bytes.Contains(body, []byte(supplied)) {
			t.Fatalf("supplied value entered SQLite at %s", databasePath)
		}
	}
}

const valueRotationSHA = "4444444444444444444444444444444444444444"

const valueRotationDocument = `x-wepwawet:
  version: 1
  deployment: runtime
  secrets:
    cloud-password:
      type: password
      scope: unit
      source: {kind: generated}
      rotation: manual
  services:
    api:
      secrets:
        - use: cloud-password
          as: {env: CLOUD_PASSWORD}
          on_change: redeploy
  units:
    dana:
      target: alder
services:
  api:
    image: git.example.com/nostreka/runtime/api@sha256:` + imageDigest + `
`
