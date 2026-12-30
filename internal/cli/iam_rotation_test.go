package cli

import (
	"encoding/json"
	"errors"
	"path/filepath"
	"strings"
	"testing"

	"github.com/nostreka/wepwawet/internal/contract"
	"github.com/nostreka/wepwawet/internal/store"
	"github.com/nostreka/wepwawet/internal/target"
)

// Catches: rotating the Login PAT or an oidc_client through the OpenBao
// generated-secret path, which has no live generation for issued IAM secrets.
func TestIssuedIAMRotationSkipsOpenBao(t *testing.T) {
	if !issuedIAMRotation(store.SecretDeclaration{Type: store.SecretTypePassword, Issuer: contract.IssuerOIDC}) {
		t.Fatal("login PAT was not classified as issued IAM")
	}
	if !issuedIAMRotation(store.SecretDeclaration{Type: store.SecretTypeOIDCClient}) {
		t.Fatal("oidc_client was not classified as issued IAM")
	}
	if issuedIAMRotation(store.SecretDeclaration{Type: store.SecretTypePassword}) {
		t.Fatal("a generated password was classified as issued IAM")
	}
}

// Catches: issued-IAM resume leaving participants on mixed generations, or a
// missing consumer deployment being silently recorded under the producer's id.
func TestIssuedIAMRotationConvergesTheWholeDurablePlan(t *testing.T) {
	database, err := store.Open(filepath.Join(t.TempDir(), "wepwawet.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	attach := func(name string, projectID int64) store.Repository {
		t.Helper()
		bound, err := database.BindRepository(store.Binding{
			Forge: "onedev", ProjectPath: "owner/" + name, ProjectID: projectID,
			DefaultBranch: "main", TokenID: "token-" + name,
			TokenVerifier: "verifier-" + name, TokenAuthority: "authority-" + name,
		})
		if err != nil {
			t.Fatal(err)
		}
		attached, err := database.AttachDeployment(bound.ID, name)
		if err != nil {
			t.Fatal(err)
		}
		return attached
	}
	producer := attach("producer", 1)
	consumer := attach("consumer", 2)
	declared := store.SecretDeclaration{
		Type: store.SecretTypePassword, Issuer: contract.IssuerOIDC,
		Source: store.SecretSourceImport, RotationInterval: "24h",
	}
	payload := func(deployment, unit, alias, scope string) string {
		t.Helper()
		body, err := json.Marshal(target.Bundle{Deployment: deployment, Unit: unit,
			Secrets: []target.SecretBinding{{Secret: alias, Scope: scope}}})
		if err != nil {
			t.Fatal(err)
		}
		return string(body)
	}
	planned := store.Rotation{Deployment: "producer", SecretID: "login",
		FromVersion: 2, ToVersion: 3, Participants: []store.RotationParticipant{
			{Deployment: "producer", Unit: "api", Role: store.RotationRoleProducer,
				Status: store.ParticipantPending, Payload: payload("producer", "api", "login", store.ScopeDeployment)},
			{Deployment: "consumer", Unit: "web", Role: store.RotationRoleConsumer,
				Status: store.ParticipantPending, Payload: payload("consumer", "web", "login", store.ScopeUnit)},
		}}
	if err := bumpIssuedRotation(database, "producer", "login", declared, planned); err != nil {
		t.Fatal(err)
	}
	for _, participant := range []struct {
		repository store.Repository
		unit       string
		scope      string
	}{
		{producer, "api", store.ScopeDeployment}, {consumer, "web", store.ScopeUnit},
	} {
		generation, err := database.EnsureIssuedGeneration(participant.repository.Deployment,
			participant.unit, "login", declared.RotationInterval)
		if err != nil || generation != planned.ToVersion {
			t.Fatalf("%s/%s generation = %d (%v), want %d",
				participant.repository.Deployment, participant.unit, generation, err, planned.ToVersion)
		}
		instance, err := database.SecretInstanceOf(participant.repository.DeploymentID,
			"login", participant.unit)
		if err != nil || instance.AuthorityVersion != planned.ToVersion || instance.Scope != participant.scope {
			t.Fatalf("%s/%s catalog = %+v (%v)", participant.repository.Deployment,
				participant.unit, instance, err)
		}
	}

	missingPlan := store.Rotation{Deployment: "producer", SecretID: "missing-login",
		FromVersion: 1, ToVersion: 2, Participants: []store.RotationParticipant{
			{Deployment: "producer", Unit: "api", Role: store.RotationRoleProducer,
				Status: store.ParticipantPending, Payload: payload("producer", "api", "missing-login", store.ScopeUnit)},
			{Deployment: "missing", Unit: "ghost", Role: store.RotationRoleConsumer,
				Status: store.ParticipantPending, Payload: payload("missing", "ghost", "missing-login", store.ScopeUnit)},
		}}
	if err := bumpIssuedRotation(database, "producer", "missing-login", declared, missingPlan); err == nil {
		t.Fatal("missing participant deployment did not abort the rotation")
	}
	if _, err := database.SecretInstanceOf(producer.DeploymentID, "missing-login", "ghost"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("missing consumer generation was written under producer id: %v", err)
	}
	if _, err := database.SecretInstanceOf(producer.DeploymentID, "missing-login", "api"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("plan mutated before every participant resolved: %v", err)
	}

	concurrentPlan := store.Rotation{Deployment: "producer", SecretID: "concurrent-login",
		FromVersion: 1, ToVersion: 2, Participants: []store.RotationParticipant{{
			Deployment: "producer", Unit: "api", Role: store.RotationRoleProducer,
			Status:  store.ParticipantPending,
			Payload: payload("producer", "api", "concurrent-login", store.ScopeUnit),
		}}}
	errs := make(chan error, 2)
	for range 2 {
		go func() {
			errs <- bumpIssuedRotation(database, "producer", "concurrent-login", declared,
				concurrentPlan)
		}()
	}
	for range 2 {
		if err := <-errs; err != nil {
			t.Fatalf("concurrent resume: %v", err)
		}
	}
	if generation, err := database.EnsureIssuedGeneration("producer", "api", "concurrent-login",
		declared.RotationInterval); err != nil || generation != concurrentPlan.ToVersion {
		t.Fatalf("concurrent resumes reached generation %d (%v), want exactly %d",
			generation, err, concurrentPlan.ToVersion)
	}

	retiredPayload, err := json.Marshal(target.Bundle{Deployment: "consumer", Unit: "web",
		Secrets: []target.SecretBinding{{
			Secret: "local-client", Scope: store.ScopeUnit,
			AuthorityDeployment: "producer", AuthoritySecret: "oidc-client",
		}}})
	if err != nil {
		t.Fatal(err)
	}
	retiredPlan := store.Rotation{Deployment: "producer", SecretID: "oidc-client",
		FromVersion: 1, ToVersion: 2, Participants: []store.RotationParticipant{{
			Deployment: "consumer", Unit: "web", Role: store.RotationRoleConsumer,
			Status: store.ParticipantPending, Payload: string(retiredPayload),
		}}}
	exported := store.SecretDeclaration{Type: store.SecretTypeOIDCClient,
		Source: store.SecretSourceGenerated, RotationInterval: "24h"}
	if err := bumpIssuedRotation(database, "producer", "oidc-client", exported, retiredPlan); err != nil {
		t.Fatal(err)
	}
	for _, alias := range []string{"local-client", "oidc-client"} {
		if _, err := database.SecretInstanceOf(consumer.DeploymentID, alias, "web"); !errors.Is(err, store.ErrNotFound) {
			t.Fatalf("inactive consumer gained generation under alias %s: %v", alias, err)
		}
	}
}

// Catches: deployment-scoped rotation planning rejecting an active imported
// oidc_client as "rotate the producer export" instead of building a consumer
// participant, and an ordinary import gaining a rotation of its own.
func TestRotationParticipantRoleOfAnImportedOIDCClient(t *testing.T) {
	client := target.SecretBinding{
		Secret: "web-client", Type: contract.TypeOIDCClient,
		AuthorityDeployment: "nostreka-zitadel", AuthoritySecret: "clients",
	}
	if role, err := rotationParticipantRole(client, "web-client"); err != nil ||
		role != store.RotationRoleConsumer {
		t.Fatalf("imported oidc_client role = %q (%v)", role, err)
	}
	owned := target.SecretBinding{Secret: "clients", Type: contract.TypeOIDCClient}
	if role, err := rotationParticipantRole(owned, "clients"); err != nil ||
		role != store.RotationRoleProducer {
		t.Fatalf("exported oidc_client role = %q (%v)", role, err)
	}
	password := target.SecretBinding{
		Secret: "db", AuthorityDeployment: "producer", AuthoritySecret: "app-password",
	}
	if _, err := rotationParticipantRole(password, "db"); err == nil ||
		!strings.Contains(err.Error(), "rotate the producer export") {
		t.Fatalf("password import error = %v", err)
	}
}
