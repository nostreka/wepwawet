package cli_test

import (
	"bytes"
	"fmt"
	"strings"
	"testing"

	"github.com/nostreka/wepwawet/internal/authority"
	"github.com/nostreka/wepwawet/internal/cli"
	"github.com/nostreka/wepwawet/internal/store"
)

const (
	producerProjectID = 91
	consumerProjectID = 92
	isolatedProjectID = 93
)

// Catches: one consumer unit importing the rotated producer instance under two
// aliases, where the alias only an application installation consumes is listed
// first. That candidate cannot become a rotation participant, and if it marks
// the unit as seen on the way past, the service-bound alias that follows is
// suppressed: the unit never activates, so its service keeps the superseded
// credential while the rotation reports success. Also catches fan-out reaching
// a deployment whose only consumer is an installation, which has no unit work
// to plan at all.
func TestSecretRotateReachesTheServiceBoundAliasExactlyOnce(t *testing.T) {
	fake := newFakeForge()
	env := setupDeploymentCreate(t, fake)
	database := openTestStore(t, env.database)

	attach := func(projectID int64, path, deployment, document string) int64 {
		t.Helper()
		repository, err := database.BindRepository(store.Binding{Forge: "onedev", ProjectID: projectID,
			ProjectPath: path, DefaultBranch: "main",
			TokenID: "t" + deployment, TokenVerifier: "v" + deployment})
		if err != nil {
			t.Fatal(err)
		}
		attached, err := database.AttachDeployment(repository.ID, deployment)
		if err != nil {
			t.Fatal(err)
		}
		fake.documents[fmt.Sprintf("%d/deployment.yaml", projectID)] = document
		return attached.DeploymentID
	}

	if err := database.CreateTarget("alder", []string{"compose"}); err != nil {
		t.Fatal(err)
	}
	if err := database.CreateTarget("hickory", nil); err != nil {
		t.Fatal(err)
	}
	if err := database.CreateExecutor("hickory", "jamie", store.KindUserLinux, "jamie",
		[]string{store.CapabilityHostApplication}); err != nil {
		t.Fatal(err)
	}
	if err := database.MarkExecutorEnrolled("hickory", "jamie", "serial", "2099-01-01T00:00:00Z"); err != nil {
		t.Fatal(err)
	}

	producer := attach(producerProjectID, "nostreka/runtime/deployment", "runtime", producerDocument)
	consumer := attach(consumerProjectID, "nostreka/seszat/deployment", "seszat", consumerDocument)
	isolated := attach(isolatedProjectID, "nostreka/tools/deployment", "tools", isolatedDocument)

	unprotected := false
	if _, _, err := database.AcceptRevision(store.RevisionInput{
		DeploymentID: producer, CommitSHA: producerSHA, DocumentSHA: "doc", Detail: `{}`,
		Units: []store.Unit{{Name: "jamie", Target: "alder", State: store.UnitActive, Stateless: true}},
		Secrets: []store.SecretDeclaration{{
			SecretID: "bridge-token", Source: store.SecretSourceGenerated,
			Scope: store.ScopeUnit, State: store.SecretActive,
			ExportProtected: &unprotected, ExportLocality: "fleet",
		}},
	}, nil); err != nil {
		t.Fatal(err)
	}

	imported := func(alias string) store.SecretDeclaration {
		return store.SecretDeclaration{
			SecretID: alias, Source: store.SecretSourceImport, State: store.SecretActive,
			ImportID: "deployment/runtime/bridge-token", ProducerUnit: "jamie",
		}
	}
	// "tetra-a" sorts first and only the installation consumes it; "tetra-b" is
	// the alias the web service binds.
	if _, _, err := database.AcceptRevision(store.RevisionInput{
		DeploymentID: consumer, CommitSHA: consumerSHA, DocumentSHA: "doc", Detail: `{}`,
		Units:   []store.Unit{{Name: "web", Target: "alder", State: store.UnitActive, Stateless: true}},
		Secrets: []store.SecretDeclaration{imported("tetra-a"), imported("tetra-b")},
		Installations: []store.Installation{{
			Name: "hickory", Application: "seszat", TargetID: "hickory", ExecutorID: "jamie",
			State: store.InstallationActive, RequestedSecrets: map[string]string{"tetra": "tetra-a"},
		}},
	}, nil); err != nil {
		t.Fatal(err)
	}

	// A second consuming deployment whose only consumer is an installation: it
	// has a unit, but no service of it binds the import.
	if _, _, err := database.AcceptRevision(store.RevisionInput{
		DeploymentID: isolated, CommitSHA: isolatedSHA, DocumentSHA: "doc", Detail: `{}`,
		Units:   []store.Unit{{Name: "sync", Target: "alder", State: store.UnitActive, Stateless: true}},
		Secrets: []store.SecretDeclaration{imported("tetra-only")},
		Installations: []store.Installation{{
			Name: "hickory", Application: "tools", TargetID: "hickory", ExecutorID: "jamie",
			State: store.InstallationActive, RequestedSecrets: map[string]string{"tetra": "tetra-only"},
		}},
	}, nil); err != nil {
		t.Fatal(err)
	}

	path := authority.SecretPath("runtime", "bridge-token", "jamie")
	env.vault.seed(path, map[string]string{"password": strings.Repeat("a", 40)})
	if err := database.RecordSecretGeneration(producer, "bridge-token", store.ScopeUnit, "jamie", 1); err != nil {
		t.Fatal(err)
	}
	database.Close()

	var stdout, stderr bytes.Buffer
	code := cli.Run([]string{"secret", "rotate", "--deployment", "runtime",
		"--secret", "bridge-token", "--unit", "jamie"}, &stdout, &stderr)
	output := stdout.String() + stderr.String()
	if code != 0 {
		t.Fatalf("rotate: code=%d output=%s", code, output)
	}

	id, _, found := strings.Cut(strings.TrimPrefix(output, "rotation="), " ")
	if !found {
		t.Fatalf("rotate output names no rotation: %s", output)
	}
	rotation, err := openTestStore(t, env.database).RotationByID(id)
	if err != nil {
		t.Fatal(err)
	}
	units := map[string]int{}
	for _, participant := range rotation.Participants {
		units[participant.Deployment+"/"+participant.Unit]++
	}
	if units["seszat/web"] != 1 {
		t.Fatalf("participants = %v, want seszat/web exactly once", units)
	}
	if _, planned := units["tools/sync"]; planned {
		t.Fatalf("participants = %v, want no unit work for an installation-only consumer", units)
	}
}

const producerSHA = "1111111111111111111111111111111111111111"

const producerDocument = `x-wepwawet:
  version: 1
  deployment: runtime
  secrets:
    bridge-token:
      type: password
      scope: unit
      source: {kind: generated}
      rotation: manual
      export:
        locality: fleet
  services:
    api:
      secrets:
        - use: bridge-token
          as: {env: BRIDGE_TOKEN}
          on_change: redeploy
  units:
    jamie:
      target: alder
services:
  api:
    image: git.example.com/nostreka/runtime/api@sha256:` + imageDigest + `
`

const consumerSHA = "2222222222222222222222222222222222222222"

const consumerDocument = `x-wepwawet:
  version: 1
  deployment: seszat
  secrets:
    tetra-a:
      source:
        kind: import
        id: deployment/runtime/jamie/bridge-token
    tetra-b:
      source:
        kind: import
        id: deployment/runtime/jamie/bridge-token
  services:
    web:
      secrets:
        - use: tetra-b
          as: {env: TETRA_TOKEN}
          on_change: redeploy
  units:
    web:
      target: alder
  installations:
    hickory:
      application: seszat
      secrets:
        tetra: tetra-a
      target: hickory
      executor: jamie
services:
  web:
    image: git.example.com/nostreka/seszat/web@sha256:` + imageDigest + `
`

const isolatedSHA = "3333333333333333333333333333333333333333"

const isolatedDocument = `x-wepwawet:
  version: 1
  deployment: tools
  secrets:
    tetra-only:
      source:
        kind: import
        id: deployment/runtime/jamie/bridge-token
  units:
    sync:
      target: alder
  installations:
    hickory:
      application: tools
      secrets:
        tetra: tetra-only
      target: hickory
      executor: jamie
services:
  sync:
    image: git.example.com/nostreka/tools/sync@sha256:` + imageDigest + `
`

const imageDigest = "0000000000000000000000000000000000000000000000000000000000000000"

// Catches: a manual rotation of a dynamic database export planning from the
// producer generation while consumer leases were replaced independently and
// are ahead of it, so the rotation fails after advancing earlier consumers.
// Generations differ per binding; a resume must keep the planned generation.
func TestDynamicDatabaseRotateAdvancesLeasesAheadOfTheProducer(t *testing.T) {
	fake := newFakeForge()
	env := setupDeploymentCreate(t, fake)
	database := openTestStore(t, env.database)
	if err := database.CreateTarget("alder", []string{"compose"}); err != nil {
		t.Fatal(err)
	}

	accept := func(projectID int64, deployment, document string, unit string, secret store.SecretDeclaration,
		backups ...store.BackupDeclaration) int64 {
		t.Helper()
		repository, err := database.BindRepository(store.Binding{Forge: "onedev", ProjectID: projectID,
			ProjectPath: "nostreka/" + deployment + "/deployment", DefaultBranch: "main",
			TokenID: "t" + deployment, TokenVerifier: "v" + deployment})
		if err != nil {
			t.Fatal(err)
		}
		attached, err := database.AttachDeployment(repository.ID, deployment)
		if err != nil {
			t.Fatal(err)
		}
		fake.documents[fmt.Sprintf("%d/deployment.yaml", projectID)] = document
		if _, _, err := database.AcceptRevision(store.RevisionInput{
			DeploymentID: attached.DeploymentID, CommitSHA: producerSHA, DocumentSHA: "doc", Detail: `{}`,
			Units:   []store.Unit{{Name: unit, Target: "alder", State: store.UnitActive, Stateless: true}},
			Secrets: []store.SecretDeclaration{secret}, Backups: backups,
		}, nil); err != nil {
			t.Fatal(err)
		}
		return attached.DeploymentID
	}
	producer := accept(94, "postgres", dynamicProducerDocument, "primary", store.SecretDeclaration{
		SecretID: "database", Type: store.SecretTypeDatabaseCredentials, State: store.SecretActive,
		ExportLocality: "target", Endpoint: "postgres.sql", Protocol: "tcp", Port: 5432,
		Issuer: "database", LeaseTTL: "8h", LeaseMaxTTL: "72h", BeforeExpiry: "1h",
	})
	leases := map[string]int{"openwisp/api": 7, "openwisp/worker": 12, "inspect/api": 9, "inspect/worker": 1}
	for i, consumer := range []string{"openwisp", "inspect"} {
		accept(int64(95+i), consumer, dynamicConsumerDocument(consumer), "production", store.SecretDeclaration{
			SecretID: "database", Source: store.SecretSourceImport, State: store.SecretActive,
			ImportID: "deployment/postgres/database",
		}, store.BackupDeclaration{ID: "data", SourceDatabase: "database", Policy: "none"})
	}
	for binding, generation := range leases {
		consumer, service, _ := strings.Cut(binding, "/")
		if _, err := database.EnsureLeaseGeneration(consumer, "production", "database", service, "72h", "1h"); err != nil {
			t.Fatal(err)
		}
		if _, err := database.ConvergeLeaseGeneration(consumer, "production", "database", service, generation); err != nil {
			t.Fatal(err)
		}
	}
	if err := database.RecordSecretGeneration(producer, "database", store.ScopeDeployment, "", 4); err != nil {
		t.Fatal(err)
	}
	database.Close()

	// Every binding converges to one generation past the highest lease, and a
	// resume of the same rotation keeps that fixed generation.
	args := []string{"secret", "rotate", "--deployment", "postgres", "--secret", "database"}
	for attempt := 0; attempt < 2; attempt++ {
		var stdout, stderr bytes.Buffer
		code := cli.Run(args, &stdout, &stderr)
		output := stdout.String() + stderr.String()
		if code != 0 {
			t.Fatalf("rotate attempt %d: code=%d output=%s", attempt, code, output)
		}
		id, _, _ := strings.Cut(strings.TrimPrefix(output, "rotation="), " ")
		database := openTestStore(t, env.database)
		rotation, err := database.RotationByID(id)
		if err != nil {
			t.Fatal(err)
		}
		if rotation.FromVersion != 12 || rotation.ToVersion != 13 || len(rotation.Participants) != 2 {
			t.Fatalf("rotation %d->%d with %d participants, want 12->13 with 2",
				rotation.FromVersion, rotation.ToVersion, len(rotation.Participants))
		}
		for binding := range leases {
			consumer, service, _ := strings.Cut(binding, "/")
			generation, err := database.LeaseGeneration(consumer, "production", "database", service)
			if err != nil || generation != 13 {
				t.Fatalf("attempt %d: %s lease generation = %d (%v), want 13", attempt, binding, generation, err)
			}
		}
		database.Close()
		args = []string{"secret", "rotate", "--rotation", id}
	}
}

const dynamicProducerDocument = `x-wepwawet:
  version: 1
  deployment: postgres
  secrets:
    database:
      type: database_credentials
      source:
        kind: dynamic
        issuer: database
      lease:
        ttl: 8h
        max_ttl: 72h
      rotation:
        before_expiry: 1h
      endpoint: postgres.sql
      export:
        locality: target
  services:
    postgres:
      endpoints:
        sql:
          protocol: tcp
          port: 5432
  units:
    primary:
      target: alder
services:
  postgres:
    image: git.example.com/nostreka/postgres/postgres@sha256:` + imageDigest + `
    healthcheck:
      test: [CMD, pg_isready]
`

func dynamicConsumerDocument(deployment string) string {
	return `x-wepwawet:
  version: 1
  deployment: ` + deployment + `
  secrets:
    database:
      source:
        kind: import
        id: deployment/postgres/database
  services:
    api:
      secrets:
        - use: database
          parts: [host, port, database, username, password]
          as:
            env:
              host: PGHOST
              port: PGPORT
              database: PGDATABASE
              username: PGUSER
              password: PGPASSWORD
          on_change: redeploy
    worker:
      secrets:
        - use: database
          parts: [username, password]
          as:
            env: {username: PGUSER, password: PGPASSWORD}
          on_change: redeploy
  backups:
    data:
      source:
        database: database
      policy: none
  units:
    production:
      target: alder
services:
  api:
    image: git.example.com/nostreka/` + deployment + `/api@sha256:` + imageDigest + `
  worker:
    image: git.example.com/nostreka/` + deployment + `/worker@sha256:` + imageDigest + `
`
}
