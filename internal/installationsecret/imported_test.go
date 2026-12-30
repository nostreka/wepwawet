package installationsecret_test

import (
	"errors"
	"path/filepath"
	"testing"

	"github.com/nostreka/wepwawet/internal/authority"
	"github.com/nostreka/wepwawet/internal/installationsecret"
	"github.com/nostreka/wepwawet/internal/store"
)

func TestAdoptOnlyLiveImportAndShareOneInstallationGeneration(t *testing.T) {
	f := newFixture(t)
	db := f.database
	if err := db.CreateTarget("source", []string{"compose"}); err != nil {
		t.Fatal(err)
	}
	producer := attach(t, db, 21, "nostreka/runtime/deployment", "runtime")
	if _, _, err := db.AcceptRevision(store.RevisionInput{
		DeploymentID: producer, CommitSHA: "p1", DocumentSHA: "doc", Detail: "{}",
		Units:   []store.Unit{{Name: "home", Target: "source", State: store.UnitActive, Stateless: true}},
		Secrets: []store.SecretDeclaration{{SecretID: "token", Scope: store.ScopeUnit, ExportLocality: "fleet"}},
	}, nil); err != nil {
		t.Fatal(err)
	}
	if err := db.RecordSecretGeneration(producer, "token", store.ScopeUnit, "home", 2); err != nil {
		t.Fatal(err)
	}
	op, err := db.QueueOperationPayload("source", "unit.activate",
		`{"deployment":"runtime","unit":"home","desired_sha":"p1","secrets":[{"secret":"token","version":2}]}`)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.ClaimNextStep("source"); err != nil {
		t.Fatal(err)
	}
	if err := db.CompleteStepForTarget("source", op.ID, "execute", store.StatusSucceeded, "{}"); err != nil {
		t.Fatal(err)
	}
	f.secrets = append(f.secrets[:1], store.SecretDeclaration{SecretID: "old", Source: store.SecretSourceImport,
		ImportID: "deployment/runtime/token", ProducerUnit: "home", State: store.SecretActive})
	f.installation.RequestedSecrets = map[string]string{"old-alias": "old", "new-alias": "icloud-elder"}
	if err := f.accept(t, "c1"); err != nil {
		t.Fatal(err)
	}
	adopt := func(revision string, generation int, fn func(store.Grant) error) error {
		return db.AdoptInstallationImport("nostreka-thunderbird", revision, "old", "icloud-elder", generation, fn)
	}
	refuse := func(store.Grant) error { t.Fatal("unexpected authority access"); return nil }
	if err := adopt("c1", 2, refuse); err == nil {
		t.Fatal("allowed an installation without live delivery")
	}
	controller := installationsecret.NewController(db)
	f.reconcile(t, controller)
	step, request := f.claim(t, store.OpInstallationSecretsMaterialize)
	f.complete(t, step, store.InstallationSecretsResult{Generation: 1, Secrets: request.Selections()})
	if adopt("wrong", 2, refuse) == nil || adopt("c1", 1, refuse) == nil {
		t.Fatal("allowed stale revision or generation")
	}
	other := store.Installation{Name: "other", State: store.InstallationActive, Application: "thunderbird",
		TargetID: "juniper", ExecutorID: "jamie", RequestedSecrets: map[string]string{"new-alias": "icloud-elder"}}
	if err := adopt("c1", 2, func(store.Grant) error {
		if _, _, err := db.AcceptRevision(store.RevisionInput{
			DeploymentID: f.deploymentID, CommitSHA: "changed", DocumentSHA: "doc", Detail: "{}",
			Secrets: f.secrets, Installations: []store.Installation{f.installation, other},
		}, nil); err != nil {
			t.Fatal(err)
		}
		return nil
	}); err == nil {
		t.Fatal("accepted a revision change during adoption")
	}
	if adopt("changed", 2, refuse) == nil {
		t.Fatal("allowed a second recipient without the import")
	}
	other.State = store.InstallationRetired
	other.RequestedSecrets = nil
	if _, _, err := db.AcceptRevision(store.RevisionInput{
		DeploymentID: f.deploymentID, CommitSHA: "c2", DocumentSHA: "doc", Detail: "{}",
		Secrets: f.secrets, Installations: []store.Installation{f.installation, other},
	}, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := db.SecretInstanceOf(f.deploymentID, "icloud-elder", ""); !errors.Is(err, store.ErrNotFound) {
		t.Fatal("interrupted adoption was published")
	}
	for range 2 {
		if err := adopt("c2", 2, func(grant store.Grant) error {
			if grant.ProducerDeployment != "runtime" || grant.ProducerUnit != "home" || grant.ProducerSecret != "token" {
				t.Fatal("wrong producer instance")
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
	}
	f.reconcile(t, controller)
	step, request = f.claim(t, store.OpInstallationSecretsMaterialize)
	if request.Secrets["old-alias"].Generation != 2 || request.Secrets["new-alias"].Generation != 1 {
		t.Fatal("old and new aliases were not delivered together")
	}
	f.complete(t, step, store.InstallationSecretsResult{Generation: 2, Secrets: request.Selections()})
	f.secrets[0].ExportLocality = "fleet"
	if _, _, err := db.AcceptRevision(store.RevisionInput{
		DeploymentID: f.deploymentID, CommitSHA: "c3", DocumentSHA: "doc", Detail: "{}",
		Secrets: f.secrets, Installations: []store.Installation{f.installation, other},
	}, nil); err != nil {
		t.Fatal(err)
	}
	if adopt("c3", 2, refuse) == nil {
		t.Fatal("allowed adoption into an exported destination")
	}
	consumer := attach(t, db, 22, "nostreka/desktop/deployment", "desktop")
	input := store.RevisionInput{DeploymentID: consumer, CommitSHA: "d1", DocumentSHA: "doc", Detail: "{}",
		Secrets: []store.SecretDeclaration{{SecretID: "shared", Source: store.SecretSourceImport,
			ImportID: "deployment/nostreka-thunderbird/icloud-elder", State: store.SecretActive}},
		Installations: []store.Installation{{Name: "desktop", Application: "desktop", TargetID: "juniper",
			ExecutorID: "jamie", State: store.InstallationActive, RequestedSecrets: map[string]string{"token": "shared"}}},
		Bindings: []store.ServiceBinding{{Service: "api", Alias: "shared"}},
	}
	if err := db.PreflightRevision(input); !errors.Is(err, store.ErrImportRejected) {
		t.Fatalf("service could bind supplied export: %v", err)
	}
	input.Bindings = nil
	if _, _, err := db.AcceptRevision(input, nil); err != nil {
		t.Fatal(err)
	}
	f.generation(t, "icloud-elder", 2)
	desired, err := installationsecret.DesiredInstallationSecrets(db)
	if err != nil || len(desired) != 2 {
		t.Fatalf("missing consumer: %v", err)
	}
	for _, d := range desired {
		alias := "new-alias"
		if d.Installation.Deployment == "desktop" {
			alias = "token"
		}
		got := d.Step.Secrets[alias]
		if got.Generation != 2 || got.AuthorityPath != authority.SecretPath("nostreka-thunderbird", "icloud-elder", "") {
			t.Fatal("installations did not share the rotated generation")
		}
	}
}

// Catches: an imported alias being delivered from the consumer's own authority
// path instead of the producer's, or from the wrong producer unit — the
// executor would then receive a value that authenticates nothing, or another
// unit's credential. Also catches an import being requested before its producer
// has generated anything, which would ask the machine API for an absent value.
func TestImportedAliasResolvesTheProducerInstance(t *testing.T) {
	database, err := store.Open(filepath.Join(t.TempDir(), "wepwawet.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()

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
	if err := database.CreateTarget("alder", []string{"compose"}); err != nil {
		t.Fatal(err)
	}

	producer := attach(t, database, 21, "nostreka/runtime/deployment", "runtime")
	consumer := attach(t, database, 22, "nostreka/seszat/deployment", "seszat")

	unprotected := false
	if _, _, err := database.AcceptRevision(store.RevisionInput{
		DeploymentID: producer, CommitSHA: "p1", DocumentSHA: "doc", Detail: `{}`,
		Units: []store.Unit{
			{Name: "jamie", Target: "alder", State: store.UnitActive, Stateless: true},
			{Name: "lee", Target: "alder", State: store.UnitActive, Stateless: true},
		},
		Secrets: []store.SecretDeclaration{{
			SecretID: "bridge-token", Source: store.SecretSourceGenerated,
			Scope: store.ScopeUnit, State: store.SecretActive,
			ExportProtected: &unprotected, ExportLocality: "fleet",
		}},
	}, nil); err != nil {
		t.Fatal(err)
	}

	if _, _, err := database.AcceptRevision(store.RevisionInput{
		DeploymentID: consumer, CommitSHA: "c1", DocumentSHA: "doc", Detail: `{}`,
		Secrets: []store.SecretDeclaration{{
			SecretID: "tetra-token", Source: store.SecretSourceImport, State: store.SecretActive,
			ImportID: "deployment/runtime/bridge-token", ProducerUnit: "jamie",
		}},
		Installations: []store.Installation{{
			Name: "hickory", Application: "seszat", TargetID: "hickory", ExecutorID: "jamie",
			State: store.InstallationActive, RequestedSecrets: map[string]string{"tetra": "tetra-token"},
		}},
	}, nil); err != nil {
		t.Fatal(err)
	}

	desired, err := installationsecret.DesiredInstallationSecrets(database)
	if err != nil {
		t.Fatal(err)
	}
	if len(desired) != 1 || len(desired[0].Missing) != 1 || len(desired[0].Step.Secrets) != 0 {
		t.Fatalf("before the producer generated anything, desired = %+v", desired)
	}

	// Both producer units generate; only the named instance may be delivered.
	if err := database.RecordSecretGeneration(producer, "bridge-token", store.ScopeUnit, "lee", 7); err != nil {
		t.Fatal(err)
	}
	if err := database.RecordSecretGeneration(producer, "bridge-token", store.ScopeUnit, "jamie", 3); err != nil {
		t.Fatal(err)
	}

	desired, err = installationsecret.DesiredInstallationSecrets(database)
	if err != nil {
		t.Fatal(err)
	}
	if len(desired) != 1 || len(desired[0].Missing) != 0 {
		t.Fatalf("desired = %+v", desired)
	}
	request := desired[0].Step.Secrets["tetra"]
	wantPath := authority.SecretPath("runtime", "bridge-token", "jamie")
	if request.AuthorityPath != wantPath {
		t.Fatalf("authority path = %q, want the producer instance %q", request.AuthorityPath, wantPath)
	}
	if request.Generation != 3 {
		t.Fatalf("generation = %d, want the named unit's 3, not a sibling's", request.Generation)
	}
	if request.Value != "" {
		t.Fatalf("desired request carries a value: %+v", request)
	}
}

func attach(t *testing.T, database *store.Store, projectID int64, path, deployment string) int64 {
	t.Helper()
	repository, err := database.BindRepository(store.Binding{Forge: "onedev", ProjectID: projectID,
		ProjectPath: path, DefaultBranch: "main", TokenID: "t" + deployment, TokenVerifier: "v" + deployment})
	if err != nil {
		t.Fatal(err)
	}
	attached, err := database.AttachDeployment(repository.ID, deployment)
	if err != nil {
		t.Fatal(err)
	}
	return attached.DeploymentID
}
