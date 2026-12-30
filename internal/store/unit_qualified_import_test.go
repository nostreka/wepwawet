package store_test

import (
	"errors"
	"path/filepath"
	"testing"

	"github.com/nostreka/wepwawet/internal/store"
)

// Catches: a unit-qualified password import resolving to the wrong producer
// instance or to none at all — an unauthorized or absent producer unit becoming
// desired state, the selected unit being lost on reload so a consumer silently
// reads another unit's credential, and a later revision moving the import to a
// different unit while presenting itself as the same alias.
func TestUnitQualifiedPasswordImportResolvesOneAuthorizedInstance(t *testing.T) {
	database, err := store.Open(filepath.Join(t.TempDir(), "wepwawet.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()

	producer := registerDeployment(t, database, "producer", 1)
	consumer := registerDeployment(t, database, "consumer", 2)
	if err := database.CreateTarget("alder", []string{"compose"}); err != nil {
		t.Fatal(err)
	}
	producerUnits := []store.Unit{
		{Name: "jamie", Target: "alder", State: store.UnitActive, Stateless: true},
		{Name: "lee", Target: "alder", State: store.UnitActive, Stateless: true},
	}
	consumerUnits := []store.Unit{{Name: "alder", Target: "alder", State: store.UnitActive, Stateless: true}}
	unprotected := false
	if _, _, err := database.AcceptRevision(store.RevisionInput{
		DeploymentID: producer.DeploymentID,
		CommitSHA:    "p1",
		DocumentSHA:  "doc",
		Detail:       `{}`,
		Units:        producerUnits,
		Secrets: []store.SecretDeclaration{{
			SecretID: "bridge-token", Source: store.SecretSourceGenerated,
			Scope: store.ScopeUnit, State: store.SecretActive,
			ExportProtected: &unprotected, ExportLocality: "fleet",
		}},
	}, nil); err != nil {
		t.Fatal(err)
	}

	accept := func(commit, importID, producerUnit string) error {
		_, _, err := database.AcceptRevision(store.RevisionInput{
			DeploymentID: consumer.DeploymentID,
			CommitSHA:    commit,
			DocumentSHA:  "doc",
			Detail:       `{}`,
			Units:        consumerUnits,
			Secrets: []store.SecretDeclaration{{
				SecretID: "tetra-token", Source: store.SecretSourceImport,
				State: store.SecretActive, ImportID: importID, ProducerUnit: producerUnit,
			}},
		}, nil)
		return err
	}

	if err := accept("c-absent", "deployment/producer/bridge-token", "nobody"); !errors.Is(err, store.ErrImportRejected) {
		t.Fatalf("absent producer unit error = %v, want ErrImportRejected", err)
	}
	if err := accept("c-unqualified", "deployment/producer/bridge-token", ""); !errors.Is(err, store.ErrImportRejected) {
		t.Fatalf("unit-scoped export without a selected unit error = %v, want ErrImportRejected", err)
	}
	if err := accept("c1", "deployment/producer/bridge-token", "jamie"); err != nil {
		t.Fatal(err)
	}

	declarations, err := database.SecretDeclarations(consumer.DeploymentID)
	if err != nil {
		t.Fatal(err)
	}
	var reloaded store.SecretDeclaration
	for _, declaration := range declarations {
		if declaration.SecretID == "tetra-token" {
			reloaded = declaration
		}
	}
	if reloaded.ImportID != "deployment/producer/bridge-token" {
		t.Fatalf("import id = %q, want the canonical three-part form", reloaded.ImportID)
	}
	if reloaded.ProducerUnit != "jamie" {
		t.Fatalf("producer unit = %q, want jamie", reloaded.ProducerUnit)
	}
	if reloaded.Type != store.SecretTypePassword {
		t.Fatalf("resolved type = %q, want password", reloaded.Type)
	}
	if reloaded.Scope != store.ScopeDeployment {
		t.Fatalf("consumer alias scope = %q, want one local instance", reloaded.Scope)
	}

	if err := accept("c2", "deployment/producer/bridge-token", "lee"); err == nil {
		t.Fatal("moving the import to another producer unit was accepted as the same alias")
	}
}

// Catches: an installation binding an import that resolves to a type its
// credential directory cannot hold, so an executor would be asked to
// materialize something that is not a scalar password.
func TestInstallationImportRejectsNonPasswordExport(t *testing.T) {
	database, err := store.Open(filepath.Join(t.TempDir(), "wepwawet.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()

	producer := registerDeployment(t, database, "producer", 1)
	consumer := registerDeployment(t, database, "consumer", 2)
	if err := database.CreateTarget("alder", []string{"compose"}); err != nil {
		t.Fatal(err)
	}
	units := []store.Unit{{Name: "alder", Target: "alder", State: store.UnitActive, Stateless: true}}
	unprotected := false
	if _, _, err := database.AcceptRevision(store.RevisionInput{
		DeploymentID: producer.DeploymentID,
		CommitSHA:    "p1",
		DocumentSHA:  "doc",
		Detail:       `{}`,
		Units:        units,
		Secrets: []store.SecretDeclaration{{
			SecretID: "web", Source: store.SecretSourceGenerated,
			Scope: store.ScopeDeployment, State: store.SecretActive, Type: store.SecretTypeServiceEndpoint,
			Endpoint: "app.web", Port: 8080, Protocol: "http",
			ExportProtected: &unprotected, ExportLocality: "fleet",
		}},
	}, nil); err != nil {
		t.Fatal(err)
	}

	_, _, err = database.AcceptRevision(store.RevisionInput{
		DeploymentID: consumer.DeploymentID,
		CommitSHA:    "c1",
		DocumentSHA:  "doc",
		Detail:       `{}`,
		Units:        units,
		Secrets: []store.SecretDeclaration{{
			SecretID: "endpoint", Source: store.SecretSourceImport,
			State: store.SecretActive, ImportID: "deployment/producer/web",
		}},
		Installations: []store.Installation{{
			Name: "workstation", Application: "app", TargetID: "alder", ExecutorID: "jamie",
			State: store.InstallationActive, RequestedSecrets: map[string]string{"token": "endpoint"},
		}},
	}, nil)
	if !errors.Is(err, store.ErrImportRejected) {
		t.Fatalf("installation binding a service_endpoint import error = %v, want ErrImportRejected", err)
	}
}

// Catches: withdrawing the producer instance an import still selects. Retiring
// or purging that unit destroys the generation the consumer resolves, and the
// consumer alias can then no longer be retired either, because resolution
// requires the unit it names — the grant strands with no forward path.
func TestSelectedProducerUnitCannotWithdrawWhileGrantsRemain(t *testing.T) {
	database, producer, consumer := bridgeFixture(t)

	// The producer cannot retire the selected unit while the grant is active.
	if _, _, err := database.AcceptRevision(store.RevisionInput{
		DeploymentID: producer, CommitSHA: "p-retire", DocumentSHA: "doc", Detail: `{}`,
		Units: []store.Unit{
			{Name: "jamie", Target: "alder", State: store.UnitRetired, Stateless: true},
			{Name: "lee", Target: "alder", State: store.UnitActive, Stateless: true},
		},
		Secrets: []store.SecretDeclaration{producerSecret()},
	}, nil); err == nil {
		t.Fatal("retiring the selected producer unit was accepted while a grant selects it")
	}

	// Dropping it from the document is the same withdrawal.
	if _, _, err := database.AcceptRevision(store.RevisionInput{
		DeploymentID: producer, CommitSHA: "p-drop", DocumentSHA: "doc", Detail: `{}`,
		Units:   []store.Unit{{Name: "lee", Target: "alder", State: store.UnitActive, Stateless: true}},
		Secrets: []store.SecretDeclaration{producerSecret()},
	}, nil); err == nil {
		t.Fatal("dropping the selected producer unit was accepted while a grant selects it")
	}

	// The consumer's own retirement stays available: it is the forward path
	// that releases the producer, so it must never depend on the producer unit
	// still being active.
	if _, _, err := database.AcceptRevision(store.RevisionInput{
		DeploymentID: consumer, CommitSHA: "c-retire", DocumentSHA: "doc", Detail: `{}`,
		Secrets: []store.SecretDeclaration{{
			SecretID: "tetra-token", Source: store.SecretSourceImport, State: store.SecretRetired,
			ImportID: "deployment/producer/bridge-token", ProducerUnit: "jamie",
		}},
		Installations: []store.Installation{{
			Name: "hickory", Application: "seszat", TargetID: "hickory", ExecutorID: "jamie",
			State: store.InstallationRetired,
		}},
	}, nil); err != nil {
		t.Fatalf("retiring the consumer alias: %v", err)
	}
	// A suspended grant still owns withdrawal: removing the alias is the
	// existing gate that waits for live and queued consumer deliveries.
	if _, _, err := database.AcceptRevision(store.RevisionInput{
		DeploymentID: producer, CommitSHA: "p-suspended", DocumentSHA: "doc", Detail: `{}`,
		Units: []store.Unit{
			{Name: "jamie", Target: "alder", State: store.UnitRetired, Stateless: true},
			{Name: "lee", Target: "alder", State: store.UnitActive, Stateless: true},
		},
		Secrets: []store.SecretDeclaration{producerSecret()},
	}, nil); err == nil {
		t.Fatal("retiring the producer was accepted before the suspended grant was removed")
	}
	if _, _, err := database.AcceptRevision(store.RevisionInput{
		DeploymentID: consumer, CommitSHA: "c-remove", DocumentSHA: "doc", Detail: `{}`,
	}, nil); err != nil {
		t.Fatalf("removing the retired consumer alias: %v", err)
	}

	// With the grant gone the producer unit withdraws normally.
	if _, _, err := database.AcceptRevision(store.RevisionInput{
		DeploymentID: producer, CommitSHA: "p-retire-2", DocumentSHA: "doc", Detail: `{}`,
		Units: []store.Unit{
			{Name: "jamie", Target: "alder", State: store.UnitRetired, Stateless: true},
			{Name: "lee", Target: "alder", State: store.UnitActive, Stateless: true},
		},
		Secrets: []store.SecretDeclaration{producerSecret()},
	}, nil); err != nil {
		t.Fatalf("retiring the producer unit after the grant was removed: %v", err)
	}
}

// Catches: rotation fan-out crossing instances of a unit-scoped export, so
// rotating one producer unit would stamp and redeploy a consumer that reads a
// sibling's credential and never receives the value it actually holds.
func TestImportConsumersSelectOneProducerInstance(t *testing.T) {
	database, _, consumer := bridgeFixture(t)
	if _, _, err := database.AcceptRevision(store.RevisionInput{
		DeploymentID: consumer, CommitSHA: "c-units", DocumentSHA: "doc", Detail: `{}`,
		Units: []store.Unit{{Name: "settings-sync", Target: "alder", State: store.UnitActive, Stateless: true}},
		Secrets: []store.SecretDeclaration{{
			SecretID: "tetra-token", Source: store.SecretSourceImport, State: store.SecretActive,
			ImportID: "deployment/producer/bridge-token", ProducerUnit: "jamie",
		}},
		Installations: []store.Installation{{
			Name: "hickory", Application: "seszat", TargetID: "hickory", ExecutorID: "jamie",
			State: store.InstallationActive, RequestedSecrets: map[string]string{"tetra": "tetra-token"},
		}},
	}, nil); err != nil {
		t.Fatal(err)
	}

	// A sibling instance has its own consumers; rotating one must not reach the
	// other's.
	siblings, err := database.ImportConsumers("producer", "bridge-token", "lee")
	if err != nil {
		t.Fatal(err)
	}
	if len(siblings) != 0 {
		t.Fatalf("consumers of another producer instance = %+v", siblings)
	}
}

func producerSecret() store.SecretDeclaration {
	unprotected := false
	return store.SecretDeclaration{
		SecretID: "bridge-token", Source: store.SecretSourceGenerated,
		Scope: store.ScopeUnit, State: store.SecretActive,
		ExportProtected: &unprotected, ExportLocality: "fleet",
	}
}

// bridgeFixture prepares a unit-scoped password export with two producer units
// and one consumer importing the jamie instance.
func bridgeFixture(t *testing.T) (*store.Store, int64, int64) {
	t.Helper()
	database, err := store.Open(filepath.Join(t.TempDir(), "wepwawet.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { database.Close() })
	producer := registerDeployment(t, database, "producer", 1)
	consumer := registerDeployment(t, database, "consumer", 2)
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
	if _, _, err := database.AcceptRevision(store.RevisionInput{
		DeploymentID: producer.DeploymentID, CommitSHA: "p1", DocumentSHA: "doc", Detail: `{}`,
		Units: []store.Unit{
			{Name: "jamie", Target: "alder", State: store.UnitActive, Stateless: true},
			{Name: "lee", Target: "alder", State: store.UnitActive, Stateless: true},
		},
		Secrets: []store.SecretDeclaration{producerSecret()},
	}, nil); err != nil {
		t.Fatal(err)
	}
	if _, _, err := database.AcceptRevision(store.RevisionInput{
		DeploymentID: consumer.DeploymentID, CommitSHA: "c1", DocumentSHA: "doc", Detail: `{}`,
		Secrets: []store.SecretDeclaration{{
			SecretID: "tetra-token", Source: store.SecretSourceImport, State: store.SecretActive,
			ImportID: "deployment/producer/bridge-token", ProducerUnit: "jamie",
		}},
		Installations: []store.Installation{{
			Name: "hickory", Application: "seszat", TargetID: "hickory", ExecutorID: "jamie",
			State: store.InstallationActive, RequestedSecrets: map[string]string{"tetra": "tetra-token"},
		}},
	}, nil); err != nil {
		t.Fatal(err)
	}
	return database, producer.DeploymentID, consumer.DeploymentID
}
