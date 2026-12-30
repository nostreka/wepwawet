package store_test

import (
	"errors"
	"path/filepath"
	"testing"

	"github.com/nostreka/wepwawet/internal/contract"
	"github.com/nostreka/wepwawet/internal/store"
)

func databaseExports() (dynamic, issued store.SecretDeclaration) {
	unprotected := false
	dynamic = store.SecretDeclaration{
		SecretID: "database", Source: store.SecretSourceGenerated, State: store.SecretActive,
		ExportProtected: &unprotected, ExportLocality: "target",
		Type: store.SecretTypeDatabaseCredentials, Endpoint: "postgres.sql", Port: 5432,
		Issuer: "database", LeaseTTL: "8h", LeaseMaxTTL: "72h", BeforeExpiry: "1h",
	}
	issued = store.SecretDeclaration{
		SecretID: "database-static", Source: store.SecretSourceGenerated, State: store.SecretActive,
		ExportProtected: &unprotected, ExportLocality: "target",
		Type: store.SecretTypeDatabaseCredentials, Endpoint: "postgres.sql", Port: 5432,
		Issuer: "database", RotationInterval: "90d",
	}
	return dynamic, issued
}

func databaseImport(exportID, state string) []store.SecretDeclaration {
	return []store.SecretDeclaration{{
		SecretID: "db", Source: store.SecretSourceImport, State: state,
		ImportID: "deployment/nostreka-postgres/" + exportID,
	}}
}

func databaseCoverage() []store.BackupDeclaration {
	return []store.BackupDeclaration{{
		ID: "db", SourceDatabase: "db", Policy: contract.PolicyNone,
	}}
}

// Catches: a consumer moving between the sibling database exports in one
// revision — which would leave the old mode's credentials valid — or a rebind
// to an unrelated export silently taking over another resource.
func TestModeSiblingRebindTakesTwoRevisions(t *testing.T) {
	database, err := store.Open(filepath.Join(t.TempDir(), "wepwawet.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()

	producer := registerDeployment(t, database, "nostreka-postgres", 30)
	consumer := registerDeployment(t, database, "memory", 31)
	if err := database.CreateTarget("alder", []string{"compose"}); err != nil {
		t.Fatal(err)
	}
	alder := []store.Unit{{Name: "alder", Target: "alder", State: store.UnitActive}}
	dynamic, issued := databaseExports()
	endpoint := store.SecretDeclaration{
		SecretID: "other", Source: store.SecretSourceGenerated, State: store.SecretActive,
		Scope:           store.ScopeDeployment,
		ExportProtected: dynamic.ExportProtected, ExportLocality: "target",
		Type: store.SecretTypeServiceEndpoint, Endpoint: "postgres.sql", Port: 5432,
	}
	if _, _, err := database.AcceptRevision(store.RevisionInput{
		DeploymentID: producer.DeploymentID,
		CommitSHA:    "p1",
		DocumentSHA:  "doc",
		Detail:       `{}`,
		Units:        alder,
		Secrets:      []store.SecretDeclaration{dynamic, issued, endpoint},
	}, refuseDestruction); err != nil {
		t.Fatal(err)
	}

	accept := func(commit string, secrets []store.SecretDeclaration) error {
		_, _, err := database.AcceptRevision(store.RevisionInput{
			DeploymentID: consumer.DeploymentID,
			CommitSHA:    commit,
			DocumentSHA:  "doc",
			Detail:       `{}`,
			Units:        alder,
			Secrets:      secrets,
			Backups:      databaseCoverage(),
		}, refuseDestruction)
		return err
	}
	if err := accept("c1", databaseImport("database", store.SecretActive)); err != nil {
		t.Fatal(err)
	}
	// One revision may not swap the export: the old mode's credentials are
	// still live until the alias has been retired.
	if err := accept("c2", databaseImport("database-static", store.SecretActive)); !errors.Is(err, store.ErrSecretIdentityChange) {
		t.Fatalf("single-revision mode switch accepted: %v", err)
	}
	if err := accept("c2", databaseImport("database", store.SecretRetired)); err != nil {
		t.Fatal(err)
	}
	// A rebind is only ever to the sibling of the same adapter.
	if err := accept("c3", databaseImport("other", store.SecretActive)); !errors.Is(err, store.ErrSecretIdentityChange) {
		t.Fatalf("rebind to a non-sibling export accepted: %v", err)
	}
	if err := accept("c3", databaseImport("database-static", store.SecretActive)); err != nil {
		t.Fatalf("mode-sibling rebind refused: %v", err)
	}
	grants, err := database.Grants("memory")
	if err != nil || len(grants) != 1 || grants[0].ProducerSecret != "database-static" {
		t.Fatalf("grants=%v err=%v", grants, err)
	}
}

// Catches: a restore switching a consumer onto the new generation on its own,
// instead of leaving that as the separate confirmed step; the switch accepting
// a generation that was only reserved — by a restore that was never queued,
// failed on the target, or is still running — as if it were loaded; and a load
// proof being accepted for another generation or from an operation that does
// not own the reservation.
func TestSwitchRequiresAProvedLoad(t *testing.T) {
	database, err := store.Open(filepath.Join(t.TempDir(), "wepwawet.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	if err := database.CreateTarget("alder", []string{"compose"}); err != nil {
		t.Fatal(err)
	}

	live, err := database.EnsureConsumerDatabase("memory", "alder", "db")
	if err != nil || live != 1 {
		t.Fatalf("first generation = %d, err = %v", live, err)
	}
	into, err := database.ReserveRestoreGeneration("memory", "alder", "db")
	if err != nil || into != 2 {
		t.Fatalf("reserved generation = %d, err = %v", into, err)
	}
	current, err := database.ConsumerDatabaseOf("memory", "alder", "db")
	if err != nil || current.Generation != 1 || current.Loaded != 0 {
		t.Fatalf("reserving moved or proved a generation: %+v err=%v", current, err)
	}
	if _, err := database.SwitchConsumerDatabase("memory", "alder", "db"); err == nil {
		t.Fatal("a merely reserved generation was switched to")
	}
	// Reserving is idempotent, so an interrupted restore resumes into the same
	// generation instead of leaking ordinals, and its retry completes the proof.
	if again, err := database.ReserveRestoreGeneration("memory", "alder", "db"); err != nil || again != 2 {
		t.Fatalf("second reservation = %d, err = %v", again, err)
	}
	// Queueing the restore is what binds the reservation to one operation.
	if _, err := database.QueueOperationPayload("alder", "database.restore",
		`{"deployment":"memory","unit":"alder","database":"db","restore_into":3}`); err == nil {
		t.Fatal("a restore into an unreserved generation was queued")
	}
	queued, err := database.QueueOperationPayload("alder", "database.restore",
		`{"deployment":"memory","unit":"alder","database":"db","restore_into":2}`)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := database.SwitchConsumerDatabase("memory", "alder", "db"); err == nil {
		t.Fatal("a queued restore was treated as a completed one")
	}
	// Only this operation, and only for the generation it reserved, proves it.
	if err := database.RecordRestoredLoad("memory", "alder", "db", 3, queued.ID); err != nil {
		t.Fatal(err)
	}
	if err := database.RecordRestoredLoad("memory", "alder", "db", 2, "00000000000000000000000000000000"); err != nil {
		t.Fatal(err)
	}
	if _, err := database.SwitchConsumerDatabase("memory", "alder", "db"); err == nil {
		t.Fatal("a proof of another generation or another operation authorized the switch")
	}
	if err := database.RecordRestoredLoad("memory", "alder", "db", 2, queued.ID); err != nil {
		t.Fatal(err)
	}
	switched, err := database.SwitchConsumerDatabase("memory", "alder", "db")
	if err != nil || switched != 2 {
		t.Fatalf("switch = %d, err = %v", switched, err)
	}
	if _, err := database.SwitchConsumerDatabase("memory", "alder", "db"); err == nil {
		t.Fatal("a second switch with nothing restored succeeded")
	}
	// A further restore into the same alias starts unproved again: the proof
	// belongs to one load, not to the alias.
	if next, err := database.ReserveRestoreGeneration("memory", "alder", "db"); err != nil || next != 3 {
		t.Fatalf("third reservation = %d, err = %v", next, err)
	}
	if _, err := database.SwitchConsumerDatabase("memory", "alder", "db"); err == nil {
		t.Fatal("the previous restore's proof authorized a new generation")
	}
}

// Catches: an oidc issuer public_key accepted at submit then dropped on
// catalog write, so the adapter cannot consume the system-user material.
func TestOIDCIssuerPublicKeyPersists(t *testing.T) {
	database, err := store.Open(filepath.Join(t.TempDir(), "wepwawet.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()

	producer := registerDeployment(t, database, "nostreka-zitadel", 40)
	if err := database.CreateTarget("alder", []string{"compose"}); err != nil {
		t.Fatal(err)
	}
	unprotected := false
	const publicKey = `-----BEGIN PUBLIC KEY-----
MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA2WmMOhG5SVJH5H2wISSx
HFp/lshZGxJrgW2pL3avJ8S9P3qApjImcPvTj7kgn2IXEY7MElOixrluWR4FPUCS
Ate6hI1ITO4zoekxCfGFL43zQtERA5nfXp0TlIaFC3EL8ehJImeNXlgP3GU8uQTU
AHUyM6CMqAiyIrE8hF8/lqoBeitcrceVHfWGWn58rORmycMY63XqLnh3BsmRM4R5
Zb03QYWKspLYPruYSEknoJ9RRCeu1LNFqSUmDEUTHujvpMoJH+AizlYX4p8YjpZH
DkIwosnbg8GPGnDA7apFXvSrFGyInoolAJyXcrVFnUmKkWnVDzw9kSWejNfKc2zH
eQIDAQAB
-----END PUBLIC KEY-----`
	export := store.SecretDeclaration{
		SecretID: "clients", Source: store.SecretSourceGenerated, State: store.SecretActive,
		ExportProtected: &unprotected, ExportLocality: "target",
		Type: store.SecretTypeOIDCClient, Endpoint: "backend.api", Port: 8080,
		Issuer: "oidc", RotationInterval: "90d",
		SystemUser: "wepwawet", PublicKey: publicKey,
	}
	alder := []store.Unit{{Name: "alder", Target: "alder", State: store.UnitActive, Stateless: true}}
	if _, _, err := database.AcceptRevision(store.RevisionInput{
		DeploymentID: producer.DeploymentID,
		CommitSHA:    "z1",
		DocumentSHA:  "doc",
		Detail:       `{}`,
		Units:        alder,
		Secrets:      []store.SecretDeclaration{export},
	}, nil); err != nil {
		t.Fatal(err)
	}
	got, err := database.SecretDeclarations(producer.DeploymentID)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0].SystemUser != "wepwawet" || got[0].PublicKey != publicKey {
		t.Fatalf("public_key did not persist: %+v", got)
	}
}
