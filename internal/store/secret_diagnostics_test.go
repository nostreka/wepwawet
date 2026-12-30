package store

import (
	"path/filepath"
	"testing"
)

func diagnosticFixture(t *testing.T) (*Store, Repository) {
	t.Helper()
	db, err := Open(filepath.Join(t.TempDir(), "db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	bound, err := db.BindRepository(Binding{Forge: "onedev", ProjectPath: "proof/app/deployment", ProjectID: 1, DefaultBranch: "main", TokenID: "id", TokenVerifier: "verifier", TokenAuthority: "authority"})
	if err != nil {
		t.Fatal(err)
	}
	repo, err := db.AttachDeployment(bound.ID, "proof")
	if err != nil {
		t.Fatal(err)
	}
	if err := db.CreateTarget("alder", []string{"compose"}); err != nil {
		t.Fatal(err)
	}
	_, _, err = db.AcceptRevision(RevisionInput{DeploymentID: repo.DeploymentID, CommitSHA: "desired", DocumentSHA: "doc", Detail: `{"service_bindings":[{"service":"api","alias":"password"},{"service":"worker","alias":"password"}],"images":[{"unit":"live","service":"api"},{"unit":"live","service":"worker"}]}`, Units: []Unit{{Name: "live", Target: "alder", State: UnitActive, Stateless: true}, {Name: "old", Target: "alder", State: UnitActive, Stateless: true}}, Secrets: []SecretDeclaration{{SecretID: "password", Scope: ScopeDeployment, State: SecretActive}}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	return db, repo
}

func secretDiagnostics(t *testing.T, db *Store, repo Repository, subject ViewSubject) []Diagnostic {
	t.Helper()
	subject.Deployment = repo.Deployment
	all, err := db.ScopedProblems(repo, subject)
	if err != nil {
		t.Fatal(err)
	}
	var out []Diagnostic
	for _, d := range all {
		if d.Code == "secret_generation_drift" {
			out = append(out, d)
		}
	}
	return out
}

// Catches: authority markers and retired units alarm while a missing live password
// must still alarm and trigger delivery until the required generation is live.
func TestSecretDiagnosticsIgnoreNonConsumers(t *testing.T) {
	db, repo := diagnosticFixture(t)
	for _, unit := range []string{"", "old", "live"} {
		if err := db.RecordSecretGeneration(repo.DeploymentID, "password", ScopeDeployment, unit, 2); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := db.db.Exec(`UPDATE units SET state='retired',retired_at='done' WHERE name='old'`); err != nil {
		t.Fatal(err)
	}
	for _, subject := range []ViewSubject{{Kind: SubjectDeployment}, {Kind: SubjectUnit, Unit: "live"}, {Kind: SubjectResource, Resource: "secret/password"}, {Kind: SubjectResource, Resource: "unit/live"}} {
		got := secretDiagnostics(t, db, repo, subject)
		if len(got) != 1 || got[0].Facts["unit"] != "live" {
			t.Fatalf("%+v: %+v", subject, got)
		}
	}
	if got := secretDiagnostics(t, db, repo, ViewSubject{Kind: SubjectUnit, Unit: "old"}); len(got) != 0 {
		t.Fatalf("retired: %+v", got)
	}
	assertDeliveryGenerationsEqual(t, db, repo, false)
	if _, err := db.db.Exec(`UPDATE secret_instances SET live_version=2 WHERE unit='live'`); err != nil {
		t.Fatal(err)
	}
	if got := secretDiagnostics(t, db, repo, ViewSubject{Kind: SubjectDeployment}); len(got) != 0 {
		t.Fatalf("healthy: %+v", got)
	}
	assertDeliveryGenerationsEqual(t, db, repo, true)
}

// Catches: completed lease replacement alarms against a stale catalog, an
// ungranted service is hidden by a sibling, or lease renewal starts a unit upgrade.
func TestSecretDiagnosticsUseEachLeaseDelivery(t *testing.T) {
	db, repo := diagnosticFixture(t)
	if _, err := db.db.Exec(`UPDATE secret_declarations SET type='database_credentials'`); err != nil {
		t.Fatal(err)
	}
	if err := db.RecordSecretGeneration(repo.DeploymentID, "password", ScopeDeployment, "live", 1); err != nil {
		t.Fatal(err)
	}
	if _, err := db.db.Exec(`UPDATE secret_instances SET live_version=9`); err != nil {
		t.Fatal(err)
	}
	for _, service := range []string{"api", "worker"} {
		if _, err := db.EnsureLeaseGeneration("proof", "live", "password", service, "24h", "1h"); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := db.db.Exec(`UPDATE secret_leases SET generation=9,granted_generation=9,granted_at='done'`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.EnsureLeaseGeneration("proof", "live", "password", "removed-service", "24h", "1h"); err != nil {
		t.Fatal(err)
	}
	if got := secretDiagnostics(t, db, repo, ViewSubject{Kind: SubjectDeployment}); len(got) != 0 {
		t.Fatalf("healthy leases: %+v", got)
	}
	if _, err := db.db.Exec(`UPDATE secret_leases SET generation=10 WHERE service='worker'`); err != nil {
		t.Fatal(err)
	}
	assertDeliveryGenerationsEqual(t, db, repo, true)
	for _, subject := range []ViewSubject{{Kind: SubjectDeployment}, {Kind: SubjectUnit, Unit: "live"}, {Kind: SubjectResource, Resource: "secret/password"}, {Kind: SubjectResource, Resource: "unit/live"}} {
		got := secretDiagnostics(t, db, repo, subject)
		if len(got) != 1 || got[0].Facts["service"] != "worker" || got[0].Facts["expected_generation"] != 10 || got[0].Facts["delivered_generation"] != 9 {
			t.Fatalf("%+v: %+v", subject, got)
		}
	}

	all, err := db.OperatorProblems("proof")
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, problem := range all {
		if problem.Code == "secret_generation_drift" {
			found = true
			if problem.Unit != "live" || problem.Service != "worker" || problem.Target != "alder" {
				t.Fatalf("operator lost delivery context: %+v", problem)
			}
		}
	}
	if !found {
		t.Fatal("operator lost partial lease failure")
	}

	if _, err := db.db.Exec(`DELETE FROM secret_leases WHERE service='worker'`); err != nil {
		t.Fatal(err)
	}
	got := secretDiagnostics(t, db, repo, ViewSubject{Kind: SubjectDeployment})
	if len(got) != 1 || got[0].Facts["service"] != "worker" || got[0].Facts["delivered_generation"] != nil {
		t.Fatalf("missing worker lease: %+v", got)
	}

	// Mode switches must not revive the old dynamic service rows as current deliveries.
	if _, err := db.db.Exec(`UPDATE secret_declarations SET rotation_interval='90d'`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.EnsureIssuedGeneration("proof", "live", "password", "90d"); err != nil {
		t.Fatal(err)
	}
	if _, err := db.db.Exec(`UPDATE secret_leases SET granted_generation=generation,granted_at='done' WHERE service=''`); err != nil {
		t.Fatal(err)
	}
	if got := secretDiagnostics(t, db, repo, ViewSubject{Kind: SubjectDeployment}); len(got) != 0 {
		t.Fatalf("issued with retained dynamic history: %+v", got)
	}
}

func assertDeliveryGenerationsEqual(t *testing.T, db *Store, repo Repository, equal bool) {
	t.Helper()
	result, err := db.RevisionResult(repo.DeploymentID, "desired")
	if err != nil {
		t.Fatal(err)
	}
	desired, live, err := db.UnitDeliveryDigests(repo.Deployment, "live", "same-document", "same-document", result)
	if err != nil || (desired == live) != equal {
		t.Fatalf("generation equality = %v, want %v: %v", desired == live, equal, err)
	}
}
