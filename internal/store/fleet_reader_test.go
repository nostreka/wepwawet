package store

import "testing"

// Catches: a reader grant accepted for a secret whose value Wepwawet cannot
// verify on request (undeclared, unit-scoped, imported or retired), or a grant
// that keeps authenticating after its declaration is retired.
func TestFleetReaderGrantRequiresVerifiableSecret(t *testing.T) {
	db, repo := diagnosticFixture(t)
	if _, _, err := db.AcceptRevision(RevisionInput{DeploymentID: repo.DeploymentID, CommitSHA: "reader", DocumentSHA: "doc",
		Detail:  `{"service_bindings":[{"service":"api","alias":"password"},{"service":"api","alias":"scoped"}],"images":[{"unit":"live","service":"api"}]}`,
		Units:   []Unit{{Name: "live", Target: "alder", State: UnitActive, Stateless: true}, {Name: "old", Target: "alder", State: UnitActive, Stateless: true}},
		Secrets: []SecretDeclaration{{SecretID: "password", Scope: ScopeDeployment, State: SecretActive}, {SecretID: "scoped", Scope: ScopeUnit, State: SecretActive}}}, nil); err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{"missing", "scoped"} {
		if err := db.GrantFleetReader(repo.Deployment, secret); err == nil {
			t.Fatalf("granted unverifiable secret %q", secret)
		}
	}
	if err := db.GrantFleetReader(repo.Deployment, "password"); err != nil {
		t.Fatal(err)
	}
	readers, err := db.FleetReaders()
	if err != nil || len(readers) != 1 || readers[0].Deployment != repo.Deployment || readers[0].Secret != "password" {
		t.Fatalf("readers %+v, %v", readers, err)
	}
	if _, _, err := db.AcceptRevision(RevisionInput{DeploymentID: repo.DeploymentID, CommitSHA: "retired", DocumentSHA: "doc",
		Detail:  `{"images":[{"unit":"live","service":"api"}]}`,
		Units:   []Unit{{Name: "live", Target: "alder", State: UnitActive, Stateless: true}, {Name: "old", Target: "alder", State: UnitActive, Stateless: true}},
		Secrets: []SecretDeclaration{{SecretID: "password", Scope: ScopeDeployment, State: SecretRetired}, {SecretID: "scoped", Scope: ScopeUnit, State: SecretRetired}}}, nil); err != nil {
		t.Fatal(err)
	}
	if readers, err := db.FleetReaders(); err != nil || len(readers) != 0 {
		t.Fatalf("retired declaration still authenticates: %+v, %v", readers, err)
	}
	if err := db.RevokeFleetReader(repo.Deployment); err != nil {
		t.Fatal(err)
	}
	if err := db.RevokeFleetReader(repo.Deployment); err == nil {
		t.Fatal("revoking an absent grant succeeded")
	}
}
