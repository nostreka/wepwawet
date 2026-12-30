package store

import (
	"strings"
	"testing"
)

// Catches: an initial installation with no publishable artifact looks healthy
// because both desired and live versions are empty; the blocker must clear once resolved.
func TestInstallationProblemsExposeResolutionBlocker(t *testing.T) {
	db, repo := diagnosticFixture(t)
	if err := db.CreateExecutor("alder", "owner", KindUserLinux, "owner", []string{CapabilityHostApplication}); err != nil {
		t.Fatal(err)
	}
	if err := db.TouchExecutor("alder", "owner", "linux", "test", "amd64"); err != nil {
		t.Fatal(err)
	}
	_, _, err := db.AcceptRevision(RevisionInput{
		DeploymentID: repo.DeploymentID, CommitSHA: "install", DocumentSHA: "doc", Detail: `{}`,
		Units:         []Unit{{Name: "live", Target: "alder", State: UnitActive, Stateless: true}, {Name: "old", Target: "alder", State: UnitActive, Stateless: true}},
		Secrets:       []SecretDeclaration{{SecretID: "password", Scope: ScopeDeployment, State: SecretActive}},
		Installations: []Installation{{Name: "client", Application: "client", TargetID: "alder", ExecutorID: "owner", State: InstallationActive}},
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	subject := ViewSubject{Kind: SubjectResource, Deployment: repo.Deployment, Resource: "installation/client"}
	assertBlocker := func(want bool) {
		t.Helper()
		problems, err := db.ScopedProblems(repo, subject)
		if err != nil {
			t.Fatal(err)
		}
		found := false
		for _, p := range problems {
			if p.Code == "installation_blocked" {
				found = true
				if !strings.Contains(p.Facts["reason"].(string), "artifact") {
					t.Fatalf("missing reason: %+v", p)
				}
			}
		}
		if found != want {
			t.Fatalf("blocker=%v want %v: %+v", found, want, problems)
		}
	}
	assertBlocker(true)
	if _, _, err := db.PublishArtifact(repo.ID, repo.ProjectPath, strings.Repeat("a", 40), "client", "v1", "application-linux-amd64", "sha256:fixture", 1); err != nil {
		t.Fatal(err)
	}
	assertBlocker(false)
	if _, err := db.db.Exec(`UPDATE installations SET state='retired' WHERE name='client'`); err != nil {
		t.Fatal(err)
	}
	assertBlocker(false)
}
