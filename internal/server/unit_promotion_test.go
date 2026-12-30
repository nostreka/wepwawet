package server_test

import (
	"bytes"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"path/filepath"
	"strings"
	"testing"

	"github.com/nostreka/wepwawet/internal/forge"
	"github.com/nostreka/wepwawet/internal/server"
	"github.com/nostreka/wepwawet/internal/store"
	"github.com/nostreka/wepwawet/internal/token"
)

func unitPromotionDeployment(development, production string) []byte {
	return []byte(`x-wepwawet:
  version: 1
  deployment: nostreka-proof
  releases:
    development:
      source_repository: nostreka/proof
      promotion: manual
      artifacts:
        development: {service: app, unit: development, input: APP_IMAGE}
    production:
      source_repository: nostreka/proof
      promotion: manual
      artifacts:
        production: {service: app, unit: production, input: APP_IMAGE}
  units:
    development:
      target: alder
      compose_env:
        APP_IMAGE: git.example.com/nostreka/proof/development@` + development + `
    production:
      target: alder
      compose_env:
        APP_IMAGE: git.example.com/nostreka/proof/production@` + production + `
services:
  app:
    image: ${APP_IMAGE}
`)
}

// Catches: two units that both run a service named app sharing one promotion
// branch, superseding each other, or losing one promotion when the other merges.
func TestUnitPromotionsOfOneServiceStayApart(t *testing.T) {
	database, err := store.Open(filepath.Join(t.TempDir(), "wepwawet.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	productToken, err := token.New()
	if err != nil {
		t.Fatal(err)
	}
	bindProduct(t, database, "nostreka/proof", 4, productToken)
	childToken, err := token.New()
	if err != nil {
		t.Fatal(err)
	}
	bindDeployment(t, database, "nostreka-proof", "nostreka/proof/deployment", 5, childToken)

	zero := "sha256:" + strings.Repeat("0", 64)
	m0, m1 := strings.Repeat("a", 40), strings.Repeat("b", 40)
	forgeAPI := &fakeForge{
		packages: map[string]bool{},
		branches: map[string]string{forgeKey(5, "main"): m0},
		files:    map[string][]byte{forgeKey(5, m0) + ":deployment.yaml": unitPromotionDeployment(zero, zero)},
	}
	for _, name := range []string{"development", "production"} {
		forgeAPI.packages["nostreka/proof:"+name+":"+artifactDigest1] = true
		forgeAPI.packages["nostreka/proof:"+name+":"+zero] = true
	}
	handler := server.New(database, forgeAPI, &fakeAuthority{}, slog.New(slog.NewTextHandler(io.Discard, nil))).Handler()

	// The same commit builds the same bytes for both.
	source := strings.Repeat("1", 40)
	for _, name := range []string{"development", "production"} {
		response := reportArtifact(t, handler, productToken.Value, source, "git.example.com/nostreka/proof/"+name, artifactDigest1)
		if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), `"unit":"`+name+`"`) {
			t.Fatalf("%s report returned %d: %s", name, response.Code, response.Body.String())
		}
	}
	document := func(unit string) []byte {
		return forgeAPI.files[forgeKey(5, "wepwawet/unit-"+unit+"/promote-app")+":deployment.yaml"]
	}
	if len(forgeAPI.openPulls()) != 2 || !bytes.Equal(document("development"), unitPromotionDeployment(artifactDigest1, zero)) ||
		!bytes.Equal(document("production"), unitPromotionDeployment(zero, artifactDigest1)) {
		t.Fatalf("pulls %+v\ndevelopment:\n%s\nproduction:\n%s", forgeAPI.openPulls(), document("development"), document("production"))
	}
	for _, enabled := range forgeAPI.autoMergeEnabled {
		if enabled {
			t.Fatal("a unit promotion was set to merge by itself")
		}
	}

	forgeAPI.branches[forgeKey(5, "main")] = m1
	forgeAPI.files[forgeKey(5, m1)+":deployment.yaml"] = unitPromotionDeployment(zero, artifactDigest1)
	for i := range forgeAPI.pulls {
		if forgeAPI.pulls[i].sourceBranch == "wepwawet/unit-production/promote-app" {
			forgeAPI.pulls[i].status = forge.PullRequestStatusMerged
		}
	}
	if response := submit(t, handler, childToken.Value, m1); response.Code != http.StatusOK {
		t.Fatalf("acceptance returned %d: %s", response.Code, response.Body.String())
	}
	open := forgeAPI.openPulls()
	if len(open) != 1 || open[0].sourceBranch != "wepwawet/unit-development/promote-app" || open[0].baseCommitHash != m1 ||
		!bytes.Equal(document("development"), unitPromotionDeployment(artifactDigest1, artifactDigest1)) {
		t.Fatalf("development promotion after production merged: %+v\n%s", open, document("development"))
	}
	artifacts, err := database.Artifacts("nostreka-proof")
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]string{"development": store.PromotionOpen, "production": store.PromotionCurrent}
	for _, artifact := range artifacts {
		if artifact.PromotionState != want[artifact.Unit] {
			t.Errorf("%s = %s", artifact.Unit, artifact.PromotionState)
		}
	}
}

// A report can arrive before publication completes or after main moves. Only
// independent evidence for the current release may arm OneDev auto-merge.
func TestUnitReleaseRequiresCompletedBuild(t *testing.T) {
	db, product, child, document := unitReleaseFixture(t)
	zero := "sha256:" + strings.Repeat("0", 64)
	source := strings.Repeat("a", 40)
	verified := false
	var failure error
	f := &fakeForge{
		packages: map[string]bool{"nostreka/proof:production:" + artifactDigest1: true},
		branches: map[string]string{forgeKey(5, "main"): head, forgeKey(4, "main"): source},
		files:    map[string][]byte{forgeKey(5, head) + ":deployment.yaml": []byte(document)},
		verifyRelease: func(id int64, path, name, digest, commit, job, credential string) (bool, error) {
			if id != 4 || path != "nostreka/proof" || name != "production" || digest != artifactDigest1 || commit != source || job != "publish-main" || credential != "publisher-credential" {
				t.Fatal("wrong release identity")
			}
			return verified, failure
		},
	}
	f.packages["nostreka/proof:development:"+zero] = true
	f.packages["nostreka/proof:production:"+zero] = true
	handler := server.New(db, f, &fakeAuthority{}, slog.New(slog.NewTextHandler(io.Discard, nil))).Handler()
	check := func(want bool) {
		t.Helper()
		response := reportArtifact(t, handler, product.Value, source, "git.example.com/nostreka/proof/production", artifactDigest1)
		if response.Code != http.StatusOK || len(f.openPulls()) != 1 || f.openPulls()[0].autoMerge != want {
			t.Fatalf("want automatic=%t, got %+v: %s", want, f.openPulls(), response.Body.String())
		}
	}
	check(false) // still running
	failure = errors.New("OneDev unavailable")
	check(false)
	verified, failure = true, nil
	f.branches[forgeKey(4, "main")] = strings.Repeat("b", 40)
	check(false) // late
	f.branches[forgeKey(4, "main")] = source
	check(true)
	verified = false
	check(false) // a repeat without proof must not retain auto-merge
	verified = true
	check(true)
	f.pulls[0].autoMerge = false // operator pause
	check(false)
	f.pulls[0].autoMerge = true
	verified = false
	next := strings.Repeat("d", 40)
	f.branches[forgeKey(5, "main")] = next
	f.files[forgeKey(5, next)+":deployment.yaml"] = []byte(document)
	if response := submit(t, handler, child.Value, next); response.Code != http.StatusOK {
		t.Fatal(response.Body.String())
	}
	if open := f.openPulls(); len(open) != 1 || open[0].baseCommitHash != next || open[0].autoMerge {
		t.Fatalf("refresh reused obsolete proof: %+v", open)
	}
}

func unitReleaseFixture(t *testing.T) (*store.Store, token.Token, token.Token, string) {
	t.Helper()
	db, err := store.Open(filepath.Join(t.TempDir(), "wepwawet.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	product, err := token.New()
	if err != nil {
		t.Fatal(err)
	}
	child, err := token.New()
	if err != nil {
		t.Fatal(err)
	}
	bindProduct(t, db, "nostreka/proof", 4, product)
	bindDeployment(t, db, "nostreka-proof", "nostreka/proof/deployment", 5, child)
	zero := "sha256:" + strings.Repeat("0", 64)

	document := strings.NewReplacer("promotion: manual", "promotion: automatic", "{service: app,", "{release_job: publish-main, service: app,").Replace(string(unitPromotionDeployment(zero, zero)))
	return db, product, child, document
}

func TestUnitReleaseRetryDistinguishesPauseFromFailedUpdate(t *testing.T) {
	for _, scenario := range []string{"failed write", "lost disable response", "failed description", "failed rearm", "operator pause"} {
		t.Run(scenario, func(t *testing.T) {
			db, product, _, document := unitReleaseFixture(t)
			a, b := strings.Repeat("a", 40), strings.Repeat("b", 40)
			verified := true
			f := &fakeForge{
				packages:      map[string]bool{"nostreka/proof:production:" + artifactDigest1: true, "nostreka/proof:production:" + artifactDigest2: true},
				branches:      map[string]string{forgeKey(5, "main"): head, forgeKey(4, "main"): a},
				files:         map[string][]byte{forgeKey(5, head) + ":deployment.yaml": []byte(document)},
				verifyRelease: func(int64, string, string, string, string, string, string) (bool, error) { return verified, nil },
			}
			handler := server.New(db, f, &fakeAuthority{}, slog.New(slog.NewTextHandler(io.Discard, nil))).Handler()
			const pkg = "git.example.com/nostreka/proof/production"
			if res := reportArtifact(t, handler, product.Value, a, pkg, artifactDigest1); res.Code != 200 || len(f.pulls) != 1 || !f.pulls[0].autoMerge {
				t.Fatal(res.Body.String())
			}
			f.branches[forgeKey(4, "main")] = b
			paused := scenario == "operator pause"
			if paused {
				f.pulls[0].autoMerge = false
			} else {
				switch scenario {
				case "failed write":
					verified = false
					f.putFileErr = errors.New("write failed")
				case "lost disable response":
					verified = false
					f.disableErr = errors.New("response lost")
				case "failed description":
					f.descriptionErr = errors.New("description failed")
				case "failed rearm":
					f.enableErr = errors.New("enable failed")
				}
				if res := reportArtifact(t, handler, product.Value, b, pkg, artifactDigest2); res.Code != 502 || f.pulls[0].autoMerge {
					t.Fatal(res.Body.String())
				}
				f.putFileErr, f.disableErr = nil, nil
				f.descriptionErr, f.enableErr = nil, nil
				verified = true
			}
			for range 2 {
				res := reportArtifact(t, handler, product.Value, b, pkg, artifactDigest2)
				pull := f.pulls[0]
				doc := f.files[forgeKey(5, pull.sourceBranch)+":deployment.yaml"]
				if res.Code != 200 || !strings.Contains(res.Body.String(), `"pull_request":1`) || len(f.pulls) != 1 || pull.autoMerge == paused || !strings.Contains(pull.description, b) || !bytes.Contains(doc, []byte(artifactDigest2)) {
					t.Fatalf("release B missing or wrong merge setting: %+v %s", pull, res.Body.String())
				}
			}
		})
	}
}
