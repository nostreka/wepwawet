package store_test

import (
	"encoding/json"
	"path/filepath"
	"testing"

	"github.com/nostreka/wepwawet/internal/store"
	"github.com/nostreka/wepwawet/internal/token"
)

// Catches: a failed unit.activate advancing live SHA, or a successful one
// leaving live SHA absent after the health gate has already passed.
func TestHealthGatedLiveSHA(t *testing.T) {
	database, err := store.Open(filepath.Join(t.TempDir(), "wepwawet.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()

	issued, err := token.New()
	if err != nil {
		t.Fatal(err)
	}
	bindDeployment(t, database, "wepwawet-proof", "wepwawet/proof/deployment", 5, issued)
	repo, err := database.RepositoryByDeployment("wepwawet-proof")
	if err != nil {
		t.Fatal(err)
	}
	if err := database.CreateTarget("alder", []string{"compose"}); err != nil {
		t.Fatal(err)
	}
	const sha = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	if _, _, err := database.AcceptRevision(store.RevisionInput{
		DeploymentID: repo.DeploymentID,
		CommitSHA:    sha,
		DocumentSHA:  "doc",
		Detail:       `{}`,
		Units:        []store.Unit{{Name: "alder", Target: "alder"}},
	}, nil); err != nil {
		t.Fatal(err)
	}
	payload, err := json.Marshal(map[string]string{
		"deployment":  "wepwawet-proof",
		"unit":        "alder",
		"desired_sha": sha,
	})
	if err != nil {
		t.Fatal(err)
	}

	failed, err := database.QueueOperationPayload("alder", "unit.activate", string(payload))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := database.ClaimNextStep("alder"); err != nil {
		t.Fatal(err)
	}
	if err := database.CompleteStepForTarget("alder", failed.ID, "execute", store.StatusFailed, `{"error":"unhealthy"}`); err != nil {
		t.Fatal(err)
	}
	rows, err := database.Status("wepwawet-proof")
	if err != nil || len(rows) != 1 {
		t.Fatalf("status after failure: %+v %v", rows, err)
	}
	if !rows[0].DesiredSHA.Valid || rows[0].DesiredSHA.String != sha {
		t.Fatalf("desired SHA changed after failed activation: %+v", rows[0])
	}
	if len(rows[0].Units) != 1 || rows[0].Units[0].LiveSHA.Valid {
		t.Fatalf("live SHA advanced after failed healthcheck: %+v", rows[0].Units)
	}

	succeeded, err := database.QueueOperationPayload("alder", "unit.activate", string(payload))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := database.ClaimNextStep("alder"); err != nil {
		t.Fatal(err)
	}
	if err := database.CompleteStepForTarget("alder", succeeded.ID, "execute", store.StatusSucceeded, `{"ok":true}`); err != nil {
		t.Fatal(err)
	}
	rows, err = database.Status("wepwawet-proof")
	if err != nil {
		t.Fatal(err)
	}
	if len(rows[0].Units) != 1 || !rows[0].Units[0].LiveSHA.Valid || rows[0].Units[0].LiveSHA.String != sha {
		t.Fatalf("live SHA after success: %+v", rows[0].Units)
	}
}

// Catches: a failed activation leaving the previous live SHA reported after
// the previously live container may already have been replaced.
func TestFailedActivationClearsLiveSHA(t *testing.T) {
	database, err := store.Open(filepath.Join(t.TempDir(), "wepwawet.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()

	issued, err := token.New()
	if err != nil {
		t.Fatal(err)
	}
	bindDeployment(t, database, "wepwawet-proof", "wepwawet/proof/deployment", 5, issued)
	repo, err := database.RepositoryByDeployment("wepwawet-proof")
	if err != nil {
		t.Fatal(err)
	}
	if err := database.CreateTarget("alder", []string{"compose"}); err != nil {
		t.Fatal(err)
	}
	const live = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	const next = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	if _, _, err := database.AcceptRevision(store.RevisionInput{
		DeploymentID: repo.DeploymentID,
		CommitSHA:    live,
		DocumentSHA:  "doc",
		Detail:       `{}`,
		Units:        []store.Unit{{Name: "alder", Target: "alder"}},
	}, nil); err != nil {
		t.Fatal(err)
	}
	succeed, err := json.Marshal(map[string]string{
		"deployment": "wepwawet-proof", "unit": "alder", "desired_sha": live,
	})
	if err != nil {
		t.Fatal(err)
	}
	op, err := database.QueueOperationPayload("alder", "unit.activate", string(succeed))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := database.ClaimNextStep("alder"); err != nil {
		t.Fatal(err)
	}
	if err := database.CompleteStepForTarget("alder", op.ID, "execute", store.StatusSucceeded, `{"ok":true}`); err != nil {
		t.Fatal(err)
	}

	if _, _, err := database.AcceptRevision(store.RevisionInput{
		DeploymentID: repo.DeploymentID,
		CommitSHA:    next,
		DocumentSHA:  "doc2",
		Detail:       `{}`,
		Units:        []store.Unit{{Name: "alder", Target: "alder"}},
	}, nil); err != nil {
		t.Fatal(err)
	}
	fail, err := json.Marshal(map[string]string{
		"deployment": "wepwawet-proof", "unit": "alder", "desired_sha": next,
	})
	if err != nil {
		t.Fatal(err)
	}
	broken, err := database.QueueOperationPayload("alder", "unit.activate", string(fail))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := database.ClaimNextStep("alder"); err != nil {
		t.Fatal(err)
	}
	if err := database.CompleteStepForTarget("alder", broken.ID, "execute", store.StatusFailed, `{"error":"unhealthy"}`); err != nil {
		t.Fatal(err)
	}
	rows, err := database.Status("wepwawet-proof")
	if err != nil {
		t.Fatal(err)
	}
	if !rows[0].DesiredSHA.Valid || rows[0].DesiredSHA.String != next {
		t.Fatalf("desired SHA after failed forward activation: %+v", rows[0])
	}
	if len(rows[0].Units) != 1 || rows[0].Units[0].LiveSHA.Valid {
		t.Fatalf("stale live SHA after failed activation: %+v", rows[0].Units)
	}
}

// Catches: a failed host-application executor step preserving the previous
// live SHA after it may already have replaced, restarted, or stopped the service.
func TestFailedHostApplicationLifecycleClearsLiveSHA(t *testing.T) {
	database, err := store.Open(filepath.Join(t.TempDir(), "wepwawet.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()

	issued, err := token.New()
	if err != nil {
		t.Fatal(err)
	}
	bindDeployment(t, database, "toolbox", "toolbox/deployment", 73, issued)
	repo, err := database.RepositoryByDeployment("toolbox")
	if err != nil {
		t.Fatal(err)
	}
	if err := database.CreateTarget("hickory", []string{"caddy"}); err != nil {
		t.Fatal(err)
	}
	if err := database.CreateExecutor("hickory", "jamie", store.KindUserLinux, "jamie",
		[]string{store.CapabilityHostApplication}); err != nil {
		t.Fatal(err)
	}
	const digest = "sha256:0000000000000000000000000000000000000000000000000000000000000000"
	if _, _, err := database.ImportArtifact("toolbox", "1.0.0", "linux-amd64", digest, 1,
		"test", "https://example.invalid/toolbox", "test", digest); err != nil {
		t.Fatal(err)
	}
	if _, _, err := database.AcceptRevision(store.RevisionInput{
		DeploymentID: repo.DeploymentID, CommitSHA: "live", DocumentSHA: "doc", Detail: `{}`,
		Units: []store.Unit{{Name: "toolbox", Target: "hickory", Executor: "jamie",
			Runtime: "host-application", HostApplication: "toolbox", HostFamily: "toolbox",
			HostVersion: "1.0.0", HostVariant: "linux-amd64", HostDigest: digest, HostPort: 13001,
			State: store.UnitActive, Stateless: true}},
	}, nil); err != nil {
		t.Fatal(err)
	}
	payload := `{"deployment":"toolbox","unit":"toolbox","target":"hickory","desired_sha":"live"}`

	for _, typ := range []string{store.OpHostApplicationActivate, store.OpHostApplicationRetire} {
		t.Run(typ, func(t *testing.T) {
			live, err := database.QueueOperationPayload("hickory", "host-route.activate", payload)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := database.ClaimNextStep("hickory"); err != nil {
				t.Fatal(err)
			}
			if err := database.CompleteStepForTarget("hickory", live.ID, "execute",
				store.StatusSucceeded, `{}`); err != nil {
				t.Fatal(err)
			}
			failed, err := database.QueueExecutorOperation("hickory", "jamie", typ, payload)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := database.ClaimNextExecutorStep("hickory", "jamie"); err != nil {
				t.Fatal(err)
			}
			if err := database.CompleteStepForExecutor("hickory", "jamie", failed.ID, "execute",
				store.StatusFailed, `{"error":"runtime changed before failure"}`); err != nil {
				t.Fatal(err)
			}
			rows, err := database.Status("toolbox")
			if err != nil {
				t.Fatal(err)
			}
			if len(rows) != 1 || len(rows[0].Units) != 1 || rows[0].Units[0].LiveSHA.Valid {
				t.Fatalf("failed %s preserved live SHA: %+v", typ, rows)
			}
		})
	}
}
