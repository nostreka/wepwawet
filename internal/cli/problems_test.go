package cli_test

import (
	"bytes"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"

	"github.com/nostreka/wepwawet/internal/cli"
	"github.com/nostreka/wepwawet/internal/providerfacts"
	"github.com/nostreka/wepwawet/internal/store"
	"github.com/nostreka/wepwawet/internal/target"
	"github.com/nostreka/wepwawet/internal/token"
)

// Catches: diagnostics hiding a busy-lane activation blocker, leaking stored
// output or another deployment, or keeping a recovered failure on the list.
func TestProblemsExplainsBlockersWithoutLeakingOrKeepingRecoveredFailures(t *testing.T) {
	path := filepath.Join(t.TempDir(), "wepwawet.db")
	t.Setenv("WEPWAWET_DATABASE", path)
	database := openTestStore(t, path)
	for i, deployment := range []string{"proof", "other"} {
		issued, err := token.New()
		if err != nil {
			t.Fatal(err)
		}
		repository := bindDeployment(t, database, deployment, deployment+"/deployment", int64(i+1), issued)
		if err := database.CreateTarget(deployment, []string{"compose"}); err != nil {
			t.Fatal(err)
		}
		if err := database.TouchTarget(deployment, "linux", "", "amd64", "", "", providerfacts.Facts{}); err != nil {
			t.Fatal(err)
		}
		if _, _, err := database.AcceptRevision(store.RevisionInput{
			DeploymentID: repository.DeploymentID, CommitSHA: "desired", DocumentSHA: "doc", Detail: `{}`,
			Units: []store.Unit{{Name: "production", Target: deployment, State: store.UnitActive, Stateless: true}},
		}, nil); err != nil {
			t.Fatal(err)
		}
	}
	const private = "DO-NOT-PRINT-provider-output"
	busy, err := database.QueueOperationPayload("proof", target.OpActivate,
		`{"deployment":"proof","unit":"production","desired_sha":"desired","secret":"`+private+`"}`)
	if err != nil {
		t.Fatal(err)
	}
	run := func(args ...string) (int, string, string) {
		t.Helper()
		var stdout, stderr bytes.Buffer
		code := cli.Run(append([]string{"problems"}, args...), &stdout, &stderr)
		return code, stdout.String(), stderr.String()
	}
	code, out, stderr := run("--deployment", "proof")
	if code != 0 || !strings.Contains(out, busy.ID) || !strings.Contains(out, "operation wait") {
		t.Fatalf("missing actionable busy operation: code=%d stdout=%q stderr=%q", code, out, stderr)
	}
	if strings.Contains(out, private) || strings.Contains(out, "other") {
		t.Fatalf("scoped problems leaked another subject or payload: %q", out)
	}
	if op, err := database.OperationByID(busy.ID); err != nil || op.Status != store.StatusQueued {
		t.Fatalf("diagnostic changed the operation: %+v %v", op, err)
	}
	if _, err := database.ClaimNextStep("proof"); err != nil {
		t.Fatal(err)
	}
	if err := database.CompleteStepForTarget("proof", busy.ID, "execute", store.StatusFailed, `{"error":"`+private+`"}`); err != nil {
		t.Fatal(err)
	}
	code, out, stderr = run("--deployment", "proof", "--json")
	if code != 0 || !json.Valid([]byte(out)) || !strings.Contains(out, "operation_failed") || strings.Contains(out, private) {
		t.Fatalf("failed-operation diagnostic: code=%d stdout=%q stderr=%q", code, out, stderr)
	}
	for _, deployment := range []string{"proof", "other"} {
		payload, err := json.Marshal(target.Bundle{Deployment: deployment, Unit: "production", Target: deployment, DesiredSHA: "desired"})
		if err != nil {
			t.Fatal(err)
		}
		op, err := database.QueueOperationPayload(deployment, target.OpActivate, string(payload))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := database.ClaimNextStep(deployment); err != nil {
			t.Fatal(err)
		}
		if err := database.CompleteStepForTarget(deployment, op.ID, "execute", store.StatusSucceeded, `{}`); err != nil {
			t.Fatal(err)
		}
		if err := database.RecordCurrentHealth(deployment, []store.CurrentHealthReport{{
			Deployment: deployment, Unit: "production", LiveSHA: "desired", Status: store.HealthHealthy,
			Services: []store.CurrentHealthService{{Service: "api", Status: store.HealthHealthy, Reason: "ready"}},
		}}); err != nil {
			t.Fatal(err)
		}
	}
	if code, out, stderr := run(); code != 0 || strings.TrimSpace(out) != "problems=0" {
		t.Fatalf("recovered fleet still needs attention: code=%d stdout=%q stderr=%q", code, out, stderr)
	}
	if code, out, _ := run("--deployment", "missing"); code == 0 || strings.Contains(out, "problems=0") {
		t.Fatalf("unknown deployment reported all clear: code=%d stdout=%q", code, out)
	}
}
