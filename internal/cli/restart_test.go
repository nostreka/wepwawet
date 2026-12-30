package cli_test

import (
	"bytes"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/nostreka/wepwawet/internal/cli"
	"github.com/nostreka/wepwawet/internal/contract"
	"github.com/nostreka/wepwawet/internal/store"
	"github.com/nostreka/wepwawet/internal/target"
	"github.com/nostreka/wepwawet/internal/token"
)

// Catches: the native restart command adopting newer desired state, bypassing
// lifecycle/lane guards, or clearing a sibling's live state on restart failure.
func TestRestartCLIUsesLiveAndPreservesDesiredAndSiblings(t *testing.T) {
	path := filepath.Join(t.TempDir(), "wepwawet.db")
	t.Setenv("WEPWAWET_DATABASE", path)
	db := openTestStore(t, path)
	issued, err := token.New()
	if err != nil {
		t.Fatal(err)
	}
	repository := bindDeployment(t, db, "proof", "proof/deployment", 5, issued)
	if err := db.CreateTarget("alder", []string{"compose"}); err != nil {
		t.Fatal(err)
	}
	if err := db.MarkEnrolled("alder", "serial", time.Now().Add(time.Hour).Format(time.RFC3339)); err != nil {
		t.Fatal(err)
	}
	units := []store.Unit{{Name: "owner", Target: "alder", Runtime: "compose", State: store.UnitActive, Stateless: true}, {Name: "sibling", Target: "alder", Runtime: "compose", State: store.UnitActive, Stateless: true}}
	accept := func(sha string) {
		t.Helper()
		summary := contract.Result{Deployment: "proof"}
		for _, unit := range units {
			summary.Units = append(summary.Units, contract.Placement{Name: unit.Name, Target: unit.Target, State: unit.State, Runtime: unit.Runtime, Stateless: unit.Stateless, Freeze: unit.Freeze})
		}
		raw, _ := json.Marshal(summary)
		if _, _, err := db.AcceptRevision(store.RevisionInput{DeploymentID: repository.DeploymentID, CommitSHA: sha, DocumentSHA: sha, Detail: string(raw), Units: units}, nil); err != nil {
			t.Fatal(err)
		}
	}
	finish := func(op store.Operation, status string) {
		t.Helper()
		step, err := db.ClaimNextStep("alder")
		if err != nil || step.OperationID != op.ID {
			t.Fatalf("claim: %+v %v", step, err)
		}
		if err := db.CompleteStepForTarget("alder", op.ID, "execute", status, `{"restarted":true,"services":[{"service":"runtime","container_id":"runtime-id"}]}`); err != nil {
			t.Fatal(err)
		}
	}
	liveSHA := strings.Repeat("a", 40)
	desiredSHA := strings.Repeat("b", 40)
	accept(liveSHA)
	var livePayload string
	for _, unit := range units {
		raw, _ := json.Marshal(target.Bundle{Deployment: "proof", Unit: unit.Name, Target: "alder", DesiredSHA: liveSHA, Services: []target.Service{{Name: "runtime", Image: "image@sha256:" + strings.Repeat("a", 64)}}})
		op, err := db.QueueOperationPayload("alder", target.OpActivate, string(raw))
		if err != nil {
			t.Fatal(err)
		}
		finish(op, store.StatusSucceeded)
		if unit.Name == "owner" {
			livePayload = string(raw)
		}
	}
	accept(desiredSHA)
	args := []string{"unit", "restart", "--deployment", "proof", "--unit", "owner"}
	run := func(extra ...string) (int, string) {
		t.Helper()
		var out, errors bytes.Buffer
		code := cli.Run(append(append([]string(nil), args...), extra...), &out, &errors)
		return code, out.String() + errors.String()
	}
	for _, invalid := range [][]string{{"--timeout", "1s"}, {"--wait", "--timeout", "0s"}} {
		if code, out := run(invalid...); code == 0 {
			t.Fatalf("accepted invalid wait: %s", out)
		}
	}
	code, out := run("--wait", "--timeout", "1ms")
	if code == 0 || !strings.Contains(out, "still pending") || !strings.Contains(out, "live_sha="+liveSHA) {
		t.Fatalf("bounded native wait: %d %s", code, out)
	}
	op, err := db.LatestOperation("alder")
	if err != nil {
		t.Fatal(err)
	}
	op, err = db.OperationByID(op.ID)
	if err != nil {
		t.Fatal(err)
	}
	var snapshot target.Bundle
	if err := json.Unmarshal([]byte(op.Step.Payload), &snapshot); err != nil {
		t.Fatal(err)
	}
	if op.Type != target.OpRestart || snapshot.DesiredSHA != liveSHA || !strings.Contains(op.Step.Payload, `"restart_containers":{"runtime":"runtime-id"}`) {
		t.Fatalf("restart did not snapshot live: %+v", op)
	}
	if code, out := run(); code == 0 || !strings.Contains(out, store.ErrBusy.Error()) {
		t.Fatalf("busy: %d %s", code, out)
	}
	finish(op, store.StatusSucceeded)
	for _, unit := range units {
		placed, desired, err := db.UnitPlacement("proof", unit.Name)
		if err != nil || placed.LiveSHA.String != liveSHA || desired != desiredSHA {
			t.Fatalf("restart changed %s: %+v %s %v", unit.Name, placed, desired, err)
		}
	}
	units[0].Freeze = &contract.Freeze{Revision: liveSHA, Reason: "hold"}
	accept(strings.Repeat("c", 40))
	if code, out := run(); code == 0 || !strings.Contains(out, "frozen") {
		t.Fatalf("frozen: %d %s", code, out)
	}
	units[0].Freeze = nil
	accept(strings.Repeat("f", 40))
	units[0].State = store.UnitRetired
	accept(strings.Repeat("d", 40))
	if code, out := run(); code == 0 || !strings.Contains(out, "active") {
		t.Fatalf("retired: %d %s", code, out)
	}
	units[0].State = store.UnitActive
	accept(strings.Repeat("e", 40))
	forged := strings.ReplaceAll(livePayload, liveSHA, desiredSHA)
	if _, err := db.QueueOperationPayload("alder", target.OpRestart, forged); err == nil {
		t.Fatal("accepted desired as restart payload")
	}
	if code, out := run(); code != 0 {
		t.Fatalf("retry: %d %s", code, out)
	}
	op, err = db.LatestOperation("alder")
	if err != nil {
		t.Fatal(err)
	}
	finish(op, store.StatusFailed)
	owner, _, err := db.UnitPlacement("proof", "owner")
	if err != nil || owner.LiveSHA.Valid {
		t.Fatalf("failure kept live: %+v %v", owner, err)
	}
	sibling, _, err := db.UnitPlacement("proof", "sibling")
	if err != nil || sibling.LiveSHA.String != liveSHA {
		t.Fatalf("failure touched sibling: %+v %v", sibling, err)
	}
	if code, out := run(); code == 0 || !strings.Contains(out, "no successful live") {
		t.Fatalf("missing live: %d %s", code, out)
	}
}
