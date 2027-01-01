package server_test

import (
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/nostreka/wepwawet/internal/authority"
	"github.com/nostreka/wepwawet/internal/providerfacts"
	"github.com/nostreka/wepwawet/internal/server"
	"github.com/nostreka/wepwawet/internal/store"
	"github.com/nostreka/wepwawet/internal/token"
)

const fleetReaderDocument = `x-wepwawet:
  version: 1
  deployment: wepwawet-proof
  secrets:
    fleet-read:
      type: password
      scope: deployment
      source:
        kind: generated
      rotation: manual
  services:
    proof:
      secrets:
        - use: fleet-read
          as:
            env: WEPWAWET_FLEET_TOKEN
          on_change: redeploy
  units:
    alpha:
      target: alder
    beta:
      target: alder
%s
services:
  proof:
    image: ` + proofImage + `
`

// Catches: a repository bearer, an ungranted secret or a wrong value reading
// the fleet view; an accepted-but-unactivated revision counted as a problem
// instead of a notice; a fresh failed copy hiding behind an older success; and
// a sibling's failure category leaking onto a destination that succeeded.
func TestFleetViewAuthenticatesGrantedReaderAndSeparatesNotices(t *testing.T) {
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
	next := strings.Repeat("2", 40)
	forgeAPI := &fakeForge{
		branches: map[string]string{forgeKey(5, "main"): head},
		files: map[string][]byte{
			forgeKey(5, head) + ":deployment.yaml": []byte(strings.Replace(fleetReaderDocument, "%s\n", "", 1)),
			forgeKey(5, next) + ":deployment.yaml": []byte(strings.Replace(fleetReaderDocument, "%s", "    gamma:\n      target: alder", 1)),
		},
	}
	vault := &fakeAuthority{values: map[string]string{
		authority.SecretPath("wepwawet-proof", "fleet-read", ""): "reader-credential",
	}}
	handler := server.New(database, forgeAPI, vault, slog.New(slog.NewTextHandler(io.Discard, nil))).Handler()
	if response := submit(t, handler, issued.Value, head); response.Code != http.StatusOK {
		t.Fatalf("submission returned %d: %s", response.Code, response.Body.String())
	}
	// alpha goes live at head; the next accepted revision then drifts from it.
	activation, err := database.QueueOperationPayload("alder", "unit.activate",
		`{"deployment":"wepwawet-proof","unit":"alpha","desired_sha":"`+head+`"}`)
	if err != nil {
		t.Fatal(err)
	}
	step, err := database.ClaimNextStep("alder")
	if err != nil {
		t.Fatal(err)
	}
	if err := database.CompleteStepForTarget("alder", activation.ID, step.StepKey, store.StatusSucceeded, `{"ok":true}`); err != nil {
		t.Fatal(err)
	}
	forgeAPI.branches[forgeKey(5, "main")] = next
	if response := submit(t, handler, issued.Value, next); response.Code != http.StatusOK {
		t.Fatalf("second submission returned %d: %s", response.Code, response.Body.String())
	}
	if err := database.TouchTarget("alder", "linux", "24.04", "amd64", "", "", providerfacts.Facts{}); err != nil {
		t.Fatal(err)
	}
	older, newer := time.Now().UTC().Add(-2*time.Hour).Format(time.RFC3339), time.Now().UTC().Add(-time.Hour).Format(time.RFC3339)
	for _, point := range []store.BackupPoint{
		{PointID: strings.Repeat("a", 32), Outcome: store.StatusSucceeded, StartedAt: older, CompletedAt: older,
			Destinations: []store.BackupPointDestination{{Destination: "mnemosyne-sftp", Outcome: store.StatusSucceeded, Snapshot: "one"}, {Destination: "mnemosyne-b2", Outcome: store.StatusSucceeded, Snapshot: "one"}}},
		{PointID: strings.Repeat("b", 32), Outcome: store.StatusFailed, Category: "broker", StartedAt: newer, CompletedAt: newer,
			Destinations: []store.BackupPointDestination{{Destination: "mnemosyne-sftp", Outcome: store.StatusSucceeded, Snapshot: "two"}, {Destination: "mnemosyne-b2", Outcome: store.StatusFailed, Category: "broker"}}},
	} {
		point.TargetID, point.Source, point.Policy, point.RunKind = "alder", "wepwawet-sqlite", "standard", "manual"
		if _, err := database.RecordBackupPoint(point); err != nil {
			t.Fatal(err)
		}
	}

	read := func(view, bearer string) *httptest.ResponseRecorder {
		t.Helper()
		req := httptest.NewRequest(http.MethodGet, "/api/v1/views/"+view, nil)
		if bearer != "" {
			req.Header.Set("Authorization", "Bearer "+bearer)
		}
		recorder := httptest.NewRecorder()
		handler.ServeHTTP(recorder, req)
		return recorder
	}
	request := func(bearer string) *httptest.ResponseRecorder { return read("fleet", bearer) }
	for name, bearer := range map[string]string{"repository token": issued.Value, "ungranted secret": "reader-credential", "no bearer": ""} {
		if response := request(bearer); response.Code != http.StatusUnauthorized {
			t.Fatalf("%s read the fleet: %d %s", name, response.Code, response.Body.String())
		}
		if response := read("operations", bearer); response.Code != http.StatusUnauthorized {
			t.Fatalf("%s read the operations: %d %s", name, response.Code, response.Body.String())
		}
	}
	if err := database.GrantFleetReader("wepwawet-proof", "fleet-read"); err != nil {
		t.Fatal(err)
	}
	if response := request("wrong-credential"); response.Code != http.StatusUnauthorized {
		t.Fatalf("wrong value read the fleet: %d", response.Code)
	}
	if response := read("operations", "reader-credential"); response.Code != http.StatusNotFound {
		t.Fatalf("operations without a catalog returned %d: %s", response.Code, response.Body.String())
	}
	response := request("reader-credential")
	if response.Code != http.StatusOK {
		t.Fatalf("granted reader returned %d: %s", response.Code, response.Body.String())
	}
	var view struct {
		View    string `json:"view"`
		Targets []struct {
			ID        string `json:"id"`
			Connected bool   `json:"connected"`
		} `json:"targets"`
		Deployments []struct {
			Deployment string `json:"deployment"`
			Units      []struct {
				Unit          string  `json:"unit"`
				LiveSHA       *string `json:"live_sha"`
				RevisionDrift bool    `json:"revision_drift"`
				CurrentHealth struct {
					Status string `json:"status"`
				} `json:"current_health"`
			} `json:"units"`
		} `json:"deployments"`
		Problems []store.OperatorProblem `json:"problems"`
		Notices  []store.OperatorProblem `json:"notices"`
		Backups  []struct {
			Destination   string  `json:"destination"`
			Outcome       string  `json:"outcome"`
			Category      string  `json:"category"`
			CompletedAt   string  `json:"completed_at"`
			LastSuccessAt *string `json:"last_success_at"`
		} `json:"backups"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &view); err != nil {
		t.Fatal(err)
	}
	if view.View != "fleet" || len(view.Targets) != 1 || view.Targets[0].ID != "alder" || !view.Targets[0].Connected {
		t.Fatalf("targets: %s", response.Body.String())
	}
	if len(view.Deployments) != 1 || len(view.Deployments[0].Units) != 3 {
		t.Fatalf("deployments: %s", response.Body.String())
	}
	alpha := view.Deployments[0].Units[0]
	if alpha.Unit != "alpha" || alpha.LiveSHA == nil || *alpha.LiveSHA != head || !alpha.RevisionDrift || alpha.CurrentHealth.Status != store.HealthStale {
		t.Fatalf("alpha: %+v", alpha)
	}
	codes := func(list []store.OperatorProblem) map[string]int {
		out := map[string]int{}
		for _, problem := range list {
			out[problem.Code+" "+problem.Resource]++
		}
		return out
	}
	problems, notices := codes(view.Problems), codes(view.Notices)
	if notices["unit_revision_drift unit/alpha"] != 1 || len(view.Notices) != 1 {
		t.Fatalf("notices: %+v", view.Notices)
	}
	if problems["unit_not_live unit/beta"] != 1 || problems["unit_not_live unit/gamma"] != 1 ||
		problems["current_health_stale unit/alpha"] != 1 || problems["unit_revision_drift unit/alpha"] != 0 {
		t.Fatalf("problems: %+v", view.Problems)
	}
	if len(view.Backups) != 2 {
		t.Fatalf("backups: %s", response.Body.String())
	}
	for _, backup := range view.Backups {
		switch backup.Destination {
		case "mnemosyne-b2":
			if backup.Outcome != store.StatusFailed || backup.Category != "broker" || backup.CompletedAt != newer || backup.LastSuccessAt == nil || *backup.LastSuccessAt != older {
				t.Fatalf("b2 summary: %+v", backup)
			}
		case "mnemosyne-sftp":
			if backup.Outcome != store.StatusSucceeded || backup.Category != "" || backup.LastSuccessAt == nil || *backup.LastSuccessAt != newer {
				t.Fatalf("sftp summary: %+v", backup)
			}
		default:
			t.Fatalf("unexpected destination %+v", backup)
		}
	}
	if strings.Contains(response.Body.String(), "reader-credential") {
		t.Fatal("the fleet view leaked the reader credential")
	}
}
