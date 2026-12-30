package machine_test

import (
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/nostreka/wepwawet/internal/contract"
	"github.com/nostreka/wepwawet/internal/dns"
	"github.com/nostreka/wepwawet/internal/machine"
	"github.com/nostreka/wepwawet/internal/store"
	"github.com/nostreka/wepwawet/internal/target"
	"github.com/nostreka/wepwawet/internal/token"
)

// Catches: a public activation being completed before DNS/TLS recovery, a
// foreign lane gaining finalization authority, or a resumed TLS receipt spending
// its recovery budget in DNS finalization again; private-only ACKs and terminal
// route ownership replay retain their existing behavior.
func TestPublicTLSRecoveryHandshake(t *testing.T) {
	for _, tc := range []struct {
		name, typ, exposure, outcome string
	}{
		{"compose", target.OpActivate, contract.ExposurePublic, store.StatusSucceeded},
		{"host-route", target.OpHostRouteActivate, contract.ExposurePublic, store.StatusSucceeded},
		{"exhausted", target.OpActivate, contract.ExposurePublic, store.StatusFailed},
		{"private", target.OpActivate, contract.ExposurePrivate, store.StatusSucceeded},
	} {
		t.Run(tc.name, func(t *testing.T) {
			database, err := store.Open(filepath.Join(t.TempDir(), "wepwawet.db"))
			if err != nil {
				t.Fatal(err)
			}
			defer database.Close()
			for _, id := range []string{"dogwood", "other"} {
				if err := database.CreateTarget(id, []string{"compose", "caddy", "public-ingress"}); err != nil {
					t.Fatal(err)
				}
			}
			if err := database.CreateExecutor("dogwood", "owner", store.KindUserMacOS, "owner", []string{store.CapabilityAgentInstallation}); err != nil {
				t.Fatal(err)
			}
			if err := database.SetAddress("dogwood", "100.64.0.21"); err != nil {
				t.Fatal(err)
			}
			if err := database.SetPublicIngress("dogwood", "203.0.113.10", "2001:db8::10"); err != nil {
				t.Fatal(err)
			}
			issued, err := token.New()
			if err != nil {
				t.Fatal(err)
			}
			bindDeployment(t, database, "proof", "nostreka/proof/deployment", 71, issued)
			repository, err := database.RepositoryByDeployment("proof")
			if err != nil {
				t.Fatal(err)
			}
			sha := strings.Repeat("a", 40)
			if _, _, err := database.AcceptRevision(store.RevisionInput{
				DeploymentID: repository.DeploymentID, CommitSHA: sha, DocumentSHA: "doc", Detail: `{}`,
				Units: []store.Unit{{Name: "production", Target: "dogwood"}},
			}, nil); err != nil {
				t.Fatal(err)
			}
			payload, _ := json.Marshal(target.Bundle{
				Deployment: "proof", Unit: "production", Target: "dogwood", DesiredSHA: sha,
				Services: proofGraph("web"), Routes: []target.Route{{Service: "web", Endpoint: "web",
					Host: "proof.example.net", Aliases: []string{"*.link.example.org"}, Exposure: tc.exposure}},
			})
			op, err := database.QueueOperationPayload("dogwood", tc.typ, string(payload))
			if err != nil {
				t.Fatal(err)
			}
			if _, err := database.ClaimNextStep("dogwood"); err != nil {
				t.Fatal(err)
			}
			applied := &countingRouteDNS{}
			handler := machine.New(database, &fakeAuthority{}, slog.New(slog.DiscardHandler)).WithDNS(applied).Handler()
			body := func(status, result string) string {
				encoded, _ := json.Marshal(map[string]string{"operation_id": op.ID, "step_id": "execute", "status": status, "result": result})
				return string(encoded)
			}
			report := func(status, result string) *httptest.ResponseRecorder {
				recorder := httptest.NewRecorder()
				handler.ServeHTTP(recorder, resultRequest("dogwood", body(status, result)))
				return recorder
			}
			for _, req := range []*http.Request{
				resultRequest("other", body(store.StatusSucceeded, `{}`)),
				executorRequest(http.MethodPost, "/api/v1/results", "dogwood", "owner", body(store.StatusSucceeded, `{}`)),
			} {
				recorder := httptest.NewRecorder()
				handler.ServeHTTP(recorder, req)
				if recorder.Code != http.StatusConflict || applied.calls != 0 || len(applied.recs) != 0 {
					t.Fatalf("foreign finalization: HTTP %d records=%v", recorder.Code, applied.recs)
				}
			}
			invalid := `{"public_tls":{"deadline":"2026-10-06T00:00:00Z","outcome":"failed"}}`
			if rec := report(store.StatusSucceeded, invalid); rec.Code != http.StatusBadRequest || applied.calls != 0 || len(applied.recs) != 0 {
				t.Fatalf("inconsistent receipt accepted: HTTP %d records=%v", rec.Code, applied.recs)
			}
			prepared := report(store.StatusSucceeded, `{}`)
			if applied.calls != 1 {
				t.Fatalf("initial preparation applied DNS %d times", applied.calls)
			}
			if tc.exposure == contract.ExposurePrivate {
				if prepared.Code != http.StatusOK {
					t.Fatalf("private ACK: HTTP %d %s", prepared.Code, prepared.Body.String())
				}
				return
			}
			if prepared.Code != http.StatusAccepted || len(applied.recs) != 2 {
				t.Fatalf("preparation: HTTP %d %s records=%v", prepared.Code, prepared.Body.String(), applied.recs)
			}
			var instruction target.ResultResponse
			if err := json.Unmarshal(prepared.Body.Bytes(), &instruction); err != nil {
				t.Fatal(err)
			}
			want := &target.PublicTLSInstruction{Hosts: []string{"*.link.example.org", "proof.example.net"}, IPv4: "203.0.113.10", IPv6: "2001:db8::10"}
			if instruction.Status != store.StatusRunning || !reflect.DeepEqual(instruction.PublicTLS, want) {
				t.Fatalf("instruction = %+v", instruction)
			}
			for _, record := range applied.recs {
				if record.IPv4 != want.IPv4 || record.IPv6 != want.IPv6 {
					t.Fatalf("DNS identity = %+v", record)
				}
			}
			stored, err := database.OperationByID(op.ID)
			if err != nil || stored.Step.Status != store.StatusRunning || stored.Step.Result != "" {
				t.Fatalf("prepared step completed: %+v (%v)", stored.Step, err)
			}
			if again := report(store.StatusSucceeded, `{}`); again.Code != http.StatusAccepted || again.Body.String() != prepared.Body.String() {
				t.Fatalf("preparation replay changed: HTTP %d %s", again.Code, again.Body.String())
			}
			// A lost initial 202 leaves no target receipt, so its bare report
			// prepares again. Once that ACK is journaled, no TLS report may do so.
			if applied.calls != 2 {
				t.Fatalf("lost preparation ACK applied DNS %d times, want 2", applied.calls)
			}
			receipt := target.PublicTLSReceipt{Deadline: time.Now().UTC().Add(time.Minute), ReloadAttempted: true}
			fields := map[string]any{"public_tls": receipt, "containers": []string{"original"}, "withdrawn": []string{}}
			pending, _ := json.Marshal(fields)
			for range 2 {
				resumed := report(store.StatusSucceeded, string(pending))
				if resumed.Code != http.StatusAccepted || resumed.Body.String() != prepared.Body.String() || applied.calls != 2 {
					t.Fatalf("pending TLS replay: HTTP %d calls=%d %s", resumed.Code, applied.calls, resumed.Body.String())
				}
			}
			receipt.Outcome = tc.outcome
			fields["public_tls"] = receipt
			if tc.outcome == store.StatusFailed {
				fields["error_stage"], fields["error_reason"] = "public-tls-recovery", "deadline-exceeded"
			}
			encoded, _ := json.Marshal(fields)
			completed := report(tc.outcome, string(encoded))
			if completed.Code != http.StatusOK || strings.Contains(completed.Body.String(), "public_tls") || applied.calls != 2 {
				t.Fatalf("terminal ACK: HTTP %d calls=%d %s", completed.Code, applied.calls, completed.Body.String())
			}
			stored, err = database.OperationByID(op.ID)
			if err != nil || stored.Step.Status != tc.outcome || stored.Step.Result != string(encoded) {
				t.Fatalf("terminal result = %+v (%v)", stored.Step, err)
			}
			// A completed operation must not reacquire a route whose claim
			// has since been released, even after the final ACK was lost.
			if err := database.RemoveRouteRecords("dogwood", "proof", "production", want.Hosts); err != nil {
				t.Fatal(err)
			}
			if again := report(tc.outcome, string(encoded)); again.Code != http.StatusOK || again.Body.String() != completed.Body.String() || applied.calls != 2 {
				t.Fatalf("terminal replay changed: HTTP %d %s", again.Code, again.Body.String())
			}
			owned, err := database.HasRoute("dogwood", want.Hosts[0], contract.ExposurePublic)
			if err != nil || owned {
				t.Fatalf("terminal replay reclaimed route: owned=%t (%v)", owned, err)
			}
			if changed := report(tc.outcome, string(encoded)+" "); changed.Code != http.StatusConflict {
				t.Fatalf("changed terminal receipt: HTTP %d", changed.Code)
			}
		})
	}
}

type countingRouteDNS struct {
	recDNS
	calls int
}

func (r *countingRouteDNS) Apply(ctx context.Context, records func() ([]dns.Record, error)) error {
	r.calls++
	return r.recDNS.Apply(ctx, records)
}
