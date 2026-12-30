package target

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

// Catches: cancellation resetting a persisted TLS deadline or repeating a
// forced reload/Compose work, receipt enrichment discarding activation fields,
// a short shared HTTP timeout losing the preparation ACK, and a TLS observation
// trusting the wrong name or an untrusted certificate.
func TestPublicTLSRecoveryResumesReceipt(t *testing.T) {
	for _, outcome := range []string{statusSucceeded, statusFailed} {
		t.Run(outcome, func(t *testing.T) {
			journalPath := filepath.Join(t.TempDir(), "journal.db")
			journal, err := OpenJournal(journalPath)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { journal.Close() }()
			payload, _ := json.Marshal(Bundle{Deployment: "proof", Unit: "production", Routes: []Route{{
				Host: "proof.example", Aliases: []string{"alias.example"}, Exposure: "public",
			}}})
			delivered := step{OperationID: "activation", StepID: "execute", Type: OpActivate, Payload: string(payload)}
			if _, _, err := journal.Receive(delivered.OperationID, delivered.StepID, delivered.Type); err != nil {
				t.Fatal(err)
			}
			original := `{"containers":["keep"],"graph":{"web":"healthy"},"routes":[{"host":"proof.example"}],"publications":[{"host":"raw.example"}],"databases":[{"alias":"main"}],"service_grants":[{"id":"grant"}],"withdrawn":["old.example"]}`
			receipt := &PublicTLSReceipt{Deadline: time.Now().UTC().Add(300 * time.Millisecond)}
			if outcome == statusSucceeded {
				receipt.Deadline = time.Now().UTC().Add(time.Minute)
			}
			deadline := receipt.Deadline
			result, err := savePublicTLS(journal, delivered, statusSucceeded, original, receipt, nil)
			if err != nil {
				t.Fatal(err)
			}
			instruction := PublicTLSInstruction{Hosts: []string{"alias.example", "proof.example"}, IPv4: "203.0.113.10", IPv6: "2001:db8::10"}
			lookup := func(_ context.Context, family, _ string) ([]net.IP, error) {
				address := instruction.IPv4
				if family == "ip6" {
					address = instruction.IPv6
				}
				return []net.IP{net.ParseIP(address)}, nil
			}
			// A bad alias/family or an extra foreign answer cannot satisfy DNS.
			for _, bad := range []string{"alias.example/ip6", "proof.example/ip4"} {
				if publicDNSReady(context.Background(), instruction, func(ctx context.Context, family, host string) ([]net.IP, error) {
					answers, _ := lookup(ctx, family, host)
					if host+"/"+family == bad {
						answers = append(answers, net.ParseIP("192.0.2.99"))
					}
					return answers, nil
				}) {
					t.Fatalf("DNS accepted %s", bad)
				}
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			reloads := 0
			pub := Publisher{PublicBind: []string{"10.20.0.10", "fd00::10"}, ReloadPublicTLS: func(ctx context.Context) error {
				reloads++
				stored, done, err := journal.Receive(delivered.OperationID, delivered.StepID, delivered.Type)
				var report ActivationResult
				if err != nil || !done || json.Unmarshal([]byte(stored.Result), &report) != nil ||
					!report.PublicTLS.ReloadAttempted || !report.PublicTLS.Deadline.Equal(deadline) {
					t.Fatalf("reload preceded its durable intent: %+v (%v)", stored, err)
				}
				if got, ok := ctx.Deadline(); !ok || !got.Equal(deadline) {
					t.Fatalf("reload context deadline = %v %t", got, ok)
				}
				cancel()
				return ctx.Err()
			}}
			_, _, err = recoverPublicTLS(ctx, pub, journal, delivered, result, receipt, instruction, publicTLSChecks{
				lookup: lookup, probe: func(context.Context, string, string) error { return errors.New("issuance backoff") },
			})
			if !errors.Is(err, context.Canceled) || reloads != 1 {
				t.Fatalf("cancelled recovery: reloads=%d err=%v", reloads, err)
			}
			// Reopen the database to prove this is persisted replay, not an
			// in-memory flag surviving one function invocation.
			if err := journal.Close(); err != nil {
				t.Fatal(err)
			}
			journal, err = OpenJournal(journalPath)
			if err != nil {
				t.Fatal(err)
			}
			stored, done, err := journal.Receive(delivered.OperationID, delivered.StepID, delivered.Type)
			var report ActivationResult
			if err != nil || !done || json.Unmarshal([]byte(stored.Result), &report) != nil ||
				report.PublicTLS.Outcome != "" || !report.PublicTLS.ReloadAttempted || !report.PublicTLS.Deadline.Equal(deadline) {
				t.Fatalf("cancelled receipt = %+v (%v)", stored, err)
			}
			var observed []string
			status, result, err := recoverPublicTLS(context.Background(), pub, journal, delivered, stored.Result, report.PublicTLS, instruction, publicTLSChecks{
				lookup: lookup, probe: func(_ context.Context, host, address string) error {
					observed = append(observed, host+"@"+address)
					if outcome == statusFailed {
						return errors.New("still no certificate")
					}
					return nil
				},
			})
			if err != nil || status != outcome || reloads != 1 {
				t.Fatalf("resumed recovery: status=%s reloads=%d err=%v", status, reloads, err)
			}
			if outcome == statusSucceeded {
				want := []string{"alias.example@10.20.0.10:443", "alias.example@[fd00::10]:443", "proof.example@10.20.0.10:443", "proof.example@[fd00::10]:443"}
				if !slices.Equal(observed, want) {
					t.Fatalf("local TLS observations = %v", observed)
				}
			} else if !strings.Contains(result, `"error_stage":"public-tls-recovery"`) || !strings.Contains(result, `"error_reason":"deadline-exceeded"`) {
				t.Fatalf("exhausted recovery lacks its bounded failure: %s", result)
			}
			var before, after map[string]json.RawMessage
			json.Unmarshal([]byte(original), &before)
			json.Unmarshal([]byte(result), &after)
			for field, value := range before {
				if string(value) != string(after[field]) {
					t.Fatalf("lost original %s: %s", field, result)
				}
			}
			// Final ACK loss re-enters the real handler, with a deliberately
			// non-executable bundle. It must replay this exact terminal result.
			reports := 0
			central := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				reports++
				var fields map[string]string
				if err := json.NewDecoder(r.Body).Decode(&fields); err != nil {
					t.Error(err)
				}
				if fields["status"] != status || fields["result"] != result {
					t.Errorf("terminal receipt changed: %s %s", fields["status"], fields["result"])
				}
				if reports == 1 {
					w.WriteHeader(http.StatusServiceUnavailable)
					return
				}
				json.NewEncoder(w).Encode(ResultResponse{OperationID: delivered.OperationID, StepID: delivered.StepID, Status: status})
			}))
			defer central.Close()
			cfg := Config{API: central.URL, Publisher: pub}
			if err := handle(context.Background(), cfg, journal, central.Client(), delivered); err == nil {
				t.Fatal("lost ACK unexpectedly succeeded")
			}
			if err := handle(context.Background(), cfg, journal, central.Client(), delivered); err != nil || reports != 2 || reloads != 1 {
				t.Fatalf("terminal replay: reports=%d reloads=%d err=%v", reports, reloads, err)
			}
		})
	}

	t.Run("wildcard-observed-beneath", func(t *testing.T) {
		instruction := PublicTLSInstruction{Hosts: []string{"*.link.example.org", "proof.example"}, IPv4: "203.0.113.10", IPv6: "2001:db8::10"}
		seen := map[string]bool{}
		dns := publicDNSReady(context.Background(), instruction, func(_ context.Context, family, host string) ([]net.IP, error) {
			seen["dns "+host] = true
			if family == "ip6" {
				return []net.IP{net.ParseIP(instruction.IPv6)}, nil
			}
			return []net.IP{net.ParseIP(instruction.IPv4)}, nil
		})
		tls := localPublicTLSReady(context.Background(), instruction.Hosts, []string{"10.20.0.10"}, func(_ context.Context, host, _ string) error {
			seen["tls "+host] = true
			return nil
		})
		if !dns || !tls || len(seen) != 4 || !seen["dns wepwawet-probe.link.example.org"] || !seen["tls wepwawet-probe.link.example.org"] ||
			!seen["dns proof.example"] || !seen["tls proof.example"] {
			t.Fatalf("dns=%t tls=%t observed %v", dns, tls, seen)
		}
	})

	t.Run("preparation-cancellation", func(t *testing.T) {
		journal := openTestJournal(t)
		payload, _ := json.Marshal(Bundle{Routes: []Route{{Host: "proof.example", Exposure: "public"}}})
		delivered := step{OperationID: "prepared", StepID: "execute", Type: OpHostRouteActivate, Payload: string(payload)}
		if _, _, err := journal.Receive(delivered.OperationID, delivered.StepID, delivered.Type); err != nil {
			t.Fatal(err)
		}
		if err := journal.Finish(delivered.OperationID, delivered.StepID, statusSucceeded, `{}`); err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		central := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			// Preparation can take longer than ordinary machine requests.
			time.Sleep(40 * time.Millisecond)
			w.WriteHeader(http.StatusAccepted)
			json.NewEncoder(w).Encode(ResultResponse{
				OperationID: delivered.OperationID, StepID: delivered.StepID, Status: statusRunning,
				PublicTLS: &PublicTLSInstruction{Hosts: []string{"proof.example"}, IPv4: "203.0.113.10", IPv6: "2001:db8::10"},
			})
		}))
		defer central.Close()
		client := central.Client()
		client.Timeout = 10 * time.Millisecond
		started := time.Now()
		_, _, err := reportCompletedStep(ctx, Config{}, journal, func(status, result string) (ResultResponse, error) {
			response, err := report(ctx, client, central.URL, delivered, status, result)
			if err != nil {
				return response, err
			}
			cancel() // shutdown immediately after central's preparation ACK
			return response, nil
		}, delivered, statusSucceeded, `{}`)
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("preparation cancellation = %v", err)
		}
		if client.Timeout != 10*time.Millisecond {
			t.Fatal("preparation changed the shared client timeout")
		}
		stored, _, err := journal.Receive(delivered.OperationID, delivered.StepID, delivered.Type)
		var receipt ActivationResult
		if err != nil || json.Unmarshal([]byte(stored.Result), &receipt) != nil || receipt.PublicTLS == nil ||
			receipt.PublicTLS.ReloadAttempted || receipt.PublicTLS.Outcome != "" ||
			receipt.PublicTLS.Deadline.Before(started.Add(publicTLSBudget)) || receipt.PublicTLS.Deadline.After(time.Now().Add(publicTLSBudget)) {
			t.Fatalf("preparation not durably bounded: %+v (%v)", stored, err)
		}
		if _, _, err := reportCompletedStep(context.Background(), Config{}, journal, func(string, string) (ResultResponse, error) {
			return ResultResponse{Status: statusSucceeded}, nil
		}, delivered, statusSucceeded, stored.Result); err == nil {
			t.Fatal("terminal ACK swallowed unfinished recovery")
		}
		unchanged, _, err := journal.Receive(delivered.OperationID, delivered.StepID, delivered.Type)
		if err != nil || unchanged.Result != stored.Result {
			t.Fatalf("unfinished ACK changed recovery: %+v (%v)", unchanged, err)
		}
		// The extended preparation transport must not extend pending recovery.
		pending, _ := json.Marshal(ActivationResult{PublicTLS: &PublicTLSReceipt{Deadline: time.Now().UTC().Add(5 * time.Millisecond)}})
		if _, err := report(context.Background(), client, central.URL, delivered, statusSucceeded, string(pending)); !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("pending report outlived its persisted deadline: %v", err)
		}
		// Redelivery after its original deadline must report failure directly,
		// without preparing DNS again or obtaining another recovery budget.
		receipt.PublicTLS.Deadline = time.Now().Add(-time.Second)
		result, err := savePublicTLS(journal, delivered, statusSucceeded, stored.Result, receipt.PublicTLS, nil)
		if err != nil {
			t.Fatal(err)
		}
		calls := 0
		status, _, err := reportCompletedStep(context.Background(), Config{}, journal, func(status, result string) (ResultResponse, error) {
			calls++
			if status != statusFailed || !strings.Contains(result, `"error_reason":"deadline-exceeded"`) {
				t.Errorf("expired preparation reported %s: %s", status, result)
			}
			return ResultResponse{Status: statusFailed}, nil
		}, delivered, statusSucceeded, result)
		if err != nil || status != statusFailed || calls != 1 {
			t.Fatalf("expired preparation: status=%s calls=%d err=%v", status, calls, err)
		}
	})

	t.Run("trusted-SNI", func(t *testing.T) {
		server := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
		defer server.Close()
		certificate := server.Certificate()
		host := certificate.DNSNames[0]
		roots := x509.NewCertPool()
		roots.AddCert(certificate)
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		if err := dialPublicTLS(ctx, host, server.Listener.Addr().String(), roots); err != nil {
			t.Fatalf("trusted local TLS with SNI failed: %v", err)
		}
		if err := dialPublicTLS(ctx, "wrong.example", server.Listener.Addr().String(), roots); err == nil {
			t.Fatal("wrong certificate name passed")
		}
		if err := dialPublicTLS(ctx, host, server.Listener.Addr().String(), nil); err == nil {
			t.Fatal("untrusted certificate passed")
		}
	})

	t.Run("enrichment-overflows-envelope", func(t *testing.T) {
		journal := openTestJournal(t)
		delivered := step{OperationID: "large", StepID: "execute", Type: OpActivate}
		if _, _, err := journal.Receive(delivered.OperationID, delivered.StepID, delivered.Type); err != nil {
			t.Fatal(err)
		}
		empty := encodeResult(map[string]string{"containers": ""})
		body, _ := resultBody(delivered.OperationID, delivered.StepID, statusSucceeded, empty)
		original := encodeResult(map[string]string{"containers": strings.Repeat("x", ResultRequestLimit-len(body)-40)})
		body, _ = resultBody(delivered.OperationID, delivered.StepID, statusSucceeded, original)
		if len(body) >= ResultRequestLimit {
			t.Fatal("original fixture already exceeds the envelope")
		}
		pending, err := savePublicTLS(journal, delivered, statusSucceeded, original, &PublicTLSReceipt{Deadline: time.Now().UTC().Add(publicTLSBudget)}, nil)
		if err != nil {
			t.Fatal(err)
		}
		body, _ = resultBody(delivered.OperationID, delivered.StepID, statusSucceeded, pending)
		if len(body) <= ResultRequestLimit {
			t.Fatal("enriched fixture still fits the envelope")
		}
		var first string
		central := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			var fields map[string]string
			json.NewDecoder(r.Body).Decode(&fields)
			if fields["status"] != statusFailed || !strings.Contains(fields["result"], `"truncated":true`) {
				t.Errorf("enrichment did not compact to failed: %v", fields)
			}
			if first == "" {
				first = fields["result"]
			} else if first != fields["result"] {
				t.Error("compact terminal receipt changed on replay")
			}
			json.NewEncoder(w).Encode(ResultResponse{OperationID: delivered.OperationID, StepID: delivered.StepID, Status: statusFailed})
		}))
		defer central.Close()
		cfg := Config{API: central.URL}
		reporter := func(status, result string) (ResultResponse, error) {
			return report(context.Background(), central.Client(), central.URL, delivered, status, result)
		}
		status, result, err := reportCompletedStep(context.Background(), cfg, journal, reporter, delivered, statusSucceeded, pending)
		if err != nil || status != statusFailed {
			t.Fatalf("envelope failure: %s (%v)", status, err)
		}
		var local map[string]json.RawMessage
		json.Unmarshal([]byte(result), &local)
		var originals map[string]json.RawMessage
		json.Unmarshal([]byte(original), &originals)
		if string(local["containers"]) != string(originals["containers"]) {
			t.Fatal("compaction lost complete local activation evidence")
		}
		if _, _, err := reportCompletedStep(context.Background(), cfg, journal, reporter, delivered, status, result); err != nil {
			t.Fatal(err)
		}
	})
}
