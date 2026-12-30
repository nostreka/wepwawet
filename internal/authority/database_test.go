package authority_test

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"math"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nostreka/wepwawet/internal/authority"
)

// Catches: OpenBao rotating an issued login on the same timescale as
// Wepwawet and invalidating the password before delivery begins.
func TestWriteStaticRoleDefersOpenBaoRotation(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/auth/cert/login" {
			io.WriteString(w, `{"auth":{"client_token":"t","lease_duration":3600}}`)
			return
		}
		if r.Method != http.MethodPost || r.URL.Path != "/v1/database/static-roles/ws-proof" {
			t.Errorf("unexpected request: %s %s", r.Method, r.URL.Path)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		var body struct {
			RotationPeriod int64 `json:"rotation_period"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Errorf("decode static role: %v", err)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		if want := math.MaxInt64 / int64(time.Second); body.RotationPeriod != want {
			t.Errorf("OpenBao rotation period = %d seconds, want %d", body.RotationPeriod, want)
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	defer server.Close()
	client := authority.NewCertClient(server.URL, nil, filepath.Join(t.TempDir(), "token.json"))
	client.HTTP = server.Client()
	if err := client.WriteStaticRole(context.Background(), "ws-proof", "wepd-proof", "owner"); err != nil {
		t.Fatal(err)
	}
}

// revokeServer answers the certificate login and then one revocation with the
// supplied status and body.
func revokeServer(t *testing.T, status int, body string) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/auth/cert/login") {
			w.Header().Set("Content-Type", "application/json")
			io.WriteString(w, `{"auth":{"client_token":"t","lease_duration":3600}}`)
			return
		}
		w.WriteHeader(status)
		io.WriteString(w, body)
	}))
}

// Catches: a revocation whose SQL failed being reported as success. OpenBao
// answers HTTP 400 both for a lease it does not hold and for a revocation its
// statements could not complete; treating every 400 as "already revoked" leaves
// a live login on the database with nothing left to withdraw it.
func TestRevokeLeaseDistinguishesUnknownFromFailed(t *testing.T) {
	cases := []struct {
		name         string
		status       int
		body         string
		wantUnknown  bool
		wantRejected bool
		wantErr      bool
	}{
		{name: "revoked", status: http.StatusNoContent},
		{
			name:        "already gone",
			status:      http.StatusBadRequest,
			body:        `{"errors":["invalid lease ID"]}`,
			wantUnknown: true,
		},
		{
			name:        "requested lease was not found",
			status:      http.StatusBadRequest,
			body:        `{"errors":["requested lease was not found"]}`,
			wantUnknown: true,
		},
		{
			name:         "revocation statements failed",
			status:       http.StatusBadRequest,
			body:         `{"errors":["failed to revoke entry: role cannot be dropped because some objects depend on it"]}`,
			wantRejected: true,
		},
		{
			name:         "unrelated object was not found",
			status:       http.StatusBadRequest,
			body:         `{"errors":["revocation failed because a dependent object was not found"]}`,
			wantRejected: true,
		},
		{name: "authority error", status: http.StatusInternalServerError, wantErr: true},
	}
	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			server := revokeServer(t, testCase.status, testCase.body)
			defer server.Close()
			client := authority.NewCertClient(server.URL, nil, filepath.Join(t.TempDir(), "token.json"))
			client.HTTP = server.Client()
			err := client.RevokeLease(context.Background(), "database/creds/w-abc/x")
			if errors.Is(err, authority.ErrLeaseUnknown) != testCase.wantUnknown {
				t.Fatalf("unknown lease classification = %v, err=%v", errors.Is(err, authority.ErrLeaseUnknown), err)
			}
			if errors.Is(err, authority.ErrLeaseRevocationRejected) != testCase.wantRejected {
				t.Fatalf("rejected revocation classification = %v, err=%v", errors.Is(err, authority.ErrLeaseRevocationRejected), err)
			}
			if testCase.wantErr && err == nil {
				t.Fatal("a failed revocation was reported as success")
			}
			if !testCase.wantErr && !testCase.wantUnknown && !testCase.wantRejected && err != nil {
				t.Fatalf("revocation failed: %v", err)
			}
			if err != nil && strings.Contains(err.Error(), "depend on it") {
				t.Fatalf("the error carried the authority's statement text: %v", err)
			}
		})
	}
}

// Catches: an OpenBao lease lost outside the target remaining indistinguishable
// from a transient renewal failure, so the target reuses its dead credential.
func TestRenewLeaseDistinguishesUnknownFromFailed(t *testing.T) {
	cases := []struct {
		name         string
		body         string
		wantUnknown  bool
		wantExpired  bool
		wantRejected bool
	}{
		{name: "invalid lease id", body: `{"errors":["invalid lease ID"]}`, wantUnknown: true},
		{name: "requested lease was not found", body: `{"errors":["requested lease was not found"]}`, wantUnknown: true},
		{name: "expired after failed revoke", body: `{"errors":["lease is expired and has failed previous revocation attempts"]}`, wantExpired: true},
		{name: "unrelated rejection", body: `{"errors":["renewal failed because a dependent object was not found"]}`, wantRejected: true},
	}
	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			server := revokeServer(t, http.StatusBadRequest, testCase.body)
			defer server.Close()
			client := authority.NewCertClient(server.URL, nil, filepath.Join(t.TempDir(), "token.json"))
			client.HTTP = server.Client()
			err := client.RenewLease(context.Background(), "database/creds/w-abc/x")
			if errors.Is(err, authority.ErrLeaseUnknown) != testCase.wantUnknown {
				t.Fatalf("unknown lease classification = %v, err=%v", errors.Is(err, authority.ErrLeaseUnknown), err)
			}
			if errors.Is(err, authority.ErrLeaseExpired) != testCase.wantExpired {
				t.Fatalf("expired lease classification = %v, err=%v", errors.Is(err, authority.ErrLeaseExpired), err)
			}
			if errors.Is(err, authority.ErrLeaseRenewalRejected) != testCase.wantRejected {
				t.Fatalf("rejected renewal classification = %v, err=%v", errors.Is(err, authority.ErrLeaseRenewalRejected), err)
			}
			if err == nil {
				t.Fatal("rejected renewal returned success")
			}
		})
	}
}

func TestPurgeDeleteDistinguishesMissingFromForbidden(t *testing.T) {
	for _, status := range []int{http.StatusNotFound, http.StatusForbidden} {
		server := revokeServer(t, status, "")
		defer server.Close()
		client := authority.NewCertClient(server.URL, nil, filepath.Join(t.TempDir(), "token.json"))
		client.HTTP = server.Client()
		for _, remove := range []func(context.Context, string) error{client.DeleteConnection, client.DeleteRole, client.DeleteStaticRole} {
			err := remove(t.Context(), "example")
			if status == http.StatusNotFound && err != nil || status == http.StatusForbidden && !authority.IsForbidden(err) {
				t.Fatalf("DELETE HTTP %d: %v", status, err)
			}
		}
	}
}

// A standby can report an older rotation even before we rotate. Discover the
// leader through the shared name, then read the baseline on that node only.
func TestRotateStaticRoleUsesActiveNode(t *testing.T) {
	for _, scenario := range []string{"active", "standby", "leadership changed", "missing timestamp", "redirect"} {
		t.Run(scenario, func(t *testing.T) {
			var checks, rotations atomic.Int32
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.TLS.ServerName != "example.com" {
					t.Error("lost configured TLS name")
				}
				switch r.URL.Path {
				case "/v1/auth/cert/login":
					io.WriteString(w, `{"auth":{"client_token":"t","lease_duration":3600}}`)
				case "/v1/sys/leader":
					if r.Header.Get("X-Vault-Token") != "" {
						t.Error("unnecessary token on discovery")
					}
					switch n := checks.Add(1); {
					case n == 1, scenario == "standby":
						io.WriteString(w, `{"leader_cluster_address":"https://127.0.0.1:8201"}`)
					case n == 3 && scenario == "leadership changed":
						io.WriteString(w, `{"is_self":true,"active_time":"2026-03-01T00:00:00Z"}`)
					default:
						io.WriteString(w, `{"is_self":true,"active_time":"2026-01-01T00:00:00Z"}`)
					}
				case "/v1/database/static-roles/test":
					if checks.Load() != 2 || r.Method != http.MethodGet || r.Header.Get("X-Vault-Token") != "t" {
						t.Error("unverified baseline request")
					}
					switch scenario {
					case "missing timestamp":
						io.WriteString(w, `{"data":{}}`)
					case "redirect":
						http.Redirect(w, r, "/v1/unexpected", http.StatusTemporaryRedirect)
					default:
						io.WriteString(w, `{"data":{"last_vault_rotation":"2026-02-01T00:00:00Z"}}`)
					}
				case "/v1/database/rotate-role/test":
					if checks.Load() != 3 || r.Method != http.MethodPost || r.Header.Get("X-Vault-Token") != "t" {
						t.Error("unexpected rotation request")
					}
					rotations.Add(1)
					w.WriteHeader(http.StatusNoContent)
				default:
					t.Error("unexpected path")
					w.WriteHeader(http.StatusBadRequest)
				}
			}))
			defer server.Close()
			client := authority.NewCertClient(strings.Replace(server.URL, "127.0.0.1", "example.com", 1), nil, filepath.Join(t.TempDir(), "token.json"))
			client.HTTP = server.Client()
			// Only the discovery and login endpoint are available through this dialer.
			var dials atomic.Int32
			client.HTTP.Transport.(*http.Transport).DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
				if dials.Add(1) > 1 {
					t.Error("did not pin API calls to leader")
				}
				return (&net.Dialer{}).DialContext(ctx, network, server.Listener.Addr().String())
			}
			got, err := client.RotateStaticRole(t.Context(), "test")
			if scenario == "active" {
				if err != nil || rotations.Load() != 1 || got.Format(time.RFC3339) != "2026-02-01T00:00:00Z" {
					t.Fatalf("baseline %v, rotations %d, err %v", got, rotations.Load(), err)
				}
			} else if err == nil || !got.IsZero() || rotations.Load() != 0 {
				t.Fatal("rotation allowed without a confirmed baseline")
			}
		})
	}
}
