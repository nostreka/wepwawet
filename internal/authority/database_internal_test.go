package authority

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// Catches: replacing the target's certificate-auth token at every login TTL,
// which strands its dynamic database leases under the expiring parent token.
func TestCertClientRenewsParentToken(t *testing.T) {
	logins, renewals := 0, 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/auth/cert/login":
			logins++
			json.NewEncoder(w).Encode(map[string]any{"auth": map[string]any{
				"client_token": "parent-token", "lease_duration": 3600,
			}})
		case "/v1/auth/token/renew-self":
			if r.Header.Get("X-Vault-Token") != "parent-token" {
				t.Fatal("renew-self did not use the current parent token")
			}
			renewals++
			json.NewEncoder(w).Encode(map[string]any{"auth": map[string]any{
				"client_token": "parent-token", "lease_duration": 3600,
			}})
		case "/v1/sys/leases/renew/database/creds/test/lease":
			w.WriteHeader(http.StatusNoContent)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(server.Close)

	client := NewCertClient(server.URL, nil, filepath.Join(t.TempDir(), "token.json"))
	client.HTTP = server.Client()
	if err := client.RenewLease(context.Background(), "database/creds/test/lease"); err != nil {
		t.Fatal(err)
	}
	client.renewAt = time.Now().Add(-time.Minute)
	if err := client.RenewParent(context.Background()); err != nil {
		t.Fatal(err)
	}
	if logins != 1 || renewals != 1 {
		t.Fatal("target work needed to renew the lease parent")
	}
	if err := client.RenewLease(context.Background(), "database/creds/test/lease"); err != nil {
		t.Fatal(err)
	}
	if logins != 1 || renewals != 1 {
		t.Fatalf("certificate-auth sessions: logins=%d renewals=%d", logins, renewals)
	}
}

// Catches: a restarted target logging in again and stranding database leases
// under the previous process token, including when startup renewal hits an outage.
func TestCertClientRetainsLeaseParentAcrossRestart(t *testing.T) {
	logins, renewals := 0, 0
	outage, expired := false, false
	leaseParent := ""
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/auth/cert/login":
			logins++
			json.NewEncoder(w).Encode(map[string]any{"auth": map[string]any{"client_token": fmt.Sprintf("parent-%d", logins), "lease_duration": 3600}})
		case "/v1/auth/token/renew-self":
			if expired {
				w.WriteHeader(http.StatusForbidden)
				return
			}
			if outage {
				w.WriteHeader(http.StatusServiceUnavailable)
				return
			}
			renewals++
			json.NewEncoder(w).Encode(map[string]any{"auth": map[string]any{"client_token": r.Header.Get("X-Vault-Token"), "lease_duration": 3600}})
		case "/v1/database/creds/test":
			leaseParent = r.Header.Get("X-Vault-Token")
			json.NewEncoder(w).Encode(map[string]any{"lease_id": "database/creds/test/lease", "lease_duration": 3600, "data": map[string]string{"username": "test", "password": "synthetic"}})
		case "/v1/sys/leases/renew/database/creds/test/lease":
			if r.Header.Get("X-Vault-Token") != leaseParent {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			w.WriteHeader(http.StatusNoContent)
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()
	path := filepath.Join(t.TempDir(), "authority", "token.json")
	client := NewCertClient(server.URL, nil, path)
	client.HTTP = server.Client()
	creds, err := client.ReadCreds(context.Background(), "test")
	if err != nil {
		t.Fatal(err)
	}
	restarted := NewCertClient(server.URL, nil, path)
	restarted.HTTP = server.Client()
	outage = true
	if err := restarted.RenewLease(context.Background(), creds.LeaseID); err == nil {
		t.Error("startup outage was ignored")
	}
	if logins != 1 {
		t.Errorf("restart logged in again during an outage: %d logins", logins)
	}
	outage = false
	if err := restarted.RenewLease(context.Background(), creds.LeaseID); err != nil {
		t.Error(err)
	}
	if logins != 1 || renewals != 1 {
		t.Errorf("restart logins=%d renewals=%d", logins, renewals)
	}
	// A target offline longer than the token period must recover with a new
	// durable session once the authority actually rejects the old token.
	expired = true
	restarted = NewCertClient(server.URL, nil, path)
	restarted.HTTP = server.Client()
	if _, err := restarted.ReadCreds(context.Background(), "test"); err != nil {
		t.Fatal(err)
	}
	if logins != 2 {
		t.Fatalf("expired token did not trigger one replacement login: %d", logins)
	}
	expired = false
	restarted = NewCertClient(server.URL, nil, path)
	restarted.HTTP = server.Client()
	if err := restarted.RenewLease(context.Background(), creds.LeaseID); err != nil {
		t.Fatal(err)
	}
	if logins != 2 || renewals != 2 {
		t.Fatalf("replacement session was not restored: logins=%d renewals=%d", logins, renewals)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0600 {
		t.Fatalf("token mode=%o", info.Mode().Perm())
	}
}

// Catches: a failed token-file write allowing the next request to issue database
// credentials beneath a cached but unpersisted token, stranding them on restart.
func TestCertClientRequiresDurableParentBeforeIssuingCredentials(t *testing.T) {
	path := filepath.Join(t.TempDir(), "token.json")
	logins, issued := 0, 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/auth/cert/login":
			logins++
			// Obstruct the atomic rename after the initial cache lookup.
			if err := os.Mkdir(path, 0700); err != nil {
				t.Error(err)
			}
			json.NewEncoder(w).Encode(map[string]any{"auth": map[string]any{"client_token": "parent", "lease_duration": 3600}})
		case "/v1/database/creds/test":
			issued++
			json.NewEncoder(w).Encode(map[string]any{"lease_id": "test", "lease_duration": 3600, "data": map[string]string{"username": "test", "password": "synthetic"}})
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()
	client := NewCertClient(server.URL, nil, path)
	client.HTTP = server.Client()
	for attempt := 0; attempt < 2; attempt++ {
		if _, err := client.ReadCreds(context.Background(), "test"); err == nil {
			t.Error("issued credentials without persisting the parent token")
		}
	}
	if logins != 1 || issued != 0 {
		t.Fatalf("write failure: logins=%d issued=%d", logins, issued)
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if _, err := client.ReadCreds(context.Background(), "test"); err != nil {
		t.Fatal(err)
	}
	if logins != 1 || issued != 1 {
		t.Fatalf("write recovery: logins=%d issued=%d", logins, issued)
	}
	if _, err := os.Stat(path); err != nil {
		t.Fatal(err)
	}
}
