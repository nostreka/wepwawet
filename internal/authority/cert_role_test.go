package authority_test

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/nostreka/wepwawet/internal/authority"
)

const testIssuingCA = "-----BEGIN CERTIFICATE-----\nMIIBtest\n-----END CERTIFICATE-----\n"

// Catches: PutCertAuthRole omitting the required PEM CA (OpenBao 2.6 cert
// role write then returns HTTP 400) or posting the CA in an error string.
func TestPutCertAuthRoleRequiresCertificate(t *testing.T) {
	posts := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/auth/approle/login" {
			io.WriteString(w, `{"auth":{"client_token":"t","lease_duration":600}}`)
			return
		}
		if strings.HasPrefix(r.URL.Path, "/v1/auth/cert/certs/") {
			posts++
			http.Error(w, `{"errors":["failed to parse certificate"]}`, http.StatusBadRequest)
			return
		}
		http.NotFound(w, r)
	}))
	t.Cleanup(server.Close)

	client := authority.New(server.URL, "role", "secret")
	client.HTTP = server.Client()
	err := client.PutCertAuthRole(context.Background(), "wepwawet-target-alder",
		"spiffe://wepwawet.example.net/target/alder", []string{"wepwawet-target-alder"}, "")
	if err == nil {
		t.Fatal("empty certificate was accepted")
	}
	if posts != 0 {
		t.Fatalf("empty certificate reached OpenBao %d times", posts)
	}
	if strings.Contains(err.Error(), "BEGIN CERTIFICATE") || strings.Contains(err.Error(), testIssuingCA) {
		t.Fatalf("error carried certificate material: %v", err)
	}
}

// Catches: a successful write dropping the issuing CA, the exact SPIFFE URI,
// or the per-target policy name.
func TestPutCertAuthRolePostsTrustAndIdentity(t *testing.T) {
	var got map[string]any
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/v1/auth/approle/login":
			io.WriteString(w, `{"auth":{"client_token":"t","lease_duration":600}}`)
		case r.URL.Path == "/v1/pki_int/ca/pem":
			io.WriteString(w, testIssuingCA)
		case r.URL.Path == "/v1/auth/cert/certs/wepwawet-target-alder" && r.Method == http.MethodPost:
			if err := json.NewDecoder(r.Body).Decode(&got); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			if _, ok := got["certificate"].(string); !ok {
				http.Error(w, `{"errors":["failed to parse certificate"]}`, http.StatusBadRequest)
				return
			}
			w.WriteHeader(http.StatusNoContent)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(server.Close)

	client := authority.New(server.URL, "role", "secret")
	client.HTTP = server.Client()
	ca, err := client.IssuingCAPEM(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if err := client.PutCertAuthRole(context.Background(), "wepwawet-target-alder",
		"spiffe://wepwawet.example.net/target/alder", []string{"wepwawet-target-alder"}, ca); err != nil {
		t.Fatal(err)
	}
	if got["certificate"] != testIssuingCA {
		t.Fatalf("certificate = %v", got["certificate"] != nil)
	}
	if got["allowed_uri_sans"] != "spiffe://wepwawet.example.net/target/alder" {
		t.Fatalf("allowed_uri_sans = %v", got["allowed_uri_sans"])
	}
	policies, _ := got["token_policies"].([]any)
	if len(policies) != 1 || policies[0] != "wepwawet-target-alder" {
		t.Fatalf("token_policies = %v", got["token_policies"])
	}
	if got["token_period"] != "1h" {
		t.Fatalf("token_period = %v", got["token_period"])
	}
	if got["token_type"] != "service" {
		t.Fatalf("token_type = %v", got["token_type"])
	}
}
