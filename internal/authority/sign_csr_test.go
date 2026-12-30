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

// catches: target certs issued with an empty CN make OpenBao cert login
// return HTTP 500 "missing name in alias"
func TestSignCSRPostsCommonNameFromURI(t *testing.T) {
	var got map[string]any
	var path string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/auth/approle/login" {
			io.WriteString(w, `{"auth":{"client_token":"t","lease_duration":600}}`)
			return
		}
		if r.Method == http.MethodPost && strings.HasPrefix(r.URL.Path, "/v1/pki_int/sign/") {
			path = r.URL.Path
			if err := json.NewDecoder(r.Body).Decode(&got); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			io.WriteString(w, `{"data":{"certificate":"CERT","ca_chain":["CA"],"serial_number":"1","expiration":1}}`)
			return
		}
		http.NotFound(w, r)
	}))
	t.Cleanup(server.Close)

	client := authority.New(server.URL, "role", "secret")
	client.HTTP = server.Client()
	signed, err := client.SignCSR(context.Background(), "CSR", "spiffe://wepwawet.example.net/target/alder", "720h")
	if err != nil {
		t.Fatal(err)
	}
	if signed.Serial != "1" {
		t.Fatalf("serial = %q", signed.Serial)
	}
	if path != "/v1/pki_int/sign/wepwawet-target" {
		t.Fatalf("path = %q", path)
	}
	if got["common_name"] != "alder" {
		t.Fatalf("common_name = %v", got["common_name"])
	}
	if got["uri_sans"] != "spiffe://wepwawet.example.net/target/alder" {
		t.Fatalf("uri_sans = %v", got["uri_sans"])
	}
}

func TestSignCSRRefusesInvalidURI(t *testing.T) {
	posts := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.Path, "pki_int/sign") {
			posts++
		}
		http.NotFound(w, r)
	}))
	t.Cleanup(server.Close)

	client := authority.New(server.URL, "role", "secret")
	client.HTTP = server.Client()
	_, err := client.SignCSR(context.Background(), "CSR", "spiffe://other.dev/target/alder", "720h")
	if err == nil {
		t.Fatal("invalid URI was signed")
	}
	if posts != 0 {
		t.Fatalf("invalid URI reached OpenBao %d times", posts)
	}
}

// Catches: Wepwawet widening agent SSH certificates to agent/X11 forwarding
// or asking a different OpenBao mount, role, principal, or lifetime to sign.
func TestSignSSHUserKeyUsesClosedRoleAndPermissions(t *testing.T) {
	var got map[string]any
	var path string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/auth/approle/login" {
			io.WriteString(w, `{"auth":{"client_token":"t","lease_duration":600}}`)
			return
		}
		path = r.URL.Path
		if err := json.NewDecoder(r.Body).Decode(&got); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		io.WriteString(w, `{"data":{"signed_key":"ssh-ed25519-cert-v01@openssh.com body","serial_number":"1"}}`)
	}))
	t.Cleanup(server.Close)
	client := authority.New(server.URL, "role", "secret")
	client.HTTP = server.Client()
	if _, err := client.SignSSHUserKey(t.Context(), "ssh-ed25519 public", "operator@hickory", "ssh-infra-admin", "", "24h"); err != nil {
		t.Fatal(err)
	}
	if path != "/v1/ssh-agent-signer/sign/nostreka-infra-admin" ||
		got["valid_principals"] != "nostreka-infra-admin" || got["key_id"] != "operator@hickory" ||
		got["ttl"] != "24h" {
		t.Fatalf("path=%q request=%v", path, got)
	}
	extensions, ok := got["extensions"].(map[string]any)
	if !ok || len(extensions) != 2 || extensions["permit-pty"] != "" ||
		extensions["permit-port-forwarding"] != "" {
		t.Fatalf("extensions=%v", got["extensions"])
	}
	if _, err := client.SignSSHUserKey(t.Context(), "ssh-ed25519 public", "jdoe@elder", "ssh-computer-use", "jamie", "24h"); err != nil {
		t.Fatal(err)
	}
	if path != "/v1/ssh-agent-signer/sign/nostreka-computer-use-jamie" ||
		got["valid_principals"] != "nostreka-computer-use-jamie" || got["key_id"] != "jdoe@elder" ||
		got["ttl"] != "24h" {
		t.Fatalf("path=%q request=%v", path, got)
	}
	extensions, ok = got["extensions"].(map[string]any)
	if !ok || len(extensions) != 0 {
		t.Fatalf("computer-use extensions=%v", got["extensions"])
	}
	if _, err := client.SignSSHUserKey(t.Context(), "ssh-ed25519 public", "lee@hickory-b", "ssh-personal", "lee", "24h"); err != nil {
		t.Fatal(err)
	}
	if path != "/v1/ssh-agent-signer/sign/nostreka-personal-lee" ||
		got["valid_principals"] != "nostreka-personal.lee.lee@hickory-b" || got["ttl"] != "24h" {
		t.Fatalf("path=%q request=%v", path, got)
	}
	extensions, ok = got["extensions"].(map[string]any)
	if !ok || len(extensions) != 1 || extensions["permit-pty"] != "" {
		t.Fatalf("personal extensions=%v", got["extensions"])
	}
	path = ""
	for _, owner := range []string{"", "../nostreka-infra-admin", "lee,erin"} {
		if _, err := client.SignSSHUserKey(t.Context(), "ssh-ed25519 public", "lee@hickory-b", "ssh-personal", owner, "24h"); err == nil || path != "" {
			t.Fatalf("owner %q reached the authority: path=%q err=%v", owner, path, err)
		}
	}
}

// Catches: Wepwawet asking a permissive SSH role for a user certificate,
// wildcard principal, non-Ed25519 host, or longer-than-designed lifetime.
func TestSignSSHHostKeyUsesClosedRoleAndExactPrincipal(t *testing.T) {
	var got map[string]any
	var path string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/auth/approle/login" {
			io.WriteString(w, `{"auth":{"client_token":"t","lease_duration":600}}`)
			return
		}
		path = r.URL.Path
		if err := json.NewDecoder(r.Body).Decode(&got); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		io.WriteString(w, `{"data":{"signed_key":"ssh-ed25519-cert-v01@openssh.com body","serial_number":"2"}}`)
	}))
	t.Cleanup(server.Close)
	client := authority.New(server.URL, "role", "secret")
	client.HTTP = server.Client()
	if _, err := client.SignSSHHostKey(t.Context(), "ssh-ed25519 public", "birch.example.net", "168h"); err != nil {
		t.Fatal(err)
	}
	if path != "/v1/ssh-wepwawet-host-signer/sign/wepwawet-disposable-hosts" ||
		got["cert_type"] != "host" || got["valid_principals"] != "birch.example.net" ||
		got["key_id"] != "birch.example.net" || got["ttl"] != "168h" {
		t.Fatalf("path=%q request=%v", path, got)
	}
	if extensions, exists := got["extensions"]; exists && extensions != nil {
		t.Fatalf("host certificate requested extensions=%v", extensions)
	}
}

// Catches: a service-grant request sending the grant id as a Common Name,
// which the DNS-constrained server role correctly rejects before signing.
func TestSignGrantServerUsesOnlyConstrainedSANs(t *testing.T) {
	var got map[string]any
	var path string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/auth/approle/login" {
			io.WriteString(w, `{"auth":{"client_token":"t","lease_duration":600}}`)
			return
		}
		path = r.URL.Path
		if err := json.NewDecoder(r.Body).Decode(&got); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		io.WriteString(w, `{"data":{"certificate":"CERT","ca_chain":["CA"],"serial_number":"1","expiration":1}}`)
	}))
	t.Cleanup(server.Close)

	const grantID = "sg-0123456789abcdef0123456789abcdef"
	client := authority.New(server.URL, "role", "secret")
	client.HTTP = server.Client()
	if _, err := client.SignGrantServerCSR(context.Background(), "CSR", grantID,
		authority.GrantServerName(grantID), "720h"); err != nil {
		t.Fatal(err)
	}
	if path != "/v1/pki_int/sign/wepwawet-grant-server" {
		t.Fatalf("path = %q", path)
	}
	if _, present := got["common_name"]; present {
		t.Fatalf("grant signing sent an unconstrained common_name: %v", got["common_name"])
	}
	if got["uri_sans"] != authority.GrantURI(grantID, "server") {
		t.Fatalf("uri_sans = %v", got["uri_sans"])
	}
	if got["alt_names"] != authority.GrantServerName(grantID) {
		t.Fatalf("alt_names = %v", got["alt_names"])
	}
}
