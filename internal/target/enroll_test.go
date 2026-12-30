package target

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"
	"time"
)

// Catches: fresh enrollment changing its pending key on retry, writing a
// leaf-only identity, or reintroducing intermediate trust, any of which keeps
// the first mTLS connection from resuming under root-only server trust.
func TestExchangeWritesBundledIdentityAndRootOnlyTrust(t *testing.T) {
	files := StateFiles(t.TempDir())
	csr, keyPEM, err := EnrollmentCSR(files, "alder")
	if err != nil {
		t.Fatal(err)
	}
	retryCSR, retryKey, err := EnrollmentCSR(files, "alder")
	if err != nil {
		t.Fatal(err)
	}
	if retryCSR != csr || retryKey != keyPEM {
		t.Fatal("enrollment retry replaced the pending target key or CSR")
	}
	if _, err := os.Stat(files.Key); !os.IsNotExist(err) {
		t.Fatal("CSR generation changed the live private key")
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			CSR string `json:"csr"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			t.Error(err)
			return
		}
		cert, chain := signClientChain(t, req.CSR, "alder", time.Now().Add(30*24*time.Hour))
		chain = append([]string{chain[0]}, chain...)
		json.NewEncoder(w).Encode(EnrollResponse{Certificate: cert, CAChain: chain, Serial: "9"})
	}))
	defer server.Close()
	if _, err := Exchange(server.URL, "token", csr, keyPEM, "", "", files); err != nil {
		t.Fatal(err)
	}
	pair, err := tls.LoadX509KeyPair(files.Cert, files.Key)
	if err != nil {
		t.Fatal(err)
	}
	if len(pair.Certificate) != 2 {
		t.Fatalf("identity certificate count=%d want 2", len(pair.Certificate))
	}
	caPEM, err := os.ReadFile(files.CA)
	if err != nil {
		t.Fatal(err)
	}
	if pemCount(caPEM) != 1 {
		t.Fatalf("trust certificate count=%d want 1", pemCount(caPEM))
	}
	issuer, err := x509.ParseCertificate(pair.Certificate[1])
	if err != nil {
		t.Fatal(err)
	}
	if issuer.Subject.String() == issuer.Issuer.String() {
		t.Fatal("identity bundle contains the self-signed root instead of the intermediate")
	}
	block, rest := pem.Decode(caPEM)
	if block == nil || len(rest) != 0 {
		t.Fatal("trust file is not exactly one PEM certificate")
	}
	root, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	if err := root.CheckSignatureFrom(root); err != nil {
		t.Fatal("trust file does not contain the self-signed root")
	}
}
