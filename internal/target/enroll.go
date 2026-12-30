package target

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"time"

	"github.com/nostreka/wepwawet/internal/certfile"
	"github.com/nostreka/wepwawet/internal/identity"
)

// Files names the target-local identity material. The private key is written
// only through pair-safe replacement after enrollment succeeds.
type Files struct {
	Dir  string
	Key  string
	Cert string
	CA   string
}

// StateFiles returns the identity paths under stateDir.
func StateFiles(stateDir string) Files {
	return Files{
		Dir:  stateDir,
		Key:  filepath.Join(stateDir, "tls.key"),
		Cert: filepath.Join(stateDir, "tls.crt"),
		CA:   filepath.Join(stateDir, "ca.pem"),
	}
}

// GenerateCSR creates a P-256 key and CSR without changing the live identity.
func GenerateCSR(files Files, targetID string) (csrPEM, keyPEM string, err error) {
	return generateCSR(files, targetID, identity.URL(targetID))
}

// EnrollmentCSR returns the same pending key and CSR until enrollment
// succeeds. The live key is still replaced only by Exchange; preserving the
// pending pair lets a recovered platform apply read back the same issued
// certificate instead of minting a second credential.
func EnrollmentCSR(files Files, targetID string) (csrPEM, keyPEM string, err error) {
	csrFile := filepath.Join(files.Dir, ".enroll.csr")
	keyFile := filepath.Join(files.Dir, ".enroll.key")
	if csrRaw, csrErr := os.ReadFile(csrFile); csrErr == nil {
		if keyRaw, keyErr := os.ReadFile(keyFile); keyErr == nil && pendingCSRMatches(csrRaw, keyRaw, targetID) {
			return string(csrRaw), string(keyRaw), nil
		}
	}
	_ = os.Remove(csrFile)
	_ = os.Remove(keyFile)
	csrPEM, keyPEM, err = GenerateCSR(files, targetID)
	if err != nil {
		return "", "", err
	}
	if err := os.WriteFile(keyFile+".new", []byte(keyPEM), 0o600); err != nil {
		return "", "", err
	}
	defer os.Remove(keyFile + ".new")
	if err := os.WriteFile(csrFile+".new", []byte(csrPEM), 0o600); err != nil {
		return "", "", err
	}
	defer os.Remove(csrFile + ".new")
	if err := os.Rename(keyFile+".new", keyFile); err != nil {
		return "", "", err
	}
	if err := os.Rename(csrFile+".new", csrFile); err != nil {
		return "", "", err
	}
	return csrPEM, keyPEM, nil
}

// ClearEnrollmentCSR removes only the pending enrollment pair after the live
// identity has been installed.
func ClearEnrollmentCSR(files Files) {
	_ = os.Remove(filepath.Join(files.Dir, ".enroll.csr"))
	_ = os.Remove(filepath.Join(files.Dir, ".enroll.key"))
}

func pendingCSRMatches(csrPEM, keyPEM []byte, targetID string) bool {
	csrBlock, _ := pem.Decode(csrPEM)
	keyBlock, _ := pem.Decode(keyPEM)
	if csrBlock == nil || keyBlock == nil {
		return false
	}
	csr, err := x509.ParseCertificateRequest(csrBlock.Bytes)
	if err != nil || csr.CheckSignature() != nil || len(csr.URIs) != 1 || csr.URIs[0].String() != identity.URL(targetID).String() {
		return false
	}
	key, err := x509.ParseECPrivateKey(keyBlock.Bytes)
	if err != nil {
		return false
	}
	want, err := x509.MarshalPKIXPublicKey(csr.PublicKey)
	if err != nil {
		return false
	}
	got, err := x509.MarshalPKIXPublicKey(crypto.PublicKey(&key.PublicKey))
	return err == nil && bytes.Equal(want, got)
}

// GenerateExecutorCSR is GenerateCSR for a separately enrolled executor: the
// same locally generated key, one path deeper in the target URI namespace.
func GenerateExecutorCSR(files Files, targetID, executorID string) (csrPEM, keyPEM string, err error) {
	return generateCSR(files, executorID+"@"+targetID, identity.ExecutorURL(targetID, executorID))
}

func generateCSR(files Files, commonName string, uri *url.URL) (csrPEM, keyPEM string, err error) {
	if err := os.MkdirAll(files.Dir, 0o700); err != nil {
		return "", "", err
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return "", "", err
	}
	der, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return "", "", err
	}
	csrDER, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject: pkix.Name{CommonName: commonName},
		URIs:    []*url.URL{uri},
	}, key)
	if err != nil {
		return "", "", err
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csrDER})),
		string(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der})), nil
}

// EnrollResponse is the value-free view of a successful enrollment.
type EnrollResponse struct {
	Target      string   `json:"target"`
	Executor    string   `json:"executor,omitempty"`
	Certificate string   `json:"certificate"`
	CAChain     []string `json:"ca_chain"`
	Serial      string   `json:"serial"`
	NotAfter    string   `json:"not_after"`
}

// Exchange posts the token and CSR to the machine API and writes the cert files.
func Exchange(apiURL, tokenValue, csr, keyPEM, caFile, serverName string, files Files) (EnrollResponse, error) {
	body, err := json.Marshal(map[string]string{"token": tokenValue, "csr": csr})
	if err != nil {
		return EnrollResponse{}, err
	}
	tlsConfig := &tls.Config{MinVersion: tls.VersionTLS13, ServerName: serverName}
	if caFile != "" {
		pemBytes, err := os.ReadFile(caFile)
		if err != nil {
			return EnrollResponse{}, err
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pemBytes) {
			return EnrollResponse{}, fmt.Errorf("enroll: %s contained no certificates", caFile)
		}
		tlsConfig.RootCAs = pool
	}
	client := &http.Client{Timeout: 30 * time.Second, Transport: &http.Transport{TLSClientConfig: tlsConfig}}
	response, err := client.Post(apiURL+"/api/v1/enroll", "application/json", bytes.NewReader(body))
	if err != nil {
		return EnrollResponse{}, err
	}
	defer response.Body.Close()
	if response.StatusCode >= 300 {
		return EnrollResponse{}, fmt.Errorf("enroll: HTTP %d", response.StatusCode)
	}
	var out EnrollResponse
	if err := json.NewDecoder(response.Body).Decode(&out); err != nil {
		return EnrollResponse{}, err
	}
	certPEM := certfile.BundlePEM(out.Certificate, out.CAChain)
	rootPEM, err := certfile.RootPEM(out.CAChain)
	if err != nil {
		return EnrollResponse{}, err
	}
	pair, err := tls.X509KeyPair([]byte(certPEM), []byte(keyPEM))
	if err != nil {
		return EnrollResponse{}, fmt.Errorf("enroll: issued identity does not match its private key: %w", err)
	}
	if len(pair.Certificate) != 2 {
		return EnrollResponse{}, fmt.Errorf("enroll: issued identity has %d certificates, want leaf plus one intermediate", len(pair.Certificate))
	}
	caNew := files.CA + ".new"
	_ = os.Remove(caNew)
	if err := os.WriteFile(caNew, []byte(rootPEM), 0o644); err != nil {
		return EnrollResponse{}, err
	}
	defer os.Remove(caNew)
	if err := certfile.AtomicReplace(files.Cert, files.Key, certPEM, keyPEM); err != nil {
		return EnrollResponse{}, err
	}
	if err := os.Rename(caNew, files.CA); err != nil {
		return EnrollResponse{}, err
	}
	return out, nil
}
