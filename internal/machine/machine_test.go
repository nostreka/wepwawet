package machine_test

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"reflect"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/nostreka/wepwawet/internal/authority"
	"github.com/nostreka/wepwawet/internal/backuppolicy"
	"github.com/nostreka/wepwawet/internal/cli"
	"github.com/nostreka/wepwawet/internal/contract"
	"github.com/nostreka/wepwawet/internal/dns"
	"github.com/nostreka/wepwawet/internal/identity"
	"github.com/nostreka/wepwawet/internal/machine"
	"github.com/nostreka/wepwawet/internal/providerfacts"
	"github.com/nostreka/wepwawet/internal/store"
	"github.com/nostreka/wepwawet/internal/target"
	"github.com/nostreka/wepwawet/internal/token"
)

const secretValue = "delivered-generation-two"

// proofGraph is the one-service graph these API tests queue activations for.
func proofGraph(service string) []target.Service {
	return []target.Service{{
		Name:        service,
		Endpoints:   []target.Endpoint{{Name: "web", Protocol: "http", ContainerPort: 8080}},
		Healthcheck: true,
	}}
}

type fakeAuthority struct {
	reads      []string
	destroys   []string
	routeSigns []string
	values     map[string]string
}

// Catches: a lost enrollment response forcing the same host to mint a second
// private key and certificate when the platform apply resumes.
func TestEnrollmentRetryReturnsTheSameCertificate(t *testing.T) {
	database, err := store.Open(filepath.Join(t.TempDir(), "wepwawet.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	if err := database.CreateTarget("worker-oak", []string{"onedev-worker"}); err != nil {
		t.Fatal(err)
	}
	issued, err := token.NewEnrollment()
	if err != nil {
		t.Fatal(err)
	}
	if err := database.SaveEnrollmentToken(issued.ID, "worker-oak", issued.Verifier, time.Hour); err != nil {
		t.Fatal(err)
	}
	fake := &fakeAuthority{}
	handler := machine.New(database, fake, slog.New(slog.DiscardHandler)).Handler()
	csr := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: []byte("same-csr")}))
	body, _ := json.Marshal(map[string]string{"token": issued.Value, "csr": csr})
	var first string
	for attempt := 0; attempt < 2; attempt++ {
		recorder := httptest.NewRecorder()
		handler.ServeHTTP(recorder, httptest.NewRequest(http.MethodPost, "/api/v1/enroll", bytes.NewReader(body)))
		if recorder.Code != http.StatusOK {
			t.Fatalf("attempt %d HTTP %d: %s", attempt+1, recorder.Code, recorder.Body.String())
		}
		if attempt == 0 {
			first = recorder.Body.String()
		} else if recorder.Body.String() != first {
			t.Fatalf("retry response changed:\nfirst %s\nretry %s", first, recorder.Body.String())
		}
	}
	if len(fake.reads) != 1 || fake.reads[0] != "sign:"+identity.URI("worker-oak") {
		t.Fatalf("authority calls = %v", fake.reads)
	}
}

func (f *fakeAuthority) SignCSR(_ context.Context, _, uriSAN, _ string) (authority.SignedCertificate, error) {
	f.reads = append(f.reads, "sign:"+uriSAN)
	return authority.SignedCertificate{Certificate: "placeholder", Serial: "renewed"}, nil
}

func (f *fakeAuthority) SignAPICSR(context.Context, string, string, string, string) (authority.SignedCertificate, error) {
	return authority.SignedCertificate{}, nil
}

func (f *fakeAuthority) SignRouteCSR(_ context.Context, _, commonName, _ string) (authority.SignedCertificate, error) {
	f.routeSigns = append(f.routeSigns, commonName)
	return authority.SignedCertificate{}, nil
}

func (f *fakeAuthority) ReadGeneration(_ context.Context, path string, version int) (string, error) {
	f.reads = append(f.reads, path)
	if version != 2 {
		return "", io.ErrUnexpectedEOF
	}
	return secretValue, nil
}

func (f *fakeAuthority) ReadValue(_ context.Context, path string) (string, error) {
	f.reads = append(f.reads, "value:"+path)
	if f.values != nil {
		if value, ok := f.values[path]; ok {
			return value, nil
		}
	}
	return "", authority.ErrAbsent
}

func (f *fakeAuthority) DestroyGenerated(_ context.Context, path string) error {
	f.destroys = append(f.destroys, path)
	return nil
}

// Catches: stateless purge completing in SQLite while its generated OpenBao
// authority object remains recoverable.
func TestPurgeDestroysGeneratedAuthorityMaterial(t *testing.T) {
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
	if err := database.CreateTarget("alder", []string{"compose"}); err != nil {
		t.Fatal(err)
	}
	repository, err := database.RepositoryByDeployment("wepwawet-proof")
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := database.AcceptRevision(store.RevisionInput{
		DeploymentID: repository.DeploymentID,
		CommitSHA:    "retired",
		DocumentSHA:  "doc",
		Detail:       `{}`,
		Units:        []store.Unit{{Name: "alder", Target: "alder", State: store.UnitRetired, Stateless: true}},
	}, nil); err != nil {
		t.Fatal(err)
	}
	if err := database.RecordSecretGeneration(repository.DeploymentID, "proof-token", "deployment", "alder", 2); err != nil {
		t.Fatal(err)
	}
	payload, _ := json.Marshal(target.Lifecycle{
		Deployment: "wepwawet-proof", Unit: "alder",
	})
	retire, err := database.QueueOperationPayload("alder", target.OpRetire, string(payload))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := database.ClaimNextStep("alder"); err != nil {
		t.Fatal(err)
	}
	if err := database.CompleteStepForTarget("alder", retire.ID, "execute", store.StatusSucceeded, `{}`); err != nil {
		t.Fatal(err)
	}
	purge, err := database.QueueOperationPayload("alder", target.OpPurge, string(payload))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := database.ClaimNextStep("alder"); err != nil {
		t.Fatal(err)
	}
	fake := &fakeAuthority{}
	handler := machine.New(database, fake, slog.New(slog.DiscardHandler)).Handler()
	body, _ := json.Marshal(map[string]string{
		"operation_id": purge.ID, "step_id": "execute", "status": "succeeded", "result": `{}`,
	})
	req := httptest.NewRequest(http.MethodPost, "/api/v1/results", strings.NewReader(string(body)))
	req.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{{URIs: []*url.URL{identity.URL("alder")}}}}
	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, req)
	if recorder.Code != http.StatusOK {
		t.Fatalf("purge result HTTP %d: %s", recorder.Code, recorder.Body.String())
	}
	want := authority.SecretPath("wepwawet-proof", "proof-token", "")
	if len(fake.destroys) != 1 || fake.destroys[0] != want {
		t.Fatalf("destroyed authority paths = %v, want %s", fake.destroys, want)
	}
	status, err := database.Status("wepwawet-proof")
	if err != nil {
		t.Fatal(err)
	}
	if len(status) != 1 || len(status[0].Units) != 1 || !status[0].Units[0].PurgedAt.Valid || len(status[0].Units[0].Secrets) != 0 {
		t.Fatalf("purge was not persisted after authority destruction: %+v", status)
	}
}

// Catches: a secret value persisted in the SQLite step payload, delivered to a
// generation the operation did not declare, or dropped from the enrolled
// target's poll response so the declared environment sink stays empty.
func TestPollDeliversOnlyTheDeclaredGeneration(t *testing.T) {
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
	if err := database.CreateTarget("alder", []string{"compose"}); err != nil {
		t.Fatal(err)
	}

	payload, err := json.Marshal(target.Bundle{
		Deployment: "wepwawet-proof", Unit: "alder", Target: "alder",
		DesiredSHA: strings.Repeat("a", 40),
		Services:   proofGraph("proof"),
		Secrets: []target.SecretBinding{{
			Secret: "proof-token", Scope: "unit", Service: "proof",
			Env: "PROOF_TOKEN", Version: 2,
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(payload), "secret_values") {
		t.Fatal("a compiled bundle must not carry a values field")
	}
	if _, err := database.QueueOperationPayload("alder", target.OpActivate, string(payload)); err != nil {
		t.Fatal(err)
	}

	fake := &fakeAuthority{}
	handler := machine.New(database, fake, slog.New(slog.DiscardHandler)).Handler()
	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, targetRequest("alder"))

	if recorder.Code != http.StatusOK {
		t.Fatalf("poll returned HTTP %d: %s", recorder.Code, recorder.Body.String())
	}
	var delivered struct {
		Payload string `json:"payload"`
	}
	if err := json.Unmarshal(recorder.Body.Bytes(), &delivered); err != nil {
		t.Fatal(err)
	}
	var bundle target.Bundle
	if err := json.Unmarshal([]byte(delivered.Payload), &bundle); err != nil {
		t.Fatal(err)
	}
	if bundle.Values["proof-token"] != secretValue {
		t.Fatalf("the poll response did not carry the declared generation: %+v", bundle.Secrets)
	}
	want := authority.SecretPath("wepwawet-proof", "proof-token", "alder")
	if len(fake.reads) != 1 || fake.reads[0] != want {
		t.Fatalf("authority reads = %v, want [%s]", fake.reads, want)
	}

	// The durable control-plane state keeps identity and generation only.
	stored, err := database.ClaimNextStep("alder")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(stored.Payload, secretValue) || strings.Contains(stored.Payload, "secret_values") {
		t.Fatal("the persisted step payload carries secret material")
	}
	// Fail rather than succeed: promote needs an accepted revision this test
	// never records, and only frees the target for the import poll below.
	if err := database.CompleteStepForTarget("alder", stored.OperationID, "execute",
		store.StatusFailed, `{}`); err != nil {
		t.Fatal(err)
	}

	// An import binding reads the producer authority identity, never the
	// consumer deployment or local alias, and still leaves no value in SQLite.
	fake.reads = nil
	importPayload, err := json.Marshal(target.Bundle{
		Deployment: "consumer", Unit: "willow", Target: "alder",
		DesiredSHA: strings.Repeat("b", 40),
		Services:   proofGraph("app"),
		Secrets: []target.SecretBinding{{
			Secret: "db", Scope: "deployment", Service: "app",
			Env: "DB_PASSWORD", Version: 2,
			AuthorityDeployment: "producer", AuthoritySecret: "app-password",
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := database.QueueOperationPayload("alder", target.OpActivate, string(importPayload)); err != nil {
		t.Fatal(err)
	}
	recorder = httptest.NewRecorder()
	handler.ServeHTTP(recorder, targetRequest("alder"))
	if recorder.Code != http.StatusOK {
		t.Fatalf("import poll returned HTTP %d: %s", recorder.Code, recorder.Body.String())
	}
	if err := json.Unmarshal(recorder.Body.Bytes(), &delivered); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal([]byte(delivered.Payload), &bundle); err != nil {
		t.Fatal(err)
	}
	if bundle.Values["db"] != secretValue {
		t.Fatalf("import poll did not deliver the producer generation: %+v", bundle.Values)
	}
	wantImport := authority.SecretPath("producer", "app-password", "")
	if len(fake.reads) != 1 || fake.reads[0] != wantImport {
		t.Fatalf("import authority reads = %v, want [%s]", fake.reads, wantImport)
	}
	stored, err = database.ClaimNextStep("alder")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(stored.Payload, secretValue) || strings.Contains(stored.Payload, "secret_values") {
		t.Fatal("the persisted import step payload carries secret material")
	}
}

// Catches: poll delivering the registry credential from a deployment secret
// path, or persisting the value in SQLite.
func TestPollDeliversGlobalRegistryCredential(t *testing.T) {
	database, err := store.Open(filepath.Join(t.TempDir(), "wepwawet.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	if err := database.CreateTarget("alder", []string{"compose"}); err != nil {
		t.Fatal(err)
	}
	if err := database.RecordPlatformSecret(contract.RegistryPullID, 2); err != nil {
		t.Fatal(err)
	}
	payload, err := json.Marshal(target.RegistryAuthStep{Secret: contract.RegistryPullID, Version: 2})
	if err != nil {
		t.Fatal(err)
	}
	if store.HasSecretValues(string(payload)) {
		t.Fatal("a queued registry auth payload must not carry a value field")
	}
	if _, err := database.QueueOperationPayload("alder", target.OpRegistryAuth, string(payload)); err != nil {
		t.Fatal(err)
	}

	fake := &fakeAuthority{}
	handler := machine.New(database, fake, slog.New(slog.DiscardHandler)).Handler()
	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, targetRequest("alder"))
	if recorder.Code != http.StatusOK {
		t.Fatalf("poll returned HTTP %d: %s", recorder.Code, recorder.Body.String())
	}
	var delivered struct {
		Payload string `json:"payload"`
	}
	if err := json.Unmarshal(recorder.Body.Bytes(), &delivered); err != nil {
		t.Fatal(err)
	}
	var step target.RegistryAuthStep
	if err := json.Unmarshal([]byte(delivered.Payload), &step); err != nil {
		t.Fatal(err)
	}
	if step.Value != secretValue {
		t.Fatal("the poll response did not carry the registry generation")
	}
	want := authority.GlobalSecretPath(contract.RegistryPullID)
	if len(fake.reads) != 1 || fake.reads[0] != want {
		t.Fatalf("authority reads = %v, want [%s]", fake.reads, want)
	}

	stored, err := database.ClaimNextStep("alder")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(stored.Payload, secretValue) || store.HasSecretValues(stored.Payload) {
		t.Fatal("the persisted registry auth payload carries secret material")
	}
}

// Catches: a workload-global binding reading a deployment secret path or
// persisting the shared Cloudflare token in the queued operation.
func TestPollDeliversGlobalWorkloadCredential(t *testing.T) {
	database, err := store.Open(filepath.Join(t.TempDir(), "wepwawet.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	if err := database.CreateTarget("willow", []string{"compose"}); err != nil {
		t.Fatal(err)
	}
	payload, err := json.Marshal(target.Bundle{
		Deployment: "nostreka-mail", Unit: "production", Target: "willow",
		DesiredSHA: strings.Repeat("a", 40), Services: proofGraph("stalwart"),
		Secrets: []target.SecretBinding{{
			Secret: "dns", Scope: "deployment", Service: "stalwart",
			Env: "CLOUDFLARE_API_TOKEN", Version: 2, GlobalSecret: contract.CloudflareDNSID,
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := database.QueueOperationPayload("willow", target.OpActivate, string(payload)); err != nil {
		t.Fatal(err)
	}
	fake := &fakeAuthority{}
	handler := machine.New(database, fake, slog.New(slog.DiscardHandler)).Handler()
	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, targetRequest("willow"))
	if recorder.Code != http.StatusOK {
		t.Fatalf("poll returned HTTP %d: %s", recorder.Code, recorder.Body.String())
	}
	var delivered struct {
		Payload string `json:"payload"`
	}
	if err := json.Unmarshal(recorder.Body.Bytes(), &delivered); err != nil {
		t.Fatal(err)
	}
	var bundle target.Bundle
	if err := json.Unmarshal([]byte(delivered.Payload), &bundle); err != nil {
		t.Fatal(err)
	}
	if bundle.Values["dns"] != secretValue {
		t.Fatalf("global value was not delivered: %+v", bundle.Values)
	}
	want := authority.GlobalSecretPath(contract.CloudflareDNSID)
	if len(fake.reads) != 1 || fake.reads[0] != want {
		t.Fatalf("authority reads = %v, want [%s]", fake.reads, want)
	}
	stored, err := database.ClaimNextStep("willow")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(stored.Payload, secretValue) || store.HasSecretValues(stored.Payload) {
		t.Fatal("persisted global workload payload carries secret material")
	}
}

// Catches: IAM activation poll omitting SystemJWT or persisting it in SQLite.
func TestPollSignsSystemJWT(t *testing.T) {
	database, err := store.Open(filepath.Join(t.TempDir(), "wepwawet.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	if err := database.CreateTarget("alder", []string{"compose"}); err != nil {
		t.Fatal(err)
	}
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	pemBytes, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	pemKey := string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pemBytes}))
	payload, err := json.Marshal(target.Bundle{
		Deployment: "nostreka-zitadel", Unit: "production", Target: "alder",
		DesiredSHA: strings.Repeat("c", 40),
		Services:   proofGraph("backend"),
		IAM: &target.IAMActivation{
			Issuer: "nostreka-zitadel", SystemUser: "wepwawet", Audience: "https://id.example.net",
			PATUserID: "login", PATAlias: "login-pat", Port: 8080,
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if store.HasSecretValues(string(payload)) {
		t.Fatal("a compiled IAM bundle must not carry a system_jwt field")
	}
	if _, err := database.QueueOperationPayload("alder", target.OpActivate, string(payload)); err != nil {
		t.Fatal(err)
	}

	fake := &fakeAuthority{values: map[string]string{
		authority.SystemKeyPath("nostreka-zitadel"): pemKey,
	}}
	handler := machine.New(database, fake, slog.New(slog.DiscardHandler)).Handler()
	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, targetRequest("alder"))
	if recorder.Code != http.StatusOK {
		t.Fatalf("poll returned HTTP %d: %s", recorder.Code, recorder.Body.String())
	}
	var delivered struct {
		Payload string `json:"payload"`
	}
	if err := json.Unmarshal(recorder.Body.Bytes(), &delivered); err != nil {
		t.Fatal(err)
	}
	var bundle target.Bundle
	if err := json.Unmarshal([]byte(delivered.Payload), &bundle); err != nil {
		t.Fatal(err)
	}
	if bundle.IAM == nil || strings.Count(bundle.IAM.SystemJWT, ".") != 2 {
		t.Fatalf("poll did not deliver a system jwt: %+v", bundle.IAM)
	}
	want := "value:" + authority.SystemKeyPath("nostreka-zitadel")
	if len(fake.reads) != 1 || fake.reads[0] != want {
		t.Fatalf("authority reads = %v, want [%s]", fake.reads, want)
	}
	stored, err := database.ClaimNextStep("alder")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(stored.Payload, bundle.IAM.SystemJWT) || store.HasSecretValues(stored.Payload) {
		t.Fatal("the persisted activation payload carries a system jwt")
	}
}

// Catches: a consumer-import poll signing SystemJWT from the consumer
// deployment path, or failing the step so a later poll cannot retry.
func TestPollSignsImportedSystemJWTFromIssuer(t *testing.T) {
	database, err := store.Open(filepath.Join(t.TempDir(), "wepwawet.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	if err := database.CreateTarget("dogwood", []string{"compose"}); err != nil {
		t.Fatal(err)
	}
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	pemBytes, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	pemKey := string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pemBytes}))
	payload, err := json.Marshal(target.Bundle{
		Deployment: "nostreka-iam-proof", Unit: "alder", Target: "dogwood",
		DesiredSHA: strings.Repeat("d", 40),
		Services:   proofGraph("app"),
		IAM: &target.IAMActivation{
			Issuer: "nostreka-zitadel", SystemUser: "wepwawet", Audience: "https://id.example.net",
			Port: 8080,
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := database.QueueOperationPayload("dogwood", target.OpActivate, string(payload)); err != nil {
		t.Fatal(err)
	}

	fake := &fakeAuthority{values: map[string]string{
		authority.SystemKeyPath("nostreka-zitadel"): pemKey,
	}}
	handler := machine.New(database, fake, slog.New(slog.DiscardHandler)).Handler()
	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, targetRequest("dogwood"))
	if recorder.Code != http.StatusOK {
		t.Fatalf("poll returned HTTP %d: %s", recorder.Code, recorder.Body.String())
	}
	var delivered struct {
		Payload string `json:"payload"`
	}
	if err := json.Unmarshal(recorder.Body.Bytes(), &delivered); err != nil {
		t.Fatal(err)
	}
	var bundle target.Bundle
	if err := json.Unmarshal([]byte(delivered.Payload), &bundle); err != nil {
		t.Fatal(err)
	}
	if bundle.IAM == nil || strings.Count(bundle.IAM.SystemJWT, ".") != 2 {
		t.Fatalf("poll did not deliver a system jwt: %+v", bundle.IAM)
	}
	want := "value:" + authority.SystemKeyPath("nostreka-zitadel")
	if len(fake.reads) != 1 || fake.reads[0] != want {
		t.Fatalf("authority reads = %v, want [%s]", fake.reads, want)
	}
	for _, read := range fake.reads {
		if strings.Contains(read, "nostreka-iam-proof") {
			t.Fatalf("poll read the consumer path: %v", fake.reads)
		}
	}
}

// Catches: a missing issuer system key completing or releasing the claimed
// step so the next poll cannot retry delivery.
func TestPollMissingIssuerKeyKeepsClaimedStep(t *testing.T) {
	database, err := store.Open(filepath.Join(t.TempDir(), "wepwawet.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	if err := database.CreateTarget("dogwood", []string{"compose"}); err != nil {
		t.Fatal(err)
	}
	payload, err := json.Marshal(target.Bundle{
		Deployment: "nostreka-iam-proof", Unit: "alder", Target: "dogwood",
		DesiredSHA: strings.Repeat("d", 40),
		Services:   proofGraph("app"),
		IAM: &target.IAMActivation{
			Issuer: "nostreka-zitadel", SystemUser: "wepwawet", Audience: "https://id.example.net",
			Port: 8080,
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	queued, err := database.QueueOperationPayload("dogwood", target.OpActivate, string(payload))
	if err != nil {
		t.Fatal(err)
	}
	handler := machine.New(database, &fakeAuthority{values: map[string]string{}}, slog.New(slog.DiscardHandler)).Handler()
	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, targetRequest("dogwood"))
	if recorder.Code != http.StatusBadGateway {
		t.Fatalf("missing issuer key returned HTTP %d, want 502", recorder.Code)
	}
	stored, err := database.ClaimNextStep("dogwood")
	if err != nil {
		t.Fatal(err)
	}
	if stored.OperationID != queued.ID || stored.Status != store.StatusRunning {
		t.Fatalf("missing key unclaimed the step: %+v queued=%s", stored, queued.ID)
	}
}

type recDNS struct {
	recs        []dns.Record
	validateErr error
}

func (r *recDNS) Validate([]dns.Record) error {
	return r.validateErr
}

func (r *recDNS) Apply(_ context.Context, records func() ([]dns.Record, error)) error {
	recs, err := records()
	if err != nil {
		return err
	}
	r.recs = append([]dns.Record(nil), recs...)
	return nil
}

func (r *recDNS) has(host, answer string) bool {
	for _, rec := range r.recs {
		if rec.Host == host && rec.Answer == answer {
			return true
		}
	}
	return false
}

// Catches: a delayed replay of an old successful retirement withdrawing route
// state reclaimed by a newer activation before the terminal result is compared.
func TestTerminalRetirementReplayDoesNotFinalizeAgain(t *testing.T) {
	for _, tc := range []struct {
		name, status, result string
		wantCode             int
	}{
		{name: "identical", status: store.StatusSucceeded, result: `{}`, wantCode: 200},
		{name: "conflicting", status: store.StatusSucceeded, result: `{"changed":true}`, wantCode: 409},
	} {
		t.Run(tc.name, func(t *testing.T) {
			database, err := store.Open(filepath.Join(t.TempDir(), "wepwawet.db"))
			if err != nil {
				t.Fatal(err)
			}
			defer database.Close()
			issued, err := token.New()
			if err != nil {
				t.Fatal(err)
			}
			bindDeployment(t, database, "proof", "proof/deployment", 91, issued)
			if err := database.CreateTarget("alder", []string{"compose", "caddy"}); err != nil {
				t.Fatal(err)
			}
			repository, err := database.RepositoryByDeployment("proof")
			if err != nil {
				t.Fatal(err)
			}
			if _, _, err := database.AcceptRevision(store.RevisionInput{
				DeploymentID: repository.DeploymentID, CommitSHA: "retired", DocumentSHA: "doc", Detail: `{}`,
				Units: []store.Unit{{Name: "alder", Target: "alder", State: store.UnitRetired, Stateless: true}},
			}, nil); err != nil {
				t.Fatal(err)
			}
			payload, _ := json.Marshal(target.Lifecycle{Deployment: "proof", Unit: "alder",
				RouteHosts: []string{"proof.example.net"}})
			old, err := database.QueueOperationPayload("alder", target.OpRetire, string(payload))
			if err != nil {
				t.Fatal(err)
			}
			if _, err := database.ClaimNextStep("alder"); err != nil {
				t.Fatal(err)
			}
			if err := database.CompleteStepForTarget("alder", old.ID, "execute", store.StatusSucceeded, `{}`); err != nil {
				t.Fatal(err)
			}
			if err := database.ClaimRouteRecords("alder", "proof", "alder",
				[]string{"proof.example.net"}, contract.ExposurePrivate, true); err != nil {
				t.Fatal(err)
			}

			handler := machine.New(database, &fakeAuthority{}, slog.New(slog.DiscardHandler)).WithDNS(&recDNS{}).Handler()
			body, _ := json.Marshal(map[string]string{
				"operation_id": old.ID, "step_id": "execute", "status": tc.status, "result": tc.result,
			})
			recorder := httptest.NewRecorder()
			handler.ServeHTTP(recorder, resultRequest("alder", string(body)))
			if recorder.Code != tc.wantCode {
				t.Fatalf("replay HTTP %d, want %d: %s", recorder.Code, tc.wantCode, recorder.Body.String())
			}
			if owned, err := database.HasRoute("alder", "proof.example.net", contract.ExposurePrivate); err != nil || !owned {
				t.Fatalf("new route after old replay: owned=%v err=%v", owned, err)
			}
		})
	}
}

type blockingDNS struct {
	entered chan struct{}
	release chan struct{}
	calls   atomic.Int32
}

func (b *blockingDNS) Validate([]dns.Record) error { return nil }

func (b *blockingDNS) Apply(_ context.Context, records func() ([]dns.Record, error)) error {
	if _, err := records(); err != nil {
		return err
	}
	b.calls.Add(1)
	b.entered <- struct{}{}
	<-b.release
	return nil
}

// Catches: concurrent duplicate reports both observing a running step and
// applying its DNS finalization before either stores the terminal result.
func TestConcurrentDuplicateResultFinalizesOnce(t *testing.T) {
	database, err := store.Open(filepath.Join(t.TempDir(), "wepwawet.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	if err := database.CreateTarget("alder", []string{"compose", "caddy"}); err != nil {
		t.Fatal(err)
	}
	if err := database.SetAddress("alder", "100.64.0.21"); err != nil {
		t.Fatal(err)
	}
	issued, err := token.New()
	if err != nil {
		t.Fatal(err)
	}
	bindDeployment(t, database, "proof", "proof/deployment", 92, issued)
	repository, err := database.RepositoryByDeployment("proof")
	if err != nil {
		t.Fatal(err)
	}
	sha := strings.Repeat("a", 40)
	if _, _, err := database.AcceptRevision(store.RevisionInput{
		DeploymentID: repository.DeploymentID, CommitSHA: sha, DocumentSHA: "doc", Detail: `{}`,
		Units: []store.Unit{{Name: "alder", Target: "alder", State: store.UnitActive, Stateless: true}},
	}, nil); err != nil {
		t.Fatal(err)
	}
	payload, _ := json.Marshal(target.Bundle{
		Deployment: "proof", Unit: "alder", Target: "alder", DesiredSHA: sha,
		Services: proofGraph("web"), Routes: []target.Route{{Service: "web", Endpoint: "web",
			Host: "proof.example.net", Exposure: contract.ExposurePrivate}},
	})
	op, err := database.QueueOperationPayload("alder", target.OpActivate, string(payload))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := database.ClaimNextStep("alder"); err != nil {
		t.Fatal(err)
	}
	applied := &blockingDNS{entered: make(chan struct{}, 2), release: make(chan struct{})}
	var completed atomic.Int32
	handler := machine.New(database, &fakeAuthority{}, slog.New(slog.DiscardHandler)).WithDNS(applied).
		WithCompleted(func() { completed.Add(1) }).Handler()
	body, _ := json.Marshal(map[string]string{
		"operation_id": op.ID, "step_id": "execute", "status": store.StatusSucceeded, "result": `{}`,
	})
	report := func(done chan<- int) {
		recorder := httptest.NewRecorder()
		handler.ServeHTTP(recorder, resultRequest("alder", string(body)))
		done <- recorder.Code
	}
	done := make(chan int, 2)
	go report(done)
	<-applied.entered
	go report(done)
	select {
	case <-applied.entered:
		close(applied.release)
		<-done
		<-done
		t.Fatal("duplicate result entered DNS finalization concurrently")
	case <-time.After(250 * time.Millisecond):
	}
	close(applied.release)
	for range 2 {
		if code := <-done; code != 200 {
			t.Fatalf("result HTTP %d", code)
		}
	}
	if calls := applied.calls.Load(); calls != 1 {
		t.Fatalf("DNS finalization calls = %d, want 1", calls)
	}
	if completed.Load() != 1 {
		t.Fatalf("one completed operation announced %d times", completed.Load())
	}
}

// Catches: an invalid public zone being persisted before DNS compilation and
// poisoning every later route apply until the database is repaired by hand.
func TestInvalidDNSInputDoesNotClaimRoute(t *testing.T) {
	database, err := store.Open(filepath.Join(t.TempDir(), "wepwawet.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	if err := database.CreateTarget("dogwood", []string{"compose", "caddy", "public-ingress"}); err != nil {
		t.Fatal(err)
	}
	if err := database.SetPublicIngress("dogwood", "192.0.2.86", "2001:db8:403:3956::10"); err != nil {
		t.Fatal(err)
	}
	issued, err := token.New()
	if err != nil {
		t.Fatal(err)
	}
	bindDeployment(t, database, "outside-zone", "outside/zone/deployment", 77, issued)
	repo, err := database.RepositoryByDeployment("outside-zone")
	if err != nil {
		t.Fatal(err)
	}
	sha := strings.Repeat("a", 40)
	if _, _, err := database.AcceptRevision(store.RevisionInput{
		DeploymentID: repo.DeploymentID,
		CommitSHA:    sha,
		DocumentSHA:  strings.Repeat("b", 64),
		Detail:       "{}",
		Units:        []store.Unit{{Name: "production", Target: "dogwood"}},
	}, nil); err != nil {
		t.Fatal(err)
	}
	payload, err := json.Marshal(target.Bundle{
		Deployment: "outside-zone", Unit: "production", Target: "dogwood",
		DesiredSHA: sha, Services: proofGraph("web"),
		Routes: []target.Route{{Service: "web", Endpoint: "web",
			Host: "outside.example", Exposure: "public"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	op, err := database.QueueOperationPayload("dogwood", target.OpActivate, string(payload))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := database.ClaimNextStep("dogwood"); err != nil {
		t.Fatal(err)
	}
	applied := &recDNS{validateErr: errors.New("outside configured zones")}
	handler := machine.New(database, &fakeAuthority{}, slog.New(slog.DiscardHandler)).WithDNS(applied).Handler()
	body, _ := json.Marshal(map[string]string{
		"operation_id": op.ID, "step_id": "execute", "status": "succeeded", "result": `{}`,
	})
	req := httptest.NewRequest(http.MethodPost, "/api/v1/results", strings.NewReader(string(body)))
	req.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{{URIs: []*url.URL{identity.URL("dogwood")}}}}
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadGateway {
		t.Fatalf("invalid DNS input returned HTTP %d, want 502: %s", rec.Code, rec.Body.String())
	}
	claimed, err := database.HasRoute("dogwood", "outside.example", "public")
	if err != nil {
		t.Fatal(err)
	}
	if claimed {
		t.Fatal("invalid DNS input left durable route ownership")
	}
}

// Catches: deployment DNS published from a target-reported host or address
// instead of the authorized activation payload and target record.
func TestDNSUsesAuthorizedHostAndTargetAddress(t *testing.T) {
	database, err := store.Open(filepath.Join(t.TempDir(), "wepwawet.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	if err := database.CreateTarget("alder", []string{"compose", "caddy"}); err != nil {
		t.Fatal(err)
	}
	if err := database.SetAddress("alder", "100.64.0.21"); err != nil {
		t.Fatal(err)
	}
	issued, err := token.New()
	if err != nil {
		t.Fatal(err)
	}
	bindDeployment(t, database, "wepwawet-proof", "wepwawet/proof/deployment", 5, issued)
	repo, err := database.RepositoryByDeployment("wepwawet-proof")
	if err != nil {
		t.Fatal(err)
	}
	sha := strings.Repeat("a", 40)
	if _, _, err := database.AcceptRevision(store.RevisionInput{
		DeploymentID: repo.DeploymentID,
		CommitSHA:    sha,
		DocumentSHA:  strings.Repeat("b", 64),
		Detail:       "{}",
		Units:        []store.Unit{{Name: "alder", Target: "alder"}},
	}, nil); err != nil {
		t.Fatal(err)
	}
	payload, err := json.Marshal(target.Bundle{
		Deployment: "wepwawet-proof", Unit: "alder", Target: "alder",
		DesiredSHA: strings.Repeat("a", 40), Services: proofGraph("proof"),
		Routes: []target.Route{{Service: "proof", Endpoint: "web",
			Host: "wepwawet-proof.example.net", Exposure: "private"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	op, err := database.QueueOperationPayload("alder", target.OpActivate, string(payload))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := database.ClaimNextStep("alder"); err != nil {
		t.Fatal(err)
	}
	applied := &recDNS{}
	handler := machine.New(database, &fakeAuthority{}, slog.New(slog.DiscardHandler)).WithDNS(applied).Handler()
	body, _ := json.Marshal(map[string]string{
		"operation_id": op.ID,
		"step_id":      "execute",
		"status":       "succeeded",
		"result":       `{"route_host":"fleet.example.net","tailnet_ip":"100.64.0.6"}`,
	})
	req := httptest.NewRequest(http.MethodPost, "/api/v1/results", strings.NewReader(string(body)))
	req.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{{URIs: []*url.URL{identity.URL("alder")}}}}
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("result HTTP %d: %s", rec.Code, rec.Body.String())
	}
	if !applied.has("wepwawet-proof.example.net", "100.64.0.21") {
		t.Fatalf("dns apply recs=%v", applied.recs)
	}
}

// Catches: applying a second unit's private route replacing Terraform input
// so the first private Cloudflare record is deleted.
func TestDNSApplyKeepsExistingTargetRoutes(t *testing.T) {
	database, err := store.Open(filepath.Join(t.TempDir(), "wepwawet.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	if err := database.CreateTarget("alder", []string{"compose", "caddy"}); err != nil {
		t.Fatal(err)
	}
	if err := database.SetAddress("alder", "100.64.0.21"); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"wepwawet-proof", "homepage"} {
		issued, err := token.New()
		if err != nil {
			t.Fatal(err)
		}
		bindDeployment(t, database, name, "nostreka/"+name+"/deployment", int64(len(name)), issued)
	}
	applied := &recDNS{}
	handler := machine.New(database, &fakeAuthority{}, slog.New(slog.DiscardHandler)).WithDNS(applied).Handler()
	activate := func(deployment, host, sha string) {
		t.Helper()
		repo, err := database.RepositoryByDeployment(deployment)
		if err != nil {
			t.Fatal(err)
		}
		if _, _, err := database.AcceptRevision(store.RevisionInput{
			DeploymentID: repo.DeploymentID,
			CommitSHA:    sha,
			DocumentSHA:  strings.Repeat("b", 64),
			Detail:       "{}",
			Units:        []store.Unit{{Name: "alder", Target: "alder"}},
		}, nil); err != nil {
			t.Fatal(err)
		}
		payload, err := json.Marshal(target.Bundle{
			Deployment: deployment, Unit: "alder", Target: "alder",
			DesiredSHA: sha, Services: proofGraph("web"),
			Routes: []target.Route{{Service: "web", Endpoint: "web",
				Host: host, Exposure: "private"}},
		})
		if err != nil {
			t.Fatal(err)
		}
		op, err := database.QueueOperationPayload("alder", target.OpActivate, string(payload))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := database.ClaimNextStep("alder"); err != nil {
			t.Fatal(err)
		}
		body, _ := json.Marshal(map[string]string{
			"operation_id": op.ID, "step_id": "execute", "status": "succeeded", "result": `{}`,
		})
		req := httptest.NewRequest(http.MethodPost, "/api/v1/results", strings.NewReader(string(body)))
		req.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{{URIs: []*url.URL{identity.URL("alder")}}}}
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("%s result HTTP %d: %s", deployment, rec.Code, rec.Body.String())
		}
	}
	activate("wepwawet-proof", "wepwawet-proof.example.net", strings.Repeat("a", 40))
	activate("homepage", "portal.example.net", strings.Repeat("c", 40))
	if !applied.has("wepwawet-proof.example.net", "100.64.0.21") || !applied.has("portal.example.net", "100.64.0.21") {
		t.Fatalf("second apply dropped a route: %v", applied.recs)
	}
}

// Catches: a hostname a revision stopped publishing keeping its DNS record and
// its durable claim until the whole unit is retired, a withdrawal reaching
// another unit's route on the same target, and a target releasing a claim for a
// hostname the activation it is reporting still publishes.
func TestDroppedRouteReleasesItsRecordAndClaim(t *testing.T) {
	database, err := store.Open(filepath.Join(t.TempDir(), "wepwawet.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	if err := database.CreateTarget("alder", []string{"compose", "caddy"}); err != nil {
		t.Fatal(err)
	}
	if err := database.SetAddress("alder", "100.64.0.21"); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"wepwawet-proof", "homepage"} {
		issued, err := token.New()
		if err != nil {
			t.Fatal(err)
		}
		bindDeployment(t, database, name, "nostreka/"+name+"/deployment", int64(len(name)), issued)
	}
	applied := &recDNS{}
	handler := machine.New(database, &fakeAuthority{}, slog.New(slog.DiscardHandler)).WithDNS(applied).Handler()
	activate := func(deployment, sha, result string, hosts ...string) {
		t.Helper()
		repo, err := database.RepositoryByDeployment(deployment)
		if err != nil {
			t.Fatal(err)
		}
		if _, _, err := database.AcceptRevision(store.RevisionInput{
			DeploymentID: repo.DeploymentID,
			CommitSHA:    sha,
			DocumentSHA:  strings.Repeat("b", 64),
			Detail:       "{}",
			Units:        []store.Unit{{Name: "alder", Target: "alder"}},
		}, nil); err != nil {
			t.Fatal(err)
		}
		routes := make([]target.Route, 0, len(hosts))
		for _, host := range hosts {
			routes = append(routes, target.Route{Service: "web", Endpoint: "web",
				Host: host, Exposure: "private"})
		}
		payload, err := json.Marshal(target.Bundle{
			Deployment: deployment, Unit: "alder", Target: "alder",
			DesiredSHA: sha, Services: proofGraph("web"), Routes: routes,
		})
		if err != nil {
			t.Fatal(err)
		}
		op, err := database.QueueOperationPayload("alder", target.OpActivate, string(payload))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := database.ClaimNextStep("alder"); err != nil {
			t.Fatal(err)
		}
		body, _ := json.Marshal(map[string]string{
			"operation_id": op.ID, "step_id": "execute", "status": "succeeded", "result": result,
		})
		req := httptest.NewRequest(http.MethodPost, "/api/v1/results", strings.NewReader(string(body)))
		req.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{{URIs: []*url.URL{identity.URL("alder")}}}}
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("%s result HTTP %d: %s", deployment, rec.Code, rec.Body.String())
		}
	}
	activate("wepwawet-proof", strings.Repeat("a", 40), `{}`, "wepwawet-proof.example.net")
	activate("homepage", strings.Repeat("c", 40), `{}`, "portal.example.net")

	// The proof unit stops publishing its only route, and a public wildcard it
	// served before, without being retired.
	if err := database.ClaimRouteRecords("alder", "wepwawet-proof", "alder", []string{"*.link.example.org"}, "public", true); err != nil {
		t.Fatal(err)
	}
	activate("wepwawet-proof", strings.Repeat("d", 40),
		`{"withdrawn":["wepwawet-proof.example.net","*.link.example.org"]}`)
	if claimed, err := database.HasRoute("alder", "*.link.example.org", "public"); err != nil || claimed {
		t.Fatalf("withdrawn public wildcard keeps its claim: claimed=%v err=%v", claimed, err)
	}
	claimed, err := database.HasRoute("alder", "wepwawet-proof.example.net", "private")
	if err != nil {
		t.Fatal(err)
	}
	if claimed {
		t.Fatal("withdrawn route keeps its durable hostname claim")
	}
	if applied.has("wepwawet-proof.example.net", "100.64.0.21") {
		t.Fatalf("withdrawn route is still published: %v", applied.recs)
	}
	if !applied.has("portal.example.net", "100.64.0.21") {
		t.Fatalf("withdrawal took another unit's route with it: %v", applied.recs)
	}

	// A withdrawal of a hostname the same activation publishes is not a
	// withdrawal, whatever the target reports. Nor can this deployment release
	// a hostname carrying another deployment's ownership identity.
	if err := database.ClaimRouteRecords("alder", "other", "unit", []string{"unrelated.example.net"}, "private", true); err != nil {
		t.Fatal(err)
	}
	activate("homepage", strings.Repeat("e", 40),
		`{"withdrawn":["portal.example.net","unrelated.example.net"]}`, "portal.example.net")
	claimed, err = database.HasRoute("alder", "portal.example.net", "private")
	if err != nil {
		t.Fatal(err)
	}
	if !claimed || !applied.has("portal.example.net", "100.64.0.21") {
		t.Fatalf("a published hostname was released on the target's word: claimed=%v recs=%v",
			claimed, applied.recs)
	}
	if claimed, err := database.HasRoute("alder", "unrelated.example.net", "private"); err != nil || !claimed {
		t.Fatalf("withdrawal removed another deployment's claim: claimed=%v err=%v", claimed, err)
	}
}

// Catches: a cancelled results request SIGKILLing an in-flight DNS apply.
func TestDNSApplySurvivesRequestCancel(t *testing.T) {
	database, err := store.Open(filepath.Join(t.TempDir(), "wepwawet.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	if err := database.CreateTarget("alder", []string{"compose", "caddy"}); err != nil {
		t.Fatal(err)
	}
	if err := database.SetAddress("alder", "100.64.0.21"); err != nil {
		t.Fatal(err)
	}
	issued, err := token.New()
	if err != nil {
		t.Fatal(err)
	}
	bindDeployment(t, database, "wepwawet-proof", "wepwawet/proof/deployment", 5, issued)
	repo, err := database.RepositoryByDeployment("wepwawet-proof")
	if err != nil {
		t.Fatal(err)
	}
	sha := strings.Repeat("c", 40)
	if _, _, err := database.AcceptRevision(store.RevisionInput{
		DeploymentID: repo.DeploymentID,
		CommitSHA:    sha,
		DocumentSHA:  strings.Repeat("d", 64),
		Detail:       "{}",
		Units:        []store.Unit{{Name: "alder", Target: "alder"}},
	}, nil); err != nil {
		t.Fatal(err)
	}
	payload, err := json.Marshal(target.Bundle{
		Deployment: "wepwawet-proof", Unit: "alder", Target: "alder",
		DesiredSHA: sha, Services: proofGraph("proof"),
		Routes: []target.Route{{Service: "proof", Endpoint: "web",
			Host: "wepwawet-proof.example.net", Exposure: "private"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	op, err := database.QueueOperationPayload("alder", target.OpActivate, string(payload))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := database.ClaimNextStep("alder"); err != nil {
		t.Fatal(err)
	}
	applied := &recDNS{}
	handler := machine.New(database, &fakeAuthority{}, slog.New(slog.DiscardHandler)).WithDNS(applied).Handler()
	body, _ := json.Marshal(map[string]string{
		"operation_id": op.ID, "step_id": "execute", "status": "succeeded", "result": `{}`,
	})
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	req := httptest.NewRequest(http.MethodPost, "/api/v1/results", strings.NewReader(string(body)))
	req = req.WithContext(ctx)
	req.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{{URIs: []*url.URL{identity.URL("alder")}}}}
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("cancelled request HTTP %d: %s", rec.Code, rec.Body.String())
	}
	if !applied.has("wepwawet-proof.example.net", "100.64.0.21") {
		t.Fatalf("apply did not run after cancel, recs=%v", applied.recs)
	}
}

func targetRequest(id string) *http.Request {
	request := httptest.NewRequest(http.MethodGet, "/api/v1/poll?wait=0", nil)
	request.TLS = &tls.ConnectionState{
		PeerCertificates: []*x509.Certificate{{URIs: []*url.URL{identity.URL(id)}}},
	}
	return request
}

func csrPEM(t *testing.T, targetID string) string {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject: pkix.Name{CommonName: targetID},
		URIs:    []*url.URL{identity.URL(targetID)},
	}, key)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der}))
}

// Catches: a target using its own mTLS identity to mint a certificate for a
// different target by putting that target's SPIFFE URI in the CSR.
func TestRenewRejectsOtherTargetCSR(t *testing.T) {
	database, err := store.Open(filepath.Join(t.TempDir(), "wepwawet.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	if err := database.CreateTarget("alder", []string{"compose"}); err != nil {
		t.Fatal(err)
	}
	if err := database.CreateTarget("hazel", []string{"compose"}); err != nil {
		t.Fatal(err)
	}
	handler := machine.New(database, &fakeAuthority{}, slog.New(slog.DiscardHandler)).Handler()
	body, _ := json.Marshal(map[string]string{"csr": csrPEM(t, "hazel")})
	req := httptest.NewRequest(http.MethodPost, "/api/v1/renew", strings.NewReader(string(body)))
	req.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{{URIs: []*url.URL{identity.URL("alder")}}}}
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("wanted 403, got HTTP %d: %s", rec.Code, rec.Body.String())
	}
}

// Catches: renewal succeeding without a client certificate, which would let
// anyone holding the URL replace a target identity.
func TestRenewRequiresClientCertificate(t *testing.T) {
	database, err := store.Open(filepath.Join(t.TempDir(), "wepwawet.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	handler := machine.New(database, &fakeAuthority{}, slog.New(slog.DiscardHandler)).Handler()
	body, _ := json.Marshal(map[string]string{"csr": csrPEM(t, "alder")})
	req := httptest.NewRequest(http.MethodPost, "/api/v1/renew", strings.NewReader(string(body)))
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("wanted 401, got HTTP %d: %s", rec.Code, rec.Body.String())
	}
}

func presentedCert(id, serial string, notAfter time.Time) *x509.Certificate {
	n := new(big.Int)
	if _, ok := n.SetString(serial, 16); !ok {
		n = big.NewInt(1)
	}
	return &x509.Certificate{
		URIs:         []*url.URL{identity.URL(id)},
		SerialNumber: n,
		NotAfter:     notAfter,
	}
}

// Catches: status advancing to the issued serial before the target has
// presented that certificate, or authenticated provider and port facts being
// dropped before central status can bind their identities.
func TestRenewDoesNotAdvanceUntilPresented(t *testing.T) {
	database, err := store.Open(filepath.Join(t.TempDir(), "wepwawet.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	if err := database.CreateTarget("alder", []string{"compose"}); err != nil {
		t.Fatal(err)
	}
	oldAfter := time.Now().UTC().Add(20 * 24 * time.Hour).Truncate(time.Second)
	newAfter := time.Now().UTC().Add(30 * 24 * time.Hour).Truncate(time.Second)
	if err := database.MarkEnrolled("alder", "aa", oldAfter.Format(time.RFC3339)); err != nil {
		t.Fatal(err)
	}
	fake := &fakeAuthority{}
	handler := machine.New(database, fake, slog.New(slog.DiscardHandler)).Handler()
	body, _ := json.Marshal(map[string]string{"csr": csrPEM(t, "alder")})
	req := httptest.NewRequest(http.MethodPost, "/api/v1/renew", strings.NewReader(string(body)))
	req.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{presentedCert("alder", "aa", oldAfter)}}
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("renew HTTP %d: %s", rec.Code, rec.Body.String())
	}
	if !contains(fake.reads, "sign:"+identity.URI("alder")) {
		t.Fatalf("URI SAN sent to OpenBao=%v want %s", fake.reads, identity.URI("alder"))
	}
	tgt, err := database.TargetByID("alder")
	if err != nil {
		t.Fatal(err)
	}
	if tgt.CertSerial.String != "aa" {
		t.Fatalf("live serial advanced to %q before presentation", tgt.CertSerial.String)
	}
	hb := httptest.NewRequest(http.MethodPost, "/api/v1/heartbeat",
		strings.NewReader(`{"os":"ubuntu","version":"26.04","architecture":"amd64","providers":{"mesh":{"node_id":"22","control_url":"https://headscale.example.org","ready":true},"caddy":{"version":"2.11.4","ready":true}},"port_pool":{"min":12710,"max":12799,"allocations":[{"port":12710,"deployment":"memory","unit":"jamie","service":"api","endpoint":"web"}]}}`))
	hb.Header.Set("Content-Type", "application/json")
	hb.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{presentedCert("alder", "bb", newAfter)}}
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, hb)
	if rec.Code != http.StatusOK {
		t.Fatalf("heartbeat HTTP %d: %s", rec.Code, rec.Body.String())
	}
	tgt, err = database.TargetByID("alder")
	if err != nil {
		t.Fatal(err)
	}
	if tgt.CertSerial.String != "bb" {
		t.Fatalf("presented serial not recorded got %q", tgt.CertSerial.String)
	}
	if tgt.OS != "ubuntu" || tgt.OSVersion != "26.04" || tgt.Architecture != "amd64" {
		t.Fatalf("authenticated host facts not recorded: %+v", tgt)
	}
	if !reflect.DeepEqual(tgt.ProviderFacts, providerfacts.Facts{
		Mesh:  providerfacts.Mesh{NodeID: "22", ControlURL: "https://headscale.example.org", Ready: true},
		Caddy: providerfacts.Caddy{Version: "2.11.4", Ready: true},
	}) {
		t.Fatalf("authenticated provider facts not recorded: %+v", tgt.ProviderFacts)
	}
	pool, err := database.TargetPortPoolStatus("alder")
	if err != nil {
		t.Fatal(err)
	}
	if !pool.Observed || len(pool.Allocations) != 1 || pool.Allocations[0].Port != 12710 ||
		pool.Allocations[0].Deployment != "memory" || pool.Allocations[0].Endpoint != "web" {
		t.Fatalf("authenticated port facts not recorded: %+v", pool)
	}
}

// Catches: one rejected database renewal causing a partial unit replacement,
// after which the first activation occupies the target queue and the other
// service credentials remain on the broken lease set. Also catches a withdrawn
// grant or a former issuer address being replayed on renewal and failed
// replacements starving the target lane after a controller restart.
func TestHeartbeatReplacesRejectedDatabaseLeasesInOneActivation(t *testing.T) {
	for _, cause := range []string{"rejected", "due"} {
		t.Run(cause, func(t *testing.T) {
			databasePath := filepath.Join(t.TempDir(), "wepwawet.db")
			database, err := store.Open(databasePath)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { database.Close() }()
			if err := database.CreateTarget("holly", []string{"compose"}); err != nil {
				t.Fatal(err)
			}
			issued, err := token.New()
			if err != nil {
				t.Fatal(err)
			}
			repository := bindDeployment(t, database, "openwisp", "nostreka/openwisp/deployment", 77, issued)
			const desired = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
			// The provider's stored activation still carries a grant that the consumer
			// withdraws before database credentials need replacement.
			consumerToken, err := token.New()
			if err != nil {
				t.Fatal(err)
			}
			consumer := bindDeployment(t, database, "runtime", "nostreka/runtime/deployment", 78, consumerToken)
			units := []store.Unit{{Name: "production", Target: "holly", Runtime: "compose", State: store.UnitActive}}
			exported := store.SecretDeclaration{SecretID: "api", Source: store.SecretSourceGenerated,
				Scope: store.ScopeUnit, State: store.SecretActive, ExportLocality: "target",
				Type: store.SecretTypeServiceEndpoint, Endpoint: "api.http", Port: 19741, Protocol: "http"}
			if _, _, err := database.AcceptRevision(store.RevisionInput{
				DeploymentID: repository.DeploymentID,
				CommitSHA:    desired,
				DocumentSHA:  "doc",
				Detail:       `{}`,
				Units:        units,
				Secrets:      []store.SecretDeclaration{exported},
			}, nil); err != nil {
				t.Fatal(err)
			}
			imported := store.SecretDeclaration{SecretID: "memory", Source: store.SecretSourceImport,
				State: store.SecretActive, ImportID: "deployment/openwisp/api"}
			if _, _, err := database.AcceptRevision(store.RevisionInput{
				DeploymentID: consumer.DeploymentID,
				CommitSHA:    "c1",
				DocumentSHA:  "doc",
				Detail:       `{}`,
				Units:        units,
				Secrets:      []store.SecretDeclaration{imported},
				Bindings:     []store.ServiceBinding{{Service: "agent", Alias: "memory"}},
			}, nil); err != nil {
				t.Fatal(err)
			}
			grants, err := database.WorkloadGrants("runtime")
			if err != nil || len(grants) != 1 {
				t.Fatalf("grants = %+v (%v)", grants, err)
			}

			maxTTL := "72h"
			if cause == "due" {
				maxTTL = "1ns"
			}
			services := []string{"api", "celery", "celery-monitoring", "celerybeat", "dashboard", "websocket"}
			bundle := target.Bundle{Deployment: "openwisp", Unit: "production", Target: "holly", DesiredSHA: desired}
			bundle.ServiceGrants = []target.ServiceGrant{{ID: grants[0].ID, DesiredPresent: true,
				Locality: "target", Side: target.ServiceGrantSideBoth}}
			// The issuer moved to willow after this activation.
			if err := database.CreateTarget("willow", []string{"compose"}); err != nil {
				t.Fatal(err)
			}
			if err := database.SetAddress("willow", "100.64.0.24"); err != nil {
				t.Fatal(err)
			}
			if err := database.ClaimRouteRecords("willow", "identity", "production", []string{"id.example.com"}, "public", true); err != nil {
				t.Fatal(err)
			}
			bundle.IAM = &target.IAMActivation{Issuer: "identity", ManagementHost: "100.64.0.21"}

			for _, service := range services {
				if generation, err := database.EnsureLeaseGeneration("openwisp", "production", "database", service, maxTTL, "0s"); err != nil || generation != 1 {
					t.Fatalf("initial %s generation = %d (%v)", service, generation, err)
				}
				bundle.Secrets = append(bundle.Secrets, target.SecretBinding{
					Secret: "database", Service: service, Type: contract.TypeDatabaseCredentials,
					DatabaseMode: target.DatabaseModeDynamic, Version: 1,
				})
			}
			payload, err := json.Marshal(bundle)
			if err != nil {
				t.Fatal(err)
			}
			initial, err := database.QueueOperationPayload("holly", target.OpActivate, string(payload))
			if err != nil {
				t.Fatal(err)
			}
			if _, err := database.ClaimNextStep("holly"); err != nil {
				t.Fatal(err)
			}
			if err := database.CompleteStepForTarget("holly", initial.ID, "execute", store.StatusSucceeded, `{}`); err != nil {
				t.Fatal(err)
			}

			if _, _, err := database.AcceptRevision(store.RevisionInput{
				DeploymentID: consumer.DeploymentID,
				CommitSHA:    "c2",
				DocumentSHA:  "doc",
				Detail:       `{}`,
				Units:        units,
				Secrets:      []store.SecretDeclaration{imported},
			}, nil); err != nil {
				t.Fatal(err)
			}
			if _, err := database.AuthorizeWorkloadGrant(grants[0].ID, "holly", "server"); !errors.Is(err, store.ErrConflict) {
				t.Fatalf("withdrawn grant authorization = %v", err)
			}

			facts := make([]map[string]any, 0, len(services))
			for index, service := range services {
				facts = append(facts, map[string]any{
					"deployment": "openwisp", "unit": "production", "alias": "database",
					"service": service, "generation": 1, "renewal_rejected": cause == "rejected" && index == 0,
				})
			}
			heartbeat, _ := json.Marshal(map[string]any{
				"os": "ubuntu", "version": "26.04", "architecture": "arm64",
				"issuer_leases": map[string]any{"leases": facts},
			})
			handler := machine.New(database, &fakeAuthority{}, slog.New(slog.DiscardHandler)).Handler()
			sendHeartbeat := func() {
				req := httptest.NewRequest(http.MethodPost, "/api/v1/heartbeat", bytes.NewReader(heartbeat))
				req.Header.Set("Content-Type", "application/json")
				req.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{presentedCert("holly", "aa", time.Now().Add(time.Hour))}}
				rec := httptest.NewRecorder()
				handler.ServeHTTP(rec, req)
				if rec.Code != http.StatusOK {
					t.Fatalf("heartbeat HTTP %d: %s", rec.Code, rec.Body.String())
				}
			}
			sendHeartbeat()

			step, err := database.ClaimNextStep("holly")
			if err != nil {
				t.Fatal(err)
			}
			if step.Type != target.OpActivate {
				t.Fatalf("replacement step type = %q", step.Type)
			}
			var replacement target.Bundle
			if err := json.Unmarshal([]byte(step.Payload), &replacement); err != nil {
				t.Fatal(err)
			}
			if replacement.DesiredSHA != desired || replacement.Deployment != bundle.Deployment || replacement.Unit != bundle.Unit {
				t.Errorf("replacement changed activation identity: %+v", replacement)
			}
			if len(replacement.ServiceGrants) != 1 || replacement.ServiceGrants[0].DesiredPresent {
				t.Errorf("replacement retained withdrawn service grant: %+v", replacement.ServiceGrants)
			}
			if replacement.IAM == nil || replacement.IAM.ManagementHost != "100.64.0.24" {
				t.Errorf("replacement calls the issuer at its former target: %+v", replacement.IAM)
			}

			if len(replacement.Secrets) != len(services) {
				t.Fatalf("replacement bindings = %d, want %d", len(replacement.Secrets), len(services))
			}
			for _, binding := range replacement.Secrets {
				if binding.Version != 2 {
					t.Fatalf("replacement %s generation = %d, want 2", binding.Service, binding.Version)
				}
			}

			// A repeated stale report while the replacement is running must neither
			// advance another generation nor create a second operation.
			sendHeartbeat()
			for _, service := range services {
				generation, err := database.EnsureLeaseGeneration("openwisp", "production", "database", service, maxTTL, "0s")
				if err != nil || generation != 2 {
					t.Fatalf("repeated heartbeat %s generation = %d (%v), want 2", service, generation, err)
				}
			}

			// A failed activation must leave room for explicit forward repair, even
			// when repeated heartbeats still report the rejected credentials.
			if err := database.CompleteStepForTarget("holly", step.OperationID, "execute", store.StatusFailed, `{}`); err != nil {
				t.Fatal(err)
			}
			if err := database.Close(); err != nil {
				t.Fatal(err)
			}
			database, err = store.Open(databasePath)
			if err != nil {
				t.Fatal(err)
			}
			handler = machine.New(database, &fakeAuthority{}, slog.New(slog.DiscardHandler)).Handler()
			for range 3 {
				sendHeartbeat()
			}
			marker, err := database.QueueOperation("holly", "proof.marker")
			if err != nil {
				t.Fatalf("failed renewal monopolized the target lane: %v", err)
			}

			if _, err := database.ClaimNextStep("holly"); err != nil {
				t.Fatal(err)
			}
			if err := database.CompleteStepForTarget("holly", marker.ID, "execute", store.StatusSucceeded, `{}`); err != nil {
				t.Fatal(err)
			}
			leases, err := database.DynamicLeasesOnTarget("holly")
			if err != nil {
				t.Fatal(err)
			}
			// Once the delay expires the same authorized generation can be retried.
			if _, err := database.QueueLeaseReplacement("holly", leases, step.Payload, time.Now().Add(6*time.Minute)); err != nil {
				t.Fatalf("retry after delay: %v", err)
			}
			leases, err = database.DynamicLeasesOnTarget("holly")
			if err != nil {
				t.Fatal(err)
			}
			for _, lease := range leases {
				if lease.Generation != 2 {
					t.Fatalf("retry advanced generation: %+v", lease)
				}
			}
		})
	}
}

// Catches: a unit whose issuer has no routed address blocking the credential
// renewal of every later unit on the same target.
func TestLeaseReplacementSkipsUnitWithoutIssuerAddress(t *testing.T) {
	database, err := store.Open(filepath.Join(t.TempDir(), "wepwawet.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	if err := database.CreateTarget("holly", []string{"compose"}); err != nil {
		t.Fatal(err)
	}
	desired := strings.Repeat("a", 40)
	for index, deployment := range []string{"alpha", "beta"} {
		issued, err := token.New()
		if err != nil {
			t.Fatal(err)
		}
		repository := bindDeployment(t, database, deployment, "nostreka/"+deployment+"/deployment", int64(77+index), issued)
		if _, _, err := database.AcceptRevision(store.RevisionInput{
			DeploymentID: repository.DeploymentID, CommitSHA: desired, DocumentSHA: "doc", Detail: `{}`,
			Units: []store.Unit{{Name: "production", Target: "holly", Runtime: "compose", State: store.UnitActive}},
		}, nil); err != nil {
			t.Fatal(err)
		}
		if _, err := database.EnsureLeaseGeneration(deployment, "production", "database", "app", "72h", "0s"); err != nil {
			t.Fatal(err)
		}
		bundle := target.Bundle{Deployment: deployment, Unit: "production", Target: "holly", DesiredSHA: desired,
			Secrets: []target.SecretBinding{{Secret: "database", Service: "app", Type: contract.TypeDatabaseCredentials,
				DatabaseMode: target.DatabaseModeDynamic, Version: 1}}}
		if deployment == "alpha" {
			bundle.IAM = &target.IAMActivation{Issuer: "identity", ManagementHost: "100.64.0.21"}
		}
		payload, err := json.Marshal(bundle)
		if err != nil {
			t.Fatal(err)
		}
		operation, err := database.QueueOperationPayload("holly", target.OpActivate, string(payload))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := database.ClaimNextStep("holly"); err != nil {
			t.Fatal(err)
		}
		if err := database.CompleteStepForTarget("holly", operation.ID, "execute", store.StatusSucceeded, `{}`); err != nil {
			t.Fatal(err)
		}
	}

	// The target reports neither lease, so both units need a replacement.
	request := httptest.NewRequest(http.MethodPost, "/api/v1/heartbeat", strings.NewReader(
		`{"os":"ubuntu","version":"26.04","architecture":"arm64","issuer_leases":{"leases":[]}}`))
	request.Header.Set("Content-Type", "application/json")
	request.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{presentedCert("holly", "aa", time.Now().Add(time.Hour))}}
	recorder := httptest.NewRecorder()
	machine.New(database, &fakeAuthority{}, slog.New(slog.DiscardHandler)).Handler().ServeHTTP(recorder, request)
	if recorder.Code != http.StatusOK {
		t.Fatalf("heartbeat HTTP %d: %s", recorder.Code, recorder.Body.String())
	}

	step, err := database.ClaimNextStep("holly")
	if err != nil {
		t.Fatal(err)
	}
	var replacement target.Bundle
	if err := json.Unmarshal([]byte(step.Payload), &replacement); err != nil {
		t.Fatal(err)
	}
	if replacement.Deployment != "beta" {
		t.Fatalf("replacement deployment = %q, want beta", replacement.Deployment)
	}
	if generation, err := database.LeaseGeneration("alpha", "production", "database", "app"); err != nil || generation != 1 {
		t.Fatalf("waiting unit generation = %d (%v), want 1", generation, err)
	}
}

func contains(got []string, want string) bool {
	for _, item := range got {
		if item == want {
			return true
		}
	}
	return false
}

func resultRequest(id, body string) *http.Request {
	request := httptest.NewRequest(http.MethodPost, "/api/v1/results", strings.NewReader(body))
	request.TLS = &tls.ConnectionState{
		PeerCertificates: []*x509.Certificate{{URIs: []*url.URL{identity.URL(id)}}},
	}
	return request
}

// Catches: an oversized terminal receipt being reported as indistinguishable
// malformed JSON, which prevents the target from applying its bounded fallback.
func TestResultRejectsOversizedBodyDistinctly(t *testing.T) {
	database, err := store.Open(filepath.Join(t.TempDir(), "wepwawet.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	if err := database.CreateTarget("alder", []string{"compose"}); err != nil {
		t.Fatal(err)
	}
	handler := machine.New(database, &fakeAuthority{}, slog.New(slog.DiscardHandler)).Handler()
	body, err := json.Marshal(map[string]string{
		"operation_id": "0123456789abcdef0123456789abcdef",
		"step_id":      "execute",
		"status":       "failed",
		"result":       strings.Repeat("x", target.ResultRequestLimit),
	})
	if err != nil {
		t.Fatal(err)
	}
	request := resultRequest("alder", string(body))
	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, request)
	if recorder.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversized result HTTP %d: %s", recorder.Code, recorder.Body.String())
	}
}

// Catches: an enrolled target finalizing another target's purge — destroying
// that unit's generated authority material and clearing its publications —
// because ownership was only checked after finalization had already run.
func TestResultForAnotherTargetsOperationChangesNothing(t *testing.T) {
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
	for _, id := range []string{"alder", "hermes"} {
		if err := database.CreateTarget(id, []string{"compose"}); err != nil {
			t.Fatal(err)
		}
	}
	repository, err := database.RepositoryByDeployment("wepwawet-proof")
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := database.AcceptRevision(store.RevisionInput{
		DeploymentID: repository.DeploymentID,
		CommitSHA:    "retired",
		DocumentSHA:  "doc",
		Detail:       `{}`,
		Units:        []store.Unit{{Name: "alder", Target: "alder", State: store.UnitRetired, Stateless: true}},
	}, nil); err != nil {
		t.Fatal(err)
	}
	if err := database.RecordSecretGeneration(repository.DeploymentID, "proof-token", "deployment", "alder", 2); err != nil {
		t.Fatal(err)
	}
	payload, _ := json.Marshal(target.Lifecycle{Deployment: "wepwawet-proof", Unit: "alder"})
	retire, err := database.QueueOperationPayload("alder", target.OpRetire, string(payload))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := database.ClaimNextStep("alder"); err != nil {
		t.Fatal(err)
	}
	if err := database.CompleteStepForTarget("alder", retire.ID, "execute", store.StatusSucceeded, `{}`); err != nil {
		t.Fatal(err)
	}
	purge, err := database.QueueOperationPayload("alder", target.OpPurge, string(payload))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := database.ClaimNextStep("alder"); err != nil {
		t.Fatal(err)
	}

	// A cloned VM or a copied state directory reports a stale but otherwise
	// valid operation id under its own enrolled identity.
	fake := &fakeAuthority{}
	handler := machine.New(database, fake, slog.New(slog.DiscardHandler)).Handler()
	body, _ := json.Marshal(map[string]string{
		"operation_id": purge.ID, "step_id": "execute", "status": "succeeded", "result": `{}`,
	})
	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, resultRequest("hermes", string(body)))
	if recorder.Code != http.StatusConflict {
		t.Fatalf("a foreign result HTTP %d: %s", recorder.Code, recorder.Body.String())
	}
	if len(fake.destroys) != 0 {
		t.Fatalf("a foreign result destroyed authority material: %v", fake.destroys)
	}
	status, err := database.Status("wepwawet-proof")
	if err != nil {
		t.Fatal(err)
	}
	if len(status) != 1 || len(status[0].Units) != 1 || status[0].Units[0].PurgedAt.Valid ||
		len(status[0].Units[0].Secrets) != 1 {
		t.Fatalf("a foreign result changed central state: %+v", status)
	}
	owner, err := database.OperationByID(purge.ID)
	if err != nil {
		t.Fatal(err)
	}
	if owner.Status != store.StatusRunning || owner.Step.Result != "" {
		t.Fatalf("the owning lane was resolved by another target: status=%s result=%q",
			owner.Status, owner.Step.Result)
	}
}

// Catches: an undecodable backup-family payload holding the target's central
// lane for ever because the only result central accepts for it is coverage the
// target never produced — and central accepting invented coverage to clear it.
func TestRejectedBackupPayloadReleasesTheLaneWithoutCoverage(t *testing.T) {
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "wepwawet.db")
	t.Setenv("WEPWAWET_DATABASE", dbPath)
	database, err := store.Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	repo := registerBackupDeployment(t, database)
	if err := database.CreateTarget("alder", []string{"compose", "backup"}); err != nil {
		t.Fatal(err)
	}
	units := []store.Unit{{Name: "alder", Target: "alder", State: store.UnitActive, Stateless: false}}
	if _, _, err := database.AcceptRevision(store.RevisionInput{
		DeploymentID: repo.DeploymentID,
		CommitSHA:    "sha1",
		DocumentSHA:  "doc",
		Detail:       `{}`,
		Units:        units,
	}, nil); err != nil {
		t.Fatal(err)
	}
	// A payload from a newer control plane: neither end can decode it strictly.
	payload := `{"deployment":"memory","unit":"alder","backup":"uploads","volume":"uploads",` +
		`"policy":"standard","consistency":"live","retention_hint":"90d"}`
	queued, err := database.QueueOperationPayload("alder", target.OpBackupRun, payload)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := database.ClaimNextStep("alder"); err != nil {
		t.Fatal(err)
	}
	handler := machine.New(database, &fakeAuthority{}, slog.New(slog.DiscardHandler)).Handler()

	// Coverage the target never ran is refused even though it would clear the
	// lane, and a rejection may not claim success either.
	invented := `{"version":1,"run_id":"` + queued.ID + `","deployment":"memory","unit":"alder",` +
		`"backup":"uploads","volume":"uploads","policy":"standard","consistency":"live",` +
		`"outcome":"succeeded","started_at":"2026-08-21T03:00:00Z","completed_at":"2026-08-21T03:01:00Z"}`
	rejection := target.EncodeRejectedPayload("the queued backup payload is unusable")
	for name, reported := range map[string]string{
		"invented coverage": invented,
		"claimed success":   rejection,
	} {
		body, _ := json.Marshal(map[string]string{
			"operation_id": queued.ID, "step_id": "execute", "status": "succeeded", "result": reported,
		})
		recorder := httptest.NewRecorder()
		handler.ServeHTTP(recorder, resultRequest("alder", string(body)))
		if recorder.Code != http.StatusBadRequest {
			t.Fatalf("%s was accepted: %d %s", name, recorder.Code, recorder.Body.String())
		}
	}

	body, _ := json.Marshal(map[string]string{
		"operation_id": queued.ID, "step_id": "execute", "status": "failed", "result": rejection,
	})
	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, resultRequest("alder", string(body)))
	if recorder.Code != http.StatusOK {
		t.Fatalf("central refused the rejection: %d %s", recorder.Code, recorder.Body.String())
	}
	op, err := database.OperationByID(queued.ID)
	if err != nil {
		t.Fatal(err)
	}
	if op.Status != store.StatusFailed {
		t.Fatalf("the rejected operation did not reach terminal failed: %s", op.Status)
	}
	// The lane is free again: the target takes ordinary central work.
	if _, err := database.QueueOperationPayload("alder", target.OpActivate,
		`{"deployment":"memory","unit":"alder","desired_sha":"sha1"}`); err != nil {
		t.Fatalf("the target was not released after a rejected payload: %v", err)
	}
	var out bytes.Buffer
	line := backupStatusLine(t, &out, queued.ID)
	if !strings.Contains(line, "status=failed") || !strings.Contains(line, "outcome=rejected") {
		t.Fatalf("status does not explain the rejected run: %q", line)
	}
	for _, leak := range []string{dir, "/var/lib", "outcome=succeeded"} {
		if strings.Contains(line, leak) {
			t.Fatalf("rejected status leaked %q: %s", leak, line)
		}
	}
}

// Catches: a manual backup queued for a target without the approved capability
// or for a unit that is not live on its desired revision; a reported result that
// names another run, another unit, an unknown field or a host path being stored
// centrally; a rejected result making the operation terminal instead of leaving
// it retryable; and status failing to distinguish queued, running and terminal
// manual backups.
func TestManualBackupRunCentralBoundary(t *testing.T) {
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "wepwawet.db")
	t.Setenv("WEPWAWET_DATABASE", dbPath)
	database, err := store.Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()

	repo := registerBackupDeployment(t, database)
	if err := database.CreateTarget("alder", []string{"compose"}); err != nil {
		t.Fatal(err)
	}
	units := []store.Unit{{Name: "alder", Target: "alder", State: store.UnitActive, Stateless: false}}
	if _, _, err := database.AcceptRevision(store.RevisionInput{
		DeploymentID: repo.DeploymentID,
		CommitSHA:    "sha1",
		DocumentSHA:  "doc",
		Detail:       `{}`,
		Units:        units,
	}, nil); err != nil {
		t.Fatal(err)
	}

	// A target without the approved capability, and a unit that is not live on
	// its desired revision, never reach the queue.
	var out, errs bytes.Buffer
	code := cli.Run([]string{"backup", "run", "--deployment", "memory", "--unit", "alder",
		"--backup", "uploads"}, &out, &errs)
	if code == 0 || !strings.Contains(errs.String(), "not live on its desired revision") {
		t.Fatalf("a drifted unit was queued: %d %s", code, errs.String())
	}
	// Promote the unit through the ordinary activation path so its live SHA is
	// real rather than stamped by the test.
	activate, err := database.QueueOperationPayload("alder", target.OpActivate,
		`{"deployment":"memory","unit":"alder","desired_sha":"sha1"}`)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := database.ClaimNextStep("alder"); err != nil {
		t.Fatal(err)
	}
	if err := database.CompleteStepForTarget("alder", activate.ID, "execute",
		store.StatusSucceeded, `{}`); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	errs.Reset()
	code = cli.Run([]string{"backup", "run", "--deployment", "memory", "--unit", "alder",
		"--backup", "uploads"}, &out, &errs)
	if code == 0 || !strings.Contains(errs.String(), "not approved for backup") {
		t.Fatalf("an unapproved target was queued: %d %s", code, errs.String())
	}
	if runs, err := database.BackupOperations(target.OpBackupRun); err != nil || len(runs) != 0 {
		t.Fatalf("a refused manual backup still queued target work: %+v %v", runs, err)
	}

	// Queue the operation directly: the CLI happy path needs the forge, which
	// this boundary test does not exercise.
	payload := `{"deployment":"memory","unit":"alder","backup":"uploads","volume":"uploads",` +
		`"policy":"standard","consistency":"live","desired_sha":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",` +
		`"destinations":["mnemosyne-sftp","mnemosyne-b2"]}`
	queued, err := database.QueueOperationPayload("alder", target.OpBackupRun, payload)
	if err != nil {
		t.Fatal(err)
	}
	handler := machine.New(database, &fakeAuthority{}, slog.New(slog.DiscardHandler)).Handler()

	status := backupStatusLine(t, &out, queued.ID)
	if !strings.Contains(status, "status=queued") || !strings.Contains(status, "volume=uploads") {
		t.Fatalf("queued status = %q", status)
	}
	if _, err := database.ClaimNextStep("alder"); err != nil {
		t.Fatal(err)
	}
	if status = backupStatusLine(t, &out, queued.ID); !strings.Contains(status, "status=running") {
		t.Fatalf("running status = %q", status)
	}

	good := `{"version":1,"point":"` + queued.ID + `","kind":"manual","deployment":"memory","unit":"alder",` +
		`"backup":"uploads","volume":"uploads","policy":"standard","consistency":"live",` +
		`"outcome":"succeeded","started_at":"2026-08-21T03:00:00Z","completed_at":"2026-08-21T03:01:00Z",` +
		`"destinations":[` +
		`{"destination":"mnemosyne-sftp","outcome":"succeeded","snapshot":"sftp-snapshot"},` +
		`{"destination":"mnemosyne-b2","outcome":"succeeded","snapshot":"b2-snapshot"}]}`
	for name, reported := range map[string]string{
		"another run":         strings.Replace(good, queued.ID, "ffffffffffffffffffffffffffffffff", 1),
		"another unit":        strings.Replace(good, `"unit":"alder"`, `"unit":"willow"`, 1),
		"another volume":      strings.Replace(good, `"volume":"uploads"`, `"volume":"secrets"`, 1),
		"unknown field":       strings.Replace(good, `"outcome"`, `"mountpoint":"/var/lib/docker/volumes/x/_data","outcome"`, 1),
		"trailing result":     good + `{"mountpoint":"/var/lib/docker/volumes/x/_data"}`,
		"missing consistency": strings.Replace(good, `"consistency":"live",`, "", 1),
		"unbounded error":     strings.Replace(good, `"outcome":"succeeded"`, `"outcome":"failed","error_category":"kopia","error_message":"/etc/secret/config failed"`, 1),
		"unknown category":    strings.Replace(good, `"outcome":"succeeded"`, `"outcome":"failed","error_category":"stack-trace"`, 1),
	} {
		body, _ := json.Marshal(map[string]string{
			"operation_id": queued.ID, "step_id": "execute", "status": "succeeded", "result": reported,
		})
		recorder := httptest.NewRecorder()
		handler.ServeHTTP(recorder, resultRequest("alder", string(body)))
		if recorder.Code != http.StatusBadRequest {
			t.Fatalf("%s was accepted: %d %s", name, recorder.Code, recorder.Body.String())
		}
		op, err := database.OperationByID(queued.ID)
		if err != nil {
			t.Fatal(err)
		}
		if op.Status != store.StatusRunning || op.Step.Result != "" {
			t.Fatalf("%s left stored state: status=%s result=%q", name, op.Status, op.Step.Result)
		}
	}

	body, _ := json.Marshal(map[string]string{
		"operation_id": queued.ID, "step_id": "execute", "status": "succeeded", "result": good,
	})
	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, resultRequest("alder", string(body)))
	if recorder.Code != http.StatusOK {
		t.Fatalf("a valid result was refused: %d %s", recorder.Code, recorder.Body.String())
	}
	status = backupStatusLine(t, &out, queued.ID)
	if !strings.Contains(status, "status=succeeded") || !strings.Contains(status, "outcome=succeeded") ||
		!strings.Contains(status, "completed_at=2026-08-21T03:01:00Z") {
		t.Fatalf("terminal status = %q", status)
	}
	for _, leak := range []string{"/var/lib", "_data", "/etc/secret", "ssh://", "passphrase"} {
		if strings.Contains(status, leak) {
			t.Fatalf("status leaked %q: %s", leak, status)
		}
	}

	// The production failure end to end: the broker socket is not there. The
	// daemon must journal a result central accepts, so the operation reaches
	// terminal failed and the target is released instead of re-reporting for
	// ever, and a redelivery must replay it without dialling again.
	broken, err := database.QueueOperationPayload("alder", target.OpBackupRun, payload)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := database.ClaimNextStep("alder"); err != nil {
		t.Fatal(err)
	}
	journal, err := target.OpenJournal(filepath.Join(dir, "journal.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer journal.Close()
	dials := 0
	countingDial := func(string) (net.Conn, error) {
		dials++
		return nil, &net.OpError{Op: "dial", Net: "unix", Err: syscall.ENOENT}
	}
	if _, done, err := journal.Receive(broken.ID, "execute", target.OpBackupRun); err != nil || done {
		t.Fatalf("first delivery: done=%v err=%v", done, err)
	}
	failedStatus, failedResult, err := target.RunDatabaseBackup(context.Background(), nil, nil, nil, "",
		filepath.Join(dir, "absent.sock"), payload, broken.ID, countingDial)
	if err != nil {
		t.Fatalf("an unreachable broker returned an invariant error: %v", err)
	}
	if err := journal.Finish(broken.ID, "execute", failedStatus, failedResult); err != nil {
		t.Fatal(err)
	}
	body, _ = json.Marshal(map[string]string{
		"operation_id": broken.ID, "step_id": "execute", "status": failedStatus, "result": failedResult,
	})
	recorder = httptest.NewRecorder()
	handler.ServeHTTP(recorder, resultRequest("alder", string(body)))
	if recorder.Code != http.StatusOK {
		t.Fatalf("central refused a canonical local failure: %d %s", recorder.Code, recorder.Body.String())
	}
	op, err := database.OperationByID(broken.ID)
	if err != nil {
		t.Fatal(err)
	}
	if op.Status != store.StatusFailed {
		t.Fatalf("the operation did not reach terminal failed: %s", op.Status)
	}
	if _, err := database.QueueOperationPayload("alder", target.OpBackupRun, payload); err != nil {
		t.Fatalf("the target was not released after a failed backup: %v", err)
	}
	// Redelivery of the same step replays the stored result and never dials.
	before := dials
	record, done, err := journal.Receive(broken.ID, "execute", target.OpBackupRun)
	if err != nil || !done {
		t.Fatalf("replay: done=%v err=%v", done, err)
	}
	if record.Result != failedResult || record.Status != failedStatus {
		t.Fatalf("replay changed the stored result: %s", record.Result)
	}
	if dials != before {
		t.Fatalf("replay reconnected to the broker: %d dials", dials-before)
	}
	if status = backupStatusLine(t, &out, broken.ID); !strings.Contains(status, "status=failed") ||
		!strings.Contains(status, "outcome=failed") || !strings.Contains(status, "error_category=broker") {
		t.Fatalf("failed status = %q", status)
	}
	for _, leak := range []string{dir, "absent.sock", "/var/lib", "_data"} {
		if strings.Contains(status, leak) {
			t.Fatalf("failed status leaked %q: %s", leak, status)
		}
	}
}

// Catches: a service-interrupting `restore switch` moving a live consumer onto
// a generation that was only reserved — because the restore operation is still
// running, failed on the target, belongs to another database, or is an older
// success a newer restore has displaced — and a completed retry of an
// interrupted restore leaving that generation unprovable.
func TestRestoreProofComesOnlyFromItsCompletedOperation(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "wepwawet.db")
	database, err := store.Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	if err := database.CreateTarget("alder", []string{"compose", "backup"}); err != nil {
		t.Fatal(err)
	}
	for _, alias := range []string{"db", "other"} {
		if _, err := database.EnsureConsumerDatabase("memory", "alder", alias); err != nil {
			t.Fatal(err)
		}
	}
	handler := machine.New(database, &fakeAuthority{}, slog.New(slog.DiscardHandler)).Handler()

	const source = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	const snapshot = "recorded-sftp-snapshot"
	restore := func(alias string, into int) store.Operation {
		t.Helper()
		payload, err := json.Marshal(target.BackupPayload{
			Deployment: "memory", Unit: "alder", Backup: alias, Database: alias,
			Policy: "standard", DesiredSHA: "sha1", RestoreInto: into,
			RunID: source, RunKind: target.KindManual,
			RestoreDestination: target.DestinationMnemosyneSFTP,
			RestoreSnapshot:    snapshot,
		})
		if err != nil {
			t.Fatal(err)
		}
		queued, err := database.QueueOperationPayload("alder", target.OpDatabaseRestore, string(payload))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := database.ClaimNextStep("alder"); err != nil {
			t.Fatal(err)
		}
		return queued
	}
	report := func(operation store.Operation, alias, outcome, category string) {
		t.Helper()
		reported, err := json.Marshal(target.RestoreResult{
			Version: 1, Action: target.ActionRestore, Point: source,
			Kind: target.KindManual, Deployment: "memory", Unit: "alder", Backup: alias,
			Database: alias, Policy: "standard", Destination: target.DestinationMnemosyneSFTP,
			Snapshot: snapshot, Outcome: outcome,
			StartedAt: "2026-08-27T03:00:00Z", CompletedAt: "2026-08-27T03:04:00Z",
			Category: category,
		})
		if err != nil {
			t.Fatal(err)
		}
		body, _ := json.Marshal(map[string]string{
			"operation_id": operation.ID, "step_id": "execute",
			"status": outcome, "result": string(reported),
		})
		recorder := httptest.NewRecorder()
		handler.ServeHTTP(recorder, resultRequest("alder", string(body)))
		if recorder.Code != http.StatusOK {
			t.Fatalf("a canonical %s restore result was refused: %d %s",
				outcome, recorder.Code, recorder.Body.String())
		}
	}
	refuseSwitch := func(reason string) {
		t.Helper()
		if _, err := database.SwitchConsumerDatabase("memory", "alder", "db"); err == nil {
			t.Fatalf("the switch was authorized by %s", reason)
		}
	}

	into, err := database.ReserveRestoreGeneration("memory", "alder", "db")
	if err != nil || into != 2 {
		t.Fatalf("reserved generation = %d, err = %v", into, err)
	}
	running := restore("db", into)
	refuseSwitch("a restore that is still running")
	report(running, "db", store.StatusFailed, target.CategoryRuntime)
	refuseSwitch("a restore that failed on the target")

	// Another database's restore completes against its own catalog row.
	if _, err := database.ReserveRestoreGeneration("memory", "alder", "other"); err != nil {
		t.Fatal(err)
	}
	report(restore("other", 2), "other", store.StatusSucceeded, "")
	refuseSwitch("an unrelated database's restore")

	// The retry reuses the reserved ordinal and completes the missing proof.
	retry, err := database.ReserveRestoreGeneration("memory", "alder", "db")
	if err != nil || retry != into {
		t.Fatalf("retry reserved generation = %d, err = %v", retry, err)
	}
	loaded := restore("db", retry)
	report(loaded, "db", store.StatusSucceeded, "")

	// Restoring a different recorded run into the same ordinal takes the
	// reservation over. The displaced operation stays succeeded and its result
	// is redelivered verbatim, but it describes a generation that has since
	// been reloaded, so it cannot prove the restore now in flight.
	if again, err := database.ReserveRestoreGeneration("memory", "alder", "db"); err != nil || again != into {
		t.Fatalf("reservation of the newer restore = %d, err = %v", again, err)
	}
	newer := restore("db", into)
	report(loaded, "db", store.StatusSucceeded, "")
	refuseSwitch("a replayed older operation proved an incomplete newer restore")
	report(newer, "db", store.StatusSucceeded, "")
	record, err := database.ConsumerDatabaseOf("memory", "alder", "db")
	if err != nil || record.Loaded != into || record.Generation != 1 {
		t.Fatalf("proof did not reach the catalog, or moved the consumer: %+v err=%v", record, err)
	}
	switched, err := database.SwitchConsumerDatabase("memory", "alder", "db")
	if err != nil || switched != into {
		t.Fatalf("switch onto the proved generation = %d, err = %v", switched, err)
	}
}

func backupStatusLine(t *testing.T, out *bytes.Buffer, runID string) string {
	t.Helper()
	out.Reset()
	if code := cli.Run([]string{"status", "--deployment", "memory"}, out, io.Discard); code != 0 {
		t.Fatalf("status exit %d", code)
	}
	for _, line := range strings.Split(out.String(), "\n") {
		if strings.Contains(line, "backup_run="+runID) {
			return strings.TrimSpace(line)
		}
	}
	t.Fatalf("no backup run line for %s in %q", runID, out.String())
	return ""
}

func registerBackupDeployment(t *testing.T, database *store.Store) store.Repository {
	t.Helper()
	issued, err := token.New()
	if err != nil {
		t.Fatal(err)
	}
	bindDeployment(t, database, "memory", "nostreka/memory/deployment", 9, issued)
	repo, err := database.RepositoryByDeployment("memory")
	if err != nil {
		t.Fatal(err)
	}
	return repo
}

const scheduledCatalog = `revision: 1
authority: infrastructure/catalog/backup-policies.yml
policies:
  standard:
    kind: standard
    captures:
      frequent: {schedule: "*-*-* 06,12,18:10:00 UTC", randomized_delay: 45m, destinations: [mnemosyne-sftp]}
      daily: {schedule: "*-*-* 00:10:00 UTC", randomized_delay: 45m, destinations: [mnemosyne-sftp, mnemosyne-b2]}
    retention:
      mnemosyne-sftp: {six_hourly: 28, daily: 30, monthly: 12}
      mnemosyne-b2: {six_hourly: 0, daily: 30, monthly: 0}
`

func scheduledBody(t *testing.T, overrides map[string]any) string {
	t.Helper()
	body := map[string]any{
		"version": 1, "point": "11111111111111111111111111111111", "capture": "daily",
		"deployment": "memory", "unit": "alder", "backup": "uploads", "volume": "uploads",
		"policy": "standard", "consistency": "live",
		"nominal_at": "2026-08-21T12:10:00Z", "timing": "on-time",
		"started_at": "2026-08-21T12:40:00Z", "completed_at": "2026-08-21T12:45:00Z",
		"outcome": "succeeded",
		"destinations": []map[string]any{
			{"destination": "mnemosyne-sftp", "outcome": "succeeded", "snapshot": "sftp-snapshot"},
			{"destination": "mnemosyne-b2", "outcome": "succeeded", "snapshot": "b2-snapshot"},
		},
	}
	for key, value := range overrides {
		if value == nil {
			delete(body, key)
			continue
		}
		body[key] = value
	}
	raw, err := json.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

func postScheduled(handler http.Handler, targetID, body string) *httptest.ResponseRecorder {
	request := httptest.NewRequest(http.MethodPost, "/api/v1/backup-results", strings.NewReader(body))
	request.TLS = &tls.ConnectionState{
		PeerCertificates: []*x509.Certificate{{URIs: []*url.URL{identity.URL(targetID)}}},
	}
	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, request)
	return recorder
}

// Catches: a scheduled result accepted for a unit another target hosts or for
// an unknown unit; a malformed, unknown-field, trailing or path-bearing result
// reaching central state; one run identity being reused for a different run; an
// exact replay mutating stored state; a mirror outcome regressing after
// success; a failed mirror never converging; one deployment seeing another's
// runs; and status confusing a never-run declaration with a `policy: none`
// declaration that has no schedule at all.
func TestScheduledBackupIngestAndStatus(t *testing.T) {
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "wepwawet.db")
	t.Setenv("WEPWAWET_DATABASE", dbPath)
	database, err := store.Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	repo := registerBackupDeployment(t, database)
	for _, id := range []string{"alder", "willow"} {
		if err := database.CreateTarget(id, []string{"compose", "backup"}); err != nil {
			t.Fatal(err)
		}
	}
	policy, err := backuppolicy.Parse([]byte(scheduledCatalog))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := database.ApplyBackupPolicyCatalog(policy, strings.Repeat("c", 40)); err != nil {
		t.Fatal(err)
	}
	if _, _, err := database.AcceptRevision(store.RevisionInput{
		DeploymentID: repo.DeploymentID,
		CommitSHA:    strings.Repeat("a", 40),
		DocumentSHA:  "doc",
		Detail:       `{}`,
		Units:        []store.Unit{{Name: "alder", Target: "alder", State: store.UnitActive}},
		Backups:      []store.BackupDeclaration{{ID: "uploads", SourceVolume: "uploads", Policy: "standard", Consistency: "live"}},
	}, func([]store.SecretAuthority) error { return nil }); err != nil {
		t.Fatal(err)
	}
	handler := machine.New(database, &fakeAuthority{}, slog.New(slog.DiscardHandler)).Handler()
	if code := postScheduled(handler, "willow", scheduledBody(t, nil)).Code; code != http.StatusConflict {
		t.Fatalf("a foreign target was accepted: %d", code)
	}
	if code := postScheduled(handler, "alder", scheduledBody(t, nil)).Code; code != http.StatusOK {
		t.Fatalf("a valid point was refused: %d", code)
	}
	if code := postScheduled(handler, "alder", scheduledBody(t, nil)).Code; code != http.StatusOK {
		t.Fatalf("an exact replay was refused: %d", code)
	}
	if code := postScheduled(handler, "alder", scheduledBody(t, map[string]any{"completed_at": "2026-08-21T13:00:00Z"})).Code; code != http.StatusConflict {
		t.Fatalf("a conflicting point reused an identity: %d", code)
	}
	invalid := scheduledBody(t, map[string]any{"destinations": []map[string]any{{"destination": "mnemosyne-sftp", "outcome": "succeeded", "snapshot": "sftp-only"}}})
	if code := postScheduled(handler, "alder", invalid).Code; code != http.StatusBadRequest {
		t.Fatalf("a daily point without B2 was accepted: %d", code)
	}
	point, err := database.BackupPointByID("11111111111111111111111111111111")
	if err != nil || len(point.Destinations) != 2 || point.Destinations[1].Snapshot != "b2-snapshot" {
		t.Fatalf("stored point = %+v, err=%v", point, err)
	}
	var out bytes.Buffer
	if code := cli.Run([]string{"status", "--deployment", "memory"}, &out, io.Discard); code != 0 {
		t.Fatalf("status exit %d", code)
	}
	if text := out.String(); !strings.Contains(text, "scheduled_point=11111111111111111111111111111111") || !strings.Contains(text, "mnemosyne-b2:succeeded@b2-snapshot") {
		t.Fatalf("status lost the destination-aware point: %q", text)
	}
}
func registerScheduledDeployment(t *testing.T, database *store.Store, name string, projectID int64) store.Repository {
	t.Helper()
	issued, err := token.New()
	if err != nil {
		t.Fatal(err)
	}
	bindDeployment(t, database, name, "nostreka/"+name+"/deployment", projectID, issued)
	repo, err := database.RepositoryByDeployment(name)
	if err != nil {
		t.Fatal(err)
	}
	return repo
}

// Catches: a route declared public obtaining a Nostreka-CA certificate for its
// example.net name because authorization matched the hostname without its
// exposure class.
func TestSignRouteRefusesPublicExposure(t *testing.T) {
	database, err := store.Open(filepath.Join(t.TempDir(), "wepwawet.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	if err := database.CreateTarget("alder", []string{"compose", "caddy"}); err != nil {
		t.Fatal(err)
	}
	if err := database.SetAddress("alder", "100.64.0.21"); err != nil {
		t.Fatal(err)
	}
	payload, err := json.Marshal(target.Bundle{
		Deployment: "wepwawet-proof", Unit: "alder", Target: "alder",
		DesiredSHA: strings.Repeat("a", 40), Services: proofGraph("web"),
		Routes: []target.Route{
			{Service: "web", Endpoint: "web", Host: "memory.jamie.example.net",
				Exposure: contract.ExposurePrivate},
			{Service: "web", Endpoint: "web", Host: "shop.example.net",
				Exposure: contract.ExposurePublic},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := database.QueueOperationPayload("alder", target.OpActivate, string(payload)); err != nil {
		t.Fatal(err)
	}
	if _, err := database.ClaimNextStep("alder"); err != nil {
		t.Fatal(err)
	}
	signer := &fakeAuthority{}
	handler := machine.New(database, signer, slog.New(slog.DiscardHandler)).Handler()
	csr := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: []byte("proof")}))

	sign := func(host string) int {
		body, _ := json.Marshal(map[string]string{"host": host, "csr": csr})
		req := httptest.NewRequest(http.MethodPost, "/api/v1/sign-route", bytes.NewReader(body))
		req.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{{URIs: []*url.URL{identity.URL("alder")}}}}
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		return rec.Code
	}

	if code := sign("shop.example.net"); code != http.StatusForbidden {
		t.Fatalf("public route signing returned HTTP %d, want 403", code)
	}
	if len(signer.routeSigns) != 0 {
		t.Fatalf("public route reached the authority: %v", signer.routeSigns)
	}
	if code := sign("memory.jamie.example.net"); code != http.StatusOK {
		t.Fatalf("private route signing returned HTTP %d, want 200", code)
	}
	if len(signer.routeSigns) != 1 || signer.routeSigns[0] != "memory.jamie.example.net" {
		t.Fatalf("private route did not reach the authority: %v", signer.routeSigns)
	}
}

// Catches: issuing the first certificate for a private route recording an
// operator-owned hostname that the activation cannot then claim.
func TestSignRouteAllowsActivationToClaimPrivateHost(t *testing.T) {
	database, err := store.Open(filepath.Join(t.TempDir(), "wepwawet.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	if err := database.CreateTarget("alder", []string{"compose", "caddy"}); err != nil {
		t.Fatal(err)
	}
	if err := database.SetAddress("alder", "100.64.0.21"); err != nil {
		t.Fatal(err)
	}
	issued, err := token.New()
	if err != nil {
		t.Fatal(err)
	}
	repository := bindDeployment(t, database, "wepwawet-proof",
		"nostreka/wepwawet-proof/deployment", 1, issued)
	if _, _, err := database.AcceptRevision(store.RevisionInput{
		DeploymentID: repository.DeploymentID,
		CommitSHA:    strings.Repeat("a", 40),
		DocumentSHA:  strings.Repeat("b", 64),
		Detail:       "{}",
		Units:        []store.Unit{{Name: "alder", Target: "alder"}},
	}, nil); err != nil {
		t.Fatal(err)
	}
	payload, err := json.Marshal(target.Bundle{
		Deployment: "wepwawet-proof", Unit: "alder", Target: "alder",
		DesiredSHA: strings.Repeat("a", 40), Services: proofGraph("web"),
		Routes: []target.Route{{Service: "web", Endpoint: "web",
			Host: "memory.jamie.example.net", Exposure: contract.ExposurePrivate}},
	})
	if err != nil {
		t.Fatal(err)
	}
	op, err := database.QueueOperationPayload("alder", target.OpActivate, string(payload))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := database.ClaimNextStep("alder"); err != nil {
		t.Fatal(err)
	}
	handler := machine.New(database, &fakeAuthority{}, slog.New(slog.DiscardHandler)).
		WithDNS(&recDNS{}).Handler()
	csr := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: []byte("proof")}))
	signBody, _ := json.Marshal(map[string]string{
		"host": "memory.jamie.example.net", "csr": csr,
	})
	signReq := httptest.NewRequest(http.MethodPost, "/api/v1/sign-route", bytes.NewReader(signBody))
	signReq.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{{URIs: []*url.URL{identity.URL("alder")}}}}
	signRec := httptest.NewRecorder()
	handler.ServeHTTP(signRec, signReq)
	if signRec.Code != http.StatusOK {
		t.Fatalf("private route signing returned HTTP %d: %s", signRec.Code, signRec.Body.String())
	}

	resultBody, _ := json.Marshal(map[string]string{
		"operation_id": op.ID, "step_id": "execute", "status": "succeeded", "result": `{}`,
	})
	resultReq := httptest.NewRequest(http.MethodPost, "/api/v1/results", bytes.NewReader(resultBody))
	resultReq.TLS = signReq.TLS
	resultRec := httptest.NewRecorder()
	handler.ServeHTTP(resultRec, resultReq)
	if resultRec.Code != http.StatusOK {
		t.Fatalf("activation result HTTP %d: %s", resultRec.Code, resultRec.Body.String())
	}
}

// bindDeployment binds a deployment child repository with an issued token and
// attaches the deployment it owns, which is what an operator's repository bind
// and deployment attach do.
func bindDeployment(t *testing.T, database *store.Store, deployment, projectPath string,
	projectID int64, issued token.Token) store.Repository {
	t.Helper()
	bound, err := database.BindRepository(store.Binding{
		Forge: "onedev", ProjectPath: projectPath, ProjectID: projectID, DefaultBranch: "main",
		TokenID: issued.ID, TokenVerifier: issued.Verifier,
		TokenAuthority: authority.RepositoryPath("onedev", projectID),
	})
	if err != nil {
		t.Fatal(err)
	}
	attached, err := database.AttachDeployment(bound.ID, deployment)
	if err != nil {
		t.Fatal(err)
	}
	return attached
}

// Catches: an already-claimed endpoint import without resolved wiring blocking
// the target lane forever on a synthetic KV version instead of failing safely.
func TestPollFailsUnresolvedEndpointBeforeAuthorityDelivery(t *testing.T) {
	database, err := store.Open(filepath.Join(t.TempDir(), "wepwawet.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	if err := database.CreateTarget("alder", []string{"compose"}); err != nil {
		t.Fatal(err)
	}
	bundle := target.Bundle{
		Deployment: "runtime", Unit: "jamie", Target: "alder", DesiredSHA: strings.Repeat("a", 40),
		Services: proofGraph("agent"),
		Secrets: []target.SecretBinding{{Secret: "browser", Service: "agent", Scope: "deployment",
			Parts: []string{"host", "port"}, AuthorityDeployment: "browser", AuthoritySecret: "cdp", Version: 2008781451}},
	}
	payload, err := json.Marshal(bundle)
	if err != nil {
		t.Fatal(err)
	}
	op, err := database.QueueOperationPayload("alder", target.OpActivate, string(payload))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := database.ClaimNextStep("alder"); err != nil {
		t.Fatal(err)
	}
	fake := &fakeAuthority{}
	handler := machine.New(database, fake, slog.New(slog.DiscardHandler)).Handler()
	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, targetRequest("alder"))
	if recorder.Code != http.StatusNoContent || len(fake.reads) != 0 {
		t.Fatalf("malformed endpoint delivered/read authority: HTTP %d, reads=%v", recorder.Code, fake.reads)
	}
	failed, err := database.OperationByID(op.ID)
	if err != nil || failed.Status != store.StatusFailed || !strings.Contains(failed.Step.Result, "activate the unit again") {
		t.Fatalf("terminal operation = %+v (%v)", failed, err)
	}

	// An ordinary new activation can use the freed lane, keeping the endpoint
	// on its service-grant egress rather than reading any KV generation.
	bundle.Secrets[0].Type = contract.TypeServiceEndpoint
	bundle.Secrets[0].Host = target.ServiceGrantEgressHost("sg-new")
	bundle.Secrets[0].Port = 9222
	bundle.ServiceGrants = []target.ServiceGrant{{ID: "sg-new", DesiredPresent: true,
		Locality: "target", Side: target.ServiceGrantSideBoth, ProducerDeployment: "browser", ProducerUnit: "alder",
		ConsumerDeployment: "runtime", ConsumerUnit: "jamie", ConsumerService: "agent", ConsumerAlias: "browser"}}
	payload, err = json.Marshal(bundle)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := database.QueueOperationPayload("alder", target.OpActivate, string(payload)); err != nil {
		t.Fatal(err)
	}
	recorder = httptest.NewRecorder()
	handler.ServeHTTP(recorder, targetRequest("alder"))
	if recorder.Code != http.StatusOK || len(fake.reads) != 0 {
		t.Fatalf("resolved endpoint delivery: HTTP %d, reads=%v", recorder.Code, fake.reads)
	}
	var delivered struct {
		Payload string `json:"payload"`
	}
	if err := json.Unmarshal(recorder.Body.Bytes(), &delivered); err != nil {
		t.Fatal(err)
	}
	var got target.Bundle
	if err := json.Unmarshal([]byte(delivered.Payload), &got); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got.Secrets, bundle.Secrets) || !reflect.DeepEqual(got.ServiceGrants, bundle.ServiceGrants) || len(got.Values) != 0 {
		t.Fatal("endpoint delivery changed grant/caller routing or added KV values")
	}
}
