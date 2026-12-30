package machine_test

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/nostreka/wepwawet/internal/apppackage"
	"github.com/nostreka/wepwawet/internal/identity"
	"github.com/nostreka/wepwawet/internal/machine"
	"github.com/nostreka/wepwawet/internal/store"
	"github.com/nostreka/wepwawet/internal/target"
)

type memoryBlobs map[string]string

func (m memoryBlobs) Has(context.Context, string) (bool, error) { return true, nil }

func (m memoryBlobs) Put(context.Context, string, int64, io.Reader) error { return nil }

func (m memoryBlobs) Open(_ context.Context, digest string) (io.ReadCloser, int64, error) {
	body, found := m[digest]
	if !found {
		return nil, 0, os.ErrNotExist
	}
	return io.NopCloser(strings.NewReader(body)), int64(len(body)), nil
}

func (m memoryBlobs) Delete(context.Context, string) error { return nil }

func executorRequest(method, path, target, executor, body string) *http.Request {
	request := httptest.NewRequest(method, path, strings.NewReader(body))
	request.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{{
		URIs: []*url.URL{identity.ExecutorURL(target, executor)},
	}}}
	return request
}

// Catches: malformed or foreign host-unit ingress dropping later revision and
// current-health reports from an otherwise valid executor heartbeat.
func TestExecutorHeartbeatIsolatesMalformedHostIngress(t *testing.T) {
	database, err := store.Open(filepath.Join(t.TempDir(), "wepwawet.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	if err := database.CreateTarget("hickory", []string{"caddy"}); err != nil {
		t.Fatal(err)
	}
	if err := database.CreateExecutor("hickory", "jamie", store.KindUserLinux, "jamie", []string{store.CapabilityHostApplication}); err != nil {
		t.Fatal(err)
	}
	repository, err := database.BindRepository(store.Binding{Forge: "onedev", ProjectID: 89, ProjectPath: "nostreka/toolbox/deployment", DefaultBranch: "main", TokenID: "t", TokenVerifier: "v"})
	if err != nil {
		t.Fatal(err)
	}
	attached, err := database.AttachDeployment(repository.ID, "toolbox")
	if err != nil {
		t.Fatal(err)
	}
	digest := "sha256:" + strings.Repeat("0", 64)
	if _, _, err := database.ImportArtifact("toolbox", "1.0.1", "linux-amd64", digest, 1, "test", "https://example.invalid/toolbox", "test", digest); err != nil {
		t.Fatal(err)
	}
	units := []store.Unit{}
	for index, name := range []string{"bad", "good"} {
		units = append(units, store.Unit{Name: name, Target: "hickory", Executor: "jamie", Runtime: "host-application", HostApplication: "toolbox", HostFamily: "toolbox", HostVersion: "1.0.1", HostVariant: "linux-amd64", HostDigest: digest, HostPort: 13001 + index, State: store.UnitActive, Stateless: true})
	}
	if _, _, err := database.AcceptRevision(store.RevisionInput{DeploymentID: attached.DeploymentID, CommitSHA: "live", DocumentSHA: "doc", Detail: `{}`, Units: units}, nil); err != nil {
		t.Fatal(err)
	}
	activation, err := database.QueueOperationPayload("hickory", "host-route.activate", `{"deployment":"toolbox","unit":"good","target":"hickory","desired_sha":"live"}`)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := database.ClaimNextStep("hickory"); err != nil {
		t.Fatal(err)
	}
	if err := database.CompleteStepForTarget("hickory", activation.ID, "execute", store.StatusSucceeded, `{}`); err != nil {
		t.Fatal(err)
	}
	malformed := &apppackage.Ingress{Status: "observed", Processes: []apppackage.Process{{PID: 123, Version: "1.0.0"}}, Listeners: []apppackage.Listener{{PID: 999, Transport: "tcp", Address: "127.0.0.1", Port: 13001}}}
	body, err := json.Marshal(machine.ExecutorFacts{OS: "linux", Version: "test", Architecture: "amd64",
		HostUnits: []machine.ObservedHostUnit{
			{Deployment: "toolbox", Unit: "foreign", Ingress: malformed},
			{Deployment: "toolbox", Unit: "bad", Selected: "1.0.1", Running: []string{"1.0.0"}, RunningObserved: true, Ingress: malformed},
			{Deployment: "toolbox", Unit: "good", Selected: "1.0.1", Running: []string{"1.0.1"}, RunningObserved: true, Ingress: &apppackage.Ingress{Status: "observed", Processes: []apppackage.Process{{PID: 456, Version: "1.0.1"}}, Listeners: []apppackage.Listener{{PID: 456, Transport: "tcp", Address: "127.0.0.1", Port: 13002}}}},
		}, CurrentHealth: []target.HealthReport{{Deployment: "toolbox", Unit: "good", LiveSHA: "live", Status: target.HealthHealthy, Services: []target.ServiceHealth{{Service: "toolbox", Status: target.HealthHealthy, Reason: "loopback healthcheck passed"}}}},
	})
	if err != nil {
		t.Fatal(err)
	}
	handler := machine.New(database, &fakeAuthority{}, slog.New(slog.DiscardHandler)).Handler()
	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, executorRequest(http.MethodPost, "/api/v1/executor-heartbeat", "hickory", "jamie", string(body)))
	if recorder.Code != http.StatusOK {
		t.Fatalf("heartbeat HTTP %d: %s", recorder.Code, recorder.Body.String())
	}
	view, err := database.FleetView()
	if err != nil {
		t.Fatal(err)
	}
	if len(view.Deployments) != 1 || len(view.Deployments[0].Units) != 2 {
		t.Fatalf("fleet units: %+v", view.Deployments)
	}
	for _, unit := range view.Deployments[0].Units {
		if unit.HostApplication == nil || unit.HostApplication.SelectedVersion != "1.0.1" || len(unit.HostApplication.RunningVersions) != 1 {
			t.Fatalf("host revision lost: %+v", unit)
		}
		if unit.Unit == "bad" {
			if unit.HostApplication.RunningVersions[0] != "1.0.0" || unit.HostApplication.RuntimeIngress.Status != "unknown" || unit.HostApplication.RuntimeIngress.ObservedAt != nil {
				t.Fatalf("malformed ingress recorded or revision lost: %+v", unit.HostApplication)
			}
		}
		if unit.Unit == "good" {
			if unit.HostApplication.RuntimeIngress.Status != "observed" || unit.CurrentHealth.Status != store.HealthHealthy || unit.CurrentHealth.ObservedAt == nil {
				t.Fatalf("later valid observation lost: %+v", unit)
			}
		}
	}
}

// Catches: a subject credential being persisted in SQLite, delivered to a
// different executor, or omitted from the exact mTLS poll that owns it.
func TestExecutorPollMaterializesSubjectCredentialOnlyAtDelivery(t *testing.T) {
	database, err := store.Open(filepath.Join(t.TempDir(), "wepwawet.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	if err := database.CreateTarget("juniper", []string{"proof"}); err != nil {
		t.Fatal(err)
	}
	if err := database.CreateExecutor("juniper", "jamie", store.KindUserMacOS, "jamie",
		[]string{store.CapabilityAgentInstallation}); err != nil {
		t.Fatal(err)
	}
	binding := store.SubjectBinding{TargetID: "juniper", ExecutorID: "jamie", Binding: "onedev",
		AuthorityPath: "wepwawet/subject-bindings/juniper/jamie/onedev", AuthorityVersion: 2, TokenID: 7}
	if err := database.CreateSubjectBinding(binding); err != nil {
		t.Fatal(err)
	}
	op, queued, err := database.QueueSubjectBindingOperation(binding, false, false)
	if err != nil || !queued {
		t.Fatalf("queue = %+v %t (%v)", op, queued, err)
	}
	if strings.Contains(op.Step.Payload, secretValue) || strings.Contains(op.Step.Payload, `"value"`) {
		t.Fatalf("persisted payload contains credential: %s", op.Step.Payload)
	}
	handler := machine.New(database, &fakeAuthority{}, slog.New(slog.DiscardHandler)).Handler()

	wrong := httptest.NewRecorder()
	handler.ServeHTTP(wrong, executorRequest(http.MethodGet, "/api/v1/poll?wait=0",
		"juniper", "other", ""))
	if wrong.Code != http.StatusUnauthorized {
		t.Fatalf("other executor poll returned HTTP %d", wrong.Code)
	}

	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, executorRequest(http.MethodGet, "/api/v1/poll?wait=0",
		"juniper", "jamie", ""))
	if recorder.Code != http.StatusOK {
		t.Fatalf("poll HTTP %d: %s", recorder.Code, recorder.Body.String())
	}
	var delivered struct {
		Payload string `json:"payload"`
	}
	if err := json.Unmarshal(recorder.Body.Bytes(), &delivered); err != nil {
		t.Fatal(err)
	}
	var step store.SubjectBindingStep
	if err := json.Unmarshal([]byte(delivered.Payload), &step); err != nil {
		t.Fatal(err)
	}
	if step.Value != secretValue || step.Generation != 2 || step.Binding != "onedev" {
		t.Fatalf("delivered step = %+v", step)
	}
	stored, err := database.OperationByID(op.ID)
	if err != nil || strings.Contains(stored.Step.Payload, secretValue) || strings.Contains(stored.Step.Payload, `"value"`) {
		t.Fatalf("stored operation contains credential: %+v (%v)", stored, err)
	}
	maliciousResult, _ := json.Marshal(map[string]any{
		"operation_id": op.ID, "step_id": "execute", "status": store.StatusSucceeded,
		"result": `{"binding":"onedev","generation":2,"token":"smuggled"}`,
	})
	rejected := httptest.NewRecorder()
	handler.ServeHTTP(rejected, executorRequest(http.MethodPost, "/api/v1/results",
		"juniper", "jamie", string(maliciousResult)))
	if rejected.Code != http.StatusBadRequest {
		t.Fatalf("secret-bearing result returned HTTP %d: %s", rejected.Code, rejected.Body.String())
	}
	stored, err = database.OperationByID(op.ID)
	if err != nil || stored.Step.Result != "" {
		t.Fatalf("rejected result was persisted: %+v (%v)", stored.Step, err)
	}
}

// Catches: a separately enrolled user executor reaching a route that acts with
// the machine's authority, or downloading an artifact its own installations do
// not name.
func TestExecutorHoldsNoMachineAuthority(t *testing.T) {
	database, err := store.Open(filepath.Join(t.TempDir(), "wepwawet.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	if err := database.CreateTarget("hickory", []string{"caddy"}); err != nil {
		t.Fatal(err)
	}
	if err := database.SetAddress("hickory", "100.64.0.18"); err != nil {
		t.Fatal(err)
	}
	if err := database.CreateExecutor("hickory", "jamie", store.KindUserLinux, "jamie",
		[]string{store.CapabilityHostApplication}); err != nil {
		t.Fatal(err)
	}
	blobs := memoryBlobs{"sha256:one": "revision bytes"}
	handler := machine.New(database, &fakeAuthority{}, slog.New(slog.DiscardHandler)).
		WithArtifactStore(blobs).Handler()

	// A route certificate is machine authority: the executor identity is not
	// even a target, so the request never reaches the capability check.
	signBody, _ := json.Marshal(map[string]string{
		"host": "proof.example.net", "csr": csrPEM(t, "hickory"),
	})
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, executorRequest(http.MethodPost, "/api/v1/sign-route",
		"hickory", "jamie", string(signBody)))
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("sign-route for a user executor returned HTTP %d", rec.Code)
	}

	variant, err := apppackage.Variant("linux/amd64")
	if err != nil {
		t.Fatal(err)
	}
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, executorRequest(http.MethodGet,
		"/api/v1/artifacts/"+"seszat"+"/v1/"+variant, "hickory", "jamie", ""))
	if rec.Code != http.StatusForbidden {
		t.Fatalf("an unrequested artifact returned HTTP %d", rec.Code)
	}

	// With a declared installation whose desired revision is exactly this
	// artifact, the same request is authorized and streams the bytes.
	repository, err := database.BindRepository(store.Binding{
		Forge: "onedev", ProjectID: 8, ProjectPath: "nostreka/seszat/deployment",
		DefaultBranch: "main", TokenID: "t", TokenVerifier: "v",
	})
	if err != nil {
		t.Fatal(err)
	}
	attached, err := database.AttachDeployment(repository.ID, "nostreka-seszat")
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := database.AcceptRevision(store.RevisionInput{
		DeploymentID: attached.DeploymentID,
		CommitSHA:    "r1",
		DocumentSHA:  "doc",
		Detail:       `{}`,
		Installations: []store.Installation{{
			Name: "hickory", Application: "seszat", TargetID: "hickory",
			ExecutorID: "jamie", State: store.InstallationActive,
		}},
	}, func([]store.SecretAuthority) error { return nil }); err != nil {
		t.Fatal(err)
	}
	if _, _, err := database.PublishArtifact(repository.ID, repository.ProjectPath, strings.Repeat("1", 40),
		"seszat", "v1", variant, "sha256:one", 14); err != nil {
		t.Fatal(err)
	}
	if err := database.TouchExecutor("hickory", "jamie", "ubuntu", "24.04", "amd64"); err != nil {
		t.Fatal(err)
	}
	if _, err := database.ReconcileInstallations("nostreka-seszat", "", "", false); err != nil {
		t.Fatal(err)
	}
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, executorRequest(http.MethodGet,
		"/api/v1/artifacts/"+"seszat"+"/v1/"+variant, "hickory", "jamie", ""))
	if rec.Code != http.StatusOK || rec.Body.String() != "revision bytes" {
		t.Fatalf("desired artifact returned HTTP %d: %s", rec.Code, rec.Body.String())
	}

	// Advancing desired must not strand the exact operation already queued for
	// v1. Its payload remains the authority while queued and after delivery,
	// then stops granting access when the operation becomes terminal.
	blobs["sha256:two"] = "new revision bytes"
	if _, _, err := database.PublishArtifact(repository.ID, repository.ProjectPath, strings.Repeat("2", 40),
		"seszat", "v2", variant, "sha256:two", 18); err != nil {
		t.Fatal(err)
	}
	if _, err := database.ReconcileInstallations("nostreka-seszat", "", "", false); err != nil {
		t.Fatal(err)
	}
	for _, status := range []string{store.StatusQueued, store.StatusRunning} {
		rec = httptest.NewRecorder()
		handler.ServeHTTP(rec, executorRequest(http.MethodGet,
			"/api/v1/artifacts/"+"seszat"+"/v1/"+variant, "hickory", "jamie", ""))
		if rec.Code != http.StatusOK || rec.Body.String() != "revision bytes" {
			t.Fatalf("%s operation artifact returned HTTP %d: %s", status, rec.Code, rec.Body.String())
		}
		if status == store.StatusQueued {
			if _, err := database.ClaimNextExecutorStep("hickory", "jamie"); err != nil {
				t.Fatal(err)
			}
		}
	}
	operation, err := database.ClaimNextExecutorStep("hickory", "jamie")
	if err != nil {
		t.Fatal(err)
	}
	if err := database.CompleteStepForExecutor("hickory", "jamie", operation.OperationID,
		operation.StepKey, store.StatusFailed, `{"error":"proof"}`); err != nil {
		t.Fatal(err)
	}
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, executorRequest(http.MethodGet,
		"/api/v1/artifacts/"+"seszat"+"/v1/"+variant, "hickory", "jamie", ""))
	if rec.Code != http.StatusForbidden {
		t.Fatalf("terminal operation artifact returned HTTP %d", rec.Code)
	}
}
