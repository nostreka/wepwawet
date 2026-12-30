package executor

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"log/slog"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nostreka/wepwawet/internal/apppackage"
	"github.com/nostreka/wepwawet/internal/identity"
	"github.com/nostreka/wepwawet/internal/machine"
	"github.com/nostreka/wepwawet/internal/store"
	"github.com/nostreka/wepwawet/internal/target"
)

// Catches: a held artifact download suppressing authenticated executor liveness
// or freezing its inventory, while a second mutation starts or observation
// survives executor shutdown.
func TestRunObservesWhileArtifactDownloadIsHeld(t *testing.T) {
	cfg := Config{Home: t.TempDir(), StateDir: t.TempDir(),
		Log: slog.New(slog.NewTextHandler(io.Discard, nil)), ServerName: "example.com"}
	files := target.StateFiles(cfg.StateDir)
	boundary, clientRoots := writeExecutorIdentity(t, files)
	requested, _ := observerArtifact(t)
	payload, err := json.Marshal(requested)
	if err != nil {
		t.Fatal(err)
	}
	firstHeartbeat := make(chan struct{})
	heartbeats := make(chan machine.ExecutorFacts, 8)
	artifactStarted := make(chan struct{})
	artifactStopped := make(chan struct{})
	var polls, downloads, reports atomic.Int32
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if len(r.TLS.PeerCertificates) != 1 || len(r.TLS.PeerCertificates[0].URIs) != 1 ||
			r.TLS.PeerCertificates[0].URIs[0].String() != boundary.String() {
			t.Error("request did not use the enrolled executor boundary")
			w.WriteHeader(http.StatusForbidden)
			return
		}
		switch {
		case r.URL.Path == "/api/v1/executor-heartbeat":
			var facts machine.ExecutorFacts
			if err := json.NewDecoder(r.Body).Decode(&facts); err != nil {
				t.Error(err)
				return
			}
			heartbeats <- facts
			select {
			case <-firstHeartbeat:
			default:
				close(firstHeartbeat)
			}
			w.WriteHeader(http.StatusNoContent)
		case r.URL.Path == "/api/v1/poll":
			polls.Add(1)
			select {
			case <-firstHeartbeat:
			case <-r.Context().Done():
				return
			}
			json.NewEncoder(w).Encode(step{OperationID: "held", StepID: "execute",
				Type: store.OpInstallationSelect, Payload: string(payload)})
		case strings.HasPrefix(r.URL.Path, "/api/v1/artifacts/"):
			if downloads.Add(1) == 1 {
				close(artifactStarted)
			}
			<-r.Context().Done()
			close(artifactStopped)
		case r.URL.Path == "/api/v1/results":
			reports.Add(1)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	server.TLS = &tls.Config{MinVersion: tls.VersionTLS13, ClientAuth: tls.RequireAndVerifyClientCert,
		ClientCAs: clientRoots}
	server.StartTLS()
	defer server.Close()
	if err := os.WriteFile(files.CA,
		pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw}), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg.API = server.URL
	journal, err := target.OpenJournal(filepath.Join(cfg.StateDir, "journal.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer journal.Close()
	ctx, cancel := context.WithCancel(context.Background())
	finished := make(chan error, 1)
	go func() { finished <- Run(ctx, cfg, journal) }()
	joined := false
	defer func() {
		cancel()
		if joined {
			return
		}
		select {
		case <-finished:
		case <-time.After(5 * time.Second):
			t.Error("executor did not stop with its observer")
		}
	}()
	select {
	case <-artifactStarted:
	case <-time.After(5 * time.Second):
		t.Fatal("disposable executor did not start its held step")
	}
	select {
	case facts := <-heartbeats:
		if len(facts.Observed) != 0 {
			t.Fatalf("initial inventory = %+v", facts.Observed)
		}
	case <-time.After(time.Second):
		t.Fatal("initial heartbeat missing")
	}
	select {
	case facts := <-heartbeats:
		if len(facts.Observed) != 1 || facts.Observed[0].Deployment != "disposable" ||
			facts.Observed[0].Name != "app" || facts.Observed[0].Selected != "" {
			t.Fatalf("held-step heartbeat retained old or invented inventory: %+v", facts.Observed)
		}
	case <-time.After(executorHeartbeatInterval + 5*time.Second):
		t.Fatal("held artifact download suppressed executor heartbeat")
	}
	if polls.Load() != 1 || downloads.Load() != 1 || reports.Load() != 0 {
		t.Fatalf("held mutation was not serialized: polls=%d downloads=%d reports=%d",
			polls.Load(), downloads.Load(), reports.Load())
	}
	cancel()
	select {
	case <-artifactStopped:
	case <-time.After(5 * time.Second):
		t.Fatal("held download did not cancel")
	}
	select {
	case err := <-finished:
		joined = true
		if !errors.Is(err, context.Canceled) {
			t.Errorf("shutdown = %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("executor observation survived cancellation")
	}
}

// writeExecutorIdentity enrolls a disposable executor certificate in files and
// returns its boundary with the pool a fixture server verifies it against.
func writeExecutorIdentity(t *testing.T, files target.Files) (*url.URL, *x509.CertPool) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	boundary := identity.ExecutorURL("disposable", "owner")
	certificate := &x509.Certificate{SerialNumber: big.NewInt(1),
		URIs: []*url.URL{boundary}, NotBefore: time.Now().Add(-time.Hour),
		NotAfter:    time.Now().Add(30 * 24 * time.Hour),
		KeyUsage:    x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		IsCA:        true, BasicConstraintsValid: true}
	der, err := x509.CreateCertificate(rand.Reader, certificate, certificate, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	for name, body := range map[string][]byte{files.Cert: certPEM,
		files.Key: pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})} {
		if err := os.WriteFile(name, body, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	clientRoots := x509.NewCertPool()
	clientRoots.AppendCertsFromPEM(certPEM)
	return boundary, clientRoots
}

func observerArtifact(t *testing.T) (store.SelectionStep, []byte) {
	t.Helper()
	platform := runtime.GOOS + "/" + runtime.GOARCH
	variant, err := apppackage.Variant(platform)
	if err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "fixture"), []byte("#!/bin/sh\nexit 0\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	var packed bytes.Buffer
	if err := apppackage.Pack(root, apppackage.Manifest{Version: 1, Application: "fixture",
		Platform: platform, Commands: map[string]string{"fixture": "fixture"}}, &packed); err != nil {
		t.Fatal(err)
	}
	body := packed.Bytes()
	digest := sha256.Sum256(body)
	return store.SelectionStep{Deployment: "disposable", Installation: "app", Application: "fixture",
		Family: "fixture", Version: "v1", Variant: variant,
		Digest: "sha256:" + hex.EncodeToString(digest[:]), SourceCommit: strings.Repeat("a", 40)}, body
}

// Catches: a heartbeat sampled before selection arriving after its terminal
// result, regressing central's selected version and queuing another download.
func TestHeartbeatDeliveryPrecedesLaterSelectionResult(t *testing.T) {
	cfg := Config{Home: t.TempDir(), StateDir: t.TempDir(), observationMu: new(sync.Mutex),
		Log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	requested, body := observerArtifact(t)
	root := apppackage.Root(cfg.Home, requested.Application)
	if err := apppackage.Materialize(root, apppackage.Revision{Application: requested.Application,
		Version: requested.Version, Digest: requested.Digest, SourceCommit: requested.SourceCommit,
		Platform: runtime.GOOS + "/" + runtime.GOARCH}, func() (io.ReadCloser, error) {
		return io.NopCloser(bytes.NewReader(body)), nil
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := apppackage.Select(cfg.Home, requested.Application, requested.Version); err != nil {
		t.Fatal(err)
	}
	if err := remember(cfg, known{Deployment: requested.Deployment, Name: requested.Installation,
		Application: requested.Application}); err != nil {
		t.Fatal(err)
	}
	requested.Version = "v2"
	payload, _ := json.Marshal(requested)
	delivered := step{OperationID: "ordered", StepID: "execute", Type: store.OpInstallationSelect,
		Payload: string(payload)}
	heartbeatStarted, releaseHeartbeat := make(chan struct{}), make(chan struct{})
	resultArrived := make(chan struct{})
	var selected atomic.Value
	selected.Store("v1")
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/api/v1/executor-heartbeat":
			var facts machine.ExecutorFacts
			if err := json.NewDecoder(r.Body).Decode(&facts); err != nil ||
				len(facts.Observed) != 1 || facts.Observed[0].Selected != "v1" {
				t.Errorf("pre-selection heartbeat = %+v, %v", facts.Observed, err)
				return
			}
			close(heartbeatStarted)
			select {
			case <-releaseHeartbeat:
			case <-r.Context().Done():
				return
			}
			selected.Store(facts.Observed[0].Selected)
			w.WriteHeader(http.StatusNoContent)
		case strings.HasPrefix(r.URL.Path, "/api/v1/artifacts/"):
			w.Write(body)
		case r.URL.Path == "/api/v1/results":
			var report struct{ Status, Result string }
			var result store.SelectionResult
			if err := json.NewDecoder(r.Body).Decode(&report); err != nil {
				t.Error(err)
			}
			if err := json.Unmarshal([]byte(report.Result), &result); err != nil ||
				report.Status != target.StatusSucceeded || result.Selected != "v2" {
				t.Errorf("selection result = %+v, status=%s, error=%v", result, report.Status, err)
			}
			selected.Store(result.Selected)
			close(resultArrived)
			json.NewEncoder(w).Encode(target.ResultResponse{OperationID: delivered.OperationID,
				StepID: delivered.StepID, Status: report.Status})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer server.Close()
	cfg.API = server.URL
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	beatDone, stepDone := make(chan error, 1), make(chan error, 1)
	go func() { beatDone <- heartbeat(ctx, cfg, server.Client()) }()
	select {
	case <-heartbeatStarted:
	case <-ctx.Done():
		t.Fatal("heartbeat did not start")
	}
	journal, err := target.OpenJournal(filepath.Join(cfg.StateDir, "journal.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer journal.Close()
	go func() { stepDone <- handle(ctx, cfg, journal, server.Client(), delivered) }()
	// Mutation and its durable receipt must finish while the observation is held.
	for {
		record, terminal, err := journal.Receive(delivered.OperationID, delivered.StepID, delivered.Type)
		if err != nil {
			t.Fatal(err)
		}
		if terminal {
			if record.Status != target.StatusSucceeded {
				t.Fatalf("held heartbeat prevented selection: %+v", record)
			}
			break
		}
		select {
		case <-ctx.Done():
			t.Fatal("held heartbeat blocked mutation")
		case <-time.After(10 * time.Millisecond):
		}
	}
	select {
	case <-resultArrived:
		t.Fatal("selection result overtook the pre-selection heartbeat")
	case <-time.After(100 * time.Millisecond):
	}
	close(releaseHeartbeat)
	for _, finished := range []<-chan error{beatDone, stepDone} {
		select {
		case err := <-finished:
			if err != nil {
				t.Fatal(err)
			}
		case <-ctx.Done():
			t.Fatal("ordered observation and result did not finish")
		}
	}
	if got := selected.Load(); got != "v2" {
		t.Fatalf("old heartbeat regressed selected version to %v", got)
	}
}

// Catches: a process scan stalled by host load spending the heartbeat's whole
// budget so its POST starts expired and a live executor reads as unreachable,
// the host-wide scan repeating per installation, or an unfinished scan
// reported as an observation that nothing runs.
func TestHeartbeatDeliversWhenProcessObservationStalls(t *testing.T) {
	if heartbeatObservationBudget+heartbeatSendBudget > executorHeartbeatInterval {
		t.Fatal("one heartbeat sample does not fit its interval")
	}
	defer func(budget time.Duration, scan func(context.Context) (apppackage.ProcessScan, error)) {
		heartbeatObservationBudget, scanProcesses = budget, scan
	}(heartbeatObservationBudget, scanProcesses)
	heartbeatObservationBudget = 200 * time.Millisecond
	var scans atomic.Int32
	scanProcesses = func(ctx context.Context) (apppackage.ProcessScan, error) {
		scans.Add(1)
		<-ctx.Done()
		return apppackage.ProcessScan{}, ctx.Err()
	}
	cfg := Config{Home: t.TempDir(), StateDir: t.TempDir(),
		Log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	for _, application := range []string{"one", "two", "three"} {
		if err := remember(cfg, known{Deployment: "disposable", Name: application,
			Application: application}); err != nil {
			t.Fatal(err)
		}
	}
	reported := make(chan machine.ExecutorFacts, 1)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var facts machine.ExecutorFacts
		if err := json.NewDecoder(r.Body).Decode(&facts); err != nil {
			t.Error(err)
		}
		reported <- facts
	}))
	defer server.Close()
	cfg.API = server.URL
	if err := heartbeat(context.Background(), cfg, server.Client()); err != nil {
		t.Fatalf("stalled process observation cost the heartbeat: %v", err)
	}
	facts := <-reported
	if scans.Load() != 1 || len(facts.Observed) != 3 {
		t.Fatalf("scans=%d, observed=%+v", scans.Load(), facts.Observed)
	}
	for _, observed := range facts.Observed {
		if observed.RunningObserved || observed.Running != "" || observed.Ingress == nil ||
			observed.Ingress.Status != "unknown" || observed.Ingress.Processes != nil {
			t.Fatalf("unfinished scan reported as observed: %+v", observed)
		}
	}
}
