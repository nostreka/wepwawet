package executor

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nostreka/wepwawet/internal/apppackage"
	"github.com/nostreka/wepwawet/internal/store"
	"github.com/nostreka/wepwawet/internal/target"
)

// Catches: shutdown freezing a partial installation as terminal across journal
// reopen, while an ordinary request timeout on a live executor stops being a
// visible terminal failure.
func TestHandleInterruptedDownloadResumesOnlyAfterExecutorShutdown(t *testing.T) {
	platform := runtime.GOOS + "/" + runtime.GOARCH
	variant, err := apppackage.Variant(platform)
	if err != nil {
		t.Fatal(err)
	}
	payloadRoot := t.TempDir()
	if err := os.WriteFile(filepath.Join(payloadRoot, "fixture"), []byte("#!/bin/sh\nexit 0\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	var packed bytes.Buffer
	if err := apppackage.Pack(payloadRoot, apppackage.Manifest{Version: 1, Application: "fixture",
		Platform: platform, Commands: map[string]string{"fixture": "fixture"}}, &packed); err != nil {
		t.Fatal(err)
	}
	body := packed.Bytes()
	digest := sha256.Sum256(body)
	payload, err := json.Marshal(store.SelectionStep{Deployment: "disposable", Installation: "app",
		Application: "fixture", Family: "fixture", Version: "v1", Variant: variant,
		Digest: "sha256:" + hex.EncodeToString(digest[:]), SourceCommit: strings.Repeat("a", 40)})
	if err != nil {
		t.Fatal(err)
	}
	delivered := step{OperationID: "interrupted", StepID: "execute", Type: store.OpInstallationSelect,
		Payload: string(payload)}
	for _, shutdown := range []bool{true, false} {
		name := "request-timeout"
		if shutdown {
			name = "executor-shutdown"
		}
		t.Run(name, func(t *testing.T) {
			cfg := Config{Home: t.TempDir(), StateDir: t.TempDir(),
				Log: slog.New(slog.NewTextHandler(io.Discard, nil))}
			journalPath := filepath.Join(cfg.StateDir, "journal.db")
			journal, err := target.OpenJournal(journalPath)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { journal.Close() }()
			started := make(chan struct{})
			var downloads, reports atomic.Int32
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if strings.HasPrefix(r.URL.Path, "/api/v1/artifacts/") {
					w.Header().Set("Content-Length", strconv.Itoa(len(body)))
					if downloads.Add(1) == 1 {
						w.Write(body[:len(body)/2])
						w.(http.Flusher).Flush()
						close(started)
						<-r.Context().Done()
						return
					}
					w.Write(body)
					return
				}
				if r.URL.Path != "/api/v1/results" {
					w.WriteHeader(http.StatusNotFound)
					return
				}
				reports.Add(1)
				var report struct {
					Status string `json:"status"`
				}
				if err := json.NewDecoder(r.Body).Decode(&report); err != nil {
					t.Error(err)
				}
				json.NewEncoder(w).Encode(target.ResultResponse{OperationID: delivered.OperationID,
					StepID: delivered.StepID, Status: report.Status})
			}))
			defer server.Close()
			cfg.API = server.URL
			client := server.Client()
			if !shutdown {
				client.Timeout = time.Second
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			finished := make(chan error, 1)
			go func() { finished <- handle(ctx, cfg, journal, client, delivered) }()
			select {
			case <-started:
			case <-time.After(5 * time.Second):
				t.Fatal("artifact download did not start")
			}
			if shutdown {
				cancel()
			}
			select {
			case err := <-finished:
				if shutdown && !errors.Is(err, context.Canceled) {
					t.Fatalf("shutdown = %v", err)
				}
				if !shutdown && err != nil {
					t.Fatalf("request-timeout terminal result was not acknowledged: %v", err)
				}
			case <-time.After(5 * time.Second):
				t.Fatal("interrupted download did not return")
			}
			if err := journal.Close(); err != nil {
				t.Fatal(err)
			}
			reopened, err := target.OpenJournal(journalPath)
			if err != nil {
				t.Fatal(err)
			}
			journal = reopened
			record, terminal, err := journal.Receive(delivered.OperationID, delivered.StepID, delivered.Type)
			if err != nil {
				t.Fatal(err)
			}
			if !shutdown {
				if !terminal || record.Status != target.StatusFailed || reports.Load() != 1 ||
					strings.Contains(record.Result, "digest mismatch") {
					t.Fatalf("live executor timeout was not a transport failure: %+v, terminal=%v, reports=%d",
						record, terminal, reports.Load())
				}
				return
			}
			if terminal || record.Status != "running" || record.Result != "" || reports.Load() != 0 {
				t.Fatalf("shutdown froze or reported a terminal result: %+v, terminal=%v, reports=%d",
					record, terminal, reports.Load())
			}
			if err := handle(context.Background(), cfg, journal, client, delivered); err != nil {
				t.Fatal(err)
			}
			record, terminal, err = journal.Receive(delivered.OperationID, delivered.StepID, delivered.Type)
			if err != nil || !terminal || record.Status != target.StatusSucceeded || downloads.Load() != 2 || reports.Load() != 1 {
				t.Fatalf("original redelivery did not complete: %+v, terminal=%v, downloads=%d, reports=%d, error=%v",
					record, terminal, downloads.Load(), reports.Load(), err)
			}
			observed, err := apppackage.Observe(cfg.Home, "fixture")
			if err != nil || observed.Selected != "v1" || len(observed.Running) != 0 {
				t.Fatalf("resumed selection = %+v, %v", observed, err)
			}
		})
	}
}

// Catches: the executor transport losing its answer deadline, so a poll whose
// answer a network interruption swallowed holds step delivery for the
// thirty-minute download budget instead of retrying on a fresh connection.
func TestPollAbandonsSilentConnection(t *testing.T) {
	defer func(previous time.Duration) { responseHeaderTimeout = previous }(responseHeaderTimeout)
	responseHeaderTimeout = 200 * time.Millisecond
	cfg := Config{StateDir: t.TempDir(), ServerName: "example.com"}
	files := target.StateFiles(cfg.StateDir)
	_, clientRoots := writeExecutorIdentity(t, files)
	var polls atomic.Int32
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if polls.Add(1) == 1 {
			<-r.Context().Done()
			return
		}
		json.NewEncoder(w).Encode(step{OperationID: "after", StepID: "execute", Type: store.OpInstallationPurge})
	}))
	server.TLS = &tls.Config{MinVersion: tls.VersionTLS13, ClientAuth: tls.RequireAndVerifyClientCert,
		ClientCAs: clientRoots}
	server.StartTLS()
	defer server.Close()
	if err := os.WriteFile(files.CA,
		pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw}), 0o600); err != nil {
		t.Fatal(err)
	}
	id, err := target.LoadIdentity(files, 0)
	if err != nil {
		t.Fatal(err)
	}
	client, err := mtlsClient(cfg, files, id)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if _, err := poll(ctx, client, server.URL); err == nil || ctx.Err() != nil {
		t.Fatalf("silent poll = %v, waited for the parent deadline: %v", err, ctx.Err())
	}
	delivered, err := poll(ctx, client, server.URL)
	if err != nil || delivered == nil || delivered.OperationID != "after" {
		t.Fatalf("next poll = %+v, %v", delivered, err)
	}
}

// Catches: a package transfer the network cut short failing its selection
// outright, a reopen without bound or digest verification, and a persistently
// interrupted transfer changing the selection or leaving staging behind.
func TestSelectRevisionReopensInterruptedTransfer(t *testing.T) {
	cfg := Config{Home: t.TempDir(), StateDir: t.TempDir(),
		Log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	requested, body := observerArtifact(t)
	var downloads atomic.Int32
	var interruptEvery atomic.Bool
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Length", strconv.Itoa(len(body)))
		if downloads.Add(1) == 1 || interruptEvery.Load() {
			w.Write(body[:len(body)/2])
			w.(http.Flusher).Flush()
			panic(http.ErrAbortHandler)
		}
		w.Write(body)
	}))
	defer server.Close()
	cfg.API = server.URL
	selectVersion := func(version string) (string, string) {
		requested.Version = version
		payload, err := json.Marshal(requested)
		if err != nil {
			t.Fatal(err)
		}
		return selectRevision(context.Background(), cfg, server.Client(), string(payload))
	}

	status, result := selectVersion("v1")
	var selected store.SelectionResult
	if err := json.Unmarshal([]byte(result), &selected); err != nil || status != target.StatusSucceeded ||
		selected.Selected != "v1" || selected.Digest != requested.Digest || downloads.Load() != 2 {
		t.Fatalf("interrupted transfer was not reopened once: status=%s result=%s downloads=%d",
			status, result, downloads.Load())
	}

	interruptEvery.Store(true)
	status, result = selectVersion("v2")
	if status != target.StatusFailed || !strings.Contains(result, "unexpected EOF") || downloads.Load() != 5 {
		t.Fatalf("persistent interruption: status=%s result=%s downloads=%d", status, result, downloads.Load())
	}
	observed, err := apppackage.Observe(cfg.Home, requested.Application)
	if err != nil || observed.Selected != "v1" {
		t.Fatalf("persistent interruption changed the selection: %+v, %v", observed, err)
	}
	entries, err := os.ReadDir(apppackage.ReleasesDir(apppackage.Root(cfg.Home, requested.Application)))
	if err != nil || len(entries) != 1 || entries[0].Name() != "v1" {
		t.Fatalf("interrupted transfers left material behind: %v, %v", entries, err)
	}
}
