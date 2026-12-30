package machine_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"log/slog"
	"math/big"
	"net"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/nostreka/wepwawet/internal/identity"
	"github.com/nostreka/wepwawet/internal/machine"
	"github.com/nostreka/wepwawet/internal/store"
	"github.com/nostreka/wepwawet/internal/target"
)

// Catches: an hours-long backup read-back holding every other operation of its
// target, captures included, before or after the target restarts; or the
// restarted target losing the original operation and its deadline.
func TestReadbackRunsBesideOtherTargetWork(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	database, err := store.Open(filepath.Join(dir, "wepwawet.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	if err := database.CreateTarget("alder", []string{"compose", "backup"}); err != nil {
		t.Fatal(err)
	}
	log := slog.New(slog.DiscardHandler)
	central := httptest.NewUnstartedServer(machine.New(database, &fakeAuthority{}, log).Handler())
	central.TLS = &tls.Config{MinVersion: tls.VersionTLS13, ClientAuth: tls.RequireAnyClientCert}
	central.StartTLS()
	defer central.Close()

	// The broker answers captures at once and one read-back at a time; it drops
	// a redelivered read-back unanswered until the first one finished.
	brokerDir, err := os.MkdirTemp("", "readback")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(brokerDir)
	socket := filepath.Join(brokerDir, "broker.sock")
	listener, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	requests := make(chan target.BackupRequest, 1)
	resumed := make(chan target.BackupRequest, 1)
	finish := make(chan struct{})
	go func() {
		for first := true; ; {
			connection, err := listener.Accept()
			if err != nil {
				return
			}
			var request target.BackupRequest
			if json.NewDecoder(connection).Decode(&request) != nil {
				connection.Close()
				continue
			}
			stamp := time.Now().UTC().Format(time.RFC3339)
			if request.Action == target.ActionCapture {
				_ = json.NewEncoder(connection).Encode(target.BackupResult{
					Version: request.Version, Point: request.Point, Kind: request.Kind,
					Source: request.Source, Policy: request.Policy, Outcome: store.StatusSucceeded,
					StartedAt: stamp, CompletedAt: stamp,
					Destinations: []target.DestinationResult{{Destination: target.DestinationMnemosyneSFTP,
						Outcome: store.StatusSucceeded, Snapshot: strings.Repeat("c", 32)}},
				})
				connection.Close()
				continue
			}
			if first {
				first = false
				requests <- request
				go func() { <-finish; connection.Close() }()
				continue
			}
			select {
			case <-finish:
				_ = json.NewEncoder(connection).Encode(target.ReadbackResult{
					Version: request.Version, Action: request.Action, Point: request.Point,
					Source: request.Source, Policy: request.Policy, Destination: request.Destination,
					Snapshot: request.Snapshot, Files: 1, Bytes: 1, Outcome: store.StatusSucceeded,
					StartedAt: stamp, CompletedAt: stamp,
				})
				resumed <- request
			default:
			}
			connection.Close()
		}
	}()

	state := filepath.Join(dir, "target")
	if err := os.MkdirAll(state, 0o700); err != nil {
		t.Fatal(err)
	}
	files := target.StateFiles(state)
	writeTargetIdentity(t, files, "alder")
	if err := os.WriteFile(files.CA, pem.EncodeToMemory(&pem.Block{
		Type: "CERTIFICATE", Bytes: central.Certificate().Raw}), 0o600); err != nil {
		t.Fatal(err)
	}
	journal, err := target.OpenJournal(filepath.Join(state, "journal.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer journal.Close()
	runTarget := func() (stop func()) {
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan error, 1)
		go func() {
			done <- target.Run(ctx, target.Config{API: central.URL, ServerName: "example.com",
				StateDir: state, BrokerSocket: socket, Files: files, Log: log}, journal)
		}()
		return func() {
			cancel()
			select {
			case err := <-done:
				if !errors.Is(err, context.Canceled) {
					t.Errorf("target stopped with %v", err)
				}
			case <-time.After(10 * time.Second):
				t.Error("a running read-back blocked target shutdown")
			}
		}
	}
	await := func(id string) {
		t.Helper()
		var op store.Operation
		for deadline := time.Now().Add(30 * time.Second); time.Now().Before(deadline); time.Sleep(50 * time.Millisecond) {
			if op, err = database.OperationByID(id); err != nil {
				t.Fatal(err)
			}
			if op.Status == store.StatusSucceeded {
				return
			}
		}
		t.Fatalf("operation %s stayed %s: %s", op.Type, op.Status, op.Step.Result)
	}

	payload, err := json.Marshal(target.BackupPayload{
		Source: target.SourceSeszatState, Policy: "standard", RunID: strings.Repeat("a", 32),
		RestoreDestination: target.DestinationMnemosyneSFTP, RestoreSnapshot: "snapshot-a",
	})
	if err != nil {
		t.Fatal(err)
	}
	readback, err := database.QueueOperationPayload("alder", target.OpBackupReadback, string(payload))
	if err != nil {
		t.Fatal(err)
	}
	stop := runTarget()
	original := <-requests

	beside, err := database.QueueOperation("alder", target.OpMarker)
	if err != nil {
		t.Fatalf("a read-back refused unrelated work: %v", err)
	}
	await(beside.ID)
	capture, err := json.Marshal(target.BackupPayload{Source: target.SourceSeszatState,
		Policy: "standard", Destinations: []string{target.DestinationMnemosyneSFTP}})
	if err != nil {
		t.Fatal(err)
	}
	captured, err := database.QueueOperationPayload("alder", target.OpBackupRun, string(capture))
	if err != nil {
		t.Fatalf("a read-back refused a capture: %v", err)
	}
	await(captured.ID)

	stop()
	afterRestart, err := database.QueueOperation("alder", target.OpMarker)
	if err != nil {
		t.Fatal(err)
	}
	stop = runTarget()
	defer func() { stop() }()
	await(afterRestart.ID)
	if op, err := database.OperationByID(readback.ID); err != nil || op.Status != store.StatusRunning {
		t.Fatalf("interrupted read-back = %+v, %v", op, err)
	}
	close(finish)
	await(readback.ID)
	if again := <-resumed; again.Operation != original.Operation || again.Deadline != original.Deadline {
		t.Fatalf("restart changed the read-back: %+v, want %+v", again, original)
	}
}

func writeTargetIdentity(t *testing.T, files target.Files, targetID string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1), URIs: []*url.URL{identity.URL(targetID)},
		NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(365 * 24 * time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	certificate, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	encoded, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	for path, block := range map[string]*pem.Block{
		files.Key:  {Type: "PRIVATE KEY", Bytes: encoded},
		files.Cert: {Type: "CERTIFICATE", Bytes: certificate},
	} {
		if err := os.WriteFile(path, pem.EncodeToMemory(block), 0o600); err != nil {
			t.Fatal(err)
		}
	}
}
