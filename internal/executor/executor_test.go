package executor

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/nostreka/wepwawet/internal/store"
	"github.com/nostreka/wepwawet/internal/target"
)

// Catches: an oversized terminal executor result receiving a permanent 413 on
// every replay and preventing the executor from accepting later operations.
func TestHandleCompactsOversizedTerminalReplay(t *testing.T) {
	journal, err := target.OpenJournal(filepath.Join(t.TempDir(), "journal.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer journal.Close()

	delivered := step{OperationID: "0123456789abcdef0123456789abcdef", StepID: "execute", Type: store.OpInstallationSelect}
	if _, _, err := journal.Receive(delivered.OperationID, delivered.StepID, delivered.Type); err != nil {
		t.Fatal(err)
	}
	original := target.EncodeResult(map[string]string{"error": strings.Repeat("materialization progress\n", 4000)})
	if err := journal.Finish(delivered.OperationID, delivered.StepID, target.StatusFailed, original); err != nil {
		t.Fatal(err)
	}

	var received struct {
		Status string `json:"status"`
		Result string `json:"result"`
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.ContentLength > target.ResultRequestLimit {
			w.WriteHeader(http.StatusRequestEntityTooLarge)
			return
		}
		if err := json.NewDecoder(r.Body).Decode(&received); err != nil {
			t.Error(err)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		json.NewEncoder(w).Encode(target.ResultResponse{OperationID: delivered.OperationID, StepID: delivered.StepID, Status: received.Status})
	}))
	defer server.Close()

	if err := handle(context.Background(), Config{API: server.URL}, journal, server.Client(), delivered); err != nil {
		t.Fatal(err)
	}
	if received.Status != target.StatusFailed || strings.Contains(received.Result, "materialization progress") {
		t.Fatalf("reported terminal result was not compacted: status=%q result=%q", received.Status, received.Result)
	}
	var compact struct {
		Truncated           bool `json:"truncated"`
		OriginalResultBytes int  `json:"original_result_bytes"`
	}
	if err := json.Unmarshal([]byte(received.Result), &compact); err != nil {
		t.Fatal(err)
	}
	if !compact.Truncated || compact.OriginalResultBytes != len(original) {
		t.Fatalf("compact receipt = %+v, original bytes = %d", compact, len(original))
	}
}

// Catches: the executor discarding central's Retry-After response and polling
// the same completed operation continuously instead of pacing its replay.
func TestReportCarriesRetryAfterForPacing(t *testing.T) {
	central := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Retry-After", "360")
		w.WriteHeader(http.StatusBadGateway)
	}))
	defer central.Close()

	err := report(context.Background(), central.Client(), central.URL, step{
		OperationID: "operation", StepID: "execute",
	}, target.StatusSucceeded, `{}`)
	var paced interface{ RetryAfter() time.Duration }
	if !errors.As(err, &paced) {
		t.Fatalf("report error does not carry retry pacing: %v", err)
	}
	if got := paced.RetryAfter(); got != 6*time.Minute {
		t.Fatalf("retry delay = %s, want 6m", got)
	}
}
