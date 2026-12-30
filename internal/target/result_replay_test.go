package target

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
)

// Catches: a terminal result larger than the machine API envelope being
// replayed forever and blocking every later operation on the target.
func TestHandleCompactsOversizedTerminalReplay(t *testing.T) {
	journal, err := OpenJournal(filepath.Join(t.TempDir(), "journal.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer journal.Close()

	delivered := step{OperationID: "0123456789abcdef0123456789abcdef", StepID: "execute", Type: OpActivate}
	if _, _, err := journal.Receive(delivered.OperationID, delivered.StepID, delivered.Type); err != nil {
		t.Fatal(err)
	}
	original := encodeResult(map[string]string{"error": strings.Repeat("pull progress\n", 6000)})
	if err := journal.Finish(delivered.OperationID, delivered.StepID, statusFailed, original); err != nil {
		t.Fatal(err)
	}

	var received struct {
		Status string `json:"status"`
		Result string `json:"result"`
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.ContentLength > ResultRequestLimit {
			t.Fatalf("reported body is %d bytes, limit is %d", r.ContentLength, ResultRequestLimit)
		}
		if err := json.NewDecoder(r.Body).Decode(&received); err != nil {
			t.Fatal(err)
		}
		json.NewEncoder(w).Encode(ResultResponse{OperationID: delivered.OperationID, StepID: delivered.StepID, Status: received.Status})
	}))
	defer server.Close()

	if err := handle(context.Background(), Config{API: server.URL}, journal, server.Client(), delivered); err != nil {
		t.Fatal(err)
	}
	if received.Status != statusFailed || strings.Contains(received.Result, "pull progress") {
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
	record, done, err := journal.Receive(delivered.OperationID, delivered.StepID, delivered.Type)
	if err != nil || !done || record.Result != original {
		t.Fatalf("local evidence changed: done=%v err=%v bytes=%d", done, err, len(record.Result))
	}
}
