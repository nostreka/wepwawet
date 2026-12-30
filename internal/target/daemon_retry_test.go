package target

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

// Catches: a target ignoring the control plane's finalization backoff and
// redelivering a completed result every two seconds.
func TestResultReportHonorsRetryAfter(t *testing.T) {
	central := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Retry-After", "360")
		w.WriteHeader(http.StatusBadGateway)
	}))
	defer central.Close()

	_, err := report(context.Background(), central.Client(), central.URL, step{
		OperationID: "operation", StepID: "execute",
	}, statusSucceeded, `{}`)
	if got := retryDelay(err); got != 6*time.Minute {
		t.Fatalf("retry delay = %s, want 6m", got)
	}
}

// Catches: a long result Retry-After parking the target's step lane for
// minutes, so its scheduled backups and lease renewals stop with it.
func TestResultRetryWaitReturnsForHeartbeat(t *testing.T) {
	now := time.Date(2026, 8, 30, 12, 0, 0, 0, time.UTC)
	retryAt := now.Add(6 * time.Minute)

	if got := resultRetryWait(now, retryAt); got != 30*time.Second {
		t.Fatalf("initial retry wait = %s, want heartbeat interval", got)
	}
	if got := resultRetryWait(retryAt.Add(-10*time.Second), retryAt); got != 10*time.Second {
		t.Fatalf("final retry wait = %s, want remaining delay", got)
	}
	if got := resultRetryWait(retryAt, retryAt); got != 0 {
		t.Fatalf("expired retry wait = %s, want 0", got)
	}
}
