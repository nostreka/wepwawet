package cli_test

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/nostreka/wepwawet/internal/cli"
	"github.com/nostreka/wepwawet/internal/operationfailure"
	"github.com/nostreka/wepwawet/internal/store"
)

// Catches: waiting on a failed operation exiting zero, and the operator surface
// echoing the free-text error a target stored instead of a closed
// classification of why the work stopped.
func TestOperationWaitFailsWithoutRepeatingStoredText(t *testing.T) {
	path := filepath.Join(t.TempDir(), "wepwawet.db")
	t.Setenv("WEPWAWET_DATABASE", path)
	database := openTestStore(t, path)
	if err := database.CreateTarget("alder", []string{"proof"}); err != nil {
		t.Fatal(err)
	}
	queued, err := database.QueueOperation("alder", "proof.marker")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := database.ClaimNextStep("alder"); err != nil {
		t.Fatal(err)
	}
	const stored = "compose up: container exited 1: /run/secrets/session-key not readable"
	if err := database.CompleteStepForTarget("alder", queued.ID, "execute", store.StatusFailed,
		`{"error":"`+stored+`","error_reason":"`+stored+`","error_stage":"`+stored+`"}`); err != nil {
		t.Fatal(err)
	}

	var stdout, stderr bytes.Buffer
	code := cli.Run([]string{"operation", "wait", queued.ID, "--timeout", "1s"}, &stdout, &stderr)
	if code == 0 {
		t.Fatalf("waiting on a failed operation exited 0: %s", stdout.String())
	}
	out := stdout.String()
	if !strings.Contains(out, "status=failed") || !strings.Contains(out, "reason=target-reported") {
		t.Fatalf("failure projection = %q", out)
	}
	whole := out + stderr.String()
	for _, leaked := range []string{stored, "/run/secrets", "compose up"} {
		if strings.Contains(whole, leaked) {
			t.Fatalf("stored failure text reached the operator: %q", whole)
		}
	}

	// Observing is not mutating: the same identity is still the one failed
	// record, with nothing queued behind it.
	after, err := database.LatestOperation("alder")
	if err != nil || after.ID != queued.ID || after.Status != store.StatusFailed {
		t.Fatalf("wait changed durable work: %+v %v", after, err)
	}
}

// Catches: operator readback hiding a classified execution failure, or leaking
// the wrapped credential path instead of its closed stage and reason.
func TestOperationReadbackReportsSafeExecutionFailure(t *testing.T) {
	for _, tc := range []struct {
		stage, reason string
		err           error
	}{
		{"service-grant-prepare", "permission-denied", fmt.Errorf("client identity: %w",
			&os.PathError{Op: "open", Path: "/private/secret/key.pem.new", Err: os.ErrPermission})},
		{"agent-install", "codex-installer-unavailable", operationfailure.ErrCodexInstallerUnavailable},
	} {
		t.Run(tc.reason, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "wepwawet.db")
			t.Setenv("WEPWAWET_DATABASE", path)
			database := openTestStore(t, path)
			if err := database.CreateTarget("hickory", []string{"proof"}); err != nil {
				t.Fatal(err)
			}
			queued, err := database.QueueOperation("hickory", "proof.marker")
			if err != nil {
				t.Fatal(err)
			}
			if _, err := database.ClaimNextStep("hickory"); err != nil {
				t.Fatal(err)
			}
			receipt, err := json.Marshal(operationfailure.FromError(tc.stage, tc.err))
			if err != nil {
				t.Fatal(err)
			}
			if err := database.CompleteStepForTarget("hickory", queued.ID, "execute", store.StatusFailed, string(receipt)); err != nil {
				t.Fatal(err)
			}
			for _, verb := range []string{"show", "wait"} {
				var out, stderr bytes.Buffer
				code := cli.Run([]string{"operation", verb, queued.ID}, &out, &stderr)
				if (verb == "show" && code != 0) || (verb == "wait" && code == 0) {
					t.Fatalf("%s exit=%d: %s", verb, code, stderr.String())
				}
				for _, want := range []string{"boundary=target:hickory", "reason=" + tc.reason, "failed-step=" + tc.stage} {
					if !strings.Contains(out.String(), want) {
						t.Fatalf("%s missing %s: %s", verb, want, out.String())
					}
				}
				if strings.Contains(out.String()+stderr.String(), tc.err.Error()) || strings.Contains(out.String(), "/private/") {
					t.Fatalf("raw diagnostics leaked: %s %s", out.String(), stderr.String())
				}
			}
		})
	}
}
