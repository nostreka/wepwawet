package store_test

import (
	"errors"
	"path/filepath"
	"testing"

	"github.com/nostreka/wepwawet/internal/store"
)

// Catches: a read-back overlapping another read-back or a change to its
// deployment, in either queueing order; blocking a capture, a restore or a
// deployment it does not concern; or hiding the mutation beside it from
// delivery and authorization.
func TestReadbackExcludesOnlyWorkItShares(t *testing.T) {
	const readback = "backup.readback"
	own := `{"deployment":"memory","unit":"one","desired_sha":"a"}`
	other := `{"deployment":"worker","unit":"one","desired_sha":"a"}`
	for _, test := range []struct {
		name, typ, payload string
		busy               bool
	}{
		{"other deployment", "unit.activate", other, false},
		{"own deployment", "unit.activate", own, true},
		{"no deployment", "proof.marker", ``, false},
		{"foreign capture", "backup.run", other, false},
		{"own capture", "backup.run", own, false},
		{"foreign restore", "database.restore", other, false},
		{"own restore", "database.restore", own, true},
		{"foreign read-back", readback, other, true},
	} {
		t.Run(test.name, func(t *testing.T) {
			for _, readbackFirst := range []bool{true, false} {
				database, err := store.Open(filepath.Join(t.TempDir(), "wepwawet.db"))
				if err != nil {
					t.Fatal(err)
				}
				defer database.Close()
				if err := database.CreateTarget("alder", []string{"compose", "backup"}); err != nil {
					t.Fatal(err)
				}
				first, second := [2]string{readback, own}, [2]string{test.typ, test.payload}
				if !readbackFirst {
					if test.typ == "database.restore" {
						continue // needs a reserved generation; the rule is symmetric
					}
					first, second = second, first
				}
				if _, err := database.QueueOperationPayload("alder", first[0], first[1]); err != nil {
					t.Fatal(err)
				}
				if _, err := database.ClaimNextStep("alder"); err != nil {
					t.Fatal(err)
				}
				_, err = database.QueueOperationPayload("alder", second[0], second[1])
				if test.typ == "database.restore" && !test.busy {
					if err == nil || errors.Is(err, store.ErrBusy) {
						t.Fatalf("queue = %v, want only the missing generation refused", err)
					}
					continue
				}
				if test.busy != errors.Is(err, store.ErrBusy) || (!test.busy && err != nil) {
					t.Fatalf("readback first=%v: queue = %v, want busy=%v", readbackFirst, err, test.busy)
				}
				if test.busy {
					continue
				}
				for range 2 {
					if step, err := database.ClaimNextStep("alder"); err != nil || step.Type != test.typ {
						t.Fatalf("readback first=%v: claimed %+v, %v", readbackFirst, step, err)
					}
				}
				running, err := database.RunningStep("alder")
				if err != nil || running.Type != test.typ {
					t.Fatalf("running step = %+v, %v", running, err)
				}
				if err := database.CompleteStepForTarget("alder", running.OperationID, running.StepKey, store.StatusFailed, `{}`); err != nil {
					t.Fatal(err)
				}
				if step, err := database.ClaimNextStep("alder"); err != nil || step.Type != readback {
					t.Fatalf("read-back was not redelivered: %+v, %v", step, err)
				}
				for deployment, want := range map[string]bool{"memory": true, "worker": false} {
					if busy, err := database.UnitDeliveryBusy(deployment, "alder", ""); err != nil || busy != want {
						t.Fatalf("automatic delivery of %s busy = %v, %v; want %v", deployment, busy, err, want)
					}
				}
			}
		})
	}
}
