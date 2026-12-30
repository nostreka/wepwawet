package cli_test

import (
	"bytes"
	"path/filepath"
	"strings"
	"testing"

	"github.com/nostreka/wepwawet/internal/cli"
	"github.com/nostreka/wepwawet/internal/store"
	"github.com/nostreka/wepwawet/internal/target"
	"github.com/nostreka/wepwawet/internal/token"
)

// Catches: status printing the whole backup history again, or hiding an open
// run or the last result of another backup behind a newer one.
func TestStatusShowsOpenAndLatestFinishedBackups(t *testing.T) {
	path := filepath.Join(t.TempDir(), "wepwawet.db")
	t.Setenv("WEPWAWET_DATABASE", path)
	database := openTestStore(t, path)
	issued, err := token.New()
	if err != nil {
		t.Fatal(err)
	}
	bindDeployment(t, database, "memory", "nostreka/memory/deployment", 9, issued)
	for _, id := range []string{"alder", "willow"} {
		if err := database.CreateTarget(id, nil); err != nil {
			t.Fatal(err)
		}
	}
	run := func(targetID, payload, status string) string {
		t.Helper()
		operation, err := database.QueueOperationPayload(targetID, target.OpBackupRun, payload)
		if err != nil {
			t.Fatal(err)
		}
		if status == store.StatusQueued {
			return operation.ID
		}
		if _, err := database.ClaimNextStep(targetID); err != nil {
			t.Fatal(err)
		}
		if err := database.CompleteStepForTarget(targetID, operation.ID, "execute", status, `{}`); err != nil {
			t.Fatal(err)
		}
		return operation.ID
	}
	const data = `{"deployment":"memory","unit":"production","backup":"data"}`
	const files = `{"deployment":"memory","unit":"production","backup":"files"}`
	const source = `{"source":"onedev"}`
	hidden := []string{run("alder", data, store.StatusSucceeded), run("alder", source, store.StatusSucceeded)}
	shown := []string{
		run("alder", files, store.StatusSucceeded),
		run("willow", source, store.StatusSucceeded),
		run("alder", source, store.StatusFailed),
		run("alder", data, store.StatusFailed),
		run("alder", data, store.StatusQueued),
	}
	var out bytes.Buffer
	if code := cli.Run([]string{"status"}, &out, &out); code != 0 {
		t.Fatalf("status exit %d: %s", code, out.String())
	}
	for _, id := range shown {
		if !strings.Contains(out.String(), "backup_run="+id) {
			t.Errorf("status hides %s", id)
		}
	}
	for _, id := range hidden {
		if strings.Contains(out.String(), "backup_run="+id) {
			t.Errorf("status still lists superseded %s", id)
		}
	}
	if !strings.Contains(out.String(), "source=onedev target=willow") {
		t.Error("a platform source run does not name its source and target")
	}
}
