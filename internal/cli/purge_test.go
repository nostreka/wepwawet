package cli_test

import (
	"bytes"
	"encoding/json"
	"errors"
	"path/filepath"
	"strings"
	"testing"

	"github.com/nostreka/wepwawet/internal/cli"
	"github.com/nostreka/wepwawet/internal/store"
	"github.com/nostreka/wepwawet/internal/target"
	"github.com/nostreka/wepwawet/internal/token"
)

// Catches: purge forgetting a unit's logical databases when a busy target
// refuses the operation, so retry no longer sees the retained catalog entries.
func TestPurgeKeepsConsumerDatabasesWhenTargetIsBusy(t *testing.T) {
	path := filepath.Join(t.TempDir(), "wepwawet.db")
	t.Setenv("WEPWAWET_DATABASE", path)
	database := openTestStore(t, path)
	issued, err := token.New()
	if err != nil {
		t.Fatal(err)
	}
	repository := bindDeployment(t, database, "proof", "proof/deployment", 5, issued)
	if err := database.CreateTarget("alder", []string{"compose"}); err != nil {
		t.Fatal(err)
	}
	if _, _, err := database.AcceptRevision(store.RevisionInput{
		DeploymentID: repository.DeploymentID, CommitSHA: "retired", DocumentSHA: "doc", Detail: `{}`,
		Units: []store.Unit{{Name: "production", Target: "alder", State: store.UnitRetired}},
	}, nil); err != nil {
		t.Fatal(err)
	}
	for _, unit := range []string{"production", "other"} {
		if _, err := database.EnsureConsumerDatabase("proof", unit, "db"); err != nil {
			t.Fatal(err)
		}
	}
	held, err := database.ConsumerDatabaseOf("proof", "production", "db")
	if err != nil {
		t.Fatal(err)
	}
	payload, err := json.Marshal(target.Lifecycle{Deployment: "proof", Unit: "production"})
	if err != nil {
		t.Fatal(err)
	}
	retire, err := database.QueueOperationPayload("alder", target.OpRetire, string(payload))
	if err != nil {
		t.Fatal(err)
	}
	finish := func(operationID string) {
		t.Helper()
		if _, err := database.ClaimNextStep("alder"); err != nil {
			t.Fatal(err)
		}
		if err := database.CompleteStepForTarget("alder", operationID, "execute", store.StatusSucceeded, `{"ok":true}`); err != nil {
			t.Fatal(err)
		}
	}
	finish(retire.ID)
	busy, err := database.QueueOperation("alder", "proof.noop")
	if err != nil {
		t.Fatal(err)
	}
	args := []string{"unit", "purge", "--deployment", "proof", "--unit", "production",
		"--retain-volumes", "--confirm", "proof/production"}
	var stdout, stderr bytes.Buffer
	if code := cli.Run(args, &stdout, &stderr); code == 0 || !strings.Contains(stderr.String(), store.ErrBusy.Error()) {
		t.Fatalf("busy purge: code=%d stdout=%q stderr=%q", code, stdout.String(), stderr.String())
	}
	if got, err := database.ConsumerDatabaseOf("proof", "production", "db"); err != nil || got != held {
		t.Fatalf("rejected purge changed the database catalog: got=%+v err=%v want=%+v", got, err, held)
	}
	finish(busy.ID)
	stdout.Reset()
	stderr.Reset()
	if code := cli.Run(args, &stdout, &stderr); code != 0 {
		t.Fatalf("purge retry: code=%d stderr=%q", code, stderr.String())
	}
	if !strings.Contains(stdout.String(), "data=volumes-retained,databases=1") {
		t.Fatalf("purge retry lost the database count: %q", stdout.String())
	}
	if _, err := database.ConsumerDatabaseOf("proof", "production", "db"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("accepted purge retained the database catalog entry: %v", err)
	}
	if _, err := database.ConsumerDatabaseOf("proof", "other", "db"); err != nil {
		t.Fatalf("purge changed another unit's database catalog: %v", err)
	}
	step, err := database.ClaimNextStep("alder")
	if err != nil || step.Type != target.OpPurge {
		t.Fatalf("purge retry did not queue cleanup: step=%+v err=%v", step, err)
	}
}
