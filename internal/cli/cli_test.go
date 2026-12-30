package cli_test

import (
	"bytes"
	"database/sql"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/nostreka/wepwawet/internal/authority"
	"github.com/nostreka/wepwawet/internal/cli"
	"github.com/nostreka/wepwawet/internal/contract"
	"github.com/nostreka/wepwawet/internal/providerfacts"
	"github.com/nostreka/wepwawet/internal/store"
	"github.com/nostreka/wepwawet/internal/target"
	"github.com/nostreka/wepwawet/internal/token"

	_ "modernc.org/sqlite"
)

// Catches: target status reporting a target with a stale or absent heartbeat as
// connected, and a fresh heartbeat not reaching the output at all.
func TestTargetStatusReportsConnectivity(t *testing.T) {
	path := filepath.Join(t.TempDir(), "wepwawet.db")
	t.Setenv("WEPWAWET_DATABASE", path)

	database, err := store.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := database.CreateTarget("dogwood", []string{"compose", "caddy", "public-ingress"}); err != nil {
		t.Fatal(err)
	}
	if err := database.Close(); err != nil {
		t.Fatal(err)
	}

	// A target that has never polled is not connected, and status still shows
	// its capabilities and its latest operation line.
	out := targetStatus(t)
	if !strings.Contains(out, "capabilities=compose,caddy,public-ingress") ||
		!strings.Contains(out, "no operation") {
		t.Fatalf("existing status output changed: %q", out)
	}
	if !strings.Contains(out, "connected=no") || !strings.Contains(out, "last_seen=absent") {
		t.Fatalf("a target that never heartbeated is not reported disconnected: %q", out)
	}

	database, err = store.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := database.TouchTarget("dogwood", "ubuntu", "26.04", "amd64", "", "", providerfacts.Facts{}); err != nil {
		t.Fatal(err)
	}
	if err := database.Close(); err != nil {
		t.Fatal(err)
	}
	out = targetStatus(t)
	if !strings.Contains(out, "connected=yes") || strings.Contains(out, "last_seen=absent") {
		t.Fatalf("a fresh heartbeat is not reported connected: %q", out)
	}
	if !strings.Contains(out, "os=ubuntu os_version=26.04 architecture=amd64") {
		t.Fatalf("authenticated host facts are not reported: %q", out)
	}

	// A heartbeat older than the connected window means the daemon stopped
	// polling, however healthy the record looks otherwise.
	stale := time.Now().UTC().Add(-10 * time.Minute).Format(time.RFC3339Nano)
	setLastSeen(t, path, stale)
	out = targetStatus(t)
	if !strings.Contains(out, "connected=no") {
		t.Fatalf("a stale heartbeat is reported connected: %q", out)
	}
	if !strings.Contains(out, "last_seen="+stale) {
		t.Fatalf("status does not show the stale heartbeat: %q", out)
	}
}

// Catches: an image-cache apply being queued without a human-confirmed target,
// or preview accidentally using the mutating operation mode.
func TestTargetImageGCRequiresExactApplyConfirmation(t *testing.T) {
	path := filepath.Join(t.TempDir(), "wepwawet.db")
	t.Setenv("WEPWAWET_DATABASE", path)
	database, err := store.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := database.CreateTarget("alder", []string{"compose"}); err != nil {
		t.Fatal(err)
	}
	if err := database.Close(); err != nil {
		t.Fatal(err)
	}
	var stdout, stderr bytes.Buffer
	if code := cli.Run([]string{"target", "image-gc", "--id", "alder", "--mode", "apply"}, &stdout, &stderr); code == 0 || !strings.Contains(stderr.String(), "--confirm") {
		t.Fatalf("apply without confirmation: code=%d stdout=%q stderr=%q", code, stdout.String(), stderr.String())
	}
	stdout.Reset()
	stderr.Reset()
	if code := cli.Run([]string{"target", "image-gc", "--id", "alder", "--mode", "preview"}, &stdout, &stderr); code != 0 {
		t.Fatalf("preview: code=%d stderr=%q", code, stderr.String())
	}
	if !strings.Contains(stdout.String(), "type=target.image-gc mode=preview status=queued") {
		t.Fatalf("preview output=%q", stdout.String())
	}
	database, err = store.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	latest, err := database.LatestOperation("alder")
	if err != nil {
		t.Fatal(err)
	}
	queued, err := database.OperationByID(latest.ID)
	if err != nil {
		t.Fatal(err)
	}
	if queued.Type != target.OpImageGC || !strings.Contains(queued.Step.Payload, `"mode":"preview"`) {
		t.Fatalf("queued image cleanup=%+v", queued)
	}
	finish := func(op store.Operation, raw string, status string) {
		t.Helper()
		if _, err := database.ClaimNextStep("alder"); err != nil {
			t.Fatal(err)
		}
		if err := database.CompleteStepForTarget("alder", op.ID, "execute", status, raw); err != nil {
			t.Fatal(err)
		}
	}
	imageID := "sha256:" + strings.Repeat("a", 64)
	preview := target.ImageCleanupResult{Mode: target.ImageGCModePreview,
		Candidates: []target.ImageRecord{{ID: imageID, Size: 400}}, CandidateCount: 1, CandidateBytes: 400}
	raw, _ := json.Marshal(preview)
	// Unknown stored fields must never be echoed by any readback path.
	raw = append(raw[:len(raw)-1], []byte(`,"error":"do-not-print-stored-diagnostic"}`)...)
	finish(queued, string(raw), store.StatusSucceeded)
	for _, args := range [][]string{
		{"operation", "show", queued.ID}, {"operation", "wait", queued.ID}, {"target", "status", "--id", "alder"},
	} {
		stdout.Reset()
		stderr.Reset()
		if code := cli.Run(args, &stdout, &stderr); code != 0 || !strings.Contains(stdout.String(), imageID) || strings.Contains(stdout.String(), "do-not-print") {
			t.Fatalf("readback %v code=%d stdout=%s stderr=%s", args, code, stdout.String(), stderr.String())
		}
	}
	for _, flags := range [][]string{{"--mode", "apply", "--confirm", "dogwood"}, {"--timeout", "1s"}, {"unexpected"}} {
		stdout.Reset()
		stderr.Reset()
		if cli.Run(append([]string{"target", "image-gc", "--id", "alder"}, flags...), &stdout, &stderr) == 0 {
			t.Fatalf("accepted invalid flags %v", flags)
		}
	}
	stdout.Reset()
	stderr.Reset()
	if code := cli.Run([]string{"target", "image-gc", "--id", "alder", "--mode", "apply", "--confirm", "alder"}, &stdout, &stderr); code != 0 {
		t.Fatalf("apply: %s", stderr.String())
	}
	latest, err = database.LatestOperation("alder")
	if err != nil {
		t.Fatal(err)
	}
	queued, err = database.OperationByID(latest.ID)
	if err != nil {
		t.Fatal(err)
	}
	if queued.Step.Payload != `{"mode":"apply"}` {
		t.Fatalf("apply payload %s", queued.Step.Payload)
	}
	reclaimed := int64(75)
	applied := target.ImageCleanupResult{Mode: target.ImageGCModeApply, Candidates: preview.Candidates,
		CandidateCount: 1, CandidateBytes: 400, Removed: []string{imageID}, RemovedCount: 1, ReclaimedBytes: &reclaimed, Measurement: "filesystem-net", ErrorCategory: "remove"}
	raw, _ = json.Marshal(applied)
	finish(queued, string(raw), store.StatusFailed)
	stdout.Reset()
	stderr.Reset()
	if code := cli.Run([]string{"operation", "wait", queued.ID}, &stdout, &stderr); code == 0 || !strings.Contains(stdout.String(), `"reclaimed_bytes":75`) || !strings.Contains(stdout.String(), `"removed_count":1`) {
		t.Fatalf("partial receipt: code=%d stdout=%s stderr=%s", code, stdout.String(), stderr.String())
	}

}

// Catches: target pool status reporting only a count, leaving an exhausted
// operator unable to identify which retired unit can be purged for capacity.
func TestTargetStatusAttributesPortAllocations(t *testing.T) {
	path := filepath.Join(t.TempDir(), "wepwawet.db")
	t.Setenv("WEPWAWET_DATABASE", path)
	database, err := store.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := database.CreateTarget("dogwood", []string{"compose", "caddy"}); err != nil {
		t.Fatal(err)
	}
	activate := func(deployment, unit string, projectID int64) {
		t.Helper()
		issued, err := token.New()
		if err != nil {
			t.Fatal(err)
		}
		repo := bindDeployment(t, database, deployment, "nostreka/"+deployment+"/deployment", projectID, issued)
		if _, _, err := database.AcceptRevision(store.RevisionInput{
			DeploymentID: repo.DeploymentID,
			CommitSHA:    deployment + "-live",
			DocumentSHA:  "doc",
			Detail:       `{}`,
			Units:        []store.Unit{{Name: unit, Target: "dogwood", State: store.UnitActive, Stateless: true}},
		}, nil); err != nil {
			t.Fatal(err)
		}
		payload := `{"deployment":"` + deployment + `","unit":"` + unit + `","desired_sha":"` + deployment + `-live"}`
		op, err := database.QueueOperationPayload("dogwood", target.OpActivate, payload)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := database.ClaimNextStep("dogwood"); err != nil {
			t.Fatal(err)
		}
		if err := database.CompleteStepForTarget("dogwood", op.ID, "execute", store.StatusSucceeded, `{}`); err != nil {
			t.Fatal(err)
		}
	}
	activate("memory", "jamie", 10)
	activate("workspace", "jamie", 11)
	workspace, err := database.RepositoryByDeployment("workspace")
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := database.AcceptRevision(store.RevisionInput{
		DeploymentID: workspace.DeploymentID,
		CommitSHA:    "workspace-retired",
		DocumentSHA:  "doc2",
		Detail:       `{}`,
		Units:        []store.Unit{{Name: "jamie", Target: "dogwood", State: store.UnitRetired, Stateless: true}},
	}, nil); err != nil {
		t.Fatal(err)
	}
	retire, err := database.QueueOperationPayload("dogwood", target.OpRetire,
		`{"deployment":"workspace","unit":"jamie"}`)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := database.ClaimNextStep("dogwood"); err != nil {
		t.Fatal(err)
	}
	if err := database.CompleteStepForTarget("dogwood", retire.ID, "execute", store.StatusSucceeded, `{}`); err != nil {
		t.Fatal(err)
	}
	if err := database.ReplaceTargetPortPool("dogwood", 12710, 12799, []store.TargetPortAllocation{
		{Port: 12710, Deployment: "memory", Unit: "jamie", Service: "api", Endpoint: "web"},
		{Port: 12711, Deployment: "workspace", Unit: "jamie", Service: "api", Endpoint: "http"},
	}); err != nil {
		t.Fatal(err)
	}
	if err := database.Close(); err != nil {
		t.Fatal(err)
	}

	out := targetStatus(t)
	for _, want := range []string{
		"port_pool allocated=2 remaining=88 purgeable=1",
		"port=12710 deployment=memory unit=jamie endpoint=api.web ownership=live",
		"port=12711 deployment=workspace unit=jamie endpoint=api.http ownership=retired purge_releases=yes",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("target status missing %q: %s", want, out)
		}
	}
}

func targetStatus(t *testing.T) string {
	t.Helper()
	var stdout, stderr bytes.Buffer
	if code := cli.Run([]string{"target", "status", "--id", "dogwood"}, &stdout, &stderr); code != 0 {
		t.Fatalf("target status exited %d: %s", code, stderr.String())
	}
	return stdout.String()
}

func setLastSeen(t *testing.T, path, when string) {
	t.Helper()
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.Exec(`UPDATE targets SET last_seen_at = ? WHERE id = ?`, when, "dogwood"); err != nil {
		t.Fatal(err)
	}
}

// Catches: the operator command printing the logical Compose volume key
// instead of the Docker volume name Compose will bind, so a pre-created
// volume is invisible to activation.
func TestUnitVolumesPrintsDerivedNameAndLabels(t *testing.T) {
	path := filepath.Join(t.TempDir(), "wepwawet.db")
	t.Setenv("WEPWAWET_DATABASE", path)
	database, err := store.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	issued, err := token.New()
	if err != nil {
		t.Fatal(err)
	}
	bindDeployment(t, database, "wepwawet-proof", "wepwawet/proof/deployment", 5, issued)
	if err := database.CreateTarget("alder", []string{"compose"}); err != nil {
		t.Fatal(err)
	}
	repo, err := database.RepositoryByDeployment("wepwawet-proof")
	if err != nil {
		t.Fatal(err)
	}
	_, _, err = database.AcceptRevision(store.RevisionInput{
		DeploymentID: repo.DeploymentID,
		CommitSHA:    "sha",
		DocumentSHA:  "doc",
		Detail:       `{}`,
		Units:        []store.Unit{{Name: "alder", Target: "alder"}},
		Backups: []store.BackupDeclaration{{
			ID: "uploads", SourceVolume: "uploads", Policy: contract.PolicyNone,
		}},
	}, func([]store.SecretAuthority) error { return nil })
	if err != nil {
		t.Fatal(err)
	}
	if err := database.Close(); err != nil {
		t.Fatal(err)
	}

	var stdout, stderr bytes.Buffer
	if code := cli.Run([]string{"unit", "volumes", "--deployment", "wepwawet-proof", "--unit", "alder"},
		&stdout, &stderr); code != 0 {
		t.Fatalf("unit volumes exited %d: %s", code, stderr.String())
	}
	out := stdout.String()
	// The literal is the point: pinning the exact string Compose binds catches
	// a derivation change that recomputing it with target.VolumeName would
	// silently agree with.
	const wantName = "wepwawet-proof--alder_uploads"
	if !strings.HasPrefix(out, "volume="+wantName+" ") {
		t.Fatalf("printed %q, want Docker name %s first", out, wantName)
	}
	for _, label := range []string{
		"com.wepwawet.deployment=wepwawet-proof",
		"com.wepwawet.unit=alder",
		"com.wepwawet.volume=uploads",
		"com.wepwawet.backup=uploads",
	} {
		if !strings.Contains(out, label) {
			t.Fatalf("missing label %s in %q", label, out)
		}
	}
}

// bindDeployment binds a deployment child repository with an issued token and
// attaches the deployment it owns, which is what an operator's repository bind
// and deployment attach do.
func bindDeployment(t *testing.T, database *store.Store, deployment, projectPath string,
	projectID int64, issued token.Token) store.Repository {
	t.Helper()
	bound, err := database.BindRepository(store.Binding{
		Forge: "onedev", ProjectPath: projectPath, ProjectID: projectID, DefaultBranch: "main",
		TokenID: issued.ID, TokenVerifier: issued.Verifier,
		TokenAuthority: authority.RepositoryPath("onedev", projectID),
	})
	if err != nil {
		t.Fatal(err)
	}
	attached, err := database.AttachDeployment(bound.ID, deployment)
	if err != nil {
		t.Fatal(err)
	}
	return attached
}
