package store

import (
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/nostreka/wepwawet/internal/contract"
)

// Catches: a retired unit on a removed host staying unfinished forever, and the
// repair touching a unit that is active or reporting, its secrets, or anything
// another unit owns.
func TestAbandonUnitCompletesRetiredUnitsOfARemovedHost(t *testing.T) {
	db, err := Open(filepath.Join(t.TempDir(), "wepwawet.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	exec := func(query string, args ...any) {
		t.Helper()
		if _, err := db.db.Exec(query, args...); err != nil {
			t.Fatal(err)
		}
	}
	count := func(query string, args ...any) int {
		t.Helper()
		var n int
		if err := db.db.QueryRow(query, args...).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	for _, target := range []string{"gone", "kept"} {
		if err := db.CreateTarget(target, []string{"compose", "caddy"}); err != nil {
			t.Fatal(err)
		}
	}
	repository, err := db.BindRepository(Binding{Forge: "onedev", ProjectID: 8, ProjectPath: "proof/deployment",
		DefaultBranch: "main", TokenID: "token", TokenVerifier: "verifier"})
	if err != nil {
		t.Fatal(err)
	}
	attached, err := db.AttachDeployment(repository.ID, "proof")
	if err != nil {
		t.Fatal(err)
	}
	secret := SecretDeclaration{SecretID: "app-key", Scope: ScopeUnit}
	accept := func(commit string, units ...Unit) error {
		_, _, err := db.AcceptRevision(RevisionInput{DeploymentID: attached.DeploymentID, CommitSHA: commit,
			DocumentSHA: "doc", Detail: `{}`, Units: units, Secrets: []SecretDeclaration{secret}}, nil)
		return err
	}
	pending := Unit{Name: "pending", Target: "gone", State: UnitActive}
	done := Unit{Name: "done", Target: "gone", State: UnitActive, Stateless: true}
	other := Unit{Name: "other", Target: "kept", State: UnitActive, Stateless: true}
	if err := accept("live", pending, done, other); err != nil {
		t.Fatal(err)
	}
	exec(`UPDATE units SET live_revision_id = (SELECT id FROM deployment_revisions WHERE commit_sha = 'live')`)
	for unit, target := range map[string]string{"pending": "gone", "done": "gone", "other": "kept"} {
		exec(`INSERT INTO secret_instances (deployment_id, secret_id, scope, unit, authority_version, live_version, created_at, updated_at)
			VALUES (?, 'app-key', 'unit', ?, 1, 1, '', '')`, attached.DeploymentID, unit)
		if err := db.ClaimRouteRecords(target, "proof", unit, []string{unit + ".example.net"},
			contract.ExposurePrivate, true); err != nil {
			t.Fatal(err)
		}
		if _, err := db.EnsureConsumerDatabase("proof", unit, "db"); err != nil {
			t.Fatal(err)
		}
	}

	refused := func(unit, reason string) {
		t.Helper()
		if _, err := db.AbandonUnit("proof", unit); err == nil || !strings.Contains(err.Error(), reason) {
			t.Fatalf("abandon %s = %v, want %q", unit, err, reason)
		}
	}
	refused("pending", "commit state: retired first")

	pending.State, done.State = UnitRetired, UnitRetired
	if err := accept("retired", pending, done, other); err != nil {
		t.Fatal(err)
	}
	// This one finished retirement while its host still ran.
	exec(`UPDATE units SET retired_revision_id = live_revision_id, live_revision_id = NULL,
		retired_at = '2026-01-01T00:00:00Z' WHERE name = 'done'`)

	exec(`UPDATE targets SET last_seen_at = ? WHERE id = 'gone'`, now())
	refused("pending", "reported at")
	exec(`UPDATE targets SET last_seen_at = '2026-01-01T00:00:00Z' WHERE id = 'gone'`)
	exec(`INSERT INTO platform_revisions (id, repository_id, commit_sha, document_sha256, validation_detail, submitted_at)
		VALUES (1, ?, 'platform', 'doc', '{}', '')`, repository.ID)
	exec(`INSERT INTO platform_resources (kind, name, provider, adapter_contract, desired_state, desired_revision_id)
		VALUES ('host', 'gone', 'prepared-ubuntu', 1, 'active', 1)`)
	refused("pending", "still desired active")
	exec(`UPDATE platform_resources SET desired_state = 'retired'`)

	// An earlier ordinary retirement still waits for the machine.
	stuck, err := db.QueueOperationPayload("gone", opRetire, `{"deployment":"proof","unit":"pending"}`)
	if err != nil {
		t.Fatal(err)
	}
	abandoned, err := db.AbandonUnit("proof", "pending")
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(abandoned.Routes, []string{"pending.example.net"}) || !slices.Equal(abandoned.Databases, []string{"db"}) ||
		len(abandoned.DroppedOperations) != 1 || abandoned.DroppedOperations[0].ID != stuck.ID || abandoned.Settled {
		t.Fatalf("abandonment = %+v", abandoned)
	}
	if op, err := db.OperationByID(stuck.ID); err != nil || op.Status != StatusFailed {
		t.Fatalf("stuck operation = %+v, %v", op, err)
	}
	if _, err := db.AbandonUnit("proof", "done"); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"pending", "done"} {
		placed, _, err := db.UnitPlacement("proof", name)
		if err != nil || !placed.RetiredAt.Valid || !placed.PurgedAt.Valid || placed.LiveSHA.Valid ||
			placed.RetiredSHA.String != "live" {
			t.Fatalf("%s after abandonment = %+v, %v", name, placed, err)
		}
	}
	if placed, _, _ := db.UnitPlacement("proof", "done"); placed.RetiredAt.String != "2026-01-01T00:00:00Z" {
		t.Fatalf("completed retirement was rewritten: %+v", placed.RetiredAt)
	}
	if n := count(`SELECT COUNT(*) FROM operations WHERE status IN ('queued', 'running')`); n != 0 {
		t.Fatalf("%d operations were left for the removed host", n)
	}
	if n := count(`SELECT COUNT(*) FROM secret_instances WHERE live_version IS NULL`); n != 1 {
		t.Fatalf("retired secret instances = %d", n)
	}
	if n := count(`SELECT COUNT(*) FROM secret_instances`); n != 3 {
		t.Fatalf("secret catalog entries = %d, want all 3 retained", n)
	}
	if n := count(`SELECT COUNT(*) FROM target_routes`); n != 1 {
		t.Fatalf("routes = %d, want only the other unit's", n)
	}
	if _, err := db.ConsumerDatabaseOf("proof", "other", "db"); err != nil {
		t.Fatal(err)
	}

	replay, err := db.AbandonUnit("proof", "pending")
	if err != nil || !replay.Replayed || replay.Settled {
		t.Fatalf("replay = %+v, %v", replay, err)
	}
	items, err := db.UnsettledUnitAbandonments()
	if err != nil || len(items) != 2 {
		t.Fatalf("unsettled = %+v, %v", items, err)
	}
	for _, item := range items {
		if err := db.SettleUnitAbandonment(item); err != nil {
			t.Fatal(err)
		}
	}
	if replay, err = db.AbandonUnit("proof", "pending"); err != nil || !replay.Settled {
		t.Fatalf("settled replay = %+v, %v", replay, err)
	}
	// The next revision may drop both declarations.
	if err := accept("removed", other); err != nil {
		t.Fatal(err)
	}
}
