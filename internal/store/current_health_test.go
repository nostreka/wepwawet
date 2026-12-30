package store

import (
	"path/filepath"
	"testing"
	"time"
)

// Catches: a health report changing deployment provenance, or an old healthy
// sample remaining healthy after either reporting or the target itself stops.
func TestCurrentHealthIsSeparateFromLiveIdentityAndExpires(t *testing.T) {
	database, err := Open(filepath.Join(t.TempDir(), "wepwawet.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	sha := "0123456789012345678901234567890123456789"
	if _, err := database.db.Exec(`
		INSERT INTO deployments (id, name, created_at) VALUES (1, 'memory', 'now');
		INSERT INTO deployment_revisions
			(id, deployment_id, commit_sha, document_sha256, validation_status, validation_detail, submitted_at)
			VALUES (1, 1, ?, 'doc', 'valid', '', 'now');
		UPDATE deployments SET desired_revision_id = 1 WHERE id = 1;
		INSERT INTO targets (id, capabilities, created_at)
			VALUES ('alder', '["compose"]', 'now');
		INSERT INTO units (deployment_id, name, target, live_revision_id, state, stateless, databases)
			VALUES (1, 'jamie', 'alder', 1, 'active', 1, 0);`,
		sha); err != nil {
		t.Fatal(err)
	}
	if _, err := database.db.Exec(`UPDATE targets SET last_seen_at = ? WHERE id = 'alder'`,
		time.Now().UTC().Format(time.RFC3339Nano)); err != nil {
		t.Fatal(err)
	}

	services := []CurrentHealthService{{Service: "api", Status: HealthHealthy, Reason: "native Compose healthcheck reported healthy"}}
	if err := database.RecordCurrentHealth("alder", []CurrentHealthReport{{
		Deployment: "memory", Unit: "jamie", LiveSHA: sha, Status: HealthHealthy, Services: services,
	}}); err != nil {
		t.Fatal(err)
	}
	rows, err := database.Status("memory")
	if err != nil || len(rows) != 1 || len(rows[0].Units) != 1 {
		t.Fatalf("status=%+v err=%v", rows, err)
	}
	unit := rows[0].Units[0]
	if unit.LiveSHA.String != sha || unit.CurrentHealth.Status != HealthHealthy || !unit.CurrentHealth.ObservedAt.Valid {
		t.Fatalf("healthy unit=%+v", unit)
	}

	services[0].Status = HealthDegraded
	services[0].Reason = "service api: native Compose healthcheck reported unhealthy"
	if err := database.RecordCurrentHealth("alder", []CurrentHealthReport{{
		Deployment: "memory", Unit: "jamie", LiveSHA: sha, Status: HealthDegraded, Services: services,
	}}); err != nil {
		t.Fatal(err)
	}
	rows, err = database.Status("memory")
	if err != nil || rows[0].Units[0].LiveSHA.String != sha || rows[0].Units[0].CurrentHealth.Status != HealthDegraded {
		t.Fatalf("degraded status=%+v err=%v", rows, err)
	}

	stale := time.Now().UTC().Add(-currentHealthWindow - time.Minute).Format(time.RFC3339Nano)
	if _, err := database.db.Exec(`UPDATE units SET current_health_at = ?`, stale); err != nil {
		t.Fatal(err)
	}
	rows, _ = database.Status("memory")
	if rows[0].Units[0].CurrentHealth.Status != HealthStale {
		t.Fatalf("old report remained %q", rows[0].Units[0].CurrentHealth.Status)
	}
	if _, err := database.db.Exec(`UPDATE targets SET last_seen_at = ?`, stale); err != nil {
		t.Fatal(err)
	}
	rows, _ = database.Status("memory")
	if rows[0].Units[0].CurrentHealth.Status != HealthUnreachable {
		t.Fatalf("offline target remained %q", rows[0].Units[0].CurrentHealth.Status)
	}
}
