package store

import (
	"errors"
	"testing"
	"time"
)

// Catches: a scheduled issued rotation failing after advancing the desired
// generation and disappearing from the replacement queue.
func TestDueIssuedRotationCanRetryPendingGeneration(t *testing.T) {
	database, err := Open(t.TempDir() + "/wepwawet.db")
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()

	granted := time.Date(2026, 8, 28, 7, 16, 0, 0, time.UTC)
	stamp := granted.Format(time.RFC3339Nano)
	_, err = database.db.Exec(`INSERT INTO secret_leases
		(consumer_deployment, consumer_unit, consumer_alias, service, generation,
		 granted_at, max_ttl, before_expiry, payload, state, created_at, updated_at, granted_generation)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		"zitadel", "production", "database", "", 2, stamp, "90d", "", "live-payload",
		LeaseActive, stamp, stamp, 1)
	if err != nil {
		t.Fatal(err)
	}

	deadline := granted.Add(90 * 24 * time.Hour)
	for _, check := range []struct {
		at   time.Time
		want int
	}{
		{deadline.Add(-time.Second), 0},
		{deadline, 1},
	} {
		due, err := database.LeasesDueForReplacement(check.at)
		if err != nil {
			t.Fatal(err)
		}
		if len(due) != check.want {
			t.Fatalf("due at %s = %v, want %d credentials", check.at, due, check.want)
		}
		if len(due) == 1 && (due[0].Generation != 2 || due[0].GrantedGeneration != 1) {
			t.Fatalf("pending generation was lost: %+v", due[0])
		}
	}
}

// Catches: reconciling the same credential generation postponing its rotation
// window even though no fresh credential was issued.
func TestStampGrantedLeasesPreservesSameGenerationTime(t *testing.T) {
	database, err := Open(t.TempDir() + "/wepwawet.db")
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()

	const granted = "2026-08-27T05:48:42Z"
	_, err = database.db.Exec(`INSERT INTO secret_leases
		(consumer_deployment, consumer_unit, consumer_alias, service, generation,
		 granted_at, max_ttl, before_expiry, payload, state, created_at, updated_at, granted_generation)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		"memory", "jamie", "database", "api", 1, granted, "72h", "1h", "old",
		LeaseActive, granted, granted, 1)
	if err != nil {
		t.Fatal(err)
	}
	tx, err := database.db.Begin()
	if err != nil {
		t.Fatal(err)
	}
	body := activationPayload{Deployment: "memory", Unit: "jamie"}
	body.Secrets = append(body.Secrets, struct {
		Secret       string `json:"secret"`
		Service      string `json:"service"`
		Type         string `json:"type"`
		Version      int    `json:"version"`
		DatabaseMode string `json:"database_mode"`
		GlobalSecret string `json:"global_secret"`
	}{Secret: "database", Service: "api", Type: "database_credentials", Version: 1})
	if err := stampGrantedLeases(tx, body, "fresh-payload"); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}

	var gotGranted, gotPayload string
	if err := database.db.QueryRow(`SELECT granted_at, payload FROM secret_leases
		WHERE consumer_deployment = 'memory' AND consumer_unit = 'jamie' AND consumer_alias = 'database' AND service = 'api'`).
		Scan(&gotGranted, &gotPayload); err != nil {
		t.Fatal(err)
	}
	if gotGranted != granted || gotPayload != "fresh-payload" {
		t.Fatalf("granted_at=%s payload=%s", gotGranted, gotPayload)
	}
	due, err := database.LeasesDueForReplacement(time.Date(2026, 8, 30, 5, 0, 0, 0, time.UTC))
	if err != nil {
		t.Fatal(err)
	}
	if len(due) != 1 {
		t.Fatalf("same-generation reconciliation postponed replacement: due=%+v", due)
	}
}

// Catches: a replacement that can never succeed restarting its unit every five
// minutes for days, or a short failure losing the quick retries that fit
// before the credential expires.
func TestFailingLeaseReplacementSlowsDownAfterItsWindow(t *testing.T) {
	database, err := Open(t.TempDir() + "/wepwawet.db")
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	if err := database.CreateTarget("holly", nil); err != nil {
		t.Fatal(err)
	}
	const payload = `{"deployment":"wifi","unit":"production"}`
	stamp := time.Now().UTC().Format(time.RFC3339Nano)
	if _, err := database.db.Exec(`INSERT INTO deployments(id, name, created_at) VALUES (1, 'wifi', 'now');
		INSERT INTO units(deployment_id, name, target) VALUES (1, 'production', 'holly')`); err != nil {
		t.Fatal(err)
	}
	if _, err := database.db.Exec(`INSERT INTO secret_leases
		(consumer_deployment, consumer_unit, consumer_alias, service, generation,
		 granted_at, max_ttl, before_expiry, payload, state, created_at, updated_at, granted_generation)
		VALUES ('wifi', 'production', 'database', 'api', 2, ?, '72h', '1h', ?, ?, ?, ?, 1)`,
		stamp, payload, LeaseActive, stamp, stamp); err != nil {
		t.Fatal(err)
	}
	lease := SecretLease{ConsumerDeployment: "wifi", ConsumerUnit: "production", ConsumerAlias: "database",
		Service: "api", Generation: 2, GrantedGeneration: 1, Payload: payload}
	// attempt proves the replacement waits exactly delay after the last failure.
	attempt := func(delay time.Duration, status string) {
		t.Helper()
		last, err := time.Parse(time.RFC3339Nano, stamp)
		if err != nil {
			t.Fatal(err)
		}
		if delay > 0 {
			if _, err := database.QueueLeaseReplacement("holly", []SecretLease{lease}, payload,
				last.Add(delay-time.Second)); !errors.Is(err, ErrLeaseReplacementDeferred) {
				t.Fatalf("a retry before %s = %v, want deferred", delay, err)
			}
		}
		operation, err := database.QueueLeaseReplacement("holly", []SecretLease{lease}, payload, last.Add(delay))
		if err != nil {
			t.Fatalf("a retry after %s: %v", delay, err)
		}
		if _, err := database.ClaimNextStep("holly"); err != nil {
			t.Fatal(err)
		}
		if err := database.CompleteStepForTarget("holly", operation.ID, "execute", status, `{}`); err != nil {
			t.Fatal(err)
		}
		finished, err := database.OperationByID(operation.ID)
		if err != nil {
			t.Fatal(err)
		}
		stamp = finished.UpdatedAt
	}
	attempt(0, StatusFailed)
	for range leaseReplacementQuickRetries - 1 {
		attempt(leaseReplacementRetryDelay, StatusFailed)
	}
	attempt(leaseReplacementLongRetryDelay, StatusFailed)
	attempt(leaseReplacementLongRetryDelay, StatusFailed)

	// A later success starts over with quick retries.
	stamp = time.Now().UTC().Format(time.RFC3339Nano)
	for _, status := range []string{StatusSucceeded, StatusFailed} {
		if _, err := database.db.Exec(`INSERT INTO operations(id, target_id, type, status, created_at, updated_at)
			VALUES (?, 'holly', 'unit.activate', ?, ?, ?)`, status, status, stamp, stamp); err != nil {
			t.Fatal(err)
		}
		if _, err := database.db.Exec(`INSERT INTO steps(operation_id, step_key, status, payload)
			VALUES (?, 'execute', ?, ?)`, status, status, payload); err != nil {
			t.Fatal(err)
		}
		last, _ := time.Parse(time.RFC3339Nano, stamp)
		if status == StatusSucceeded {
			stamp = last.Add(time.Second).Format(time.RFC3339Nano)
		}
	}
	attempt(leaseReplacementRetryDelay, StatusFailed)
}

// Catches: a replacement read before a move or a newer activation replaying the
// old activation once that change has committed.
func TestLeaseReplacementRejectsStaleRead(t *testing.T) {
	const payload = `{"deployment":"wifi","unit":"production"}`
	for name, change := range map[string]string{
		"moved unit":      `UPDATE units SET target = 'willow'`,
		"newer payload":   `UPDATE secret_leases SET payload = 'newer'`,
		"cleared payload": `UPDATE secret_leases SET payload = ''`,
	} {
		t.Run(name, func(t *testing.T) {
			database, err := Open(t.TempDir() + "/wepwawet.db")
			if err != nil {
				t.Fatal(err)
			}
			defer database.Close()
			if err := database.CreateTarget("holly", nil); err != nil {
				t.Fatal(err)
			}
			if _, err := database.EnsureIssuedGeneration("wifi", "production", "database", "90d"); err != nil {
				t.Fatal(err)
			}
			if _, err := database.db.Exec(`INSERT INTO deployments(id, name, created_at) VALUES (1, 'wifi', 'now');
				INSERT INTO units(deployment_id, name, target) VALUES (1, 'production', 'holly');
				UPDATE secret_leases SET granted_generation = 1, granted_at = '2020-01-01T00:00:00Z'`); err != nil {
				t.Fatal(err)
			}
			if _, err := database.db.Exec(`UPDATE secret_leases SET payload = ?`, payload); err != nil {
				t.Fatal(err)
			}
			leases, err := database.LeasesDueForReplacement(time.Now())
			if err != nil || len(leases) != 1 {
				t.Fatalf("due leases = %+v (%v)", leases, err)
			}
			if _, err := database.db.Exec(change); err != nil {
				t.Fatal(err)
			}
			if _, err := database.QueueLeaseReplacement("holly", leases, payload, time.Now()); !errors.Is(err, ErrConflict) {
				t.Fatalf("stale replacement = %v, want conflict", err)
			}
			var generation, operations int
			if err := database.db.QueryRow(`SELECT generation, (SELECT COUNT(*) FROM operations) FROM secret_leases`).
				Scan(&generation, &operations); err != nil {
				t.Fatal(err)
			}
			if generation != 1 || operations != 0 {
				t.Fatalf("stale replacement changed state: generation=%d operations=%d", generation, operations)
			}
		})
	}
}
