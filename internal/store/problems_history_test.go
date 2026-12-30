package store

import (
	"strings"
	"testing"
)

// Catches: attention applies one global history limit, trips over a malformed
// payload, or keeps a failure whose recovery finished at the same time.
func TestAttentionHistoryKeepsEachDeploymentWindow(t *testing.T) {
	db := problemsBenchmarkStore(t, 3, 230)
	exec := func(query string, args ...any) {
		t.Helper()
		if _, err := db.db.Exec(query, args...); err != nil {
			t.Fatal(err)
		}
	}
	// Old failures for a distinct subject must remain outside the 200-row window.
	exec(`UPDATE operations SET status='failed' WHERE id LIKE '%-000' OR id LIKE '%-229'`)
	exec(`UPDATE steps SET payload=json_set(payload,'$.unit','forgotten') WHERE operation_id LIKE '%-000'`)
	// A compound operation contributes step rows, not one row per operation.
	exec(`INSERT INTO steps(operation_id,step_key,status,payload)
		VALUES ('operation-01-229','second','succeeded','{"deployment":"deployment-01","installation":"client"}')`)
	// Preserve queued-event expansion after the step window has been selected.
	exec(`UPDATE operations SET created_at='2025-01-01T00:00:00Z' WHERE id LIKE '%-229'`)
	// One malformed payload must not break diagnostics for other valid steps.
	exec(`UPDATE steps SET payload='not-json' WHERE operation_id='operation-02-001'`)

	selected := []string{"deployment-00", "deployment-01"}
	check := func(recovered bool) {
		t.Helper()
		for _, deployment := range selected {
			events, err := db.operationEvents(deployment, 200)
			if err != nil {
				t.Fatal(err)
			}
			if len(events) < 200 {
				t.Fatalf("%s history has %d events, want its whole window", deployment, len(events))
			}
			for _, event := range events {
				if event.Resource == "unit/forgotten" {
					t.Fatal("an old failure escaped the bounded history window")
				}
			}
		}
		problems, err := db.OperatorProblems("")
		if err != nil {
			t.Fatal(err)
		}
		failed := false
		for _, problem := range problems {
			if problem.Deployment == selected[0] && problem.Code == "operation_failed" {
				failed = true
			}
		}
		if failed == recovered {
			t.Fatalf("latest failure=%v recovered=%v", failed, recovered)
		}
	}
	check(false)
	// A distinct later-created success with the same completion timestamp must win.
	exec(`INSERT INTO operations(id,target_id,type,status,created_at,updated_at)
		SELECT 'operation-00-recovered',target_id,type,'succeeded',updated_at,updated_at
		FROM operations WHERE id='operation-00-229'`)
	exec(`INSERT INTO steps(operation_id,step_key,status,payload)
		SELECT 'operation-00-recovered',step_key,'succeeded',payload
		FROM steps WHERE operation_id='operation-00-229'`)
	check(true)
}

// Catches: a subject lookup that scans the history again, which decodes every
// stored payload and made each one take over half a second.
func TestSubjectLookupsUseTheirIndexes(t *testing.T) {
	db := problemsBenchmarkStore(t, 1, 1)
	for index, query := range map[string]string{
		"steps_by_subject": `SELECT o.id, st.unit, st.installation, st.backup, st.desired_sha, st.step_key
			FROM operations o JOIN steps st ON st.operation_id = o.id WHERE st.deployment = 'x'`,
		"steps_subject_of_operation": `SELECT s.deployment, s.unit, s.installation, s.source FROM steps s
			WHERE s.operation_id = 'x' AND s.deployment IS NOT NULL LIMIT 1`,
		"operations_status": `SELECT id FROM operations WHERE status IN ('queued', 'running')`,
	} {
		rows, err := db.db.Query("EXPLAIN QUERY PLAN " + query)
		if err != nil {
			t.Fatal(err)
		}
		var plan []string
		for rows.Next() {
			var id, parent, unused int
			var detail string
			if err := rows.Scan(&id, &parent, &unused, &detail); err != nil {
				t.Fatal(err)
			}
			plan = append(plan, detail)
		}
		if err := rows.Close(); err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(strings.Join(plan, "\n"), "INDEX "+index+" ") {
			t.Errorf("%s is not used: %q", index, plan)
		}
	}
}
