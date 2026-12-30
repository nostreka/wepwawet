package store

import (
	"database/sql"
	"fmt"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	_ "modernc.org/sqlite"
)

// Catches: the withdrawn Zitadel migration hostname surviving an upgrade and
// being republished when private deployment routes move to Cloudflare.
func TestSchema65WithdrawsRetiredZitadelMigrationRoute(t *testing.T) {
	entries, err := migrations.ReadDir("migrations")
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, entry := range entries {
		names = append(names, entry.Name())
	}
	sort.Strings(names)
	if len(names) < 65 || names[64] != "065_withdraw_retired_zitadel_route.sql" {
		t.Fatalf("migration 65 order = %v", names)
	}

	path := filepath.Join(t.TempDir(), "wepwawet.db")
	db, err := sql.Open("sqlite", "file:"+path+"?_pragma=synchronous(OFF)")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`CREATE TABLE schema_migrations (
        version INTEGER PRIMARY KEY, applied_at TEXT NOT NULL)`); err != nil {
		t.Fatal(err)
	}
	for index, name := range names[:64] {
		statements, err := migrations.ReadFile("migrations/" + name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := db.Exec(string(statements)); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if _, err := db.Exec(`INSERT INTO schema_migrations (version, applied_at) VALUES (?, 'now')`, index+1); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := db.Exec(`INSERT INTO target_routes
        (target_id, host, exposure, deployment, unit, pathless) VALUES
        ('alder', 'id.example.net', 'private', 'nostreka-zitadel', '', 1),
        ('alder', 'portal.example.net', 'private', 'nostreka-homepage', 'alder', 1)`); err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}

	database, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	var stale, retained int
	if err := database.db.QueryRow(`SELECT COUNT(*) FROM target_routes WHERE host = 'id.example.net'`).Scan(&stale); err != nil {
		t.Fatal(err)
	}
	if err := database.db.QueryRow(`SELECT COUNT(*) FROM target_routes WHERE host = 'portal.example.net'`).Scan(&retained); err != nil {
		t.Fatal(err)
	}
	if stale != 0 || retained != 1 {
		t.Fatalf("route cleanup stale=%d retained=%d", stale, retained)
	}
}

// Catches: upgrading an existing database waiting for a later deployment
// submission before reconstructing release-group membership, which would keep
// an older reported digest looking current and hide unknown provenance.
func TestSchema47BackfillsAcceptedArtifactPins(t *testing.T) {
	entries, err := migrations.ReadDir("migrations")
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, entry := range entries {
		names = append(names, entry.Name())
	}
	sort.Strings(names)
	if len(names) < 48 || names[47] != "048_deployment_artifact_pins.sql" {
		t.Fatalf("migration 48 order = %v", names)
	}

	path := filepath.Join(t.TempDir(), "wepwawet.db")
	db, err := sql.Open("sqlite", "file:"+path+"?_pragma=synchronous(OFF)")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`CREATE TABLE schema_migrations (
        version INTEGER PRIMARY KEY, applied_at TEXT NOT NULL)`); err != nil {
		t.Fatal(err)
	}
	for index, name := range names[:47] {
		statements, err := migrations.ReadFile("migrations/" + name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := db.Exec(string(statements)); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if _, err := db.Exec(`INSERT INTO schema_migrations (version, applied_at) VALUES (?, 'now')`,
			index+1); err != nil {
			t.Fatal(err)
		}
	}

	appDigest := "sha256:" + strings.Repeat("a", 64)
	oldFrontDigest := "sha256:" + strings.Repeat("b", 64)
	newFrontDigest := "sha256:" + strings.Repeat("c", 64)
	appCommit := strings.Repeat("1", 40)
	frontCommit := strings.Repeat("2", 40)
	detail := fmt.Sprintf(`{"artifacts":[
        {"package_path":"git.example.com/nostreka/proof/api","digest":%q,"service":"app","release_group":"application"},
        {"package_path":"git.example.com/nostreka/proof/web","digest":%q,"service":"front","release_group":"application"}
    ]}`, appDigest, newFrontDigest)
	if _, err := db.Exec(`INSERT INTO deployments (id, name, created_at) VALUES (1, 'proof', 'now')`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO deployment_revisions
		(id, deployment_id, commit_sha, document_sha256, validation_status, validation_detail, submitted_at)
		VALUES (1, 1, ?, 'document', 'valid', ?, 'now')`, strings.Repeat("d", 40), detail); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`UPDATE deployments SET desired_revision_id = 1 WHERE id = 1`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO repositories
			(id, deployment_id, forge, project_path, project_id, default_branch, token_id,
			 token_verifier, token_authority, token_issued_at, created_at)
			VALUES
			(1, 1, 'onedev', 'nostreka/proof/deployment', 11, 'main', 'deployment-token',
			 'verifier', 'deployment-authority', 'now', 'now'),
			(2, NULL, 'onedev', 'nostreka/proof', 12, 'main', 'product-token',
			 'verifier', 'product-authority', 'now', 'now')`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO product_artifacts
			(repository_id, source_commit, package_path, digest, reported_at,
			 deployment_repository_id, service, promotion_state, updated_at, release_group)
			VALUES
			(2, ?, 'git.example.com/nostreka/proof/api', ?, 'now', 1, 'app', 'current', 'now', 'application'),
			(2, ?, 'git.example.com/nostreka/proof/web', ?, 'now', 1, 'front', 'current', 'now', 'application')`,
		appCommit, appDigest, frontCommit, oldFrontDigest); err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}

	database, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	groups, err := database.ReleaseGroups("proof")
	if err != nil {
		t.Fatal(err)
	}
	if len(groups) != 1 || !groups[0].Skew || len(groups[0].Members) != 2 ||
		groups[0].Members[0].Service != "app" || groups[0].Members[0].SourceCommit != appCommit ||
		groups[0].Members[1].Service != "front" || groups[0].Members[1].SourceCommit != "" {
		t.Fatalf("backfilled release group = %+v", groups)
	}
	var oldState string
	if err := database.db.QueryRow(`SELECT promotion_state FROM product_artifacts
		WHERE service = 'front'`).Scan(&oldState); err != nil {
		t.Fatal(err)
	}
	if oldState != PromotionSuperseded {
		t.Fatalf("old front artifact state = %q", oldState)
	}
}

// Catches: upgrading a live schema-91 database leaving an orphaned promotion
// for a removed service reported as promotion=open, or dropping its legacy
// pull_request_id before startup reconciliation can backfill the true number.
func TestSchema91UpgradesOrphanedPromotionAndAddsPullRequestNumber(t *testing.T) {
	entries, err := migrations.ReadDir("migrations")
	if err != nil {
		t.Fatal(err)
	}
	names := make([]string, 0, len(entries))
	for _, entry := range entries {
		names = append(names, entry.Name())
	}
	sort.Strings(names)
	if len(names) < 92 || names[91] != "092_artifact_promotion_pull_request_number.sql" {
		t.Fatalf("migration 92 missing or misordered: %v", names[len(names)-3:])
	}

	path := filepath.Join(t.TempDir(), "wepwawet.db")
	db, err := sql.Open("sqlite", "file:"+path+"?_pragma=synchronous(OFF)")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`CREATE TABLE schema_migrations (
        version INTEGER PRIMARY KEY, applied_at TEXT NOT NULL)`); err != nil {
		t.Fatal(err)
	}
	for index, name := range names[:91] {
		raw, err := migrations.ReadFile("migrations/" + name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := db.Exec(string(raw)); err != nil {
			t.Fatalf("apply %s: %v", name, err)
		}
		if _, err := db.Exec(`INSERT INTO schema_migrations (version, applied_at) VALUES (?, 'now')`,
			index+1); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := db.Exec(`INSERT INTO deployments (id, name, created_at) VALUES (1, 'jamie-leedoe-portfolio', 'now')`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO deployment_revisions
		(id, deployment_id, commit_sha, document_sha256, validation_status, validation_detail, submitted_at)
		VALUES (1, 1, ?, 'doc', 'valid', '{}', 'now')`, strings.Repeat("a", 40)); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`UPDATE deployments SET desired_revision_id = 1 WHERE id = 1`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO repositories
		(id, deployment_id, forge, project_path, project_id, default_branch, token_id,
		 token_verifier, token_authority, token_issued_at, created_at)
		VALUES
		(1, 1, 'onedev', 'jamie/leedoe-portfolio/deployment', 52, 'main', 'dep-tok',
		 'verifier', 'dep-auth', 'now', 'now'),
		(2, NULL, 'onedev', 'jamie/leedoe-portfolio', 51, 'main', 'prod-tok',
		 'verifier', 'prod-auth', 'now', 'now')`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO deployment_artifact_pins
		(deployment_id, package_path, digest, service, release_group)
		VALUES (1, 'git.example.com/jamie/leedoe-portfolio/image', ?, 'app', '')`,
		"sha256:"+strings.Repeat("1", 64)); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO product_artifacts
		(repository_id, source_commit, package_path, digest, reported_at,
		 deployment_repository_id, service, pull_request_id, promotion_state, updated_at, release_group)
		VALUES
		(2, ?, 'git.example.com/jamie/leedoe-portfolio/image', ?, 'now', 1, 'database-import', 401, 'open', 'now', ''),
		(2, ?, 'git.example.com/jamie/leedoe-portfolio/image', ?, 'now', 1, 'app', 402, 'open', 'now', '')`,
		strings.Repeat("b", 40), "sha256:"+strings.Repeat("2", 64),
		strings.Repeat("c", 40), "sha256:"+strings.Repeat("3", 64)); err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}

	database, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()

	artifacts, err := database.Artifacts("jamie-leedoe-portfolio")
	if err != nil {
		t.Fatal(err)
	}
	byService := map[string]Artifact{}
	for _, a := range artifacts {
		byService[a.Service] = a
	}
	orphan := byService["database-import"]
	if orphan.PromotionState != PromotionSuperseded || !orphan.PullRequestID.Valid ||
		orphan.PullRequestID.Int64 != 401 || orphan.PullRequestNumber.Valid {
		t.Fatalf("orphaned database-import row after upgrade = %+v", orphan)
	}
	active := byService["app"]
	if active.PromotionState != PromotionOpen || !active.PullRequestID.Valid ||
		active.PullRequestID.Int64 != 402 || active.PullRequestNumber.Valid {
		t.Fatalf("declared app row after upgrade = %+v", active)
	}
	requests, err := database.PromotionPulls()
	if err != nil {
		t.Fatal(err)
	}
	if len(requests) != 2 || requests[0].ID != 402 || !requests[0].Active || requests[1].ID != 401 || requests[1].Active {
		t.Fatalf("queued pull requests: %+v", requests)
	}
}

// Catches: a live schema-25 database skipping or misordering provider facts
// because both b3kb and ga3j claimed migration 025.
func TestSchema25UpgradesToProviderFactsSchema26(t *testing.T) {
	entries, err := migrations.ReadDir("migrations")
	if err != nil {
		t.Fatal(err)
	}
	names := make([]string, 0, len(entries))
	for _, entry := range entries {
		names = append(names, entry.Name())
	}
	sort.Strings(names)
	if len(names) < 26 || names[24] != "025_backup_broker_identity.sql" || names[25] != "026_provider_facts.sql" {
		t.Fatalf("migration 25/26 order = %v", names)
	}

	path := filepath.Join(t.TempDir(), "wepwawet.db")
	db, err := sql.Open("sqlite", "file:"+path+"?_pragma=synchronous(OFF)")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`CREATE TABLE schema_migrations (
        version INTEGER PRIMARY KEY, applied_at TEXT NOT NULL)`); err != nil {
		t.Fatal(err)
	}
	for index, name := range names[:25] {
		statements, err := migrations.ReadFile("migrations/" + name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := db.Exec(string(statements)); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if _, err := db.Exec(`INSERT INTO schema_migrations (version, applied_at) VALUES (?, 'now')`, index+1); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := db.Exec(`INSERT INTO targets
        (id, capabilities, created_at, backup_primary, backup_mirror)
        VALUES ('willow', '["backup"]', 'now', 'primary', 'mirror')`); err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}

	database, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	target, err := database.TargetByID("willow")
	if err != nil {
		t.Fatal(err)
	}
	if target.BackupPrimary != "" || target.BackupMirror != "" {
		t.Fatalf("provider selection remained target heartbeat state: %+v", target)
	}
	var providerFacts string
	if err := database.db.QueryRow(`SELECT provider_facts FROM targets WHERE id = 'willow'`).Scan(&providerFacts); err != nil {
		t.Fatal(err)
	}
	if providerFacts != "{}" {
		t.Fatalf("provider facts default = %q", providerFacts)
	}
	var applied int
	if err := database.db.QueryRow(`SELECT COUNT(*) FROM schema_migrations WHERE version = 26`).Scan(&applied); err != nil {
		t.Fatal(err)
	}
	if applied != 1 {
		t.Fatalf("migration 26 applied %d times", applied)
	}
}

// Catches: the TCP schema upgrade dropping or invalidating an existing live
// HTTP grant while rebuilding SQLite's protocol CHECK constraint.
func TestSchema35UpgradesServiceGrantsForTCP(t *testing.T) {
	entries, err := migrations.ReadDir("migrations")
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, entry := range entries {
		names = append(names, entry.Name())
	}
	sort.Strings(names)
	if len(names) < 36 || names[35] != "036_tcp_service_grants.sql" {
		t.Fatalf("migration 36 order = %v", names)
	}

	path := filepath.Join(t.TempDir(), "wepwawet.db")
	db, err := sql.Open("sqlite", "file:"+path+"?_pragma=synchronous(OFF)")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`CREATE TABLE schema_migrations (
        version INTEGER PRIMARY KEY, applied_at TEXT NOT NULL)`); err != nil {
		t.Fatal(err)
	}
	for index, name := range names[:35] {
		statements, err := migrations.ReadFile("migrations/" + name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := db.Exec(string(statements)); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if _, err := db.Exec(`INSERT INTO schema_migrations (version, applied_at) VALUES (?, 'now')`, index+1); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := db.Exec(`INSERT INTO deployments (id, name, created_at)
        VALUES (1, 'provider', 'now'), (2, 'consumer', 'now')`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO service_workload_grants (
        grant_id, producer_deployment_id, producer_secret_id,
        consumer_deployment_id, consumer_unit, consumer_service, consumer_alias,
        protocol, locality, provider_unit, provider_target, consumer_target,
        desired_present, created_at, updated_at)
        VALUES ('sg-http', 1, 'api', 2, 'one', 'worker', 'api',
        'http', 'target', 'one', 'alder', 'alder', 1, 'now', 'now')`); err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}

	database, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	var protocol string
	if err := database.db.QueryRow(`SELECT protocol FROM service_workload_grants WHERE grant_id = 'sg-http'`).Scan(&protocol); err != nil {
		t.Fatal(err)
	}
	if protocol != "http" {
		t.Fatalf("retained protocol = %q", protocol)
	}
	if _, err := database.db.Exec(`INSERT INTO service_workload_grants (
        grant_id, producer_deployment_id, producer_secret_id,
        consumer_deployment_id, consumer_unit, consumer_service, consumer_alias,
        protocol, locality, provider_unit, provider_target, consumer_target,
        desired_present, created_at, updated_at)
        VALUES ('sg-tcp', 1, 'tcp', 2, 'one', 'worker', 'tcp',
        'tcp', 'target', 'one', 'alder', 'alder', 1, 'now', 'now')`); err != nil {
		t.Fatal(err)
	}
}

// Catches: the fleet schema upgrade dropping an existing target-local grant
// while rebuilding SQLite's locality constraint and adding listener state.
func TestSchema36UpgradesServiceGrantsForFleet(t *testing.T) {
	entries, err := migrations.ReadDir("migrations")
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, entry := range entries {
		names = append(names, entry.Name())
	}
	sort.Strings(names)
	if len(names) < 37 || names[36] != "037_fleet_service_grants.sql" {
		t.Fatalf("migration 37 order = %v", names)
	}

	path := filepath.Join(t.TempDir(), "wepwawet.db")
	db, err := sql.Open("sqlite", "file:"+path+"?_pragma=synchronous(OFF)")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`CREATE TABLE schema_migrations (
        version INTEGER PRIMARY KEY, applied_at TEXT NOT NULL)`); err != nil {
		t.Fatal(err)
	}
	for index, name := range names[:36] {
		statements, err := migrations.ReadFile("migrations/" + name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := db.Exec(string(statements)); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if _, err := db.Exec(`INSERT INTO schema_migrations (version, applied_at) VALUES (?, 'now')`, index+1); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := db.Exec(`INSERT INTO deployments (id, name, created_at)
        VALUES (1, 'provider', 'now'), (2, 'consumer', 'now')`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO service_workload_grants (
        grant_id, producer_deployment_id, producer_secret_id,
        consumer_deployment_id, consumer_unit, consumer_service, consumer_alias,
        protocol, locality, provider_unit, provider_target, consumer_target,
        desired_present, created_at, updated_at)
        VALUES ('sg-target', 1, 'api', 2, 'one', 'worker', 'api',
        'tcp', 'target', 'one', 'alder', 'alder', 1, 'now', 'now')`); err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	database, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	var locality string
	if err := database.db.QueryRow(`SELECT locality FROM service_workload_grants
		WHERE grant_id = 'sg-target'`).Scan(&locality); err != nil {
		t.Fatal(err)
	}
	if locality != "target" {
		t.Fatalf("retained locality = %q", locality)
	}
	if _, err := database.db.Exec(`INSERT INTO service_workload_grants (
        grant_id, producer_deployment_id, producer_secret_id,
        consumer_deployment_id, consumer_unit, consumer_service, consumer_alias,
        protocol, locality, provider_unit, provider_target, consumer_target,
        desired_present, created_at, updated_at)
        VALUES ('sg-fleet', 1, 'api', 2, 'one', 'worker', 'fleet-api',
        'http', 'fleet', 'one', 'dogwood', 'alder', 1, 'now', 'now')`); err != nil {
		t.Fatal(err)
	}
}

// Catches: a duplicated, skipped or unnumbered migration filename shifting
// every later version, so an already-migrated database silently skips a
// migration and fails later with a missing column.
func TestMigrationPlanRejectsInconsistentVersions(t *testing.T) {
	inconsistent := map[string][]string{
		"duplicate":  {"001_initial.sql", "002_targets.sql", "002_routes.sql"},
		"missing":    {"001_initial.sql", "003_routes.sql"},
		"unnumbered": {"001_initial.sql", "targets.sql"},
		"malformed":  {"001_initial.sql", "00x_targets.sql"},
		"short":      {"1_initial.sql"},
		"wide":       {"0001_initial.sql"},
		"signed":     {"+01_initial.sql"},
		"zero":       {"000_initial.sql"},
	}
	for name, names := range inconsistent {
		if _, err := migrationPlan(names); err == nil {
			t.Fatalf("%s migration set accepted: %v", name, names)
		}
	}

	files, err := embeddedMigrations()
	if err != nil {
		t.Fatal(err)
	}
	for index, file := range files {
		if file.version != index+1 || !strings.HasPrefix(file.name, fmt.Sprintf("%03d_", file.version)) {
			t.Fatalf("embedded migration %d = %+v", index, file)
		}
	}
}

// Catches: a database written by a newer build opening against an older
// embedded schema, where the unknown applied versions would be ignored and the
// older migrations re-run on top of a newer schema.
func TestOpenRefusesAppliedVersionsTheSchemaDoesNotDefine(t *testing.T) {
	path := filepath.Join(t.TempDir(), "wepwawet.db")
	database, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := database.db.Exec(`INSERT INTO schema_migrations (version, applied_at)
        VALUES (9001, 'now')`); err != nil {
		t.Fatal(err)
	}
	if err := database.Close(); err != nil {
		t.Fatal(err)
	}
	reopened, err := Open(path)
	if err == nil {
		reopened.Close()
		t.Fatal("an unknown applied migration version opened without a diagnostic")
	}
	if !strings.Contains(err.Error(), "9001") {
		t.Fatalf("diagnostic does not name the inconsistency: %v", err)
	}
}
