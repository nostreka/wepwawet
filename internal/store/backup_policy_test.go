package store_test

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/nostreka/wepwawet/internal/backuppolicy"
	"github.com/nostreka/wepwawet/internal/cli"
	"github.com/nostreka/wepwawet/internal/providerfacts"
	"github.com/nostreka/wepwawet/internal/store"
)

const validCatalog = `revision: 1
authority: infrastructure/catalog/backup-policies.yml
policies:
  standard:
    kind: standard
    captures:
      frequent: {schedule: "*-*-* 06,12,18:10:00 UTC", randomized_delay: 45m, destinations: [mnemosyne-sftp]}
      daily: {schedule: "*-*-* 00:10:00 UTC", randomized_delay: 45m, destinations: [mnemosyne-sftp, mnemosyne-b2]}
    retention:
      mnemosyne-sftp: {six_hourly: 28, daily: 30, monthly: 12}
      mnemosyne-b2: {six_hourly: 0, daily: 30, monthly: 0}
`

const revA = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
const revB = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"

// Catches a metadata-only release blocking a manual backup, or real delivery drift being ignored.
func TestBackupRunUsesEffectiveUnitInputs(t *testing.T) {
	path := filepath.Join(t.TempDir(), "store.db")
	t.Setenv("WEPWAWET_DATABASE", path)
	db, err := store.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	repo := registerDeployment(t, db, "proof", 1)
	if err := db.CreateTarget("alder", []string{"compose", "backup"}); err != nil {
		t.Fatal(err)
	}
	if err := db.TouchTarget("alder", "linux", "", "amd64", "", "", providerfacts.Facts{}); err != nil {
		t.Fatal(err)
	}
	if _, err := db.ApplyBackupPolicyCatalog(mustParse(t, validCatalog), revA); err != nil {
		t.Fatal(err)
	}
	accept := func(sha string) {
		t.Helper()
		if _, _, err := db.AcceptRevision(store.RevisionInput{
			DeploymentID: repo.DeploymentID, CommitSHA: sha, DocumentSHA: sha,
			Detail:  `{"backups":[{"id":"data","volume":"data","policy":"standard","consistency":"live"}]}`,
			Units:   []store.Unit{{Name: "app", Target: "alder", State: store.UnitActive}},
			Backups: []store.BackupDeclaration{{ID: "data", SourceVolume: "data", Policy: "standard", Consistency: "live"}},
		}, nil); err != nil {
			t.Fatal(err)
		}
	}
	accept(revA)
	op, err := db.QueueOperationPayload("alder", "unit.activate", `{"deployment":"proof","unit":"app","desired_sha":"`+revA+`"}`)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.ClaimNextStep("alder"); err != nil {
		t.Fatal(err)
	}
	if err := db.CompleteStepForTarget("alder", op.ID, "execute", store.StatusSucceeded, `{}`); err != nil {
		t.Fatal(err)
	}
	accept(revB)
	args := []string{"backup", "run", "--deployment", "proof", "--unit", "app", "--backup", "data"}
	for _, digest := range []string{"different", "same"} {
		if err := db.RecordUnitDelivery("proof", "app", store.UnitDelivery{DesiredSHA: revB, LiveSHA: revA, DesiredDigest: digest, LiveDigest: "same"}); err != nil {
			t.Fatal(err)
		}
		var out, diagnostic bytes.Buffer
		code := cli.Run(args, &out, &diagnostic)
		if digest == "different" && (code == 0 || !strings.Contains(diagnostic.String(), "not live on its desired revision")) {
			t.Fatalf("pending change: %d %s %s", code, &out, &diagnostic)
		}
		if digest == "same" && (code != 0 || !strings.Contains(out.String(), "backup_run=")) {
			t.Fatalf("equivalent revision: %d %s %s", code, &out, &diagnostic)
		}
	}
}

// Catches: invalid catalog content mutating the last applied revision; same
// revision with different content accepted as a silent overwrite; same source
// commit authoring two different catalogs; exact/same-content reapply not
// staying a no-op; higher revision failing to replace atomically; status
// leaking raw YAML; or a destination URL becoming desired state.
func TestBackupPolicyCatalogApplyIsAtomicAndIdempotent(t *testing.T) {
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "wepwawet.db")
	t.Setenv("WEPWAWET_DATABASE", dbPath)

	var stdout, stderr bytes.Buffer
	if code := cli.Run([]string{"backup-policy", "status"}, &stdout, &stderr); code != 0 {
		t.Fatalf("empty status exit %d: %s", code, stderr.String())
	}
	if !strings.Contains(stdout.String(), "backup_policy status=absent") {
		t.Fatalf("empty status = %q", stdout.String())
	}

	bad := filepath.Join(dir, "bad.yml")
	if err := os.WriteFile(bad, []byte(`revision: 1
policies:
  standard:
    kind: standard
    captures:
      frequent: {schedule: "bad", randomized_delay: 45m, destinations: [mnemosyne-sftp]}
      daily: {schedule: "*-*-* 00:10:00 UTC", randomized_delay: 45m, destinations: ["sftp://user@host/path", mnemosyne-b2]}
    retention:
      mnemosyne-sftp: {six_hourly: 28, daily: 30, monthly: 12}
      mnemosyne-b2: {six_hourly: 0, daily: 30, monthly: 0}
`), 0o600); err != nil {
		t.Fatal(err)
	}
	stdout.Reset()
	stderr.Reset()
	if code := cli.Run([]string{"backup-policy", "apply", "--source-revision", revA, bad}, &stdout, &stderr); code == 0 {
		t.Fatal("invalid destination was accepted")
	}
	if strings.Contains(stderr.String(), "sftp://") || strings.Contains(stdout.String(), "sftp://") {
		t.Fatalf("error leaked destination-shaped content: %q %q", stdout.String(), stderr.String())
	}
	database, err := store.Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := database.BackupPolicyCatalog(); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("invalid apply mutated state: %v", err)
	}
	database.Close()

	good := filepath.Join(dir, "good.yml")
	if err := os.WriteFile(good, []byte(validCatalog), 0o600); err != nil {
		t.Fatal(err)
	}
	stdout.Reset()
	stderr.Reset()
	if code := cli.Run([]string{"backup-policy", "apply", "--source-revision", revA, good}, &stdout, &stderr); code != 0 {
		t.Fatalf("apply exit %d: %s", code, stderr.String())
	}
	if !strings.Contains(stdout.String(), "idempotent=false") ||
		!strings.Contains(stdout.String(), "policies=standard") ||
		!strings.Contains(stdout.String(), "revision=1") {
		t.Fatalf("apply output = %q", stdout.String())
	}

	// Same content from a later source commit is a no-op; original source stays.
	stdout.Reset()
	stderr.Reset()
	if code := cli.Run([]string{"backup-policy", "apply", "--source-revision", revB, good}, &stdout, &stderr); code != 0 {
		t.Fatalf("reapply exit %d: %s", code, stderr.String())
	}
	if !strings.Contains(stdout.String(), "idempotent=true") {
		t.Fatalf("same-content reapply = %q", stdout.String())
	}
	database, err = store.Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	catalog, err := database.BackupPolicyCatalog()
	if err != nil {
		t.Fatal(err)
	}
	if catalog.SourceRevision != revA || catalog.Revision != 1 {
		t.Fatalf("catalog after no-op = %+v", catalog)
	}
	if len(catalog.Policies[0].Captures) != 2 || len(catalog.Policies[0].Retention) != 2 {
		t.Fatalf("policy fields = %+v", catalog.Policies[0])
	}
	appliedAt := catalog.AppliedAt
	database.Close()

	// Same source commit cannot author different catalog content.
	changed := filepath.Join(dir, "changed.yml")
	if err := os.WriteFile(changed, []byte(strings.Replace(validCatalog, "six_hourly: 28", "six_hourly: 24", 1)), 0o600); err != nil {
		t.Fatal(err)
	}
	stdout.Reset()
	stderr.Reset()
	if code := cli.Run([]string{"backup-policy", "apply", "--source-revision", revA, changed}, &stdout, &stderr); code == 0 {
		t.Fatal("same-source different content was accepted")
	}
	if !strings.Contains(stderr.String(), "conflict") {
		t.Fatalf("same-source conflict error = %q", stderr.String())
	}
	database, err = store.Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	catalog, err = database.BackupPolicyCatalog()
	if err != nil {
		t.Fatal(err)
	}
	if catalog.Policies[0].Retention[1].SixHourly != 28 || catalog.SourceRevision != revA || catalog.AppliedAt != appliedAt {
		t.Fatalf("same-source conflict mutated state: %+v", catalog)
	}
	database.Close()

	// Same catalog revision, different content (new source) is a conflict.
	stdout.Reset()
	stderr.Reset()
	if code := cli.Run([]string{"backup-policy", "apply", "--source-revision", revB, changed}, &stdout, &stderr); code == 0 {
		t.Fatal("same-revision content change was accepted")
	}
	if !strings.Contains(stderr.String(), "conflict") {
		t.Fatalf("revision conflict error = %q", stderr.String())
	}

	// Higher revision replaces atomically.
	v2body := strings.Replace(validCatalog, "revision: 1", "revision: 2", 1)
	v2body = strings.Replace(v2body, "six_hourly: 28", "six_hourly: 72", 1)
	v2 := filepath.Join(dir, "v2.yml")
	if err := os.WriteFile(v2, []byte(v2body), 0o600); err != nil {
		t.Fatal(err)
	}
	stdout.Reset()
	stderr.Reset()
	if code := cli.Run([]string{"backup-policy", "apply", "--source-revision", revB, v2}, &stdout, &stderr); code != 0 {
		t.Fatalf("r2 apply exit %d: %s", code, stderr.String())
	}
	if !strings.Contains(stdout.String(), "revision=2") || !strings.Contains(stdout.String(), "idempotent=false") {
		t.Fatalf("r2 apply = %q", stdout.String())
	}
	database, err = store.Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	catalog, err = database.BackupPolicyCatalog()
	if err != nil {
		t.Fatal(err)
	}
	if catalog.Revision != 2 || catalog.SourceRevision != revB || catalog.Policies[0].Retention[1].SixHourly != 72 {
		t.Fatalf("r2 catalog = %+v", catalog)
	}
	// Same source with higher different content still conflicts (source already used).
	// Use a third source for lower-revision check.
	if _, err := database.ApplyBackupPolicyCatalog(mustParse(t, validCatalog), revA); !errors.Is(err, backuppolicy.ErrConflict) &&
		!errors.Is(err, backuppolicy.ErrDowngrade) {
		// revA already applied with different content at r1; r1 doc vs r2 active → downgrade
		if !errors.Is(err, backuppolicy.ErrDowngrade) {
			t.Fatalf("lower revision error = %v", err)
		}
	}
	if _, err := database.ApplyBackupPolicyCatalog(mustParse(t, validCatalog),
		"cccccccccccccccccccccccccccccccccccccccc"); !errors.Is(err, backuppolicy.ErrDowngrade) {
		t.Fatalf("downgrade error = %v", err)
	}
	database.Close()

	stdout.Reset()
	stderr.Reset()
	if code := cli.Run([]string{"backup-policy", "status"}, &stdout, &stderr); code != 0 {
		t.Fatalf("status exit %d: %s", code, stderr.String())
	}
	out := stdout.String()
	if !strings.Contains(out, "revision=2") || !strings.Contains(out, "source_revision="+revB) ||
		!strings.Contains(out, "policies=standard") {
		t.Fatalf("status = %q", out)
	}
	if strings.Contains(out, "randomized_delay") || strings.Contains(out, "keep_") {
		t.Fatalf("status leaked policy field detail: %q", out)
	}
	stdout.Reset()
	stderr.Reset()
	if code := cli.Run([]string{"status"}, &stdout, &stderr); code != 0 {
		t.Fatalf("global status exit %d: %s", code, stderr.String())
	}
	if !strings.Contains(stdout.String(), "backup_policy revision=2") ||
		!strings.Contains(stdout.String(), "no bound repository") {
		t.Fatalf("global status before any repository is bound = %q", stdout.String())
	}
}

// Catches: unknown fields, wrong kind, path destinations, zero retention, or
// yaml.v3 echoing a credential-shaped scalar/key from a type/unknown-field error.
func TestBackupPolicyParseRejectsUnknownAndMalformed(t *testing.T) {
	doc, err := backuppolicy.Parse([]byte(validCatalog))
	if err != nil {
		t.Fatalf("valid catalog rejected: %v", err)
	}
	variant := strings.Replace(validCatalog,
		"revision: 1\nauthority: infrastructure/catalog/backup-policies.yml",
		"# formatting does not change policy identity\nauthority: 'infrastructure/catalog/backup-policies.yml'\nrevision: 1", 1)
	variantDoc, err := backuppolicy.Parse([]byte(variant))
	if err != nil {
		t.Fatalf("equivalent catalog rejected: %v", err)
	}
	if variantDoc.Digest() != doc.Digest() {
		t.Fatal("equivalent YAML formatting changed the canonical catalog digest")
	}
	cases := []struct {
		name   string
		raw    string
		want   string
		forbid []string
	}{
		{
			name: "unknown top-level field",
			raw:  validCatalog + "extra: true\n",
			want: "invalid YAML",
		},
		{
			name: "wrong kind",
			raw:  strings.Replace(validCatalog, "kind: standard", "kind: other", 1),
			want: "kind",
		},
		{
			name: "destination path",
			raw:  strings.Replace(validCatalog, "destinations: [mnemosyne-sftp]", "destinations: [/var/backups]", 1),
			want: "destination",
		},
		{
			name: "zero retention",
			raw:  strings.Replace(validCatalog, "daily: 30", "daily: 0", 1),
			want: "must keep",
		},
		{
			name: "credential scalar in integer field",
			raw: strings.Replace(validCatalog, "six_hourly: 28",
				"six_hourly: sk-live-SUPERSECRET99", 1),
			want:   "invalid YAML",
			forbid: []string{"sk-live-SUPERSECRET99", "SUPERSECRET"},
		},
		{
			name:   "unknown credential-shaped key",
			raw:    validCatalog + "api_token_sk_live_LEAKEDVALUE: true\n",
			want:   "invalid YAML",
			forbid: []string{"api_token_sk_live_LEAKEDVALUE", "LEAKEDVALUE"},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := backuppolicy.Parse([]byte(tc.raw))
			if err == nil || !strings.Contains(strings.ToLower(err.Error()), strings.ToLower(tc.want)) {
				t.Fatalf("err = %v, want containing %q", err, tc.want)
			}
			for _, leak := range tc.forbid {
				if strings.Contains(err.Error(), leak) {
					t.Fatalf("error leaked %q: %v", leak, err)
				}
			}
		})
	}
}

func mustParse(t *testing.T, raw string) backuppolicy.Document {
	t.Helper()
	doc, err := backuppolicy.Parse([]byte(raw))
	if err != nil {
		t.Fatal(err)
	}
	return doc
}
