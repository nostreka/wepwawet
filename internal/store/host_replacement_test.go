package store

import (
	"errors"
	"testing"
	"time"
)

// Catches: a replacement either abandoning active target work, rotating the
// logical OneDev worker identity, or allowing the old machine identity again
// before the successor completes fresh enrollment.
func TestTargetReplacementRevocationSurvivesUntilSuccessorEnrollment(t *testing.T) {
	database, err := Open(t.TempDir() + "/wepwawet.db")
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	if err := database.CreateTarget("busy", nil); err != nil {
		t.Fatal(err)
	}
	if _, err := database.QueueOperation("busy", "test"); err != nil {
		t.Fatal(err)
	}
	if err := database.RevokeTargetForReplacement("busy"); !errors.Is(err, ErrBusy) {
		t.Fatalf("active target replacement error = %v, want ErrBusy", err)
	}

	if err := database.CreateTarget("birch", []string{"onedev-worker"}); err != nil {
		t.Fatal(err)
	}
	if err := database.BeginOneDevWorkerCredential("birch", "birch", "onedev-worker-birch", 5); err != nil {
		t.Fatal(err)
	}
	if err := database.RecordOneDevWorkerToken("birch", 6); err != nil {
		t.Fatal(err)
	}
	if err := database.RecordOneDevWorkerGeneration("birch", 1); err != nil {
		t.Fatal(err)
	}
	if err := database.RecordPlatformSecret("onedev-worker-birch", 1); err != nil {
		t.Fatal(err)
	}
	if _, err := database.db.Exec(`INSERT INTO platform_secret_targets
		(target_id, secret_id, live_version, created_at, updated_at) VALUES (?, ?, ?, ?, ?)`,
		"birch", "onedev-worker-birch", 1, now(), now()); err != nil {
		t.Fatal(err)
	}
	if err := database.RevokeTargetForReplacement("birch"); err != nil {
		t.Fatal(err)
	}
	if err := database.ResetTargetForReplacement("birch"); err != nil {
		t.Fatal(err)
	}
	target, err := database.TargetByID("birch")
	if err != nil {
		t.Fatal(err)
	}
	if !target.RevokedAt.Valid || target.EnrolledAt.Valid {
		t.Fatalf("reset target revoked=%v enrolled=%v", target.RevokedAt.Valid, target.EnrolledAt.Valid)
	}
	credential, err := database.OneDevWorkerCredentialOf("birch")
	if err != nil {
		t.Fatal(err)
	}
	if credential.ForgeTokenID != 6 || credential.AuthorityVersion != 1 {
		t.Fatalf("replacement changed logical worker credential: %+v", credential)
	}
	if _, err := database.PlatformSecretOf("onedev-worker-birch"); err != nil {
		t.Fatalf("replacement removed logical worker secret: %v", err)
	}
	live, err := database.PlatformSecretTargets("onedev-worker-birch")
	if err != nil {
		t.Fatal(err)
	}
	if len(live) != 0 {
		t.Fatalf("replacement retained old target secret materialization: %+v", live)
	}
	if err := database.SaveEnrollmentToken("successor", "birch", "verifier", time.Hour); err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := database.BeginEnrollment("successor", "secret", "csr",
		func(verifier, secret string) bool { return verifier == "verifier" && secret == "secret" }); err != nil {
		t.Fatal(err)
	}
	if err := database.CompleteEnrollment("successor", "csr", "response", "new-serial", "later"); err != nil {
		t.Fatal(err)
	}
	target, err = database.TargetByID("birch")
	if err != nil {
		t.Fatal(err)
	}
	if target.RevokedAt.Valid || target.CertSerial.String != "new-serial" {
		t.Fatalf("successor target revoked=%v serial=%q", target.RevokedAt.Valid, target.CertSerial.String)
	}
}
