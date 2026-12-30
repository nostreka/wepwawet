package store_test

import (
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/nostreka/wepwawet/internal/store"
)

// Catches: a candidate activating on the wrong phrase or before both
// repositories have reproduced a seed point carrying its exact sealed set,
// a read-back of another snapshot counting as that proof, and a second
// candidate opening beside an unfinished one.
func TestRecoveryRootActivatesOnlyAfterDualReadbackAndPhrase(t *testing.T) {
	database, err := store.Open(filepath.Join(t.TempDir(), "wepwawet.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	now := time.Date(2026, 8, 29, 12, 0, 0, 0, time.UTC)
	destinations := []string{"mnemosyne-sftp", "mnemosyne-b2"}
	const otherDigest = "2222222222222222222222222222222222222222222222222222222222222222"
	candidate := store.RecoveryRoot{
		Generation: "root-20260829T120000Z", RootOfTrustSHA256: otherDigest, Recipient: "age1synthetic",
		Synthetic: true, ActivationPhrase: otherDigest[0:4] + "-" + otherDigest[4:8] + "-" + otherDigest[8:12] + "-" + otherDigest[12:16],
	}
	if stored, err := database.RegisterRecoveryRoot(candidate, now); err != nil || !stored {
		t.Fatalf("candidate not registered: stored=%v err=%v", stored, err)
	}
	if stored, err := database.RegisterRecoveryRoot(candidate, now); err != nil || stored {
		t.Fatalf("re-registering the same candidate was not a resume: stored=%v err=%v", stored, err)
	}
	second := candidate
	second.Generation = "root-20260829T130000Z"
	if _, err := database.RegisterRecoveryRoot(second, now); !errors.Is(err, store.ErrRootConflict) {
		t.Fatalf("a second candidate opened beside the first: %v", err)
	}
	if _, err := database.ActivateRecoveryRoot(candidate.ActivationPhrase, destinations, now); !errors.Is(err, store.ErrRootNotReady) {
		t.Fatalf("activation without any readback was not refused: %v", err)
	}
	// One seed point carrying the candidate's sealed set, written to both
	// destinations, read back from one.
	const seedPoint = "fedcba9876543210fedcba9876543210"
	const manifest = "1111111111111111111111111111111111111111111111111111111111111111"
	point := store.BackupPoint{
		PointID: seedPoint, TargetID: "cedar", Source: "recovery-seed", Policy: "standard",
		RunKind: "manual", Outcome: store.StatusSucceeded,
		StartedAt: "2026-08-29T12:00:00Z", CompletedAt: "2026-08-29T12:00:30Z",
		Generation: "20260829T120000Z", ManifestSHA256: manifest, RootOfTrustSHA256: otherDigest, Synthetic: true,
	}
	for _, destination := range destinations {
		point.Destinations = append(point.Destinations, store.BackupPointDestination{
			Destination: destination, Outcome: store.StatusSucceeded, Snapshot: "snap-" + destination,
		})
	}
	if _, err := database.RecordBackupPoint(point); err != nil {
		t.Fatal(err)
	}
	if verified, err := database.RecordBackupVerification(seedPoint, destinations[0], "snap-"+destinations[0], manifest, "2026-08-29T12:10:00Z"); err != nil || !verified {
		t.Fatalf("first read-back not recorded: verified=%v err=%v", verified, err)
	}
	if _, err := database.ActivateRecoveryRoot(candidate.ActivationPhrase, destinations, now); !errors.Is(err, store.ErrRootNotReady) {
		t.Fatalf("activation with one destination reproduced was not refused: %v", err)
	}
	if verified, err := database.RecordBackupVerification(seedPoint, destinations[1], "snap-other", manifest, "2026-08-29T12:11:00Z"); err != nil || verified {
		t.Fatalf("a read-back of another snapshot was recorded as a proof: verified=%v err=%v", verified, err)
	}
	if verified, err := database.RecordBackupVerification(seedPoint, destinations[1], "snap-"+destinations[1], manifest, "2026-08-29T12:11:00Z"); err != nil || !verified {
		t.Fatalf("second read-back not recorded: verified=%v err=%v", verified, err)
	}
	if _, err := database.ActivateRecoveryRoot("0000-0000-0000-0000", destinations, now); !errors.Is(err, store.ErrRootNotReady) {
		t.Fatalf("activation with the wrong phrase was not refused: %v", err)
	}
	active, err := database.ActivateRecoveryRoot(candidate.ActivationPhrase, destinations, now.Add(time.Hour))
	if err != nil || active.Status != store.RecoveryRootActive {
		t.Fatalf("activation after dual readback failed: %+v %v", active, err)
	}
	if _, err := database.RecoveryRootByStatus(store.RecoveryRootCandidate); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("the activated root is still a candidate: %v", err)
	}
	if got, err := database.RecoveryRootByStatus(store.RecoveryRootActive); err != nil || got.Generation != candidate.Generation {
		t.Fatalf("active root = %+v, %v", got, err)
	}
}
