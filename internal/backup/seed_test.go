package backup

import (
	"path/filepath"
	"testing"
	"time"

	"github.com/nostreka/wepwawet/internal/store"
	"github.com/nostreka/wepwawet/internal/target"
)

func TestSeedWaitsForDailyFoundationSet(t *testing.T) {
	db, err := store.Open(filepath.Join(t.TempDir(), "state.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if err := db.CreateTarget("test", nil); err != nil {
		t.Fatal(err)
	}
	daily := time.Date(2026, 12, 27, 0, 10, 0, 0, time.UTC)
	save := func(ref target.PointReference, nominal time.Time, manual bool) {
		t.Helper()
		stamp := nominal.Format(time.RFC3339)
		point := store.BackupPoint{PointID: ref.Point, Source: ref.Source, TargetID: "test", Policy: "standard",
			StartedAt: stamp, CompletedAt: stamp, Outcome: store.StatusSucceeded, RunKind: target.KindManual}
		if !manual {
			point.RunKind = target.KindScheduled
			point.NominalAt = stamp
			point.Timing = "on-time"
		}
		for _, d := range ref.Destinations {
			point.Destinations = append(point.Destinations, store.BackupPointDestination{Destination: d.Destination, Snapshot: d.Snapshot, Outcome: store.StatusSucceeded})
		}
		for _, c := range ref.Components {
			point.Components = append(point.Components, store.BackupPointComponent{
				Component: c.Component, Format: c.Format, Artifact: c.Artifact, Outcome: c.Outcome,
				CapturedAt: c.CapturedAt, SizeBytes: c.SizeBytes, SHA256: c.SHA256, Validation: c.Validation,
			})
		}
		if _, err := db.RecordBackupPoint(point); err != nil {
			t.Fatal(err)
		}
	}
	yesterday := daily.Add(-24 * time.Hour)
	for _, ref := range target.SyntheticSeedReferences("test", yesterday) {
		save(ref, yesterday, false)
	}
	today := target.SyntheticSeedReferences("test", daily)
	for _, ref := range today {
		if _, err := SeedReferences(db, daily); err == nil {
			t.Fatalf("published before %s completed", ref.Source)
		}
		if _, err := SeedReferences(db, time.Time{}); err != nil {
			t.Fatalf("manual request: %v", err)
		}
		save(ref, daily, false)
	}
	got, err := SeedReferences(db, daily)
	if err != nil {
		t.Fatal(err)
	}
	for i, ref := range got {
		if ref.Point != today[i].Point {
			t.Fatalf("stale %s", ref.Source)
		}
	}
	later := daily.Add(6 * time.Hour)
	for _, ref := range target.SyntheticSeedReferences("test", later) {
		if ref.Source == target.SourceOneDevState {
			ref.Destinations = ref.Destinations[:1]
			save(ref, later, false)
		}
	}
	again, err := SeedReferences(db, daily)
	if err != nil {
		t.Fatal(err)
	}
	for i, ref := range again {
		if ref.Point != got[i].Point {
			t.Fatalf("SFTP-only point replaced %s", ref.Source)
		}
	}
	replacement := target.SyntheticSeedReferences("test", later.Add(time.Minute))[0]
	save(replacement, later.Add(time.Minute), true)
	got, err = SeedReferences(db, daily)
	if err != nil || got[0].Point != replacement.Point {
		t.Fatalf("manual replacement was missed: %v", err)
	}
}
