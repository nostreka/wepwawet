package cli

import (
	"encoding/json"
	"path/filepath"
	"testing"

	"github.com/nostreka/wepwawet/internal/store"
	"github.com/nostreka/wepwawet/internal/target"
)

// Catches: manual rotation of a dynamic database export looking for a
// nonexistent OpenBao KV generation instead of advancing each consumer lease.
func TestDynamicDatabaseRotationConvergesConsumerLeases(t *testing.T) {
	database, err := store.Open(filepath.Join(t.TempDir(), "wepwawet.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()

	for _, service := range []string{"api", "worker"} {
		if generation, err := database.EnsureLeaseGeneration("openwisp", "production", "database",
			service, "72h", "1h"); err != nil || generation != 1 {
			t.Fatalf("initial %s generation = %d (%v)", service, generation, err)
		}
	}
	bundle := target.Bundle{Deployment: "openwisp", Unit: "production"}
	for _, service := range []string{"api", "worker"} {
		bundle.Secrets = append(bundle.Secrets, target.SecretBinding{
			Secret: "database", Service: service, Type: store.SecretTypeDatabaseCredentials,
			DatabaseMode: target.DatabaseModeDynamic, AuthorityDeployment: "postgres", AuthoritySecret: "database",
		})
	}
	payload, err := json.Marshal(bundle)
	if err != nil {
		t.Fatal(err)
	}
	planned := store.Rotation{Deployment: "postgres", SecretID: "database", FromVersion: 1, ToVersion: 2,
		Participants: []store.RotationParticipant{{Deployment: "openwisp", Unit: "production",
			Role: store.RotationRoleConsumer, Status: store.ParticipantPending, Payload: string(payload)}}}

	if err := bumpDynamicDatabaseRotation(database, "postgres", "database", planned); err != nil {
		t.Fatal(err)
	}
	// Resume must converge rather than advance a second time.
	if err := bumpDynamicDatabaseRotation(database, "postgres", "database", planned); err != nil {
		t.Fatal(err)
	}
	for _, service := range []string{"api", "worker"} {
		generation, err := database.EnsureLeaseGeneration("openwisp", "production", "database",
			service, "72h", "1h")
		if err != nil || generation != planned.ToVersion {
			t.Fatalf("rotated %s generation = %d (%v), want %d", service, generation, err, planned.ToVersion)
		}
	}
}
