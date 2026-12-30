package activation

import (
	"path/filepath"
	"testing"

	"github.com/nostreka/wepwawet/internal/store"
	"github.com/nostreka/wepwawet/internal/target"
)

// Catches: unit activate failing because global/registry-pull has not been
// adopted, which would block every live deployment until that first adopt.
func TestAbsentRegistryCredentialDoesNotBlockActivation(t *testing.T) {
	database, err := store.Open(filepath.Join(t.TempDir(), "wepwawet.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()

	bundle := target.Bundle{}
	if err := attachRegistryAuth(database, &bundle); err != nil {
		t.Fatalf("absent registry credential blocked compile: %v", err)
	}
	if bundle.RegistryAuth != nil {
		t.Fatal("absent credential was attached to the bundle")
	}
}
