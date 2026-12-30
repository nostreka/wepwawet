package cli

import (
	"bytes"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/nostreka/wepwawet/internal/store"
)

// Catches: a local account that is not root authorizes an owner enrollment or
// wipes the owner's credentials, because the machine authority is proven after
// the command has already written to the database.
func TestOwnerWritesNeedRootAuthority(t *testing.T) {
	database := filepath.Join(t.TempDir(), "wepwawet.db")
	t.Setenv("WEPWAWET_DATABASE", database)
	t.Setenv("WEPWAWET_OWNER_ORIGIN", "https://cockpit.test")
	authority := ownerRootAuthority
	t.Cleanup(func() { ownerRootAuthority = authority })

	ownerRootAuthority = func() error { return errors.New("not root") }
	var refused bytes.Buffer
	if err := runOwner([]string{"enroll-authorize"}, &refused); err == nil {
		t.Fatal("a non-root account authorized an enrollment")
	}
	if err := runOwner([]string{"recover", "--confirm", "owner"}, &refused); err == nil {
		t.Fatal("a non-root account recovered owner access")
	}
	if refused.Len() != 0 {
		t.Fatalf("a refused command still reported work: %q", refused.String())
	}
	if grants := openGrants(t, database); grants != 0 {
		t.Fatalf("a refused command left %d enrollment authorizations open", grants)
	}

	ownerRootAuthority = func() error { return nil }
	var allowed bytes.Buffer
	if err := runOwner([]string{"enroll-authorize", "--ttl", "5m"}, &allowed); err != nil {
		t.Fatalf("authorize enrollment as root: %v", err)
	}
	if !strings.Contains(allowed.String(), "https://cockpit.test/session/enroll?grant=") {
		t.Fatal("the enrollment link does not point at the configured owner origin")
	}
	if grants := openGrants(t, database); grants != 1 {
		t.Fatalf("root authorization left %d enrollment authorizations open, want 1", grants)
	}
}

func openGrants(t *testing.T, path string) int {
	t.Helper()
	database, err := store.Open(path)
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer database.Close()
	grants, err := database.OwnerEnrollmentGrants(time.Now().UTC())
	if err != nil {
		t.Fatalf("read enrollment authorizations: %v", err)
	}
	return len(grants)
}
