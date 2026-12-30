package store

import (
	"path/filepath"
	"testing"
)

// Catches: a crashed invitation command sends another email when provisioning resumes.
func TestIAMInvitationSurvivesReopen(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.db")
	db, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	claimed, state, err := db.BeginIAMInvitation("issuer", "user")
	if err != nil || !claimed || state != "pending" {
		t.Fatalf("claim %v %s %v", claimed, state, err)
	}
	db.Close()
	db, err = Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	claimed, state, err = db.BeginIAMInvitation("issuer", "user")
	if err != nil || claimed || state != "pending" {
		t.Fatalf("reclaim %v %s %v", claimed, state, err)
	}
	if err = db.CompleteIAMInvitation("issuer", "user"); err != nil {
		t.Fatal(err)
	}
	claimed, state, err = db.BeginIAMInvitation("issuer", "user")
	if err != nil || claimed || state != "sent" {
		t.Fatalf("sent %v %s %v", claimed, state, err)
	}
}
