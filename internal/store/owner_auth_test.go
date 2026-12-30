package store_test

import (
	"errors"
	"fmt"
	"path/filepath"
	"testing"
	"time"

	"github.com/nostreka/wepwawet/internal/store"
)

// The owner boundary's revocations must be final. A ceremony is verified
// outside SQLite and only then finalized, so the interesting failures are the
// ones where a revocation lands between verifying a ceremony and storing its
// result. These tests drive that exact order deterministically.

func ownerStore(t *testing.T) *store.Store {
	t.Helper()
	database, err := store.Open(filepath.Join(t.TempDir(), "wepwawet.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { database.Close() })
	return database
}

func ownerPasskey(id string) store.OwnerPasskey {
	return store.OwnerPasskey{CredentialID: id, Label: id, Credential: `{"id":"` + id + `"}`}
}

func ownerSession(t *testing.T, token, credentialID string) store.OwnerSession {
	t.Helper()
	return store.OwnerSession{
		TokenSHA256:  token,
		CSRFToken:    token + "-csrf",
		CredentialID: credentialID,
		ExpiresAt:    time.Now().UTC().Add(time.Hour).Format(time.RFC3339Nano),
	}
}

// enrollOwnerPasskey registers one passkey the way a ceremony does: a local
// authorization, spent by the same finalization that stores the credential and
// opens any session it carries. There is no seeding path around it.
func enrollOwnerPasskey(t *testing.T, database *store.Store, id string, session *store.OwnerSession) {
	t.Helper()
	now := time.Now().UTC()
	// A spent authorization survives recovery as a consumed record, so each
	// enrollment in a test needs its own identity.
	grant := fmt.Sprintf("grant-%s-%d", id, now.UnixNano())
	if err := database.CreateOwnerEnrollmentGrant(store.OwnerEnrollmentGrant{
		ID:          grant,
		TokenSHA256: grant + "-token",
		Label:       id,
		ExpiresAt:   now.Add(time.Hour).Format(time.RFC3339Nano),
	}); err != nil {
		t.Fatalf("authorize enrollment of %s: %v", id, err)
	}
	if err := database.FinishOwnerEnrollment(store.OwnerEnrollment{
		Passkey: ownerPasskey(id), GrantID: grant, Session: session,
	}, now); err != nil {
		t.Fatalf("enroll %s: %v", id, err)
	}
}

// Catches: a login whose assertion was verified just before recovery revoked
// the passkey still opens a session, because the credential write and the
// session insert are separate transactions and nothing rechecks the credential.
func TestOwnerSessionRequiresLiveCredential(t *testing.T) {
	database := ownerStore(t)
	enrollOwnerPasskey(t, database, "laptop", nil)
	if _, err := database.RecoverOwnerAccess(); err != nil {
		t.Fatalf("recover: %v", err)
	}
	if err := database.OpenOwnerSession("laptop", `{"id":"laptop"}`,
		ownerSession(t, "after-recovery", "laptop")); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("a revoked passkey opened a session: %v", err)
	}
	sessions, err := database.OwnerSessions(time.Now().UTC())
	if err != nil {
		t.Fatalf("read sessions: %v", err)
	}
	if len(sessions) != 0 {
		t.Fatalf("recovery left %d sessions live", len(sessions))
	}
	if err := database.OpenOwnerSession("never-registered", `{}`,
		ownerSession(t, "unknown", "never-registered")); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("an unregistered credential opened a session: %v", err)
	}

	// Removing one passkey takes its sessions with it, and leaves the others.
	for _, id := range []string{"laptop", "phone"} {
		session := ownerSession(t, id+"-token", id)
		enrollOwnerPasskey(t, database, id, &session)
	}
	if err := database.RemoveOwnerPasskey("laptop"); err != nil {
		t.Fatalf("remove passkey: %v", err)
	}
	if _, err := database.OwnerSessionByToken("laptop-token", time.Now().UTC()); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("a removed passkey's session survived: %v", err)
	}
	if _, err := database.OwnerSessionByToken("phone-token", time.Now().UTC()); err != nil {
		t.Fatalf("an unrelated session was revoked: %v", err)
	}
}

// Catches: a registration verified just before recovery revoked its authority
// is still stored, because the grant is spent, or the session checked, in a
// different transaction than the one that writes the credential.
func TestEnrollmentFinalizationRevalidatesAuthority(t *testing.T) {
	now := time.Now().UTC()
	expires := now.Add(time.Hour).Format(time.RFC3339Nano)

	t.Run("grant revoked by recovery", func(t *testing.T) {
		database := ownerStore(t)
		if err := database.CreateOwnerEnrollmentGrant(store.OwnerEnrollmentGrant{
			ID: "grant", TokenSHA256: "grant-token", Label: "laptop", ExpiresAt: expires,
		}); err != nil {
			t.Fatalf("create grant: %v", err)
		}
		if _, err := database.RecoverOwnerAccess(); err != nil {
			t.Fatalf("recover: %v", err)
		}
		err := database.FinishOwnerEnrollment(store.OwnerEnrollment{
			Passkey: ownerPasskey("laptop"), GrantID: "grant",
		}, now)
		if !errors.Is(err, store.ErrNotFound) {
			t.Fatalf("a revoked authorization registered a passkey: %v", err)
		}
		assertNoPasskeys(t, database)
	})

	t.Run("session revoked by recovery", func(t *testing.T) {
		database := ownerStore(t)
		session := ownerSession(t, "owner-token", "laptop")
		enrollOwnerPasskey(t, database, "laptop", &session)
		if _, err := database.RecoverOwnerAccess(); err != nil {
			t.Fatalf("recover: %v", err)
		}
		err := database.FinishOwnerEnrollment(store.OwnerEnrollment{
			Passkey: ownerPasskey("phone"), SessionSHA256: "owner-token",
		}, now)
		if !errors.Is(err, store.ErrNotFound) {
			t.Fatalf("a revoked session registered a passkey: %v", err)
		}
		assertNoPasskeys(t, database)
	})

	t.Run("grant stays single use", func(t *testing.T) {
		database := ownerStore(t)
		if err := database.CreateOwnerEnrollmentGrant(store.OwnerEnrollmentGrant{
			ID: "grant", TokenSHA256: "grant-token", Label: "laptop", ExpiresAt: expires,
		}); err != nil {
			t.Fatalf("create grant: %v", err)
		}
		session := ownerSession(t, "opened", "laptop")
		if err := database.FinishOwnerEnrollment(store.OwnerEnrollment{
			Passkey: ownerPasskey("laptop"), GrantID: "grant", Session: &session,
		}, now); err != nil {
			t.Fatalf("finish enrollment: %v", err)
		}
		if _, err := database.OwnerSessionByToken("opened", now); err != nil {
			t.Fatalf("the enrollment opened no session: %v", err)
		}
		err := database.FinishOwnerEnrollment(store.OwnerEnrollment{
			Passkey: ownerPasskey("phone"), GrantID: "grant",
		}, now)
		if !errors.Is(err, store.ErrConsumed) {
			t.Fatalf("one authorization registered a second passkey: %v", err)
		}
		passkeys, err := database.OwnerPasskeys()
		if err != nil {
			t.Fatalf("read passkeys: %v", err)
		}
		if len(passkeys) != 1 {
			t.Fatalf("one authorization registered %d passkeys", len(passkeys))
		}
	})
}

func assertNoPasskeys(t *testing.T, database *store.Store) {
	t.Helper()
	passkeys, err := database.OwnerPasskeys()
	if err != nil {
		t.Fatalf("read passkeys: %v", err)
	}
	if len(passkeys) != 0 {
		t.Fatalf("a refused enrollment left %d passkeys registered", len(passkeys))
	}
}
