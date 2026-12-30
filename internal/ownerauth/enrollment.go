package ownerauth

import (
	"errors"
	"time"

	"github.com/nostreka/wepwawet/internal/store"
)

// The local authority side of the boundary. These are the two writes that do
// not come from a browser: authorizing one enrollment, and recovering from
// having lost every passkey. Both are the local root command's to make; this
// package only owns the token shape and the digest that is stored for it.

// AuthorizeEnrollment issues one single-use, expiring grant and returns the
// path a browser must open to spend it. The token exists only in that path:
// the database keeps its digest.
func AuthorizeEnrollment(database *store.Store, label string, life time.Duration) (string, error) {
	if life <= 0 {
		life = enrollGrantLifetime
	}
	token, err := randomToken()
	if err != nil {
		return "", err
	}
	id, err := randomToken()
	if err != nil {
		return "", err
	}
	if err := database.CreateOwnerEnrollmentGrant(store.OwnerEnrollmentGrant{
		ID:          id,
		TokenSHA256: digest(token),
		Label:       passkeyLabel(label),
		ExpiresAt:   time.Now().UTC().Add(life).Format(time.RFC3339Nano),
	}); err != nil {
		return "", err
	}
	return "/session/enroll?grant=" + urlQueryEscape(token), nil
}

// Recover is the way back in after losing every passkey. Sessions, passkeys,
// in-flight challenges and open grants all go in one transaction, so nothing
// the loss may have exposed survives it, and one fresh grant is issued for the
// enrollment that follows.
func Recover(database *store.Store, life time.Duration) (store.OwnerRecovery, string, error) {
	removed, err := database.RecoverOwnerAccess()
	if err != nil {
		return store.OwnerRecovery{}, "", err
	}
	path, err := AuthorizeEnrollment(database, "recovery", life)
	if err != nil {
		return removed, "", err
	}
	return removed, path, nil
}

// Standing is the value-free owner state a local operator can read.
type Standing struct {
	Passkeys []store.OwnerPasskey
	Sessions int
	Grants   int
}

// Report reads owner standing without exposing any credential material.
func Report(database *store.Store) (Standing, error) {
	if database == nil {
		return Standing{}, errors.New("owner standing needs a store")
	}
	passkeys, err := database.OwnerPasskeys()
	if err != nil {
		return Standing{}, err
	}
	now := time.Now().UTC()
	sessions, err := database.OwnerSessions(now)
	if err != nil {
		return Standing{}, err
	}
	grants, err := database.OwnerEnrollmentGrants(now)
	if err != nil {
		return Standing{}, err
	}
	return Standing{Passkeys: passkeys, Sessions: len(sessions), Grants: len(grants)}, nil
}
