package ownerauth

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"

	"github.com/nostreka/wepwawet/internal/store"
)

// bodyLimit bounds a ceremony response. An attestation object is a few
// kilobytes; nothing legitimate approaches this.
const bodyLimit = 64 << 10

// finishRequest is what a page posts to finish a ceremony. The credential is
// the browser's own PublicKeyCredential JSON, handed to the library verbatim.
type finishRequest struct {
	Credential json.RawMessage `json:"credential"`
	Next       string          `json:"next"`
	Label      string          `json:"label"`
}

// Mount registers the owner session surface. The cockpit's own routes go
// behind Protect; these are the endpoints that must remain reachable without
// a session, plus the passkey page which protects itself.
func (s *Service) Mount(mux *http.ServeMux) {
	mux.HandleFunc("GET /session/login", s.loginPage)
	mux.HandleFunc("POST /session/login/begin", s.loginBegin)
	mux.HandleFunc("POST /session/login/finish", s.loginFinish)
	mux.HandleFunc("GET /session/enroll", s.enrollPage)
	mux.HandleFunc("POST /session/enroll/begin", s.enrollBegin)
	mux.HandleFunc("POST /session/enroll/finish", s.enrollFinish)
	mux.Handle("GET /session/passkeys", s.Protect(http.HandlerFunc(s.passkeysPage)))
	mux.Handle("POST /session/passkeys/remove", s.Protect(http.HandlerFunc(s.passkeyRemove)))
	mux.Handle("POST /session/logout", s.Protect(http.HandlerFunc(s.logout)))
	mux.Handle("GET /session/webauthn.js", s.asset("webauthn.js", "text/javascript; charset=utf-8"))
	mux.Handle("GET /session/auth.css", s.asset("auth.css", "text/css; charset=utf-8"))
}

// loginBegin issues one discoverable-login challenge. It is reachable without
// a session by necessity, so it states nothing about which credentials exist
// beyond whether the instance has an owner at all.
func (s *Service) loginBegin(w http.ResponseWriter, r *http.Request) {
	if !s.fromThisOrigin(w, r) {
		return
	}
	identity, err := s.loadOwner()
	if err != nil {
		writeError(w, r, http.StatusInternalServerError, "owner credentials could not be read")
		return
	}
	if len(identity.credentials) == 0 {
		writeError(w, r, http.StatusConflict,
			"no passkey is registered; authorize enrollment locally with `wepwawet owner enroll-authorize`")
		return
	}
	assertion, data, err := s.webauthn.BeginDiscoverableLogin(
		webauthn.WithUserVerification(protocol.VerificationRequired))
	if err != nil {
		writeError(w, r, http.StatusInternalServerError, "the login challenge could not be created")
		return
	}
	if err := s.beginCeremony(w, store.OwnerChallengeLogin, data, ""); err != nil {
		writeError(w, r, http.StatusInternalServerError, "the login challenge could not be stored")
		return
	}
	writeJSON(w, http.StatusOK, assertion)
}

// loginFinish verifies one assertion against the challenge this browser was
// given, and issues the session on success.
func (s *Service) loginFinish(w http.ResponseWriter, r *http.Request) {
	if !s.fromThisOrigin(w, r) {
		return
	}
	body, ok := readFinish(w, r)
	if !ok {
		return
	}
	data, _, ok := s.claimCeremony(w, r, store.OwnerChallengeLogin)
	if !ok {
		return
	}
	identity, err := s.loadOwner()
	if err != nil {
		writeError(w, r, http.StatusInternalServerError, "owner credentials could not be read")
		return
	}
	parsed, err := protocol.ParseCredentialRequestResponseBytes(body.Credential)
	if err != nil {
		writeError(w, r, http.StatusBadRequest, "the authenticator response is unusable")
		return
	}
	credential, err := s.webauthn.ValidateDiscoverableLogin(
		func(rawID, userHandle []byte) (webauthn.User, error) { return identity, nil }, data, parsed)
	if err != nil {
		writeError(w, r, http.StatusUnauthorized, "this passkey did not answer the challenge")
		return
	}
	if credential.Authenticator.CloneWarning {
		writeError(w, r, http.StatusUnauthorized,
			"this passkey's signature counter went backwards; remove it and enroll a new one")
		return
	}
	encoded, err := encodeCredential(credential)
	if err != nil {
		writeError(w, r, http.StatusInternalServerError, "the credential could not be recorded")
		return
	}
	credentialID := base64.RawURLEncoding.EncodeToString(credential.ID)
	session, token, err := s.mintSession(credentialID)
	if err != nil {
		writeError(w, r, http.StatusInternalServerError, "the session could not be created")
		return
	}
	// One transaction advances the credential record and opens its session. A
	// passkey revoked while this assertion was being verified takes the
	// session with it instead of resurrecting as one.
	switch err := s.store.OpenOwnerSession(credentialID, encoded, session); {
	case errors.Is(err, store.ErrNotFound):
		writeError(w, r, http.StatusUnauthorized, "this passkey is no longer registered here")
		return
	case err != nil:
		writeError(w, r, http.StatusInternalServerError, "the session could not be created")
		return
	}
	s.setCookie(w, sessionCookie, token, sessionLifetime, false)
	writeJSON(w, http.StatusOK, map[string]string{"next": safeNext(body.Next)})
}

// enrollBegin issues one registration challenge. Registering a passkey needs
// authority that already exists: a live owner session, or a single-use grant
// a local root command issued. There is no path by which a visitor claims an
// unowned instance.
func (s *Service) enrollBegin(w http.ResponseWriter, r *http.Request) {
	if !s.fromThisOrigin(w, r) {
		return
	}
	grantID, ok := s.enrollAuthority(w, r)
	if !ok {
		return
	}
	identity, err := s.loadOwner()
	if err != nil {
		writeError(w, r, http.StatusInternalServerError, "owner credentials could not be read")
		return
	}
	creation, data, err := s.webauthn.BeginRegistration(identity,
		webauthn.WithResidentKeyRequirement(protocol.ResidentKeyRequirementRequired),
		webauthn.WithExclusions(webauthn.Credentials(identity.credentials).CredentialDescriptors()))
	if err != nil {
		writeError(w, r, http.StatusInternalServerError, "the enrollment challenge could not be created")
		return
	}
	if err := s.beginCeremony(w, store.OwnerChallengeRegister, data, grantID); err != nil {
		writeError(w, r, http.StatusInternalServerError, "the enrollment challenge could not be stored")
		return
	}
	writeJSON(w, http.StatusOK, creation)
}

// enrollFinish verifies the new credential and records it. The authority the
// challenge was issued under is spent here, not at begin, so an abandoned
// ceremony leaves the grant usable and a completed one cannot be repeated.
func (s *Service) enrollFinish(w http.ResponseWriter, r *http.Request) {
	if !s.fromThisOrigin(w, r) {
		return
	}
	body, ok := readFinish(w, r)
	if !ok {
		return
	}
	data, challenge, ok := s.claimCeremony(w, r, store.OwnerChallengeRegister)
	if !ok {
		return
	}
	var authorizing string
	if challenge.GrantID == "" {
		if _, ok := s.authenticate(w, r); !ok {
			return
		}
		authorizing = sessionToken(r)
	}
	identity, err := s.loadOwner()
	if err != nil {
		writeError(w, r, http.StatusInternalServerError, "owner credentials could not be read")
		return
	}
	parsed, err := protocol.ParseCredentialCreationResponseBytes(body.Credential)
	if err != nil {
		writeError(w, r, http.StatusBadRequest, "the authenticator response is unusable")
		return
	}
	credential, err := s.webauthn.CreateCredential(identity, data, parsed)
	if err != nil {
		writeError(w, r, http.StatusBadRequest, "this passkey did not answer the challenge")
		return
	}
	encoded, err := encodeCredential(credential)
	if err != nil {
		writeError(w, r, http.StatusInternalServerError, "the credential could not be recorded")
		return
	}
	credentialID := base64.RawURLEncoding.EncodeToString(credential.ID)
	enrollment := store.OwnerEnrollment{
		Passkey: store.OwnerPasskey{
			CredentialID: credentialID,
			Label:        passkeyLabel(body.Label),
			Credential:   encoded,
		},
		GrantID:       challenge.GrantID,
		SessionSHA256: authorizing,
	}
	// A local authorization also opens the session it was issued for, in the
	// same transaction as the credential.
	var token string
	if challenge.GrantID != "" {
		session, minted, err := s.mintSession(credentialID)
		if err != nil {
			writeError(w, r, http.StatusInternalServerError, "the session could not be created")
			return
		}
		enrollment.Session, token = &session, minted
	}
	// The authority is re-proved and spent in the transaction that writes the
	// credential, so a recovery that revoked it cannot be overtaken by the
	// registration it already refused.
	switch err := s.store.FinishOwnerEnrollment(enrollment, s.now()); {
	case errors.Is(err, store.ErrNotFound), errors.Is(err, store.ErrConsumed), errors.Is(err, store.ErrExpired):
		writeError(w, r, http.StatusForbidden, "the authority for this enrollment is no longer open")
		return
	case errors.Is(err, store.ErrConflict):
		writeError(w, r, http.StatusConflict, "this passkey is already registered")
		return
	case err != nil:
		writeError(w, r, http.StatusInternalServerError, "the passkey could not be recorded")
		return
	}
	s.clearCookie(w, enrollCookie)
	if token != "" {
		s.setCookie(w, sessionCookie, token, sessionLifetime, false)
	}
	writeJSON(w, http.StatusOK, map[string]string{"next": "/session/passkeys"})
}

// passkeyRemove revokes one passkey and every session it authenticated. The
// last one is not removable here: emptying the set is local recovery's call.
func (s *Service) passkeyRemove(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		writeError(w, r, http.StatusBadRequest, "the request is unusable")
		return
	}
	err := s.store.RemoveOwnerPasskey(r.PostFormValue("credential_id"))
	switch {
	case errors.Is(err, store.ErrLastOwnerPasskey):
		writeError(w, r, http.StatusConflict,
			"the last passkey stays; use `wepwawet owner recover` locally to start over")
		return
	case errors.Is(err, store.ErrNotFound):
		writeError(w, r, http.StatusNotFound, "no such passkey")
		return
	case err != nil:
		writeError(w, r, http.StatusInternalServerError, "the passkey could not be removed")
		return
	}
	http.Redirect(w, r, "/session/passkeys", http.StatusSeeOther)
}

// logout revokes this session server side, so the cookie is worthless even if
// it was already copied.
func (s *Service) logout(w http.ResponseWriter, r *http.Request) {
	if token := cookieValue(r, sessionCookie); token != "" {
		if err := s.store.RevokeOwnerSession(digest(token)); err != nil {
			writeError(w, r, http.StatusInternalServerError, "the session could not be revoked")
			return
		}
	}
	s.clearCookie(w, sessionCookie)
	http.Redirect(w, r, "/session/login", http.StatusSeeOther)
}

// enrollAuthority resolves who may register a passkey right now and returns
// the grant being spent, empty when a live session is the authority.
func (s *Service) enrollAuthority(w http.ResponseWriter, r *http.Request) (grantID string, ok bool) {
	if token := cookieValue(r, enrollCookie); token != "" {
		grant, err := s.store.OwnerEnrollmentGrantByToken(digest(token), s.now())
		if err == nil {
			return grant.ID, true
		}
		// A spent or expired link is not in the way of an owner who is also
		// signed in; it is simply no longer authority of its own.
		s.clearCookie(w, enrollCookie)
	}
	if _, ok := s.authenticate(w, r); !ok {
		return "", false
	}
	return "", true
}

// beginCeremony stores one challenge and binds it to this browser with a
// short-lived same-site cookie. Expired challenges are swept here rather than
// by a timer.
func (s *Service) beginCeremony(w http.ResponseWriter, purpose string, data *webauthn.SessionData, grantID string) error {
	if _, err := s.store.ExpireOwnerChallenges(s.now()); err != nil {
		return err
	}
	encoded, err := json.Marshal(data)
	if err != nil {
		return err
	}
	token, err := randomToken()
	if err != nil {
		return err
	}
	if err := s.store.PutOwnerChallenge(store.OwnerChallenge{
		ID:        digest(token),
		Purpose:   purpose,
		Session:   string(encoded),
		GrantID:   grantID,
		ExpiresAt: s.now().UTC().Add(ceremonyLifetime).Format(time.RFC3339Nano),
	}); err != nil {
		return err
	}
	s.setCookie(w, ceremonyCookie, token, ceremonyLifetime, true)
	return nil
}

// claimCeremony consumes the challenge this browser is holding. The record is
// deleted whichever way this goes, so one challenge answers one ceremony and a
// replayed response finds nothing to verify against.
func (s *Service) claimCeremony(w http.ResponseWriter, r *http.Request, purpose string) (webauthn.SessionData, store.OwnerChallenge, bool) {
	token := cookieValue(r, ceremonyCookie)
	s.clearCookie(w, ceremonyCookie)
	if token == "" {
		writeError(w, r, http.StatusBadRequest, "this browser has no challenge in progress")
		return webauthn.SessionData{}, store.OwnerChallenge{}, false
	}
	challenge, err := s.store.ClaimOwnerChallenge(digest(token), purpose, s.now())
	if err != nil {
		writeError(w, r, http.StatusBadRequest, "the challenge has expired; start again")
		return webauthn.SessionData{}, store.OwnerChallenge{}, false
	}
	var data webauthn.SessionData
	if err := json.Unmarshal([]byte(challenge.Session), &data); err != nil {
		writeError(w, r, http.StatusInternalServerError, "the stored challenge is unusable")
		return webauthn.SessionData{}, store.OwnerChallenge{}, false
	}
	return data, challenge, true
}

// fromThisOrigin refuses a write a browser made from another page. It is the
// check that stands where a session-bound CSRF token cannot: the endpoints a
// visitor without a session must be able to reach.
func (s *Service) fromThisOrigin(w http.ResponseWriter, r *http.Request) bool {
	if origin := r.Header.Get("Origin"); origin != "" && origin != s.origin {
		writeError(w, r, http.StatusForbidden, "this request came from another origin")
		return false
	}
	return true
}

func readFinish(w http.ResponseWriter, r *http.Request) (finishRequest, bool) {
	var body finishRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, bodyLimit)).Decode(&body); err != nil {
		writeError(w, r, http.StatusBadRequest, "the request is unusable")
		return finishRequest{}, false
	}
	if len(body.Credential) == 0 {
		writeError(w, r, http.StatusBadRequest, "the request carries no credential")
		return finishRequest{}, false
	}
	return body, true
}

// passkeyLabel keeps a human label short, printable and never empty.
func passkeyLabel(raw string) string {
	label := strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return -1
		}
		return r
	}, strings.TrimSpace(raw))
	if len(label) > 60 {
		label = label[:60]
	}
	if label == "" {
		return "passkey"
	}
	return label
}

func encodeCredential(credential *webauthn.Credential) (string, error) {
	encoded, err := json.Marshal(credential)
	if err != nil {
		return "", err
	}
	return string(encoded), nil
}

func decodeCredential(encoded string) (webauthn.Credential, error) {
	var credential webauthn.Credential
	if err := json.Unmarshal([]byte(encoded), &credential); err != nil {
		return webauthn.Credential{}, err
	}
	if len(credential.ID) == 0 || len(credential.PublicKey) == 0 {
		return webauthn.Credential{}, fmt.Errorf("the stored credential record is incomplete")
	}
	return credential, nil
}

func urlQueryEscape(value string) string { return url.QueryEscape(value) }
