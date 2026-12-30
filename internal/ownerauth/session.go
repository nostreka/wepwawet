package ownerauth

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/nostreka/wepwawet/internal/store"
)

// Owner is the authenticated browser session of the one operator.
type Owner struct {
	// CSRFToken must accompany every request that changes anything.
	CSRFToken string
	// Passkey is the credential that authenticated this session.
	Passkey   string
	IssuedAt  time.Time
	ExpiresAt time.Time
}

type contextKey struct{}

// SessionOf returns the authenticated session of a request that came through
// Protect. Handlers behind Protect can rely on the second value being true.
func SessionOf(r *http.Request) (Owner, bool) {
	session, ok := r.Context().Value(contextKey{}).(Owner)
	return session, ok
}

// CSRFToken returns the token a page must carry back on every write, or the
// empty string outside an authenticated session.
func CSRFToken(r *http.Request) string {
	session, ok := SessionOf(r)
	if !ok {
		return ""
	}
	return session.CSRFToken
}

// Protect is the default gate for every cockpit route. Without a live owner
// session an ordinary page request is sent to the login page carrying the
// page it asked for; anything else is refused outright. With one, a request
// that changes something must come from this origin and carry the session's
// CSRF token, so a hidden button is never what stands between a foreign page
// and an operation.
func (s *Service) Protect(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		session, ok := s.authenticate(w, r)
		if !ok {
			return
		}
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), contextKey{}, session)))
	})
}

// authenticate resolves and guards the session, answering the request itself
// when it refuses one.
func (s *Service) authenticate(w http.ResponseWriter, r *http.Request) (Owner, bool) {
	session, err := s.session(r)
	if err != nil {
		s.refuseUnauthenticated(w, r, err)
		return Owner{}, false
	}
	if safeMethod(r.Method) {
		return session, true
	}
	if origin := r.Header.Get("Origin"); origin != "" && origin != s.origin {
		writeError(w, r, http.StatusForbidden, "this request came from another origin")
		return Owner{}, false
	}
	if !s.csrfMatches(r, session) {
		writeError(w, r, http.StatusForbidden, "this request is missing its session's confirmation token")
		return Owner{}, false
	}
	return session, true
}

// session reads the session cookie and returns the live session it names.
func (s *Service) session(r *http.Request) (Owner, error) {
	token := cookieValue(r, sessionCookie)
	if token == "" {
		return Owner{}, store.ErrNotFound
	}
	record, err := s.store.OwnerSessionByToken(digest(token), s.now())
	if err != nil {
		return Owner{}, err
	}
	issued, _ := time.Parse(time.RFC3339, record.CreatedAt)
	expires, _ := time.Parse(time.RFC3339, record.ExpiresAt)
	return Owner{
		CSRFToken: record.CSRFToken,
		Passkey:   record.CredentialID,
		IssuedAt:  issued,
		ExpiresAt: expires,
	}, nil
}

// csrfMatches accepts the token from the header a fetch sends or the field an
// ordinary form posts.
func (s *Service) csrfMatches(r *http.Request, session Owner) bool {
	presented := r.Header.Get(csrfHeader)
	if presented == "" && strings.HasPrefix(r.Header.Get("Content-Type"), "application/x-www-form-urlencoded") {
		if err := r.ParseForm(); err == nil {
			presented = r.PostFormValue(csrfField)
		}
	}
	if presented == "" {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(presented), []byte(session.CSRFToken)) == 1
}

// refuseUnauthenticated sends a page request to login with the page it wanted,
// and refuses anything else. An expired session is not a reason to replay a
// write, so only a safe request keeps its target.
func (s *Service) refuseUnauthenticated(w http.ResponseWriter, r *http.Request, cause error) {
	reason := "sign in to continue"
	if errors.Is(cause, store.ErrExpired) {
		reason = "the session expired"
	}
	if safeMethod(r.Method) && wantsHTML(r) {
		s.clearCookie(w, sessionCookie)
		target := "/session/login"
		if next := safeNext(r.URL.RequestURI()); next != "/" {
			target += "?next=" + urlQueryEscape(next)
		}
		http.Redirect(w, r, target, http.StatusSeeOther)
		return
	}
	writeError(w, r, http.StatusUnauthorized, reason)
}

// mintSession prepares one fresh session and the cookie value it is reached
// by. Nothing is durable yet: the record is stored by the same transaction
// that settles the credential it belongs to, and the cookie is set only once
// that transaction has committed.
func (s *Service) mintSession(credentialID string) (store.OwnerSession, string, error) {
	token, err := randomToken()
	if err != nil {
		return store.OwnerSession{}, "", err
	}
	csrf, err := randomToken()
	if err != nil {
		return store.OwnerSession{}, "", err
	}
	if _, err := s.store.ExpireOwnerSessions(s.now()); err != nil {
		return store.OwnerSession{}, "", err
	}
	return store.OwnerSession{
		TokenSHA256:  digest(token),
		CSRFToken:    csrf,
		CredentialID: credentialID,
		ExpiresAt:    s.now().UTC().Add(sessionLifetime).Format(time.RFC3339Nano),
	}, token, nil
}

// sessionToken is the digest of the session this request carries, which is how
// a finalization transaction names the authority it must find still standing.
func sessionToken(r *http.Request) string {
	token := cookieValue(r, sessionCookie)
	if token == "" {
		return ""
	}
	return digest(token)
}

func safeMethod(method string) bool {
	return method == http.MethodGet || method == http.MethodHead || method == http.MethodOptions
}

func wantsHTML(r *http.Request) bool {
	return strings.Contains(r.Header.Get("Accept"), "text/html") || r.Header.Get("Accept") == ""
}

func writeError(w http.ResponseWriter, r *http.Request, status int, message string) {
	if wantsHTML(r) && !strings.Contains(r.Header.Get("Accept"), "application/json") {
		http.Error(w, message, status)
		return
	}
	writeJSON(w, status, map[string]string{"error": message})
}

func writeJSON(w http.ResponseWriter, status int, body any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(body)
}
