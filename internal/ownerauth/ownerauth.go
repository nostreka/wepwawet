// Package ownerauth is the cockpit's owner boundary: one operator, several
// passkeys, and a browser session that authorizes reviewed actions. It is
// independent of ZITADEL, of repository bearer tokens and of target mTLS, so
// the cockpit can be served at its public endpoint without an IAM in front of
// it. All challenge and credential verification is the go-webauthn library's.
package ownerauth

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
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

const (
	// sessionCookie carries the browser session bearer token.
	sessionCookie = "wepwawet_owner"
	// ceremonyCookie binds one in-flight WebAuthn ceremony to the browser
	// that began it, so a challenge cannot be answered from anywhere else.
	ceremonyCookie = "wepwawet_ceremony"
	// enrollCookie carries a local enrollment grant after the link that
	// delivered it has been consumed, keeping the token out of history,
	// referrers and server logs.
	enrollCookie = "wepwawet_enroll"

	// csrfHeader carries the session's CSRF token on requests a page makes
	// with fetch; csrfField carries it on ordinary form posts.
	csrfHeader = "X-Wepwawet-CSRF"
	csrfField  = "csrf_token"

	// sessionLifetime is absolute: a session is not extended by use, and
	// expiry returns the browser to the login page for the same safe read.
	sessionLifetime = 12 * time.Hour
	// ceremonyLifetime bounds how long an unanswered challenge stands.
	ceremonyLifetime = 2 * time.Minute
	// enrollGrantLifetime is the default life of a local enrollment grant.
	enrollGrantLifetime = 30 * time.Minute
)

// Service is the owner boundary of one Wepwawet instance at one exact origin.
type Service struct {
	store       *store.Store
	webauthn    *webauthn.WebAuthn
	origin      string
	rpID        string
	stylesheets []string
	now         func() time.Time
}

// New builds the owner boundary for exactly one browser origin, for example
// "https://wepwawet.example.net". The relying party is that origin's host,
// and a ceremony collected anywhere else fails verification.
func New(database *store.Store, origin string) (*Service, error) {
	if database == nil {
		return nil, errors.New("owner authentication needs a store")
	}
	exact, host, err := exactOrigin(origin)
	if err != nil {
		return nil, err
	}
	relying, err := webauthn.New(&webauthn.Config{
		RPID:          host,
		RPDisplayName: "Wepwawet",
		RPOrigins:     []string{exact},
		AuthenticatorSelection: protocol.AuthenticatorSelection{
			ResidentKey:      protocol.ResidentKeyRequirementRequired,
			UserVerification: protocol.VerificationRequired,
		},
		Timeouts: webauthn.TimeoutsConfig{
			Login:        webauthn.TimeoutConfig{Enforce: true, Timeout: time.Minute, TimeoutUVD: time.Minute},
			Registration: webauthn.TimeoutConfig{Enforce: true, Timeout: time.Minute, TimeoutUVD: time.Minute},
		},
	})
	if err != nil {
		return nil, fmt.Errorf("owner authentication origin %s is unusable: %w", origin, err)
	}
	return &Service{
		store: database, webauthn: relying, origin: exact, rpID: host,
		now: time.Now,
	}, nil
}

// WithStylesheet links the cockpit's own layers, in the order given, so sign-in
// is the same product as the pages behind it. The auth pages always add their
// own /session/auth.css after these.
func (s *Service) WithStylesheet(href ...string) *Service {
	s.stylesheets = href
	return s
}

// Origin is the exact origin every ceremony is verified against.
func (s *Service) Origin() string { return s.origin }

// exactOrigin proves the configured origin is one scheme and host a browser
// treats as a secure context, with nothing else in it. A path, a query or a
// plain-http host other than the loopback names browsers exempt is refused
// rather than quietly normalized.
func exactOrigin(origin string) (exact, host string, err error) {
	trimmed := strings.TrimSpace(origin)
	if trimmed == "" {
		return "", "", errors.New("owner authentication needs an exact origin")
	}
	parsed, err := url.Parse(trimmed)
	if err != nil {
		return "", "", fmt.Errorf("origin %s is not a URL: %w", origin, err)
	}
	if parsed.Path != "" || parsed.RawQuery != "" || parsed.Fragment != "" || parsed.User != nil {
		return "", "", fmt.Errorf("origin %s must be a scheme and host only", origin)
	}
	host = parsed.Hostname()
	switch {
	case parsed.Scheme == "https" && host != "":
	case parsed.Scheme == "http" && (host == "localhost" || host == "127.0.0.1" || host == "::1"):
		// Browsers treat the loopback as a secure context, which is what
		// makes a local run of the real binary exercisable. It grants no
		// authority a public origin does not: the ceremony, the session and
		// the CSRF checks are identical.
	default:
		return "", "", fmt.Errorf("origin %s must be https, or http on the loopback", origin)
	}
	return parsed.Scheme + "://" + parsed.Host, host, nil
}

// owner is the single operator identity as the WebAuthn library sees it.
type owner struct {
	handle      []byte
	credentials []webauthn.Credential
}

func (o *owner) WebAuthnID() []byte                         { return o.handle }
func (o *owner) WebAuthnName() string                       { return "owner" }
func (o *owner) WebAuthnDisplayName() string                { return "Wepwawet owner" }
func (o *owner) WebAuthnCredentials() []webauthn.Credential { return o.credentials }

// loadOwner returns the operator identity with every registered passkey. The
// handle is created on first use and never changes afterwards, so passkeys
// registered at different times all belong to the one owner.
func (s *Service) loadOwner() (*owner, error) {
	candidate, err := randomToken()
	if err != nil {
		return nil, err
	}
	encoded, err := s.store.EnsureOwnerHandle(candidate)
	if err != nil {
		return nil, err
	}
	handle, err := base64.RawURLEncoding.DecodeString(encoded)
	if err != nil {
		return nil, fmt.Errorf("the stored owner handle is unusable: %w", err)
	}
	passkeys, err := s.store.OwnerPasskeys()
	if err != nil {
		return nil, err
	}
	identity := &owner{handle: handle}
	for _, passkey := range passkeys {
		credential, err := decodeCredential(passkey.Credential)
		if err != nil {
			return nil, fmt.Errorf("passkey %s is unusable: %w", passkey.Label, err)
		}
		identity.credentials = append(identity.credentials, credential)
	}
	return identity, nil
}

// randomToken returns 32 bytes of fresh randomness as a base64url string. It
// is the shape of every value a browser holds: session token, ceremony
// identifier, enrollment grant token and the owner handle.
func randomToken() (string, error) {
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(raw), nil
}

// digest is what the database holds for a value the browser carries.
func digest(value string) string {
	sum := sha256.Sum256([]byte(value))
	return hex.EncodeToString(sum[:])
}

// safeNext keeps a return target to a local page this instance serves with an
// ordinary GET. Anything else — another origin, a scheme, a protocol-relative
// or backslash form, or the auth surface itself — returns to the cockpit root.
func safeNext(raw string) string {
	if raw == "" || !strings.HasPrefix(raw, "/") || strings.HasPrefix(raw, "//") ||
		strings.ContainsAny(raw, "\\\x00\r\n\t") {
		return "/"
	}
	parsed, err := url.Parse(raw)
	if err != nil || parsed.Scheme != "" || parsed.Host != "" || parsed.User != nil {
		return "/"
	}
	if parsed.Path == "/session" || strings.HasPrefix(parsed.Path, "/session/") {
		return "/"
	}
	next := parsed.EscapedPath()
	if parsed.RawQuery != "" {
		next += "?" + parsed.RawQuery
	}
	return next
}

// setCookie writes one of this package's cookies. Every one is HttpOnly and
// Secure; browsers accept a Secure cookie from the loopback too, so a local
// run needs no weaker variant.
func (s *Service) setCookie(w http.ResponseWriter, name, value string, life time.Duration, strict bool) {
	same := http.SameSiteLaxMode
	if strict {
		same = http.SameSiteStrictMode
	}
	http.SetCookie(w, &http.Cookie{
		Name:     name,
		Value:    value,
		Path:     "/",
		MaxAge:   int(life.Seconds()),
		HttpOnly: true,
		Secure:   true,
		SameSite: same,
	})
}

func (s *Service) clearCookie(w http.ResponseWriter, name string) {
	http.SetCookie(w, &http.Cookie{
		Name: name, Value: "", Path: "/", MaxAge: -1,
		HttpOnly: true, Secure: true, SameSite: http.SameSiteLaxMode,
	})
}

func cookieValue(r *http.Request, name string) string {
	cookie, err := r.Cookie(name)
	if err != nil {
		return ""
	}
	return cookie.Value
}
