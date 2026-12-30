package ownerauth

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"regexp"
	"testing"
	"time"

	"github.com/nostreka/wepwawet/internal/store"
)

const testOrigin = "https://cockpit.test"

// browser is one user agent: it carries cookies between requests and sends
// the session's confirmation token the way a page does, so a test can drop
// exactly one of those and see what the boundary does about it.
type browser struct {
	t       *testing.T
	handler http.Handler
	cookies map[string]string
	csrf    string
}

func newService(t *testing.T) (*Service, *store.Store) {
	t.Helper()
	database, err := store.Open(filepath.Join(t.TempDir(), "wepwawet.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { database.Close() })
	service, err := New(database, testOrigin)
	if err != nil {
		t.Fatalf("owner authentication: %v", err)
	}
	return service, database
}

func newBrowser(t *testing.T, service *Service) *browser {
	t.Helper()
	mux := http.NewServeMux()
	service.Mount(mux)
	mux.Handle("/", service.Protect(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, "cockpit %s", r.Method)
	})))
	return &browser{t: t, handler: mux, cookies: map[string]string{}}
}

func (b *browser) do(method, target string, body []byte, mutate ...func(*http.Request)) *httptest.ResponseRecorder {
	b.t.Helper()
	var reader io.Reader
	if body != nil {
		reader = bytes.NewReader(body)
	}
	request := httptest.NewRequest(method, target, reader)
	request.Header.Set("Accept", "application/json")
	if body != nil {
		request.Header.Set("Content-Type", "application/json")
	}
	if method != http.MethodGet {
		request.Header.Set("Origin", testOrigin)
		if b.csrf != "" {
			request.Header.Set(csrfHeader, b.csrf)
		}
	}
	for name, value := range b.cookies {
		request.AddCookie(&http.Cookie{Name: name, Value: value})
	}
	for _, apply := range mutate {
		apply(request)
	}
	recorder := httptest.NewRecorder()
	b.handler.ServeHTTP(recorder, request)
	for _, cookie := range recorder.Result().Cookies() {
		if cookie.MaxAge < 0 {
			delete(b.cookies, cookie.Name)
			continue
		}
		b.cookies[cookie.Name] = cookie.Value
	}
	return recorder
}

func (b *browser) post(target string, payload any) *httptest.ResponseRecorder {
	b.t.Helper()
	body, err := json.Marshal(payload)
	if err != nil {
		b.t.Fatalf("encode request: %v", err)
	}
	return b.do(http.MethodPost, target, body)
}

var csrfMeta = regexp.MustCompile(`<meta name="csrf-token" content="([^"]+)"`)

// adoptCSRF takes the token from the page, the way the browser flow does.
func (b *browser) adoptCSRF() {
	b.t.Helper()
	page := b.do(http.MethodGet, "/session/passkeys", nil, func(r *http.Request) {
		r.Header.Set("Accept", "text/html")
	})
	match := csrfMeta.FindSubmatch(page.Body.Bytes())
	if match == nil {
		b.t.Fatalf("the passkey page carries no confirmation token: %d", page.Code)
	}
	b.csrf = string(match[1])
}

func expect(t *testing.T, recorder *httptest.ResponseRecorder, status int, what string) {
	t.Helper()
	if recorder.Code != status {
		t.Fatalf("%s: got %d, want %d (%s)", what, recorder.Code, status, recorder.Body.String())
	}
}

// enroll walks one local enrollment link through to a registered passkey and
// returns the owner handle the credential was bound to.
func enroll(t *testing.T, b *browser, device *authenticator, path string) []byte {
	t.Helper()
	expect(t, b.do(http.MethodGet, path, nil), http.StatusSeeOther, "opening the enrollment link")
	begin := b.post("/session/enroll/begin", nil)
	expect(t, begin, http.StatusOK, "beginning enrollment")
	options := parseOptions(t, begin.Body.Bytes())
	finish := b.post("/session/enroll/finish", map[string]any{
		"credential": device.create(t, options.PublicKey.Challenge),
		"label":      "laptop",
	})
	expect(t, finish, http.StatusOK, "finishing enrollment")
	return unb64(t, options.PublicKey.User.ID)
}

// login answers one login challenge with an assertion collected at origin,
// and reports the ceremony cookie and credential the browser used, so a test
// can try the same pair a second time.
func login(t *testing.T, b *browser, device *authenticator, handle []byte, origin string) (*httptest.ResponseRecorder, string, json.RawMessage) {
	t.Helper()
	begin := b.post("/session/login/begin", nil)
	expect(t, begin, http.StatusOK, "beginning login")
	options := parseOptions(t, begin.Body.Bytes())
	ceremony := b.cookies[ceremonyCookie]
	credential := device.assert(t, options.PublicKey.Challenge, origin, handle)
	finish := b.post("/session/login/finish", map[string]any{"credential": credential, "next": "/fleet"})
	return finish, ceremony, credential
}

// Catches: a captured assertion, a spent enrollment link, or a registration
// challenge answered as a login is accepted, because a challenge or a grant is
// not consumed and bound to the one ceremony it was issued for.
func TestOwnerEnrollmentAndLogin(t *testing.T) {
	service, _ := newService(t)
	device := newAuthenticator(t, "cockpit.test", testOrigin)

	path, err := AuthorizeEnrollment(service.store, "laptop", time.Minute)
	if err != nil {
		t.Fatalf("authorize enrollment: %v", err)
	}
	enrolling := newBrowser(t, service)
	handle := enroll(t, enrolling, device, path)

	reuse := newBrowser(t, service)
	expect(t, reuse.do(http.MethodGet, path, nil), http.StatusForbidden, "reusing the enrollment link")

	visitor := newBrowser(t, service)
	expect(t, visitor.do(http.MethodGet, "/fleet", nil), http.StatusUnauthorized, "reading without a session")

	finish, ceremony, credential := login(t, visitor, device, handle, testOrigin)
	expect(t, finish, http.StatusOK, "finishing login")
	var result map[string]string
	if err := json.Unmarshal(finish.Body.Bytes(), &result); err != nil {
		t.Fatalf("login result: %v", err)
	}
	if result["next"] != "/fleet" {
		t.Fatalf("login returned to %q, want /fleet", result["next"])
	}
	expect(t, visitor.do(http.MethodGet, "/fleet", nil), http.StatusOK, "reading with a session")

	replay := newBrowser(t, service)
	replay.cookies[ceremonyCookie] = ceremony
	expect(t, replay.post("/session/login/finish", map[string]any{"credential": credential}),
		http.StatusBadRequest, "replaying the captured assertion")
	if _, ok := replay.cookies[sessionCookie]; ok {
		t.Fatal("a replayed assertion opened a session")
	}

	visitor.adoptCSRF()
	expect(t, visitor.post("/session/enroll/begin", nil), http.StatusOK, "beginning enrollment")
	answering := newBrowser(t, service)
	answering.cookies[ceremonyCookie] = visitor.cookies[ceremonyCookie]
	expect(t, answering.post("/session/login/finish", map[string]any{"credential": credential}),
		http.StatusBadRequest, "answering a registration challenge as a login")

	// The owner adds a second passkey on the authority of this session alone.
	expect(t, visitor.do(http.MethodGet, "/session/enroll", nil, func(r *http.Request) {
		r.Header.Set("Accept", "text/html")
	}), http.StatusOK, "opening enrollment with a session")
	second := visitor.post("/session/enroll/begin", nil)
	expect(t, second, http.StatusOK, "beginning a second enrollment")
	phone := newAuthenticator(t, "cockpit.test", testOrigin)
	expect(t, visitor.post("/session/enroll/finish", map[string]any{
		"credential": phone.create(t, parseOptions(t, second.Body.Bytes()).PublicKey.Challenge),
		"label":      "phone",
	}), http.StatusOK, "finishing a second enrollment")
	passkeys, err := service.store.OwnerPasskeys()
	if err != nil {
		t.Fatalf("read passkeys: %v", err)
	}
	if len(passkeys) != 2 {
		t.Fatalf("the owner has %d passkeys, want 2", len(passkeys))
	}
	stranger := newBrowser(t, service)
	answered, _, _ := login(t, stranger, phone, handle, testOrigin)
	expect(t, answered, http.StatusOK, "logging in with the second passkey")
}

// Catches: an assertion a phishing page collected at its own origin is
// accepted, because the ceremony is not bound to this instance's origin.
func TestLoginFromAnotherOriginIsRefused(t *testing.T) {
	service, _ := newService(t)
	device := newAuthenticator(t, "cockpit.test", testOrigin)
	path, err := AuthorizeEnrollment(service.store, "laptop", time.Minute)
	if err != nil {
		t.Fatalf("authorize enrollment: %v", err)
	}
	handle := enroll(t, newBrowser(t, service), device, path)

	visitor := newBrowser(t, service)
	refused, _, _ := login(t, visitor, device, handle, "https://phish.test")
	expect(t, refused, http.StatusUnauthorized, "an assertion collected at another origin")
	if _, ok := visitor.cookies[sessionCookie]; ok {
		t.Fatal("a refused login left a session cookie behind")
	}
}

// Catches: a foreign page drives the owner's authenticated browser into a
// cockpit write, because writes are guarded by hidden buttons rather than by
// the session's confirmation token and this instance's origin.
func TestProtectedWritesNeedTokenAndOrigin(t *testing.T) {
	service, _ := newService(t)
	device := newAuthenticator(t, "cockpit.test", testOrigin)
	path, err := AuthorizeEnrollment(service.store, "laptop", time.Minute)
	if err != nil {
		t.Fatalf("authorize enrollment: %v", err)
	}
	owner := newBrowser(t, service)
	enroll(t, owner, device, path)
	owner.adoptCSRF()

	expect(t, owner.post("/units/activate", nil), http.StatusOK, "a write from the cockpit")
	expect(t, owner.do(http.MethodPost, "/units/activate", []byte("{}"), func(r *http.Request) {
		r.Header.Del(csrfHeader)
	}), http.StatusForbidden, "a write without the confirmation token")
	expect(t, owner.do(http.MethodPost, "/units/activate", []byte("{}"), func(r *http.Request) {
		r.Header.Set("Origin", "https://phish.test")
	}), http.StatusForbidden, "a write from another origin")
	expect(t, owner.do(http.MethodPost, "/units/activate", []byte("{}"), func(r *http.Request) {
		// What a form navigation from a no-referrer page actually sends.
		r.Header.Set("Origin", "null")
	}), http.StatusForbidden, "a write from an opaque origin")
}

// Catches: an auth page carrying a native logout or remove form is served
// without a referrer policy, so the browser posts Origin: null and the owner's
// own write is refused; and the enrollment link's token reaching the referrer
// of the page it redirects to.
func TestAuthPagesStateTheirReferrerPolicy(t *testing.T) {
	service, _ := newService(t)
	visitor := newBrowser(t, service)
	page := visitor.do(http.MethodGet, "/session/login", nil, func(r *http.Request) {
		r.Header.Set("Accept", "text/html")
	})
	if policy := page.Header().Get("Referrer-Policy"); policy != "same-origin" {
		t.Fatalf("an auth page states referrer policy %q, want same-origin", policy)
	}
	path, err := AuthorizeEnrollment(service.store, "laptop", time.Minute)
	if err != nil {
		t.Fatalf("authorize enrollment: %v", err)
	}
	redirect := visitor.do(http.MethodGet, path, nil)
	if policy := redirect.Header().Get("Referrer-Policy"); policy != "no-referrer" {
		t.Fatalf("the enrollment link redirect states referrer policy %q, want no-referrer", policy)
	}
}

// Catches: the first visitor to an instance with no passkey claims it, or a
// signed-out browser registers one, because enrollment does not demand
// authority that already exists.
func TestEnrollmentNeedsLocalAuthorityOrSession(t *testing.T) {
	service, _ := newService(t)
	visitor := newBrowser(t, service)
	expect(t, visitor.post("/session/enroll/begin", nil), http.StatusUnauthorized,
		"enrolling without authority")
	expect(t, visitor.do(http.MethodGet, "/session/enroll", nil), http.StatusForbidden,
		"opening enrollment without authority")
	expect(t, visitor.post("/session/login/begin", nil), http.StatusConflict,
		"logging in to an instance with no passkey")
	passkeys, err := service.store.OwnerPasskeys()
	if err != nil {
		t.Fatalf("read passkeys: %v", err)
	}
	if len(passkeys) != 0 {
		t.Fatalf("a visitor registered %d passkeys", len(passkeys))
	}
}

// Catches: recovery leaves a live session or an obsolete passkey usable, so
// the credential the owner lost control of still opens the cockpit.
func TestRecoveryRevokesSessionsAndPasskeys(t *testing.T) {
	service, database := newService(t)
	device := newAuthenticator(t, "cockpit.test", testOrigin)
	path, err := AuthorizeEnrollment(service.store, "laptop", time.Minute)
	if err != nil {
		t.Fatalf("authorize enrollment: %v", err)
	}
	owner := newBrowser(t, service)
	handle := enroll(t, owner, device, path)
	expect(t, owner.do(http.MethodGet, "/fleet", nil), http.StatusOK, "reading before recovery")

	removed, fresh, err := Recover(database, time.Minute)
	if err != nil {
		t.Fatalf("recover: %v", err)
	}
	if removed.Passkeys != 1 || removed.Sessions != 1 {
		t.Fatalf("recovery removed %d passkeys and %d sessions, want 1 and 1",
			removed.Passkeys, removed.Sessions)
	}
	expect(t, owner.do(http.MethodGet, "/fleet", nil), http.StatusUnauthorized,
		"reading with the revoked session")

	stranded := newBrowser(t, service)
	expect(t, stranded.post("/session/login/begin", nil), http.StatusConflict,
		"logging in with the revoked passkey")
	if fresh == "" {
		t.Fatal("recovery issued no replacement enrollment authorization")
	}
	replacement := newBrowser(t, service)
	if newHandle := enroll(t, replacement, newAuthenticator(t, "cockpit.test", testOrigin), fresh); len(newHandle) != len(handle) {
		t.Fatal("the replacement enrollment produced no owner handle")
	}
}

// Catches: a challenge outlives its window, so an assertion collected long
// before still opens a session.
func TestLoginChallengeExpires(t *testing.T) {
	service, _ := newService(t)
	device := newAuthenticator(t, "cockpit.test", testOrigin)
	path, err := AuthorizeEnrollment(service.store, "laptop", time.Minute)
	if err != nil {
		t.Fatalf("authorize enrollment: %v", err)
	}
	handle := enroll(t, newBrowser(t, service), device, path)

	visitor := newBrowser(t, service)
	begin := visitor.post("/session/login/begin", nil)
	expect(t, begin, http.StatusOK, "beginning login")
	options := parseOptions(t, begin.Body.Bytes())
	credential := device.assert(t, options.PublicKey.Challenge, testOrigin, handle)

	service.now = func() time.Time { return time.Now().Add(2 * ceremonyLifetime) }
	expect(t, visitor.post("/session/login/finish", map[string]any{"credential": credential}),
		http.StatusBadRequest, "answering an expired challenge")
}

// Catches: a return target from the query string sends the browser to another
// site, or back into the auth surface, after a login.
func TestReturnTargetStaysLocal(t *testing.T) {
	for raw, want := range map[string]string{
		"/fleet?filter=failed": "/fleet?filter=failed",
		"//phish.test/":        "/",
		"https://phish.test/":  "/",
		"/\\phish.test":        "/",
		"/session/enroll":      "/",
		"":                     "/",
	} {
		if got := safeNext(raw); got != want {
			t.Errorf("safeNext(%q) = %q, want %q", raw, got, want)
		}
	}
}
