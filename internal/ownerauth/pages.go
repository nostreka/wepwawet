package ownerauth

import (
	"bytes"
	"embed"
	"html/template"
	"net/http"
	"time"
)

//go:embed assets/pages.html assets/webauthn.js assets/auth.css
var assets embed.FS

// pages holds one parsed set per flow, each with its own body block bound to
// the shared layout. Binding at parse time keeps rendering a plain execute.
var pages = layouts("login", "enroll", "passkeys", "refused")

func layouts(flows ...string) map[string]*template.Template {
	sets := make(map[string]*template.Template, len(flows))
	for _, flow := range flows {
		set := template.Must(template.ParseFS(assets, "assets/pages.html"))
		sets[flow] = template.Must(set.AddParseTree("body", set.Lookup(flow).Tree))
	}
	return sets
}

// pageData is the whole surface a rendered auth page has. Nothing about the
// fleet, and nothing secret, reaches these templates.
type pageData struct {
	Title       string
	Flow        string
	Stylesheets []string
	Next        string
	NextLabel   string
	CSRF        string
	Notice      string
	ExpiresAt   string
	Passkeys    []passkeyView
}

type passkeyView struct {
	CredentialID string
	Label        string
	CreatedAt    string
	LastUsedAt   string
}

// render composes the shared layout around one flow's body.
func (s *Service) render(w http.ResponseWriter, r *http.Request, status int, flow string, data pageData) {
	data.Stylesheets = s.stylesheets
	data.Flow = flow
	if data.CSRF == "" {
		// Any page a signed-in owner sees carries the token its writes need,
		// so a flow reachable both with and without a session cannot lose it.
		if session, err := s.session(r); err == nil {
			data.CSRF = session.CSRFToken
		}
	}
	var page bytes.Buffer
	if err := pages[flow].ExecuteTemplate(&page, "page", data); err != nil {
		http.Error(w, "the page could not be rendered", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	// A form navigation takes its Origin header from the page's referrer
	// policy: under no-referrer a browser posts Origin: null, and the owner's
	// own logout and passkey removal are then refused as cross-origin. These
	// pages carry native forms, so they state the policy their writes need.
	w.Header().Set("Referrer-Policy", "same-origin")
	w.WriteHeader(status)
	_, _ = w.Write(page.Bytes())
}

// loginPage is the one page an unauthenticated browser is sent to, carrying
// the safe read it was going to.
func (s *Service) loginPage(w http.ResponseWriter, r *http.Request) {
	if _, err := s.session(r); err == nil {
		http.Redirect(w, r, safeNext(r.URL.Query().Get("next")), http.StatusSeeOther)
		return
	}
	next := safeNext(r.URL.Query().Get("next"))
	data := pageData{Title: "Sign in", Next: next}
	if next != "/" {
		data.NextLabel = next
	}
	s.render(w, r, http.StatusOK, "login", data)
}

// enrollPage accepts a local enrollment link once, moves the grant into a
// same-site cookie so the token leaves the address bar, and then renders the
// registration page for that grant or for a live session.
func (s *Service) enrollPage(w http.ResponseWriter, r *http.Request) {
	if grant := r.URL.Query().Get("grant"); grant != "" {
		if _, err := s.store.OwnerEnrollmentGrantByToken(digest(grant), s.now()); err != nil {
			s.render(w, r, http.StatusForbidden, "refused", pageData{
				Title:  "Not authorized",
				Notice: "This enrollment link is not open: it was already used, it expired, or it is not this instance's.",
			})
			return
		}
		// The URL being left carries the grant token, so this one hop sends no
		// referrer at all. Nothing is posted from it, so no Origin is lost.
		w.Header().Set("Referrer-Policy", "no-referrer")
		s.setCookie(w, enrollCookie, grant, enrollGrantLifetime, true)
		http.Redirect(w, r, "/session/enroll", http.StatusSeeOther)
		return
	}
	notice := "This browser is signed in as the owner, so it may add a passkey."
	if token := cookieValue(r, enrollCookie); token != "" {
		if _, err := s.store.OwnerEnrollmentGrantByToken(digest(token), s.now()); err != nil {
			s.clearCookie(w, enrollCookie)
			s.render(w, r, http.StatusForbidden, "refused", pageData{
				Title:  "Not authorized",
				Notice: "This enrollment authorization is no longer open.",
			})
			return
		}
		notice = "A local administrator authorized this enrollment. It is good for one passkey."
	} else if _, err := s.session(r); err != nil {
		s.render(w, r, http.StatusForbidden, "refused", pageData{
			Title:  "Not authorized",
			Notice: "Registering a passkey needs an owner session or a local enrollment authorization.",
		})
		return
	}
	s.render(w, r, http.StatusOK, "enroll", pageData{Title: "Enroll a passkey", Notice: notice})
}

// passkeysPage lists the owner's credentials. It runs behind Protect, so the
// session and its confirmation token are already established here.
func (s *Service) passkeysPage(w http.ResponseWriter, r *http.Request) {
	session, _ := SessionOf(r)
	passkeys, err := s.store.OwnerPasskeys()
	if err != nil {
		http.Error(w, "the passkeys could not be read", http.StatusInternalServerError)
		return
	}
	data := pageData{
		Title:     "Owner passkeys",
		CSRF:      session.CSRFToken,
		ExpiresAt: session.ExpiresAt.Format(time.RFC3339),
	}
	for _, passkey := range passkeys {
		data.Passkeys = append(data.Passkeys, passkeyView{
			CredentialID: passkey.CredentialID,
			Label:        passkey.Label,
			CreatedAt:    passkey.CreatedAt,
			LastUsedAt:   passkey.LastUsedAt,
		})
	}
	s.render(w, r, http.StatusOK, "passkeys", data)
}

// asset serves one of this package's own files, so the auth pages carry no
// inline script or style and stay servable under a same-origin policy.
func (s *Service) asset(name, contentType string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		body, err := assets.ReadFile("assets/" + name)
		if err != nil {
			http.Error(w, "the asset is unavailable", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", contentType)
		w.Header().Set("Cache-Control", "no-cache")
		_, _ = w.Write(body)
	}
}
