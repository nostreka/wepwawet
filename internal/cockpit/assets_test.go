package cockpit

import (
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"
)

// Catches: a page linking an asset address that is missing or not cacheable,
// and a cached address that would outlive the files behind it.
func TestPagesLinkCacheableAssets(t *testing.T) {
	mux := http.NewServeMux()
	mux.Handle("GET /assets/", StaticHandler())
	mux.Handle("/", New(infraFixture(t), slog.New(slog.NewTextHandler(io.Discard, nil))).Handler())
	handler := BrowserHeaders(mux)
	get := func(path string) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, httptest.NewRequest("GET", path, nil))
		return w
	}
	page := get("/fleet")
	if got := page.Header().Get("Cache-Control"); got != "no-store" {
		t.Fatalf("page Cache-Control = %q", got)
	}
	links := regexp.MustCompile(`"(/assets/[^"]+)"`).FindAllStringSubmatch(page.Body.String(), -1)
	if len(links) != 5 {
		t.Fatalf("page links %d assets, want 5", len(links))
	}
	paths := Stylesheets()
	for _, link := range links {
		paths = append(paths, link[1])
	}
	for _, path := range paths {
		w := get(path)
		if w.Code != http.StatusOK || !strings.Contains(w.Header().Get("Cache-Control"), "immutable") {
			t.Errorf("%s = %d, Cache-Control %q", path, w.Code, w.Header().Get("Cache-Control"))
		}
	}
	for path, code := range map[string]int{"/assets/cockpit.css": http.StatusOK, assetRoot + "missing.css": http.StatusNotFound} {
		if w := get(path); w.Code != code || strings.Contains(w.Header().Get("Cache-Control"), "immutable") {
			t.Errorf("%s = %d, Cache-Control %q", path, w.Code, w.Header().Get("Cache-Control"))
		}
	}
}
