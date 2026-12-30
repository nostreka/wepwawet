package authority_test

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/nostreka/wepwawet/internal/authority"
)

func TestAdoptGenerationPinsSourceAndNeverOverwrites(t *testing.T) {
	backend := newKV()
	server := httptest.NewServer(backend)
	t.Cleanup(server.Close)
	client := authority.New(server.URL, "role", "secret")
	ctx := context.Background()
	src := authority.SecretPath("producer", "password", "unit")
	dst := authority.SecretPath("consumer", "new", "")
	if _, err := client.Adopt(ctx, src, "first"); err != nil {
		t.Fatal(err)
	}
	if _, err := client.RotateValue(ctx, src, "second", 1); err != nil {
		t.Fatal(err)
	}
	if err := client.AdoptGeneration(ctx, src, dst, 1); err == nil || backend.value(dst) != "" {
		t.Fatal("stale generation was adopted")
	}
	for range 2 {
		if err := client.AdoptGeneration(ctx, src, dst, 2); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := client.RotateValue(ctx, src, "third", 2); err != nil {
		t.Fatal(err)
	}
	if err := client.AdoptGeneration(ctx, src, dst, 3); !errors.Is(err, authority.ErrConflict) {
		t.Fatal("changed source did not conflict")
	}
	if backend.value(dst) != "second" || backend.value(src) != "third" {
		t.Fatal("unexpected source or destination after retry")
	}
}

// Catches: first adoption failing to store the supplied value; same-value retry
// not reported as a no-op; different-value retry succeeding or changing the
// generation; EnsureGenerated replacing an adopted value.
func TestAdoptInitializesOnce(t *testing.T) {
	backend := newKV()
	server := httptest.NewServer(backend)
	t.Cleanup(server.Close)

	client := authority.New(server.URL, "role", "secret")
	path := authority.SecretPath("demo", "app-password", "")
	ctx := context.Background()
	const original = "existing-service-password"

	first, err := client.Adopt(ctx, path, original)
	if err != nil {
		t.Fatal(err)
	}
	if !first.Created || first.Version != 1 {
		t.Fatalf("first adoption: %+v", first)
	}
	if got := backend.value(path); got != original {
		t.Fatalf("authority stored %q, want the adopted value", got)
	}

	same, err := client.Adopt(ctx, path, original)
	if err != nil {
		t.Fatal(err)
	}
	if same.Created || same.Version != first.Version {
		t.Fatalf("same-value retry must be a no-op: first=%+v same=%+v", first, same)
	}

	_, err = client.Adopt(ctx, path, "different-retry-value")
	if err == nil {
		t.Fatal("different-value retry succeeded")
	}
	if !errors.Is(err, authority.ErrConflict) {
		t.Fatalf("different-value retry error = %v, want ErrConflict", err)
	}
	if strings.Contains(err.Error(), "different-retry-value") || strings.Contains(err.Error(), original) {
		t.Fatalf("conflict error carries secret material: %v", err)
	}
	if got := backend.value(path); got != original {
		t.Fatalf("different-value retry changed the generation: %q", got)
	}

	// Ordinary generation must keep the adopted value rather than mint a new one.
	ensured, err := client.EnsureGenerated(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	if ensured.Created || ensured.Version != first.Version {
		t.Fatalf("EnsureGenerated replaced an adopted generation: %+v", ensured)
	}
	if got := backend.value(path); got != original {
		t.Fatalf("EnsureGenerated changed the adopted value: %q", got)
	}
}

// Catches: subject credentials being written under a field the exact-generation
// machine delivery path does not read.
func TestSubjectCredentialUsesScalarGenerationFormat(t *testing.T) {
	backend := newKV()
	server := httptest.NewServer(backend)
	t.Cleanup(server.Close)
	client := authority.New(server.URL, "role", "secret")
	path := "wepwawet/subject-bindings/juniper/jamie/onedev"
	version, err := client.PutSubjectCredential(context.Background(), path, 17, "one-dev-token", 0)
	if err != nil {
		t.Fatal(err)
	}
	value, err := client.ReadGeneration(context.Background(), path, version)
	if err != nil || value != "one-dev-token" {
		t.Fatalf("read generation = %q (%v)", value, err)
	}
}

type kvBackend struct {
	mu   sync.Mutex
	data map[string]kvEntry
}

type kvEntry struct {
	value   string
	version int
}

func newKV() *kvBackend {
	return &kvBackend{data: map[string]kvEntry{}}
}

func (b *kvBackend) value(path string) string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.data[path].value
}

func (b *kvBackend) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	switch {
	case r.URL.Path == "/v1/auth/approle/login":
		_, _ = io.WriteString(w, `{"auth":{"client_token":"test","lease_duration":600}}`)
	case strings.HasPrefix(r.URL.Path, "/v1/kv/data/"):
		path := strings.TrimPrefix(r.URL.Path, "/v1/kv/data/")
		switch r.Method {
		case http.MethodGet:
			b.mu.Lock()
			entry, ok := b.data[path]
			b.mu.Unlock()
			if !ok {
				http.NotFound(w, r)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"data": map[string]any{
					"data":     map[string]string{"password": entry.value},
					"metadata": map[string]any{"version": entry.version},
				},
			})
		case http.MethodPost:
			var body struct {
				Data    map[string]string `json:"data"`
				Options struct {
					CAS *int `json:"cas"`
				} `json:"options"`
			}
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			b.mu.Lock()
			defer b.mu.Unlock()
			entry, exists := b.data[path]
			if body.Options.CAS != nil {
				want := *body.Options.CAS
				have := 0
				if exists {
					have = entry.version
				}
				if want != have {
					http.Error(w, "cas mismatch", http.StatusBadRequest)
					return
				}
			}
			entry.version++
			entry.value = body.Data["password"]
			b.data[path] = entry
			_ = json.NewEncoder(w).Encode(map[string]any{
				"data": map[string]any{"version": entry.version},
			})
		default:
			http.Error(w, "method", http.StatusMethodNotAllowed)
		}
	default:
		http.NotFound(w, r)
	}
}
