package iam

import (
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"
)

type memoryCatalog struct {
	attributed map[string]map[string]string
}

func (m *memoryCatalog) JournalPAT(userID, generation string) error {
	if m.attributed == nil {
		m.attributed = map[string]map[string]string{}
	}
	if m.attributed[userID] == nil {
		m.attributed[userID] = map[string]string{}
	}
	if _, exists := m.attributed[userID][generation]; !exists {
		m.attributed[userID][generation] = ""
	}
	return nil
}

func (m *memoryCatalog) RecordPAT(userID, generation, tokenID string) error {
	if err := m.JournalPAT(userID, generation); err != nil {
		return err
	}
	m.attributed[userID][generation] = tokenID
	return nil
}

func (m *memoryCatalog) Attributed(userID string) (map[string]string, error) {
	out := map[string]string{}
	for generation, tokenID := range m.attributed[userID] {
		if tokenID != "" {
			out[generation] = tokenID
		}
	}
	return out, nil
}

type fakeAPI struct {
	t       *testing.T
	tokens  map[string]string
	created int
	deleted []string
	fail    int
}

func (f *fakeAPI) Do(method, path string, header http.Header, body []byte) (int, []byte, error) {
	if header.Get("Authorization") == "" {
		f.t.Fatal("request missing bearer")
	}
	if header.Get(OrgHeader) == "" {
		f.t.Fatal("request missing org header")
	}
	switch {
	case method == http.MethodPost && strings.HasSuffix(path, "/pats") && !strings.Contains(path, "search"):
		f.created++
		id := "tok-" + strings.Repeat("x", f.created)
		secret := "secret-" + id
		if f.tokens == nil {
			f.tokens = map[string]string{}
		}
		f.tokens[id] = secret
		resp, _ := json.Marshal(addPATResponse{TokenID: id, Token: secret})
		return http.StatusOK, resp, nil
	case method == http.MethodPost && strings.HasSuffix(path, "/pats/search"):
		var result []map[string]string
		for id := range f.tokens {
			result = append(result, map[string]string{"id": id})
		}
		resp, _ := json.Marshal(map[string]any{"result": result})
		return http.StatusOK, resp, nil
	case method == http.MethodDelete:
		id := path[strings.LastIndex(path, "/")+1:]
		if _, ok := f.tokens[id]; !ok {
			return http.StatusNotFound, nil, nil
		}
		delete(f.tokens, id)
		f.deleted = append(f.deleted, id)
		return http.StatusOK, []byte(`{}`), nil
	default:
		return http.StatusNotFound, nil, nil
	}
}

// Catches: a crash after token create and before catalog record leaving an
// unattributed PAT that resume reuses instead of revoking.
func TestReconcilePATRevokesOrphanOnResume(t *testing.T) {
	api := &fakeAPI{t: t}
	client := Client{API: api, Token: "system", OrgID: "org-1"}
	catalog := &memoryCatalog{}

	token, id, revoked, err := ReconcilePAT(client, catalog, "login-user", "g1")
	if err != nil || token == "" || id == "" || len(revoked) != 0 {
		t.Fatalf("first issue: token=%q id=%q revoked=%v err=%v", token, id, revoked, err)
	}
	// Crash window: the provider has the token, the catalog does not.
	catalog.attributed["login-user"] = map[string]string{"g1": ""}

	token2, id2, revoked2, err := ReconcilePAT(client, catalog, "login-user", "g1")
	if err != nil {
		t.Fatal(err)
	}
	if len(revoked2) != 1 || revoked2[0] != id {
		t.Fatalf("orphan not revoked: revoked=%v first=%s", revoked2, id)
	}
	if id2 == id || token2 == token || token2 == "" {
		t.Fatalf("resume reused the orphan: first=%s/%s second=%s/%s", id, token, id2, token2)
	}
	if len(api.tokens) != 1 {
		t.Fatalf("live tokens = %v", api.tokens)
	}

	// A generation whose material reached the catalog is reused, not reissued.
	token3, id3, revoked3, err := ReconcilePAT(client, catalog, "login-user", "g1")
	if err != nil || token3 != "" || id3 != id2 || len(revoked3) != 0 {
		t.Fatalf("attributed reuse: token=%q id=%s revoked=%v err=%v", token3, id3, revoked3, err)
	}
	if api.created != 2 {
		t.Fatalf("created %d tokens, want 2", api.created)
	}

	if err := client.RemovePAT("login-user", "missing"); err != nil {
		t.Fatalf("missing token should be desired state: %v", err)
	}
}

func TestSystemJWTRejectsCapitalUser(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := SystemJWT("Wepwawet", "https://id.example.net", key, time.Now()); err == nil {
		t.Fatal("capitalized system user id was accepted")
	}
	token, err := SystemJWT("wepwawet", "https://id.example.net", key, time.Now())
	if err != nil || strings.Count(token, ".") != 2 {
		t.Fatalf("jwt = %q err=%v", token, err)
	}
}
