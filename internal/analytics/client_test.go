package analytics_test

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/nostreka/wepwawet/internal/analytics"
)

// Catches: the Umami adapter dropping authentication, UUID assignment, or the
// documented POST update shape and thereby creating duplicates instead of
// reconciling the retained website.
func TestClientCreatesUpdatesAndDeletesAssignedWebsite(t *testing.T) {
	const websiteID = "d5ad95ad-5142-4470-97ff-4f31b1503d22"
	domain := ""
	created := false
	shared := false
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/api/auth/login":
			var login map[string]string
			if r.Method != http.MethodPost || json.NewDecoder(r.Body).Decode(&login) != nil ||
				login["username"] != "operator" || login["password"] != "secret" {
				t.Fatalf("login request = %s %+v", r.Method, login)
			}
			json.NewEncoder(w).Encode(map[string]any{"token": "session", "user": map[string]string{"id": "operator-id"}})
		case r.Header.Get("Authorization") != "Bearer session":
			t.Fatalf("missing bearer on %s %s", r.Method, r.URL.Path)
		case r.URL.Path == "/api/teams":
			json.NewEncoder(w).Encode(map[string]any{"data": []any{map[string]any{
				"id": "team-id", "name": "Wepwawet", "members": []any{
					map[string]string{"userId": "operator-id", "role": "team-owner"},
					map[string]string{"userId": "admin-id", "role": "team-manager"},
				},
			}}, "count": 1})
		case r.URL.Path == "/api/admin/users":
			json.NewEncoder(w).Encode(map[string]any{"data": []any{
				map[string]string{"id": "operator-id", "role": "admin"},
				map[string]string{"id": "admin-id", "role": "admin"},
			}, "count": 2})
		case r.URL.Path == "/api/websites/"+websiteID && r.Method == http.MethodGet:
			if !created {
				http.NotFound(w, r)
				return
			}
			json.NewEncoder(w).Encode(map[string]string{
				"id": websiteID, "name": "memory/production/api.web", "domain": domain, "teamId": "team-id",
			})
		case r.URL.Path == "/api/websites" && r.Method == http.MethodPost:
			var body map[string]string
			if json.NewDecoder(r.Body).Decode(&body) != nil || body["id"] != websiteID {
				t.Fatalf("create body = %+v", body)
			}
			created, domain = true, body["domain"]
			shared = body["teamId"] == "team-id"
			json.NewEncoder(w).Encode(body)
		case r.URL.Path == "/api/websites/"+websiteID && r.Method == http.MethodPost:
			var body map[string]string
			if json.NewDecoder(r.Body).Decode(&body) != nil {
				t.Fatal("malformed update body")
			}
			domain = body["domain"]
			json.NewEncoder(w).Encode(body)
		case r.URL.Path == "/api/websites/"+websiteID && r.Method == http.MethodDelete:
			created = false
			json.NewEncoder(w).Encode(map[string]bool{"ok": true})
		default:
			http.Error(w, "unexpected", http.StatusBadRequest)
		}
	}))
	defer server.Close()

	client := analytics.NewClient(server.URL, "operator", "secret", server.Client())
	// Adoption reads the provider first: an absent identity must be reported as
	// absent rather than silently adopted.
	if _, err := client.Lookup(t.Context(), websiteID); !errors.Is(err, analytics.ErrWebsiteAbsent) {
		t.Fatalf("lookup of an absent website = %v", err)
	}
	if err := client.Ensure(t.Context(), websiteID, "memory/production/api.web", "memory.example.com"); err != nil {
		t.Fatal(err)
	}
	if !created || domain != "memory.example.com" || !shared {
		t.Fatalf("created=%t domain=%q shared=%t", created, domain, shared)
	}
	existing, err := client.Lookup(t.Context(), websiteID)
	if err != nil || existing.ID != websiteID || existing.Domain != "memory.example.com" {
		t.Fatalf("lookup = %+v, err=%v", existing, err)
	}
	if err := client.Ensure(t.Context(), websiteID, "memory/production/api.web", "memory.example.net"); err != nil {
		t.Fatal(err)
	}
	if domain != "memory.example.net" {
		t.Fatalf("updated domain = %q", domain)
	}
	if err := client.Delete(t.Context(), websiteID); err != nil {
		t.Fatal(err)
	}
	if created {
		t.Fatal("website survived delete")
	}
}

// Catches: existing provider websites staying invisible after team setup, or
// repaired membership retaining access after an administrator is demoted.
func TestClientSharesExistingWebsitesAndReconcilesAdminMembership(t *testing.T) {
	const websiteID = "ba4eb5a7-916c-41b8-9bc5-9d474c6bc7a3"
	website := map[string]string{"id": websiteID, "name": "Portfolio", "domain": "lee.example", "userId": "operator-id"}
	teamCreated, transfers, writes := false, 0, 0
	adminRole := "admin"
	members := map[string]string{"operator-id": "team-owner"}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		write := func(value any) { t.Helper(); json.NewEncoder(w).Encode(value) }
		if r.Method != http.MethodGet && r.URL.Path != "/api/auth/login" {
			writes++
		}
		switch {
		case r.URL.Path == "/api/auth/login":
			write(map[string]any{"token": "session", "user": map[string]string{"id": "operator-id"}})
		case r.Header.Get("Authorization") != "Bearer session":
			t.Error("missing bearer")
			http.Error(w, "unauthorized", http.StatusUnauthorized)
		case r.URL.Path == "/api/admin/users":
			write(map[string]any{"data": []any{
				map[string]string{"id": "operator-id", "role": "admin"},
				map[string]string{"id": "admin-id", "role": adminRole},
				map[string]string{"id": "other-id", "role": "user"},
			}, "count": 3})
		case r.URL.Path == "/api/teams" && r.Method == http.MethodPost:
			teamCreated = true
			// Umami 3.2 returns a transaction array, not one team object.
			write([]any{map[string]string{"id": "team-id", "name": "Wepwawet"}, map[string]string{"userId": "operator-id", "role": "team-owner"}})
		case r.URL.Path == "/api/teams":
			data := []any{}
			if teamCreated {
				var teamMembers []any
				for userID, role := range members {
					teamMembers = append(teamMembers, map[string]string{"userId": userID, "role": role})
				}
				data = append(data, map[string]any{"id": "team-id", "name": "Wepwawet", "members": teamMembers})
			}
			write(map[string]any{"data": data, "count": len(data)})
		case r.URL.Path == "/api/teams/team-id/users" && r.Method == http.MethodPost:
			var body map[string]string
			json.NewDecoder(r.Body).Decode(&body)
			members[body["userId"]] = body["role"]
			write(map[string]bool{"ok": true})
		case strings.HasPrefix(r.URL.Path, "/api/teams/team-id/users/") && r.Method == http.MethodDelete:
			delete(members, strings.TrimPrefix(r.URL.Path, "/api/teams/team-id/users/"))
			write(map[string]bool{"ok": true})
		case r.URL.Path == "/api/websites/"+websiteID && r.Method == http.MethodGet:
			write(nil)
		case r.URL.Path == "/api/admin/websites":
			write(map[string]any{"data": []any{website}, "count": 1})
		case r.URL.Path == "/api/websites/"+websiteID+"/transfer" && r.Method == http.MethodPost:
			var body map[string]string
			json.NewDecoder(r.Body).Decode(&body)
			website["teamId"], website["userId"] = body["teamId"], ""
			transfers++
			write(website)
		default:
			t.Errorf("unexpected request: %s %s", r.Method, r.URL.Path)
			http.Error(w, "unexpected", http.StatusBadRequest)
		}
	}))
	defer server.Close()
	// A fresh client represents each periodic reconciliation, including restart.
	reconcile := func() {
		t.Helper()
		client := analytics.NewClient(server.URL, "operator", "secret", server.Client())
		if err := client.Ensure(t.Context(), websiteID, "Portfolio", "lee.example"); err != nil {
			t.Fatal(err)
		}
	}
	reconcile()
	if !teamCreated || website["teamId"] != "team-id" || transfers != 1 || members["admin-id"] != "team-manager" || len(members) != 2 {
		t.Fatalf("team=%t website=%v transfers=%d members=%v", teamCreated, website, transfers, members)
	}
	before := writes
	reconcile()
	if writes != before {
		t.Fatal("exact team and website were mutated again")
	}
	delete(members, "admin-id")
	reconcile()
	if members["admin-id"] != "team-manager" {
		t.Fatal("administrator membership was not repaired")
	}
	adminRole = "user"
	reconcile()
	if _, present := members["admin-id"]; present {
		t.Fatal("demoted administrator retained team access")
	}
	// Adoption must not seize a website belonging to a different account.
	website["userId"], website["teamId"] = "admin-id", ""
	reconcile()
	if transfers != 1 || website["userId"] != "admin-id" {
		t.Fatal("adopted website ownership changed")
	}
}

// Catches: Umami 3.2 returning HTTP 200 with JSON null for a website that is
// present in the authenticated user's list, which otherwise breaks adoption
// and makes purging an absent retained identity fail at the provider boundary.
func TestClientFallsBackToWebsiteListWhenSingleLookupReturnsNull(t *testing.T) {
	const websiteID = "ba4eb5a7-916c-41b8-9bc5-9d474c6bc7a3"
	created := true
	deleted := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/api/auth/login":
			json.NewEncoder(w).Encode(map[string]string{"token": "session"})
		case r.Header.Get("Authorization") != "Bearer session":
			t.Fatalf("missing bearer on %s %s", r.Method, r.URL.Path)
		case r.URL.Path == "/api/websites/"+websiteID && r.Method == http.MethodGet:
			w.Header().Set("Content-Type", "application/json")
			w.Write([]byte("null"))
		case r.URL.Path == "/api/admin/websites" && r.Method == http.MethodGet:
			data := []map[string]string{}
			if created {
				data = append(data, map[string]string{
					"id": websiteID, "name": "Lee Doe", "domain": "lee.example",
				})
			}
			json.NewEncoder(w).Encode(map[string]any{
				"data": data, "count": len(data), "page": 1, "pageSize": 100,
			})
		case r.URL.Path == "/api/websites/"+websiteID && r.Method == http.MethodDelete:
			created = false
			deleted++
			json.NewEncoder(w).Encode(map[string]bool{"ok": true})
		default:
			http.Error(w, "unexpected", http.StatusBadRequest)
		}
	}))
	defer server.Close()

	client := analytics.NewClient(server.URL, "operator", "secret", server.Client())
	website, err := client.Lookup(t.Context(), websiteID)
	if err != nil || website.ID != websiteID || website.Domain != "lee.example" {
		t.Fatalf("lookup = %+v, err=%v", website, err)
	}
	if err := client.Delete(t.Context(), websiteID); err != nil {
		t.Fatal(err)
	}
	if err := client.Delete(t.Context(), websiteID); err != nil {
		t.Fatal(err)
	}
	if deleted != 1 {
		t.Fatalf("provider deletes = %d", deleted)
	}
}
