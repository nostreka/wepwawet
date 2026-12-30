package iam

import (
	"encoding/json"
	"net/http"
	"slices"
	"testing"
)

type humanTransport func(string, string, http.Header, []byte) (int, []byte, error)

func (f humanTransport) Do(m, p string, h http.Header, b []byte) (int, []byte, error) {
	return f(m, p, h, b)
}
func humanJSON() []byte {
	return []byte(`{"user":{"userId":"fixed-id","username":"anna","state":"USER_STATE_ACTIVE","details":{"resourceOwner":"org"},"human":{"profile":{"givenName":"Anna","familyName":"Bak"},"email":{"email":"anna@example.com"}}}}`)
}

// Catches: retrying create after a lost response makes another account or sends
// a verification email before the operator's explicit invitation step.
func TestEnsureHumanRetainsIdentityAndSuppressesMail(t *testing.T) {
	created := false
	creates := 0
	c := Client{OrgID: "org", API: humanTransport(func(m, p string, h http.Header, b []byte) (int, []byte, error) {
		switch {
		case m == "GET" && p == "/v2/users/fixed-id":
			if !created {
				return 404, nil, nil
			}
			return 200, humanJSON(), nil
		case m == "POST" && p == "/v2/users":
			return 200, []byte(`{"result":[]}`), nil
		case m == "POST" && p == "/v2/users/new":
			creates++
			var req struct {
				UserID string `json:"userId"`
				Human  struct {
					Email map[string]json.RawMessage `json:"email"`
				} `json:"human"`
			}
			if err := json.Unmarshal(b, &req); err != nil {
				t.Fatal(err)
			}
			if req.UserID != "fixed-id" || string(req.Human.Email["returnCode"]) != "{}" || req.Human.Email["sendCode"] != nil {
				t.Fatalf("unsafe create payload: %s", b)
			}
			created = true
			return 200, []byte(`{"userId":"fixed-id","emailCode":"must-not-escape"}`), nil
		default:
			t.Fatalf("unexpected %s %s", m, p)
			return 500, nil, nil
		}
	})}
	want := Human{UserID: "fixed-id", Username: "anna", Email: "anna@example.com", GivenName: "Anna", FamilyName: "Bak"}
	for range 2 {
		got, err := c.EnsureHuman(want)
		if err != nil || got.UserID != want.UserID {
			t.Fatalf("ensure=%+v %v", got, err)
		}
	}
	if creates != 1 {
		t.Fatalf("created %d accounts", creates)
	}
	want.Email = "different@example.com"
	if _, err := c.EnsureHuman(want); err == nil {
		t.Fatal("mismatched identity accepted")
	}
}

// Catches: disabling Tet deletes unrelated role grants in the same IAM project.
func TestSetHumanRolePreservesOtherRoles(t *testing.T) {
	roles := []string{"unrelated", "tetra"}
	c := Client{OrgID: "org", API: humanTransport(func(m, p string, h http.Header, b []byte) (int, []byte, error) {
		switch {
		case m == "GET" && p == "/v2/users/fixed-id":
			return 200, humanJSON(), nil
		case m == "POST" && p == "/management/v1/users/grants/_search":
			return 200, mustJSON(map[string]any{"result": []userGrant{{ID: "grant", UserID: "fixed-id", ProjectID: "project", RoleKeys: roles}}}), nil
		case m == "PUT" && p == "/management/v1/users/fixed-id/grants/grant":
			var req struct {
				Roles []string `json:"roleKeys"`
			}
			if err := json.Unmarshal(b, &req); err != nil {
				t.Fatal(err)
			}
			roles = req.Roles
			return 200, []byte(`{}`), nil
		default:
			t.Fatalf("unexpected %s %s", m, p)
			return 500, nil, nil
		}
	})}
	for range 2 {
		got, err := c.SetHumanRole("fixed-id", "project", "tetra", false)
		if err != nil || !slices.Equal(got, []string{"unrelated"}) {
			t.Fatalf("roles=%v %v", got, err)
		}
	}
	got, err := c.SetHumanRole("fixed-id", "project", "tetra", true)
	if err != nil || !slices.Equal(got, []string{"tetra", "unrelated"}) {
		t.Fatalf("roles=%v %v", got, err)
	}
}

// Catches: invitation mail links to ZITADEL's v1 login when the request omits
// the Login V2 urlTemplate.
func TestInviteHumanLinksToLoginV2(t *testing.T) {
	var sent map[string]map[string]string
	c := Client{OrgID: "org", API: humanTransport(func(m, p string, h http.Header, b []byte) (int, []byte, error) {
		switch {
		case m == "GET" && p == "/v2/users/fixed-id":
			return 200, humanJSON(), nil
		case m == "POST" && p == "/v2/users/fixed-id/invite_code":
			if err := json.Unmarshal(b, &sent); err != nil {
				t.Fatal(err)
			}
			return 200, []byte(`{}`), nil
		default:
			t.Fatalf("unexpected %s %s", m, p)
			return 500, nil, nil
		}
	})}
	if err := c.InviteHuman("fixed-id", "https://id.example/"); err != nil {
		t.Fatal(err)
	}
	want := "https://id.example/ui/v2/login/verify?code={{.Code}}&userId={{.UserID}}&organization={{.OrgID}}&invite=true"
	if got := sent["sendCode"]["urlTemplate"]; got != want {
		t.Fatalf("urlTemplate=%q", got)
	}
}
