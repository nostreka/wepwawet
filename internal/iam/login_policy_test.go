package iam

import (
	"encoding/json"
	"net/http"
	"reflect"
	"testing"
)

type policyAPI struct {
	policy       map[string]any
	writes       []map[string]any
	restrictions map[string]any
	restricted   []string
}

func (p *policyAPI) Do(method, path string, _ http.Header, body []byte) (int, []byte, error) {
	if path == restrictionsPath {
		if method == http.MethodPut {
			p.restricted = append(p.restricted, string(body))
			if err := json.Unmarshal(body, &p.restrictions); err != nil {
				return http.StatusBadRequest, nil, nil
			}
		}
		resp, _ := json.Marshal(p.restrictions)
		return http.StatusOK, resp, nil
	}
	if path != loginPolicyPath {
		return http.StatusNotFound, nil, nil
	}
	if method == http.MethodPut {
		var written map[string]any
		if err := json.Unmarshal(body, &written); err != nil {
			return http.StatusBadRequest, nil, nil
		}
		p.writes = append(p.writes, written)
		p.policy = written
		return http.StatusOK, []byte(`{"details":{}}`), nil
	}
	resp, _ := json.Marshal(map[string]any{"policy": p.policy})
	return http.StatusOK, resp, nil
}

// Catches: a default-redirect reconcile resetting registration or any other
// login policy field it does not declare, or writing a policy that already
// matches.
func TestReconcileLoginPolicyChangesOnlyDeclaredFields(t *testing.T) {
	read := map[string]any{
		"allowUsernamePassword": true, "allowRegister": true, "allowExternalIdp": true,
		"hidePasswordReset": true, "passwordlessType": "PASSWORDLESS_TYPE_ALLOWED",
		"passwordCheckLifetime": "864000s", "secondFactors": []any{"SECOND_FACTOR_TYPE_OTP"},
		"isDefault": true, "details": map[string]any{"sequence": "7"},
	}
	api := &policyAPI{policy: read}
	client := Client{API: api, Token: "jwt"}

	if err := client.ReconcileLoginPolicy(map[string]any{"defaultRedirectUri": "https://id.example.com/account"}); err != nil {
		t.Fatal(err)
	}
	want := map[string]any{}
	for key, value := range read {
		want[key] = value
	}
	delete(want, "details")
	want["defaultRedirectUri"] = "https://id.example.com/account"
	if len(api.writes) != 1 || !reflect.DeepEqual(api.writes[0], want) {
		t.Fatalf("writes = %v, want one write of %v", api.writes, want)
	}

	if err := client.ReconcileLoginPolicy(map[string]any{"defaultRedirectUri": "https://id.example.com/account"}); err != nil {
		t.Fatal(err)
	}
	if len(api.writes) != 1 {
		t.Fatalf("a matching policy was written again: %d writes", len(api.writes))
	}
}

// Catches: closing registration leaving one of its two public forms open,
// resetting the allowed languages or a neighbouring policy field, or failing
// because the API omits a false field from its answer.
func TestClosingPublicRegistrationClosesBothForms(t *testing.T) {
	api := &policyAPI{
		policy:       map[string]any{"allowUsernamePassword": true, "allowRegister": true},
		restrictions: map[string]any{"allowedLanguages": []any{"pl", "en"}},
	}
	client := Client{API: api, Token: "jwt"}
	for range 2 {
		if err := client.ReconcilePublicOrgRegistration(false); err != nil {
			t.Fatal(err)
		}
		if err := client.ReconcileLoginPolicy(map[string]any{"allowRegister": false}); err != nil {
			t.Fatal(err)
		}
	}
	if want := []string{`{"disallowPublicOrgRegistration":true}`}; !reflect.DeepEqual(api.restricted, want) {
		t.Fatalf("restriction writes = %v, want %v", api.restricted, want)
	}
	if want := []map[string]any{{"allowUsernamePassword": true}}; !reflect.DeepEqual(api.writes, want) {
		t.Fatalf("policy writes = %v, want %v", api.writes, want)
	}
}
