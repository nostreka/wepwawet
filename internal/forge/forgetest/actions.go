// Package forgetest stands in for the parts of a forge that tests of other
// packages need.
package forgetest

import (
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"

	"github.com/nostreka/wepwawet/internal/forge"
)

// Commit is the commit Claims are for.
const Commit = "0123456789abcdef0123456789abcdef01234567"

// Actions signs identity tokens the way GitHub does and verifies them.
type Actions struct {
	*forge.Actions
	t   *testing.T
	key *rsa.PrivateKey
}

// NewActions serves its own signing key for the duration of the test.
func NewActions(t *testing.T, audience string) *Actions {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	encode := base64.RawURLEncoding.EncodeToString
	issuer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		json.NewEncoder(w).Encode(map[string]any{"keys": []map[string]string{{
			"kid": "test", "kty": "RSA", "n": encode(key.N.Bytes()),
			"e": encode(big.NewInt(int64(key.E)).Bytes()),
		}}})
	}))
	t.Cleanup(issuer.Close)
	actions := forge.NewActions(audience)
	actions.Issuer = issuer.URL
	return &Actions{Actions: actions, t: t, key: key}
}

// Claims describe a push to main of repository that runs workflow.
func Claims(repositoryID int64, repository, workflow string) jwt.MapClaims {
	return jwt.MapClaims{
		"repository_id": fmt.Sprint(repositoryID), "repository": repository, "sha": Commit,
		"ref": "refs/heads/main", "event_name": "push",
		"workflow_ref": repository + "/.github/workflows/" + workflow + "@refs/heads/main",
	}
}

// Sign returns a token for claims. Issuer, audience and expiry default to
// valid ones; a nil claim is left out.
func (a *Actions) Sign(claims jwt.MapClaims) string {
	a.t.Helper()
	full := jwt.MapClaims{"iss": a.Issuer, "aud": a.Audience, "exp": time.Now().Add(5 * time.Minute).Unix()}
	for name, value := range claims {
		full[name] = value
		if value == nil {
			delete(full, name)
		}
	}
	token := jwt.NewWithClaims(jwt.SigningMethodRS256, full)
	token.Header["kid"] = "test"
	signed, err := token.SignedString(a.key)
	if err != nil {
		a.t.Fatal(err)
	}
	return signed
}
