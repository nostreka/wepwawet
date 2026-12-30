package forge

import (
	"context"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

// ActionsRun is what GitHub vouches for about the job that asks Wepwawet for
// something. The job cannot choose any of it.
type ActionsRun struct {
	RepositoryID int64
	Commit       string
	Ref          string
	Event        string
	// Workflow is the file below .github/workflows, when it is on Ref in the
	// same repository.
	Workflow string
}

// Actions verifies the identity tokens GitHub signs for Actions jobs. They
// live for minutes and are made for one audience, so no repository stores a
// credential for Wepwawet.
type Actions struct {
	Issuer   string
	Audience string
	HTTP     *http.Client

	mu   sync.Mutex
	keys map[string]*rsa.PublicKey
	read time.Time
}

// NewActions accepts tokens a job requested for audience.
func NewActions(audience string) *Actions {
	return &Actions{
		Issuer:   "https://token.actions.githubusercontent.com",
		Audience: audience,
		HTTP:     &http.Client{Timeout: 10 * time.Second},
	}
}

// Verify checks a token's signature, issuer, audience and lifetime.
func (a *Actions) Verify(ctx context.Context, raw string) (ActionsRun, error) {
	var claims struct {
		jwt.RegisteredClaims
		RepositoryID string `json:"repository_id"`
		Repository   string `json:"repository"`
		SHA          string `json:"sha"`
		Ref          string `json:"ref"`
		EventName    string `json:"event_name"`
		WorkflowRef  string `json:"workflow_ref"`
	}
	if _, err := jwt.ParseWithClaims(raw, &claims, func(token *jwt.Token) (any, error) {
		id, _ := token.Header["kid"].(string)
		return a.key(ctx, id)
	}, jwt.WithValidMethods([]string{"RS256"}), jwt.WithIssuer(a.Issuer), jwt.WithAudience(a.Audience),
		jwt.WithExpirationRequired(), jwt.WithLeeway(30*time.Second)); err != nil {
		return ActionsRun{}, err
	}
	id, err := strconv.ParseInt(claims.RepositoryID, 10, 64)
	if err != nil || id <= 0 {
		return ActionsRun{}, errors.New("forge: the identity token names no repository")
	}
	run := ActionsRun{RepositoryID: id, Commit: claims.SHA, Ref: claims.Ref, Event: claims.EventName}
	if file, found := strings.CutPrefix(claims.WorkflowRef, claims.Repository+"/.github/workflows/"); found {
		run.Workflow, _ = strings.CutSuffix(file, "@"+claims.Ref)
		if run.Workflow == file {
			run.Workflow = ""
		}
	}
	return run, nil
}

// key returns one signing key. GitHub rotates them, so an unknown ID reads the
// list again, at most once a minute.
func (a *Actions) key(ctx context.Context, id string) (*rsa.PublicKey, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if key, found := a.keys[id]; found {
		return key, nil
	}
	if time.Since(a.read) < time.Minute {
		return nil, fmt.Errorf("forge: unknown GitHub signing key %q", id)
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, a.Issuer+"/.well-known/jwks", nil)
	if err != nil {
		return nil, err
	}
	response, err := a.HTTP.Do(request)
	if err != nil {
		return nil, err
	}
	defer response.Body.Close()
	var set struct {
		Keys []struct {
			ID       string `json:"kid"`
			Type     string `json:"kty"`
			Modulus  string `json:"n"`
			Exponent string `json:"e"`
		} `json:"keys"`
	}
	if response.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("forge: GitHub signing keys returned HTTP %d", response.StatusCode)
	}
	if err := json.NewDecoder(response.Body).Decode(&set); err != nil {
		return nil, fmt.Errorf("read the GitHub signing keys: %w", err)
	}
	keys := make(map[string]*rsa.PublicKey, len(set.Keys))
	for _, key := range set.Keys {
		modulus, modulusErr := base64.RawURLEncoding.DecodeString(key.Modulus)
		exponent, exponentErr := base64.RawURLEncoding.DecodeString(key.Exponent)
		if key.Type != "RSA" || modulusErr != nil || exponentErr != nil || len(exponent) > 4 {
			continue
		}
		keys[key.ID] = &rsa.PublicKey{N: new(big.Int).SetBytes(modulus), E: int(new(big.Int).SetBytes(exponent).Int64())}
	}
	a.keys, a.read = keys, time.Now()
	if key, found := keys[id]; found {
		return key, nil
	}
	return nil, fmt.Errorf("forge: unknown GitHub signing key %q", id)
}
