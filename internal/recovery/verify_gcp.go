package recovery

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/nostreka/wepwawet/internal/target"
)

// Google's endpoints. A credential's own token_uri is never followed, so a
// tampered credential cannot send its assertion elsewhere. Tests replace them.
var (
	googleTokenURL = "https://oauth2.googleapis.com/token"
	googleKeysURL  = "https://www.googleapis.com/service_accounts/v1/metadata/x509/"
	cloudKMSURL    = "https://cloudkms.googleapis.com/v1/"
	googleIAMURL   = "https://iam.googleapis.com/v1/"
)

var cryptoKeyRE = regexp.MustCompile(`^projects/[^/]+/locations/[^/]+/keyRings/[^/]+/cryptoKeys/[^/]+$`)

// The boundaries the two credentials are proved against, as effective
// permissions Google evaluates for the credential itself on the exact
// resources. Reading an IAM policy would only show what someone intended;
// testIamPermissions answers what this key can do, without changing anything.
var (
	// The runtime credential only encrypts and decrypts: it must not manage
	// the key.
	runtimeKeyForbidden = []string{"cloudkms.cryptoKeys.setIamPolicy", "cloudkms.cryptoKeyVersions.update"}
	// The break-glass credential repairs IAM on the key and re-enables its
	// version, and enables the runtime account and replaces its keys...
	breakGlassKeyRequired     = []string{"cloudkms.cryptoKeys.get", "cloudkms.cryptoKeys.getIamPolicy", "cloudkms.cryptoKeys.setIamPolicy", "cloudkms.cryptoKeyVersions.update"}
	breakGlassRuntimeRequired = []string{"iam.serviceAccounts.get", "iam.serviceAccounts.enable", "iam.serviceAccountKeys.create", "iam.serviceAccountKeys.delete"}
	// ...and nothing beyond them: no key ring (so nothing inherited from the
	// project) and no other account's keys, its own included.
	breakGlassKeyRingForbidden = []string{"cloudkms.keyRings.setIamPolicy", "cloudkms.cryptoKeys.create"}
	breakGlassOwnForbidden     = []string{"iam.serviceAccountKeys.create"}
)

type gcpCredential struct {
	Email string
	KeyID string
	Key   *rsa.PrivateKey
}

func parseGCPCredential(files map[string][]byte) (gcpCredential, error) {
	var key serviceAccountKey
	if err := json.Unmarshal(files["credential.json"], &key); err != nil {
		return gcpCredential{}, err
	}
	block, _ := pem.Decode([]byte(key.PrivateKey))
	if block == nil {
		return gcpCredential{}, errors.New("credential.json private_key is not PEM")
	}
	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return gcpCredential{}, err
	}
	rsaKey, ok := parsed.(*rsa.PrivateKey)
	if !ok {
		return gcpCredential{}, errors.New("credential.json private_key is not RSA")
	}
	return gcpCredential{Email: key.ClientEmail, KeyID: key.PrivateKeyID, Key: rsaKey}, nil
}

// accessToken exchanges a signed assertion for an access token. Success
// proves Google still holds this exact key for an enabled account.
func (c gcpCredential) accessToken(ctx context.Context) (string, error) {
	segment := func(value any) string {
		encoded, _ := json.Marshal(value)
		return base64.RawURLEncoding.EncodeToString(encoded)
	}
	now := time.Now()
	signed := segment(map[string]string{"alg": "RS256", "typ": "JWT", "kid": c.KeyID}) + "." + segment(map[string]any{
		"iss": c.Email, "aud": googleTokenURL, "scope": "https://www.googleapis.com/auth/cloud-platform",
		"iat": now.Unix(), "exp": now.Add(10 * time.Minute).Unix(),
	})
	digest := sha256.Sum256([]byte(signed))
	signature, err := rsa.SignPKCS1v15(rand.Reader, c.Key, crypto.SHA256, digest[:])
	if err != nil {
		return "", err
	}
	form := url.Values{
		"grant_type": {"urn:ietf:params:oauth:grant-type:jwt-bearer"},
		"assertion":  {signed + "." + base64.RawURLEncoding.EncodeToString(signature)},
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, googleTokenURL, strings.NewReader(form.Encode()))
	if err != nil {
		return "", err
	}
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	response, err := httpClient.Do(request)
	if err != nil {
		return "", err
	}
	defer response.Body.Close()
	var answer struct {
		AccessToken string `json:"access_token"`
		Error       string `json:"error"`
		Description string `json:"error_description"`
	}
	_ = json.NewDecoder(io.LimitReader(response.Body, 1<<20)).Decode(&answer)
	if response.StatusCode != http.StatusOK || answer.AccessToken == "" {
		return "", fmt.Errorf("Google refused key %s of %s (HTTP %d %s: %s)", c.KeyID, c.Email, response.StatusCode, answer.Error, bounded(answer.Description))
	}
	return answer.AccessToken, nil
}

// googleCall posts one JSON request to a Google API as the credential;
// googleGet reads one resource.
func googleCall(ctx context.Context, token, endpoint string, body, out any) error {
	encoded, err := json.Marshal(body)
	if err != nil {
		return err
	}
	return googleRequest(ctx, http.MethodPost, token, endpoint, bytes.NewReader(encoded), out)
}

func googleGet(ctx context.Context, token, endpoint string, out any) error {
	return googleRequest(ctx, http.MethodGet, token, endpoint, nil, out)
}

func googleRequest(ctx context.Context, method, token, endpoint string, body io.Reader, out any) error {
	request, err := http.NewRequestWithContext(ctx, method, endpoint, body)
	if err != nil {
		return err
	}
	request.Header.Set("Authorization", "Bearer "+token)
	if body != nil {
		request.Header.Set("Content-Type", "application/json")
	}
	response, err := httpClient.Do(request)
	if err != nil {
		return err
	}
	defer response.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(response.Body, 1<<20))
	if err != nil {
		return err
	}
	if response.StatusCode != http.StatusOK {
		var failure struct {
			Error struct {
				Status  string `json:"status"`
				Message string `json:"message"`
			} `json:"error"`
		}
		_ = json.Unmarshal(raw, &failure)
		return fmt.Errorf("HTTP %d %s: %s", response.StatusCode, failure.Error.Status, bounded(failure.Error.Message))
	}
	return json.Unmarshal(raw, out)
}

// grantedPermissions returns which of the permissions the credential holds
// on one resource.
func grantedPermissions(ctx context.Context, token, resource string, permissions []string) ([]string, error) {
	var answer struct {
		Permissions []string `json:"permissions"`
	}
	if err := googleCall(ctx, token, resource+":testIamPermissions", map[string]any{"permissions": permissions}, &answer); err != nil {
		return nil, fmt.Errorf("testing permissions on %s: %w", strings.TrimPrefix(strings.TrimPrefix(resource, cloudKMSURL), googleIAMURL), err)
	}
	return answer.Permissions, nil
}

func missing(required, granted []string) []string {
	var absent []string
	for _, permission := range required {
		if !slices.Contains(granted, permission) {
			absent = append(absent, permission)
		}
	}
	return absent
}

// sheetCryptoKey is the KMS key the sheet prints, which both credentials are
// proved against.
func (w *Workspace) sheetCryptoKey() (string, error) {
	inputs, err := w.sheetInputs()
	if err != nil {
		return "", fmt.Errorf("the GCP credentials are proved against the sheet's KMS key: %w", err)
	}
	if !cryptoKeyRE.MatchString(inputs.GCPKMS.CryptoKey) {
		return "", errors.New("the sheet names no KMS CryptoKey (projects/<p>/locations/<l>/keyRings/<r>/cryptoKeys/<k>)")
	}
	return inputs.GCPKMS.CryptoKey, nil
}

// verifyRuntimeCredential proves the runtime credential does exactly what
// OpenBao's GCP seal does with it: it reads the exact key, as the seal does
// when it configures, a fresh random value round-trips through that key,
// and the credential cannot manage it.
func verifyRuntimeCredential(ctx context.Context, w *Workspace, record preflightRecord, files map[string][]byte, metadata map[string]string) error {
	key, err := w.sheetCryptoKey()
	if err != nil {
		return err
	}
	credential, err := parseGCPCredential(files)
	if err != nil {
		return err
	}
	token, err := credential.accessToken(ctx)
	if err != nil {
		return err
	}
	var current struct {
		Primary struct {
			Name string `json:"name"`
		} `json:"primary"`
	}
	if err := googleGet(ctx, token, cloudKMSURL+key, &current); err != nil {
		return fmt.Errorf("the runtime credential cannot read %s, which OpenBao's seal does before using it: %w", key, err)
	}
	if current.Primary.Name == "" {
		return fmt.Errorf("%s has no primary version to seal with", key)
	}
	plaintext := make([]byte, 32)
	if _, err := rand.Read(plaintext); err != nil {
		return err
	}
	var encrypted struct {
		Ciphertext string `json:"ciphertext"`
	}
	if err := googleCall(ctx, token, cloudKMSURL+key+":encrypt",
		map[string]string{"plaintext": base64.StdEncoding.EncodeToString(plaintext)}, &encrypted); err != nil {
		return fmt.Errorf("the runtime credential cannot encrypt with %s: %w", key, err)
	}
	var decrypted struct {
		Plaintext string `json:"plaintext"`
	}
	if err := googleCall(ctx, token, cloudKMSURL+key+":decrypt",
		map[string]string{"ciphertext": encrypted.Ciphertext}, &decrypted); err != nil {
		return fmt.Errorf("the runtime credential cannot decrypt with %s: %w", key, err)
	}
	if roundTrip, err := base64.StdEncoding.DecodeString(decrypted.Plaintext); err != nil || !bytes.Equal(roundTrip, plaintext) {
		return fmt.Errorf("a value encrypted with %s did not decrypt to itself", key)
	}
	granted, err := grantedPermissions(ctx, token, cloudKMSURL+key, runtimeKeyForbidden)
	if err != nil {
		return err
	}
	if len(granted) > 0 {
		return fmt.Errorf("the runtime credential can also %s on %s; it must only encrypt and decrypt", strings.Join(granted, ", "), key)
	}
	metadata["crypto_key"] = key
	return nil
}

// verifyBreakGlassCredential proves the break-glass credential holds exactly
// its repair authority: every repair permission on the exact key and runtime
// account, and nothing on the key ring or on another account.
func verifyBreakGlassCredential(ctx context.Context, w *Workspace, record preflightRecord, files map[string][]byte, metadata map[string]string) error {
	key, err := w.sheetCryptoKey()
	if err != nil {
		return err
	}
	runtime, err := w.runtimeAccount()
	if err != nil {
		return err
	}
	credential, err := parseGCPCredential(files)
	if err != nil {
		return err
	}
	token, err := credential.accessToken(ctx)
	if err != nil {
		return err
	}
	ring := key[:strings.LastIndex(key, "/cryptoKeys/")]
	for _, check := range []struct {
		resource, label string
		permissions     []string
		required        bool
	}{
		{cloudKMSURL + key, key, breakGlassKeyRequired, true},
		{googleIAMURL + "projects/-/serviceAccounts/" + runtime, runtime, breakGlassRuntimeRequired, true},
		{cloudKMSURL + ring, ring, breakGlassKeyRingForbidden, false},
		{googleIAMURL + "projects/-/serviceAccounts/" + credential.Email, credential.Email, breakGlassOwnForbidden, false},
	} {
		granted, err := grantedPermissions(ctx, token, check.resource, check.permissions)
		if err != nil {
			return err
		}
		if absent := missing(check.permissions, granted); check.required && len(absent) > 0 {
			return fmt.Errorf("the break-glass credential lacks %s on %s", strings.Join(absent, ", "), check.label)
		}
		if !check.required && len(granted) > 0 {
			return fmt.Errorf("the break-glass credential reaches beyond its repair authority: %s on %s", strings.Join(granted, ", "), check.label)
		}
	}
	metadata["crypto_key"] = key
	metadata["runtime_account"] = runtime
	return nil
}

// runtimeAccount is the account the break-glass credential repairs: the one
// sealed in this ceremony, or else the one the current sealed set carries.
func (w *Workspace) runtimeAccount() (string, error) {
	if body, err := os.ReadFile(w.path(dirEnvelopes, runtimeEnvelope+".json")); err == nil {
		var item target.RootOfTrustItem
		if err := json.Unmarshal(body, &item); err == nil && item.Metadata["client_email"] != "" {
			return item.Metadata["client_email"], nil
		}
	}
	if base, err := w.readBaseSet(); err == nil {
		if item, ok := base.item(runtimeEnvelope); ok && item.Metadata["client_email"] != "" {
			return item.Metadata["client_email"], nil
		}
	}
	return "", errors.New("the break-glass credential is proved against the runtime account it repairs: seal gcp-kms-runtime first or import the current sealed set")
}

// preflightCarriedCredential checks, from Google's public key metadata and
// without any credential, that a GCP envelope this ceremony carries
// unchanged still holds a live key: its account exists and still publishes
// that exact key. A deleted carried credential must be replaced, not
// carried onto a new sheet.
func preflightCarriedCredential(ctx context.Context, base baseSet, envelope string) (string, error) {
	item, ok := base.item(envelope)
	if !ok || item.Metadata["synthetic"] == "true" {
		return "current=none", nil
	}
	account, keyID := item.Metadata["client_email"], item.Metadata["private_key_id"]
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, googleKeysURL+url.PathEscape(account), nil)
	if err != nil {
		return "", err
	}
	response, err := httpClient.Do(request)
	if err != nil {
		return "", err
	}
	defer response.Body.Close()
	if response.StatusCode == http.StatusNotFound {
		return "", fmt.Errorf("the account %s no longer exists", account)
	}
	var keys map[string]string
	if response.StatusCode != http.StatusOK || json.NewDecoder(io.LimitReader(response.Body, 1<<20)).Decode(&keys) != nil {
		return "", fmt.Errorf("Google's key metadata for %s is unavailable (HTTP %d)", account, response.StatusCode)
	}
	if _, ok := keys[keyID]; !ok {
		return "", fmt.Errorf("the carried credential's key %s of %s no longer exists; enter its replacement in this ceremony", keyID, account)
	}
	return "carried=true account=" + account + " key=" + keyID + " published=true", nil
}
