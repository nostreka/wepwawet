package recovery

import (
	"context"
	"crypto"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"
)

// fakeAuthority serves the OpenBao and Google endpoints the proofs use.
func fakeAuthority(t *testing.T, handler http.HandlerFunc) *httptest.Server {
	t.Helper()
	server := httptest.NewTLSServer(handler)
	t.Cleanup(server.Close)
	client, tokenURL, kmsURL, iamURL := httpClient, googleTokenURL, cloudKMSURL, googleIAMURL
	t.Cleanup(func() { httpClient, googleTokenURL, cloudKMSURL, googleIAMURL = client, tokenURL, kmsURL, iamURL })
	httpClient = server.Client()
	googleTokenURL, cloudKMSURL, googleIAMURL = server.URL+"/token", server.URL+"/kms/", server.URL+"/iam/"
	return server
}

// Catches: the recovery-share proof leaving a generated root token alive
// without blocking - when its revocation fails, or when OpenBao mints the
// token and then answers with an error, or the answer is lost, cut off or
// replaced by a gateway error - settling an outcome it cannot attribute
// (a refused share included), or cancelling a root generation it did not
// start, also when its own attempt vanished and another operator's took its
// place.
func TestRecoveryShareProofSettlesOnlyWhatItCanAttribute(t *testing.T) {
	var mu sync.Mutex
	nonce, started, cancelled, generation := "", false, 0, 0
	lose, failRevoke := "", false
	live := map[string]bool{}
	server := fakeAuthority(t, func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		var body map[string]string
		json.NewDecoder(r.Body).Decode(&body)
		caller := r.Header.Get("X-Vault-Token")
		reply := func(v any) { json.NewEncoder(w).Encode(v) }
		hangUp := func() {
			conn, _, _ := w.(http.Hijacker).Hijack()
			conn.Close()
		}
		switch r.Method + " " + r.URL.Path {
		case "GET /v1/sys/generate-root-token/attempt":
			reply(map[string]any{"data": map[string]any{"started": started, "nonce": nonce, "required": 1}})
		case "POST /v1/sys/generate-root-token/attempt":
			generation++
			started, nonce = true, fmt.Sprintf("nonce-%02d", generation)
			reply(map[string]any{"data": map[string]any{"started": true, "required": 1, "nonce": nonce, "otp": strings.Repeat("k", 17)}})
		case "DELETE /v1/sys/generate-root-token/attempt":
			started, nonce, cancelled = false, "", cancelled+1
			w.WriteHeader(http.StatusNoContent)
		case "POST /v1/sys/generate-root-token/update":
			mode := lose
			lose = ""
			if mode == "before" {
				hangUp()
				return
			}
			if mode == "stale" {
				// The proof's attempt vanished (an OpenBao restart) and
				// another operator started theirs.
				started, nonce = true, "foreign-attempt"
			}
			if body["nonce"] != nonce {
				w.WriteHeader(http.StatusInternalServerError)
				reply(map[string]any{"errors": []string{fmt.Sprintf("incorrect nonce supplied; nonce for this root generation operation is %q", nonce)}})
				return
			}
			if body["key"] != "the-share" {
				// OpenBao keeps the attempt open after a refused share.
				w.WriteHeader(http.StatusInternalServerError)
				reply(map[string]any{"errors": []string{"root generation aborted: recovery key verification failed"}})
				return
			}
			// Like OpenBao: the token is created, then the attempt is cleared.
			id := fmt.Sprintf("temporary-root-%02d", generation)
			live[id], started, nonce = true, false, ""
			switch mode {
			case "after":
				hangUp()
				return
			case "gateway":
				w.WriteHeader(http.StatusGatewayTimeout)
				w.Write([]byte("upstream timed out"))
				return
			case "error":
				// Like OpenBao when audit logging fails after the backend
				// minted the token: a generic internal error.
				w.WriteHeader(http.StatusInternalServerError)
				reply(map[string]any{"errors": []string{"internal error"}})
				return
			}
			encoded := []byte(id)
			for i := range encoded {
				encoded[i] ^= 'k'
			}
			reply(map[string]any{"data": map[string]any{"complete": true, "encoded_token": base64.RawStdEncoding.EncodeToString(encoded)}})
		case "GET /v1/auth/token/lookup-self":
			if !live[caller] {
				w.WriteHeader(http.StatusForbidden)
				return
			}
			reply(map[string]any{"data": map[string]any{"accessor": "accessor-" + caller, "policies": []string{"root"}}})
		case "POST /v1/auth/token/revoke-self":
			if failRevoke {
				failRevoke = false
				w.WriteHeader(http.StatusInternalServerError)
				return
			}
			delete(live, caller)
			w.WriteHeader(http.StatusNoContent)
		default:
			t.Errorf("unexpected request %s %s", r.Method, r.URL.Path)
			w.WriteHeader(http.StatusNotFound)
		}
	})
	ws := testWorkspace(t)
	if _, err := ws.ensureDir(dirVerify); err != nil {
		t.Fatal(err)
	}
	os.WriteFile(ws.path(dirVerify, fileOpenBaoToken), []byte("operator\n"), 0o600)
	record := preflightRecord{OpenBao: server.URL}
	prove := func(share string) error {
		return verifyRecoveryShare(context.Background(), ws, record, map[string][]byte{"share": []byte(share + "\n")}, map[string]string{})
	}
	set := func(change func()) {
		mu.Lock()
		defer mu.Unlock()
		change()
	}
	state := func() (int, int) {
		mu.Lock()
		defer mu.Unlock()
		return cancelled, len(live)
	}
	recordPath := ws.path(dirVerify, fileRootGeneration)
	recorded := func() bool {
		_, err := os.Stat(recordPath)
		return err == nil
	}

	set(func() { started, nonce = true, "foreign" })
	if err := prove("the-share"); err == nil || !strings.Contains(err.Error(), "another root generation") {
		t.Fatalf("a foreign attempt was not refused: %v", err)
	}
	if cancels, _ := state(); cancels != 0 {
		t.Fatal("the proof cancelled a root generation it did not start")
	}
	set(func() { started, nonce = false, "" })

	// Any answer without the generated token - OpenBao minting it and then
	// answering with an error, an answer lost, cut off or replaced by a
	// gateway's, or a refused share - cannot be attributed: the proof neither
	// revokes, cancels nor forgets anything, and every later step refuses -
	// even once no root token is live - until the operator removes the
	// record.
	for _, mode := range []string{"error", "after", "gateway", "before", "wrong-share", "stale"} {
		set(func() { lose = mode })
		share := "the-share"
		if mode == "wrong-share" {
			share = "a-wrong-share"
		}
		if err := prove(share); err == nil || !strings.Contains(err.Error(), "cannot be attributed") {
			t.Fatalf("an answer without the token (%s) was not left unresolved: %v", mode, err)
		}
		if cancels, _ := state(); cancels != 0 || !recorded() {
			t.Fatalf("an answer without the token (%s) was guessed at: %d cancellations, recorded %t", mode, cancels, recorded())
		}
		if mode == "stale" {
			mu.Lock()
			survived := started && nonce == "foreign-attempt"
			mu.Unlock()
			if !survived {
				t.Fatal("another operator's root generation did not survive the proof's stale answer")
			}
		}
		if _, err := ws.preflightFor("openbao-recovery-share"); err == nil || !strings.Contains(err.Error(), "unresolved") {
			t.Fatalf("a step proceeded on an unattributed outcome (%s): %v", mode, err)
		}
		set(func() { live, started, nonce = map[string]bool{}, false, "" }) // the operator settles it in OpenBao
		if err := ws.finishRootGeneration(); err == nil {
			t.Fatalf("an unattributed outcome (%s) settled itself from OpenBao's state", mode)
		}
		os.Remove(recordPath) // ...and removes the record by hand
	}

	// A failed revocation of an answered token is finished exactly later.
	set(func() { failRevoke = true })
	if err := prove("the-share"); err == nil || !strings.Contains(err.Error(), "retries revoking exactly it") {
		t.Fatalf("a failed revocation was not kept for an exact retry: %v", err)
	}
	if _, roots := state(); roots != 1 {
		t.Fatal("the generated root token disappeared without being revoked")
	}
	if err := ws.finishRootGeneration(); err != nil || recorded() {
		t.Fatalf("the exact retry did not settle the record: %v", err)
	}
	if err := prove("the-share"); err != nil {
		t.Fatalf("the right share was refused: %v", err)
	}
	if _, roots := state(); roots != 0 || recorded() {
		t.Fatalf("%d root tokens outlived the proofs", roots)
	}
}

// Catches: a GCP credential broader or narrower than its contract being
// accepted - a project-wide break-glass, one that cannot replace the runtime
// account's keys, a runtime credential that can also manage the key or
// cannot read it as OpenBao's seal does - and a break-glass proved against
// another runtime account than the candidate carries.
func TestGCPCredentialsAreProvedAgainstTheirExactBoundaries(t *testing.T) {
	const key = "projects/p/locations/l/keyRings/r/cryptoKeys/k"
	const ring = "projects/p/locations/l/keyRings/r"
	runtime, err := syntheticServiceAccount()
	if err != nil {
		t.Fatal(err)
	}
	breakGlass, err := syntheticServiceAccount()
	if err != nil {
		t.Fatal(err)
	}
	accounts := map[string]gcpCredential{}
	for _, files := range []map[string][]byte{runtime, breakGlass} {
		credential, err := parseGCPCredential(files)
		if err != nil {
			t.Fatal(err)
		}
		accounts[credential.Email] = credential
	}
	runtimeEmail, breakGlassEmail := emailOf(t, runtime), emailOf(t, breakGlass)
	// grants[account][resource] are the account's effective permissions.
	grants := map[string]map[string][]string{
		runtimeEmail: {"kms/" + key: {"cloudkms.cryptoKeys.get", "cloudkms.cryptoKeyVersions.useToEncrypt"}},
		breakGlassEmail: {
			"kms/" + key: breakGlassKeyRequired,
			"iam/projects/-/serviceAccounts/" + runtimeEmail: breakGlassRuntimeRequired,
		},
	}
	fakeAuthority(t, func(w http.ResponseWriter, r *http.Request) {
		reply := func(v any) { json.NewEncoder(w).Encode(v) }
		if r.URL.Path == "/token" {
			r.ParseForm()
			parts := strings.Split(r.PostForm.Get("assertion"), ".")
			var claims struct {
				Iss string `json:"iss"`
			}
			raw, _ := base64.RawURLEncoding.DecodeString(parts[1])
			json.Unmarshal(raw, &claims)
			signature, _ := base64.RawURLEncoding.DecodeString(parts[2])
			digest := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
			credential, known := accounts[claims.Iss]
			if !known || rsa.VerifyPKCS1v15(&credential.Key.PublicKey, crypto.SHA256, digest[:], signature) != nil {
				w.WriteHeader(http.StatusBadRequest)
				reply(map[string]string{"error": "invalid_grant", "error_description": "Invalid JWT Signature."})
				return
			}
			reply(map[string]string{"access_token": "as:" + claims.Iss})
			return
		}
		account := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer as:")
		path := strings.TrimPrefix(r.URL.Path, "/")
		var body map[string]any
		json.NewDecoder(r.Body).Decode(&body)
		switch {
		case r.Method == http.MethodGet && path == "kms/"+key && slices.Contains(grants[account]["kms/"+key], "cloudkms.cryptoKeys.get"):
			reply(map[string]any{"name": key, "primary": map[string]string{"name": key + "/cryptoKeyVersions/1"}})
		case strings.HasSuffix(path, ":encrypt") && slices.Contains(grants[account]["kms/"+key], "cloudkms.cryptoKeyVersions.useToEncrypt"):
			reply(map[string]string{"name": key + "/cryptoKeyVersions/1", "ciphertext": "sealed:" + body["plaintext"].(string)})
		case strings.HasSuffix(path, ":decrypt") && slices.Contains(grants[account]["kms/"+key], "cloudkms.cryptoKeyVersions.useToEncrypt"):
			reply(map[string]string{"plaintext": strings.TrimPrefix(body["ciphertext"].(string), "sealed:")})
		case strings.HasSuffix(path, ":testIamPermissions"):
			var granted []string
			for _, permission := range body["permissions"].([]any) {
				if slices.Contains(grants[account][strings.TrimSuffix(path, ":testIamPermissions")], permission.(string)) {
					granted = append(granted, permission.(string))
				}
			}
			reply(map[string]any{"permissions": granted})
		default:
			w.WriteHeader(http.StatusForbidden)
			reply(map[string]any{"error": map[string]string{"status": "PERMISSION_DENIED", "message": "denied"}})
		}
	})
	ws := testWorkspace(t)
	if _, err := ws.PrepareSheet(true); err != nil {
		t.Fatal(err)
	}
	var inputs SheetInputs
	body, _ := os.ReadFile(ws.path(dirSheet, fileSheetIn))
	json.Unmarshal(body, &inputs)
	inputs.GCPKMS.CryptoKey = key
	body, _ = json.Marshal(inputs)
	os.WriteFile(ws.path(dirSheet, fileSheetIn), body, 0o600)

	verify := func(check func(context.Context, *Workspace, preflightRecord, map[string][]byte, map[string]string) error, files map[string][]byte) (map[string]string, error) {
		metadata := map[string]string{}
		return metadata, check(context.Background(), ws, preflightRecord{}, files, metadata)
	}
	metadata, err := verify(verifyRuntimeCredential, runtime)
	if err != nil || metadata["crypto_key"] != key {
		t.Fatalf("the runtime credential was not proved: %v", err)
	}
	grants[runtimeEmail]["kms/"+key] = append(grants[runtimeEmail]["kms/"+key], "cloudkms.cryptoKeys.setIamPolicy")
	if _, err := verify(verifyRuntimeCredential, runtime); err == nil || !strings.Contains(err.Error(), "must only encrypt and decrypt") {
		t.Fatalf("a runtime credential that can manage the key was accepted: %v", err)
	}
	grants[runtimeEmail]["kms/"+key] = []string{"cloudkms.cryptoKeyVersions.useToEncrypt"}
	if _, err := verify(verifyRuntimeCredential, runtime); err == nil || !strings.Contains(err.Error(), "cannot read") {
		t.Fatalf("a runtime credential OpenBao's seal cannot configure with was accepted: %v", err)
	}

	if _, err := verify(verifyBreakGlassCredential, breakGlass); err == nil || !strings.Contains(err.Error(), "seal gcp-kms-runtime first") {
		t.Fatalf("the break-glass credential was proved without the runtime account it repairs: %v", err)
	}
	ws.ensureDir(dirEnvelopes)
	record, _ := json.Marshal(map[string]any{"name": runtimeEnvelope, "metadata": map[string]string{"client_email": runtimeEmail}})
	os.WriteFile(ws.path(dirEnvelopes, runtimeEnvelope+".json"), record, 0o600)
	metadata, err = verify(verifyBreakGlassCredential, breakGlass)
	if err != nil || metadata["runtime_account"] != runtimeEmail {
		t.Fatalf("the exact break-glass credential was refused: %v", err)
	}
	metadata["client_email"] = breakGlassEmail
	if err := checkCandidateConsistency(map[string]map[string]string{
		"gcp-kms-runtime": {"client_email": "replacement@p.iam.gserviceaccount.com"}, "gcp-kms-break-glass": metadata,
	}); err == nil || !strings.Contains(err.Error(), "seal gcp-kms-break-glass again") {
		t.Fatalf("a break-glass proved against a replaced runtime account was accepted: %v", err)
	}
	grants[breakGlassEmail]["kms/"+ring] = []string{"cloudkms.cryptoKeys.create"}
	if _, err := verify(verifyBreakGlassCredential, breakGlass); err == nil || !strings.Contains(err.Error(), "beyond its repair authority") {
		t.Fatalf("a break-glass credential reaching the key ring was accepted: %v", err)
	}
	delete(grants[breakGlassEmail], "kms/"+ring)
	grants[breakGlassEmail]["iam/projects/-/serviceAccounts/"+runtimeEmail] = breakGlassRuntimeRequired[:2]
	if _, err := verify(verifyBreakGlassCredential, breakGlass); err == nil || !strings.Contains(err.Error(), "lacks iam.serviceAccountKeys.create") {
		t.Fatalf("a break-glass credential that cannot replace the runtime keys was accepted: %v", err)
	}
	other, _ := syntheticServiceAccount()
	if _, err := verify(verifyRuntimeCredential, other); err == nil || !strings.Contains(err.Error(), "Google refused") {
		t.Fatalf("a key Google does not hold was accepted: %v", err)
	}
}

func emailOf(t *testing.T, files map[string][]byte) string {
	t.Helper()
	credential, err := parseGCPCredential(files)
	if err != nil {
		t.Fatal(err)
	}
	return credential.Email
}
