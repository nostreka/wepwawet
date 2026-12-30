package recovery

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strings"
	"time"
)

// openBao is the minimal client the OpenBao proofs need. Every request names
// its token explicitly; nothing is read from the environment.
type openBao struct {
	addr string
}

func newOpenBao(addr string) (openBao, error) {
	addr = strings.TrimRight(strings.TrimSpace(addr), "/")
	parsed, err := url.Parse(addr)
	if err != nil || parsed.Scheme != "https" || parsed.Host == "" || parsed.Path != "" {
		return openBao{}, fmt.Errorf("%q is not an https OpenBao address (--openbao https://<host>:<port>)", addr)
	}
	return openBao{addr: addr}, nil
}

// do sends one request and decodes the response, unwrapping OpenBao's `data`
// envelope where the endpoint uses one. It returns the HTTP status and, on
// failure, OpenBao's own first error message.
func (b openBao) do(ctx context.Context, method, path, token string, body, out any) (int, error) {
	var payload io.Reader
	if body != nil {
		encoded, err := json.Marshal(body)
		if err != nil {
			return 0, err
		}
		payload = bytes.NewReader(encoded)
	}
	request, err := http.NewRequestWithContext(ctx, method, b.addr+"/v1/"+path, payload)
	if err != nil {
		return 0, err
	}
	request.Header.Set("Accept", "application/json")
	if body != nil {
		request.Header.Set("Content-Type", "application/json")
	}
	if token != "" {
		request.Header.Set("X-Vault-Token", token)
	}
	response, err := httpClient.Do(request)
	if err != nil {
		return 0, fmt.Errorf("%s %s: %w", method, path, err)
	}
	defer response.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(response.Body, 1<<20))
	if err != nil {
		return response.StatusCode, err
	}
	if response.StatusCode >= 300 {
		var failure struct {
			Errors []string `json:"errors"`
		}
		_ = json.Unmarshal(raw, &failure)
		message := ""
		if len(failure.Errors) > 0 {
			message = ": " + bounded(failure.Errors[0])
		}
		return response.StatusCode, fmt.Errorf("%s %s: HTTP %d%s", method, path, response.StatusCode, message)
	}
	if out == nil || len(bytes.TrimSpace(raw)) == 0 {
		return response.StatusCode, nil
	}
	var envelope struct {
		Data json.RawMessage `json:"data"`
	}
	if json.Unmarshal(raw, &envelope) == nil && len(envelope.Data) > 0 && envelope.Data[0] == '{' {
		raw = envelope.Data
	}
	if err := json.Unmarshal(raw, out); err != nil {
		return response.StatusCode, fmt.Errorf("%s %s: unusable response", method, path)
	}
	return response.StatusCode, nil
}

type rootGeneration struct {
	Started      bool   `json:"started"`
	Nonce        string `json:"nonce"`
	Required     int    `json:"required"`
	Complete     bool   `json:"complete"`
	EncodedToken string `json:"encoded_token"`
	OTP          string `json:"otp"`
}

type tokenLookup struct {
	Accessor string   `json:"accessor"`
	Policies []string `json:"policies"`
	Orphan   bool     `json:"orphan"`
	TTL      int64    `json:"ttl"`
}

const (
	generateRootAttempt = "sys/generate-root-token/attempt"
	generateRootUpdate  = "sys/generate-root-token/update"
)

var errForeignRootGeneration = errors.New("another root generation is in progress; the workbench never cancels an attempt it did not start - investigate it in OpenBao")

// preflightOpenBao checks the authority before an OpenBao material is
// entered: it is initialized and unsealed, and for the recovery share it has
// a recovery seal one share completes, the operator token may coordinate
// root generation, and no other root generation is in progress.
func preflightOpenBao(ctx context.Context, bao openBao, share bool, operatorToken string) (string, error) {
	var seal struct {
		Initialized  bool   `json:"initialized"`
		Sealed       bool   `json:"sealed"`
		RecoverySeal bool   `json:"recovery_seal"`
		Threshold    int    `json:"t"`
		Version      string `json:"version"`
	}
	if _, err := bao.do(ctx, http.MethodGet, "sys/seal-status", "", nil, &seal); err != nil {
		return "", err
	}
	if !seal.Initialized || seal.Sealed {
		return "", errors.New("OpenBao is not initialized and unsealed")
	}
	summary := "unsealed=true version=" + seal.Version
	if !share {
		return summary, nil
	}
	if !seal.RecoverySeal {
		return "", errors.New("OpenBao has no recovery seal, so there is no recovery share to prove")
	}
	if seal.Threshold != 1 {
		return "", fmt.Errorf("OpenBao needs %d recovery shares to generate a root token; one share cannot be proved alone", seal.Threshold)
	}
	if _, err := bao.do(ctx, http.MethodGet, "auth/token/lookup-self", operatorToken, nil, &tokenLookup{}); err != nil {
		return "", fmt.Errorf("the operator token does not authenticate: %w", err)
	}
	var capabilities map[string]any
	required := map[string][]string{
		generateRootAttempt: {"read", "update", "delete"},
		generateRootUpdate:  {"update"},
	}
	paths := make([]string, 0, len(required))
	for path := range required {
		paths = append(paths, path)
	}
	slices.Sort(paths)
	if _, err := bao.do(ctx, http.MethodPost, "sys/capabilities-self", operatorToken,
		map[string]any{"paths": paths}, &capabilities); err != nil {
		return "", err
	}
	for _, path := range paths {
		needed := required[path]
		granted, _ := capabilities[path].([]any)
		have := map[string]bool{}
		for _, capability := range granted {
			name, _ := capability.(string)
			have[name] = true
		}
		for _, capability := range needed {
			if !have[capability] && !have["root"] {
				return "", fmt.Errorf("the operator token may not %s %s; the share proof needs it to coordinate root generation", capability, path)
			}
		}
	}
	var attempt rootGeneration
	if _, err := bao.do(ctx, http.MethodGet, generateRootAttempt, operatorToken, nil, &attempt); err != nil {
		return "", err
	}
	if attempt.Started {
		return "", errForeignRootGeneration
	}
	return summary + " recovery_seal=true threshold=1 operator_token=authorized root_generation=idle", nil
}

// verifyOpenBaoRootToken proves the dormant recovery token read-only: it
// authenticates, carries the entered accessor and is the non-expiring orphan
// root token the capsule contract names.
func verifyOpenBaoRootToken(ctx context.Context, w *Workspace, record preflightRecord, files map[string][]byte, metadata map[string]string) error {
	bao, err := newOpenBao(record.OpenBao)
	if err != nil {
		return err
	}
	token, _ := line(files, "token")
	var self tokenLookup
	if _, err := bao.do(ctx, http.MethodGet, "auth/token/lookup-self", token, nil, &self); err != nil {
		return fmt.Errorf("OpenBao does not accept the token: %w", err)
	}
	switch {
	case self.Accessor != metadata["accessor"]:
		return fmt.Errorf("the token's accessor is %s, not the entered %s", self.Accessor, metadata["accessor"])
	case !slices.Contains(self.Policies, "root"):
		return errors.New("the token does not carry the root policy")
	case !self.Orphan:
		return errors.New("the token is not an orphan; a dormant recovery token must not die with a parent")
	case self.TTL != 0:
		return errors.New("the token expires; the dormant recovery token must not")
	}
	return nil
}

// verifyRecoveryShare proves the share the only way a share can be proved:
// it completes root generation. Coordinated by the preflight's operator
// token, it refuses an attempt it did not start and starts its own, records
// the attempt in the workspace and only then submits the share. Only an
// answer carrying the generated token is attributable: it revokes exactly
// that token. Any other outcome - a refusal or error answer (OpenBao can
// mint the token and still answer with an error), an answer lost or cut off,
// or one never recorded - cannot be attributed, so the record stays and
// every preflight, prepare, seal and render refuses until the operator has
// settled it in OpenBao and removed the record.
func verifyRecoveryShare(ctx context.Context, w *Workspace, record preflightRecord, files map[string][]byte, metadata map[string]string) error {
	// Never record over an earlier proof that is not settled.
	if err := w.finishRootGeneration(); err != nil {
		return err
	}
	bao, err := newOpenBao(record.OpenBao)
	if err != nil {
		return err
	}
	operator, err := w.operatorToken()
	if err != nil {
		return err
	}
	share, _ := line(files, "share")

	var attempt rootGeneration
	if _, err := bao.do(ctx, http.MethodGet, generateRootAttempt, operator, nil, &attempt); err != nil {
		return fmt.Errorf("%w (an expired operator token needs another preflight)", err)
	}
	if attempt.Started {
		return errForeignRootGeneration
	}
	if attempt.Required != 1 {
		return fmt.Errorf("OpenBao needs %d recovery shares; one share cannot be proved alone", attempt.Required)
	}
	var started rootGeneration
	if _, err := bao.do(ctx, http.MethodPost, generateRootAttempt, operator, map[string]any{}, &started); err != nil {
		return err
	}
	cancel := func(err error) error {
		if _, cancelErr := bao.do(context.Background(), http.MethodDelete, generateRootAttempt, operator, nil, nil); cancelErr != nil {
			err = errors.Join(err, fmt.Errorf("the root generation this proof started could not be cancelled; cancel it in OpenBao now: %w", cancelErr))
		}
		return err
	}
	intent := rootGenerationIntent{OpenBao: bao.addr, Nonce: started.Nonce, OTP: started.OTP, StartedAt: time.Now().UTC().Format(time.RFC3339)}
	if started.OTP == "" || started.Nonce == "" {
		return cancel(errors.New("OpenBao started root generation without an OTP and nonce"))
	}
	if err := w.saveRootGeneration(intent); err != nil {
		return cancel(err) // nothing was submitted
	}

	var update rootGeneration
	_, updateErr := bao.do(ctx, http.MethodPost, generateRootUpdate, operator,
		map[string]any{"key": share, "nonce": started.Nonce}, &update)
	if updateErr != nil || !update.Complete || update.EncodedToken == "" {
		answer := "an answer without a generated token"
		if updateErr != nil {
			answer = updateErr.Error()
		}
		return fmt.Errorf("OpenBao did not answer the share with the generated root token (%s). Whether one was generated cannot be attributed, so the record in %s stays and every preflight, prepare, seal and render refuses until you have settled it in OpenBao: %s",
			answer, w.path(dirVerify, fileRootGeneration), unresolvedAdvice(intent))
	}
	intent.EncodedToken = update.EncodedToken
	if err := w.saveRootGeneration(intent); err != nil {
		return fmt.Errorf("OpenBao generated a root token whose encoded form could not be recorded; the record in %s stays unresolved: %w", w.path(dirVerify, fileRootGeneration), err)
	}
	revoked, err := revokeRootToken(bao, intent.EncodedToken, intent.OTP)
	if err != nil && !errors.Is(err, errRootTokenNotLive) {
		return fmt.Errorf("%w; the encoded token stays recorded in %s and every later step retries revoking exactly it before proceeding", err, w.path(dirVerify, fileRootGeneration))
	}
	if err := w.forgetRootGeneration(); err != nil {
		return err
	}
	switch {
	case revoked == nil:
		return errors.New("OpenBao answered the share with a root token it no longer accepts; seal again")
	case !slices.Contains(revoked.Policies, "root"):
		return fmt.Errorf("root generation with the share yielded token %s without the root policy; it is revoked", revoked.Accessor)
	}
	return nil
}

// rootGenerationIntent is recorded before the share is submitted and kept
// until the outcome is settled: the authority, the attempt's nonce and OTP,
// when it started, and the encoded token once OpenBao answered with it. It
// lives only in the memory-backed workspace.
type rootGenerationIntent struct {
	OpenBao      string `json:"openbao"`
	Nonce        string `json:"nonce"`
	OTP          string `json:"otp"`
	StartedAt    string `json:"started_at"`
	EncodedToken string `json:"encoded_token,omitempty"`
}

func unresolvedAdvice(intent rootGenerationIntent) string {
	return fmt.Sprintf("establish whether a root token was generated for this ceremony (tokens on path auth/token/root created at or after %s), revoke it, cancel the attempt only if it is still this ceremony's (nonce %s), then remove the record by hand",
		intent.StartedAt, intent.Nonce)
}

func (w *Workspace) saveRootGeneration(intent rootGenerationIntent) error {
	body, err := json.Marshal(intent)
	if err != nil {
		return err
	}
	return os.WriteFile(w.path(dirVerify, fileRootGeneration), body, 0o600)
}

func (w *Workspace) forgetRootGeneration() error {
	return removeAll(w.path(dirVerify, fileRootGeneration))
}

// operatorToken is the operator token the preflight kept for the share proof.
func (w *Workspace) operatorToken() (string, error) {
	body, err := os.ReadFile(w.path(dirVerify, fileOpenBaoToken))
	if err != nil {
		return "", errors.New("no OpenBao operator token is available; run `wepwawet recovery preflight --openbao <url> openbao-recovery-share` to enter one")
	}
	return strings.TrimSpace(string(body)), nil
}

// finishRootGeneration settles a recorded share proof before anything else
// proceeds. Only a record holding OpenBao's answer settles here: it revokes
// exactly that token. Any other record is left to the operator.
func (w *Workspace) finishRootGeneration() error {
	path := w.path(dirVerify, fileRootGeneration)
	body, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return nil
	}
	var intent rootGenerationIntent
	if err != nil || json.Unmarshal(body, &intent) != nil {
		return fmt.Errorf("a share proof's record in %s is unusable, so no step proceeds; settle it in OpenBao (live tokens on path auth/token/root), then remove the record by hand", path)
	}
	if intent.EncodedToken == "" {
		return fmt.Errorf("an earlier share proof's outcome is unresolved (recorded in %s), so no step proceeds: %s", path, unresolvedAdvice(intent))
	}
	bao, err := newOpenBao(intent.OpenBao)
	if err == nil {
		_, err = revokeRootToken(bao, intent.EncodedToken, intent.OTP)
	}
	if err != nil && !errors.Is(err, errRootTokenNotLive) {
		return fmt.Errorf("an earlier share proof's root token is not yet revoked (recorded in %s), so no step proceeds until it is: %w", path, err)
	}
	return w.forgetRootGeneration()
}

var (
	errRootTokenUndecodable = errors.New("the generated root token does not decode with its OTP")
	errRootTokenNotLive     = errors.New("OpenBao does not accept the decoded root token")
)

// decodeRootToken reverses OpenBao's encoding of a generated root token:
// base64 without padding of the token XOR its equally long OTP.
func decodeRootToken(encoded, otp string) (string, error) {
	raw, err := base64.RawStdEncoding.DecodeString(encoded)
	if err != nil || len(raw) != len(otp) {
		return "", errRootTokenUndecodable
	}
	for i := range raw {
		raw[i] ^= otp[i]
	}
	return string(raw), nil
}

// revokeRootToken decodes a generated root token, looks up its exact
// accessor, revokes exactly it and confirms OpenBao no longer accepts it.
func revokeRootToken(bao openBao, encoded, otp string) (*tokenLookup, error) {
	token, err := decodeRootToken(encoded, otp)
	if err != nil {
		return nil, err
	}
	ctx := context.Background()
	var self tokenLookup
	status, err := bao.do(ctx, http.MethodGet, "auth/token/lookup-self", token, nil, &self)
	if status == http.StatusForbidden {
		return nil, errRootTokenNotLive
	}
	if err != nil {
		return nil, fmt.Errorf("the generated root token could not be looked up: %w", err)
	}
	if _, err := bao.do(ctx, http.MethodPost, "auth/token/revoke-self", token, map[string]any{}, nil); err != nil {
		return nil, fmt.Errorf("the generated root token %s could not be revoked: %w", self.Accessor, err)
	}
	if status, _ := bao.do(ctx, http.MethodGet, "auth/token/lookup-self", token, nil, nil); status != http.StatusForbidden {
		return nil, fmt.Errorf("the generated root token %s is not confirmed revoked (HTTP %d)", self.Accessor, status)
	}
	return &self, nil
}
