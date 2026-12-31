// Package machine is the Tailnet-only mTLS API for target daemons.
package machine

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/nostreka/wepwawet/internal/activation"
	"github.com/nostreka/wepwawet/internal/authority"
	"github.com/nostreka/wepwawet/internal/certfile"
	"github.com/nostreka/wepwawet/internal/contract"
	"github.com/nostreka/wepwawet/internal/dns"
	"github.com/nostreka/wepwawet/internal/iam"
	"github.com/nostreka/wepwawet/internal/identity"
	"github.com/nostreka/wepwawet/internal/instance"
	"github.com/nostreka/wepwawet/internal/registry"
	"github.com/nostreka/wepwawet/internal/sshcredential"
	"github.com/nostreka/wepwawet/internal/store"
	"github.com/nostreka/wepwawet/internal/target"
	"github.com/nostreka/wepwawet/internal/token"
	"golang.org/x/crypto/ssh"
)

const (
	dnsApplyTimeout           = 5 * time.Minute
	dnsFinalizationRetryAfter = 6 * time.Minute
)

// Authority signs a target CSR through the constrained PKI role and reads the
// exact secret generation an assigned step declares.
type Authority interface {
	SignCSR(ctx context.Context, csrPEM, uriSAN, ttl string) (authority.SignedCertificate, error)
	SignAPICSR(ctx context.Context, csrPEM, commonName, ipSAN, ttl string) (authority.SignedCertificate, error)
	SignRouteCSR(ctx context.Context, csrPEM, commonName, ttl string) (authority.SignedCertificate, error)
	ReadGeneration(ctx context.Context, path string, version int) (string, error)
	ReadValue(ctx context.Context, path string) (string, error)
	DestroyGenerated(ctx context.Context, path string) error
}

// Server is the machine API.
type Server struct {
	store       *store.Store
	authority   Authority
	dns         dns.Applier
	completed   func()
	blobs       registry.BlobStore
	log         *slog.Logger
	now         func() time.Time
	resultMu    sync.Mutex
	resultLocks map[string]*resultLock
}

type resultLock struct {
	mu    sync.Mutex
	users int
}

// New returns a machine API server.
func New(database *store.Store, authority Authority, log *slog.Logger) *Server {
	return &Server{store: database, authority: authority, log: log, now: time.Now}
}

// WithCompleted calls completed after an operation of a target or executor
// ended, so work waiting for its lane need not wait for the next periodic pass.
func (s *Server) WithCompleted(completed func()) *Server {
	s.completed = completed
	return s
}

// WithDNS attaches the deployment DNS applier used after a private route is live.
func (s *Server) WithDNS(applier dns.Applier) *Server {
	s.dns = applier
	return s
}

// Handler routes enrollment and the authenticated machine surface.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /api/v1/enroll", s.enroll)
	mux.HandleFunc("POST /api/v1/executor-heartbeat", s.executorHeartbeat)
	mux.HandleFunc("POST /api/v1/infra-catalog", s.infraCatalog)
	mux.HandleFunc("POST /api/v1/infra-events", s.infraEvent)
	mux.HandleFunc("GET /api/v1/artifacts/{family}/{version}/{variant}", s.artifact)
	mux.HandleFunc("POST /api/v1/renew", s.renew)
	mux.HandleFunc("POST /api/v1/sign-route", s.signRoute)
	mux.HandleFunc("POST /api/v1/sign-grant", s.signGrant)
	mux.HandleFunc("POST /api/v1/sign-blob", s.signBlob)
	mux.HandleFunc("POST /api/v1/sign-ssh-user", s.signSSHUser)
	mux.HandleFunc("GET /api/v1/poll", s.poll)
	mux.HandleFunc("GET /api/v1/registry-protection", s.registryProtection)
	mux.HandleFunc("POST /api/v1/heartbeat", s.heartbeat)
	mux.HandleFunc("POST /api/v1/results", s.result)
	mux.HandleFunc("POST /api/v1/backup-results", s.backupResult)
	return mux
}

type sshUserAuthority interface {
	SignSSHUserKey(context.Context, string, string, string, string, string) (authority.SignedSSHCertificate, error)
}

func (s *Server) signSSHUser(w http.ResponseWriter, r *http.Request) {
	targetID, executorID, ok := s.requireCaller(w, r)
	if !ok {
		return
	}
	if executorID == "" {
		writeError(w, http.StatusForbidden, "this is the separately enrolled executor surface")
		return
	}
	var request sshcredential.SignRequest
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<16))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&request); err != nil {
		writeError(w, http.StatusBadRequest, "malformed request body")
		return
	}
	policy, err := s.store.SSHPolicyCatalog()
	if err != nil || request.PolicyDigest != policy.ContentDigest ||
		!s.store.SSHCredentialAuthorized(targetID, executorID, request.Binding, request.Owner, request.PolicyDigest) {
		writeError(w, http.StatusForbidden, "SSH credential is not desired for this executor and policy")
		return
	}
	publicKey, _, _, _, err := ssh.ParseAuthorizedKey([]byte(request.PublicKey))
	if err != nil || publicKey.Type() != ssh.KeyAlgoED25519 {
		writeError(w, http.StatusBadRequest, "public_key must be one Ed25519 SSH public key")
		return
	}
	issuer, ok := s.authority.(sshUserAuthority)
	if !ok {
		writeError(w, http.StatusServiceUnavailable, "SSH authority is unavailable")
		return
	}
	keyID := executorID + "@" + targetID
	signed, err := issuer.SignSSHUserKey(r.Context(), request.PublicKey, keyID, request.Binding, request.Owner, "24h")
	if err != nil {
		s.log.Error("SSH user certificate sign failed", "target", targetID, "executor", executorID, "error", err)
		writeError(w, http.StatusBadGateway, "the authority did not sign the SSH certificate")
		return
	}
	parsed, _, _, _, err := ssh.ParseAuthorizedKey([]byte(signed.SignedKey))
	cert, certOK := parsed.(*ssh.Certificate)
	if err != nil || !certOK || cert.SignatureKey == nil {
		writeError(w, http.StatusBadGateway, "the authority returned an invalid SSH certificate")
		return
	}
	clientConfig := policy.Document().RenderClientConfig()
	knownHosts := ""
	clientRoot := ""
	devices := policy.Document().DeviceHosts()
	if request.Binding == contract.BindingSSHComputerUse {
		clientConfig = policy.Document().RenderComputerUseClientConfig(request.Owner)
		knownHosts = policy.Document().RenderComputerUseKnownHosts(request.Owner)
		devices = nil
		if credential, found, lookupErr := s.store.CredentialBindingFor(targetID, executorID, request.Binding); lookupErr != nil {
			writeError(w, http.StatusInternalServerError, "SSH credential declaration is unavailable")
			return
		} else if found {
			clientRoot = credential.ConsumerTarget
		}
	}
	if request.Binding == contract.BindingSSHPersonal {
		clientConfig = policy.Document().RenderPersonalClientConfig(request.Owner, targetID, executorID)
		knownHosts = policy.Document().RenderPersonalKnownHosts(request.Owner, targetID, executorID)
		devices = nil
	}
	writeJSON(w, http.StatusOK, sshcredential.SignResponse{
		SignedKey:    signed.SignedKey,
		CAPublicKey:  string(ssh.MarshalAuthorizedKey(cert.SignatureKey)),
		PolicyDigest: policy.ContentDigest,
		ClientConfig: clientConfig,
		ClientRoot:   clientRoot,
		KnownHosts:   knownHosts,
		DeviceHosts:  devices,
	})
}

type grantAuthority interface {
	SignGrantClientCSR(context.Context, string, string, string) (authority.SignedCertificate, error)
	SignGrantServerCSR(context.Context, string, string, string, string) (authority.SignedCertificate, error)
}

func (s *Server) signGrant(w http.ResponseWriter, r *http.Request) {
	targetID, ok := s.requireTarget(w, r)
	if !ok {
		return
	}
	var request struct {
		GrantID string `json:"grant_id"`
		Side    string `json:"side"`
		CSR     string `json:"csr"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<16)).Decode(&request); err != nil {
		writeError(w, http.StatusBadRequest, "malformed request body")
		return
	}
	if !looksLikeCSR(request.CSR) {
		writeError(w, http.StatusBadRequest, "csr must be a PEM certificate request")
		return
	}
	block, _ := pem.Decode([]byte(request.CSR))
	csr, err := x509.ParseCertificateRequest(block.Bytes)
	if err != nil || csr.CheckSignature() != nil {
		writeError(w, http.StatusBadRequest, "csr signature is invalid")
		return
	}
	grant, err := s.store.AuthorizeWorkloadGrant(request.GrantID, targetID, request.Side)
	if err != nil {
		writeError(w, http.StatusForbidden, "grant is not authorized for this target")
		return
	}
	issuer, ok := s.authority.(grantAuthority)
	if !ok {
		writeError(w, http.StatusServiceUnavailable, "grant authority is unavailable")
		return
	}
	var signed authority.SignedCertificate
	if request.Side == "client" {
		signed, err = issuer.SignGrantClientCSR(r.Context(), request.CSR, grant.ID, "720h")
	} else {
		dnsName := authority.GrantServerName(grant.ID)
		signed, err = issuer.SignGrantServerCSR(r.Context(), request.CSR, grant.ID, dnsName, "720h")
	}
	if err != nil {
		s.log.Error("grant pki sign failed", "grant", grant.ID, "side", request.Side, "error", err)
		writeError(w, http.StatusBadGateway, "the authority did not sign the grant certificate")
		return
	}
	notAfter := time.Unix(signed.Expiration, 0).UTC().Format(time.RFC3339)
	writeJSON(w, http.StatusOK, map[string]any{
		"certificate": signed.Certificate, "ca_chain": signed.CAChain,
		"serial": signed.Serial, "not_after": notAfter,
		"uri":      authority.GrantURI(grant.ID, request.Side),
		"dns_name": authority.GrantServerName(grant.ID),
	})
}

type enrollRequest struct {
	Token string `json:"token"`
	CSR   string `json:"csr"`
}

type enrollResponse struct {
	Target      string   `json:"target"`
	Executor    string   `json:"executor,omitempty"`
	Certificate string   `json:"certificate"`
	CAChain     []string `json:"ca_chain"`
	Serial      string   `json:"serial"`
	NotAfter    string   `json:"not_after"`
}

func (s *Server) enroll(w http.ResponseWriter, r *http.Request) {
	var request enrollRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<16)).Decode(&request); err != nil {
		writeError(w, http.StatusBadRequest, "malformed request body")
		return
	}
	id, secret, ok := token.SplitEnrollment(strings.TrimSpace(request.Token))
	if !ok {
		writeError(w, http.StatusUnauthorized, "unauthorized")
		return
	}
	if !looksLikeCSR(request.CSR) {
		writeError(w, http.StatusBadRequest, "csr must be a PEM certificate request")
		return
	}
	digest := sha256.Sum256([]byte(request.CSR))
	csrSHA256 := hex.EncodeToString(digest[:])
	targetID, executorID, storedResponse, err := s.store.BeginEnrollment(id, secret, csrSHA256, token.Verify)
	switch {
	case errors.Is(err, store.ErrConsumed), errors.Is(err, store.ErrExpired):
		s.log.Warn("enrollment token rejected", "reason", err.Error())
		writeError(w, http.StatusConflict, "enrollment token cannot be reused")
		return
	case err != nil:
		s.log.Warn("enrollment token rejected", "error", err)
		writeError(w, http.StatusUnauthorized, "unauthorized")
		return
	}
	if storedResponse != "" {
		var response enrollResponse
		if err := json.Unmarshal([]byte(storedResponse), &response); err != nil {
			s.log.Error("stored enrollment response is unusable", "target", targetID,
				"executor", executorID, "error", err)
			writeError(w, http.StatusInternalServerError, "internal error")
			return
		}
		s.log.Info("boundary enrollment resumed", "target", targetID, "executor", executorID,
			"serial", response.Serial)
		writeJSON(w, http.StatusOK, response)
		return
	}

	// The grant, not the request, decides which execution boundary is being
	// enrolled: the URI SAN comes from the consumed token's exact target and
	// executor, so a user executor can never enrol as its machine.
	signed, err := s.signBoundary(r.Context(), request.CSR, targetID, executorID)
	if err != nil {
		s.log.Error("pki sign failed", "target", targetID, "executor", executorID, "error", err)
		writeError(w, http.StatusBadGateway, "the authority did not sign the certificate")
		return
	}
	notAfter := time.Unix(signed.Expiration, 0).UTC().Format(time.RFC3339)
	if signed.Expiration == 0 {
		notAfter = s.now().UTC().Add(30 * 24 * time.Hour).Format(time.RFC3339)
	}
	response := enrollResponse{
		Target:      targetID,
		Executor:    executorID,
		Certificate: signed.Certificate,
		CAChain:     signed.CAChain,
		Serial:      signed.Serial,
		NotAfter:    notAfter,
	}
	encodedResponse, err := json.Marshal(response)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal error")
		return
	}
	if err := s.store.CompleteEnrollment(id, csrSHA256, string(encodedResponse), signed.Serial, notAfter); err != nil {
		s.log.Error("enrollment not recorded", "target", targetID, "executor", executorID, "error", err)
		writeError(w, http.StatusInternalServerError, "internal error")
		return
	}
	s.log.Info("boundary enrolled", "target", targetID, "executor", executorID, "serial", signed.Serial)
	writeJSON(w, http.StatusOK, response)
}

// signBoundary issues the client leaf of one execution boundary through the
// single constrained target PKI role. A system executor keeps the bare target
// URI; a separately enrolled executor extends it with its own name.
func (s *Server) signBoundary(ctx context.Context, csrPEM, targetID, executorID string) (authority.SignedCertificate, error) {
	if executorID == "" {
		return s.authority.SignCSR(ctx, csrPEM, identity.URI(targetID), "720h")
	}
	issuer, ok := s.authority.(executorAuthority)
	if !ok {
		return authority.SignedCertificate{}, errors.New("executor authority is unavailable")
	}
	return issuer.SignExecutorCSR(ctx, csrPEM, identity.ExecutorURI(targetID, executorID), "720h")
}

type executorAuthority interface {
	SignExecutorCSR(ctx context.Context, csrPEM, uriSAN, ttl string) (authority.SignedCertificate, error)
}

type renewRequest struct {
	CSR string `json:"csr"`
}

func (s *Server) renew(w http.ResponseWriter, r *http.Request) {
	targetID, executorID, ok := s.requireCaller(w, r)
	if !ok {
		return
	}
	var request renewRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<16)).Decode(&request); err != nil {
		writeError(w, http.StatusBadRequest, "malformed request body")
		return
	}
	if !looksLikeCSR(request.CSR) {
		writeError(w, http.StatusBadRequest, "csr must be a PEM certificate request")
		return
	}
	if err := csrMatchesBoundary(request.CSR, targetID, executorID); err != nil {
		s.log.Warn("renewal csr rejected", "target", targetID, "executor", executorID, "error", err)
		writeError(w, http.StatusForbidden, "csr is not for this execution boundary")
		return
	}
	signed, err := s.signBoundary(r.Context(), request.CSR, targetID, executorID)
	if err != nil {
		s.log.Error("pki renew failed", "target", targetID, "executor", executorID, "error", err)
		writeError(w, http.StatusBadGateway, "the authority did not sign the certificate")
		return
	}
	notAfter := time.Unix(signed.Expiration, 0).UTC().Format(time.RFC3339)
	if signed.Expiration == 0 {
		notAfter = s.now().UTC().Add(30 * 24 * time.Hour).Format(time.RFC3339)
	}
	s.log.Info("boundary certificate signed", "target", targetID, "executor", executorID,
		"serial", signed.Serial)
	writeJSON(w, http.StatusOK, enrollResponse{
		Target:      targetID,
		Executor:    executorID,
		Certificate: signed.Certificate,
		CAChain:     signed.CAChain,
		Serial:      signed.Serial,
		NotAfter:    notAfter,
	})
}

func csrMatchesBoundary(csrPEM, targetID, executorID string) error {
	block, _ := pem.Decode([]byte(csrPEM))
	if block == nil {
		return fmt.Errorf("csr is not PEM")
	}
	csr, err := x509.ParseCertificateRequest(block.Bytes)
	if err != nil {
		return err
	}
	var foundTarget, foundExecutor string
	for _, uri := range csr.URIs {
		target, executor, ok := identity.ParseExecutorURI(uri.String())
		if !ok {
			target, ok = identity.ParseURI(uri.String())
			executor = ""
		}
		if !ok {
			continue
		}
		if foundTarget != "" && (foundTarget != target || foundExecutor != executor) {
			return identity.ErrAmbiguousURI
		}
		foundTarget, foundExecutor = target, executor
	}
	if foundTarget == "" {
		return identity.ErrNoURI
	}
	if foundTarget != targetID || foundExecutor != executorID {
		return fmt.Errorf("csr uri is for %s/%s", foundTarget, foundExecutor)
	}
	return nil
}

func (s *Server) poll(w http.ResponseWriter, r *http.Request) {
	targetID, executorID, ok := s.requireCaller(w, r)
	if !ok {
		return
	}
	wait := 25 * time.Second
	if raw := r.URL.Query().Get("wait"); raw == "0" {
		wait = 0
	}
	deadline := s.now().Add(wait)
	for {
		step, err := s.store.ClaimNextExecutorStep(targetID, executorID)
		if err == nil {
			payload, err := s.materialize(r.Context(), step)
			if err == nil && step.Type == target.OpPurge && executorID == "" {
				payload, err = s.authorizePurge(r.Context(), targetID, step, payload)
			}
			if err != nil {
				if errors.Is(err, errUnresolvedActivationBinding) || errors.Is(err, store.ErrOneDevWorkerRetired) {
					// This immutable payload cannot be delivered. Fail before any
					// authority read or target execution; ordinary activation can
					// then compile the current grant routing under a new identity.
					result, _ := json.Marshal(map[string]string{"error": err.Error()})
					if completeErr := s.store.CompleteStepForExecutor(targetID, executorID,
						step.OperationID, step.StepKey, store.StatusFailed, string(result)); completeErr != nil {
						s.log.Error("undeliverable activation completion failed", "operation", step.OperationID, "error", completeErr)
						writeError(w, http.StatusInternalServerError, "internal error")
						return
					}
					s.log.Error("undeliverable activation failed", "operation", step.OperationID, "error", err)
					w.WriteHeader(http.StatusNoContent)
					return
				}
				// The step stays claimed, so the next poll retries delivery
				// rather than losing the operation.
				s.log.Error("secret delivery failed", "target", targetID,
					"operation", step.OperationID, "error", err)
				writeError(w, http.StatusBadGateway, "the authority did not answer for this step")
				return
			}
			writeJSON(w, http.StatusOK, map[string]string{
				"operation_id": step.OperationID,
				"step_id":      step.StepKey,
				"type":         step.Type,
				"payload":      payload,
			})
			return
		}
		if !errors.Is(err, store.ErrNotFound) {
			s.log.Error("poll failed", "target", targetID, "error", err)
			writeError(w, http.StatusInternalServerError, "internal error")
			return
		}
		if wait == 0 || !s.now().Before(deadline) {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		timer := time.NewTimer(400 * time.Millisecond)
		select {
		case <-r.Context().Done():
			timer.Stop()
			return
		case <-timer.C:
		}
	}
}

// materialize attaches the declared secret generations to an activation step.
// This is the only place a value leaves the authority, and it reaches only the
// enrolled target whose certificate claimed the step.
func (s *Server) materialize(ctx context.Context, step store.Step) (string, error) {
	switch step.Type {
	case target.OpRegistryAuth:
		return s.materializeRegistryAuth(ctx, step)
	case target.OpOneDevWorkerReconcile:
		return s.materializeOneDevWorker(ctx, step)
	case target.OpOneDevWorkerRetire:
		return s.materializeOneDevWorkerRetirement(ctx, step)
	case store.OpSubjectBindingMaterialize:
		return s.materializeSubjectBinding(ctx, step)
	case store.OpInstallationSecretsMaterialize:
		return s.materializeInstallationSecrets(ctx, step)
	case target.OpActivate:
		return s.materializeActivation(ctx, step)
	case target.OpRestart:
		// The live snapshot and container receipt are already complete. A
		// restart must never resolve newer credentials or compile desired state.
		return step.Payload, nil
	case target.OpRetire, target.OpPurge:
		return s.materializeLifecycle(ctx, step)
	default:
		return step.Payload, nil
	}
}

func (s *Server) materializeOneDevWorker(ctx context.Context, step store.Step) (string, error) {
	var body target.OneDevWorkerStep
	if err := json.Unmarshal([]byte(step.Payload), &body); err != nil {
		return "", err
	}
	operation, err := s.store.OperationByID(step.OperationID)
	if err != nil {
		return "", err
	}
	if body.Token != "" {
		return "", store.ErrOneDevWorkerRetired
	}
	if err := s.store.CheckOneDevWorkerReconcile(operation.TargetID, body.Name, body.Secret, body.Version); err != nil {
		return "", err
	}
	value, err := s.authority.ReadGeneration(ctx, authority.GlobalSecretPath(body.Secret), body.Version)
	if err != nil {
		return "", err
	}
	body.Token = value
	delivered, err := json.Marshal(body)
	if err != nil {
		return "", err
	}
	return string(delivered), nil
}

func (s *Server) materializeOneDevWorkerRetirement(ctx context.Context, step store.Step) (string, error) {
	var body target.OneDevWorkerRetirementStep
	if err := json.Unmarshal([]byte(step.Payload), &body); err != nil {
		return "", err
	}
	operation, err := s.store.OperationByID(step.OperationID)
	if err != nil {
		return "", err
	}
	retirement, err := s.store.OneDevWorkerRetirementOf(operation.TargetID)
	if err != nil {
		return "", err
	}
	credential, err := s.store.OneDevWorkerCredentialOf(operation.TargetID)
	if err != nil {
		return "", err
	}
	if retirement.RuntimeOperationID != operation.ID || body.Target != operation.TargetID ||
		body.Name != credential.WorkerName || body.Secret != credential.SecretID ||
		body.Version != credential.AuthorityVersion || body.TokenID != credential.ForgeTokenID || body.Token != "" {
		return "", store.ErrOneDevWorkerRetired
	}
	if body.Version > 0 {
		body.Token, err = s.authority.ReadGeneration(ctx, authority.GlobalSecretPath(body.Secret), body.Version)
		if err != nil {
			return "", err
		}
	}
	delivered, err := json.Marshal(body)
	return string(delivered), err
}

func (s *Server) materializeSubjectBinding(ctx context.Context, step store.Step) (string, error) {
	var body store.SubjectBindingStep
	if err := json.Unmarshal([]byte(step.Payload), &body); err != nil {
		return "", err
	}
	value, err := s.authority.ReadGeneration(ctx, body.AuthorityPath, body.Generation)
	if err != nil {
		return "", err
	}
	body.Value = value
	delivered, err := json.Marshal(body)
	if err != nil {
		return "", err
	}
	return string(delivered), nil
}

// materializeInstallationSecrets attaches every requested alias's exact
// authority generation. The stored step stays value-free; only the executor
// whose certificate claimed the step receives this payload.
func (s *Server) materializeInstallationSecrets(ctx context.Context, step store.Step) (string, error) {
	var body store.InstallationSecretsStep
	if err := json.Unmarshal([]byte(step.Payload), &body); err != nil {
		return "", err
	}
	for alias, request := range body.Secrets {
		value, err := s.authority.ReadGeneration(ctx, request.AuthorityPath, request.Generation)
		if err != nil {
			return "", err
		}
		request.Value = value
		body.Secrets[alias] = request
	}
	delivered, err := json.Marshal(body)
	if err != nil {
		return "", err
	}
	return string(delivered), nil
}

func (s *Server) materializeRegistryAuth(ctx context.Context, step store.Step) (string, error) {
	var body target.RegistryAuthStep
	if err := json.Unmarshal([]byte(step.Payload), &body); err != nil {
		return "", err
	}
	value, err := s.authority.ReadGeneration(ctx, authority.GlobalSecretPath(body.Secret), body.Version)
	if err != nil {
		return "", err
	}
	body.Value = value
	delivered, err := json.Marshal(body)
	if err != nil {
		return "", err
	}
	return string(delivered), nil
}

var errUnresolvedActivationBinding = errors.New("activation contains an unresolved structured binding; activate the unit again")

func (s *Server) materializeActivation(ctx context.Context, step store.Step) (string, error) {
	var bundle target.Bundle
	if err := json.Unmarshal([]byte(step.Payload), &bundle); err != nil {
		return "", err
	}
	for _, binding := range bundle.Secrets {
		if err := binding.ValidateResolvedParts(); err != nil {
			return "", fmt.Errorf("%w: %v", errUnresolvedActivationBinding, err)
		}
	}
	if len(bundle.Secrets) == 0 && bundle.RegistryAuth == nil && bundle.IAM == nil {
		return step.Payload, nil
	}
	if len(bundle.Secrets) > 0 {
		values := make(map[string]string, len(bundle.Secrets))
		for _, binding := range bundle.Secrets {
			if binding.IsServiceEndpoint() || binding.IsDatabaseCredentials() || binding.IsOIDCClient() || binding.IsIssuedPAT() {
				continue
			}
			if _, done := values[binding.Secret]; done {
				continue
			}
			path := ""
			if binding.GlobalSecret != "" {
				path = authority.GlobalSecretPath(binding.GlobalSecret)
			} else {
				authorityDeployment, authoritySecret := binding.AuthorityIdentity(bundle.Deployment)
				path = authority.SecretPath(authorityDeployment, authoritySecret,
					binding.AuthorityUnit(bundle.Unit))
			}
			value, err := s.authority.ReadGeneration(ctx, path, binding.Version)
			if err != nil {
				return "", err
			}
			values[binding.Secret] = value
		}
		if len(values) > 0 {
			bundle.Values = values
		}
	}
	if bundle.RegistryAuth != nil {
		value, err := s.authority.ReadGeneration(ctx, authority.GlobalSecretPath(bundle.RegistryAuth.Secret),
			bundle.RegistryAuth.Version)
		if err != nil {
			return "", err
		}
		bundle.RegistryValue = value
	}
	if bundle.IAM != nil {
		token, err := s.signSystemJWT(ctx, bundle.IAM)
		if err != nil {
			return "", err
		}
		bundle.IAM.SystemJWT = token
	}
	delivered, err := json.Marshal(bundle)
	if err != nil {
		return "", err
	}
	return string(delivered), nil
}

func (s *Server) authorizePurge(ctx context.Context, targetID string, step store.Step, payload string) (string, error) {
	lock, err := s.store.LockIssuerPolicy(targetID)
	if err != nil {
		return "", err
	}
	defer lock.Close()
	// A duplicate poll may have raced the acknowledgement. Never regrant
	// access after the result has been recorded.
	running, err := s.store.RunningStep(targetID)
	if err != nil {
		return "", err
	}
	if running.OperationID != step.OperationID {
		return "", store.ErrConflict
	}
	return s.lifecyclePolicy(ctx, targetID, payload, true)
}

// The caller holds LockIssuerPolicy through the transition. Derive role
// ownership centrally because retirement already removed the local leases.
func (s *Server) lifecyclePolicy(ctx context.Context, targetID, payload string, purging bool) (string, error) {
	var unit target.Lifecycle
	if err := json.Unmarshal([]byte(payload), &unit); err != nil {
		return "", err
	}
	history, err := s.store.UnitIssuerHistory(targetID, unit.Deployment, unit.Unit)
	if err != nil || len(history) == 0 {
		return payload, err
	}
	grants, err := s.store.IssuerGrantsOnTarget(targetID)
	if err != nil {
		return "", err
	}
	if purging {
		seen := map[target.PurgeBinding]bool{}
		for _, g := range history {
			binding := target.PurgeBinding{Alias: g.ConsumerAlias, Service: g.Service}
			if g.Mode != store.DatabaseModeIssued && !seen[binding] {
				seen[binding] = true
				unit.DatabaseBindings = append(unit.DatabaseBindings, binding)
			}
		}
		delivered, err := json.Marshal(unit)
		if err != nil {
			return "", err
		}
		payload = string(delivered)
	}
	writer, ok := s.authority.(interface {
		PutACLPolicy(context.Context, string, string) error
	})
	if !ok {
		return "", errors.New("issuer policy authority unavailable")
	}
	policy := activation.LifecycleIssuerPolicy(grants, history, unit, purging)
	return payload, writer.PutACLPolicy(ctx, "wepwawet-target-"+targetID, policy)
}

func (s *Server) materializeLifecycle(ctx context.Context, step store.Step) (string, error) {
	var lifecycle target.Lifecycle
	if err := json.Unmarshal([]byte(step.Payload), &lifecycle); err != nil {
		return "", err
	}
	if lifecycle.IAM == nil {
		return step.Payload, nil
	}
	token, err := s.signSystemJWT(ctx, lifecycle.IAM)
	if err != nil {
		return "", err
	}
	lifecycle.IAM.SystemJWT = token
	delivered, err := json.Marshal(lifecycle)
	if err != nil {
		return "", err
	}
	return string(delivered), nil
}

func (s *Server) signSystemJWT(ctx context.Context, activation *target.IAMActivation) (string, error) {
	if activation.Issuer == "" {
		return "", fmt.Errorf("IAM activation needs the issuer deployment")
	}
	pem, err := s.authority.ReadValue(ctx, authority.SystemKeyPath(activation.Issuer))
	if err != nil {
		return "", err
	}
	key, err := iam.ParseSystemKey(pem)
	if err != nil {
		return "", err
	}
	return iam.SystemJWT(activation.SystemUser, activation.Audience, key, s.now())
}

func (s *Server) signRoute(w http.ResponseWriter, r *http.Request) {
	targetID, ok := s.requireTarget(w, r)
	if !ok {
		return
	}
	var request struct {
		Host string `json:"host"`
		CSR  string `json:"csr"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<16)).Decode(&request); err != nil {
		writeError(w, http.StatusBadRequest, "malformed request body")
		return
	}
	if !looksLikeCSR(request.CSR) {
		writeError(w, http.StatusBadRequest, "csr must be a PEM certificate request")
		return
	}
	if err := contract.ValidPrivateHost(request.Host); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	allowed, err := s.store.TargetHasCapability(targetID, "caddy")
	if err != nil || !allowed {
		writeError(w, http.StatusForbidden, "target is not approved for caddy")
		return
	}
	tgt, err := s.store.TargetByID(targetID)
	if err != nil || strings.TrimSpace(tgt.Address) == "" {
		writeError(w, http.StatusConflict, "target has no private address")
		return
	}
	deployment, unit, pathless, authorized := s.routeAuthorization(targetID, request.Host, contract.ExposurePrivate)
	if !authorized {
		writeError(w, http.StatusForbidden, "host is not an authorized private route for this target")
		return
	}
	signed, err := s.authority.SignRouteCSR(r.Context(), request.CSR, request.Host, "720h")
	if err != nil {
		s.log.Error("route pki sign failed", "target", targetID, "host", request.Host, "error", err)
		writeError(w, http.StatusBadGateway, "the authority did not sign the certificate")
		return
	}
	chain := strings.Join(signed.CAChain, "\n")
	if deployment != "" {
		err = s.store.ClaimRouteRecords(targetID, deployment, unit, []string{request.Host},
			contract.ExposurePrivate, pathless)
	} else {
		err = s.store.AddRoute(targetID, request.Host)
	}
	if err != nil {
		s.log.Error("route host not recorded", "target", targetID, "error", err)
		writeError(w, http.StatusInternalServerError, "internal error")
		return
	}
	s.log.Info("route certificate issued", "target", targetID, "host", request.Host, "serial", signed.Serial)
	writeJSON(w, http.StatusOK, map[string]string{
		"certificate": signed.Certificate,
		"chain":       chain,
		"serial":      signed.Serial,
	})
}

// signBlob issues the server certificate of a target's artifact blob store.
// The listener reuses the machine-API identity role: the common name is fixed
// and the IP SAN is the target's registered Tailnet address, so only an
// approved artifact-store target can hold a servable leaf.
func (s *Server) signBlob(w http.ResponseWriter, r *http.Request) {
	targetID, ok := s.requireTarget(w, r)
	if !ok {
		return
	}
	var request struct {
		CSR string `json:"csr"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<16)).Decode(&request); err != nil {
		writeError(w, http.StatusBadRequest, "malformed request body")
		return
	}
	if !looksLikeCSR(request.CSR) {
		writeError(w, http.StatusBadRequest, "csr must be a PEM certificate request")
		return
	}
	allowed, err := s.store.TargetHasCapability(targetID, target.ArtifactStoreCapability)
	if err != nil || !allowed {
		writeError(w, http.StatusForbidden, "target is not approved for "+target.ArtifactStoreCapability)
		return
	}
	tgt, err := s.store.TargetByID(targetID)
	if err != nil || strings.TrimSpace(tgt.Address) == "" {
		writeError(w, http.StatusConflict, "target has no private address")
		return
	}
	signed, err := s.authority.SignAPICSR(r.Context(), request.CSR, instance.Current().TLSServerName,
		tgt.Address, "720h")
	if err != nil {
		s.log.Error("blob pki sign failed", "target", targetID, "error", err)
		writeError(w, http.StatusBadGateway, "the authority did not sign the certificate")
		return
	}
	s.log.Info("blob store certificate issued", "target", targetID, "serial", signed.Serial)
	writeJSON(w, http.StatusOK, map[string]string{
		"certificate": signed.Certificate,
		"chain":       strings.Join(signed.CAChain, "\n"),
		"serial":      signed.Serial,
	})
}

func (s *Server) heartbeat(w http.ResponseWriter, r *http.Request) {
	targetID, ok := s.requireTarget(w, r)
	if !ok {
		return
	}
	var facts target.HostFacts
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&facts); err != nil || facts.OS == "" || facts.Version == "" || facts.Architecture == "" {
		writeError(w, http.StatusBadRequest, "invalid host facts")
		return
	}
	if facts.PortPool != nil {
		if err := validatePortPool(*facts.PortPool); err != nil {
			writeError(w, http.StatusBadRequest, "invalid port pool")
			return
		}
	}
	if facts.IssuerLeases != nil {
		if err := validateIssuerLeaseFacts(*facts.IssuerLeases); err != nil {
			writeError(w, http.StatusBadRequest, "invalid issuer lease inventory")
			return
		}
	}
	for _, source := range facts.Providers.Backup.Foundations {
		if !target.ValidBackupSource(source) {
			writeError(w, http.StatusBadRequest, "invalid backup source")
			return
		}
	}
	if err := s.store.TouchTarget(targetID, facts.OS, facts.Version, facts.Architecture,
		"", "", facts.Providers); err != nil {
		writeError(w, http.StatusInternalServerError, "internal error")
		return
	}
	if facts.ContainerImages != nil {
		if err := s.store.RecordContainerImages(targetID, *facts.ContainerImages); err != nil {
			writeError(w, http.StatusInternalServerError, "internal error")
			return
		}
	}
	reports := make([]store.CurrentHealthReport, 0, len(facts.CurrentHealth))
	for _, report := range facts.CurrentHealth {
		services := make([]store.CurrentHealthService, 0, len(report.Services))
		for _, service := range report.Services {
			services = append(services, store.CurrentHealthService{
				Service: service.Service, Status: service.Status, Reason: service.Reason,
			})
		}
		reports = append(reports, store.CurrentHealthReport{
			Deployment: report.Deployment, Unit: report.Unit, LiveSHA: report.LiveSHA,
			Status: report.Status, Services: services,
		})
	}
	if err := s.store.RecordCurrentHealth(targetID, reports); err != nil {
		writeError(w, http.StatusBadRequest, "invalid current health")
		return
	}
	for _, grant := range facts.ServiceGrants {
		if err := s.store.RecordWorkloadGrantHealth(targetID, grant.ID, grant.Side,
			grant.IngressGeneration, grant.EgressGeneration, grant.ProxyHealth); err != nil && !errors.Is(err, store.ErrConflict) {
			s.log.Warn("service grant health not recorded", "grant", grant.ID, "error", err)
			writeError(w, http.StatusInternalServerError, "service grant health not persisted")
			return
		}
	}
	if facts.PortPool != nil {
		allocations := make([]store.TargetPortAllocation, 0, len(facts.PortPool.Allocations))
		for _, allocation := range facts.PortPool.Allocations {
			allocations = append(allocations, store.TargetPortAllocation{
				Port: allocation.Port, Deployment: allocation.Deployment, Unit: allocation.Unit,
				Service: allocation.Service, Endpoint: allocation.Endpoint,
			})
		}
		if err := s.store.ReplaceTargetPortPool(targetID, facts.PortPool.Min, facts.PortPool.Max, allocations); err != nil {
			writeError(w, http.StatusInternalServerError, "internal error")
			return
		}
	}
	if facts.IssuerLeases != nil {
		s.replaceUnhealthyLeases(targetID, *facts.IssuerLeases)
	}
	s.replaceDueLeases(targetID)
	writeJSON(w, http.StatusOK, map[string]string{"target": targetID})
}

// registryProtection tells the forge's own host which registry images are in
// use and when the forge was last backed up. Only the target that captures the
// forge may read it; it carries references and times, never a value.
func (s *Server) registryProtection(w http.ResponseWriter, r *http.Request) {
	targetID, ok := s.requireTarget(w, r)
	if !ok {
		return
	}
	caller, err := s.store.TargetByID(targetID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal error")
		return
	}
	if !slices.Contains(caller.ProviderFacts.Backup.Foundations, store.ForgeBackupSource) {
		writeError(w, http.StatusForbidden, "this target does not hold the forge")
		return
	}
	view, err := s.store.RegistryProtection(targetID)
	if err != nil {
		s.log.Error("registry protection failed", "target", targetID, "error", err)
		writeError(w, http.StatusInternalServerError, "internal error")
		return
	}
	writeJSON(w, http.StatusOK, view)
}

func validateIssuerLeaseFacts(facts target.IssuerLeaseFacts) error {
	seen := map[string]bool{}
	for _, lease := range facts.Leases {
		if lease.Deployment == "" || lease.Unit == "" || lease.Alias == "" || lease.Service == "" ||
			lease.Generation <= 0 || strings.ContainsAny(lease.Deployment+lease.Unit+lease.Alias+lease.Service, "\x00\x1f") {
			return errors.New("invalid database lease")
		}
		key := lease.Deployment + "\x1f" + lease.Unit + "\x1f" + lease.Alias + "\x1f" + lease.Service
		if seen[key] {
			return errors.New("duplicate database lease")
		}
		seen[key] = true
	}
	return nil
}

func validatePortPool(pool target.PortPoolFacts) error {
	if pool.Min != target.LoopbackPortMin || pool.Max != target.LoopbackPortMax ||
		len(pool.Allocations) > pool.Max-pool.Min+1 {
		return errors.New("unexpected loopback pool")
	}
	ports := map[int]bool{}
	owners := map[string]bool{}
	for _, allocation := range pool.Allocations {
		owner := strings.Join([]string{allocation.Deployment, allocation.Unit, allocation.Service, allocation.Endpoint}, "/")
		if allocation.Port < pool.Min || allocation.Port > pool.Max || ports[allocation.Port] || owners[owner] ||
			allocation.Deployment == "" || allocation.Unit == "" || allocation.Service == "" || allocation.Endpoint == "" ||
			strings.Count(owner, "/") != 3 {
			return errors.New("invalid loopback allocation")
		}
		ports[allocation.Port], owners[owner] = true, true
	}
	return nil
}

func (s *Server) replaceDueLeases(targetID string) {
	leases, err := s.store.LeasesDueForReplacement(s.now())
	if err != nil {
		s.log.Warn("lease replacement lookup failed", "target", targetID, "error", err)
		return
	}
	var replacements []store.SecretLease
	for _, lease := range leases {
		placed, _, err := s.store.UnitPlacement(lease.ConsumerDeployment, lease.ConsumerUnit)
		if err != nil || placed.Target != targetID {
			continue
		}
		replacements = append(replacements, lease)
	}
	s.queueLeaseReplacements(targetID, replacements)
}

func (s *Server) replaceUnhealthyLeases(targetID string, facts target.IssuerLeaseFacts) {
	expected, err := s.store.DynamicLeasesOnTarget(targetID)
	if err != nil {
		s.log.Warn("lease inventory lookup failed", "target", targetID, "error", err)
		return
	}
	observed := map[string]target.IssuerLeaseFact{}
	for _, lease := range facts.Leases {
		key := lease.Deployment + "\x1f" + lease.Unit + "\x1f" + lease.Alias + "\x1f" + lease.Service
		observed[key] = lease
	}
	unhealthyUnits := map[string]bool{}
	for _, lease := range expected {
		key := lease.ConsumerDeployment + "\x1f" + lease.ConsumerUnit + "\x1f" + lease.ConsumerAlias + "\x1f" + lease.Service
		current, ok := observed[key]
		if !ok || current.Generation != lease.Generation || current.RenewalRejected ||
			lease.Generation != lease.GrantedGeneration {
			unhealthyUnits[lease.ConsumerDeployment+"\x1f"+lease.ConsumerUnit] = true
		}
	}
	var replacements []store.SecretLease
	for _, lease := range expected {
		if unhealthyUnits[lease.ConsumerDeployment+"\x1f"+lease.ConsumerUnit] {
			replacements = append(replacements, lease)
		}
	}
	s.queueLeaseReplacements(targetID, replacements)
}

func (s *Server) queueLeaseReplacements(targetID string, leases []store.SecretLease) {
	if len(leases) == 0 {
		return
	}
	sort.Slice(leases, func(i, j int) bool {
		left := leases[i].ConsumerDeployment + "\x1f" + leases[i].ConsumerUnit + "\x1f" + leases[i].ConsumerAlias + "\x1f" + leases[i].Service
		right := leases[j].ConsumerDeployment + "\x1f" + leases[j].ConsumerUnit + "\x1f" + leases[j].ConsumerAlias + "\x1f" + leases[j].Service
		return left < right
	})
	for start := 0; start < len(leases); {
		end := start + 1
		for end < len(leases) && leases[end].ConsumerDeployment == leases[start].ConsumerDeployment &&
			leases[end].ConsumerUnit == leases[start].ConsumerUnit {
			end++
		}
		err := s.queueLeaseReplacementGroup(targetID, leases[start:end])
		if errors.Is(err, store.ErrLeaseReplacementDeferred) {
			// One failing unit must not starve another unit's renewal.
			start = end
			continue
		}
		if err != nil && !errors.Is(err, store.ErrBusy) {
			s.log.Warn("lease replacement not queued", "target", targetID, "error", err)
		}
		// A target executes one operation at a time.
		return
	}
}

func (s *Server) queueLeaseReplacementGroup(targetID string, leases []store.SecretLease) error {
	var bundle target.Bundle
	if err := json.Unmarshal([]byte(leases[0].Payload), &bundle); err != nil {
		return fmt.Errorf("lease replacement payload: %w", err)
	}
	// Renew the existing activation, intersecting its attachments with current
	// authorization. Retain withdrawn attachments as removals so the target
	// tears down their proxies without requesting another leaf.
	grants, err := s.store.WorkloadGrants(bundle.Deployment)
	if err != nil {
		return err
	}
	current := make(map[string]store.WorkloadGrant, len(grants))
	for _, grant := range grants {
		current[grant.ID] = grant
	}
	for index := range bundle.ServiceGrants {
		attachment := &bundle.ServiceGrants[index]
		grant, ok := current[attachment.ID]
		attachment.DesiredPresent = ok && grant.DesiredPresent
		if ok {
			attachment.Capabilities = grant.Capabilities
			attachment.IngressGeneration = grant.IngressGeneration
			attachment.EgressGeneration = grant.EgressGeneration
		}
	}

	// The issuer may have moved to another target since this activation. While it
	// has no address only its own consumers wait.
	if bundle.IAM != nil {
		address, err := s.store.DeploymentTargetAddress(bundle.IAM.Issuer)
		if err != nil {
			s.log.Warn("lease replacement waits for its issuer", "target", targetID,
				"deployment", bundle.Deployment, "unit", bundle.Unit, "error", err)
			return store.ErrLeaseReplacementDeferred
		}
		bundle.IAM.ManagementHost = address
	}

	found := make([]bool, len(leases))
	for index, binding := range bundle.Secrets {
		for leaseIndex, lease := range leases {
			if binding.Secret != lease.ConsumerAlias || !lease.IsIssued() && binding.Service != lease.Service {
				continue
			}
			bundle.Secrets[index].Version = leaseReplacementGeneration(lease)
			found[leaseIndex] = true
		}
	}
	for index, ok := range found {
		if !ok {
			lease := leases[index]
			return fmt.Errorf("lease replacement payload does not contain %s/%s", lease.ConsumerAlias, lease.Service)
		}
	}
	payload, err := json.Marshal(bundle)
	if err != nil {
		return err
	}
	if store.HasSecretValues(string(payload)) {
		return errors.New("lease replacement payload contains secret values")
	}
	_, err = s.store.QueueLeaseReplacement(targetID, leases, string(payload), s.now())
	return err
}

func leaseReplacementGeneration(lease store.SecretLease) int {
	if lease.Generation == lease.GrantedGeneration {
		return lease.Generation + 1
	}
	return lease.Generation
}

type resultRequest struct {
	OperationID string `json:"operation_id"`
	StepID      string `json:"step_id"`
	Status      string `json:"status"`
	Result      string `json:"result"`
}

func (s *Server) result(w http.ResponseWriter, r *http.Request) {
	targetID, executorID, ok := s.requireCaller(w, r)
	if !ok {
		return
	}
	var request resultRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, target.ResultRequestLimit)).Decode(&request); err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			writeError(w, http.StatusRequestEntityTooLarge, "result request exceeds the accepted limit")
			return
		}
		writeError(w, http.StatusBadRequest, "malformed request body")
		return
	}
	if request.Status != store.StatusSucceeded && request.Status != store.StatusFailed {
		writeError(w, http.StatusBadRequest, "status must be succeeded or failed")
		return
	}
	unlock := s.lockResult(request.OperationID)
	defer unlock()
	// Ownership is proven before anything else looks at the operation.
	// Finalization destroys generated authority material, rewrites DNS and
	// clears a unit's publications, so an operation id that is otherwise valid
	// but belongs to another lane — a cloned VM or a copied state directory
	// reporting a stale id — must not reach it. This is the same predicate
	// CompleteStepForExecutor mutates on, applied before the first side effect
	// rather than after it.
	op, err := s.store.OperationForExecutor(targetID, executorID, request.OperationID, request.StepID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusConflict, "result does not belong to this target")
			return
		}
		s.log.Error("result owner not resolved", "target", targetID, "error", err)
		writeError(w, http.StatusInternalServerError, "internal error")
		return
	}
	terminal := op.Step.Status == store.StatusSucceeded || op.Step.Status == store.StatusFailed
	if terminal && finalizesBeforeCompletion(op.Type) &&
		(op.Step.Status != request.Status || op.Step.Result != request.Result) {
		writeError(w, http.StatusConflict, "a different result is already stored")
		return
	}
	var publicHosts []string
	var publicTLS *target.PublicTLSReceipt
	if !terminal {
		publicHosts, publicTLS, err = publicTLSResult(op, request, executorID)
		if err != nil {
			writeError(w, http.StatusBadRequest, "public TLS result is not acceptable")
			return
		}
	}
	if !terminal && executorID == "" && (op.Type == target.OpPurge || (op.Type == target.OpRetire && request.Status == store.StatusSucceeded)) {
		// Revoke on either purge outcome, before any other finalization. If
		// OpenBao is unavailable the daemon must retry the same receipt.
		lock, err := s.store.LockIssuerPolicy(targetID)
		if err != nil {
			writeError(w, http.StatusServiceUnavailable, "issuer policy busy")
			return
		}
		defer lock.Close()
		if _, err := s.lifecyclePolicy(r.Context(), targetID, op.Step.Payload, false); err != nil {
			s.log.Error("issuer policy cleanup failed", "target", targetID, "error", err)
			writeError(w, http.StatusBadGateway, "issuer policy cleanup failed")
			return
		}
	}
	if request.Status == store.StatusSucceeded && executorID == "" && !terminal {
		// Only the original runtime receipt needs preparation. An authenticated,
		// validated TLS receipt follows a successful 202 and must resume or
		// complete without spending its remaining budget in Terraform again.
		if publicTLS == nil {
			ctx, cancel := context.WithTimeout(context.Background(), dnsApplyTimeout)
			err := s.finalizeSuccess(ctx, targetID, op, request.Result)
			cancel()
			if err != nil {
				s.log.Error("operation finalization failed", "target", targetID, "error", err)
				w.Header().Set("Retry-After", fmt.Sprintf("%d", dnsFinalizationRetryAfter/time.Second))
				if errors.Is(err, dns.ErrRateLimited) {
					writeError(w, http.StatusTooManyRequests, "operation finalization rate limited")
					return
				}
				if errors.Is(err, context.DeadlineExceeded) {
					writeError(w, http.StatusServiceUnavailable, "operation finalization timed out")
					return
				}
				writeError(w, http.StatusBadGateway, "operation finalization failed")
				return
			}
		}
		if len(publicHosts) > 0 && (publicTLS == nil || publicTLS.Outcome == "") {
			tgt, err := s.store.TargetByID(targetID)
			if err != nil {
				writeError(w, http.StatusInternalServerError, "public ingress not available")
				return
			}
			// DNS and exact ownership are now applied, but success still
			// requires the target's bounded trusted TLS observation.
			writeJSON(w, http.StatusAccepted, target.ResultResponse{
				OperationID: request.OperationID, StepID: request.StepID, Status: store.StatusRunning,
				PublicTLS: &target.PublicTLSInstruction{Hosts: publicHosts, IPv4: tgt.PublicIPv4, IPv6: tgt.PublicIPv6},
			})
			return
		}
	}
	// A brokered result is never persisted on the daemon's word: it is
	// strict-parsed and canonicalized against the queued coverage first, so a
	// compromised daemon cannot smuggle a path or another unit's identity into
	// central state.
	if err := s.validateBrokeredResult(op, request); err != nil {
		s.log.Warn("brokered result rejected", "target", targetID,
			"operation", request.OperationID, "reason", err.Error())
		writeError(w, http.StatusBadRequest, "backup result is not acceptable")
		return
	}
	if err := s.store.CompleteStepForExecutor(targetID, executorID, request.OperationID,
		request.StepID, request.Status, request.Result); err != nil {
		if errors.Is(err, store.ErrInvalidResult) {
			writeError(w, http.StatusBadRequest, "result is not acceptable")
			return
		}
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusConflict, "result does not belong to this target")
			return
		}
		if errors.Is(err, store.ErrConflict) {
			writeError(w, http.StatusConflict, "a different result is already stored")
			return
		}
		s.log.Error("result not persisted", "target", targetID, "error", err)
		writeError(w, http.StatusInternalServerError, "internal error")
		return
	}
	if s.completed != nil && !terminal {
		// Runs last, after any follow-up operation below has been queued.
		defer s.completed()
	}
	if request.Status == store.StatusSucceeded && executorID != "" {
		var handoffType string
		switch op.Type {
		case store.OpHostApplicationActivate:
			handoffType = target.OpHostRouteActivate
		case store.OpHostApplicationRetire:
			handoffType = target.OpHostRouteRetire
		}
		if handoffType != "" {
			if _, err := s.store.EnsureHandoffOperation(op.ID, targetID, handoffType, op.Step.Payload); err != nil {
				s.log.Error("host application route handoff failed", "target", targetID,
					"executor", executorID, "operation", op.ID, "error", err)
				writeError(w, http.StatusBadGateway, "route handoff failed")
				return
			}
		}
	}
	s.log.Info("step completed", "target", targetID, "executor", executorID,
		"operation", request.OperationID, "status", request.Status)
	if request.Status == store.StatusSucceeded && executorID == "" {
		// The proof the confirmed switch checks is written only here, after the
		// reported result was canonicalized against the queued coverage and the
		// step reached its durable terminal record. Writing it with the other
		// finalization effects would record a proved load for a result central
		// then refuses, which is exactly what the switch must not accept.
		if err := s.recordRestoredLoad(op); err != nil {
			// The step is terminal but its proof is not durable. Withholding
			// the acknowledgement leaves the target reporting the same result,
			// and an exact redelivery replays the completed step and writes the
			// proof it is missing.
			s.log.Error("restore proof not persisted", "target", targetID,
				"operation", request.OperationID, "error", err)
			writeError(w, http.StatusInternalServerError, "restore proof not persisted")
			return
		}
	}
	if executorID == "" && (op.Type == target.OpBackupRun || op.Type == target.OpBackupReadback) {
		// A backup point is recorded on both terminal outcomes, because a
		// capture that reached only one destination must still leave that
		// destination's snapshot discoverable. Only a storage failure reaches
		// this error path: withholding the acknowledgement then leaves the
		// target redelivering the same result until the record is durable, and
		// recording it again is a no-op. A refusal that redelivery could never
		// resolve is logged there instead of holding the lane open for ever.
		if err := s.recordBackupOutcome(op, request.Status, request.Result); err != nil {
			s.log.Error("backup point not persisted", "target", targetID,
				"operation", request.OperationID, "error", err)
			writeError(w, http.StatusInternalServerError, "backup point not persisted")
			return
		}
	}
	if executorID != "" {
		// The completed selection is compared with the then current desired
		// state, so an executor that was offline advances straight to the
		// newest revision instead of replaying every intermediate one.
		s.reconcileInstallationsOf(targetID, executorID)
	}
	writeJSON(w, http.StatusOK, map[string]string{
		"operation_id": request.OperationID,
		"step_id":      request.StepID,
		"status":       request.Status,
	})
}

// lockResult serializes one operation across its external finalization and
// terminal store write without making unrelated target lanes wait for it.
func (s *Server) lockResult(operationID string) func() {
	s.resultMu.Lock()
	if s.resultLocks == nil {
		s.resultLocks = make(map[string]*resultLock)
	}
	lock := s.resultLocks[operationID]
	if lock == nil {
		lock = &resultLock{}
		s.resultLocks[operationID] = lock
	}
	lock.users++
	s.resultMu.Unlock()

	lock.mu.Lock()
	return func() {
		lock.mu.Unlock()
		s.resultMu.Lock()
		lock.users--
		if lock.users == 0 {
			delete(s.resultLocks, operationID)
		}
		s.resultMu.Unlock()
	}
}

func finalizesBeforeCompletion(operationType string) bool {
	switch operationType {
	case target.OpActivate, target.OpHostRouteActivate, target.OpRetire,
		target.OpHostRouteRetire, target.OpPurge:
		return true
	default:
		return false
	}
}

// backupResult ingests one scheduled backup result from the target that ran it.
// The body is strict: one object, no unknown field, nothing after it, bounded
// size. Every identity, enum and timestamp is validated before persistence, and
// the run must belong to a unit this target actually hosts.
func (s *Server) backupResult(w http.ResponseWriter, r *http.Request) {
	targetID, ok := s.requireTarget(w, r)
	if !ok {
		return
	}
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<14))
	decoder.DisallowUnknownFields()
	var reported target.ScheduledResult
	if err := decoder.Decode(&reported); err != nil {
		writeError(w, http.StatusBadRequest, "malformed scheduled backup result")
		return
	}
	if _, err := decoder.Token(); err != io.EOF {
		writeError(w, http.StatusBadRequest, "exactly one scheduled backup result is accepted")
		return
	}
	if reported.Version != target.ScheduledResultVersion {
		writeError(w, http.StatusBadRequest, "unsupported scheduled backup result version")
		return
	}
	if err := target.ValidateScheduledResult(reported); err != nil {
		writeError(w, http.StatusBadRequest, "scheduled backup result is not acceptable")
		return
	}
	point := scheduledBackupPoint(targetID, reported)
	// The unit must be placed on the reporting target. Coverage may have moved
	// on since the run, so the current declaration set is deliberately not
	// required: an honest delayed result still belongs to this unit.
	placed, _, err := s.store.UnitPlacement(point.Deployment, point.Unit)
	if err != nil || placed.Target != targetID {
		writeError(w, http.StatusConflict, "scheduled backup result does not belong to this target")
		return
	}
	stored, err := s.store.RecordBackupPoint(point)
	if err != nil {
		if errors.Is(err, store.ErrBackupPointConflict) {
			s.log.Warn("scheduled backup result rejected", "target", targetID,
				"point", point.PointID, "reason", err.Error())
			writeError(w, http.StatusConflict, "scheduled backup result conflicts with the stored run")
			return
		}
		s.log.Warn("scheduled backup result refused", "target", targetID, "reason", err.Error())
		writeError(w, http.StatusBadRequest, "scheduled backup result is not acceptable")
		return
	}
	s.log.Info("scheduled backup point recorded", "target", targetID, "point", point.PointID,
		"outcome", point.Outcome, "destinations", len(point.Destinations), "stored", stored)
	writeJSON(w, http.StatusOK, map[string]string{"point": point.PointID, "outcome": point.Outcome})
}

func scheduledBackupPoint(targetID string, result target.ScheduledResult) store.BackupPoint {
	point := store.BackupPoint{
		PointID: result.Point, TargetID: targetID, Deployment: result.Deployment,
		Unit: result.Unit, Backup: result.Backup, Volume: result.Volume,
		Database: result.Database, Policy: result.Policy, DesiredSHA: result.DesiredSHA,
		RunKind: target.KindScheduled, NominalAt: result.NominalAt, Timing: result.Timing,
		Outcome: result.Outcome, Category: result.Category,
		StartedAt: result.StartedAt, CompletedAt: result.CompletedAt,
	}
	for _, destination := range result.Destinations {
		point.Destinations = append(point.Destinations, store.BackupPointDestination{
			Destination: destination.Destination, Outcome: destination.Outcome,
			Snapshot: destination.Snapshot, Category: destination.Category,
		})
	}
	return point
}

// validateBrokeredResult accepts only a well-formed sanitized result that
// names exactly the queued point. Anything else stays unaccepted and
// retryable.
func (s *Server) validateBrokeredResult(op store.Operation, request resultRequest) error {
	if !target.IsBackupFamilyOp(op.Type) {
		return nil
	}
	// A payload the target could never execute is reported as a rejection
	// envelope: it names no run and claims no coverage, so it is accepted only
	// as a failure and records nothing as backed up. This precedes the coverage
	// contract deliberately — a queued payload this build cannot decode either
	// would otherwise leave the step, and the target's lane, open for ever.
	if request.Status == store.StatusFailed {
		if _, err := target.DecodeRejectedPayload(request.Result); err == nil {
			return nil
		}
	}
	var err error
	switch op.Type {
	case target.OpBackupRun:
		_, err = target.ValidateBackupStep(op.Step.Payload, op.ID, request.Status, request.Result)
	case target.OpDatabaseRestore:
		_, err = target.ValidateRestoreStep(op.Step.Payload, request.Status, request.Result)
	case target.OpBackupReadback:
		_, err = target.ValidateReadbackStep(op.Step.Payload, request.Status, request.Result)
	}
	return err
}

// finalizeSuccess applies the central effects of one succeeded operation the
// caller already proved it owns.
func (s *Server) finalizeSuccess(ctx context.Context, targetID string, op store.Operation, result string) error {
	switch op.Type {
	case target.OpActivate, target.OpHostRouteActivate:
		s.recordDatabaseOrigins(op, result)
		s.recordServiceGrantStatus(targetID, result)
		return s.applyRouteDNS(ctx, targetID, op, result)
	case target.OpRetire, target.OpHostRouteRetire:
		return s.removeRouteDNS(ctx, targetID, op)
	case target.OpPurge:
		return s.purgeAuthority(ctx, op)
	default:
		return nil
	}
}

func (s *Server) recordServiceGrantStatus(targetID, result string) {
	var reported target.ActivationResult
	if result == "" || json.Unmarshal([]byte(result), &reported) != nil {
		return
	}
	for _, grant := range reported.ServiceGrants {
		if grant.ProxyHealth == "" || grant.ProxyHealth == "revoked" {
			continue
		}
		var err error
		switch grant.Side {
		case target.ServiceGrantSideProvider:
			err = s.store.RecordWorkloadGrantSideStatus(targetID, grant.ID, grant.Side,
				grant.IngressGeneration, grant.ServerSerial, grant.ServerExpiresAt, grant.ProxyHealth)
		case target.ServiceGrantSideConsumer:
			err = s.store.RecordWorkloadGrantSideStatus(targetID, grant.ID, grant.Side,
				grant.EgressGeneration, grant.ClientSerial, grant.ClientExpiresAt, grant.ProxyHealth)
		case target.ServiceGrantSideBoth:
			err = s.store.RecordWorkloadGrantStatus(targetID, grant.ID,
				grant.IngressGeneration, grant.EgressGeneration,
				grant.ClientSerial, grant.ClientExpiresAt, grant.ServerSerial, grant.ServerExpiresAt, grant.ProxyHealth)
		}
		if err != nil {
			s.log.Warn("service grant status not recorded", "grant", grant.ID, "error", err)
		}
	}
}

// recordDatabaseOrigins stores what the activation reported doing to each
// logical database it prepared, so value-free status can say plainly whether a
// generation started empty or was reattached to. A result that carries none, or
// one this deployment does not own, changes nothing: the report is a receipt,
// not an authority over the catalog.
func (s *Server) recordDatabaseOrigins(op store.Operation, result string) {
	var reported target.ActivationResult
	if result == "" || json.Unmarshal([]byte(result), &reported) != nil || len(reported.Databases) == 0 {
		return
	}
	var body struct {
		Deployment string `json:"deployment"`
		Unit       string `json:"unit"`
	}
	if json.Unmarshal([]byte(op.Step.Payload), &body) != nil || body.Deployment == "" || body.Unit == "" {
		return
	}
	for _, database := range reported.Databases {
		if database.Origin != target.OriginCreated && database.Origin != target.OriginReused {
			continue
		}
		if err := s.store.RecordDatabaseOrigin(body.Deployment, body.Unit, database.Alias,
			database.Generation, database.Origin); err != nil {
			s.log.Warn("database origin not recorded", "deployment", body.Deployment,
				"unit", body.Unit, "error", err)
		}
	}
}

// recordRestoredLoad records that one completed database restore loaded the
// generation it reserved. Reserving that ordinal and queueing the operation
// prove nothing, so this is the only writer of that proof: a queue failure, a
// failed load, an unrelated restore, an operation a newer restore has displaced
// and an operation that never completed all leave the reserved generation
// unproved and unswitchable. The catalog decides which of those this is; only a
// failure to write at all is returned as an error.
func (s *Server) recordRestoredLoad(op store.Operation) error {
	if op.Type != target.OpDatabaseRestore {
		return nil
	}
	var queued target.BackupPayload
	if json.Unmarshal([]byte(op.Step.Payload), &queued) != nil ||
		queued.Deployment == "" || queued.Unit == "" || queued.Database == "" || queued.RestoreInto <= 0 {
		return nil
	}
	return s.store.RecordRestoredLoad(queued.Deployment, queued.Unit,
		queued.Database, queued.RestoreInto, op.ID)
}

// requireCaller resolves the enrolled execution boundary of the client
// certificate: a target with an empty executor is the machine's own system
// executor. Routes that act with machine authority use requireTarget instead,
// so a user executor cannot reach them at all.
func (s *Server) requireCaller(w http.ResponseWriter, r *http.Request) (targetID, executorID string, ok bool) {
	targetID, executorID, err := identity.CallerFromRequest(r)
	if err != nil {
		writeError(w, http.StatusUnauthorized, "unauthorized")
		return "", "", false
	}
	if executorID == "" {
		if _, ok := s.requireTarget(w, r); !ok {
			return "", "", false
		}
		return targetID, "", true
	}
	executor, err := s.store.ExecutorByID(targetID, executorID)
	if err != nil {
		writeError(w, http.StatusUnauthorized, "unauthorized")
		return "", "", false
	}
	s.observePresentedExecutor(r, executor)
	return targetID, executorID, true
}

func (s *Server) observePresentedExecutor(r *http.Request, executor store.Executor) {
	if r.TLS == nil || len(r.TLS.PeerCertificates) == 0 {
		return
	}
	leaf := r.TLS.PeerCertificates[0]
	if leaf.SerialNumber == nil || leaf.NotAfter.IsZero() {
		return
	}
	meta := certfile.LeafMetadata(leaf)
	if executor.CertSerial.String == meta.Serial &&
		executor.CertNotAfter.String == meta.NotAfter.Format(time.RFC3339) {
		return
	}
	if err := s.store.MarkExecutorCert(executor.TargetID, executor.ID, meta.Serial,
		meta.NotAfter.Format(time.RFC3339)); err != nil {
		s.log.Warn("presented certificate not recorded", "target", executor.TargetID,
			"executor", executor.ID, "error", err)
	}
}

func (s *Server) requireTarget(w http.ResponseWriter, r *http.Request) (string, bool) {
	targetID, err := identity.FromRequest(r)
	if err != nil {
		writeError(w, http.StatusUnauthorized, "unauthorized")
		return "", false
	}
	tgt, err := s.store.TargetByID(targetID)
	if err != nil || tgt.RevokedAt.Valid {
		writeError(w, http.StatusUnauthorized, "unauthorized")
		return "", false
	}
	s.observePresented(r, tgt)
	return targetID, true
}

func (s *Server) observePresented(r *http.Request, tgt store.Target) {
	if r.TLS == nil || len(r.TLS.PeerCertificates) == 0 {
		return
	}
	leaf := r.TLS.PeerCertificates[0]
	if leaf.SerialNumber == nil || leaf.NotAfter.IsZero() {
		return
	}
	meta := certfile.LeafMetadata(leaf)
	if tgt.CertSerial.String == meta.Serial && tgt.CertNotAfter.String == meta.NotAfter.Format(time.RFC3339) {
		return
	}
	if err := s.store.MarkCert(tgt.ID, meta.Serial, meta.NotAfter.Format(time.RFC3339)); err != nil {
		s.log.Warn("presented certificate not recorded", "target", tgt.ID, "error", err)
	}
}

// routeAuthorization reports whether the target may act on host as a route of
// this exposure class and, for an activation, the deployment identity that
// owns the claim. Exposure is part of the claim because TLS policy follows the
// exposure class: matching the hostname alone would let a route declared public
// reach the private certificate policy of the same name.
func (s *Server) routeAuthorization(targetID, host, exposure string) (deployment, unit string, pathless, ok bool) {
	step, err := s.store.RunningStep(targetID)
	if err == nil && (step.Type == target.OpActivate || step.Type == target.OpHostRouteActivate) {
		var bundle target.Bundle
		if json.Unmarshal([]byte(step.Payload), &bundle) == nil {
			for _, route := range bundle.Routes {
				if route.Host == host && route.Exposure == exposure {
					return bundle.Deployment, bundle.Unit, route.Path == "", true
				}
			}
		}
	}
	ok, err = s.store.HasRoute(targetID, host, exposure)
	return "", "", false, err == nil && ok
}

var errDNSNotConfigured = errors.New("deployment DNS is not configured: set WEPWAWET_DNS_TERRAFORM, or WEPWAWET_DNS=external when you manage the records yourself")

func (s *Server) applyRouteDNS(ctx context.Context, targetID string, op store.Operation, result string) error {
	var bundle target.Bundle
	if err := json.Unmarshal([]byte(op.Step.Payload), &bundle); err != nil {
		return nil
	}
	// A revision that drops its last route or publication carries none, and
	// still owes the hostname it stopped serving its record and its claim back.
	withdrawn := withdrawnHosts(result, bundle)
	if len(bundle.Routes) == 0 && len(bundle.Publications) == 0 && len(withdrawn) == 0 {
		return nil
	}
	if s.dns == nil {
		return errDNSNotConfigured
	}
	tgt, err := s.store.TargetByID(targetID)
	if err != nil {
		return err
	}
	candidate := make([]dns.Record, 0, len(bundle.BindingHosts()))
	for _, route := range bundle.Routes {
		if route.Exposure == contract.ExposurePrivate && strings.TrimSpace(tgt.Address) == "" {
			return fmt.Errorf("target %s has no private address", targetID)
		}
		if route.Exposure == contract.ExposurePublic && (strings.TrimSpace(tgt.PublicIPv4) == "" || strings.TrimSpace(tgt.PublicIPv6) == "") {
			return fmt.Errorf("target %s has no public ingress", targetID)
		}
		for _, host := range route.Hosts() {
			candidate = append(candidate, dns.Record{
				Host: host, Exposure: route.Exposure, Answer: tgt.Address,
				IPv4: tgt.PublicIPv4, IPv6: tgt.PublicIPv6,
			})
		}
	}
	for _, publication := range bundle.Publications {
		switch publication.Exposure {
		case contract.ExposurePrivate:
			if strings.TrimSpace(tgt.Address) == "" {
				return fmt.Errorf("target %s has no private address", targetID)
			}
		case contract.ExposurePublic:
			if strings.TrimSpace(tgt.PublicIPv4) == "" || strings.TrimSpace(tgt.PublicIPv6) == "" {
				return fmt.Errorf("target %s has no public ingress", targetID)
			}
		}
		candidate = append(candidate, dns.Record{
			Host: publication.Host, Exposure: publication.Exposure, Answer: tgt.Address,
			IPv4: tgt.PublicIPv4, IPv6: tgt.PublicIPv6,
		})
	}
	// Every record of the activation is checked before any hostname is claimed,
	// so one unusable route never leaves the others half-owned.
	if err := s.dns.Validate(candidate); err != nil {
		return err
	}
	for _, route := range bundle.Routes {
		if err := s.store.ClaimRouteRecords(targetID, bundle.Deployment, bundle.Unit, route.Hosts(), route.Exposure, route.Path == ""); err != nil {
			return err
		}
	}
	for _, publication := range bundle.Publications {
		if err := s.store.ClaimRouteRecords(targetID, bundle.Deployment, bundle.Unit, []string{publication.Host}, publication.Exposure, true); err != nil {
			return err
		}
	}
	if err := s.store.ReconcileListeners(targetID, bundle.Deployment, bundle.Unit, bundle.Listeners()); err != nil {
		return err
	}
	if err := s.store.ReplaceUnitPublications(bundle.Deployment, bundle.Unit, publicationStates(result, bundle, tgt)); err != nil {
		return err
	}
	if len(withdrawn) > 0 {
		if err := s.store.RemoveRouteRecords(targetID, bundle.Deployment, bundle.Unit, withdrawn); err != nil {
			return err
		}
	}
	return s.dns.Apply(ctx, s.routeDNSRecords)
}

// withdrawnHosts reads back the hostnames the target reports it stopped
// serving. Only the target knows what it was publishing, so central takes the
// report — bounded by what the activation itself proves. A name this revision
// publishes is no withdrawal, and a release only ever reaches this target's own
// claims, so the report cannot free another target's hostname.
func withdrawnHosts(result string, bundle target.Bundle) []string {
	var reported target.ActivationResult
	if json.Unmarshal([]byte(result), &reported) != nil {
		return nil
	}
	published := map[string]bool{}
	for _, host := range bundle.BindingHosts() {
		published[host] = true
	}
	hosts := make([]string, 0, len(reported.Withdrawn))
	for _, host := range reported.Withdrawn {
		if published[host] {
			continue
		}
		if contract.ValidPrivateRouteHost(host) == nil || contract.ValidPublicRouteHost(host) == nil {
			hosts = append(hosts, host)
		}
	}
	return hosts
}

func (s *Server) removeRouteDNS(ctx context.Context, targetID string, op store.Operation) error {
	var lifecycle target.Lifecycle
	if err := json.Unmarshal([]byte(op.Step.Payload), &lifecycle); err != nil {
		return err
	}
	hosts := lifecycle.BindingHosts()
	if len(hosts) > 0 && s.dns == nil {
		return errDNSNotConfigured
	}
	if err := s.store.RemoveRouteRecords(targetID, lifecycle.Deployment, lifecycle.Unit, hosts); err != nil {
		return err
	}
	if err := s.store.ReleaseUnitListeners(targetID, lifecycle.Deployment, lifecycle.Unit); err != nil {
		return err
	}
	if err := s.store.ClearUnitPublications(lifecycle.Deployment, lifecycle.Unit); err != nil {
		return err
	}
	if len(hosts) == 0 {
		return nil
	}
	return s.dns.Apply(ctx, s.routeDNSRecords)
}

// routeDNSRecords is called by the applier while holding its mutation lock.
func (s *Server) routeDNSRecords() ([]dns.Record, error) {
	stored, err := s.store.RouteRecords()
	if err != nil {
		return nil, err
	}
	recs := make([]dns.Record, 0, len(stored))
	for _, rec := range stored {
		recs = append(recs, dns.Record{
			Host: rec.Host, Exposure: rec.Exposure, Answer: rec.PrivateAnswer,
			IPv4: rec.PublicIPv4, IPv6: rec.PublicIPv6,
		})
	}
	return recs, nil
}

// SettleAbandonedUnits withdraws the DNS records and database permissions of
// units abandoned with their machine. It is the central half of a retirement
// no target can report; a failed attempt stays recorded for the next pass.
func (s *Server) SettleAbandonedUnits(ctx context.Context) error {
	items, err := s.store.UnsettledUnitAbandonments()
	if err != nil {
		return err
	}
	var problems []error
	for _, item := range items {
		if err := s.settleAbandonedUnit(ctx, item); err != nil {
			problems = append(problems, fmt.Errorf("%s/%s: %w", item.Deployment, item.Unit, err))
		}
	}
	return errors.Join(problems...)
}

func (s *Server) settleAbandonedUnit(ctx context.Context, item store.UnitAbandonment) error {
	payload, err := json.Marshal(target.Lifecycle{Deployment: item.Deployment, Unit: item.Unit})
	if err != nil {
		return err
	}
	lock, err := s.store.LockIssuerPolicy(item.TargetID)
	if err != nil {
		return err
	}
	_, err = s.lifecyclePolicy(ctx, item.TargetID, string(payload), false)
	lock.Close()
	if err != nil {
		return err
	}
	if len(item.Routes) > 0 {
		if s.dns == nil {
			return errDNSNotConfigured
		}
		ctx, cancel := context.WithTimeout(ctx, dnsApplyTimeout)
		defer cancel()
		if err := s.dns.Apply(ctx, s.routeDNSRecords); err != nil {
			return err
		}
	}
	return s.store.SettleUnitAbandonment(item)
}

func (s *Server) purgeAuthority(ctx context.Context, op store.Operation) error {
	var lifecycle target.Lifecycle
	if err := json.Unmarshal([]byte(op.Step.Payload), &lifecycle); err != nil {
		return err
	}
	instances, err := s.store.PurgeSecretInstances(lifecycle.Deployment, lifecycle.Unit)
	if err != nil {
		return err
	}
	for _, instance := range instances {
		path := authority.SecretPath(lifecycle.Deployment, instance.SecretID, instance.AuthorityUnit())
		if err := s.authority.DestroyGenerated(ctx, path); err != nil {
			return err
		}
	}
	return nil
}

func publicationStates(result string, bundle target.Bundle, tgt store.Target) []store.PublicationState {
	var reported struct {
		Publications []store.PublicationState `json:"publications"`
	}
	if json.Unmarshal([]byte(result), &reported) == nil && len(reported.Publications) > 0 {
		return reported.Publications
	}
	out := make([]store.PublicationState, 0, len(bundle.Publications))
	for _, publication := range bundle.Publications {
		var addresses []string
		if publication.Exposure == contract.ExposurePrivate {
			if v := strings.TrimSpace(tgt.Address); v != "" {
				addresses = []string{v}
			}
		} else {
			if v := strings.TrimSpace(tgt.PublicIPv4); v != "" {
				addresses = append(addresses, v)
			}
			if v := strings.TrimSpace(tgt.PublicIPv6); v != "" {
				addresses = append(addresses, v)
			}
		}
		out = append(out, store.PublicationState{
			Endpoint: publication.Key(), Protocol: publication.Protocol,
			Port: publication.Port, Addresses: append([]string(nil), addresses...),
		})
	}
	return out
}

func looksLikeCSR(pemData string) bool {
	block, _ := pem.Decode([]byte(pemData))
	return block != nil && block.Type == "CERTIFICATE REQUEST"
}

func writeJSON(w http.ResponseWriter, status int, body any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(body)
}

func writeError(w http.ResponseWriter, status int, message string) {
	writeJSON(w, status, map[string]string{"error": message})
}
