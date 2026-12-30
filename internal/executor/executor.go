// Package executor is the separately enrolled user-session daemon.
//
// It is the same outbound shape as the system target daemon — no listener, one
// mTLS long poll, one local journal — with a deliberately smaller surface: it
// installs application packages inside its own OS subject and holds no
// machine authority. Agent configuration and existing host services retain
// their own handlers inside that user boundary.
package executor

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/nostreka/wepwawet/internal/agentinstall"
	"github.com/nostreka/wepwawet/internal/apppackage"
	"github.com/nostreka/wepwawet/internal/contract"
	"github.com/nostreka/wepwawet/internal/hostapp"
	"github.com/nostreka/wepwawet/internal/installationsecret"
	"github.com/nostreka/wepwawet/internal/instance"
	"github.com/nostreka/wepwawet/internal/machine"
	"github.com/nostreka/wepwawet/internal/operationfailure"
	"github.com/nostreka/wepwawet/internal/sshcredential"
	"github.com/nostreka/wepwawet/internal/store"
	"github.com/nostreka/wepwawet/internal/subjectbinding"
	"github.com/nostreka/wepwawet/internal/target"
	"github.com/nostreka/wepwawet/internal/userconfig"
)

// Config is the outbound executor configuration. Everything else — which
// installations exist, which revision each wants — arrives from the control
// plane; nothing here is desired state.
type Config struct {
	API          string
	ServerName   string
	StateDir     string
	Home         string
	RenewEvery   time.Duration
	CertWindow   time.Duration
	Log          *slog.Logger
	HostServices hostapp.ServiceManager
	// Run orders observation delivery before later step results without
	// holding this mutex during installation or any other mutation.
	observationMu *sync.Mutex
	// boundary is the enrolled target/executor identity Run loaded.
	boundary string
	// nosopMu keeps a catalog refresh and an owner request off the one
	// checkout nosop locks.
	nosopMu *sync.Mutex
}

// installedFile records which installations this executor materialized, so it
// can keep observing them between operations. It is working memory, never
// authority: the control plane owns identity, placement and desired state.
const (
	installedFile             = "installations.json"
	executorHeartbeatInterval = 30 * time.Second
	// Retention is retried on the executor's own clock rather than only after a
	// deployment, so an installation that never changes again still releases the
	// disk its superseded revisions hold.
	executorRetainInterval = 6 * time.Hour
	// SSH certificates last a day and renewal opens six hours before expiry, so
	// they are reconsidered on their own short interval rather than the identity
	// cadence: on that cadence the first attempt of a due renewal could fall at
	// expiry, leaving no retry and no usable certificate afterwards.
	sshCredentialRenewInterval = 30 * time.Minute
	// heartbeatSendBudget is reserved for delivering a sample, so liveness never
	// depends on how long a loaded host takes to list its processes.
	heartbeatSendBudget = 10 * time.Second
	// One host-application revision is a large download, so the executor's
	// client is patient where the target daemon does not need to be. Reopening
	// an interrupted application package shares this budget too.
	artifactTransferBudget = 30 * time.Minute
)

// responseHeaderTimeout bounds the wait for any control-plane answer; the
// server holds a long poll for 25 seconds before answering it.
var responseHeaderTimeout = time.Minute

// heartbeatObservationBudget is the rest of one interval. What is not observed
// by then is reported as unknown rather than delaying the sample.
var heartbeatObservationBudget = executorHeartbeatInterval - heartbeatSendBudget

// scanProcesses is the host-wide process listing one heartbeat shares.
var scanProcesses = apppackage.ScanProcesses

type known struct {
	Deployment        string `json:"deployment"`
	Name              string `json:"installation"`
	Application       string `json:"application,omitempty"`
	Configuration     string `json:"configuration,omitempty"`
	UserConfiguration string `json:"user_configuration,omitempty"`
	HostUnit          bool   `json:"host_unit,omitempty"`
	DesiredSHA        string `json:"desired_sha,omitempty"`
	Version           string `json:"version,omitempty"`
	Port              int    `json:"port,omitempty"`
	HealthPath        string `json:"health_path,omitempty"`
	HealthResponses   []int  `json:"health_responses,omitempty"`
}

// Run long-polls the machine API until ctx ends. It never opens a listener.
func Run(ctx context.Context, cfg Config, journal *target.Journal) error {
	files := target.StateFiles(cfg.StateDir)
	id, err := target.LoadIdentity(files, cfg.CertWindow)
	if err != nil {
		return err
	}
	client, err := mtlsClient(cfg, files, id)
	if err != nil {
		return err
	}
	renewEvery := cfg.RenewEvery
	if renewEvery <= 0 {
		renewEvery = 6 * time.Hour
	}
	nextRenew := time.Now()
	nextCredentialRenew := time.Now()
	nextRetain := time.Now()
	targetID, executorID := id.Boundary()
	cfg.observationMu = new(sync.Mutex)
	cfg.boundary = targetID + "/" + executorID
	cfg.nosopMu = new(sync.Mutex)
	resumeHostApplications(cfg)
	stopObserving := observeExecutor(ctx, cfg, client)
	defer stopObserving()
	stopInfra := bridgeInfra(ctx, cfg, client)
	defer stopInfra()
	var resultRetryAt time.Time
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		if !time.Now().Before(nextRenew) {
			if renewed, err := id.Renew(ctx, client, cfg.API); err != nil {
				cfg.Log.Warn("identity renew failed", "error", err)
			} else if renewed {
				cfg.Log.Info("executor certificate renewed")
			}
			nextRenew = time.Now().Add(renewEvery)
		}
		if !time.Now().Before(nextCredentialRenew) {
			renewSSHCredentials(ctx, cfg, client, targetID, executorID)
			nextCredentialRenew = time.Now().Add(sshCredentialRenewInterval)
		}
		if !time.Now().Before(nextRetain) {
			retainInstalled(cfg)
			nextRetain = time.Now().Add(executorRetainInterval)
		}
		idle := true
		retryIn := 2 * time.Second
		if wait := target.ResultRetryWait(time.Now(), resultRetryAt, executorHeartbeatInterval); wait > 0 {
			retryIn = wait
		} else {
			step, err := poll(ctx, client, cfg.API)
			switch {
			case err != nil:
				cfg.Log.Warn("poll failed", "error", err)
			case step == nil:
			default:
				idle = false
				if err := handle(ctx, cfg, journal, client, *step); err != nil {
					cfg.Log.Error("step failed", "operation", step.OperationID, "error", err)
					idle = true
					retryIn = target.ResultRetryDelay(err)
					if after := target.ResultRetryAfter(err); after > 0 {
						now := time.Now()
						resultRetryAt = now.Add(after)
						retryIn = target.ResultRetryWait(now, resultRetryAt, executorHeartbeatInterval)
					}
				}
			}
		}
		if idle {
			sleep(ctx, retryIn)
		}
	}
}

// renewSSHCredentials replaces every selected certificate that has entered its
// renewal window. A failed attempt leaves the current material in place and is
// retried on the next interval, well before the certificate expires.
func renewSSHCredentials(ctx context.Context, cfg Config, client *http.Client, targetID, executorID string) {
	for _, profile := range []struct{ binding, owner string }{
		{contract.BindingSSHInfraAdmin, ""},
		{contract.BindingSSHComputerUse, ""}, // the owner is recorded with the selected credential
		{contract.BindingSSHPersonal, ""},    // the owner is recorded with the selected credential
	} {
		if renewed, err := sshcredential.RenewIfNeeded(ctx, client, cfg.API, cfg.Home,
			targetID, executorID, profile.binding, profile.owner); err != nil {
			cfg.Log.Warn("SSH credential renew failed", "error", err)
		} else if renewed {
			cfg.Log.Info("SSH credential renewed", "binding", profile.binding)
		}
	}
}

// handle executes one delivered step exactly once. The journal is the
// at-most-once boundary: a redelivered step returns the stored result, and an
// interrupted executor resumes from its own record rather than repeating a
// materialization it may already have finished.
func handle(ctx context.Context, cfg Config, journal *target.Journal, client *http.Client, delivered step) error {
	record, done, err := journal.Receive(delivered.OperationID, delivered.StepID, delivered.Type)
	if err != nil {
		return err
	}
	status, result := record.Status, record.Result
	if !done {
		if err := ctx.Err(); err != nil {
			return err
		}
		switch delivered.Type {
		case store.OpInstallationSelect:
			status, result = selectRevision(ctx, cfg, client, delivered.Payload)
		case store.OpInstallationPurge:
			status, result = purgeInstallation(cfg, delivered.Payload)
		case store.OpAgentReconcile:
			status, result = reconcileAgent(ctx, cfg, client, delivered.Payload)
		case store.OpUserConfigurationReconcile:
			status, result = reconcileUserConfiguration(ctx, cfg, client, delivered.Payload)
		case store.OpSubjectBindingMaterialize:
			status, result = materializeSubjectBinding(cfg, delivered.Payload)
		case store.OpSubjectBindingRemove:
			status, result = removeSubjectBinding(cfg, delivered.Payload)
		case store.OpInstallationSecretsMaterialize:
			status, result = materializeInstallationSecrets(cfg, delivered.Payload)
		case store.OpInstallationSecretsRemove:
			status, result = removeInstallationSecrets(cfg, delivered.Payload)
		case store.OpSSHCredentialMaterialize:
			status, result = materializeSSHCredential(ctx, cfg, client, delivered.Payload)
		case store.OpSSHCredentialRemove:
			status, result = removeSSHCredential(cfg, delivered.Payload)
		case store.OpHostApplicationActivate:
			status, result = activateHostApplication(ctx, cfg, client, delivered.Payload)
		case store.OpHostApplicationRetire:
			status, result = retireHostApplication(cfg, delivered.Payload)
		case store.OpHostApplicationPurge:
			status, result = purgeHostApplication(cfg, delivered.Payload)
		case store.OpInfraRun:
			if status, result, err = runInfra(ctx, cfg, journal, delivered); err != nil {
				return err
			}
		default:
			status, result = target.StatusFailed, target.EncodeResult(map[string]string{
				"error": "this executor does not implement " + delivered.Type,
			})
		}
		// A daemon shutdown leaves the received step running for redelivery.
		// Request-specific timeouts with a live parent remain terminal failures.
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := journal.Finish(delivered.OperationID, delivered.StepID, status, result); err != nil {
			return err
		}
	}
	if cfg.observationMu != nil {
		cfg.observationMu.Lock()
		defer cfg.observationMu.Unlock()
	}
	// A result response must not block independent liveness for the artifact
	// client's thirty-minute transport budget.
	reportCtx, cancelReport := context.WithTimeout(ctx, executorHeartbeatInterval)
	defer cancelReport()
	return report(reportCtx, client, cfg.API, delivered, status, result)
}

func reconcileUserConfiguration(ctx context.Context, cfg Config, client *http.Client, payload string) (status, result string) {
	var requested store.SelectionStep
	if err := json.Unmarshal([]byte(payload), &requested); err != nil {
		return target.StatusFailed, target.EncodeResult(map[string]string{"error": err.Error()})
	}
	expectedVariant := ""
	switch runtime.GOOS {
	case "linux":
		expectedVariant = userconfig.VariantUserLinux
	case "darwin":
		expectedVariant = userconfig.VariantUserMacOS
	}
	if requested.UserConfiguration == "" || requested.Configuration != "" || requested.Application != "" ||
		requested.Family != "config-"+requested.UserConfiguration || requested.Variant != expectedVariant || len(requested.SourceCommit) != 40 {
		return target.StatusFailed, target.EncodeResult(map[string]string{"error": "invalid user configuration request"})
	}
	if err := remember(cfg, known{Deployment: requested.Deployment, Name: requested.Installation,
		UserConfiguration: requested.UserConfiguration}); err != nil {
		return target.StatusFailed, target.EncodeResult(map[string]string{
			"error": "the local installation inventory was not written: " + err.Error(),
		})
	}
	state, err := userconfig.Activate(cfg.Home, userconfig.Request{
		Deployment: requested.Deployment, Installation: requested.Installation,
		Configuration: requested.UserConfiguration, Variant: requested.Variant,
		Version: requested.Version, Digest: requested.Digest, SourceCommit: requested.SourceCommit,
	}, func() (io.ReadCloser, error) {
		body, _, err := fetchArtifact(ctx, client, cfg.API, requested)
		return body, err
	})
	if err != nil {
		return target.StatusFailed, target.EncodeResult(map[string]string{"error": err.Error()})
	}
	root := userconfig.Root(cfg.Home, requested.Deployment, requested.Installation)
	removed, retainErr := userconfig.Retain(root, state.Selected)
	if retainErr != nil {
		cfg.Log.Warn("user configuration retention failed", "installation", requested.Installation, "error", retainErr)
	}
	return target.StatusSucceeded, target.EncodeResult(store.SelectionResult{
		Selected: state.Selected, SourceCommit: state.SourceCommit, Digest: state.Digest,
		Root: root, Removed: removed,
	})
}

func materializeSSHCredential(ctx context.Context, cfg Config, client *http.Client, payload string) (status, result string) {
	var requested store.SSHCredentialStep
	if err := json.Unmarshal([]byte(payload), &requested); err != nil {
		return target.StatusFailed, target.EncodeResult(map[string]string{"error": err.Error()})
	}
	files := target.StateFiles(cfg.StateDir)
	id, err := target.LoadIdentity(files, cfg.CertWindow)
	if err != nil {
		return target.StatusFailed, target.EncodeResult(map[string]string{"error": err.Error()})
	}
	targetID, executorID := id.Boundary()
	observed, err := sshcredential.Ensure(ctx, client, cfg.API, cfg.Home, targetID, executorID,
		requested.Binding, requested.Owner, requested.PolicyDigest)
	if err != nil {
		return target.StatusFailed, target.EncodeResult(map[string]string{"error": err.Error()})
	}
	return target.StatusSucceeded, target.EncodeResult(observed)
}

func removeSSHCredential(cfg Config, payload string) (status, result string) {
	var requested store.SSHCredentialStep
	if err := json.Unmarshal([]byte(payload), &requested); err != nil {
		return target.StatusFailed, target.EncodeResult(map[string]string{"error": err.Error()})
	}
	if err := sshcredential.Remove(cfg.Home, requested.Binding); err != nil {
		return target.StatusFailed, target.EncodeResult(map[string]string{"error": err.Error()})
	}
	return target.StatusSucceeded, target.EncodeResult(store.SSHCredentialResult{
		Binding: requested.Binding, PolicyDigest: requested.PolicyDigest, Removed: true,
	})
}

func materializeSubjectBinding(cfg Config, payload string) (status, result string) {
	var requested store.SubjectBindingStep
	if err := json.Unmarshal([]byte(payload), &requested); err != nil {
		return target.StatusFailed, target.EncodeResult(map[string]string{"error": err.Error()})
	}
	state, err := subjectbinding.Materialize(cfg.Home, requested.Binding, requested.Generation, requested.Value)
	requested.Value = ""
	if err != nil {
		return target.StatusFailed, target.EncodeResult(map[string]string{"error": err.Error()})
	}
	return target.StatusSucceeded, target.EncodeResult(store.SubjectBindingResult{
		Binding: state.Binding, Generation: state.Generation,
	})
}

func materializeInstallationSecrets(cfg Config, payload string) (status, result string) {
	var requested store.InstallationSecretsStep
	if err := json.Unmarshal([]byte(payload), &requested); err != nil {
		return target.StatusFailed, target.EncodeResult(map[string]string{"error": err.Error()})
	}
	secrets := make(map[string]installationsecret.Secret, len(requested.Secrets))
	for alias, request := range requested.Secrets {
		secrets[alias] = installationsecret.Secret{ID: request.Secret, Generation: request.Generation, Value: request.Value}
	}
	requested.Secrets = nil
	state, err := installationsecret.Materialize(cfg.Home, requested.Deployment, requested.Installation, requested.Agent, secrets)
	clear(secrets)
	if err != nil {
		return target.StatusFailed, target.EncodeResult(map[string]string{"error": err.Error()})
	}
	selected := make(map[string]store.InstallationSecretState, len(state.Secrets))
	for alias, selection := range state.Secrets {
		selected[alias] = store.InstallationSecretState{Secret: selection.Secret, Generation: selection.Generation}
	}
	return target.StatusSucceeded, target.EncodeResult(store.InstallationSecretsResult{
		Generation: state.Generation, Secrets: selected,
	})
}

func removeInstallationSecrets(cfg Config, payload string) (status, result string) {
	var requested store.InstallationSecretsStep
	if err := json.Unmarshal([]byte(payload), &requested); err != nil {
		return target.StatusFailed, target.EncodeResult(map[string]string{"error": err.Error()})
	}
	if err := installationsecret.Remove(cfg.Home, requested.Deployment, requested.Installation); err != nil {
		return target.StatusFailed, target.EncodeResult(map[string]string{"error": err.Error()})
	}
	return target.StatusSucceeded, target.EncodeResult(store.InstallationSecretsResult{Removed: true})
}

func removeSubjectBinding(cfg Config, payload string) (status, result string) {
	var requested store.SubjectBindingStep
	if err := json.Unmarshal([]byte(payload), &requested); err != nil {
		return target.StatusFailed, target.EncodeResult(map[string]string{"error": err.Error()})
	}
	if err := subjectbinding.Remove(cfg.Home, requested.Binding); err != nil {
		return target.StatusFailed, target.EncodeResult(map[string]string{"error": err.Error()})
	}
	return target.StatusSucceeded, target.EncodeResult(store.SubjectBindingResult{
		Binding: requested.Binding, Generation: requested.Generation, Removed: true,
	})
}

func reconcileAgent(ctx context.Context, cfg Config, client *http.Client, payload string) (status, result string) {
	var requested store.SelectionStep
	if err := json.Unmarshal([]byte(payload), &requested); err != nil {
		return target.StatusFailed, target.EncodeResult(operationfailure.FromError("agent-install", err))
	}
	if requested.Configuration == "" || requested.Application != "" {
		return target.StatusFailed, target.EncodeResult(map[string]string{"error": "invalid agent installation request"})
	}
	surface, err := agentinstall.SurfaceForVariant(requested.Variant)
	if err != nil {
		return target.StatusFailed, target.EncodeResult(operationfailure.FromError("agent-install", err))
	}
	if err := remember(cfg, known{Deployment: requested.Deployment, Name: requested.Installation,
		Configuration: requested.Configuration}); err != nil {
		return target.StatusFailed, target.EncodeResult(map[string]string{
			"error": "the local installation inventory was not written: " + err.Error(),
		})
	}
	state, err := agentinstall.Activate(cfg.Home, agentinstall.Request{
		Deployment: requested.Deployment, Installation: requested.Installation,
		Configuration: requested.Configuration, Surface: surface, Version: requested.Version,
		Digest: requested.Digest, SourceCommit: requested.SourceCommit,
		Capabilities: requested.Capabilities, BindingDigest: requested.BindingDigest,
	}, func() (io.ReadCloser, error) {
		body, _, err := fetchArtifact(ctx, client, cfg.API, requested)
		return body, err
	})
	if err != nil {
		return target.StatusFailed, target.EncodeResult(operationfailure.FromError("agent-install", err))
	}
	root := agentinstall.Root(cfg.Home, requested.Deployment, requested.Installation)
	removed, retainErr := agentinstall.Retain(root, state.Selected)
	if retainErr != nil {
		cfg.Log.Warn("agent revision retention failed", "installation", requested.Installation, "error", retainErr)
	}
	return target.StatusSucceeded, target.EncodeResult(store.SelectionResult{
		Selected: state.Selected, SourceCommit: state.SourceCommit,
		Digest: state.Digest, BindingDigest: state.BindingDigest,
		Root: root, Removed: removed,
	})
}

// selectRevision materializes the requested immutable revision and points the
// selector at it. Restart is opt-in; otherwise its existing process owner
// decides when the selected revision is next launched.
func selectRevision(ctx context.Context, cfg Config, client *http.Client, payload string) (status, result string) {
	var requested store.SelectionStep
	if err := json.Unmarshal([]byte(payload), &requested); err != nil {
		return target.StatusFailed, target.EncodeResult(map[string]string{"error": err.Error()})
	}
	platform := runtime.GOOS + "/" + runtime.GOARCH
	variant, err := apppackage.Variant(platform)
	if err != nil || requested.Family != requested.Application || requested.Variant != variant || len(requested.SourceCommit) != 40 {
		return target.StatusFailed, target.EncodeResult(map[string]string{"error": "application package identity, platform or provenance does not match this selection"})
	}
	// The local inventory is what keeps this installation observable after the
	// operation ends, so it is written before anything is materialized: an
	// installation this executor cannot record is one whose running revision
	// it would silently stop reporting.
	if err := remember(cfg, known{Deployment: requested.Deployment, Name: requested.Installation,
		Application: requested.Application}); err != nil {
		return target.StatusFailed, target.EncodeResult(map[string]string{
			"error": "the local installation inventory was not written: " + err.Error(),
		})
	}
	root := apppackage.Root(cfg.Home, requested.Application)
	revision := apppackage.Revision{
		Application: requested.Application, Platform: platform,
		Version: requested.Version, Digest: requested.Digest, SourceCommit: requested.SourceCommit,
	}
	transfer, cancelTransfer := context.WithTimeout(ctx, artifactTransferBudget)
	defer cancelTransfer()
	transfers := 0
	if err := apppackage.Materialize(root, revision, func() (io.ReadCloser, error) {
		if transfers++; transfers > 1 {
			cfg.Log.Warn("artifact transfer interrupted; reopening", "installation", requested.Installation,
				"version", requested.Version, "transfer", transfers)
		}
		body, _, err := fetchArtifact(transfer, client, cfg.API, requested)
		return body, err
	}); err != nil {
		return target.StatusFailed, target.EncodeResult(map[string]string{"error": err.Error()})
	}
	previous, err := apppackage.SelectUpdate(ctx, cfg.Home, requested.Application, requested.Version, requested.RestartOnUpdate)
	if err != nil {
		return target.StatusFailed, target.EncodeResult(map[string]string{"error": err.Error()})
	}
	state, err := apppackage.Observe(cfg.Home, requested.Application)
	if err != nil {
		return target.StatusFailed, target.EncodeResult(map[string]string{"error": err.Error()})
	}
	removed, err := apppackage.Retain(cfg.Home, requested.Application, requested.Version)
	if err != nil {
		cfg.Log.Warn("retention failed", "root", root, "error", err)
	}
	return target.StatusSucceeded, target.EncodeResult(store.SelectionResult{
		Selected: state.Selected, Previous: previous, Running: strings.Join(state.Running, ","),
		Retained: state.Present, Removed: removed, Root: root,
		Digest: state.Digest, SourceCommit: state.SourceCommit,
	})
}

func purgeInstallation(cfg Config, payload string) (status, result string) {
	var requested store.InstallationPurgeStep
	if err := json.Unmarshal([]byte(payload), &requested); err != nil {
		return target.StatusFailed, target.EncodeResult(map[string]string{"error": err.Error()})
	}
	if err := apppackage.Purge(cfg.Home, requested.Application); err != nil {
		return target.StatusFailed, target.EncodeResult(map[string]string{"error": err.Error()})
	}
	if err := forget(cfg, requested.Deployment, requested.Installation); err != nil {
		return target.StatusFailed, target.EncodeResult(map[string]string{"error": err.Error()})
	}
	return target.StatusSucceeded, target.EncodeResult(store.InstallationPurgeResult{Purged: true})
}

func hostServiceManager(cfg Config) hostapp.ServiceManager {
	if cfg.HostServices != nil {
		return cfg.HostServices
	}
	return systemd(cfg)
}

func systemd(cfg Config) hostapp.Systemd {
	manager := hostapp.Systemd{Home: cfg.Home}
	if account, err := user.Current(); err == nil {
		manager.Account = account.Username
	}
	return manager
}

// resumeHostApplications starts what was active before a reboot. The executor
// account may start instances of the platform's template but not enable them.
func resumeHostApplications(cfg Config) {
	installations, err := remembered(cfg)
	if err != nil {
		cfg.Log.Error("local installation inventory unreadable", "error", err)
	}
	for _, installation := range installations {
		if !installation.HostUnit {
			continue
		}
		service := hostapp.Service{Deployment: installation.Deployment, Unit: installation.Name}
		if err := hostServiceManager(cfg).Resume(service); err != nil {
			cfg.Log.Error("host application not resumed", "unit", installation.Name, "error", err)
		}
	}
}

func activateHostApplication(ctx context.Context, cfg Config, client *http.Client, payload string) (status, result string) {
	if runtime.GOOS != "linux" && cfg.HostServices == nil {
		return target.StatusFailed, target.EncodeResult(map[string]string{"error": "host application services require a user/linux executor"})
	}
	var bundle target.Bundle
	if err := json.Unmarshal([]byte(payload), &bundle); err != nil || bundle.HostApplication == nil {
		return target.StatusFailed, target.EncodeResult(map[string]string{"error": "invalid host application activation"})
	}
	application := bundle.HostApplication
	endpoint, found := bundle.RoutedEndpoint(target.Route{Service: application.Name, Endpoint: application.Healthcheck.Endpoint})
	if !found || endpoint.Protocol != contract.ProtocolHTTP {
		return target.StatusFailed, target.EncodeResult(map[string]string{"error": "host application health endpoint is not declared"})
	}
	if endpoint.ContainerPort < contract.HostApplicationPortMin || endpoint.ContainerPort > contract.HostApplicationPortMax {
		return target.StatusFailed, target.EncodeResult(map[string]string{"error": "host application endpoint is outside the reserved loopback range"})
	}
	root := hostapp.ServiceRoot(cfg.Home, bundle.Deployment, bundle.Unit)
	artifact := hostapp.ServiceArtifact{
		Family: application.Artifact.Family, Version: application.Artifact.Version,
		Variant: application.Artifact.Variant, Digest: application.Artifact.Digest,
	}
	selection := store.SelectionStep{Family: artifact.Family, Version: artifact.Version,
		Variant: artifact.Variant, Digest: artifact.Digest}
	if err := hostapp.MaterializeExecutable(root, artifact, func() (io.ReadCloser, error) {
		body, _, err := fetchArtifact(ctx, client, cfg.API, selection)
		return body, err
	}); err != nil {
		return target.StatusFailed, target.EncodeResult(map[string]string{"error": err.Error()})
	}
	previous, _ := hostapp.Selected(root)
	if err := hostapp.SelectService(root, artifact.Version); err != nil {
		return target.StatusFailed, target.EncodeResult(map[string]string{"error": err.Error()})
	}
	service := hostapp.Service{
		Deployment: bundle.Deployment, Unit: bundle.Unit,
		Executable: hostapp.SelectorExecutable(root),
		Arguments:  append([]string(nil), application.Arguments...),
		Endpoint:   application.Healthcheck.Endpoint, Port: endpoint.ContainerPort,
	}
	// Record the revision before process mutation. If service replacement fails
	// halfway through, the next heartbeat must not describe the old live SHA as
	// the process now occupying this endpoint.
	if err := remember(cfg, known{
		Deployment: bundle.Deployment, Name: bundle.Unit, Application: application.Name,
		HostUnit: true, DesiredSHA: bundle.DesiredSHA, Version: artifact.Version,
		Port: endpoint.ContainerPort, HealthPath: application.Healthcheck.ProbePath(),
		HealthResponses: application.Healthcheck.AcceptedResponses(),
	}); err != nil {
		return target.StatusFailed, target.EncodeResult(map[string]string{"error": "the local host application inventory was not written: " + err.Error()})
	}
	if err := hostServiceManager(cfg).Activate(service); err != nil {
		return target.StatusFailed, target.EncodeResult(map[string]string{"error": err.Error()})
	}
	deadline, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	var healthErr error
	for {
		state, inspectErr := hostServiceManager(cfg).Inspect(service)
		if inspectErr == nil && state.Active {
			healthErr = hostapp.Probe(deadline, endpoint.ContainerPort,
				application.Healthcheck.ProbePath(), application.Healthcheck.AcceptedResponses())
			if healthErr == nil {
				break
			}
		} else if inspectErr != nil {
			healthErr = inspectErr
		} else {
			healthErr = errors.New("host service is not active")
		}
		select {
		case <-deadline.Done():
			return target.StatusFailed, target.EncodeResult(map[string]string{"error": "host application did not become healthy: " + healthErr.Error()})
		case <-time.After(250 * time.Millisecond):
		}
	}
	// An operator preloads a revision's images just before activating it, so
	// only a healthy promotion knows every revision a preload was for: the one
	// now selected protects any image it reuses from a superseded release.
	// Release failure leaves material and never fails the activation.
	if previous != artifact.Version {
		running, err := apppackage.RunningRevisions(root)
		var removed []string
		if err == nil {
			removed, err = hostapp.Retain(root, artifact.Version, running, hostapp.UserPodman(cfg.Log))
		}
		if err != nil {
			cfg.Log.Warn("host service retention incomplete", "unit", bundle.Unit, "error", err)
		}
		if len(removed) != 0 {
			cfg.Log.Info("superseded revisions collected", "deployment", bundle.Deployment,
				"installation", bundle.Unit, "removed", strings.Join(removed, ","))
		}
	}
	return target.StatusSucceeded, target.EncodeResult(map[string]any{
		"deployment": bundle.Deployment, "unit": bundle.Unit, "desired_sha": bundle.DesiredSHA,
		"version": artifact.Version, "digest": artifact.Digest, "healthy": true,
	})
}

func retireHostApplication(cfg Config, payload string) (status, result string) {
	var lifecycle target.Lifecycle
	if err := json.Unmarshal([]byte(payload), &lifecycle); err != nil {
		return target.StatusFailed, target.EncodeResult(map[string]string{"error": "malformed host application retirement"})
	}
	service := hostapp.Service{Deployment: lifecycle.Deployment, Unit: lifecycle.Unit}
	if err := hostServiceManager(cfg).Retire(service); err != nil {
		return target.StatusFailed, target.EncodeResult(map[string]string{"error": err.Error()})
	}
	return target.StatusSucceeded, target.EncodeResult(map[string]any{
		"deployment": lifecycle.Deployment, "unit": lifecycle.Unit, "retired": true,
	})
}

func purgeHostApplication(cfg Config, payload string) (status, result string) {
	var lifecycle target.Lifecycle
	if err := json.Unmarshal([]byte(payload), &lifecycle); err != nil {
		return target.StatusFailed, target.EncodeResult(map[string]string{"error": "malformed host application purge"})
	}
	if err := os.RemoveAll(hostapp.ServiceRoot(cfg.Home, lifecycle.Deployment, lifecycle.Unit)); err != nil {
		return target.StatusFailed, target.EncodeResult(map[string]string{"error": err.Error()})
	}
	if err := forget(cfg, lifecycle.Deployment, lifecycle.Unit); err != nil {
		return target.StatusFailed, target.EncodeResult(map[string]string{"error": err.Error()})
	}
	return target.StatusSucceeded, target.EncodeResult(map[string]any{
		"deployment": lifecycle.Deployment, "unit": lifecycle.Unit, "purged": true,
	})
}

func fetchArtifact(ctx context.Context, client *http.Client, api string,
	requested store.SelectionStep) (io.ReadCloser, int64, error) {
	url := fmt.Sprintf("%s/api/v1/artifacts/%s/%s/%s", api,
		requested.Family, requested.Version, requested.Variant)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, 0, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, 0, err
	}
	if resp.StatusCode >= 300 {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		resp.Body.Close()
		return nil, 0, fmt.Errorf("artifact: HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	return resp.Body, resp.ContentLength, nil
}

// retainInstalled collects superseded revisions of everything this executor
// installed, using the same retention each installer already applies after its
// own step. It exists because that step may never repeat: an application that
// stops being deployed would otherwise keep every revision it ever had.
//
// Every failure here preserves material. Retention needs the selected revision
// and, where processes matter, a complete picture of what is running; without
// either, this pass skips the installation and the next one retries.
func retainInstalled(cfg Config) {
	installations, err := remembered(cfg)
	if err != nil {
		cfg.Log.Error("local installation inventory unreadable", "error", err)
		return
	}
	for _, installation := range installations {
		var removed []string
		switch {
		case installation.HostUnit:
			root := hostapp.ServiceRoot(cfg.Home, installation.Deployment, installation.Name)
			selected, err := hostapp.Selected(root)
			if err != nil {
				cfg.Log.Warn("host service revision not selected", "unit", installation.Name, "error", err)
				continue
			}
			running, err := apppackage.RunningRevisions(root)
			if err != nil {
				cfg.Log.Warn("host service revisions not observed", "unit", installation.Name, "error", err)
				continue
			}
			// Only a promotion releases pinned images (see activateHostApplication);
			// here a revision that pins any simply waits for the next one.
			removed, err = hostapp.Retain(root, selected, running, nil)
			if err != nil {
				cfg.Log.Warn("host service retention failed", "unit", installation.Name, "error", err)
				continue
			}
		case installation.Configuration != "":
			root := agentinstall.Root(cfg.Home, installation.Deployment, installation.Name)
			state, err := agentinstall.Observe(cfg.Home, root)
			if err != nil {
				cfg.Log.Warn("agent installation not observed", "installation", installation.Name, "error", err)
				continue
			}
			removed, err = agentinstall.Retain(root, state.Selected)
			if err != nil {
				cfg.Log.Warn("agent revision retention failed", "installation", installation.Name, "error", err)
				continue
			}
		case installation.UserConfiguration != "":
			root := userconfig.Root(cfg.Home, installation.Deployment, installation.Name)
			state, err := userconfig.Observe(cfg.Home, root)
			if err != nil {
				cfg.Log.Warn("user configuration not observed", "installation", installation.Name, "error", err)
				continue
			}
			removed, err = userconfig.Retain(root, state.Selected)
			if err != nil {
				cfg.Log.Warn("user configuration retention failed", "installation", installation.Name, "error", err)
				continue
			}
		default:
			state, err := apppackage.Observe(cfg.Home, installation.Application)
			if err != nil {
				cfg.Log.Warn("installation not observed", "installation", installation.Name, "error", err)
				continue
			}
			if state.Selected == "" {
				cfg.Log.Warn("installation has no selected revision", "installation", installation.Name)
				continue
			}
			removed, err = apppackage.Retain(cfg.Home, installation.Application, state.Selected)
			if err != nil {
				cfg.Log.Warn("retention failed", "installation", installation.Name, "error", err)
				continue
			}
		}
		if len(removed) != 0 {
			cfg.Log.Info("superseded revisions collected", "deployment", installation.Deployment,
				"installation", installation.Name, "removed", strings.Join(removed, ","))
		}
	}
}

// heartbeat reports what this boundary is and what it observes. The observation
// is how the control plane learns that a selected revision has become the
// running one, which happens only when its owner next launches it.
func heartbeat(ctx context.Context, cfg Config, client *http.Client) error {
	if cfg.observationMu != nil {
		cfg.observationMu.Lock()
		defer cfg.observationMu.Unlock()
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	observing, cancelObserving := context.WithTimeout(ctx, heartbeatObservationBudget)
	facts := observe(observing, cfg)
	cancelObserving()
	body, err := json.Marshal(facts)
	if err != nil {
		return err
	}
	sending, cancelSending := context.WithTimeout(ctx, heartbeatSendBudget)
	defer cancelSending()
	req, err := http.NewRequestWithContext(sending, http.MethodPost,
		cfg.API+"/api/v1/executor-heartbeat", bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	if resp.StatusCode >= 300 {
		return fmt.Errorf("executor heartbeat: HTTP %d", resp.StatusCode)
	}
	return nil
}

// observe gathers one sample within ctx. Whatever ctx cuts short is reported
// as not observed, never as a failure of what it was observing.
func observe(ctx context.Context, cfg Config) machine.ExecutorFacts {
	facts := machine.ExecutorFacts{Architecture: runtime.GOARCH}
	facts.OS, facts.Version = localRelease()
	services := hostServiceManager(cfg)
	if cfg.HostServices == nil {
		// Observation must stop with its context even if the system bus stalls.
		manager := systemd(cfg)
		manager.Run = func(name string, args ...string) ([]byte, error) {
			return exec.CommandContext(ctx, name, args...).CombinedOutput()
		}
		services = manager
	}
	if observed, err := sshcredential.Observe(cfg.Home); err == nil {
		facts.SSHCredentials = append(facts.SSHCredentials, observed)
	} else if !errors.Is(err, os.ErrNotExist) {
		cfg.Log.Warn("SSH credential not observed", "binding", contract.BindingSSHInfraAdmin, "error", err)
	}
	for _, binding := range []string{contract.BindingSSHComputerUse, contract.BindingSSHPersonal} {
		if observed, err := sshcredential.ObserveCertificate(cfg.Home, binding); err == nil {
			facts.SSHCredentials = append(facts.SSHCredentials, observed)
		} else if !errors.Is(err, os.ErrNotExist) {
			cfg.Log.Warn("SSH credential not observed", "binding", binding, "error", err)
		}
	}
	installations, err := remembered(cfg)
	if err != nil {
		// An unreadable inventory is reported rather than treated as "no
		// installations": silence here would look exactly like a machine that
		// installs nothing.
		cfg.Log.Error("local installation inventory unreadable", "error", err)
	}
	var processes apppackage.ProcessScan
	if slices.ContainsFunc(installations, func(installation known) bool {
		return installation.Configuration == "" && installation.UserConfiguration == ""
	}) {
		if processes, err = scanProcesses(ctx); err != nil {
			cfg.Log.Warn("processes not observed", "error", err)
		}
	}
	for _, installation := range installations {
		if installation.HostUnit {
			service := hostapp.Service{Deployment: installation.Deployment, Unit: installation.Name}
			state, inspectErr := services.Inspect(service)
			report := target.HealthReport{
				Deployment: installation.Deployment, Unit: installation.Name,
				LiveSHA: installation.DesiredSHA, Status: target.HealthHealthy,
			}
			reason := "host service is active and its loopback healthcheck passed"
			if inspectErr != nil || !state.Active {
				report.Status = target.HealthDegraded
				reason = "host service is not active"
			} else if err := hostapp.Probe(ctx, installation.Port, installation.HealthPath,
				installation.HealthResponses); err != nil {
				report.Status = target.HealthDegraded
				reason = "loopback healthcheck failed"
				if errors.Is(err, hostapp.ErrNonLoopback) {
					reason = hostapp.ErrNonLoopback.Error()
				}
			}
			report.Services = []target.ServiceHealth{{
				Service: installation.Application, Status: report.Status, Reason: reason,
			}}
			// A check the observation budget cut short proves nothing about the
			// service; the previous report stays until it goes stale.
			if report.Status == target.HealthHealthy || ctx.Err() == nil {
				facts.CurrentHealth = append(facts.CurrentHealth, report)
			} else {
				cfg.Log.Warn("host service health not observed", "unit", installation.Name, "error", ctx.Err())
			}
			// Health says the endpoint answers; which revision answers is a
			// separate fact. The service executes through its selector, so a
			// native executable resolves below the exact revision it adopted; an
			// interpreted one is bound to it only by the selector at start.
			root := hostapp.ServiceRoot(cfg.Home, installation.Deployment, installation.Name)
			ingress := processes.Ingress(ctx, root)
			ingress.LoopbackOnly = inspectErr == nil && state.Active && state.LoopbackOnly
			observed := machine.ObservedHostUnit{Deployment: installation.Deployment, Unit: installation.Name, Ingress: &ingress}
			if selected, err := hostapp.Selected(root); err == nil {
				observed.Selected = selected
			} else {
				cfg.Log.Warn("host service revision not selected", "unit", installation.Name, "error", err)
			}
			// Finding no process proves nothing runs only for a service known
			// to be inactive; for an active or uninspectable one the
			// observation missed it.
			if running := ingress.RunningVersions(); running == nil {
				cfg.Log.Warn("host service revisions not observed", "unit", installation.Name)
			} else if len(running) == 0 && (inspectErr != nil || state.Active) {
				ingress.Status = "unknown"
				ingress.Processes = nil
				if version, ok := hostapp.SelectorAdoption(services, service, root); ok {
					observed.Running, observed.RunningObserved = []string{version}, true
				} else {
					cfg.Log.Warn("host service process not found below its root", "unit", installation.Name)
				}
			} else {
				observed.Running, observed.RunningObserved = running, true
			}
			facts.HostUnits = append(facts.HostUnits, observed)
			continue
		}
		if installation.Configuration != "" {
			root := agentinstall.Root(cfg.Home, installation.Deployment, installation.Name)
			state, err := agentinstall.Observe(cfg.Home, root)
			if err != nil {
				cfg.Log.Warn("agent installation not observed", "installation", installation.Name, "error", err)
				facts.Observed = append(facts.Observed, machine.ObservedInstalled{
					Deployment: installation.Deployment, Name: installation.Name,
					Configuration: installation.Configuration,
				})
				continue
			}
			facts.Observed = append(facts.Observed, machine.ObservedInstalled{
				Deployment: installation.Deployment, Name: installation.Name,
				Configuration: installation.Configuration,
				Selected:      state.Selected, SourceCommit: state.SourceCommit,
				Digest: state.Digest, BindingDigest: state.BindingDigest,
			})
			continue
		}
		if installation.UserConfiguration != "" {
			root := userconfig.Root(cfg.Home, installation.Deployment, installation.Name)
			state, err := userconfig.Observe(cfg.Home, root)
			observed := machine.ObservedInstalled{Deployment: installation.Deployment, Name: installation.Name,
				UserConfiguration: installation.UserConfiguration}
			if err != nil {
				cfg.Log.Warn("user configuration not observed", "installation", installation.Name, "error", err)
				facts.Observed = append(facts.Observed, observed)
				continue
			}
			observed.Selected, observed.SourceCommit, observed.Digest = state.Selected, state.SourceCommit, state.Digest
			facts.Observed = append(facts.Observed, observed)
			continue
		}
		state, err := processes.Observe(ctx, cfg.Home, installation.Application)
		if err != nil {
			cfg.Log.Warn("installation not observed", "installation", installation.Name, "error", err)
			facts.Observed = append(facts.Observed, machine.ObservedInstalled{Deployment: installation.Deployment, Name: installation.Name, Selected: state.Selected, SourceCommit: state.SourceCommit, Digest: state.Digest, Ingress: &state.Ingress})
			continue
		}
		facts.Observed = append(facts.Observed, machine.ObservedInstalled{
			Deployment: installation.Deployment, Name: installation.Name,
			Selected: state.Selected, Running: strings.Join(state.Running, ","), RunningObserved: true,
			SourceCommit: state.SourceCommit, Digest: state.Digest, Ingress: &state.Ingress,
		})
	}
	return facts
}

func localRelease() (id, version string) {
	raw, err := os.ReadFile("/etc/os-release")
	if err != nil {
		return runtime.GOOS, "unknown"
	}
	values := map[string]string{}
	for _, line := range strings.Split(string(raw), "\n") {
		key, value, ok := strings.Cut(line, "=")
		if ok {
			values[key] = strings.Trim(strings.TrimSpace(value), `"'`)
		}
	}
	if values["ID"] == "" || values["VERSION_ID"] == "" {
		return runtime.GOOS, "unknown"
	}
	return values["ID"], values["VERSION_ID"]
}

func remembered(cfg Config) ([]known, error) {
	raw, err := os.ReadFile(filepath.Join(cfg.StateDir, installedFile))
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var installations []known
	if err := json.Unmarshal(raw, &installations); err != nil {
		return nil, fmt.Errorf("%s is not a usable installation inventory: %w",
			filepath.Join(cfg.StateDir, installedFile), err)
	}
	return installations, nil
}

// remember adds one installation to the local inventory through a temporary
// file and a rename, so an interrupted write leaves the previous inventory
// intact rather than a truncated one this executor would refuse to read.
func remember(cfg Config, installation known) error {
	current, err := remembered(cfg)
	if err != nil {
		return err
	}
	for index, existing := range current {
		if existing.Deployment == installation.Deployment && existing.Name == installation.Name {
			current[index] = installation
			return writeRemembered(cfg, current)
		}
	}
	return writeRemembered(cfg, append(current, installation))
}

func forget(cfg Config, deployment, name string) error {
	current, err := remembered(cfg)
	if err != nil {
		return err
	}
	kept := current[:0]
	for _, installation := range current {
		if installation.Deployment == deployment && installation.Name == name {
			continue
		}
		kept = append(kept, installation)
	}
	return writeRemembered(cfg, kept)
}

func writeRemembered(cfg Config, installations []known) error {
	body, err := json.MarshalIndent(installations, "", "  ")
	if err != nil {
		return err
	}
	final := filepath.Join(cfg.StateDir, installedFile)
	staged := final + ".writing"
	if err := os.WriteFile(staged, append(body, '\n'), 0o600); err != nil {
		return err
	}
	if err := os.Rename(staged, final); err != nil {
		os.Remove(staged)
		return err
	}
	return nil
}

type step struct {
	OperationID string `json:"operation_id"`
	StepID      string `json:"step_id"`
	Type        string `json:"type"`
	Payload     string `json:"payload"`
}

func poll(ctx context.Context, client *http.Client, api string) (*step, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, api+"/api/v1/poll?wait=25", nil)
	if err != nil {
		return nil, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNoContent {
		return nil, nil
	}
	if resp.StatusCode >= 300 {
		return nil, fmt.Errorf("poll: HTTP %d", resp.StatusCode)
	}
	var delivered step
	if err := json.NewDecoder(resp.Body).Decode(&delivered); err != nil {
		return nil, err
	}
	return &delivered, nil
}

func report(ctx context.Context, client *http.Client, api string, delivered step, status, result string) error {
	response, err := target.ReportResult(ctx, client, api, delivered.OperationID, delivered.StepID, status, result)
	if err == nil && response.PublicTLS != nil {
		return errors.New("executor result cannot authorize public TLS recovery")
	}
	return err
}

func mtlsClient(cfg Config, files target.Files, id *target.Identity) (*http.Client, error) {
	pemBytes, err := os.ReadFile(files.CA)
	if err != nil {
		return nil, err
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(pemBytes) {
		return nil, errors.New("executor: ca.pem contained no certificates")
	}
	serverName := cfg.ServerName
	if serverName == "" {
		serverName = instance.Current().TLSServerName
	}
	return &http.Client{
		Timeout: artifactTransferBudget,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{
				MinVersion:           tls.VersionTLS13,
				RootCAs:              pool,
				ServerName:           serverName,
				GetClientCertificate: id.GetClientCertificate,
			},
			// That patience covers only a download's body. A connection a
			// network interruption left open but silent must not hold the poll
			// lane for the download budget: the handshake and every answer,
			// including the long poll's, start well within these bounds.
			TLSHandshakeTimeout:   10 * time.Second,
			ResponseHeaderTimeout: responseHeaderTimeout,
		},
	}, nil
}

func sleep(ctx context.Context, d time.Duration) {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
	case <-timer.C:
	}
}
