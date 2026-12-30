package machine

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"strconv"

	"github.com/nostreka/wepwawet/internal/apppackage"
	"github.com/nostreka/wepwawet/internal/registry"
	"github.com/nostreka/wepwawet/internal/store"
	"github.com/nostreka/wepwawet/internal/target"
)

// WithArtifactStore attaches the content-addressed byte store an executor
// downloads its host-application revisions through. Executors never hold a
// store credential: the control plane streams the bytes.
func (s *Server) WithArtifactStore(blobs registry.BlobStore) *Server {
	s.blobs = blobs
	return s
}

// ExecutorFacts is one user executor's value-free heartbeat: what it runs on,
// and what it observes about each installation placed on it. The selected and
// the running revision are separate facts, and neither is desired state.
type ExecutorFacts struct {
	OS             string                           `json:"os"`
	Version        string                           `json:"version"`
	Architecture   string                           `json:"architecture"`
	Observed       []ObservedInstalled              `json:"installations,omitempty"`
	HostUnits      []ObservedHostUnit               `json:"host_units,omitempty"`
	CurrentHealth  []target.HealthReport            `json:"current_health,omitempty"`
	SSHCredential  *store.SSHCredentialObservation  `json:"ssh_credential,omitempty"`
	SSHCredentials []store.SSHCredentialObservation `json:"ssh_credentials,omitempty"`
}

// ObservedInstalled is what the executor sees for one installation.
type ObservedInstalled struct {
	Deployment        string `json:"deployment"`
	Name              string `json:"installation"`
	Configuration     string `json:"configuration,omitempty"`
	UserConfiguration string `json:"user_configuration,omitempty"`
	Selected          string `json:"selected,omitempty"`
	Running           string `json:"running,omitempty"`
	SourceCommit      string `json:"source_commit,omitempty"`
	Digest            string `json:"digest,omitempty"`
	BindingDigest     string `json:"binding_digest,omitempty"`
	// RunningObserved reports a completed process observation; without it an
	// empty Running is unknown rather than "nothing runs".
	RunningObserved bool `json:"running_observed,omitempty"`

	Ingress *apppackage.Ingress `json:"runtime_ingress"`
}

// ObservedHostUnit is what the executor sees for one host-application unit it
// owns: the revision its service selector names and, when the process
// observation completed, the revisions executing below the unit's root.
type ObservedHostUnit struct {
	Deployment      string   `json:"deployment"`
	Unit            string   `json:"unit"`
	Selected        string   `json:"selected,omitempty"`
	Running         []string `json:"running,omitempty"`
	RunningObserved bool     `json:"running_observed,omitempty"`

	Ingress *apppackage.Ingress `json:"runtime_ingress"`
}

func (s *Server) executorHeartbeat(w http.ResponseWriter, r *http.Request) {
	targetID, executorID, ok := s.requireCaller(w, r)
	if !ok {
		return
	}
	if executorID == "" {
		writeError(w, http.StatusForbidden, "this is the separately enrolled executor surface")
		return
	}
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<16))
	decoder.DisallowUnknownFields()
	var facts ExecutorFacts
	if err := decoder.Decode(&facts); err != nil || facts.OS == "" || facts.Version == "" ||
		facts.Architecture == "" {
		writeError(w, http.StatusBadRequest, "invalid executor facts")
		return
	}
	if err := s.store.TouchExecutor(targetID, executorID, facts.OS, facts.Version,
		facts.Architecture); err != nil {
		writeError(w, http.StatusInternalServerError, "internal error")
		return
	}
	// The running revision is an observation the executor owns: it changes only
	// when the application is next launched by whoever owns its lifecycle, and
	// the ownership predicate keeps one executor from reporting another's
	// installation.
	for _, observed := range facts.Observed {
		var err error
		if observed.UserConfiguration != "" {
			err = s.store.RecordObservedUserConfiguration(targetID, executorID, observed.Deployment,
				observed.Name, observed.Selected, observed.SourceCommit, observed.Digest)
		} else if observed.Configuration != "" {
			err = s.store.RecordObservedAgentInstallation(targetID, executorID, observed.Deployment,
				observed.Name, observed.Selected, observed.SourceCommit, observed.Digest, observed.BindingDigest)
		} else {
			err = s.store.RecordObservedInstallation(targetID, executorID, observed.Deployment,
				observed.Name, observed.Selected, observed.Running, observed.RunningObserved,
				observed.SourceCommit, observed.Digest)
		}
		if err == nil && observed.Configuration == "" && observed.UserConfiguration == "" && observed.Ingress != nil {
			err = s.store.RecordRuntimeIngress(targetID, executorID, observed.Deployment, observed.Name, "installation", *observed.Ingress)
		}
		if err != nil {
			s.log.Warn("observed revision not recorded", "target", targetID, "executor", executorID,
				"deployment", observed.Deployment, "installation", observed.Name, "error", err)
		}
	}
	for _, observed := range facts.HostUnits {
		if observed.Ingress != nil {
			if err := s.store.RecordRuntimeIngress(targetID, executorID, observed.Deployment, observed.Unit, "unit", *observed.Ingress); err != nil {
				s.log.Warn("observed host unit ingress not recorded", "target", targetID, "executor", executorID,
					"deployment", observed.Deployment, "unit", observed.Unit, "error", err)
			}
		}
		if err := s.store.RecordObservedHostUnit(targetID, executorID, observed.Deployment, observed.Unit,
			observed.Selected, observed.Running, observed.RunningObserved); err != nil {
			s.log.Warn("observed host unit revision not recorded", "target", targetID, "executor", executorID,
				"deployment", observed.Deployment, "unit", observed.Unit, "error", err)
		}
	}
	if len(facts.CurrentHealth) > 0 {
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
		if err := s.store.RecordExecutorCurrentHealth(targetID, executorID, reports); err != nil {
			writeError(w, http.StatusBadRequest, "invalid current health")
			return
		}
	}
	if facts.SSHCredential != nil {
		if err := s.store.RecordSSHCredentialObservation(targetID, executorID, *facts.SSHCredential); err != nil {
			writeError(w, http.StatusBadRequest, "invalid SSH credential observation")
			return
		}
	}
	for _, observed := range facts.SSHCredentials {
		if err := s.store.RecordSSHCredentialObservation(targetID, executorID, observed); err != nil {
			writeError(w, http.StatusBadRequest, "invalid SSH credential observation")
			return
		}
	}
	// A first heartbeat is what tells the control plane which platform variant
	// this boundary needs, so desired state can only be resolved afterwards.
	s.reconcileInstallationsOf(targetID, executorID)
	writeJSON(w, http.StatusOK, map[string]string{"target": targetID, "executor": executorID})
}

// artifact streams one host-application revision to the executor that needs
// it. Authorization is the executor's own desired state: it may read exactly
// the artifacts its installations name, and nothing else in the registry.
func (s *Server) artifact(w http.ResponseWriter, r *http.Request) {
	targetID, executorID, ok := s.requireCaller(w, r)
	if !ok {
		return
	}
	family := r.PathValue("family")
	version := r.PathValue("version")
	variant := r.PathValue("variant")
	if !registry.ValidName(family) || !registry.ValidName(variant) || !registry.ValidVersion(version) {
		writeError(w, http.StatusBadRequest, "family, version and variant must be registry names")
		return
	}
	if s.blobs == nil {
		writeError(w, http.StatusServiceUnavailable, "no artifact store is configured")
		return
	}
	artifact, err := s.store.ArtifactByName(family, version, variant)
	digest := ""
	if err == nil {
		digest = artifact.Digest
	}
	if !s.executorMayRead(targetID, executorID, family, variant, version, digest) {
		writeError(w, http.StatusForbidden, "this artifact is not referenced by this executor")
		return
	}
	if errors.Is(err, store.ErrNotFound) {
		writeError(w, http.StatusNotFound, "unknown artifact")
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal error")
		return
	}
	blob, size, err := s.blobs.Open(r.Context(), artifact.Digest)
	if errors.Is(err, os.ErrNotExist) {
		s.log.Error("artifact bytes missing", "digest", artifact.Digest)
		writeError(w, http.StatusBadGateway, "the artifact store no longer holds these bytes")
		return
	}
	if err != nil {
		s.log.Error("artifact open failed", "digest", artifact.Digest, "error", err)
		writeError(w, http.StatusBadGateway, "the artifact store did not answer")
		return
	}
	defer blob.Close()
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("X-Wepwawet-Digest", artifact.Digest)
	if size >= 0 {
		w.Header().Set("Content-Length", strconv.FormatInt(size, 10))
	}
	if _, err := io.Copy(w, blob); err != nil {
		s.log.Warn("artifact download interrupted", "digest", artifact.Digest, "error", err)
	}
}

func (s *Server) executorMayRead(targetID, executorID, family, variant, version, digest string) bool {
	if allowed, err := s.store.ExecutorMayReadHostArtifact(targetID, executorID,
		family, variant, version, digest); err == nil && allowed {
		return true
	} else if err != nil {
		s.log.Warn("host application artifact lookup failed", "target", targetID, "executor", executorID, "error", err)
	}
	installations, err := s.store.InstallationsOfExecutor(targetID, executorID)
	if err != nil {
		s.log.Warn("installation lookup failed", "target", targetID, "executor", executorID, "error", err)
		return false
	}
	for _, installation := range installations {
		if installation.Family != family || installation.Variant != variant {
			continue
		}
		if installation.DesiredVersion == version && installation.DesiredDigest == digest ||
			installation.LiveVersion == version && installation.LiveDigest == digest {
			return true
		}
	}
	referenced, err := s.store.ActiveSelectionReferencesArtifact(targetID, executorID,
		family, variant, version, digest)
	if err != nil {
		s.log.Warn("selection operation lookup failed", "target", targetID, "executor", executorID,
			"error", err)
		return false
	}
	return referenced
}

// reconcileInstallationsOf recomputes desired state for one execution
// boundary. It is best effort: whatever it cannot queue now is queued by the
// next heartbeat, result or accepted revision.
func (s *Server) reconcileInstallationsOf(targetID, executorID string) {
	installations, err := s.store.InstallationsOfExecutor(targetID, executorID)
	if err != nil {
		s.log.Warn("installation lookup failed", "target", targetID, "executor", executorID, "error", err)
		return
	}
	for _, installation := range installations {
		decisions, err := s.store.ReconcileInstallations(installation.Deployment, "", installation.Name, false)
		if err != nil {
			s.log.Warn("installation reconciliation failed", "deployment", installation.Deployment,
				"installation", installation.Name, "error", err)
			continue
		}
		for _, decision := range decisions {
			if decision.Operation == "" {
				continue
			}
			s.log.Info("installation selection queued", "deployment", decision.Installation.Deployment,
				"installation", decision.Installation.Name, "version", decision.Installation.DesiredVersion,
				"operation", decision.Operation)
		}
	}
}
