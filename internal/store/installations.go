package store

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"sort"

	"github.com/nostreka/wepwawet/internal/agentinstall"
	"github.com/nostreka/wepwawet/internal/apppackage"
	"github.com/nostreka/wepwawet/internal/userconfig"
)

// OpInstallationSelect materializes and atomically selects one immutable
// host-application revision. It never starts, stops or restarts anything.
const OpInstallationSelect = "installation.select"
const OpAgentReconcile = "agent.reconcile"
const OpUserConfigurationReconcile = "user-configuration.reconcile"
const (
	OpHostApplicationActivate = "host-application.activate"
	OpHostApplicationRetire   = "host-application.retire"
	OpHostApplicationPurge    = "host-application.purge"
)

// Installation lifecycle states, mirroring a unit's two-stage withdrawal: an
// active declaration cannot simply disappear from a document.
const (
	InstallationActive  = "active"
	InstallationRetired = "retired"
)

var (
	// ErrActiveInstallationRemoval refuses to drop an installation that is
	// still active; retirement is the visible first step.
	ErrActiveInstallationRemoval = errors.New("an active installation cannot be removed; retire it first")
	// ErrInstallationMovement refuses to relabel where an installation lives.
	ErrInstallationMovement = errors.New("moving an installation to another execution boundary is not implemented")
)

// Installation is one typed host application, agent configuration, or ordinary
// user configuration: declared state, resolved artifact, and observations.
type Installation struct {
	Deployment            string
	Name                  string
	Application           string
	Release               string
	Configuration         string
	UserConfiguration     string
	RequestedCapabilities []string
	RequestedBindings     []string
	// RequestedSecrets maps a local alias to a supplied secret of the same
	// deployment; the executor materializes exactly these aliases.
	RequestedSecrets   map[string]string
	TargetID           string
	ExecutorID         string
	ExecutorLastSeenAt sql.NullString
	State              string
	RestartOnUpdate    bool

	Family               string
	Variant              string
	DesiredVersion       string
	DesiredDigest        string
	DesiredSourceCommit  string
	DesiredBindingDigest string
	DesiredAt            sql.NullString
	LiveVersion          string
	LiveDigest           string
	LiveSourceCommit     string
	LiveBindingDigest    string
	LiveAt               sql.NullString
	// SelectedVersion and RunningVersion are what the executor observes: which
	// revision the selector names, and which one the application is executing.
	// Neither is desired or live state; a selector that stops matching live is
	// drift this control plane repairs rather than adopts. RunningObserved
	// reports that the executor completed its process observation, so an empty
	// RunningVersion means nothing runs rather than that nobody could tell.
	SelectedVersion       string
	RunningVersion        string
	RunningObserved       bool
	ObservedAt            sql.NullString
	ObservedSourceCommit  string
	ObservedDigest        string
	ObservedBindingDigest string
}

// SelectionStep is the credential-free payload of one selection operation.
type SelectionStep struct {
	Deployment        string   `json:"deployment"`
	Installation      string   `json:"installation"`
	Application       string   `json:"application,omitempty"`
	Family            string   `json:"family"`
	Variant           string   `json:"variant"`
	Version           string   `json:"version"`
	Digest            string   `json:"digest"`
	Configuration     string   `json:"configuration,omitempty"`
	UserConfiguration string   `json:"user_configuration,omitempty"`
	Capabilities      []string `json:"capabilities,omitempty"`
	RestartOnUpdate   bool     `json:"restart_on_update"`
	SourceCommit      string   `json:"source_commit,omitempty"`
	BindingDigest     string   `json:"binding_digest,omitempty"`
}

// ActiveSelectionReferencesArtifact reports whether one queued or running
// selection in this executor's lane names the exact immutable artifact. The
// operation payload stays authoritative for the attempt after desired state
// advances, until that attempt becomes terminal.
func (s *Store) ActiveSelectionReferencesArtifact(targetID, executorID, family, variant,
	version, digest string) (bool, error) {
	rows, err := s.db.Query(`SELECT COALESCE(st.payload, '') FROM operations o
        JOIN steps st ON st.operation_id = o.id
		WHERE o.target_id = ? AND o.executor_id = ? AND o.type IN (?, ?, ?)
		AND o.status IN (?, ?)`, targetID, executorID, OpInstallationSelect,
		OpAgentReconcile, OpUserConfigurationReconcile, StatusQueued, StatusRunning)
	if err != nil {
		return false, err
	}
	defer rows.Close()
	for rows.Next() {
		var payload string
		if err := rows.Scan(&payload); err != nil {
			return false, err
		}
		var step SelectionStep
		if json.Unmarshal([]byte(payload), &step) != nil {
			continue
		}
		if step.Family == family && step.Variant == variant && step.Version == version &&
			step.Digest == digest {
			return true, nil
		}
	}
	return false, rows.Err()
}

// SelectionResult separates the exact selected package identity from the
// revision still running under the application's existing process owner.
type SelectionResult struct {
	Selected      string   `json:"selected"`
	Previous      string   `json:"previous,omitempty"`
	Running       string   `json:"running,omitempty"`
	Retained      []string `json:"retained,omitempty"`
	Removed       []string `json:"removed,omitempty"`
	Root          string   `json:"root,omitempty"`
	SourceCommit  string   `json:"source_commit,omitempty"`
	Digest        string   `json:"digest,omitempty"`
	BindingDigest string   `json:"binding_digest,omitempty"`
}

// replaceInstallations reconciles the declared installations of one accepted
// revision. Placement is immutable while the identity exists, and an active
// declaration must be retired before it may disappear.
func replaceInstallations(tx *sql.Tx, deploymentID int64, declared []Installation) error {
	rows, err := tx.Query(`SELECT name, target_id, executor_id, state, live_version, desired_version, application, configuration, user_configuration
        FROM installations WHERE deployment_id = ?`, deploymentID)
	if err != nil {
		return err
	}
	type current struct{ target, executor, state, live, desired, application, configuration, userConfiguration string }
	existing := map[string]current{}
	for rows.Next() {
		var name string
		var row current
		if err := rows.Scan(&name, &row.target, &row.executor, &row.state, &row.live, &row.desired, &row.application, &row.configuration, &row.userConfiguration); err != nil {
			rows.Close()
			return err
		}
		existing[name] = row
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}

	// A queued purge owns the material until its terminal result. A revision
	// cannot reactivate, relabel or drop its declaration in that window.
	var purging int
	if err := tx.QueryRow(`SELECT COUNT(*) FROM operations o JOIN steps st ON st.operation_id = o.id
		WHERE o.type = 'installation.purge' AND o.status IN ('queued', 'running')
		AND json_extract(st.payload, '$.deployment') = (SELECT name FROM deployments WHERE id = ?)`, deploymentID).Scan(&purging); err != nil {
		return err
	}
	if purging != 0 {
		return fmt.Errorf("installation purge is in progress: %w", ErrBusy)
	}
	declaredNames := map[string]struct{}{}
	for _, installation := range declared {
		state := installation.State
		if state == "" {
			state = InstallationActive
		}
		if row, placed := existing[installation.Name]; placed &&
			(row.target != installation.TargetID || row.executor != installation.ExecutorID) {
			return fmt.Errorf("installation %q is placed on %s/%s and this revision declares %s/%s: %w",
				installation.Name, row.target, row.executor,
				installation.TargetID, installation.ExecutorID, ErrInstallationMovement)
		}
		if row, found := existing[installation.Name]; found &&
			(row.application != installation.Application || row.configuration != installation.Configuration ||
				row.userConfiguration != installation.UserConfiguration) {
			return fmt.Errorf("installation %q cannot change application, configuration or user configuration; remove its existing identity first", installation.Name)
		}
		if installation.Application != "" {
			var owners int
			if err := tx.QueryRow(`SELECT COUNT(*) FROM installations WHERE target_id = ? AND executor_id = ? AND application = ?
				AND NOT (deployment_id = ? AND name = ?)`, installation.TargetID, installation.ExecutorID, installation.Application,
				deploymentID, installation.Name).Scan(&owners); err != nil {
				return err
			}
			if owners != 0 {
				return fmt.Errorf("application %q already has an installation on %s/%s", installation.Application, installation.TargetID, installation.ExecutorID)
			}
		}
		if installation.UserConfiguration != "" {
			var owners int
			if err := tx.QueryRow(`SELECT COUNT(*) FROM installations WHERE target_id = ? AND executor_id = ? AND user_configuration = ?
				AND NOT (deployment_id = ? AND name = ?)`, installation.TargetID, installation.ExecutorID, installation.UserConfiguration,
				deploymentID, installation.Name).Scan(&owners); err != nil {
				return err
			}
			if owners != 0 {
				return fmt.Errorf("user configuration %q already has an installation on %s/%s", installation.UserConfiguration, installation.TargetID, installation.ExecutorID)
			}
		}
		declaredNames[installation.Name] = struct{}{}
		sort.Strings(installation.RequestedCapabilities)
		capabilities, err := json.Marshal(installation.RequestedCapabilities)
		if err != nil {
			return err
		}
		sort.Strings(installation.RequestedBindings)
		bindings, err := json.Marshal(installation.RequestedBindings)
		if err != nil {
			return err
		}
		if installation.RequestedSecrets == nil {
			installation.RequestedSecrets = map[string]string{}
		}
		secrets, err := json.Marshal(installation.RequestedSecrets)
		if err != nil {
			return err
		}
		if _, err := tx.Exec(`INSERT INTO installations
			(deployment_id, name, application, release, configuration, user_configuration, requested_capabilities, requested_bindings, requested_secrets, target_id, executor_id, state, restart_on_update)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
			ON CONFLICT (deployment_id, name) DO UPDATE SET
				application = excluded.application, release = excluded.release,
				configuration = excluded.configuration,
				user_configuration = excluded.user_configuration,
				requested_capabilities = excluded.requested_capabilities,
				requested_bindings = excluded.requested_bindings,
				requested_secrets = excluded.requested_secrets, state = excluded.state,
				restart_on_update = excluded.restart_on_update`,
			deploymentID, installation.Name, installation.Application, installation.Release,
			installation.Configuration, installation.UserConfiguration,
			string(capabilities), string(bindings), string(secrets),
			installation.TargetID, installation.ExecutorID, state, installation.RestartOnUpdate); err != nil {
			return err
		}
	}
	for name, row := range existing {
		if _, declared := declaredNames[name]; declared {
			continue
		}
		if row.state == InstallationActive {
			return fmt.Errorf("installation %q: %w", name, ErrActiveInstallationRemoval)
		}
		if row.application != "" && (row.live != "" || row.desired != "") {
			return fmt.Errorf("installation %q still owns installed material; purge it before removing its declaration", name)
		}
		if _, err := tx.Exec(`DELETE FROM installations WHERE deployment_id = ? AND name = ?`,
			deploymentID, name); err != nil {
			return err
		}
	}
	return nil
}

// InstallationsOf returns the installations of one deployment.
func (s *Store) InstallationsOf(deployment string) ([]Installation, error) {
	return s.installations(`WHERE d.name = ?`, deployment)
}

// Installations returns every declared installation.
func (s *Store) Installations() ([]Installation, error) { return s.installations(``) }

// InstallationsOfExecutor returns the installations placed on one execution
// boundary.
func (s *Store) InstallationsOfExecutor(targetID, executorID string) ([]Installation, error) {
	return s.installations(`WHERE i.target_id = ? AND i.executor_id = ?`, targetID, executorID)
}

func (s *Store) installations(where string, args ...any) ([]Installation, error) {
	rows, err := s.db.Query(`SELECT d.name, i.name, i.application, i.release, i.configuration, i.user_configuration, i.requested_capabilities, i.requested_bindings, i.requested_secrets,
		i.target_id, i.executor_id, e.last_seen_at, i.state, i.restart_on_update,
		i.family, i.variant, i.desired_version, i.desired_digest, i.desired_at,
		i.desired_source_commit, i.desired_binding_digest,
		i.live_version, i.live_digest, i.live_at, i.live_source_commit, i.live_binding_digest,
		i.selected_version, i.running_version, i.running_observed, i.observed_at,
		i.observed_source_commit, i.observed_digest, i.observed_binding_digest
		FROM installations i JOIN deployments d ON d.id = i.deployment_id
		LEFT JOIN executors e ON e.target_id = i.target_id AND e.id = i.executor_id `+where+
		` ORDER BY d.name, i.name`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Installation
	for rows.Next() {
		var installation Installation
		var capabilities, bindings, secrets string
		if err := rows.Scan(&installation.Deployment, &installation.Name, &installation.Application,
			&installation.Release, &installation.Configuration, &installation.UserConfiguration, &capabilities, &bindings, &secrets,
			&installation.TargetID, &installation.ExecutorID, &installation.ExecutorLastSeenAt,
			&installation.State, &installation.RestartOnUpdate,
			&installation.Family, &installation.Variant, &installation.DesiredVersion,
			&installation.DesiredDigest, &installation.DesiredAt, &installation.DesiredSourceCommit,
			&installation.DesiredBindingDigest, &installation.LiveVersion,
			&installation.LiveDigest, &installation.LiveAt, &installation.LiveSourceCommit,
			&installation.LiveBindingDigest, &installation.SelectedVersion,
			&installation.RunningVersion, &installation.RunningObserved, &installation.ObservedAt,
			&installation.ObservedSourceCommit, &installation.ObservedDigest,
			&installation.ObservedBindingDigest); err != nil {
			return nil, err
		}
		if err := json.Unmarshal([]byte(capabilities), &installation.RequestedCapabilities); err != nil {
			return nil, err
		}
		if err := json.Unmarshal([]byte(bindings), &installation.RequestedBindings); err != nil {
			return nil, err
		}
		if err := json.Unmarshal([]byte(secrets), &installation.RequestedSecrets); err != nil {
			return nil, err
		}
		out = append(out, installation)
	}
	return out, rows.Err()
}

// Reconciliation is what one pass decided about one installation.
type Reconciliation struct {
	Installation Installation
	Operation    string
	Reason       string
}

// InstallationResolution is the read-only decision shared by automatic
// reconciliation, operator review and reviewed execution.
type InstallationResolution struct {
	Installation Installation
	Artifact     GenericArtifact
	Executor     Executor
	Operation    string
	Payload      string
	Blocker      string
}

type installationResolutionGuard struct {
	Deployment        string   `json:"deployment"`
	Installation      string   `json:"installation"`
	Application       string   `json:"application,omitempty"`
	Configuration     string   `json:"configuration,omitempty"`
	UserConfiguration string   `json:"user_configuration,omitempty"`
	Release           string   `json:"release,omitempty"`
	State             string   `json:"state"`
	RestartOnUpdate   bool     `json:"restart_on_update"`
	Target            string   `json:"target"`
	Executor          string   `json:"executor"`
	ExecutorKind      string   `json:"executor_kind,omitempty"`
	Architecture      string   `json:"architecture,omitempty"`
	Capabilities      []string `json:"capabilities"`
	RequestedCaps     []string `json:"requested_capabilities"`
	RequestedBinding  []string `json:"requested_bindings"`
	Family            string   `json:"family,omitempty"`
	Variant           string   `json:"variant,omitempty"`
	ArtifactID        int64    `json:"artifact_id,omitempty"`
	Version           string   `json:"version,omitempty"`
	Digest            string   `json:"digest,omitempty"`
	SourceCommit      string   `json:"source_commit,omitempty"`
	BindingDigest     string   `json:"binding_digest,omitempty"`
	Blocker           string   `json:"blocker,omitempty"`
}

func (r InstallationResolution) guard() installationResolutionGuard {
	return installationResolutionGuard{
		Deployment: r.Installation.Deployment, Installation: r.Installation.Name,
		Application: r.Installation.Application, Configuration: r.Installation.Configuration,
		UserConfiguration: r.Installation.UserConfiguration,
		Release:           r.Installation.Release, State: r.Installation.State, RestartOnUpdate: r.Installation.RestartOnUpdate,
		Target: r.Installation.TargetID, Executor: r.Installation.ExecutorID,
		ExecutorKind: r.Executor.Kind, Architecture: r.Executor.Architecture,
		Capabilities:     canonicalStrings(r.Executor.Capabilities),
		RequestedCaps:    canonicalStrings(r.Installation.RequestedCapabilities),
		RequestedBinding: canonicalStrings(r.Installation.RequestedBindings),
		Family:           r.Artifact.Family, Variant: r.Artifact.Variant, ArtifactID: r.Artifact.ID,
		Version: r.Artifact.Version, Digest: r.Artifact.Digest,
		SourceCommit:  r.Artifact.SourceCommit,
		BindingDigest: r.Installation.DesiredBindingDigest, Blocker: r.Blocker,
	}
}

// ResolveInstallation resolves one exact installation without writing desired
// selection state or queueing work.
func (s *Store) ResolveInstallation(deployment, name string) (InstallationResolution, error) {
	return resolveInstallationFor(s.db, deployment, name)
}

func resolveInstallationFor(q querier, deployment, name string) (InstallationResolution, error) {
	installation, err := installationFor(q, deployment, name)
	if err != nil {
		return InstallationResolution{}, err
	}
	resolution := InstallationResolution{Installation: installation}
	if installation.State != InstallationActive {
		resolution.Blocker = "installation is not active"
		return resolution, nil
	}
	executor, err := executorFor(q, installation.TargetID, installation.ExecutorID)
	if errors.Is(err, ErrNotFound) {
		resolution.Blocker = "executor " + installation.TargetID + "/" + installation.ExecutorID + " is not registered"
		return resolution, nil
	}
	if err != nil {
		return InstallationResolution{}, err
	}
	resolution.Executor = executor
	if installation.RestartOnUpdate && (installation.Application == "" || (executor.Kind != KindUserMacOS && executor.Kind != KindUserLinux)) {
		resolution.Blocker = "restart_on_update requires an application installation on a user/linux or user/macos executor"
		return resolution, nil
	}
	if executor.Architecture == "" {
		resolution.Blocker = "executor has not reported its architecture yet"
		return resolution, nil
	}
	if installation.Configuration != "" && !executor.Has(CapabilityAgentInstallation) {
		resolution.Blocker = "executor does not hold agent-installation"
		return resolution, nil
	}
	if installation.UserConfiguration != "" && !executor.Has(CapabilityUserConfiguration) {
		resolution.Blocker = "executor does not hold user-configuration"
		return resolution, nil
	}
	if installation.Application != "" && !executor.Has(CapabilityHostApplication) {
		resolution.Blocker = "executor does not hold host-application"
		return resolution, nil
	}
	variant, family := "", ""
	if installation.Configuration != "" {
		variant, err = agentinstall.Variant(executor.Kind)
		family = "agent-" + installation.Configuration
	} else if installation.UserConfiguration != "" {
		variant, err = userconfig.Variant(executor.Kind)
		family = "config-" + installation.UserConfiguration
	} else {
		var platform string
		platform, err = apppackage.Platform(executor.Kind, executor.Architecture)
		if err == nil {
			variant, err = apppackage.Variant(platform)
		}
		family = installation.Application
	}
	if err != nil {
		resolution.Blocker = err.Error()
		return resolution, nil
	}
	var artifact GenericArtifact
	if installation.Release != "" {
		artifact, err = artifactForRelease(q, installation.Deployment, installation.Release, family, variant)
	} else {
		artifact, err = scanGenericArtifact(q.QueryRow(genericArtifactSelect+
			` WHERE family = ? AND variant = ? ORDER BY id DESC LIMIT 1`, family, variant))
	}
	if errors.Is(err, ErrNotFound) {
		resolution.Blocker = "no " + family + "/" + variant + " artifact has been published yet"
		if installation.Release != "" {
			resolution.Blocker = "no " + family + "/" + variant + " artifact from release " +
				installation.Release + " source commit has been published yet"
		}
		return resolution, nil
	}
	if errors.Is(err, ErrReleaseUnresolved) {
		resolution.Blocker = "release " + installation.Release + " does not resolve to one current source commit"
		return resolution, nil
	}
	if err != nil {
		return InstallationResolution{}, err
	}
	resolution.Artifact = artifact
	if artifact.Origin != OriginRepositoryBuild || len(artifact.SourceCommit) != 40 {
		resolution.Blocker = "installations require repository-build provenance with an exact source commit"
		return resolution, nil
	}
	bindingDigest := ""
	if installation.Configuration != "" {
		bindingDigest = agentinstall.BindingDigest()
	}
	resolution.Installation.Family = family
	resolution.Installation.Variant = variant
	resolution.Installation.DesiredVersion = artifact.Version
	resolution.Installation.DesiredDigest = artifact.Digest
	resolution.Installation.DesiredSourceCommit = artifact.SourceCommit
	resolution.Installation.DesiredBindingDigest = bindingDigest
	resolution.Operation = OpInstallationSelect
	if installation.Configuration != "" {
		resolution.Operation = OpAgentReconcile
	} else if installation.UserConfiguration != "" {
		resolution.Operation = OpUserConfigurationReconcile
	}
	payload, err := json.Marshal(SelectionStep{
		Deployment: installation.Deployment, Installation: installation.Name,
		Application: installation.Application, Family: family, Variant: variant,
		Version: artifact.Version, Digest: artifact.Digest, Configuration: installation.Configuration,
		UserConfiguration: installation.UserConfiguration,
		Capabilities:      installation.RequestedCapabilities, RestartOnUpdate: installation.RestartOnUpdate,
		SourceCommit:  artifact.SourceCommit,
		BindingDigest: bindingDigest,
	})
	if err != nil {
		return InstallationResolution{}, err
	}
	resolution.Payload = string(payload)
	return resolution, nil
}

func installationFor(q querier, deployment, name string) (Installation, error) {
	var installation Installation
	var capabilities, bindings, secrets string
	err := q.QueryRow(`SELECT deployment.name, installation.name, installation.application,
		installation.release, installation.configuration, installation.user_configuration, installation.requested_capabilities,
		installation.requested_bindings, installation.requested_secrets, installation.target_id, installation.executor_id,
		executor.last_seen_at,
		installation.state, installation.restart_on_update, installation.family, installation.variant, installation.desired_version,
		installation.desired_digest, installation.desired_at, installation.desired_source_commit, installation.desired_binding_digest,
		installation.live_version, installation.live_digest, installation.live_at, installation.live_source_commit,
		installation.live_binding_digest, installation.selected_version, installation.running_version,
		installation.running_observed, installation.observed_at, installation.observed_source_commit, installation.observed_digest, installation.observed_binding_digest
		FROM installations installation JOIN deployments deployment ON deployment.id = installation.deployment_id
		LEFT JOIN executors executor ON executor.target_id = installation.target_id AND executor.id = installation.executor_id
		WHERE deployment.name = ? AND installation.name = ?`, deployment, name).Scan(
		&installation.Deployment, &installation.Name, &installation.Application, &installation.Release,
		&installation.Configuration, &installation.UserConfiguration, &capabilities, &bindings, &secrets, &installation.TargetID,
		&installation.ExecutorID, &installation.ExecutorLastSeenAt, &installation.State, &installation.RestartOnUpdate,
		&installation.Family, &installation.Variant, &installation.DesiredVersion,
		&installation.DesiredDigest, &installation.DesiredAt, &installation.DesiredSourceCommit,
		&installation.DesiredBindingDigest, &installation.LiveVersion, &installation.LiveDigest,
		&installation.LiveAt, &installation.LiveSourceCommit, &installation.LiveBindingDigest,
		&installation.SelectedVersion, &installation.RunningVersion, &installation.RunningObserved,
		&installation.ObservedAt, &installation.ObservedSourceCommit, &installation.ObservedDigest, &installation.ObservedBindingDigest)
	if errors.Is(err, sql.ErrNoRows) {
		return Installation{}, ErrNotFound
	}
	if err != nil {
		return Installation{}, err
	}
	if err := json.Unmarshal([]byte(capabilities), &installation.RequestedCapabilities); err != nil {
		return Installation{}, err
	}
	if err := json.Unmarshal([]byte(bindings), &installation.RequestedBindings); err != nil {
		return Installation{}, err
	}
	if err := json.Unmarshal([]byte(secrets), &installation.RequestedSecrets); err != nil {
		return Installation{}, err
	}
	return installation, nil
}

func executorFor(q querier, targetID, executorID string) (Executor, error) {
	return scanExecutor(q.QueryRow(executorSelect+` WHERE target_id = ? AND id = ?`, targetID, executorID))
}

func artifactForRelease(q querier, deployment, release, family, variant string) (GenericArtifact, error) {
	rows, err := q.Query(`SELECT artifact.repository_id, artifact.source_commit
		FROM deployment_artifact_pins pin
		JOIN deployments deployment ON deployment.id = pin.deployment_id
		JOIN repositories deployment_repository ON deployment_repository.deployment_id = deployment.id
		LEFT JOIN product_artifacts artifact ON artifact.id = (
			SELECT candidate.id FROM product_artifacts candidate
			WHERE candidate.deployment_repository_id = deployment_repository.id
			AND candidate.unit = pin.unit AND candidate.service = pin.service AND candidate.package_path = pin.package_path
			AND candidate.digest = pin.digest AND candidate.promotion_state = ?
			ORDER BY candidate.updated_at DESC, candidate.id DESC LIMIT 1)
		WHERE deployment.name = ? AND pin.release_group = ?
		ORDER BY pin.service, pin.package_path`, PromotionCurrent, deployment, release)
	if err != nil {
		return GenericArtifact{}, err
	}
	var repositoryID int64
	var sourceCommit string
	found := false
	for rows.Next() {
		var rowRepository sql.NullInt64
		var rowCommit sql.NullString
		if err := rows.Scan(&rowRepository, &rowCommit); err != nil {
			rows.Close()
			return GenericArtifact{}, err
		}
		if !rowRepository.Valid || !rowCommit.Valid || rowCommit.String == "" {
			rows.Close()
			return GenericArtifact{}, ErrReleaseUnresolved
		}
		if found && (repositoryID != rowRepository.Int64 || sourceCommit != rowCommit.String) {
			rows.Close()
			return GenericArtifact{}, ErrReleaseUnresolved
		}
		found, repositoryID, sourceCommit = true, rowRepository.Int64, rowCommit.String
	}
	if err := rows.Close(); err != nil {
		return GenericArtifact{}, err
	}
	if !found {
		return GenericArtifact{}, ErrReleaseUnresolved
	}
	return scanGenericArtifact(q.QueryRow(genericArtifactSelect+
		` WHERE family = ? AND variant = ? AND origin = ? AND repository_id = ? AND source_commit = ?
		ORDER BY id DESC LIMIT 1`, family, variant, OriginRepositoryBuild, repositoryID, sourceCommit))
}

// ReconcileInstallations recomputes the desired revision of every matching
// active installation and queues one selection wherever desired and live
// differ. Empty deployment, application or name each match everything, so the
// same pass serves an accepted revision, a new artifact publication and an
// operator retry.
//
// Desired state is resolved, never authored: the executor's own kind and
// reported architecture pick the platform variant. The artifact stream's
// current head normally picks the exact version and digest; a release-coupled
// application instead uses the repository and source commit proven by accepted
// grouped release pins.
//
// A selection that already failed at the desired revision is not repeated on
// its own. Failure leaves desired new, live old and the failed operation
// visible, and the fix goes forward through `installation activate` (force) or
// a newer revision; retrying it every heartbeat would bury the real failure
// under thousands of identical ones.
func (s *Store) ReconcileInstallations(deployment, family, name string, force bool) ([]Reconciliation, error) {
	where := `WHERE i.state = 'active'`
	var args []any
	if deployment != "" {
		where += ` AND d.name = ?`
		args = append(args, deployment)
	}
	if family != "" {
		where += ` AND (i.application = ? OR 'agent-' || i.configuration = ? OR 'config-' || i.user_configuration = ?)`
		args = append(args, family, family, family)
	}
	if name != "" {
		where += ` AND i.name = ?`
		args = append(args, name)
	}
	declared, err := s.installations(where, args...)
	if err != nil {
		return nil, err
	}
	var out []Reconciliation
	for _, installation := range declared {
		decision := Reconciliation{Installation: installation}
		resolution, err := resolveInstallationFor(s.db, installation.Deployment, installation.Name)
		if err != nil {
			return nil, err
		}
		if resolution.Blocker != "" {
			decision.Reason = resolution.Blocker
			out = append(out, decision)
			continue
		}
		resolved := resolution.Installation
		// Desired state is rewritten only when it actually changes, so
		// desired_at keeps meaning "since when is this the desired revision"
		// rather than "when did a pass last run".
		if installation.Family != resolved.Family || installation.Variant != resolved.Variant ||
			installation.DesiredVersion != resolved.DesiredVersion || installation.DesiredDigest != resolved.DesiredDigest ||
			installation.DesiredSourceCommit != resolved.DesiredSourceCommit || installation.DesiredBindingDigest != resolved.DesiredBindingDigest {
			if _, err := s.db.Exec(`UPDATE installations SET family = ?, variant = ?,
				desired_version = ?, desired_digest = ?, desired_at = ?, desired_source_commit = ?, desired_binding_digest = ?
				WHERE deployment_id = (SELECT id FROM deployments WHERE name = ?) AND name = ?
				AND state = 'active' AND application = ? AND configuration = ? AND user_configuration = ?`,
				resolved.Family, resolved.Variant, resolved.DesiredVersion, resolved.DesiredDigest, now(),
				resolved.DesiredSourceCommit, resolved.DesiredBindingDigest,
				installation.Deployment, installation.Name, installation.Application, installation.Configuration,
				installation.UserConfiguration); err != nil {
				return nil, err
			}
		}
		decision.Installation = resolved
		// Live is this control plane's own record of what it selected. The
		// selector the executor last observed is a separate fact, and when the
		// two disagree the installation is not live at all: something changed
		// or removed the selection locally, and the selection runs again. The
		// observation timestamp is what makes an absent selector drift rather
		// than silence, because a boundary that has never reported yet must
		// not be treated as one reporting nothing.
		drifted := installation.ObservedAt.Valid && (installation.SelectedVersion != resolved.DesiredVersion ||
			installation.ObservedSourceCommit != resolved.DesiredSourceCommit || installation.ObservedDigest != resolved.DesiredDigest ||
			installation.ObservedBindingDigest != resolved.DesiredBindingDigest)
		if !force && !drifted && installation.LiveVersion == resolved.DesiredVersion &&
			installation.LiveDigest == resolved.DesiredDigest &&
			installation.LiveSourceCommit == resolved.DesiredSourceCommit &&
			installation.LiveBindingDigest == resolved.DesiredBindingDigest {
			decision.Reason = "live"
			out = append(out, decision)
			continue
		}
		if drifted {
			decision.Reason = "selector observed at " + installation.SelectedVersion
		}
		if !force {
			failed, err := s.selectionFailedAt(installation, resolved.DesiredVersion)
			if err != nil {
				return nil, err
			}
			if failed {
				decision.Reason = "the last selection of this revision failed; retry with installation activate"
				out = append(out, decision)
				continue
			}
		}
		queued, err := s.queueInstallationSelection(decision.Installation, resolution.Operation, resolution.Payload)
		if errors.Is(err, ErrBusy) {
			// At most one selection is in flight per installation. The result
			// of the running one reconciles against the then current desired
			// state, so an offline executor advances straight to the newest
			// revision instead of replaying every intermediate one.
			decision.Reason = "a selection is already in flight"
			out = append(out, decision)
			continue
		}
		if err != nil {
			return nil, err
		}
		decision.Operation = queued.ID
		out = append(out, decision)
	}
	return out, nil
}

// queueInstallationSelection rechecks the assignment in the transaction that
// reserves the lane. A reconciliation read before retirement cannot reinstall
// material after a later purge has finished.
func (s *Store) queueInstallationSelection(installation Installation, typ, payload string) (Operation, error) {
	tx, err := s.db.Begin()
	if err != nil {
		return Operation{}, err
	}
	defer tx.Rollback()
	var matches int
	err = tx.QueryRow(`SELECT COUNT(*) FROM installations
		WHERE deployment_id = (SELECT id FROM deployments WHERE name = ?) AND name = ?
		AND target_id = ? AND executor_id = ? AND application = ? AND configuration = ? AND user_configuration = ?
		AND state = 'active' AND restart_on_update = ? AND desired_version = ? AND desired_digest = ?
		AND desired_source_commit = ? AND desired_binding_digest = ?`,
		installation.Deployment, installation.Name, installation.TargetID, installation.ExecutorID,
		installation.Application, installation.Configuration, installation.UserConfiguration, installation.RestartOnUpdate, installation.DesiredVersion,
		installation.DesiredDigest, installation.DesiredSourceCommit, installation.DesiredBindingDigest).Scan(&matches)
	if err != nil {
		return Operation{}, err
	}
	if matches != 1 {
		return Operation{}, ErrBusy
	}
	queued, err := queueOperationTx(tx, installation.TargetID, installation.ExecutorID, typ, payload)
	if err != nil {
		return Operation{}, err
	}
	return queued, tx.Commit()
}

// QueueOperatorInstallation resolves, records desired selection and queues one
// reviewed repeat in a single transaction after revalidating its exact review.
func (s *Store) QueueOperatorInstallation(submissionID string) (Operation, error) {
	tx, err := s.db.Begin()
	if err != nil {
		return Operation{}, err
	}
	defer tx.Rollback()
	if err := validateOperatorActionSubmission(tx, submissionID); err != nil {
		return Operation{}, err
	}
	var raw string
	if err := tx.QueryRow(`SELECT review.request_json FROM operator_action_submissions submission
		JOIN operator_action_reviews review ON review.id = submission.review_id
		WHERE submission.id = ?`, submissionID).Scan(&raw); err != nil {
		return Operation{}, err
	}
	var request OperatorActionRequest
	if err := json.Unmarshal([]byte(raw), &request); err != nil {
		return Operation{}, err
	}
	resolution, err := resolveInstallationFor(tx, request.Deployment, request.Installation)
	if err != nil {
		return Operation{}, err
	}
	if resolution.Blocker != "" {
		return Operation{}, ErrOperatorActionBlocked
	}
	installation := resolution.Installation
	updated, err := tx.Exec(`UPDATE installations SET family = ?, variant = ?, desired_version = ?,
		desired_digest = ?, desired_at = ?, desired_source_commit = ?, desired_binding_digest = ?
		WHERE deployment_id = (SELECT id FROM deployments WHERE name = ?) AND name = ?
		AND state = 'active' AND target_id = ? AND executor_id = ?`, installation.Family,
		installation.Variant, installation.DesiredVersion, installation.DesiredDigest, now(),
		installation.DesiredSourceCommit, installation.DesiredBindingDigest, installation.Deployment,
		installation.Name, installation.TargetID, installation.ExecutorID)
	if err != nil {
		return Operation{}, err
	}
	if count, err := updated.RowsAffected(); err != nil {
		return Operation{}, err
	} else if count != 1 {
		return Operation{}, ErrOperatorActionStale
	}
	queued, err := queueOperationTx(tx, installation.TargetID, installation.ExecutorID,
		resolution.Operation, resolution.Payload)
	if err != nil {
		return Operation{}, err
	}
	if err := linkOperatorActionOperation(tx, submissionID, queued.ID, ""); err != nil {
		return Operation{}, err
	}
	return queued, tx.Commit()
}

// selectionFailedAt reports whether this installation's most recent selection
// failed at exactly this revision.
func (s *Store) selectionFailedAt(installation Installation, version string) (bool, error) {
	typ := OpInstallationSelect
	if installation.Configuration != "" {
		typ = OpAgentReconcile
	} else if installation.UserConfiguration != "" {
		typ = OpUserConfigurationReconcile
	}
	rows, err := s.db.Query(`SELECT o.status, COALESCE(st.payload, '') FROM operations o
        JOIN steps st ON st.operation_id = o.id
        WHERE o.target_id = ? AND o.executor_id = ? AND o.type = ?
        ORDER BY o.created_at DESC, o.id DESC LIMIT 50`,
		installation.TargetID, installation.ExecutorID, typ)
	if err != nil {
		return false, err
	}
	defer rows.Close()
	for rows.Next() {
		var status, payload string
		if err := rows.Scan(&status, &payload); err != nil {
			return false, err
		}
		var step SelectionStep
		if json.Unmarshal([]byte(payload), &step) != nil {
			continue
		}
		if step.Deployment != installation.Deployment || step.Installation != installation.Name {
			continue
		}
		return status == StatusFailed && step.Version == version, rows.Err()
	}
	return false, rows.Err()
}

// promoteInstallation advances an installation's live revision after its
// selection succeeded, and records the running revision the executor observed.
// A failed selection leaves desired new and live old for a forward fix.
func promoteInstallation(tx *sql.Tx, operationID, status, result string) error {
	var typ, payload string
	err := tx.QueryRow(`SELECT o.type, COALESCE(s.payload, '') FROM operations o
        JOIN steps s ON s.operation_id = o.id WHERE o.id = ?`, operationID).Scan(&typ, &payload)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrNotFound
	}
	if err != nil {
		return err
	}
	if typ == OpInstallationPurge {
		return promoteInstallationPurge(tx, operationID, status, result)
	}
	if (typ != OpInstallationSelect && typ != OpAgentReconcile && typ != OpUserConfigurationReconcile) || status != StatusSucceeded {
		return nil
	}
	var step SelectionStep
	if err := json.Unmarshal([]byte(payload), &step); err != nil {
		return fmt.Errorf("selection payload: %w", err)
	}
	var reported SelectionResult
	if err := json.Unmarshal([]byte(result), &reported); err != nil {
		return fmt.Errorf("selection result: %w", err)
	}
	if reported.Selected != step.Version {
		return fmt.Errorf("selection result names revision %q, not the requested %q",
			reported.Selected, step.Version)
	}
	if typ == OpInstallationSelect && (reported.Digest != step.Digest || reported.SourceCommit != step.SourceCommit) {
		return errors.New("application selection readback does not match requested content")
	}
	if typ == OpAgentReconcile && (reported.SourceCommit != step.SourceCommit || reported.Digest != step.Digest || reported.BindingDigest != step.BindingDigest) {
		return errors.New("agent reconcile readback does not match requested content and bindings")
	}
	if typ == OpUserConfigurationReconcile && (reported.SourceCommit != step.SourceCommit || reported.Digest != step.Digest) {
		return errors.New("user configuration readback does not match requested content")
	}
	_, err = tx.Exec(`UPDATE installations SET live_version = ?, live_digest = ?, live_at = ?,
		live_source_commit = ?, live_binding_digest = ?, selected_version = ?, running_version = ?,
		running_observed = ?, observed_at = ?,
		observed_source_commit = ?, observed_digest = ?, observed_binding_digest = ?
		WHERE deployment_id = (SELECT id FROM deployments WHERE name = ?) AND name = ?`,
		step.Version, step.Digest, now(), reported.SourceCommit, reported.BindingDigest,
		reported.Selected, reported.Running, typ == OpInstallationSelect, now(),
		reported.SourceCommit, reported.Digest, reported.BindingDigest,
		step.Deployment, step.Installation)
	return err
}

func (s *Store) RecordObservedAgentInstallation(targetID, executorID, deployment, name,
	selected, sourceCommit, digest, bindingDigest string) error {
	_, err := s.db.Exec(`UPDATE installations SET selected_version = ?, observed_source_commit = ?,
		observed_digest = ?, observed_binding_digest = ?, observed_at = ?
		WHERE deployment_id = (SELECT id FROM deployments WHERE name = ?) AND name = ?
		AND target_id = ? AND executor_id = ?`, selected, sourceCommit, digest, bindingDigest,
		now(), deployment, name, targetID, executorID)
	return err
}

func (s *Store) RecordObservedUserConfiguration(targetID, executorID, deployment, name,
	selected, sourceCommit, digest string) error {
	_, err := s.db.Exec(`UPDATE installations SET selected_version = ?, observed_source_commit = ?,
		observed_digest = ?, observed_binding_digest = '', observed_at = ?
		WHERE deployment_id = (SELECT id FROM deployments WHERE name = ?) AND name = ?
		AND target_id = ? AND executor_id = ? AND user_configuration <> ''`, selected, sourceCommit,
		digest, now(), deployment, name, targetID, executorID)
	return err
}

// RecordObservedInstallation stores what an executor observes: which revision
// its selector names and which one the application is executing. Both are
// observations, never desired or live state — the running one changes when the
// application is next launched by whoever owns its lifecycle, and a selector
// that stops matching live is drift the next reconciliation repairs.
// runningObserved is false when the executor could not complete its process
// observation, which leaves the running revision unknown.
func (s *Store) RecordObservedInstallation(targetID, executorID, deployment, name,
	selected, running string, runningObserved bool, sourceCommit, digest string) error {
	_, err := s.db.Exec(`UPDATE installations SET selected_version = ?, running_version = ?,
        running_observed = ?, observed_at = ?, observed_source_commit = ?, observed_digest = ?
        WHERE deployment_id = (SELECT id FROM deployments WHERE name = ?) AND name = ?
        AND target_id = ? AND executor_id = ?`,
		selected, running, runningObserved, now(), sourceCommit, digest, deployment, name, targetID, executorID)
	return err
}
