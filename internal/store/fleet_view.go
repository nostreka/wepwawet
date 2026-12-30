package store

import (
	"database/sql"
	"encoding/json"
	"errors"
	"time"

	"github.com/nostreka/wepwawet/internal/contract"
)

// FleetView is the value-free fleet projection served to a granted reader. It
// reuses the operator queries behind status, problems and backup points and
// adds nothing that is not already visible to the local operator.
type FleetView struct {
	ObservedAt  string            `json:"observed_at"`
	Targets     []FleetTarget     `json:"targets"`
	Deployments []FleetDeployment `json:"deployments"`
	// Problems need attention; Notices are delivery facts such as an accepted
	// revision that is not live yet, which must never count as an outage.
	Problems []OperatorProblem `json:"problems"`
	Notices  []OperatorProblem `json:"notices"`
	Backups  []FleetBackup     `json:"backups"`
	// BackupCoverage lists every copy the live desired state requires, also
	// one that was never made.
	BackupCoverage []FleetBackupCoverage `json:"backup_coverage"`

	WorkloadGrants []FleetWorkloadGrant `json:"workload_grants"`
}

// FleetViewDocument is the exact document the HTTP fleet route and the local
// reader view print, so a consumer can read either without translation.
type FleetViewDocument struct {
	View string `json:"view"`
	FleetView
}

// Document wraps the projection in its served envelope.
func (v FleetView) Document() FleetViewDocument {
	return FleetViewDocument{View: "fleet", FleetView: v}
}

type FleetTarget struct {
	ID           string          `json:"id"`
	OS           string          `json:"os"`
	OSVersion    string          `json:"os_version"`
	Architecture string          `json:"architecture"`
	EnrolledAt   *string         `json:"enrolled_at"`
	LastSeenAt   *string         `json:"last_seen_at"`
	Connected    bool            `json:"connected"`
	Executors    []FleetExecutor `json:"executors"`
}

type FleetExecutor struct {
	ID           string  `json:"id"`
	Kind         string  `json:"kind"`
	OS           string  `json:"os"`
	OSVersion    string  `json:"os_version"`
	Architecture string  `json:"architecture"`
	EnrolledAt   *string `json:"enrolled_at"`
	LastSeenAt   *string `json:"last_seen_at"`
	Connected    bool    `json:"connected"`
}

type FleetDeployment struct {
	Deployment    string              `json:"deployment"`
	Project       string              `json:"project"`
	DesiredSHA    *string             `json:"desired_sha"`
	DesiredAt     *string             `json:"desired_at"`
	Units         []FleetUnit         `json:"units"`
	Installations []FleetInstallation `json:"installations"`
}

type FleetUnit struct {
	Unit          string          `json:"unit"`
	Target        string          `json:"target"`
	Executor      string          `json:"executor"`
	Runtime       string          `json:"runtime"`
	State         string          `json:"state"`
	LiveSHA       *string         `json:"live_sha"`
	RevisionDrift bool            `json:"revision_drift"`
	Frozen        bool            `json:"frozen"`
	CurrentHealth FleetUnitHealth `json:"current_health"`
	// DesiredSHA is the unit's effective desired revision: a frozen unit's
	// freeze revision, otherwise the deployment's.
	DesiredSHA *string `json:"desired_sha"`
	// The image pins and declared routes come from the accepted summaries of
	// the desired and live revisions; null means that summary is unavailable.
	DesiredImages  []FleetImage         `json:"desired_images"`
	LiveImages     []FleetImage         `json:"live_images"`
	DeclaredRoutes []FleetDeclaredRoute `json:"declared_routes"`
	// Routes are the route and publication hostnames this unit's activation
	// claimed and Publications its live raw listeners: the effective ingress
	// Wepwawet manages. Exposure summarizes them for the unit's runtime.
	Routes          []FleetRouteClaim     `json:"routes"`
	Publications    []FleetPublication    `json:"publications"`
	Exposure        string                `json:"exposure"`
	HostApplication *FleetHostApplication `json:"host_application"`
}

// FleetImage is one accepted image pin with every product source the
// registry reported for that exact package digest; none reported is [].
type FleetImage struct {
	Service      string        `json:"service"`
	PackagePath  string        `json:"package_path"`
	Digest       string        `json:"digest"`
	ReleaseGroup string        `json:"release_group,omitempty"`
	Sources      []FleetSource `json:"sources"`
}

type FleetSource struct {
	Project      string        `json:"project"`
	SourceCommit string        `json:"source_commit"`
	Current      bool          `json:"current,omitempty"`
	PublicInputs []PublicInput `json:"public_inputs,omitempty"`
}

type FleetDeclaredRoute struct {
	Endpoint string   `json:"endpoint"`
	Host     string   `json:"host"`
	Aliases  []string `json:"aliases"`
	Path     string   `json:"path"`
	Exposure string   `json:"exposure"`
	TLS      string   `json:"tls"`
}

type FleetRouteClaim struct {
	Host     string `json:"host"`
	Exposure string `json:"exposure"`
}

type FleetPublication struct {
	Endpoint string `json:"endpoint"`
	Protocol string `json:"protocol"`
	Port     int    `json:"port"`
}

// FleetHostApplication separates a host-application unit's pinned artifact,
// the revision its last activation reported, and what the owning executor
// observes: the selected file and the processes actually executing.
type FleetHostApplication struct {
	Application     string `json:"application"`
	Family          string `json:"family"`
	Variant         string `json:"variant"`
	DesiredVersion  string `json:"desired_version"`
	DesiredDigest   string `json:"desired_digest"`
	LiveVersion     string `json:"live_version"`
	LiveDigest      string `json:"live_digest"`
	SelectedVersion string `json:"selected_version"`
	// RunningVersions is null while the running set is unknown.
	RunningVersions []string `json:"running_versions"`
	ObservedAt      *string  `json:"observed_at"`
	Observation     string   `json:"observation"`

	// StreamHead is the newest publication of the exact registry stream the
	// owning route may deliver, the same head installation resolution picks;
	// null when the stream has none that installations may resolve. The
	// selected source project and commit are the registry provenance of the
	// observed selected identity, "" when that identity is no repository build.
	SelectedSourceProject string         `json:"selected_source_project"`
	SelectedSourceCommit  string         `json:"selected_source_commit"`
	StreamHead            *FleetArtifact `json:"stream_head"`

	RuntimeIngress FleetRuntimeIngress `json:"runtime_ingress"`
}

// FleetArtifact is one repository-built registry artifact of a native stream.
type FleetArtifact struct {
	Version       string `json:"version"`
	Digest        string `json:"digest"`
	SourceCommit  string `json:"source_commit"`
	SourceProject string `json:"source_project"`
}

type FleetUnitHealth struct {
	Status     string                 `json:"status"`
	ObservedAt *string                `json:"observed_at"`
	Reason     string                 `json:"reason"`
	Services   []CurrentHealthService `json:"services"`
}

type FleetInstallation struct {
	Installation   string `json:"installation"`
	Target         string `json:"target"`
	Executor       string `json:"executor"`
	State          string `json:"state"`
	DesiredVersion string `json:"desired_version"`
	LiveVersion    string `json:"live_version"`
	RevisionDrift  bool   `json:"revision_drift"`
	// Kind is application, agent-configuration or user-configuration; the
	// stream is family/variant, release-coupled when Release is set.
	Kind                string  `json:"kind"`
	Application         string  `json:"application"`
	Release             string  `json:"release"`
	Configuration       string  `json:"configuration"`
	UserConfiguration   string  `json:"user_configuration"`
	Family              string  `json:"family"`
	Variant             string  `json:"variant"`
	RestartOnUpdate     bool    `json:"restart_on_update"`
	DesiredDigest       string  `json:"desired_digest"`
	DesiredSourceCommit string  `json:"desired_source_commit"`
	DesiredAt           *string `json:"desired_at"`
	LiveDigest          string  `json:"live_digest"`
	LiveSourceCommit    string  `json:"live_source_commit"`
	LiveAt              *string `json:"live_at"`
	// The selected file and the running processes are separate executor
	// observations; RunningVersions is null unless an application's process
	// observation completed.
	SelectedVersion      string   `json:"selected_version"`
	SelectedDigest       string   `json:"selected_digest"`
	SelectedSourceCommit string   `json:"selected_source_commit"`
	RunningVersions      []string `json:"running_versions"`
	ObservedAt           *string  `json:"observed_at"`
	Observation          string   `json:"observation"`
	// Blocker is why an active installation's desired state cannot resolve.
	Blocker string `json:"blocker"`

	// StreamHead is the newest publication of the exact registry stream the
	// owning route may deliver, the same head installation resolution picks;
	// null when the stream has none that installations may resolve.
	// SelectedSourceProject is the registry repository of the observed
	// selected identity, "" when that identity is no repository build.
	SelectedSourceProject string         `json:"selected_source_project"`
	StreamHead            *FleetArtifact `json:"stream_head"`

	RuntimeIngress *FleetRuntimeIngress `json:"runtime_ingress,omitempty"`
}

// FleetBackup is the latest recorded copy to one destination of one backup
// source, beside the last successful one, so a fresh failure never hides
// behind an older success and a frequent success never hides a failed sibling.
type FleetBackup struct {
	Target        string  `json:"target"`
	Deployment    string  `json:"deployment"`
	Unit          string  `json:"unit"`
	Backup        string  `json:"backup"`
	Source        string  `json:"source"`
	Destination   string  `json:"destination"`
	Outcome       string  `json:"outcome"`
	Category      string  `json:"category"`
	RunKind       string  `json:"run_kind"`
	NominalAt     *string `json:"nominal_at"`
	CompletedAt   string  `json:"completed_at"`
	LastSuccessAt *string `json:"last_success_at"`
	VerifiedAt    *string `json:"verified_at"`
}

// noticeCodes are the problem codes that describe accepted-but-undelivered
// state rather than something failing. A selector that stopped matching the
// finalized installation is a local fault, so selection drift stays a problem.
// A declared intermittent host being offline is expected, not a fault.
var noticeCodes = map[string]bool{
	"unit_revision_drift":         true,
	"unit_retirement_pending":     true,
	"installation_revision_drift": true,
	"target_offline":              true,
}

// FleetView assembles the projection from local readback without preparing or
// reserving any work.
func (s *Store) FleetView() (FleetView, error) {
	now := time.Now().UTC()
	view := FleetView{ObservedAt: now.Format(time.RFC3339), Targets: []FleetTarget{},
		Deployments: []FleetDeployment{}, Problems: []OperatorProblem{}, Notices: []OperatorProblem{}, Backups: []FleetBackup{}}

	targets, err := s.ListTargets()
	if err != nil {
		return FleetView{}, err
	}
	for _, target := range targets {
		if target.RevokedAt.Valid {
			continue
		}
		row := FleetTarget{ID: target.ID, OS: target.OS, OSVersion: target.OSVersion, Architecture: target.Architecture,
			EnrolledAt: nullTime(target.EnrolledAt), LastSeenAt: nullTime(target.LastSeenAt),
			Connected: connected(target.LastSeenAt, now), Executors: []FleetExecutor{}}
		executors, err := s.ListExecutors(target.ID)
		if err != nil {
			return FleetView{}, err
		}
		for _, executor := range executors {
			row.Executors = append(row.Executors, FleetExecutor{ID: executor.ID, Kind: executor.Kind, OS: executor.OS,
				OSVersion: executor.OSVersion, Architecture: executor.Architecture,
				EnrolledAt: nullTime(executor.EnrolledAt), LastSeenAt: nullTime(executor.LastSeenAt),
				Connected: connected(executor.LastSeenAt, now)})
		}
		view.Targets = append(view.Targets, row)
	}

	states, err := s.Status("")
	if err != nil {
		return FleetView{}, err
	}
	claims, err := s.fleetRouteClaims()
	if err != nil {
		return FleetView{}, err
	}
	sources, err := s.fleetSources()
	if err != nil {
		return FleetView{}, err
	}
	summaries := map[string]*contract.Result{}
	summary := func(deployment, sha string) (*contract.Result, error) {
		key := deployment + "\x00" + sha
		if result, found := summaries[key]; found {
			return result, nil
		}
		result, err := s.revisionSummary(deployment, sha)
		summaries[key] = result
		return result, err
	}
	for _, state := range states {
		deployment := FleetDeployment{Deployment: state.Deployment, Project: state.ProjectPath,
			DesiredSHA: nullTime(state.DesiredSHA), DesiredAt: nullTime(state.DesiredAt),
			Units: []FleetUnit{}, Installations: []FleetInstallation{}}
		for _, unit := range state.Units {
			if unit.PurgedAt.Valid {
				continue
			}
			desired := state.DesiredSHA.String
			if unit.Freeze != nil {
				desired = unit.Freeze.Revision
			}
			drift, err := s.UnitRevisionDrift(state.Deployment, unit.Name, desired, unit.LiveSHA.String)
			if err != nil {
				return FleetView{}, err
			}
			row := FleetUnit{Unit: unit.Name, Target: unit.Target, Executor: unit.Executor, Runtime: unit.Runtime,
				State: unit.State, LiveSHA: nullTime(unit.LiveSHA), Frozen: unit.Freeze != nil,
				RevisionDrift: unit.State == UnitActive && unit.LiveSHA.Valid && drift,
				CurrentHealth: FleetUnitHealth{Status: unit.CurrentHealth.Status, ObservedAt: nullTime(unit.CurrentHealth.ObservedAt),
					Reason: unit.CurrentHealth.Reason, Services: []CurrentHealthService{}}}
			if unit.CurrentHealth.Services != nil {
				row.CurrentHealth.Services = unit.CurrentHealth.Services
			}
			row.DesiredSHA = optional(desired)
			// Promotions describe the accepted head. A freeze or a different live
			// workload cannot inherit its choice of an otherwise identical rebuild.
			currentProject := state.ProjectPath
			if desired != state.DesiredSHA.String {
				currentProject = ""
			}
			if desired != "" {
				accepted, err := summary(state.Deployment, desired)
				if err != nil {
					return FleetView{}, err
				}
				if accepted != nil {
					row.DesiredImages = fleetImages(*accepted, unit.Name, currentProject, sources)
					row.DeclaredRoutes = []FleetDeclaredRoute{}
					for _, binding := range accepted.Routes {
						if binding.Unit == unit.Name {
							row.DeclaredRoutes = append(row.DeclaredRoutes, FleetDeclaredRoute{
								Endpoint: binding.Endpoint, Host: binding.Route.Host,
								Aliases: append([]string{}, binding.Route.Aliases...), Path: binding.Route.Path,
								Exposure: binding.Route.Exposure, TLS: binding.Route.TLS})
						}
					}
				}
			}
			if unit.LiveSHA.Valid {
				live, err := summary(state.Deployment, unit.LiveSHA.String)
				if err != nil {
					return FleetView{}, err
				}
				if live != nil {
					if drift {
						currentProject = ""
					}
					row.LiveImages = fleetImages(*live, unit.Name, currentProject, sources)
				}
			}
			row.Routes = []FleetRouteClaim{}
			for _, claim := range claims[state.Deployment] {
				// A legacy claim not yet attributed to a unit counts for every
				// unit of its deployment on that target, erring towards public.
				if claim.unit == unit.Name || claim.unit == "" && claim.target == unit.Target {
					row.Routes = append(row.Routes, FleetRouteClaim{Host: claim.host, Exposure: claim.exposure})
				}
			}
			row.Publications = []FleetPublication{}
			for _, publication := range unit.Publications {
				row.Publications = append(row.Publications, FleetPublication{Endpoint: publication.Endpoint,
					Protocol: publication.Protocol, Port: publication.Port})
			}
			confined := unit.Runtime == "compose"
			if unit.Runtime == "host-application" {
				head, selected, err := s.fleetStream(unit.HostFamily, unit.HostVariant, unit.HostSelectedVersion, "")
				if err != nil {
					return FleetView{}, err
				}
				ingress, err := s.fleetRuntimeIngress(state.Deployment, unit.Name, "unit", now)
				if err != nil {
					return FleetView{}, err
				}
				confined = ingress.LoopbackOnly && ingress.Observation == "current"
				row.HostApplication = &FleetHostApplication{RuntimeIngress: ingress, Application: unit.HostApplication,
					Family: unit.HostFamily, Variant: unit.HostVariant,
					DesiredVersion: unit.HostVersion, DesiredDigest: unit.HostDigest,
					LiveVersion: unit.LiveHostVersion, LiveDigest: unit.LiveHostDigest,
					SelectedVersion: unit.HostSelectedVersion,
					RunningVersions: observedVersions(unit.HostRunningObserved, unit.HostRunningVersions),
					ObservedAt:      nullTime(unit.HostObservedAt), Observation: observation(unit.HostObservedAt, now),
					SelectedSourceProject: selected.SourceProject, SelectedSourceCommit: selected.SourceCommit,
					StreamHead: head}
			}
			row.Exposure = fleetExposure(unit, row.Routes, confined)
			deployment.Units = append(deployment.Units, row)
		}
		for _, installation := range state.Installations {
			kind := "application"
			if installation.Configuration != "" {
				kind = "agent-configuration"
			} else if installation.UserConfiguration != "" {
				kind = "user-configuration"
			}
			blocker := ""
			if installation.State == InstallationActive {
				resolution, err := s.ResolveInstallation(state.Deployment, installation.Name)
				if err != nil {
					return FleetView{}, err
				}
				blocker = resolution.Blocker
			}
			head, selected, err := s.fleetStream(installation.Family, installation.Variant,
				installation.SelectedVersion, installation.ObservedDigest)
			if err != nil {
				return FleetView{}, err
			}
			var ingress *FleetRuntimeIngress
			if kind == "application" {
				observed, err := s.fleetRuntimeIngress(state.Deployment, installation.Name, "installation", now)
				if err != nil {
					return FleetView{}, err
				}
				ingress = &observed
			}
			deployment.Installations = append(deployment.Installations, FleetInstallation{RuntimeIngress: ingress,
				Installation: installation.Name, Target: installation.TargetID, Executor: installation.ExecutorID,
				State: installation.State, DesiredVersion: installation.DesiredVersion, LiveVersion: installation.LiveVersion,
				RevisionDrift: installation.State == UnitActive &&
					(installation.DesiredVersion != installation.LiveVersion || installation.DesiredDigest != installation.LiveDigest),
				Kind: kind, Application: installation.Application, Release: installation.Release,
				Configuration: installation.Configuration, UserConfiguration: installation.UserConfiguration,
				Family: installation.Family, Variant: installation.Variant, RestartOnUpdate: installation.RestartOnUpdate,
				DesiredDigest: installation.DesiredDigest, DesiredSourceCommit: installation.DesiredSourceCommit,
				DesiredAt: nullTime(installation.DesiredAt), LiveDigest: installation.LiveDigest,
				LiveSourceCommit: installation.LiveSourceCommit, LiveAt: nullTime(installation.LiveAt),
				SelectedVersion: installation.SelectedVersion, SelectedDigest: installation.ObservedDigest,
				SelectedSourceCommit: installation.ObservedSourceCommit,
				RunningVersions: observedVersions(kind == "application" && installation.RunningObserved,
					splitVersions(installation.RunningVersion)),
				ObservedAt: nullTime(installation.ObservedAt), Observation: observation(installation.ObservedAt, now),
				Blocker: blocker, SelectedSourceProject: selected.SourceProject, StreamHead: head})
		}
		view.Deployments = append(view.Deployments, deployment)
	}

	problems, err := s.OperatorProblems("")
	if err != nil {
		return FleetView{}, err
	}
	for _, problem := range problems {
		if noticeCodes[problem.Code] {
			view.Notices = append(view.Notices, problem)
		} else {
			view.Problems = append(view.Problems, problem)
		}
	}

	backups, err := s.fleetBackups()
	if err != nil {
		return FleetView{}, err
	}
	view.Backups = backups
	view.BackupCoverage, err = s.fleetBackupCoverage(states, targets, backups)
	if err != nil {
		return FleetView{}, err
	}
	view.WorkloadGrants, err = s.fleetWorkloadGrants()
	if err != nil {
		return FleetView{}, err
	}
	return view, nil
}

func connected(seen sql.NullString, now time.Time) bool {
	stamp, ok := freshHealthTime(seen, now)
	return ok && now.Sub(stamp) <= currentHealthWindow
}

// observation classifies an executor observation by the same window as a
// connected boundary: current, stale, or absent when it never reported.
func observation(observedAt sql.NullString, now time.Time) string {
	switch {
	case !observedAt.Valid:
		return "absent"
	case connected(observedAt, now):
		return "current"
	default:
		return "stale"
	}
}

// observedVersions is null while the running set is unknown, so "nothing
// runs" is only ever claimed by a completed process observation.
func observedVersions(observed bool, versions []string) []string {
	if !observed {
		return nil
	}
	return append([]string{}, versions...)
}

// fleetExposure summarizes the ingress Wepwawet manages for one live unit. A
// public claim is authoritative for any runtime. Without one, the answer
// depends on what the runtime can open by itself: Compose cannot bind a host
// port or join the host network, so its claims are its complete host
// listeners and an empty set is none. The same holds for a host application
// its executor currently observes behind the loopback-only filter; any other
// host application may bind any address and stays unknown. Neither case rules
// out a tunnel a workload opens itself; that ingress is outside Wepwawet.
func fleetExposure(unit Unit, claims []FleetRouteClaim, confined bool) string {
	if unit.State != UnitActive || !unit.LiveSHA.Valid {
		return "unknown"
	}
	private := false
	for _, claim := range claims {
		if claim.Exposure == contract.ExposurePublic {
			return contract.ExposurePublic
		}
		private = private || claim.Exposure == contract.ExposurePrivate
	}
	switch {
	case !confined:
		return "unknown"
	case private:
		return contract.ExposurePrivate
	default:
		return "none"
	}
}

// fleetStream reads the newest publication of one exact registry stream, kept
// only when installation resolution may select it (a repository build with an
// exact source commit), and the registry provenance of one observed selected
// identity. An empty digest matches the selected version alone.
func (s *Store) fleetStream(family, variant, selected, digest string) (*FleetArtifact, FleetArtifact, error) {
	if family == "" || variant == "" {
		return nil, FleetArtifact{}, nil
	}
	var head *FleetArtifact
	newest, err := scanGenericArtifact(s.db.QueryRow(genericArtifactSelect+
		` WHERE family = ? AND variant = ? ORDER BY id DESC LIMIT 1`, family, variant))
	if err != nil && !errors.Is(err, ErrNotFound) {
		return nil, FleetArtifact{}, err
	}
	if err == nil && repositoryBuilt(newest) {
		head = &FleetArtifact{Version: newest.Version, Digest: newest.Digest,
			SourceCommit: newest.SourceCommit, SourceProject: newest.RepositoryPath}
	}
	if selected == "" {
		return head, FleetArtifact{}, nil
	}
	chosen, err := s.ArtifactByName(family, selected, variant)
	if errors.Is(err, ErrNotFound) {
		return head, FleetArtifact{}, nil
	}
	if err != nil {
		return nil, FleetArtifact{}, err
	}
	if !repositoryBuilt(chosen) || digest != "" && chosen.Digest != digest {
		return head, FleetArtifact{}, nil
	}
	return head, FleetArtifact{Version: chosen.Version, Digest: chosen.Digest,
		SourceCommit: chosen.SourceCommit, SourceProject: chosen.RepositoryPath}, nil
}

func repositoryBuilt(artifact GenericArtifact) bool {
	return artifact.Origin == OriginRepositoryBuild && len(artifact.SourceCommit) == 40
}

// revisionSummary reads the value-free accepted summary of one exact revision;
// nil reports that no valid summary is recorded for it.
func (s *Store) revisionSummary(deployment, sha string) (*contract.Result, error) {
	var detail string
	err := s.db.QueryRow(`SELECT r.validation_detail FROM deployment_revisions r
		JOIN deployments d ON d.id = r.deployment_id
		WHERE d.name = ? AND r.commit_sha = ? AND r.validation_status = 'valid'`, deployment, sha).Scan(&detail)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var result contract.Result
	if err := json.Unmarshal([]byte(detail), &result); err != nil {
		return nil, err
	}
	return &result, nil
}

// fleetImages selects one unit's image pins. A single-unit summary from before
// pins named their unit belongs to that unit.
func fleetImages(result contract.Result, unit, currentProject string, sources map[string][]Artifact) []FleetImage {
	pins := map[string]contract.ArtifactPin{}
	for _, pin := range result.Artifacts {
		pins[pin.PackagePath+"@"+pin.Digest] = pin
	}
	out := []FleetImage{}
	for _, image := range result.Images {
		if image.Unit != unit && !(image.Unit == "" && len(result.Units) == 1 && result.Units[0].Name == unit) {
			continue
		}
		key := image.PackagePath + "@" + image.Digest
		// Several services may consume one followed package. Match its declared
		// promotion service, never a shared build candidate from a sibling pin.
		pin := pins[key]
		if pin.Unit != "" && pin.Unit != unit {
			pin = contract.ArtifactPin{} // Followed in another unit only.
		}
		entry := FleetImage{Service: image.Service, PackagePath: image.PackagePath, Digest: image.Digest,
			ReleaseGroup: pin.ReleaseGroup, Sources: []FleetSource{}}
		for _, report := range sources[key] {
			current := currentProject != "" && report.DeploymentRepositoryPath == currentProject &&
				pin.Service != "" && report.Service == pin.Service && report.Unit == pin.Unit && report.PromotionState == PromotionCurrent
			entry.Sources = append(entry.Sources, FleetSource{
				Project: report.RepositoryPath, SourceCommit: report.SourceCommit,
				Current: current, PublicInputs: report.PublicInputs,
			})
		}
		out = append(out, entry)
	}
	return out
}

// fleetSources indexes every reported product source by exact package digest.
func (s *Store) fleetSources() (map[string][]Artifact, error) {
	reports, err := s.queryArtifacts(artifactSelect + ` ORDER BY a.package_path, a.digest, r.project_path, a.source_commit`)
	if err != nil {
		return nil, err
	}
	out := map[string][]Artifact{}
	for _, report := range reports {
		key := report.PackagePath + "@" + report.Digest
		out[key] = append(out[key], report)
	}
	return out, nil
}

type fleetRouteClaim struct{ unit, target, host, exposure string }

// fleetRouteClaims groups the deployment-owned hostname claims by deployment.
func (s *Store) fleetRouteClaims() (map[string][]fleetRouteClaim, error) {
	rows, err := s.db.Query(`SELECT deployment, unit, target_id, host, exposure FROM target_routes
		WHERE deployment <> '' ORDER BY host`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string][]fleetRouteClaim{}
	for rows.Next() {
		var deployment string
		var claim fleetRouteClaim
		if err := rows.Scan(&deployment, &claim.unit, &claim.target, &claim.host, &claim.exposure); err != nil {
			return nil, err
		}
		out[deployment] = append(out[deployment], claim)
	}
	return out, rows.Err()
}

// fleetBackups folds recorded points newest first into one row per source and
// destination, keeping only sources that still exist: active units and
// unrevoked targets.
func (s *Store) fleetBackups() ([]FleetBackup, error) {
	rows, err := s.db.Query(`SELECT p.target_id, p.deployment, p.unit, p.backup_id, p.source, d.destination, d.outcome,
		d.category, p.run_kind, p.nominal_at, p.completed_at, d.verified_at
		FROM backup_points p JOIN backup_point_destinations d ON d.point_id = p.point_id
		WHERE (p.deployment = '' AND EXISTS (SELECT 1 FROM targets t WHERE t.id = p.target_id AND t.revoked_at IS NULL))
		   OR (p.deployment <> '' AND EXISTS (SELECT 1 FROM units u JOIN deployments dep ON dep.id = u.deployment_id
				WHERE dep.name = p.deployment AND u.name = p.unit AND u.state = ? AND u.purged_at IS NULL))
		ORDER BY p.completed_at DESC, p.point_id, d.position`, UnitActive)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	type key struct{ target, deployment, unit, backup, source, destination string }
	index := map[key]int{}
	out := []FleetBackup{}
	for rows.Next() {
		var row FleetBackup
		var nominal, verified string
		if err := rows.Scan(&row.Target, &row.Deployment, &row.Unit, &row.Backup, &row.Source, &row.Destination,
			&row.Outcome, &row.Category, &row.RunKind, &nominal, &row.CompletedAt, &verified); err != nil {
			return nil, err
		}
		id := key{row.Target, row.Deployment, row.Unit, row.Backup, row.Source, row.Destination}
		position, seen := index[id]
		if !seen {
			row.NominalAt = optional(nominal)
			row.VerifiedAt = optional(verified)
			index[id] = len(out)
			out = append(out, row)
			position = len(out) - 1
		}
		if row.Outcome == StatusSucceeded && out[position].LastSuccessAt == nil {
			completed := row.CompletedAt
			out[position].LastSuccessAt = &completed
		}
	}
	return out, rows.Err()
}

func optional(value string) *string {
	if value == "" {
		return nil
	}
	return &value
}
