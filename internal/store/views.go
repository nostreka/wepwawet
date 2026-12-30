package store

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/nostreka/wepwawet/internal/contract"
)

// RevisionResult reads the value-free summary retained when an exact revision
// was accepted. Frozen units use this snapshot to explain their effective state.
func (s *Store) RevisionResult(deploymentID int64, sha string) (contract.Result, error) {
	var detail string
	err := s.db.QueryRow(`SELECT validation_detail FROM deployment_revisions WHERE deployment_id=? AND commit_sha=? AND validation_status='valid'`, deploymentID, sha).Scan(&detail)
	if errors.Is(err, sql.ErrNoRows) {
		return contract.Result{}, ErrNotFound
	}
	if err != nil {
		return contract.Result{}, err
	}
	var result contract.Result
	if err := json.Unmarshal([]byte(detail), &result); err != nil {
		return contract.Result{}, err
	}
	return result, nil
}

const (
	SubjectRepository = "repository"
	SubjectDeployment = "deployment"
	SubjectUnit       = "unit"
	SubjectResource   = "resource"
)

// ErrScope reports a subject outside the authenticated repository binding.
var ErrScope = errors.New("subject is outside the repository scope")

// ViewSubject selects one repository-scoped read subject. Deployment is always
// the authenticated repository's attachment; Unit and Resource narrow it.
type ViewSubject struct {
	Kind       string `json:"kind"`
	Deployment string `json:"-"`
	Unit       string `json:"-"`
	Resource   string `json:"-"`
	Identity   string `json:"identity"`
}

// ViewResource is one value-free logical identity split into desired, live and
// known runtime facts. The maps are authored here rather than projected from
// rows, keeping credentials, operation payloads and results outside the view.
type ViewResource struct {
	Identity string         `json:"identity"`
	Kind     string         `json:"kind"`
	Desired  map[string]any `json:"desired,omitempty"`
	Live     map[string]any `json:"live,omitempty"`
	Runtime  map[string]any `json:"runtime,omitempty"`
}

// StatusView is the scoped status response shared by the other read views.
type StatusView struct {
	Subject    ViewSubject    `json:"subject"`
	Repository ViewResource   `json:"repository"`
	Resources  []ViewResource `json:"resources"`
}

// Diagnostic is one actionable, stable and sanitized problem.
type Diagnostic struct {
	Code     string         `json:"code"`
	Resource string         `json:"resource"`
	Facts    map[string]any `json:"facts,omitempty"`
}

// HistoryEvent is one bounded operation or state transition. Facts are closed
// value-free metadata; operation payloads and results are deliberately absent.
type HistoryEvent struct {
	At          string         `json:"at"`
	Kind        string         `json:"kind"`
	Resource    string         `json:"resource"`
	Status      string         `json:"status,omitempty"`
	OperationID string         `json:"operation_id,omitempty"`
	Facts       map[string]any `json:"facts,omitempty"`
}

// ScopedStatus returns current desired, live and known runtime facts for one
// subject inside repository's exact binding scope.
func (s *Store) ScopedStatus(repository Repository, subject ViewSubject) (StatusView, error) {
	return s.scopedStatus(repository, subject, nil)
}

// scopedStatus can reuse the deployment already read by the operator projection.
// The public scope validation and resource selection still apply.
func (s *Store) scopedStatus(repository Repository, subject ViewSubject, current *Status) (StatusView, error) {
	if err := scopeSubject(repository, &subject); err != nil {
		return StatusView{}, err
	}
	view := StatusView{
		Subject: subject,
		Repository: ViewResource{
			Identity: fmt.Sprintf("repository/%s/%d", repository.Forge, repository.ProjectID),
			Kind:     SubjectRepository,
			Desired: map[string]any{
				"project_path": repository.ProjectPath, "default_branch": repository.DefaultBranch,
				"capabilities": repository.Capabilities(), "deployment": repository.Deployment,
			},
		},
		Resources: []ViewResource{},
	}
	if subject.Kind == SubjectRepository {
		view.Resources = append(view.Resources, view.Repository)
		artifacts, err := s.repositoryArtifacts(repository.ID)
		if err != nil {
			return StatusView{}, err
		}
		view.Resources = append(view.Resources, artifacts...)
		if repository.DeploymentID != 0 {
			telemetry, _, _, err := s.telemetryResources(repository.Deployment)
			if err != nil {
				return StatusView{}, err
			}
			view.Resources = append(view.Resources, telemetry...)
		}
		return selectResources(view, subject)
	}

	if current == nil {
		rows, err := s.Status(repository.Deployment)
		if err != nil {
			return StatusView{}, err
		}
		if len(rows) != 1 {
			return StatusView{}, ErrNotFound
		}
		current = &rows[0]
	}
	secretStates := map[string]string{}
	for _, declaration := range current.Secrets {
		secretStates[declaration.SecretID] = declaration.State
	}
	desired := map[string]any{}
	desiredResult := contract.Result{}
	if current.DesiredSHA.Valid {
		desired["desired_sha"] = current.DesiredSHA.String
		desired["desired_at"] = current.DesiredAt.String
		revision, err := s.DesiredRevision(repository.DeploymentID)
		if err != nil {
			return StatusView{}, err
		}
		desired["document_sha256"] = revision.DocumentSHA
		if err := json.Unmarshal([]byte(revision.Detail), &desiredResult); err != nil {
			return StatusView{}, err
		}
	}
	view.Resources = append(view.Resources, ViewResource{
		Identity: "deployment/" + current.Deployment,
		Kind:     SubjectDeployment,
		Desired:  desired,
	})
	for _, unit := range current.Units {
		if unit.Freeze == nil {
			continue
		}
		pinned, err := s.RevisionResult(repository.DeploymentID, unit.Freeze.Revision)
		if err != nil {
			return StatusView{}, err
		}
		desiredResult.Images = slices.DeleteFunc(desiredResult.Images, func(image contract.ImagePin) bool { return image.Unit == unit.Name })
		for _, image := range pinned.Images {
			if image.Unit == unit.Name || image.Unit == "" && len(pinned.Units) == 1 && pinned.Units[0].Name == unit.Name {
				image.Unit = unit.Name
				desiredResult.Images = append(desiredResult.Images, image)
			}
		}
	}
	multiUnitImages := false
	seenImageUnit := ""
	for _, image := range desiredResult.Images {
		if seenImageUnit != "" && image.Unit != seenImageUnit {
			multiUnitImages = true
			break
		}
		seenImageUnit = image.Unit
	}
	for _, image := range desiredResult.Images {
		identity := "service/" + image.Service
		if multiUnitImages {
			identity = "service/" + image.Unit + "/" + image.Service
		}
		view.Resources = append(view.Resources, ViewResource{
			Identity: identity, Kind: "service",
			Desired: map[string]any{
				"package_path": image.PackagePath, "digest": image.Digest,
			},
		})
	}

	telemetry, unitMonitors, unitAnalytics, err := s.telemetryResources(current.Deployment)
	if err != nil {
		return StatusView{}, err
	}

	deliveries, err := s.secretDeliveries(repository.DeploymentID, desiredResult)
	if err != nil {
		return StatusView{}, err
	}
	targets := map[string]Target{}
	for _, unit := range current.Units {
		if _, found := targets[unit.Target]; !found {
			target, err := s.TargetByID(unit.Target)
			if err == nil {
				targets[unit.Target] = target
			} else if !errors.Is(err, ErrNotFound) {
				return StatusView{}, err
			}
		}
		live := map[string]any{
			"retired_sha": nullValue(unit.RetiredSHA), "retired_at": nullValue(unit.RetiredAt),
			"purge_started_at": nullValue(unit.PurgeStartedAt), "purged_at": nullValue(unit.PurgedAt),
		}
		if unit.LiveSHA.Valid {
			live["sha"] = unit.LiveSHA.String
		}
		if unit.LiveHostVersion != "" {
			live["host_artifact"] = map[string]any{
				"version": unit.LiveHostVersion, "digest": unit.LiveHostDigest,
			}
		}
		secretFacts := make([]map[string]any, 0, len(unit.Secrets))
		for _, instance := range unit.Secrets {
			fact := map[string]any{
				"identity": "secret/" + instance.SecretID,
				"scope":    instance.Scope, "desired_state": secretStates[instance.SecretID],
				"authority_version": instance.AuthorityVersion,
			}
			if instance.LiveVersion.Valid {
				fact["live_version"] = int(instance.LiveVersion.Int64)
			}
			secretFacts = append(secretFacts, fact)
		}
		live["secret_deliveries"] = deliveries[unit.Name]
		if len(secretFacts) > 0 {
			live["secrets"] = secretFacts
		}
		if len(unit.Publications) > 0 {
			live["publications"] = unit.Publications
		}
		runtime := map[string]any{}
		if unit.Executor != "" {
			executor, err := s.ExecutorByID(unit.Target, unit.Executor)
			if err != nil && !errors.Is(err, ErrNotFound) {
				return StatusView{}, err
			}
			if err == nil {
				if executor.LastSeenAt.Valid {
					runtime["executor_last_seen_at"] = executor.LastSeenAt.String
				}
				runtime["os"] = executor.OS
				runtime["os_version"] = executor.OSVersion
				runtime["architecture"] = executor.Architecture
			}
			if unit.HostObservedAt.Valid {
				runtime["observed_at"] = unit.HostObservedAt.String
				runtime["selected_version"] = unit.HostSelectedVersion
				runtime["running_versions"] = observedVersions(unit.HostRunningObserved, unit.HostRunningVersions)
			}
		} else if target, found := targets[unit.Target]; found {
			if target.LastSeenAt.Valid {
				runtime["target_last_seen_at"] = target.LastSeenAt.String
			}
			if target.OS != "" {
				runtime["os"] = target.OS
				runtime["os_version"] = target.OSVersion
				runtime["architecture"] = target.Architecture
			}
		}
		if unit.LiveSHA.Valid {
			runtime["current_health"] = currentHealthFacts(unit.CurrentHealth)
		}
		held, err := s.ConsumerDatabasesOf(current.Deployment, unit.Name)
		if err != nil {
			return StatusView{}, err
		}
		if len(held) > 0 {
			databases := make([]map[string]any, 0, len(held))
			for _, database := range held {
				databases = append(databases, map[string]any{
					"alias": database.Alias, "generation": database.Generation,
					"reserved_generation": database.Reserved,
					"loaded_generation":   database.Loaded, "origin": database.Origin,
				})
			}
			live["databases"] = databases
		}
		if monitors := unitMonitors[unit.Name]; len(monitors) > 0 {
			runtime["monitors"] = monitors
		}
		if websites := unitAnalytics[unit.Name]; len(websites) > 0 {
			live["analytics"] = websites
		}
		desiredUnit := map[string]any{
			"target": unit.Target, "state": unit.State, "stateless": unit.Stateless,
			"databases": unit.Databases, "runtime": unit.Runtime,
		}
		if unit.Freeze != nil {
			desiredUnit["freeze"] = map[string]any{"revision": unit.Freeze.Revision, "reason": unit.Freeze.Reason}
		}
		if unit.Executor != "" {
			desiredUnit["executor"] = unit.Executor
			desiredUnit["host_application"] = unit.HostApplication
			desiredUnit["host_port"] = unit.HostPort
			desiredUnit["host_artifact"] = map[string]any{
				"family": unit.HostFamily, "version": unit.HostVersion,
				"variant": unit.HostVariant, "digest": unit.HostDigest,
			}
		}
		view.Resources = append(view.Resources, ViewResource{
			Identity: "unit/" + unit.Name, Kind: SubjectUnit,
			Desired: desiredUnit,
			Live:    live, Runtime: runtime,
		})
		for _, publication := range unit.Publications {
			view.Resources = append(view.Resources, ViewResource{
				Identity: "publication/" + unit.Name + "/" + publication.Endpoint,
				Kind:     "publication", Live: map[string]any{
					"protocol": publication.Protocol, "port": publication.Port,
					"addresses": publication.Addresses,
				},
			})
		}
	}

	instances, err := s.SecretInstances(repository.DeploymentID, "")
	if err != nil {
		return StatusView{}, err
	}
	for _, declaration := range current.Secrets {
		secretDeliveries := []map[string]any{}
		for _, unit := range current.Units {
			for _, delivery := range deliveries[unit.Name] {
				if delivery["identity"] == "secret/"+declaration.SecretID {
					secretDeliveries = append(secretDeliveries, delivery)
				}
			}
		}
		live := []map[string]any{}
		for _, instance := range instances {
			if instance.SecretID != declaration.SecretID {
				continue
			}
			fact := map[string]any{
				"unit": instance.Unit, "authority_version": instance.AuthorityVersion,
			}
			if instance.LiveVersion.Valid {
				fact["live_version"] = int(instance.LiveVersion.Int64)
			}
			live = append(live, fact)
		}
		view.Resources = append(view.Resources, ViewResource{
			Identity: "secret/" + declaration.SecretID, Kind: "secret",
			Desired: secretDesired(declaration), Live: map[string]any{"instances": live, "deliveries": secretDeliveries},
		})
	}
	for _, backup := range current.Backups {
		view.Resources = append(view.Resources, ViewResource{
			Identity: "backup/" + backup.ID, Kind: "backup",
			Desired: map[string]any{
				"volume": backup.SourceVolume, "database": backup.SourceDatabase,
				"policy": backup.Policy, "consistency": backup.Consistency,
			},
		})
	}
	for _, installation := range current.Installations {
		desired := map[string]any{
			"application": installation.Application, "release": installation.Release,
			"configuration":      installation.Configuration,
			"user_configuration": installation.UserConfiguration,
			"capabilities":       installation.RequestedCapabilities, "bindings": installation.RequestedBindings,
			"target":   installation.TargetID,
			"executor": installation.ExecutorID, "state": installation.State,
			"restart_on_update": installation.RestartOnUpdate,
			"version":           installation.DesiredVersion, "digest": installation.DesiredDigest,
			"source_commit": installation.DesiredSourceCommit, "family": installation.Family,
			"variant": installation.Variant, "binding_digest": installation.DesiredBindingDigest,
		}
		if installation.DesiredAt.Valid {
			desired["at"] = installation.DesiredAt.String
		}
		if installation.State == InstallationActive {
			resolution, err := s.ResolveInstallation(current.Deployment, installation.Name)
			if err != nil {
				return StatusView{}, err
			}
			if resolution.Blocker != "" {
				desired["blocker"] = resolution.Blocker
			}
		}
		live := map[string]any{
			"version": installation.LiveVersion, "digest": installation.LiveDigest,
			"source_commit":  installation.LiveSourceCommit,
			"binding_digest": installation.LiveBindingDigest,
		}
		if len(installation.RequestedBindings) > 0 {
			bindings := make([]map[string]any, 0, len(installation.RequestedBindings))
			for _, name := range installation.RequestedBindings {
				fact := map[string]any{"binding": name, "state": "absent"}
				if name == contract.BindingSSHInfraAdmin {
					if binding, err := s.SSHSubjectBinding(installation.TargetID, installation.ExecutorID, name); err == nil {
						fact = map[string]any{"binding": name, "state": binding.State(time.Now().UTC()),
							"desired_policy": binding.DesiredPolicyDigest, "live_policy": binding.LivePolicyDigest,
							"observed_policy": binding.ObservedPolicyDigest, "key_fingerprint": binding.KeyFingerprint,
							"ca_fingerprint": binding.CAFingerprint, "serial": binding.Serial,
							"key_id": binding.KeyID, "principal": binding.Principal, "permissions": binding.Permissions,
							"valid_before": binding.ValidBefore, "materialized_path": binding.MaterializedPath}
					} else if !errors.Is(err, ErrNotFound) {
						return StatusView{}, err
					}
					bindings = append(bindings, fact)
					continue
				}
				if binding, err := s.SubjectBinding(installation.TargetID, installation.ExecutorID, name); err == nil {
					state := binding.State()
					fact = map[string]any{"binding": name, "state": state,
						"authority_generation": binding.AuthorityVersion, "live_generation": binding.LiveVersion}
				} else if !errors.Is(err, ErrNotFound) {
					return StatusView{}, err
				}
				bindings = append(bindings, fact)
			}
			live["subject_bindings"] = bindings
		}
		if installation.LiveAt.Valid {
			live["at"] = installation.LiveAt.String
		}
		runtime := map[string]any{
			"selected_version":        installation.SelectedVersion,
			"running_version":         installation.RunningVersion,
			"running_observed":        installation.RunningObserved,
			"observed_source_commit":  installation.ObservedSourceCommit,
			"observed_digest":         installation.ObservedDigest,
			"observed_binding_digest": installation.ObservedBindingDigest,
		}
		if installation.ExecutorLastSeenAt.Valid {
			runtime["executor_last_seen_at"] = installation.ExecutorLastSeenAt.String
		}
		if installation.ObservedAt.Valid {
			runtime["observed_at"] = installation.ObservedAt.String
		}
		view.Resources = append(view.Resources, ViewResource{
			Identity: "installation/" + installation.Name, Kind: "installation",
			Desired: desired, Live: live, Runtime: runtime,
		})
	}
	for _, grant := range current.Grants {
		view.Resources = append(view.Resources, ViewResource{
			Identity: "grant/" + grant.ProducerDeployment + "/" + grant.ProducerSecret + "/" +
				grant.ConsumerDeployment + "/" + grant.ConsumerAlias,
			Kind: "grant",
			Desired: map[string]any{
				"producer_deployment": grant.ProducerDeployment, "producer_resource": grant.ProducerSecret,
				"consumer_deployment": grant.ConsumerDeployment, "consumer_resource": grant.ConsumerAlias,
				"state": grant.State,
			},
		})
	}
	workloadGrants, err := s.WorkloadGrants(current.Deployment)
	if err != nil {
		return StatusView{}, err
	}
	observedNow := time.Now().UTC()
	for _, grant := range workloadGrants {
		runtime := map[string]any{
			"provider_target": grant.ProviderTarget, "consumer_target": grant.ConsumerTarget,
			"listener_target": grant.ListenerTarget, "listener_port": grant.ListenerPort,
			"ingress_health": grant.IngressHealth, "egress_health": grant.EgressHealth,
			"ingress_status": grant.IngressStatus(observedNow), "egress_status": grant.EgressStatus(observedNow),
			"client_expires_at": grant.ClientExpiresAt, "server_expires_at": grant.ServerExpiresAt,
		}
		if grant.IngressObservedAt.Valid {
			runtime["ingress_observed_at"] = grant.IngressObservedAt.String
		}
		if grant.EgressObservedAt.Valid {
			runtime["egress_observed_at"] = grant.EgressObservedAt.String
		}
		view.Resources = append(view.Resources, ViewResource{
			Identity: "service-grant/" + grant.ID, Kind: "service-grant",
			Desired: map[string]any{
				"present": grant.DesiredPresent, "producer_deployment": grant.ProducerDeployment,
				"producer_resource": grant.ProducerSecret, "consumer_deployment": grant.ConsumerDeployment,
				"consumer_unit": grant.ConsumerUnit, "consumer_service": grant.ConsumerService,
				"consumer_resource": grant.ConsumerAlias, "protocol": grant.Protocol,
				"locality": grant.Locality, "capabilities": grant.Capabilities,
			},
			Live: map[string]any{
				"ingress_generation": grant.IngressGeneration, "ingress_applied": grant.IngressApplied,
				"egress_generation": grant.EgressGeneration, "egress_applied": grant.EgressApplied,
			},
			Runtime: runtime,
		})
	}

	routes, err := s.routesOfDeployment(current.Deployment)
	if err != nil {
		return StatusView{}, err
	}
	view.Resources = append(view.Resources, routes...)
	view.Resources = append(view.Resources, telemetry...)
	sort.Slice(view.Resources, func(i, j int) bool { return view.Resources[i].Identity < view.Resources[j].Identity })
	return selectResources(view, subject)
}

func scopeSubject(repository Repository, subject *ViewSubject) error {
	switch subject.Kind {
	case SubjectRepository:
		subject.Identity = fmt.Sprintf("repository/%s/%d", repository.Forge, repository.ProjectID)
		return nil
	case SubjectDeployment, SubjectUnit, SubjectResource:
		if repository.DeploymentID == 0 || repository.Deployment == "" ||
			subject.Deployment != repository.Deployment {
			return ErrScope
		}
	default:
		return fmt.Errorf("unknown subject kind %q", subject.Kind)
	}
	switch subject.Kind {
	case SubjectDeployment:
		subject.Identity = "deployment/" + subject.Deployment
	case SubjectUnit:
		if subject.Unit == "" {
			return errors.New("unit subject needs a unit")
		}
		subject.Identity = "unit/" + subject.Unit
	case SubjectResource:
		if subject.Resource == "" {
			return errors.New("resource subject needs a resource")
		}
		subject.Identity = subject.Resource
	}
	return nil
}

func selectResources(view StatusView, subject ViewSubject) (StatusView, error) {
	if subject.Kind == SubjectDeployment || subject.Kind == SubjectRepository {
		return view, nil
	}
	for _, resource := range view.Resources {
		if resource.Identity == subject.Identity {
			view.Resources = []ViewResource{resource}
			return view, nil
		}
	}
	return StatusView{}, ErrNotFound
}

// ArtifactsBySource includes reports without a deployment or promotion.
func (s *Store) ArtifactsBySource(repositoryID int64, sourceCommit string) ([]Artifact, error) {
	return s.queryArtifacts(artifactSelect+`
		WHERE a.repository_id = ? AND a.source_commit = ?
		ORDER BY a.package_path, a.id`, repositoryID, sourceCommit)
}

func (s *Store) repositoryArtifacts(repositoryID int64) ([]ViewResource, error) {
	reports, err := s.queryArtifacts(artifactSelect+` WHERE a.repository_id = ? ORDER BY a.id`, repositoryID)
	if err != nil {
		return nil, err
	}
	out := make([]ViewResource, 0, len(reports))
	for _, report := range reports {
		runtime := map[string]any{"reported_at": report.ReportedAt, "updated_at": report.UpdatedAt}
		if report.PullRequestNumber.Valid {
			runtime["pull_request"] = report.PullRequestNumber.Int64
			runtime["pull_request_ref"] = report.PullRequestRef()
			if url := report.PullRequestURL(""); url != "" {
				runtime["pull_request_url"] = url
			}
		}
		desired := map[string]any{
			"source_commit": report.SourceCommit, "package_path": report.PackagePath, "digest": report.Digest,
			"service": report.Service, "promotion": report.PromotionState,
		}
		if len(report.PublicInputs) != 0 {
			desired["public_inputs"] = report.PublicInputs
		}
		if report.Unit != "" {
			desired["unit"] = report.Unit
		}
		// The grouping key travels with the per-service source commit, so an
		// agent reading this view sees the same skew the status command names.
		if report.ReleaseGroup != "" {
			desired["release_group"] = report.ReleaseGroup
		}
		out = append(out, ViewResource{
			Identity: "artifact/" + strconv.FormatInt(report.ID, 10), Kind: "artifact",
			Desired: desired,
			Runtime: runtime,
		})
	}
	return out, nil
}

func (s *Store) routesOfDeployment(deployment string) ([]ViewResource, error) {
	rows, err := s.db.Query(`SELECT r.host, r.exposure, r.pathless, r.target_id,
		t.address, t.public_ipv4, t.public_ipv6 FROM target_routes r
		JOIN targets t ON t.id = r.target_id WHERE r.deployment = ? ORDER BY r.host`, deployment)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []ViewResource{}
	for rows.Next() {
		var host, exposure, target, address, ipv4, ipv6 string
		var pathless bool
		if err := rows.Scan(&host, &exposure, &pathless, &target, &address, &ipv4, &ipv6); err != nil {
			return nil, err
		}
		out = append(out, ViewResource{
			Identity: "route/" + host, Kind: "route",
			Live: map[string]any{"exposure": exposure, "pathless": pathless, "target": target},
			Runtime: map[string]any{
				"private_answer": address, "public_ipv4": ipv4, "public_ipv6": ipv6,
			},
		})
	}
	return out, rows.Err()
}

// telemetryResources projects availability facts and analytics mappings as
// value-free view resources, plus per-unit summaries for unit-scoped reads.
// Facts are recorded sanitized; no provider endpoint or credential is stored.
func (s *Store) telemetryResources(deployment string) ([]ViewResource,
	map[string][]map[string]any, map[string][]map[string]any, error) {
	facts, err := s.AvailabilityFacts(deployment)
	if err != nil {
		return nil, nil, nil, err
	}
	websites, err := s.AnalyticsWebsites(deployment, "")
	if err != nil {
		return nil, nil, nil, err
	}
	resources := []ViewResource{}
	unitMonitors := map[string][]map[string]any{}
	unitAnalytics := map[string][]map[string]any{}
	for _, fact := range facts {
		resource := ViewResource{
			Identity: "monitor/" + fact.Owner, Kind: "monitor",
			Runtime: map[string]any{
				"status": fact.Status, "detail": fact.Detail, "updated_at": fact.UpdatedAt,
			},
		}
		if fact.Desired {
			resource.Desired = map[string]any{"host": fact.Host, "unit": fact.Unit}
		}
		resources = append(resources, resource)
		if fact.Unit != "" {
			unitMonitors[fact.Unit] = append(unitMonitors[fact.Unit], map[string]any{
				"owner": fact.Owner, "host": fact.Host, "status": fact.Status,
				"detail": fact.Detail, "updated_at": fact.UpdatedAt,
			})
		}
	}
	for _, website := range websites {
		resources = append(resources, ViewResource{
			Identity: "analytics/" + website.Unit + "/" + website.Route, Kind: "analytics",
			Desired: map[string]any{
				"unit": website.Unit, "route": website.Route, "service": website.Service,
				"canonical_host": website.CanonicalHost, "desired": website.Desired,
			},
			Live: map[string]any{
				"website_id": website.WebsiteID, "reconciliation": website.Reconciliation,
				"problem_code": website.ProblemCode, "problem_detail": website.ProblemDetail,
				"attempted_at": website.AttemptedAt, "reconciled_at": website.ReconciledAt,
				"purging": website.Purging,
			},
		})
		unitAnalytics[website.Unit] = append(unitAnalytics[website.Unit], map[string]any{
			"unit": website.Unit, "route": website.Route, "website_id": website.WebsiteID,
			"canonical_host": website.CanonicalHost, "desired": website.Desired,
			"reconciliation": website.Reconciliation, "problem_code": website.ProblemCode,
			"problem_detail": website.ProblemDetail,
		})
	}
	return resources, unitMonitors, unitAnalytics, nil
}

func secretDesired(declaration SecretDeclaration) map[string]any {
	desired := map[string]any{
		"source": declaration.Source, "scope": declaration.Scope, "state": declaration.State,
		"import_id": declaration.ImportID, "producer_unit": declaration.ProducerUnit,
		"export_locality":     declaration.ExportLocality,
		"export_capabilities": declaration.ExportCapabilities, "type": declaration.Type,
		"endpoint": declaration.Endpoint, "protocol": declaration.Protocol, "port": declaration.Port,
		"issuer": declaration.Issuer, "lease_ttl": declaration.LeaseTTL,
		"lease_max_ttl": declaration.LeaseMaxTTL, "before_expiry": declaration.BeforeExpiry,
		"rotation_interval": declaration.RotationInterval, "extensions": declaration.Extensions,
		"application_type": declaration.ApplicationType,
		"confidential":     declaration.Confidential, "redirects": declaration.Redirects,
		"post_logout": declaration.PostLogout, "roles": declaration.Roles,
		"system_user": declaration.SystemUser, "public_key_present": declaration.PublicKey != "",
		"validates": declaration.Validates,
	}
	if declaration.ExportProtected != nil {
		desired["export_protected"] = *declaration.ExportProtected
	}
	return desired
}

func nullValue(value sql.NullString) any {
	if value.Valid {
		return value.String
	}
	return nil
}

// serviceGrantProxyProblems names the proxy sides of a live grant that are not
// proved running. Application readiness cannot see them: the consumer stays
// healthy while its granted data path is down. A withdrawn or not yet applied
// grant claims no data path and reports nothing here.
func serviceGrantProxyProblems(resource ViewResource) []Diagnostic {
	var notRunning, stale []map[string]any
	for _, side := range []struct{ name, target string }{
		{"egress", "consumer_target"}, {"ingress", "provider_target"},
	} {
		status, _ := resource.Runtime[side.name+"_status"].(string)
		if status == GrantProxyRunning || status == GrantProxyPending || status == GrantProxyWithdrawn {
			continue
		}
		facts := map[string]any{"side": side.name, "target": resource.Runtime[side.target]}
		if observed, found := resource.Runtime[side.name+"_observed_at"]; found {
			facts["observed_at"] = observed
		}
		if status == GrantProxyStale {
			stale = append(stale, facts)
			continue
		}
		facts["state"] = status
		notRunning = append(notRunning, facts)
	}
	var problems []Diagnostic
	report := func(code string, sides []map[string]any) {
		if len(sides) > 0 {
			problems = append(problems, Diagnostic{Code: code, Resource: resource.Identity, Facts: map[string]any{
				"consumer_unit": resource.Desired["consumer_unit"], "sides": sides,
			}})
		}
	}
	report("service_grant_proxy_not_running", notRunning)
	report("service_grant_proxy_stale", stale)
	return problems
}

func currentHealthFacts(health CurrentHealth) map[string]any {
	facts := map[string]any{"status": health.Status, "reason": health.Reason}
	if health.ObservedAt.Valid {
		facts["observed_at"] = health.ObservedAt.String
	}
	if len(health.Services) > 0 {
		facts["services"] = health.Services
	}
	return facts
}

func (s *Store) repositoryTokenProblems(repository Repository) ([]Diagnostic, error) {
	problems := []Diagnostic{}
	rotation, rotationErr := s.ActiveRepositoryTokenRotation(repository.ID)
	switch {
	case errors.Is(rotationErr, ErrNotFound):
	case rotationErr != nil:
		return nil, rotationErr
	case rotation.OverlapUntil == "", rotation.RevokedAt != "":
	default:
		deadline, parseErr := time.Parse(time.RFC3339Nano, rotation.OverlapUntil)
		if parseErr != nil {
			return nil, fmt.Errorf("repository token overlap deadline: %w", parseErr)
		}
		if !time.Now().UTC().Before(deadline) {
			problems = append(problems, Diagnostic{
				Code:     "repository_token_overlap_overdue",
				Resource: fmt.Sprintf("repository/%s/%d", repository.Forge, repository.ProjectID),
				Facts: map[string]any{
					"rotation_id":   rotation.ID,
					"overlap_until": rotation.OverlapUntil,
				},
			})
		}
	}
	return problems, nil
}

// ScopedProblems returns only diagnostics that need a forward action now.
func (s *Store) ScopedProblems(repository Repository, subject ViewSubject) ([]Diagnostic, error) {
	status, err := s.ScopedStatus(repository, subject)
	if err != nil {
		return nil, err
	}
	var operations []HistoryEvent
	if repository.DeploymentID != 0 {
		operations, err = s.operationEvents(repository.Deployment, 200)
		if err != nil {
			return nil, err
		}
	}
	return s.problemsForStatus(repository, subject, status, operations)
}

func (s *Store) problemsForStatus(repository Repository, subject ViewSubject, status StatusView, operations []HistoryEvent) ([]Diagnostic, error) {
	problems := []Diagnostic{}
	if subject.Kind == SubjectRepository {
		var err error
		problems, err = s.repositoryTokenProblems(repository)
		if err != nil {
			return nil, err
		}
	}
	for _, resource := range status.Resources {
		switch resource.Kind {
		case SubjectUnit:
			state, _ := resource.Desired["state"].(string)
			liveSHA, _ := resource.Live["sha"].(string)
			desiredSHA := ""
			for _, candidate := range status.Resources {
				if candidate.Kind == SubjectDeployment {
					desiredSHA, _ = candidate.Desired["desired_sha"].(string)
					break
				}
			}
			if desiredSHA == "" {
				if desired, desiredErr := s.DesiredRevision(repository.DeploymentID); desiredErr == nil {
					desiredSHA = desired.CommitSHA
				}
			}
			if freeze, ok := resource.Desired["freeze"].(map[string]any); ok {
				desiredSHA, _ = freeze["revision"].(string)
			}
			unitName := strings.TrimPrefix(resource.Identity, "unit/")
			drift, err := s.UnitRevisionDrift(repository.Deployment, unitName, desiredSHA, liveSHA)
			if err != nil {
				return nil, err
			}
			switch {
			case state == UnitActive && liveSHA == "":
				problems = append(problems, Diagnostic{Code: "unit_not_live", Resource: resource.Identity,
					Facts: map[string]any{"desired_sha": desiredSHA}})
			case state == UnitActive && drift:
				problems = append(problems, Diagnostic{Code: "unit_revision_drift", Resource: resource.Identity,
					Facts: map[string]any{"desired_sha": desiredSHA, "live_sha": liveSHA}})
			case state == UnitRetired && resource.Live["retired_at"] == nil && resource.Live["purged_at"] == nil:
				problems = append(problems, Diagnostic{Code: "unit_retirement_pending", Resource: resource.Identity})
			}
			if state == UnitActive {
				if delivery, err := s.UnitDelivery(repository.Deployment, unitName); err == nil && delivery.Problem != "" && resource.Desired["freeze"] == nil {
					problems = append(problems, Diagnostic{Code: "unit_delivery_" + delivery.Problem, Resource: resource.Identity})
				} else if err != nil && !errors.Is(err, ErrNotFound) {
					return nil, err
				}
				health, _ := resource.Runtime["current_health"].(map[string]any)
				healthStatus, _ := health["status"].(string)
				if healthStatus == HealthDegraded || healthStatus == HealthStale || healthStatus == HealthUnreachable {
					facts := map[string]any{"reason": health["reason"]}
					if observed, found := health["observed_at"]; found {
						facts["observed_at"] = observed
					}
					if healthStatus == HealthDegraded {
						facts["services"] = health["services"]
					}
					problems = append(problems, Diagnostic{Code: "current_health_" + healthStatus,
						Resource: resource.Identity, Facts: facts})
				}
			}
			if subject.Kind == SubjectUnit || subject.Kind == SubjectResource {
				deliveries, _ := resource.Live["secret_deliveries"].([]map[string]any)
				problems = append(problems, secretDeliveryProblems(deliveries)...)
			}
			if monitors, ok := resource.Runtime["monitors"].([]map[string]any); ok && subject.Kind == SubjectUnit {
				for _, monitor := range monitors {
					if monitor["status"] != StatusFailed {
						continue
					}
					problems = append(problems, Diagnostic{Code: "availability_reconciliation_failed",
						Resource: fmt.Sprint("monitor/", monitor["owner"]), Facts: map[string]any{
							"host": monitor["host"], "detail": monitor["detail"],
							"updated_at": monitor["updated_at"],
						}})
				}
			}
			if websites, ok := resource.Live["analytics"].([]map[string]any); ok && subject.Kind == SubjectUnit {
				for _, website := range websites {
					if website["desired"] != true || website["reconciliation"] != AnalyticsProblem {
						continue
					}
					problems = append(problems, Diagnostic{Code: "analytics_reconciliation_failed",
						Resource: fmt.Sprint("analytics/", website["unit"], "/", website["route"]),
						Facts: map[string]any{
							"canonical_host": website["canonical_host"],
							"problem_code":   website["problem_code"],
							"problem_detail": website["problem_detail"],
						}})
				}
			}
		case "secret":
			deliveries, _ := resource.Live["deliveries"].([]map[string]any)
			problems = append(problems, secretDeliveryProblems(deliveries)...)
		case "monitor":
			if resource.Runtime["status"] == StatusFailed {
				problems = append(problems, Diagnostic{Code: "availability_reconciliation_failed",
					Resource: resource.Identity, Facts: map[string]any{
						"host": resource.Desired["host"], "detail": resource.Runtime["detail"],
						"updated_at": resource.Runtime["updated_at"],
					}})
			}
		case "analytics":
			if resource.Desired["desired"] == true && resource.Live["reconciliation"] == AnalyticsProblem {
				problems = append(problems, Diagnostic{Code: "analytics_reconciliation_failed",
					Resource: resource.Identity, Facts: map[string]any{
						"canonical_host": resource.Desired["canonical_host"],
						"problem_code":   resource.Live["problem_code"],
						"problem_detail": resource.Live["problem_detail"],
					}})
			}
		case "service-grant":
			// Both deployments of a grant read it; only its consumer, whose
			// data path it is, reports it as a problem.
			if resource.Desired["consumer_deployment"] == repository.Deployment {
				problems = append(problems, serviceGrantProxyProblems(resource)...)
			}
		case "installation":
			if blocker, _ := resource.Desired["blocker"].(string); blocker != "" {
				problems = append(problems, Diagnostic{Code: "installation_blocked",
					Resource: resource.Identity, Facts: map[string]any{
						"reason": blocker, "target": resource.Desired["target"], "executor": resource.Desired["executor"],
					}})
			}
			if resource.Desired["version"] != resource.Live["version"] ||
				resource.Desired["digest"] != resource.Live["digest"] {
				problems = append(problems, Diagnostic{Code: "installation_revision_drift",
					Resource: resource.Identity, Facts: map[string]any{
						"desired_version": resource.Desired["version"], "live_version": resource.Live["version"],
					}})
			}
			if selected, _ := resource.Runtime["selected_version"].(string); resource.Runtime["observed_at"] != nil &&
				selected != resource.Live["version"] {
				problems = append(problems, Diagnostic{Code: "installation_selection_drift",
					Resource: resource.Identity, Facts: map[string]any{
						"selected_version": selected, "live_version": resource.Live["version"],
					}})
			}
		}
	}

	if repository.DeploymentID != 0 && subject.Kind != SubjectRepository {
		backupProblems, err := s.deploymentBackupProblems(repository, subject, time.Now().UTC())
		if err != nil {
			return nil, err
		}
		problems = append(problems, backupProblems...)
	}
	if repository.DeploymentID != 0 {
		seen := map[string]bool{}
		for _, event := range operations {
			if seen[event.Resource] || !subjectIncludes(subject, event.Resource) {
				continue
			}
			seen[event.Resource] = true
			if event.Status == StatusFailed {
				problems = append(problems, Diagnostic{Code: "operation_failed", Resource: event.Resource,
					Facts: map[string]any{
						"operation_id": event.OperationID, "operation_type": event.Facts["operation_type"],
						"target": event.Facts["target"], "failed_at": event.At,
					}})
			}
		}
	}
	sort.Slice(problems, func(i, j int) bool {
		if problems[i].Resource == problems[j].Resource {
			return problems[i].Code < problems[j].Code
		}
		return problems[i].Resource < problems[j].Resource
	})
	return problems, nil
}

// ScopedHistory returns at most limit newest value-free operation and state
// transition events for the selected subject.
func (s *Store) ScopedHistory(repository Repository, subject ViewSubject, limit int) ([]HistoryEvent, error) {
	if err := scopeSubject(repository, &subject); err != nil {
		return nil, err
	}
	events := []HistoryEvent{}
	if subject.Kind == SubjectRepository {
		events = append(events, HistoryEvent{
			At: repository.TokenIssuedAt, Kind: "repository.bound",
			Resource: fmt.Sprintf("repository/%s/%d", repository.Forge, repository.ProjectID),
			Status:   "active", Facts: map[string]any{"project_path": repository.ProjectPath},
		})
		rows, err := s.db.Query(`SELECT id, source_commit, reported_at, promotion_state, updated_at
			FROM product_artifacts WHERE repository_id = ? ORDER BY updated_at DESC LIMIT ?`,
			repository.ID, limit)
		if err != nil {
			return nil, err
		}
		for rows.Next() {
			var id int64
			var source, reported, promotion, updated string
			if err := rows.Scan(&id, &source, &reported, &promotion, &updated); err != nil {
				rows.Close()
				return nil, err
			}
			resource := "artifact/" + strconv.FormatInt(id, 10)
			events = append(events, HistoryEvent{At: reported, Kind: "artifact.reported", Resource: resource,
				Status: promotion, Facts: map[string]any{"source_commit": source}})
			if updated != reported {
				events = append(events, HistoryEvent{At: updated, Kind: "artifact.promotion", Resource: resource,
					Status: promotion})
			}
		}
		if err := rows.Close(); err != nil {
			return nil, err
		}
	} else {
		if subject.Kind == SubjectDeployment {
			rows, err := s.db.Query(`SELECT commit_sha, document_sha256, validation_status, submitted_at
				FROM deployment_revisions WHERE deployment_id = ? ORDER BY submitted_at DESC LIMIT ?`,
				repository.DeploymentID, limit)
			if err != nil {
				return nil, err
			}
			for rows.Next() {
				var commit, document, validation, at string
				if err := rows.Scan(&commit, &document, &validation, &at); err != nil {
					rows.Close()
					return nil, err
				}
				kind := "revision.accepted"
				if validation == "invalid" {
					kind = "revision.rejected"
				}
				events = append(events, HistoryEvent{At: at, Kind: kind,
					Resource: "deployment/" + repository.Deployment, Status: validation,
					Facts: map[string]any{"commit": commit, "document_sha256": document}})
			}
			if err := rows.Close(); err != nil {
				return nil, err
			}
		}
		operations, err := s.operationEvents(repository.Deployment, limit)
		if err != nil {
			return nil, err
		}
		for _, event := range operations {
			if subjectIncludes(subject, event.Resource) {
				events = append(events, event)
			}
		}
		rotations, err := s.rotationEvents(repository.Deployment, limit)
		if err != nil {
			return nil, err
		}
		for _, event := range rotations {
			if subjectIncludes(subject, event.Resource) {
				events = append(events, event)
			}
		}
		status, err := s.ScopedStatus(repository, subject)
		if err != nil && !errors.Is(err, ErrNotFound) {
			return nil, err
		}
		for _, resource := range status.Resources {
			if resource.Kind != SubjectUnit {
				continue
			}
			for _, transition := range []struct{ key, kind string }{
				{"retired_at", "unit.retired"},
				{"purge_started_at", "unit.purge_started"},
				{"purged_at", "unit.purged"},
			} {
				if at, ok := resource.Live[transition.key].(string); ok && at != "" {
					events = append(events, HistoryEvent{At: at, Kind: transition.kind, Resource: resource.Identity})
				}
			}
		}
	}
	sort.SliceStable(events, func(i, j int) bool { return events[i].At > events[j].At })
	if len(events) > limit {
		events = events[:limit]
	}
	return events, nil
}

func (s *Store) operationEvents(deployment string, limit int) ([]HistoryEvent, error) {
	rows, err := s.db.Query(`SELECT ?, o.id, o.target_id, o.executor_id, o.type, o.status,
		o.created_at, o.updated_at,
		COALESCE(st.unit, ''),
		COALESCE(st.installation, ''),
		COALESCE(st.backup, '')
		FROM operations o JOIN steps st ON st.operation_id = o.id
		WHERE st.deployment = ?
		ORDER BY o.updated_at DESC, o.created_at DESC, o.id DESC, st.step_key DESC LIMIT ?`, deployment, deployment, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	byDeployment, err := readOperationEvents(rows)
	if err != nil {
		return nil, err
	}
	if events := byDeployment[deployment]; events != nil {
		return events, nil
	}
	return []HistoryEvent{}, nil
}

func readOperationEvents(rows *sql.Rows) (map[string][]HistoryEvent, error) {
	byDeployment := map[string][]HistoryEvent{}
	for rows.Next() {
		var deployment, id, target, executor, operationType, status, created, updated string
		var unit, installation, backup string
		if err := rows.Scan(&deployment, &id, &target, &executor, &operationType, &status, &created, &updated,
			&unit, &installation, &backup); err != nil {
			return nil, err
		}
		events := byDeployment[deployment]
		resource := "deployment/" + deployment
		switch {
		case installation != "":
			resource = "installation/" + installation
		case backup != "":
			resource = "backup/" + backup
		case unit != "":
			resource = "unit/" + unit
		}
		facts := map[string]any{"operation_type": operationType, "target": target}
		if executor != "" {
			facts["executor"] = executor
		}
		events = append(events, HistoryEvent{At: updated, Kind: "operation." + status,
			Resource: resource, Status: status, OperationID: id, Facts: facts})
		if updated != created {
			events = append(events, HistoryEvent{At: created, Kind: "operation.queued",
				Resource: resource, Status: StatusQueued, OperationID: id, Facts: facts})
		}
		byDeployment[deployment] = events
	}
	return byDeployment, rows.Err()
}

func (s *Store) rotationEvents(deployment string, limit int) ([]HistoryEvent, error) {
	rows, err := s.db.Query(`SELECT id, secret_id, status, created_at, updated_at
		FROM secret_rotations WHERE deployment = ? ORDER BY updated_at DESC LIMIT ?`, deployment, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	events := []HistoryEvent{}
	for rows.Next() {
		var id, secret, status, created, updated string
		if err := rows.Scan(&id, &secret, &status, &created, &updated); err != nil {
			return nil, err
		}
		resource := "secret/" + secret
		events = append(events, HistoryEvent{At: updated, Kind: "rotation." + status,
			Resource: resource, Status: status, Facts: map[string]any{"rotation_id": id}})
		if created != updated {
			events = append(events, HistoryEvent{At: created, Kind: "rotation.planned",
				Resource: resource, Status: "planned", Facts: map[string]any{"rotation_id": id}})
		}
	}
	return events, rows.Err()
}

func subjectIncludes(subject ViewSubject, resource string) bool {
	switch subject.Kind {
	case SubjectDeployment:
		return true
	case SubjectUnit, SubjectResource:
		return subject.Identity == resource
	default:
		return false
	}
}
