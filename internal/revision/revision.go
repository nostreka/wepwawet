// Package revision validates and plans deployment revisions independently of the operator surface.
package revision

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"regexp"
	"slices"
	"sort"
	"strings"

	"github.com/nostreka/wepwawet/internal/authority"
	"github.com/nostreka/wepwawet/internal/bundle"
	"github.com/nostreka/wepwawet/internal/contract"
	"github.com/nostreka/wepwawet/internal/forge"
	"github.com/nostreka/wepwawet/internal/store"
)

var commitPattern = regexp.MustCompile(`^[0-9a-f]{40}$`)

// Forge is the repository and package access needed to prepare a revision.
type Forge interface {
	File(ctx context.Context, projectID int64, revision, path string) ([]byte, error)
	PackageDigest(ctx context.Context, projectPath, packageName, digest, credential string) (bool, error)
}

// Authority reads the package-only credential used to verify product images.
type Authority interface {
	ReadValue(ctx context.Context, path string) (string, error)
}

// Service composes revision preparation and impact planning with its dependencies.
type Service struct {
	Store     *store.Store
	Forge     Forge
	Authority Authority
}

// ErrorKind lets an operator adapter map a sanitized application failure to its protocol.
type ErrorKind string

const (
	ErrorBadRequest  ErrorKind = "bad_request"
	ErrorForbidden   ErrorKind = "forbidden"
	ErrorNotFound    ErrorKind = "not_found"
	ErrorInvalid     ErrorKind = "invalid"
	ErrorConflict    ErrorKind = "conflict"
	ErrorUnavailable ErrorKind = "unavailable"
	ErrorInternal    ErrorKind = "internal"
)

// Error is one sanitized revision failure.
type Error struct {
	Kind    ErrorKind
	Message string
	stage   string
	cause   error
}

func (e *Error) Error() string { return e.Message }
func (e *Error) Unwrap() error { return e.cause }

func internalFailure(stage string, err error) *Error {
	return &Error{Kind: ErrorInternal, Message: "internal error", stage: stage, cause: err}
}

// OperatorMessage adds local context without passing on a provider's response,
// a database value or any part of the deployment document.
func (e *Error) OperatorMessage() string {
	if e.Kind != ErrorInternal {
		return e.Message
	}
	stage := e.stage
	if stage == "" {
		stage = e.Message
	}
	reason, busy := store.SQLiteDiagnostic(e.cause)
	var syntax *json.SyntaxError
	var mismatch *json.UnmarshalTypeError
	switch {
	case busy:
		reason += ". Retry the plan"
	case reason != "":
	case errors.Is(e.cause, context.DeadlineExceeded):
		reason = "deadline exceeded"
	case errors.Is(e.cause, store.ErrNotFound):
		reason = "record not found"
	case errors.As(e.cause, &syntax), errors.As(e.cause, &mismatch):
		reason = "invalid stored JSON"
	default:
		reason = fmt.Sprintf("internal failure (%T)", e.cause)
	}
	return stage + ": " + reason
}

func failure(kind ErrorKind, message string, cause ...error) error {
	var underlying error
	if len(cause) > 0 {
		underlying = cause[0]
	}
	return &Error{Kind: kind, Message: message, cause: underlying}
}

// Candidate is a validated exact revision and the complete input preflighted for acceptance.
type Candidate struct {
	Result contract.Result
	Input  store.RevisionInput

	document  []byte
	validated contract.Validated
}

// Prepare fetches, validates, verifies and preflights one exact deployment revision.
func (s *Service) Prepare(ctx context.Context, repository store.Repository, commit string) (Candidate, error) {
	if !commitPattern.MatchString(commit) {
		return Candidate{}, failure(ErrorBadRequest, "commit must be a full 40-character hexadecimal SHA")
	}
	document, err := s.Forge.File(ctx, repository.ProjectID, commit, contract.DocumentName)
	if err != nil {
		return Candidate{}, failure(ErrorUnavailable, "could not read "+contract.DocumentName+" at that revision", err)
	}

	validated, err := contract.Validate(ctx, document, repository.Deployment)
	result := validated.Result
	candidate := Candidate{Result: result, document: document, validated: validated}
	if err != nil {
		return candidate, failure(ErrorInvalid, err.Error())
	}
	if err := s.verifyImages(ctx, repository.Forge, result.Images); err != nil {
		return candidate, err
	}

	input, err := revisionInput(repository.DeploymentID, commit, result)
	if err != nil {
		return candidate, internalFailure("prepare revision inputs", err)
	}
	candidate.Input = input
	if err := s.Store.PreflightRevision(input); err != nil {
		switch {
		case errors.Is(err, store.ErrUnitTargetNotFound), errors.Is(err, store.ErrHostApplicationPlacement):
			return candidate, failure(ErrorInvalid, err.Error())
		case IsConflict(err):
			return candidate, failure(ErrorConflict, err.Error())
		default:
			return candidate, internalFailure("store preflight", err)
		}
	}
	return candidate, nil
}

func revisionInput(deploymentID int64, commit string, result contract.Result) (store.RevisionInput, error) {
	detail, err := json.Marshal(result)
	if err != nil {
		return store.RevisionInput{}, err
	}
	input := store.RevisionInput{
		DeploymentID: deploymentID, CommitSHA: commit, DocumentSHA: result.DocumentSHA,
		Detail:        string(detail),
		Units:         make([]store.Unit, 0, len(result.Units)),
		Secrets:       make([]store.SecretDeclaration, 0, len(result.Secrets)),
		Bindings:      result.Bindings,
		Backups:       make([]store.BackupDeclaration, 0, len(result.Backups)),
		Artifacts:     make([]store.ArtifactPin, 0, len(result.Artifacts)),
		Installations: make([]store.Installation, 0, len(result.Installations)),
		Credentials:   make([]store.CredentialBinding, 0, len(result.Credentials)),
		Analytics:     make([]store.AnalyticsDeclaration, 0, len(result.Analytics)),
	}
	for _, placement := range result.Units {
		unit := store.Unit{
			Name: placement.Name, Target: placement.Target, Executor: placement.Executor,
			Freeze:  placement.Freeze,
			Runtime: placement.Runtime, HostApplication: placement.HostApplication,
			HostPort: placement.HostPort, State: placement.State, Stateless: placement.Stateless,
			Listeners: placement.Listeners,
		}
		if placement.HostArtifact != nil {
			unit.HostFamily = placement.HostArtifact.Family
			unit.HostVersion = placement.HostArtifact.Version
			unit.HostVariant = placement.HostArtifact.Variant
			unit.HostDigest = placement.HostArtifact.Digest
		}
		input.Units = append(input.Units, unit)
	}
	for _, declaration := range result.Secrets {
		if declaration.Source == contract.SourceGlobal {
			continue
		}
		source := declaration.Source
		if source == "" || source == contract.SourceDynamic || source == contract.SourceIssued {
			source = store.SecretSourceGenerated
		}
		if declaration.Source == contract.SourceSupplied {
			source = store.SecretSourceSupplied
		}
		// The catalog keeps the canonical three-part reference and the selected
		// producer instance apart, so every existing reader of import_id — Go
		// and SQL alike — keeps parsing the shape it was written for.
		importID, producerUnit := declaration.ImportID, ""
		if source == store.SecretSourceImport && importID != "" {
			producer, unit, secret, err := contract.ParseImportRef(importID)
			if err != nil {
				return store.RevisionInput{}, fmt.Errorf("secret %q: %w", declaration.ID, err)
			}
			importID, producerUnit = "deployment/"+producer+"/"+secret, unit
		}
		input.Secrets = append(input.Secrets, store.SecretDeclaration{
			SecretID: declaration.ID, Source: source, Scope: declaration.Scope,
			State: declaration.State, ImportID: importID, ProducerUnit: producerUnit,
			ExportLocality: declaration.ExportLocality, ExportCapabilities: declaration.ExportCapabilities,
			Type: declaration.Type, Endpoint: declaration.Endpoint, Protocol: declaration.Protocol,
			Port: declaration.Port, Issuer: declaration.Issuer, LeaseTTL: declaration.LeaseTTL,
			LeaseMaxTTL: declaration.LeaseMaxTTL, BeforeExpiry: declaration.BeforeExpiry,
			RotationInterval: declaration.RotationInterval, Extensions: declaration.Extensions,
			ApplicationType: declaration.ApplicationType, Confidential: declaration.Confidential,
			Redirects: declaration.Redirects, PostLogout: declaration.PostLogout, Roles: declaration.Roles,
			SystemUser: declaration.SystemUser, PublicKey: declaration.PublicKey,
			Validates: declaration.Validates, DatabaseParameters: declaration.DatabaseParameters,
			OIDCParameters: declaration.OIDCParameters,
		})
	}
	for _, coverage := range result.Backups {
		input.Backups = append(input.Backups, store.BackupDeclaration{
			ID: coverage.ID, SourceVolume: coverage.Volume, SourceDatabase: coverage.Database,
			Policy: coverage.Policy, Consistency: coverage.Consistency,
		})
	}
	for _, artifact := range result.Artifacts {
		input.Artifacts = append(input.Artifacts, store.ArtifactPin{
			PackagePath: artifact.PackagePath, Digest: artifact.Digest, Service: artifact.Service,
			Unit: artifact.Unit, ReleaseGroup: artifact.ReleaseGroup,
		})
	}
	for _, placed := range result.Installations {
		input.Installations = append(input.Installations, store.Installation{
			Name: placed.Name, Application: placed.Application, Release: placed.Release,
			Configuration: placed.Configuration, UserConfiguration: placed.UserConfiguration,
			RequestedCapabilities: placed.Capabilities,
			RequestedBindings:     placed.Bindings, RequestedSecrets: placed.Secrets,
			TargetID: placed.Target, ExecutorID: placed.Executor,
			State: placed.State, RestartOnUpdate: placed.RestartOnUpdate,
		})
	}
	for _, placed := range result.Credentials {
		binding := store.CredentialBinding{
			Name: placed.Name, Binding: placed.Binding, Owner: placed.Owner,
			TargetID: placed.Target, ExecutorID: placed.Executor, State: placed.State,
		}
		if placed.Consumer != nil {
			binding.ConsumerUnit = placed.Consumer.Unit
			binding.ConsumerService = placed.Consumer.Service
			binding.ConsumerTarget = placed.Consumer.Target
		}
		input.Credentials = append(input.Credentials, binding)
	}
	for _, route := range result.Analytics {
		input.Analytics = append(input.Analytics, store.AnalyticsDeclaration{
			Unit: route.Unit, Route: route.Route, Service: route.Service, CanonicalHost: route.CanonicalHost,
		})
	}
	return input, nil
}

// PackageCredential reads the credential that can see the images of product.
// OneDev gives each product its own publisher. GitHub Actions publishes with
// its built-in token, so there it is the registry login of the targets, or
// nothing when every package is public.
func PackageCredential(ctx context.Context, database *store.Store, secrets Authority, product store.Repository) (string, error) {
	if product.Forge == forge.GitHubName {
		if _, err := database.PlatformSecretOf(contract.RegistryPullID); errors.Is(err, store.ErrNotFound) {
			return "", nil
		} else if err != nil {
			return "", err
		}
		return secrets.ReadValue(ctx, authority.GlobalSecretPath(contract.RegistryPullID))
	}
	publisher, err := database.PublisherOf(product.ID)
	if err != nil {
		return "", err
	}
	return secrets.ReadValue(ctx, publisher.AuthorityPath)
}

func (s *Service) verifyImages(ctx context.Context, forgeName string, images []contract.ImagePin) error {
	for _, image := range images {
		relative, found := strings.CutPrefix(image.PackagePath, contract.RegistryHost()+"/")
		separator := strings.LastIndexByte(relative, '/')
		if !found || separator < 1 || separator == len(relative)-1 {
			return failure(ErrorInvalid, fmt.Sprintf("service %q image package path is invalid", image.Service))
		}
		projectPath, packageName := relative[:separator], relative[separator+1:]
		repository, err := s.Store.RepositoryByPath(forgeName, projectPath)
		if errors.Is(err, store.ErrNotFound) {
			return failure(ErrorInvalid, fmt.Sprintf("service %q image package %s has no bound product repository", image.Service, image.PackagePath))
		}
		if err != nil {
			return internalFailure("resolve image repository", err)
		}
		if repository.Forge == forge.GitHubName {
			// Any repository of the owner can push to this path. Only a report
			// from the product's own default branch says where a digest is from.
			reported, err := s.Store.ArtifactReported(repository.ID, image.PackagePath, image.Digest)
			if err != nil {
				return internalFailure("read image reports", err)
			}
			if !reported {
				return failure(ErrorInvalid, fmt.Sprintf("service %q image %s@%s was never reported by %s, so its origin is unknown",
					image.Service, image.PackagePath, image.Digest, projectPath))
			}
		}
		credential, err := PackageCredential(ctx, s.Store, s.Authority, repository)
		if errors.Is(err, store.ErrNotFound) {
			return failure(ErrorInvalid, fmt.Sprintf("service %q image package %s has no package verifier", image.Service, image.PackagePath))
		}
		if err != nil {
			return failure(ErrorUnavailable, fmt.Sprintf("the package verifier for service %q is unavailable", image.Service), err)
		}
		exists, err := s.Forge.PackageDigest(ctx, projectPath, packageName, image.Digest, credential)
		credential = ""
		if err != nil {
			return failure(ErrorUnavailable, fmt.Sprintf("the registry did not verify the image for service %q", image.Service), err)
		}
		if !exists {
			return failure(ErrorInvalid, fmt.Sprintf("service %q image digest does not exist at %s", image.Service, image.PackagePath))
		}
	}
	return nil
}

// ImpactView is the exact-SHA dry-run result shared by JSON and CLI adapters.
type ImpactView struct {
	View              string                         `json:"view"`
	Subject           store.ViewSubject              `json:"subject"`
	Repository        string                         `json:"repository"`
	Deployment        string                         `json:"deployment"`
	Revision          string                         `json:"revision"`
	DocumentSHA       string                         `json:"document_sha256"`
	CurrentDesiredSHA string                         `json:"current_desired_sha,omitempty"`
	CurrentLive       map[string]string              `json:"current_live"`
	FrozenUnits       map[string]contract.Freeze     `json:"frozen_units,omitempty"`
	Compose           map[string]bundle.ComposeScope `json:"compose,omitempty"`
	Changes           []ImpactChange                 `json:"changes"`
}

// ImpactChange compares one logical resource with current desired and live state.
type ImpactChange struct {
	Identity string         `json:"identity"`
	Kind     string         `json:"kind"`
	Action   string         `json:"action"`
	Desired  map[string]any `json:"desired,omitempty"`
	Planned  map[string]any `json:"planned,omitempty"`
	Live     map[string]any `json:"live,omitempty"`
}

// Impact evaluates one exact SHA through Prepare and compares its semantic resources.
func (s *Service) Impact(ctx context.Context, repository store.Repository, commit string,
	subject store.ViewSubject) (ImpactView, error) {
	if !repository.May(store.CapabilityRevisions) || repository.DeploymentID == 0 {
		return ImpactView{}, failure(ErrorForbidden, "this repository has no attached deployment")
	}
	if subject.Kind == store.SubjectRepository || subject.Deployment != repository.Deployment {
		return ImpactView{}, failure(ErrorForbidden, store.ErrScope.Error())
	}
	candidate, err := s.Prepare(ctx, repository, commit)
	if err != nil {
		return ImpactView{}, err
	}

	current := contract.Result{Deployment: repository.Deployment}
	currentCommit := ""
	var currentDocument []byte
	if desired, desiredErr := s.Store.DesiredRevision(repository.DeploymentID); desiredErr == nil {
		currentCommit = desired.CommitSHA
		if err := json.Unmarshal([]byte(desired.Detail), &current); err != nil {
			return ImpactView{}, internalFailure("decode desired revision for impact", err)
		}
		if desired.CommitSHA == commit {
			currentDocument = candidate.document
		} else {
			currentDocument, err = s.Forge.File(ctx, repository.ProjectID, desired.CommitSHA, contract.DocumentName)
			if err != nil {
				return ImpactView{}, failure(ErrorUnavailable, "could not read the current desired deployment document", err)
			}
		}
	} else if !errors.Is(desiredErr, store.ErrNotFound) {
		return ImpactView{}, internalFailure("read desired revision for impact", desiredErr)
	}

	status, err := s.Store.ScopedStatus(repository, store.ViewSubject{
		Kind: store.SubjectDeployment, Deployment: repository.Deployment,
	})
	if err != nil {
		return ImpactView{}, internalFailure("load live status for impact", err)
	}
	liveResources := map[string]store.ViewResource{}
	liveSHAs := map[string]string{}
	for _, resource := range status.Resources {
		liveResources[resource.Identity] = resource
		if resource.Kind == store.SubjectUnit {
			unit := strings.TrimPrefix(resource.Identity, "unit/")
			liveSHAs[unit] = ""
			if sha, ok := resource.Live["sha"].(string); ok {
				liveSHAs[unit] = sha
			}
		}
	}

	before, err := s.impactResources(ctx, repository, current, currentDocument)
	if err != nil {
		return ImpactView{}, err
	}
	after, err := s.impactResources(ctx, repository, candidate.Result, candidate.document)
	if err != nil {
		return ImpactView{}, err
	}
	identities := make([]string, 0, len(before)+len(after))
	seen := map[string]bool{}
	for identity := range before {
		seen[identity] = true
		identities = append(identities, identity)
	}
	for identity := range after {
		if !seen[identity] {
			identities = append(identities, identity)
		}
	}
	sort.Strings(identities)
	changes := []ImpactChange{}
	frozen := map[string]contract.Freeze{}
	for _, unit := range candidate.Result.Units {
		if unit.Freeze != nil {
			frozen[unit.Name] = *unit.Freeze
		}
	}
	matchedSubject := subject.Kind == store.SubjectDeployment
	if subject.Kind == store.SubjectDeployment && currentCommit != commit {
		action := "update"
		if currentCommit == "" {
			action = "create"
		}
		change := ImpactChange{
			Identity: "deployment/" + repository.Deployment, Kind: store.SubjectDeployment,
			Action: action, Planned: map[string]any{"sha": commit, "document_sha256": candidate.Result.DocumentSHA},
			Live: map[string]any{"units": liveSHAs},
		}
		if currentCommit != "" {
			change.Desired = map[string]any{"sha": currentCommit, "document_sha256": current.DocumentSHA}
		}
		changes = append(changes, change)
	}
	for _, identity := range identities {
		prior, hadPrior := before[identity]
		planned, hasPlanned := after[identity]
		if !impactSubjectIncludes(subject, identity, prior, planned) {
			continue
		}
		matchedSubject = true
		action := ""
		switch {
		case !hadPrior:
			action = "create"
		case !hasPlanned:
			action = "remove"
		case !reflect.DeepEqual(prior.State, planned.State):
			action = "update"
		case planned.Kind == store.SubjectUnit && liveSHAs[strings.TrimPrefix(identity, "unit/")] != unitExpectedRevision(strings.TrimPrefix(identity, "unit/"), commit, frozen):
			action = "reconcile"
		}
		if action == "" {
			continue
		}
		change := ImpactChange{Identity: identity, Kind: planned.Kind, Action: action}
		if !hasPlanned {
			change.Kind = prior.Kind
		}
		if hadPrior {
			change.Desired = prior.State
		}
		if hasPlanned {
			change.Planned = planned.State
		}
		if live, found := liveResources[identity]; found {
			change.Live = map[string]any{"state": live.Live, "runtime": live.Runtime}
		} else if host, ok := planned.State["host"].(string); ok {
			if live, found := liveResources["route/"+host]; found {
				change.Live = map[string]any{"state": live.Live, "runtime": live.Runtime}
			}
		} else if host, ok := prior.State["host"].(string); ok {
			if live, found := liveResources["route/"+host]; found {
				change.Live = map[string]any{"state": live.Live, "runtime": live.Runtime}
			}
		}
		changes = append(changes, change)
	}
	if !matchedSubject {
		return ImpactView{}, failure(ErrorNotFound, "subject not found")
	}
	compose := map[string]bundle.ComposeScope{}
	for _, unit := range candidate.Result.Units {
		if unit.Freeze != nil || unit.State != contract.UnitActive || unit.Runtime != "compose" ||
			(subject.Kind == store.SubjectUnit && subject.Unit != unit.Name) || subject.Kind == store.SubjectResource {
			continue
		}
		live, err := s.Store.LiveActivationPayload(repository.Deployment, unit.Name)
		if err != nil && !errors.Is(err, store.ErrNotFound) {
			return ImpactView{}, internalFailure("read live activation for impact", err)
		}
		resource := liveResources["unit/"+unit.Name]
		rotated := rotatedServices(candidate.validated.Spec, unit.Name, resource)
		_, scope, err := bundle.CompileUpdate(ctx, candidate.validated, candidate.document, unit.Name, commit, live, rotated)
		if err != nil {
			return ImpactView{}, internalFailure("compare live Compose services", err)
		}
		compose[unit.Name] = scope
	}
	return ImpactView{
		View: "impact", Compose: compose, Subject: subjectWithIdentity(repository, subject),
		Repository: repository.ProjectPath, Deployment: repository.Deployment,
		Revision: commit, DocumentSHA: candidate.Result.DocumentSHA,
		CurrentDesiredSHA: currentCommit, CurrentLive: liveSHAs, FrozenUnits: frozen, Changes: changes,
	}, nil
}

// Only consumers of an outstanding generation are interrupted. A dynamic
// database lease can be scoped to one particular service.
func rotatedServices(spec contract.Spec, unit string, resource store.ViewResource) map[string]bool {
	rotated := map[string]bool{}
	deliveries, _ := resource.Live["secret_deliveries"].([]map[string]any)
	for _, delivery := range deliveries {
		if delivery["expected_generation"] == nil || delivery["expected_generation"] == delivery["delivered_generation"] {
			continue
		}
		service, _ := delivery["service"].(string)
		for name, declared := range spec.Services {
			if service != "" && service != name {
				continue
			}
			for _, binding := range declared.Secrets {
				if delivery["identity"] == "secret/"+binding.Use && binding.AppliesTo(spec.Secrets[binding.Use], unit) {
					rotated[name] = true
				}
			}
		}
	}
	return rotated
}

func unitExpectedRevision(unit, commit string, frozen map[string]contract.Freeze) string {
	if hold, exists := frozen[unit]; exists {
		return hold.Revision
	}
	return commit
}

type impactResource struct {
	Kind  string
	State map[string]any
}

// A freeze changes the effective unit revision, not the candidate document for
// its siblings. Project the pin before diffing so plans never suggest applying
// a sibling's new image, route or placement to the held unit.
func (s *Service) impactResources(ctx context.Context, repository store.Repository, result contract.Result, document []byte) (map[string]impactResource, error) {
	result = canonicalResult(result)
	var spec *contract.Spec
	if len(document) > 0 {
		decoded, err := contract.Decode(document)
		if err != nil {
			return nil, failure(ErrorInternal, "could not decode validated document", err)
		}
		spec = &decoded
	}
	for index, unit := range result.Units {
		if unit.Freeze == nil {
			continue
		}
		pinned, err := s.Store.RevisionResult(repository.DeploymentID, unit.Freeze.Revision)
		if err != nil {
			return nil, failure(ErrorInternal, "could not read frozen revision", err)
		}
		pinned = canonicalResult(pinned)
		for _, placement := range pinned.Units {
			if placement.Name == unit.Name {
				placement.Freeze = unit.Freeze
				result.Units[index] = placement
			}
		}
		result.Images = slices.DeleteFunc(result.Images, func(image contract.ImagePin) bool { return image.Unit == unit.Name })
		for _, image := range pinned.Images {
			if image.Unit == unit.Name {
				result.Images = append(result.Images, image)
			}
		}
		if spec != nil {
			oldDocument, err := s.Forge.File(ctx, repository.ProjectID, unit.Freeze.Revision, contract.DocumentName)
			if err != nil {
				return nil, failure(ErrorUnavailable, "could not read frozen deployment document", err)
			}
			oldSpec, err := contract.Decode(oldDocument)
			if err != nil {
				return nil, failure(ErrorInvalid, "could not decode frozen deployment document", err)
			}
			spec.Units[unit.Name] = oldSpec.Units[unit.Name]
		}
	}
	return desiredImpactResources(result, spec), nil
}

func desiredImpactResources(result contract.Result, spec *contract.Spec) map[string]impactResource {
	result = canonicalResult(result)
	out := map[string]impactResource{}
	multiUnitImages := false
	seenUnit := ""
	for _, image := range result.Images {
		if seenUnit != "" && image.Unit != seenUnit {
			multiUnitImages = true
			break
		}
		seenUnit = image.Unit
	}
	for _, image := range result.Images {
		identity := "service/" + image.Service
		if multiUnitImages {
			identity = "service/" + image.Unit + "/" + image.Service
		}
		out[identity] = impactResource{Kind: "service", State: valueMap(image)}
	}
	for _, unit := range result.Units {
		out["unit/"+unit.Name] = impactResource{Kind: store.SubjectUnit, State: valueMap(unit)}
	}
	for _, secret := range result.Secrets {
		state := valueMap(secret)
		delete(state, "public_key")
		state["public_key_present"] = secret.PublicKey != ""
		out["secret/"+secret.ID] = impactResource{Kind: "secret", State: state}
	}
	for _, backup := range result.Backups {
		out["backup/"+backup.ID] = impactResource{Kind: "backup", State: valueMap(backup)}
	}
	for _, installation := range result.Installations {
		out["installation/"+installation.Name] = impactResource{Kind: "installation", State: valueMap(installation)}
	}
	for _, credential := range result.Credentials {
		out["credential/"+credential.Name] = impactResource{Kind: "credential", State: valueMap(credential)}
	}
	for _, binding := range result.Bindings {
		identity := "binding/" + binding.Service + "/" + binding.Alias
		out[identity] = impactResource{Kind: "binding", State: valueMap(binding)}
	}
	if spec == nil {
		return out
	}
	addBinding := func(host, canonical, exposure string, binding map[string]any) {
		identity := "route/" + host
		resource := out[identity]
		if resource.State == nil {
			resource = impactResource{Kind: "route", State: map[string]any{
				"host": host, "canonical_host": canonical, "exposure": exposure,
				"bindings": []map[string]any{},
			}}
			out[identity] = resource
		}
		bindings := resource.State["bindings"].([]map[string]any)
		resource.State["bindings"] = append(bindings, binding)
	}
	// HTTP routes own canonical names, including when a publication shares
	// an alias. All bindings of one host belong to the same unit.
	for unitName, unit := range spec.Units {
		for endpoint, route := range unit.Routes {
			for _, host := range route.Hosts() {
				addBinding(host, route.Host, route.Exposure, map[string]any{
					"unit": unitName, "endpoint": endpoint, "path": route.Path, "tls": route.TLS,
					"monitor_path": route.MonitorPath(), "monitor_responses": route.MonitorResponses(),
					"analytics": route.Analytics,
				})
			}
		}
		for endpoint, publication := range unit.Publications {
			state := map[string]any{
				"unit": unitName, "endpoint": endpoint, "host": publication.Host,
				"exposure": publication.Exposure,
			}
			if service, endpointName, err := contract.ParseEndpointRef(endpoint); err == nil {
				if declared, found := spec.Services[service].Endpoints[endpointName]; found {
					state["protocol"] = declared.Protocol
					state["port"] = declared.Port
				}
			}
			out["publication/"+unitName+"/"+endpoint] = impactResource{Kind: "publication", State: state}
			addBinding(publication.Host, publication.Host, publication.Exposure, map[string]any{
				"unit": unitName, "endpoint": endpoint, "publication": true,
				"protocol": state["protocol"], "port": state["port"],
			})
		}
	}
	for identity, resource := range out {
		if resource.Kind != "route" {
			continue
		}
		bindings := resource.State["bindings"].([]map[string]any)
		sort.Slice(bindings, func(i, j int) bool {
			left := fmt.Sprint(bindings[i]["unit"], "/", bindings[i]["endpoint"])
			right := fmt.Sprint(bindings[j]["unit"], "/", bindings[j]["endpoint"])
			return left < right
		})
		resource.State["bindings"] = bindings
		out[identity] = resource
	}
	return out
}

func canonicalResult(result contract.Result) contract.Result {
	result.Images = append([]contract.ImagePin(nil), result.Images...)
	result.Units = append([]contract.Placement(nil), result.Units...)
	soleUnit := ""
	if len(result.Units) == 1 {
		soleUnit = result.Units[0].Name
	}
	for index := range result.Images {
		if result.Images[index].Unit == "" && soleUnit != "" {
			result.Images[index].Unit = soleUnit
		}
	}
	for index := range result.Units {
		if result.Units[index].Runtime != "" {
			continue
		}
		result.Units[index].Runtime = "compose"
		if result.Units[index].HostApplication != "" {
			result.Units[index].Runtime = "host-application"
		}
	}
	return result
}

func valueMap(value any) map[string]any {
	raw, _ := json.Marshal(value)
	out := map[string]any{}
	_ = json.Unmarshal(raw, &out)
	return out
}

func impactSubjectIncludes(subject store.ViewSubject, identity string, resources ...impactResource) bool {
	switch subject.Kind {
	case store.SubjectDeployment:
		return true
	case store.SubjectUnit:
		if identity == "unit/"+subject.Unit || strings.HasPrefix(identity, "publication/"+subject.Unit+"/") {
			return true
		}
		for _, resource := range resources {
			if resource.State["unit"] == subject.Unit {
				return true
			}
			units, _ := resource.State["units"].([]any)
			for _, unit := range units {
				if unit == subject.Unit {
					return true
				}
			}
			bindings, _ := resource.State["bindings"].([]map[string]any)
			for _, binding := range bindings {
				if binding["unit"] == subject.Unit {
					return true
				}
			}
		}
		return false
	case store.SubjectResource:
		return identity == subject.Resource
	default:
		return false
	}
}

func subjectWithIdentity(repository store.Repository, subject store.ViewSubject) store.ViewSubject {
	switch subject.Kind {
	case store.SubjectRepository:
		subject.Identity = fmt.Sprintf("repository/%s/%d", repository.Forge, repository.ProjectID)
	case store.SubjectDeployment:
		subject.Identity = "deployment/" + subject.Deployment
	case store.SubjectUnit:
		subject.Identity = "unit/" + subject.Unit
	case store.SubjectResource:
		subject.Identity = subject.Resource
	}
	return subject
}

// IsConflict reports a valid revision blocked by current desired-state lifecycle rules.
func IsConflict(err error) bool {
	return errors.Is(err, store.ErrUnitFrozen) || errors.Is(err, store.ErrUnitMovement) || errors.Is(err, store.ErrActiveUnitRemoval) ||
		errors.Is(err, store.ErrUnitNotPurged) || errors.Is(err, store.ErrPurgedUnitActivation) ||
		errors.Is(err, store.ErrUnitPurgeStarted) || errors.Is(err, store.ErrActiveSecretRemoval) ||
		errors.Is(err, store.ErrSecretNotRetired) || errors.Is(err, store.ErrSecretScopeChange) ||
		errors.Is(err, store.ErrExportHasConsumers) || errors.Is(err, store.ErrImportRejected) ||
		errors.Is(err, store.ErrSecretIdentityChange) || errors.Is(err, store.ErrUnknownBackupPolicy) ||
		errors.Is(err, store.ErrDatabaseCoverage) || errors.Is(err, store.ErrListenerHeld) ||
		errors.Is(err, store.ErrGrantOperationPending) || errors.Is(err, store.ErrInstallationMovement) ||
		errors.Is(err, store.ErrActiveInstallationRemoval) || errors.Is(err, store.ErrRemovalPlanChanged) ||
		errors.Is(err, store.ErrSecretDestroying)
}
