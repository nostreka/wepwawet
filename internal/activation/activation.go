// Package activation prepares and queues unit operations independently of the operator surface.
package activation

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/nostreka/wepwawet/internal/authority"
	"github.com/nostreka/wepwawet/internal/bundle"
	"github.com/nostreka/wepwawet/internal/contract"
	"github.com/nostreka/wepwawet/internal/forge"
	"github.com/nostreka/wepwawet/internal/identity"
	"github.com/nostreka/wepwawet/internal/store"
	"github.com/nostreka/wepwawet/internal/target"
)

// Service composes activation with its configured authority and repository access.
type Service struct {
	Store              *store.Store
	Authority          *authority.Client
	Forge              forge.Forge
	AnalyticsScriptURL string
}

// Outcome identifies the queued operation, optional fleet run, and compiled metadata.
type Outcome struct {
	Operation store.Operation
	RunID     string
	Bundle    target.Bundle
}

// Activate prepares one unit, reconciles its credentials and queues its closed operation.
func (s *Service) Activate(ctx context.Context, deployment, unit string) (Outcome, error) {
	return s.activate(ctx, deployment, unit, store.UnitActivation{}, "", "")
}

// ActivateReviewed executes one already-owned operator submission. Preparation
// remains outside SQLite; queue admission revalidates and links the review.
func (s *Service) ActivateReviewed(ctx context.Context, deployment, unit, submissionID string) (Outcome, error) {
	if submissionID == "" {
		return Outcome{}, errors.New("reviewed activation needs a submission")
	}
	return s.activate(ctx, deployment, unit, store.UnitActivation{SubmissionID: submissionID}, "", "")
}

// ActivateAutomatic queues the controller's delivery of an evaluated revision
// and effective digest to an active, unfrozen unit. A superseded revision or
// prepared inputs with another digest return store.ErrConflict, leaving the
// decision to the next controller evaluation.
func (s *Service) ActivateAutomatic(ctx context.Context, deployment, unit, expectedSHA, expectedDigest, workStamp string) (Outcome, error) {
	if expectedSHA == "" || expectedDigest == "" {
		return Outcome{}, errors.New("automatic activation needs an evaluated revision and digest")
	}
	evaluated, err := s.Store.UnitDelivery(deployment, unit)
	if errors.Is(err, store.ErrNotFound) {
		return Outcome{}, store.ErrConflict
	}
	if err != nil {
		return Outcome{}, err
	}
	if evaluated.DesiredSHA != expectedSHA || evaluated.DesiredDigest != expectedDigest || evaluated.Problem != "" {
		return Outcome{}, store.ErrConflict
	}
	return s.activate(ctx, deployment, unit, store.UnitActivation{Automatic: true, WorkStamp: workStamp}, expectedSHA, expectedDigest)
}

func (s *Service) activate(ctx context.Context, deployment, unit string, request store.UnitActivation,
	expectedSHA, expectedDigest string) (Outcome, error) {
	placed, desiredSHA, err := s.Store.UnitPlacement(deployment, unit)
	if err != nil {
		return Outcome{}, err
	}
	if placed.Freeze != nil {
		return Outcome{}, fmt.Errorf("unit %s/%s is frozen at revision %s (%s): %w",
			deployment, unit, placed.Freeze.Revision, placed.Freeze.Reason, store.ErrUnitFrozen)
	}
	if request.Automatic && (placed.State != store.UnitActive || desiredSHA != expectedSHA) {
		return Outcome{}, fmt.Errorf("unit %s/%s no longer awaits revision %s: %w",
			deployment, unit, expectedSHA, store.ErrConflict)
	}
	prepared, err := s.Prepare(ctx, deployment, unit)
	if err != nil {
		return Outcome{}, err
	}
	if prepared.ExecutorID == "" {
		if err := prepared.ReconcileSecrets(ctx, s.Store); err != nil {
			return Outcome{}, err
		}
		if err := attachRegistryAuth(s.Store, &prepared.Bundle); err != nil {
			return Outcome{}, err
		}
	}
	if request.Digest, err = s.activationDigest(ctx, prepared); err != nil {
		return Outcome{}, err
	}
	if request.Automatic && (prepared.DesiredSHA != expectedSHA || request.Digest != expectedDigest) {
		return Outcome{}, fmt.Errorf("unit %s/%s prepared inputs differ from the evaluated revision %s: %w",
			deployment, unit, expectedSHA, store.ErrConflict)
	}

	run, err := s.queueFleetActivation(ctx, prepared, request)
	if err != nil {
		return Outcome{}, err
	}
	if run.ID != "" {
		return Outcome{Operation: store.Operation{ID: run.OperationID, TargetID: run.TargetID, Type: target.OpActivate, Status: store.StatusQueued}, RunID: run.ID, Bundle: prepared.Bundle}, nil
	}
	operation, err := prepared.queue(s.Store, request)
	if err != nil {
		return Outcome{}, err
	}
	return Outcome{Operation: operation, Bundle: prepared.Bundle}, nil
}

// activationDigest is the effective identity of what the prepared activation
// delivers: the unit's document identity plus the static secret generations its
// bindings carry. Automatic delivery evaluates the same identity.
func (s *Service) activationDigest(ctx context.Context, prepared *Prepared) (string, error) {
	validated, err := contract.Validate(ctx, prepared.document, prepared.Bundle.Deployment)
	if err != nil {
		return "", err
	}
	base, err := validated.UnitActivationDigest(prepared.Bundle.Unit)
	if err != nil {
		return "", err
	}
	generations := map[string]int{}
	for _, binding := range prepared.Bundle.Secrets {
		// Platform secrets are bound outside the deployment's secret instances.
		if binding.GlobalSecret == "" {
			generations[binding.Secret] = binding.Version
		}
	}
	return s.Store.PreparedUnitDeliveryDigest(prepared.Bundle.Deployment, prepared.Bundle.Unit,
		base, validated.Result, generations)
}

// Prepared is one prepared unit mutation: the exact desired document
// compiled for one unit, plus the authority access its secrets need.
type Prepared struct {
	repository store.Repository
	client     *authority.Client
	document   []byte
	TargetID   string
	ExecutorID string
	DesiredSHA string
	Bundle     target.Bundle
}

// Prepare compiles the accepted unit and resolves its value-free runtime bindings.
// It reserves declared listeners and binding generations; it is not a dry run.
func (s *Service) Prepare(ctx context.Context, deployment, unit string) (*Prepared, error) {
	database := s.Store
	placed, desiredSHA, err := database.UnitPlacement(deployment, unit)
	if err != nil {
		return nil, err
	}
	if placed.State != store.UnitActive {
		return nil, fmt.Errorf("unit %s/%s is desired %s and cannot be activated", deployment, unit, placed.State)
	}
	if placed.Freeze != nil {
		desiredSHA = placed.Freeze.Revision
	}
	targetID := placed.Target
	capability := "compose"
	if placed.Runtime == "host-application" {
		capability = "caddy"
	}
	tgt, err := database.TargetByID(targetID)
	if err != nil {
		return nil, err
	}
	if !slices.Contains(tgt.Capabilities, capability) {
		return nil, fmt.Errorf("target %s is not approved for %s", targetID, capability)
	}
	client, forgeClient := s.Authority, s.Forge
	repository, err := database.RepositoryByDeployment(deployment)
	if err != nil {
		return nil, err
	}
	document, err := forgeClient.File(ctx, repository.ProjectID, desiredSHA, contract.DocumentName)
	if err != nil {
		return nil, fmt.Errorf("fetch %s at %s: %w", contract.DocumentName, desiredSHA, err)
	}
	var compiled target.Bundle
	if placed.Runtime == "host-application" {
		compiled, err = bundle.CompileHostApplication(ctx, document, deployment, unit, desiredSHA)
	} else {
		validated, validateErr := contract.Validate(ctx, document, deployment)
		if validateErr != nil {
			return nil, validateErr
		}
		live, liveErr := database.LiveActivationPayload(deployment, unit)
		if liveErr != nil && !errors.Is(liveErr, store.ErrNotFound) {
			return nil, liveErr
		}
		compiled, _, err = bundle.CompileUpdate(ctx, validated, document, unit, desiredSHA, live, nil)
	}
	if err != nil {
		return nil, err
	}
	if compiled.Target != targetID {
		return nil, fmt.Errorf("unit %s is placed on %s, not %s", unit, compiled.Target, targetID)
	}
	// A target predating service revisions would report success after
	// relabelling every container, invalidating the stored restart payload.
	if !tgt.ProviderFacts.ServiceRevisions && slices.ContainsFunc(compiled.Services, func(service target.Service) bool {
		return service.Revision != "" && service.Revision != desiredSHA
	}) {
		return nil, fmt.Errorf("target %s has not reported support for per-service Compose revisions; wait for its upgraded heartbeat", targetID)
	}
	if err := attachCredentialMounts(database, deployment, unit, targetID, &compiled); err != nil {
		return nil, err
	}
	for _, capability := range requiredCapabilities(compiled) {
		if !slices.Contains(tgt.Capabilities, capability) {
			return nil, fmt.Errorf("target %s is not approved for %s", targetID, capability)
		}
	}
	if len(compiled.Publications) > 0 {
		for _, publication := range compiled.Publications {
			switch publication.Exposure {
			case contract.ExposurePrivate:
				if strings.TrimSpace(tgt.Address) == "" {
					return nil, fmt.Errorf("target %s has no registered private bind address", targetID)
				}
			case contract.ExposurePublic:
				if strings.TrimSpace(tgt.PublicIPv4) == "" || strings.TrimSpace(tgt.PublicIPv6) == "" {
					return nil, fmt.Errorf("target %s has no registered public bind addresses", targetID)
				}
			}
		}
		if err := database.ClaimListeners(targetID, deployment, unit, compiled.Listeners()); err != nil {
			return nil, err
		}
	}
	if compiled.HostApplication == nil {
		if err := enrichBackupSchedules(database, &compiled); err != nil {
			return nil, err
		}
		if err := database.ReconcileDeploymentWorkloadGrants(deployment); err != nil {
			return nil, err
		}
		if err := enrichGrants(database, &compiled); err != nil {
			return nil, err
		}
		for _, binding := range compiled.Secrets {
			if err := binding.ValidateResolvedParts(); err != nil {
				return nil, err
			}
		}
		if err := enrichAnalytics(database, &compiled, s.AnalyticsScriptURL); err != nil {
			return nil, err
		}
	}
	return &Prepared{
		repository: repository,
		client:     client,
		document:   document,
		TargetID:   targetID,
		ExecutorID: placed.Executor,
		DesiredSHA: desiredSHA,
		Bundle:     compiled,
	}, nil
}

// enrichBackupSchedules fills each executable coverage item from the currently
// applied policy catalog, so the target can run the schedule while the control
// plane is unreachable. The read happens after the desired revision is already
// accepted, so the bundle pairs that revision's coverage with one coherent
// applied catalog; an unknown or absent policy refuses the activation instead
// of shipping a unit that could never schedule itself.
func enrichBackupSchedules(database *store.Store, compiled *target.Bundle) error {
	if len(compiled.Backups) == 0 {
		return nil
	}
	catalog, err := database.BackupPolicyCatalog()
	if errors.Is(err, store.ErrNotFound) {
		for _, coverage := range compiled.Backups {
			if coverage.Policy != contract.PolicyNone {
				return fmt.Errorf("backup %s names policy %s, but no catalog is applied",
					coverage.ID, coverage.Policy)
			}
		}
		return nil
	}
	if err != nil {
		return err
	}
	applied := map[string]store.BackupPolicy{}
	for _, policy := range catalog.Policies {
		applied[policy.Name] = policy
	}
	for index, coverage := range compiled.Backups {
		if coverage.Policy == contract.PolicyNone {
			continue
		}
		policy, known := applied[coverage.Policy]
		if !known {
			return fmt.Errorf("backup %s names policy %s, which the applied catalog does not define",
				coverage.ID, coverage.Policy)
		}
		compiled.Backups[index].Captures = make([]target.BackupCapture, 0, len(policy.Captures))
		for _, capture := range policy.Captures {
			compiled.Backups[index].Captures = append(compiled.Backups[index].Captures, target.BackupCapture{
				Name: capture.Name, Schedule: capture.Schedule, Delay: capture.RandomizedDelay,
				Destinations: append([]string(nil), capture.Destinations...),
			})
		}
	}
	return nil
}

// enrichManagement gives the provider unit the listener Wepwawet publishes on
// the target's mesh address for its own database issuer. It is derived from the
// producer's declared endpoint, so no deployment names a management port.
func enrichManagement(database *store.Store, compiled *target.Bundle) error {
	declarations, err := database.SecretDeclarationsOfDeployment(compiled.Deployment)
	if err != nil {
		return err
	}
	seen := map[string]bool{}
	for _, declaration := range declarations {
		if declaration.State != store.SecretActive {
			continue
		}
		if declaration.DatabaseMode() == "" && declaration.Type != store.SecretTypeOIDCClient {
			continue
		}
		service, _, err := contract.ParseEndpointRef(declaration.Endpoint)
		if err != nil || declaration.Port <= 0 || seen[service] {
			continue
		}
		seen[service] = true
		compiled.Management = append(compiled.Management, target.ManagementListener{
			Service: service, Port: declaration.Port,
		})
	}
	return EnrichIAM(database, declarations, compiled)
}

// EnrichIAM resolves the issuer metadata shared by activation and retirement.
func EnrichIAM(database *store.Store, declarations []store.SecretDeclaration, compiled *target.Bundle) error {
	var issuer store.SecretDeclaration
	var pat target.SecretBinding
	for _, declaration := range declarations {
		if declaration.State == store.SecretActive && declaration.Type == store.SecretTypeOIDCClient &&
			declaration.Source != store.SecretSourceImport {
			issuer = declaration
		}
	}
	for _, binding := range compiled.Secrets {
		if binding.IsIssuedPAT() {
			pat = binding
			break
		}
	}
	if issuer.SecretID != "" && (pat.Secret != "" || compiled.LoginPolicy != nil) {
		audience := issuerAudience(compiled.Routes)
		service, _, _ := contract.ParseEndpointRef(issuer.Endpoint)
		host, err := targetAddress(database, compiled.Target)
		if err != nil {
			return err
		}
		compiled.IAM = &target.IAMActivation{
			Issuer:         compiled.Deployment,
			SystemUser:     issuer.SystemUser,
			Audience:       audience,
			PATUserID:      "login",
			PATAlias:       pat.Secret,
			Management:     service,
			ManagementHost: host,
			Port:           issuer.Port,
		}
	}
	// The issuer's own client import resolves against the activation above.
	return enrichImportedOIDC(database, compiled)
}

func enrichImportedOIDC(database *store.Store, compiled *target.Bundle) error {
	for index, binding := range compiled.Secrets {
		if binding.AuthorityDeployment == "" || binding.AuthoritySecret == "" {
			continue
		}
		producer, err := database.SecretDeclarationOf(binding.AuthorityDeployment, binding.AuthoritySecret)
		if err != nil {
			return fmt.Errorf("oidc import %s: %w", binding.Secret, err)
		}
		if producer.Type != store.SecretTypeOIDCClient {
			continue
		}
		compiled.Secrets[index].Type = contract.TypeOIDCClient
		binding = compiled.Secrets[index]
		if producer.Port <= 0 {
			return fmt.Errorf("oidc import %s: producer is not an oidc issuer", binding.Secret)
		}
		if compiled.IAM != nil {
			continue
		}
		audience, err := producerAudience(database, binding.AuthorityDeployment)
		if err != nil {
			return err
		}
		service, _, err := contract.ParseEndpointRef(producer.Endpoint)
		if err != nil {
			return fmt.Errorf("oidc import %s: %w", binding.Secret, err)
		}
		host, err := database.DeploymentTargetAddress(binding.AuthorityDeployment)
		if err != nil {
			return err
		}
		compiled.IAM = &target.IAMActivation{
			Issuer:         binding.AuthorityDeployment,
			SystemUser:     producer.SystemUser,
			Audience:       audience,
			Management:     service,
			ManagementHost: host,
			Port:           producer.Port,
		}
	}
	return nil
}

func issuerAudience(routes []target.Route) string {
	audience := ""
	for _, route := range routes {
		if route.Host == "" {
			continue
		}
		audience = "https://" + route.Host
		if route.Path == "" {
			break
		}
	}
	return audience
}

func producerAudience(database *store.Store, producerDeployment string) (string, error) {
	host, err := database.IssuerHost(producerDeployment)
	if err != nil {
		return "", err
	}
	return "https://" + host, nil
}

func targetAddress(database *store.Store, targetID string) (string, error) {
	tgt, err := database.TargetByID(targetID)
	if err != nil {
		return "", err
	}
	return tgt.Address, nil
}

func enrichGrants(database *store.Store, compiled *target.Bundle) error {
	if err := enrichManagement(database, compiled); err != nil {
		return err
	}
	grants, err := database.Grants(compiled.Deployment)
	if err != nil {
		return err
	}
	for _, grant := range grants {
		if grant.State != store.GrantActive {
			continue
		}
		producer, err := database.SecretDeclarationOf(grant.ProducerDeployment, grant.ProducerSecret)
		if err != nil {
			return fmt.Errorf("grant %s/%s: %w", grant.ProducerDeployment, grant.ProducerSecret, err)
		}
		if producer.Type != store.SecretTypeServiceEndpoint && producer.Type != store.SecretTypeDatabaseCredentials {
			continue
		}
		if producer.Type == store.SecretTypeServiceEndpoint {
			continue
		}
		providerService, _, err := contract.ParseEndpointRef(producer.Endpoint)
		if err != nil {
			return fmt.Errorf("grant %s/%s: %w", grant.ProducerDeployment, grant.ProducerSecret, err)
		}
		if compiled.Deployment == grant.ProducerDeployment {
			consumers, err := database.DeploymentUnits(grant.ConsumerDeployment)
			if err != nil {
				return err
			}
			for _, consumer := range consumers {
				if consumer.State != store.UnitActive || consumer.Target != compiled.Target {
					continue
				}
				bound, err := database.UnitConsumesImport(grant.ConsumerDeployment, consumer, grant.ConsumerAlias)
				if err != nil {
					return err
				}
				if !bound {
					continue
				}
				// Each consumer unit resolves its own producer unit, so this
				// unit provides only the consumers that resolve to it.
				producerUnit, err := colocatedUnit(database, grant.ProducerDeployment, compiled.Target, consumer.Name)
				if err != nil {
					return err
				}
				if producerUnit != compiled.Unit {
					continue
				}
				compiled.Grants = append(compiled.Grants, makeGrantAttachment(grant, producer, producerUnit, consumer.Name, providerService, target.GrantRoleProvider, nil))
			}
			continue
		}
		if compiled.Deployment != grant.ConsumerDeployment {
			continue
		}
		services := consumerServices(*compiled, grant.ConsumerAlias)
		if len(services) == 0 {
			continue
		}
		producerUnit, err := colocatedUnit(database, grant.ProducerDeployment, compiled.Target, compiled.Unit)
		if err != nil {
			return err
		}
		if producerUnit == "" {
			return fmt.Errorf("import %s of deployment/%s/%s: no producer unit on target %s",
				grant.ConsumerAlias, grant.ProducerDeployment, grant.ProducerSecret, compiled.Target)
		}
		attachment := makeGrantAttachment(grant, producer, producerUnit, compiled.Unit, providerService, target.GrantRoleConsumer, services)
		compiled.Grants = append(compiled.Grants, attachment)
		if producer.Type == store.SecretTypeDatabaseCredentials {
			consumer, err := database.SecretDeclarationOf(grant.ConsumerDeployment, grant.ConsumerAlias)
			if err != nil {
				return fmt.Errorf("import %s: %w", grant.ConsumerAlias, err)
			}
			if err := stampDatabaseBindings(database, compiled, grant.ConsumerAlias, attachment, producer, consumer); err != nil {
				return err
			}
			continue
		}
		if err := stampEndpointBindings(compiled, grant.ConsumerAlias, attachment); err != nil {
			return err
		}
	}
	return enrichServiceGrants(database, compiled)
}

func enrichServiceGrants(database *store.Store, compiled *target.Bundle) error {
	grants, err := database.WorkloadGrants(compiled.Deployment)
	if err != nil {
		return err
	}
	for _, grant := range grants {
		providerSide := compiled.Deployment == grant.ProducerDeployment && compiled.Unit == grant.ProviderUnit
		consumerSide := compiled.Deployment == grant.ConsumerDeployment && compiled.Unit == grant.ConsumerUnit
		if !providerSide && !consumerSide {
			continue
		}
		side := target.ServiceGrantSideBoth
		transportHost := ""
		transportPort := 0
		if grant.Locality == "fleet" {
			if providerSide {
				side = target.ServiceGrantSideProvider
			} else {
				side = target.ServiceGrantSideConsumer
			}
			if grant.DesiredPresent {
				claimed, host, err := database.ClaimWorkloadGrantListener(grant.ID)
				if err != nil {
					return fmt.Errorf("service grant %s listener: %w", grant.ID, err)
				}
				grant = claimed
				transportHost = host
				transportPort = grant.ListenerPort
			} else {
				tgt, err := database.TargetByID(grant.ProviderTarget)
				if err != nil {
					return fmt.Errorf("service grant %s provider target: %w", grant.ID, err)
				}
				transportHost = tgt.Address
				transportPort = grant.ListenerPort
			}
		}
		if !grant.DesiredPresent {
			compiled.ServiceGrants = append(compiled.ServiceGrants, target.ServiceGrant{
				ID: grant.ID, DesiredPresent: false, Locality: grant.Locality, Side: side,
				ProducerDeployment: grant.ProducerDeployment, ProducerUnit: grant.ProviderUnit,
				ConsumerDeployment: grant.ConsumerDeployment, ConsumerUnit: grant.ConsumerUnit,
				ConsumerService: grant.ConsumerService, ConsumerAlias: grant.ConsumerAlias,
				ProviderTarget: grant.ProviderTarget, ConsumerTarget: grant.ConsumerTarget,
				TransportHost: transportHost, TransportPort: transportPort,
				IngressGeneration: grant.IngressGeneration, EgressGeneration: grant.EgressGeneration,
			})
			continue
		}
		producer, err := database.SecretDeclarationOf(grant.ProducerDeployment, grant.ProducerSecret)
		if err != nil {
			return fmt.Errorf("service grant %s: %w", grant.ID, err)
		}
		service, _, err := contract.ParseEndpointRef(producer.Endpoint)
		if err != nil {
			return fmt.Errorf("service grant %s: %w", grant.ID, err)
		}
		compiled.ServiceGrants = append(compiled.ServiceGrants, target.ServiceGrant{
			ID: grant.ID, DesiredPresent: grant.DesiredPresent, Locality: grant.Locality, Side: side,
			Protocol: grant.Protocol, Capabilities: grant.Capabilities,
			ProducerDeployment: grant.ProducerDeployment, ProducerUnit: grant.ProviderUnit,
			ProducerService: service, ProducerPort: producer.Port,
			ConsumerDeployment: grant.ConsumerDeployment, ConsumerUnit: grant.ConsumerUnit,
			ConsumerService: grant.ConsumerService, ConsumerAlias: grant.ConsumerAlias,
			EgressHost:     target.ServiceGrantEgressHost(grant.ID),
			ProviderTarget: grant.ProviderTarget, ConsumerTarget: grant.ConsumerTarget,
			TransportHost: transportHost, TransportPort: transportPort,
			IngressGeneration: grant.IngressGeneration, EgressGeneration: grant.EgressGeneration,
			ClientSerial: grant.ClientSerial, ClientExpiresAt: grant.ClientExpiresAt,
			ServerSerial: grant.ServerSerial, ServerExpiresAt: grant.ServerExpiresAt,
		})
		if consumerSide && grant.DesiredPresent {
			if err := stampServiceGrantBinding(compiled, grant.ConsumerAlias,
				grant.ConsumerService, target.ServiceGrantEgressHost(grant.ID), producer.Port); err != nil {
				return err
			}
		}
	}
	return nil
}

func stampServiceGrantBinding(compiled *target.Bundle, alias, service, host string, port int) error {
	for index, binding := range compiled.Secrets {
		if binding.Secret != alias || binding.Service != service {
			continue
		}
		if len(binding.Parts) == 0 {
			return fmt.Errorf("secret %s is a service_endpoint and must request parts", alias)
		}
		compiled.Secrets[index].Type = contract.TypeServiceEndpoint
		compiled.Secrets[index].Host = host
		compiled.Secrets[index].Port = port
	}
	return nil
}

// colocatedUnit resolves which unit of a producer deployment a consumer unit on
// the same target imports from: the only one there, or the one carrying the
// consumer's own name. It reports no unit as an empty name, and refuses to guess
// between several units none of which the consumer is named after.
func colocatedUnit(database *store.Store, deployment, targetID, consumerUnit string) (string, error) {
	units, err := database.DeploymentUnits(deployment)
	if err != nil {
		return "", err
	}
	var candidates []string
	for _, unit := range units {
		if unit.State != store.UnitActive || unit.Target != targetID {
			continue
		}
		candidates = append(candidates, unit.Name)
	}
	if match, ok := store.ProducerUnit(candidates, consumerUnit); ok {
		return match, nil
	}
	if len(candidates) == 0 {
		return "", nil
	}
	return "", fmt.Errorf("deployment %s has %d units on target %s and none named %q: %s",
		deployment, len(candidates), targetID, consumerUnit, strings.Join(candidates, ", "))
}

func makeGrantAttachment(grant store.Grant, producer store.SecretDeclaration, producerUnit, consumerUnit, providerService, role string, consumerServices []string) target.GrantAttachment {
	identity := target.GrantIdentity(grant.ProducerDeployment, producerUnit, grant.ProducerSecret,
		grant.ConsumerDeployment, consumerUnit, grant.ConsumerAlias)
	return target.GrantAttachment{
		Name:               target.GrantNetworkName(identity),
		ProviderAlias:      target.GrantProviderAlias(identity),
		Port:               producer.Port,
		Role:               role,
		ProviderService:    providerService,
		ConsumerServices:   consumerServices,
		ProducerDeployment: grant.ProducerDeployment,
		ProducerUnit:       producerUnit,
		ProducerSecret:     grant.ProducerSecret,
		ConsumerDeployment: grant.ConsumerDeployment,
		ConsumerUnit:       consumerUnit,
		ConsumerAlias:      grant.ConsumerAlias,
	}
}

func consumerServices(compiled target.Bundle, alias string) []string {
	seen := map[string]bool{}
	var names []string
	for _, binding := range compiled.Secrets {
		if binding.Secret != alias || seen[binding.Service] {
			continue
		}
		seen[binding.Service] = true
		names = append(names, binding.Service)
	}
	return names
}

// stampDatabaseBindings fills the five materialized parts of one imported
// database alias. The logical database is derived from the consumer alone —
// deployment, unit and local alias — so both sibling exports resolve to the
// same one, and only the generation ordinal moves.
func stampDatabaseBindings(database *store.Store, compiled *target.Bundle, alias string,
	grant target.GrantAttachment, producer store.SecretDeclaration, consumer store.SecretDeclaration) error {
	generation, err := database.EnsureConsumerDatabase(compiled.Deployment, compiled.Unit, alias)
	if err != nil {
		return err
	}
	identity := target.DatabaseIdentity(compiled.Deployment, compiled.Unit, alias)
	mode := target.DatabaseModeDynamic
	if producer.DatabaseMode() == store.DatabaseModeIssued {
		mode = target.DatabaseModeIssued
	}
	for index, binding := range compiled.Secrets {
		if binding.Secret != alias {
			continue
		}
		if len(binding.Parts) == 0 {
			return fmt.Errorf("secret %s is database_credentials and must request parts", alias)
		}
		compiled.Secrets[index].Type = contract.TypeDatabaseCredentials
		compiled.Secrets[index].Host = grant.ProviderAlias
		compiled.Secrets[index].Port = grant.Port
		compiled.Secrets[index].Database = target.DatabaseName(identity, generation)
		compiled.Secrets[index].DatabaseMode = mode
		compiled.Secrets[index].DatabaseGeneration = generation
		compiled.Secrets[index].Extensions = consumer.Extensions
		compiled.Secrets[index].LeaseTTL = producer.LeaseTTL
		compiled.Secrets[index].LeaseMaxTTL = producer.LeaseMaxTTL
		compiled.Secrets[index].BeforeExpiry = producer.BeforeExpiry
		compiled.Secrets[index].RotationInterval = producer.RotationInterval
	}
	return nil
}

func stampEndpointBindings(compiled *target.Bundle, alias string, grant target.GrantAttachment) error {
	for index, binding := range compiled.Secrets {
		if binding.Secret != alias {
			continue
		}
		if len(binding.Parts) == 0 {
			return fmt.Errorf("secret %s is a service_endpoint and must request parts", alias)
		}
		compiled.Secrets[index].Type = contract.TypeServiceEndpoint
		compiled.Secrets[index].Host = grant.ProviderAlias
		compiled.Secrets[index].Port = grant.Port
	}
	return nil
}

// Binding finds a declared alias for rotation and restore planning.
func (a *Prepared) Binding(secret string) (target.SecretBinding, bool) {
	for _, binding := range a.Bundle.Secrets {
		if binding.Secret == secret {
			return binding, true
		}
	}
	return target.SecretBinding{}, false
}

// reconcileSecrets creates every owned instance that is still absent and stamps
// the current generation onto the bundle. Imports read the producer's catalogued
// generation only — they never mint a value or name a backend path.
// ReconcileSecrets ensures the prepared binding generations and issuer authority.
func (a *Prepared) ReconcileSecrets(ctx context.Context, db *store.Store) error {
	for index, binding := range a.Bundle.Secrets {
		version, err := a.reconcileBinding(ctx, db, binding)
		if err != nil {
			return fmt.Errorf("secret %s: %w", binding.Secret, err)
		}
		a.Bundle.Secrets[index].Version = version
	}
	for _, binding := range a.Bundle.Secrets {
		if binding.GlobalSecret != "" {
			if err := db.RecordGlobalSecretBinding(a.repository.DeploymentID, a.Bundle.Unit,
				binding.Secret, binding.GlobalSecret, binding.Version); err != nil {
				return err
			}
			continue
		}
		if err := db.RecordSecretGeneration(a.repository.DeploymentID, binding.Secret,
			binding.Scope, a.Bundle.Unit, binding.Version); err != nil {
			return err
		}
	}
	return a.AuthorizeIssuer(ctx, db)
}

// AuthorizeIssuer includes live and reserved restore generations in target authority.
func (a *Prepared) AuthorizeIssuer(ctx context.Context, db *store.Store) error {
	lock, err := db.LockIssuerPolicy(a.TargetID)
	if err != nil {
		return err
	}
	defer lock.Close()
	// A purge owns this policy from delivery until its result is recorded.
	step, err := db.RunningStep(a.TargetID)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		return err
	}
	if step.Type == target.OpPurge {
		return store.ErrBusy
	}
	grants, err := db.IssuerGrantsOnTarget(a.TargetID)
	if err != nil {
		return err
	}
	paths := issuerPolicyPaths(grants)
	if len(paths) == 0 {
		return nil
	}
	name := "wepwawet-target-" + a.TargetID
	if err := a.client.PutACLPolicy(ctx, name, authority.TargetIssuerPolicy(paths)); err != nil {
		return fmt.Errorf("issuer policy: %w", err)
	}
	ca, err := a.client.IssuingCAPEM(ctx)
	if err != nil {
		return fmt.Errorf("issuer trust: %w", err)
	}
	return a.client.PutCertAuthRole(ctx, name, identity.URI(a.TargetID), []string{name}, ca)
}

func issuerPolicyPaths(grants []store.IssuerGrantPath) []string {
	seen := map[string]bool{}
	var paths []string
	add := func(path string) {
		if path == "" || seen[path] {
			return
		}
		seen[path] = true
		paths = append(paths, path)
	}
	for _, grant := range grants {
		identity := target.DatabaseIdentity(grant.ConsumerDeployment, grant.ConsumerUnit, grant.ConsumerAlias)
		// A restore loads into a generation of its own, so the generation it
		// reserved is authorized alongside the live one; the load has to be
		// able to run before it can be proved.
		generations := []int{grant.Generation}
		if grant.Reserved > grant.Generation {
			generations = append(generations, grant.Reserved)
		}
		for _, generation := range generations {
			conn := target.DatabaseConnectionName(identity, generation)
			add("database/config/" + conn)
			add("database/reset/" + conn)
			add("database/rotate-root/" + conn)
		}
		if grant.Mode == store.DatabaseModeIssued {
			// The issued consumer's own dump and load use the durable owner
			// login, so it needs no lease role at all.
			role := target.DatabaseStaticRole(identity)
			add("database/static-roles/" + role)
			add("database/static-creds/" + role)
			add("database/rotate-role/" + role)
			continue
		}
		roles := []string{target.DatabaseLeaseRole(identity, grant.Service)}
		for _, generation := range generations {
			roles = append(roles, target.JobLeaseRole(identity, generation))
		}
		for _, role := range roles {
			add("database/roles/" + role)
			add("database/creds/" + role)
			add("sys/leases/renew/database/creds/" + role + "/*")
			add("sys/leases/revoke/database/creds/" + role + "/*")
		}
	}
	return paths
}

func (a *Prepared) reconcileBinding(ctx context.Context, db *store.Store, binding target.SecretBinding) (int, error) {
	if binding.GlobalSecret != "" {
		platform, err := db.PlatformSecretOf(binding.GlobalSecret)
		if errors.Is(err, store.ErrNotFound) {
			return 0, fmt.Errorf("%s has no generation yet; adopt it first",
				contract.GlobalIdentity(binding.GlobalSecret))
		}
		if err != nil {
			return 0, err
		}
		return platform.AuthorityVersion, nil
	}
	if binding.IsDatabaseCredentials() {
		// The issued export has one durable credential per consumer unit and
		// alias, shared by every binding of it, so its generation row is keyed
		// by the alias alone.
		if binding.DatabaseMode == target.DatabaseModeIssued {
			return db.EnsureIssuedGeneration(a.Bundle.Deployment, a.Bundle.Unit, binding.Secret,
				binding.RotationInterval)
		}
		return db.EnsureLeaseGeneration(a.Bundle.Deployment, a.Bundle.Unit, binding.Secret, binding.Service,
			binding.LeaseMaxTTL, binding.BeforeExpiry)
	}
	if binding.IsIssuedPAT() {
		return db.EnsureIssuedGeneration(a.Bundle.Deployment, a.Bundle.Unit, binding.Secret,
			binding.RotationInterval)
	}
	if binding.IsOIDCClient() {
		return db.EnsureIssuedGeneration(a.Bundle.Deployment, a.Bundle.Unit, binding.Secret,
			binding.RotationInterval)
	}
	if binding.IsServiceEndpoint() {
		if binding.AuthorityDeployment == "" {
			return 1, nil
		}
		producer, err := db.RepositoryByDeployment(binding.AuthorityDeployment)
		if err != nil {
			return 0, fmt.Errorf("producer %s: %w", binding.AuthorityDeployment, err)
		}
		version, err := db.SecretAuthorityVersion(producer.DeploymentID, binding.AuthoritySecret)
		if err != nil {
			return 0, fmt.Errorf("export deployment/%s/%s has no generation yet",
				binding.AuthorityDeployment, binding.AuthoritySecret)
		}
		return version, nil
	}
	if binding.AuthorityDeployment != "" {
		producer, err := db.RepositoryByDeployment(binding.AuthorityDeployment)
		if err != nil {
			return 0, fmt.Errorf("producer %s: %w", binding.AuthorityDeployment, err)
		}
		version, err := db.SecretAuthorityVersionOf(producer.DeploymentID, binding.AuthoritySecret,
			binding.AuthorityProducerUnit)
		if errors.Is(err, store.ErrNotFound) && binding.AuthorityDeployment == a.Bundle.Deployment &&
			binding.AuthorityProducerUnit != "" {
			// Siblings may start together and import each other's passwords.
			// Either activation can initialize the accepted export's generation.
			path := authority.SecretPath(binding.AuthorityDeployment, binding.AuthoritySecret, binding.AuthorityProducerUnit)
			generation, err := a.client.EnsureGenerated(ctx, path)
			return generation.Version, err
		}
		if err != nil {
			return 0, fmt.Errorf("export %s has no generation yet",
				exportRef(binding.AuthorityDeployment, binding.AuthorityProducerUnit, binding.AuthoritySecret))
		}
		return version, nil
	}
	path := authority.SecretPath(a.Bundle.Deployment, binding.Secret,
		binding.AuthorityUnit(a.Bundle.Unit))
	generation, err := a.client.EnsureGenerated(ctx, path)
	if err != nil {
		return 0, err
	}
	return generation.Version, nil
}

// exportRef renders the logical reference an import names, so a diagnostic
// identifies the exact instance without exposing anything else about it.
func exportRef(deployment, unit, secret string) string {
	if unit == "" {
		return "deployment/" + deployment + "/" + secret
	}
	return "deployment/" + deployment + "/" + unit + "/" + secret
}

func (a *Prepared) queue(db *store.Store, request store.UnitActivation) (store.Operation, error) {
	payload, err := json.Marshal(a.Bundle)
	if err != nil {
		return store.Operation{}, err
	}
	typ := target.OpActivate
	if a.ExecutorID != "" {
		typ = store.OpHostApplicationActivate
	}
	return db.QueueUnitActivation(request, a.TargetID, a.ExecutorID, typ, string(payload))
}

// requiredCapabilities names the approvals a unit needs on its target.
// Publications do not need Caddy. Their exposure selects private-ingress or
// public-ingress; a unit needs Caddy only when it also declares an HTTP route.
func requiredCapabilities(compiled target.Bundle) []string {
	var caps []string
	if len(compiled.Routes) > 0 {
		caps = append(caps, "caddy")
		for _, route := range compiled.Routes {
			if route.Exposure == contract.ExposurePublic {
				caps = append(caps, "public-ingress")
				break
			}
		}
	}
	for _, publication := range compiled.Publications {
		capability := "private-ingress"
		if publication.Exposure == contract.ExposurePublic {
			capability = "public-ingress"
		}
		if !slices.Contains(caps, capability) {
			caps = append(caps, capability)
		}
	}
	return caps
}

// attachCredentialMounts resolves the SSH credentials this unit consumes from
// its own target executor.
func attachCredentialMounts(database *store.Store, deployment, unit, targetID string, compiled *target.Bundle) error {
	mounts, err := database.CredentialMounts(deployment, unit)
	if err != nil {
		return err
	}
	for _, credential := range mounts {
		if credential.TargetID != targetID {
			return fmt.Errorf("credential %s is placed on %s, not unit target %s", credential.Name, credential.TargetID, targetID)
		}
		executor, err := database.ExecutorByID(credential.TargetID, credential.ExecutorID)
		if err != nil {
			return fmt.Errorf("credential %s executor: %w", credential.Name, err)
		}
		if executor.Kind != store.KindUserLinux {
			return fmt.Errorf("credential %s container consumption requires a Linux user executor", credential.Name)
		}
		binding, err := database.SSHSubjectBinding(credential.TargetID, credential.ExecutorID, credential.Binding)
		if err != nil || !binding.Usable(time.Now().UTC()) {
			return fmt.Errorf("credential %s is not live on its executor", credential.Name)
		}
		expected := filepath.Join("/home", executor.OSSubject, ".config", "wepwawet", "bindings", credential.Binding)
		if binding.MaterializedPath != expected {
			return fmt.Errorf("credential %s reported an unexpected materialized path", credential.Name)
		}
		compiled.Credentials = append(compiled.Credentials, target.CredentialMount{
			Binding: credential.Binding, Service: credential.ConsumerService,
			Source: expected, Target: credential.ConsumerTarget,
		})
	}
	return nil
}

func attachRegistryAuth(database *store.Store, compiled *target.Bundle) error {
	platform, err := database.PlatformSecretOf(contract.RegistryPullID)
	if errors.Is(err, store.ErrNotFound) {
		return nil
	}
	if err != nil {
		return err
	}
	compiled.RegistryAuth = &target.RegistryCredential{
		Secret:  contract.RegistryPullID,
		Version: platform.AuthorityVersion,
	}
	return nil
}

// queueFleetActivation turns an ordinary consumer activation into one durable
// provider-first run when its desired bundle crosses target boundaries. The
// final participant is the exact activation the operator requested.
func (s *Service) queueFleetActivation(ctx context.Context, consumer *Prepared, request store.UnitActivation) (store.FleetGrantRun, error) {
	database := s.Store
	providers := map[string]fleetProvider{}
	grantIDs := make([]string, 0)
	for _, grant := range consumer.Bundle.ServiceGrants {
		if grant.Locality != "fleet" || grant.Side != target.ServiceGrantSideConsumer {
			continue
		}
		grantIDs = append(grantIDs, grant.ID)
		providers[grant.ProducerDeployment+"\x00"+grant.ProducerUnit] = fleetProvider{
			deployment: grant.ProducerDeployment, unit: grant.ProducerUnit,
		}
	}
	if len(grantIDs) == 0 {
		return store.FleetGrantRun{}, nil
	}
	if request.Automatic {
		request.ProviderWork = map[string]string{}
		for _, provider := range providers {
			stamp, err := database.UnitDeliveryWorkStamp(provider.deployment)
			if err != nil {
				return store.FleetGrantRun{}, err
			}
			request.ProviderWork[provider.deployment] = stamp
		}
		blocked, err := database.UnitDeliveryDependencies(consumer.Bundle.Deployment, consumer.Bundle.Unit)
		if err != nil {
			return store.FleetGrantRun{}, err
		}
		if len(blocked) != 0 {
			return store.FleetGrantRun{}, store.ErrBusy
		}
	}
	participants, err := s.prepareFleetProviders(ctx, providers)
	if err != nil {
		return store.FleetGrantRun{}, err
	}
	payload, err := json.Marshal(consumer.Bundle)
	if err != nil {
		return store.FleetGrantRun{}, err
	}
	participants = append(participants, store.FleetGrantParticipantSpec{
		Deployment: consumer.Bundle.Deployment, Unit: consumer.Bundle.Unit,
		TargetID: consumer.TargetID, Role: store.FleetRoleConsumer,
		Operation: target.OpActivate, Payload: string(payload),
	})
	sort.Strings(grantIDs)
	return database.PlanUnitActivationFleetRun(request, consumer.Bundle.Deployment, consumer.Bundle.Unit,
		consumer.DesiredSHA, grantIDs, participants)
}

type fleetProvider struct {
	deployment string
	unit       string
}

func (s *Service) prepareFleetProviders(ctx context.Context, providers map[string]fleetProvider) ([]store.FleetGrantParticipantSpec, error) {
	database := s.Store
	keys := make([]string, 0, len(providers))
	for key := range providers {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	participants := make([]store.FleetGrantParticipantSpec, 0, len(keys)+1)
	for _, key := range keys {
		provider := providers[key]
		prepared, err := s.Prepare(ctx, provider.deployment, provider.unit)
		if err != nil {
			return nil, fmt.Errorf("provider %s/%s: %w", provider.deployment, provider.unit, err)
		}
		if err := prepared.ReconcileSecrets(ctx, database); err != nil {
			return nil, fmt.Errorf("provider %s/%s: %w", provider.deployment, provider.unit, err)
		}
		if err := attachRegistryAuth(database, &prepared.Bundle); err != nil {
			return nil, fmt.Errorf("provider %s/%s registry: %w", provider.deployment, provider.unit, err)
		}
		payload, err := json.Marshal(prepared.Bundle)
		if err != nil {
			return nil, err
		}
		participants = append(participants, store.FleetGrantParticipantSpec{
			Deployment: provider.deployment, Unit: provider.unit, TargetID: prepared.TargetID,
			Role: store.FleetRoleProvider, Operation: target.OpActivate, Payload: string(payload),
		})
	}
	return participants, nil
}

// QueueFleetRetirement reactivates former providers before retiring a fleet consumer.
// An empty run means the unit has no fleet grants to reconcile.
func (s *Service) QueueFleetRetirement(ctx context.Context, deployment, unit, targetID string,
	lifecycle target.Lifecycle) (store.FleetGrantRun, error) {
	database := s.Store
	grants, err := database.WorkloadGrants(deployment)
	if err != nil {
		return store.FleetGrantRun{}, err
	}
	providers := map[string]fleetProvider{}
	var grantIDs []string
	for _, grant := range grants {
		if grant.Locality != "fleet" || grant.ConsumerDeployment != deployment || grant.ConsumerUnit != unit {
			continue
		}
		if grant.DesiredPresent {
			return store.FleetGrantRun{}, fmt.Errorf("fleet service grant %s is still desired", grant.ID)
		}
		grantIDs = append(grantIDs, grant.ID)
		providers[grant.ProducerDeployment+"\x00"+grant.ProviderUnit] = fleetProvider{
			deployment: grant.ProducerDeployment, unit: grant.ProviderUnit,
		}
	}
	if len(grantIDs) == 0 {
		return store.FleetGrantRun{}, nil
	}
	participants, err := s.prepareFleetProviders(ctx, providers)
	if err != nil {
		return store.FleetGrantRun{}, err
	}
	payload, err := json.Marshal(lifecycle)
	if err != nil {
		return store.FleetGrantRun{}, err
	}
	participants = append(participants, store.FleetGrantParticipantSpec{
		Deployment: deployment, Unit: unit, TargetID: targetID, Role: store.FleetRoleConsumer,
		Operation: target.OpRetire, Payload: string(payload),
	})
	_, desiredSHA, err := database.UnitPlacement(deployment, unit)
	if err != nil {
		return store.FleetGrantRun{}, err
	}
	sort.Strings(grantIDs)
	return database.PlanFleetGrantRun(deployment, unit, desiredSHA, grantIDs, participants)
}

func analyticsScriptURL(value string) (string, error) {
	parsed, err := url.Parse(value)
	if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Host == "" || parsed.User != nil {
		return "", errors.New("set WEPWAWET_UMAMI_URL or a valid WEPWAWET_UMAMI_SCRIPT_URL")
	}
	return value, nil
}

func enrichAnalytics(database *store.Store, compiled *target.Bundle, configuredURL string) error {
	var scriptURL string
	for index, route := range compiled.Routes {
		if route.Analytics != contract.AnalyticsUmami {
			continue
		}
		if scriptURL == "" {
			var err error
			if scriptURL, err = analyticsScriptURL(configuredURL); err != nil {
				return err
			}
		}
		website, err := database.AnalyticsWebsite(compiled.Deployment, compiled.Unit,
			route.Service+"."+route.Endpoint)
		if err != nil {
			return fmt.Errorf("analytics allocation for %s: %w", route.Service+"."+route.Endpoint, err)
		}
		if !website.Desired || website.Service != route.Service || website.CanonicalHost != route.Host {
			return fmt.Errorf("analytics allocation for %s does not match the desired route", route.Service+"."+route.Endpoint)
		}
		compiled.Routes[index].AnalyticsScriptURL = scriptURL
		compiled.Routes[index].AnalyticsWebsiteID = website.WebsiteID
	}
	return nil
}
