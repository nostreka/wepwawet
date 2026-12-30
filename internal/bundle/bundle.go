// Package bundle compiles an accepted revision into a target delivery payload.
package bundle

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"sort"
	"strings"

	"github.com/compose-spec/compose-go/v2/types"

	"github.com/nostreka/wepwawet/internal/contract"
	"github.com/nostreka/wepwawet/internal/target"
)

// Compile turns a validated deployment document into one unit's target bundle.
// The payload contains no forge or source-repository credentials.
//
// The spec and the Compose model come from validation itself, so the bundle
// carries exactly the model the document was proven under rather than a second
// rendering of the same document that a loader option could drift away from.
func Compile(ctx context.Context, document []byte, deployment, unit, desiredSHA string) (target.Bundle, error) {
	validated, err := contract.Validate(ctx, document, deployment)
	if err != nil {
		return target.Bundle{}, err
	}
	return compile(validated, document, unit, desiredSHA)
}

func compile(validated contract.Validated, document []byte, unit, desiredSHA string) (target.Bundle, error) {
	spec := validated.Spec
	placement, ok := spec.Units[unit]
	if !ok {
		return target.Bundle{}, fmt.Errorf("unit %q is not declared", unit)
	}
	project, err := validated.Unit(unit)
	if err != nil {
		return target.Bundle{}, err
	}
	sum := sha256.Sum256(document)
	bindings, err := secretBindings(spec, project, unit)
	if err != nil {
		return target.Bundle{}, err
	}
	return target.Bundle{
		Deployment:    spec.Deployment,
		Unit:          unit,
		Target:        placement.Target,
		DesiredSHA:    desiredSHA,
		DocumentSHA:   hex.EncodeToString(sum[:]),
		Document:      string(document),
		Services:      graph(spec, project),
		Routes:        unitRoutes(spec, placement),
		Publications:  unitPublications(spec, placement),
		Secrets:       bindings,
		Backups:       backupCoverage(spec),
		Volumes:       volumePlacements(spec),
		InlineConfigs: inlineConfigs(project),
		ComposeEnv:    placement.ComposeEnv,
		LoginPolicy:   issuerLoginPolicy(spec),
	}, nil
}

// issuerLoginPolicy is the login policy declared on an active oidc issuer,
// which the issuer unit's activation reconciles.
func issuerLoginPolicy(spec contract.Spec) *contract.LoginPolicy {
	for _, id := range sortedKeys(spec.Secrets) {
		declared := spec.Secrets[id]
		if declared.Source.Kind == contract.SourceIssued && declared.Type == contract.TypeOIDCClient &&
			declared.Lifecycle() == contract.SecretActive && declared.LoginPolicy != nil {
			return declared.LoginPolicy
		}
	}
	return nil
}

// CompileHostApplication turns one host-application unit into the same
// value-free bundle shape route/DNS reconciliation already understands. It
// deliberately does not render or carry the Compose graph.
func CompileHostApplication(ctx context.Context, document []byte, deployment, unit, desiredSHA string) (target.Bundle, error) {
	validated, err := contract.Validate(ctx, document, deployment)
	if err != nil {
		return target.Bundle{}, err
	}
	spec := validated.Spec
	placement, ok := spec.Units[unit]
	if !ok {
		return target.Bundle{}, fmt.Errorf("unit %q is not declared", unit)
	}
	if placement.HostApplication == "" {
		return target.Bundle{}, fmt.Errorf("unit %q is not a host application", unit)
	}
	declared := spec.HostApplications[placement.HostApplication]
	service := target.Service{Name: placement.HostApplication, Healthcheck: true}
	for _, name := range sortedKeys(declared.Endpoints) {
		endpoint := declared.Endpoints[name]
		service.Endpoints = append(service.Endpoints, target.Endpoint{
			Name: name, Protocol: endpoint.Protocol, ContainerPort: endpoint.Port,
		})
	}
	sum := sha256.Sum256(document)
	return target.Bundle{
		Deployment: deployment, Unit: unit, Target: placement.Target,
		DesiredSHA: desiredSHA, DocumentSHA: hex.EncodeToString(sum[:]),
		Services: []target.Service{service}, Routes: unitRoutes(spec, placement),
		HostApplication: &target.HostApplication{
			Name: placement.HostApplication, Executor: placement.Executor,
			Artifact: declared.Artifact, Arguments: append([]string(nil), declared.Arguments...),
			Healthcheck: declared.Healthcheck,
		},
	}, nil
}

// inlineConfigs carries the rendered content rather than the document's raw
// scalar. Compose interpolation has already applied this unit's declared
// inputs, including reducing $$ to a literal $, so the target writes exactly
// the bytes validation accepted.
func inlineConfigs(project *types.Project) []target.InlineConfig {
	if len(project.Configs) == 0 {
		return nil
	}
	out := make([]target.InlineConfig, 0, len(project.Configs))
	modes := map[string]uint32{}
	referenced := map[string]bool{}
	for _, service := range project.Services {
		for _, reference := range service.Configs {
			mode := uint32(0o444)
			if reference.Mode != nil {
				// Compose ignores writable bits for configs. The target-owned
				// source remains immutable and each service receives a read-only
				// bind, so only the declared read/execute view is materialized.
				mode = uint32(*reference.Mode) & 0o555
			}
			modes[reference.Source] |= mode
			referenced[reference.Source] = true
		}
	}
	for _, name := range sortedKeys(project.Configs) {
		mode := modes[name]
		if !referenced[name] {
			mode = 0o444
		}
		out = append(out, target.InlineConfig{
			Name:    name,
			Content: project.Configs[name].Content,
			Mode:    mode,
		})
	}
	return out
}

// graph projects every Compose service of the document together with the
// readiness classification the rendered graph gives it: the endpoints the
// deployment declares, whether the graph depends on it as a one-shot through
// depends_on.condition: service_completed_successfully, and whether it defines
// a native Compose healthcheck. A service without x-wepwawet metadata travels
// too: the unit is the whole Compose project.
func graph(spec contract.Spec, project *types.Project) []target.Service {
	completed := contract.OneShots(project)
	services := make([]target.Service, 0, len(project.Services))
	for _, name := range sortedKeys(project.Services) {
		declared := spec.Services[name].Endpoints
		service := target.Service{
			Name:        name,
			Image:       strings.TrimSpace(project.Services[name].Image),
			OneShot:     completed[name],
			Healthcheck: contract.EffectiveHealthcheck(project.Services[name]),
		}
		for _, endpoint := range sortedKeys(declared) {
			service.Endpoints = append(service.Endpoints, target.Endpoint{
				Name:          endpoint,
				Protocol:      declared[endpoint].Protocol,
				ContainerPort: declared[endpoint].Port,
			})
		}
		services = append(services, service)
	}
	return services
}

// unitRoutes compiles every endpoint this unit binds, in stable key order.
// Validation has already proved that each names a declared endpoint and that no
// two bindings of the document claim the same hostname.
func unitRoutes(spec contract.Spec, placement contract.Unit) []target.Route {
	routes := make([]target.Route, 0, len(placement.Routes))
	for _, key := range sortedKeys(placement.Routes) {
		declared := placement.Routes[key]
		service, endpoint, _ := strings.Cut(key, ".")
		protocol := ""
		if svc, ok := spec.Services[service]; ok {
			if ep, ok := svc.Endpoints[endpoint]; ok {
				protocol = ep.Protocol
			}
		} else if app, ok := spec.HostApplications[service]; ok {
			if ep, ok := app.Endpoints[endpoint]; ok {
				protocol = ep.Protocol
			}
		}
		routes = append(routes, target.Route{
			Service: service, Endpoint: endpoint, Host: declared.Host,
			Aliases: declared.Aliases, Exposure: declared.Exposure, Protocol: protocol,
			Path: declared.Path, TLS: declared.TLS, Monitor: declared.Monitor, Analytics: declared.Analytics,
		})
	}
	if len(routes) == 0 {
		return nil
	}
	return routes
}

// unitPublications compiles every tcp/udp endpoint this unit publishes.
func unitPublications(spec contract.Spec, placement contract.Unit) []target.Publication {
	publications := make([]target.Publication, 0, len(placement.Publications))
	for _, key := range sortedKeys(placement.Publications) {
		declared := placement.Publications[key]
		service, endpoint, _ := strings.Cut(key, ".")
		port := 0
		protocol := ""
		if svc, ok := spec.Services[service]; ok {
			if ep, ok := svc.Endpoints[endpoint]; ok {
				port = ep.Port
				protocol = ep.Protocol
			}
		}
		publications = append(publications, target.Publication{
			Service: service, Endpoint: endpoint, Host: declared.Host,
			Exposure: declared.Exposure, Protocol: protocol, Port: port,
		})
	}
	if len(publications) == 0 {
		return nil
	}
	return publications
}

// backupCoverage projects the deployment's backup declarations, which apply to
// every unit, as sorted logical coverage metadata. The Compose volume name is
// the logical one; the target derives whatever runtime name it needs.
func backupCoverage(spec contract.Spec) []target.BackupCoverage {
	out := make([]target.BackupCoverage, 0, len(spec.Backups))
	for _, id := range sortedKeys(spec.Backups) {
		declared := spec.Backups[id]
		out = append(out, target.BackupCoverage{
			ID: id, Volume: declared.Source.Volume, Database: declared.Source.Database,
			Policy: declared.Policy, Consistency: declared.Consistency,
		})
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

// volumePlacements projects the document's volume placement declarations as
// sorted logical metadata. Only the Compose volume name, the storage class and
// the numeric owner travel: the backing root is target configuration and never
// enters a bundle, and the owner names an identity rather than a path.
func volumePlacements(spec contract.Spec) []target.VolumePlacement {
	if len(spec.Volumes) == 0 {
		return nil
	}
	out := make([]target.VolumePlacement, 0, len(spec.Volumes))
	for _, name := range sortedKeys(spec.Volumes) {
		declared := spec.Volumes[name]
		out = append(out, target.VolumePlacement{
			Volume: name, Storage: declared.Storage, Owner: declared.Owner,
		})
	}
	return out
}

// secretBindings compiles this unit's concrete bindings. Generations are
// stamped by the caller after reconciling
// the values with the authority; the compiled bundle never carries a value.
// Imports carry only the value-free producer identity needed for authenticated
// delivery — never an OpenBao path, and never a host path for a file bundle.
func secretBindings(spec contract.Spec, project *types.Project, unit string) ([]target.SecretBinding, error) {
	var out []target.SecretBinding
	for _, service := range sortedKeys(spec.Services) {
		for _, binding := range spec.Services[service].Secrets {
			declared, found := spec.Secrets[binding.Use]
			if !found {
				return nil, fmt.Errorf("service %q binds undeclared secret %q", service, binding.Use)
			}
			if !binding.AppliesTo(declared, unit) {
				continue
			}
			if _, found := project.Services[service]; !found {
				return nil, fmt.Errorf("compose service %q is missing", service)
			}
			entry := target.SecretBinding{
				Secret:           binding.Use,
				Scope:            declared.Scope,
				Service:          service,
				Env:              binding.As.Env.Name,
				EnvParts:         binding.As.Env.Parts,
				Parts:            append([]string(nil), binding.Parts...),
				Type:             declared.Type,
				Issuer:           declared.Source.Issuer,
				RotationInterval: declared.Rotation.Interval,
				ApplicationType:  declared.ApplicationType,
				Confidential:     declared.Confidential,
				Redirects:        append([]string(nil), declared.Redirects...),
				PostLogout:       declared.PostLogout,
				Roles:            append([]string(nil), declared.Roles...),
				Validates:        declared.Validates,
				Capabilities:     append([]string(nil), binding.Capabilities...),
			}
			if declared.Source.Kind == contract.SourceGlobal {
				entry.Scope = contract.ScopeDeployment
				entry.GlobalSecret = declared.Source.ID
			}
			if binding.As.FileBundle != nil {
				// The bundle carries the declared container directory only; the
				// host path, file mode and mount stay the target's own.
				entry.Sink = target.SinkFile
				entry.Env = ""
				entry.EnvParts = nil
				entry.Directory = binding.As.FileBundle.Directory
			}
			if declared.Source.Kind == contract.SourceImport {
				producer, unit, secret, err := contract.ParseImportRef(declared.Source.ID)
				if err != nil {
					return nil, fmt.Errorf("service %q import %q: %w", service, binding.Use, err)
				}
				// One import resolves to one producer generation, so the
				// consumer keeps a single local instance and names the producer
				// unit only when the export is unit-scoped.
				entry.Scope = contract.ScopeDeployment
				entry.AuthorityDeployment = producer
				entry.AuthoritySecret = secret
				entry.AuthorityProducerUnit = unit
			}
			out = append(out, entry)
		}
	}
	return out, nil
}

func sortedKeys[V any](in map[string]V) []string {
	keys := make([]string, 0, len(in))
	for key := range in {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	return keys
}
