package bundle

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/nostreka/wepwawet/internal/contract"
	"github.com/nostreka/wepwawet/internal/target"
)

// ComposeScope describes the interruption relative to the successful live
// activation. Compose restarts some dependents in place without replacing them.
type ComposeScope struct {
	Create   []string `json:"create,omitempty"`
	Recreate []string `json:"recreate,omitempty"`
	Restart  []string `json:"restart,omitempty"`
	Remove   []string `json:"remove,omitempty"`
	Run      []string `json:"run,omitempty"`
}

// CompileUpdate shares the comparison between plan and delivery. A retained
// service keeps the exact revision in its Compose labels across any number of
// unrelated commits. The unit revision still governs the entire activation.
func CompileUpdate(ctx context.Context, validated contract.Validated, document []byte, unit, desiredSHA, livePayload string, rotated map[string]bool) (target.Bundle, ComposeScope, error) {
	var scope ComposeScope
	next, err := compile(validated, document, unit, desiredSHA)
	if err != nil {
		return next, scope, err
	}
	var live target.Bundle
	if livePayload != "" {
		if json.Unmarshal([]byte(livePayload), &live) != nil || live.Deployment != next.Deployment || live.Unit != unit || live.DesiredSHA == "" {
			return next, scope, fmt.Errorf("invalid live activation for unit %s", unit)
		}
	}
	revisions := map[string]string{}
	for _, svc := range live.Services {
		revisions[svc.Name] = svc.Revision
		if svc.Revision == "" {
			revisions[svc.Name] = live.DesiredSHA
		}
	}
	// A historical document that no longer validates cannot prove that a
	// service is unchanged. Reconcile all its services in that case.
	var before map[string]string
	activate := live.DesiredSHA != desiredSHA || len(rotated) != 0
	if live.Document != "" {
		old, err := contract.Validate(ctx, []byte(live.Document), live.Deployment)
		if err == nil {
			if live.DesiredSHA != desiredSHA && len(rotated) == 0 {
				previous, err := old.UnitActivationDigest(unit)
				if err != nil {
					return next, scope, err
				}
				desired, err := validated.UnitActivationDigest(unit)
				if err != nil {
					return next, scope, err
				}
				activate = previous != desired
			}
			before, err = serviceInputs(old, unit)
			if err != nil {
				return next, scope, err
			}
		}
	}
	after, err := serviceInputs(validated, unit)
	if err != nil {
		return next, scope, err
	}
	project, _ := validated.Unit(unit)
	changed := map[string]bool{}
	for name := range after {
		changed[name] = revisions[name] == "" || before[name] != after[name] || rotated[name]
	}
	// Namespace references resolve to the owner's container ID. A new owner
	// therefore changes its consumers even if their source text is identical.
	for more := true; more; {
		more = false
		for name, service := range project.Services {
			if changed[name] {
				continue
			}
			for _, mode := range []string{service.NetworkMode, service.Ipc, service.Pid} {
				if owner, ok := strings.CutPrefix(mode, "service:"); ok && changed[owner] {
					changed[name], more = true, true
				}
			}
		}
	}
	for i, svc := range next.Services {
		name := svc.Name
		switch {
		case revisions[name] == "":
			scope.Create = append(scope.Create, name)
		case changed[name]:
			scope.Recreate = append(scope.Recreate, name)
		default:
			next.Services[i].Revision = revisions[name]
			for dep, condition := range project.Services[name].DependsOn {
				if condition.Restart && changed[dep] && revisions[dep] != "" {
					scope.Restart = append(scope.Restart, name)
					break
				}
			}
		}
		if svc.OneShot && activate {
			scope.Run = append(scope.Run, name)
		}
	}
	for _, name := range sortedKeys(revisions) {
		if _, present := after[name]; !present {
			scope.Remove = append(scope.Remove, name)
		}
	}
	return next, scope, nil
}

// Compare the interpolated service and the declarations that reach its
// container. Route hosts, TLS, monitoring and sibling inputs stay outside.
func serviceInputs(v contract.Validated, unit string) (map[string]string, error) {
	project, err := v.Unit(unit)
	if err != nil {
		return nil, err
	}
	placement := v.Spec.Units[unit]
	oneShots := contract.OneShots(project)
	configs := map[string]target.InlineConfig{}
	for _, config := range inlineConfigs(project) {
		configs[config.Name] = config
	}
	inputs := map[string]string{}
	for name, service := range project.Services {
		fields := map[string]any{"compose": service, "one_shot": oneShots[name]}
		for _, config := range service.Configs {
			fields["config/"+config.Source] = configs[config.Source]
		}
		for network := range service.Networks {
			fields["network/"+network] = project.Networks[network]
		}
		for _, mount := range service.Volumes {
			if mount.Type == "volume" {
				fields["volume/"+mount.Source] = project.Volumes[mount.Source]
			}
		}
		for key, credential := range v.Spec.Credentials {
			c := credential.Consumer
			if c != nil && c.Unit == unit && c.Service == name && credential.Lifecycle() == contract.InstallationActive {
				fields["credential/"+key] = credential
			}
		}
		declared := v.Spec.Services[name]
		for endpoint, definition := range declared.Endpoints {
			key := name + "." + endpoint
			if route, ok := placement.Routes[key]; ok {
				fields["route/"+endpoint] = []any{definition.Port, route.Analytics}
			}
			if publication, ok := placement.Publications[key]; ok {
				fields["publication/"+endpoint] = []any{definition.Port, definition.Protocol, publication.Exposure}
			}
		}
		for _, secret := range v.Spec.Secrets {
			if secret.Type != contract.TypeDatabaseCredentials && secret.Type != contract.TypeOIDCClient {
				continue
			}
			issuer, endpoint, ok := strings.Cut(secret.Endpoint, ".")
			if ok && issuer == name && secret.Lifecycle() == contract.SecretActive {
				fields["management/"+endpoint] = declared.Endpoints[endpoint].Port
			}
		}
		var bindings []contract.Binding
		for _, binding := range declared.Secrets {
			secret := v.Spec.Secrets[binding.Use]
			if !binding.AppliesTo(secret, unit) {
				continue
			}
			binding.Units, secret.Units = nil, nil
			fields["secret/"+binding.Use] = secret
			bindings = append(bindings, binding)
		}
		fields["bindings"] = bindings
		body, err := json.Marshal(fields)
		if err != nil {
			return nil, err
		}
		inputs[name] = string(body)
	}
	return inputs, nil
}
