package contract

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"maps"
	"slices"

	"github.com/compose-spec/compose-go/v2/types"
)

// unitActivation is the part of a validated document that activating one unit
// executes. What is absent cannot change what the unit runs: the Git SHA,
// formatting, freeze, sibling units, installations, releases, x- metadata and
// route monitors, which the availability reconciler applies without
// activation. A route's analytics opt-in stays, because its runtime variables
// reach the serving container only through activation.
type unitActivation struct {
	Target          string                 `json:"target"`
	Executor        string                 `json:"executor,omitempty"`
	HostApplication string                 `json:"host_application,omitempty"`
	Application     *HostApplication       `json:"application,omitempty"`
	Compose         *renderedCompose       `json:"compose,omitempty"`
	Routes          map[string]Route       `json:"routes,omitempty"`
	Publications    map[string]Publication `json:"publications,omitempty"`
	Credentials     map[string]Credential  `json:"credentials,omitempty"`
	Services        map[string]Service     `json:"services,omitempty"`
	Secrets         map[string]Secret      `json:"secrets,omitempty"`
	Backups         map[string]Backup      `json:"backups,omitempty"`
	Volumes         map[string]VolumeSpec  `json:"volumes,omitempty"`
}

// renderedCompose is the unit's interpolated Compose model without the
// project's top-level extensions and input environment, so neither x- metadata
// nor a compose_env value no service interpolates can change it. compose-go
// already omits every nested extension from JSON.
type renderedCompose struct {
	Name     string         `json:"name"`
	Services types.Services `json:"services"`
	Networks types.Networks `json:"networks,omitempty"`
	Volumes  types.Volumes  `json:"volumes,omitempty"`
	Configs  types.Configs  `json:"configs,omitempty"`
	Models   types.Models   `json:"models,omitempty"`
}

// UnitActivationDigest returns the SHA-256 of what activating the named unit
// executes: its rendered Compose model or host application, its own routes,
// publications, credential mounts, service bindings, and shared backup and
// volume placement. The delivery controller adds current credential
// generations separately. It reads only the validated model and never mutates it.
func (v Validated) UnitActivationDigest(unit string) (string, error) {
	body, err := v.unitActivation(unit)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(body)
	return hex.EncodeToString(sum[:]), nil
}

// UnitActivationFields returns the same identity as separate JSON values keyed
// by their path. A list is one value because its order can matter. The values
// can hold literal environment settings, so callers compare them and never
// report them.
func (v Validated) UnitActivationFields(unit string) (map[string]string, error) {
	body, err := v.unitActivation(unit)
	if err != nil {
		return nil, err
	}
	return Fields(body)
}

// Fields splits a JSON document into its values keyed by path.
func Fields(body []byte) (map[string]string, error) {
	fields := map[string]string{}
	var split func(path string, raw json.RawMessage) error
	split = func(path string, raw json.RawMessage) error {
		var object map[string]json.RawMessage
		if raw[0] == '{' {
			if err := json.Unmarshal(raw, &object); err != nil {
				return err
			}
		}
		if len(object) == 0 {
			fields[path] = string(raw)
			return nil
		}
		for key, value := range object {
			if err := split(path+"\x00"+key, value); err != nil {
				return err
			}
		}
		return nil
	}
	if !json.Valid(body) {
		return nil, fmt.Errorf("activation identity is not JSON")
	}
	return fields, split("", body)
}

func (v Validated) unitActivation(unit string) ([]byte, error) {
	declared, found := v.Spec.Units[unit]
	if !found {
		return nil, fmt.Errorf("unit %q is not declared", unit)
	}
	intent := unitActivation{
		Target: declared.Target, Executor: declared.Executor, HostApplication: declared.HostApplication,
		Routes: map[string]Route{}, Credentials: map[string]Credential{},
	}
	for key, route := range declared.Routes {
		route.Monitor = nil
		intent.Routes[key] = route
	}
	for name, credential := range v.Spec.Credentials {
		if credential.Consumer != nil && credential.Consumer.Unit == unit && credential.Lifecycle() == InstallationActive {
			intent.Credentials[name] = credential
		}
	}
	if declared.HostApplication != "" {
		application := v.Spec.HostApplications[declared.HostApplication]
		intent.Application = &application
	} else {
		project, err := v.Unit(unit)
		if err != nil {
			return nil, err
		}
		intent.Compose = &renderedCompose{
			Name: project.Name, Services: project.Services, Networks: project.Networks,
			Volumes: project.Volumes, Configs: project.Configs, Models: project.Models,
		}
		intent.Publications = declared.Publications
		intent.Services = maps.Clone(v.Spec.Services)
		intent.Backups = v.Spec.Backups
		intent.Volumes = v.Spec.Volumes
		// A service binding delivers its declaration into this unit; an export
		// or issuer declaration wires this unit's management listener, IAM and
		// grants. A secret only an installation binds never reaches the unit.
		intent.Secrets = map[string]Secret{}
		for name, service := range intent.Services {
			service.Secrets = slices.DeleteFunc(slices.Clone(service.Secrets), func(binding Binding) bool {
				return !binding.AppliesTo(v.Spec.Secrets[binding.Use], unit)
			})
			for i, binding := range service.Secrets {
				secret := v.Spec.Secrets[binding.Use]
				secret.Units = nil
				intent.Secrets[binding.Use] = secret
				service.Secrets[i].Units = nil
			}
			if len(service.Secrets) == 0 && len(v.Spec.Services[name].Secrets) != 0 {
				service.Secrets = nil
			}
			intent.Services[name] = service
		}
		for id, secret := range v.Spec.Secrets {
			if secret.Export != nil || secret.Endpoint != "" {
				intent.Secrets[id] = secret
			}
		}
	}
	body, err := json.Marshal(intent)
	if err != nil {
		return nil, fmt.Errorf("unit %q activation: %w", unit, err)
	}
	return body, nil
}
