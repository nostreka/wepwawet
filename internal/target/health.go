package target

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"

	"github.com/compose-spec/compose-go/v2/dotenv"
	"github.com/compose-spec/compose-go/v2/loader"
	"github.com/compose-spec/compose-go/v2/types"

	"github.com/nostreka/wepwawet/internal/contract"
)

const (
	HealthHealthy  = "healthy"
	HealthDegraded = "degraded"

	healthDefinitionFile = "health-definition.json"
)

// ServiceHealth is the value-free readiness result of one Compose service.
// Reason describes only its state under Wepwawet's readiness predicate; raw
// Docker healthcheck output never enters this report.
type ServiceHealth struct {
	Service string `json:"service"`
	Status  string `json:"status"`
	Reason  string `json:"reason"`
}

// HealthReport is one target evaluation of a currently materialized unit.
type HealthReport struct {
	Deployment string          `json:"deployment"`
	Unit       string          `json:"unit"`
	LiveSHA    string          `json:"live_sha"`
	Status     string          `json:"status"`
	Services   []ServiceHealth `json:"services"`
}

type healthDefinition struct {
	Deployment string            `json:"deployment"`
	Unit       string            `json:"unit"`
	LiveSHA    string            `json:"live_sha"`
	Services   []Service         `json:"services"`
	Containers map[string]string `json:"containers,omitempty"`
}

// HealthRuntime is the read-only runtime surface periodic health needs.
type HealthRuntime interface {
	Inspect(project, service string) (UnitState, error)
}

// writeHealthDefinition records the graph and readiness roles activation proved.
// It is written after readiness succeeds, so a failed activation cannot replace
// the definition of the revision that was live before it.
func writeHealthDefinition(dir string, bundle Bundle, states []UnitState) error {
	definition := healthDefinition{
		Deployment: bundle.Deployment,
		Unit:       bundle.Unit,
		LiveSHA:    bundle.DesiredSHA,
		Services:   bundle.Services,
		Containers: map[string]string{},
	}
	for i, state := range states {
		definition.Containers[bundle.Services[i].Name] = state.ContainerID
	}
	body, err := json.Marshal(definition)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	path := filepath.Join(dir, healthDefinitionFile)
	temporary := path + ".new"
	if err := os.WriteFile(temporary, append(body, '\n'), 0o600); err != nil {
		return err
	}
	if err := os.Rename(temporary, path); err != nil {
		os.Remove(temporary)
		return err
	}
	return nil
}

// InspectCurrentHealth evaluates materialized Compose units that the successful
// lifecycle inventory has not excluded, without mutating runtime or retained state.
// Definitions written by this release are authoritative; the Compose fallback
// gives already-live units the same behavior before their next activation.
func InspectCurrentHealth(stateDir string, rt HealthRuntime, excluded map[string]bool) ([]HealthReport, error) {
	root := filepath.Join(stateDir, "units")
	deployments, err := os.ReadDir(root)
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var reports []HealthReport
	var problems []error
	for _, deployment := range deployments {
		if !deployment.IsDir() || contract.ValidIdent(deployment.Name()) != nil {
			continue
		}
		units, err := os.ReadDir(filepath.Join(root, deployment.Name()))
		if err != nil {
			problems = append(problems, err)
			continue
		}
		for _, unit := range units {
			if !unit.IsDir() || contract.ValidIdent(unit.Name()) != nil {
				continue
			}
			if excluded[deployment.Name()+"/"+unit.Name()] {
				continue
			}
			dir := filepath.Join(root, deployment.Name(), unit.Name())
			definition, err := readHealthDefinition(dir, deployment.Name(), unit.Name())
			if err != nil {
				problems = append(problems, fmt.Errorf("%s/%s: %w", deployment.Name(), unit.Name(), err))
				continue
			}
			report := inspectHealthDefinition(rt, definition)
			if report.LiveSHA == "" {
				problems = append(problems, fmt.Errorf("%s/%s: live revision is not observable",
					deployment.Name(), unit.Name()))
				continue
			}
			reports = append(reports, report)
		}
	}
	return reports, errors.Join(problems...)
}

func readHealthDefinition(dir, deployment, unit string) (healthDefinition, error) {
	body, err := os.ReadFile(filepath.Join(dir, healthDefinitionFile))
	if err == nil {
		var definition healthDefinition
		if json.Unmarshal(body, &definition) != nil || definition.Deployment != deployment ||
			definition.Unit != unit || definition.LiveSHA == "" || len(definition.Services) == 0 {
			return healthDefinition{}, errors.New("invalid health definition")
		}
		return definition, nil
	}
	if !os.IsNotExist(err) {
		return healthDefinition{}, err
	}
	return composeHealthDefinition(dir, deployment, unit)
}

func composeHealthDefinition(dir, deployment, unit string) (healthDefinition, error) {
	document, err := os.ReadFile(filepath.Join(dir, "compose.yaml"))
	if err != nil {
		return healthDefinition{}, err
	}
	environment := map[string]string{}
	if body, err := os.ReadFile(filepath.Join(dir, ".env")); err == nil {
		environment, err = dotenv.UnmarshalBytesWithLookup(body, nil)
		if err != nil {
			return healthDefinition{}, err
		}
	} else if !os.IsNotExist(err) {
		return healthDefinition{}, err
	}
	details := types.ConfigDetails{
		ConfigFiles: []types.ConfigFile{{Filename: contract.DocumentName, Content: document}},
		Environment: types.Mapping(environment),
	}
	project, err := loader.LoadWithContext(context.Background(), details, func(options *loader.Options) {
		options.SetProjectName(ProjectName(deployment, unit), true)
		options.ResolvePaths = false
	})
	if err != nil {
		return healthDefinition{}, err
	}
	ones := contract.OneShots(project)
	names := make([]string, 0, len(project.Services))
	for name := range project.Services {
		names = append(names, name)
	}
	sort.Strings(names)
	definition := healthDefinition{Deployment: deployment, Unit: unit}
	for _, name := range names {
		service := project.Services[name]
		definition.Services = append(definition.Services, Service{
			Name: name, OneShot: ones[name], Healthcheck: contract.EffectiveHealthcheck(service),
		})
	}
	if len(definition.Services) == 0 {
		return healthDefinition{}, errors.New("unit has no Compose services")
	}
	return definition, nil
}

func inspectHealthDefinition(rt HealthRuntime, definition healthDefinition) HealthReport {
	report := HealthReport{
		Deployment: definition.Deployment,
		Unit:       definition.Unit,
		LiveSHA:    definition.LiveSHA,
		Status:     HealthHealthy,
		Services:   make([]ServiceHealth, 0, len(definition.Services)),
	}
	project := ProjectName(definition.Deployment, definition.Unit)
	for _, service := range definition.Services {
		state, err := rt.Inspect(project, service.Name)
		if err != nil {
			report.Status = HealthDegraded
			report.Services = append(report.Services, ServiceHealth{
				Service: service.Name, Status: HealthDegraded,
				Reason: "service " + service.Name + " could not be inspected",
			})
			continue
		}
		if report.LiveSHA == "" && state.SHA != "" {
			report.LiveSHA = state.SHA
		}
		reason, _ := serviceReadiness(service, state)
		id := definition.Containers[service.Name]
		if reason == "" && (state.SHA != service.revision(report.LiveSHA) ||
			id != "" && (state.ContainerID != id || state.Deployment != definition.Deployment || state.Unit != definition.Unit || state.Image != service.Image)) {
			reason = "service " + service.Name + " does not run the reported live revision"
		}
		if reason != "" {
			report.Status = HealthDegraded
			report.Services = append(report.Services, ServiceHealth{
				Service: service.Name, Status: HealthDegraded, Reason: reason,
			})
			continue
		}
		report.Services = append(report.Services, ServiceHealth{
			Service: service.Name, Status: HealthHealthy, Reason: healthyReason(service, state),
		})
	}
	return report
}

func healthyReason(service Service, state UnitState) string {
	switch {
	case service.OneShot:
		return fmt.Sprintf("service %s exited %d", service.Name, state.ExitCode)
	case service.Healthcheck:
		return "service " + service.Name + ": native Compose healthcheck reported healthy"
	default:
		return "service " + service.Name + " is running"
	}
}
