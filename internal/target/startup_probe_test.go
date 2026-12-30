package target

import (
	"os"
	"path/filepath"
	"testing"

	"gopkg.in/yaml.v3"
)

// Catches: an activation waiting a whole healthcheck interval for a service
// that has been ready all along, and an override replacing a start interval
// the document chose or adding a healthcheck where there is none.
func TestUnitFilesProbeStartingServicesOften(t *testing.T) {
	const document = `
x-slow: &slow {test: [CMD, "true"], interval: 30s, start_period: 5s}
services:
  slow: {image: i, healthcheck: *slow}
  merged: {image: i, healthcheck: {<<: *slow, retries: 5}}
  default: {image: i, healthcheck: {test: [CMD, "true"]}}
  quick: {image: i, healthcheck: {test: [CMD, "true"], interval: 5s}}
  chosen: {image: i, healthcheck: {test: [CMD, "true"], interval: 30s, start_period: 5s, start_interval: 3s}}
  patient: {image: i, healthcheck: {test: [CMD, "true"], interval: 15s, start_period: 2m}}
  variable: {image: i, healthcheck: {test: [CMD, "true"], interval: "${EVERY}"}}
  disabled: {image: i, healthcheck: {disable: true}}
  plain: {image: i}
`
	dir := t.TempDir()
	bundle := Bundle{Deployment: "proof", Unit: "production", DesiredSHA: "sha", Document: document}
	for _, name := range []string{"slow", "merged", "default", "quick", "chosen", "patient", "variable"} {
		bundle.Services = append(bundle.Services, Service{Name: name, Healthcheck: true})
	}
	bundle.Services = append(bundle.Services, Service{Name: "disabled"}, Service{Name: "plain"})
	if err := writeUnitFiles(dir, bundle, "proof--production", nil, nil, nil, ""); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(filepath.Join(dir, "override.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	var override struct {
		Services map[string]struct {
			Healthcheck map[string]string `yaml:"healthcheck"`
		} `yaml:"services"`
	}
	if err := yaml.Unmarshal(raw, &override); err != nil {
		t.Fatalf("%v\n%s", err, raw)
	}
	early := map[string]bool{"slow": true, "merged": true, "default": true}
	for _, service := range bundle.Services {
		health := override.Services[service.Name].Healthcheck
		if early[service.Name] && (len(health) != 2 || health["start_period"] != "1m30s" || health["start_interval"] != "2s") ||
			!early[service.Name] && health != nil {
			t.Errorf("%s healthcheck override = %v", service.Name, health)
		}
	}
}
