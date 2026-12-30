package target

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"sort"
	"time"

	"github.com/nostreka/wepwawet/internal/contract"
	"github.com/nostreka/wepwawet/internal/hostapp"
)

const (
	OpHostRouteActivate = "host-route.activate"
	OpHostRouteRetire   = "host-route.retire"
	hostRouteStateFile  = "host-routes.json"
)

// ActivateHostRoutes publishes the already-healthy user service through the
// target's ordinary Caddy and DNS operation lane. The application port is a
// contract-declared loopback listener; it never enters the Compose allocator.
func ActivateHostRoutes(stateDir, payload string, pub Publisher) (status, result string, err error) {
	var bundle Bundle
	if json.Unmarshal([]byte(payload), &bundle) != nil || bundle.HostApplication == nil {
		return statusFailed, encodeResult(map[string]string{"error": "malformed host route activation"}), nil
	}
	if err := checkRoutes(bundle, pub); err != nil {
		return statusFailed, encodeResult(map[string]string{"error": err.Error()}), nil
	}
	health, ok := bundle.RoutedEndpoint(Route{Service: bundle.HostApplication.Name,
		Endpoint: bundle.HostApplication.Healthcheck.Endpoint})
	if !ok {
		return statusFailed, encodeResult(map[string]string{"error": "host health endpoint is not declared"}), nil
	}
	if health.ContainerPort < contract.HostApplicationPortMin || health.ContainerPort > contract.HostApplicationPortMax {
		return statusFailed, encodeResult(map[string]string{"error": "host loopback endpoint is outside the reserved range"}), nil
	}
	probeCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := hostapp.Probe(probeCtx, health.ContainerPort,
		bundle.HostApplication.Healthcheck.ProbePath(), bundle.HostApplication.Healthcheck.AcceptedResponses()); err != nil {
		return statusFailed, encodeResult(map[string]string{"error": "host loopback endpoint is not healthy"}), nil
	}
	dir := filepath.Join(stateDir, "units", bundle.Deployment, bundle.Unit)
	previous, _ := readHostRouteState(dir)
	currentHosts := map[string]bool{}
	for _, host := range bundle.RouteHosts() {
		currentHosts[host] = true
	}
	var withdrawn []string
	for _, host := range previous.RouteHosts() {
		if !currentHosts[host] {
			withdrawn = append(withdrawn, host)
		}
	}
	currentCanonical := map[string]bool{}
	for _, route := range bundle.Routes {
		currentCanonical[route.Host] = true
	}
	removed := false
	for _, route := range previous.Routes {
		if currentCanonical[route.Host] {
			continue
		}
		if err := unlinkRoute(pub.CaddyDir, route.Host); err != nil {
			return statusFailed, encodeResult(map[string]string{"error": err.Error()}), nil
		}
		removed = true
	}
	allocated := make([]routeAllocation, 0, len(bundle.Routes))
	for _, route := range bundle.Routes {
		endpoint, _ := bundle.RoutedEndpoint(route)
		allocated = append(allocated, routeAllocation{Route: route, Port: endpoint.ContainerPort,
			Container: endpoint.ContainerPort})
	}
	published, publishErr := publishRoutes(pub, allocated)
	if publishErr != nil {
		return statusFailed, encodeResult(map[string]string{"error": publishErr.Error()}), nil
	}
	if len(allocated) == 0 && removed {
		if pub.Reload == nil {
			return statusFailed, encodeResult(map[string]string{"error": "route publisher is not configured"}), nil
		}
		if err := pub.Reload(); err != nil {
			return statusFailed, encodeResult(map[string]string{"error": err.Error()}), nil
		}
	}
	if err := writeHostRouteState(dir, bundle); err != nil {
		return statusFailed, encodeResult(map[string]string{"error": err.Error()}), nil
	}
	sort.Strings(withdrawn)
	return statusSucceeded, encodeResult(map[string]any{
		"deployment": bundle.Deployment, "unit": bundle.Unit, "desired_sha": bundle.DesiredSHA,
		"routes": published, "withdrawn": withdrawn,
	}), nil
}

// RetireHostRoutes withdraws Caddy before central advances the unit's retired
// state. It is idempotent after a partial or repeated retirement.
func RetireHostRoutes(stateDir, payload string, pub Publisher) (status, result string, err error) {
	var lifecycle Lifecycle
	if json.Unmarshal([]byte(payload), &lifecycle) != nil {
		return statusFailed, encodeResult(map[string]string{"error": "malformed host route retirement"}), nil
	}
	if err := removeRoute(pub, lifecycle.RouteHosts); err != nil {
		return statusFailed, encodeResult(map[string]string{"error": err.Error()}), nil
	}
	path := filepath.Join(stateDir, "units", lifecycle.Deployment, lifecycle.Unit, hostRouteStateFile)
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return statusFailed, encodeResult(map[string]string{"error": err.Error()}), nil
	}
	return statusSucceeded, encodeResult(map[string]any{
		"deployment": lifecycle.Deployment, "unit": lifecycle.Unit, "retired": true,
	}), nil
}

func readHostRouteState(dir string) (Bundle, error) {
	body, err := os.ReadFile(filepath.Join(dir, hostRouteStateFile))
	if err != nil {
		return Bundle{}, err
	}
	var bundle Bundle
	if err := json.Unmarshal(body, &bundle); err != nil {
		return Bundle{}, err
	}
	return bundle, nil
}

func writeHostRouteState(dir string, bundle Bundle) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	body, err := json.Marshal(bundle)
	if err != nil {
		return err
	}
	path := filepath.Join(dir, hostRouteStateFile)
	staged := path + ".writing"
	if err := os.WriteFile(staged, append(body, '\n'), 0o600); err != nil {
		return err
	}
	if err := os.Rename(staged, path); err != nil {
		os.Remove(staged)
		return err
	}
	return nil
}
