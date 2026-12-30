package target

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"os/exec"
	"time"

	"github.com/nostreka/wepwawet/internal/contract"
)

type RestartRuntime interface {
	HealthRuntime
	RestartContainers(context.Context, []string) error
}

// Restart consumes the last successful value-free activation without rendering
// or materializing it. Restarting exact containers preserves their image, env,
// mounts and networks even if a failed activation wrote newer Compose files.
func Restart(ctx context.Context, rt RestartRuntime, payload string) (status, result string, err error) {
	fail := func(err error) (string, string, error) {
		return statusFailed, encodeResult(map[string]string{"error": err.Error()}), nil
	}
	var request struct {
		Bundle
		Containers map[string]string `json:"restart_containers"`
	}
	bundle := &request.Bundle
	if json.Unmarshal([]byte(payload), &request) != nil || contract.ValidIdent(bundle.Deployment) != nil || contract.ValidIdent(bundle.Unit) != nil || bundle.DesiredSHA == "" || bundle.HostApplication != nil {
		return fail(errors.New("restart requires a live Compose bundle"))
	}
	if len(request.Containers) != len(bundle.Services) {
		return fail(errors.New("restart requires the exact live container receipt"))
	}
	if err := checkServices(*bundle); err != nil {
		return fail(err)
	}
	project := ProjectName(bundle.Deployment, bundle.Unit)
	before, err := inspectGraph(rt, project, *bundle)
	if err != nil {
		return fail(err)
	}
	// The Docker CLI restarts containers sequentially. Budget for each live
	// stop timeout plus startup overhead, then apply the normal readiness gate.
	budget := time.Minute
	var containers []string
	for i, service := range bundle.Services {
		state := before[i]
		if !state.Present || state.ContainerID == "" || state.Deployment != bundle.Deployment || state.Unit != bundle.Unit || state.SHA != service.revision(bundle.DesiredSHA) || state.Image != service.Image || state.ContainerID != request.Containers[service.Name] {
			return fail(fmt.Errorf("service %s does not match the current live activation; use unit activate for forward repair", service.Name))
		}
		if service.OneShot {
			if reason, _ := serviceReadiness(service, state); reason != "" {
				return fail(errors.New(reason))
			}
			continue
		}
		seconds := 10 // Docker's default on Linux when Config.StopTimeout is unset.
		if state.StopTimeout != nil {
			seconds = *state.StopTimeout
		}
		if seconds < 0 || int64(seconds) > int64((math.MaxInt64-budget)/time.Second) {
			return fail(fmt.Errorf("service %s has no bounded Docker stop timeout", service.Name))
		}
		budget += time.Duration(seconds) * time.Second
		containers = append(containers, state.ContainerID)
	}
	if len(containers) == 0 {
		return fail(errors.New("live unit has no long-running Compose service to restart"))
	}
	bounded, cancel := context.WithTimeout(ctx, budget)
	err = rt.RestartContainers(bounded, containers)
	cancel()
	if err != nil {
		return fail(err)
	}
	after, err := waitReady(rt, project, *bundle)
	if err != nil {
		return fail(err)
	}
	for i, state := range after {
		if state.ContainerID != before[i].ContainerID || state.Generations != before[i].Generations ||
			state.Image != before[i].Image || state.SHA != before[i].SHA || state.Unit != before[i].Unit || state.Deployment != before[i].Deployment {
			return fail(fmt.Errorf("service %s changed containers during restart", bundle.Services[i].Name))
		}
	}
	return statusSucceeded, encodeResult(map[string]any{"deployment": bundle.Deployment, "unit": bundle.Unit, "live_sha": bundle.DesiredSHA, "restarted": true}), nil
}

// Docker owns graceful termination and the forced stop after the grace period.
// It restarts these existing Compose-owned containers without reading potentially
// newer files, pulling images, recreating containers, or rerunning one-shots.
func (DockerRuntime) RestartContainers(ctx context.Context, containers []string) error {
	if len(containers) == 0 {
		return errors.New("restart requires container identities")
	}
	// Omitting --timeout lets the engine use each container's own grace.
	cmd := exec.CommandContext(ctx, "docker", append([]string{"restart"}, containers...)...)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		message := boundedDiagnostic(stderr.String())
		if message == "" {
			message = err.Error()
		}
		return fmt.Errorf("docker restart: %s", message)
	}
	return nil
}
