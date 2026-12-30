package target_test

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"github.com/nostreka/wepwawet/internal/target"
)

type restartRuntime struct {
	project     string
	states      map[string]target.UnitState
	restarted   []string
	afterHealth string
}

func (r *restartRuntime) Inspect(project, service string) (target.UnitState, error) {
	if project != r.project {
		return target.UnitState{}, fmt.Errorf("unexpected project %s", project)
	}
	return r.states[service], nil
}
func (r *restartRuntime) RestartContainers(_ context.Context, ids []string) error {
	r.restarted = append(r.restarted, ids...)
	for name, state := range r.states {
		for _, id := range ids {
			if state.ContainerID == id {
				state.Health = r.afterHealth
				r.states[name] = state
			}
		}
	}
	return nil
}

// Catches: restart reconciling newer files instead of existing containers,
// rerunning migration one-shots, or reporting success before normal readiness.
func TestRestartPreservesContainersAndChecksReadiness(t *testing.T) {
	for _, scenario := range []string{"hung", "still-unhealthy", "wrong-live"} {
		t.Run(scenario, func(t *testing.T) {
			bundle := target.Bundle{Deployment: "proof", Unit: "owner", DesiredSHA: "live", Services: []target.Service{{Name: "runtime", Image: "old-image", Healthcheck: true}, {Name: "migration", Image: "migration-image", OneShot: true}}}
			r := &restartRuntime{project: target.ProjectName("proof", "owner"), states: map[string]target.UnitState{}, afterHealth: "healthy"}
			for _, service := range bundle.Services {
				state := target.UnitState{Present: true, Deployment: bundle.Deployment, Unit: bundle.Unit, SHA: bundle.DesiredSHA, Image: service.Image, ContainerID: service.Name + "-id", Status: "running", Health: "unhealthy"}
				if service.OneShot {
					state.Status = "exited"
					state.Health = ""
				}
				r.states[service.Name] = state
			}
			sibling := target.UnitState{Present: true, ContainerID: "sibling-id", SHA: "newer", Health: "healthy"}
			r.states["sibling"] = sibling
			if scenario == "still-unhealthy" {
				r.afterHealth = "unhealthy"
			}
			if scenario == "wrong-live" {
				state := r.states["runtime"]
				state.SHA = "newer"
				r.states["runtime"] = state
			}
			raw, _ := json.Marshal(struct {
				target.Bundle
				Containers map[string]string `json:"restart_containers"`
			}{bundle, map[string]string{"runtime": "runtime-id", "migration": "migration-id"}})
			status, result, err := target.Restart(context.Background(), r, string(raw))
			if err != nil {
				t.Fatal(err)
			}
			want := "succeeded"
			if scenario != "hung" {
				want = "failed"
			}
			if status != want {
				t.Fatalf("status=%s result=%s", status, result)
			}
			var ids []string
			if scenario != "wrong-live" {
				ids = []string{"runtime-id"}
			}
			if !reflect.DeepEqual(r.restarted, ids) {
				t.Fatalf("restarted=%v want=%v", r.restarted, ids)
			}
			if !reflect.DeepEqual(r.states["sibling"], sibling) || r.states["migration"].Status != "exited" {
				t.Fatal("restart touched sibling or one-shot")
			}
		})
	}
}

type drainingRuntime struct {
	target.DockerRuntime
	remaining time.Duration
}

func (r *drainingRuntime) RestartContainers(ctx context.Context, ids []string) error {
	deadline, _ := ctx.Deadline()
	r.remaining = time.Until(deadline)
	return r.DockerRuntime.RestartContainers(ctx, ids)
}

// Catches a 210-second cooperative drain cut short by an explicit Docker
// timeout or a client deadline calculated from the old 30-second limit.
func TestRestartUsesLiveStopGrace(t *testing.T) {
	bin := t.TempDir()
	const docker = `#!/bin/sh
case "$1" in
  ps) echo runtime-id ;;
  inspect) echo '[{"Id":"runtime-id","Config":{"StopTimeout":210,"Image":"old-image","Labels":{"com.wepwawet.deployment":"proof","com.wepwawet.unit":"owner","com.wepwawet.desired_sha":"live"}},"State":{"Status":"running"}}]' ;;
  restart) [ "$*" = "restart runtime-id" ] ;;
  *) exit 1 ;;
esac
`
	if err := os.WriteFile(filepath.Join(bin, "docker"), []byte(docker), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin)
	rt := &drainingRuntime{}
	status, result, err := target.Restart(t.Context(), rt, `{"deployment":"proof","unit":"owner","desired_sha":"live","services":[{"name":"runtime","image":"old-image"}],"restart_containers":{"runtime":"runtime-id"}}`)
	if err != nil || status != "succeeded" || rt.remaining < 269*time.Second || rt.remaining > 270*time.Second {
		t.Fatalf("restart=%s result=%s error=%v remaining=%s", status, result, err, rt.remaining)
	}
}
