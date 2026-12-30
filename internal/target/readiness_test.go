package target

import (
	"strings"
	"testing"
)

// Catches: a one-shot judged satisfied by a state that is not a final exit —
// a document-declared restart policy makes an endlessly looping migration
// read as restarting while its container keeps the zero exit of an earlier
// attempt, and created or paused states prove nothing about completion.
func TestReadinessWaitsForAFinalOneShotExit(t *testing.T) {
	oneShot := Service{Name: "migrate", OneShot: true}
	longLived := Service{Name: "db"}
	for _, tc := range []struct {
		name    string
		service Service
		state   UnitState
		want    string // ready, failed or waiting
	}{
		{"running one-shot is still working", oneShot, UnitState{Present: true, Status: "running"}, "waiting"},
		{"created one-shot proves nothing", oneShot, UnitState{Present: true, Status: "created"}, "waiting"},
		{"restarting one-shot proves nothing", oneShot, UnitState{Present: true, Status: "restarting", ExitCode: 0}, "waiting"},
		{"paused one-shot proves nothing", oneShot, UnitState{Present: true, Status: "paused"}, "waiting"},
		{"exited zero completes", oneShot, UnitState{Present: true, Status: "exited", ExitCode: 0}, "ready"},
		{"exited nonzero fails", oneShot, UnitState{Present: true, Status: "exited", ExitCode: 3}, "failed"},
		{"running long-lived service is ready", longLived, UnitState{Present: true, Status: "running"}, "ready"},
		{"exited long-lived service fails even at zero", longLived, UnitState{Present: true, Status: "exited", ExitCode: 0}, "failed"},
	} {
		blocking, done := readiness(Bundle{Services: []Service{tc.service}}, []UnitState{tc.state})
		switch {
		case tc.want == "ready" && (blocking != "" || !done):
			t.Fatalf("%s: blocking=%q done=%v", tc.name, blocking, done)
		case tc.want == "failed" && (blocking == "" || !done):
			t.Fatalf("%s: blocking=%q done=%v", tc.name, blocking, done)
		case tc.want == "waiting" && done:
			t.Fatalf("%s: judged %q instead of waiting", tc.name, blocking)
		case tc.want == "waiting" && !strings.Contains(blocking, tc.service.Name):
			t.Fatalf("%s: blocker does not name the service: %q", tc.name, blocking)
		}
	}
}
