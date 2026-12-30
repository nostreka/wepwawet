package target

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Catches: a heartbeat asking Docker about each service again, a container
// removed between the two reads hiding all the others, and a failed read
// passing for absent services.
func TestContainerSnapshotReadsDockerOnce(t *testing.T) {
	dir := t.TempDir()
	calls := filepath.Join(dir, "calls")
	script := `#!/bin/sh
echo "$1" >> "$CALLS"
case "$1" in
ps) printf 'new\nold\ngone\n' ;;
inspect)
	echo '[
	{"Id":"new","Config":{"Image":"i","Labels":{"com.docker.compose.project":"p","com.docker.compose.service":"web"}},"State":{"Status":"running"}},
	{"Id":"old","Config":{"Image":"i","Labels":{"com.docker.compose.project":"p","com.docker.compose.service":"web"}},"State":{"Status":"exited"}}]'
	echo "$FAILURE" >&2
	exit 1 ;;
esac
`
	if err := os.WriteFile(filepath.Join(dir, "docker"), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+":"+os.Getenv("PATH"))
	t.Setenv("CALLS", calls)
	t.Setenv("FAILURE", "Error: No such object: gone")

	snapshot := snapshotContainers()
	for range 3 {
		if state, err := snapshot.Inspect("p", "web"); err != nil || state.ContainerID != "new" || state.Status != "running" {
			t.Fatalf("web = %+v, %v", state, err)
		}
	}
	for _, other := range [][2]string{{"p", "worker"}, {"q", "web"}} {
		if state, err := snapshot.Inspect(other[0], other[1]); err != nil || state.Present {
			t.Fatalf("%v = %+v, %v", other, state, err)
		}
	}
	made, err := os.ReadFile(calls)
	if err != nil || strings.Join(strings.Fields(string(made)), " ") != "ps inspect" {
		t.Fatalf("docker calls = %q, %v", made, err)
	}

	t.Setenv("FAILURE", "Cannot connect to the Docker daemon")
	if state, err := snapshotContainers().Inspect("p", "web"); err == nil {
		t.Fatalf("a failed read reported %+v", state)
	}
}
