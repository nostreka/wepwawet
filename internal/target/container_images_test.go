package target

import (
	"context"
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

// Catches: a container removed while the host is read turning into a shorter
// list, which registry retention would take for a complete one.
func TestContainerImagesAreCompleteOrAbsent(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("PATH", dir+":"+os.Getenv("PATH"))
	docker := func(inspect string) {
		t.Helper()
		script := "#!/bin/sh\ncase \"$*\" in\n*' ps -aq --no-trunc') printf 'a\\nb\\nc\\n' ;;\n*' container inspect '*) " + inspect + " ;;\n*) exit 9 ;;\nesac\n"
		if err := os.WriteFile(filepath.Join(dir, "docker"), []byte(script), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	docker(`printf 'web@sha256:1\ndb:16\nweb@sha256:1\n'`)
	images, err := containerImages(context.Background())
	if err != nil || !reflect.DeepEqual(images, []string{"db:16", "web@sha256:1"}) {
		t.Fatalf("images = %v, err = %v", images, err)
	}
	for name, inspect := range map[string]string{
		"missing container": `printf 'db:16\n'; echo 'No such container: b' >&2; exit 1`,
		"short output":      `printf 'db:16\n'`,
	} {
		docker(inspect)
		if images, err := containerImages(context.Background()); err == nil {
			t.Errorf("%s: a partial list was reported: %v", name, images)
		}
	}
}
