package target_test

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/nostreka/wepwawet/internal/target"
)

func TestLoadHostSourcesFileValidation(t *testing.T) {
	dir := t.TempDir()
	validFile := filepath.Join(dir, "host-sources.json")
	writeFile(t, validFile, `{
  "app-data": {
    "ignore": ["/cache/"],
    "required_files": ["config.yaml"],
    "required_trees": [{"path": "data", "extensions": [".bin"]}],
    "sqlite_snapshots": [{"input": "/var/lib/app/state.db", "target": "db/state.db"}]
  }
}`, 0o600)

	specs, err := target.LoadHostSourcesFile(validFile)
	if err != nil {
		t.Fatalf("valid host sources file rejected: %v", err)
	}
	if _, ok := specs["app-data"]; !ok {
		t.Fatalf("missing app-data spec: %+v", specs)
	}

	// Reject relative path.
	if _, err := target.LoadHostSourcesFile("host-sources.json"); err == nil {
		t.Fatal("accepted relative host sources path")
	}

	// Reject symlink.
	link := filepath.Join(dir, "link.json")
	if err := os.Symlink(validFile, link); err != nil {
		t.Fatal(err)
	}
	if _, err := target.LoadHostSourcesFile(link); err == nil {
		t.Fatal("accepted symlinked host sources file")
	}

	// Reject group/world-writable file.
	writable := filepath.Join(dir, "writable.json")
	writeFile(t, writable, `{}`, 0o644)
	if err := os.Chmod(writable, 0o660); err != nil {
		t.Fatal(err)
	}
	if _, err := target.LoadHostSourcesFile(writable); err == nil {
		t.Fatal("accepted group-writable host sources file")
	}

	// Reject path traversal and built-in collisions.
	for name, body := range map[string]string{
		"traversal": `{"app-data":{"required_files":["../etc/passwd"]}}`,
		"abs-req":   `{"app-data":{"required_files":["/etc/passwd"]}}`,
		"rel-input": `{"app-data":{"sqlite_snapshots":[{"input":"state.db","target":"db/state.db"}]}}`,
		"builtin":   `{"wepwawet-sqlite":{"required_files":["state.db"]}}`,
		"seszat":    `{"seszat-state-alice":{"required_files":["state.db"]}}`,
	} {
		path := filepath.Join(dir, name+".json")
		writeFile(t, path, body, 0o600)
		if _, err := target.LoadHostSourcesFile(path); err == nil {
			t.Errorf("case %s: invalid host sources file was accepted", name)
		}
	}
}

func TestUnconfiguredHostSourceIsRejectedByBroker(t *testing.T) {
	f := newBrokerFixture(t)
	result := f.capture(t, pointA, "unconfigured-source")
	if result.Outcome != "failed" || result.Category != "runtime" {
		t.Fatalf("unconfigured host source was not rejected: %+v", result)
	}
}
