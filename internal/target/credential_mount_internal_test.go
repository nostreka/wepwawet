package target

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Catches: an unprivileged target rejecting a valid credential under a private
// executor home, or Docker creating a missing credential source directory.
func TestCredentialMountDoesNotInspectOrCreateExecutorPath(t *testing.T) {
	privateHomes := filepath.Join(t.TempDir(), "home")
	ownerHome := filepath.Join(privateHomes, "jamie")
	credential := filepath.Join(ownerHome, ".config", "wepwawet", "bindings", "ssh-computer-use")
	if err := os.MkdirAll(credential, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(ownerHome, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(privateHomes, 0o000); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(privateHomes, 0o700) })
	unitDir := filepath.Join(t.TempDir(), "unit")
	if err := os.MkdirAll(unitDir, 0o700); err != nil {
		t.Fatal(err)
	}
	bundle := Bundle{
		Deployment: "runtime", Unit: "jamie", Target: "alder", DesiredSHA: "revision",
		Document: "services:\n  runtime:\n    image: example.invalid/runtime\n",
		Services: []Service{{Name: "runtime"}},
		Credentials: []CredentialMount{{Binding: "ssh-computer-use", Service: "runtime", Source: credential,
			Target: "/home/jamie/.config/wepwawet/bindings/ssh-computer-use"}},
	}
	if err := writeUnitFiles(unitDir, bundle, "runtime-jamie", nil, nil, nil, ""); err != nil {
		t.Fatal(err)
	}
	override, err := os.ReadFile(filepath.Join(unitDir, "override.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	for _, expected := range []string{credential, "read_only: true", "create_host_path: false"} {
		if !strings.Contains(string(override), expected) {
			t.Fatalf("credential override lacks %q:\n%s", expected, override)
		}
	}
}
