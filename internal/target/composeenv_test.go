package target

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/compose-spec/compose-go/v2/dotenv"
)

// Catches: the daemon's own environment reaching `docker compose`, where it
// takes precedence over the generated .env and would silently collapse every
// unit of one document onto the daemon's value for a declared input — and the
// over-correction, dropping what Docker needs to find its credentials.
func TestComposeCommandRunsWithABuiltEnvironment(t *testing.T) {
	t.Setenv("INSTANCE", "the-daemons-own-value")
	auth := t.TempDir()
	if err := os.WriteFile(filepath.Join(auth, "config.json"), []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	env := DockerRuntime{AuthDir: auth}.composeCommand(t.TempDir(), "memory--jamie", "up").Env

	// Names only: a failing assertion here runs on a target and its message
	// travels in the operation result, so it must never carry a value.
	var names []string
	for _, entry := range env {
		name, _, _ := strings.Cut(entry, "=")
		names = append(names, name)
	}
	if slices.Contains(names, "INSTANCE") {
		t.Fatalf("the daemon's own environment reached compose: %q", names)
	}
	for _, want := range []string{"PATH", "HOME", "DOCKER_CONFIG"} {
		if !slices.Contains(names, want) {
			t.Fatalf("compose environment is missing %s: %q", want, names)
		}
	}
	if value := envValue(env, "DOCKER_CONFIG"); value != auth {
		t.Fatalf("DOCKER_CONFIG = %q, want the target's own auth directory", value)
	}
}

func envValue(env []string, name string) string {
	for _, entry := range env {
		if key, value, _ := strings.Cut(entry, "="); key == name {
			return value
		}
	}
	return ""
}

// Catches: grant proxy updates using the daemon's obsolete registry login
// instead of the managed target credential when the new image is not cached.
func TestServiceGrantComposeUsesManagedRegistryAuth(t *testing.T) {
	dir := t.TempDir()
	auth := t.TempDir()
	bin := t.TempDir()
	for _, path := range []string{filepath.Join(dir, "compose.yaml"), filepath.Join(auth, "config.json")} {
		if err := os.WriteFile(path, []byte("{}"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(bin, "docker"), []byte("#!/bin/sh\n[ \"$DOCKER_CONFIG\" = \"$EXPECTED_AUTH\" ]\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	t.Setenv("DOCKER_CONFIG", "/obsolete/registry-login")
	t.Setenv("EXPECTED_AUTH", auth)
	if err := (DockerRuntime{AuthDir: auth}).UpServiceGrant(dir, "grant", false); err != nil {
		t.Fatal(err)
	}
}

// Catches: a compose_env value reaching the container mangled — a trailing
// backslash making the file unparseable, a quote losing its text, a `$`
// expanded as another variable, a `#` truncating the line — because the
// generated .env stopped matching Compose's own parser.
func TestComposeEnvFileSurvivesComposeParsing(t *testing.T) {
	inputs := map[string]string{
		"INSTANCE": "jamie",
		"AWKWARD":  `it's "quoted" # not a comment $NOT_A_VARIABLE ${NEITHER}`,
		"TRAILING": `ends-with\`,
		"MIXED":    `back\'slash and a\\pair`,
	}
	parsed, err := dotenv.UnmarshalBytesWithLookup([]byte(composeEnvFile(inputs)), nil)
	if err != nil {
		t.Fatalf("compose cannot parse the generated .env: %v\n%s", err, composeEnvFile(inputs))
	}
	for name, want := range inputs {
		if parsed[name] != want {
			t.Fatalf("input %s parsed as %q, want %q", name, parsed[name], want)
		}
	}
}
