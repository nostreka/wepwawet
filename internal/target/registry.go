package target

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"

	"github.com/nostreka/wepwawet/internal/contract"
)

const (
	// OpRegistryAuth materializes the platform-owned registry pull credential
	// into root-only Docker auth storage. It is not a unit binding.
	OpRegistryAuth = "registry.auth"

	dockerAuthDir = "docker"
)

// RegistryCredential is the value-free identity of the platform-owned
// private-registry pull credential.
type RegistryCredential struct {
	Secret  string `json:"secret"`
	Version int    `json:"version"`
}

// RegistryAuthStep is the dedicated target operation that writes Docker auth
// without activating a unit. Value is poll-only.
type RegistryAuthStep struct {
	Secret  string `json:"secret"`
	Version int    `json:"version"`
	Value   string `json:"registry_value,omitempty"`
}

// DockerAuthDir is the target-owned directory Docker reads as DOCKER_CONFIG.
func DockerAuthDir(stateDir string) string {
	return filepath.Join(stateDir, dockerAuthDir)
}

// ParseDockerLogin splits a single-line docker login of the form username:password.
// The error is value-free.
func ParseDockerLogin(value string) (user, pass string, err error) {
	if strings.ContainsAny(value, "\n\r") {
		return "", "", errors.New("registry credential must be a single line")
	}
	user, pass, ok := strings.Cut(value, ":")
	if !ok || user == "" || pass == "" {
		return "", "", errors.New("registry credential must be a docker login of the form username:password")
	}
	return user, pass, nil
}

// MaterializeDockerAuth writes the credential into root-only Docker auth
// storage as config.json. The value never appears in the returned error.
func MaterializeDockerAuth(stateDir, value string) error {
	user, pass, err := ParseDockerLogin(value)
	if err != nil {
		return err
	}
	dir := DockerAuthDir(stateDir)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	encoded := base64.StdEncoding.EncodeToString([]byte(user + ":" + pass))
	body, err := json.Marshal(map[string]any{
		"auths": map[string]any{
			contract.RegistryHost(): map[string]string{"auth": encoded},
		},
	})
	if err != nil {
		return err
	}
	staged := filepath.Join(dir, "config.json.staged")
	if err := os.WriteFile(staged, append(body, '\n'), 0o600); err != nil {
		return err
	}
	if err := os.Rename(staged, filepath.Join(dir, "config.json")); err != nil {
		os.Remove(staged)
		return err
	}
	return nil
}

// ApplyRegistryAuth materializes the platform credential into Docker auth
// storage. The result names identity and generation only.
func ApplyRegistryAuth(stateDir, payload string) (status, result string, err error) {
	var step RegistryAuthStep
	if err := json.Unmarshal([]byte(payload), &step); err != nil {
		return statusFailed, encodeResult(map[string]string{"error": "malformed registry auth payload"}), nil
	}
	if step.Secret != contract.RegistryPullID || step.Version <= 0 {
		return statusFailed, encodeResult(map[string]string{"error": "registry auth payload is incomplete"}), nil
	}
	if step.Value == "" {
		return statusFailed, encodeResult(map[string]string{"error": "registry credential was not delivered"}), nil
	}
	if err := MaterializeDockerAuth(stateDir, step.Value); err != nil {
		return statusFailed, encodeResult(map[string]string{"error": err.Error()}), nil
	}
	return statusSucceeded, encodeResult(map[string]any{
		"secret":  contract.GlobalIdentity(step.Secret),
		"version": step.Version,
	}), nil
}
