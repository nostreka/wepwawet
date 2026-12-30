package cli

import (
	"bytes"
	"strings"
	"testing"

	"github.com/nostreka/wepwawet/internal/instance"
	"github.com/nostreka/wepwawet/internal/instance/instancetest"
)

func init() {
	instancetest.SetEnv()
}

func TestMissingInstanceConfigFailsAtStartup(t *testing.T) {
	for _, key := range []string{
		instance.EnvPrivateDomain,
		instance.EnvTrustDomain,
		instance.EnvTLSServerName,
		instance.EnvRegistryHost,
		instance.EnvMeshPrefixes,
		instance.EnvReservedHosts,
		instance.EnvExtraPrivateWildcards,
		instance.EnvHeadscaleURL,
		instance.EnvServiceGrantGhostunnelImage,
		instance.EnvServiceGrantEnvoyImage,
	} {
		t.Setenv(key, "")
	}
	t.Cleanup(func() {
		_ = instance.Configure(instancetest.Fixture())
	})

	for _, args := range [][]string{
		{"server"},
		{"target"},
		{"executor"},
		{"plan"},
		{"ssh-device-key", "public"},
		{"reader", "change"},
		{"artifact", "gc"},
		{"host-runtime", "promote"},
	} {
		var stdout, stderr bytes.Buffer
		code := Run(args, &stdout, &stderr)
		if code == 0 {
			t.Fatalf("Run(%v) with missing instance env succeeded", args)
		}
		got := stderr.String()
		if !strings.Contains(got, "missing required instance configuration") ||
			!strings.Contains(got, instance.EnvPrivateDomain) {
			t.Errorf("Run(%v) stderr = %q, want clear missing instance config error", args, got)
		}
	}

	// Standalone offline commands do not require control-plane instance env vars.
	for _, args := range [][]string{
		{"package", "inspect"},
		{"reader", "view"},
	} {
		var stdout, stderr bytes.Buffer
		_ = Run(args, &stdout, &stderr)
		if strings.Contains(stderr.String(), "missing required instance configuration") {
			t.Fatalf("standalone command %v unexpectedly required instance env: %q", args, stderr.String())
		}
	}
}
