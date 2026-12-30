package platform

import (
	"net/netip"
	"strings"
	"testing"

	"github.com/nostreka/wepwawet/internal/instance"
)

func TestPreparedHostAndRecoveryExecutorEnv(t *testing.T) {
	cfg := instance.Config{
		PrivateDomain:               "example.internal",
		TrustDomain:                 "wepwawet.example.internal",
		TLSServerName:               "wepwawet.example.internal",
		RegistryHost:                "registry.example.com",
		ReservedHosts:               map[string]string{"example.internal": "apex"},
		ExtraPrivateWildcards:       map[string]string{"pages.example.net": "pages"},
		MeshPrefixes:                []netip.Prefix{netip.MustParsePrefix("100.64.0.0/10")},
		ServiceGrantGhostunnelImage: "registry.example.com/ops/ghostunnel:v1@sha256:" + strings.Repeat("a", 64),
		ServiceGrantEnvoyImage:      "registry.example.com/ops/envoy:v1@sha256:" + strings.Repeat("b", 64),
	}
	runtime := RuntimeMaterial{
		API:           "https://wepwawet.example.internal:9443",
		ServerName:    "wepwawet.example.internal",
		AuthorityAddr: "https://bao.example.internal:8200",
	}

	targetEnv := string(preparedTargetEnv(runtime, cfg))
	for _, want := range []string{
		"WEPWAWET_API=https://wepwawet.example.internal:9443",
		"WEPWAWET_TLS_SERVER_NAME=wepwawet.example.internal",
		"WEPWAWET_PRIVATE_DOMAIN=example.internal",
		"WEPWAWET_TRUST_DOMAIN=wepwawet.example.internal",
		"WEPWAWET_REGISTRY_HOST=registry.example.com",
		"WEPWAWET_MESH_PREFIXES=100.64.0.0/10",
		"WEPWAWET_RESERVED_HOSTS=example.internal=apex",
		"WEPWAWET_EXTRA_PRIVATE_WILDCARDS=pages.example.net=pages",
		"WEPWAWET_AUTHORITY_ADDR=https://bao.example.internal:8200",
		"WEPWAWET_SERVICE_GRANT_GHOSTUNNEL_IMAGE=" + cfg.ServiceGrantGhostunnelImage,
		"WEPWAWET_SERVICE_GRANT_ENVOY_IMAGE=" + cfg.ServiceGrantEnvoyImage,
	} {
		if !strings.Contains(targetEnv, want+"\n") {
			t.Errorf("preparedTargetEnv missing %q\ngot:\n%s", want, targetEnv)
		}
	}

	unit := string(recoveryUserExecutorUnit("recovery", "/home/recovery", runtime, cfg))
	for _, want := range []string{
		"Environment=WEPWAWET_PRIVATE_DOMAIN=example.internal",
		"Environment=WEPWAWET_TRUST_DOMAIN=wepwawet.example.internal",
		"Environment=WEPWAWET_REGISTRY_HOST=registry.example.com",
		"Environment=WEPWAWET_MESH_PREFIXES=100.64.0.0/10",
	} {
		if !strings.Contains(unit, want+"\n") {
			t.Errorf("recoveryUserExecutorUnit missing %q\ngot:\n%s", want, unit)
		}
	}

	enrollEnv := recoveryUserExecutorEnrollEnv("/home/recovery", "/home/recovery/.local/state/wepwawet", cfg)
	for _, want := range []string{
		"HOME=/home/recovery",
		"WEPWAWET_EXECUTOR_STATE=/home/recovery/.local/state/wepwawet",
		"WEPWAWET_PRIVATE_DOMAIN=example.internal",
		"WEPWAWET_TRUST_DOMAIN=wepwawet.example.internal",
		"WEPWAWET_REGISTRY_HOST=registry.example.com",
		"WEPWAWET_MESH_PREFIXES=100.64.0.0/10",
	} {
		if !strings.Contains(enrollEnv, want) {
			t.Errorf("recoveryUserExecutorEnrollEnv missing %q\ngot: %q", want, enrollEnv)
		}
	}
}
