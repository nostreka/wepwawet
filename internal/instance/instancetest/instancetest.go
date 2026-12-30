// Package instancetest configures a test instance identity fixture for
// existing package tests whose YAML fixtures reference legacy addresses.
// Only *_test.go files may import this package; production binaries never do.
package instancetest

import (
	"net/netip"
	"os"

	"github.com/nostreka/wepwawet/internal/instance"
)

func init() {
	if err := instance.Configure(Fixture()); err != nil {
		panic("instancetest: " + err.Error())
	}
}

// Fixture returns the test instance configuration matching legacy test fixtures.
func Fixture() instance.Config {
	return instance.Config{
		PrivateDomain: "example.net",
		TrustDomain:   "wepwawet.example.net",
		TLSServerName: "wepwawet.example.net",
		RegistryHost:  "git.example.com",
		ReservedHosts: map[string]string{
			"example.net":               "apex",
			"wepwawet.example.net":      "bootstrap",
			"bao.example.net":           "authority",
			"fleet.example.net":         "infra",
			"browser.example.net":       "infra",
			"browser-jamie.example.net": "infra",
			"memory-jamie.example.net":  "public",
			"alder.example.net":         "node",
			"hickory.example.net":       "node",
			"hickory-a.example.net":     "node",
			"elm.example.net":           "node",
			"oak.example.net":           "node",
			"aspen.example.net":         "node",
			"dogwood.example.net":       "node",
			"hazel.example.net":         "node",
			"hawthorn.example.net":      "node",
			"pve-oak.example.net":       "node",
			"pve-aspen.example.net":     "node",
			"mail.example.net":          "mx",
		},
		ExtraPrivateWildcards: map[string]string{
			"pages.example": "nostreka-pages",
		},
		MeshPrefixes: []netip.Prefix{
			netip.MustParsePrefix("100.64.0.0/10"),
			netip.MustParsePrefix("fd7a:115c:a1e0::/48"),
		},
		HeadscaleURL:                "https://mesh.example.com",
		ServiceGrantGhostunnelImage: "git.example.com/nostreka/wepwawet/ghostunnel:v1.11.5-distroless@sha256:a3199c5d87b90ebcaf83ac03ae4ae0c229e41118b6fc7ec5a7a4deb38ec6f0a4",
		ServiceGrantEnvoyImage:      "git.example.com/nostreka/wepwawet/envoy:v1.40.2@sha256:8de97e654644827d62afdbf7e1d3dc9fee01a8690d410dd1c63a30dc6b6cecbb",
	}
}

// SetEnv populates the process environment with the fixture values for CLI tests.
func SetEnv() {
	cfg := Fixture()
	for k, v := range map[string]string{
		instance.EnvPrivateDomain:               cfg.PrivateDomain,
		instance.EnvTrustDomain:                 cfg.TrustDomain,
		instance.EnvTLSServerName:               cfg.TLSServerName,
		instance.EnvRegistryHost:                cfg.RegistryHost,
		instance.EnvReservedHosts:               cfg.FormatReservedHosts(),
		instance.EnvExtraPrivateWildcards:       cfg.FormatExtraPrivateWildcards(),
		instance.EnvMeshPrefixes:                cfg.FormatMeshPrefixes(),
		instance.EnvHeadscaleURL:                cfg.HeadscaleURL,
		instance.EnvServiceGrantGhostunnelImage: cfg.ServiceGrantGhostunnelImage,
		instance.EnvServiceGrantEnvoyImage:      cfg.ServiceGrantEnvoyImage,
		"WEPWAWET_AUTHORITY_ADDR":               "https://bao.example.net:8200",
	} {
		if _, exists := os.LookupEnv(k); !exists {
			_ = os.Setenv(k, v)
		}
	}
}
