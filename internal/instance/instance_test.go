package instance

import (
	"net/netip"
	"strings"
	"testing"
)

func TestLoadFromLookupMissingRequiredFails(t *testing.T) {
	_, err := LoadFromLookup(func(string) (string, bool) { return "", false })
	if err == nil {
		t.Fatal("expected error when required instance variables are missing")
	}
	for _, key := range []string{
		EnvPrivateDomain,
		EnvTrustDomain,
		EnvTLSServerName,
		EnvRegistryHost,
		EnvMeshPrefixes,
	} {
		if !strings.Contains(err.Error(), key) {
			t.Errorf("error %q should name missing variable %s", err.Error(), key)
		}
	}
}

func TestLoadFromLookupCustomInstance(t *testing.T) {
	env := map[string]string{
		EnvPrivateDomain:         "corp.example",
		EnvTrustDomain:           "wepwawet.corp.example",
		EnvTLSServerName:         "wepwawet.corp.example",
		EnvRegistryHost:          "registry.corp.example",
		EnvReservedHosts:         "corp.example=apex,wepwawet.corp.example=bootstrap,bao.corp.example=authority",
		EnvExtraPrivateWildcards: "*.pages.example=pages-app",
		EnvMeshPrefixes:          "10.200.0.0/16,fd00:200::/48",
		EnvHeadscaleURL:          "https://mesh.corp.example/",
	}
	cfg, err := LoadFromLookup(func(k string) (string, bool) {
		v, ok := env[k]
		return v, ok
	})
	if err != nil {
		t.Fatalf("LoadFromLookup custom: %v", err)
	}
	if cfg.PrivateDomain != "corp.example" || cfg.TrustDomain != "wepwawet.corp.example" ||
		cfg.TLSServerName != "wepwawet.corp.example" || cfg.RegistryHost != "registry.corp.example" {
		t.Fatalf("unexpected custom config: %+v", cfg)
	}
	if cfg.HeadscaleURL != "https://mesh.corp.example" {
		t.Fatalf("HeadscaleURL trailing slash not trimmed: %q", cfg.HeadscaleURL)
	}
	if reason, ok := cfg.ReservedHost("bao.corp.example"); !ok || reason != "authority" {
		t.Fatalf("ReservedHost(bao.corp.example) = (%q, %v)", reason, ok)
	}
	if owner, ok := cfg.ExtraPrivateWildcardOwner("*.pages.example"); !ok || owner != "pages-app" {
		t.Fatalf("ExtraPrivateWildcardOwner = (%q, %v)", owner, ok)
	}
	if !cfg.ContainsMeshIPv4(netip.MustParseAddr("10.200.1.5")) {
		t.Fatal("expected 10.200.1.5 in custom mesh prefixes")
	}
	if cfg.ContainsMeshIPv4(netip.MustParseAddr("100.64.0.10")) {
		t.Fatal("unconfigured CGNAT should not be in custom mesh prefixes")
	}
	if got := cfg.TargetURIPrefix(); got != "spiffe://wepwawet.corp.example/target/" {
		t.Fatalf("TargetURIPrefix = %q", got)
	}
	if got := cfg.GrantURI("g1", "client"); got != "spiffe://wepwawet.corp.example/grant/g1/client" {
		t.Fatalf("GrantURI = %q", got)
	}
}

func TestLoadFromLookupEmptyOptionalLists(t *testing.T) {
	env := map[string]string{
		EnvPrivateDomain:         "corp.example",
		EnvTrustDomain:           "wepwawet.corp.example",
		EnvTLSServerName:         "wepwawet.corp.example",
		EnvRegistryHost:          "registry.corp.example",
		EnvMeshPrefixes:          "10.200.0.0/16",
		EnvReservedHosts:         "",
		EnvExtraPrivateWildcards: "",
		EnvHeadscaleURL:          "",
	}
	cfg, err := LoadFromLookup(func(k string) (string, bool) {
		v, ok := env[k]
		return v, ok
	})
	if err != nil {
		t.Fatalf("LoadFromLookup empty optionals: %v", err)
	}
	if len(cfg.ReservedHosts) != 0 {
		t.Fatalf("expected empty ReservedHosts, got %v", cfg.ReservedHosts)
	}
	if len(cfg.ExtraPrivateWildcards) != 0 {
		t.Fatalf("expected empty ExtraPrivateWildcards, got %v", cfg.ExtraPrivateWildcards)
	}
	if cfg.HeadscaleURL != "" {
		t.Fatalf("expected empty HeadscaleURL, got %q", cfg.HeadscaleURL)
	}
}

func TestLoadFromLookupValidationErrors(t *testing.T) {
	base := map[string]string{
		EnvPrivateDomain: "corp.example",
		EnvTrustDomain:   "wepwawet.corp.example",
		EnvTLSServerName: "wepwawet.corp.example",
		EnvRegistryHost:  "registry.corp.example",
		EnvMeshPrefixes:  "10.200.0.0/16",
	}
	cases := []struct {
		name string
		key  string
		val  string
	}{
		{"invalid domain", EnvPrivateDomain, "not a domain"},
		{"single label domain", EnvPrivateDomain, "localhost"},
		{"invalid trust domain", EnvTrustDomain, "spiffe://bad/slash"},
		{"invalid registry host", EnvRegistryHost, "https://git.example.com"},
		{"invalid reserved host", EnvReservedHosts, "bad host=apex"},
		{"invalid mesh cidr", EnvMeshPrefixes, "not-a-cidr"},
		{"invalid headscale url", EnvHeadscaleURL, "ftp://mesh.example.com"},
		{"shell metachar in headscale url", EnvHeadscaleURL, "https://mesh.example.com;rm"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := LoadFromLookup(func(k string) (string, bool) {
				if k == tc.key {
					return tc.val, true
				}
				v, ok := base[k]
				return v, ok
			})
			if err == nil {
				t.Fatalf("expected error for %s=%q", tc.key, tc.val)
			}
		})
	}
}

func TestGitHubUsesItsOwnRegistry(t *testing.T) {
	config := Config{PrivateDomain: "example.test", TrustDomain: "example.test", TLSServerName: "deploy.example.test",
		Forge: "github", RegistryHost: "ghcr.io", MeshPrefixes: []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")}}
	if _, err := normalizeAndValidate(config); err != nil {
		t.Fatal(err)
	}
	config.RegistryHost = "registry.example.test"
	if _, err := normalizeAndValidate(config); err == nil {
		t.Fatal("GitHub was accepted with another registry")
	}
}
