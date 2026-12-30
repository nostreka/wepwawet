// Package instance holds the deployment instance's identity configuration:
// its private DNS domain, SPIFFE trust domain, machine API TLS server name,
// container registry host, reserved hosts, optional extra private wildcard
// zones, private mesh CIDR prefixes, and optional Headscale control URL.
//
// Every package that validates hosts, builds SPIFFE URIs, checks mesh binds,
// or references the container registry reads from Current().
package instance

import (
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"net/url"
	"os"
	"regexp"
	"slices"
	"strings"
	"sync/atomic"
)

const (
	EnvPrivateDomain               = "WEPWAWET_PRIVATE_DOMAIN"
	EnvTrustDomain                 = "WEPWAWET_TRUST_DOMAIN"
	EnvTLSServerName               = "WEPWAWET_TLS_SERVER_NAME"
	EnvForge                       = "WEPWAWET_FORGE"
	EnvRegistryHost                = "WEPWAWET_REGISTRY_HOST"
	EnvReservedHosts               = "WEPWAWET_RESERVED_HOSTS"
	EnvExtraPrivateWildcards       = "WEPWAWET_EXTRA_PRIVATE_WILDCARDS"
	EnvMeshPrefixes                = "WEPWAWET_MESH_PREFIXES"
	EnvHeadscaleURL                = "WEPWAWET_HEADSCALE_URL"
	EnvServiceGrantGhostunnelImage = "WEPWAWET_SERVICE_GRANT_GHOSTUNNEL_IMAGE"
	EnvServiceGrantEnvoyImage      = "WEPWAWET_SERVICE_GRANT_ENVOY_IMAGE"
)

// Config is an immutable snapshot of the instance identity configuration.
type Config struct {
	PrivateDomain               string
	TrustDomain                 string
	TLSServerName               string
	Forge                       string // "onedev" or "github"
	RegistryHost                string
	ReservedHosts               map[string]string
	ExtraPrivateWildcards       map[string]string
	MeshPrefixes                []netip.Prefix
	HeadscaleURL                string
	ServiceGrantGhostunnelImage string
	ServiceGrantEnvoyImage      string
}

var active atomic.Pointer[Config]

// Current returns the active instance configuration, or a zero Config if none
// has been configured yet.
func Current() Config {
	if p := active.Load(); p != nil {
		return *p
	}
	return Config{}
}

// ForgeURL is the default web address of the forge.
func (c Config) ForgeURL() string {
	if c.Forge == "github" {
		return "https://github.com"
	}
	return "https://" + c.RegistryHost
}

// Configure validates cfg and installs it as the active instance configuration.
func Configure(cfg Config) error {
	normalized, err := normalizeAndValidate(cfg)
	if err != nil {
		return err
	}
	active.Store(&normalized)
	return nil
}

// Override replaces the active configuration for the duration of a test and
// returns a function that restores the previous configuration.
func Override(cfg Config) (func(), error) {
	normalized, err := normalizeAndValidate(cfg)
	if err != nil {
		return nil, err
	}
	prev := active.Swap(&normalized)
	return func() {
		active.Store(prev)
	}, nil
}

var (
	domainRE       = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$`)
	registryHostRE = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+(:[0-9]{1,5})?$`)
	trustDomainRE  = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,254}$`)
)

// ConfigureFromEnv loads instance configuration from environment variables and
// installs it as the active configuration. Missing required variables return an
// explicit startup error.
func ConfigureFromEnv() error {
	cfg, err := LoadFromEnv()
	if err != nil {
		return err
	}
	return Configure(cfg)
}

// ConfigureFromEnvIfPresent loads and validates instance configuration when any
// instance environment variable is set, and is a no-op when none are set.
// Standalone offline commands use this so they do not require control-plane
// environment variables unless explicitly supplied.
func ConfigureFromEnvIfPresent() error {
	for _, key := range []string{
		EnvPrivateDomain,
		EnvTrustDomain,
		EnvTLSServerName,
		EnvForge,
		EnvRegistryHost,
		EnvReservedHosts,
		EnvExtraPrivateWildcards,
		EnvMeshPrefixes,
		EnvHeadscaleURL,
		EnvServiceGrantGhostunnelImage,
		EnvServiceGrantEnvoyImage,
	} {
		if raw, ok := os.LookupEnv(key); ok && strings.TrimSpace(raw) != "" {
			return ConfigureFromEnv()
		}
	}
	return nil
}

// LoadFromEnv reads required instance configuration from the process environment.
func LoadFromEnv() (Config, error) {
	return LoadFromLookup(os.LookupEnv)
}

// LoadFromLookup reads instance configuration using lookup (same signature as os.LookupEnv).
// Required variables (WEPWAWET_PRIVATE_DOMAIN, WEPWAWET_TRUST_DOMAIN,
// WEPWAWET_TLS_SERVER_NAME, WEPWAWET_REGISTRY_HOST, WEPWAWET_MESH_PREFIXES)
// must all be explicitly set; missing values return a clear startup error.
func LoadFromLookup(lookup func(string) (string, bool)) (Config, error) {
	var cfg Config
	var missing []string

	require := func(key string) string {
		raw, ok := lookup(key)
		if !ok || strings.TrimSpace(raw) == "" {
			missing = append(missing, key)
			return ""
		}
		return strings.TrimSpace(raw)
	}

	cfg.PrivateDomain = require(EnvPrivateDomain)
	cfg.TrustDomain = require(EnvTrustDomain)
	cfg.TLSServerName = require(EnvTLSServerName)
	cfg.RegistryHost = require(EnvRegistryHost)
	meshRaw := require(EnvMeshPrefixes)
	if raw, ok := lookup(EnvForge); ok {
		cfg.Forge = strings.TrimSpace(raw)
	}

	if len(missing) > 0 {
		return Config{}, fmt.Errorf("missing required instance configuration: %s", strings.Join(missing, ", "))
	}

	parsedMesh, err := ParseMeshPrefixes(meshRaw)
	if err != nil {
		return Config{}, fmt.Errorf("%s: %w", EnvMeshPrefixes, err)
	}
	cfg.MeshPrefixes = parsedMesh

	if raw, ok := lookup(EnvReservedHosts); ok {
		parsed, err := ParseReservedHosts(raw)
		if err != nil {
			return Config{}, fmt.Errorf("%s: %w", EnvReservedHosts, err)
		}
		cfg.ReservedHosts = parsed
	}
	if raw, ok := lookup(EnvExtraPrivateWildcards); ok {
		parsed, err := ParseExtraPrivateWildcards(raw)
		if err != nil {
			return Config{}, fmt.Errorf("%s: %w", EnvExtraPrivateWildcards, err)
		}
		cfg.ExtraPrivateWildcards = parsed
	}
	if raw, ok := lookup(EnvHeadscaleURL); ok {
		cfg.HeadscaleURL = strings.TrimSpace(raw)
	}
	if raw, ok := lookup(EnvServiceGrantGhostunnelImage); ok && strings.TrimSpace(raw) != "" {
		cfg.ServiceGrantGhostunnelImage = strings.TrimSpace(raw)
	}
	if raw, ok := lookup(EnvServiceGrantEnvoyImage); ok && strings.TrimSpace(raw) != "" {
		cfg.ServiceGrantEnvoyImage = strings.TrimSpace(raw)
	}

	return normalizeAndValidate(cfg)
}

func normalizeAndValidate(cfg Config) (Config, error) {
	out := Config{
		PrivateDomain:               strings.ToLower(strings.TrimSpace(cfg.PrivateDomain)),
		TrustDomain:                 strings.ToLower(strings.TrimSpace(cfg.TrustDomain)),
		TLSServerName:               strings.ToLower(strings.TrimSpace(cfg.TLSServerName)),
		Forge:                       cfg.Forge,
		RegistryHost:                strings.ToLower(strings.TrimSpace(cfg.RegistryHost)),
		HeadscaleURL:                strings.TrimRight(strings.TrimSpace(cfg.HeadscaleURL), "/"),
		ServiceGrantGhostunnelImage: strings.TrimSpace(cfg.ServiceGrantGhostunnelImage),
		ServiceGrantEnvoyImage:      strings.TrimSpace(cfg.ServiceGrantEnvoyImage),
	}
	if !domainRE.MatchString(out.PrivateDomain) {
		return Config{}, fmt.Errorf("invalid private domain %q", cfg.PrivateDomain)
	}
	if !trustDomainRE.MatchString(out.TrustDomain) {
		return Config{}, fmt.Errorf("invalid SPIFFE trust domain %q", cfg.TrustDomain)
	}
	if !domainRE.MatchString(out.TLSServerName) {
		return Config{}, fmt.Errorf("invalid TLS server name %q", cfg.TLSServerName)
	}
	if out.Forge == "" {
		out.Forge = "onedev"
	}
	if out.Forge != "onedev" && out.Forge != "github" {
		return Config{}, fmt.Errorf("%s must be onedev or github, not %q", EnvForge, cfg.Forge)
	}
	if out.Forge == "github" && out.RegistryHost != "ghcr.io" {
		return Config{}, fmt.Errorf("%s must be ghcr.io when %s is github, not %q", EnvRegistryHost, EnvForge, cfg.RegistryHost)
	}
	if !registryHostRE.MatchString(out.RegistryHost) {
		return Config{}, fmt.Errorf("invalid registry host %q", cfg.RegistryHost)
	}
	if len(cfg.MeshPrefixes) == 0 {
		return Config{}, errors.New("at least one mesh prefix is required")
	}
	out.MeshPrefixes = make([]netip.Prefix, len(cfg.MeshPrefixes))
	for i, p := range cfg.MeshPrefixes {
		if !p.IsValid() {
			return Config{}, fmt.Errorf("invalid mesh prefix %q", p.String())
		}
		out.MeshPrefixes[i] = p.Masked()
	}
	if out.HeadscaleURL != "" {
		u, err := url.Parse(out.HeadscaleURL)
		if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" ||
			strings.ContainsAny(out.HeadscaleURL, " \t\r\n'\"\\;$`&|<>") {
			return Config{}, fmt.Errorf("invalid Headscale URL %q", cfg.HeadscaleURL)
		}
	}
	out.ReservedHosts = make(map[string]string, len(cfg.ReservedHosts))
	for host, reason := range cfg.ReservedHosts {
		h := strings.ToLower(strings.TrimSpace(host))
		if !domainRE.MatchString(h) {
			return Config{}, fmt.Errorf("invalid reserved host %q", host)
		}
		r := strings.TrimSpace(reason)
		if r == "" {
			r = "reserved"
		}
		out.ReservedHosts[h] = r
	}
	out.ExtraPrivateWildcards = make(map[string]string, len(cfg.ExtraPrivateWildcards))
	for zone, owner := range cfg.ExtraPrivateWildcards {
		z := strings.TrimPrefix(strings.ToLower(strings.TrimSpace(zone)), "*.")
		if !domainRE.MatchString(z) {
			return Config{}, fmt.Errorf("invalid extra private wildcard zone %q", zone)
		}
		out.ExtraPrivateWildcards[z] = strings.TrimSpace(owner)
	}
	return out, nil
}

// ParseReservedHosts parses a comma-separated list of `host` or `host=reason` entries.
func ParseReservedHosts(raw string) (map[string]string, error) {
	result := map[string]string{}
	if strings.TrimSpace(raw) == "" {
		return result, nil
	}
	for _, item := range strings.Split(raw, ",") {
		entry := strings.TrimSpace(item)
		if entry == "" {
			continue
		}
		host, reason, hasReason := strings.Cut(entry, "=")
		host = strings.ToLower(strings.TrimSpace(host))
		if !domainRE.MatchString(host) {
			return nil, fmt.Errorf("invalid host %q", host)
		}
		if hasReason {
			reason = strings.TrimSpace(reason)
		}
		if reason == "" {
			reason = "reserved"
		}
		result[host] = reason
	}
	return result, nil
}

// FormatReservedHosts renders ReservedHosts into the canonical env var syntax.
func (c Config) FormatReservedHosts() string {
	if len(c.ReservedHosts) == 0 {
		return ""
	}
	keys := slices.Sorted(maps.Keys(c.ReservedHosts))
	parts := make([]string, 0, len(keys))
	for _, k := range keys {
		parts = append(parts, k+"="+c.ReservedHosts[k])
	}
	return strings.Join(parts, ",")
}

// ParseExtraPrivateWildcards parses comma-separated `zone=deployment` or `zone` entries.
func ParseExtraPrivateWildcards(raw string) (map[string]string, error) {
	result := map[string]string{}
	if strings.TrimSpace(raw) == "" {
		return result, nil
	}
	for _, item := range strings.Split(raw, ",") {
		entry := strings.TrimSpace(item)
		if entry == "" {
			continue
		}
		zone, owner, _ := strings.Cut(entry, "=")
		zone = strings.TrimPrefix(strings.ToLower(strings.TrimSpace(zone)), "*.")
		if !domainRE.MatchString(zone) {
			return nil, fmt.Errorf("invalid wildcard zone %q", zone)
		}
		result[zone] = strings.TrimSpace(owner)
	}
	return result, nil
}

// FormatExtraPrivateWildcards renders ExtraPrivateWildcards into env var syntax.
func (c Config) FormatExtraPrivateWildcards() string {
	if len(c.ExtraPrivateWildcards) == 0 {
		return ""
	}
	keys := slices.Sorted(maps.Keys(c.ExtraPrivateWildcards))
	parts := make([]string, 0, len(keys))
	for _, k := range keys {
		if owner := c.ExtraPrivateWildcards[k]; owner != "" {
			parts = append(parts, k+"="+owner)
		} else {
			parts = append(parts, k)
		}
	}
	return strings.Join(parts, ",")
}

// ParseMeshPrefixes parses comma-separated CIDR prefixes.
func ParseMeshPrefixes(raw string) ([]netip.Prefix, error) {
	var result []netip.Prefix
	for _, item := range strings.Split(raw, ",") {
		entry := strings.TrimSpace(item)
		if entry == "" {
			continue
		}
		prefix, err := netip.ParsePrefix(entry)
		if err != nil {
			return nil, fmt.Errorf("invalid CIDR %q: %w", entry, err)
		}
		result = append(result, prefix.Masked())
	}
	if len(result) == 0 {
		return nil, errors.New("at least one CIDR prefix is required")
	}
	return result, nil
}

// FormatMeshPrefixes renders MeshPrefixes into comma-separated CIDR syntax.
func (c Config) FormatMeshPrefixes() string {
	parts := make([]string, 0, len(c.MeshPrefixes))
	for _, p := range c.MeshPrefixes {
		parts = append(parts, p.String())
	}
	return strings.Join(parts, ",")
}

// ReservedHost reports whether host is reserved and why.
func (c Config) ReservedHost(host string) (string, bool) {
	reason, found := c.ReservedHosts[strings.ToLower(strings.TrimSpace(host))]
	return reason, found
}

// ExtraPrivateWildcardOwner reports whether host is an allowed extra private
// wildcard (`*.<zone>`) and returns the owning deployment name (empty if any
// deployment may claim it).
func (c Config) ExtraPrivateWildcardOwner(host string) (string, bool) {
	zone, ok := strings.CutPrefix(host, "*.")
	if !ok {
		return "", false
	}
	owner, found := c.ExtraPrivateWildcards[zone]
	return owner, found
}

// ContainsMeshIP reports whether addr belongs to any configured mesh prefix.
func (c Config) ContainsMeshIP(addr netip.Addr) bool {
	if !addr.IsValid() {
		return false
	}
	addr = addr.Unmap()
	for _, prefix := range c.MeshPrefixes {
		if prefix.Contains(addr) {
			return true
		}
	}
	return false
}

// ContainsMeshIPv4 reports whether addr is an IPv4 address in any configured mesh prefix.
func (c Config) ContainsMeshIPv4(addr netip.Addr) bool {
	if !addr.IsValid() {
		return false
	}
	addr = addr.Unmap()
	if !addr.Is4() {
		return false
	}
	return c.ContainsMeshIP(addr)
}

// TargetURIPrefix returns the SPIFFE URI prefix for target certificates.
func (c Config) TargetURIPrefix() string {
	return "spiffe://" + c.TrustDomain + "/target/"
}

// GrantURI returns the SPIFFE URI for a service grant certificate.
func (c Config) GrantURI(grantID, side string) string {
	return "spiffe://" + c.TrustDomain + "/grant/" + grantID + "/" + side
}
