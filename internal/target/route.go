package target

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/nostreka/wepwawet/internal/contract"
	"github.com/nostreka/wepwawet/internal/instance"
)

// Issuer signs a target-generated CSR and returns the certificate and chain.
// The private key never travels with the CSR.
type Issuer interface {
	Sign(host, csrPEM string) (certificate, chain, serial string, err error)
}

// MeshBindAddress is the single boundary every mesh-only listener binds
// through: a private route's HTTPS listener and the database issuer's
// management listener. It refuses an unparsable, unspecified, loopback,
// multicast or non-mesh address, so neither can be published on a wildcard or a
// publicly routable address by configuration mistake.
func MeshBindAddress(address string) error {
	addr, err := netip.ParseAddr(strings.TrimSpace(address))
	if err != nil {
		return fmt.Errorf("%q is not an IP address", address)
	}
	addr = addr.Unmap()
	switch {
	case addr.IsUnspecified():
		return fmt.Errorf("%q is the unspecified address, which binds every interface", address)
	case addr.IsLoopback():
		return fmt.Errorf("%q is a loopback address and is not reachable on the mesh", address)
	case addr.IsMulticast() || addr.IsLinkLocalUnicast():
		return fmt.Errorf("%q is not a unicast mesh address", address)
	}
	if instance.Current().ContainsMeshIP(addr) {
		return nil
	}
	return fmt.Errorf("%q is outside the mesh address range and would be publicly bound", address)
}

// Publisher installs one HTTPS route on the target Caddy instance. BindIP is
// the Tailnet address private routes listen on; PublicBind is the local address
// set for public listeners, possibly behind forwarding from public DNS ingress.
type Publisher struct {
	Issuer Issuer
	Reload func() error
	// ReloadPublicTLS is the same graceful forced reload, with the recovery's
	// remaining deadline and target shutdown cancellation attached.
	ReloadPublicTLS func(context.Context) error
	AdminAddress    string
	BindIP          string
	PublicBind      []string
	CaddyDir        string
	Now             func() time.Time
	RenewWindow     time.Duration
}

type publishedRoute struct {
	Host     string
	Aliases  []string
	Exposure string
	BindIP   string
	Serial   string
}

// publishRoutes installs every route this unit publishes, each on its own
// loopback port. One route owns one site block, so a unit publishing several
// hosts installs several fragments.
func publishRoutes(pub Publisher, allocated []routeAllocation) ([]publishedRoute, error) {
	groups := groupAllocationsByHost(allocated)
	published := make([]publishedRoute, 0, len(groups))
	for _, group := range groups {
		route, err := publishHost(pub, group)
		if err != nil {
			return nil, err
		}
		published = append(published, route)
	}
	return published, nil
}

func groupAllocationsByHost(allocated []routeAllocation) [][]routeAllocation {
	index := map[string]int{}
	var groups [][]routeAllocation
	for _, allocation := range allocated {
		host := allocation.Route.Host
		if at, seen := index[host]; seen {
			groups[at] = append(groups[at], allocation)
			continue
		}
		index[host] = len(groups)
		groups = append(groups, []routeAllocation{allocation})
	}
	return groups
}

// withdrawDroppedRoutes withdraws every route this unit published that its new
// revision no longer names, and frees the loopback allocation behind it.
//
// Nothing on the target records the previous document — the bundle is the new
// desired state — so the withdrawal is reconciled from what is actually
// installed. The daemon is the only writer of the Caddy directory and the only
// allocator of loopback ports, which makes the two together a complete record:
// a fragment proxying to a port this unit holds is this unit's publication, and
// one that no longer answers a name of this revision is withdrawn.
//
// The allocation is released only once its fragment is gone, which is what
// makes handing the port to another endpoint safe: no site block survives
// pointing at a port someone else may take.
func withdrawDroppedRoutes(ports PortStore, pub Publisher, bundle Bundle) ([]string, error) {
	keys, err := ports.Keys(allocationPrefix(bundle.Deployment, bundle.Unit))
	if err != nil {
		return nil, err
	}
	if len(keys) == 0 {
		return nil, nil
	}
	routed := map[string]bool{}
	canonical := map[string]bool{}
	for _, route := range bundle.Routes {
		routed[allocationKey(bundle.Deployment, bundle.Unit, route.Service, route.Endpoint)] = true
		canonical[route.Host] = true
	}
	held := map[int]bool{}
	freed := map[int]bool{}
	var release []string
	for _, key := range keys {
		port, ok, err := ports.Get(key)
		if err != nil {
			return nil, err
		}
		if !ok {
			continue
		}
		held[port] = true
		if !routed[key] {
			freed[port] = true
			release = append(release, key)
		}
	}
	if pub.CaddyDir == "" || pub.Reload == nil {
		return nil, errors.New("route publisher is not configured")
	}
	installed, err := installedFragments(pub.CaddyDir)
	if err != nil {
		return nil, err
	}
	keep := map[string]bool{}
	for _, host := range bundle.RouteHosts() {
		keep[host] = true
	}
	var withdrawn, remove []string
	for _, fragment := range installed {
		if !fragmentHolds(fragment, held) {
			continue
		}
		for _, host := range fragment.Hosts {
			if !keep[host] {
				withdrawn = append(withdrawn, host)
			}
		}
		// A fragment whose port is being freed goes even when its hostname
		// survives the revision on another endpoint: an activation that fails
		// before publishRoutes reinstalls it would otherwise leave the name
		// pointing at a port the next unit is free to take. Its certificate
		// goes with it and is reissued on publication, the same path a
		// hostname bound for the first time takes.
		// A name retained only as an alias no longer owns a fragment.
		if !canonical[fragment.Host] || fragmentFreed(fragment, freed) {
			remove = append(remove, fragment.Host)
		}
	}
	for _, host := range remove {
		if err := unlinkRoute(pub.CaddyDir, host); err != nil {
			return nil, err
		}
	}
	// Caddy keeps serving a site block until a reload tells it not to, so an
	// absent fragment is no evidence the hostname stopped being answered: an
	// earlier round can have unlinked the file and then failed its reload.
	// Every round that releases a port therefore reloads first, whether or not
	// it found anything left to unlink, and a reload that fails leaves the
	// allocation held for the next one.
	// A pure canonical/alias swap can reload with the replacement in place.
	if len(remove) > 0 && len(withdrawn) > 0 || len(release) > 0 {
		if err := pub.Reload(); err != nil {
			return nil, fmt.Errorf("caddy reload: %w", err)
		}
	}
	if store, ok := ports.(routeWithdrawalStore); ok {
		if err := store.recordRouteWithdrawals(bundle.Deployment, bundle.Unit, withdrawn); err != nil {
			return nil, err
		}
	}
	for _, key := range release {
		if err := ports.Delete(key); err != nil {
			return nil, err
		}
	}
	sort.Strings(withdrawn)
	return slices.Compact(withdrawn), nil
}

// installedFragment is one site block already serving on this target: the file
// it lives in, named after the route's canonical host, every hostname it
// answers and the loopback port behind them.
type installedFragment struct {
	Host  string
	Hosts []string
	Ports []int
}

// installedFragments reads back what Caddy is currently serving. A fragment
// this daemon cannot read as its own is left alone rather than guessed at.
func installedFragments(dir string) ([]installedFragment, error) {
	matches, err := filepath.Glob(filepath.Join(dir, "*.caddy"))
	if err != nil {
		return nil, err
	}
	fragments := make([]installedFragment, 0, len(matches))
	for _, path := range matches {
		raw, err := os.ReadFile(path)
		if err != nil {
			return nil, err
		}
		hosts, ports, ok := parseFragment(string(raw))
		if !ok {
			continue
		}
		fragments = append(fragments, installedFragment{
			Host:  strings.TrimSuffix(filepath.Base(path), ".caddy"),
			Hosts: hosts, Ports: ports,
		})
	}
	return fragments, nil
}

// parseFragment reads the site addresses and loopback ports back out of one
// installed fragment. A path-scoped host writes several reverse_proxy lines.
func parseFragment(fragment string) (hosts []string, ports []int, ok bool) {
	addresses, body, found := strings.Cut(fragment, "{")
	if !found {
		return nil, nil, false
	}
	for _, address := range strings.Split(addresses, ",") {
		if address = strings.TrimSpace(address); address != "" {
			hosts = append(hosts, address)
		}
	}
	for _, line := range strings.Split(body, "\n") {
		port, found := parseReverseProxyPort(strings.TrimSpace(line))
		if !found {
			continue
		}
		ports = append(ports, port)
	}
	return hosts, ports, len(hosts) > 0 && len(ports) > 0
}

func fragmentHolds(fragment installedFragment, held map[int]bool) bool {
	for _, port := range fragment.Ports {
		if held[port] {
			return true
		}
	}
	return false
}

func fragmentFreed(fragment installedFragment, freed map[int]bool) bool {
	for _, port := range fragment.Ports {
		if freed[port] {
			return true
		}
	}
	return false
}

func publishHost(pub Publisher, group []routeAllocation) (publishedRoute, error) {
	if len(group) == 0 {
		return publishedRoute{}, errors.New("empty host group")
	}
	route, err := pathlessRoute(group)
	if err != nil {
		return publishedRoute{}, err
	}
	if route.Exposure == contract.ExposurePublic {
		if len(group) == 1 {
			return publishPublicRoute(pub, route, group[0].Port)
		}
		return publishPublicHost(pub, group)
	}
	if route.TLS == contract.TLSPublic {
		return publishPrivatePublicTLS(pub, group)
	}
	return publishPrivateHost(pub, group)
}

func pathlessRoute(group []routeAllocation) (Route, error) {
	var found *Route
	for i := range group {
		if group[i].Route.Path != "" {
			continue
		}
		if found != nil {
			return Route{}, fmt.Errorf("host %q has more than one pathless binding", group[i].Route.Host)
		}
		route := group[i].Route
		found = &route
	}
	if found == nil {
		host := group[0].Route.Host
		return Route{}, fmt.Errorf("host %q has path-scoped routes and needs one pathless binding", host)
	}
	return *found, nil
}

func publishPrivateHost(pub Publisher, group []routeAllocation) (publishedRoute, error) {
	route, err := pathlessRoute(group)
	if err != nil {
		return publishedRoute{}, err
	}
	if err := MeshBindAddress(pub.BindIP); err != nil {
		return publishedRoute{}, fmt.Errorf("private listener: %w", err)
	}
	now := time.Now()
	if pub.Now != nil {
		now = pub.Now()
	}
	window := pub.RenewWindow
	if window <= 0 {
		window = 7 * 24 * time.Hour
	}
	certPath := filepath.Join(pub.CaddyDir, route.Host+".crt")
	if serial, ok := currentRouteCert(certPath, route.Host, now, window); ok {
		if err := writeHostFragment(pub.CaddyDir, pub.BindIP, true, group); err != nil {
			return publishedRoute{}, err
		}
		if err := pub.Reload(); err != nil {
			return publishedRoute{}, fmt.Errorf("caddy reload: %w", err)
		}
		return publishedRoute{Host: route.Host, Aliases: route.Aliases, Exposure: contract.ExposurePrivate,
			BindIP: pub.BindIP, Serial: serial}, nil
	}
	keyPath := filepath.Join(pub.CaddyDir, route.Host+".key")
	csr, err := routeCSR(keyPath, route.Host)
	if err != nil {
		return publishedRoute{}, err
	}
	cert, chain, serial, err := pub.Issuer.Sign(route.Host, csr)
	if err != nil {
		return publishedRoute{}, err
	}
	if err := writeRouteCert(pub.CaddyDir, route.Host, cert, chain); err != nil {
		return publishedRoute{}, err
	}
	if err := writeHostFragment(pub.CaddyDir, pub.BindIP, true, group); err != nil {
		return publishedRoute{}, err
	}
	if err := pub.Reload(); err != nil {
		return publishedRoute{}, fmt.Errorf("caddy reload: %w", err)
	}
	return publishedRoute{Host: route.Host, Aliases: route.Aliases, Exposure: contract.ExposurePrivate,
		BindIP: pub.BindIP, Serial: serial}, nil
}

func publishPrivatePublicTLS(pub Publisher, group []routeAllocation) (publishedRoute, error) {
	route, err := pathlessRoute(group)
	if err != nil {
		return publishedRoute{}, err
	}
	if err := MeshBindAddress(pub.BindIP); err != nil {
		return publishedRoute{}, fmt.Errorf("private listener: %w", err)
	}
	// Host prep supplies the ACME DNS-01 issuer. The generated block names
	// neither a tls directive nor a credential; Caddy automatic HTTPS owns
	// the site. Drop any leftover private PKI pair so renewal does not keep
	// signing a certificate this site no longer uses.
	_ = os.Remove(filepath.Join(pub.CaddyDir, route.Host+".crt"))
	_ = os.Remove(filepath.Join(pub.CaddyDir, route.Host+".key"))
	if err := writeHostFragment(pub.CaddyDir, pub.BindIP, false, group); err != nil {
		return publishedRoute{}, err
	}
	if err := pub.Reload(); err != nil {
		return publishedRoute{}, fmt.Errorf("caddy reload: %w", err)
	}
	return publishedRoute{Host: route.Host, Aliases: route.Aliases, Exposure: contract.ExposurePrivate,
		BindIP: pub.BindIP}, nil
}

func publishPublicHost(pub Publisher, group []routeAllocation) (publishedRoute, error) {
	route, err := pathlessRoute(group)
	if err != nil {
		return publishedRoute{}, err
	}
	if len(pub.PublicBind) == 0 {
		return publishedRoute{}, fmt.Errorf("route %s needs a declared public ingress address", route.Host)
	}
	for _, address := range pub.PublicBind {
		if ip := net.ParseIP(address); ip == nil || ip.IsUnspecified() || ip.IsLoopback() {
			return publishedRoute{}, fmt.Errorf("public ingress address %q is not a bindable address", address)
		}
	}
	hosts := route.Hosts()
	fragment := fmt.Sprintf("%s {\n\tbind %s\n%s}\n",
		strings.Join(hosts, ", "), strings.Join(pub.PublicBind, " "), handleBlocks(group))
	if err := writeFragment(pub.CaddyDir, hosts[0], fragment); err != nil {
		return publishedRoute{}, err
	}
	if err := pub.Reload(); err != nil {
		return publishedRoute{}, fmt.Errorf("caddy reload: %w", err)
	}
	return publishedRoute{Host: route.Host, Aliases: route.Aliases,
		Exposure: contract.ExposurePublic}, nil
}

// publishPublicRoute serves the canonical host and its aliases from one site
// block on the target's public ingress addresses. Caddy obtains and renews the
// publicly trusted certificate itself, so no fragment names the private PKI
// pair, and reverse_proxy passes the original Host header upstream.
func publishPublicRoute(pub Publisher, route Route, port int) (publishedRoute, error) {
	if len(pub.PublicBind) == 0 {
		return publishedRoute{}, fmt.Errorf("route %s needs a declared public ingress address", route.Host)
	}
	for _, address := range pub.PublicBind {
		if ip := net.ParseIP(address); ip == nil || ip.IsUnspecified() || ip.IsLoopback() {
			return publishedRoute{}, fmt.Errorf("public ingress address %q is not a bindable address", address)
		}
	}
	hosts := route.Hosts()
	fragment := fmt.Sprintf("%s {\n\tbind %s\n%s}\n",
		strings.Join(hosts, ", "), strings.Join(pub.PublicBind, " "),
		handleBlocks([]routeAllocation{{Route: route, Port: port}}))
	if err := writeFragment(pub.CaddyDir, hosts[0], fragment); err != nil {
		return publishedRoute{}, err
	}
	if err := pub.Reload(); err != nil {
		return publishedRoute{}, fmt.Errorf("caddy reload: %w", err)
	}
	return publishedRoute{Host: route.Host, Aliases: route.Aliases,
		Exposure: contract.ExposurePublic}, nil
}

// RenewLocalRoutes re-signs persisted private leaves that have entered the
// 7-day window. It does not require a new activation.
func RenewLocalRoutes(pub Publisher) error {
	if pub.CaddyDir == "" || pub.Issuer == nil {
		return nil
	}
	matches, err := filepath.Glob(filepath.Join(pub.CaddyDir, "*.crt"))
	if err != nil {
		return err
	}
	now := time.Now()
	if pub.Now != nil {
		now = pub.Now()
	}
	window := pub.RenewWindow
	if window <= 0 {
		window = 7 * 24 * time.Hour
	}
	renewed := false
	for _, certPath := range matches {
		host := strings.TrimSuffix(filepath.Base(certPath), ".crt")
		if contract.ValidPrivateHost(host) != nil {
			continue
		}
		if _, ok := currentRouteCert(certPath, host, now, window); ok {
			continue
		}
		keyPath := filepath.Join(pub.CaddyDir, host+".key")
		csr, err := routeCSR(keyPath, host)
		if err != nil {
			return err
		}
		cert, chain, _, err := pub.Issuer.Sign(host, csr)
		if err != nil {
			return err
		}
		if err := writeRouteCert(pub.CaddyDir, host, cert, chain); err != nil {
			return err
		}
		renewed = true
	}
	if renewed && pub.Reload != nil {
		return pub.Reload()
	}
	return nil
}

func currentRouteCert(certPath, host string, now time.Time, window time.Duration) (string, bool) {
	raw, err := os.ReadFile(certPath)
	if err != nil {
		return "", false
	}
	block, _ := pem.Decode(raw)
	if block == nil {
		return "", false
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return "", false
	}
	if err := cert.VerifyHostname(host); err != nil {
		return "", false
	}
	if !now.Before(cert.NotAfter.Add(-window)) {
		return "", false
	}
	return fmt.Sprintf("%x", cert.SerialNumber), true
}

func routeCSR(keyPath, host string) (string, error) {
	if err := os.MkdirAll(filepath.Dir(keyPath), 0o750); err != nil {
		return "", err
	}
	key, err := loadOrCreateRouteKey(keyPath)
	if err != nil {
		return "", err
	}
	csrDER, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject:  pkix.Name{CommonName: host},
		DNSNames: []string{host},
	}, key)
	if err != nil {
		return "", err
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csrDER})), nil
}

func loadOrCreateRouteKey(path string) (*ecdsa.PrivateKey, error) {
	if raw, err := os.ReadFile(path); err == nil {
		block, _ := pem.Decode(raw)
		if block == nil || block.Type != "EC PRIVATE KEY" {
			return nil, fmt.Errorf("route key %s is not an EC private key", path)
		}
		return x509.ParseECPrivateKey(block.Bytes)
	} else if !os.IsNotExist(err) {
		return nil, err
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	der, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return nil, err
	}
	if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der}), 0o640); err != nil {
		return nil, err
	}
	return key, nil
}

func writeRouteCert(dir, host, cert, chain string) error {
	if err := os.MkdirAll(dir, 0o2750); err != nil {
		return err
	}
	bundle := strings.TrimSpace(cert) + "\n"
	if chain = strings.TrimSpace(chain); chain != "" {
		bundle += chain + "\n"
	}
	return os.WriteFile(filepath.Join(dir, host+".crt"), []byte(bundle), 0o644)
}

func writeHostFragment(dir, bindIP string, privatePKI bool, group []routeAllocation) error {
	route, err := pathlessRoute(group)
	if err != nil {
		return err
	}
	var tlsLine string
	if privatePKI {
		tlsLine = fmt.Sprintf("\ttls %s %s\n", filepath.Join(dir, route.Host+".crt"), filepath.Join(dir, route.Host+".key"))
	}
	fragment := fmt.Sprintf("%s {\n\tbind %s\n%s%s}\n",
		strings.Join(route.Hosts(), ", "), bindIP, tlsLine, handleBlocks(group))
	return writeFragment(dir, route.Host, fragment)
}

func handleBlocks(group []routeAllocation) string {
	sorted := append([]routeAllocation(nil), group...)
	sort.SliceStable(sorted, func(i, j int) bool {
		return len(sorted[i].Route.Path) > len(sorted[j].Route.Path)
	})
	var b strings.Builder
	for _, allocation := range sorted {
		proxy := reverseProxyLine(routeProtocol(allocation.Route), allocation.Port)
		if allocation.Route.Path == "" {
			if len(group) == 1 {
				b.WriteString("\t")
				b.WriteString(strings.ReplaceAll(proxy, "\n", "\n\t"))
				b.WriteString("\n")
				continue
			}
			fmt.Fprintf(&b, "\thandle {\n\t\t%s\n\t}\n", strings.ReplaceAll(proxy, "\n", "\n\t\t"))
			continue
		}
		fmt.Fprintf(&b, "\thandle %s* {\n\t\t%s\n\t}\n", allocation.Route.Path, strings.ReplaceAll(proxy, "\n", "\n\t\t"))
	}
	return b.String()
}

func routeProtocol(route Route) string {
	if route.Protocol != "" {
		return route.Protocol
	}
	return contract.ProtocolHTTP
}

// Publishing any route reloads the target's one Caddy, which by default closes
// every proxied WebSocket on the machine, including those of services that did
// not change. Streams end with their own upstream instead, or after this delay.
const streamCloseDelay = "24h"

func reverseProxyLine(protocol string, port int) string {
	upstream := fmt.Sprintf("127.0.0.1:%d", port)
	var headers strings.Builder
	for _, header := range []string{"X-Wepwawet-Caller", "X-Wepwawet-Grant", "X-Wepwawet-Capabilities"} {
		fmt.Fprintf(&headers, "\n\theader_up -%s", header)
	}
	if protocol == contract.ProtocolH2C {
		upstream = "h2c://" + upstream
		headers.WriteString("\n\theader_up -TE")
	}
	return fmt.Sprintf("reverse_proxy %s {%s\n\tstream_close_delay %s\n}", upstream, headers.String(), streamCloseDelay)
}

func parseReverseProxyPort(line string) (int, bool) {
	for _, prefix := range []string{"reverse_proxy h2c://127.0.0.1:", "reverse_proxy 127.0.0.1:"} {
		rest, found := strings.CutPrefix(line, prefix)
		if !found {
			continue
		}
		rest = strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(rest), "{"))
		port, err := strconv.Atoi(rest)
		if err != nil {
			return 0, false
		}
		return port, true
	}
	return 0, false
}

// writeFragment installs one route's site block. Every route owns its own file,
// so publishing one host never removes another's.
func writeFragment(dir, name, fragment string) error {
	if err := os.MkdirAll(dir, 0o2750); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(dir, name+".caddy"), []byte(fragment), 0o640); err != nil {
		return err
	}
	if err := os.Remove(filepath.Join(dir, "app.caddy")); err != nil && !os.IsNotExist(err) {
		return err
	}
	return nil
}
