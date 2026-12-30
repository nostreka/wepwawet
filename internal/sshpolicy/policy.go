// Package sshpolicy parses, validates, and renders the value-free fleet SSH
// policy published by the infrastructure repository.
package sshpolicy

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"

	"github.com/nostreka/wepwawet/internal/instance"
	"golang.org/x/crypto/ssh"
	"gopkg.in/yaml.v3"
)

// MinCatalogRevision is the lowest monotonic catalog revision this build accepts.
const MinCatalogRevision = 1

// MaxMaintenanceObserverBytes bounds the published observer so prepared hosts
// can receive it as one command argument.
const MaxMaintenanceObserverBytes = 64 << 10

const (
	SignerOffline        = "offline"
	SignerPinned         = "pinned"
	SignerWepwawetOnline = "wepwawet-online"
)

var (
	// ErrConflict reports content that cannot replace the active catalog under
	// the offered revision or source commit rules.
	ErrConflict = errors.New("SSH policy catalog content conflicts with the active catalog")
	// ErrDowngrade reports an apply of a lower catalog revision.
	ErrDowngrade = errors.New("SSH policy catalog revision is lower than the active revision")

	identifierRE = regexp.MustCompile(`^[a-z][a-z0-9]*(-[a-z0-9]+)*$`)
	userRE       = regexp.MustCompile(`^[a-z_][a-z0-9_-]*$`)
	hostnameRE   = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?$`)
	commitRE     = regexp.MustCompile(`^[0-9a-f]{40}$`)
)

// Document is one complete fleet SSH policy from the infrastructure repository.
type Document struct {
	Revision            int             `yaml:"revision" json:"revision"`
	Authority           string          `yaml:"authority,omitempty" json:"authority,omitempty"`
	LastVerified        string          `yaml:"last_verified,omitempty" json:"last_verified,omitempty"`
	ReviewAfter         string          `yaml:"review_after,omitempty" json:"review_after,omitempty"`
	VerificationCommand string          `yaml:"verification_command,omitempty" json:"verification_command,omitempty"`
	HostAuthorities     HostAuthorities `yaml:"host_authorities,omitempty" json:"host_authorities,omitempty"`
	// MaintenanceObserver is the infrastructure repository's vetted forced command of the
	// nostreka-maintenance-observer principal. Prepared hosts install exactly
	// these bytes, as Ansible does on the rest of the fleet.
	MaintenanceObserver *MaintenanceObserver `yaml:"maintenance_observer,omitempty" json:"maintenance_observer,omitempty"`
	Hosts               map[string]Host      `yaml:"hosts" json:"hosts"`
}

// MaintenanceObserver carries the observer file and its SHA-256 digest.
type MaintenanceObserver struct {
	SHA256        string `yaml:"sha256" json:"sha256"`
	ContentBase64 string `yaml:"content_base64" json:"content_base64"`
}

type HostAuthorities struct {
	Offline        string `yaml:"offline,omitempty" json:"offline,omitempty"`
	WepwawetOnline string `yaml:"wepwawet-online,omitempty" json:"wepwawet-online,omitempty"`
}

// Host is one canonical fleet SSH identity and its normal connection contract.
type Host struct {
	Authentication string   `yaml:"authentication,omitempty" json:"authentication,omitempty"`
	CanonicalName  string   `yaml:"canonical_name" json:"canonical_name"`
	Signer         string   `yaml:"signer" json:"signer"`
	TailnetIPv4    string   `yaml:"tailnet_ipv4,omitempty" json:"tailnet_ipv4,omitempty"`
	User           string   `yaml:"user" json:"user"`
	Port           int      `yaml:"port" json:"port"`
	Aliases        []string `yaml:"aliases,omitempty" json:"aliases,omitempty"`
	// The JSON tag preserves the persisted catalog representation while the
	// authored YAML uses the route-neutral name.
	Routes      map[string]Route `yaml:"routes,omitempty" json:"public_routes,omitempty"`
	ComputerUse *ComputerUse     `yaml:"computer_use,omitempty" json:"computer_use,omitempty"`
	Personal    []Personal       `yaml:"personal,omitempty" json:"personal,omitempty"`
}

// Personal is one person's own account on a host. Source approves the account
// to connect to others, From lists the hosts whose approved source may
// connect here. Either side can exist without the other.
type Personal struct {
	Owner string `yaml:"owner" json:"owner"`
	User  string `yaml:"user" json:"user"`
	// Alias is the name the owner's other devices use. It defaults to the host id.
	Alias  string          `yaml:"alias,omitempty" json:"alias,omitempty"`
	Source *PersonalSource `yaml:"source,omitempty" json:"source,omitempty"`
	From   []string        `yaml:"from,omitempty" json:"from,omitempty"`
}

// PersonalSource is the enrolled executor holding the device-local key. Its
// target id can differ from the host id.
type PersonalSource struct {
	Target   string `yaml:"target" json:"target"`
	Executor string `yaml:"executor" json:"executor"`
}

type ComputerUse struct {
	Owner string `yaml:"owner" json:"owner"`
	User  string `yaml:"user" json:"user"`
}

// Route is one separately addressable network path. Its SSH host
// identity remains Host.CanonicalName.
type Route struct {
	Hostname string `yaml:"hostname" json:"hostname"`
	Port     int    `yaml:"port" json:"port"`
}

// Parse decodes and validates a catalog document. Unknown fields are rejected.
// YAML errors are mapped to value-free messages rather than echoing content.
func Parse(raw []byte) (Document, error) {
	decoder := yaml.NewDecoder(bytes.NewReader(raw))
	decoder.KnownFields(true)
	var doc Document
	if err := decoder.Decode(&doc); err != nil {
		return Document{}, sanitizeYAMLError(err)
	}
	var extra yaml.Node
	if err := decoder.Decode(&extra); err == nil {
		return Document{}, errors.New("SSH policy catalog is invalid YAML")
	}
	if err := doc.Validate(); err != nil {
		return Document{}, err
	}
	return doc, nil
}

func sanitizeYAMLError(err error) error {
	msg := err.Error()
	line := 0
	if _, after, ok := strings.Cut(msg, "yaml: line "); ok {
		num := ""
		for _, r := range after {
			if r < '0' || r > '9' {
				break
			}
			num += string(r)
		}
		if n, conv := strconv.Atoi(num); conv == nil {
			line = n
		}
	}
	if line > 0 {
		return fmt.Errorf("SSH policy catalog is invalid YAML (line %d)", line)
	}
	return errors.New("SSH policy catalog is invalid YAML")
}

// Validate checks canonical identity, routes, and the value-free client fields.
func (d Document) Validate() error {
	if d.Revision < MinCatalogRevision {
		return fmt.Errorf("SSH policy catalog.revision must be >= %d", MinCatalogRevision)
	}
	if len(d.Hosts) == 0 {
		return errors.New("SSH policy catalog needs at least one host")
	}
	canonicalOwners := make(map[string]string, len(d.Hosts))
	aliasOwners := make(map[string]string, len(d.Hosts))
	for id := range d.Hosts {
		aliasOwners[id] = id
	}
	for id, host := range d.Hosts {
		if !identifierRE.MatchString(id) {
			return errors.New("SSH policy host id is not valid")
		}
		if err := host.validate(id); err != nil {
			return err
		}
		if owner, exists := canonicalOwners[host.CanonicalName]; exists {
			return fmt.Errorf("hosts %s and %s have the same canonical_name", owner, id)
		}
		canonicalOwners[host.CanonicalName] = id
		for _, alias := range host.Aliases {
			if owner, exists := aliasOwners[alias]; exists {
				return fmt.Errorf("hosts %s and %s have the same SSH alias", owner, id)
			}
			aliasOwners[alias] = id
		}
	}
	for name, publicKey := range map[string]string{
		SignerOffline: d.HostAuthorities.Offline, SignerWepwawetOnline: d.HostAuthorities.WepwawetOnline,
	} {
		if publicKey == "" {
			continue
		}
		key, _, _, _, err := ssh.ParseAuthorizedKey([]byte(publicKey))
		if err != nil {
			return fmt.Errorf("host_authorities.%s is not a valid SSH public key", name)
		}
		if _, certificate := key.(*ssh.Certificate); certificate {
			return fmt.Errorf("host_authorities.%s must be a CA public key, not a certificate", name)
		}
	}
	if d.MaintenanceObserver != nil {
		content, err := base64.StdEncoding.Strict().DecodeString(d.MaintenanceObserver.ContentBase64)
		if err != nil || len(content) == 0 || len(content) > MaxMaintenanceObserverBytes {
			return fmt.Errorf("maintenance_observer.content_base64 must be base64 of 1 to %d bytes", MaxMaintenanceObserverBytes)
		}
		sum := sha256.Sum256(content)
		if d.MaintenanceObserver.SHA256 != hex.EncodeToString(sum[:]) {
			return errors.New("maintenance_observer.sha256 does not match its content")
		}
	}
	for id, host := range d.Hosts {
		if host.ComputerUse == nil {
			continue
		}
		if host.Signer == SignerOffline && d.HostAuthorities.Offline == "" {
			return fmt.Errorf("host %s.computer_use requires the offline Host CA", id)
		}
		if host.Signer == SignerWepwawetOnline && d.HostAuthorities.WepwawetOnline == "" {
			return fmt.Errorf("host %s.computer_use requires the Wepwawet online Host CA", id)
		}
	}
	return d.validatePersonal()
}

func (d Document) validatePersonal() error {
	sources := map[PersonalSource]string{}
	aliases := map[string]string{}
	for _, id := range d.Names() {
		host := d.Hosts[id]
		owners, users := map[string]bool{}, map[string]bool{}
		for _, account := range host.Personal {
			where := fmt.Sprintf("host %s.personal", id)
			if !identifierRE.MatchString(account.Owner) {
				return fmt.Errorf("%s.owner is not valid", where)
			}
			if !userRE.MatchString(account.User) {
				return fmt.Errorf("%s.user is not valid", where)
			}
			if owners[account.Owner] || users[account.User] {
				return fmt.Errorf("%s must give each owner one account and each account one owner", where)
			}
			owners[account.Owner], users[account.User] = true, true
			if account.Alias != "" && !identifierRE.MatchString(account.Alias) {
				return fmt.Errorf("%s.alias is not valid", where)
			}
			alias := account.Owner + "\x00" + account.alias(id)
			if other, exists := aliases[alias]; exists {
				return fmt.Errorf("hosts %s and %s have the same personal alias", other, id)
			}
			aliases[alias] = id
			if source := account.Source; source != nil {
				if !identifierRE.MatchString(source.Target) || !identifierRE.MatchString(source.Executor) {
					return fmt.Errorf("%s.source is not valid", where)
				}
				if other, exists := sources[*source]; exists {
					return fmt.Errorf("hosts %s and %s have the same personal source", other, id)
				}
				sources[*source] = id
			}
			seen := map[string]bool{}
			for _, from := range account.From {
				if from == id || seen[from] {
					return fmt.Errorf("%s.from must name each other host once", where)
				}
				seen[from] = true
				if origin, ok := d.Hosts[from].personalAccount(account.Owner); !ok || origin.Source == nil {
					return fmt.Errorf("%s.from names %q, which has no source of the same owner", where, from)
				}
			}
			if len(account.From) == 0 {
				continue
			}
			if host.Authentication == "dedicated-key" || d.hostAuthority(host.Signer) == "" {
				return fmt.Errorf("%s.from requires certificate authentication and a published Host CA", where)
			}
		}
	}
	return nil
}

func (d Document) hostAuthority(signer string) string {
	switch signer {
	case SignerOffline:
		return d.HostAuthorities.Offline
	case SignerWepwawetOnline:
		return d.HostAuthorities.WepwawetOnline
	}
	return ""
}

func (h Host) personalAccount(owner string) (Personal, bool) {
	for _, account := range h.Personal {
		if account.Owner == owner {
			return account, true
		}
	}
	return Personal{}, false
}

func (p Personal) alias(hostID string) string {
	if p.Alias != "" {
		return p.Alias
	}
	return hostID
}

func (h Host) validate(id string) error {
	if h.Authentication != "" && h.Authentication != "certificate" && h.Authentication != "dedicated-key" {
		return fmt.Errorf("host %s.authentication must be certificate or dedicated-key", id)
	}
	domain := instance.Current().PrivateDomain
	canonicalLabel, ok := strings.CutSuffix(h.CanonicalName, "."+domain)
	if !ok || !identifierRE.MatchString(canonicalLabel) {
		return fmt.Errorf("host %s.canonical_name must be a single label under %s", id, domain)
	}
	if h.Signer != SignerOffline && h.Signer != SignerPinned && h.Signer != SignerWepwawetOnline {
		return fmt.Errorf("host %s.signer must be offline, pinned, or wepwawet-online", id)
	}
	if h.TailnetIPv4 == "" {
		if h.Signer != SignerWepwawetOnline {
			return fmt.Errorf("host %s.tailnet_ipv4 is required for offline and pinned hosts", id)
		}
	} else {
		address, err := netip.ParseAddr(h.TailnetIPv4)
		if err != nil || !instance.Current().ContainsMeshIPv4(address) {
			return fmt.Errorf("host %s.tailnet_ipv4 must be a Tailnet IPv4 address", id)
		}
	}
	if !userRE.MatchString(h.User) {
		return fmt.Errorf("host %s.user is not valid", id)
	}
	if h.ComputerUse != nil {
		if !identifierRE.MatchString(h.ComputerUse.Owner) {
			return fmt.Errorf("host %s.computer_use.owner is not valid", id)
		}
		if !userRE.MatchString(h.ComputerUse.User) {
			return fmt.Errorf("host %s.computer_use.user is not valid", id)
		}
		if h.Authentication == "dedicated-key" {
			return fmt.Errorf("host %s.computer_use requires certificate authentication", id)
		}
	}
	if err := validatePort(h.Port); err != nil {
		return fmt.Errorf("host %s.port %w", id, err)
	}
	seenAliases := make(map[string]struct{}, len(h.Aliases))
	for _, alias := range h.Aliases {
		if !identifierRE.MatchString(alias) {
			return fmt.Errorf("host %s.aliases contains an invalid SSH alias", id)
		}
		if _, exists := seenAliases[alias]; exists {
			return fmt.Errorf("host %s.aliases contains a duplicate SSH alias", id)
		}
		seenAliases[alias] = struct{}{}
	}
	for routeName, route := range h.Routes {
		if !identifierRE.MatchString(routeName) {
			return fmt.Errorf("host %s route name is not valid", id)
		}
		if route.Hostname == "" || (!hostnameRE.MatchString(route.Hostname) && !validIP(route.Hostname)) {
			return fmt.Errorf("host %s.routes.%s.hostname is not valid", id, routeName)
		}
		if err := validatePort(route.Port); err != nil {
			return fmt.Errorf("host %s.routes.%s.port %w", id, routeName, err)
		}
	}
	return nil
}

func validIP(value string) bool {
	_, err := netip.ParseAddr(value)
	return err == nil
}

func validatePort(port int) error {
	if port < 1 || port > 65535 {
		return errors.New("must be between 1 and 65535")
	}
	return nil
}

// ValidSourceRevision reports whether revision is a full 40-hex git commit.
func ValidSourceRevision(revision string) error {
	if !commitRE.MatchString(revision) {
		return errors.New("source revision must be a full 40-character hexadecimal git commit")
	}
	return nil
}

// Digest is a deterministic hash of the executable policy content. Envelope
// metadata and the source git commit are excluded.
func (d Document) Digest() string {
	type canonical struct {
		Revision            int             `json:"revision"`
		HostAuthorities     HostAuthorities `json:"host_authorities"`
		MaintenanceObserver string          `json:"maintenance_observer,omitempty"`
		Hosts               map[string]Host `json:"hosts"`
	}
	observer := ""
	if d.MaintenanceObserver != nil {
		observer = d.MaintenanceObserver.SHA256
	}
	raw, err := json.Marshal(canonical{Revision: d.Revision, HostAuthorities: d.HostAuthorities,
		MaintenanceObserver: observer, Hosts: d.Hosts})
	if err != nil {
		return ""
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

// Names returns sorted host ids.
func (d Document) Names() []string {
	names := make([]string, 0, len(d.Hosts))
	for name := range d.Hosts {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}

// RenderClientConfig renders connection identity only. Credential paths and
// certificate lifecycle remain executor-local concerns.
func (d Document) RenderClientConfig() string {
	var out strings.Builder
	for _, id := range d.Names() {
		host := d.Hosts[id]
		aliases := append([]string{id}, host.Aliases...)
		sort.Strings(aliases)
		renderHost(&out, strings.Join(aliases, " "), host.CanonicalName, host.User, host.Port, host.CanonicalName)
		routeNames := make([]string, 0, len(host.Routes))
		for name := range host.Routes {
			routeNames = append(routeNames, name)
		}
		sort.Strings(routeNames)
		for _, routeName := range routeNames {
			route := host.Routes[routeName]
			routeAliases := make([]string, 0, len(aliases))
			for _, alias := range aliases {
				routeAliases = append(routeAliases, alias+"-"+routeName)
			}
			renderHost(&out, strings.Join(routeAliases, " "), route.Hostname, host.User, route.Port, host.CanonicalName)
		}
	}
	return out.String()
}

// RenderComputerUseClientConfig selects only the owner's explicitly declared
// GUI targets. Both short and canonical aliases are exact, not wildcards.
func (d Document) RenderComputerUseClientConfig(owner string) string {
	var out strings.Builder
	for _, id := range d.Names() {
		host := d.Hosts[id]
		if host.ComputerUse == nil || host.ComputerUse.Owner != owner {
			continue
		}
		renderHost(&out, id+" "+host.CanonicalName, host.CanonicalName,
			host.ComputerUse.User, host.Port, host.CanonicalName)
	}
	return out.String()
}

func (d Document) RenderComputerUseKnownHosts(owner string) string {
	var ids []string
	for _, id := range d.Names() {
		if use := d.Hosts[id].ComputerUse; use != nil && use.Owner == owner {
			ids = append(ids, id)
		}
	}
	return d.renderKnownHosts(ids)
}

// PersonalSourceApproved reports whether this person may connect from this OS
// account through this executor, and has somewhere to connect to.
func (d Document) PersonalSourceApproved(owner, user, target, executor string) bool {
	source, destinations := d.personalDestinations(owner, target, executor)
	return source.User == user && len(destinations) > 0
}

// personalDestinations selects the hosts that accept this exact source.
func (d Document) personalDestinations(owner, target, executor string) (Personal, []string) {
	wanted := PersonalSource{Target: target, Executor: executor}
	for _, sourceID := range d.Names() {
		source, ok := d.Hosts[sourceID].personalAccount(owner)
		if !ok || source.Source == nil || *source.Source != wanted {
			continue
		}
		var ids []string
		for _, id := range d.Names() {
			if account, ok := d.Hosts[id].personalAccount(owner); ok && slices.Contains(account.From, sourceID) {
				ids = append(ids, id)
			}
		}
		return source, ids
	}
	return Personal{}, nil
}

// RenderPersonalClientConfig renders only the destinations that accept this
// source, under the owner's own alias.
func (d Document) RenderPersonalClientConfig(owner, target, executor string) string {
	var out strings.Builder
	_, ids := d.personalDestinations(owner, target, executor)
	for _, id := range ids {
		host := d.Hosts[id]
		account, _ := host.personalAccount(owner)
		var block strings.Builder
		renderHost(&block, account.alias(id), host.CanonicalName, account.User, host.Port, host.CanonicalName)
		out.WriteString(strings.TrimSuffix(block.String(), "\n"))
		out.WriteString("  StrictHostKeyChecking yes\n  ForwardAgent no\n\n")
	}
	return out.String()
}

// RenderPersonalKnownHosts trusts the Host CA only for the same destinations.
func (d Document) RenderPersonalKnownHosts(owner, target, executor string) string {
	_, ids := d.personalDestinations(owner, target, executor)
	return d.renderKnownHosts(ids)
}

func (d Document) renderKnownHosts(ids []string) string {
	groups := map[string][]string{}
	for _, id := range ids {
		host := d.Hosts[id]
		groups[host.Signer] = append(groups[host.Signer], host.CanonicalName)
	}
	var out strings.Builder
	for _, authority := range []struct{ signer, publicKey string }{
		{SignerOffline, d.HostAuthorities.Offline},
		{SignerWepwawetOnline, d.HostAuthorities.WepwawetOnline},
	} {
		if len(groups[authority.signer]) == 0 {
			continue
		}
		key, _, _, _, err := ssh.ParseAuthorizedKey([]byte(authority.publicKey))
		if err != nil {
			continue // Document.Validate owns malformed authority reporting.
		}
		fmt.Fprintf(&out, "@cert-authority %s %s", strings.Join(groups[authority.signer], ","), ssh.MarshalAuthorizedKey(key))
	}
	return out.String()
}

func renderHost(out *strings.Builder, alias, hostname, user string, port int, hostKeyAlias string) {
	fmt.Fprintf(out, "Host %s\n", alias)
	fmt.Fprintf(out, "  HostName %s\n", hostname)
	fmt.Fprintf(out, "  User %s\n", user)
	fmt.Fprintf(out, "  Port %d\n", port)
	fmt.Fprintf(out, "  HostKeyAlias %s\n\n", hostKeyAlias)
}

// DeviceHosts selects only explicitly declared non-certificate credentials.
func (d Document) DeviceHosts() map[string]string {
	out := map[string]string{}
	for id, host := range d.Hosts {
		if host.Authentication == "dedicated-key" {
			out[id] = host.CanonicalName
		}
	}
	return out
}
