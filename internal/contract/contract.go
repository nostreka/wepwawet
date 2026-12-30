// Package contract loads and validates a deployment repository's deployment.yaml.
//
// The document is a self-contained Docker Compose document extended by
// x-wepwawet. This package implements the validation subset approved for the
// first delivery slice: everything that can be decided from the document itself,
// without targets, secret resources, routes or backups. Contract features that
// are not implemented yet are rejected rather than ignored, so a document can
// never become desired state on the strength of a rule nobody enforces.
package contract

import (
	"bytes"
	"context"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"maps"
	"net/url"
	"path"
	"reflect"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/compose-spec/compose-go/v2/loader"
	"github.com/compose-spec/compose-go/v2/types"
	"github.com/nostreka/wepwawet/internal/identity"
	"github.com/nostreka/wepwawet/internal/instance"
	"gopkg.in/yaml.v3"
)

// DocumentName is the only manifest a deployment repository owns.
const DocumentName = "deployment.yaml"

// RegistryHost returns the configured container registry host.
func RegistryHost() string {
	return instance.Current().RegistryHost
}

// PrivateDomain returns the configured private DNS domain.
func PrivateDomain() string {
	return instance.Current().PrivateDomain
}

// RegistryPullID is the platform-owned private-registry credential. Its
// logical identity is global/registry-pull; a deployment document must not
// import that identity. A deployment-owned secret may reuse the local id.
const RegistryPullID = "registry-pull"

const (
	// HostApplicationPortMin and HostApplicationPortMax are the declarative
	// loopback range reserved for user host applications. Compose routes use a
	// separate target-owned allocation pool.
	HostApplicationPortMin = 13000
	HostApplicationPortMax = 13999
)

// GlobalIdentity is the logical identity of a platform-owned secret.
func GlobalIdentity(secret string) string {
	return "global/" + secret
}

// Version is the x-wepwawet contract version this build implements.
const Version = 1

var (
	digestImagePath = regexp.MustCompile(`^[a-z0-9]+(?:-[a-z0-9]+)*/[a-z0-9]+(?:-[a-z0-9]+)*/[a-z0-9]+(?:-[a-z0-9]+)*@sha256:[a-f0-9]{64}$`)
	digestArtifact  = regexp.MustCompile(`^sha256:[a-f0-9]{64}$`)
	artifactName    = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,63}$`)
	artifactVersion = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`)
	ident           = regexp.MustCompile(`^[a-z][a-z0-9]*(-[a-z0-9]+)*$`)
	secretIdent     = regexp.MustCompile(`^[a-z][a-z0-9]*([_-][a-z0-9]+)*$`)
	envName         = regexp.MustCompile(`^[A-Z][A-Z0-9_]*$`)
	volumeName      = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.-]*$`)
	dnsSubdomain    = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*$`)
	publicHost      = regexp.MustCompile(`^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$`)
	routePath       = regexp.MustCompile(`^/(?:[A-Za-z0-9._~!$&'()+,;=:@/-]|%[0-9A-Fa-f]{2})+$`)
)

func isDigestImage(image string) bool {
	prefix := RegistryHost() + "/"
	rest, ok := strings.CutPrefix(image, prefix)
	if !ok {
		return false
	}
	return digestImagePath.MatchString(rest)
}

// ReservedHost reports why a hostname cannot be a deployment route.
func ReservedHost(host string) (string, bool) {
	return instance.Current().ReservedHost(host)
}

// ValidPrivateHost reports whether host is a deployable private subdomain under
// the configured private domain.
func ValidPrivateHost(host string) error {
	canonical := strings.ToLower(strings.TrimSpace(host))
	if host != canonical {
		return fmt.Errorf("host %q must be its canonical lower-case DNS identity", host)
	}
	domain := PrivateDomain()
	prefix, ok := strings.CutSuffix(host, "."+domain)
	if !ok || !dnsSubdomain.MatchString(prefix) {
		return fmt.Errorf("host %q must be a %s subdomain", host, domain)
	}
	if reason, reserved := ReservedHost(host); reserved {
		return fmt.Errorf("host %q is reserved (%s) and cannot be a deployment route", host, reason)
	}
	return nil
}

// ValidPrivateRouteHost accepts an exact private hostname or one deliberately
// narrow wildcard: exactly one leading `*` label above an otherwise valid
// private hostname, or a configured extra private wildcard zone.
func ValidPrivateRouteHost(host string) error {
	if _, ok := instance.Current().ExtraPrivateWildcardOwner(host); ok {
		return nil
	}
	if !strings.HasPrefix(host, "*.") {
		return ValidPrivateHost(host)
	}
	suffix := strings.TrimPrefix(host, "*.")
	if strings.Contains(suffix, "*") {
		return fmt.Errorf("host %q must contain exactly one leading wildcard label", host)
	}
	if err := ValidPrivateHost(suffix); err != nil {
		return fmt.Errorf("host %q must be a single-label wildcard above a deployable private hostname", host)
	}
	return nil
}

// IsWildcard reports whether a validated route host is a wildcard.
func IsWildcard(host string) bool { return strings.HasPrefix(host, "*.") }

// ValidPublicRouteHost accepts an exact public hostname or exactly one leading
// `*` label above a valid public hostname of at least three labels. It therefore
// accepts *.link.example.org, but rejects *.example.org, *.org and every
// embedded or multi-label wildcard.
func ValidPublicRouteHost(host string) error {
	if !strings.HasPrefix(host, "*.") {
		return ValidPublicHost(host)
	}
	suffix := strings.TrimPrefix(host, "*.")
	if strings.Contains(suffix, "*") {
		return fmt.Errorf("host %q must contain exactly one leading wildcard label", host)
	}
	if err := ValidPublicHost(suffix); err != nil {
		return fmt.Errorf("wildcard %q: %w", host, err)
	}
	if strings.Count(suffix, ".") < 2 {
		return fmt.Errorf("host %q must be a single-label wildcard above a public name of at least three labels", host)
	}
	return nil
}

// ValidPublicHost reports whether host is a deployable publicly resolvable name.
func ValidPublicHost(host string) error {
	if !publicHost.MatchString(host) {
		return fmt.Errorf("host %q must be a lower-case public DNS name", host)
	}
	if reason, reserved := ReservedHost(host); reserved {
		return fmt.Errorf("host %q is reserved (%s) and cannot be a deployment route", host, reason)
	}
	return nil
}

// ProjectName is the Compose project Wepwawet derives for a unit. Validation,
// bundling and the target daemon all render under this one name, so a document
// interpolating ${COMPOSE_PROJECT_NAME} cannot mean three different things.
// The `--` separator cannot appear in a validated identity, so distinct
// (deployment, unit) tuples cannot collide.
func ProjectName(deployment, unit string) string {
	return deployment + "--" + unit
}

const identMax = 30

// ValidIdent reports whether name is a safe deployment or unit identity:
// lowercase, hyphen-separated, no traversal or Compose-illegal characters.
func ValidIdent(name string) error {
	if name == "" || len(name) > identMax {
		return fmt.Errorf("identity %q must be 1-%d lowercase characters", name, identMax)
	}
	if strings.Contains(name, "..") || strings.ContainsAny(name, `/\`) {
		return fmt.Errorf("identity %q is not a valid path element", name)
	}
	if !ident.MatchString(name) {
		return fmt.Errorf("identity %q must be lowercase alphanumeric with single hyphens", name)
	}
	return nil
}

// Spec is the x-wepwawet extension. Decoding is strict: an unknown key is a
// rejected document, not a silently ignored one.
type Spec struct {
	Version          int                        `yaml:"version"`
	Deployment       string                     `yaml:"deployment"`
	Releases         map[string]Release         `yaml:"releases"`
	Secrets          map[string]Secret          `yaml:"secrets"`
	Services         map[string]Service         `yaml:"services"`
	Backups          map[string]Backup          `yaml:"backups"`
	Volumes          map[string]VolumeSpec      `yaml:"volumes"`
	Units            map[string]Unit            `yaml:"units"`
	Installations    map[string]Installation    `yaml:"installations"`
	Credentials      map[string]Credential      `yaml:"credentials"`
	HostApplications map[string]HostApplication `yaml:"host_applications"`
}

// Credential is one artifact-free credential delivered to an enrolled user
// executor. The owner is explicit because an OS account name is not an owner
// identity (for example a workstation executor running under a different local user).
type Credential struct {
	Binding  string              `yaml:"binding" json:"binding"`
	Owner    string              `yaml:"owner" json:"owner"`
	Target   string              `yaml:"target" json:"target"`
	Executor string              `yaml:"executor" json:"executor"`
	State    string              `yaml:"state,omitempty" json:"state"`
	Consumer *CredentialConsumer `yaml:"consumer,omitempty" json:"consumer,omitempty"`
}

type CredentialConsumer struct {
	Unit    string `yaml:"unit" json:"unit"`
	Service string `yaml:"service" json:"service"`
	Target  string `yaml:"target" json:"target"`
}

func (c Credential) Lifecycle() string {
	if c.State == "" {
		return InstallationActive
	}
	return c.State
}

// HostApplication is one deployment-owned long-running executable. Unlike a
// desktop installation, its exact generic artifact is pinned by the document
// and its process lifecycle belongs to the unit that references it.
type HostApplication struct {
	Artifact    HostArtifact        `yaml:"artifact"`
	Arguments   []string            `yaml:"arguments,omitempty"`
	Endpoints   map[string]Endpoint `yaml:"endpoints"`
	Healthcheck HostHealthcheck     `yaml:"healthcheck"`
}

// HostArtifact names one immutable raw executable in the generic registry.
type HostArtifact struct {
	Family  string `yaml:"family" json:"family"`
	Version string `yaml:"version" json:"version"`
	Variant string `yaml:"variant" json:"variant"`
	Digest  string `yaml:"digest" json:"digest"`
}

// HostHealthcheck is the native readiness predicate of a host application.
type HostHealthcheck struct {
	Endpoint  string `yaml:"endpoint" json:"endpoint"`
	Path      string `yaml:"path,omitempty" json:"path,omitempty"`
	Responses []int  `yaml:"responses,omitempty" json:"responses,omitempty"`
}

func (h HostHealthcheck) ProbePath() string {
	if h.Path == "" {
		return "/"
	}
	return h.Path
}

func (h HostHealthcheck) AcceptedResponses() []int {
	if len(h.Responses) == 0 {
		return []int{200, 204}
	}
	return append([]int(nil), h.Responses...)
}

// Installation is one typed host application, agent configuration, or ordinary
// user configuration.
// The deployment selects its kind and placement, never an artifact version,
// digest, platform variant or path; the adapter owns those mechanics.
type Installation struct {
	State             string   `yaml:"state,omitempty"`
	Application       string   `yaml:"application,omitempty"`
	Release           string   `yaml:"release,omitempty"`
	Configuration     string   `yaml:"configuration,omitempty"`
	UserConfiguration string   `yaml:"user_configuration,omitempty"`
	Capabilities      []string `yaml:"capabilities,omitempty"`
	Bindings          []string `yaml:"bindings,omitempty"`
	// Secrets binds local aliases to supplied or imported passwords. Only an
	// application or agent installation may bind them; the executor receives
	// exactly these aliases and nothing else.
	Secrets         map[string]string `yaml:"secrets,omitempty"`
	RestartOnUpdate bool              `yaml:"restart_on_update,omitempty"`
	Target          string            `yaml:"target"`
	Executor        string            `yaml:"executor"`
}

// Subject bindings understood by installations in this build. The name is the
// credential identity: bindings with different actors stay distinct even when
// one executor consumes both.
const (
	BindingOneDev         = "onedev"
	BindingSSHInfraAdmin  = "ssh-infra-admin"
	BindingSSHComputerUse = "ssh-computer-use"
	BindingSSHPersonal    = "ssh-personal"
)

// Installation lifecycle states. An omitted state is active, and withdrawal is
// the same two stages an owned secret uses: retire it in one revision, drop the
// declaration in a later one.
const (
	InstallationActive  = "active"
	InstallationRetired = "retired"
)

// Lifecycle returns the declared state, defaulting an omitted one to active.
func (i Installation) Lifecycle() string {
	if i.State == "" {
		return InstallationActive
	}
	return i.State
}

// Placed is one declared installation and its execution boundary.
type Placed struct {
	Name              string            `json:"name"`
	Application       string            `json:"application,omitempty"`
	Release           string            `json:"release,omitempty"`
	Configuration     string            `json:"configuration,omitempty"`
	UserConfiguration string            `json:"user_configuration,omitempty"`
	Capabilities      []string          `json:"capabilities,omitempty"`
	Bindings          []string          `json:"bindings,omitempty"`
	Secrets           map[string]string `json:"secrets,omitempty"`
	RestartOnUpdate   bool              `json:"restart_on_update,omitempty"`
	Target            string            `json:"target"`
	Executor          string            `json:"executor"`
	State             string            `json:"state"`
}

type PlacedCredential struct {
	Name     string              `json:"name"`
	Binding  string              `json:"binding"`
	Owner    string              `json:"owner"`
	Target   string              `json:"target"`
	Executor string              `json:"executor"`
	State    string              `json:"state"`
	Consumer *CredentialConsumer `json:"consumer,omitempty"`
}

// Release maps reported product packages to the Compose services whose image
// digest they promote. Without group the packages are independent and each
// artifact report reconciles its own service; with it the release is one
// indivisible set built from one source commit.
type Release struct {
	SourceRepository string `yaml:"source_repository"`
	Promotion        string `yaml:"promotion"`
	// Group asserts that every declared package is built from one source
	// commit, so an automatic promotion may only ever update the complete set.
	// It constrains promotion alone: the deployment document itself stays free
	// to carry a hand-authored subset of the group's digests.
	Group     bool                       `yaml:"group"`
	Artifacts map[string]ReleaseArtifact `yaml:"artifacts"`
}

// ReleaseArtifact follows one package in the source repository.
type ReleaseArtifact struct {
	ReleaseJob string `yaml:"release_job,omitempty"`
	Service    string `yaml:"service"`
	// Unit and Input are set together and narrow the promotion to one unit: it
	// then edits that unit's compose_env input holding the image, instead of
	// the service image shared by every unit.
	Unit  string `yaml:"unit,omitempty"`
	Input string `yaml:"input,omitempty"`
}

const (
	PromotionManual    = "manual"
	PromotionAutomatic = "automatic"
)

// ArtifactPromotion is the deployment edit requested by one product artifact.
type ArtifactPromotion struct {
	ReleaseJob string
	Release    string
	Service    string
	// Unit and Input are empty for a promotion that covers every unit.
	Unit   string
	Input  string
	Policy string
	// Members is the whole release group's package-to-service map when the
	// release asserts one source commit, and nil for an independent package
	// that promotes on its own.
	Members map[string]string
}

// Group returns the release name when the release asserts one source commit
// for its packages, and an empty name for an independently promoted package.
func (p ArtifactPromotion) Group() string {
	if p.Members == nil {
		return ""
	}
	return p.Release
}

// PromotionFor returns the release, service and policy following one product
// package.
func (s Spec) PromotionFor(sourceRepository, packageName string) (ArtifactPromotion, bool) {
	for _, name := range sortedKeys(s.Releases) {
		release := s.Releases[name]
		artifact, found := release.Artifacts[packageName]
		if !found || release.SourceRepository != sourceRepository {
			continue
		}
		promotion := ArtifactPromotion{Release: name, Service: artifact.Service, ReleaseJob: artifact.ReleaseJob,
			Unit: artifact.Unit, Input: artifact.Input, Policy: release.Promotion}
		if release.Group {
			promotion.Members = make(map[string]string, len(release.Artifacts))
			for member, declared := range release.Artifacts {
				promotion.Members[member] = declared.Service
			}
		}
		return promotion, true
	}
	return ArtifactPromotion{}, false
}

// StorageBulk is the one logical storage class this build implements. It is a
// target capability, not a host path: Ansible maps the class to a marked
// Wepwawet-owned root on each target, and no document or bundle ever names
// that root.
const StorageBulk = "bulk"

// VolumeSpec is one logical volume's placement declaration.
type VolumeSpec struct {
	Storage string `yaml:"storage"`
	// Owner is the optional numeric "UID:GID" the target sets on a bulk
	// volume's backing directory. Docker seeds a default named volume's
	// ownership from the image on first mount; a bind-backed one gets no such
	// seed, so a service that does not run as root states the identity it
	// writes as here. It is numeric because a name would resolve against the
	// target's own passwd database and mean a different identity per target.
	Owner string `yaml:"owner"`
}

// ValidVolumeOwner accepts the exact numeric "UID:GID" syntax and returns the
// parsed ids. Each field is a plain decimal uint32: no sign, no padding, no
// surrounding space and not the reserved 4294967295, which chown reads as
// "leave unchanged" rather than as an identity.
func ValidVolumeOwner(owner string) (int, int, error) {
	malformed := fmt.Errorf("owner %q must be numeric UID:GID", owner)
	uid, gid, found := strings.Cut(owner, ":")
	if !found {
		return 0, 0, malformed
	}
	parsed := [2]int{}
	for i, field := range [2]string{uid, gid} {
		if len(field) > 1 && field[0] == '0' {
			return 0, 0, malformed
		}
		value, err := strconv.ParseUint(field, 10, 32)
		if err != nil || value == 1<<32-1 {
			return 0, 0, malformed
		}
		parsed[i] = int(value)
	}
	return parsed[0], parsed[1], nil
}

// Service carries the deployment-wide contract of one Compose service.
type Service struct {
	Endpoints map[string]Endpoint `yaml:"endpoints"`
	Secrets   []Binding           `yaml:"secrets"`
}

// Scope values are the two explicit cardinalities of a concrete resource.
const (
	ScopeDeployment = "deployment"
	ScopeUnit       = "unit"
)

// Owned resource types this build accepts.
const (
	TypePassword            = "password"
	TypeServiceEndpoint     = "service_endpoint"
	TypeDatabaseCredentials = "database_credentials"
	TypeOIDCClient          = "oidc_client"
)

// Structured parts a service_endpoint, database_credentials or oidc_client
// binding may request.
const (
	PartHost         = "host"
	PartPort         = "port"
	PartDatabase     = "database"
	PartUsername     = "username"
	PartPassword     = "password"
	PartIssuer       = "issuer"
	PartClientID     = "client_id"
	PartAudience     = "audience"
	PartScopes       = "scopes"
	PartRoleClaim    = "role_claim"
	PartClientSecret = "client_secret"
)

// Installed issuer adapters. database is the shared PostgreSQL capability;
// oidc is the built-in ZITADEL adapter.
const (
	IssuerDatabase = "database"
	IssuerOIDC     = "oidc"
)

// Interactive OIDC application types. Web remains the default for declarations
// written before the discriminator existed; native must always be explicit.
const (
	OIDCApplicationWeb    = "web"
	OIDCApplicationNative = "native"
)

// TLSPublic is the only explicit TLS policy a route may declare: a private
// route that must present a publicly trusted certificate.
const TLSPublic = "public"

// RoleClaimProjectRoles is the ZITADEL access-token claim whose top-level
// keys are granted role keys. Consumer code treats the value under a key as
// opaque.
const RoleClaimProjectRoles = "urn:zitadel:iam:org:project:roles"

// ScopeOpenID is required on every normative OIDC request.
const ScopeOpenID = "openid"

// AudienceScopeFormat adds the project ID to the access-token audience.
const AudienceScopeFormat = "urn:zitadel:iam:org:project:id:%s:aud"

// Secret is one secret declaration: either an owned generated password, a
// target-local service endpoint, a target-local PostgreSQL issuer capability,
// or a local alias that imports another deployment's export. Fields the
// importer must not repeat stay empty on an import.
type Secret struct {
	State    string   `yaml:"state,omitempty"`
	Type     string   `yaml:"type,omitempty"`
	Scope    string   `yaml:"scope,omitempty"`
	Units    []string `yaml:"units,omitempty" json:"Units,omitempty"`
	Source   Source   `yaml:"source"`
	Rotation Rotation `yaml:"rotation,omitempty"`
	Lease    Lease    `yaml:"lease,omitempty"`
	Export   *Export  `yaml:"export,omitempty"`
	// Endpoint is service.endpoint for a service_endpoint or database issuer.
	// Empty on every other type; the importer never repeats it.
	Endpoint string `yaml:"endpoint,omitempty"`
	// Extensions is the consumer's optional list of required database
	// extensions, valid only on an import of a database issuer capability.
	// Each name comes from the compiled allowlist; the provider adapter
	// installs them, and a consumer never receives the privilege to do so.
	Extensions []string `yaml:"extensions,omitempty"`
	// ApplicationType, Confidential, Redirects, PostLogout and Roles are
	// declared on an import of an oidc_client capability. Web is the default and
	// uses service.endpoint:/path references resolved against the consumer unit
	// or exact absolute HTTPS URIs of a callback hosted elsewhere.
	// Native applications use exact absolute private custom-scheme URIs.
	// Redirects is a non-empty, unique list: one application may serve several
	// exact callbacks, such as locale-prefixed ones.
	ApplicationType string   `yaml:"application_type,omitempty"`
	Confidential    bool     `yaml:"confidential,omitempty"`
	Redirects       []string `yaml:"redirects,omitempty"`
	PostLogout      string   `yaml:"post_logout,omitempty"`
	Roles           []string `yaml:"roles,omitempty"`
	// Validates turns an import of an oidc_client capability into a
	// resource-server binding: it names the existing logical IAM client whose
	// access tokens this workload verifies, as
	// deployment/<deployment>/<unit>/<client-alias>. It excludes every interactive
	// client parameter, because such a binding creates no application.
	Validates string `yaml:"validates,omitempty"`
	// SystemUser and PublicKey belong on the oidc issuer export: the
	// configuration-defined SystemAPIUsers id (lowercase) and the public
	// material the runtime document mounts. The private key is platform
	// configuration and never appears here.
	SystemUser string `yaml:"system_user,omitempty"`
	PublicKey  string `yaml:"public_key,omitempty"`
	// LoginPolicy also belongs on the oidc issuer export: the instance login
	// policy settings the issuer's activation reconciles. A setting it does not
	// declare is left as the instance has it.
	LoginPolicy *LoginPolicy `yaml:"login_policy,omitempty"`
	present     map[string]bool
}

// LoginPolicy is the declared part of the issuer's instance login policy.
// DefaultRedirect is where a sign-in without an application lands, as a
// service.endpoint:/path reference resolved against the issuer unit's routes.
// PublicRegistration says whether a visitor may create an account or an
// organization without an invitation; omitted leaves both as they are.
type LoginPolicy struct {
	DefaultRedirect    string `yaml:"default_redirect" json:"default_redirect"`
	PublicRegistration *bool  `yaml:"public_registration,omitempty" json:"public_registration,omitempty"`
}

// Lease is the per-binding TTL policy of a dynamic issuer capability.
type Lease struct {
	TTL    string `yaml:"ttl,omitempty"`
	MaxTTL string `yaml:"max_ttl,omitempty"`
}

func (l Lease) empty() bool {
	return l.TTL == "" && l.MaxTTL == ""
}

// Owned secret lifecycle states. An omitted state is active, so an ordinary
// declaration stays concise; `retired` is the deliberate first step of the
// two-stage removal and must keep the complete declaration.
const (
	SecretActive  = "active"
	SecretRetired = "retired"
)

// Lifecycle returns the declared state, defaulting an omitted one to active.
func (s Secret) Lifecycle() string {
	if s.State == "" {
		return SecretActive
	}
	return s.State
}

// Source kinds this build accepts on a declaration.
const (
	SourceGenerated = "generated"
	SourceImport    = "import"
	SourceGlobal    = "global"
	SourceDynamic   = "dynamic"
	// SourceIssued is a capability whose authority materializes one durable
	// credential per consumer unit instead of one lease per binding.
	SourceIssued = "issued"
	// SourceSupplied is a password Wepwawet never mints. Only installations
	// can bind it, including through a fleet import.
	SourceSupplied = "supplied"
)

// Source is the semantic origin of a declared secret.
type Source struct {
	Kind string `yaml:"kind"`
	// ID is the logical export an import refers to:
	// deployment/<producer-deployment>/<exported-secret-id>.
	ID string `yaml:"id,omitempty"`
	// Issuer names a semantic adapter on kind: dynamic. It is not an OpenBao
	// path or provider credential.
	Issuer string `yaml:"issuer,omitempty"`
}

const CloudflareDNSID = "cloudflare-dns"

// GlobalSecretIDs is the closed platform capability vocabulary deployments
// may opt into. It contains identities, never authority paths or values.
var GlobalSecretIDs = []string{CloudflareDNSID}

func KnownGlobalSecret(id string) bool {
	return slices.Contains(GlobalSecretIDs, id)
}

// Export locality values. There is no default; every export names one.
const (
	LocalityFleet  = "fleet"
	LocalityTarget = "target"
)

// Export is the optional exposure of an owned resource to other deployments.
// The producer defines a capability vocabulary but neither chooses nor
// approves consumers. Central records each consumer's requested subset.
type Export struct {
	Locality     string   `yaml:"locality"`
	Capabilities []string `yaml:"capabilities,omitempty"`
}

// Rotation is the mandatory rotation policy. It is a scalar or a mapping in the
// contract; this build implements `manual`, `before_expiry` and `interval`.
type Rotation struct {
	Manual       bool
	BeforeExpiry string
	// Interval is the period after which an issued credential's value is
	// replaced in place. It is the issued counterpart of before_expiry, which
	// only a lease with an expiry can have.
	Interval string
}

func (r Rotation) empty() bool {
	return !r.Manual && r.BeforeExpiry == "" && r.Interval == ""
}

// UnmarshalYAML accepts `rotation: manual`, `rotation: {before_expiry: <duration>}`
// or `rotation: {interval: <duration>}`.
func (r *Rotation) UnmarshalYAML(node *yaml.Node) error {
	if node.Kind == yaml.ScalarNode && node.Value == "manual" {
		r.Manual = true
		return nil
	}
	if node.Kind == yaml.MappingNode {
		for index := 0; index+1 < len(node.Content); index += 2 {
			key := node.Content[index].Value
			if key != "before_expiry" && key != "interval" {
				return fmt.Errorf("rotation mapping contains unknown key %q", key)
			}
		}
		var body struct {
			BeforeExpiry string `yaml:"before_expiry"`
			Interval     string `yaml:"interval"`
		}
		if err := node.Decode(&body); err != nil {
			return err
		}
		if body.BeforeExpiry == "" && body.Interval == "" {
			return errors.New("rotation mapping must set before_expiry or interval")
		}
		if body.BeforeExpiry != "" && body.Interval != "" {
			return errors.New("rotation mapping sets both before_expiry and interval")
		}
		r.BeforeExpiry = body.BeforeExpiry
		r.Interval = body.Interval
		return nil
	}
	return errors.New("only `rotation: manual`, `before_expiry` or `interval` is implemented in this build")
}

// Binding attaches one declared secret to a Compose service through a sink.
type Binding struct {
	Use          string   `yaml:"use"`
	Units        []string `yaml:"units,omitempty" json:"Units,omitempty"`
	Capabilities []string `yaml:"capabilities,omitempty"`
	Parts        []string `yaml:"parts,omitempty"`
	As           Sink     `yaml:"as"`
	OnChange     OnChange `yaml:"on_change"`
}

// AppliesTo reports whether the binding and its declaration both admit a unit.
func (b Binding) AppliesTo(secret Secret, unit string) bool {
	return (b.Units == nil || slices.Contains(b.Units, unit)) &&
		(secret.Units == nil || slices.Contains(secret.Units, unit))
}

// Sink is the materialization the target performs. A binding declares exactly
// one: the scalar environment mapping, a structured part mapping, or a
// read-only file bundle.
type Sink struct {
	Env        EnvSink     `yaml:"env,omitempty"`
	FileBundle *FileBundle `yaml:"file_bundle,omitempty"`
}

// EnvSink is either one environment variable name or a mapping of structured
// part to environment variable. A scalar resource uses the name; a structured
// binding uses the mapping and must list the same parts.
type EnvSink struct {
	Name  string
	Parts map[string]string
}

// UnmarshalYAML accepts `env: NAME` or `env: {part: NAME, ...}`.
func (e *EnvSink) UnmarshalYAML(node *yaml.Node) error {
	switch node.Kind {
	case yaml.ScalarNode:
		e.Name = node.Value
		return nil
	case yaml.MappingNode:
		parts := map[string]string{}
		if err := node.Decode(&parts); err != nil {
			return err
		}
		e.Parts = parts
		return nil
	default:
		return errors.New("as.env must be a variable name or a part mapping")
	}
}

func (e EnvSink) empty() bool {
	return e.Name == "" && len(e.Parts) == 0
}

// FileBundle is the read-only file sink. A scalar resource writes exactly one
// file named after the local secret alias inside directory. The directory is a
// container path: Wepwawet owns the host path, mode, atomic replacement and the
// generated mount, so a deployment never names a host location.
type FileBundle struct {
	Directory string `yaml:"directory"`
}

// OnChange is the mandatory activation behaviour. This build implements only
// `redeploy`, which is valid for both implemented sinks.
type OnChange struct {
	Redeploy bool
}

// UnmarshalYAML accepts only `on_change: redeploy`.
func (o *OnChange) UnmarshalYAML(node *yaml.Node) error {
	if node.Kind == yaml.ScalarNode && node.Value == "redeploy" {
		o.Redeploy = true
		return nil
	}
	return errors.New("only `on_change: redeploy` is implemented in this build")
}

// Endpoint describes a listener inside the container.
type Endpoint struct {
	Protocol string `yaml:"protocol"`
	Port     int    `yaml:"port"`
}

// Endpoint protocols this build accepts. protocol decides how a unit may
// publish the listener: http and h2c only through routes, tcp and udp only
// through publications. h2c is an HTTP-route upstream transport, never a
// publication. Any of the four may still be exported target-locally.
const (
	ProtocolHTTP = "http"
	ProtocolH2C  = "h2c"
	ProtocolTCP  = "tcp"
	ProtocolUDP  = "udp"
)

// MachineAPIPort is the dedicated Tailnet-only machine-API listener. A
// publication cannot take it, by protocol as well as by number.
const MachineAPIPort = 9443

// ArtifactStorePort is the dedicated Tailnet-only listener of the generic
// artifact blob store a target daemon may serve. Like the machine API it is
// runtime wiring, never a publishable port.
const ArtifactStorePort = 9444

// Exposure classes a route or publication may declare.
const (
	ExposurePrivate = "private"
	ExposurePublic  = "public"
	AnalyticsUmami  = "umami"

	AnalyticsScriptURLEnv = "WEPWAWET_ANALYTICS_SCRIPT_URL"
	AnalyticsWebsiteIDEnv = "WEPWAWET_ANALYTICS_WEBSITE_ID"
)

// Route binds one declared endpoint to a hostname and exposure class. Aliases
// are further names for the same endpoint on the same backend; they share the
// canonical host's exposure, DNS lifecycle and certificate policy and define no
// redirect or middleware behaviour of their own.
type Route struct {
	Host     string   `yaml:"host"`
	Aliases  []string `yaml:"aliases"`
	Exposure string   `yaml:"exposure"`
	// Analytics opts the serving application into public runtime configuration.
	// The application remains responsible for loading the tracker.
	Analytics string `yaml:"analytics,omitempty"`
	// Path is an optional absolute prefix. Several routes of one unit may
	// share a host when every non-empty path is a distinct absolute prefix
	// and one pathless binding receives the remainder — including when the
	// unit declares only a path binding, which is rejected until a pathless
	// remainder exists. Bindings that share a canonical host must declare
	// identical alias sets. The prefix is matched, never stripped.
	Path string `yaml:"path,omitempty"`
	// TLS is empty for the exposure default, or "public" on a private route
	// that must present a publicly trusted certificate on the Tailnet bind.
	TLS string `yaml:"tls,omitempty"`
	// Monitor customizes the HTTPS GET probe of every hostname this route
	// serves. Omitting it probes / and accepts every 200-399 response.
	Monitor *Monitor `yaml:"monitor,omitempty" json:"monitor,omitempty"`
}

// Monitor is the backend-neutral availability contract of one route. Responses
// contains exact HTTP status codes; an omitted list keeps the 200-399 default.
type Monitor struct {
	Path      string `yaml:"path,omitempty" json:"path,omitempty"`
	Responses []int  `yaml:"responses,omitempty" json:"responses,omitempty"`
}

// Hosts returns the canonical host followed by its declared aliases.
func (r Route) Hosts() []string {
	return append([]string{r.Host}, r.Aliases...)
}

// MonitorPath returns the requested probe path, defaulting to the origin root.
func (r Route) MonitorPath() string {
	if r.Monitor == nil || r.Monitor.Path == "" {
		return "/"
	}
	return r.Monitor.Path
}

// MonitorResponses returns exact accepted statuses. The default is expanded so
// availability backends compare behavior rather than provider-specific ranges.
func (r Route) MonitorResponses() []int {
	if r.Monitor != nil && len(r.Monitor.Responses) > 0 {
		out := append([]int(nil), r.Monitor.Responses...)
		sort.Ints(out)
		return out
	}
	out := make([]int, 0, 200)
	for status := 200; status <= 399; status++ {
		out = append(out, status)
	}
	return out
}

// Publication binds one declared tcp or udp endpoint to a hostname and
// exposure class. It serves the endpoint's own declared port.
type Publication struct {
	Host     string `yaml:"host"`
	Exposure string `yaml:"exposure"`
}

// Listener is one claimed host listener identity: protocol plus the endpoint's
// own port. The target is the unit's declared target.
type Listener struct {
	Protocol string `json:"protocol"`
	Port     int    `json:"port"`
}

// ReservedListener reports why a protocol and port cannot be published. The
// host layer owns administrative SSH, the HTTP provider's 80 and 443 (including
// HTTP/3 on udp/443), and the machine-API listener.
func ReservedListener(protocol string, port int) (reason string, reserved bool) {
	switch {
	case protocol == ProtocolTCP && port == 22:
		return "administrative SSH", true
	case protocol == ProtocolTCP && port == 80:
		return "host HTTP provider", true
	case (protocol == ProtocolTCP || protocol == ProtocolUDP) && port == 443:
		return "host HTTP provider", true
	case protocol == ProtocolTCP && port == MachineAPIPort:
		return "machine API", true
	case protocol == ProtocolTCP && port == ArtifactStorePort:
		return "artifact blob store", true
	default:
		return "", false
	}
}

// Unit is one instantiation of the deployment on a registered target.
type Unit struct {
	State           string                 `yaml:"state,omitempty"`
	Freeze          *Freeze                `yaml:"freeze,omitempty"`
	Target          string                 `yaml:"target"`
	Executor        string                 `yaml:"executor,omitempty"`
	HostApplication string                 `yaml:"host_application,omitempty"`
	ComposeEnv      map[string]string      `yaml:"compose_env"`
	Routes          map[string]Route       `yaml:"routes"`
	Publications    map[string]Publication `yaml:"publications"`
}

// Freeze preserves an already-live unit revision until explicitly removed.
// It is independent of lifecycle: a frozen unit remains active and maintained.
type Freeze struct {
	Revision string `yaml:"revision" json:"revision"`
	Reason   string `yaml:"reason" json:"reason"`
}

// Unit lifecycle states. An omitted state is active for concise declarations.
const (
	UnitActive  = "active"
	UnitRetired = "retired"
)

// Placement is one declared unit and the target it belongs on. Name and target
// travel together so no consumer can pair them by position. Listeners are the
// active unit's publications, used to claim target+protocol+port identities.
type Placement struct {
	Name            string        `json:"name"`
	Freeze          *Freeze       `json:"freeze,omitempty"`
	Target          string        `json:"target"`
	Executor        string        `json:"executor,omitempty"`
	Runtime         string        `json:"runtime"`
	HostApplication string        `json:"host_application,omitempty"`
	HostArtifact    *HostArtifact `json:"host_artifact,omitempty"`
	HostPort        int           `json:"host_port,omitempty"`
	State           string        `json:"state"`
	// Stateless reports that the unit declares no durable volume. Databases
	// reports that it holds at least one logical database in the shared
	// PostgreSQL runtime, which is state of its own: purging the unit drops it.
	Stateless bool       `json:"stateless"`
	Databases bool       `json:"databases,omitempty"`
	Listeners []Listener `json:"listeners,omitempty"`
}

// Backup policy and consistency values this build accepts.
const (
	// PolicyStandard protects a durable source through the platform-selected
	// backup provider and destination catalog.
	PolicyStandard = "standard"
	// PolicyShortSFTP protects a durable source on the SFTP destination only,
	// with short daily retention and no monthly or B2 copies.
	PolicyShortSFTP = "short-sftp"
	// PolicyNone is the explicit operator decision that a durable volume is not
	// backed up. It is a coverage record, not an executable backup.
	PolicyNone = "none"
	// ConsistencyLive asserts that reading the source during normal writes
	// produces a valid backup.
	ConsistencyLive = "live"
	// ConsistencyStopped asserts the opposite: the source is only valid while
	// nothing is writing it. The target quiesces the unit's writers of that
	// volume, copies it whole, and resumes them before a byte leaves the host.
	ConsistencyStopped = "stopped"
	// ConsistencyStalwart captures the running Stalwart server's native
	// RocksDB checkpoint and pinned filesystem blobs, without stopping it.
	ConsistencyStalwart = "stalwart"
	// ConsistencySQLite captures an online SQLite snapshot of every .sqlite
	// database in the volume (with WAL) into a staged tree without stopping
	// the running writer.
	ConsistencySQLite = "sqlite"
)

// ValidExecutableBackupPolicy reports whether a policy name is an executable
// backup policy this build implements.
func ValidExecutableBackupPolicy(policy string) bool {
	return policy == PolicyStandard || policy == PolicyShortSFTP
}

// ValidVolumeConsistency reports whether a value names a consistency mode this
// build implements for a volume source. A database source states none.
func ValidVolumeConsistency(mode string) bool {
	return mode == ConsistencyLive || mode == ConsistencyStopped ||
		mode == ConsistencyStalwart || mode == ConsistencySQLite
}

// Backup is one declaration accounting for exactly one durable named volume.
// Declarations belong to the deployment and apply to every unit.
type Backup struct {
	Source      BackupSource `yaml:"source"`
	Policy      string       `yaml:"policy"`
	Consistency string       `yaml:"consistency,omitempty"`
}

// BackupSource names what one declaration covers. This build supports a
// top-level Compose named volume and an imported database alias; the `mount`
// source is a later slice. Exactly one of the two is declared.
type BackupSource struct {
	Volume string `yaml:"volume"`
	// Database names the local alias of an imported database issuer
	// capability. Wepwawet compiles an online logical dump of exactly that
	// consumer's database; the declaration states no consistency mode,
	// because an online logical dump is the only mode it has.
	Database string `yaml:"database"`
}

// Coverage is the value-free catalog entry of one backup declaration. It names
// the logical Compose volume, never a rendered Docker volume or host path.
type Coverage struct {
	ID     string `json:"id"`
	Volume string `json:"volume,omitempty"`
	// Database is the imported alias a database source covers. Exactly one of
	// Volume and Database is set.
	Database    string `json:"database,omitempty"`
	Policy      string `json:"policy"`
	Consistency string `json:"consistency,omitempty"`
}

// Declaration is the value-free catalog entry of one declared secret.
type Declaration struct {
	ID                 string   `json:"id"`
	Type               string   `json:"type,omitempty"`
	Scope              string   `json:"scope,omitempty"`
	Source             string   `json:"source"`
	State              string   `json:"state"`
	ImportID           string   `json:"import_id,omitempty"`
	GlobalID           string   `json:"global_id,omitempty"`
	ExportLocality     string   `json:"export_locality,omitempty"`
	ExportCapabilities []string `json:"export_capabilities,omitempty"`
	Endpoint           string   `json:"endpoint,omitempty"`
	Protocol           string   `json:"protocol,omitempty"`
	Port               int      `json:"port,omitempty"`
	Issuer             string   `json:"issuer,omitempty"`
	LeaseTTL           string   `json:"lease_ttl,omitempty"`
	LeaseMaxTTL        string   `json:"lease_max_ttl,omitempty"`
	BeforeExpiry       string   `json:"before_expiry,omitempty"`
	// RotationInterval is the issued export's in-place rotation period.
	RotationInterval string `json:"rotation_interval,omitempty"`
	// Extensions is an import's requested database extension list.
	Extensions      []string `json:"extensions,omitempty"`
	ApplicationType string   `json:"application_type,omitempty"`
	Confidential    bool     `json:"confidential,omitempty"`
	Redirects       []string `json:"redirects,omitempty"`
	PostLogout      string   `json:"post_logout,omitempty"`
	Roles           []string `json:"roles,omitempty"`
	SystemUser      string   `json:"system_user,omitempty"`
	PublicKey       string   `json:"public_key,omitempty"`
	// Validates names the existing logical IAM client a resource-server
	// import verifies access tokens for.
	Validates string `json:"validates,omitempty"`
	// DatabaseParameters and OIDCParameters preserve which import-only field
	// family the consumer declared, including explicit zero values. The store
	// resolves the producer type and rejects a mismatched family.
	DatabaseParameters bool `json:"database_parameters,omitempty"`
	OIDCParameters     bool `json:"oidc_parameters,omitempty"`
}

// ServiceBinding is the value-free authorization request of one Compose
// service. Unit placement expands it into concrete workload grants in the
// serialized revision-acceptance transaction.
type ServiceBinding struct {
	Service         string   `json:"service"`
	Alias           string   `json:"alias"`
	Units           []string `json:"units,omitempty"`
	Capabilities    []string `json:"capabilities,omitempty"`
	SharedNamespace bool     `json:"shared_namespace,omitempty"`
}

func (b ServiceBinding) AppliesTo(unit string) bool {
	return len(b.Units) == 0 || slices.Contains(b.Units, unit)
}

// RouteBinding retains the accepted route contract independently of activation.
type RouteBinding struct {
	Unit     string `json:"unit"`
	Endpoint string `json:"endpoint"`
	Route    Route  `json:"route"`
}

// Result is the value-free summary of a validated document.
type Result struct {
	Routes           []RouteBinding     `json:"routes"`
	Deployment       string             `json:"deployment"`
	DocumentSHA      string             `json:"document_sha256"`
	Services         []string           `json:"services"`
	Images           []ImagePin         `json:"images"`
	Artifacts        []ArtifactPin      `json:"artifacts,omitempty"`
	Secrets          []Declaration      `json:"secrets,omitempty"`
	Bindings         []ServiceBinding   `json:"service_bindings,omitempty"`
	Backups          []Coverage         `json:"backups,omitempty"`
	Units            []Placement        `json:"units"`
	Installations    []Placed           `json:"installations,omitempty"`
	Credentials      []PlacedCredential `json:"credentials,omitempty"`
	HostApplications []string           `json:"host_applications,omitempty"`
	Analytics        []AnalyticsRoute   `json:"analytics,omitempty"`
	ContractLevel    int                `json:"contract_version"`
}

// Validated is a document proven against the contract: the value-free summary,
// the decoded spec, and the Compose model each declared unit was proven under.
// Retaining the renders is what lets a caller that has already validated a
// document — bundling above all — read exactly the model validation decided on,
// instead of decoding and rendering the same document a second time under
// loader options it has to keep in step by hand.
type Validated struct {
	Result Result
	Spec   Spec

	renders []unitRender
}

// Unit returns the Compose model the named unit was validated under.
func (v Validated) Unit(name string) (*types.Project, error) {
	for _, rendered := range v.renders {
		if rendered.unit == name {
			return rendered.project, nil
		}
	}
	return nil, fmt.Errorf("unit %q is not declared", name)
}

// AnalyticsRoute is one opted-in route binding in a validated revision.
type AnalyticsRoute struct {
	Unit          string `json:"unit"`
	Route         string `json:"route"`
	Service       string `json:"service"`
	CanonicalHost string `json:"canonical_host"`
}

// ImagePin is one Compose service's immutable application image.
type ImagePin struct {
	PackagePath string `json:"package_path"`
	Digest      string `json:"digest"`
	Service     string `json:"service"`
	Unit        string `json:"unit,omitempty"`
}

// ArtifactPin is one value-free package digest followed by a deployment
// service in an accepted document.
type ArtifactPin struct {
	PackagePath string `json:"package_path"`
	Digest      string `json:"digest"`
	Service     string `json:"service"`
	// Unit is the only unit the package is followed in, and is empty when the
	// service follows it in every unit.
	Unit string `json:"unit,omitempty"`
	// ReleaseGroup names the release asserting one source commit for this
	// package, and is empty for an independently promoted one.
	ReleaseGroup string `json:"release_group,omitempty"`
}

// Decode returns the x-wepwawet spec from a document.
func Decode(document []byte) (Spec, error) {
	return decodeSpec(document)
}

// Validate parses document and checks it against the approved slice-1 rules.
// deployment is the identity bound to the submitting repository; the document
// must claim exactly that identity.
func Validate(ctx context.Context, document []byte, deployment string) (Validated, error) {
	sum := sha256.Sum256(document)
	result := Result{
		Deployment:    deployment,
		DocumentSHA:   hex.EncodeToString(sum[:]),
		ContractLevel: Version,
	}
	// A rejected document still reports the identity and digest it was read
	// under, and whatever of the spec was decoded before the rule that refused
	// it, so a caller can name the revision it is refusing. It never reports a
	// render: a model this document was not accepted under must not be
	// reachable from the value that says it was rejected.
	var spec Spec
	var renders []unitRender
	fail := func(err error) (Validated, error) {
		return Validated{Result: result, Spec: spec}, err
	}

	spec, err := decodeSpec(document)
	if err != nil {
		return fail(err)
	}
	if spec.Version != Version {
		return fail(fmt.Errorf("x-wepwawet.version must be %d", Version))
	}
	if spec.Deployment != deployment {
		return fail(fmt.Errorf("x-wepwawet.deployment %q does not match the registered deployment %q",
			spec.Deployment, deployment))
	}
	if err := ValidIdent(spec.Deployment); err != nil {
		return fail(fmt.Errorf("x-wepwawet.deployment: %w", err))
	}

	var validationErrors []error
	for _, check := range []func() error{
		func() error { return checkSecrets(spec) },
		func() error { return checkUnits(spec) },
		func() error { return checkInstallations(spec) },
		func() error { return checkCredentials(spec) },
		func() error { return checkHostApplications(spec) },
		func() error { return checkEndpointProtocols(spec) },
		func() error { return checkBindings(spec) },
	} {
		if err := check(); err != nil {
			validationErrors = append(validationErrors, err)
		}
	}
	renders, err = renderUnits(ctx, spec, document)
	if err != nil {
		validationErrors = append(validationErrors, err)
	} else {
		if err := checkAnalytics(spec, renders); err != nil {
			validationErrors = append(validationErrors, err)
		}
		if err := checkCredentialMounts(spec, renders); err != nil {
			validationErrors = append(validationErrors, err)
		}
	}
	if err := errors.Join(validationErrors...); err != nil {
		return fail(err)
	}
	project := renders[0].project
	artifacts, err := checkReleases(spec, project, renders)
	if err != nil {
		return fail(err)
	}
	for _, rendered := range renders[1:] {
		unitArtifacts, err := checkReleases(spec, rendered.project, renders)
		if err != nil {
			return fail(fmt.Errorf("x-wepwawet.units.%s: %w", rendered.unit, err))
		}
		if !slices.Equal(artifacts, unitArtifacts) {
			return fail(fmt.Errorf("x-wepwawet.units.%s renders different release pins; release selection is deployment-wide", rendered.unit))
		}
	}
	if err := checkInputPromotions(ctx, Validated{Spec: spec, renders: renders}, document); err != nil {
		return fail(err)
	}
	result.Artifacts = artifacts

	for _, id := range sortedKeys(spec.Secrets) {
		declared := spec.Secrets[id]
		entry := Declaration{
			ID: id, Type: declared.Type, Scope: declared.Scope, Source: declared.Source.Kind,
			State: declared.Lifecycle(),
		}
		if declared.Source.Kind == SourceImport {
			entry.ImportID = declared.Source.ID
		}
		if declared.Source.Kind == SourceGlobal {
			entry.GlobalID = declared.Source.ID
		}
		if declared.Export != nil {
			entry.ExportLocality = declared.Export.Locality
			entry.ExportCapabilities = append([]string(nil), declared.Export.Capabilities...)
		}
		if declared.Type == TypeServiceEndpoint || declared.Type == TypeDatabaseCredentials ||
			declared.Type == TypeOIDCClient {
			entry.Endpoint = declared.Endpoint
			if service, endpoint, err := ParseEndpointRef(declared.Endpoint); err == nil {
				if svc, ok := spec.Services[service]; ok {
					entry.Port = svc.Endpoints[endpoint].Port
					entry.Protocol = svc.Endpoints[endpoint].Protocol
				}
			}
		}
		if declared.Type == TypeDatabaseCredentials || declared.Type == TypeOIDCClient ||
			(declared.Type == TypePassword && declared.Source.Kind == SourceIssued) {
			entry.Issuer = declared.Source.Issuer
			entry.LeaseTTL = declared.Lease.TTL
			entry.LeaseMaxTTL = declared.Lease.MaxTTL
			entry.BeforeExpiry = declared.Rotation.BeforeExpiry
			entry.RotationInterval = declared.Rotation.Interval
		}
		entry.Extensions = append([]string(nil), declared.Extensions...)
		entry.ApplicationType = declared.ApplicationType
		if entry.ApplicationType == "" && (len(declared.Redirects) > 0 || declared.PostLogout != "" ||
			len(declared.Roles) > 0 || declared.Confidential) {
			entry.ApplicationType = OIDCApplicationWeb
		}
		entry.Confidential = declared.Confidential
		entry.Redirects = append([]string(nil), declared.Redirects...)
		entry.PostLogout = declared.PostLogout
		entry.Roles = append([]string(nil), declared.Roles...)
		entry.SystemUser = declared.SystemUser
		entry.PublicKey = declared.PublicKey
		entry.Validates = declared.Validates
		entry.DatabaseParameters = declared.present["extensions"]
		entry.OIDCParameters = declared.present["application_type"] || declared.present["confidential"] || declared.present["redirects"] ||
			declared.present["post_logout"] ||
			declared.present["roles"] || declared.present["validates"]
		result.Secrets = append(result.Secrets, entry)
	}
	shared := sharedNetworkNamespaces(project)
	scoped := map[string]bool{}
	for _, service := range spec.Services {
		for _, binding := range service.Secrets {
			if binding.Units != nil {
				scoped[binding.Use] = true
			}
		}
	}
	for _, service := range sortedKeys(spec.Services) {
		for _, binding := range spec.Services[service].Secrets {
			declared := spec.Secrets[binding.Use]
			if declared.Source.Kind != SourceImport && !scoped[binding.Use] {
				continue
			}
			var units []string
			if binding.Units != nil || declared.Units != nil {
				for _, unit := range sortedKeys(spec.Units) {
					if binding.AppliesTo(declared, unit) {
						units = append(units, unit)
					}
				}
			}
			result.Bindings = append(result.Bindings, ServiceBinding{
				Service: service, Alias: binding.Use, Units: units,
				Capabilities:    append([]string(nil), binding.Capabilities...),
				SharedNamespace: shared[service],
			})
		}
	}
	for _, id := range sortedKeys(spec.Backups) {
		declared := spec.Backups[id]
		result.Backups = append(result.Backups, Coverage{
			ID: id, Volume: declared.Source.Volume, Database: declared.Source.Database,
			Policy: declared.Policy, Consistency: declared.Consistency,
		})
	}
	for _, name := range sortedKeys(project.Services) {
		result.Services = append(result.Services, name)
	}
	for _, name := range sortedKeys(spec.HostApplications) {
		result.HostApplications = append(result.HostApplications, name)
		result.Services = append(result.Services, name)
	}
	for _, rendered := range renders {
		for _, name := range sortedKeys(rendered.project.Services) {
			service := rendered.project.Services[name]
			packagePath, digest, _ := strings.Cut(strings.TrimSpace(service.Image), "@")
			result.Images = append(result.Images, ImagePin{
				PackagePath: packagePath,
				Digest:      digest,
				Service:     name,
				Unit:        rendered.unit,
			})
		}
	}
	statelessByUnit := make(map[string]bool, len(renders))
	for _, rendered := range renders {
		statelessByUnit[rendered.unit] = projectStateless(rendered.project)
	}
	// A logical database is state the same way a durable volume is, and it is
	// recorded separately because the two are removed by different mechanisms:
	// this build drops a consumer's databases on unit purge and still leaves
	// durable volume purge to separate explicit lifecycle work.
	databases := false
	for _, declared := range spec.Backups {
		if declared.Source.Database != "" {
			databases = true
		}
	}
	for _, name := range sortedKeys(spec.Installations) {
		declared := spec.Installations[name]
		result.Installations = append(result.Installations, Placed{
			Name: name, Application: declared.Application, Release: declared.Release,
			Configuration: declared.Configuration, UserConfiguration: declared.UserConfiguration,
			Capabilities: append([]string(nil), declared.Capabilities...),
			Bindings:     append([]string(nil), declared.Bindings...), Target: declared.Target,
			Executor: declared.Executor, State: declared.Lifecycle(), RestartOnUpdate: declared.RestartOnUpdate,
			Secrets: maps.Clone(declared.Secrets),
		})
	}
	for _, name := range sortedKeys(spec.Credentials) {
		declared := spec.Credentials[name]
		result.Credentials = append(result.Credentials, PlacedCredential{
			Name: name, Binding: declared.Binding, Owner: declared.Owner,
			Target: declared.Target, Executor: declared.Executor, State: declared.Lifecycle(), Consumer: declared.Consumer,
		})
	}
	for _, name := range sortedKeys(spec.Units) {
		unit := spec.Units[name]
		state := spec.Units[name].State
		if state == "" {
			state = UnitActive
		}
		placement := Placement{
			Name: name, Target: unit.Target, Executor: unit.Executor, State: state,
			Freeze:    unit.Freeze,
			Stateless: statelessByUnit[name], Databases: databases,
			Listeners: unitListeners(spec, name),
			Runtime:   "compose",
		}
		if unit.HostApplication != "" {
			declared := spec.HostApplications[unit.HostApplication]
			pin := declared.Artifact
			placement.Runtime = "host-application"
			placement.HostApplication = unit.HostApplication
			placement.HostArtifact = &pin
			for _, endpoint := range declared.Endpoints {
				placement.HostPort = endpoint.Port
			}
			placement.Stateless = true
			placement.Databases = false
		}
		result.Units = append(result.Units, placement)
		if state == UnitRetired {
			continue
		}
		for _, route := range sortedKeys(spec.Units[name].Routes) {
			declared := spec.Units[name].Routes[route]
			result.Routes = append(result.Routes, RouteBinding{Unit: name, Endpoint: route, Route: declared})
			if declared.Analytics != AnalyticsUmami {
				continue
			}
			service, _, _ := ParseEndpointRef(route)
			result.Analytics = append(result.Analytics, AnalyticsRoute{
				Unit: name, Route: route, Service: service, CanonicalHost: declared.Host,
			})
		}
	}
	return Validated{Result: result, Spec: spec, renders: renders}, nil
}

func projectStateless(project *types.Project) bool {
	stateless := len(project.Volumes) == 0
	for _, service := range project.Services {
		stateless = stateless && len(service.Volumes) == 0
	}
	return stateless
}

// checkReleases resolves the followed pins under one unit's render. A package
// followed in a single unit is always read from that unit's own render.
func checkReleases(spec Spec, project *types.Project, renders []unitRender) ([]ArtifactPin, error) {
	followed := map[string]string{}
	var pins []ArtifactPin
	for _, releaseName := range sortedKeys(spec.Releases) {
		release := spec.Releases[releaseName]
		where := "x-wepwawet.releases." + releaseName
		if err := ValidIdent(releaseName); err != nil {
			return nil, fmt.Errorf("%s: %w", where, err)
		}
		segments := strings.Split(release.SourceRepository, "/")
		if len(segments) != 2 || ValidIdent(segments[0]) != nil || ValidIdent(segments[1]) != nil {
			return nil, fmt.Errorf("%s.source_repository must be a <workspace>/<product> project", where)
		}
		if release.Promotion != PromotionManual && release.Promotion != PromotionAutomatic {
			return nil, fmt.Errorf("%s.promotion must be manual or automatic", where)
		}
		if len(release.Artifacts) == 0 {
			return nil, fmt.Errorf("%s.artifacts must declare at least one package", where)
		}
		scope := release.Artifacts[sortedKeys(release.Artifacts)[0]].Unit
		for _, packageName := range sortedKeys(release.Artifacts) {
			artifact := release.Artifacts[packageName]
			artifactWhere := where + ".artifacts." + packageName
			if err := ValidIdent(packageName); err != nil {
				return nil, fmt.Errorf("%s: %w", artifactWhere, err)
			}
			if release.Group && artifact.Unit != scope {
				return nil, fmt.Errorf("%s.unit differs within the group; a release group promotes one unit or every unit", artifactWhere)
			}
			if artifact.ReleaseJob != "" && (artifact.Unit == "" || release.Promotion != PromotionAutomatic) {
				return nil, fmt.Errorf("%s.release_job only applies to automatic unit promotion", artifactWhere)
			}
			project := project
			if artifact.Unit != "" || artifact.Input != "" {
				if artifact.Unit == "" || artifact.Input == "" {
					return nil, fmt.Errorf("%s must declare unit and input together", artifactWhere)
				}
				if release.Promotion == PromotionAutomatic && strings.TrimSpace(artifact.ReleaseJob) == "" {
					return nil, fmt.Errorf("%s.release_job is required for automatic unit promotion", artifactWhere)
				}
				index := slices.IndexFunc(renders, func(rendered unitRender) bool { return rendered.unit == artifact.Unit })
				if index < 0 {
					return nil, fmt.Errorf("%s.unit %q is not a declared unit", artifactWhere, artifact.Unit)
				}
				project = renders[index].project
			}
			service, found := project.Services[artifact.Service]
			if !found {
				return nil, fmt.Errorf("%s.service %q does not name a Compose service", artifactWhere, artifact.Service)
			}
			key := release.SourceRepository + "/" + packageName
			if previous, duplicate := followed[key]; duplicate {
				return nil, fmt.Errorf("%s and %s both follow product package %q", previous, artifactWhere, key)
			}
			followed[key] = artifactWhere
			regHost := RegistryHost()
			image := strings.TrimSpace(service.Image)
			wantPrefix := regHost + "/" + key + "@sha256:"
			if !strings.HasPrefix(image, wantPrefix) {
				return nil, fmt.Errorf("%s.service %q image must follow %s/%s", artifactWhere,
					artifact.Service, regHost, key)
			}
			if artifact.Unit != "" && spec.Units[artifact.Unit].ComposeEnv[artifact.Input] != image {
				return nil, fmt.Errorf("%s.input %q must hold the whole image of service %q in x-wepwawet.units.%s.compose_env",
					artifactWhere, artifact.Input, artifact.Service, artifact.Unit)
			}
			group := ""
			if release.Group {
				group = releaseName
			}
			pins = append(pins, ArtifactPin{
				PackagePath:  regHost + "/" + key,
				Digest:       strings.TrimPrefix(image, regHost+"/"+key+"@"),
				Service:      artifact.Service,
				Unit:         artifact.Unit,
				ReleaseGroup: group,
			})
		}
	}
	return pins, nil
}

// ImagePromotion is one image a promotion writes: into the service's shared
// image, or into one unit's compose_env input when Unit is set.
type ImagePromotion struct {
	Service string
	Unit    string
	Input   string
	Image   string
}

// checkInputPromotions tries a promotion of every package followed in one unit,
// so a document whose input cannot be promoted alone is refused when it is
// written and not when the next image arrives.
func checkInputPromotions(ctx context.Context, v Validated, document []byte) error {
	for _, releaseName := range sortedKeys(v.Spec.Releases) {
		release := v.Spec.Releases[releaseName]
		for _, packageName := range sortedKeys(release.Artifacts) {
			artifact := release.Artifacts[packageName]
			if artifact.Unit == "" {
				continue
			}
			other := sha256.Sum256([]byte(v.Spec.Units[artifact.Unit].ComposeEnv[artifact.Input]))
			if _, err := v.Promote(ctx, document, []ImagePromotion{{
				Service: artifact.Service, Unit: artifact.Unit, Input: artifact.Input,
				Image: RegistryHost() + "/" + release.SourceRepository + "/" + packageName +
					"@sha256:" + hex.EncodeToString(other[:]),
			}}); err != nil {
				return fmt.Errorf("x-wepwawet.releases.%s.artifacts.%s: %w", releaseName, packageName, err)
			}
		}
	}
	return nil
}

// Promote writes the images into document, which v was validated from. The
// promotions share one scope. When they name a unit, it renders the result and
// refuses it unless that service runs the new image and every other unit stays
// exactly as it was.
func (v Validated) Promote(ctx context.Context, document []byte, promotions []ImagePromotion) ([]byte, error) {
	updated := document
	promoted := map[string]bool{}
	for _, promotion := range promotions {
		var err error
		if promotion.Unit == "" {
			updated, err = PromoteImage(updated, promotion.Service, promotion.Image)
		} else {
			promoted[promotion.Unit] = true
			updated, err = promoteInput(updated, promotion.Unit, promotion.Input, promotion.Image)
		}
		if err != nil {
			return nil, err
		}
	}
	if len(promoted) == 0 || bytes.Equal(updated, document) {
		return updated, nil
	}
	spec, err := decodeSpec(updated)
	if err != nil {
		return nil, err
	}
	renders, err := renderUnits(ctx, spec, updated)
	if err != nil {
		return nil, err
	}
	after := Validated{Spec: spec, renders: renders}
	for _, unit := range sortedKeys(v.Spec.Units) {
		if promoted[unit] {
			continue
		}
		was, err := v.UnitActivationDigest(unit)
		if err != nil {
			return nil, err
		}
		is, err := after.UnitActivationDigest(unit)
		if err != nil {
			return nil, err
		}
		if was != is {
			return nil, fmt.Errorf("promoting only x-wepwawet.units.%s would also change unit %q; give each unit its own image value",
				strings.Join(sortedKeys(promoted), ", "), unit)
		}
	}
	for _, promotion := range promotions {
		project, err := after.Unit(promotion.Unit)
		if err != nil {
			return nil, err
		}
		if strings.TrimSpace(project.Services[promotion.Service].Image) != promotion.Image {
			return nil, fmt.Errorf("service %q does not take its image from x-wepwawet.units.%s.compose_env.%s",
				promotion.Service, promotion.Unit, promotion.Input)
		}
		spec.Units[promotion.Unit].ComposeEnv[promotion.Input] = v.Spec.Units[promotion.Unit].ComposeEnv[promotion.Input]
	}
	if !reflect.DeepEqual(v.Spec, spec) {
		return nil, errors.New("the promoted compose_env value is shared with another x-wepwawet declaration")
	}
	return updated, nil
}

// promoteInput replaces one unit's own literal compose_env value.
func promoteInput(document []byte, unit, input, image string) ([]byte, error) {
	var root yaml.Node
	if err := yaml.Unmarshal(document, &root); err != nil {
		return nil, err
	}
	if len(root.Content) != 1 {
		return nil, errors.New("deployment.yaml has no document")
	}
	node := root.Content[0]
	for _, key := range []string{"x-wepwawet", "units", unit, "compose_env", input} {
		node = mappingValue(node, key)
	}
	where := "x-wepwawet.units." + unit + ".compose_env." + input
	if node == nil || node.Kind == yaml.AliasNode {
		return nil, fmt.Errorf("%s must be written out in the unit itself, not through a YAML alias, for promotion", where)
	}
	return replaceScalar(document, node, where, image)
}

// PromoteImage replaces only one plain image scalar in the original YAML. It
// uses the parsed node location rather than re-encoding the document, so the PR
// cannot rewrite formatting or unrelated desired state.
func PromoteImage(document []byte, service, image string) ([]byte, error) {
	var root yaml.Node
	if err := yaml.Unmarshal(document, &root); err != nil {
		return nil, err
	}
	if len(root.Content) != 1 {
		return nil, errors.New("deployment.yaml has no document")
	}
	services := mappingValue(root.Content[0], "services")
	serviceNode := mappingValue(services, service)
	imageNode := mappingValue(serviceNode, "image")
	if imageNode == nil {
		return nil, fmt.Errorf("service %q has no image", service)
	}
	if imageNode.Kind == yaml.AliasNode {
		if imageNode.Alias == nil {
			return nil, fmt.Errorf("service %q image alias has no anchor", service)
		}
		imageNode = imageNode.Alias
	}
	return replaceScalar(document, imageNode, fmt.Sprintf("service %q image", service), image)
}

func replaceScalar(document []byte, node *yaml.Node, what, value string) ([]byte, error) {
	if node.Kind != yaml.ScalarNode || node.Style != 0 || node.Line <= 0 || node.Column <= 0 {
		return nil, fmt.Errorf("%s must be a plain scalar for promotion", what)
	}
	lines := bytes.SplitAfter(document, []byte("\n"))
	if node.Line > len(lines) {
		return nil, fmt.Errorf("%s location is outside deployment.yaml", what)
	}
	line := lines[node.Line-1]
	start := node.Column - 1
	end := start + len(node.Value)
	if start < 0 || end > len(line) || string(line[start:end]) != node.Value {
		// An anchored scalar's source column points at the anchor token while
		// its node value is only the scalar that follows it. Find that exact
		// value on the same source line so the edit updates the anchor and
		// leaves every alias use intact.
		if start < 0 || start >= len(line) {
			return nil, fmt.Errorf("%s location could not be reconciled", what)
		}
		offset := bytes.Index(line[start:], []byte(node.Value))
		if offset < 0 {
			return nil, fmt.Errorf("%s location could not be reconciled", what)
		}
		start += offset
		end = start + len(node.Value)
	}
	lines[node.Line-1] = append(append(append([]byte(nil), line[:start]...), value...), line[end:]...)
	return bytes.Join(lines, nil), nil
}

func mappingValue(node *yaml.Node, key string) *yaml.Node {
	if node == nil || node.Kind != yaml.MappingNode {
		return nil
	}
	for index := 0; index+1 < len(node.Content); index += 2 {
		if node.Content[index].Value == key {
			return node.Content[index+1]
		}
	}
	return nil
}

func decodeSpec(document []byte) (Spec, error) {
	var top map[string]yaml.Node
	if err := yaml.Unmarshal(document, &top); err != nil {
		return Spec{}, fmt.Errorf("%s is not valid YAML: %w", DocumentName, err)
	}
	if _, found := top["include"]; found {
		return Spec{}, errors.New("include is not part of the v1 contract; deployment.yaml must be self-contained")
	}
	node, found := top["x-wepwawet"]
	if !found {
		return Spec{}, errors.New("x-wepwawet is missing")
	}
	raw, err := yaml.Marshal(&node)
	if err != nil {
		return Spec{}, err
	}
	// Wepwawet metadata is not a Compose value. Routes, secret bindings, backup
	// declarations and targets stay explicit rather than being hidden in a unit
	// input, so the extension is read before interpolation and must not use it.
	if bytes.Contains(raw, []byte("${")) {
		return Spec{}, errors.New("x-wepwawet must not use Compose interpolation; unit inputs parameterize the Compose document only")
	}
	decoder := yaml.NewDecoder(bytes.NewReader(raw))
	decoder.KnownFields(true)
	var spec Spec
	if err := decoder.Decode(&spec); err != nil {
		return Spec{}, fmt.Errorf("x-wepwawet is not accepted by this contract version: %w", err)
	}
	annotateSecretFields(&spec, &node)
	return spec, nil
}

// annotateSecretFields retains declaration presence separately from decoded
// zero values. Shape validation must reject `roles: []`, `confidential: false`
// and similar inert fields just as it rejects their non-empty forms, while the
// outer KnownFields decoder remains authoritative for the complete structure.
func annotateSecretFields(spec *Spec, extension *yaml.Node) {
	secrets := mappingValue(extension, "secrets")
	if secrets == nil || secrets.Kind != yaml.MappingNode {
		return
	}
	for index := 0; index+1 < len(secrets.Content); index += 2 {
		id := secrets.Content[index].Value
		declared, found := spec.Secrets[id]
		if !found {
			continue
		}
		declared.present = make(map[string]bool)
		annotateMappingFields(secrets.Content[index+1], declared.present, make(map[*yaml.Node]bool))
		spec.Secrets[id] = declared
	}
}

// annotateMappingFields follows YAML merge aliases so presence metadata sees
// the same fields yaml.v3 applies while decoding the declaration.
func annotateMappingFields(node *yaml.Node, present map[string]bool, visiting map[*yaml.Node]bool) {
	if node.Kind == yaml.AliasNode {
		node = node.Alias
	}
	if node == nil || node.Kind != yaml.MappingNode || visiting[node] {
		return
	}
	visiting[node] = true
	defer delete(visiting, node)

	for index := 0; index+1 < len(node.Content); index += 2 {
		key, value := node.Content[index], node.Content[index+1]
		if key.Tag == "!!merge" {
			if value.Kind == yaml.SequenceNode {
				for _, merged := range value.Content {
					annotateMappingFields(merged, present, visiting)
				}
			} else {
				annotateMappingFields(value, present, visiting)
			}
			continue
		}
		present[key.Value] = true
	}
}

type unitRender struct {
	unit    string
	project *types.Project
}

// renderUnits proves and retains the document under every unit's own inputs.
// The retained models are the exact value-free configurations later checks and
// target bundles use, so no first-unit shortcut can hide a later image or env.
func renderUnits(ctx context.Context, spec Spec, document []byte) ([]unitRender, error) {
	rendered := make([]unitRender, 0, len(spec.Units))
	for _, name := range sortedKeys(spec.Units) {
		project, err := renderUnit(ctx, spec, document, ProjectName(spec.Deployment, name), spec.Units[name].ComposeEnv)
		if err != nil {
			return nil, fmt.Errorf("x-wepwawet.units.%s: %w", name, err)
		}
		rendered = append(rendered, unitRender{unit: name, project: project})
	}
	if len(rendered) > 0 {
		return rendered, nil
	}
	// A document declaring no unit still proves its shape. It has no Compose
	// project and supplies no input, so it renders under the deployment
	// identity alone and a required input is missing exactly as it is for a
	// unit that omits it.
	project, err := renderUnit(ctx, spec, document, spec.Deployment, nil)
	if err != nil {
		return nil, err
	}
	return []unitRender{{project: project}}, nil
}

// renderUnit renders one unit's Compose model and checks the result. Every rule
// below decides a property of the rendered model, so it is checked per unit
// rather than once on the document text.
func renderUnit(ctx context.Context, spec Spec, document []byte, name string, inputs map[string]string) (*types.Project, error) {
	project, err := load(ctx, document, name, inputs)
	if err != nil {
		return nil, fmt.Errorf("%s is not a valid Compose document: %w", DocumentName, err)
	}
	if err := checkSelfContained(project); err != nil {
		return nil, err
	}
	if err := checkReferences(spec, project); err != nil {
		return nil, err
	}
	if err := checkBackups(spec, project); err != nil {
		return nil, err
	}
	if err := checkVolumes(spec, project); err != nil {
		return nil, err
	}
	return project, nil
}

// load renders the document under one unit's project name with Compose's own
// configuration rendering, reading interpolation values only from that unit's
// declared inputs: never from the validating process's environment. The loader
// writes COMPOSE_PROJECT_NAME into the environment it is given, so it is given
// a copy; a derived mechanic must not end up among the unit's own inputs.
func load(ctx context.Context, document []byte, name string, inputs map[string]string) (*types.Project, error) {
	details := types.ConfigDetails{
		ConfigFiles: []types.ConfigFile{{Filename: DocumentName, Content: document}},
		Environment: types.Mapping(maps.Clone(inputs)),
	}
	return loader.LoadWithContext(ctx, details, func(options *loader.Options) {
		options.SetProjectName(name, true)
		options.ResolvePaths = false
	})
}

func checkSelfContained(project *types.Project) error {
	if len(project.Secrets) > 0 {
		return errors.New("top-level Compose secrets are rejected; managed secret material enters through x-wepwawet bindings")
	}
	for _, name := range sortedKeys(project.Configs) {
		config := project.Configs[name]
		if config.File != "" || config.Environment != "" || bool(config.External) ||
			config.Driver != "" || len(config.DriverOpts) > 0 || config.TemplateDriver != "" {
			return fmt.Errorf("top-level Compose config %q must use inline content; file, environment, external and driver-backed configs are not self-contained", name)
		}
	}
	for _, name := range sortedServiceNames(project) {
		service := project.Services[name]
		if service.NetworkMode != "" {
			if err := checkNetworkMode(project, name, service.NetworkMode); err != nil {
				return err
			}
		}
		vpnGateway := vpnNetworkGateway(project, name, service)
		fuseMount := rcloneVFSMount(service)
		if _, declared := service.Extensions["x-wepwawet-rclone-vfs"]; declared && !fuseMount {
			return fmt.Errorf("service %q does not match the exact rclone VFS mount shape", name)
		}
		switch {
		case len(service.Secrets) > 0:
			return fmt.Errorf("service %q uses native Compose secrets; managed secret material enters through x-wepwawet bindings", name)
		case service.ContainerName != "":
			return fmt.Errorf("service %q sets container_name, which defeats Compose project scoping", name)
		case service.Build != nil:
			return fmt.Errorf("service %q declares build; a deployment runs published images only", name)
		case len(service.EnvFiles) > 0:
			return fmt.Errorf("service %q reads an env_file, so the document is not self-contained", name)
		case service.Extends != nil:
			return fmt.Errorf("service %q uses extends, which is not part of the v1 contract", name)
		case strings.TrimSpace(service.Image) == "":
			return fmt.Errorf("service %q has no image", name)
		case !isDigestImage(strings.TrimSpace(service.Image)):
			return fmt.Errorf("service %q image must be a %s/<workspace>/<product>/<package> digest pin", name, RegistryHost())
		case service.Privileged:
			return fmt.Errorf("service %q sets privileged", name)
		case (len(service.CapAdd) > 0 || len(service.Devices) > 0) && !vpnGateway && !fuseMount:
			return fmt.Errorf("service %q adds capabilities or maps devices outside the exact VPN gateway shape or rclone VFS mount shape", name)
		case service.Pid != "":
			return fmt.Errorf("service %q sets pid", name)
		case service.UseAPISocket:
			return fmt.Errorf("service %q requests the Docker API socket", name)
		case len(service.Ports) > 0:
			return fmt.Errorf("service %q publishes its own host port; a published listener can only come from a publications binding", name)
		}
		for _, volume := range service.Volumes {
			switch {
			case volume.Type == types.VolumeTypeBind || volume.Bind != nil:
				return fmt.Errorf("service %q bind-mounts a host path", name)
			case volume.Type == types.VolumeTypeTmpfs:
				// Tmpfs is not durable storage and needs no backup coverage.
			case volume.Type != types.VolumeTypeVolume:
				return fmt.Errorf("service %q mounts unsupported type %q", name, volume.Type)
			case strings.TrimSpace(volume.Source) == "":
				// An anonymous volume is durable storage no declaration can
				// name, so exact coverage could never account for it.
				return fmt.Errorf("service %q mounts an anonymous volume at %q; declare a top-level named volume",
					name, volume.Target)
			case !hasVolume(project, volume.Source):
				return fmt.Errorf("service %q mounts %q, which is not a top-level Compose volume",
					name, volume.Source)
			}
		}
	}
	return nil
}

func hasVolume(project *types.Project, name string) bool {
	_, found := project.Volumes[name]
	return found
}

func hasService(project *types.Project, name string) bool {
	_, found := project.Services[name]
	return found
}

// rcloneVFSMount permits a FUSE mount only inside this service's own mount
// namespace. Named volumes retain their normal private propagation; no host
// path, host namespace, additional device or capability is admitted here.
// The declaration is an operator assertion that the image runs rclone VFS.
func rcloneVFSMount(service types.ServiceConfig) bool {
	declared, ok := service.Extensions["x-wepwawet-rclone-vfs"].(bool)
	if !ok || !declared || service.NetworkMode != "" ||
		!slices.Equal(service.CapAdd, []string{"SYS_ADMIN"}) ||
		!rcloneVFSSecurityOptions(service.SecurityOpt) ||
		len(service.Devices) != 1 {
		return false
	}
	device := service.Devices[0]
	return device.Source == "/dev/fuse" && device.Target == "/dev/fuse" && device.Permissions == "rwm"
}

// Docker FUSE works with no-new-privileges because the root mount process
// already holds SYS_ADMIN; no setuid privilege transition is required.
func rcloneVFSSecurityOptions(options []string) bool {
	if slices.Equal(options, []string{"apparmor:unconfined"}) {
		return true
	}
	return len(options) == 2 && slices.Contains(options, "apparmor:unconfined") &&
		slices.Contains(options, "no-new-privileges:true")
}

// vpnNetworkGateway accepts the one elevated Compose shape required by a VPN
// sidecar. The capability applies inside the gateway's own network namespace;
// a client joins that namespace with network_mode: service:<gateway>. Every
// broader capability or device mapping continues through the ordinary reject
// path in checkSelfContained.
func vpnNetworkGateway(project *types.Project, name string, service types.ServiceConfig) bool {
	if service.NetworkMode != "" || !slices.Equal(service.CapAdd, []string{"NET_ADMIN"}) ||
		len(service.Devices) != 1 {
		return false
	}
	device := service.Devices[0]
	if device.Source != "/dev/net/tun" || device.Target != "/dev/net/tun" || device.Permissions != "rwm" {
		return false
	}
	for client := range project.Services {
		if owner, shared := namespaceOwner(project, client); shared && owner == name {
			return true
		}
	}
	return false
}

// checkNetworkMode accepts the modes that keep a service inside the deployment:
// none isolates it completely and service:<name> shares a network namespace of
// another service in the same document, which reaches nothing outside the
// deployment. host escapes to the host stack; every other form is outside this
// build's contract.
func checkNetworkMode(project *types.Project, service, mode string) error {
	switch {
	case mode == "none":
		return nil
	case mode == "host":
		return fmt.Errorf("service %q sets network_mode host, which escapes the deployment's network isolation", service)
	case strings.HasPrefix(mode, "service:"):
		if _, shared := namespaceOwner(project, service); !shared {
			return fmt.Errorf("service %q sets network_mode %q, which does not name another service in this document", service, mode)
		}
		return nil
	default:
		return fmt.Errorf("service %q sets unsupported network_mode %q; this build accepts none or service:<service>", service, mode)
	}
}

// namespaceOwner reports the document service whose network namespace the named
// service shares. Such a service owns no network stack: Docker refuses to
// connect it to any network, so it can neither publish a port nor join one.
func namespaceOwner(project *types.Project, name string) (owner string, shared bool) {
	mode := project.Services[name].NetworkMode
	if !strings.HasPrefix(mode, "service:") {
		return "", false
	}
	candidate := strings.TrimPrefix(mode, "service:")
	if candidate == name || !hasService(project, candidate) {
		return "", false
	}
	return candidate, true
}

func sharedNetworkNamespaces(project *types.Project) map[string]bool {
	shared := map[string]bool{}
	for name := range project.Services {
		if owner, joined := namespaceOwner(project, name); joined {
			shared[name] = true
			shared[owner] = true
		}
	}
	return shared
}

// checkNetworkStack refuses an endpoint on a namespace-sharing service. Docker
// would otherwise reject `network connect` only when the grant is wired. An
// export names a declared endpoint, so this is the one guard.
func checkNetworkStack(spec Spec, project *types.Project) error {
	for _, name := range sortedKeys(spec.Services) {
		if len(spec.Services[name].Endpoints) == 0 {
			continue
		}
		if owner, shared := namespaceOwner(project, name); shared {
			return fmt.Errorf("service %q shares the network namespace of service %q and owns no network stack, so it cannot declare an endpoint",
				name, owner)
		}
	}
	return nil
}

// OneShots collects the Compose services the graph depends on through
// depends_on.condition: service_completed_successfully — the standard signal
// that a service is a deployment one-shot such as a schema migration, whose
// exit status zero is a successful final state.
func OneShots(project *types.Project) map[string]bool {
	out := map[string]bool{}
	for _, service := range project.Services {
		for name, dependency := range service.DependsOn {
			if dependency.Condition == types.ServiceConditionCompletedSuccessfully {
				out[name] = true
			}
		}
	}
	return out
}

// EffectiveHealthcheck reports whether Docker will actually run a native
// Compose healthcheck for the service. compose-go returns a non-nil config
// for `disable: true` and for the `NONE` probe too, but Docker then creates
// the container with no health config at all, so only an effective check can
// be the readiness signal the contract requires.
func EffectiveHealthcheck(service types.ServiceConfig) bool {
	health := service.HealthCheck
	if health == nil || health.Disable || len(health.Test) == 0 {
		return false
	}
	return !strings.EqualFold(strings.TrimSpace(health.Test[0]), "NONE")
}

func checkReferences(spec Spec, project *types.Project) error {
	completed := OneShots(project)
	for _, name := range sortedKeys(spec.Services) {
		if _, found := project.Services[name]; !found {
			return fmt.Errorf("x-wepwawet.services.%s does not name a Compose service", name)
		}
		for _, endpoint := range sortedKeys(spec.Services[name].Endpoints) {
			declared := spec.Services[name].Endpoints[endpoint]
			if declared.Port <= 0 || declared.Port > 65535 {
				return fmt.Errorf("x-wepwawet.services.%s.endpoints.%s has an invalid port", name, endpoint)
			}
			if declared.Protocol == "" {
				return fmt.Errorf("x-wepwawet.services.%s.endpoints.%s has no protocol", name, endpoint)
			}
			if err := validProtocol(declared.Protocol); err != nil {
				return fmt.Errorf("x-wepwawet.services.%s.endpoints.%s %w", name, endpoint, err)
			}
		}
		if len(spec.Services[name].Endpoints) > 0 {
			if completed[name] {
				return fmt.Errorf("service %q is depended on with condition service_completed_successfully and cannot also declare endpoints", name)
			}
			if owner, shared := namespaceOwner(project, name); shared {
				return fmt.Errorf("service %q shares the network namespace of service %q and owns no network stack, so it cannot declare an endpoint", name, owner)
			}
			if !EffectiveHealthcheck(project.Services[name]) {
				return fmt.Errorf("service %q publishes an endpoint and must define a native Compose healthcheck", name)
			}
		}
	}
	if err := checkNetworkStack(spec, project); err != nil {
		return err
	}
	// Wepwawet generates no restart policy for a one-shot, which must run to
	// completion exactly once; a declared one would loop it forever while its
	// restarting container keeps reporting a zero exit from the last attempt.
	for _, name := range sortedKeys(project.Services) {
		if completed[name] && project.Services[name].Restart != "" {
			return fmt.Errorf("service %q is depended on with condition service_completed_successfully and cannot declare a restart policy", name)
		}
	}
	return nil
}

// checkUnits accepts the declared units and the inputs they supply to Compose
// interpolation. compose_env carries genuine non-secret product inputs only,
// which this build decides by two properties of the document rather than by
// guessing at a value's secrecy:
//
// An input named after a secret binding's environment name would substitute the
// unit's plaintext into the same variable the target materializes the secret
// into. That is a second, untracked secret-delivery path, exactly what the
// contract rejects when it refuses native Compose secrets.
//
// An input named after one of Compose's or Docker's own control variables, or
// after one of the few names Wepwawet itself puts in the environment it runs
// Compose with, configures the runtime rather than the product. Wepwawet
// derives project names, working directories, materialization paths and
// generated overrides, and a deployment must not turn those mechanics into unit
// inputs. The runtime environment additionally takes precedence over the unit's
// own inputs, so such a name would be silently ignored rather than applied.
func checkUnits(spec Spec) error {
	delivered := map[string]map[string]string{}
	for name := range spec.Units {
		delivered[name] = map[string]string{}
	}
	for _, service := range sortedKeys(spec.Services) {
		for _, binding := range spec.Services[service].Secrets {
			// A structured sink names one variable per part, and each of them
			// is a name a unit input must not collide with.
			if binding.As.Env.Name != "" {
				if reservedAnalyticsEnv(binding.As.Env.Name) {
					return fmt.Errorf("x-wepwawet.services.%s secret %q uses reserved environment name %s",
						service, binding.Use, binding.As.Env.Name)
				}
			}
			for _, variable := range binding.As.Env.Parts {
				if reservedAnalyticsEnv(variable) {
					return fmt.Errorf("x-wepwawet.services.%s secret %q uses reserved environment name %s",
						service, binding.Use, variable)
				}
			}
			for unit, inputs := range delivered {
				if !binding.AppliesTo(spec.Secrets[binding.Use], unit) {
					continue
				}
				if binding.As.Env.Name != "" {
					inputs[binding.As.Env.Name] = binding.Use
				}
				for _, variable := range binding.As.Env.Parts {
					inputs[variable] = binding.Use
				}
			}
		}
	}
	for _, name := range sortedKeys(spec.Units) {
		unit := spec.Units[name]
		where := "x-wepwawet.units." + name
		if err := ValidIdent(name); err != nil {
			return fmt.Errorf("%s: %w", where, err)
		}
		if strings.TrimSpace(unit.Target) == "" {
			return fmt.Errorf("%s has no target", where)
		}
		if err := identity.RequireTargetID(unit.Target); err != nil {
			return fmt.Errorf("%s.target: %w", where, err)
		}
		if unit.State != "" && unit.State != UnitActive && unit.State != UnitRetired {
			return fmt.Errorf("%s.state must be active or retired", where)
		}
		if unit.Freeze != nil {
			if unit.State == UnitRetired {
				return fmt.Errorf("%s.freeze requires an active unit", where)
			}
			if len(unit.Freeze.Revision) != 40 || strings.Trim(unit.Freeze.Revision, "0123456789abcdef") != "" {
				return fmt.Errorf("%s.freeze.revision must be a full lowercase 40-character commit SHA", where)
			}
			if strings.TrimSpace(unit.Freeze.Reason) == "" {
				return fmt.Errorf("%s.freeze.reason must explain why this revision is retained", where)
			}
		}
		if unit.HostApplication == "" {
			if unit.Executor != "" {
				return fmt.Errorf("%s.executor is only valid with host_application", where)
			}
		} else {
			if _, found := spec.HostApplications[unit.HostApplication]; !found {
				return fmt.Errorf("%s.host_application %q is not declared", where, unit.HostApplication)
			}
			if err := ValidIdent(unit.Executor); err != nil {
				return fmt.Errorf("%s.executor: %w", where, err)
			}
			if len(unit.ComposeEnv) > 0 {
				return fmt.Errorf("%s.compose_env is not valid for a host application", where)
			}
			if len(unit.Publications) > 0 {
				return fmt.Errorf("%s.publications is not valid for a loopback host application", where)
			}
		}
		for _, input := range sortedKeys(unit.ComposeEnv) {
			if !envName.MatchString(input) {
				return fmt.Errorf("%s.compose_env.%s is not a valid environment variable name", where, input)
			}
			if strings.HasPrefix(input, "COMPOSE_") || strings.HasPrefix(input, "DOCKER_") || input == "PATH" || input == "HOME" {
				return fmt.Errorf("%s.compose_env.%s names part of the environment Wepwawet runs Compose in; Wepwawet derives runtime mechanics and a unit cannot override them", where, input)
			}
			if reservedAnalyticsEnv(input) {
				return fmt.Errorf("%s.compose_env.%s is reserved for Wepwawet analytics runtime configuration", where, input)
			}
			if secret, collides := delivered[name][input]; collides {
				return fmt.Errorf("%s.compose_env.%s is the environment name secret %q is delivered to; a unit input cannot carry a secret value", where, input, secret)
			}
		}
	}
	return nil
}

func reservedAnalyticsEnv(name string) bool {
	return name == AnalyticsScriptURLEnv || name == AnalyticsWebsiteIDEnv
}

// checkAnalytics keeps the two injected scalar values unambiguous: one service
// of one unit may serve at most one opted-in route, and neither the repository
// nor another materializer may own the reserved environment names.
func checkAnalytics(spec Spec, renders []unitRender) error {
	for _, rendered := range renders {
		for _, service := range rendered.project.Services {
			for name := range service.Environment {
				if reservedAnalyticsEnv(name) {
					where := "Compose"
					if rendered.unit != "" {
						where = "x-wepwawet.units." + rendered.unit
					}
					return fmt.Errorf("%s service %q environment name %s is reserved for Wepwawet analytics runtime configuration",
						where, service.Name, name)
				}
			}
		}
	}
	for _, unitName := range sortedKeys(spec.Units) {
		byService := map[string]string{}
		for _, routeKey := range sortedKeys(spec.Units[unitName].Routes) {
			route := spec.Units[unitName].Routes[routeKey]
			if route.Analytics != "" && route.Analytics != AnalyticsUmami {
				return fmt.Errorf("x-wepwawet.units.%s.routes.%s.analytics must be umami", unitName, routeKey)
			}
			if route.Analytics == "" {
				continue
			}
			if spec.Units[unitName].HostApplication != "" {
				return fmt.Errorf("x-wepwawet.units.%s.routes.%s.analytics is not valid for a host application",
					unitName, routeKey)
			}
			service, _, _ := ParseEndpointRef(routeKey)
			if existing := byService[service]; existing != "" {
				return fmt.Errorf("x-wepwawet.units.%s routes %s and %s both enable analytics for service %s",
					unitName, existing, routeKey, service)
			}
			byService[service] = routeKey
		}
	}
	return nil
}

func checkHostApplications(spec Spec) error {
	for _, name := range sortedKeys(spec.HostApplications) {
		declared := spec.HostApplications[name]
		where := "x-wepwawet.host_applications." + name
		if err := ValidIdent(name); err != nil {
			return fmt.Errorf("%s: %w", where, err)
		}
		if _, found := spec.Services[name]; found {
			return fmt.Errorf("%s is also declared as a Compose service", where)
		}
		pin := declared.Artifact
		if !artifactName.MatchString(pin.Family) || !artifactName.MatchString(pin.Variant) ||
			!artifactVersion.MatchString(pin.Version) {
			return fmt.Errorf("%s.artifact must name an acceptable family, version and variant", where)
		}
		if !digestArtifact.MatchString(pin.Digest) {
			return fmt.Errorf("%s.artifact.digest must be an exact sha256 digest", where)
		}
		if len(declared.Arguments) > 128 {
			return fmt.Errorf("%s.arguments has more than 128 entries", where)
		}
		for index, argument := range declared.Arguments {
			if len(argument) > 4096 || strings.ContainsAny(argument, "\x00\r\n") {
				return fmt.Errorf("%s.arguments[%d] is not a safe process argument", where, index)
			}
		}
		if len(declared.Endpoints) != 1 {
			return fmt.Errorf("%s.endpoints must declare exactly one loopback HTTP endpoint", where)
		}
		for endpoint, value := range declared.Endpoints {
			if err := ValidIdent(endpoint); err != nil {
				return fmt.Errorf("%s.endpoints.%s: %w", where, endpoint, err)
			}
			if value.Protocol != ProtocolHTTP {
				return fmt.Errorf("%s.endpoints.%s must use protocol http", where, endpoint)
			}
			if value.Port < HostApplicationPortMin || value.Port > HostApplicationPortMax {
				return fmt.Errorf("%s.endpoints.%s.port must be in the reserved loopback range %d-%d",
					where, endpoint, HostApplicationPortMin, HostApplicationPortMax)
			}
		}
		health := declared.Healthcheck
		if _, found := declared.Endpoints[health.Endpoint]; !found {
			return fmt.Errorf("%s.healthcheck.endpoint does not name the declared endpoint", where)
		}
		if err := validRoutePath(health.ProbePath()); err != nil && health.ProbePath() != "/" {
			return fmt.Errorf("%s.healthcheck.path: %w", where, err)
		}
		seen := map[int]bool{}
		for _, response := range health.AcceptedResponses() {
			if response < 100 || response > 599 || seen[response] {
				return fmt.Errorf("%s.healthcheck.responses must contain unique HTTP status codes", where)
			}
			seen[response] = true
		}
	}
	return nil
}

// checkInstallations validates typed host-application, agent, and user-configuration declarations.
func checkInstallations(spec Spec) error {
	for _, name := range sortedKeys(spec.Installations) {
		declared := spec.Installations[name]
		where := "x-wepwawet.installations." + name
		if err := ValidIdent(name); err != nil {
			return fmt.Errorf("%s: %w", where, err)
		}
		kinds := 0
		for _, value := range []string{declared.Application, declared.Configuration, declared.UserConfiguration} {
			if value != "" {
				kinds++
			}
		}
		if kinds != 1 {
			return fmt.Errorf("%s must declare exactly one of application, configuration or user_configuration", where)
		}
		if declared.Application != "" {
			if err := ValidIdent(declared.Application); err != nil {
				return fmt.Errorf("%s.application: %w", where, err)
			}
		}
		if declared.Release != "" {
			if declared.Application == "" {
				return fmt.Errorf("%s.release is only valid with application", where)
			}
			release, found := spec.Releases[declared.Release]
			if !found || !release.Group {
				return fmt.Errorf("%s.release must name a grouped release", where)
			}
		}
		if declared.Configuration != "" {
			if err := ValidIdent(declared.Configuration); err != nil {
				return fmt.Errorf("%s.configuration: %w", where, err)
			}
			if len(declared.Capabilities) == 0 {
				return fmt.Errorf("%s.capabilities must name at least one requested capability", where)
			}
			seen := map[string]bool{}
			for _, capability := range declared.Capabilities {
				if err := ValidIdent(capability); err != nil {
					return fmt.Errorf("%s.capabilities: %w", where, err)
				}
				if seen[capability] {
					return fmt.Errorf("%s.capabilities repeats %q", where, capability)
				}
				seen[capability] = true
			}
		} else if len(declared.Capabilities) != 0 {
			return fmt.Errorf("%s.capabilities is only valid with configuration", where)
		}
		if declared.UserConfiguration != "" {
			if err := ValidIdent(declared.UserConfiguration); err != nil {
				return fmt.Errorf("%s.user_configuration: %w", where, err)
			}
		}
		if declared.UserConfiguration != "" && len(declared.Bindings) != 0 {
			return fmt.Errorf("%s.bindings is not valid with user_configuration", where)
		}
		if declared.RestartOnUpdate && declared.Application == "" {
			return fmt.Errorf("%s.restart_on_update is only valid with application", where)
		}
		if len(declared.Secrets) != 0 && declared.Application == "" && declared.Configuration == "" {
			return fmt.Errorf("%s.secrets is only valid with application or configuration", where)
		}
		for _, alias := range sortedKeys(declared.Secrets) {
			if err := ValidSecretID(alias); err != nil {
				return fmt.Errorf("%s.secrets alias %q: %w", where, alias, err)
			}
			if declared.Secrets[alias] == "" {
				return fmt.Errorf("%s.secrets.%s must name a declared secret", where, alias)
			}
		}
		bindings := map[string]bool{}
		for _, binding := range declared.Bindings {
			if bindings[binding] {
				return fmt.Errorf("%s.bindings repeats %q", where, binding)
			}
			bindings[binding] = true
			switch {
			case declared.Configuration != "" && (binding == BindingOneDev || binding == BindingSSHInfraAdmin):
			case declared.Configuration != "":
				return fmt.Errorf("%s.bindings contains unsupported binding %q", where, binding)
			case binding == BindingOneDev || binding == BindingSSHInfraAdmin:
				return fmt.Errorf("%s.bindings contains binding %q, which is not valid for host application %q",
					where, binding, declared.Application)
			default:
				return fmt.Errorf("%s.bindings contains unsupported binding %q", where, binding)
			}
		}
		if err := ValidIdent(declared.Target); err != nil {
			return fmt.Errorf("%s.target: %w", where, err)
		}
		if err := ValidIdent(declared.Executor); err != nil {
			return fmt.Errorf("%s.executor: %w", where, err)
		}
		if declared.State != "" && declared.State != InstallationActive &&
			declared.State != InstallationRetired {
			return fmt.Errorf("%s.state must be active or retired", where)
		}
	}
	return nil
}

// PersonalSSHPrincipal names one person's access from one source executor.
// keyID is the certificate audit identity, <executor>@<target>. Destination
// servers authorize this exact value per account; owners contain no dot, so
// two different pairs never share a principal.
func PersonalSSHPrincipal(owner, keyID string) string {
	return "nostreka-personal." + owner + "." + keyID
}

func checkCredentials(spec Spec) error {
	for _, name := range sortedKeys(spec.Credentials) {
		declared := spec.Credentials[name]
		where := "x-wepwawet.credentials." + name
		if err := ValidIdent(name); err != nil {
			return fmt.Errorf("%s: %w", where, err)
		}
		switch declared.Binding {
		case BindingSSHComputerUse:
			if err := ValidIdent(declared.Owner); err != nil {
				return fmt.Errorf("%s.owner: %w", where, err)
			}
		case BindingSSHPersonal:
			// The fleet SSH policy decides which owner and executor are approved.
			if err := ValidIdent(declared.Owner); err != nil {
				return fmt.Errorf("%s.owner: %w", where, err)
			}
			if declared.Consumer != nil {
				return fmt.Errorf("%s.consumer is not valid with %s", where, BindingSSHPersonal)
			}
		default:
			return fmt.Errorf("%s.binding must be %q or %q", where, BindingSSHComputerUse, BindingSSHPersonal)
		}
		if err := ValidIdent(declared.Target); err != nil {
			return fmt.Errorf("%s.target: %w", where, err)
		}
		if err := ValidIdent(declared.Executor); err != nil {
			return fmt.Errorf("%s.executor: %w", where, err)
		}
		if declared.State != "" && declared.State != InstallationActive && declared.State != InstallationRetired {
			return fmt.Errorf("%s.state must be active or retired", where)
		}
		if declared.Consumer != nil {
			consumer := declared.Consumer
			if _, ok := spec.Units[consumer.Unit]; !ok {
				return fmt.Errorf("%s.consumer.unit %q is not declared", where, consumer.Unit)
			}
			if _, ok := spec.Services[consumer.Service]; !ok {
				return fmt.Errorf("%s.consumer.service %q is not declared", where, consumer.Service)
			}
			if !path.IsAbs(consumer.Target) || path.Clean(consumer.Target) != consumer.Target {
				return fmt.Errorf("%s.consumer.target must be a clean absolute container path", where)
			}
			if !strings.HasSuffix(consumer.Target, "/.config/wepwawet/bindings/"+BindingSSHComputerUse) {
				return fmt.Errorf("%s.consumer.target must be an isolated %s binding directory", where, BindingSSHComputerUse)
			}
			if spec.Units[consumer.Unit].Target != declared.Target {
				return fmt.Errorf("%s.consumer must be on credential target %q", where, declared.Target)
			}
		}
	}
	consumers := map[string]string{}
	for name, declared := range spec.Credentials {
		if declared.Consumer == nil {
			continue
		}
		key := declared.Consumer.Unit + "\x00" + declared.Consumer.Service + "\x00" + declared.Consumer.Target
		if previous := consumers[key]; previous != "" {
			return fmt.Errorf("credentials %s and %s mount the same service target", previous, name)
		}
		consumers[key] = name
	}
	return nil
}

func checkCredentialMounts(spec Spec, renders []unitRender) error {
	projects := make(map[string]*types.Project, len(renders))
	for _, rendered := range renders {
		projects[rendered.unit] = rendered.project
	}
	for _, name := range sortedKeys(spec.Credentials) {
		declared := spec.Credentials[name]
		if declared.Consumer == nil {
			continue
		}
		consumer := declared.Consumer
		project, ok := projects[consumer.Unit]
		if !ok {
			continue // checkCredentials reports the undeclared unit
		}
		for _, mount := range project.Services[consumer.Service].Volumes {
			if mount.Target == consumer.Target || strings.HasPrefix(mount.Target+"/", consumer.Target+"/") ||
				strings.HasPrefix(consumer.Target+"/", mount.Target+"/") {
				return fmt.Errorf("x-wepwawet.credentials.%s.consumer.target overlaps an authored service volume", name)
			}
		}
	}
	return nil
}

func checkEndpointProtocols(spec Spec) error {
	for _, name := range sortedKeys(spec.Services) {
		for _, endpoint := range sortedKeys(spec.Services[name].Endpoints) {
			if err := validProtocol(spec.Services[name].Endpoints[endpoint].Protocol); err != nil {
				return fmt.Errorf("x-wepwawet.services.%s.endpoints.%s %w", name, endpoint, err)
			}
		}
	}
	for _, name := range sortedKeys(spec.HostApplications) {
		for _, endpoint := range sortedKeys(spec.HostApplications[name].Endpoints) {
			if err := validProtocol(spec.HostApplications[name].Endpoints[endpoint].Protocol); err != nil {
				return fmt.Errorf("x-wepwawet.host_applications.%s.endpoints.%s %w", name, endpoint, err)
			}
		}
	}
	return nil
}

func validRoutePath(prefix string) error {
	if prefix == "" {
		return nil
	}
	switch {
	case !path.IsAbs(prefix):
		return fmt.Errorf("path %q must be an absolute prefix", prefix)
	case path.Clean(prefix) != prefix:
		return fmt.Errorf("path %q must be clean: no ., .., repeated or trailing separators", prefix)
	case prefix == "/":
		return errors.New("path / is the pathless binding; omit path instead")
	case !routePath.MatchString(prefix):
		return fmt.Errorf("path %q must contain only URL path characters; Caddyfile syntax is not allowed", prefix)
	}
	return nil
}

func validRouteTLS(policy, exposure string) error {
	switch policy {
	case "":
		return nil
	case TLSPublic:
		if exposure != ExposurePrivate {
			return errors.New("tls: public is only valid on a private route")
		}
		return nil
	default:
		return fmt.Errorf("unsupported tls %q; this build implements public", policy)
	}
}

func validRouteMonitor(monitor *Monitor) error {
	if monitor == nil {
		return nil
	}
	if monitor.Path != "" {
		if !path.IsAbs(monitor.Path) {
			return fmt.Errorf("monitor path %q must be absolute", monitor.Path)
		}
		if path.Clean(monitor.Path) != monitor.Path {
			return fmt.Errorf("monitor path %q must be clean: no ., .., repeated or trailing separators", monitor.Path)
		}
	}
	seen := map[int]bool{}
	for _, status := range monitor.Responses {
		if status < 100 || status > 599 {
			return fmt.Errorf("monitor response %d must be an HTTP status from 100 to 599", status)
		}
		if seen[status] {
			return fmt.Errorf("monitor response %d is repeated", status)
		}
		seen[status] = true
	}
	return nil
}

// checkPathScopedHosts requires a pathless remainder whenever a host has
// any non-empty path binding, including the one-binding case, so Caddy has
// somewhere to send unmatched requests.
func checkPathScopedHosts(owner map[string]hostBinding, unit string) error {
	for host, binding := range owner {
		if binding.unit != unit || !binding.route {
			continue
		}
		hasPath := false
		for prefix := range binding.paths {
			if prefix != "" {
				hasPath = true
				break
			}
		}
		if hasPath && binding.paths[""] == "" {
			return fmt.Errorf("host %q has path-scoped routes and needs one pathless binding", host)
		}
	}
	return nil
}

func checkSharedHostAliases(spec Spec) error {
	type first struct {
		aliases string
		monitor string
		where   string
	}
	seen := map[string]first{}
	for _, unitName := range sortedKeys(spec.Units) {
		unit := spec.Units[unitName]
		if unit.State == UnitRetired {
			continue
		}
		for _, key := range sortedKeys(unit.Routes) {
			route := unit.Routes[key]
			where := fmt.Sprintf("x-wepwawet.units.%s.routes.%s", unitName, key)
			id := unitName + "\x00" + route.Host
			aliases := aliasSetKey(route.Aliases)
			monitor := monitorKey(route)
			if existing, ok := seen[id]; ok {
				if existing.aliases != aliases {
					return fmt.Errorf("%s: host %q must declare the same aliases as %s", where, route.Host, existing.where)
				}
				if existing.monitor != monitor {
					return fmt.Errorf("%s: host %q must declare the same monitor as %s", where, route.Host, existing.where)
				}
				continue
			}
			seen[id] = first{aliases: aliases, monitor: monitor, where: where}
		}
	}
	return nil
}

func monitorKey(route Route) string {
	responses := route.MonitorResponses()
	parts := make([]string, len(responses))
	for i, status := range responses {
		parts[i] = strconv.Itoa(status)
	}
	return route.MonitorPath() + "\x00" + strings.Join(parts, ",")
}

func aliasSetKey(aliases []string) string {
	copied := append([]string(nil), aliases...)
	sort.Strings(copied)
	return strings.Join(copied, "\n")
}

func validProtocol(protocol string) error {
	if protocol == "" {
		return errors.New("has no protocol")
	}
	switch protocol {
	case ProtocolHTTP, ProtocolH2C, ProtocolTCP, ProtocolUDP:
		return nil
	default:
		return errors.New("protocol must be http, h2c, tcp or udp")
	}
}

// hostBinding records which unit already named a hostname and whether that
// binding was a route. Several publications and path-scoped routes of the
// same unit may share a name; another unit may not.
type hostBinding struct {
	unit     string
	where    string
	route    bool
	exposure string
	tls      string
	paths    map[string]string
}

func claimHost(owner map[string]hostBinding, host, unit, where, exposure string, route bool) error {
	return claimHostBinding(owner, host, unit, where, exposure, "", "", route)
}

func claimHostBinding(owner map[string]hostBinding, host, unit, where, exposure, tls, pathPrefix string, route bool) error {
	taken, duplicate := owner[host]
	if !duplicate {
		paths := map[string]string{}
		if route {
			paths[pathPrefix] = where
		}
		owner[host] = hostBinding{unit: unit, where: where, route: route, exposure: exposure, tls: tls, paths: paths}
		return nil
	}
	if taken.unit != unit {
		kind := "bound"
		if taken.route {
			kind = "routed"
		}
		return fmt.Errorf("%s: host %q is already %s by %s", where, host, kind, taken.where)
	}
	if taken.exposure != exposure {
		return fmt.Errorf("%s: host %q cannot mix %s and %s exposure", where, host, taken.exposure, exposure)
	}
	if route && taken.route {
		if taken.tls != tls {
			return fmt.Errorf("%s: host %q cannot mix tls %q and %q", where, host, taken.tls, tls)
		}
		if _, exists := taken.paths[pathPrefix]; exists {
			if pathPrefix == "" {
				return fmt.Errorf("%s: host %q is already routed by %s", where, host, taken.paths[""])
			}
			return fmt.Errorf("%s: path %q is already routed on host %q by %s", where, pathPrefix, host, taken.paths[pathPrefix])
		}
		if pathPrefix == "" {
			for existing, claimed := range taken.paths {
				if existing == "" {
					return fmt.Errorf("%s: host %q is already routed by %s", where, host, claimed)
				}
			}
		} else if taken.paths[""] != "" && len(taken.paths) == 1 {
			// a single pathless route already owns the host; another path is
			// the second binding and is allowed beside it.
		}
		taken.paths[pathPrefix] = where
		taken.where = where
		owner[host] = taken
		return nil
	}
	if route {
		taken.route = true
		taken.where = where
		taken.tls = tls
		if taken.paths == nil {
			taken.paths = map[string]string{}
		}
		taken.paths[pathPrefix] = where
		owner[host] = taken
	}
	return nil
}

// checkBindings accepts every route and publication of the document. An http
// or h2c endpoint is bound only by routes and a tcp or udp endpoint only by
// publications. Several publications and path-scoped routes of the same unit
// may share a hostname; another unit may not. A publication serves the
// endpoint's own port on its private or public exposure. Retired units are
// validated but do not occupy listener or hostname occupancy.
func checkBindings(spec Spec) error {
	if err := checkSharedHostAliases(spec); err != nil {
		return err
	}
	owner := map[string]hostBinding{}
	claimed := map[string]string{}
	for _, unitName := range sortedKeys(spec.Units) {
		unit := spec.Units[unitName]
		occupy := unit.State != UnitRetired
		for _, key := range sortedKeys(unit.Routes) {
			route := unit.Routes[key]
			where := fmt.Sprintf("x-wepwawet.units.%s.routes.%s", unitName, key)
			service, endpoint, err := ParseEndpointRef(key)
			if err != nil {
				return fmt.Errorf("%s must be service.endpoint", where)
			}
			declared, err := lookupEndpoint(spec, service, endpoint, where)
			if err != nil {
				return err
			}
			if unit.HostApplication != "" && service != unit.HostApplication {
				return fmt.Errorf("%s must bind the unit's host application %q", where, unit.HostApplication)
			}
			if unit.HostApplication == "" {
				if _, host := spec.HostApplications[service]; host {
					return fmt.Errorf("%s binds a host application from a Compose unit", where)
				}
			}
			if declared.Protocol != ProtocolHTTP && declared.Protocol != ProtocolH2C {
				return fmt.Errorf("%s can only bind an http or h2c endpoint", where)
			}
			if err := validRoutePath(route.Path); err != nil {
				return fmt.Errorf("%s: %w", where, err)
			}
			if err := validRouteTLS(route.TLS, route.Exposure); err != nil {
				return fmt.Errorf("%s: %w", where, err)
			}
			if err := validRouteMonitor(route.Monitor); err != nil {
				return fmt.Errorf("%s: %w", where, err)
			}
			switch route.Exposure {
			case ExposurePrivate:
				if err := ValidPrivateRouteHost(route.Host); err != nil {
					return fmt.Errorf("%s: %w", where, err)
				}
				if owner, ok := instance.Current().ExtraPrivateWildcardOwner(route.Host); ok && owner != "" && spec.Deployment != owner {
					return fmt.Errorf("%s: host %q belongs to deployment %s", where, route.Host, owner)
				}
				if IsWildcard(route.Host) && route.TLS != TLSPublic {
					return fmt.Errorf("%s: a private wildcard route requires tls: public", where)
				}
				for _, alias := range route.Aliases {
					if err := ValidPrivateRouteHost(alias); err != nil {
						return fmt.Errorf("%s: %w", where, err)
					}
					if alias != "*."+route.Host {
						return fmt.Errorf("%s: private alias %q must be the single-label wildcard sibling *.%s", where, alias, route.Host)
					}
					if route.TLS != TLSPublic {
						return fmt.Errorf("%s: a private wildcard route requires tls: public", where)
					}
				}
			case ExposurePublic:
				for _, host := range route.Hosts() {
					if err := ValidPublicRouteHost(host); err != nil {
						return fmt.Errorf("%s: %w", where, err)
					}
				}
			default:
				return fmt.Errorf("%s has unsupported exposure %q; this build implements private and public",
					where, route.Exposure)
			}
			if occupy {
				for _, host := range route.Hosts() {
					if err := claimHostBinding(owner, host, unitName, where, route.Exposure, route.TLS, route.Path, true); err != nil {
						return err
					}
				}
			}
		}
		if occupy {
			if err := checkPathScopedHosts(owner, unitName); err != nil {
				return err
			}
		}
		for _, key := range sortedKeys(unit.Publications) {
			publication := unit.Publications[key]
			where := fmt.Sprintf("x-wepwawet.units.%s.publications.%s", unitName, key)
			service, endpoint, err := ParseEndpointRef(key)
			if err != nil {
				return fmt.Errorf("%s must be service.endpoint", where)
			}
			declared, err := lookupEndpoint(spec, service, endpoint, where)
			if err != nil {
				return err
			}
			if declared.Protocol != ProtocolTCP && declared.Protocol != ProtocolUDP {
				return fmt.Errorf("%s can only bind a tcp or udp endpoint", where)
			}
			switch publication.Exposure {
			case ExposurePrivate:
				if err := ValidPrivateHost(publication.Host); err != nil {
					return fmt.Errorf("%s: %w", where, err)
				}
			case ExposurePublic:
				if err := ValidPublicHost(publication.Host); err != nil {
					return fmt.Errorf("%s: %w", where, err)
				}
			default:
				return fmt.Errorf("%s has unsupported exposure %q; this build implements private and public",
					where, publication.Exposure)
			}
			if reason, reserved := ReservedListener(declared.Protocol, declared.Port); reserved {
				return fmt.Errorf("%s: %s/%d is reserved (%s)", where, declared.Protocol, declared.Port, reason)
			}
			if occupy {
				listener := unit.Target + "/" + declared.Protocol + "/" + strconv.Itoa(declared.Port)
				if taken, duplicate := claimed[listener]; duplicate {
					return fmt.Errorf("%s: listener %s/%d on %s is already published by %s",
						where, declared.Protocol, declared.Port, unit.Target, taken)
				}
				claimed[listener] = where
				if err := claimHost(owner, publication.Host, unitName, where, publication.Exposure, false); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

func lookupEndpoint(spec Spec, service, endpoint, where string) (Endpoint, error) {
	declared, hasService := spec.Services[service]
	if hasService {
		bound, hasEndpoint := declared.Endpoints[endpoint]
		if !hasEndpoint {
			return Endpoint{}, fmt.Errorf("%s does not name a declared endpoint", where)
		}
		return bound, nil
	}
	host, hasService := spec.HostApplications[service]
	if !hasService {
		return Endpoint{}, fmt.Errorf("%s does not name a declared endpoint", where)
	}
	bound, hasEndpoint := host.Endpoints[endpoint]
	if !hasEndpoint {
		return Endpoint{}, fmt.Errorf("%s does not name a declared endpoint", where)
	}
	return bound, nil
}

func unitListeners(spec Spec, unitName string) []Listener {
	unit := spec.Units[unitName]
	if unit.State == UnitRetired {
		return nil
	}
	var out []Listener
	for _, key := range sortedKeys(unit.Publications) {
		service, endpoint, err := ParseEndpointRef(key)
		if err != nil {
			continue
		}
		declared, err := lookupEndpoint(spec, service, endpoint, "")
		if err != nil {
			continue
		}
		out = append(out, Listener{Protocol: declared.Protocol, Port: declared.Port})
	}
	return out
}

// checkBackups enforces exact coverage: every durable top-level named volume
// has exactly one declaration, and every declaration names a volume that
// exists. Catalog policy existence is not a document property; revision
// acceptance checks it against the applied catalog in one transaction.
func checkBackups(spec Spec, project *types.Project) error {
	covered := map[string]string{}
	coveredDatabase := map[string]string{}
	for _, id := range sortedKeys(spec.Backups) {
		declared := spec.Backups[id]
		where := "x-wepwawet.backups." + id
		if err := ValidIdent(id); err != nil {
			return fmt.Errorf("%s: %w", where, err)
		}
		volume := strings.TrimSpace(declared.Source.Volume)
		alias := strings.TrimSpace(declared.Source.Database)
		switch {
		case volume == "" && alias == "":
			return fmt.Errorf("%s.source needs a volume or a database; this build supports no other source", where)
		case volume != "" && alias != "":
			return fmt.Errorf("%s.source names both a volume and a database; a declaration covers exactly one source", where)
		case alias != "":
			if err := checkDatabaseBackup(spec, where, id, alias, declared, coveredDatabase); err != nil {
				return err
			}
			continue
		}
		if _, found := project.Volumes[volume]; !found {
			return fmt.Errorf("%s.source.volume %q is not a top-level Compose volume", where, volume)
		}
		if other, duplicate := covered[volume]; duplicate {
			return fmt.Errorf("%s and %s both cover volume %q; a volume has exactly one declaration",
				"x-wepwawet.backups."+other, where, volume)
		}
		covered[volume] = id
		if err := checkBackupPolicy(where, declared); err != nil {
			return err
		}
		if !volumeMounted(project, volume) {
			return fmt.Errorf("%s.source.volume %q is never mounted by a service; Compose creates only mounted volumes, so this declaration would cover a volume that never exists", where, volume)
		}
	}
	for _, name := range sortedKeys(project.Volumes) {
		volume := project.Volumes[name]
		if volume.External {
			return fmt.Errorf("volume %q is external; this build cannot own or cover it", name)
		}
		if volume.Name != project.Name+"_"+name {
			return fmt.Errorf("volume %q sets a custom Compose volume name; Wepwawet owns the runtime name", name)
		}
		if volume.Driver != "" && volume.Driver != "local" {
			return fmt.Errorf("volume %q sets driver %q; Wepwawet-owned volumes use Docker's local driver", name, volume.Driver)
		}
		if len(volume.DriverOpts) > 0 {
			return fmt.Errorf("volume %q sets driver_opts; the target owns volume backing paths and driver options", name)
		}
		for label := range volume.Labels {
			if strings.HasPrefix(label, "com.wepwawet.") {
				return fmt.Errorf("volume %q sets reserved label %q; the target owns Wepwawet volume metadata", name, label)
			}
		}
		if _, found := covered[name]; !found {
			return fmt.Errorf("volume %q has no backup declaration; declare a policy or `policy: none`", name)
		}
	}
	return nil
}

// checkDatabaseBackup accepts a database declaration: it names a declared
// import alias, covers it exactly once, and states no consistency mode. Whether
// that import really resolves to a database export is a producer fact, so
// revision acceptance completes the coverage rule; the document proves what it
// can on its own.
func checkDatabaseBackup(spec Spec, where, id, alias string, declared Backup, covered map[string]string) error {
	imported, found := spec.Secrets[alias]
	if !found || imported.Source.Kind != SourceImport {
		return fmt.Errorf("%s.source.database %q is not an imported secret alias", where, alias)
	}
	if other, duplicate := covered[alias]; duplicate {
		return fmt.Errorf("%s and %s both cover database %q; an imported database has exactly one declaration",
			"x-wepwawet.backups."+other, where, alias)
	}
	covered[alias] = id
	if declared.Consistency != "" {
		return fmt.Errorf("%s covers a database and must not declare consistency; an online logical dump is the only mode it has", where)
	}
	if declared.Policy != PolicyNone && !ValidExecutableBackupPolicy(declared.Policy) {
		return fmt.Errorf("%s.policy must be standard, short-sftp or none", where)
	}
	return nil
}

// volumeMounted reports whether any service mounts the named top-level volume,
// which is the only way Compose ever creates it.
func volumeMounted(project *types.Project, volume string) bool {
	for _, service := range project.Services {
		for _, mount := range service.Volumes {
			if mount.Type == "volume" && mount.Source == volume {
				return true
			}
		}
	}
	return false
}

// checkVolumes accepts every placement declaration: the named volume must be
// an existing top-level non-external Compose volume — the same kind exact
// backup coverage governs — and the storage class must be one this build
// implements. Placement is deployment-wide and applies to every unit, like
// the backup coverage it stays consistent with.
//
// The class is decided before the owner, so `owner` on a volume this build
// does not place on bulk storage is rejected by the class itself: there is no
// placement without `storage: bulk` and therefore no backing directory whose
// owner Wepwawet could set.
func checkVolumes(spec Spec, project *types.Project) error {
	for _, name := range sortedKeys(spec.Volumes) {
		declared := spec.Volumes[name]
		where := "x-wepwawet.volumes." + name
		if err := ValidVolumeName(name); err != nil {
			return fmt.Errorf("%s: %w", where, err)
		}
		volume, found := project.Volumes[name]
		if !found {
			return fmt.Errorf("%s does not name a top-level Compose volume", where)
		}
		if volume.External {
			return fmt.Errorf("%s names an external volume; this build cannot own or place it", where)
		}
		if declared.Storage != StorageBulk {
			return fmt.Errorf("%s.storage must be %q; this build implements no other storage class",
				where, StorageBulk)
		}
		if declared.Owner != "" {
			if _, _, err := ValidVolumeOwner(declared.Owner); err != nil {
				return fmt.Errorf("%s: %w", where, err)
			}
		}
	}
	return nil
}

// checkBackupPolicy accepts a catalog policy with a volume consistency mode
// this build implements, or the explicit no-backup decision, which carries no
// consistency because it executes nothing.
func checkBackupPolicy(where string, declared Backup) error {
	if declared.Policy == PolicyNone {
		if declared.Consistency != "" {
			return fmt.Errorf("%s declares policy: none and must not declare consistency", where)
		}
		return nil
	}
	if !ValidExecutableBackupPolicy(declared.Policy) {
		return fmt.Errorf("%s.policy must be standard, short-sftp or none", where)
	}
	if !ValidVolumeConsistency(declared.Consistency) {
		return fmt.Errorf("%s needs consistency: live, stopped, stalwart or sqlite", where)
	}
	return nil
}

// checkSecrets enforces the owned-secret and import rules this build implements.
// Cross-deployment grant existence is checked at revision acceptance; this pass
// only decides what the document itself can prove.
func checkSecrets(spec Spec) error {
	var validationErrors []error
	for _, id := range sortedKeys(spec.Secrets) {
		if err := ValidSecretID(id); err != nil {
			validationErrors = append(validationErrors, fmt.Errorf("x-wepwawet.secrets.%s: %w", id, err))
		}
		declared := spec.Secrets[id]
		if declared.Units != nil {
			where := "x-wepwawet.secrets." + id + ".units"
			if declared.Source.Kind != SourceImport {
				validationErrors = append(validationErrors, fmt.Errorf("%s is only valid on an import", where))
			}
			if err := checkSecretUnits(spec, where, declared.Units); err != nil {
				validationErrors = append(validationErrors, err)
			}
		}
		if declared.Source.Kind != SourceGlobal && strings.HasPrefix(declared.Source.ID, "global/") {
			validationErrors = append(validationErrors, fmt.Errorf("x-wepwawet.secrets.%s references platform-owned %s through a non-global source",
				id, declared.Source.ID))
		}
		if declared.State != "" && declared.State != SecretActive && declared.State != SecretRetired {
			validationErrors = append(validationErrors, fmt.Errorf("x-wepwawet.secrets.%s.state must be active or retired", id))
		}
		if declared.Export != nil && declared.Type != TypeServiceEndpoint && len(declared.Export.Capabilities) > 0 {
			validationErrors = append(validationErrors, fmt.Errorf("x-wepwawet.secrets.%s.export.capabilities is only valid on a service_endpoint", id))
		}
		if declared.Validates != "" && declared.Source.Kind != SourceImport {
			validationErrors = append(validationErrors, fmt.Errorf("x-wepwawet.secrets.%s.validates is only valid on an import of an oidc issuer capability", id))
		}
		if err := checkSecretShapeFields(id, declared); err != nil {
			validationErrors = append(validationErrors, err)
		}
		var err error
		switch declared.Source.Kind {
		case SourceGenerated:
			err = checkOwnedSecret(spec, id, declared)
		case SourceImport:
			err = checkImportSecret(spec, id, declared)
		case SourceGlobal:
			err = checkGlobalSecret(id, declared)
		case SourceDynamic:
			err = checkDynamicSecret(spec, id, declared)
		case SourceIssued:
			err = checkIssuedSecret(spec, id, declared)
		case SourceSupplied:
			err = checkSuppliedSecret(id, declared)
		default:
			err = fmt.Errorf("x-wepwawet.secrets.%s.source.kind must be generated, import, global, dynamic, issued or supplied in this build", id)
		}
		if err != nil {
			validationErrors = append(validationErrors, err)
		}
	}

	bound := map[string]bool{}
	boundIn := map[string]map[string]bool{}
	units := sortedKeys(spec.Units)
	if len(units) == 0 {
		units = []string{""}
	}
	for _, service := range sortedKeys(spec.Services) {
		if len(spec.Services[service].Secrets) > 0 {
			if err := validPathElement(service); err != nil {
				validationErrors = append(validationErrors, fmt.Errorf("x-wepwawet.services.%s: %w", service, err))
			}
		}
		used := map[string]map[string]bool{}
		for index, binding := range spec.Services[service].Secrets {
			where := fmt.Sprintf("x-wepwawet.services.%s.secrets[%d]", service, index)
			declared, found := spec.Secrets[binding.Use]
			if !found {
				validationErrors = append(validationErrors, fmt.Errorf("%s uses %q, which is not a declared secret", where, binding.Use))
				continue
			}
			if declared.Source.Kind == SourceSupplied {
				validationErrors = append(validationErrors, fmt.Errorf("%s uses %q, a supplied password that is delivered only to installations", where, binding.Use))
				continue
			}
			if binding.Units != nil {
				if err := checkSecretUnits(spec, where+".units", binding.Units); err != nil {
					validationErrors = append(validationErrors, err)
				}
			}
			sinks := map[string]bool{}
			if err := checkBindingSink(where, binding, declared, sinks); err != nil {
				validationErrors = append(validationErrors, err)
			}
			applies := false
			for _, unit := range units {
				if !binding.AppliesTo(declared, unit) {
					continue
				}
				applies = true
				if boundIn[binding.Use] == nil {
					boundIn[binding.Use] = map[string]bool{}
				}
				boundIn[binding.Use][unit] = true
				if used[unit] == nil {
					used[unit] = map[string]bool{}
				}
				for _, sink := range sortedKeys(sinks) {
					if err := claimSink(where, used[unit], sink); err != nil {
						validationErrors = append(validationErrors, err)
					}
				}
			}
			if !applies && (binding.Units != nil || declared.Units != nil) {
				validationErrors = append(validationErrors, fmt.Errorf("%s does not select any unit allowed by import %q", where, binding.Use))
			}
			if err := checkRequestedCapabilities(where, binding, declared); err != nil {
				validationErrors = append(validationErrors, err)
			}
			if !binding.OnChange.Redeploy {
				validationErrors = append(validationErrors, fmt.Errorf("%s needs an explicit on_change", where))
			}
			bound[binding.Use] = true
		}
	}
	for _, name := range sortedKeys(spec.Installations) {
		for _, alias := range sortedKeys(spec.Installations[name].Secrets) {
			id := spec.Installations[name].Secrets[alias]
			where := fmt.Sprintf("x-wepwawet.installations.%s.secrets.%s", name, alias)
			declared, found := spec.Secrets[id]
			switch {
			case !found:
				validationErrors = append(validationErrors, fmt.Errorf("%s uses %q, which is not a declared secret", where, id))
			case declared.Source.Kind != SourceSupplied && declared.Source.Kind != SourceImport:
				validationErrors = append(validationErrors, fmt.Errorf(
					"%s uses %q, which is neither a supplied password nor an imported one", where, id))
			case declared.Units != nil || isSiblingImport(spec, declared):
				validationErrors = append(validationErrors, fmt.Errorf("%s uses %q, which is scoped to Compose units", where, id))
			default:
				// An installation alias is a binding, so it keeps its secret
				// active exactly as a service binding does. The producer owns an
				// import's type, so only the store can refuse one that resolves
				// to something an installation cannot receive.
				bound[id] = true
			}
		}
	}
	// Lifecycle state and bindings must agree: an active resource is one a
	// service or installation actually consumes, and retirement is exactly the
	// state in which nothing binds it any more.
	for _, id := range sortedKeys(spec.Secrets) {
		declared := spec.Secrets[id]
		retired := declared.Lifecycle() == SecretRetired
		if !retired && isSiblingImport(spec, declared) {
			_, producerUnit, producerSecret, _ := ParseImportRef(declared.Source.ID)
			if boundIn[id][producerUnit] {
				validationErrors = append(validationErrors, fmt.Errorf("x-wepwawet.secrets.%s must not be bound to its producer unit %q", id, producerUnit))
			}
			if !boundIn[producerSecret][producerUnit] {
				validationErrors = append(validationErrors, fmt.Errorf("x-wepwawet.secrets.%s names export %q with no binding on producer unit %q", id, producerSecret, producerUnit))
			}
		}
		producerExport := declared.Type == TypeServiceEndpoint || declared.Type == TypeDatabaseCredentials ||
			declared.Type == TypeOIDCClient
		switch {
		case producerExport && bound[id]:
			validationErrors = append(validationErrors, fmt.Errorf("x-wepwawet.secrets.%s is a %s and cannot be bound on the producer; consumers import it", id, declared.Type))
		case !retired && !bound[id] && !producerExport:
			validationErrors = append(validationErrors, fmt.Errorf("x-wepwawet.secrets.%s has no binding; declare state: retired to withdraw it", id))
		case retired && bound[id]:
			validationErrors = append(validationErrors, fmt.Errorf("x-wepwawet.secrets.%s is retired and must have no remaining binding", id))
		}
	}
	return errors.Join(validationErrors...)
}

func checkSecretUnits(spec Spec, where string, units []string) error {
	if len(units) == 0 {
		return fmt.Errorf("%s must list at least one Compose unit", where)
	}
	seen := map[string]bool{}
	for _, unit := range units {
		placement, exists := spec.Units[unit]
		if !exists || placement.HostApplication != "" {
			return fmt.Errorf("%s names undeclared Compose unit %q", where, unit)
		}
		if seen[unit] {
			return fmt.Errorf("%s lists unit %q twice", where, unit)
		}
		seen[unit] = true
	}
	return nil
}

func isSiblingImport(spec Spec, declared Secret) bool {
	if declared.Source.Kind != SourceImport {
		return false
	}
	deployment, unit, _, err := ParseImportRef(declared.Source.ID)
	return err == nil && deployment == spec.Deployment && unit != ""
}

// checkSecretShapeFields rejects inert desired state. Imports may request
// database extensions or OIDC consumer parameters because the producer's type
// is resolved in the store; an OIDC issuer owns its system identity. Every
// other declaration must keep fields belonging to those shapes empty.
func checkSecretShapeFields(id string, declared Secret) error {
	where := "x-wepwawet.secrets." + id
	if declared.Source.Kind == SourceImport {
		if declared.present["system_user"] || declared.present["public_key"] || declared.present["login_policy"] {
			return fmt.Errorf("%s must not declare system_user, public_key or login_policy; those belong on the oidc issuer", where)
		}
		databaseParameters := declared.present["extensions"]
		oidcParameters := declared.present["application_type"] || declared.present["confidential"] || declared.present["redirects"] ||
			declared.present["post_logout"] ||
			declared.present["roles"] || declared.present["validates"]
		if databaseParameters && oidcParameters {
			return fmt.Errorf("%s cannot mix database extensions with oidc client parameters", where)
		}
		return nil
	}
	var validationErrors []error
	if declared.present["extensions"] {
		validationErrors = append(validationErrors, fmt.Errorf("%s.extensions is only valid on a database import", where))
	}
	if declared.present["application_type"] {
		validationErrors = append(validationErrors, fmt.Errorf("%s.application_type is only valid on an oidc client import", where))
	}
	if declared.present["confidential"] {
		validationErrors = append(validationErrors, fmt.Errorf("%s.confidential is only valid on an oidc client import", where))
	}
	if declared.present["redirects"] {
		validationErrors = append(validationErrors, fmt.Errorf("%s.redirects is only valid on an oidc client import", where))
	}
	if declared.present["post_logout"] {
		validationErrors = append(validationErrors, fmt.Errorf("%s.post_logout is only valid on an oidc client import", where))
	}
	if declared.present["roles"] {
		validationErrors = append(validationErrors, fmt.Errorf("%s.roles is only valid on an oidc client import", where))
	}
	oidcIssuer := declared.Source.Kind == SourceIssued && declared.Type == TypeOIDCClient
	if !oidcIssuer && declared.present["system_user"] {
		validationErrors = append(validationErrors, fmt.Errorf("%s.system_user is only valid on an oidc issuer", where))
	}
	if !oidcIssuer && declared.present["public_key"] {
		validationErrors = append(validationErrors, fmt.Errorf("%s.public_key is only valid on an oidc issuer", where))
	}
	if !oidcIssuer && declared.present["login_policy"] {
		validationErrors = append(validationErrors, fmt.Errorf("%s.login_policy is only valid on an oidc issuer", where))
	}
	return errors.Join(validationErrors...)
}

func checkRequestedCapabilities(where string, binding Binding, declared Secret) error {
	if len(binding.Capabilities) > 0 && declared.Source.Kind != SourceImport {
		return fmt.Errorf("%s.capabilities is only valid on an imported service_endpoint", where)
	}
	return checkCapabilityList(where+".capabilities", binding.Capabilities)
}

func checkCapabilityList(where string, capabilities []string) error {
	seen := map[string]bool{}
	for _, capability := range capabilities {
		if err := ValidIdent(capability); err != nil {
			return fmt.Errorf("%s contains invalid capability %q: %w", where, capability, err)
		}
		if seen[capability] {
			return fmt.Errorf("%s lists capability %q twice", where, capability)
		}
		seen[capability] = true
	}
	return nil
}

// checkBindingSink accepts exactly one implemented sink per binding and claims
// its destination, so one service cannot write the same environment name or the
// same container file twice.
func checkBindingSink(where string, binding Binding, declared Secret, used map[string]bool) error {
	if err := checkBindingParts(where, binding, declared); err != nil {
		return err
	}
	hasEnv := !binding.As.Env.empty()
	hasFile := binding.As.FileBundle != nil
	switch {
	case hasEnv && hasFile:
		return fmt.Errorf("%s declares both as.env and as.file_bundle; a binding has exactly one sink", where)
	case !hasEnv && !hasFile:
		return fmt.Errorf("%s needs an `as.env` name or an `as.file_bundle.directory`", where)
	case hasEnv:
		return checkEnvSink(where, binding, used)
	}
	if err := ValidContainerDirectory(binding.As.FileBundle.Directory); err != nil {
		return fmt.Errorf("%s.as.file_bundle.directory: %w", where, err)
	}
	if len(binding.Parts) == 0 {
		return claimSink(where, used, "file "+BundleFilePath(binding.As.FileBundle.Directory, binding.Use))
	}
	for _, part := range binding.Parts {
		if err := claimSink(where, used, "file "+path.Join(binding.As.FileBundle.Directory, part)); err != nil {
			return err
		}
	}
	return nil
}

func checkEnvSink(where string, binding Binding, used map[string]bool) error {
	if len(binding.Parts) == 0 {
		if len(binding.As.Env.Parts) > 0 {
			return fmt.Errorf("%s.as.env is a part mapping but parts is empty", where)
		}
		if !envName.MatchString(binding.As.Env.Name) {
			return fmt.Errorf("%s.as.env %q is not a valid environment variable name", where, binding.As.Env.Name)
		}
		return claimSink(where, used, "env "+binding.As.Env.Name)
	}
	if binding.As.Env.Name != "" {
		return fmt.Errorf("%s.as.env must map each requested part to an environment name", where)
	}
	if len(binding.As.Env.Parts) != len(binding.Parts) {
		return fmt.Errorf("%s.as.env must name every requested part and no other", where)
	}
	for _, part := range binding.Parts {
		name, found := binding.As.Env.Parts[part]
		if !found {
			return fmt.Errorf("%s.as.env does not name part %q", where, part)
		}
		if !envName.MatchString(name) {
			return fmt.Errorf("%s.as.env.%s %q is not a valid environment variable name", where, part, name)
		}
		if err := claimSink(where, used, "env "+name); err != nil {
			return err
		}
	}
	return nil
}

func checkBindingParts(where string, binding Binding, declared Secret) error {
	switch {
	case declared.Type == TypePassword && len(binding.Parts) > 0:
		return fmt.Errorf("%s lists parts; a password is scalar", where)
	case declared.Type == TypeServiceEndpoint:
		return fmt.Errorf("%s binds a service_endpoint; consumers import it", where)
	case declared.Type == TypeDatabaseCredentials:
		return fmt.Errorf("%s binds a database_credentials issuer; consumers import it", where)
	case declared.Type == TypeOIDCClient:
		return fmt.Errorf("%s binds an oidc_client issuer; consumers import it", where)
	case declared.Validates != "" && len(binding.Parts) == 0:
		return fmt.Errorf("%s must request parts; a resource-server binding delivers %s, %s, %s and %s",
			where, PartIssuer, PartClientID, PartAudience, PartRoleClaim)
	case len(binding.Parts) == 0:
		return nil
	}
	seen := map[string]bool{}
	for _, part := range binding.Parts {
		switch {
		case !validStructuredPart(part):
			return fmt.Errorf("%s part %q is not a structured resource part", where, part)
		case declared.Validates != "" && !validResourceServerPart(part):
			return fmt.Errorf("%s part %q is not delivered to a resource-server binding; it receives %s, %s, %s and %s",
				where, part, PartIssuer, PartClientID, PartAudience, PartRoleClaim)
		case declared.ApplicationType == OIDCApplicationNative && part == PartClientSecret:
			return fmt.Errorf("%s part %q is not delivered to a native oidc client", where, part)
		case seen[part]:
			return fmt.Errorf("%s lists part %s twice", where, part)
		}
		seen[part] = true
	}
	return nil
}

// validResourceServerPart reports the parts a resource-server binding
// materializes. It holds no credential and requests no scopes, so it receives
// exactly what validating an access token of the referenced client needs,
// including that client's public id.
func validResourceServerPart(part string) bool {
	switch part {
	case PartIssuer, PartClientID, PartAudience, PartRoleClaim:
		return true
	default:
		return false
	}
}

func validStructuredPart(part string) bool {
	switch part {
	case PartHost, PartPort, PartDatabase, PartUsername, PartPassword,
		PartIssuer, PartClientID, PartAudience, PartScopes, PartRoleClaim, PartClientSecret:
		return true
	default:
		return false
	}
}

func claimSink(where string, used map[string]bool, destination string) error {
	if used[destination] {
		return fmt.Errorf("%s writes %s twice in the same service", where, destination)
	}
	used[destination] = true
	return nil
}

// ValidContainerDirectory accepts the directory a file bundle is mounted at. It
// is a path inside the container, so it must be absolute, already clean and not
// the container root; a relative, traversing or unclean path is rejected before
// it can become desired state.
func ValidContainerDirectory(directory string) error {
	switch {
	case directory == "":
		return errors.New("a file bundle needs a directory")
	case !path.IsAbs(directory):
		return fmt.Errorf("%q must be an absolute container path", directory)
	case path.Clean(directory) != directory:
		return fmt.Errorf("%q must be clean: no ., .., repeated or trailing separators", directory)
	case directory == "/":
		return errors.New("the container root is not a file bundle directory")
	}
	return nil
}

// BundleFilePath is the container path one scalar file-bundle binding writes:
// a single file named after the local secret alias inside the declared
// directory. Structured part and file maps are a later slice.
func BundleFilePath(directory, alias string) string {
	return path.Join(directory, alias)
}

// checkOwnedSecret accepts the owned types this build implements. Every arm
// returns: a fall-through here has previously opened a host-escape bypass.
func checkOwnedSecret(spec Spec, id string, declared Secret) error {
	switch declared.Type {
	case TypePassword:
		return checkOwnedPassword(id, declared)
	case TypeServiceEndpoint:
		return checkOwnedServiceEndpoint(spec, id, declared)
	default:
		return fmt.Errorf("x-wepwawet.secrets.%s.type must be password or service_endpoint in this build", id)
	}
}

func checkDynamicSecret(spec Spec, id string, declared Secret) error {
	if declared.Type != TypeDatabaseCredentials {
		return fmt.Errorf("x-wepwawet.secrets.%s.type must be database_credentials for a dynamic issuer in this build", id)
	}
	return checkOwnedDatabaseIssuer(spec, id, declared)
}

// checkIssuedSecret accepts the closed sibling of the dynamic database export:
// the same adapter, endpoint and locality, no lease block, and an in-place
// password rotation interval instead of a lease expiry window.
func checkIssuedSecret(spec Spec, id string, declared Secret) error {
	switch declared.Type {
	case TypeDatabaseCredentials:
		return checkIssuedDatabase(spec, id, declared)
	case TypeOIDCClient:
		return checkIssuedOIDC(spec, id, declared)
	case TypePassword:
		return checkIssuedLoginPAT(id, declared)
	default:
		return fmt.Errorf("x-wepwawet.secrets.%s.type must be database_credentials, oidc_client or password for an issued capability", id)
	}
}

func checkIssuedDatabase(spec Spec, id string, declared Secret) error {
	switch {
	case declared.Source.ID != "":
		return fmt.Errorf("x-wepwawet.secrets.%s.source.id is only valid on an import", id)
	case declared.Source.Issuer != IssuerDatabase:
		return fmt.Errorf("x-wepwawet.secrets.%s.source.issuer must be %q for an issued database capability", id, IssuerDatabase)
	case declared.Scope != "":
		return fmt.Errorf("x-wepwawet.secrets.%s must not declare scope; an issued database capability is one credential per consumer unit", id)
	case !declared.Lease.empty():
		return fmt.Errorf("x-wepwawet.secrets.%s must not declare lease; an issued credential does not expire", id)
	case declared.Rotation.Interval == "":
		return fmt.Errorf("x-wepwawet.secrets.%s needs rotation.interval; an issued credential rotates its password in place", id)
	case declared.Export == nil:
		return fmt.Errorf("x-wepwawet.secrets.%s must be exported; a database issuer is consumed through an import", id)
	case declared.Export.Locality != LocalityTarget:
		return fmt.Errorf("x-wepwawet.secrets.%s.export.locality must be target", id)
	case len(declared.Extensions) > 0:
		return fmt.Errorf("x-wepwawet.secrets.%s must not declare extensions; a consumer requests them on its import", id)
	}
	if _, err := ParseInterval(declared.Rotation.Interval); err != nil {
		return fmt.Errorf("x-wepwawet.secrets.%s.rotation.interval: %w", id, err)
	}
	return checkIssuerEndpoint(spec, id, declared)
}

func checkIssuedOIDC(spec Spec, id string, declared Secret) error {
	switch {
	case declared.Source.ID != "":
		return fmt.Errorf("x-wepwawet.secrets.%s.source.id is only valid on an import", id)
	case declared.Source.Issuer != IssuerOIDC:
		return fmt.Errorf("x-wepwawet.secrets.%s.source.issuer must be %q for an issued oidc capability", id, IssuerOIDC)
	case declared.Scope != "":
		return fmt.Errorf("x-wepwawet.secrets.%s must not declare scope; an issued oidc capability is one application per consumer unit", id)
	case !declared.Lease.empty():
		return fmt.Errorf("x-wepwawet.secrets.%s must not declare lease; an issued credential does not expire", id)
	case declared.Rotation.Interval == "":
		return fmt.Errorf("x-wepwawet.secrets.%s needs rotation.interval; an issued client secret rotates in place", id)
	case declared.Export == nil:
		return fmt.Errorf("x-wepwawet.secrets.%s must be exported; an oidc issuer is consumed through an import", id)
	case declared.Export.Locality != LocalityFleet:
		return fmt.Errorf("x-wepwawet.secrets.%s.export.locality must be fleet", id)
	case len(declared.Extensions) > 0:
		return fmt.Errorf("x-wepwawet.secrets.%s must not declare extensions", id)
	case declared.ApplicationType != "" || len(declared.Redirects) > 0 || declared.PostLogout != "" || len(declared.Roles) > 0 || declared.Confidential:
		return fmt.Errorf("x-wepwawet.secrets.%s must not declare client parameters; consumers declare them on the import", id)
	}
	if _, err := ParseInterval(declared.Rotation.Interval); err != nil {
		return fmt.Errorf("x-wepwawet.secrets.%s.rotation.interval: %w", id, err)
	}
	if err := validSystemUser(declared.SystemUser); err != nil {
		return fmt.Errorf("x-wepwawet.secrets.%s.system_user: %w", id, err)
	}
	if err := validIssuerPublicKey(declared.PublicKey); err != nil {
		return fmt.Errorf("x-wepwawet.secrets.%s.public_key: %w", id, err)
	}
	if declared.LoginPolicy != nil {
		if _, _, err := ParseRouteRef(declared.LoginPolicy.DefaultRedirect); err != nil {
			return fmt.Errorf("x-wepwawet.secrets.%s.login_policy.default_redirect: %w", id, err)
		}
	}
	if declared.Lifecycle() == SecretActive {
		activeUnits := 0
		for _, unit := range spec.Units {
			if unit.State == "" || unit.State == UnitActive {
				activeUnits++
			}
		}
		if activeUnits != 1 {
			return fmt.Errorf("x-wepwawet.secrets.%s needs exactly one active unit for a fleet oidc issuer, got %d", id, activeUnits)
		}
	}
	return checkIssuerEndpoint(spec, id, declared)
}

func checkIssuedLoginPAT(id string, declared Secret) error {
	switch {
	case declared.Source.ID != "":
		return fmt.Errorf("x-wepwawet.secrets.%s.source.id is only valid on an import", id)
	case declared.Source.Issuer != IssuerOIDC:
		return fmt.Errorf("x-wepwawet.secrets.%s.source.issuer must be %q for a self-issued login PAT", id, IssuerOIDC)
	case declared.Export != nil:
		return fmt.Errorf("x-wepwawet.secrets.%s must not be exported; a login PAT is consumed by the same unit", id)
	case declared.Endpoint != "":
		return fmt.Errorf("x-wepwawet.secrets.%s must not declare endpoint; the login PAT is issued against the unit's own management listener", id)
	case !declared.Lease.empty():
		return fmt.Errorf("x-wepwawet.secrets.%s must not declare lease; an issued credential does not expire", id)
	case declared.Scope != ScopeUnit:
		return fmt.Errorf("x-wepwawet.secrets.%s needs scope: unit; a login PAT belongs to one unit", id)
	case declared.Rotation.Interval == "":
		return fmt.Errorf("x-wepwawet.secrets.%s needs rotation.interval", id)
	case len(declared.Extensions) > 0 || declared.ApplicationType != "" || len(declared.Redirects) > 0 || declared.PostLogout != "" || len(declared.Roles) > 0:
		return fmt.Errorf("x-wepwawet.secrets.%s is a scalar login PAT", id)
	case declared.SystemUser != "" || declared.PublicKey != "":
		return fmt.Errorf("x-wepwawet.secrets.%s must not declare system_user or public_key; those belong on the issuer", id)
	}
	if _, err := ParseInterval(declared.Rotation.Interval); err != nil {
		return fmt.Errorf("x-wepwawet.secrets.%s.rotation.interval: %w", id, err)
	}
	return nil
}

func validSystemUser(id string) error {
	if id == "" {
		return errors.New("is required")
	}
	for _, r := range id {
		if r < 'a' || r > 'z' {
			if r >= '0' && r <= '9' || r == '-' || r == '_' {
				continue
			}
			return fmt.Errorf("%q must be lowercase", id)
		}
	}
	return nil
}

func validIssuerPublicKey(material string) error {
	block, _ := pem.Decode([]byte(strings.TrimSpace(material)))
	if block == nil {
		return errors.New("must be a PEM RSA public key or X.509 certificate")
	}
	switch block.Type {
	case "PUBLIC KEY":
		key, err := x509.ParsePKIXPublicKey(block.Bytes)
		if err != nil {
			return errors.New("must be a PEM RSA public key or X.509 certificate")
		}
		if _, ok := key.(*rsa.PublicKey); !ok {
			return errors.New("must be a PEM RSA public key or X.509 certificate")
		}
		return nil
	case "RSA PUBLIC KEY":
		if _, err := x509.ParsePKCS1PublicKey(block.Bytes); err != nil {
			return errors.New("must be a PEM RSA public key or X.509 certificate")
		}
		return nil
	case "CERTIFICATE":
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return errors.New("must be a PEM RSA public key or X.509 certificate")
		}
		if _, ok := cert.PublicKey.(*rsa.PublicKey); !ok {
			return errors.New("must be a PEM RSA public key or X.509 certificate")
		}
		return nil
	default:
		return errors.New("must be a PEM RSA public key or X.509 certificate")
	}
}

func checkOwnedDatabaseIssuer(spec Spec, id string, declared Secret) error {
	switch {
	case declared.Source.ID != "":
		return fmt.Errorf("x-wepwawet.secrets.%s.source.id is only valid on an import", id)
	case declared.Source.Issuer == "":
		return fmt.Errorf("x-wepwawet.secrets.%s.source.issuer is required for a dynamic issuer", id)
	case declared.Source.Issuer != IssuerDatabase:
		return fmt.Errorf("x-wepwawet.secrets.%s names issuer %q, which is not installed", id, declared.Source.Issuer)
	case declared.Scope != "":
		return fmt.Errorf("x-wepwawet.secrets.%s must not declare scope; a dynamic issuer is a per-binding lease", id)
	case declared.Rotation.Manual || declared.Rotation.BeforeExpiry == "":
		return fmt.Errorf("x-wepwawet.secrets.%s needs rotation.before_expiry", id)
	case declared.Lease.empty():
		return fmt.Errorf("x-wepwawet.secrets.%s needs lease ttl and max_ttl", id)
	case declared.Export == nil:
		return fmt.Errorf("x-wepwawet.secrets.%s must be exported; a database issuer is consumed through an import", id)
	case declared.Export.Locality != LocalityTarget:
		return fmt.Errorf("x-wepwawet.secrets.%s.export.locality must be target", id)
	}
	if _, err := ParseDuration(declared.Rotation.BeforeExpiry); err != nil {
		return fmt.Errorf("x-wepwawet.secrets.%s.rotation.before_expiry: %w", id, err)
	}
	ttl, err := ParseDuration(declared.Lease.TTL)
	if err != nil {
		return fmt.Errorf("x-wepwawet.secrets.%s.lease.ttl: %w", id, err)
	}
	maxTTL, err := ParseDuration(declared.Lease.MaxTTL)
	if err != nil {
		return fmt.Errorf("x-wepwawet.secrets.%s.lease.max_ttl: %w", id, err)
	}
	if ttl <= 0 || maxTTL <= 0 || ttl > maxTTL {
		return fmt.Errorf("x-wepwawet.secrets.%s lease ttl must be positive and not exceed max_ttl", id)
	}
	if len(declared.Extensions) > 0 {
		return fmt.Errorf("x-wepwawet.secrets.%s must not declare extensions; a consumer requests them on its import", id)
	}
	return checkIssuerEndpoint(spec, id, declared)
}

func checkIssuerEndpoint(spec Spec, id string, declared Secret) error {
	service, endpoint, err := ParseEndpointRef(declared.Endpoint)
	if err != nil {
		return fmt.Errorf("x-wepwawet.secrets.%s.endpoint: %w", id, err)
	}
	svc, found := spec.Services[service]
	if !found {
		return fmt.Errorf("x-wepwawet.secrets.%s.endpoint does not name a declared endpoint", id)
	}
	if _, found := svc.Endpoints[endpoint]; !found {
		return fmt.Errorf("x-wepwawet.secrets.%s.endpoint does not name a declared endpoint", id)
	}
	return nil
}

// ParseDuration accepts a positive Go duration used by lease and before_expiry
// fields, such as 8h or 1h.
func ParseDuration(value string) (time.Duration, error) {
	d, err := time.ParseDuration(value)
	if err != nil || d <= 0 {
		return 0, fmt.Errorf("%q is not a positive duration", value)
	}
	return d, nil
}

func checkSuppliedSecret(id string, declared Secret) error {
	where := "x-wepwawet.secrets." + id
	switch {
	case declared.Type != TypePassword:
		return fmt.Errorf("%s.type must be password for a supplied secret", where)
	case declared.Source.ID != "" || declared.Source.Issuer != "":
		return fmt.Errorf("%s.source must declare only kind: supplied", where)
	case declared.Scope != ScopeDeployment:
		return fmt.Errorf("%s needs scope: deployment; a supplied password is one operator value", where)
	case !declared.Rotation.Manual:
		return fmt.Errorf("%s needs rotation: manual; a supplied password is replaced from a concealed operator value", where)
	case !declared.Lease.empty() || declared.Endpoint != "":
		return fmt.Errorf("%s must not declare lease or endpoint", where)
	case declared.Export != nil && declared.Export.Locality != LocalityFleet:
		return fmt.Errorf("%s.export.locality must be fleet for a supplied password", where)
	}
	return nil
}

func checkOwnedPassword(id string, declared Secret) error {
	var validationErrors []error
	where := "x-wepwawet.secrets." + id
	if declared.Source.ID != "" {
		validationErrors = append(validationErrors, fmt.Errorf("%s.source.id is only valid on an import", where))
	}
	if declared.Source.Issuer != "" {
		validationErrors = append(validationErrors, fmt.Errorf("%s.source.issuer is only valid on a dynamic issuer", where))
	}
	if !declared.Lease.empty() {
		validationErrors = append(validationErrors, fmt.Errorf("%s.lease is only valid on a dynamic issuer", where))
	}
	validScope := declared.Scope == ScopeDeployment || declared.Scope == ScopeUnit
	if !validScope {
		validationErrors = append(validationErrors, fmt.Errorf("%s needs an explicit scope: deployment or unit", where))
	}
	if !declared.Rotation.Manual {
		validationErrors = append(validationErrors, fmt.Errorf("%s needs an explicit rotation policy", where))
	}
	if declared.Endpoint != "" {
		validationErrors = append(validationErrors, fmt.Errorf("%s.endpoint is only valid on a service_endpoint or database issuer", where))
	}
	if declared.Export != nil {
		switch declared.Export.Locality {
		case LocalityTarget:
			validationErrors = append(validationErrors, fmt.Errorf("%s.export.locality target is not implemented for a password", where))
		case LocalityFleet:
			// A unit-scoped password exports one instance per unit; a consumer
			// selects the instance it consumes by naming that unit in its
			// import id, so the exported identity stays exact.
		default:
			validationErrors = append(validationErrors, fmt.Errorf("%s.export.locality must be fleet or target", where))
		}
	}
	return errors.Join(validationErrors...)
}

func checkOwnedServiceEndpoint(spec Spec, id string, declared Secret) error {
	switch {
	case declared.Source.ID != "":
		return fmt.Errorf("x-wepwawet.secrets.%s.source.id is only valid on an import", id)
	case declared.Source.Issuer != "":
		return fmt.Errorf("x-wepwawet.secrets.%s.source.issuer is only valid on a dynamic issuer", id)
	case !declared.Lease.empty():
		return fmt.Errorf("x-wepwawet.secrets.%s.lease is only valid on a dynamic issuer", id)
	case declared.Scope != ScopeDeployment && declared.Scope != ScopeUnit:
		return fmt.Errorf("x-wepwawet.secrets.%s needs an explicit scope: deployment or unit", id)
	case !declared.Rotation.Manual:
		return fmt.Errorf("x-wepwawet.secrets.%s needs an explicit rotation policy", id)
	case declared.Export == nil:
		return fmt.Errorf("x-wepwawet.secrets.%s must be exported; a service_endpoint is consumed through an import", id)
	case declared.Export.Locality != LocalityTarget && declared.Export.Locality != LocalityFleet:
		return fmt.Errorf("x-wepwawet.secrets.%s.export.locality must be target or fleet", id)
	case declared.Export.Locality == LocalityFleet && declared.Scope != ScopeDeployment:
		return fmt.Errorf("x-wepwawet.secrets.%s: a fleet-local export requires scope: deployment", id)
	}
	service, endpoint, err := ParseEndpointRef(declared.Endpoint)
	if err != nil {
		return fmt.Errorf("x-wepwawet.secrets.%s.endpoint: %w", id, err)
	}
	svc, found := spec.Services[service]
	if !found {
		return fmt.Errorf("x-wepwawet.secrets.%s.endpoint does not name a declared endpoint", id)
	}
	if _, found := svc.Endpoints[endpoint]; !found {
		return fmt.Errorf("x-wepwawet.secrets.%s.endpoint does not name a declared endpoint", id)
	}
	protocol := svc.Endpoints[endpoint].Protocol
	if err := checkCapabilityList("x-wepwawet.secrets."+id+".export.capabilities", declared.Export.Capabilities); err != nil {
		return err
	}
	if protocol != ProtocolHTTP && protocol != ProtocolH2C && len(declared.Export.Capabilities) > 0 {
		return fmt.Errorf("x-wepwawet.secrets.%s.export.capabilities is not valid for %s", id, protocol)
	}
	if protocol == ProtocolUDP {
		return fmt.Errorf("x-wepwawet.secrets.%s cannot export a udp endpoint", id)
	}
	return nil
}

// ParseEndpointRef splits a service.endpoint reference.
func ParseEndpointRef(ref string) (service, endpoint string, err error) {
	service, endpoint, ok := strings.Cut(ref, ".")
	if !ok || service == "" || endpoint == "" || strings.Contains(endpoint, ".") {
		return "", "", fmt.Errorf("%q must be service.endpoint", ref)
	}
	return service, endpoint, nil
}

// checkImportSecret accepts a local alias that names a logical export. Type,
// scope and rotation come from the producer and must not be repeated here.
func checkImportSecret(spec Spec, id string, declared Secret) error {
	var validationErrors []error
	where := "x-wepwawet.secrets." + id
	checks := []struct {
		invalid bool
		error   string
	}{
		{declared.Type != "", "must not declare type; an import takes it from the export"},
		{declared.Scope != "", "must not declare scope; an import takes it from the export"},
		{!declared.Rotation.empty(), "must not declare rotation; an import takes it from the export"},
		{!declared.Lease.empty(), "must not declare lease; an import takes it from the export"},
		{declared.Source.Issuer != "", "must not declare issuer; an import takes it from the export"},
		{declared.Export != nil, "cannot declare export; only an owned resource is exported"},
		{declared.Endpoint != "", "must not declare endpoint; an import takes it from the export"},
	}
	for _, check := range checks {
		if check.invalid {
			validationErrors = append(validationErrors, fmt.Errorf("%s %s", where, check.error))
		}
	}
	ownIssuer := false
	if strings.TrimSpace(declared.Source.ID) == "" {
		validationErrors = append(validationErrors, fmt.Errorf("%s.source.id is required for an import", where))
	} else if producer, unit, secret, err := ParseImportRef(declared.Source.ID); err != nil {
		validationErrors = append(validationErrors, fmt.Errorf("%s.source.id: %w", where, err))
	} else if producer == spec.Deployment {
		own := spec.Secrets[secret]
		ownIssuer = unit == "" && own.Type == TypeOIDCClient && own.Source.Kind == SourceIssued
		switch {
		case ownIssuer:
		case unit != "" && own.Type == TypePassword && own.Source.Kind == SourceGenerated &&
			own.Scope == ScopeUnit && own.Export != nil && own.Export.Locality == LocalityFleet:
			placement, exists := spec.Units[unit]
			if declared.Lifecycle() == SecretActive &&
				(!exists || placement.HostApplication != "" || placement.State == UnitRetired || own.Lifecycle() != SecretActive) {
				validationErrors = append(validationErrors, fmt.Errorf("%s.source.id needs an active export on producer unit %q", where, unit))
			}
		default:
			validationErrors = append(validationErrors, fmt.Errorf(
				"%s.source.id names this deployment and must select a unit-scoped password export or its own oidc_client export", where))
		}
	}
	if declared.SystemUser != "" || declared.PublicKey != "" {
		validationErrors = append(validationErrors, fmt.Errorf("%s must not declare system_user or public_key; those belong on the issuer", where))
	}
	seen := map[string]bool{}
	for _, extension := range declared.Extensions {
		switch {
		case !VettedExtension(extension):
			validationErrors = append(validationErrors, fmt.Errorf("%s.extensions names %q, which is not a vetted extension (%s)",
				where, extension, strings.Join(DatabaseExtensions, ", ")))
		case seen[extension]:
			validationErrors = append(validationErrors, fmt.Errorf("%s.extensions lists %q twice", where, extension))
		}
		seen[extension] = true
	}
	if err := checkOIDCImport(id, declared, ownIssuer); err != nil {
		validationErrors = append(validationErrors, err)
	}
	return errors.Join(validationErrors...)
}

// checkGlobalSecret accepts a local alias of one compiled platform capability.
// The platform owns cardinality, rotation and authority identity, so the
// deployment repeats none of those resource fields.
func checkGlobalSecret(id string, declared Secret) error {
	where := "x-wepwawet.secrets." + id
	var validationErrors []error
	checks := []struct {
		invalid bool
		error   string
	}{
		{declared.Type != TypePassword, "type must be password"},
		{declared.Scope != "", "must not declare scope; the platform capability is fleet-wide"},
		{declared.State != "", "must not declare state; removing the binding withdraws only the local reference"},
		{!declared.Rotation.empty(), "must not declare rotation; the platform owns rotation"},
		{!declared.Lease.empty(), "must not declare lease"},
		{declared.Source.Issuer != "", "must not declare issuer"},
		{declared.Export != nil, "cannot declare export"},
		{declared.Endpoint != "", "must not declare endpoint"},
		{len(declared.Extensions) > 0, "must not declare extensions"},
		{declared.ApplicationType != "" || declared.Confidential || len(declared.Redirects) > 0 || declared.PostLogout != "" || len(declared.Roles) > 0 || declared.Validates != "", "must not declare OIDC consumer parameters"},
		{declared.SystemUser != "" || declared.PublicKey != "", "must not declare issuer identity"},
	}
	for _, check := range checks {
		if check.invalid {
			validationErrors = append(validationErrors, fmt.Errorf("%s %s", where, check.error))
		}
	}
	if !KnownGlobalSecret(declared.Source.ID) {
		validationErrors = append(validationErrors, fmt.Errorf("%s.source.id %q is not an installed global secret", where, declared.Source.ID))
	}
	return errors.Join(validationErrors...)
}

// checkOIDCImport validates the consumer parameters of an oidc import.
// ownIssuer marks the issuer deployment importing its own client: that client
// belongs to the identity system itself and serves every signed-in person, so
// it alone may declare no roles. Every product client must name the roles it
// authorizes, because authentication never implies application access.
func checkOIDCImport(id string, declared Secret, ownIssuer bool) error {
	client := declared.present["application_type"] || len(declared.Redirects) > 0 || declared.PostLogout != "" || len(declared.Roles) > 0 || declared.Confidential
	if declared.Validates != "" {
		switch {
		case client:
			return fmt.Errorf("x-wepwawet.secrets.%s validates an existing client and must not declare confidential, redirects, post_logout or roles, nor application_type; a resource server creates no application", id)
		case len(declared.Extensions) > 0:
			return fmt.Errorf("x-wepwawet.secrets.%s cannot mix database extensions with an oidc resource-server binding", id)
		}
		if _, _, _, err := ParseClientRef(declared.Validates); err != nil {
			return fmt.Errorf("x-wepwawet.secrets.%s.validates: %w", id, err)
		}
		return nil
	}
	if !client {
		return nil
	}
	if len(declared.Redirects) == 0 || declared.PostLogout == "" || (len(declared.Roles) == 0 && !ownIssuer) {
		return fmt.Errorf("x-wepwawet.secrets.%s needs redirects, post_logout and roles for an oidc client", id)
	}
	applicationType := declared.ApplicationType
	if applicationType == "" {
		applicationType = OIDCApplicationWeb
	}
	switch applicationType {
	case OIDCApplicationWeb:
	case OIDCApplicationNative:
		if declared.Confidential {
			return fmt.Errorf("x-wepwawet.secrets.%s native oidc client must be public", id)
		}
	default:
		return fmt.Errorf("x-wepwawet.secrets.%s.application_type must be %q or %q", id, OIDCApplicationWeb, OIDCApplicationNative)
	}
	declaredRedirects := map[string]bool{}
	for _, redirect := range declared.Redirects {
		if applicationType == OIDCApplicationNative {
			if err := validNativeOIDCURI(redirect); err != nil {
				return fmt.Errorf("x-wepwawet.secrets.%s.redirects: %w", id, err)
			}
		} else if _, err := WebOIDCURI(redirect); err != nil {
			return fmt.Errorf("x-wepwawet.secrets.%s.redirects: %w", id, err)
		}
		if declaredRedirects[redirect] {
			return fmt.Errorf("x-wepwawet.secrets.%s.redirects lists %q twice", id, redirect)
		}
		declaredRedirects[redirect] = true
	}
	if applicationType == OIDCApplicationNative {
		if err := validNativeOIDCURI(declared.PostLogout); err != nil {
			return fmt.Errorf("x-wepwawet.secrets.%s.post_logout: %w", id, err)
		}
	} else if _, err := WebOIDCURI(declared.PostLogout); err != nil {
		return fmt.Errorf("x-wepwawet.secrets.%s.post_logout: %w", id, err)
	}
	keys := map[string]bool{}
	for _, role := range declared.Roles {
		switch {
		case role == "":
			return fmt.Errorf("x-wepwawet.secrets.%s.roles contains an empty key", id)
		case keys[role]:
			return fmt.Errorf("x-wepwawet.secrets.%s.roles lists %q twice", id, role)
		}
		keys[role] = true
	}
	if len(declared.Extensions) > 0 {
		return fmt.Errorf("x-wepwawet.secrets.%s cannot mix database extensions with oidc client parameters", id)
	}
	return nil
}

func validNativeOIDCURI(value string) error {
	if strings.Contains(value, "*") {
		return fmt.Errorf("%q must not contain a wildcard", value)
	}
	parsed, err := url.Parse(value)
	if err != nil || !parsed.IsAbs() || parsed.Scheme == "" {
		return fmt.Errorf("%q must be an absolute URI", value)
	}
	// RFC 8252 private-use schemes are based on a reverse-domain name. Requiring
	// that shape excludes Web and platform-owned schemes such as file and data.
	if !strings.Contains(parsed.Scheme, ".") {
		return fmt.Errorf("%q must use a private custom scheme", value)
	}
	return nil
}

// WebOIDCURI validates a Web OIDC redirect or post-logout value and reports
// whether it is absolute. A service.endpoint:/path reference resolves against
// the consumer unit's routes; an exact absolute HTTPS URI names a callback the
// unit does not publish, such as a shared Web app hosted elsewhere. A route
// reference never contains "://": its endpoint has no slash and its path is
// clean.
func WebOIDCURI(value string) (absolute bool, err error) {
	if !strings.Contains(value, "://") {
		_, _, err := ParseRouteRef(value)
		return false, err
	}
	return true, validHTTPSOIDCURI(value)
}

// validHTTPSOIDCURI accepts only an exact, canonical https URI: a lower-case
// DNS host without port or userinfo and a clean path, with no query, fragment,
// wildcard or encoded dot segment.
func validHTTPSOIDCURI(value string) error {
	parsed, err := url.Parse(value)
	switch {
	case strings.Contains(value, "*"):
		return fmt.Errorf("%q must not contain a wildcard", value)
	case err != nil || parsed.Scheme != "https" || parsed.Opaque != "":
		return fmt.Errorf("%q must be an absolute https URI", value)
	case parsed.User != nil:
		return fmt.Errorf("%q must not contain userinfo", value)
	case !publicHost.MatchString(parsed.Host):
		return fmt.Errorf("%q must name a lower-case DNS host without port", value)
	case strings.Contains(value, "?") || strings.Contains(value, "#"):
		return fmt.Errorf("%q must not contain a query or fragment", value)
	case parsed.Path == "":
		return fmt.Errorf("%q needs a path after the host", value)
	case path.Clean(parsed.Path) != parsed.Path && parsed.Path != "/":
		return fmt.Errorf("%q must have a clean path: no ., .., repeated or trailing separators", value)
	case parsed.RawPath != "":
		return fmt.Errorf("%q must not percent-encode a separator, dot or other character that needs no encoding", value)
	case parsed.String() != value:
		return fmt.Errorf("%q must be in canonical form", value)
	}
	if err := validRoutePath(parsed.EscapedPath()); err != nil && parsed.Path != "/" {
		return fmt.Errorf("%q: %w", value, err)
	}
	return nil
}

// ParseRouteRef splits service.endpoint:/path used by oidc redirect bindings.
func ParseRouteRef(ref string) (endpoint, uriPath string, err error) {
	endpoint, uriPath, ok := strings.Cut(ref, ":")
	if !ok {
		return "", "", fmt.Errorf("%q must be service.endpoint:/path", ref)
	}
	if _, _, err := ParseEndpointRef(endpoint); err != nil {
		return "", "", err
	}
	if err := validRoutePath(uriPath); err != nil && uriPath != "/" {
		return "", "", err
	}
	if uriPath == "" {
		return "", "", fmt.Errorf("%q needs a path after the endpoint", ref)
	}
	return endpoint, uriPath, nil
}

// DatabaseExtensions is the compiled allowlist of database extensions a
// consumer may request. Each name is vetted and shipped in the provider image;
// extending the list is a Wepwawet change, not a manifest capability.
var DatabaseExtensions = []string{"citext", "pg_trgm", "pgcrypto", "postgis", "vector"}

// VettedExtension reports whether the requested extension is on the allowlist.
func VettedExtension(name string) bool {
	return slices.Contains(DatabaseExtensions, name)
}

// ParseInterval accepts a positive rotation period. It extends the Go duration
// grammar with a whole-day suffix, because a credential lifetime is stated in
// days and `2160h` is not what an operator reads in a manifest.
func ParseInterval(value string) (time.Duration, error) {
	if days, found := strings.CutSuffix(value, "d"); found {
		n, err := strconv.Atoi(days)
		if err != nil || n <= 0 {
			return 0, fmt.Errorf("%q is not a positive interval", value)
		}
		return time.Duration(n) * 24 * time.Hour, nil
	}
	return ParseDuration(value)
}

// ParseImportRef splits a logical export id that may name the producer unit
// whose instance is consumed: deployment/<producer-deployment>/<secret-id>, or
// deployment/<producer-deployment>/<unit>/<secret-id> for a unit-scoped export.
// An empty unit is the ordinary deployment-scoped import.
func ParseImportRef(id string) (deployment, unit, secret string, err error) {
	parts := strings.Split(id, "/")
	if parts[0] != "deployment" || len(parts) < 3 || len(parts) > 4 {
		return "", "", "", fmt.Errorf(
			"%q must be deployment/<deployment>/<secret-id> or deployment/<deployment>/<unit>/<secret-id>", id)
	}
	for _, part := range parts[1:] {
		if part == "" {
			return "", "", "", fmt.Errorf(
				"%q must be deployment/<deployment>/<secret-id> or deployment/<deployment>/<unit>/<secret-id>", id)
		}
	}
	if err := ValidIdent(parts[1]); err != nil {
		return "", "", "", fmt.Errorf("producer deployment: %w", err)
	}
	if len(parts) == 4 {
		if err := ValidIdent(parts[2]); err != nil {
			return "", "", "", fmt.Errorf("producer unit: %w", err)
		}
		unit = parts[2]
	}
	if err := ValidSecretID(parts[len(parts)-1]); err != nil {
		return "", "", "", err
	}
	return parts[1], unit, parts[len(parts)-1], nil
}

// ParseClientRef splits the logical IAM client a resource-server binding
// validates: deployment/<deployment>/<unit>/<client-alias>. The unit is part of
// the identity because every consumer unit owns an independent provider app.
func ParseClientRef(ref string) (deployment, unit, alias string, err error) {
	parts := strings.Split(ref, "/")
	if len(parts) != 4 || parts[0] != "deployment" || parts[1] == "" || parts[2] == "" || parts[3] == "" {
		return "", "", "", fmt.Errorf("%q must be deployment/<deployment>/<unit>/<client-alias>", ref)
	}
	if err := ValidIdent(parts[1]); err != nil {
		return "", "", "", fmt.Errorf("client deployment: %w", err)
	}
	if err := ValidIdent(parts[2]); err != nil {
		return "", "", "", fmt.Errorf("client unit: %w", err)
	}
	if err := ValidSecretID(parts[3]); err != nil {
		return "", "", "", err
	}
	return parts[1], parts[2], parts[3], nil
}

// ValidSecretID reports whether id is a safe local secret alias. The target
// materializes a file bundle under this name, so it must stay a path element.
func ValidSecretID(id string) error {
	if id == "" || len(id) > identMax {
		return fmt.Errorf("secret id %q must be 1-%d characters", id, identMax)
	}
	if !secretIdent.MatchString(id) {
		return fmt.Errorf("secret id %q must be lowercase alphanumeric with single _ or - separators", id)
	}
	return nil
}

// ValidVolumeName reports whether name is a Compose volume key Wepwawet can
// own: the Docker volume-name grammar, which allows underscore, dot and hyphen
// but no separator or traversal.
func ValidVolumeName(name string) error {
	if name == "" || len(name) > 64 || !volumeName.MatchString(name) {
		return fmt.Errorf("volume name is not a valid Compose volume")
	}
	return nil
}

// validPathElement guards names Wepwawet turns into a target-local file name.
func validPathElement(name string) error {
	if name == "" || strings.Contains(name, "..") || strings.ContainsAny(name, `/\`) {
		return fmt.Errorf("name %q is not a valid path element", name)
	}
	return nil
}

func sortedServiceNames(project *types.Project) []string {
	names := make([]string, 0, len(project.Services))
	for name := range project.Services {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}

func sortedKeys[V any](in map[string]V) []string {
	keys := make([]string, 0, len(in))
	for key := range in {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	return keys
}
