package target

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"net"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/google/uuid"
	"gopkg.in/yaml.v3"

	"github.com/nostreka/wepwawet/internal/backuppolicy"
	"github.com/nostreka/wepwawet/internal/contract"
)

var envName = regexp.MustCompile(`^[A-Z][A-Z0-9_]*$`)

const (
	// OpActivate starts one Compose unit from a server-authored bundle.
	OpActivate = "unit.activate"

	labelDeployment = "com.wepwawet.deployment"
	labelUnit       = "com.wepwawet.unit"
	labelSHA        = "com.wepwawet.desired_sha"
	labelSecrets    = "com.wepwawet.secret_generations"

	// labelStorage and labelBacking record the storage class and backing
	// directory a covered volume was created with, so an existing volume is
	// never silently reinterpreted under a different placement.
	labelStorage = "com.wepwawet.storage"
	labelBacking = "com.wepwawet.backing"

	// bulkMarkerFile is the Ansible-installed availability marker inside the
	// configured bulk root (WEPWAWET_BULK_ROOT). A root without it is not
	// serving bulk placements; an unset root means no mapping and the target
	// stays valid until a bundle actually requests bulk.
	bulkMarkerFile = ".wepwawet-bulk"

	// LoopbackPortMin and LoopbackPortMax are the fixed target-local route pool.
	LoopbackPortMin = 12710
	LoopbackPortMax = 12799

	// readyTimeout bounds how long activation waits for the graph to satisfy
	// the readiness contract; readyPoll is the inspection interval while it is
	// on its way.
	readyTimeout = 90 * time.Second
	readyPoll    = 500 * time.Millisecond

	// bundleDir is the target-owned root of every materialized file bundle,
	// beneath the unit's own state directory.
	bundleDir = "secret-bundles"
	// configBundleDir holds repository-authored inline Compose configs. Each
	// content generation is immutable so a failed redeploy cannot rewrite a
	// file still mounted by the live containers.
	configBundleDir = "config-bundles"
)

// Secret sink kinds. A binding without an explicit sink is an environment
// mapping, which is the shape every earlier build delivered.
const (
	SinkEnv  = "env"
	SinkFile = "file"
)

// SecretBinding is one unit-local materialization of a declared secret. It
// carries identity and generation only; the value travels separately.
//
// AuthorityDeployment and AuthoritySecret name the concrete authority identity
// when the binding is an import. Empty means the binding's own deployment and
// local secret id (an owned secret). Bundles never carry backend paths or values.
type SecretBinding struct {
	Secret   string            `json:"secret"`
	Scope    string            `json:"scope"`
	Service  string            `json:"service"`
	Env      string            `json:"env,omitempty"`
	EnvParts map[string]string `json:"env_parts,omitempty"`
	Parts    []string          `json:"parts,omitempty"`
	Type     string            `json:"type,omitempty"`
	Issuer   string            `json:"issuer,omitempty"`
	Host     string            `json:"host,omitempty"`
	Port     int               `json:"port,omitempty"`
	Database string            `json:"database,omitempty"`
	Username string            `json:"username,omitempty"`
	Password string            `json:"password,omitempty"`
	// CredentialRevision is a target-local, value-free fingerprint of the
	// database credential. A replacement can keep the declared Version, but
	// it still has to rematerialize secrets and recreate the consuming service.
	CredentialRevision string `json:"credential_revision,omitempty"`
	LeaseTTL           string `json:"lease_ttl,omitempty"`
	LeaseMaxTTL        string `json:"lease_max_ttl,omitempty"`
	BeforeExpiry       string `json:"before_expiry,omitempty"`
	// DatabaseMode names which of the two sibling database exports issues this
	// binding's credential, DatabaseGeneration the logical database generation
	// it materializes, RotationInterval the issued export's in-place rotation
	// period, and Extensions the consumer's requested extensions.
	DatabaseMode        string   `json:"database_mode,omitempty"`
	DatabaseGeneration  int      `json:"database_generation,omitempty"`
	RotationInterval    string   `json:"rotation_interval,omitempty"`
	Extensions          []string `json:"extensions,omitempty"`
	ApplicationType     string   `json:"application_type,omitempty"`
	Confidential        bool     `json:"confidential,omitempty"`
	Redirects           []string `json:"redirects,omitempty"`
	PostLogout          string   `json:"post_logout,omitempty"`
	Roles               []string `json:"roles,omitempty"`
	Validates           string   `json:"validates,omitempty"`
	Capabilities        []string `json:"capabilities,omitempty"`
	OIDCIssuer          string   `json:"oidc_issuer,omitempty"`
	ClientID            string   `json:"client_id,omitempty"`
	Audience            string   `json:"audience,omitempty"`
	Scopes              string   `json:"scopes,omitempty"`
	RoleClaim           string   `json:"role_claim,omitempty"`
	Version             int      `json:"version"`
	AuthorityDeployment string   `json:"authority_deployment,omitempty"`
	AuthoritySecret     string   `json:"authority_secret,omitempty"`
	// AuthorityProducerUnit selects which instance of a unit-scoped export an
	// import consumes. It is empty for every other binding.
	AuthorityProducerUnit string `json:"authority_producer_unit,omitempty"`
	// GlobalSecret names a compiled platform capability. It is mutually
	// exclusive with deployment authority identity and never contains a path.
	GlobalSecret string `json:"global_secret,omitempty"`
	// Sink is the materialization kind; the environment mapping is the default.
	// Directory is the declared container directory of a file bundle. Neither
	// names a host location: the target derives every path it owns.
	Sink      string `json:"sink,omitempty"`
	Directory string `json:"directory,omitempty"`
}

// IsServiceEndpoint reports whether this binding materializes grant-network
// wiring rather than an OpenBao value.
func (b SecretBinding) IsServiceEndpoint() bool {
	return b.Type == contract.TypeServiceEndpoint
}

// ValidateResolvedParts refuses a structured import whose producer wiring was
// never resolved. Its catalog generation is not a KV password version.
func (b SecretBinding) ValidateResolvedParts() error {
	if len(b.Parts) == 0 {
		return nil
	}
	if b.IsServiceEndpoint() {
		if b.Host == "" || b.Port <= 0 {
			return fmt.Errorf("service endpoint %s has no resolved host/port", b.Secret)
		}
		return nil
	}
	if b.IsDatabaseCredentials() || b.IsOIDCClient() {
		return nil
	}
	return fmt.Errorf("structured secret %s has no resolved resource type", b.Secret)
}

// IsDatabaseCredentials reports whether this binding materializes a dynamic
// PostgreSQL lease together with grant-network wiring.
func (b SecretBinding) IsDatabaseCredentials() bool {
	return b.Type == contract.TypeDatabaseCredentials
}

func (b SecretBinding) IsOIDCClient() bool {
	return b.Type == contract.TypeOIDCClient
}

// IsResourceServer reports an oidc_client binding that only validates access
// tokens of an existing IAM client. The adapter reads that client's authority
// metadata and reconciles no application, redirect, post-logout URI or secret.
func (b SecretBinding) IsResourceServer() bool {
	return b.IsOIDCClient() && b.Validates != ""
}

// IsOwnIssuerClient reports a client the deployment imports from its own oidc
// issuer, such as Account signing in through the identity system it is part of.
func (b SecretBinding) IsOwnIssuerClient(deployment string) bool {
	return b.IsOIDCClient() && b.AuthorityDeployment != "" && b.AuthorityDeployment == deployment
}

// IsIssuedPAT reports a same-unit Login PAT: a scalar issued password whose
// issuer is the unit's own OIDC adapter. It must not be read from OpenBao
// before the backend is ready.
func (b SecretBinding) IsIssuedPAT() bool {
	return b.Type == contract.TypePassword && b.Issuer == contract.IssuerOIDC
}

// PartValue returns one structured part of a service_endpoint or
// database_credentials binding.
func (b SecretBinding) PartValue(part string) (string, error) {
	switch part {
	case contract.PartHost:
		if b.Host == "" {
			return "", fmt.Errorf("host was not delivered")
		}
		return b.Host, nil
	case contract.PartPort:
		if b.Port <= 0 || b.Port > 65535 {
			return "", fmt.Errorf("port was not delivered")
		}
		return strconv.Itoa(b.Port), nil
	case contract.PartDatabase:
		if b.Database == "" {
			return "", fmt.Errorf("database was not delivered")
		}
		return b.Database, nil
	case contract.PartUsername:
		if b.Username == "" {
			return "", fmt.Errorf("username was not delivered")
		}
		return b.Username, nil
	case contract.PartPassword:
		if b.Password == "" {
			return "", fmt.Errorf("password was not delivered")
		}
		return b.Password, nil
	case contract.PartIssuer:
		if b.OIDCIssuer == "" {
			return "", fmt.Errorf("issuer was not delivered")
		}
		return b.OIDCIssuer, nil
	case contract.PartClientID:
		if b.ClientID == "" {
			return "", fmt.Errorf("client_id was not delivered")
		}
		return b.ClientID, nil
	case contract.PartAudience:
		if b.Audience == "" {
			return "", fmt.Errorf("audience was not delivered")
		}
		return b.Audience, nil
	case contract.PartScopes:
		if b.Scopes == "" {
			return "", fmt.Errorf("scopes was not delivered")
		}
		return b.Scopes, nil
	case contract.PartRoleClaim:
		if b.RoleClaim == "" {
			return "", fmt.Errorf("role_claim was not delivered")
		}
		return b.RoleClaim, nil
	case contract.PartClientSecret:
		if b.Password == "" {
			return "", fmt.Errorf("client_secret was not delivered")
		}
		return b.Password, nil
	default:
		return "", fmt.Errorf("unknown part %q", part)
	}
}

// IsFile reports whether this binding materializes a read-only file bundle
// instead of an environment entry.
func (b SecretBinding) IsFile() bool { return b.Sink == SinkFile }

// ContainerFile is the read-only path the container sees: one file named after
// the local alias inside the declared directory.
func (b SecretBinding) ContainerFile() string {
	return contract.BundleFilePath(b.Directory, b.Secret)
}

// AuthorityUnit is the instance selector of this binding's authority path: a
// unit-scoped owned declaration has one value per unit; a deployment-scoped
// owned secret has one. An import selects the producer instance it names, which
// is empty unless the export is unit-scoped.
func (b SecretBinding) AuthorityUnit(unit string) string {
	if b.AuthorityDeployment != "" {
		return b.AuthorityProducerUnit
	}
	if b.Scope == contract.ScopeUnit {
		return unit
	}
	return ""
}

// AuthorityIdentity returns the deployment and secret id of the concrete
// authority object this binding materializes.
func (b SecretBinding) AuthorityIdentity(deployment string) (authorityDeployment, authoritySecret string) {
	if b.AuthorityDeployment != "" {
		return b.AuthorityDeployment, b.AuthoritySecret
	}
	return deployment, b.Secret
}

// Endpoint is one declared listener inside a service's container.
type Endpoint struct {
	Name          string `json:"name"`
	Protocol      string `json:"protocol"`
	ContainerPort int    `json:"container_port"`
}

// Service is one Compose service of the unit's project together with the
// readiness classification the rendered graph gives it. Every service of the
// document travels: a unit is the whole Compose project, not one container.
type Service struct {
	Name      string     `json:"name"`
	Image     string     `json:"image"`
	Endpoints []Endpoint `json:"endpoints,omitempty"`
	// Revision retains the Compose label of an unchanged service. Older
	// activation payloads use the unit's desired SHA for every service.
	Revision        string `json:"revision,omitempty"`
	generationLabel string
	fileGeneration  string
	mounted         *UnitState
	// OneShot marks a service the graph depends on through
	// depends_on.condition: service_completed_successfully — the Compose-native
	// signal that it is a deployment one-shot such as a schema migration.
	OneShot bool `json:"one_shot,omitempty"`
	// Healthcheck records that the document defines a native Compose
	// healthcheck, which the contract makes the readiness signal of every
	// healthchecked service.
	Healthcheck bool `json:"healthcheck,omitempty"`
}

func (s Service) revision(unitSHA string) string {
	if s.Revision != "" {
		return s.Revision
	}
	return unitSHA
}

// HostApplication is the executor-owned process half of a unit. The system
// target only consumes its endpoint and routes; artifact bytes and process
// lifecycle stay on the separately enrolled user executor.
type HostApplication struct {
	Name        string                   `json:"name"`
	Executor    string                   `json:"executor"`
	Artifact    contract.HostArtifact    `json:"artifact"`
	Arguments   []string                 `json:"arguments,omitempty"`
	Healthcheck contract.HostHealthcheck `json:"healthcheck"`
}

// Route binds one declared endpoint to a hostname and exposure class. An
// endpoint is declared once on the service and a unit carries one route for
// each endpoint it publishes; the listener port stays in the graph, so only one
// place describes the endpoint.
type Route struct {
	Service            string            `json:"service"`
	Endpoint           string            `json:"endpoint"`
	Host               string            `json:"host"`
	Aliases            []string          `json:"aliases,omitempty"`
	Exposure           string            `json:"exposure"`
	Protocol           string            `json:"protocol,omitempty"`
	Path               string            `json:"path,omitempty"`
	TLS                string            `json:"tls,omitempty"`
	Monitor            *contract.Monitor `json:"monitor,omitempty"`
	Analytics          string            `json:"analytics,omitempty"`
	AnalyticsScriptURL string            `json:"analytics_script_url,omitempty"`
	AnalyticsWebsiteID string            `json:"analytics_website_id,omitempty"`
}

// Hosts returns the canonical host followed by its aliases. Every name in the
// list reaches the same unit-local backend.
func (r Route) Hosts() []string {
	return append([]string{r.Host}, r.Aliases...)
}

// MonitorPath returns the route's probe path, including the legacy-payload
// default used before monitor metadata traveled in activation bundles.
func (r Route) MonitorPath() string {
	return contract.Route{Monitor: r.Monitor}.MonitorPath()
}

// MonitorResponses returns the route's exact accepted probe responses.
func (r Route) MonitorResponses() []int {
	return contract.Route{Monitor: r.Monitor}.MonitorResponses()
}

// Publication binds one declared tcp or udp endpoint to a hostname and serves
// the endpoint's own port on the target addresses selected by its exposure.
type Publication struct {
	Service  string `json:"service"`
	Endpoint string `json:"endpoint"`
	Host     string `json:"host"`
	Exposure string `json:"exposure"`
	Protocol string `json:"protocol"`
	Port     int    `json:"port"`
}

// Key is the service.endpoint identity of this publication.
func (p Publication) Key() string {
	return p.Service + "." + p.Endpoint
}

// ManagementListener is a target-local administrative listener Wepwawet binds
// on the target's mesh address. It is runtime wiring rather than a manifest
// port: a deployment declares the endpoint, and Wepwawet decides that the
// authority reaches it over the mesh. Application traffic never uses it —
// consumers reach the service through their own grant networks.
type ManagementListener struct {
	Service string `json:"service"`
	Port    int    `json:"port"`
}

// VolumePlacement is one logical volume's storage-class request. Only the
// Compose volume name, the class and the optional numeric owner travel: the
// backing root is target-local configuration and never enters a manifest, a
// bundle or central state.
type VolumePlacement struct {
	Volume  string `json:"volume"`
	Storage string `json:"storage"`
	// Owner is the "UID:GID" the backing directory is handed to, empty when
	// the document asked for none.
	Owner string `json:"owner,omitempty"`
}

// InlineConfig is repository-authored, non-secret Compose config content after
// the unit's declared interpolation inputs have been applied. The target turns
// it into a file-backed Compose config before starting the unit.
type InlineConfig struct {
	Name    string `json:"name"`
	Content string `json:"content"`
	// Mode is the read/execute permission the file-backed local Compose
	// implementation must expose inside every service that references it.
	// Zero means an older bundle that predates this field and uses Compose's
	// default 0444 mode.
	Mode uint32 `json:"mode,omitempty"`
}

// Bundle is the credential-free payload the server persists and delivers.
//
// Values is the one exception and is never part of a persisted bundle: the
// machine API fills it in while answering one enrolled target's authenticated
// poll, so secret material exists only on that mTLS response and in the
// target's own restrictive materialization.
type Bundle struct {
	Deployment      string            `json:"deployment"`
	Unit            string            `json:"unit"`
	Target          string            `json:"target"`
	DesiredSHA      string            `json:"desired_sha"`
	DocumentSHA     string            `json:"document_sha256"`
	Document        string            `json:"document"`
	Services        []Service         `json:"services"`
	HostApplication *HostApplication  `json:"host_application,omitempty"`
	Routes          []Route           `json:"routes,omitempty"`
	Publications    []Publication     `json:"publications,omitempty"`
	Secrets         []SecretBinding   `json:"secrets,omitempty"`
	Backups         []BackupCoverage  `json:"backups,omitempty"`
	Volumes         []VolumePlacement `json:"volumes,omitempty"`
	InlineConfigs   []InlineConfig    `json:"inline_configs,omitempty"`
	Credentials     []CredentialMount `json:"credentials,omitempty"`
	Grants          []GrantAttachment `json:"grants,omitempty"`
	ServiceGrants   []ServiceGrant    `json:"service_grants,omitempty"`
	// Management is the set of listeners Wepwawet publishes on the target's
	// mesh address for this unit, currently the database issuer's own listener.
	Management []ManagementListener `json:"management,omitempty"`
	// ComposeEnv is the unit's non-secret inputs to Compose interpolation.
	// Validation proved the document renders with exactly these values.
	ComposeEnv map[string]string `json:"compose_env,omitempty"`
	Values     map[string]string `json:"secret_values,omitempty"`
	// RegistryAuth is the platform-owned pull credential. It is not a unit
	// binding. RegistryValue is poll-only and never persisted.
	RegistryAuth  *RegistryCredential `json:"registry_auth,omitempty"`
	RegistryValue string              `json:"registry_value,omitempty"`
	// IAM is the same-unit Login PAT activation: a System JWT and the
	// management listener the adapter calls after the issuer subgraph is ready.
	IAM *IAMActivation `json:"iam,omitempty"`
	// LoginPolicy is the issuer's declared login policy, reconciled once the
	// unit is ready.
	LoginPolicy *contract.LoginPolicy `json:"login_policy,omitempty"`
}

type CredentialMount struct {
	Binding string `json:"binding"`
	Service string `json:"service"`
	Source  string `json:"source"`
	Target  string `json:"target"`
}

// ServiceGrant is the complete value-free desired wiring of one target-local
// workload identity. Private keys and certificate bodies never enter this
// payload.
type ServiceGrant struct {
	ID                 string   `json:"id"`
	DesiredPresent     bool     `json:"desired_present"`
	Locality           string   `json:"locality"`
	Side               string   `json:"side"`
	Protocol           string   `json:"protocol"`
	Capabilities       []string `json:"capabilities,omitempty"`
	ProducerDeployment string   `json:"producer_deployment"`
	ProducerUnit       string   `json:"producer_unit"`
	ProducerService    string   `json:"producer_service"`
	ProducerPort       int      `json:"producer_port"`
	ConsumerDeployment string   `json:"consumer_deployment"`
	ConsumerUnit       string   `json:"consumer_unit"`
	ConsumerService    string   `json:"consumer_service"`
	ConsumerAlias      string   `json:"consumer_alias"`
	EgressHost         string   `json:"egress_host"`
	ProviderTarget     string   `json:"provider_target"`
	ConsumerTarget     string   `json:"consumer_target"`
	TransportHost      string   `json:"transport_host,omitempty"`
	TransportPort      int      `json:"transport_port,omitempty"`
	IngressGeneration  int      `json:"ingress_generation,omitempty"`
	EgressGeneration   int      `json:"egress_generation,omitempty"`
	ClientSerial       string   `json:"client_serial,omitempty"`
	ClientExpiresAt    string   `json:"client_expires_at,omitempty"`
	ServerSerial       string   `json:"server_serial,omitempty"`
	ServerExpiresAt    string   `json:"server_expires_at,omitempty"`
	ProxyHealth        string   `json:"proxy_health,omitempty"`
}

// IAMActivation is value-free except SystemJWT, which is poll-only like Values.
type IAMActivation struct {
	Issuer         string `json:"issuer,omitempty"`
	SystemJWT      string `json:"system_jwt,omitempty"`
	SystemUser     string `json:"system_user,omitempty"`
	Audience       string `json:"audience,omitempty"`
	PATUserID      string `json:"pat_user_id,omitempty"`
	PATAlias       string `json:"pat_alias,omitempty"`
	Management     string `json:"management_service,omitempty"`
	ManagementHost string `json:"management_host,omitempty"`
	Port           int    `json:"management_port,omitempty"`
}

// GrantAttachment is one concrete target-local grant this unit participates in.
// Names, aliases and labels are derived; they never appear in a deployment
// manifest.
type GrantAttachment struct {
	Name               string   `json:"name"`
	ProviderAlias      string   `json:"provider_alias"`
	Port               int      `json:"port"`
	Role               string   `json:"role"`
	ProviderService    string   `json:"provider_service,omitempty"`
	ConsumerServices   []string `json:"consumer_services,omitempty"`
	ProducerDeployment string   `json:"producer_deployment"`
	ProducerUnit       string   `json:"producer_unit"`
	ProducerSecret     string   `json:"producer_secret"`
	ConsumerDeployment string   `json:"consumer_deployment"`
	ConsumerUnit       string   `json:"consumer_unit"`
	ConsumerAlias      string   `json:"consumer_alias"`
}

const (
	GrantRoleProvider = "provider"
	GrantRoleConsumer = "consumer"
)

// BackupCoverage is the logical coverage record of one durable named volume.
// It carries the declaration id, the Compose volume name, the policy, the
// consistency mode and the applied policy's destination-aware captures: never
// a rendered Docker volume name, host path, mountpoint, repository endpoint or
// credential. Logical destination identities travel so the target can run the
// exact platform policy while the control plane is unreachable.
type BackupCoverage struct {
	ID     string `json:"id"`
	Volume string `json:"volume,omitempty"`
	// Database is the imported alias a database source covers. Exactly one of
	// Volume and Database is set; a database source states no consistency,
	// because an online logical dump is the only mode it has.
	Database    string          `json:"database,omitempty"`
	Policy      string          `json:"policy"`
	Consistency string          `json:"consistency,omitempty"`
	Captures    []BackupCapture `json:"captures,omitempty"`
}

// BackupCapture is one independently scheduled application backup point. Its
// destinations are closed logical identifiers resolved by the root broker.
type BackupCapture struct {
	Name         string   `json:"name"`
	Schedule     string   `json:"schedule"`
	Delay        string   `json:"delay"`
	Destinations []string `json:"destinations"`
}

// RouteHosts returns every hostname this unit publishes: each route's canonical
// host followed by that route's aliases.
func (b Bundle) RouteHosts() []string {
	var hosts []string
	for _, route := range b.Routes {
		hosts = append(hosts, route.Hosts()...)
	}
	return hosts
}

// BindingHosts returns every hostname this unit still names, whether by a
// route or a publication. A hostname shared by several bindings appears once.
func (b Bundle) BindingHosts() []string {
	seen := map[string]bool{}
	var hosts []string
	for _, host := range append(append([]string{}, b.RouteHosts()...), b.PublicationHosts()...) {
		if seen[host] {
			continue
		}
		seen[host] = true
		hosts = append(hosts, host)
	}
	return hosts
}

// PublicationHosts returns every hostname this unit's publications name.
func (b Bundle) PublicationHosts() []string {
	return publicationHosts(b)
}

// Listeners returns the claimed target+protocol+port identities this bundle
// publishes.
func (b Bundle) Listeners() []contract.Listener {
	out := make([]contract.Listener, 0, len(b.Publications))
	for _, publication := range b.Publications {
		out = append(out, contract.Listener{Protocol: publication.Protocol, Port: publication.Port})
	}
	return out
}

// RoutedEndpoint returns the graph endpoint one route publishes.
func (b Bundle) RoutedEndpoint(route Route) (Endpoint, bool) {
	for _, service := range b.Services {
		if service.Name != route.Service {
			continue
		}
		for _, endpoint := range service.Endpoints {
			if endpoint.Name == route.Endpoint {
				return endpoint, true
			}
		}
	}
	return Endpoint{}, false
}

// ActivationResult is the part of a reported activation the control plane acts
// on. The rest of the result is an operator-facing receipt; these hostnames are
// the ones the target stopped serving because this revision no longer names
// them, and central owes them their DNS records and hostname claims back.
type ActivationResult struct {
	Withdrawn []string `json:"withdrawn,omitempty"`
	// Databases is what this activation did to each logical database it
	// prepared: created empty, or reused one already owned by the expected
	// owner role. A database it could not prove ownership of never reaches a
	// result, because the activation itself is refused.
	Databases     []DatabaseOrigin     `json:"databases,omitempty"`
	ServiceGrants []ServiceGrantStatus `json:"service_grants,omitempty"`
	PublicTLS     *PublicTLSReceipt    `json:"public_tls,omitempty"`
}

type ServiceGrantStatus struct {
	ID                string `json:"id"`
	Side              string `json:"side"`
	IngressGeneration int    `json:"ingress_generation,omitempty"`
	EgressGeneration  int    `json:"egress_generation,omitempty"`
	ClientSerial      string `json:"client_serial"`
	ClientExpiresAt   string `json:"client_expires_at"`
	ServerSerial      string `json:"server_serial"`
	ServerExpiresAt   string `json:"server_expires_at"`
	ProxyHealth       string `json:"proxy_health"`
}

// DatabaseOrigin is one activation's honest report about one logical database:
// the consumer's own alias, the generation it prepared, and whether that
// generation started empty or was reattached to. It carries no database name,
// role, connection or credential.
type DatabaseOrigin struct {
	Alias      string `json:"alias"`
	Generation int    `json:"generation"`
	Origin     string `json:"origin"`
}

// Generations is the value-free description of the secret material this bundle
// expects, as a stable label the runtime can be compared against.
func (b Bundle) Generations() string { return b.generationsFor("") }

func (b Bundle) generationsFor(service string) string {
	if len(b.Secrets) == 0 {
		return ""
	}
	parts := make([]string, 0, len(b.Secrets))
	for _, binding := range b.Secrets {
		if service != "" && binding.Service != service {
			continue
		}
		entry := fmt.Sprintf("%s=%d", binding.Secret, binding.Version)
		if binding.IsServiceEndpoint() {
			entry = fmt.Sprintf("%s=%d:%s:%d", binding.Secret, binding.Version, binding.Host, binding.Port)
		}
		if binding.IsDatabaseCredentials() {
			entry = fmt.Sprintf("%s=%d:%s:%d:%s", binding.Secret, binding.Version, binding.Host, binding.Port, binding.Database)
			if binding.CredentialRevision != "" {
				entry += ":" + binding.CredentialRevision
			}
		}
		parts = append(parts, entry)
	}
	sort.Strings(parts)
	return strings.Join(slices.Compact(parts), ",")
}

// ProjectName is the deterministic Compose project for a unit. The contract
// owns the derivation, so validation and bundling render under the same name
// the daemon activates under.
func ProjectName(deployment, unit string) string {
	return contract.ProjectName(deployment, unit)
}

// VolumeName is the Docker volume Compose creates for a unit's logical volume.
// Compose joins the project name to the volume key with `_`; Wepwawet never
// sets an explicit `name:` on the generated volume, so this is the only string
// an operator can create in advance of first activation.
func VolumeName(deployment, unit, volume string) string {
	return ProjectName(deployment, unit) + "_" + volume
}

// VolumeLabels are the ownership labels written onto every covered volume.
// The broker resolves a volume only by these, so an operator-created volume
// must carry the same set for later backup resolution to find it.
func VolumeLabels(deployment, unit, volume, backup string) map[string]string {
	return map[string]string{
		labelDeployment: deployment,
		labelUnit:       unit,
		labelVolume:     volume,
		labelBackup:     backup,
	}
}

// UnitState is the live view of one Compose service. Status and ExitCode are
// Docker's own container state; Health is the native Compose healthcheck
// status ("healthy", "unhealthy", "starting") and is empty when the document
// defines none.
type UnitState struct {
	Present     bool
	Status      string
	ExitCode    int
	Health      string
	ContainerID string
	StopTimeout *int // Docker Config.StopTimeout in seconds, nil for its platform default.
	Image       string
	SHA         string
	Deployment  string
	Unit        string
	Generations string
	bindSources []string
	// Ports maps each published container port to the loopback host port it
	// is served on. A unit may route several endpoints of one service, so one
	// number could not describe the service's publication.
	Ports  map[int]int
	BindIP string
	// Bindings lists every host mapping, including public publications, so
	// preflight can tell this unit's own listeners from unmanaged ones.
	Bindings []PortBinding
}

// PortBinding is one live host mapping reported by Docker.
type PortBinding struct {
	Protocol      string
	HostIP        string
	HostPort      int
	ContainerPort int
}

// VolumeState is the live view of one Docker volume, looked up by the name
// Compose will bind. Present is false when that name does not exist yet.
// Deployment, Unit and Volume carry the ownership labels the volume was found
// with; all three are empty when it carries none of them. Storage and Backing
// carry the recorded placement metadata: empty means an ordinary default
// Docker volume.
type VolumeState struct {
	Present       bool
	Deployment    string
	Unit          string
	Volume        string
	Storage       string
	Backing       string
	Driver        string
	DriverOptions map[string]string
}

// Runtime inspects and starts a Compose project. Up starts every service
// without waiting; readiness is judged by polling Inspect against the same
// predicate that decides liveness.
type Runtime interface {
	Inspect(project, service string) (UnitState, error)
	InspectVolume(name string) (VolumeState, error)
	Up(dir, project string) error
}

// PortStore remembers a unit's loopback host ports, one per routed endpoint.
type PortStore interface {
	Get(key string) (int, bool, error)
	Has(port int) (bool, error)
	// Keys returns every allocation key beginning with prefix, so a unit's own
	// allocations can be reconciled or released without a document.
	Keys(prefix string) ([]string, error)
	Put(key string, port int) error
	Delete(key string) error
}

// PortAllocation is one target-local route reservation and its complete
// deployment ownership identity.
type PortAllocation struct {
	Port       int    `json:"port"`
	Deployment string `json:"deployment"`
	Unit       string `json:"unit"`
	Service    string `json:"service"`
	Endpoint   string `json:"endpoint"`
}

type routeWithdrawalStore interface {
	recordRouteWithdrawals(deployment, unit string, hosts []string) error
	routeWithdrawals(deployment, unit string) ([]string, error)
}

// Activate starts or reuses one unit. A healthy unit at the same SHA is not recreated.
func Activate(rt Runtime, ports PortStore, stateDir string, payload string) (status, result string, err error) {
	return ActivateRoute(rt, ports, stateDir, payload, Publisher{})
}

// ActivateRoute starts or reuses one unit and publishes its private route.
func ActivateRoute(rt Runtime, ports PortStore, stateDir string, payload string, pub Publisher) (status, result string, err error) {
	var bundle Bundle
	if err := json.Unmarshal([]byte(payload), &bundle); err != nil {
		return statusFailed, encodeResult(map[string]string{"error": "malformed activation bundle"}), nil
	}
	if bundle.Deployment == "" || bundle.Unit == "" || bundle.DesiredSHA == "" || len(bundle.Services) == 0 {
		return statusFailed, encodeResult(map[string]string{"error": "activation bundle is incomplete"}), nil
	}
	if err := contract.ValidIdent(bundle.Deployment); err != nil {
		return statusFailed, encodeResult(map[string]string{"error": err.Error()}), nil
	}
	if err := contract.ValidIdent(bundle.Unit); err != nil {
		return statusFailed, encodeResult(map[string]string{"error": err.Error()}), nil
	}
	if err := checkServices(bundle); err != nil {
		return statusFailed, encodeResult(map[string]string{"error": err.Error()}), nil
	}
	if err := checkSecrets(bundle); err != nil {
		return statusFailed, encodeResult(map[string]string{"error": err.Error()}), nil
	}
	if err := checkRegistryAuth(bundle); err != nil {
		return statusFailed, encodeResult(map[string]string{"error": err.Error()}), nil
	}
	if err := checkBackupCoverage(bundle); err != nil {
		return statusFailed, encodeResult(map[string]string{"error": err.Error()}), nil
	}
	if err := checkVolumePlacements(bundle); err != nil {
		return statusFailed, encodeResult(map[string]string{"error": err.Error()}), nil
	}
	// The bulk root and its availability marker are checked before any
	// runtime work: an activation requesting bulk must fail here rather than
	// after Compose has started on the wrong storage.
	bulk, err := resolveBulkStorage(rt, bundle)
	if err != nil {
		return statusFailed, encodeResult(map[string]string{"error": err.Error()}), nil
	}
	if err := checkRoutes(bundle, pub); err != nil {
		return statusFailed, encodeResult(map[string]string{"error": err.Error()}), nil
	}
	if err := checkPublications(bundle, pub); err != nil {
		return statusFailed, encodeResult(map[string]string{"error": err.Error()}), nil
	}
	project := ProjectName(bundle.Deployment, bundle.Unit)
	states, err := inspectGraph(rt, project, bundle)
	if err != nil {
		return statusFailed, encodeResult(map[string]string{"error": err.Error()}), nil
	}
	for _, state := range states {
		if state.Present && (state.Deployment != bundle.Deployment || state.Unit != bundle.Unit) {
			return statusFailed, encodeResult(map[string]string{
				"error": "compose project " + project + " exists and is not owned by this unit",
			}), nil
		}
	}
	// Volume existence has to be observed before Up: afterwards every covered
	// volume exists, so a freshly created empty volume would look reused.
	volumes, err := inspectCoveredVolumes(rt, bundle, bulk)
	if err != nil {
		return statusFailed, encodeResult(map[string]string{"error": err.Error()}), nil
	}
	// Withdrawal runs before either path allocates, so a binding dropped by
	// this revision has already given its loopback port back and a new binding
	// of the same revision may take it.
	withdrawn, err := withdrawDroppedRoutes(ports, pub, bundle)
	if err != nil {
		return statusFailed, encodeResult(map[string]string{"error": err.Error()}), nil
	}
	dir := filepath.Join(stateDir, "units", bundle.Deployment, bundle.Unit)
	dropped, err := withdrawDroppedPublications(dir, bundle)
	if err != nil {
		return statusFailed, encodeResult(map[string]string{"error": err.Error()}), nil
	}
	withdrawn = append(withdrawn, dropped...)
	for i, service := range bundle.Services {
		label := bundle.generationsFor(service.Name)
		if states[i].Present {
			bundle.Services[i].mounted = &states[i]
		}
		// Older containers carry the generations for the entire project.
		// Retain that immutable label only while this service's own entries
		// still match. A rotation must change its Compose configuration.
		if service.Revision != "" && states[i].SHA == service.Revision && includesGenerations(states[i].Generations, label) {
			label = states[i].Generations
			// A pre-upgrade file mount can share a generation directory with
			// other services. Keep its exact source until this service changes.
			bundle.Services[i].fileGeneration = states[i].mountedSecretGeneration(dir)
		}
		bundle.Services[i].generationLabel = label
	}
	if live(dir, bundle, states) {
		allocated, err := reusePorts(ports, bundle, states)
		if err != nil {
			return statusFailed, encodeResult(map[string]string{"error": err.Error()}), nil
		}
		// An earlier run can fail after its redeploy was already healthy, so
		// reuse still owes that cleanup. The unchanged desired SHA is the same
		// document and therefore the same bindings, and the unchanged
		// generations are the same versions, so the material this bundle
		// describes is exactly the material the live containers mount.
		if err := pruneBundles(dir, bundle, states); err != nil {
			return statusFailed, encodeResult(map[string]string{"error": err.Error(), "project": project}), nil
		}
		if bundle.RegistryAuth != nil {
			if err := MaterializeDockerAuth(stateDir, bundle.RegistryValue); err != nil {
				return statusFailed, encodeResult(map[string]string{"error": err.Error(), "project": project}), nil
			}
		}
		pending, err := reconcileBundleGrants(rt, bundle)
		if err != nil {
			return statusFailed, encodeResult(map[string]string{"error": err.Error(), "project": project}), nil
		}
		published, err := publishRoutes(pub, allocated)
		if err != nil {
			return statusFailed, encodeResult(map[string]string{"error": err.Error()}), nil
		}
		withdrawn, err = reconcileWithdrawals(ports, bundle, withdrawn)
		if err != nil {
			return statusFailed, encodeResult(map[string]string{"error": err.Error()}), nil
		}
		held, remaining, err := poolOccupancy(ports)
		if err != nil {
			return statusFailed, encodeResult(map[string]string{"error": err.Error()}), nil
		}
		if err := recordPublicationHosts(dir, bundle); err != nil {
			return statusFailed, encodeResult(map[string]string{"error": err.Error()}), nil
		}
		if err := writeHealthDefinition(dir, bundle, states); err != nil {
			return statusFailed, encodeResult(map[string]string{"error": err.Error(), "project": project}), nil
		}
		return statusSucceeded, encodeResult(success(bundle, project, states, allocated, true, published, volumes, pending, withdrawn, held, remaining)), nil
	}

	allocated, err := allocatePorts(ports, bundle)
	if err != nil {
		return statusFailed, encodeResult(map[string]string{"error": err.Error()}), nil
	}
	if bundle.RegistryAuth != nil {
		if err := MaterializeDockerAuth(stateDir, bundle.RegistryValue); err != nil {
			return statusFailed, encodeResult(map[string]string{"error": err.Error()}), nil
		}
	}
	if err := ensureBundleGrantNetworks(rt, bundle); err != nil {
		return statusFailed, encodeResult(map[string]string{"error": err.Error()}), nil
	}
	if err := ensureBulkDirectories(bulk); err != nil {
		return statusFailed, encodeResult(map[string]string{"error": err.Error()}), nil
	}
	if err := reconcileOIDCClients(bundle, pub.BindIP, dir, false); err != nil {
		return statusFailed, encodeResult(map[string]string{"error": err.Error(), "project": project}), nil
	}
	if err := writeUnitFiles(dir, bundle, project, allocated, bulk, pub.PublicBind, pub.BindIP); err != nil {
		return statusFailed, encodeResult(map[string]string{"error": err.Error()}), nil
	}
	if err := preflightPublications(rt, pub, bundle, project); err != nil {
		return statusFailed, encodeResult(map[string]string{"error": err.Error()}), nil
	}
	dependents := ownIssuerServices(bundle)
	if len(dependents) > 0 {
		first := servicesExcept(bundle, dependents)
		if err := upServices(rt, dir, project, first); err != nil {
			return statusFailed, encodeResult(map[string]string{"error": err.Error(), "project": project}), nil
		}
		if _, err := waitReady(rt, project, bundleWithoutServices(bundle, dependents)); err != nil {
			return statusFailed, encodeResult(map[string]string{"error": err.Error(), "project": project}), nil
		}
		if hasIssuedPAT(bundle) {
			if err := issueLoginPATs(dir, bundle, pub.BindIP); err != nil {
				return statusFailed, encodeResult(map[string]string{"error": err.Error(), "project": project}), nil
			}
		}
		if err := reconcileOIDCClients(bundle, pub.BindIP, dir, true); err != nil {
			return statusFailed, encodeResult(map[string]string{"error": err.Error(), "project": project}), nil
		}
		if err := writeUnitFiles(dir, bundle, project, allocated, bulk, pub.PublicBind, pub.BindIP); err != nil {
			return statusFailed, encodeResult(map[string]string{"error": err.Error()}), nil
		}
	}
	if err := rt.Up(dir, project); err != nil {
		return statusFailed, encodeResult(map[string]string{"error": err.Error(), "project": project}), nil
	}
	after, err := waitReady(rt, project, bundle)
	if err != nil {
		return statusFailed, encodeResult(map[string]string{"error": err.Error(), "project": project}), nil
	}
	for i, service := range bundle.Services {
		if !after[i].matches(bundle, service) {
			return statusFailed, encodeResult(map[string]string{"error": "service " + service.Name + " does not match the activation", "project": project}), nil
		}
	}
	if err := reconcileLoginPolicy(bundle, pub.BindIP); err != nil {
		return statusFailed, encodeResult(map[string]string{"error": err.Error(), "project": project}), nil
	}
	if err := revokeRetiredPATs(dir, bundle, pub.BindIP); err != nil {
		return statusFailed, encodeResult(map[string]string{"error": err.Error(), "project": project}), nil
	}
	// The new generation is live and healthy, so material no activation needs
	// any more can go. Until this point every earlier generation stays intact.
	if err := pruneBundles(dir, bundle, after); err != nil {
		return statusFailed, encodeResult(map[string]string{"error": err.Error(), "project": project}), nil
	}
	pending, err := reconcileBundleGrants(rt, bundle)
	if err != nil {
		return statusFailed, encodeResult(map[string]string{"error": err.Error(), "project": project}), nil
	}
	published, err := publishRoutes(pub, allocated)
	if err != nil {
		return statusFailed, encodeResult(map[string]string{"error": err.Error()}), nil
	}
	withdrawn, err = reconcileWithdrawals(ports, bundle, withdrawn)
	if err != nil {
		return statusFailed, encodeResult(map[string]string{"error": err.Error()}), nil
	}
	held, remaining, err := poolOccupancy(ports)
	if err != nil {
		return statusFailed, encodeResult(map[string]string{"error": err.Error()}), nil
	}
	if err := recordPublicationHosts(dir, bundle); err != nil {
		return statusFailed, encodeResult(map[string]string{"error": err.Error(), "project": project}), nil
	}
	if err := writeHealthDefinition(dir, bundle, after); err != nil {
		return statusFailed, encodeResult(map[string]string{"error": err.Error(), "project": project}), nil
	}
	return statusSucceeded, encodeResult(success(bundle, project, after, allocated, false, published, volumes, pending, withdrawn, held, remaining)), nil
}

func grantRuntime(rt Runtime, required bool) (GrantRuntime, error) {
	gr, ok := rt.(GrantRuntime)
	if ok {
		return gr, nil
	}
	if required {
		return nil, errors.New("grant networks require a docker runtime")
	}
	return nil, nil
}

func ensureBundleGrantNetworks(rt Runtime, bundle Bundle) error {
	gr, err := grantRuntime(rt, len(bundle.Grants) > 0)
	if err != nil || gr == nil {
		return err
	}
	if err := ensureGrantNetworks(gr, defaultGrantPool, bundle.Grants); err != nil {
		return err
	}
	_, err = attachGrantProviders(gr, bundle.Grants)
	return err
}

func reconcileBundleGrants(rt Runtime, bundle Bundle) ([]string, error) {
	gr, err := grantRuntime(rt, len(bundle.Grants) > 0)
	if err != nil || gr == nil {
		return nil, err
	}
	return ReconcileGrants(gr, bundle)
}

// inspectGraph reports the live state of every service of the graph, in the
// bundle's own order.
func inspectGraph(rt HealthRuntime, project string, bundle Bundle) ([]UnitState, error) {
	states := make([]UnitState, 0, len(bundle.Services))
	for _, service := range bundle.Services {
		state, err := rt.Inspect(project, service.Name)
		if err != nil {
			return nil, err
		}
		states = append(states, state)
	}
	return states, nil
}

// inspectCoveredVolumes reports, for each coverage record, whether the derived
// Docker volume already existed. A volume at the derived name that does not
// carry this unit's full ownership identity — another deployment's or unit's
// labels, the wrong logical volume, or none at all — is refused rather than
// adopted: Compose never labels a volume it did not create and Docker cannot
// label an existing one, so such a volume can only be repaired by removing it
// and letting this activation recreate it, before any data is poured in.
// A present volume must also match its expected placement: a bulk request
// meets a volume carrying bulk storage metadata for exactly this backing
// directory, and a default request meets one carrying none.
func inspectCoveredVolumes(rt Runtime, bundle Bundle, bulk map[string]bulkVolume) ([]map[string]any, error) {
	if len(bundle.Backups) == 0 {
		return nil, nil
	}
	finder, _ := rt.(VolumeFinder)
	out := make([]map[string]any, 0, len(bundle.Backups))
	for _, coverage := range bundle.Backups {
		name := VolumeName(bundle.Deployment, bundle.Unit, coverage.Volume)
		state, err := rt.InspectVolume(name)
		if err != nil {
			return nil, err
		}
		if state.Present && !volumeOwnedBy(state, bundle, coverage.Volume) {
			return nil, fmt.Errorf("volume %s exists and is not owned by this unit; repair or remove it explicitly", name)
		}
		if state.Present {
			wantClass, wantBacking := "", ""
			wantOptions := map[string]string(nil)
			if dir := bulk[coverage.Volume].Dir; dir != "" {
				wantClass, wantBacking = contract.StorageBulk, dir
				wantOptions = map[string]string{"type": "none", "o": "bind", "device": dir}
			}
			switch {
			case state.Storage != wantClass:
				return nil, fmt.Errorf("volume %s exists on %s storage and cannot be moved to %s; recreate it empty under the new storage class",
					name, describeStorage(state.Storage), describeStorage(wantClass))
			case state.Backing != wantBacking:
				return nil, fmt.Errorf("volume %s backing metadata does not match its expected %s storage", name, describeStorage(wantClass))
			case state.Driver != "local" || !maps.Equal(state.DriverOptions, wantOptions):
				return nil, fmt.Errorf("volume %s driver options do not match its expected %s storage", name, describeStorage(wantClass))
			}
			// A bulk volume whose backing directory is gone means an unmounted
			// or wiped disk: refuse rather than let Compose bind an empty one.
			if wantClass == contract.StorageBulk {
				if info, err := os.Stat(wantBacking); err != nil || !info.IsDir() {
					return nil, fmt.Errorf("volume %s has no usable bulk backing directory", name)
				}
			}
		}
		// A correctly labelled volume under a different name would make Compose
		// create a second identically labelled volume here and the backup
		// broker find two, so it is refused the same way.
		if finder != nil {
			found, err := finder.FindVolumeByLabels(bundle.Deployment, bundle.Unit, coverage.Volume)
			if err != nil {
				return nil, err
			}
			if found != "" && found != name {
				return nil, fmt.Errorf("volume %s already carries this unit's ownership labels for %s", found, coverage.Volume)
			}
		}
		status := "created"
		if state.Present {
			status = "reused"
		}
		out = append(out, map[string]any{"volume": coverage.Volume, "state": status})
	}
	return out, nil
}

// describeStorage names a storage class in an operator-facing message.
func describeStorage(class string) string {
	if class == "" {
		return "default"
	}
	return class
}

// BulkSource optionally reports the target's configured bulk storage root.
// The real runtime carries it as daemon configuration; a runtime without the
// capability serves no bulk placements at all.
type BulkSource interface {
	BulkStorageRoot() string
}

// bulkVolume is one bulk-placed volume resolved against this target: the
// backing directory it is bound to and, when the document asked for one, the
// identity that directory is handed to.
type bulkVolume struct {
	Dir      string
	Owner    string
	UID, GID int
}

// resolveBulkStorage returns the backing directory of every bulk-placed
// logical volume, derived deterministically from deployment, unit and volume.
// It fails before anything else happens when this target has no bulk root or
// its Ansible-installed availability marker is missing.
func resolveBulkStorage(rt Runtime, bundle Bundle) (map[string]bulkVolume, error) {
	var requested []VolumePlacement
	for _, placement := range bundle.Volumes {
		if placement.Storage == contract.StorageBulk {
			requested = append(requested, placement)
		}
	}
	if len(requested) == 0 {
		return nil, nil
	}
	root := ""
	if source, ok := rt.(BulkSource); ok {
		root = source.BulkStorageRoot()
	}
	root, err := markedBulkRoot(root)
	if err != nil {
		return nil, err
	}
	out := make(map[string]bulkVolume, len(requested))
	for _, placement := range requested {
		resolved := bulkVolume{
			Dir:   filepath.Join(root, bundle.Deployment, bundle.Unit, placement.Volume),
			Owner: placement.Owner,
		}
		if placement.Owner != "" {
			uid, gid, err := contract.ValidVolumeOwner(placement.Owner)
			if err != nil {
				return nil, fmt.Errorf("volume %s: %w", placement.Volume, err)
			}
			resolved.UID, resolved.GID = uid, gid
		}
		out[placement.Volume] = resolved
	}
	return out, nil
}

// markedBulkRoot resolves the target-owned mapping and proves its availability
// marker. Activation and the root backup broker use the same check, so both
// agree on the only directory a bulk volume may use.
func markedBulkRoot(root string) (string, error) {
	if strings.TrimSpace(root) == "" {
		return "", errors.New("bulk storage is not configured on this target")
	}
	root = filepath.Clean(strings.TrimSpace(root))
	if !filepath.IsAbs(root) {
		return "", errors.New("the target bulk root is not absolute")
	}
	info, err := os.Stat(filepath.Join(root, bulkMarkerFile))
	if err != nil || !info.Mode().IsRegular() {
		return "", fmt.Errorf("bulk storage is unavailable: %s is missing", bulkMarkerFile)
	}
	return root, nil
}

// bulkDirMode is the mode a backing directory is created with: traversable by
// every uid, because the container runtime enters the bind mount, while the
// owner declaration decides who may write.
const bulkDirMode = 0o755

// ensureBulkDirectories creates the isolated backing directory of every
// bulk-placed volume and reconciles it with the requested owner. It runs after
// volume inspection has passed and before any Compose work, so no directory is
// created for an activation that cannot proceed and Compose never starts on a
// directory the unit could not have been given.
//
// The mode is established once, when this activation creates the directory:
// MkdirAll applies the daemon's umask, so the safe mode is set explicitly
// rather than assumed. It is not reconciled afterwards. Once the directory is
// the unit's, its root mode is the unit's business — an entrypoint that chmods
// its own volume root is ordinary — and the daemon holds CAP_CHOWN but not
// CAP_FOWNER, so insisting on the mode would permanently fail the redeploy of
// an otherwise healthy unit.
//
// The owner is live state each revision restates, so it is reconciled on every
// activation, and only when it already differs: rewriting an owner that
// already matches would fail once the directory has been handed over. That is
// also why ownership is deliberately absent from the volume's identity labels,
// which record the class and backing directory — those may not change, and a
// mismatch is a refusal rather than a correction.
//
// Only the derived directory itself is touched, never its contents. Correcting
// the mount point Wepwawet created is not adoption and moves no data, while a
// recursive chown would rewrite the ownership of data Wepwawet only stores,
// which is exactly the kind of move this slice refuses.
func ensureBulkDirectories(bulk map[string]bulkVolume) error {
	for volume, placement := range bulk {
		// Lstat first, so a symlink planted at the derived path is refused
		// instead of silently deciding what chown acts on, and so creation is
		// told apart from reuse: MkdirAll does not report which it did.
		info, err := os.Lstat(placement.Dir)
		switch {
		case errors.Is(err, fs.ErrNotExist):
			if err := os.MkdirAll(placement.Dir, bulkDirMode); err != nil {
				return bulkDirError("create backing directory", volume, err)
			}
			if err := os.Chmod(placement.Dir, bulkDirMode); err != nil {
				return bulkDirError("set backing directory mode", volume, err)
			}
			if info, err = os.Lstat(placement.Dir); err != nil {
				return bulkDirError("read backing directory", volume, err)
			}
		case err != nil:
			return bulkDirError("read backing directory", volume, err)
		}
		if !info.Mode().IsDir() {
			return fmt.Errorf("the backing directory for volume %s is not a directory", volume)
		}
		if placement.Owner == "" {
			continue
		}
		stat, ok := info.Sys().(*syscall.Stat_t)
		if !ok {
			return fmt.Errorf("the backing directory for volume %s reports no owner", volume)
		}
		if int(stat.Uid) == placement.UID && int(stat.Gid) == placement.GID {
			continue
		}
		if err := os.Chown(placement.Dir, placement.UID, placement.GID); err != nil {
			return bulkDirError("hand the backing directory to "+placement.Owner, volume, err)
		}
	}
	return nil
}

// bulkDirError reports a backing-directory failure with its cause but without
// its path: an activation result reaches central state, which never carries a
// target host path.
func bulkDirError(what, volume string, err error) error {
	var path *fs.PathError
	if errors.As(err, &path) {
		err = path.Err
	}
	return fmt.Errorf("%s for volume %s: %w", what, volume, err)
}

// checkVolumePlacements rejects delivered placement metadata this target
// cannot trust: safe logical names, one known storage class, a well-formed
// numeric owner, no duplicates, and every placed volume among the covered
// ones — exact coverage means a placed volume always has a declaration too.
func checkVolumePlacements(bundle Bundle) error {
	covered := map[string]bool{}
	for _, coverage := range bundle.Backups {
		covered[coverage.Volume] = true
	}
	seen := map[string]bool{}
	for _, placement := range bundle.Volumes {
		switch {
		case contract.ValidVolumeName(placement.Volume) != nil:
			return fmt.Errorf("volume placement %q is not a logical Compose volume", placement.Volume)
		case placement.Storage != contract.StorageBulk:
			return fmt.Errorf("volume %q requests unsupported storage class %q", placement.Volume, placement.Storage)
		case placement.Owner != "" && !validOwner(placement.Owner):
			return fmt.Errorf("volume %q requests an owner that is not a numeric UID:GID", placement.Volume)
		case seen[placement.Volume]:
			return fmt.Errorf("volume %q is placed twice", placement.Volume)
		case !covered[placement.Volume]:
			return fmt.Errorf("volume %q is placed but not covered by a backup declaration", placement.Volume)
		}
		seen[placement.Volume] = true
	}
	return nil
}

// validOwner reports whether an owner request parses as a numeric UID:GID.
func validOwner(owner string) bool {
	_, _, err := contract.ValidVolumeOwner(owner)
	return err == nil
}

// VolumeFinder optionally resolves a volume by its ownership labels. The real
// runtime answers through the same label query the backup broker uses, so
// activation and the broker mean the same thing by "owned".
type VolumeFinder interface {
	FindVolumeByLabels(deployment, unit, volume string) (string, error)
}

// volumeOwnedBy reports whether an existing volume carries exactly this unit's
// ownership identity: deployment, unit and logical volume together, which is
// the same triple the backup broker resolves by.
func volumeOwnedBy(state VolumeState, bundle Bundle, volume string) bool {
	return state.Deployment == bundle.Deployment && state.Unit == bundle.Unit &&
		state.Volume == volume
}

func (state UnitState) matches(bundle Bundle, service Service) bool {
	return state.Present && state.Deployment == bundle.Deployment && state.Unit == bundle.Unit &&
		state.SHA == service.revision(bundle.DesiredSHA) && state.Generations == service.generationLabel &&
		(state.Image == "" || state.Image == service.Image)
}

func includesGenerations(label, required string) bool {
	if required == "" {
		return true
	}
	entries := strings.Split(label, ",")
	for _, entry := range strings.Split(required, ",") {
		if !slices.Contains(entries, entry) {
			return false
		}
	}
	return true
}

// A revision may change only the surrounding resources or drop a service.
// Matching retained containers alone cannot prove this unit was reconciled.
func live(dir string, bundle Bundle, states []UnitState) bool {
	var retained bool
	for i, state := range states {
		service := bundle.Services[i]
		if !state.matches(bundle, service) {
			return false
		}
		retained = retained || service.Revision != ""
	}
	if retained {
		definition, err := readHealthDefinition(dir, bundle.Deployment, bundle.Unit)
		if err != nil || definition.LiveSHA != bundle.DesiredSHA {
			return false
		}
		for i, service := range bundle.Services {
			if id := definition.Containers[service.Name]; id != "" && id != states[i].ContainerID {
				return false
			}
		}
	}
	blocking, _ := readiness(bundle, states)
	return blocking == ""
}

// readiness is this build's whole readiness gate, judging every service of the
// graph against the contract's three classes. A one-shot dependency succeeds
// by exiting zero and is not required to keep running; a healthchecked service
// must report healthy; every remaining long-lived service must be running. An
// exited service that is not a declared one-shot fails rather than passing
// silently, whatever its exit status. It returns done with an empty reason
// when the whole graph is ready, done with a reason when activation has
// failed, and neither when the graph is still on its way and waiting helps.
func readiness(bundle Bundle, states []UnitState) (blocking string, done bool) {
	for index, service := range bundle.Services {
		if blocking, done := serviceReadiness(service, states[index]); blocking != "" {
			return blocking, done
		}
	}
	return "", true
}

// serviceReadiness is the single-service form of the activation gate. Periodic
// health uses it directly so the two paths cannot disagree on any class.
func serviceReadiness(service Service, state UnitState) (blocking string, done bool) {
	where := "service " + service.Name
	switch {
	case !state.Present:
		return where + " is absent from the project", true
	case service.OneShot:
		if state.Status == "running" {
			return where + " has not completed yet", false
		}
		// Only a final exit proves completion: a document-declared restart
		// policy survives the generated override, so a looping migration reads
		// as restarting and is never satisfied.
		if state.Status != "exited" {
			return where + " has not completed yet", false
		}
		if state.ExitCode != 0 {
			return fmt.Sprintf("%s exited %d", where, state.ExitCode), true
		}
	case service.Healthcheck:
		switch state.Health {
		case "healthy":
		case "unhealthy":
			return where + ": native Compose healthcheck reported unhealthy", true
		default:
			return where + ": native Compose healthcheck did not become healthy", false
		}
	default:
		if state.Status != "running" {
			if state.Status == "exited" {
				return fmt.Sprintf("%s exited %d and is not a declared one-shot", where, state.ExitCode), true
			}
			return where + " is not running", false
		}
	}
	return "", true
}

// readinessState names the satisfied class of one service in an operation
// result; it is only called on a graph that has passed readiness.
func readinessState(service Service, state UnitState) string {
	switch {
	case !state.Present:
		return "absent"
	case service.OneShot && state.Status == "exited":
		return fmt.Sprintf("exited %d", state.ExitCode)
	case service.Healthcheck:
		return state.Health
	default:
		return "running"
	}
}

// livePort returns the loopback port the running container of one route's
// service already publishes that listener on, or zero when it publishes none.
func livePort(bundle Bundle, states []UnitState, route Route, container int) int {
	for index, service := range bundle.Services {
		if service.Name == route.Service {
			return states[index].Ports[container]
		}
	}
	return 0
}

func success(bundle Bundle, project string, states []UnitState, allocated []routeAllocation,
	reused bool, published []publishedRoute, volumes []map[string]any, grantsPending []string, withdrawn []string, poolAllocated, poolRemaining int) map[string]any {
	services := make([]map[string]any, 0, len(bundle.Services))
	for index, service := range bundle.Services {
		state := states[index]
		entry := map[string]any{
			"service":      service.Name,
			"image":        service.Image,
			"container_id": state.ContainerID,
			"state":        readinessState(service, state),
		}
		var routed []map[string]any
		for _, allocation := range allocated {
			if allocation.Route.Service != service.Name {
				continue
			}
			bind := state.BindIP
			if bind == "" {
				bind = "127.0.0.1"
			}
			routed = append(routed, map[string]any{
				"endpoint":       allocation.Route.Endpoint,
				"host_port":      allocation.Port,
				"bind":           bind,
				"container_port": allocation.Container,
			})
		}
		if len(routed) > 0 {
			entry["endpoints"] = routed
		}
		services = append(services, entry)
	}
	out := map[string]any{
		"deployment":  bundle.Deployment,
		"unit":        bundle.Unit,
		"desired_sha": bundle.DesiredSHA,
		"project":     project,
		"services":    services,
		"secrets":     generations(bundle),
		"reused":      reused,
		"port_pool": map[string]any{
			"allocated": poolAllocated,
			"remaining": poolRemaining,
		},
	}
	if len(volumes) > 0 {
		out["volumes"] = volumes
	}
	if bundle.RegistryAuth != nil {
		out["registry_auth"] = contract.GlobalIdentity(bundle.RegistryAuth.Secret)
		out["registry_version"] = bundle.RegistryAuth.Version
	}
	var routes []map[string]any
	for _, route := range published {
		entry := map[string]any{"host": route.Host, "exposure": route.Exposure}
		if len(route.Aliases) > 0 {
			entry["aliases"] = route.Aliases
		}
		if route.BindIP != "" {
			entry["tailnet_ip"] = route.BindIP
			entry["serial"] = route.Serial
		}
		routes = append(routes, entry)
	}
	if len(routes) > 0 {
		out["routes"] = routes
	}
	if pubs := publicationResult(bundle, states); len(pubs) > 0 {
		out["publications"] = pubs
	}
	if len(grantsPending) > 0 {
		out["grants_pending"] = grantsPending
	}
	if len(bundle.ServiceGrants) > 0 {
		out["service_grants"] = serviceGrantReceipt(bundle.ServiceGrants)
	}
	if len(withdrawn) > 0 {
		out["withdrawn"] = withdrawn
	}
	return out
}

// checkServices rejects a graph the target cannot start. A service name becomes
// a Compose key, a path element of this unit's materialized state and part of
// an allocation key, so it is checked before anything is written.
func checkServices(bundle Bundle) error {
	names := map[string]bool{}
	for _, service := range bundle.Services {
		if !safeElement(service.Name) {
			return fmt.Errorf("activation bundle names an unsafe service %q", service.Name)
		}
		if names[service.Name] {
			return fmt.Errorf("service %s is delivered twice", service.Name)
		}
		names[service.Name] = true
		endpoints := map[string]bool{}
		for _, endpoint := range service.Endpoints {
			switch {
			case !safeElement(endpoint.Name):
				return fmt.Errorf("service %s names an unsafe endpoint %q", service.Name, endpoint.Name)
			case endpoints[endpoint.Name]:
				return fmt.Errorf("service %s declares endpoint %s twice", service.Name, endpoint.Name)
			case endpoint.ContainerPort <= 0 || endpoint.ContainerPort > 65535:
				return fmt.Errorf("service %s endpoint %s has an invalid container port", service.Name, endpoint.Name)
			}
			endpoints[endpoint.Name] = true
		}
	}
	return nil
}

func safeElement(name string) bool {
	return name != "" && !strings.ContainsAny(name, `/\`) && !strings.Contains(name, "..")
}

// checkRoutes rejects a delivery the target cannot publish. Every route of the
// unit is checked, and two of them may neither claim the same hostname nor bind
// the same endpoint: each concrete routed endpoint owns one loopback allocation
// and each hostname owns one Caddy fragment.
func checkRoutes(bundle Bundle, pub Publisher) error {
	if len(bundle.Routes) == 0 {
		return nil
	}
	hosts := map[string]bool{}
	bound := map[string]bool{}
	analyticsServices := map[string]bool{}
	for _, route := range bundle.Routes {
		if _, declared := bundle.RoutedEndpoint(route); !declared {
			return fmt.Errorf("route %s does not name a declared endpoint", route.Host)
		}
		endpoint := route.Service + "." + route.Endpoint
		if bound[endpoint] {
			return fmt.Errorf("endpoint %s is routed twice", endpoint)
		}
		bound[endpoint] = true
		switch route.Analytics {
		case "":
			if route.AnalyticsScriptURL != "" || route.AnalyticsWebsiteID != "" {
				return fmt.Errorf("route %s carries analytics values without an opt-in", route.Host)
			}
		case contract.AnalyticsUmami:
			if analyticsServices[route.Service] {
				return fmt.Errorf("service %s receives analytics from more than one route", route.Service)
			}
			analyticsServices[route.Service] = true
			if uuid.Validate(route.AnalyticsWebsiteID) != nil {
				return fmt.Errorf("route %s has an invalid analytics website identity", route.Host)
			}
			script, err := url.Parse(route.AnalyticsScriptURL)
			if err != nil || (script.Scheme != "http" && script.Scheme != "https") || script.Host == "" || script.User != nil {
				return fmt.Errorf("route %s has an invalid analytics script URL", route.Host)
			}
		default:
			return fmt.Errorf("route %s has unsupported analytics %q", route.Host, route.Analytics)
		}
		switch route.Exposure {
		case contract.ExposurePrivate:
			for _, alias := range route.Aliases {
				if alias != "*."+route.Host {
					return fmt.Errorf("private alias %q must be the single-label wildcard sibling *.%s", alias, route.Host)
				}
			}
			for _, host := range route.Hosts() {
				if err := contract.ValidPrivateRouteHost(host); err != nil {
					return err
				}
				if contract.IsWildcard(host) && route.TLS != contract.TLSPublic {
					return errors.New("a private wildcard route requires tls: public")
				}
			}
			if pub.BindIP == "" {
				return errors.New("route publisher is not configured")
			}
			if route.TLS != contract.TLSPublic && pub.Issuer == nil {
				return errors.New("route publisher is not configured")
			}
		case contract.ExposurePublic:
			for _, host := range route.Hosts() {
				if err := contract.ValidPublicRouteHost(host); err != nil {
					return err
				}
			}
		default:
			return errors.New("only private and public routes are implemented in this build")
		}
		for _, host := range route.Hosts() {
			key := host + "\x00" + route.Path
			if hosts[key] {
				return fmt.Errorf("route host %s is declared twice", host)
			}
			hosts[key] = true
		}
	}
	if pub.CaddyDir == "" || pub.Reload == nil {
		return errors.New("route publisher is not configured")
	}
	return nil
}

// checkPublications rejects a delivery the target cannot bind on the addresses
// selected by each publication's exposure. A publication does not need Caddy.
func checkPublications(bundle Bundle, pub Publisher) error {
	if len(bundle.Publications) == 0 {
		return nil
	}
	bound := map[string]bool{}
	for _, publication := range bundle.Publications {
		if publication.Protocol != contract.ProtocolTCP && publication.Protocol != contract.ProtocolUDP {
			return fmt.Errorf("publication %s can only bind a tcp or udp endpoint", publication.Key())
		}
		if publication.Port <= 0 || publication.Port > 65535 {
			return fmt.Errorf("publication %s has an invalid port", publication.Key())
		}
		if reason, reserved := contract.ReservedListener(publication.Protocol, publication.Port); reserved {
			return fmt.Errorf("publication %s: %s/%d is reserved (%s)",
				publication.Key(), publication.Protocol, publication.Port, reason)
		}
		switch publication.Exposure {
		case contract.ExposurePrivate:
			if err := contract.ValidPrivateHost(publication.Host); err != nil {
				return err
			}
		case contract.ExposurePublic:
			if err := contract.ValidPublicHost(publication.Host); err != nil {
				return err
			}
		default:
			return fmt.Errorf("publication %s has unsupported exposure %q", publication.Key(), publication.Exposure)
		}
		if _, err := publicationBindAddresses(pub, publication); err != nil {
			return fmt.Errorf("publication %s: %w", publication.Key(), err)
		}
		listener := publication.Protocol + "/" + strconv.Itoa(publication.Port)
		if bound[listener] {
			return fmt.Errorf("listener %s is published twice", listener)
		}
		bound[listener] = true
	}
	return nil
}

func publicationBindAddresses(pub Publisher, publication Publication) ([]string, error) {
	switch publication.Exposure {
	case contract.ExposurePrivate:
		if err := MeshBindAddress(pub.BindIP); err != nil {
			return nil, fmt.Errorf("private bind: %w", err)
		}
		return []string{pub.BindIP}, nil
	case contract.ExposurePublic:
		if err := checkPublicBind(pub.PublicBind); err != nil {
			return nil, err
		}
		return append([]string(nil), pub.PublicBind...), nil
	default:
		return nil, fmt.Errorf("unsupported exposure %q", publication.Exposure)
	}
}

func checkPublicBind(addresses []string) error {
	if len(addresses) == 0 {
		return errors.New("publications need a declared public ingress address")
	}
	for _, address := range addresses {
		ip := net.ParseIP(address)
		if ip == nil || ip.IsUnspecified() || ip.IsLoopback() {
			return fmt.Errorf("public bind address %q is not a bindable address", address)
		}
	}
	return nil
}

func publicationMappings(pub Publisher, publication Publication) ([]string, error) {
	addresses, err := publicationBindAddresses(pub, publication)
	if err != nil {
		return nil, err
	}
	out := make([]string, 0, len(addresses))
	for _, address := range addresses {
		out = append(out, composePublish(address, publication.Port, publication.Protocol))
	}
	return out, nil
}

func composePublish(address string, port int, protocol string) string {
	hostport := net.JoinHostPort(address, strconv.Itoa(port))
	return fmt.Sprintf("%s:%d/%s", hostport, port, protocol)
}

// listenProbe tries to bind one listener. Tests replace it so a disposable
// activation does not need the target's real addresses.
var listenProbe = probeListen

// SetListenProbe replaces the bind probe used before a unit starts. Tests
// inject a probe so they can prove mapping and fail-closed behaviour without
// owning the target's addresses.
func SetListenProbe(fn func(network, address string) error) func() {
	previous := listenProbe
	if fn == nil {
		listenProbe = probeListen
	} else {
		listenProbe = fn
	}
	return func() { listenProbe = previous }
}

func probeListen(network, address string) error {
	switch network {
	case "udp":
		conn, err := net.ListenPacket(network, address)
		if err != nil {
			return err
		}
		return conn.Close()
	default:
		listener, err := net.Listen(network, address)
		if err != nil {
			return err
		}
		return listener.Close()
	}
}

func isAddrInUse(err error) bool {
	var op *net.OpError
	if errors.As(err, &op) {
		return errors.Is(op.Err, syscall.EADDRINUSE)
	}
	return errors.Is(err, syscall.EADDRINUSE)
}

func preflightPublications(rt Runtime, pub Publisher, bundle Bundle, project string) error {
	if len(bundle.Publications) == 0 {
		return nil
	}
	owned, err := projectPublishedListeners(rt, project, bundle)
	if err != nil {
		return err
	}
	for _, publication := range bundle.Publications {
		addresses, err := publicationBindAddresses(pub, publication)
		if err != nil {
			return err
		}
		for _, address := range addresses {
			if owned[publication.Protocol+"/"+net.JoinHostPort(address, strconv.Itoa(publication.Port))] {
				continue
			}
			if err := listenProbe(publication.Protocol, net.JoinHostPort(address, strconv.Itoa(publication.Port))); err != nil {
				if isAddrInUse(err) {
					return fmt.Errorf("listener %s/%d on %s is held by a process Wepwawet does not manage",
						publication.Protocol, publication.Port, address)
				}
				return fmt.Errorf("listener %s/%d on %s cannot be bound: %w",
					publication.Protocol, publication.Port, address, err)
			}
		}
	}
	return nil
}

func projectPublishedListeners(rt Runtime, project string, bundle Bundle) (map[string]bool, error) {
	states, err := inspectGraph(rt, project, bundle)
	if err != nil {
		return nil, err
	}
	owned := map[string]bool{}
	for _, state := range states {
		if !state.Present || state.Deployment != bundle.Deployment || state.Unit != bundle.Unit {
			continue
		}
		for _, binding := range state.Bindings {
			owned[binding.Protocol+"/"+net.JoinHostPort(binding.HostIP, strconv.Itoa(binding.HostPort))] = true
		}
	}
	return owned, nil
}

func publicationHostsPath(dir string) string {
	return filepath.Join(dir, "publication-hosts.json")
}

func withdrawDroppedPublications(dir string, bundle Bundle) ([]string, error) {
	raw, err := os.ReadFile(publicationHostsPath(dir))
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	var previous []string
	if err := json.Unmarshal(raw, &previous); err != nil {
		return nil, err
	}
	keep := map[string]bool{}
	for _, host := range bundle.BindingHosts() {
		keep[host] = true
	}
	var withdrawn []string
	for _, host := range previous {
		if !keep[host] {
			withdrawn = append(withdrawn, host)
		}
	}
	sort.Strings(withdrawn)
	return withdrawn, nil
}

func publicationHosts(bundle Bundle) []string {
	seen := map[string]bool{}
	var hosts []string
	for _, publication := range bundle.Publications {
		if seen[publication.Host] {
			continue
		}
		seen[publication.Host] = true
		hosts = append(hosts, publication.Host)
	}
	return hosts
}

func recordPublicationHosts(dir string, bundle Bundle) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	hosts := publicationHosts(bundle)
	if hosts == nil {
		hosts = []string{}
	}
	raw, err := json.Marshal(hosts)
	if err != nil {
		return err
	}
	return os.WriteFile(publicationHostsPath(dir), raw, 0o600)
}

func publicationResult(bundle Bundle, states []UnitState) []map[string]any {
	if len(bundle.Publications) == 0 {
		return nil
	}
	out := make([]map[string]any, 0, len(bundle.Publications))
	for _, publication := range bundle.Publications {
		out = append(out, map[string]any{
			"endpoint":  publication.Key(),
			"protocol":  publication.Protocol,
			"port":      publication.Port,
			"addresses": observedPublicationAddresses(states, publication),
		})
	}
	return out
}

func observedPublicationAddresses(states []UnitState, publication Publication) []string {
	seen := map[string]bool{}
	var addresses []string
	for _, state := range states {
		for _, binding := range state.Bindings {
			if binding.Protocol != publication.Protocol || binding.HostPort != publication.Port {
				continue
			}
			if binding.HostIP == "" || seen[binding.HostIP] {
				continue
			}
			seen[binding.HostIP] = true
			addresses = append(addresses, binding.HostIP)
		}
	}
	sort.Strings(addresses)
	return addresses
}

// generations reports the value-free secret metadata of a completed activation.
func generations(bundle Bundle) []map[string]any {
	if len(bundle.Secrets) == 0 {
		return nil
	}
	out := make([]map[string]any, 0, len(bundle.Secrets))
	for _, binding := range bundle.Secrets {
		entry := map[string]any{
			"secret":  binding.Secret,
			"service": binding.Service,
			"sink":    SinkEnv,
			"version": binding.Version,
		}
		if binding.IsFile() {
			// The declared container path is desired state; the host path the
			// target owns never leaves the target.
			entry["sink"] = SinkFile
			if len(binding.Parts) == 0 {
				entry["container_file"] = binding.ContainerFile()
			} else {
				entry["container_directory"] = binding.Directory
			}
		} else if len(binding.EnvParts) > 0 {
			entry["env_parts"] = binding.EnvParts
		} else {
			entry["env"] = binding.Env
		}
		out = append(out, entry)
	}
	return out
}

// checkRegistryAuth accepts the platform pull credential when the bundle
// carries it. The value is required here so a pull cannot proceed on empty auth.
func checkRegistryAuth(bundle Bundle) error {
	if bundle.RegistryAuth == nil {
		return nil
	}
	switch {
	case bundle.RegistryAuth.Secret != contract.RegistryPullID || bundle.RegistryAuth.Version <= 0:
		return errors.New("activation bundle has an incomplete registry credential")
	case bundle.RegistryValue == "":
		return errors.New("registry credential was not delivered with this activation")
	}
	_, _, err := ParseDockerLogin(bundle.RegistryValue)
	return err
}

// checkSecrets rejects a delivery the target cannot materialize safely. The
// alias and service become path elements of a target-owned file, so both are
// checked before anything is written, and a binding on a service outside the
// graph would materialize material no generated fragment ever mounts.
func checkSecrets(bundle Bundle) error {
	graph := map[string]bool{}
	for _, service := range bundle.Services {
		graph[service.Name] = true
	}
	destinations := map[string]bool{}
	for _, binding := range bundle.Secrets {
		switch {
		case binding.Secret == "" || binding.Service == "" || binding.Version <= 0:
			return errors.New("activation bundle has an incomplete secret binding")
		case contract.ValidSecretID(binding.Secret) != nil:
			return fmt.Errorf("secret binding %s is not a safe alias", binding.Secret)
		case !graph[binding.Service]:
			return fmt.Errorf("secret binding %s names service %s, which this bundle does not carry",
				binding.Secret, binding.Service)
		}
		if err := checkSink(binding, destinations); err != nil {
			return err
		}
		if binding.IsServiceEndpoint() || binding.IsDatabaseCredentials() {
			for _, part := range binding.Parts {
				if binding.IsDatabaseCredentials() && (part == contract.PartUsername || part == contract.PartPassword) {
					continue
				}
				if _, err := binding.PartValue(part); err != nil {
					return fmt.Errorf("secret %s: %w", binding.Secret, err)
				}
			}
			continue
		}
		if binding.IsIssuedPAT() || binding.IsOIDCClient() {
			continue
		}
		value, delivered := bundle.Values[binding.Secret]
		if !delivered || value == "" {
			return fmt.Errorf("secret %s was not delivered with this activation", binding.Secret)
		}
		// Only the environment sink is single-line; a file bundle materializes
		// the delivered scalar unchanged.
		if !binding.IsFile() && strings.ContainsAny(value, "\n\r") {
			return fmt.Errorf("secret %s cannot be materialized as a single-line environment value", binding.Secret)
		}
	}
	return nil
}

// checkBackupCoverage rejects delivered coverage metadata the target cannot
// trust. The target retains it for a later slice; this build configures and
// executes nothing from it.
func checkBackupCoverage(bundle Bundle) error {
	volumes := map[string]bool{}
	databases := map[string]bool{}
	ids := map[string]bool{}
	for _, coverage := range bundle.Backups {
		if contract.ValidIdent(coverage.ID) != nil {
			return errors.New("activation bundle has an invalid backup declaration id")
		}
		if ids[coverage.ID] {
			return fmt.Errorf("backup %s is delivered twice", coverage.ID)
		}
		database := coverage.Database != ""
		volume := coverage.Volume != ""
		switch {
		case database && volume:
			return fmt.Errorf("backup %s names both a volume and a database", coverage.ID)
		case database:
			if contract.ValidSecretID(coverage.Database) != nil {
				return fmt.Errorf("backup %s does not name a logical database", coverage.ID)
			}
			if coverage.Consistency != "" {
				return fmt.Errorf("backup %s covers a database and must not declare consistency", coverage.ID)
			}
			if databases[coverage.Database] {
				return fmt.Errorf("backup %s repeats a covered database", coverage.ID)
			}
		case volume:
			if strings.ContainsAny(coverage.Volume, `/\`) || strings.Contains(coverage.Volume, "..") {
				return fmt.Errorf("backup %s does not name a logical volume", coverage.ID)
			}
			if coverage.Policy != contract.PolicyNone && !contract.ValidVolumeConsistency(coverage.Consistency) {
				return fmt.Errorf("backup %s has an unsupported consistency mode", coverage.ID)
			}
			if volumes[coverage.Volume] {
				return fmt.Errorf("backup %s repeats a covered volume", coverage.ID)
			}
		default:
			return fmt.Errorf("backup %s does not name a logical volume or database", coverage.ID)
		}
		if coverage.Policy != contract.PolicyNone && contract.ValidIdent(coverage.Policy) != nil {
			return fmt.Errorf("backup %s has an invalid policy", coverage.ID)
		}
		if coverage.Policy == contract.PolicyNone && coverage.Consistency != "" {
			return fmt.Errorf("backup %s declares policy none with a consistency mode", coverage.ID)
		}
		if coverage.Policy == contract.PolicyNone {
			if len(coverage.Captures) != 0 {
				return fmt.Errorf("backup %s declares policy none and carries a schedule", coverage.ID)
			}
		} else if !contract.ValidExecutableBackupPolicy(coverage.Policy) {
			return fmt.Errorf("backup %s has an unsupported policy", coverage.ID)
		} else if err := validateCoverageSchedule(coverage); err != nil {
			return err
		}
		ids[coverage.ID] = true
		if volume {
			volumes[coverage.Volume] = true
		}
		if database {
			databases[coverage.Database] = true
		}
	}
	return nil
}

// ValidateBundleCoverage checks the delivered coverage the way an activation
// does, so the same rule is available to callers that only hold a bundle.
func ValidateBundleCoverage(bundle Bundle) error {
	return checkBackupCoverage(bundle)
}

// validateCoverageSchedule requires a complete supported schedule for every
// executable declaration: the target must be able to run it alone.
func validateCoverageSchedule(coverage BackupCoverage) error {
	if len(coverage.Captures) != 2 {
		return fmt.Errorf("backup %s must carry two captures", coverage.ID)
	}
	wanted := map[string][]string{
		"frequent": {"mnemosyne-sftp"},
		"daily":    {"mnemosyne-sftp", "mnemosyne-b2"},
	}
	if coverage.Policy == contract.PolicyShortSFTP {
		wanted["daily"] = []string{"mnemosyne-sftp"}
	}
	seen := map[string]bool{}
	for _, capture := range coverage.Captures {
		destinations, known := wanted[capture.Name]
		if !known || seen[capture.Name] {
			return fmt.Errorf("backup %s carries an unsupported capture", coverage.ID)
		}
		seen[capture.Name] = true
		if _, err := backuppolicy.ParseSchedule(capture.Schedule); err != nil {
			return fmt.Errorf("backup %s %s schedule: %w", coverage.ID, capture.Name, err)
		}
		if _, err := backuppolicy.ParseDelay(capture.Delay); err != nil {
			return fmt.Errorf("backup %s %s delay: %w", coverage.ID, capture.Name, err)
		}
		if len(capture.Destinations) != len(destinations) {
			return fmt.Errorf("backup %s %s destinations are not standard", coverage.ID, capture.Name)
		}
		for index := range destinations {
			if capture.Destinations[index] != destinations[index] {
				return fmt.Errorf("backup %s %s destinations are not standard", coverage.ID, capture.Name)
			}
		}
	}
	return nil
}

// checkSink accepts one sink per binding and refuses two bindings writing the
// same destination in one service.
func checkSink(binding SecretBinding, destinations map[string]bool) error {
	if binding.IsFile() {
		if binding.Env != "" || len(binding.EnvParts) > 0 {
			return fmt.Errorf("secret binding %s declares both sinks", binding.Secret)
		}
		if err := contract.ValidContainerDirectory(binding.Directory); err != nil {
			return fmt.Errorf("secret binding %s: %w", binding.Secret, err)
		}
		if len(binding.Parts) == 0 {
			return claimDestination(binding, destinations, binding.Service+" file "+binding.ContainerFile())
		}
		for _, part := range binding.Parts {
			if err := claimDestination(binding, destinations, binding.Service+" file "+path.Join(binding.Directory, part)); err != nil {
				return err
			}
		}
		return nil
	}
	if binding.Directory != "" {
		return fmt.Errorf("secret binding %s has a directory without a file sink", binding.Secret)
	}
	if len(binding.Parts) == 0 {
		if !envName.MatchString(binding.Env) {
			return fmt.Errorf("secret binding %s has an invalid environment name", binding.Secret)
		}
		return claimDestination(binding, destinations, binding.Service+" env "+binding.Env)
	}
	for _, part := range binding.Parts {
		name := binding.EnvParts[part]
		if !envName.MatchString(name) {
			return fmt.Errorf("secret binding %s has an invalid environment name for part %s", binding.Secret, part)
		}
		if err := claimDestination(binding, destinations, binding.Service+" env "+name); err != nil {
			return err
		}
	}
	return nil
}

func claimDestination(binding SecretBinding, destinations map[string]bool, destination string) error {
	if destinations[destination] {
		return fmt.Errorf("secret binding %s writes %s twice", binding.Secret, destination)
	}
	destinations[destination] = true
	return nil
}

// routeAllocation pairs one route with the listener it publishes: the
// container port inside the unit and the target-local loopback port in front
// of it.
type routeAllocation struct {
	Route     Route
	Port      int
	Container int
}

// containerPort is the listener one route publishes. checkRoutes has already
// proved that every delivered route names a declared endpoint of the graph.
func containerPort(bundle Bundle, route Route) int {
	endpoint, _ := bundle.RoutedEndpoint(route)
	return endpoint.ContainerPort
}

// allocationKey is the target-local identity of one routed endpoint's loopback
// allocation.
func allocationKey(deployment, unit, service, endpoint string) string {
	return strings.Join([]string{deployment, unit, service, endpoint}, "/")
}

// allocationPrefix is the key prefix of every allocation one unit holds.
func allocationPrefix(deployment, unit string) string {
	return deployment + "/" + unit + "/"
}

// allocatePorts gives every routed endpoint of this unit its own stable
// loopback port, reusing the one it already holds. An endpoint this unit no
// longer routes has had its allocation released by withdrawDroppedRoutes, so
// the port is free for any binding that needs one.
func allocatePorts(ports PortStore, bundle Bundle) ([]routeAllocation, error) {
	allocated := make([]routeAllocation, 0, len(bundle.Routes))
	for _, route := range bundle.Routes {
		port, err := allocatePort(ports, bundle, route)
		if err != nil {
			return nil, err
		}
		allocated = append(allocated, routeAllocation{
			Route: route, Port: port, Container: containerPort(bundle, route)})
	}
	return allocated, nil
}

// reusePorts keeps a live unit on the ports its own containers already publish.
// The stored allocation and the live binding normally agree, but when the
// journal has lost one, the running container is the truth: Caddy must reach
// the port that container actually serves, and reuse does not recreate it.
func reusePorts(ports PortStore, bundle Bundle, states []UnitState) ([]routeAllocation, error) {
	allocated := make([]routeAllocation, 0, len(bundle.Routes))
	for _, route := range bundle.Routes {
		container := containerPort(bundle, route)
		port := livePort(bundle, states, route, container)
		if port == 0 {
			var err error
			if port, err = allocatePort(ports, bundle, route); err != nil {
				return nil, err
			}
		}
		allocated = append(allocated, routeAllocation{Route: route, Port: port, Container: container})
	}
	return allocated, nil
}

// releaseAllocations frees every loopback port one unit holds. Purge reads the
// allocation store rather than a compiled document, so a unit whose routes
// changed between activations still releases exactly what it holds.
func releaseAllocations(ports PortStore, deployment, unit string) error {
	held, err := ports.Keys(allocationPrefix(deployment, unit))
	if err != nil {
		return err
	}
	for _, key := range held {
		if err := ports.Delete(key); err != nil {
			return err
		}
	}
	return nil
}

func allocatePort(ports PortStore, bundle Bundle, route Route) (int, error) {
	key := allocationKey(bundle.Deployment, bundle.Unit, route.Service, route.Endpoint)
	if existing, ok, err := ports.Get(key); err != nil {
		return 0, err
	} else if ok {
		return existing, nil
	}
	held := 0
	for candidate := LoopbackPortMin; candidate <= LoopbackPortMax; candidate++ {
		taken, err := ports.Has(candidate)
		if err != nil {
			return 0, err
		}
		if taken {
			held++
			continue
		}
		listener, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", candidate))
		if err != nil {
			continue
		}
		listener.Close()
		if err := ports.Put(key, candidate); err != nil {
			return 0, err
		}
		return candidate, nil
	}
	if held == LoopbackPortMax-LoopbackPortMin+1 {
		keys, keyErr := ports.Keys("")
		if keyErr != nil {
			return 0, keyErr
		}
		return 0, fmt.Errorf("loopback port pool %d-%d is exhausted; allocations=%s; purge a retired unit to free reservations",
			LoopbackPortMin, LoopbackPortMax, strings.Join(keys, ","))
	}
	return 0, fmt.Errorf("no free loopback port in %d-%d", LoopbackPortMin, LoopbackPortMax)
}

// poolOccupancy counts every loopback reservation on this target. Retirement
// keeps them until purge, so a later activation is the only report of how full
// the pool has become.
func poolOccupancy(ports PortStore) (allocated, remaining int, err error) {
	keys, err := ports.Keys("")
	if err != nil {
		return 0, 0, err
	}
	allocated = len(keys)
	return allocated, LoopbackPortMax - LoopbackPortMin + 1 - allocated, nil
}

func reconcileWithdrawals(ports PortStore, bundle Bundle, withdrawn []string) ([]string, error) {
	store, ok := ports.(routeWithdrawalStore)
	if !ok {
		return withdrawn, nil
	}
	pending, err := store.routeWithdrawals(bundle.Deployment, bundle.Unit)
	if err != nil {
		return nil, err
	}
	pending = append(pending, withdrawn...)
	sort.Strings(pending)
	return slices.Compact(pending), nil
}

// composeEnvFile renders the unit's inputs as a Compose .env file. Values are
// double-quoted with backslash, quote and dollar escaped, which is the encoding
// Compose's own parser reverses exactly. Single quotes look simpler but cannot
// carry a backslash: the parser reads it as an escape, so a value ending in one
// swallows the closing quote.
func composeEnvFile(inputs map[string]string) string {
	names := make([]string, 0, len(inputs))
	for name := range inputs {
		names = append(names, name)
	}
	sort.Strings(names)
	escape := strings.NewReplacer(`\`, `\\`, `"`, `\"`, "$", "$$")
	var out strings.Builder
	for _, name := range names {
		out.WriteString(name + `="` + escape.Replace(inputs[name]) + "\"\n")
	}
	return out.String()
}

func writeUnitFiles(dir string, bundle Bundle, project string, allocated []routeAllocation, bulk map[string]bulkVolume, publicBind []string, meshBind string) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	document, err := materializeInlineConfigs(dir, bundle)
	if err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(dir, "compose.yaml"), document, 0o600); err != nil {
		return err
	}
	// Compose reads .env from its own project directory, which is this one, so
	// the unit's inputs interpolate the document for both `up` and `down`.
	// That only holds because the runtime hands Compose a built environment
	// rather than the daemon's own: the process environment would take
	// precedence over this file. It is written unconditionally, so a revision
	// that drops an input cannot leave the previous one behind.
	if err := os.WriteFile(filepath.Join(dir, ".env"), []byte(composeEnvFile(bundle.ComposeEnv)), 0o600); err != nil {
		return err
	}
	envFiles, err := writeSecretFiles(dir, bundle)
	if err != nil {
		return err
	}
	mounts, err := writeSecretBundle(dir, bundle)
	if err != nil {
		return err
	}
	for _, credential := range bundle.Credentials {
		if !filepath.IsAbs(credential.Source) || filepath.Clean(credential.Source) != credential.Source ||
			!filepath.IsAbs(credential.Target) || filepath.Clean(credential.Target) != credential.Target {
			return errors.New("credential mount path is not a clean absolute path")
		}
		mounts[credential.Service] = append(mounts[credential.Service], bundleMount{
			Source: credential.Source, Target: credential.Target,
		})
	}
	// Routed endpoints stay on loopback for Caddy. Publications bind the
	// endpoint's own port on the addresses selected by exposure, never a wildcard.
	published := map[string][]string{}
	for _, allocation := range allocated {
		published[allocation.Route.Service] = append(published[allocation.Route.Service],
			fmt.Sprintf("127.0.0.1:%d:%d", allocation.Port, allocation.Container))
	}
	for _, publication := range bundle.Publications {
		mappings, err := publicationMappings(Publisher{BindIP: meshBind, PublicBind: publicBind}, publication)
		if err != nil {
			return err
		}
		published[publication.Service] = append(published[publication.Service], mappings...)
	}
	// A management listener binds only the target's mesh address, where the
	// mesh ACL and the host firewall restrict it to the authority. It goes
	// through the same boundary a private route's listener does, so it can
	// never be published on a wildcard, a loopback or a public address.
	for _, listener := range bundle.Management {
		if err := MeshBindAddress(meshBind); err != nil {
			return fmt.Errorf("service %s publishes a management listener: %w", listener.Service, err)
		}
		if listener.Port <= 0 || listener.Port > 65535 {
			return fmt.Errorf("service %s publishes a management listener on an unusable port", listener.Service)
		}
		published[listener.Service] = append(published[listener.Service],
			fmt.Sprintf("%s:%d:%d", meshBind, listener.Port, listener.Port))
	}
	// One generated fragment per service carries both sinks, so a service may
	// take an environment file, read-only secret files, or both.
	fragments := map[string]string{}
	for service, name := range envFiles {
		fragments[service] += fmt.Sprintf("    env_file:\n      - %s\n", name)
	}
	for service, list := range mounts {
		fragments[service] += "    volumes:\n"
		for _, mount := range list {
			fragments[service] += fmt.Sprintf("      - type: bind\n        source: %q\n        target: %q\n        read_only: true\n        bind:\n          create_host_path: false\n",
				mount.Source, mount.Target)
		}
	}
	for _, route := range bundle.Routes {
		if route.Analytics != contract.AnalyticsUmami {
			continue
		}
		fragments[route.Service] += fmt.Sprintf("    environment:\n      %s: %q\n      %s: %q\n",
			contract.AnalyticsScriptURLEnv, route.AnalyticsScriptURL,
			contract.AnalyticsWebsiteIDEnv, route.AnalyticsWebsiteID)
	}
	probes, err := startupProbes(document)
	if err != nil {
		return err
	}
	for _, service := range bundle.Services {
		if service.Healthcheck {
			fragments[service.Name] += probes[service.Name]
		}
	}
	override := "services:\n"
	for _, service := range bundle.Services {
		override += fmt.Sprintf("  %s:\n", service.Name)
		// Every long-lived service keeps running across daemon restarts and
		// host reboots, whether or not it publishes anything. A one-shot must
		// run to completion exactly once, so a restart policy would loop it.
		if !service.OneShot {
			override += "    restart: unless-stopped\n"
		}
		if listeners := published[service.Name]; len(listeners) > 0 {
			override += "    ports:\n"
			for _, listener := range listeners {
				override += fmt.Sprintf("      - %q\n", listener)
			}
		}
		// Every container of the graph carries the ownership labels, so each
		// service's own runtime proves which unit and generation it belongs to.
		override += fmt.Sprintf("    labels:\n      %s: %q\n      %s: %q\n      %s: %q\n      %s: %q\n",
			labelDeployment, bundle.Deployment, labelUnit, bundle.Unit,
			labelSHA, service.revision(bundle.DesiredSHA), labelSecrets, service.generationLabel)
		override += fragments[service.Name]
		override += grantServiceNetworks(bundle, service.Name)
	}
	override += volumeOwnership(bundle, bulk)
	override += grantNetworkDeclarations(bundle)
	return os.WriteFile(filepath.Join(dir, "override.yaml"), []byte(override), 0o600)
}

// startupProbes makes Docker look for readiness often while a service starts.
// After the start period Docker probes only once per interval, so an
// application that becomes ready just after a probe holds its activation, and
// the target's lane, for another whole interval. A service that already probes
// at least every five seconds, or chose its own start interval, is left alone.
func startupProbes(document []byte) (map[string]string, error) {
	var compose struct {
		Services map[string]struct {
			Healthcheck struct {
				Interval      string `yaml:"interval"`
				StartPeriod   string `yaml:"start_period"`
				StartInterval string `yaml:"start_interval"`
			} `yaml:"healthcheck"`
		} `yaml:"services"`
	}
	if err := yaml.Unmarshal(document, &compose); err != nil {
		return nil, fmt.Errorf("read healthchecks: %w", err)
	}
	probes := map[string]string{}
	for name, service := range compose.Services {
		health := service.Healthcheck
		interval, intervalErr := composeDuration(health.Interval, 30*time.Second)
		period, periodErr := composeDuration(health.StartPeriod, 0)
		if intervalErr != nil || periodErr != nil || health.StartInterval != "" ||
			interval <= 5*time.Second || period >= readyTimeout {
			continue
		}
		probes[name] = fmt.Sprintf("    healthcheck:\n      start_period: %s\n      start_interval: 2s\n", readyTimeout)
	}
	return probes, nil
}

func composeDuration(value string, fallback time.Duration) (time.Duration, error) {
	if value == "" {
		return fallback, nil
	}
	return time.ParseDuration(value)
}

// materializeInlineConfigs publishes repository-authored config content under
// target-owned state and changes only each top-level config's source from
// content to file. Service references stay in the original document, retaining
// their target, uid, gid and mode exactly as accepted by preflight.
func materializeInlineConfigs(dir string, bundle Bundle) ([]byte, error) {
	if len(bundle.InlineConfigs) == 0 {
		return []byte(bundle.Document), nil
	}
	configs := append([]InlineConfig(nil), bundle.InlineConfigs...)
	sort.Slice(configs, func(i, j int) bool { return configs[i].Name < configs[j].Name })
	for index, config := range configs {
		if config.Name == "" {
			return nil, errors.New("inline config has no name")
		}
		if index > 0 && configs[index-1].Name == config.Name {
			return nil, fmt.Errorf("inline config %q is repeated", config.Name)
		}
	}

	var document yaml.Node
	if err := yaml.Unmarshal([]byte(bundle.Document), &document); err != nil {
		return nil, fmt.Errorf("deployment document is not valid YAML: %w", err)
	}
	if len(document.Content) != 1 || document.Content[0].Kind != yaml.MappingNode {
		return nil, errors.New("deployment document has no mapping root")
	}
	top := document.Content[0]
	declared := yamlMappingValue(top, "configs")
	if declared == nil || declared.Kind != yaml.MappingNode {
		return nil, errors.New("deployment document has no top-level configs mapping")
	}
	root := filepath.Join(dir, configBundleDir)
	for _, config := range configs {
		generation := inlineConfigGeneration(config)
		entry := yamlMappingValue(declared, config.Name)
		if entry == nil || entry.Kind != yaml.MappingNode {
			return nil, fmt.Errorf("inline config %q is missing from the deployment document", config.Name)
		}
		if !replaceYAMLMappingValue(entry, "content", "file", "./"+path.Join(configBundleDir, generation, inlineConfigFilename(config.Name))) {
			return nil, fmt.Errorf("top-level Compose config %q does not declare inline content", config.Name)
		}
		if _, err := os.Stat(filepath.Join(root, generation)); err != nil {
			if !os.IsNotExist(err) {
				return nil, err
			}
			if err := publishConfigBundle(root, generation, config); err != nil {
				return nil, err
			}
		}
	}
	return yaml.Marshal(&document)
}

func yamlMappingValue(node *yaml.Node, key string) *yaml.Node {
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

// replaceYAMLMappingValue renames one mapping key and replaces its value while
// preserving every unrelated node, including the service-side config mount.
func replaceYAMLMappingValue(node *yaml.Node, oldKey, newKey, value string) bool {
	for index := 0; index+1 < len(node.Content); index += 2 {
		if node.Content[index].Value != oldKey {
			continue
		}
		node.Content[index].Value = newKey
		node.Content[index+1] = &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: value}
		return true
	}
	return false
}

func publishConfigBundle(root, generation string, config InlineConfig) error {
	if err := os.MkdirAll(root, 0o700); err != nil {
		return err
	}
	staged, err := os.MkdirTemp(root, ".staging-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(staged)
	mode := os.FileMode(config.Mode) & 0o555
	if mode == 0 {
		mode = 0o444
	}
	if err := writeMaterializedFile(filepath.Join(staged, inlineConfigFilename(config.Name)), []byte(config.Content), mode); err != nil {
		return err
	}
	return os.Rename(staged, filepath.Join(root, generation))
}

func inlineConfigFilename(name string) string {
	sum := sha256.Sum256([]byte(name))
	return hex.EncodeToString(sum[:])
}

func inlineConfigGeneration(config InlineConfig) string {
	body, _ := json.Marshal([]InlineConfig{config})
	sum := sha256.Sum256(body)
	return "g-" + hex.EncodeToString(sum[:6])
}

func grantServiceNetworks(bundle Bundle, service string) string {
	aliases := map[string]string{}
	joined := map[string]bool{}
	for _, grant := range bundle.Grants {
		switch grant.Role {
		case GrantRoleProvider:
			if grant.ProviderService == service {
				joined[grant.Name] = true
				aliases[grant.Name] = grant.ProviderAlias
			}
		case GrantRoleConsumer:
			for _, name := range grant.ConsumerServices {
				if name == service {
					joined[grant.Name] = true
				}
			}
		}
	}
	for _, grant := range bundle.ServiceGrants {
		if !grant.DesiredPresent {
			continue
		}
		if bundle.Deployment == grant.ConsumerDeployment && bundle.Unit == grant.ConsumerUnit &&
			service == grant.ConsumerService {
			joined[serviceGrantConsumerNetwork(grant.ID)] = true
		}
		if bundle.Deployment == grant.ProducerDeployment && bundle.Unit == grant.ProducerUnit &&
			service == grant.ProducerService {
			name := serviceGrantProviderNetwork(grant.ID)
			joined[name] = true
			aliases[name] = grant.ProducerService
		}
	}
	if len(joined) == 0 {
		return ""
	}
	out := "    networks:\n"
	if !serviceDeclaresNetworks(bundle.Document, service) {
		out += "      default: {}\n"
	}
	for _, name := range sortedKeys(joined) {
		if alias := aliases[name]; alias != "" {
			out += fmt.Sprintf("      %s:\n        aliases:\n          - %s\n", name, alias)
			continue
		}
		out += fmt.Sprintf("      %s: {}\n", name)
	}
	return out
}

func serviceDeclaresNetworks(document, service string) bool {
	var doc struct {
		Services map[string]struct {
			Networks yaml.Node `yaml:"networks"`
		} `yaml:"services"`
	}
	if yaml.Unmarshal([]byte(document), &doc) != nil {
		return false
	}
	svc, ok := doc.Services[service]
	return ok && svc.Networks.Kind != 0
}

// grantNetworkDeclarations omits the top-level key when no grant contributes a
// network: retired service grants alone would leave a bare `networks:`, which
// Compose rejects as not a mapping.
func grantNetworkDeclarations(bundle Bundle) string {
	seen := map[string]bool{}
	out := ""
	for _, grant := range bundle.Grants {
		if seen[grant.Name] {
			continue
		}
		seen[grant.Name] = true
		out += fmt.Sprintf("  %s:\n    name: %s\n    external: true\n", grant.Name, grant.Name)
	}
	for _, grant := range bundle.ServiceGrants {
		if !grant.DesiredPresent {
			continue
		}
		var names []string
		if bundle.Deployment == grant.ConsumerDeployment && bundle.Unit == grant.ConsumerUnit {
			names = append(names, serviceGrantConsumerNetwork(grant.ID))
		}
		if bundle.Deployment == grant.ProducerDeployment && bundle.Unit == grant.ProducerUnit {
			names = append(names, serviceGrantProviderNetwork(grant.ID))
		}
		for _, name := range names {
			if seen[name] {
				continue
			}
			seen[name] = true
			out += fmt.Sprintf("  %s:\n    name: %s\n    external: true\n", name, name)
		}
	}
	if out == "" {
		return ""
	}
	return "networks:\n" + out
}

func sortedKeys(in map[string]bool) []string {
	keys := make([]string, 0, len(in))
	for key := range in {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	return keys
}

// volumeOwnership labels every covered top-level volume with the deployment,
// unit and logical volume it belongs to. The broker resolves a volume only by
// these labels, so ownership is proved by the runtime rather than by a name
// anyone can supply. A `policy: none` volume is labelled too: it is still owned
// state. A bulk-placed volume additionally declares Docker's local bind driver
// backed at the target-derived directory, plus storage-class and backing
// metadata labels that later activations verify against.
func volumeOwnership(bundle Bundle, bulk map[string]bulkVolume) string {
	var coverages []BackupCoverage
	for _, coverage := range bundle.Backups {
		if coverage.Volume != "" {
			coverages = append(coverages, coverage)
		}
	}
	if len(coverages) == 0 {
		return ""
	}
	out := "volumes:\n"
	for _, coverage := range coverages {
		labels := VolumeLabels(bundle.Deployment, bundle.Unit, coverage.Volume, coverage.ID)
		out += fmt.Sprintf("  %q:\n", coverage.Volume)
		if dir := bulk[coverage.Volume].Dir; dir != "" {
			labels[labelStorage] = contract.StorageBulk
			labels[labelBacking] = dir
			out += "    driver: local\n"
			out += "    driver_opts:\n"
			out += "      type: \"none\"\n"
			out += "      o: bind\n"
			out += fmt.Sprintf("      device: %q\n", dir)
		}
		out += "    labels:\n"
		for _, key := range []string{labelDeployment, labelUnit, labelVolume, labelBackup, labelStorage, labelBacking} {
			if labels[key] == "" {
				continue
			}
			out += fmt.Sprintf("      %s: %q\n", key, labels[key])
		}
	}
	return out
}

// bundleMount is one generated read-only bind of a materialized secret file.
// Source stays relative to the unit's Compose project directory, so the host
// location the target owns exists only here.
type bundleMount struct {
	Source string
	Target string
}

// Each service gets an immutable generation. Rotating one consumer's files
// must not change another consumer's bind source or Compose configuration.
func writeSecretBundle(dir string, bundle Bundle) (map[string][]bundleMount, error) {
	root := filepath.Join(dir, bundleDir)
	mounts := map[string][]bundleMount{}
	for _, service := range bundle.Services {
		bindings, generation := serviceFiles(bundle, service)
		if len(bindings) == 0 {
			continue
		}
		if _, err := os.Stat(filepath.Join(root, generation)); err != nil {
			if !os.IsNotExist(err) {
				return nil, err
			}
			if service.mounted != nil {
				if err := service.mounted.reuseLeaseFiles(dir, bindings); err != nil {
					return nil, err
				}
			}
			if err := publishSecretBundle(root, generation, bindings, bundle.Values); err != nil {
				return nil, err
			}
		}
		var list []bundleMount
		for _, binding := range bindings {
			source := "./" + path.Join(bundleDir, generation, binding.Service, binding.Secret)
			if len(binding.Parts) == 0 {
				list = append(list, bundleMount{Source: source, Target: binding.ContainerFile()})
			}
			for _, part := range binding.Parts {
				list = append(list, bundleMount{Source: source + "/" + part, Target: path.Join(binding.Directory, part)})
			}
		}
		sort.Slice(list, func(i, j int) bool { return list[i].Target < list[j].Target })
		mounts[service.Name] = list
	}
	return mounts, nil
}

func (state UnitState) mountedSecretGeneration(dir string) string {
	var generation string
	for _, source := range state.bindSources {
		if g := mountedGeneration(dir, bundleDir, source); g != "" {
			if generation != "" && generation != g {
				return ""
			}
			generation = g
		}
	}
	return generation
}

// A journalled lease delivers only its revision. When splitting a shared
// generation or rotating a sibling file, recover just the requested parts
// from this consumer's inspected mounts into the new generation's local copy.
func (state UnitState) reuseLeaseFiles(dir string, bindings []SecretBinding) error {
	generation := state.mountedSecretGeneration(dir)
	for i, binding := range bindings {
		if !binding.IsDatabaseCredentials() || binding.DatabaseMode != DatabaseModeDynamic ||
			binding.Username != "" || binding.Password != "" || binding.CredentialRevision == "" {
			continue
		}
		if generation == "" || !includesGenerations(state.Generations, Bundle{Secrets: []SecretBinding{binding}}.Generations()) {
			continue
		}
		for _, part := range binding.Parts {
			if part != contract.PartUsername && part != contract.PartPassword {
				continue
			}
			relative := filepath.Join(bundleDir, generation, binding.Service, binding.Secret, part)
			if !slices.Contains(state.bindSources, filepath.Join(dir, relative)) {
				return fmt.Errorf("secret %s: %s is not mounted", binding.Secret, part)
			}
			source, err := regularFileWithin(dir, relative)
			if err != nil {
				return fmt.Errorf("secret %s: invalid mounted %s", binding.Secret, part)
			}
			value, err := os.ReadFile(source)
			if err != nil {
				return fmt.Errorf("secret %s: cannot read mounted %s", binding.Secret, part)
			}
			if part == contract.PartUsername {
				bindings[i].Username = string(value)
			} else {
				bindings[i].Password = string(value)
			}
		}
	}
	return nil
}

func publishSecretBundle(root, generation string, bindings []SecretBinding, values map[string]string) error {
	if err := os.MkdirAll(root, 0o700); err != nil {
		return err
	}
	staged, err := os.MkdirTemp(root, ".staging-")
	if err != nil {
		return err
	}
	// A failed staging leaves nothing behind; after the rename the staged name
	// no longer exists and this is a no-op.
	defer os.RemoveAll(staged)
	for _, binding := range bindings {
		service := filepath.Join(staged, binding.Service)
		if err := os.MkdirAll(service, 0o700); err != nil {
			return err
		}
		if len(binding.Parts) > 0 {
			dir := filepath.Join(service, binding.Secret)
			if err := os.MkdirAll(dir, 0o700); err != nil {
				return err
			}
			for _, part := range binding.Parts {
				value, err := binding.PartValue(part)
				if err != nil {
					return err
				}
				if err := writeMaterializedFile(filepath.Join(dir, part), []byte(value), 0o444); err != nil {
					return err
				}
			}
			continue
		}
		// The delivered scalar is written byte for byte: the file sink adds no
		// trailing newline and performs no transformation.
		if err := writeMaterializedFile(filepath.Join(service, binding.Secret),
			[]byte(values[binding.Secret]), 0o444); err != nil {
			return err
		}
	}
	return os.Rename(staged, filepath.Join(root, generation))
}

// writeMaterializedFile applies the exact container-facing mode after creation:
// a restrictive daemon umask must not turn a declared 0444/0555 bind source
// back into a root-only file. The staging parent remains mode 0700 throughout.
func writeMaterializedFile(name string, body []byte, mode os.FileMode) error {
	if err := os.WriteFile(name, body, 0o600); err != nil {
		return err
	}
	return os.Chmod(name, mode)
}

func mountedGeneration(dir, root, source string) string {
	relative, ok := strings.CutPrefix(source, filepath.Join(dir, root)+"/")
	generation, _, found := strings.Cut(relative, "/")
	if !ok || !found || !strings.HasPrefix(generation, "g-") || !safeElement(generation) {
		return ""
	}
	return generation
}

// Prune only after readiness, retaining every bind that the running project
// still references, including shared generations from older activations.
func pruneBundles(dir string, bundle Bundle, states []UnitState) error {
	keep := map[string]map[string]bool{bundleDir: {}, configBundleDir: {}}
	for _, service := range bundle.Services {
		_, generation := serviceFiles(bundle, service)
		keep[bundleDir][generation] = true
	}
	for _, config := range bundle.InlineConfigs {
		keep[configBundleDir][inlineConfigGeneration(config)] = true
	}
	for root, generations := range keep {
		for _, state := range states {
			for _, source := range state.bindSources {
				generations[mountedGeneration(dir, root, source)] = true
			}
		}
		entries, err := os.ReadDir(filepath.Join(dir, root))
		if os.IsNotExist(err) {
			continue
		}
		if err != nil {
			return err
		}
		for _, entry := range entries {
			if !generations[entry.Name()] {
				if err := os.RemoveAll(filepath.Join(dir, root, entry.Name())); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

func serviceFiles(bundle Bundle, service Service) ([]SecretBinding, string) {
	var bindings []SecretBinding
	for _, binding := range bundle.Secrets {
		if binding.IsFile() && binding.Service == service.Name {
			bindings = append(bindings, binding)
		}
	}
	if len(bindings) == 0 || service.fileGeneration != "" {
		return bindings, service.fileGeneration
	}
	return bindings, secretBundleGeneration(bindings)
}

func secretBundleGeneration(bindings []SecretBinding) string {
	keys := make([]string, 0, len(bindings))
	for _, binding := range bindings {
		key := fmt.Sprintf("%s/%s@%d", binding.Service, binding.Secret, binding.Version)
		if binding.CredentialRevision != "" {
			key += ":" + binding.CredentialRevision
		}
		if len(binding.Parts) > 0 {
			key += ":" + strings.Join(binding.Parts, ",")
		}
		keys = append(keys, key)
	}
	sort.Strings(keys)
	sum := sha256.Sum256([]byte(strings.Join(slices.Compact(keys), "\n")))
	return "g-" + hex.EncodeToString(sum[:6])
}

// writeSecretFiles materializes the declared environment sinks as one
// mode-0600 file per service inside the unit's mode-0700 directory, replacing
// any previous generation atomically. It returns the file name per service.
// File-bundle bindings are materialized separately by writeSecretBundle.
func writeSecretFiles(dir string, bundle Bundle) (map[string]string, error) {
	existing := map[string]map[string]string{}
	lines := map[string][]string{}
	for _, binding := range bundle.Secrets {
		if binding.IsFile() {
			continue
		}
		// A client of the unit's own issuer exists only once the issuer is
		// ready; the rewrite after it is reconciled delivers it before the
		// binding service starts.
		if binding.IsOwnIssuerClient(bundle.Deployment) && binding.ClientID == "" {
			continue
		}
		if len(binding.Parts) > 0 {
			for _, part := range binding.Parts {
				if binding.IsDatabaseCredentials() && (part == contract.PartUsername || part == contract.PartPassword) {
					if _, err := binding.PartValue(part); err != nil {
						kept, err := reusedEnvLine(dir, existing, binding.Service, binding.EnvParts[part])
						if err != nil {
							return nil, fmt.Errorf("secret %s: %s was not delivered", binding.Secret, part)
						}
						lines[binding.Service] = append(lines[binding.Service], kept)
						continue
					}
				}
				value, err := binding.PartValue(part)
				if err != nil {
					return nil, fmt.Errorf("secret %s: %w", binding.Secret, err)
				}
				line, err := encodeEnvFileLine(binding.EnvParts[part], value)
				if err != nil {
					return nil, fmt.Errorf("secret %s: %w", binding.Secret, err)
				}
				lines[binding.Service] = append(lines[binding.Service], line)
			}
			continue
		}
		line, err := encodeEnvFileLine(binding.Env, bundle.Values[binding.Secret])
		if err != nil {
			return nil, fmt.Errorf("secret %s: %w", binding.Secret, err)
		}
		lines[binding.Service] = append(lines[binding.Service], line)
	}
	files := make(map[string]string, len(lines))
	// An abandoned materialization must not keep a previous value on the host.
	stale, err := filepath.Glob(filepath.Join(dir, "secrets-*.env"))
	if err != nil {
		return nil, err
	}
	for _, path := range stale {
		if _, keep := lines[strings.TrimSuffix(strings.TrimPrefix(filepath.Base(path), "secrets-"), ".env")]; !keep {
			if err := os.Remove(path); err != nil {
				return nil, err
			}
		}
	}
	for service, entries := range lines {
		sort.Strings(entries)
		name := "secrets-" + service + ".env"
		staged := filepath.Join(dir, name+".staged")
		if err := os.WriteFile(staged, []byte(strings.Join(entries, "\n")+"\n"), 0o600); err != nil {
			return nil, err
		}
		if err := os.Rename(staged, filepath.Join(dir, name)); err != nil {
			os.Remove(staged)
			return nil, err
		}
		files[service] = name
	}
	return files, nil
}

// encodeEnvFileLine formats KEY=value for Compose dotenv so the value is taken
// literally: no variable interpolation, inline-comment stripping, or trailing
// space trim. Values may contain ordinary password characters; only CR/LF are
// rejected because the environment sink is single-line.
func reusedEnvLine(dir string, cache map[string]map[string]string, service, key string) (string, error) {
	if cache[service] == nil {
		lines, err := envLinesByKey(filepath.Join(dir, "secrets-"+service+".env"))
		if err != nil {
			return "", err
		}
		cache[service] = lines
	}
	line := cache[service][key]
	if line == "" {
		return "", errors.New("missing")
	}
	return line, nil
}

func envLinesByKey(path string) (map[string]string, error) {
	body, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return map[string]string{}, nil
	}
	if err != nil {
		return nil, err
	}
	out := map[string]string{}
	for _, line := range strings.Split(string(body), "\n") {
		if line == "" {
			continue
		}
		key, _, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		out[key] = line
	}
	return out, nil
}

func encodeEnvFileLine(key, value string) (string, error) {
	if strings.ContainsAny(value, "\n\r") {
		return "", errors.New("environment value must be a single line")
	}
	// Single quotes are fully literal in Compose dotenv and need no escapes
	// except that the value itself cannot contain a single quote.
	if !strings.Contains(value, "'") {
		return key + "='" + value + "'", nil
	}
	// Double quotes expand $ and escapes, so backslash, quote and dollar are
	// escaped and every other byte is preserved, including trailing spaces.
	var b strings.Builder
	b.Grow(len(key) + len(value) + 8)
	b.WriteString(key)
	b.WriteString(`="`)
	for i := 0; i < len(value); i++ {
		switch value[i] {
		case '\\', '"', '$':
			b.WriteByte('\\')
		}
		b.WriteByte(value[i])
	}
	b.WriteByte('"')
	return b.String(), nil
}
