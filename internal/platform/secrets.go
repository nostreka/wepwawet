package platform

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"fmt"
	"maps"
	"net/url"
	"regexp"
	"sort"
	"strings"

	"github.com/nostreka/wepwawet/internal/authority"
	"github.com/nostreka/wepwawet/internal/identity"
	"github.com/nostreka/wepwawet/internal/instance"
	"github.com/nostreka/wepwawet/internal/store"
)

// SecretsAuthority is the value-free read surface the openbao adapter needs.
// No method returns a stored secret value or recovery material.
type SecretsAuthority interface {
	SealStatus(context.Context) (authority.SealStatus, error)
	RaftServers(context.Context) ([]authority.RaftServer, error)
	PKIRole(context.Context, string) (map[string]any, error)
	ACLPolicy(context.Context, string) (string, error)
	AppRole(context.Context, string) (map[string]any, error)
	ProbeValueAuthority(context.Context) error
	CAChainPEM(context.Context) (string, error)
}

// The compiled authority contract. Adapter contract 1 pins the complete
// normalized policy bodies, AppRole configurations and PKI role invariants;
// the provisioning scripts of the infrastructure repository are the writer, this is the verifier.
var (
	secretsPolicies = map[string]map[string][]string{
		"wepwawet-server": {
			"kv/data/wepwawet/*":                                      {"create", "delete", "read", "update"},
			"kv/destroy/wepwawet/*":                                   {"update"},
			"kv/metadata/wepwawet/*":                                  {"delete", "list", "read"},
			"pki_int/sign/wepwawet-target":                            {"update"},
			"pki_int/sign/wepwawet-api":                               {"update"},
			"pki_int/sign/wepwawet-route":                             {"update"},
			"pki_int/sign/wepwawet-grant-client":                      {"update"},
			"pki_int/sign/wepwawet-grant-server":                      {"update"},
			"ssh-agent-signer/sign/nostreka-infra-admin":              {"update"},
			"ssh-wepwawet-host-signer/sign/wepwawet-disposable-hosts": {"update"},
			"pki_int/ca_chain":                                        {"read"},
			"pki_int/cert/ca_chain":                                   {"read"},
			"pki_int/ca/pem":                                          {"read"},
			"sys/storage/raft/configuration":                          {"read"},
			"sys/policies/acl/wepwawet-server":                        {"read"},
			"sys/policies/acl/nostreka-authority-provisioner":         {"read"},
			"sys/policies/acl/wepwawet-target-*":                      {"create", "update"},
			"auth/cert/certs/wepwawet-target-*":                       {"create", "update"},
			"auth/approle/role/wepwawet-server":                       {"read"},
			"auth/approle/role/nostreka-authority-provisioner":        {"read"},
			"pki_int/roles/wepwawet-target":                           {"read"},
			"pki_int/roles/wepwawet-api":                              {"read"},
			"pki_int/roles/wepwawet-route":                            {"read"},
			"pki_int/roles/wepwawet-grant-client":                     {"read"},
			"pki_int/roles/wepwawet-grant-server":                     {"read"},
		},
		"nostreka-authority-provisioner": {
			"sys/mounts":                                               {"read"},
			"sys/mounts/pki_int":                                       {"create", "read", "update"},
			"sys/mounts/pki_int/*":                                     {"create", "read", "update"},
			"sys/mounts/ssh-agent-signer":                              {"create", "read", "update"},
			"sys/mounts/ssh-agent-signer/*":                            {"create", "read", "update"},
			"sys/mounts/ssh-wepwawet-host-signer":                      {"create", "read", "update"},
			"sys/mounts/ssh-wepwawet-host-signer/*":                    {"create", "read", "update"},
			"sys/policies/acl/wepwawet-server":                         {"create", "read", "update"},
			"sys/policies/acl/foundation-snapshot":                     {"create", "read", "update"},
			"sys/policies/acl/mnemosyne-access":                        {"create", "read", "update"},
			"sys/policies/acl/nostreka-authority-provisioner":          {"read"},
			"sys/storage/raft/promote":                                 {"create", "update"},
			"auth/approle/role/wepwawet-server":                        {"create", "read", "update"},
			"auth/approle/role/wepwawet-server/*":                      {"create", "read", "update"},
			"auth/approle/role/foundation-snapshot-*":                  {"create", "read", "update"},
			"auth/approle/role/mnemosyne-access-*":                     {"create", "read", "update"},
			"auth/approle/role/mnemosyne-access-*/*":                   {"create", "read", "update"},
			"kv/data/mnemosyne/access-bundle":                          {"create", "read", "update"},
			"pki_int/intermediate/generate/internal":                   {"update"},
			"pki_int/intermediate/set-signed":                          {"update"},
			"pki_int/config/*":                                         {"create", "read", "update"},
			"pki_int/roles/*":                                          {"create", "read", "update"},
			"pki_int/sign/wepwawet-api":                                {"update"},
			"pki_int/ca":                                               {"read"},
			"pki_int/ca_chain":                                         {"read"},
			"pki_int/ca/pem":                                           {"read"},
			"pki_int/cert/*":                                           {"read"},
			"pki_int/issuer/*":                                         {"read", "update"},
			"ssh-agent-signer/roles/nostreka-infra-admin":              {"create", "read", "update"},
			"ssh-agent-signer/config/ca":                               {"create", "read", "update"},
			"ssh-wepwawet-host-signer/roles/wepwawet-disposable-hosts": {"create", "read", "update"},
			"ssh-wepwawet-host-signer/config/ca":                       {"create", "read", "update"},
		},
	}

	// Personal SSH roles are enabled by the infrastructure repository after this build is live, so
	// a policy may still lack these paths. When present they must match exactly.
	secretsOptionalPolicyPaths = map[string]map[string][]string{
		"wepwawet-server": {
			"ssh-agent-signer/sign/nostreka-personal-*":     {"update"},
			"ssh-agent-signer/sign/nostreka-computer-use-*": {"update"},
		},
		"nostreka-authority-provisioner": {
			"ssh-agent-signer/roles/nostreka-personal-*":     {"create", "read", "update"},
			"ssh-agent-signer/roles/nostreka-computer-use-*": {"create", "read", "update"},
		},
	}

	secretsOptionalPolicyPrefixes = map[string]map[string][]string{
		"wepwawet-server": {
			"ssh-agent-signer/sign/nostreka-computer-use-": {"update"},
		},
		"nostreka-authority-provisioner": {
			"ssh-agent-signer/roles/nostreka-computer-use-": {"create", "read", "update"},
		},
	}

	// Both AppRoles are provisioned with the same value-free configuration:
	// their own policy, one-hour tokens capped at a day, durable secret IDs.
	secretsAppRoles = map[string]map[string]any{
		"wepwawet-server":                appRoleContract("wepwawet-server"),
		"nostreka-authority-provisioner": appRoleContract("nostreka-authority-provisioner"),
	}
)

func secretsPKIRoles() map[string]map[string]any {
	cfg := instance.Current()
	return map[string]map[string]any{
		"wepwawet-target": {
			"allow_any_name": true, "enforce_hostnames": false, "require_cn": false,
			"use_csr_common_name": false, "use_csr_sans": false,
			"allowed_uri_sans": []string{identity.URIPrefix() + "*"},
			"allow_ip_sans":    false, "client_flag": true, "server_flag": false,
			"code_signing_flag": false, "email_protection_flag": false,
			"key_type": "ec", "key_bits": float64(256),
			"ttl": float64(2592000), "max_ttl": float64(2592000),
		},
		"wepwawet-api": {
			"allow_any_name":     false,
			"allowed_domains":    []string{cfg.TLSServerName},
			"allow_bare_domains": true, "allow_subdomains": false, "allow_ip_sans": true,
			"client_flag": false, "server_flag": true, "require_cn": true,
			"use_csr_common_name": true, "use_csr_sans": false,
			"key_type": "ec", "key_bits": float64(256),
			"ttl": float64(2592000), "max_ttl": float64(2592000),
		},
		"wepwawet-route": {
			"allow_any_name":     false,
			"allowed_domains":    []string{cfg.PrivateDomain},
			"allow_bare_domains": false, "allow_subdomains": true, "allow_ip_sans": false,
			"enforce_hostnames": true, "client_flag": false, "server_flag": true,
			"require_cn": true, "use_csr_common_name": false, "use_csr_sans": false,
			"key_type": "ec", "key_bits": float64(256),
			"ttl": float64(2592000), "max_ttl": float64(2592000),
		},
		"wepwawet-grant-client": {
			"allow_any_name": true, "enforce_hostnames": false, "require_cn": false,
			"use_csr_common_name": false, "use_csr_sans": false,
			"allowed_uri_sans": []string{"spiffe://" + cfg.TrustDomain + "/grant/*/client"},
			"allow_ip_sans":    false, "client_flag": true, "server_flag": false,
			"code_signing_flag": false, "email_protection_flag": false,
			"key_type": "ec", "key_bits": float64(256),
			"ttl": float64(2592000), "max_ttl": float64(2592000),
		},
		"wepwawet-grant-server": {
			"allow_any_name": false, "allowed_domains": []string{"grant.wepwawet.internal"},
			"allow_bare_domains": false, "allow_subdomains": true,
			"enforce_hostnames": true, "require_cn": false,
			"use_csr_common_name": false, "use_csr_sans": false,
			"allowed_uri_sans": []string{"spiffe://" + cfg.TrustDomain + "/grant/*/server"},
			"allow_ip_sans":    false, "client_flag": false, "server_flag": true,
			"code_signing_flag": false, "email_protection_flag": false,
			"key_type": "ec", "key_bits": float64(256),
			"ttl": float64(2592000), "max_ttl": float64(2592000),
		},
	}
}

func appRoleContract(policy string) map[string]any {
	return map[string]any{
		"token_policies":     []string{policy},
		"token_ttl":          float64(3600),
		"token_max_ttl":      float64(86400),
		"secret_id_num_uses": float64(0),
		"secret_id_ttl":      float64(0),
		"bind_secret_id":     true,
	}
}

// OpenBaoAdapter adopts the existing OpenBao authority cluster. It reads
// through the control plane's own AppRole and cannot mutate the authority:
// topology and contract-object corrections stay with the provisioner path, so
// every gap is reported as a typed prerequisite rather than pretended at.
type OpenBaoAdapter struct {
	Client SecretsAuthority
	// Address is the configured authority address. The declared module
	// endpoint must resolve to the same host, or the plan would describe a
	// different cluster than the one the control plane actually uses.
	Address string
	Store   *store.Store
}

func (a OpenBaoAdapter) Inspect(ctx context.Context, resource Resource) (Snapshot, error) {
	snapshot := Snapshot{
		Owned:     map[string]string{},
		Observed:  map[string]string{},
		Immutable: map[string]string{"endpoint": resource.Endpoint},
	}
	prerequisite := func(format string, args ...any) {
		snapshot.Prerequisites = append(snapshot.Prerequisites, fmt.Sprintf(format, args...))
	}
	if host := addressHost(a.Address); host != resource.Endpoint {
		prerequisite("the configured authority address serves %q, not the declared endpoint", host)
		return snapshot, nil
	}
	seal, err := a.Client.SealStatus(ctx)
	if err != nil {
		prerequisite("the authority endpoint must answer: %v", err)
		return snapshot, nil
	}
	if !seal.Initialized || seal.Sealed || seal.ClusterID == "" {
		prerequisite("the authority must be initialized and unsealed")
		return snapshot, nil
	}
	snapshot.Observed["version"] = seal.Version
	snapshot.Observed["seal"] = seal.Type
	snapshot.Observed["cluster_name"] = seal.ClusterName

	rootFingerprint := a.inspectTrust(ctx, &snapshot)
	a.inspectTopology(ctx, resource, &snapshot)
	a.inspectContract(ctx, &snapshot)

	// The exact provider identity binds the Raft cluster and the offline trust
	// root together: replacing either is another authority, not drift.
	if rootFingerprint != "" {
		snapshot.ProviderIdentity = "cluster:" + seal.ClusterID + "+root:" + rootFingerprint
	}
	return snapshot, nil
}

// inspectTrust proves the served chain is one offline root and its issued
// intermediate — CA constraints, the root's self-signature and every
// intermediate's signature — and returns the root's SPKI fingerprint, or
// empty when the chain cannot be proved. An unrelated certificate pair must
// never produce an adoptable identity.
func (a OpenBaoAdapter) inspectTrust(ctx context.Context, snapshot *Snapshot) string {
	fail := func(format string, args ...any) string {
		snapshot.Prerequisites = append(snapshot.Prerequisites, fmt.Sprintf(format, args...))
		return ""
	}
	chainPEM, err := a.Client.CAChainPEM(ctx)
	if err != nil {
		return fail("the authority PKI chain must be readable: %v", err)
	}
	var root *x509.Certificate
	var intermediates []*x509.Certificate
	rest := []byte(chainPEM)
	for {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}
		certificate, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return fail("the authority PKI chain carries an unparsable certificate")
		}
		if certificate.Subject.String() == certificate.Issuer.String() {
			if root != nil {
				return fail("the authority PKI chain carries more than one self-issued root")
			}
			root = certificate
		} else {
			intermediates = append(intermediates, certificate)
		}
	}
	if root == nil || len(intermediates) == 0 {
		return fail("the authority PKI chain must carry the intermediate and its offline root")
	}
	if !root.IsCA || !root.BasicConstraintsValid || root.KeyUsage&x509.KeyUsageCertSign == 0 {
		return fail("the trust root must be a certificate authority")
	}
	if err := root.CheckSignatureFrom(root); err != nil {
		return fail("the trust root is not validly self-signed")
	}
	for _, intermediate := range intermediates {
		if !intermediate.IsCA || !intermediate.BasicConstraintsValid {
			return fail("intermediate %q must be a certificate authority", intermediate.Subject.CommonName)
		}
		if err := intermediate.CheckSignatureFrom(root); err != nil {
			return fail("intermediate %q is not signed by the trust root", intermediate.Subject.CommonName)
		}
	}
	snapshot.Observed["issuer"] = intermediates[0].Subject.CommonName
	snapshot.Observed["trust_root"] = root.Subject.CommonName
	sum := sha256.Sum256(root.RawSubjectPublicKeyInfo)
	return "SHA256:" + base64.RawStdEncoding.EncodeToString(sum[:])
}

// inspectTopology compares the declared Raft topology with the live cluster.
// Membership changes run through the host layer, so every mismatch is a typed
// prerequisite; adoption proceeds only against the exact declared topology.
func (a OpenBaoAdapter) inspectTopology(ctx context.Context, resource Resource, snapshot *Snapshot) {
	servers, err := a.Client.RaftServers(ctx)
	if authority.IsForbidden(err) {
		snapshot.Prerequisites = append(snapshot.Prerequisites,
			"the authority policy must allow reading sys/storage/raft/configuration")
		return
	}
	if err != nil {
		snapshot.Prerequisites = append(snapshot.Prerequisites,
			fmt.Sprintf("the authority Raft configuration must be readable: %v", err))
		return
	}
	live := map[string]bool{}
	var voters, nonvoters []string
	for _, server := range servers {
		live[server.NodeID] = server.Voter
		if server.Voter {
			voters = append(voters, server.NodeID)
		} else {
			nonvoters = append(nonvoters, server.NodeID)
		}
		if server.Leader {
			snapshot.Observed["leader"] = server.NodeID
		}
	}
	sort.Strings(voters)
	sort.Strings(nonvoters)
	snapshot.Observed["voters"] = strings.Join(voters, ",")
	snapshot.Observed["nonvoters"] = strings.Join(nonvoters, ",")
	declared := map[string]bool{}
	for _, member := range resource.Voters {
		declared[member] = true
		if voter, present := live[member]; !present || !voter {
			snapshot.Prerequisites = append(snapshot.Prerequisites,
				fmt.Sprintf("Raft member %s must join the cluster as a voter", member))
		}
	}
	for _, member := range resource.Nonvoters {
		declared[member] = true
		voter, present := live[member]
		if !present {
			snapshot.Prerequisites = append(snapshot.Prerequisites,
				fmt.Sprintf("Raft member %s must join the cluster as a non-voter", member))
		} else if voter {
			snapshot.Prerequisites = append(snapshot.Prerequisites,
				fmt.Sprintf("Raft member %s must become a non-voter", member))
		}
	}
	for _, server := range servers {
		if !declared[server.NodeID] {
			snapshot.Prerequisites = append(snapshot.Prerequisites,
				fmt.Sprintf("Raft member %s is not declared by the module", server.NodeID))
		}
	}
}

// inspectContract compares the complete compiled policy, AppRole, PKI-role
// and value-authority contract against the live authority. Existence is not
// enough: a policy path, role field or capability drifting from the compiled
// contract is exactly the change this inspection exists to surface.
func (a OpenBaoAdapter) inspectContract(ctx context.Context, snapshot *Snapshot) {
	prerequisite := func(format string, args ...any) {
		snapshot.Prerequisites = append(snapshot.Prerequisites, fmt.Sprintf(format, args...))
	}
	readGap := func(err error, path string) bool {
		if authority.IsNotFound(err) {
			prerequisite("the authority object %s must exist", path)
			return true
		}
		if authority.IsForbidden(err) {
			prerequisite("the authority policy must allow reading %s", path)
			return true
		}
		if err != nil {
			prerequisite("the authority must answer for %s: %v", path, err)
			return true
		}
		return false
	}
	for _, name := range sortedContractKeys(secretsPolicies) {
		body, err := a.Client.ACLPolicy(ctx, name)
		if readGap(err, "sys/policies/acl/"+name) {
			continue
		}
		live, err := normalizePolicy(body)
		if err != nil {
			prerequisite("authority policy %s is not a plain path/capabilities document", name)
			continue
		}
		expected := maps.Clone(secretsPolicies[name])
		for path, capabilities := range secretsOptionalPolicyPaths[name] {
			if _, present := live[path]; present {
				expected[path] = capabilities
			}
		}
		for prefix, capabilities := range secretsOptionalPolicyPrefixes[name] {
			for path := range live {
				if suffix, ok := strings.CutPrefix(path, prefix); ok && (suffix == "*" || validID(suffix) == nil) {
					expected[path] = capabilities
				}
			}
		}
		if difference := policyDifference(expected, live); difference != "" {
			prerequisite("authority policy %s differs from the compiled contract: %s", name, difference)
		}
	}
	for _, name := range sortedContractKeys(secretsAppRoles) {
		role, err := a.Client.AppRole(ctx, name)
		if readGap(err, "auth/approle/role/"+name) {
			continue
		}
		for _, field := range sortedContractKeys(secretsAppRoles[name]) {
			if !contractValueEqual(role[field], secretsAppRoles[name][field]) {
				prerequisite("authority AppRole %s field %s differs from the compiled contract", name, field)
			}
		}
	}
	pkiRoles := secretsPKIRoles()
	for _, name := range sortedContractKeys(pkiRoles) {
		role, err := a.Client.PKIRole(ctx, name)
		if readGap(err, "pki_int/roles/"+name) {
			continue
		}
		for _, field := range sortedContractKeys(pkiRoles[name]) {
			if !contractValueEqual(role[field], pkiRoles[name][field]) {
				prerequisite("authority PKI role %s field %s differs from the compiled contract", name, field)
			}
		}
	}
	snapshot.Observed["policies"] = strings.Join(sortedContractKeys(secretsPolicies), ",")
	snapshot.Observed["approles"] = strings.Join(sortedContractKeys(secretsAppRoles), ",")
	snapshot.Observed["pki_roles"] = strings.Join(sortedContractKeys(pkiRoles), ",")
	if err := a.Client.ProbeValueAuthority(ctx); err != nil {
		if authority.IsForbidden(err) {
			prerequisite("the authority policy must allow the Wepwawet value-authority subtree")
		} else {
			prerequisite("the value authority must answer: %v", err)
		}
	} else {
		snapshot.Observed["value_authority"] = "kv/wepwawet"
	}
}

var (
	policyCommentRE = regexp.MustCompile(`(?m)#[^\n]*`)
	policyPathRE    = regexp.MustCompile(`path\s+"([^"]+)"\s*\{\s*capabilities\s*=\s*\[([^\]]*)\]\s*\}`)
	policyQuotedRE  = regexp.MustCompile(`"([^"]*)"`)
)

// normalizePolicy reduces an HCL policy body to its path→capability map so
// comparison ignores comments, ordering and whitespace but nothing semantic.
// A body with any structure beyond plain path blocks is refused rather than
// partially compared.
func normalizePolicy(body string) (map[string][]string, error) {
	stripped := policyCommentRE.ReplaceAllString(body, "")
	blocks := policyPathRE.FindAllStringSubmatch(stripped, -1)
	if strings.TrimSpace(policyPathRE.ReplaceAllString(stripped, "")) != "" {
		return nil, fmt.Errorf("policy body has structure beyond plain path blocks")
	}
	normalized := map[string][]string{}
	for _, block := range blocks {
		var capabilities []string
		for _, quoted := range policyQuotedRE.FindAllStringSubmatch(block[2], -1) {
			capabilities = append(capabilities, quoted[1])
		}
		sort.Strings(capabilities)
		normalized[block[1]] = capabilities
	}
	return normalized, nil
}

// policyDifference names the first difference between the compiled and live
// path maps, or returns empty when they match. Paths and capabilities are
// value-free.
func policyDifference(compiled, live map[string][]string) string {
	for _, path := range sortedContractKeys(compiled) {
		liveCaps, ok := live[path]
		if !ok {
			return fmt.Sprintf("path %q is missing", path)
		}
		if strings.Join(liveCaps, ",") != strings.Join(compiled[path], ",") {
			return fmt.Sprintf("path %q capabilities differ", path)
		}
	}
	for _, path := range sortedContractKeys(live) {
		if _, ok := compiled[path]; !ok {
			return fmt.Sprintf("path %q is not part of the contract", path)
		}
	}
	return ""
}

// contractValueEqual compares one live JSON value with a compiled expectation
// of type bool, string, float64 or []string.
func contractValueEqual(got, want any) bool {
	switch expected := want.(type) {
	case []string:
		items, ok := got.([]any)
		if !ok || len(items) != len(expected) {
			return false
		}
		for index, item := range items {
			text, ok := item.(string)
			if !ok || text != expected[index] {
				return false
			}
		}
		return true
	default:
		return got == want
	}
}

func sortedContractKeys[V any](values map[string]V) []string {
	keys := make([]string, 0, len(values))
	for key := range values {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	return keys
}

func addressHost(address string) string {
	parsed, err := url.Parse(address)
	if err != nil {
		return ""
	}
	return parsed.Hostname()
}

// Apply owns no correctable field: topology and authority objects are
// established through the host layer and the provisioner path.
func (OpenBaoAdapter) Apply(_ context.Context, _ Resource, changes []Change) error {
	for _, change := range changes {
		if change.Class == "owned" {
			return fmt.Errorf("the openbao adapter cannot correct %s; use the provisioner path", change.Field)
		}
	}
	return nil
}

// Retire refuses while anything still consumes the authority: bound
// repositories keep their tokens in KV and enrolled targets renew their
// certificates through PKI.
func (a OpenBaoAdapter) Retire(context.Context, Resource) error {
	return a.refuseWithConsumers("retire")
}

func (OpenBaoAdapter) Activate(context.Context, Resource) error { return nil }

// Purge removes only the durable binding. The cluster, its stored values and
// its recovery material are never Wepwawet-owned runtime resources, so there
// is no provider object whose deletion would be safe.
func (a OpenBaoAdapter) Purge(context.Context, Resource) error {
	return a.refuseWithConsumers("purge")
}

func (a OpenBaoAdapter) refuseWithConsumers(action string) error {
	repositories, err := a.Store.CountRepositories()
	if err != nil {
		return err
	}
	targets, err := a.Store.ListTargets()
	if err != nil {
		return err
	}
	if repositories > 0 || len(targets) > 0 {
		return fmt.Errorf("cannot %s the secrets module: %d bound repositories and %d enrolled targets still consume the authority",
			action, repositories, len(targets))
	}
	return nil
}

var _ Adapter = OpenBaoAdapter{}
