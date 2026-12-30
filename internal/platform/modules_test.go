package platform

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"math/big"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/nostreka/wepwawet/internal/authority"
	"github.com/nostreka/wepwawet/internal/backuppolicy"
	"github.com/nostreka/wepwawet/internal/providerfacts"
	"github.com/nostreka/wepwawet/internal/store"
)

type fakeSecretsAuthority struct {
	seal     authority.SealStatus
	servers  []authority.RaftServer
	raftErr  error
	policies map[string]string
	approles map[string]map[string]any
	roles    map[string]map[string]any
	chain    string
}

func (f *fakeSecretsAuthority) SealStatus(context.Context) (authority.SealStatus, error) {
	return f.seal, nil
}

func (f *fakeSecretsAuthority) RaftServers(context.Context) ([]authority.RaftServer, error) {
	return f.servers, f.raftErr
}

func (f *fakeSecretsAuthority) PKIRole(_ context.Context, name string) (map[string]any, error) {
	role, ok := f.roles[name]
	if !ok {
		return nil, fmt.Errorf("%w: pki_int/roles/%s", authority.ErrPathNotFound, name)
	}
	return role, nil
}

func (f *fakeSecretsAuthority) ACLPolicy(_ context.Context, name string) (string, error) {
	body, ok := f.policies[name]
	if !ok {
		return "", fmt.Errorf("%w: sys/policies/acl/%s", authority.ErrPathNotFound, name)
	}
	return body, nil
}

func (f *fakeSecretsAuthority) AppRole(_ context.Context, name string) (map[string]any, error) {
	role, ok := f.approles[name]
	if !ok {
		return nil, fmt.Errorf("%w: auth/approle/role/%s", authority.ErrPathNotFound, name)
	}
	return role, nil
}

func (f *fakeSecretsAuthority) ProbeValueAuthority(context.Context) error { return nil }

func (f *fakeSecretsAuthority) CAChainPEM(context.Context) (string, error) { return f.chain, nil }

// conformingAuthority renders live shapes from the compiled contract itself:
// policy bodies with comments and shuffled whitespace (proving normalization),
// JSON-shaped AppRole and PKI role configurations, and a valid chain.
func conformingAuthority(t *testing.T) *fakeSecretsAuthority {
	t.Helper()
	policies := map[string]string{}
	for name, paths := range secretsPolicies {
		var body strings.Builder
		body.WriteString("# rendered for the conformance fixture\n")
		for _, path := range sortedContractKeys(paths) {
			quoted := make([]string, 0, len(paths[path]))
			for _, capability := range paths[path] {
				quoted = append(quoted, `"`+capability+`"`)
			}
			fmt.Fprintf(&body, "path  %q   {\n  capabilities = [%s]\n}\n\n", path, strings.Join(quoted, ", "))
		}
		policies[name] = body.String()
	}
	approles := map[string]map[string]any{}
	for name, contract := range secretsAppRoles {
		approles[name] = jsonShape(contract)
	}
	roles := map[string]map[string]any{}
	for name, contract := range secretsPKIRoles() {
		roles[name] = jsonShape(contract)
	}
	root, intermediate := testCertPair(t, "Nostreka Root CA 2026", "Nostreka Intermediate CA 2026")
	return &fakeSecretsAuthority{
		seal: authority.SealStatus{Type: "gcpckms", Initialized: true, Version: "2.6.1",
			ClusterName: "vault-cluster-13feab65", ClusterID: "b6e72230"},
		servers: []authority.RaftServer{
			{NodeID: "willow", Voter: true},
			{NodeID: "hazel", Voter: true},
			{NodeID: "hawthorn", Voter: true, Leader: true},
			{NodeID: "holly", Voter: false},
		},
		policies: policies,
		approles: approles,
		roles:    roles,
		chain:    encodeChain(intermediate, root),
	}
}

// jsonShape converts compiled contract values into the shapes a decoded JSON
// response carries: []string becomes []any.
func jsonShape(contract map[string]any) map[string]any {
	shaped := map[string]any{}
	for field, value := range contract {
		if list, ok := value.([]string); ok {
			items := make([]any, len(list))
			for index, item := range list {
				items[index] = item
			}
			shaped[field] = items
			continue
		}
		shaped[field] = value
	}
	return shaped
}

type testCA struct {
	certificate *x509.Certificate
	der         []byte
	key         *ecdsa.PrivateKey
}

func testCertPair(t *testing.T, rootCN, intermediateCN string) (testCA, testCA) {
	t.Helper()
	root := selfSignedCA(t, rootCN)
	intermediate := issuedCA(t, intermediateCN, root)
	return root, intermediate
}

func selfSignedCA(t *testing.T, commonName string) testCA {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: commonName},
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	certificate, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return testCA{certificate: certificate, der: der, key: key}
}

func issuedCA(t *testing.T, commonName string, parent testCA) testCA {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: commonName},
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, template, parent.certificate, &key.PublicKey, parent.key)
	if err != nil {
		t.Fatal(err)
	}
	certificate, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return testCA{certificate: certificate, der: der, key: key}
}

func encodeChain(chain ...testCA) string {
	var out strings.Builder
	for _, ca := range chain {
		pem.Encode(&out, &pem.Block{Type: "CERTIFICATE", Bytes: ca.der})
	}
	return out.String()
}

func secretsResource() Resource {
	return Resource{
		Key: "module/secrets", Kind: "module", Name: "secrets", Provider: "openbao",
		Contract: 1, State: StateActive, Endpoint: "bao.example.net",
		Voters: []string{"willow", "hazel", "hawthorn"}, Nonvoters: []string{"holly"},
		Immutable: map[string]string{"endpoint": "bao.example.net"},
	}
}

// Catches: the openbao adapter adopting a cluster whose live Raft membership
// differs from the declared final topology, or losing the exact cluster and
// trust-root identity that a later plan must refuse to rebind.
func TestSecretsAdapterAdoptsOnlyTheDeclaredTopology(t *testing.T) {
	fake := conformingAuthority(t)
	fake.servers = []authority.RaftServer{
		{NodeID: "hawthorn", Voter: true, Leader: true},
		{NodeID: "hazel", Voter: true},
		{NodeID: "holly", Voter: true},
	}
	adapter := OpenBaoAdapter{Client: fake, Address: "https://bao.example.net:8200"}
	snapshot, err := adapter.Inspect(context.Background(), secretsResource())
	if err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(snapshot.Prerequisites, "; ")
	if !strings.Contains(joined, "willow must join the cluster as a voter") ||
		!strings.Contains(joined, "holly must become a non-voter") {
		t.Fatalf("current topology did not surface typed prerequisites: %q", joined)
	}

	fake.servers = conformingAuthority(t).servers
	snapshot, err = adapter.Inspect(context.Background(), secretsResource())
	if err != nil {
		t.Fatal(err)
	}
	if len(snapshot.Prerequisites) != 0 {
		t.Fatalf("final topology still reports prerequisites: %v", snapshot.Prerequisites)
	}
	if !strings.HasPrefix(snapshot.ProviderIdentity, "cluster:b6e72230+root:SHA256:") {
		t.Fatalf("provider identity does not bind cluster and trust root: %q", snapshot.ProviderIdentity)
	}
	if snapshot.Observed["voters"] != "hawthorn,hazel,willow" ||
		snapshot.Observed["nonvoters"] != "holly" ||
		snapshot.Observed["trust_root"] != "Nostreka Root CA 2026" {
		t.Fatalf("observed facts wrong: %v", snapshot.Observed)
	}
}

// Catches: contract verification degrading back to existence checks — a
// policy path capability, an AppRole token policy or a PKI role field
// drifting from the compiled contract, or a read gap, reported as anything
// weaker than a blocking prerequisite.
func TestSecretsAdapterBlocksOnContractDrift(t *testing.T) {
	adapter := func(fake *fakeSecretsAuthority) Snapshot {
		snapshot, err := OpenBaoAdapter{Client: fake, Address: "https://bao.example.net:8200"}.
			Inspect(context.Background(), secretsResource())
		if err != nil {
			t.Fatal(err)
		}
		return snapshot
	}

	gap := conformingAuthority(t)
	gap.raftErr = fmt.Errorf("%w: sys/storage/raft/configuration", authority.ErrPathForbidden)
	if joined := strings.Join(adapter(gap).Prerequisites, "; "); !strings.Contains(joined,
		"sys/storage/raft/configuration") {
		t.Fatalf("policy gap not reported as prerequisite: %q", joined)
	}

	pki := conformingAuthority(t)
	pki.roles["wepwawet-target"]["use_csr_common_name"] = true
	if joined := strings.Join(adapter(pki).Prerequisites, "; "); !strings.Contains(joined,
		"PKI role wepwawet-target field use_csr_common_name differs") {
		t.Fatalf("unsafe pki role not reported: %q", joined)
	}

	anyName := conformingAuthority(t)
	anyName.roles["wepwawet-api"]["allow_any_name"] = true
	if joined := strings.Join(adapter(anyName).Prerequisites, "; "); !strings.Contains(joined,
		"PKI role wepwawet-api field allow_any_name differs") {
		t.Fatalf("allow_any_name drift not reported: %q", joined)
	}

	widened := conformingAuthority(t)
	widened.policies["wepwawet-server"] = strings.Replace(widened.policies["wepwawet-server"],
		`path  "kv/data/wepwawet/*"`, `path "kv/data/*"`, 1)
	if joined := strings.Join(adapter(widened).Prerequisites, "; "); !strings.Contains(joined,
		"policy wepwawet-server differs from the compiled contract") {
		t.Fatalf("widened policy body not reported: %q", joined)
	}

	tokenDrift := conformingAuthority(t)
	tokenDrift.approles["wepwawet-server"]["token_policies"] = []any{"wepwawet-server", "root"}
	if joined := strings.Join(adapter(tokenDrift).Prerequisites, "; "); !strings.Contains(joined,
		"AppRole wepwawet-server field token_policies differs") {
		t.Fatalf("approle drift not reported: %q", joined)
	}
}

// Catches: an unrelated certificate pair — an intermediate not signed by the
// served root, or a non-CA root — still producing an adoptable trust
// identity.
func TestSecretsAdapterRefusesAForgedChain(t *testing.T) {
	fake := conformingAuthority(t)
	trueRoot := selfSignedCA(t, "Nostreka Root CA 2026")
	otherRoot := selfSignedCA(t, "Nostreka Root CA 2026")
	strayIntermediate := issuedCA(t, "Nostreka Intermediate CA 2026", otherRoot)
	fake.chain = encodeChain(strayIntermediate, trueRoot)
	adapter := OpenBaoAdapter{Client: fake, Address: "https://bao.example.net:8200"}
	snapshot, err := adapter.Inspect(context.Background(), secretsResource())
	if err != nil {
		t.Fatal(err)
	}
	if snapshot.ProviderIdentity != "" {
		t.Fatalf("a forged chain produced identity %q", snapshot.ProviderIdentity)
	}
	if joined := strings.Join(snapshot.Prerequisites, "; "); !strings.Contains(joined,
		"is not signed by the trust root") {
		t.Fatalf("forged chain not reported: %q", joined)
	}
}

const testCatalog = `revision: 1
policies:
  standard:
    kind: standard
    captures:
      frequent: {schedule: "*-*-* 06,12,18:10:00 UTC", randomized_delay: 45m, destinations: [mnemosyne-sftp]}
      daily: {schedule: "*-*-* 00:10:00 UTC", randomized_delay: 45m, destinations: [mnemosyne-sftp, mnemosyne-b2]}
    retention:
      mnemosyne-sftp: {six_hourly: 28, daily: 30, monthly: 12}
      mnemosyne-b2: {six_hourly: 0, daily: 30, monthly: 0}
`

func backupStore(t *testing.T) *store.Store {
	t.Helper()
	database, err := store.Open(filepath.Join(t.TempDir(), "wepwawet.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { database.Close() })
	return database
}

func backupResource() Resource {
	return Resource{Key: "module/backup", Kind: "module", Name: "backup", Provider: "kopia",
		Contract: 1, State: StateActive, Policy: "standard",
		Hosts: []string{"dogwood", "willow"}}
}

func reportBackupHost(t *testing.T, database *store.Store, host string, foundations ...string) {
	t.Helper()
	facts := providerfacts.Facts{Backup: providerfacts.Backup{Foundations: foundations}}
	if err := database.TouchTarget(host, "ubuntu", "26.04", "amd64", "", "", facts); err != nil {
		t.Fatal(err)
	}
}

// Catches: the kopia adapter minting an identity before the applied
// catalog and every required backup host's fresh heartbeat exist, or widening
// the fleet to unrelated targets.
func TestBackupAdapterRequiresEveryDeclaredBackupHost(t *testing.T) {
	database := backupStore(t)
	adapter := KopiaAdapter{Store: database}
	doc, err := backuppolicy.Parse([]byte(testCatalog))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := database.ApplyBackupPolicyCatalog(doc, strings.Repeat("a", 40)); err != nil {
		t.Fatal(err)
	}
	for _, host := range []string{"dogwood", "willow", "alder"} {
		if err := database.CreateTarget(host, []string{"backup"}); err != nil {
			t.Fatal(err)
		}
	}
	reportBackupHost(t, database, "alder")
	reportBackupHost(t, database, "dogwood")
	snapshot, err := adapter.Inspect(context.Background(), backupResource())
	if err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(snapshot.Prerequisites, "; ")
	if !strings.Contains(joined, "backup host willow has not reported an authenticated heartbeat recently") {
		t.Fatalf("silent required host not reported: %q", joined)
	}
	if snapshot.ProviderIdentity != "" {
		t.Fatalf("identity minted with a silent required host: %q", snapshot.ProviderIdentity)
	}
	if _, observed := snapshot.Observed["primary/alder"]; observed {
		t.Fatalf("an unrelated target entered observed state: %v", snapshot.Observed)
	}

	reportBackupHost(t, database, "willow", "wepwawet-sqlite", "openbao-raft")
	snapshot, err = adapter.Inspect(context.Background(), backupResource())
	if err != nil {
		t.Fatal(err)
	}
	if len(snapshot.Prerequisites) != 0 {
		t.Fatalf("converged foundation still reports prerequisites: %v", snapshot.Prerequisites)
	}
	if snapshot.ProviderIdentity != "kopia:mnemosyne-sftp+mnemosyne-b2" {
		t.Fatalf("wrong destination boundary: %q", snapshot.ProviderIdentity)
	}
	if snapshot.Observed["brokers"] != "dogwood,willow" ||
		snapshot.Observed["foundation/wepwawet-sqlite"] != "willow" ||
		snapshot.Observed["foundation/openbao-raft"] != "willow" {
		t.Fatalf("observed facts wrong: %v", snapshot.Observed)
	}

}

// Catches: a credential-bearing or noncanonical repository location crossing a
// boundary — recorded as observed platform state by the adapter, or accepted
// as an identity at all by the shared validation the broker and machine API
// apply.
func TestBackupAdapterRefusesCredentialBearingIdentities(t *testing.T) {
	database := backupStore(t)
	doc, err := backuppolicy.Parse([]byte(testCatalog))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := database.ApplyBackupPolicyCatalog(doc, strings.Repeat("a", 40)); err != nil {
		t.Fatal(err)
	}
	if err := database.CreateTarget("dogwood", []string{"backup"}); err != nil {
		t.Fatal(err)
	}
	if err := database.TouchTarget("dogwood", "ubuntu", "26.04", "amd64",
		"ssh://backup-user:hunter2@old-storage.example:23/./repository",
		"b2:retired-backups/dogwood/repository", providerfacts.Facts{}); err != nil {
		t.Fatal(err)
	}
	adapter := KopiaAdapter{Store: database}
	resource := backupResource()
	resource.Hosts = []string{"dogwood"}
	snapshot, err := adapter.Inspect(context.Background(), resource)
	if err != nil {
		t.Fatal(err)
	}
	if snapshot.ProviderIdentity != "kopia:mnemosyne-sftp+mnemosyne-b2" {
		t.Fatalf("provider identity came from the heartbeat: %q", snapshot.ProviderIdentity)
	}
	if _, observed := snapshot.Observed["primary/dogwood"]; observed {
		t.Fatalf("a credential-bearing identity entered observed state: %v", snapshot.Observed)
	}
	if len(snapshot.Prerequisites) != 0 {
		t.Fatalf("provider credentials affected platform readiness: %v", snapshot.Prerequisites)
	}
}

// Catches: backup module retirement deadlocking on anchors the same revision
// retires, retiring while an anchor stays desired-active, or purge
// succeeding while recorded runs name retained archives.
func TestBackupAdapterRefusesRetireAndPurgeWithRetainedData(t *testing.T) {
	database := backupStore(t)
	if err := database.InitializePlatform("nostreka"); err != nil {
		t.Fatal(err)
	}
	repository, err := database.BindRepository(store.Binding{
		Forge: "onedev", ProjectPath: "platform", ProjectID: 7, DefaultBranch: "main",
		TokenID: "token", TokenVerifier: "verifier", TokenAuthority: "authority",
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := database.BindPlatformRepository(repository.ID); err != nil {
		t.Fatal(err)
	}
	revision, err := database.AcceptPlatformRevision(repository.ID,
		strings.Repeat("b", 40), "document", `{}`, []store.PlatformResource{
			{Kind: "module", Name: "secrets", Provider: "openbao", Contract: 1, State: "active"},
		})
	if err != nil {
		t.Fatal(err)
	}
	operation, err := database.BeginPlatformApply(revision.ID, []store.PlatformStep{
		{Position: 0, Resource: "module/secrets", Action: "adopt"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := database.CompletePlatformStep(operation.ID, 0, "cluster:b6e72230", "{}"); err != nil {
		t.Fatal(err)
	}
	if err := database.CompletePlatformApply(operation.ID, nil); err != nil {
		t.Fatal(err)
	}

	// The foundations the backup module protects are host facts, not module
	// anchors: an active secrets module never blocks the backup module's
	// retirement by itself.
	adapter := KopiaAdapter{Store: database}
	if err := adapter.Retire(context.Background(), backupResource()); err != nil {
		t.Fatalf("retire beside an active secrets module was refused: %v", err)
	}

	if err := database.CreateTarget("dogwood", []string{"backup"}); err != nil {
		t.Fatal(err)
	}
	if _, err := database.RecordBackupPoint(store.BackupPoint{
		PointID: strings.Repeat("d", 32), TargetID: "dogwood", Deployment: "jamie-homepage",
		Unit: "production", Backup: "site", Volume: "site-data", Policy: "standard",
		RunKind: "scheduled", NominalAt: "2026-08-23T00:10:00Z", Timing: "on-time",
		StartedAt: "2026-08-23T00:11:00Z", CompletedAt: "2026-08-23T00:12:00Z",
		Outcome: store.StatusSucceeded, Destinations: []store.BackupPointDestination{
			{Destination: "mnemosyne-sftp", Outcome: store.StatusSucceeded, Snapshot: "snapshot-one"},
		},
	}); err != nil {
		t.Fatal(err)
	}
	err = adapter.Purge(context.Background(), backupResource())
	if err == nil || !strings.Contains(err.Error(), "retained") {
		t.Fatalf("purge with recorded runs returned %v", err)
	}
}

// Catches: the closed platform schema accepting a secrets module without its
// topology, provider fields leaking across module contracts, the backup
// module landing without the backup-capable host it depends on, or resource
// ordering losing the typed dependency ranks retirement relies on.
func TestParseValidatesModuleContractShapes(t *testing.T) {
	intended := `version: 1
instance: nostreka
hosts:
  willow:
    provider: prepared-ubuntu
    adapter_contract: 1
    state: active
    capabilities: [caddy, compose]
  dogwood:
    provider: prepared-ubuntu
    adapter_contract: 1
    state: active
    capabilities: [backup, caddy, compose, public-ingress]
  birch:
    provider: prepared-ubuntu
    adapter_contract: 1
    state: active
    capabilities: [onedev-worker]
modules:
  forge:
    provider: onedev
    adapter_contract: 3
    state: active
    placement: dogwood
    endpoint: git.example.com
    executors:
      linux:
        agents: [alder, birch, dogwood]
        concurrency: 2
        run_options: --dns 100.64.0.8 --dns 100.64.0.24
    workers:
      birch:
        target: birch
        agent_image: 1dev/agent@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
        engine_image: docker:dind@sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb
        cache_max_age: 168h
        cache_high_water_bytes: 53687091200
  secrets:
    provider: openbao
    adapter_contract: 1
    state: active
    endpoint: bao.example.net
    voters: [willow, hazel, hawthorn]
    nonvoters: [holly]
  backup:
    provider: kopia
    adapter_contract: 1
    state: active
    policy: standard
`
	document, err := Parse([]byte(intended), "nostreka")
	if err != nil {
		t.Fatalf("the intended brownfield document was rejected: %v", err)
	}
	resources := document.Resources()
	var order []string
	for _, resource := range resources {
		order = append(order, resource.Key)
	}
	if strings.Join(order, " ") != "host/birch host/dogwood host/willow module/forge module/secrets module/backup" {
		t.Fatalf("resources are not in dependency order: %v", order)
	}
	if strings.Join(resources[5].Hosts, ",") != "dogwood" {
		t.Fatalf("backup module fleet wrong: %v", resources[5].Hosts)
	}

	for name, mutation := range map[string]string{
		"secrets without voters":               "    voters: [willow, hazel, hawthorn]\n",
		"backup without a policy":              "    policy: standard\n",
		"backup without a backup-capable host": "    capabilities: [backup, caddy, compose, public-ingress]\n",
	} {
		mutated := strings.Replace(intended, mutation, "", 1)
		if name == "backup without a backup-capable host" {
			mutated = strings.Replace(mutated, "  dogwood:\n", "  dogwood:\n    capabilities: [caddy, compose, public-ingress]\n", 1)
		}
		if _, err := Parse([]byte(mutated), "nostreka"); err == nil {
			t.Fatalf("%s was accepted", name)
		}
	}
	crossed := strings.Replace(intended, "    policy: standard\n",
		"    policy: standard\n    placement: willow\n", 1)
	if _, err := Parse([]byte(crossed), "nostreka"); err == nil {
		t.Fatal("a kopia module with a placement field was accepted")
	}
}

// mapAdapter answers Inspect per resource key, for plan tests that need
// distinct provider identities across resources of one provider.
type mapAdapter struct {
	snapshots map[string]Snapshot
}

func (a mapAdapter) Inspect(_ context.Context, resource Resource) (Snapshot, error) {
	return a.snapshots[resource.Key], nil
}

func (mapAdapter) Apply(context.Context, Resource, []Change) error { return nil }
func (mapAdapter) Retire(context.Context, Resource) error          { return nil }
func (mapAdapter) Activate(context.Context, Resource) error        { return nil }
func (mapAdapter) Purge(context.Context, Resource) error           { return nil }

// Catches: all-at-once foundation retirement deadlocking before dependency
// ordering — a retiring backup module demanding broker identities from its
// already-retiring fleet, so BuildPlan blocks the very revision that would
// retire it.
func TestBuildPlanRetiresTheWholeFoundation(t *testing.T) {
	database := backupStore(t)
	if err := database.InitializePlatform("nostreka"); err != nil {
		t.Fatal(err)
	}
	repository, err := database.BindRepository(store.Binding{
		Forge: "onedev", ProjectPath: "platform", ProjectID: 7, DefaultBranch: "main",
		TokenID: "token", TokenVerifier: "verifier", TokenAuthority: "authority",
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := database.BindPlatformRepository(repository.ID); err != nil {
		t.Fatal(err)
	}
	boundIdentity := "provider:retired-primary+retired-secondary"
	revision, err := database.AcceptPlatformRevision(repository.ID,
		strings.Repeat("e", 40), "document", `{}`, []store.PlatformResource{
			{Kind: "module", Name: "backup", Provider: "kopia", Contract: 1, State: "active"},
		})
	if err != nil {
		t.Fatal(err)
	}
	operation, err := database.BeginPlatformApply(revision.ID, []store.PlatformStep{
		{Position: 0, Resource: "module/backup", Action: "adopt"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := database.CompletePlatformStep(operation.ID, 0, boundIdentity, "{}"); err != nil {
		t.Fatal(err)
	}
	if err := database.CompletePlatformApply(operation.ID, nil); err != nil {
		t.Fatal(err)
	}

	document, err := Parse([]byte(`version: 1
instance: nostreka
hosts:
  willow:
    provider: prepared-ubuntu
    adapter_contract: 1
    state: retired
    capabilities: [caddy, compose]
  dogwood:
    provider: prepared-ubuntu
    adapter_contract: 1
    state: retired
    capabilities: [backup, caddy, compose, public-ingress]
  birch:
    provider: prepared-ubuntu
    adapter_contract: 1
    state: retired
    capabilities: [onedev-worker]
modules:
  forge:
    provider: onedev
    adapter_contract: 3
    state: retired
    placement: dogwood
    endpoint: git.example.com
    executors:
      linux:
        agents: [alder, birch, dogwood]
        concurrency: 2
        run_options: --dns 100.64.0.8 --dns 100.64.0.24
    workers:
      birch:
        target: birch
        agent_image: 1dev/agent@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
        engine_image: docker:dind@sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb
        cache_max_age: 168h
        cache_high_water_bytes: 53687091200
  secrets:
    provider: openbao
    adapter_contract: 1
    state: retired
    endpoint: bao.example.net
    voters: [willow, hazel, hawthorn]
    nonvoters: [holly]
  backup:
    provider: kopia
    adapter_contract: 1
    state: retired
    policy: standard
`), "nostreka")
	if err != nil {
		t.Fatal(err)
	}
	bindings := map[string]Binding{
		"host/birch":     {ProviderIdentity: "target/birch", State: StateActive},
		"host/willow":    {ProviderIdentity: "target/willow", State: StateActive},
		"host/dogwood":   {ProviderIdentity: "target/dogwood", State: StateActive},
		"module/forge":   {ProviderIdentity: "SHA256:onedev", State: StateActive},
		"module/secrets": {ProviderIdentity: "cluster:b6e72230+root:SHA256:x", State: StateActive},
		"module/backup":  {ProviderIdentity: boundIdentity, State: StateActive},
	}
	adapters := map[string]Adapter{
		"prepared-ubuntu": mapAdapter{snapshots: map[string]Snapshot{
			"host/birch":   {ProviderIdentity: "target/birch", Immutable: map[string]string{"target_id": "birch"}},
			"host/willow":  {ProviderIdentity: "target/willow", Immutable: map[string]string{"target_id": "willow"}},
			"host/dogwood": {ProviderIdentity: "target/dogwood", Immutable: map[string]string{"target_id": "dogwood"}},
		}},
		"onedev": mapAdapter{snapshots: map[string]Snapshot{
			"module/forge": {ProviderIdentity: "SHA256:onedev", Immutable: map[string]string{"endpoint": "git.example.com"}},
		}},
		"openbao": mapAdapter{snapshots: map[string]Snapshot{
			"module/secrets": {ProviderIdentity: "cluster:b6e72230+root:SHA256:x", Immutable: map[string]string{"endpoint": "bao.example.net"}},
		}},
		"kopia": KopiaAdapter{Store: database},
	}
	plan, err := BuildPlan(context.Background(), document, bindings, adapters)
	if err != nil {
		t.Fatal(err)
	}
	if plan.Blocked() {
		t.Fatalf("whole-foundation retirement is blocked: %s", plan.String())
	}
	retires := map[string]bool{}
	for _, change := range plan.Changes {
		if change.Action == "retire" {
			retires[change.Resource] = true
		}
	}
	for _, key := range []string{"host/birch", "host/dogwood", "host/willow", "module/forge", "module/secrets", "module/backup"} {
		if !retires[key] {
			t.Fatalf("plan does not retire %s: %s", key, plan.String())
		}
	}
}

// Catches: an executor's project allowlist missing from the plan, or an empty
// or malformed one being accepted as no restriction.
func TestOneDevExecutorProjectsContract(t *testing.T) {
	document := func(projects string) []byte {
		return []byte(`version: 1
instance: nostreka
hosts:
  dogwood:
    provider: prepared-ubuntu
    adapter_contract: 1
    state: active
    capabilities: [compose]
modules:
  forge:
    provider: onedev
    adapter_contract: 3
    state: active
    placement: dogwood
    endpoint: git.example.com
    executors:
      linux:
        agents: [dogwood]
        concurrency: 1
        run_options: --dns 100.64.0.8
` + projects)
	}
	owned := func(projects string) (string, bool) {
		parsed, err := Parse(document(projects), "nostreka")
		if err != nil {
			t.Fatal(err)
		}
		for _, resource := range parsed.Resources() {
			if resource.Key == "module/forge" {
				value, ok := resource.Owned["executor/linux/job_match"]
				return value, ok
			}
		}
		t.Fatal("forge resource missing")
		return "", false
	}
	if value, _ := owned("        projects: [platform, nostreka]\n"); value != `"Project" is "nostreka/**" or "Project" is "platform/**"` {
		t.Fatalf("job match = %q", value)
	}
	if value, ok := owned(""); ok {
		t.Fatalf("undeclared projects are owned as %q", value)
	}
	for _, projects := range []string{"[]", "['**']", "[nostreka/app]", "[nostreka, nostreka]"} {
		if _, err := Parse(document("        projects: "+projects+"\n"), "nostreka"); err == nil {
			t.Fatalf("projects %s was accepted", projects)
		}
	}
}

// Catches: a release that knows personal SSH blocking on an authority where it
// is not enabled yet, or accepting its paths with wider capabilities.
func TestSecretsAdapterAcceptsPersonalSSHPathsWhenEnabled(t *testing.T) {
	inspect := func(capabilities string) string {
		fake := conformingAuthority(t)
		if capabilities != "" {
			fake.policies["wepwawet-server"] += `path "ssh-agent-signer/sign/nostreka-personal-*" { capabilities = [` + capabilities + `] }`
		}
		snapshot, err := OpenBaoAdapter{Client: fake, Address: "https://bao.example.net:8200"}.
			Inspect(context.Background(), secretsResource())
		if err != nil {
			t.Fatal(err)
		}
		return strings.Join(snapshot.Prerequisites, "; ")
	}
	for _, accepted := range []string{"", `"update"`} {
		if got := inspect(accepted); got != "" {
			t.Fatalf("capabilities [%s] reported %q", accepted, got)
		}
	}
	if got := inspect(`"update", "delete"`); !strings.Contains(got, "nostreka-personal-*") {
		t.Fatalf("widened personal path reported %q", got)
	}
}
