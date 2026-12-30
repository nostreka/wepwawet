package target

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/nostreka/wepwawet/internal/authority"
	"github.com/nostreka/wepwawet/internal/contract"
)

// Catches: a replaced lease keeping the same Generations() label so live()
// skips writeUnitFiles and the consumer keeps the expired username.
func TestDatabaseLeaseGenerationForcesRematerialize(t *testing.T) {
	binding := SecretBinding{
		Secret: "db", Service: "api", Type: contract.TypeDatabaseCredentials,
		Host: "p-abc", Port: 5432, Database: "dabc", Version: 1,
		Parts: []string{contract.PartHost, contract.PartPort, contract.PartDatabase, contract.PartUsername, contract.PartPassword},
	}
	first := Bundle{Secrets: []SecretBinding{binding}}
	binding.Host = "p-xyz"
	next := Bundle{Secrets: []SecretBinding{binding}}
	if first.Generations() == next.Generations() {
		t.Fatal("replaced lease kept the same generation label")
	}
}

type leaseFileRuntime struct {
	healthRuntime
	next UnitState
	ups  int
}

func (*leaseFileRuntime) InspectVolume(string) (VolumeState, error) { return VolumeState{}, nil }

func (r *leaseFileRuntime) Up(string, string) error {
	r.ups++
	r.states["api"] = r.next
	return nil
}

// Catches a reused lease losing its files when an image update splits a shared
// generation or another secret in the same service rotates.
func TestActivateReusesMountedDatabaseFiles(t *testing.T) {
	dir, journal := t.TempDir(), openTestJournal(t)
	root := filepath.Join(dir, "units", "memory", "jamie", bundleDir)
	db := SecretBinding{
		Service: "api", Secret: "db", Version: 1, Type: contract.TypeDatabaseCredentials,
		DatabaseMode: DatabaseModeDynamic, Host: "postgres", Port: 5432, Database: "app",
		Sink: SinkFile, Directory: "/run/db", Parts: []string{contract.PartUsername, contract.PartPassword},
		Username: "synthetic-user", Password: "synthetic-password", CredentialRevision: credentialRevision("lease-1"),
	}
	bundle := Bundle{
		Deployment: "memory", Unit: "jamie", DesiredSHA: "new",
		Services: []Service{{Name: "api", Image: "new-image"}, {Name: "worker", Revision: "old"}},
		Secrets: []SecretBinding{
			db,
			{Service: "api", Secret: "token", Version: 1, Sink: SinkFile, Directory: "/run/api"},
			{Service: "worker", Secret: "key", Version: 1, Sink: SinkFile, Directory: "/run/worker"},
		},
		Values: map[string]string{"token": "first", "key": "other"},
	}
	shared := secretBundleGeneration(bundle.Secrets)
	if err := publishSecretBundle(root, shared, bundle.Secrets, bundle.Values); err != nil {
		t.Fatal(err)
	}
	api := UnitState{Present: true, Deployment: "memory", Unit: "jamie", SHA: "old", Status: "running", Generations: bundle.Generations()}
	worker := api
	worker.bindSources = []string{filepath.Join(root, shared, "worker/key")}
	sources := func(generation string) []string {
		base := filepath.Join(root, generation, "api")
		return []string{filepath.Join(base, "db/username"), filepath.Join(base, "db/password"), filepath.Join(base, "token")}
	}
	api.bindSources = sources(shared)
	rt := &leaseFileRuntime{healthRuntime: healthRuntime{map[string]UnitState{"api": api, "worker": worker}}}
	bundle.Secrets[0].Username, bundle.Secrets[0].Password = "", ""
	activate := func(want string) {
		t.Helper()
		body, err := json.Marshal(bundle)
		if err != nil {
			t.Fatal(err)
		}
		status, result, err := Activate(rt, journal, dir, string(body))
		if strings.Contains(result, db.Username) || strings.Contains(result, db.Password) {
			t.Fatal("activation disclosed a credential")
		}
		if err != nil || status != want {
			t.Fatalf("activate = %s %s, %v, want %s", status, result, err, want)
		}
	}
	bundle.Secrets[0].CredentialRevision = credentialRevision("lease-2")
	activate(statusFailed)
	bundle.Secrets[0].CredentialRevision = db.CredentialRevision
	api.bindSources[1] = worker.bindSources[0]
	activate(statusFailed)
	api.bindSources[1] = sources(shared)[1]
	if rt.ups != 0 {
		t.Fatal("an unproven lease reached Compose")
	}
	for version, token := range []string{"first", "rotated"} {
		bundle.Secrets[1].Version, bundle.Values["token"] = version+1, token
		generation := secretBundleGeneration(bundle.Secrets[:2])
		rt.next = api
		rt.next.SHA, rt.next.Image = bundle.DesiredSHA, bundle.Services[0].Image
		rt.next.Generations, rt.next.bindSources = bundle.generationsFor("api"), sources(generation)
		activate(statusSucceeded)
		activate(statusSucceeded)
		if rt.ups != version+1 {
			t.Fatal("expected exactly one Compose update per generation")
		}
		want := []string{db.Username, db.Password, token}
		for i, source := range rt.next.bindSources {
			value, err := os.ReadFile(source)
			if err != nil || string(value) != want[i] {
				t.Fatalf("wrong file at %s: %v", source, err)
			}
			if info, err := os.Stat(source); err != nil || info.Mode().Perm() != 0o444 {
				t.Fatalf("wrong permissions at %s: %v", source, err)
			}
		}
	}
}

type fakeSQL struct {
	statements []string
	id         string
	events     *[]string
	err        error
	// owner answers the live-cluster ownership question: empty means the
	// database does not exist yet.
	owner string
}

func (f *fakeSQL) ContainerID(project, service string) (string, error) {
	return f.id, nil
}

func (f *fakeSQL) ExecSQL(containerID, database, statement string) error {
	f.statements = append(f.statements, database+"|"+statement)
	if f.events != nil {
		switch {
		case strings.Contains(statement, " NOSUPERUSER"):
			*f.events = append(*f.events, "nosuperuser")
		case strings.Contains(statement, " SUPERUSER"):
			*f.events = append(*f.events, "superuser")
		}
	}
	if f.err != nil {
		return f.err
	}
	return nil
}

func (f *fakeSQL) QuerySQL(containerID, database, statement string) (string, error) {
	if f.err != nil {
		return "", f.err
	}
	return f.owner, nil
}

type fakeBao struct {
	parents         int
	roles           []string
	renewed         []string
	revoked         []string
	staticRoles     []string
	staticGone      []string
	rolesGone       []string
	connectionsGone []string
	rotated         []string
	reads           int
	staticReads     int
	renewErr        error
	creationSeen    []string
	events          *[]string
}

func (f *fakeBao) ConfigureConnection(context.Context, string, string, string, string, []string) error {
	return nil
}
func (f *fakeBao) RotateRoot(context.Context, string) error { return nil }
func (f *fakeBao) WriteRole(_ context.Context, name, _ string, creation, revocation []string, _, _ string) error {
	f.roles = append(f.roles, name)
	f.creationSeen = append(f.creationSeen, strings.Join(creation, "\n"))
	if len(revocation) == 0 {
		return errors.New("missing revocation statements")
	}
	joined := strings.Join(creation, "\n")
	if strings.Contains(joined, "ALTER DEFAULT PRIVILEGES") {
		return errors.New("creation statements still use default privileges")
	}
	return nil
}
func (f *fakeBao) ReadCreds(context.Context, string) (authority.LeaseCreds, error) {
	f.reads++
	return authority.LeaseCreds{Username: "u", Password: "p", LeaseID: fmt.Sprintf("lease-%d", f.reads)}, nil
}
func (f *fakeBao) RenewParent(context.Context) error {
	f.parents++
	return nil
}
func (f *fakeBao) RenewLease(_ context.Context, leaseID string) error {
	f.renewed = append(f.renewed, leaseID)
	return f.renewErr
}
func (f *fakeBao) RevokeLease(ctx context.Context, leaseID string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if f.events != nil {
		*f.events = append(*f.events, "revoke")
	}
	f.revoked = append(f.revoked, leaseID)
	return nil
}
func (f *fakeBao) ResetConnection(_ context.Context, _ string) error {
	if f.events != nil {
		*f.events = append(*f.events, "reset")
	}
	return nil
}
func (f *fakeBao) WriteStaticRole(_ context.Context, name, _, _ string) error {
	f.staticRoles = append(f.staticRoles, name)
	return nil
}
func (f *fakeBao) RotateStaticRole(_ context.Context, name string) (time.Time, error) {
	f.rotated = append(f.rotated, name)
	return time.Unix(int64(f.staticReads), 0), nil
}
func (f *fakeBao) ReadStaticCreds(_ context.Context, name string) (authority.StaticCreds, error) {
	f.staticReads++
	return authority.StaticCreds{
		Username: "owner", Password: fmt.Sprintf("pw-%d", f.staticReads),
		LastRotated: time.Unix(int64(f.staticReads), 0),
	}, nil
}
func (f *fakeBao) DeleteStaticRole(_ context.Context, name string) error {
	f.staticGone = append(f.staticGone, name)
	return nil
}
func (f *fakeBao) DeleteRole(_ context.Context, name string) error {
	f.rolesGone = append(f.rolesGone, name)
	return nil
}
func (f *fakeBao) DeleteConnection(_ context.Context, name string) error {
	f.connectionsGone = append(f.connectionsGone, name)
	return nil
}

func consumerGrant() GrantAttachment {
	return GrantAttachment{
		Role: GrantRoleConsumer, ProducerDeployment: "nostreka-postgres", ProducerUnit: "alder",
		ProducerSecret: "database", ConsumerDeployment: "memory", ConsumerUnit: "jamie",
		ConsumerAlias: "application_database", ProviderService: "postgres",
		Name: "wepg-1", ProviderAlias: "p-abc", Port: 5432,
	}
}

func consumerDBBundle() (Bundle, []byte) {
	bundle := Bundle{
		Deployment: "memory", Unit: "jamie",
		Secrets: []SecretBinding{{
			Secret: "application_database", Service: "api", Type: contract.TypeDatabaseCredentials,
			LeaseTTL: "8h", LeaseMaxTTL: "72h", Version: 1,
			DatabaseMode: DatabaseModeDynamic, DatabaseGeneration: 1,
			Extensions: []string{"vector"},
		}},
		Grants: []GrantAttachment{consumerGrant()},
	}
	body, _ := json.Marshal(bundle)
	return bundle, body
}

func openTestJournal(t *testing.T) *Journal {
	t.Helper()
	journal, err := OpenJournal(filepath.Join(t.TempDir(), "journal.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { journal.Close() })
	return journal
}

// Catches: first-grant bootstrap interpolating consumer-supplied SQL, or
// skipping a requested extension the consumer's schema depends on.
func TestBootstrapSQLIsAdapterOwned(t *testing.T) {
	journal := openTestJournal(t)
	sqlx := &fakeSQL{id: "ctr"}
	bao := &fakeBao{}
	_, body := consumerDBBundle()
	if _, _, _, err := PrepareDatabaseSecrets(context.Background(), journal, sqlx, bao, "100.64.0.21", string(body)); err != nil {
		t.Fatal(err)
	}
	identity := DatabaseIdentity("memory", "jamie", "application_database")
	joined := strings.Join(sqlx.statements, "\n")
	if strings.Contains(joined, "DROP") || strings.Contains(joined, "consumer") {
		t.Fatal("bootstrap SQL contained unexpected statements")
	}
	if !strings.Contains(joined, "CREATE EXTENSION IF NOT EXISTS vector") {
		t.Fatal("bootstrap SQL skipped the requested extension")
	}
	if !strings.Contains(joined, DatabaseName(identity, 1)) {
		t.Fatal("bootstrap SQL did not create the consumer's database")
	}
	if !strings.Contains(joined, DatabaseOwnerRole(identity)) {
		t.Fatal("bootstrap SQL did not create the durable owner role")
	}
}

// Catches: the logical database being derived from the grant again, which would
// turn a provider unit rename or platform adoption into a data migration.
func TestDatabaseIdentityIgnoresTheProducer(t *testing.T) {
	journal := openTestJournal(t)
	sqlx := &fakeSQL{id: "ctr"}
	_, body := consumerDBBundle()
	if _, _, _, err := PrepareDatabaseSecrets(context.Background(), journal, sqlx, &fakeBao{}, "100.64.0.21", string(body)); err != nil {
		t.Fatal(err)
	}
	first := strings.Join(sqlx.statements, "\n")

	// The same consumer, served by a renamed and re-exported provider.
	renamed, _ := consumerDBBundle()
	renamed.Grants[0].ProducerDeployment = "platform-postgres"
	renamed.Grants[0].ProducerUnit = "alder-2"
	renamed.Grants[0].ProducerSecret = "database-static"
	moved, _ := json.Marshal(renamed)
	second := &fakeSQL{id: "ctr", owner: DatabaseOwnerRole(DatabaseIdentity("memory", "jamie", "application_database"))}
	if _, _, _, err := PrepareDatabaseSecrets(context.Background(), openTestJournal(t), second, &fakeBao{}, "100.64.0.21", string(moved)); err != nil {
		t.Fatal(err)
	}
	name := DatabaseName(DatabaseIdentity("memory", "jamie", "application_database"), 1)
	if !strings.Contains(first, name) || !strings.Contains(strings.Join(second.statements, "\n"), name) {
		t.Fatal("the logical database changed when the producer did")
	}
}

// Catches: a lease user that inherits the owner role, so `SET ROLE NONE` still
// leaves it able to create objects owned by an identity about to be dropped.
func TestLeaseUserIsNonInheriting(t *testing.T) {
	journal := openTestJournal(t)
	bao := &fakeBao{}
	_, body := consumerDBBundle()
	if _, _, _, err := PrepareDatabaseSecrets(context.Background(), journal, &fakeSQL{id: "ctr"}, bao, "100.64.0.21", string(body)); err != nil {
		t.Fatal(err)
	}
	if len(bao.creationSeen) == 0 {
		t.Fatal("no dynamic role was written")
	}
	creation := bao.creationSeen[0]
	owner := DatabaseOwnerRole(DatabaseIdentity("memory", "jamie", "application_database"))
	switch {
	case !strings.Contains(creation, "NOINHERIT"):
		t.Fatal("lease user inherits the owner role")
	case !strings.Contains(creation, `ALTER ROLE "{{name}}" SET ROLE `+owner):
		t.Fatal("lease user does not default to the owner role on login")
	case strings.Contains(creation, "SUPERUSER") || strings.Contains(creation, "CREATEDB") ||
		strings.Contains(creation, "CREATEROLE"):
		t.Fatal("lease user was granted a cluster-wide privilege")
	}
}

// Catches: an activation adopting a database it cannot prove it owns, which
// would hand another consumer's data to this one.
func TestBootstrapRefusesUnprovenDatabase(t *testing.T) {
	journal := openTestJournal(t)
	sqlx := &fakeSQL{id: "ctr", owner: "someone_else"}
	_, body := consumerDBBundle()
	_, _, _, err := PrepareDatabaseSecrets(context.Background(), journal, sqlx, &fakeBao{}, "100.64.0.21", string(body))
	if !errors.Is(err, ErrDatabaseOwnership) {
		t.Fatalf("err = %v, want an ownership refusal", err)
	}
	for _, statement := range sqlx.statements {
		if strings.Contains(statement, "CREATE DATABASE") || strings.Contains(statement, "DROP") {
			t.Fatalf("refused activation still touched data: %s", statement)
		}
	}
}

// Catches: a failed CREATE ROLE interpolating the management password into the
// step result that is journalled and reported to central.
func TestBootstrapRoleErrorIsValueFree(t *testing.T) {
	journal := openTestJournal(t)
	const secret = "SUPERSECRETpw123"
	sqlx := &fakeSQL{id: "ctr", err: errors.New(`ERROR: permission denied CONTEXT: SQL statement "CREATE ROLE m_test LOGIN PASSWORD '` + secret + `' CREATEROLE"`)}
	_, body := consumerDBBundle()
	_, _, _, err := PrepareDatabaseSecrets(context.Background(), journal, sqlx, &fakeBao{}, "100.64.0.21", string(body))
	if err == nil {
		t.Fatal("expected bootstrap failure")
	}
	if strings.Contains(err.Error(), secret) {
		t.Fatal("bootstrap error carried the management password")
	}
}

// Catches: every activation minting a new lease while live() discards it, so
// the journal renews a credential the container does not hold.
func TestObtainLeaseReusesJournalledGeneration(t *testing.T) {
	journal := openTestJournal(t)
	_, body := consumerDBBundle()
	bao := &fakeBao{}
	sqlx := &fakeSQL{id: "ctr"}
	payload, pending, origins, err := PrepareDatabaseSecrets(context.Background(), journal, sqlx, bao, "100.64.0.21", string(body))
	if err != nil {
		t.Fatal(err)
	}
	if bao.reads != 1 || len(pending) != 1 {
		t.Fatalf("first obtain reads=%d pending=%d", bao.reads, len(pending))
	}
	if len(origins) != 1 || origins[0].Origin != OriginCreated || origins[0].Alias != "application_database" {
		t.Fatalf("first activation reported origins=%+v", origins)
	}
	if err := CommitIssuerCredentials(context.Background(), journal, sqlx, bao, pending); err != nil {
		t.Fatal(err)
	}
	var first Bundle
	if err := json.Unmarshal([]byte(payload), &first); err != nil {
		t.Fatal(err)
	}
	firstGeneration := first.Generations()
	if first.Secrets[0].CredentialRevision == "" {
		t.Fatal("issued lease has no runtime credential revision")
	}
	sqlx.owner = DatabaseOwnerRole(DatabaseIdentity("memory", "jamie", "application_database"))
	reusedPayload, pending, _, err := PrepareDatabaseSecrets(context.Background(), journal, sqlx, bao, "100.64.0.21", payload)
	if err != nil {
		t.Fatal(err)
	}
	if bao.reads != 1 {
		t.Fatalf("reused generation issued another lease, reads=%d", bao.reads)
	}
	if len(pending) != 0 {
		t.Fatalf("reused generation queued a commit: %d", len(pending))
	}
	var reused Bundle
	if err := json.Unmarshal([]byte(reusedPayload), &reused); err != nil {
		t.Fatal(err)
	}
	if reused.Generations() != firstGeneration {
		t.Fatalf("reused lease changed runtime generation: %q != %q", reused.Generations(), firstGeneration)
	}

	// Losing the authority lease keeps the declared generation but changes the
	// runtime credential. Its label must therefore differ so live() cannot
	// discard the freshly materialized login.
	key := credentialKey(DatabaseIdentity("memory", "jamie", "application_database"), "api")
	if err := journal.DeleteIssuerCredential(key); err != nil {
		t.Fatal(err)
	}
	replacementPayload, pending, _, err := PrepareDatabaseSecrets(context.Background(), journal, sqlx, bao, "100.64.0.21", string(body))
	if err != nil {
		t.Fatal(err)
	}
	if bao.reads != 2 || len(pending) != 1 {
		t.Fatalf("replacement reads=%d pending=%d", bao.reads, len(pending))
	}
	var replacement Bundle
	if err := json.Unmarshal([]byte(replacementPayload), &replacement); err != nil {
		t.Fatal(err)
	}
	if replacement.Generations() == firstGeneration {
		t.Fatalf("replacement lease kept runtime generation %q", firstGeneration)
	}
	first.Secrets[0].Sink = SinkFile
	replacement.Secrets[0].Sink = SinkFile
	if secretBundleGeneration(first.Secrets) == secretBundleGeneration(replacement.Secrets) {
		t.Fatal("replacement lease kept the immutable file-bundle generation")
	}
}

// Catches: an interrupted activation forgetting either the newly issued lease
// or the prior lease whose revocation failed. Both remain renewable and named
// until a later activation can converge the handoff without leaving a login.
func TestDynamicLeaseHandoffConvergesAfterEachDurableBoundary(t *testing.T) {
	journal := openTestJournal(t)
	bundle, body := consumerDBBundle()
	bao := &fakeBao{}
	sqlx := &fakeSQL{id: "ctr"}
	if _, pending, _, err := PrepareDatabaseSecrets(context.Background(), journal, sqlx, bao, "100.64.0.21", string(body)); err != nil {
		t.Fatal(err)
	} else if err := CommitIssuerCredentials(context.Background(), journal, sqlx, bao, pending); err != nil {
		t.Fatal(err)
	}

	identity := DatabaseIdentity("memory", "jamie", "application_database")
	key := credentialKey(identity, "api")
	sqlx.owner = DatabaseOwnerRole(identity)
	bundle.Secrets[0].Version = 2
	body, _ = json.Marshal(bundle)
	_, pending, _, err := PrepareDatabaseSecrets(context.Background(), journal, sqlx, bao, "100.64.0.21", string(body))
	if err != nil {
		t.Fatal(err)
	}
	var phase, leaseID string
	if err := journal.db.QueryRow(`SELECT phase, lease_id FROM issuer_lease_handoffs WHERE binding = ?`, key).
		Scan(&phase, &leaseID); err != nil {
		t.Fatalf("new lease was not durably named before activation: %v", err)
	}
	if phase != "pending" || leaseID != "lease-2" {
		t.Fatalf("pending handoff = %s %s", phase, leaseID)
	}

	// A restart before the activation commits cannot recover the value of a
	// dynamic credential. It revokes that named candidate, then issues and
	// journals one replacement for the redelivered activation.
	_, pending, _, err = PrepareDatabaseSecrets(context.Background(), journal, sqlx, bao, "100.64.0.21", string(body))
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(bao.revoked, []string{"lease-2"}) || bao.reads != 3 {
		t.Fatalf("restart revoked=%v reads=%d", bao.revoked, bao.reads)
	}

	// The successful runtime switch promotes lease-3 atomically, while a
	// rejected revoke keeps lease-1 as durable retry state.
	failing := &failingRevokeBao{fakeBao: *bao, failures: 1}
	if err := CommitIssuerCredentials(context.Background(), journal, sqlx, failing, pending); err == nil {
		t.Fatal("failed prior-lease revocation was reported as a committed handoff")
	}
	current, err := journal.IssuerCredential(key)
	if err != nil || current.Generation != 2 || current.LeaseID != "lease-3" {
		t.Fatalf("current credential = %+v err=%v", current, err)
	}
	if err := journal.db.QueryRow(`SELECT phase, lease_id FROM issuer_lease_handoffs WHERE binding = ?`, key).
		Scan(&phase, &leaseID); err != nil {
		t.Fatalf("prior lease lost after failed revocation: %v", err)
	}
	if phase != "revoking" || leaseID != "lease-1" {
		t.Fatalf("retry handoff = %s %s", phase, leaseID)
	}

	failing.renewed = nil
	if err := RenewIssuerLeases(context.Background(), journal, &fakeSQL{id: "ctr"}, failing); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(failing.renewed, []string{"lease-3"}) {
		t.Fatalf("renewed current leases = %v", failing.renewed)
	}
	if !slices.Equal(failing.revoked, []string{"lease-2", "lease-1"}) {
		t.Fatalf("revoked leases = %v", failing.revoked)
	}

	// The next activation finishes the durable retry before reusing the current
	// generation, so it neither mints another login nor loses lease-3 renewal.
	reads := failing.reads
	if _, pending, _, err = PrepareDatabaseSecrets(context.Background(), journal, sqlx, failing, "100.64.0.21", string(body)); err != nil {
		t.Fatal(err)
	}
	if len(pending) != 0 || failing.reads != reads {
		t.Fatalf("converged activation pending=%d reads=%d->%d", len(pending), reads, failing.reads)
	}
	if err := journal.db.QueryRow(`SELECT phase FROM issuer_lease_handoffs WHERE binding = ?`, key).
		Scan(&phase); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("completed handoff survived: %v", err)
	}
}

type roleOrderBao struct {
	fakeBao
	refreshed bool
}

func (f *roleOrderBao) WriteRole(ctx context.Context, name, connection string, creation, revocation []string, ttl, maxTTL string) error {
	f.refreshed = true
	return f.fakeBao.WriteRole(ctx, name, connection, creation, revocation, ttl, maxTTL)
}

func (f *roleOrderBao) RevokeLease(ctx context.Context, leaseID string) error {
	if !f.refreshed {
		return authority.ErrLeaseRevocationRejected
	}
	return f.fakeBao.RevokeLease(ctx, leaseID)
}

// Catches: a lease stuck on its role's older revocation statements blocking
// every activation before the activation can deliver the corrected ones.
func TestActivationRefreshesLeaseRoleBeforeRetryingRevocation(t *testing.T) {
	journal := openTestJournal(t)
	_, body := consumerDBBundle()
	sqlx := &fakeSQL{id: "ctr"}
	if _, _, _, err := PrepareDatabaseSecrets(context.Background(), journal, sqlx, &fakeBao{}, "100.64.0.21", string(body)); err != nil {
		t.Fatal(err)
	}
	sqlx.owner = DatabaseOwnerRole(DatabaseIdentity("memory", "jamie", "application_database"))
	bao := &roleOrderBao{}
	if _, _, _, err := PrepareDatabaseSecrets(context.Background(), journal, sqlx, bao, "100.64.0.21", string(body)); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(bao.revoked, []string{"lease-1"}) {
		t.Fatalf("revoked = %v", bao.revoked)
	}
}

// Catches: a healthy runtime activation being reported as successful while its
// newly issued lease is absent from the target journal and therefore cannot be
// renewed after the daemon restarts.
func TestActivationFailsWhenCredentialCommitIsNotDurable(t *testing.T) {
	journal := openTestJournal(t)
	status, result := commitActivationCredentials(context.Background(), journal, &fakeBao{},
		[]pendingIssuerCredential{{
			Binding:    "memory\x1fjamie\x1fapplication_database\x1fapi",
			Generation: 2, LeaseID: "lease-unrecorded", Role: "w-role",
		}}, `{"healthy":true}`)
	if status != statusFailed {
		t.Fatalf("activation status = %s, want failed", status)
	}
	if !strings.Contains(result, "no durable pending handoff") {
		t.Fatalf("activation result = %s", result)
	}
}

func staticBundle() (Bundle, []byte) {
	bundle, _ := consumerDBBundle()
	for index := range bundle.Secrets {
		bundle.Secrets[index].DatabaseMode = DatabaseModeIssued
		bundle.Secrets[index].LeaseTTL = ""
		bundle.Secrets[index].LeaseMaxTTL = ""
		bundle.Secrets[index].RotationInterval = "90d"
	}
	// Two services of the same alias share one durable credential.
	second := bundle.Secrets[0]
	second.Service = "setup"
	bundle.Secrets = append(bundle.Secrets, second)
	body, _ := json.Marshal(bundle)
	return bundle, body
}

// Catches: the issued export handing each binding its own credential, which
// would break the one-durable-owner-per-consumer-unit guarantee ZITADEL needs.
// Also catches reusing containers after OpenBao replaced their password.
func TestIssuedExportSharesOneCredentialPerUnit(t *testing.T) {
	journal := openTestJournal(t)
	bao := &fakeBao{}
	_, body := staticBundle()
	payload, pending, _, err := PrepareDatabaseSecrets(context.Background(), journal, &fakeSQL{id: "ctr"}, bao, "100.64.0.21", string(body))
	if err != nil {
		t.Fatal(err)
	}
	var filled Bundle
	if err := json.Unmarshal([]byte(payload), &filled); err != nil {
		t.Fatal(err)
	}
	if len(filled.Secrets) != 2 {
		t.Fatalf("bindings = %d", len(filled.Secrets))
	}
	if filled.Secrets[0].Username != filled.Secrets[1].Username ||
		filled.Secrets[0].Password != filled.Secrets[1].Password {
		t.Fatal("bindings of one alias received different durable credentials")
	}
	if len(pending) != 1 {
		t.Fatalf("issued credential journalled %d times", len(pending))
	}
	if bao.reads != 0 {
		t.Fatal("the issued export took a dynamic lease")
	}
	if err := CommitIssuerCredentials(context.Background(), journal, &fakeSQL{id: "ctr"}, bao, pending); err != nil {
		t.Fatal(err)
	}
	replacedPayload, pending, _, err := PrepareDatabaseSecrets(context.Background(), journal, &fakeSQL{id: "ctr"}, bao, "100.64.0.21", string(body))
	if err != nil {
		t.Fatal(err)
	}
	var replaced Bundle
	if err := json.Unmarshal([]byte(replacedPayload), &replaced); err != nil {
		t.Fatal(err)
	}
	if len(pending) != 0 || len(bao.rotated) != 1 || replaced.Secrets[0].Version != filled.Secrets[0].Version {
		t.Fatal("preparing the same declared generation requested another rotation")
	}
	if replaced.Generations() == filled.Generations() {
		t.Fatal("same-generation password change was invisible to activation")
	}
	if err := RenewIssuerLeases(context.Background(), journal, &fakeSQL{id: "ctr"}, bao); err != nil {
		t.Fatal(err)
	}
	handoffs, err := journal.IssuerCredentialHandoffs()
	if err != nil {
		t.Fatal(err)
	}
	if len(handoffs) != 0 || len(bao.renewed) != 0 || len(bao.revoked) != 0 {
		t.Fatalf("issued credential entered the lease lifecycle: handoffs=%+v renewed=%v revoked=%v",
			handoffs, bao.renewed, bao.revoked)
	}
}

// Catches: retiring an issued import leaving a working login behind, so the
// consumer's old password keeps reaching the database after removal.
func TestRetiredIssuedImportRevokesLoginAndPassword(t *testing.T) {
	journal := openTestJournal(t)
	bao := &fakeBao{}
	sqlx := &fakeSQL{id: "ctr"}
	_, body := staticBundle()
	if _, pending, _, err := PrepareDatabaseSecrets(context.Background(), journal, sqlx, bao, "100.64.0.21", string(body)); err != nil {
		t.Fatal(err)
	} else if err := CommitIssuerCredentials(context.Background(), journal, sqlx, bao, pending); err != nil {
		t.Fatal(err)
	}
	identity := DatabaseIdentity("memory", "jamie", "application_database")
	owner := DatabaseOwnerRole(identity)

	retired, _ := json.Marshal(Bundle{Deployment: "memory", Unit: "jamie"})
	sqlx.statements = nil
	if _, _, _, err := PrepareDatabaseSecrets(context.Background(), journal, sqlx, bao, "100.64.0.21", string(retired)); err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(sqlx.statements, "\n")
	switch {
	case len(bao.staticGone) != 1 || bao.staticGone[0] != DatabaseStaticRole(identity):
		t.Fatalf("static role deletions = %v", bao.staticGone)
	case !strings.Contains(joined, "ALTER ROLE "+owner+" WITH NOLOGIN PASSWORD NULL"):
		t.Fatalf("retirement did not revoke LOGIN and the known password: %s", joined)
	case strings.Contains(joined, "DROP DATABASE") || strings.Contains(joined, "DROP ROLE "+owner):
		t.Fatal("retirement destroyed retained state")
	}
}

// Catches: retiring one unit revoking every other unit's credentials on the
// target.
func TestRevokeUnitCredentialsFiltersByUnit(t *testing.T) {
	journal := openTestJournal(t)
	keepKey := credentialKey(DatabaseIdentity("memory", "other", "db"), "api")
	dropKey := credentialKey(DatabaseIdentity("memory", "jamie", "db"), "api")
	if err := journal.RecordIssuerCredential(keepKey, 1, "lease-keep", "w-keep"); err != nil {
		t.Fatal(err)
	}
	if err := journal.RecordIssuerCredential(dropKey, 1, "lease-drop", "w-drop"); err != nil {
		t.Fatal(err)
	}
	bao := &fakeBao{}
	if err := RevokeUnitCredentials(context.Background(), journal, &fakeSQL{id: "ctr"}, bao, "memory", "jamie"); err != nil {
		t.Fatal(err)
	}
	if len(bao.revoked) != 1 || bao.revoked[0] != "lease-drop" {
		t.Fatalf("revoked=%v", bao.revoked)
	}
	kept, err := journal.IssuerCredential(keepKey)
	if err != nil || kept.LeaseID != "lease-keep" {
		t.Fatalf("survivor credential=%+v err=%v", kept, err)
	}
}

// Catches: dropping a database binding leaving its journal row to renew a
// valid login indefinitely.
func TestDroppedBindingRevokesLease(t *testing.T) {
	journal := openTestJournal(t)
	key := credentialKey(DatabaseIdentity("memory", "jamie", "application_database"), "api")
	if err := journal.RecordIssuerCredential(key, 1, "lease-old", "w-old"); err != nil {
		t.Fatal(err)
	}
	empty, _ := json.Marshal(Bundle{Deployment: "memory", Unit: "jamie"})
	bao := &fakeBao{}
	if _, _, _, err := PrepareDatabaseSecrets(context.Background(), journal, &fakeSQL{id: "ctr"}, bao, "100.64.0.21", string(empty)); err != nil {
		t.Fatal(err)
	}
	if len(bao.revoked) != 1 || bao.revoked[0] != "lease-old" {
		t.Fatalf("revoked=%v", bao.revoked)
	}
}

// Catches a long backup preventing the lease parent from renewing or a background renewal changing a database binding.
func TestParentRenewalDuringBackup(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		journal := openTestJournal(t)
		if _, _, err := journal.Receive("backup", "execute", OpBackupRun); err != nil {
			t.Fatal(err)
		}
		bao := &fakeBao{}
		go renewLoop(ctx, Config{Issuer: bao}, nil, nil, journal)
		synctest.Wait()
		if bao.parents != 0 {
			t.Fatal("renewed a parent without dynamic leases")
		}
		key := credentialKey(DatabaseIdentity("app", "production", "database"), "server")
		if err := journal.RecordIssuerCredential(key, 1, "lease", "role"); err != nil {
			t.Fatal(err)
		}
		time.Sleep(12 * time.Minute)
		synctest.Wait()
		if bao.parents != 12 || len(bao.renewed)+len(bao.revoked)+bao.reads != 0 {
			t.Fatalf("parent checks=%d, renewals=%d, revocations=%d, reads=%d", bao.parents, len(bao.renewed), len(bao.revoked), bao.reads)
		}
	})
}

// Catches: unreachable OpenBao at renewal being treated as a reason to stop
// the unit rather than a warning the daemon can log and continue.
func TestRenewIssuerLeasesUnreachable(t *testing.T) {
	journal := openTestJournal(t)
	if err := journal.RecordIssuerCredential("binding", 1, "lease-1", "w-abc"); err != nil {
		t.Fatal(err)
	}
	bao := &fakeBao{renewErr: errors.New("authority unreachable")}
	err := RenewIssuerLeases(context.Background(), journal, &fakeSQL{id: "ctr"}, bao)
	if err == nil {
		t.Fatal("unreachable authority returned success")
	}
	if !strings.Contains(err.Error(), "unreachable") {
		t.Fatalf("error = %v", err)
	}
	current, currentErr := journal.IssuerCredential("binding")
	if currentErr != nil || current.LeaseID != "lease-1" {
		t.Fatalf("transient failure discarded current lease: credential=%+v err=%v", current, currentErr)
	}
}

// Catches: OpenBao definitively rejecting a renewal while the target keeps
// reporting the lease as healthy, leaving the control plane unable to replace
// the credential before the database login expires.
func TestRenewIssuerLeasesReportsRejectedCurrentLease(t *testing.T) {
	journal := openTestJournal(t)
	identity := DatabaseIdentity("openwisp", "production", "application_database")
	key := credentialKey(identity, "api")
	if err := journal.RecordIssuerCredential(key, 1, "lease-1", "w-abc"); err != nil {
		t.Fatal(err)
	}
	bao := &fakeBao{renewErr: authority.ErrLeaseRenewalRejected}
	if err := RenewIssuerLeases(context.Background(), journal, &fakeSQL{id: "ctr"}, bao); err == nil {
		t.Fatal("rejected renewal returned success")
	}
	facts, err := journal.IssuerLeaseFacts()
	if err != nil {
		t.Fatal(err)
	}
	if len(facts) != 1 || facts[0].Deployment != "openwisp" || facts[0].Unit != "production" ||
		facts[0].Alias != "application_database" || facts[0].Service != "api" ||
		facts[0].Generation != 1 || !facts[0].RenewalRejected {
		t.Fatalf("lease facts = %+v", facts)
	}
}

// Catches: the renewal loop retaining a lease OpenBao explicitly no longer
// holds, so later activations keep rematerializing an invalid database login.
func TestRenewIssuerLeasesForgetsUnknownCurrentLease(t *testing.T) {
	journal := openTestJournal(t)
	identity := DatabaseIdentity("memory", "jamie", "application_database")
	key := credentialKey(identity, "api")
	if err := journal.RecordIssuerDatabase(IssuerDatabase{
		Identity: identity, Generation: 1, Database: DatabaseName(identity, 1), Connection: "c",
		Owner: DatabaseOwnerRole(identity), Management: "m-abc", ProviderProject: "postgres", ProviderService: "postgres",
	}); err != nil {
		t.Fatal(err)
	}
	if err := journal.RecordIssuerCredential(key, 1, "lease-1", "w-abc"); err != nil {
		t.Fatal(err)
	}
	bao := &fakeBao{renewErr: authority.ErrLeaseUnknown}
	if err := RenewIssuerLeases(context.Background(), journal, &fakeSQL{id: "ctr"}, bao); err != nil {
		t.Fatal(err)
	}
	current, err := journal.IssuerCredential(key)
	if err != nil {
		t.Fatal(err)
	}
	if current.LeaseID != "" {
		t.Fatalf("unknown current lease survived: %+v", current)
	}
}

// Catches: a lease that reached its maximum lifetime remaining stuck forever
// because OpenBao keeps using the ordinary management session after the target
// changes that role's privilege for the bounded revocation attempt.
func TestRenewIssuerLeasesFinishesExpiredRevocation(t *testing.T) {
	journal := openTestJournal(t)
	identity := DatabaseIdentity("memory", "jamie", "application_database")
	key := credentialKey(identity, "api")
	if err := journal.RecordIssuerDatabase(IssuerDatabase{
		Identity: identity, Generation: 1, Database: DatabaseName(identity, 1),
		Connection: "c", Owner: DatabaseOwnerRole(identity), Management: "m-abc",
		ProviderProject: "nostreka-postgres--alder", ProviderService: "postgres",
	}); err != nil {
		t.Fatal(err)
	}
	if err := journal.RecordIssuerCredential(key, 1, "lease-1", "w-abc"); err != nil {
		t.Fatal(err)
	}
	events := []string{}
	bao := &failingRevokeBao{
		fakeBao:  fakeBao{renewErr: authority.ErrLeaseExpired, events: &events},
		failures: 3, err: authority.ErrLeaseRevocationRejected,
	}
	sqlx := &fakeSQL{id: "ctr", events: &events}
	if err := RenewIssuerLeases(context.Background(), journal, sqlx, bao); err == nil {
		t.Fatal("a failed expired-lease revocation returned success")
	}
	current, err := journal.IssuerCredential(key)
	if err != nil {
		t.Fatal(err)
	}
	if current.LeaseID != "lease-1" {
		t.Fatalf("failed revocation discarded its retry state: %+v", current)
	}
	events = nil
	if err := RenewIssuerLeases(context.Background(), journal, sqlx, bao); err != nil {
		t.Fatal(err)
	}
	wantEvents := []string{"revoke", "nosuperuser", "reset", "superuser", "reset", "revoke", "nosuperuser", "reset"}
	if !reflect.DeepEqual(events, wantEvents) {
		t.Fatalf("recovery events = %v, want %v", events, wantEvents)
	}
	if !reflect.DeepEqual(bao.revoked, []string{"lease-1"}) {
		t.Fatalf("revoked = %v", bao.revoked)
	}
	if got := strings.Join(sqlx.statements, "\n"); !strings.Contains(got, "ALTER ROLE m-abc SUPERUSER") ||
		!strings.Contains(got, "ALTER ROLE m-abc NOSUPERUSER") {
		t.Fatalf("management privilege was not scoped around revocation:\n%s", got)
	}
	current, err = journal.IssuerCredential(key)
	if err != nil {
		t.Fatal(err)
	}
	if current.Binding != "" {
		t.Fatalf("successfully revoked lease survived in the journal: %+v", current)
	}
}

// Catches: recovering one replaced legacy lease stripping the management
// role's ADMIN OPTION from the surviving leases, which makes their next
// OpenBao renewal fail with PostgreSQL permission denied.
func TestRevocationRecoveryRestoresSurvivingLeaseMemberships(t *testing.T) {
	journal := openTestJournal(t)
	identity := DatabaseIdentity("openwisp", "production", "application_database")
	record := IssuerDatabase{
		Identity: identity, Generation: 1, Database: DatabaseName(identity, 1),
		Connection: "c", Owner: DatabaseOwnerRole(identity), Management: "m-abc",
		ProviderProject: "nostreka-postgres--holly", ProviderService: "postgres",
	}
	if err := journal.RecordIssuerDatabase(record); err != nil {
		t.Fatal(err)
	}
	events := []string{}
	bao := &failingRevokeBao{
		fakeBao: fakeBao{events: &events}, failures: 1,
		err: authority.ErrLeaseRevocationRejected,
	}
	sqlx := &fakeSQL{id: "ctr", events: &events}
	if err := revokeLeaseWithRecovery(context.Background(), journal, sqlx, bao,
		credentialKey(identity, "api"), "lease-old"); err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(sqlx.statements, "\n")
	if !strings.Contains(joined, "GRANT %I TO %I WITH ADMIN TRUE, SET FALSE, INHERIT FALSE") {
		t.Fatalf("surviving lease memberships were not restored:\n%s", joined)
	}
}

// Catches: docker exec psql stderr echoing a PASSWORD statement into the
// activation result.
func TestSQLExecErrorRedactsPassword(t *testing.T) {
	const secret = "SUPERSECRETpw123"
	err := sqlExecError("CREATE ROLE m LOGIN PASSWORD '"+secret+"' CREATEROLE",
		`ERROR: permission denied CONTEXT: SQL statement "CREATE ROLE m LOGIN PASSWORD '`+secret+`' CREATEROLE"`)
	if err == nil {
		t.Fatal("expected an error")
	}
	if strings.Contains(err.Error(), secret) {
		t.Fatal("sql error carried the password")
	}
}

// Catches: an extension name reaching an interpolated statement without being
// checked against the compiled allowlist.
func TestExtensionSQLRefusesUnvettedNames(t *testing.T) {
	if _, err := extensionSQL([]string{"vector", "postgres_fdw"}); err == nil {
		t.Fatal("an unvetted extension was accepted")
	}
	statements, err := extensionSQL([]string{"vector", "citext"})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(statements, "citext") || !strings.Contains(statements, "vector") {
		t.Fatalf("statements = %q", statements)
	}
}

// Catches: the database issuer's management listener binding a wildcard or a
// public address instead of only the target's mesh address, which would expose
// an administrative PostgreSQL port beyond the OpenBao voters.
func TestManagementListenerBindsOnlyTheMeshAddress(t *testing.T) {
	dir := t.TempDir()
	bundle := Bundle{
		Deployment: "nostreka-postgres", Unit: "alder", Document: "services:\n  postgres:\n    image: x\n",
		Services:   []Service{{Name: "postgres"}},
		Management: []ManagementListener{{Service: "postgres", Port: 5432}},
	}
	if err := writeUnitFiles(dir, bundle, "p", nil, nil, []string{"203.0.113.10"}, "100.64.0.21"); err != nil {
		t.Fatal(err)
	}
	override, err := os.ReadFile(filepath.Join(dir, "override.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(override), `"100.64.0.21:5432:5432"`) {
		t.Fatalf("override did not bind the mesh address: %s", override)
	}
	if strings.Contains(string(override), "203.0.113.10:5432") || strings.Contains(string(override), `"5432:5432"`) {
		t.Fatalf("override exposed the management listener: %s", override)
	}
	// A target without a mesh address refuses rather than falling back to a
	// wildcard bind.
	if err := writeUnitFiles(dir, bundle, "p", nil, nil, nil, ""); err == nil {
		t.Fatal("a target with no mesh address published the management listener anyway")
	}
}

// catches: a database backup emitted as Compose volume "" which compose up rejects
func TestDatabaseBackupDoesNotEmitEmptyComposeVolume(t *testing.T) {
	dir := t.TempDir()
	bundle := Bundle{
		Deployment: "nostreka-pgvector-proof", Unit: "alder",
		Document: "services:\n  proof:\n    image: x\n",
		Services: []Service{{Name: "proof"}},
		Backups: []BackupCoverage{{
			ID: "application-database", Database: "application_database",
			Policy: "standard",
		}},
	}
	if err := writeUnitFiles(dir, bundle, "p", nil, nil, nil, "100.64.0.21"); err != nil {
		t.Fatal(err)
	}
	override, err := os.ReadFile(filepath.Join(dir, "override.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(override), "volumes:") {
		t.Fatalf("database coverage emitted Compose volumes:\n%s", override)
	}
}

// pgRoleModel is a small model of the PostgreSQL rules that decide whether a
// role can be dropped: a role cannot be removed while any privilege still
// depends on it, and objects it owns must be reassigned rather than orphaned.
// It replays the statements the authority would execute, which is where the
// revocation order actually has to hold.
type pgRoleModel struct {
	exists     bool
	privileges int
	owns       int
	members    int
}

func (m *pgRoleModel) apply(statement string) error {
	statement = strings.TrimSpace(statement)
	switch {
	case strings.HasPrefix(statement, "CREATE ROLE"):
		m.exists = true
		// A fresh lease is assumed to have created something, so the model
		// exercises the reassign path rather than the trivial case.
		m.owns = 1
		// PostgreSQL makes the creating role a member of the new role.
		m.members = 1
	case strings.HasPrefix(statement, "GRANT"):
		if !m.exists {
			return errors.New(`role "{{name}}" does not exist`)
		}
		m.privileges++
	case strings.HasPrefix(statement, "REASSIGN OWNED BY"):
		m.owns = 0
	case strings.HasPrefix(statement, "DROP OWNED BY"):
		if m.owns > 0 {
			return errors.New("cannot drop objects owned by the role; reassign them first")
		}
		m.privileges = 0
	case strings.Contains(statement, "FROM CURRENT_USER"):
		m.members = 0
	case strings.HasPrefix(statement, "REVOKE"):
		if m.privileges > 0 {
			m.privileges--
		}
	case strings.HasPrefix(statement, "DROP ROLE"):
		if m.owns > 0 || m.privileges > 0 || m.members > 0 {
			return errors.New("role cannot be dropped because some objects depend on it")
		}
		m.exists = false
	}
	return nil
}

// Catches: a lease revocation that reaches DROP ROLE while the CONNECT grant it
// was created with still depends on the role. PostgreSQL refuses that drop, and
// the authority then reports a revocation that never happened while the login
// keeps working.
func TestLeaseRevocationClearsDependenciesBeforeDrop(t *testing.T) {
	identity := DatabaseIdentity("memory", "jamie", "application_database")
	creation, revocation := leaseStatements(DatabaseName(identity, 1), DatabaseOwnerRole(identity))

	model := &pgRoleModel{}
	for _, statement := range append(append([]string{}, creation...), strings.Split(revocation[0], "\n")...) {
		if err := model.apply(statement); err != nil {
			t.Fatalf("statement %q failed: %v", statement, err)
		}
	}
	if model.exists {
		t.Fatal("the lease role survived its own revocation statements")
	}
	// The order is the guarantee, not an accident of the statement set.
	joined := strings.Join(revocation, "\n")
	// PostgreSQL 17 denies REASSIGN OWNED to a creator with only ADMIN OPTION.
	inherit := strings.Index(joined, `GRANT "{{name}}" TO CURRENT_USER WITH INHERIT TRUE, SET FALSE`)
	reassign := strings.Index(joined, "REASSIGN OWNED BY")
	dropOwned := strings.Index(joined, "DROP OWNED BY")
	revokeCreator := strings.Index(joined, "FROM CURRENT_USER")
	dropRole := strings.Index(joined, "DROP ROLE")
	if inherit < 0 || reassign < inherit || dropOwned < reassign || revokeCreator < dropOwned || dropRole < revokeCreator {
		t.Fatalf("revocation is not ordered inherit, reassign, drop owned, revoke creator, drop role:\n%s", joined)
	}
}

// Catches: a database that keeps PUBLIC's default CONNECT, so every role in the
// cluster can reach one consumer's data, and a restore that only works because
// of it.
func TestDatabaseConnectivityIsExplicit(t *testing.T) {
	identity := DatabaseIdentity("memory", "jamie", "application_database")
	owner := DatabaseOwnerRole(identity)
	connect := databaseConnectSQL(DatabaseName(identity, 1), owner)
	if !strings.Contains(connect, "REVOKE ALL ON DATABASE") || !strings.Contains(connect, "FROM PUBLIC") {
		t.Fatalf("PUBLIC keeps its default access: %s", connect)
	}
	if !strings.Contains(connect, "GRANT CONNECT, TEMPORARY ON DATABASE") || !strings.Contains(connect, "TO "+owner) {
		t.Fatalf("the owner login is not granted explicit connectivity: %s", connect)
	}
	creation, _ := leaseStatements(DatabaseName(identity, 1), owner)
	if !strings.Contains(strings.Join(creation, "\n"), "GRANT CONNECT, TEMPORARY ON DATABASE") {
		t.Fatal("a lease user has no explicit connectivity of its own")
	}
}

// Catches: a mesh-only listener published on a wildcard, a loopback or a
// publicly routable address, which would expose an administrative PostgreSQL
// port or a private route beyond the mesh.
func TestMeshBindAddressBoundary(t *testing.T) {
	for _, address := range []string{"", "not-an-ip", "0.0.0.0", "::", "127.0.0.1", "::1",
		"203.0.113.10", "192.168.1.10", "10.0.0.5", "224.0.0.1", "169.254.1.1"} {
		if err := MeshBindAddress(address); err == nil {
			t.Fatalf("%q was accepted as a mesh address", address)
		}
	}
	for _, address := range []string{"100.64.0.21", "100.127.255.254", "fd7a:115c:a1e0::1"} {
		if err := MeshBindAddress(address); err != nil {
			t.Fatalf("%q was refused as a mesh address: %v", address, err)
		}
	}
}

// Catches: a purge that leaves the OpenBao connection or the roles behind, so
// the authority still holds a management credential for a dropped cluster and
// could still be asked to mint a login for a database that no longer exists.
func TestPurgeWithdrawsAuthorityObjectsInOrder(t *testing.T) {
	journal := openTestJournal(t)
	bao := &fakeBao{}
	sqlx := &fakeSQL{id: "ctr"}
	_, body := consumerDBBundle()
	if _, pending, _, err := PrepareDatabaseSecrets(context.Background(), journal, sqlx, bao, "100.64.0.21", string(body)); err != nil {
		t.Fatal(err)
	} else if err := CommitIssuerCredentials(context.Background(), journal, sqlx, bao, pending); err != nil {
		t.Fatal(err)
	}
	identity := DatabaseIdentity("memory", "jamie", "application_database")
	life := Lifecycle{Deployment: "memory", Unit: "jamie", DatabaseBindings: []PurgeBinding{{Alias: "application_database", Service: "api"}}}
	if err := RevokeUnitCredentials(t.Context(), journal, sqlx, bao, life.Deployment, life.Unit); err != nil {
		t.Fatal(err)
	}
	sqlx.statements = nil

	dropped, err := PurgeUnitDatabases(context.Background(), journal, sqlx, bao, life)
	if err != nil {
		t.Fatal(err)
	}
	if len(dropped) != 1 || dropped[0] != DatabaseName(identity, 1) {
		t.Fatalf("dropped = %v", dropped)
	}
	joined := strings.Join(sqlx.statements, "\n")
	switch {
	case !strings.Contains(joined, "DROP DATABASE IF EXISTS "+DatabaseName(identity, 1)):
		t.Fatalf("the database was not dropped: %s", joined)
	case !strings.Contains(joined, "DROP ROLE IF EXISTS "+DatabaseOwnerRole(identity)):
		t.Fatalf("the owner role was not dropped: %s", joined)
	case strings.Index(joined, "DROP DATABASE") > strings.Index(joined, "DROP ROLE IF EXISTS "+DatabaseOwnerRole(identity)):
		t.Fatal("the owner role was dropped before its databases")
	}
	if len(bao.connectionsGone) != 1 || bao.connectionsGone[0] != DatabaseConnectionName(identity, 1) {
		t.Fatalf("connections withdrawn = %v", bao.connectionsGone)
	}
	if !slices.Contains(bao.rolesGone, DatabaseLeaseRole(identity, "api")) ||
		!slices.Contains(bao.rolesGone, JobLeaseRole(identity, 1)) {
		t.Fatalf("roles withdrawn = %v", bao.rolesGone)
	}
	// Nothing of this unit's database state is left behind to be renewed.
	credentials, err := journal.IssuerCredentials()
	if err != nil || len(credentials) != 0 {
		t.Fatalf("credentials = %+v err = %v", credentials, err)
	}
	// A redelivered purge converges instead of failing.
	if _, err := PurgeUnitDatabases(context.Background(), journal, sqlx, bao, life); err != nil {
		t.Fatalf("a repeated purge failed: %v", err)
	}
}

// Catches: a retirement that finds no journal record and silently reports
// success, leaving a working issued login on a database the consumer let go.
func TestIssuedRevocationIsFailClosed(t *testing.T) {
	journal := openTestJournal(t)
	key := credentialKey(DatabaseIdentity("memory", "jamie", "application_database"), "")
	if err := journal.RecordIssuerCredential(key, 1, "", DatabaseStaticRole("x")); err != nil {
		t.Fatal(err)
	}
	err := RevokeUnitCredentials(context.Background(), journal, &fakeSQL{id: "ctr"}, &fakeBao{}, "memory", "jamie")
	if err == nil {
		t.Fatal("a credential with no recorded database was reported as revoked")
	}
	if !strings.Contains(err.Error(), "never recorded") {
		t.Fatalf("error = %v", err)
	}
}

// fakeJobs is the container surface a dump or load needs.
type fakeJobs struct {
	fail bool
	ran  int
}

func (f *fakeJobs) ContainerID(project, service string) (string, error)  { return "ctr", nil }
func (f *fakeJobs) ContainerImage(string) (string, error)                { return "provider@sha256:x", nil }
func (f *fakeJobs) EnsureLabelledVolume(string, map[string]string) error { return nil }
func (f *fakeJobs) RunJob(ctx context.Context, image, network, envFile, stagingVolume string, args []string) error {
	f.ran++
	if f.fail {
		return errors.New("pg_dump exited non-zero")
	}
	return nil
}

func dumpJob() DatabaseJob {
	return DatabaseJob{
		Deployment: "memory", Unit: "jamie", Backup: "application-database",
		Alias: "application_database", Mode: DatabaseModeDynamic, Generation: 1,
		GrantNetwork: "wepg-1", ProviderAlias: "p-abc", ProviderPort: 5432,
		ProviderProject: "nostreka-postgres--alder", ProviderService: "postgres",
	}
}

// Catches: a dump or load leaving its temporary lease behind, so a run that
// only reads the database ends by adding a permanent extra login to it,
// including a dump the daemon's shutdown interrupts.
func TestJobLeaseIsRevokedOnEveryPath(t *testing.T) {
	for _, run := range []struct{ failing, stopping bool }{{false, false}, {true, false}, {true, true}} {
		bao := &fakeBao{}
		jobs := &fakeJobs{fail: run.failing}
		ctx, stop := context.WithCancel(context.Background())
		if run.stopping {
			stop()
		}
		err := DumpDatabase(ctx, jobs, bao, t.TempDir(), dumpJob())
		stop()
		if run.failing && err == nil {
			t.Fatal("a failed dump reported success")
		}
		if !run.failing && err != nil {
			t.Fatal(err)
		}
		if len(bao.revoked) != 1 {
			t.Fatalf("failing=%t stopping=%t revoked=%v", run.failing, run.stopping, bao.revoked)
		}
	}
}

// Catches: a load minted against the live generation's connection, which holds
// CONNECT on the live database alone and would reach the restored one only
// through the PUBLIC grant this capability withdraws.
func TestLoadCredentialIsBoundToTheRestoredGeneration(t *testing.T) {
	bao := &fakeBao{}
	job := dumpJob()
	if err := LoadDatabase(context.Background(), &fakeJobs{}, bao, t.TempDir(), job, 2); err != nil {
		t.Fatal(err)
	}
	identity := DatabaseIdentity(job.Deployment, job.Unit, job.Alias)
	if len(bao.roles) != 1 || bao.roles[0] != JobLeaseRole(identity, 2) {
		t.Fatalf("roles written = %v, want the role of generation 2", bao.roles)
	}
	if !strings.Contains(bao.creationSeen[0], DatabaseName(identity, 2)) {
		t.Fatalf("the load credential does not name the restored database: %s", bao.creationSeen[0])
	}
}

// Catches: a dump or restore failure that drops the database alias from its
// canonical result, which central refuses against the queued coverage, leaving
// the operation to be redelivered forever instead of reaching a terminal state.
func TestCanonicalFailureKeepsTheDatabaseAlias(t *testing.T) {
	queued := BackupPayload{
		Deployment: "memory", Unit: "jamie", Backup: "application-database",
		Database: "application_database", Policy: "standard",
		Destinations: []string{DestinationMnemosyneSFTP, DestinationMnemosyneB2},
	}
	payload, err := json.Marshal(queued)
	if err != nil {
		t.Fatal(err)
	}
	request, err := captureRequest(string(payload), strings.Repeat("a", 32), KindManual)
	if err != nil {
		t.Fatal(err)
	}
	_, encoded, err := encodeCaptureFailure(request, "2026-08-23T06:00:00Z", CategoryRuntime,
		"the logical dump did not complete")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ValidateBackupStep(string(payload), request.Point, statusFailed, encoded); err != nil {
		t.Fatalf("central refused an honest failure: %v", err)
	}
}

// representativeReceipt is the shape `success()` actually produces: an open
// operator-facing document with nested services, routed endpoints, port-pool
// occupancy, withdrawn hostnames and the reuse flag.
const representativeReceipt = `{` +
	`"deployment":"memory","unit":"jamie","desired_sha":"1111111111111111111111111111111111111111",` +
	`"project":"memory--jamie",` +
	`"services":[{"service":"api","image":"registry/x@sha256:abc","container_id":"c1","state":"healthy",` +
	`"endpoints":[{"endpoint":"web","host_port":12710,"bind":"127.0.0.1","container_port":8080}]},` +
	`{"service":"migrate","image":"registry/x@sha256:abc","container_id":"c2","state":"completed"}],` +
	`"secrets":"application_database=3","reused":false,` +
	`"volumes":[{"volume":"data","storage":"bulk"}],` +
	`"port_pool":{"allocated":1,"remaining":89},` +
	`"withdrawn":["old.example.net"],"grants_pending":[]}`

// Catches: annotating the activation receipt in a way that loses or rewrites
// any part of it. A typed round trip drops every field the struct does not
// name — services, readiness, endpoints, port-pool occupancy — and decoding
// numbers as float64 rewrites the literals an operator reads.
func TestDatabaseOriginsPreserveTheActivationReceipt(t *testing.T) {
	origins := []DatabaseOrigin{
		{Alias: "application_database", Generation: 3, Origin: OriginCreated},
		{Alias: "cache_database", Generation: 1, Origin: OriginReused},
	}
	merged, err := withDatabaseOrigins(representativeReceipt, origins)
	if err != nil {
		t.Fatal(err)
	}

	// Every key of the original survives with exactly its original meaning.
	var before, after map[string]any
	if err := json.Unmarshal([]byte(representativeReceipt), &before); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal([]byte(merged), &after); err != nil {
		t.Fatal(err)
	}
	for key, want := range before {
		got, present := after[key]
		if !present {
			t.Fatalf("the receipt lost %q", key)
		}
		if !reflect.DeepEqual(want, got) {
			t.Fatalf("the receipt rewrote %q: before %#v, after %#v", key, want, got)
		}
	}
	// And exactly one key was added.
	if len(after) != len(before)+1 {
		t.Fatalf("keys before=%d after=%d", len(before), len(after))
	}

	// The numeric literals an operator reads are unchanged, not re-rendered.
	for _, literal := range []string{`"host_port":12710`, `"container_port":8080`,
		`"allocated":1`, `"remaining":89`} {
		if !strings.Contains(merged, literal) {
			t.Fatalf("the receipt rewrote a number: %s missing from %s", literal, merged)
		}
	}

	// Central reads its own view out of the same document.
	var activation ActivationResult
	if err := json.Unmarshal([]byte(merged), &activation); err != nil {
		t.Fatal(err)
	}
	if len(activation.Withdrawn) != 1 || activation.Withdrawn[0] != "old.example.net" {
		t.Fatalf("withdrawn = %v", activation.Withdrawn)
	}
	if len(activation.Databases) != 2 ||
		activation.Databases[0].Origin != OriginCreated || activation.Databases[0].Generation != 3 ||
		activation.Databases[1].Origin != OriginReused || activation.Databases[1].Alias != "cache_database" {
		t.Fatalf("databases = %+v", activation.Databases)
	}

	// Re-reporting the same activation replaces the key rather than growing it.
	again, err := withDatabaseOrigins(merged, origins)
	if err != nil {
		t.Fatal(err)
	}
	if again != merged {
		t.Fatalf("re-reporting changed the receipt: %s then %s", merged, again)
	}
}

// Catches: a receipt this cannot fully account for being rewritten anyway — a
// non-object document, a repeated key whose two readers would disagree, or
// trailing content — and origin data overwriting an unrelated receipt key.
func TestDatabaseOriginsRefuseAnUnaccountableReceipt(t *testing.T) {
	origins := []DatabaseOrigin{{Alias: "db", Generation: 1, Origin: OriginCreated}}
	for name, receipt := range map[string]string{
		"empty":       "",
		"array":       `[{"deployment":"memory"}]`,
		"scalar":      `"receipt"`,
		"null":        `null`,
		"truncated":   `{"deployment":"memory"`,
		"duplicate":   `{"deployment":"memory","deployment":"other"}`,
		"trailing":    `{"deployment":"memory"} {"deployment":"other"}`,
		"unparseable": `{deployment}`,
	} {
		t.Run(name, func(t *testing.T) {
			merged, err := withDatabaseOrigins(receipt, origins)
			if err == nil {
				t.Fatalf("an unaccountable receipt was rewritten: %s", merged)
			}
			if merged != receipt {
				t.Fatalf("a refused receipt was changed: %q -> %q", receipt, merged)
			}
		})
	}
	// Nothing to report leaves the receipt untouched and reports no failure.
	if merged, err := withDatabaseOrigins(representativeReceipt, nil); err != nil || merged != representativeReceipt {
		t.Fatalf("an empty report changed the receipt: %v %s", err, merged)
	}
}

// failingRevokeBao refuses to revoke until the caller has tried once, which is
// how a transient authority or a failed revocation statement behaves.
type failingRevokeBao struct {
	fakeBao
	failures int
	err      error
}

func (f *failingRevokeBao) RevokeLease(ctx context.Context, leaseID string) error {
	if f.events != nil {
		*f.events = append(*f.events, "revoke")
	}
	if f.failures > 0 {
		f.failures--
		if f.err != nil {
			return f.err
		}
		return errors.New("authority: revoking a database lease was rejected")
	}
	f.revoked = append(f.revoked, leaseID)
	return nil
}

// Catches: a revocation failure being forgotten anyway. Deleting the journal
// row before the authority agrees turns one failed revoke into a permanent live
// login that nothing names any more, and reporting the retirement as succeeded
// means no redelivery ever retries it.
func TestRevocationKeepsItsRowUntilTheAuthorityAgrees(t *testing.T) {
	journal := openTestJournal(t)
	key := credentialKey(DatabaseIdentity("memory", "jamie", "application_database"), "api")
	if err := journal.RecordIssuerCredential(key, 1, "lease-1", "w-abc"); err != nil {
		t.Fatal(err)
	}
	bao := &failingRevokeBao{failures: 1}

	// The first attempt fails, and the row survives so a later pass can retry.
	if err := RevokeUnitCredentials(context.Background(), journal, &fakeSQL{id: "ctr"}, bao, "memory", "jamie"); err == nil {
		t.Fatal("a failed revocation was reported as success")
	}
	kept, err := journal.IssuerCredential(key)
	if err != nil {
		t.Fatal(err)
	}
	if kept.Binding != key || kept.LeaseID != "lease-1" {
		t.Fatalf("the row was forgotten while the credential still worked: %+v", kept)
	}

	// The retry succeeds, and only then is the row removed.
	if err := RevokeUnitCredentials(context.Background(), journal, &fakeSQL{id: "ctr"}, bao, "memory", "jamie"); err != nil {
		t.Fatalf("the retry failed: %v", err)
	}
	if len(bao.revoked) != 1 || bao.revoked[0] != "lease-1" {
		t.Fatalf("revoked = %v", bao.revoked)
	}
	gone, err := journal.IssuerCredential(key)
	if err != nil {
		t.Fatal(err)
	}
	if gone.Binding != "" {
		t.Fatalf("the row survived a successful revocation: %+v", gone)
	}
	// Re-entry after the row is gone is a no-op rather than a second revoke.
	if err := RevokeUnitCredentials(context.Background(), journal, &fakeSQL{id: "ctr"}, bao, "memory", "jamie"); err != nil {
		t.Fatalf("re-entry failed: %v", err)
	}
	if len(bao.revoked) != 1 {
		t.Fatalf("re-entry revoked again: %v", bao.revoked)
	}
}

// Catches: a unit retirement reporting success while a database credential it
// holds was never withdrawn, so nothing ever retries it.
func TestRetirementFailsWhenACredentialSurvives(t *testing.T) {
	journal := openTestJournal(t)
	key := credentialKey(DatabaseIdentity("memory", "jamie", "application_database"), "api")
	if err := journal.RecordIssuerCredential(key, 1, "lease-1", "w-abc"); err != nil {
		t.Fatal(err)
	}
	status, result := retirementOutcome(t, journal, &failingRevokeBao{failures: 1})
	if status != statusFailed {
		t.Fatalf("retirement status = %s, want failed", status)
	}
	if !strings.Contains(result, "were not revoked") {
		t.Fatalf("retirement result = %s", result)
	}
	// The redelivery finishes it.
	if status, _ := retirementOutcome(t, journal, &fakeBao{}); status != statusSucceeded {
		t.Fatalf("the redelivered retirement did not complete: %s", status)
	}
}

// retirementOutcome runs the credential half of a unit retirement exactly as
// the daemon does and reports what the operation would record.
func retirementOutcome(t *testing.T, journal *Journal, bao IssuerAuthority) (string, string) {
	t.Helper()
	if err := RevokeUnitCredentials(context.Background(), journal, &fakeSQL{id: "ctr"}, bao, "memory", "jamie"); err != nil {
		return statusFailed, encodeResult(map[string]string{
			"error": "the unit's database credentials were not revoked",
		})
	}
	return statusSucceeded, encodeResult(map[string]any{"retired": true})
}

// The previous attempt already installed B. The standby starts at A and
// can catch up to B without ever seeing this attempt's rotation to C.
type delayedStaticRead struct {
	*fakeBao
	stuck bool
}

func (b *delayedStaticRead) RotateStaticRole(_ context.Context, name string) (time.Time, error) {
	b.rotated = append(b.rotated, name)
	return time.Unix(2, 0), nil
}

func (b *delayedStaticRead) ReadStaticCreds(_ context.Context, _ string) (authority.StaticCreds, error) {
	b.staticReads++
	version := min(b.staticReads, 2)
	if !b.stuck && len(b.rotated) > 0 && b.staticReads >= 3 {
		version = 3
	}
	return authority.StaticCreds{Username: "owner", Password: fmt.Sprintf("synthetic-%d", version), LastRotated: time.Unix(int64(version), 0)}, nil
}

func TestIssuedRotationWaitsForCurrentCredential(t *testing.T) {
	for _, tc := range []struct {
		name  string
		stuck bool
	}{{"A to B to C", false}, {"A to B only", true}} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				b := &delayedStaticRead{fakeBao: &fakeBao{}, stuck: tc.stuck}
				fresh, got, err := issueStaticCredential(t.Context(), nil, b, DatabaseIdentity("test", "production", "db"), SecretBinding{Version: 2, DatabaseGeneration: 3})
				if len(b.rotated) != 1 {
					t.Fatalf("rotated %d times", len(b.rotated))
				}
				if !tc.stuck {
					if err != nil || !fresh || got.Password != "synthetic-3" || b.staticReads != 3 {
						t.Fatalf("did not wait for C, reads=%d err=%v", b.staticReads, err)
					}
				} else if !errors.Is(err, context.DeadlineExceeded) || got.Password != "" || fresh {
					t.Fatal("stale credential returned instead of a bounded failure")
				}
			})
		})
	}
}
