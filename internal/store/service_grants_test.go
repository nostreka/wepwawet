package store_test

import (
	"encoding/json"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/nostreka/wepwawet/internal/contract"
	"github.com/nostreka/wepwawet/internal/store"
	"github.com/nostreka/wepwawet/internal/target"
)

// Catches: two incarnations of the same caller tuple sharing an identity, or a
// different target or stale generation recording applied state for a workload grant.
func TestWorkloadGrantIdentityAndAuthorization(t *testing.T) {
	database, err := store.Open(filepath.Join(t.TempDir(), "wepwawet.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()

	producer := registerDeployment(t, database, "memory", 41)
	consumer := registerDeployment(t, database, "runtime", 42)
	for _, id := range []string{"alder", "dogwood"} {
		if err := database.CreateTarget(id, []string{"compose"}); err != nil {
			t.Fatal(err)
		}
	}
	units := []store.Unit{{Name: "one", Target: "alder", State: store.UnitActive, Stateless: true}}
	exported := store.SecretDeclaration{
		SecretID: "api", Source: store.SecretSourceGenerated, Scope: store.ScopeUnit,
		State: store.SecretActive, ExportLocality: "target", Type: store.SecretTypeServiceEndpoint,
		Endpoint: "api.http", Port: 19741, Protocol: "http",
		ExportCapabilities: []string{"sessions.read"},
	}
	if _, _, err := database.AcceptRevision(store.RevisionInput{
		DeploymentID: producer.DeploymentID,
		CommitSHA:    "p1",
		DocumentSHA:  "doc",
		Detail:       `{}`,
		Units:        units,
		Secrets:      []store.SecretDeclaration{exported},
	}, refuseDestruction); err != nil {
		t.Fatal(err)
	}
	imported := store.SecretDeclaration{
		SecretID: "memory", Source: store.SecretSourceImport, State: store.SecretActive,
		ImportID: "deployment/memory/api",
	}
	binding := store.ServiceBinding{Service: "agent", Alias: "memory", Capabilities: []string{"sessions.read"}}
	if _, _, err := database.AcceptRevision(store.RevisionInput{
		DeploymentID: consumer.DeploymentID,
		CommitSHA:    "c-shared",
		DocumentSHA:  "doc",
		Detail:       `{}`,
		Units:        units,
		Secrets:      []store.SecretDeclaration{imported},
		Bindings: []store.ServiceBinding{{
			Service: "agent", Alias: "memory", Capabilities: []string{"sessions.read"}, SharedNamespace: true,
		}},
	}, refuseDestruction); !errors.Is(err, store.ErrImportRejected) {
		t.Fatalf("shared namespace error = %v", err)
	}
	if _, _, err := database.AcceptRevision(store.RevisionInput{
		DeploymentID: consumer.DeploymentID,
		CommitSHA:    "c1",
		DocumentSHA:  "doc",
		Detail:       `{}`,
		Units:        units,
		Secrets:      []store.SecretDeclaration{imported},
		Bindings:     []store.ServiceBinding{binding},
	}, refuseDestruction); err != nil {
		t.Fatal(err)
	}

	grants, err := database.WorkloadGrants("runtime")
	if err != nil || len(grants) != 1 || !strings.HasPrefix(grants[0].ID, "sg-") {
		t.Fatalf("active grants = %+v, err=%v", grants, err)
	}
	firstID := grants[0].ID
	if _, err := database.AuthorizeWorkloadGrant(firstID, "dogwood", "client"); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("foreign target authorization error = %v", err)
	}
	if _, err := database.AuthorizeWorkloadGrant(firstID, "alder", "server"); err != nil {
		t.Fatal(err)
	}
	if err := database.RecordWorkloadGrantStatus("alder", firstID, 1, 1, "client-1", "2030-01-01T00:00:00Z",
		"server-1", "2030-01-01T00:00:00Z", "egress=running,ingress=running"); err != nil {
		t.Fatal(err)
	}

	grants, err = database.WorkloadGrants("runtime")
	if err != nil || grants[0].IngressApplied != 1 || grants[0].EgressApplied != 1 ||
		grants[0].IngressHealth != "egress=running,ingress=running" || grants[0].EgressHealth != grants[0].IngressHealth {
		t.Fatalf("both-side receipt did not record applied state: %+v (%v)", grants, err)
	}
	for _, report := range []struct {
		target          string
		ingress, egress int
	}{{"dogwood", 1, 1}, {"alder", 2, 1}, {"alder", 1, 2}, {"alder", 0, 1}} {
		if err := database.RecordWorkloadGrantStatus(report.target, firstID, report.ingress, report.egress,
			"wrong-client", "2030-01-01T00:00:00Z", "wrong-server", "2030-01-01T00:00:00Z", "wrong"); !errors.Is(err, store.ErrConflict) {
			t.Fatalf("unauthorized receipt %+v: %v", report, err)
		}
		if err := database.RecordWorkloadGrantHealth(report.target, firstID, "both", report.ingress, report.egress,
			"egress=exited,ingress=running"); !errors.Is(err, store.ErrConflict) {
			t.Fatalf("unauthorized observation %+v: %v", report, err)
		}
	}
	if err := database.RecordWorkloadGrantHealth("alder", firstID, "both", 1, 1,
		"egress=exited,ingress=running"); err != nil {
		t.Fatal(err)
	}
	grants, err = database.WorkloadGrants("runtime")
	if err != nil || grants[0].IngressHealth != "egress=exited,ingress=running" ||
		grants[0].EgressHealth != grants[0].IngressHealth || grants[0].ClientSerial != "client-1" {
		t.Fatalf("current observation lost health or leaf metadata: %+v (%v)", grants, err)
	}

	if _, _, err := database.AcceptRevision(store.RevisionInput{
		DeploymentID: consumer.DeploymentID,
		CommitSHA:    "c2",
		DocumentSHA:  "doc",
		Detail:       `{}`,
		Units:        units,
		Secrets:      []store.SecretDeclaration{imported},
	}, refuseDestruction); err != nil {
		t.Fatal(err)
	}
	if _, _, err := database.AcceptRevision(store.RevisionInput{
		DeploymentID: consumer.DeploymentID,
		CommitSHA:    "c3",
		DocumentSHA:  "doc",
		Detail:       `{}`,
		Units:        units,
		Secrets:      []store.SecretDeclaration{imported},
		Bindings:     []store.ServiceBinding{binding},
	}, refuseDestruction); err != nil {
		t.Fatal(err)
	}
	if err := database.RecordWorkloadGrantHealth("alder", firstID, "both", 1, 1,
		"egress=running,ingress=running"); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("withdrawn/replaced observation = %v", err)
	}
	grants, err = database.WorkloadGrants("runtime")
	if err != nil || len(grants) != 2 || grants[0].ID == grants[1].ID {
		t.Fatalf("recreated grants = %+v, err=%v", grants, err)
	}
	var active store.WorkloadGrant
	for _, grant := range grants {
		if grant.DesiredPresent {
			active = grant
		}
	}
	if active.ID == "" || active.ID == firstID {
		t.Fatalf("recreated active grant = %+v, retired id=%s", active, firstID)
	}
	// The persisted reader contract must retain both incarnations without
	// leaking the authority fields on WorkloadGrant.
	fleet, err := database.FleetView()
	if err != nil {
		t.Fatal(err)
	}
	if len(fleet.WorkloadGrants) != 2 {
		t.Fatalf("fleet grants: %+v", fleet.WorkloadGrants)
	}
	for _, grant := range fleet.WorkloadGrants {
		if grant.ComposeProject != target.ServiceGrantProject(grant.ID) || grant.Provider.Service == nil || *grant.Provider.Service != "api" || grant.Consumer.Service == nil || *grant.Consumer.Service != "agent" || grant.Provider.Target != "alder" || grant.ProviderPort != 19741 || grant.Listener != nil || grant.DesiredPresent != (grant.ID == active.ID) {
			t.Fatalf("fleet grant: %+v", grant)
		}
		raw, err := json.Marshal(grant)
		if err != nil {
			t.Fatal(err)
		}
		for _, forbidden := range []string{"producer_secret", "consumer_alias", "client_serial", "server_serial", "expires_at", "secret_ref", "certificate"} {
			if strings.Contains(string(raw), forbidden) {
				t.Fatalf("grant leaked %q: %s", forbidden, raw)
			}
		}
	}

	retiredUnit := units[0]
	retiredUnit.State = store.UnitRetired
	if _, _, err := database.AcceptRevision(store.RevisionInput{
		DeploymentID: producer.DeploymentID,
		CommitSHA:    "p2",
		DocumentSHA:  "doc",
		Detail:       `{}`,
		Units:        []store.Unit{retiredUnit},
		Secrets:      []store.SecretDeclaration{exported},
	}, refuseDestruction); err != nil {
		t.Fatal(err)
	}
	if _, err := database.AuthorizeWorkloadGrant(active.ID, "alder", "server"); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("retired provider authorization error = %v", err)
	}

	// A fleet caller may report its own side, never both participants.
	fleetProducer := registerDeployment(t, database, "queue", 43)
	fleetConsumer := registerDeployment(t, database, "worker", 44)
	exported.ExportLocality = "fleet"
	exported.Scope = store.ScopeDeployment
	providerUnit := units[0]
	providerUnit.Target = "dogwood"
	if _, _, err := database.AcceptRevision(store.RevisionInput{
		DeploymentID: fleetProducer.DeploymentID, CommitSHA: "p1", DocumentSHA: "doc", Detail: `{}`,
		Units: []store.Unit{providerUnit}, Secrets: []store.SecretDeclaration{exported},
	}, refuseDestruction); err != nil {
		t.Fatal(err)
	}
	imported.ImportID = "deployment/queue/api"
	if _, _, err := database.AcceptRevision(store.RevisionInput{
		DeploymentID: fleetConsumer.DeploymentID, CommitSHA: "c1", DocumentSHA: "doc", Detail: `{}`,
		Units: units, Secrets: []store.SecretDeclaration{imported}, Bindings: []store.ServiceBinding{binding},
	}, refuseDestruction); err != nil {
		t.Fatal(err)
	}
	grants, err = database.WorkloadGrants("worker")
	if err != nil {
		t.Fatal(err)
	}
	var fleetGrant store.WorkloadGrant
	for _, grant := range grants {
		if grant.DesiredPresent {
			fleetGrant = grant
		}
	}
	if fleetGrant.ID == "" {
		t.Fatal("no active fleet grant")
	}
	if err := database.RecordWorkloadGrantHealth("alder", fleetGrant.ID, "both", 1, 1,
		"egress=running,ingress=running"); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("fleet consumer spoke for provider: %v", err)
	}
	if err := database.RecordWorkloadGrantHealth("alder", fleetGrant.ID, "provider", 1, 1,
		"egress=,ingress=running"); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("fleet consumer spoke as provider: %v", err)
	}
	if err := database.RecordWorkloadGrantHealth("dogwood", fleetGrant.ID, "provider", 1, 1,
		"egress=,ingress=running"); err != nil {
		t.Fatal(err)
	}
	grants, err = database.WorkloadGrants("worker")
	if err != nil {
		t.Fatal(err)
	}
	for _, grant := range grants {
		if grant.ID == fleetGrant.ID && (grant.IngressApplied != 1 || grant.EgressApplied != 0) {
			t.Fatalf("one-side observation updated the other participant: %+v", grant)
		}
	}
}

// Catches: target-local TCP imports falling back to the legacy direct grant
// network instead of receiving a durable credential-free workload grant.
func TestTCPWorkloadGrant(t *testing.T) {
	database, err := store.Open(filepath.Join(t.TempDir(), "wepwawet.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()

	producer := registerDeployment(t, database, "queue", 51)
	consumer := registerDeployment(t, database, "worker", 52)
	if err := database.CreateTarget("alder", []string{"compose"}); err != nil {
		t.Fatal(err)
	}
	units := []store.Unit{{Name: "one", Target: "alder", State: store.UnitActive, Stateless: true}}
	exported := store.SecretDeclaration{
		SecretID: "nats", Source: store.SecretSourceGenerated, Scope: store.ScopeUnit,
		State: store.SecretActive, ExportLocality: "target", Type: store.SecretTypeServiceEndpoint,
		Endpoint: "broker.tcp", Port: 4222, Protocol: "tcp",
	}
	if _, _, err := database.AcceptRevision(store.RevisionInput{
		DeploymentID: producer.DeploymentID,
		CommitSHA:    "p1",
		DocumentSHA:  "doc",
		Detail:       `{}`,
		Units:        units,
		Secrets:      []store.SecretDeclaration{exported},
	}, refuseDestruction); err != nil {
		t.Fatal(err)
	}
	imported := store.SecretDeclaration{
		SecretID: "queue", Source: store.SecretSourceImport, State: store.SecretActive,
		ImportID: "deployment/queue/nats",
	}
	if _, _, err := database.AcceptRevision(store.RevisionInput{
		DeploymentID: consumer.DeploymentID,
		CommitSHA:    "c-invalid",
		DocumentSHA:  "doc",
		Detail:       `{}`,
		Units:        units,
		Secrets:      []store.SecretDeclaration{imported},
		Bindings: []store.ServiceBinding{{
			Service: "jobs", Alias: "queue", Capabilities: []string{"publish"},
		}},
	}, refuseDestruction); !errors.Is(err, store.ErrImportRejected) {
		t.Fatalf("TCP capability error = %v", err)
	}
	if _, _, err := database.AcceptRevision(store.RevisionInput{
		DeploymentID: consumer.DeploymentID,
		CommitSHA:    "c1",
		DocumentSHA:  "doc",
		Detail:       `{}`,
		Units:        units,
		Secrets:      []store.SecretDeclaration{imported},
		Bindings: []store.ServiceBinding{{
			Service: "jobs", Alias: "queue",
		}},
	}, refuseDestruction); err != nil {
		t.Fatal(err)
	}
	grants, err := database.WorkloadGrants("worker")
	if err != nil || len(grants) != 1 || grants[0].Protocol != "tcp" || len(grants[0].Capabilities) != 0 {
		t.Fatalf("TCP grants = %+v, err=%v", grants, err)
	}
}

// Catches: retiring a consumer and its imports together skipping the fleet
// revocation run and permanently reserving the removed provider's listener.
func TestRemovedFleetProviderReleasesRetiredGrantListener(t *testing.T) {
	database, err := store.Open(filepath.Join(t.TempDir(), "wepwawet.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	producer := registerDeployment(t, database, "queue-cleanup", 53)
	consumer := registerDeployment(t, database, "worker-cleanup", 54)
	for _, id := range []string{"dogwood", "alder"} {
		if err := database.CreateTarget(id, []string{"compose"}); err != nil {
			t.Fatal(err)
		}
	}
	if err := database.SetAddress("dogwood", "100.99.0.10"); err != nil {
		t.Fatal(err)
	}
	if err := database.SetM2MPortRange("dogwood", 15440, 15449); err != nil {
		t.Fatal(err)
	}
	providerUnit := store.Unit{Name: "one", Target: "dogwood", State: store.UnitActive, Stateless: true}
	consumerUnit := store.Unit{Name: "one", Target: "alder", State: store.UnitActive, Stateless: true}
	exported := store.SecretDeclaration{
		SecretID: "nats", Source: store.SecretSourceGenerated, Scope: store.ScopeDeployment,
		State: store.SecretActive, ExportLocality: "fleet", Type: store.SecretTypeServiceEndpoint,
		Endpoint: "broker.tcp", Port: 4222, Protocol: "tcp",
	}
	if _, _, err := database.AcceptRevision(store.RevisionInput{
		DeploymentID: producer.DeploymentID,
		CommitSHA:    "p1",
		DocumentSHA:  "doc",
		Detail:       `{}`,
		Units:        []store.Unit{providerUnit},
		Secrets:      []store.SecretDeclaration{exported},
	}, refuseDestruction); err != nil {
		t.Fatal(err)
	}
	imported := store.SecretDeclaration{SecretID: "queue", Source: store.SecretSourceImport,
		State: store.SecretActive, ImportID: "deployment/queue-cleanup/nats"}
	if _, _, err := database.AcceptRevision(store.RevisionInput{
		DeploymentID: consumer.DeploymentID,
		CommitSHA:    "c1",
		DocumentSHA:  "doc",
		Detail:       `{}`,
		Units:        []store.Unit{consumerUnit},
		Secrets:      []store.SecretDeclaration{imported},
		Bindings:     []store.ServiceBinding{{Service: "jobs", Alias: "queue"}},
	}, refuseDestruction); err != nil {
		t.Fatal(err)
	}
	grants, err := database.WorkloadGrants("worker-cleanup")
	if err != nil || len(grants) != 1 {
		t.Fatalf("fleet grants = %+v, err=%v", grants, err)
	}
	if grant, _, err := database.ClaimWorkloadGrantListener(grants[0].ID); err != nil || grant.ListenerPort == 0 {
		t.Fatalf("listener claim = %+v, err=%v", grant, err)
	}

	finish := func(deployment, unit, targetID, operationType string) {
		t.Helper()
		payload, err := json.Marshal(target.Lifecycle{Deployment: deployment, Unit: unit})
		if err != nil {
			t.Fatal(err)
		}
		op, err := database.QueueOperationPayload(targetID, operationType, string(payload))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := database.ClaimNextStep(targetID); err != nil {
			t.Fatal(err)
		}
		if err := database.CompleteStepForTarget(targetID, op.ID, "execute", store.StatusSucceeded, `{}`); err != nil {
			t.Fatal(err)
		}
	}
	consumerUnit.State = store.UnitRetired
	imported.State = store.SecretRetired
	if _, _, err := database.AcceptRevision(store.RevisionInput{
		DeploymentID: consumer.DeploymentID,
		CommitSHA:    "c2",
		DocumentSHA:  "doc",
		Detail:       `{}`,
		Units:        []store.Unit{consumerUnit},
		Secrets:      []store.SecretDeclaration{imported},
	}, refuseDestruction); err != nil {
		t.Fatal(err)
	}
	finish("worker-cleanup", "one", "alder", target.OpRetire)
	finish("worker-cleanup", "one", "alder", target.OpPurge)
	if _, _, err := database.AcceptRevision(store.RevisionInput{
		DeploymentID: consumer.DeploymentID,
		CommitSHA:    "c3",
		DocumentSHA:  "doc",
		Detail:       `{}`,
	}, refuseDestruction); err != nil {
		t.Fatal(err)
	}

	providerUnit.State = store.UnitRetired
	exported.State = store.SecretRetired
	if _, _, err := database.AcceptRevision(store.RevisionInput{
		DeploymentID: producer.DeploymentID,
		CommitSHA:    "p2",
		DocumentSHA:  "doc",
		Detail:       `{}`,
		Units:        []store.Unit{providerUnit},
		Secrets:      []store.SecretDeclaration{exported},
	}, refuseDestruction); err != nil {
		t.Fatal(err)
	}
	finish("queue-cleanup", "one", "dogwood", target.OpRetire)
	finish("queue-cleanup", "one", "dogwood", target.OpPurge)
	if _, _, err := database.AcceptRevision(store.RevisionInput{
		DeploymentID: producer.DeploymentID,
		CommitSHA:    "p3",
		DocumentSHA:  "doc",
		Detail:       `{}`,
	}, refuseDestruction); err != nil {
		t.Fatal(err)
	}
	grants, err = database.WorkloadGrants("worker-cleanup")
	if err != nil || len(grants) != 1 || grants[0].ListenerPort != 0 || grants[0].ListenerTarget != "" {
		t.Fatalf("removed provider retained listener: grants=%+v err=%v", grants, err)
	}
}

// Catches: co-located per-owner deployments resolving every consumer unit to
// one owner's provider unit, so one owner's runtime would reach another owner's
// service instead of its own.
func TestWorkloadGrantUnitAffinity(t *testing.T) {
	database, err := store.Open(filepath.Join(t.TempDir(), "wepwawet.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()

	producer := registerDeployment(t, database, "browser", 61)
	consumer := registerDeployment(t, database, "runtime", 62)
	if err := database.CreateTarget("alder", []string{"compose"}); err != nil {
		t.Fatal(err)
	}
	owners := []store.Unit{
		{Name: "jamie", Target: "alder", State: store.UnitActive, Stateless: true},
		{Name: "lee", Target: "alder", State: store.UnitActive, Stateless: true},
	}
	exported := store.SecretDeclaration{
		SecretID: "cdp", Source: store.SecretSourceGenerated, Scope: store.ScopeUnit,
		State: store.SecretActive, ExportLocality: "target", Type: store.SecretTypeServiceEndpoint,
		Endpoint: "browser.http", Port: 9222, Protocol: "http",
	}
	if _, _, err := database.AcceptRevision(store.RevisionInput{
		DeploymentID: producer.DeploymentID,
		CommitSHA:    "p1",
		DocumentSHA:  "doc",
		Detail:       `{}`,
		Units:        owners,
		Secrets:      []store.SecretDeclaration{exported},
	}, refuseDestruction); err != nil {
		t.Fatal(err)
	}
	imported := store.SecretDeclaration{
		SecretID: "browser", Source: store.SecretSourceImport, State: store.SecretActive,
		ImportID: "deployment/browser/cdp",
	}
	binding := store.ServiceBinding{Service: "agent", Alias: "browser"}
	detail, err := json.Marshal(contract.Result{Bindings: []contract.ServiceBinding{{Service: "agent", Alias: "browser"}}})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := database.AcceptRevision(store.RevisionInput{
		DeploymentID: consumer.DeploymentID,
		CommitSHA:    "c1",
		DocumentSHA:  "doc",
		Detail:       string(detail),
		Units:        owners,
		Secrets:      []store.SecretDeclaration{imported},
		Bindings:     []store.ServiceBinding{binding},
	}, refuseDestruction); err != nil {
		t.Fatal(err)
	}
	grants, err := database.WorkloadGrants("runtime")
	if err != nil || len(grants) != 2 {
		t.Fatalf("grants = %+v, err=%v", grants, err)
	}
	for _, grant := range grants {
		if grant.ProviderUnit != grant.ConsumerUnit {
			t.Fatalf("consumer unit %s resolved provider unit %s", grant.ConsumerUnit, grant.ProviderUnit)
		}
	}

	// Catches: retiring per-owner providers leaves the unchanged consumer
	// activation with only revoked grants and an untyped endpoint binding.
	shared := append([]store.Unit(nil), owners...)
	for index := range shared {
		shared[index].State = store.UnitRetired
	}
	shared = append(shared, store.Unit{Name: "alder", Target: "alder", State: store.UnitActive, Stateless: true})
	if _, _, err := database.AcceptRevision(store.RevisionInput{
		DeploymentID: producer.DeploymentID, CommitSHA: "p2", DocumentSHA: "doc", Detail: `{}`,
		Units: shared, Secrets: []store.SecretDeclaration{exported},
	}, refuseDestruction); err != nil {
		t.Fatal(err)
	}
	for _, grant := range grants {
		if _, err := database.AuthorizeWorkloadGrant(grant.ID, "alder", "server"); !errors.Is(err, store.ErrConflict) {
			t.Fatalf("retired provider grant authorization = %v", err)
		}
	}
	for attempt := 0; attempt < 2; attempt++ {
		if err := database.ReconcileDeploymentWorkloadGrants("runtime"); err != nil {
			t.Fatal(err)
		}
	}
	refreshed, err := database.WorkloadGrants("runtime")
	if err != nil || len(refreshed) != 4 {
		t.Fatalf("refreshed grants = %+v (%v)", refreshed, err)
	}
	active := map[string]string{}
	for _, grant := range refreshed {
		if !grant.DesiredPresent {
			continue
		}
		if grant.ProviderUnit != "alder" || grant.ConsumerService != "agent" || grant.ConsumerAlias != "browser" {
			t.Fatalf("wrong shared provider/caller route: %+v", grant)
		}
		if _, err := database.AuthorizeWorkloadGrant(grant.ID, "alder", "client"); err != nil {
			t.Fatal(err)
		}
		active[grant.ConsumerUnit] = grant.ID
	}
	if len(active) != 2 || active["jamie"] == active["lee"] {
		t.Fatalf("owner identities were lost: %v", active)
	}
}

// Catches: a stopped or no longer observed proxy of a live grant staying out of
// the problem list while application readiness passes, the producer repeating
// the consumer's problem, or a withdrawn grant still raising one.
func TestServiceGrantProxyProblems(t *testing.T) {
	database, err := store.Open(filepath.Join(t.TempDir(), "wepwawet.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()

	producer := registerDeployment(t, database, "memory", 41)
	consumer := registerDeployment(t, database, "runtime", 42)
	if err := database.CreateTarget("alder", []string{"compose"}); err != nil {
		t.Fatal(err)
	}
	units := []store.Unit{{Name: "one", Target: "alder", State: store.UnitActive, Stateless: true}}
	if _, _, err := database.AcceptRevision(store.RevisionInput{
		DeploymentID: producer.DeploymentID, CommitSHA: "p1", DocumentSHA: "doc", Detail: `{}`, Units: units,
		Secrets: []store.SecretDeclaration{{
			SecretID: "api", Source: store.SecretSourceGenerated, Scope: store.ScopeUnit,
			State: store.SecretActive, ExportLocality: "target", Type: store.SecretTypeServiceEndpoint,
			Endpoint: "api.http", Port: 19741, Protocol: "http",
		}},
	}, refuseDestruction); err != nil {
		t.Fatal(err)
	}
	imported := []store.SecretDeclaration{{
		SecretID: "memory", Source: store.SecretSourceImport, State: store.SecretActive,
		ImportID: "deployment/memory/api",
	}}
	if _, _, err := database.AcceptRevision(store.RevisionInput{
		DeploymentID: consumer.DeploymentID, CommitSHA: "c1", DocumentSHA: "doc", Detail: `{}`, Units: units,
		Secrets: imported, Bindings: []store.ServiceBinding{{Service: "agent", Alias: "memory"}},
	}, refuseDestruction); err != nil {
		t.Fatal(err)
	}
	grants, err := database.WorkloadGrants("runtime")
	if err != nil || len(grants) != 1 {
		t.Fatalf("grants = %+v, err=%v", grants, err)
	}
	id := grants[0].ID
	proxyProblems := func(deployment string) []store.OperatorProblem {
		t.Helper()
		problems, err := database.OperatorProblems(deployment)
		if err != nil {
			t.Fatal(err)
		}
		var out []store.OperatorProblem
		for _, problem := range problems {
			if strings.HasPrefix(problem.Code, "service_grant_proxy_") {
				out = append(out, problem)
			}
		}
		return out
	}
	if problems := proxyProblems("runtime"); len(problems) != 0 {
		t.Fatalf("a grant that was never applied raised %+v", problems)
	}
	if err := database.RecordWorkloadGrantStatus("alder", id, 1, 1, "client-1", "2030-01-01T00:00:00Z",
		"server-1", "2030-01-01T00:00:00Z", "egress=running,ingress=running"); err != nil {
		t.Fatal(err)
	}
	if problems := proxyProblems("runtime"); len(problems) != 0 {
		t.Fatalf("running proxies raised %+v", problems)
	}
	if err := database.RecordWorkloadGrantHealth("alder", id, "both", 1, 1, "egress=exited,ingress=running"); err != nil {
		t.Fatal(err)
	}
	problems := proxyProblems("runtime")
	if len(problems) != 1 || problems[0].Code != "service_grant_proxy_not_running" ||
		problems[0].Resource != "service-grant/"+id || problems[0].Target != "alder" ||
		!strings.Contains(problems[0].Summary, "(egress exited on alder)") ||
		!strings.Contains(problems[0].Next, "unit activate --deployment runtime --unit one") {
		t.Fatalf("stopped egress problems = %+v", problems)
	}
	if problems := proxyProblems("memory"); len(problems) != 0 {
		t.Fatalf("the producer repeated the consumer's problem: %+v", problems)
	}
	grants, err = database.WorkloadGrants("runtime")
	if err != nil {
		t.Fatal(err)
	}
	later := time.Now().Add(3 * time.Minute)
	if grants[0].EgressStatus(later) != store.GrantProxyStale || grants[0].IngressStatus(later) != store.GrantProxyStale {
		t.Fatalf("an observation older than the health window still reads as current: %+v", grants[0])
	}
	if _, _, err := database.AcceptRevision(store.RevisionInput{
		DeploymentID: consumer.DeploymentID, CommitSHA: "c2", DocumentSHA: "doc", Detail: `{}`, Units: units,
		Secrets: imported,
	}, refuseDestruction); err != nil {
		t.Fatal(err)
	}
	if problems := proxyProblems("runtime"); len(problems) != 0 {
		t.Fatalf("a withdrawn grant raised %+v", problems)
	}
}
