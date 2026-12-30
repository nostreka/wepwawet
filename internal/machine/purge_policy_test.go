package machine_test

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/nostreka/wepwawet/internal/activation"
	"github.com/nostreka/wepwawet/internal/contract"
	"github.com/nostreka/wepwawet/internal/machine"
	"github.com/nostreka/wepwawet/internal/store"
	"github.com/nostreka/wepwawet/internal/target"
	"github.com/nostreka/wepwawet/internal/token"
)

type purgeAuthority struct {
	fakeAuthority
	policy  string
	offline bool
}

func (a *purgeAuthority) PutACLPolicy(_ context.Context, name, policy string) error {
	if name != "wepwawet-target-alder" || a.offline {
		return errors.New("policy unavailable")
	}
	a.policy = policy
	return nil
}

func TestPurgeIssuerAccessFollowsAttempt(t *testing.T) {
	db, err := store.Open(filepath.Join(t.TempDir(), "db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	issued, err := token.New()
	if err != nil {
		t.Fatal(err)
	}
	repo := bindDeployment(t, db, "dot", "nostreka/dot/deployment", 5, issued)
	if err := db.CreateTarget("alder", []string{"compose"}); err != nil {
		t.Fatal(err)
	}
	unit := store.Unit{Name: "one", Target: "alder", State: store.UnitActive}
	accept := func(sha string) {
		t.Helper()
		if _, _, err := db.AcceptRevision(store.RevisionInput{DeploymentID: repo.DeploymentID, CommitSHA: sha, DocumentSHA: "doc", Detail: `{}`, Units: []store.Unit{unit}}, nil); err != nil {
			t.Fatal(err)
		}
	}
	accept("live")
	if _, err := db.EnsureConsumerDatabase("dot", "one", "db"); err != nil {
		t.Fatal(err)
	}
	if _, err := db.EnsureLeaseGeneration("dot", "one", "db", "api", "72h", "1h"); err != nil {
		t.Fatal(err)
	}
	queue := func(kind string, body any) string {
		t.Helper()
		payload, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		op, err := db.QueueOperationPayload("alder", kind, string(payload))
		if err != nil {
			t.Fatal(err)
		}
		return op.ID
	}
	activate := queue(target.OpActivate, target.Bundle{Deployment: "dot", Unit: "one", DesiredSHA: "live", Secrets: []target.SecretBinding{
		{Type: store.SecretTypeDatabaseCredentials, Service: "api", Secret: "db", DatabaseGeneration: 1, Version: 1},
		{Type: store.SecretTypeDatabaseCredentials, Service: "api", Secret: "static", DatabaseMode: target.DatabaseModeIssued, DatabaseGeneration: 1, Version: 1},
	}})
	if _, err := db.ClaimNextStep("alder"); err != nil {
		t.Fatal(err)
	}
	if err := db.CompleteStepForTarget("alder", activate, "execute", store.StatusSucceeded, `{}`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.ReserveRestoreGeneration("dot", "one", "db"); err != nil {
		t.Fatal(err)
	}
	restore := queue(target.OpDatabaseRestore, map[string]any{"deployment": "dot", "unit": "one", "database": "db", "restore_into": 2})
	if _, err := db.ClaimNextStep("alder"); err != nil {
		t.Fatal(err)
	}
	if err := db.CompleteStepForTarget("alder", restore, "execute", store.StatusFailed, `{}`); err != nil {
		t.Fatal(err)
	}
	unit.State = store.UnitRetired
	accept("retired")
	a := &purgeAuthority{policy: "old"}
	handler := machine.New(db, a, slog.New(slog.DiscardHandler)).Handler()
	call := func(req *http.Request, want int) string {
		t.Helper()
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, req)
		if w.Code != want {
			t.Fatalf("HTTP %d: %s", w.Code, w.Body.String())
		}
		return w.Body.String()
	}
	result := func(id, status string, want int) {
		t.Helper()
		body, _ := json.Marshal(map[string]string{"operation_id": id, "step_id": "execute", "status": status, "result": "{}"})
		call(resultRequest("alder", string(body)), want)
	}
	life := target.Lifecycle{Deployment: "dot", Unit: "one"}
	retire := queue(target.OpRetire, life)
	call(targetRequest("alder"), 200)
	result(retire, store.StatusSucceeded, 200)
	baseline := a.policy
	if baseline == "old" || strings.Contains(baseline, "wepd-") {
		t.Fatal(baseline)
	}
	prepared := activation.Prepared{TargetID: "alder"}
	if err := prepared.AuthorizeIssuer(t.Context(), db); err != nil {
		t.Fatal(err)
	}
	life.RetainVolumes = true
	id := target.DatabaseIdentity("dot", "one", "db")
	static := target.DatabaseIdentity("dot", "one", "static")
	for _, status := range []string{store.StatusFailed, store.StatusSucceeded} {
		if status == store.StatusSucceeded {
			// Another database consumer appeared between attempts.
			addActiveConsumer(t, db)
			grants, err := db.IssuerGrantsOnTarget("alder")
			if err != nil {
				t.Fatal(err)
			}
			baseline = activation.LifecycleIssuerPolicy(grants, nil, life, false)
			a.policy = baseline
			if !strings.Contains(baseline, target.DatabaseConnectionName(target.DatabaseIdentity("live", "two", "db"), 1)) {
				t.Fatal(baseline)
			}
		}
		op := queue(target.OpPurge, life)
		if a.policy != baseline {
			t.Fatal("queue granted access")
		}
		a.offline = true
		call(targetRequest("alder"), 502)
		a.offline = false
		var delivered struct {
			Payload string `json:"payload"`
		}
		if err := json.Unmarshal([]byte(call(targetRequest("alder"), 200)), &delivered); err != nil {
			t.Fatal(err)
		}
		var cleanup target.Lifecycle
		if err := json.Unmarshal([]byte(delivered.Payload), &cleanup); err != nil || len(cleanup.DatabaseBindings) == 0 || cleanup.DatabaseBindings[0] != (target.PurgeBinding{Alias: "db", Service: "api"}) {
			t.Fatalf("missing role: %+v %v", cleanup, err)
		}
		if status == store.StatusSucceeded && !strings.HasPrefix(a.policy, baseline) {
			t.Fatal("lost live grants")
		}
		for _, path := range []string{
			"database/reset/" + target.DatabaseConnectionName(id, 1),
			"database/reset/" + target.DatabaseConnectionName(id, 2),
			"database/config/" + target.DatabaseConnectionName(id, 1),
			"database/roles/" + target.DatabaseLeaseRole(id, "api"),
			"database/static-roles/" + target.DatabaseStaticRole(static),
			"database/roles/" + target.JobLeaseRole(static, 1),
		} {
			if !strings.Contains(a.policy, path) {
				t.Fatalf("missing %s in %s", path, a.policy)
			}
		}
		for _, bad := range []string{"database/rotate-root/", "database/static-creds/", "renew/", `"create"`, `"read"`, target.DatabaseConnectionName(target.DatabaseIdentity("dot", "two", "db"), 1)} {
			if strings.Contains(strings.TrimPrefix(a.policy, baseline), bad) {
				t.Fatal(a.policy)
			}
		}
		if err := prepared.AuthorizeIssuer(t.Context(), db); !errors.Is(err, store.ErrBusy) {
			t.Fatalf("concurrent write: %v", err)
		}
		a.offline = true
		result(op, status, 502)
		a.offline = false
		if running, err := db.RunningStep("alder"); err != nil || running.OperationID != op {
			t.Fatal("lost pending cleanup", err)
		}
		result(op, status, 200)
		if a.policy != baseline {
			t.Fatalf("after %s: %s", status, a.policy)
		}
	}
}

func addActiveConsumer(t *testing.T, db *store.Store) {
	t.Helper()
	register := func(name string, id int64) store.Repository {
		issued, err := token.New()
		if err != nil {
			t.Fatal(err)
		}
		return bindDeployment(t, db, name, "nostreka/"+name+"/deployment", id, issued)
	}
	units := []store.Unit{{Name: "two", Target: "alder", State: store.UnitActive, Stateless: true}}
	unprotected := false
	export := store.SecretDeclaration{SecretID: "access", Source: store.SecretSourceGenerated, State: store.SecretActive,
		ExportProtected: &unprotected, ExportLocality: "target", Type: store.SecretTypeDatabaseCredentials,
		Endpoint: "postgres.sql", Port: 5432, Issuer: "database", LeaseTTL: "8h", LeaseMaxTTL: "72h", BeforeExpiry: "1h"}
	if _, _, err := db.AcceptRevision(store.RevisionInput{DeploymentID: register("postgres", 6).DeploymentID, CommitSHA: "p1", DocumentSHA: "doc", Detail: `{}`, Units: units, Secrets: []store.SecretDeclaration{export}}, nil); err != nil {
		t.Fatal(err)
	}
	imp := store.SecretDeclaration{SecretID: "db", Source: store.SecretSourceImport, State: store.SecretActive, ImportID: "deployment/postgres/access"}
	if _, _, err := db.AcceptRevision(store.RevisionInput{DeploymentID: register("live", 7).DeploymentID, CommitSHA: "c1", DocumentSHA: "doc", Detail: `{}`, Units: units, Secrets: []store.SecretDeclaration{imp}, Backups: []store.BackupDeclaration{{ID: "db", SourceDatabase: "db", Policy: contract.PolicyNone}}}, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := db.EnsureLeaseGeneration("live", "two", "db", "api", "72h", "1h"); err != nil {
		t.Fatal(err)
	}
}
