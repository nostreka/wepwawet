package store_test

import (
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/nostreka/wepwawet/internal/authority"
	"github.com/nostreka/wepwawet/internal/contract"
	"github.com/nostreka/wepwawet/internal/store"
	"github.com/nostreka/wepwawet/internal/target"
	"github.com/nostreka/wepwawet/internal/token"
)

// Catches: a consumer import of a missing/protected export becoming desired
// state; a suspended grant disappearing on import retirement; a grant surviving
// consumer removal; a producer retiring while grants remain; an existing secret
// id silently rebinding generated↔import or to another import target; or final
// import removal while a non-terminal rotation participant still names the alias.
func TestExportImportGrantLifecycle(t *testing.T) {
	database, err := store.Open(filepath.Join(t.TempDir(), "wepwawet.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()

	producer := registerDeployment(t, database, "producer", 1)
	consumer := registerDeployment(t, database, "consumer", 2)
	if err := database.CreateTarget("alder", []string{"compose"}); err != nil {
		t.Fatal(err)
	}
	units := []store.Unit{{Name: "alder", Target: "alder", State: store.UnitActive, Stateless: true}}
	unprotected := false
	export := store.SecretDeclaration{
		SecretID: "app-password", Source: store.SecretSourceGenerated,
		Scope: store.ScopeDeployment, State: store.SecretActive,
		ExportProtected: &unprotected, ExportLocality: "fleet",
	}
	if _, _, err := database.AcceptRevision(store.RevisionInput{
		DeploymentID: producer.DeploymentID,
		CommitSHA:    "p1",
		DocumentSHA:  "doc",
		Detail:       `{}`,
		Units:        units,
		Secrets:      []store.SecretDeclaration{export},
	}, nil); err != nil {
		t.Fatal(err)
	}

	missing := store.SecretDeclaration{
		SecretID: "db", Source: store.SecretSourceImport, State: store.SecretActive,
		ImportID: "deployment/producer/missing",
	}
	if _, _, err := database.AcceptRevision(store.RevisionInput{
		DeploymentID: consumer.DeploymentID,
		CommitSHA:    "c-missing",
		DocumentSHA:  "doc",
		Detail:       `{}`,
		Units:        units,
		Secrets:      []store.SecretDeclaration{missing},
	}, nil); !errors.Is(err, store.ErrImportRejected) {
		t.Fatalf("missing export error = %v", err)
	}

	protected := true
	if _, _, err := database.AcceptRevision(store.RevisionInput{
		DeploymentID: producer.DeploymentID,
		CommitSHA:    "p-protected",
		DocumentSHA:  "doc",
		Detail:       `{}`,
		Units:        units,
		Secrets: []store.SecretDeclaration{{
			SecretID: "app-password", Source: store.SecretSourceGenerated,
			Scope: store.ScopeDeployment, State: store.SecretActive,
			ExportProtected: &protected, ExportLocality: "fleet",
		}},
	}, nil); err != nil {
		t.Fatal(err)
	}
	imp := store.SecretDeclaration{
		SecretID: "db", Source: store.SecretSourceImport, State: store.SecretActive,
		ImportID: "deployment/producer/app-password",
	}
	if _, _, err := database.AcceptRevision(store.RevisionInput{
		DeploymentID: consumer.DeploymentID,
		CommitSHA:    "c-protected",
		DocumentSHA:  "doc",
		Detail:       `{}`,
		Units:        units,
		Secrets:      []store.SecretDeclaration{imp},
	}, nil); !errors.Is(err, store.ErrImportRejected) {
		t.Fatalf("protected export error = %v", err)
	}

	if _, _, err := database.AcceptRevision(store.RevisionInput{
		DeploymentID: producer.DeploymentID,
		CommitSHA:    "p2",
		DocumentSHA:  "doc",
		Detail:       `{}`,
		Units:        units,
		Secrets:      []store.SecretDeclaration{export},
	}, nil); err != nil {
		t.Fatal(err)
	}
	wrongShape := imp
	wrongShape.OIDCParameters = true
	wrongShape.Redirects = []string{"web.http:/callback"}
	if _, _, err := database.AcceptRevision(store.RevisionInput{
		DeploymentID: consumer.DeploymentID,
		CommitSHA:    "c-wrong-shape",
		DocumentSHA:  "doc",
		Detail:       `{}`,
		Units:        units,
		Secrets:      []store.SecretDeclaration{wrongShape},
	}, nil); !errors.Is(err, store.ErrImportRejected) {
		t.Fatalf("password import with oidc fields error = %v", err)
	}
	if _, _, err := database.AcceptRevision(store.RevisionInput{
		DeploymentID: consumer.DeploymentID,
		CommitSHA:    "c1",
		DocumentSHA:  "doc",
		Detail:       `{}`,
		Units:        units,
		Secrets:      []store.SecretDeclaration{imp},
	}, nil); err != nil {
		t.Fatal(err)
	}
	grants, err := database.Grants("consumer")
	if err != nil || len(grants) != 1 || grants[0].State != store.GrantActive {
		t.Fatalf("active grant = %+v, err=%v", grants, err)
	}

	if _, _, err := database.AcceptRevision(store.RevisionInput{
		DeploymentID: consumer.DeploymentID,
		CommitSHA:    "c-to-generated",
		DocumentSHA:  "doc",
		Detail:       `{}`,
		Units:        units,
		Secrets: []store.SecretDeclaration{{
			SecretID: "db", Source: store.SecretSourceGenerated, Scope: store.ScopeDeployment,
			State: store.SecretActive,
		}},
	}, nil); !errors.Is(err, store.ErrSecretIdentityChange) {
		t.Fatalf("import→generated error = %v", err)
	}
	if _, _, err := database.AcceptRevision(store.RevisionInput{
		DeploymentID: producer.DeploymentID,
		CommitSHA:    "p-to-import",
		DocumentSHA:  "doc",
		Detail:       `{}`,
		Units:        units,
		Secrets: []store.SecretDeclaration{{
			SecretID: "app-password", Source: store.SecretSourceImport, State: store.SecretActive,
			ImportID: "deployment/consumer/db",
		}},
	}, nil); !errors.Is(err, store.ErrSecretIdentityChange) {
		t.Fatalf("generated→import error = %v", err)
	}
	if _, _, err := database.AcceptRevision(store.RevisionInput{
		DeploymentID: producer.DeploymentID,
		CommitSHA:    "p3",
		DocumentSHA:  "doc",
		Detail:       `{}`,
		Units:        units,
		Secrets: []store.SecretDeclaration{export, {
			SecretID: "other-password", Source: store.SecretSourceGenerated,
			Scope: store.ScopeDeployment, State: store.SecretActive,
			ExportProtected: &unprotected, ExportLocality: "fleet",
		}},
	}, nil); err != nil {
		t.Fatal(err)
	}
	if _, _, err := database.AcceptRevision(store.RevisionInput{
		DeploymentID: consumer.DeploymentID,
		CommitSHA:    "c-rebind",
		DocumentSHA:  "doc",
		Detail:       `{}`,
		Units:        units,
		Secrets: []store.SecretDeclaration{{
			SecretID: "db", Source: store.SecretSourceImport, State: store.SecretActive,
			ImportID: "deployment/producer/other-password",
		}},
	}, nil); !errors.Is(err, store.ErrSecretIdentityChange) {
		t.Fatalf("import id rebind error = %v", err)
	}
	grants, err = database.Grants("consumer")
	if err != nil || len(grants) != 1 || grants[0].ProducerSecret != "app-password" {
		t.Fatalf("grant after rejected rebind = %+v, err=%v", grants, err)
	}

	// Pending rotation participant blocks final import removal.
	if err := database.RecordSecretGeneration(producer.DeploymentID, "app-password",
		store.ScopeDeployment, "", 1); err != nil {
		t.Fatal(err)
	}
	consumerPayload := importPayload("consumer", "alder", "c1", "db", "producer", "app-password", 1)
	pendingRot, err := database.PlanSecretRotation("producer", "app-password", "", 1,
		[]store.RotationParticipantSpec{
			{Deployment: "producer", Unit: "alder", TargetID: "alder", Role: store.RotationRoleProducer,
				Payload: activationPayload("producer", "alder", "p3", "app-password", 1)},
			{Deployment: "consumer", Unit: "alder", TargetID: "alder", Role: store.RotationRoleConsumer,
				Payload: consumerPayload},
		})
	if err != nil {
		t.Fatal(err)
	}
	retiredImport := imp
	retiredImport.State = store.SecretRetired
	if _, _, err := database.AcceptRevision(store.RevisionInput{
		DeploymentID: consumer.DeploymentID,
		CommitSHA:    "c-retire",
		DocumentSHA:  "doc",
		Detail:       `{}`,
		Units:        units,
		Secrets:      []store.SecretDeclaration{retiredImport},
	}, nil); err != nil {
		t.Fatal(err)
	}
	// Removal while the participant is still pending must fail.
	if _, _, err := database.AcceptRevision(store.RevisionInput{
		DeploymentID: consumer.DeploymentID,
		CommitSHA:    "c-remove-blocked",
		DocumentSHA:  "doc",
		Detail:       `{}`,
		Units:        units,
	}, nil); !errors.Is(err, store.ErrSecretNotRetired) {
		t.Fatalf("removal with pending rotation participant error = %v", err)
	}
	// Resume skips the suspended consumer; rotation can finish; then remove.
	if _, err := database.ActivateRotation(pendingRot.ID); err != nil {
		t.Fatal(err)
	}
	// Drive remaining producer participant if queued.
	for {
		rot, err := database.RotationByID(pendingRot.ID)
		if err != nil {
			t.Fatal(err)
		}
		if rot.Status == store.RotationSucceeded || rot.Status == store.RotationFailed {
			// Failed only if producer target busy — force complete any queued.
			if rot.Status == store.RotationSucceeded {
				break
			}
		}
		progressed := false
		for _, p := range rot.Participants {
			if p.Status == store.ParticipantSkipped && p.Role == store.RotationRoleConsumer {
				// expected after suspend
			}
			if p.Status != store.ParticipantQueued || p.OperationID == "" {
				continue
			}
			if _, err := database.ClaimNextStep(p.TargetID); err != nil {
				t.Fatal(err)
			}
			if err := database.CompleteStepForTarget(p.TargetID, p.OperationID, "execute",
				store.StatusSucceeded, `{}`); err != nil {
				t.Fatal(err)
			}
			progressed = true
		}
		if !progressed {
			rot, _ = database.RotationByID(pendingRot.ID)
			if rot.Status == store.RotationSucceeded {
				break
			}
			if _, err := database.ResumeRotation(pendingRot.ID); err != nil {
				t.Fatal(err)
			}
		}
	}
	done, err := database.RotationByID(pendingRot.ID)
	if err != nil || done.Status != store.RotationSucceeded {
		t.Fatalf("rotation after skip = %+v, err=%v", done, err)
	}
	var skippedConsumer bool
	for _, p := range done.Participants {
		if p.Role == store.RotationRoleConsumer && p.Status == store.ParticipantSkipped {
			skippedConsumer = true
		}
	}
	if !skippedConsumer {
		t.Fatalf("suspended consumer was not skipped: %+v", done.Participants)
	}
	if _, _, err := database.AcceptRevision(store.RevisionInput{
		DeploymentID: consumer.DeploymentID,
		CommitSHA:    "c-remove",
		DocumentSHA:  "doc",
		Detail:       `{}`,
		Units:        units,
	}, nil); err != nil {
		t.Fatal(err)
	}
	grants, err = database.Grants("consumer")
	if err != nil || len(grants) != 0 {
		t.Fatalf("grant survived consumer removal: %+v, err=%v", grants, err)
	}
	if _, err := database.SecretInstanceOf(producer.DeploymentID, "app-password", ""); err != nil {
		t.Fatalf("producer generation was destroyed by consumer removal: %v", err)
	}
}

// Catches: SecretAuthorityVersion preferring a stale empty-unit marker; durable
// fan-out minting a third generation on resume; same-target concurrent ops;
// auto-queue while parent failed; overlapping rotation without naming the open
// id; revoked consumer still delivered; unit-scope catalog/path bleeding across
// units; or ActivateRotation rewriting unrelated binding generations.
func TestImportConsumerFanoutUsesProducerGeneration(t *testing.T) {
	database, err := store.Open(filepath.Join(t.TempDir(), "wepwawet.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()

	producer := registerDeployment(t, database, "producer", 1)
	consumer := registerDeployment(t, database, "consumer", 2)
	if err := database.CreateTarget("shared", []string{"compose"}); err != nil {
		t.Fatal(err)
	}
	if err := database.CreateTarget("willow", []string{"compose"}); err != nil {
		t.Fatal(err)
	}
	producerUnits := []store.Unit{
		{Name: "a", Target: "shared", State: store.UnitActive, Stateless: true},
		{Name: "b", Target: "shared", State: store.UnitActive, Stateless: true},
	}
	consumerUnits := []store.Unit{{Name: "willow", Target: "willow", State: store.UnitActive, Stateless: true}}
	unprotected := false
	if _, _, err := database.AcceptRevision(store.RevisionInput{
		DeploymentID: producer.DeploymentID,
		CommitSHA:    "p1",
		DocumentSHA:  "doc",
		Detail:       `{}`,
		Units:        producerUnits,
		Secrets: []store.SecretDeclaration{{
			SecretID: "app-password", Source: store.SecretSourceGenerated,
			Scope: store.ScopeDeployment, State: store.SecretActive,
			ExportProtected: &unprotected, ExportLocality: "fleet",
		}},
	}, nil); err != nil {
		t.Fatal(err)
	}
	if _, _, err := database.AcceptRevision(store.RevisionInput{
		DeploymentID: consumer.DeploymentID,
		CommitSHA:    "c1",
		DocumentSHA:  "doc",
		Detail:       `{}`,
		Units:        consumerUnits,
		Secrets: []store.SecretDeclaration{{
			SecretID: "db", Source: store.SecretSourceImport, State: store.SecretActive,
			ImportID: "deployment/producer/app-password",
		}},
	}, nil); err != nil {
		t.Fatal(err)
	}

	// Marker v1 + delivery v1; production ActivateRotation must advance both.
	if err := database.RecordSecretGeneration(producer.DeploymentID, "app-password",
		store.ScopeDeployment, "", 1); err != nil {
		t.Fatal(err)
	}
	if err := database.RecordSecretGeneration(producer.DeploymentID, "app-password",
		store.ScopeDeployment, "a", 1); err != nil {
		t.Fatal(err)
	}
	// Unrelated binding must not be rewritten by rotation catalog updates.
	if err := database.RecordSecretGeneration(producer.DeploymentID, "other",
		store.ScopeDeployment, "a", 9); err != nil {
		t.Fatal(err)
	}
	from, err := database.SecretAuthorityVersion(producer.DeploymentID, "app-password")
	if err != nil || from != 1 {
		t.Fatalf("logical generation before rotate = %d, err=%v", from, err)
	}

	producerPayload := activationPayloadMulti("producer", "a", "p1",
		[]map[string]any{
			{"secret": "app-password", "scope": "deployment", "version": 1},
			{"secret": "other", "scope": "deployment", "version": 9},
		})
	producerPayloadB := activationPayload("producer", "b", "p1", "app-password", 1)
	consumerPayload := importPayload("consumer", "willow", "c1", "db", "producer", "app-password", 1)

	planned, err := database.PlanSecretRotation("producer", "app-password", "", from, []store.RotationParticipantSpec{
		{Deployment: "producer", Unit: "a", TargetID: "shared", Role: store.RotationRoleProducer, Payload: producerPayload},
		{Deployment: "producer", Unit: "b", TargetID: "shared", Role: store.RotationRoleProducer, Payload: producerPayloadB},
		{Deployment: "consumer", Unit: "willow", TargetID: "willow", Role: store.RotationRoleConsumer, Payload: consumerPayload},
	})
	if err != nil {
		t.Fatal(err)
	}
	if planned.ToVersion != 2 {
		t.Fatalf("planned to_version = %d", planned.ToVersion)
	}
	// ListOpenRotations must not deadlock with MaxOpenConns=1 and must surface
	// the open rotation value-free.
	open, err := database.ListOpenRotations("producer")
	if err != nil {
		t.Fatalf("ListOpenRotations: %v", err)
	}
	if len(open) != 1 || open[0].ID != planned.ID || open[0].Status != store.RotationPlanned ||
		open[0].FromVersion != 1 || open[0].ToVersion != 2 {
		t.Fatalf("ListOpenRotations = %+v", open)
	}
	if store.HasSecretValues(open[0].Summary()) {
		t.Fatalf("open rotation summary leaked values: %s", open[0].Summary())
	}

	// Overlapping plan is refused and names the open rotation.
	_, err = database.PlanSecretRotation("producer", "app-password", "", from, []store.RotationParticipantSpec{
		{Deployment: "producer", Unit: "a", TargetID: "shared", Role: store.RotationRoleProducer, Payload: producerPayload},
	})
	if !errors.Is(err, store.ErrRotationInProgress) || !strings.Contains(err.Error(), planned.ID) {
		t.Fatalf("overlapping rotation error = %v", err)
	}

	active, err := database.ActivateRotation(planned.ID)
	if err != nil {
		t.Fatal(err)
	}
	// Production path advanced marker and delivery without a manual re-record.
	version, err := database.SecretAuthorityVersion(producer.DeploymentID, "app-password")
	if err != nil || version != 2 {
		t.Fatalf("logical generation after activate = %d, err=%v", version, err)
	}
	marker, err := database.SecretInstanceOf(producer.DeploymentID, "app-password", "")
	if err != nil || marker.AuthorityVersion != 2 {
		t.Fatalf("marker after activate = %+v, err=%v", marker, err)
	}
	other, err := database.SecretInstanceOf(producer.DeploymentID, "other", "a")
	if err != nil || other.AuthorityVersion != 9 {
		t.Fatalf("unrelated binding rewritten: %+v, err=%v", other, err)
	}

	binding := target.SecretBinding{
		Secret: "db", Scope: store.ScopeDeployment, Version: version,
		AuthorityDeployment: "producer", AuthoritySecret: "app-password",
	}
	dep, secret := binding.AuthorityIdentity("consumer")
	if authority.SecretPath(dep, secret, binding.AuthorityUnit("willow")) !=
		authority.SecretPath("producer", "app-password", "") {
		t.Fatal("import authority path drifted")
	}

	var queuedShared int
	for _, p := range active.Participants {
		if p.TargetID == "shared" && p.Status == store.ParticipantQueued {
			queuedShared++
		}
	}
	if queuedShared != 1 {
		t.Fatalf("same-target queue should be serial, queued on shared = %d; %+v", queuedShared, active.Participants)
	}
	var firstOp string
	for _, p := range active.Participants {
		if p.TargetID == "shared" && p.Status == store.ParticipantQueued {
			firstOp = p.OperationID
			break
		}
	}
	op, err := database.OperationByID(firstOp)
	if err != nil {
		t.Fatal(err)
	}
	if store.HasSecretValues(op.Step.Payload) {
		t.Fatalf("queued payload leaked values: %s", op.Step.Payload)
	}
	if !payloadHasVersion(op.Step.Payload, "app-password", 2) {
		t.Fatalf("queued producer payload not stamped to v2: %s", op.Step.Payload)
	}
	if !payloadHasVersion(op.Step.Payload, "other", 9) {
		t.Fatalf("unrelated binding version changed in payload: %s", op.Step.Payload)
	}

	// Fail first shared participant; parent failed — success on willow must not
	// auto-queue the second shared participant.
	if _, err := database.ClaimNextStep("shared"); err != nil {
		t.Fatal(err)
	}
	if err := database.CompleteStepForTarget("shared", firstOp, "execute", store.StatusFailed, `{}`); err != nil {
		t.Fatal(err)
	}
	failed, err := database.RotationByID(planned.ID)
	if err != nil || failed.Status != store.RotationFailed {
		t.Fatalf("rotation after failure = %+v, err=%v", failed, err)
	}
	// Complete the already-queued consumer if any; must not unstick shared.
	for _, p := range failed.Participants {
		if p.TargetID != "willow" || p.Status != store.ParticipantQueued {
			continue
		}
		if _, err := database.ClaimNextStep("willow"); err != nil {
			t.Fatal(err)
		}
		if err := database.CompleteStepForTarget("willow", p.OperationID, "execute",
			store.StatusSucceeded, `{}`); err != nil {
			t.Fatal(err)
		}
	}
	afterOther, err := database.RotationByID(planned.ID)
	if err != nil || afterOther.Status != store.RotationFailed {
		t.Fatalf("parent left failed after other-target success: %+v", afterOther)
	}
	for _, p := range afterOther.Participants {
		if p.TargetID == "shared" && p.Unit == "b" && p.Status == store.ParticipantQueued {
			t.Fatalf("auto-queued shared participant while parent failed: %+v", p)
		}
	}

	resumed, err := database.ResumeRotation(planned.ID)
	if err != nil {
		t.Fatal(err)
	}
	if resumed.ToVersion != 2 {
		t.Fatalf("resume changed to_version to %d", resumed.ToVersion)
	}
	queuedShared = 0
	for _, p := range resumed.Participants {
		if p.TargetID == "shared" && p.Status == store.ParticipantQueued {
			queuedShared++
		}
	}
	if queuedShared != 1 {
		t.Fatalf("resume same-target queue = %d %+v", queuedShared, resumed.Participants)
	}

	for {
		rot, err := database.RotationByID(planned.ID)
		if err != nil {
			t.Fatal(err)
		}
		if rot.Status == store.RotationSucceeded {
			break
		}
		progressed := false
		for _, p := range rot.Participants {
			if p.Status != store.ParticipantQueued || p.OperationID == "" {
				continue
			}
			if _, err := database.ClaimNextStep(p.TargetID); err != nil {
				t.Fatal(err)
			}
			if err := database.CompleteStepForTarget(p.TargetID, p.OperationID, "execute",
				store.StatusSucceeded, `{}`); err != nil {
				t.Fatal(err)
			}
			progressed = true
		}
		if !progressed {
			if _, err := database.ResumeRotation(planned.ID); err != nil {
				t.Fatal(err)
			}
		}
	}
	done, err := database.RotationByID(planned.ID)
	if err != nil || done.Status != store.RotationSucceeded || done.ToVersion != 2 {
		t.Fatalf("completed rotation = %+v, err=%v", done, err)
	}
	got, err := database.SecretInstanceOf(consumer.DeploymentID, "db", "willow")
	if err != nil || got.AuthorityVersion != 2 {
		t.Fatalf("consumer catalog after fan-out = %+v, err=%v", got, err)
	}

	// Unit-scoped rotation updates only the named unit's catalog row.
	if _, _, err := database.AcceptRevision(store.RevisionInput{
		DeploymentID: producer.DeploymentID,
		CommitSHA:    "p-unit",
		DocumentSHA:  "doc",
		Detail:       `{}`,
		Units:        producerUnits,
		Secrets: []store.SecretDeclaration{{
			SecretID: "app-password", Source: store.SecretSourceGenerated,
			Scope: store.ScopeDeployment, State: store.SecretActive,
			ExportProtected: &unprotected, ExportLocality: "fleet",
		}, {
			SecretID: "unit-token", Source: store.SecretSourceGenerated,
			Scope: store.ScopeUnit, State: store.SecretActive,
		}},
	}, nil); err != nil {
		t.Fatal(err)
	}
	if err := database.RecordSecretGeneration(producer.DeploymentID, "unit-token",
		store.ScopeUnit, "a", 1); err != nil {
		t.Fatal(err)
	}
	if err := database.RecordSecretGeneration(producer.DeploymentID, "unit-token",
		store.ScopeUnit, "b", 1); err != nil {
		t.Fatal(err)
	}
	unitPlan, err := database.PlanSecretRotation("producer", "unit-token", "a", 1,
		[]store.RotationParticipantSpec{
			{Deployment: "producer", Unit: "a", TargetID: "shared", Role: store.RotationRoleProducer,
				Payload: activationPayload("producer", "a", "p-unit", "unit-token", 1)},
		})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := database.ActivateRotation(unitPlan.ID); err != nil {
		t.Fatal(err)
	}
	aRow, err := database.SecretInstanceOf(producer.DeploymentID, "unit-token", "a")
	if err != nil || aRow.AuthorityVersion != 2 {
		t.Fatalf("unit-a after unit-scope rotate = %+v, err=%v", aRow, err)
	}
	bRow, err := database.SecretInstanceOf(producer.DeploymentID, "unit-token", "b")
	if err != nil || bRow.AuthorityVersion != 1 {
		t.Fatalf("unit-b must stay at v1 after unit-a rotate = %+v, err=%v", bRow, err)
	}
	if authority.SecretPath("producer", "unit-token", "a") ==
		authority.SecretPath("producer", "unit-token", "") {
		t.Fatal("unit-scoped path must include the unit")
	}

	// Plan-time payload at SHA p-old must not queue after the unit is retired;
	// explicit activate skips it so the parent can finish without delivering p-old.
	if err := database.CreateTarget("solo", []string{"compose"}); err != nil {
		t.Fatal(err)
	}
	solo := registerDeployment(t, database, "solo", 3)
	soloUnits := []store.Unit{{Name: "one", Target: "solo", State: store.UnitActive, Stateless: true}}
	if _, _, err := database.AcceptRevision(store.RevisionInput{
		DeploymentID: solo.DeploymentID,
		CommitSHA:    "p-old",
		DocumentSHA:  "doc",
		Detail:       `{}`,
		Units:        soloUnits,
		Secrets: []store.SecretDeclaration{{
			SecretID: "solo-token", Source: store.SecretSourceGenerated,
			Scope: store.ScopeDeployment, State: store.SecretActive,
		}},
	}, nil); err != nil {
		t.Fatal(err)
	}
	if err := database.RecordSecretGeneration(solo.DeploymentID, "solo-token",
		store.ScopeDeployment, "one", 1); err != nil {
		t.Fatal(err)
	}
	stalePlan, err := database.PlanSecretRotation("solo", "solo-token", "", 1,
		[]store.RotationParticipantSpec{
			{Deployment: "solo", Unit: "one", TargetID: "solo", Role: store.RotationRoleProducer,
				Payload: activationPayload("solo", "one", "p-old", "solo-token", 1)},
		})
	if err != nil {
		t.Fatal(err)
	}
	retiredUnits := []store.Unit{{Name: "one", Target: "solo", State: store.UnitRetired, Stateless: true}}
	if _, _, err := database.AcceptRevision(store.RevisionInput{
		DeploymentID: solo.DeploymentID,
		CommitSHA:    "p-new",
		DocumentSHA:  "doc",
		Detail:       `{}`,
		Units:        retiredUnits,
		Secrets: []store.SecretDeclaration{{
			SecretID: "solo-token", Source: store.SecretSourceGenerated,
			Scope: store.ScopeDeployment, State: store.SecretRetired,
		}},
	}, nil); err != nil {
		t.Fatal(err)
	}
	finished, err := database.ActivateRotation(stalePlan.ID)
	if err != nil {
		t.Fatal(err)
	}
	if finished.Status != store.RotationSucceeded {
		t.Fatalf("retired-unit rotation status = %s %+v", finished.Status, finished.Participants)
	}
	for _, p := range finished.Participants {
		if p.Status != store.ParticipantSkipped {
			t.Fatalf("retired unit participant = %+v, want skipped", p)
		}
		if p.OperationID != "" {
			t.Fatalf("retired unit must not queue an operation: %+v", p)
		}
	}
	if latest, err := database.LatestOperation("solo"); err == nil {
		if strings.Contains(latest.Step.Payload, "p-old") {
			t.Fatalf("queued stale desired_sha p-old: %s", latest.Step.Payload)
		}
	} else if !errors.Is(err, store.ErrNotFound) {
		t.Fatal(err)
	}
}

// Catches: a newer generation of a unit-scoped secret on one unit preventing
// another unit on the same target from receiving an unrelated rotation.
func TestRotationFreshnessScopesUnitSecretsToParticipant(t *testing.T) {
	database, err := store.Open(filepath.Join(t.TempDir(), "wepwawet.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()

	deployment := registerDeployment(t, database, "application", 1)
	if err := database.CreateTarget("shared", []string{"compose"}); err != nil {
		t.Fatal(err)
	}
	units := []store.Unit{
		{Name: "a", Target: "shared", State: store.UnitActive, Stateless: true},
		{Name: "b", Target: "shared", State: store.UnitActive, Stateless: true},
	}
	if _, _, err := database.AcceptRevision(store.RevisionInput{
		DeploymentID: deployment.DeploymentID,
		CommitSHA:    "revision",
		DocumentSHA:  "doc",
		Detail:       `{}`,
		Units:        units,
		Secrets: []store.SecretDeclaration{
			{SecretID: "shared-token", Source: store.SecretSourceGenerated, Scope: store.ScopeDeployment, State: store.SecretActive},
			{SecretID: "unit-token", Source: store.SecretSourceGenerated, Scope: store.ScopeUnit, State: store.SecretActive},
		},
	}, nil); err != nil {
		t.Fatal(err)
	}
	if err := database.RecordSecretGeneration(deployment.DeploymentID, "shared-token", store.ScopeDeployment, "", 1); err != nil {
		t.Fatal(err)
	}
	if err := database.RecordSecretGeneration(deployment.DeploymentID, "unit-token", store.ScopeUnit, "a", 2); err != nil {
		t.Fatal(err)
	}
	if err := database.RecordSecretGeneration(deployment.DeploymentID, "unit-token", store.ScopeUnit, "b", 1); err != nil {
		t.Fatal(err)
	}

	payload := func(unit string, unitVersion int) string {
		return activationPayloadMulti("application", unit, "revision", []map[string]any{
			{"secret": "shared-token", "scope": "deployment", "version": 1},
			{"secret": "unit-token", "scope": "unit", "version": unitVersion},
		})
	}
	planned, err := database.PlanSecretRotation("application", "shared-token", "", 1,
		[]store.RotationParticipantSpec{
			{Deployment: "application", Unit: "a", TargetID: "shared", Role: store.RotationRoleProducer, Payload: payload("a", 2)},
			{Deployment: "application", Unit: "b", TargetID: "shared", Role: store.RotationRoleProducer, Payload: payload("b", 1)},
		})
	if err != nil {
		t.Fatal(err)
	}
	active, err := database.ActivateRotation(planned.ID)
	if err != nil {
		t.Fatal(err)
	}
	first := active.Participants[0]
	if first.Status != store.ParticipantQueued {
		t.Fatalf("first participant = %+v, want queued", first)
	}
	if _, err := database.ClaimNextStep("shared"); err != nil {
		t.Fatal(err)
	}
	if err := database.CompleteStepForTarget("shared", first.OperationID, "execute", store.StatusSucceeded, `{}`); err != nil {
		t.Fatal(err)
	}

	rotation, err := database.RotationByID(planned.ID)
	if err != nil {
		t.Fatal(err)
	}
	if rotation.Participants[1].Status != store.ParticipantQueued {
		t.Fatalf("second participant = %+v, want queued", rotation.Participants[1])
	}
}

func activationPayload(deployment, unit, sha, secret string, version int) string {
	return activationPayloadMulti(deployment, unit, sha, []map[string]any{
		{"secret": secret, "scope": "deployment", "version": version},
	})
}

func activationPayloadMulti(deployment, unit, sha string, secrets []map[string]any) string {
	raw, _ := json.Marshal(map[string]any{
		"deployment": deployment, "unit": unit, "desired_sha": sha, "secrets": secrets,
	})
	return string(raw)
}

func importPayload(deployment, unit, sha, alias, producer, producerSecret string, version int) string {
	raw, _ := json.Marshal(map[string]any{
		"deployment": deployment, "unit": unit, "desired_sha": sha,
		"secrets": []map[string]any{{
			"secret": alias, "scope": "deployment", "version": version,
			"authority_deployment": producer, "authority_secret": producerSecret,
		}},
	})
	return string(raw)
}

func payloadHasVersion(payload, secret string, version int) bool {
	var body struct {
		Secrets []struct {
			Secret  string `json:"secret"`
			Version int    `json:"version"`
		} `json:"secrets"`
	}
	if json.Unmarshal([]byte(payload), &body) != nil {
		return false
	}
	for _, s := range body.Secrets {
		if s.Secret == secret && s.Version == version {
			return true
		}
	}
	return false
}

// Catches: an issued generated oidc_client rotation being stamped to its new
// generation but skipped by participant revalidation, so the parent reports
// success without ever queueing the producer activation.
func TestGeneratedOIDCClientRotationQueuesProducer(t *testing.T) {
	database, err := store.Open(filepath.Join(t.TempDir(), "wepwawet.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()

	issuer := registerDeployment(t, database, "zitadel", 40)
	if err := database.CreateTarget("alder", []string{"compose"}); err != nil {
		t.Fatal(err)
	}
	units := []store.Unit{{Name: "production", Target: "alder", State: store.UnitActive, Stateless: true}}
	unprotected := false
	if _, _, err := database.AcceptRevision(store.RevisionInput{
		DeploymentID: issuer.DeploymentID,
		CommitSHA:    "z1",
		DocumentSHA:  "doc",
		Detail:       `{}`,
		Units:        units,
		Secrets: []store.SecretDeclaration{{
			SecretID: "clients", Source: store.SecretSourceGenerated,
			Scope: store.ScopeDeployment, State: store.SecretActive,
			ExportProtected: &unprotected, ExportLocality: "fleet",
			Type: store.SecretTypeOIDCClient, Endpoint: "backend.api", Port: 8080,
			Issuer: contract.IssuerOIDC, RotationInterval: "90d", SystemUser: "wepwawet",
		}},
	}, nil); err != nil {
		t.Fatal(err)
	}
	planned, err := database.PlanSecretRotation("zitadel", "clients", "", 1,
		[]store.RotationParticipantSpec{{
			Deployment: "zitadel", Unit: "production", TargetID: "alder",
			Role:    store.RotationRoleProducer,
			Payload: activationPayload("zitadel", "production", "z1", "clients", 1),
		}})
	if err != nil {
		t.Fatal(err)
	}
	activated, err := database.ActivateRotation(planned.ID)
	if err != nil {
		t.Fatal(err)
	}
	if activated.Status != store.RotationActivating || len(activated.Participants) != 1 ||
		activated.Participants[0].Status != store.ParticipantQueued ||
		activated.Participants[0].OperationID == "" {
		t.Fatalf("generated oidc_client activation = %+v", activated)
	}
}

// Catches: a target-local import becoming desired state when the producer has
// no unit on the consumer's target, or two producer units there; and a port
// change leaving the catalogued generation unchanged so consumers keep a stale
// endpoint.
func TestTargetLocalImportResolution(t *testing.T) {
	database, err := store.Open(filepath.Join(t.TempDir(), "wepwawet.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()

	producer := registerDeployment(t, database, "memory", 10)
	consumer := registerDeployment(t, database, "runtime", 11)
	if err := database.CreateTarget("alder", []string{"compose"}); err != nil {
		t.Fatal(err)
	}
	if err := database.CreateTarget("dogwood", []string{"compose"}); err != nil {
		t.Fatal(err)
	}
	unprotected := false
	export := store.SecretDeclaration{
		SecretID: "agent", Source: store.SecretSourceGenerated,
		Scope: store.ScopeUnit, State: store.SecretActive,
		ExportProtected: &unprotected, ExportLocality: "target",
		Type: store.SecretTypeServiceEndpoint, Endpoint: "agent.http", Port: 19741,
	}
	imp := store.SecretDeclaration{
		SecretID: "memory", Source: store.SecretSourceImport, State: store.SecretActive,
		ImportID: "deployment/memory/agent",
	}
	alder := []store.Unit{{Name: "jamie", Target: "alder", State: store.UnitActive, Stateless: true}}
	if _, _, err := database.AcceptRevision(store.RevisionInput{
		DeploymentID: producer.DeploymentID,
		CommitSHA:    "p-alder",
		DocumentSHA:  "doc",
		Detail:       `{}`,
		Units:        alder,
		Secrets:      []store.SecretDeclaration{export},
	}, nil); err != nil {
		t.Fatal(err)
	}
	v1, err := database.SecretAuthorityVersion(producer.DeploymentID, "agent")
	if err != nil || v1 <= 0 {
		t.Fatalf("initial service_endpoint generation = %d, err=%v", v1, err)
	}
	moved := export
	moved.Port = 19742
	if _, _, err := database.AcceptRevision(store.RevisionInput{
		DeploymentID: producer.DeploymentID,
		CommitSHA:    "p-port",
		DocumentSHA:  "doc",
		Detail:       `{}`,
		Units:        alder,
		Secrets:      []store.SecretDeclaration{moved},
	}, nil); err != nil {
		t.Fatal(err)
	}
	v2, err := database.SecretAuthorityVersion(producer.DeploymentID, "agent")
	if err != nil || v2 == v1 {
		t.Fatalf("port change left authority_version at %d, err=%v", v2, err)
	}

	dogwood := []store.Unit{{Name: "jamie", Target: "dogwood", State: store.UnitActive, Stateless: true}}
	if _, _, err := database.AcceptRevision(store.RevisionInput{
		DeploymentID: consumer.DeploymentID,
		CommitSHA:    "c-missing",
		DocumentSHA:  "doc",
		Detail:       `{}`,
		Units:        dogwood,
		Secrets:      []store.SecretDeclaration{imp},
	}, nil); !errors.Is(err, store.ErrImportRejected) ||
		!strings.Contains(err.Error(), "no producer unit") {
		t.Fatalf("missing colocated producer error = %v", err)
	}

	if _, _, err := database.AcceptRevision(store.RevisionInput{
		DeploymentID: consumer.DeploymentID,
		CommitSHA:    "c-ok",
		DocumentSHA:  "doc",
		Detail:       `{}`,
		Units:        alder,
		Secrets:      []store.SecretDeclaration{imp},
	}, nil); err != nil {
		t.Fatal(err)
	}

	owners := []store.Unit{
		{Name: "jamie", Target: "alder", State: store.UnitActive, Stateless: true},
		{Name: "lee", Target: "alder", State: store.UnitActive, Stateless: true},
	}
	if _, _, err := database.AcceptRevision(store.RevisionInput{
		DeploymentID: consumer.DeploymentID,
		CommitSHA:    "c-owners",
		DocumentSHA:  "doc",
		Detail:       `{}`,
		Units:        owners,
		Secrets:      []store.SecretDeclaration{imp},
	}, nil); err != nil {
		t.Fatalf("single producer unit for two consumer units: %v", err)
	}
	if _, _, err := database.AcceptRevision(store.RevisionInput{
		DeploymentID: producer.DeploymentID,
		CommitSHA:    "p-owners",
		DocumentSHA:  "doc",
		Detail:       `{}`,
		Units:        owners,
		Secrets:      []store.SecretDeclaration{export},
	}, nil); err != nil {
		t.Fatal(err)
	}
	if _, _, err := database.AcceptRevision(store.RevisionInput{
		DeploymentID: consumer.DeploymentID,
		CommitSHA:    "c-affinity",
		DocumentSHA:  "doc",
		Detail:       `{}`,
		Units:        owners,
		Secrets:      []store.SecretDeclaration{imp},
	}, nil); err != nil {
		t.Fatalf("per-owner producer units: %v", err)
	}

	other := registerDeployment(t, database, "runtime-b", 12)
	unnamed := []store.Unit{{Name: "willow", Target: "alder", State: store.UnitActive, Stateless: true}}
	_, _, err = database.AcceptRevision(store.RevisionInput{
		DeploymentID: other.DeploymentID,
		CommitSHA:    "c-ambiguous",
		DocumentSHA:  "doc",
		Detail:       `{}`,
		Units:        unnamed,
		Secrets:      []store.SecretDeclaration{imp},
	}, nil)
	if !errors.Is(err, store.ErrImportRejected) || !strings.Contains(err.Error(), "producer units") ||
		!strings.Contains(err.Error(), `none named "willow": jamie, lee`) {
		t.Fatalf("ambiguous producer error = %v", err)
	}
}

// Catches: a central OIDC issuer being unable to migrate target -> fleet while
// existing clients remain attached, or a client on another target still being
// forced to colocate with that issuer after the migration.
func TestOIDCIssuerFleetImportAndLocalityMigration(t *testing.T) {
	database, err := store.Open(filepath.Join(t.TempDir(), "wepwawet.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()

	issuer := registerDeployment(t, database, "zitadel", 30)
	local := registerDeployment(t, database, "jellyfin", 31)
	remote := registerDeployment(t, database, "nextcloud", 32)
	for _, targetID := range []string{"alder", "dogwood"} {
		if err := database.CreateTarget(targetID, []string{"compose"}); err != nil {
			t.Fatal(err)
		}
	}

	unprotected := false
	exported := store.SecretDeclaration{
		SecretID: "clients", Source: store.SecretSourceGenerated,
		State: store.SecretActive, ExportProtected: &unprotected, ExportLocality: "target",
		Type: store.SecretTypeOIDCClient, Endpoint: "backend.api", Port: 8080,
		Issuer: "oidc", RotationInterval: "90d", SystemUser: "wepwawet",
		PublicKey: "issuer-public-key",
	}
	issuerUnits := []store.Unit{{Name: "production", Target: "alder", State: store.UnitActive, Stateless: true}}
	if _, _, err := database.AcceptRevision(store.RevisionInput{
		DeploymentID: issuer.DeploymentID,
		CommitSHA:    "z1",
		DocumentSHA:  "doc",
		Detail:       `{}`,
		Units:        issuerUnits,
		Secrets:      []store.SecretDeclaration{exported},
	}, nil); err != nil {
		t.Fatal(err)
	}
	imported := store.SecretDeclaration{
		SecretID: "oidc", Source: store.SecretSourceImport, State: store.SecretActive,
		ImportID: "deployment/zitadel/clients", Confidential: true,
	}
	alder := []store.Unit{{Name: "production", Target: "alder", State: store.UnitActive, Stateless: true}}
	if _, _, err := database.AcceptRevision(store.RevisionInput{
		DeploymentID: local.DeploymentID,
		CommitSHA:    "j1",
		DocumentSHA:  "doc",
		Detail:       `{}`,
		Units:        alder,
		Secrets:      []store.SecretDeclaration{imported},
	}, nil); err != nil {
		t.Fatal(err)
	}

	exported.ExportLocality = "fleet"
	if _, _, err := database.AcceptRevision(store.RevisionInput{
		DeploymentID: issuer.DeploymentID,
		CommitSHA:    "z2",
		DocumentSHA:  "doc",
		Detail:       `{}`,
		Units:        issuerUnits,
		Secrets:      []store.SecretDeclaration{exported},
	}, nil); err != nil {
		t.Fatalf("target -> fleet migration with an attached client: %v", err)
	}
	dogwood := []store.Unit{{Name: "production", Target: "dogwood", State: store.UnitActive, Stateless: true}}
	if _, _, err := database.AcceptRevision(store.RevisionInput{
		DeploymentID: remote.DeploymentID,
		CommitSHA:    "n1",
		DocumentSHA:  "doc",
		Detail:       `{}`,
		Units:        dogwood,
		Secrets:      []store.SecretDeclaration{imported},
	}, nil); err != nil {
		t.Fatalf("cross-target OIDC import: %v", err)
	}
	twoIssuers := append(append([]store.Unit(nil), issuerUnits...),
		store.Unit{Name: "standby", Target: "dogwood", State: store.UnitActive, Stateless: true})
	if _, _, err := database.AcceptRevision(store.RevisionInput{
		DeploymentID: issuer.DeploymentID,
		CommitSHA:    "z3",
		DocumentSHA:  "doc",
		Detail:       `{}`,
		Units:        twoIssuers,
		Secrets:      []store.SecretDeclaration{exported},
	}, nil); err == nil || !strings.Contains(err.Error(), "exactly one active producer unit") {
		t.Fatalf("ambiguous fleet issuer error = %v", err)
	}
	catalogued, err := database.SecretDeclarations(remote.DeploymentID)
	if err != nil || len(catalogued) != 1 || catalogued[0].ExportLocality != "fleet" ||
		catalogued[0].Type != store.SecretTypeOIDCClient {
		t.Fatalf("remote import = %+v, err=%v", catalogued, err)
	}
}

// Catches: a target-local database_credentials import being rejected as an
// unknown type, so the shared per-target PostgreSQL issuer cannot be consumed.
func TestDatabaseIssuerTargetLocalImport(t *testing.T) {
	database, err := store.Open(filepath.Join(t.TempDir(), "wepwawet.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()

	producer := registerDeployment(t, database, "postgres", 20)
	consumer := registerDeployment(t, database, "memory", 21)
	if err := database.CreateTarget("alder", []string{"compose"}); err != nil {
		t.Fatal(err)
	}
	unprotected := false
	export := store.SecretDeclaration{
		SecretID: "application_access", Source: store.SecretSourceGenerated,
		State: store.SecretActive, ExportProtected: &unprotected, ExportLocality: "target",
		Type: store.SecretTypeDatabaseCredentials, Endpoint: "postgres.sql", Port: 5432,
		Issuer: "database", LeaseTTL: "8h", LeaseMaxTTL: "72h", BeforeExpiry: "1h",
	}
	imp := store.SecretDeclaration{
		SecretID: "application_database", Source: store.SecretSourceImport, State: store.SecretActive,
		ImportID: "deployment/postgres/application_access",
	}
	alder := []store.Unit{{Name: "jamie", Target: "alder", State: store.UnitActive, Stateless: true}}
	if _, _, err := database.AcceptRevision(store.RevisionInput{
		DeploymentID: producer.DeploymentID,
		CommitSHA:    "p1",
		DocumentSHA:  "doc",
		Detail:       `{}`,
		Units:        alder,
		Secrets:      []store.SecretDeclaration{export},
	}, nil); err != nil {
		t.Fatal(err)
	}
	got, err := database.SecretDeclarationOf("postgres", "application_access")
	if err != nil {
		t.Fatal(err)
	}
	if got.Source != store.SecretSourceGenerated || got.Type != store.SecretTypeDatabaseCredentials {
		t.Fatalf("catalogued issuer source=%s type=%s", got.Source, got.Type)
	}
	// Exact coverage extends to imported databases: the alias is not accepted
	// until exactly one `database` declaration names it.
	if _, _, err := database.AcceptRevision(store.RevisionInput{
		DeploymentID: consumer.DeploymentID,
		CommitSHA:    "c1",
		DocumentSHA:  "doc",
		Detail:       `{}`,
		Units:        alder,
		Secrets:      []store.SecretDeclaration{imp},
	}, nil); !errors.Is(err, store.ErrDatabaseCoverage) {
		t.Fatalf("uncovered imported database accepted: %v", err)
	}
	coverage := []store.BackupDeclaration{{
		ID: "application_database", SourceDatabase: "application_database",
		Policy: contract.PolicyNone,
	}}
	if _, _, err := database.AcceptRevision(store.RevisionInput{
		DeploymentID: consumer.DeploymentID,
		CommitSHA:    "c1",
		DocumentSHA:  "doc",
		Detail:       `{}`,
		Units:        alder,
		Secrets:      []store.SecretDeclaration{imp},
		Backups:      coverage,
	}, refuseDestruction); err != nil {
		t.Fatal(err)
	}
	grants, err := database.Grants("memory")
	if err != nil || len(grants) != 1 || grants[0].ProducerSecret != "application_access" {
		t.Fatalf("grants=%v err=%v", grants, err)
	}
}

// refuseDestruction is the destroyer an acceptance test uses when the revision
// is not meant to remove any authority material.
func refuseDestruction(removals []store.SecretAuthority) error {
	if len(removals) == 0 {
		return nil
	}
	return fmt.Errorf("%d unexpected authority removal(s)", len(removals))
}

func registerDeployment(t *testing.T, database *store.Store, name string, projectID int64) store.Repository {
	t.Helper()
	issued, err := token.New()
	if err != nil {
		t.Fatal(err)
	}
	bindDeployment(t, database, name, "nostreka/"+name+"/deployment", projectID, issued)
	repo, err := database.RepositoryByDeployment(name)
	if err != nil {
		t.Fatal(err)
	}
	return repo
}

// Catches: a redirect that itself contains a comma — a route path admits one —
// being reloaded as two entries, so activation would resolve a fragment as its
// own redirect and reconcile the wrong URI set.
func TestOIDCClientRedirectListRoundTripsACommaPath(t *testing.T) {
	database, err := store.Open(filepath.Join(t.TempDir(), "wepwawet.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()

	issuer := registerDeployment(t, database, "nostreka-zitadel", 80)
	consumer := registerDeployment(t, database, "nostreka-bulwark", 81)
	if err := database.CreateTarget("alder", []string{"compose"}); err != nil {
		t.Fatal(err)
	}
	units := []store.Unit{{Name: "alder", Target: "alder", State: store.UnitActive, Stateless: true}}
	unprotected := false
	if _, _, err := database.AcceptRevision(store.RevisionInput{
		DeploymentID: issuer.DeploymentID,
		CommitSHA:    "z1",
		DocumentSHA:  "doc",
		Detail:       `{}`,
		Units:        units,
		Secrets: []store.SecretDeclaration{{
			SecretID: "clients", Source: store.SecretSourceGenerated, State: store.SecretActive,
			ExportProtected: &unprotected, ExportLocality: "target",
			Type: store.SecretTypeOIDCClient, Endpoint: "backend.api", Port: 8080,
			Issuer: "oidc", RotationInterval: "90d", SystemUser: "wepwawet",
		}},
	}, nil); err != nil {
		t.Fatal(err)
	}
	redirects := []string{"web.http:/oauth/callback,final", "web.http:/pl/callback"}
	if _, _, err := database.AcceptRevision(store.RevisionInput{
		DeploymentID: consumer.DeploymentID,
		CommitSHA:    "b1",
		DocumentSHA:  "doc",
		Detail:       `{}`,
		Units:        units,
		Secrets: []store.SecretDeclaration{{
			SecretID: "oidc", Source: store.SecretSourceImport, State: store.SecretActive,
			ImportID:     "deployment/nostreka-zitadel/clients",
			Confidential: true, Redirects: redirects,
			PostLogout: "web.http:/", Roles: []string{"user"},
		}},
	}, nil); err != nil {
		t.Fatal(err)
	}
	catalogued, err := database.SecretDeclarations(consumer.DeploymentID)
	if err != nil {
		t.Fatal(err)
	}
	if len(catalogued) != 1 || !slices.Equal(catalogued[0].Redirects, redirects) {
		t.Fatalf("catalogued = %+v, want redirects %v", catalogued, redirects)
	}
}

// Catches: a resource-server import binding to an IAM client the estate does
// not have, so the workload would validate tokens against an audience nothing
// issues, and a `validates` reference that never reaches the catalog.
func TestResourceServerImportRequiresALiveClient(t *testing.T) {
	database, err := store.Open(filepath.Join(t.TempDir(), "wepwawet.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()

	issuer := registerDeployment(t, database, "nostreka-zitadel", 70)
	interactive := registerDeployment(t, database, "nostreka-ai-runtime", 71)
	server := registerDeployment(t, database, "nostreka-hermes", 72)
	if err := database.CreateTarget("alder", []string{"compose"}); err != nil {
		t.Fatal(err)
	}
	units := []store.Unit{{Name: "alder", Target: "alder", State: store.UnitActive, Stateless: true}}
	unprotected := false
	if _, _, err := database.AcceptRevision(store.RevisionInput{
		DeploymentID: issuer.DeploymentID,
		CommitSHA:    "z1",
		DocumentSHA:  "doc",
		Detail:       `{}`,
		Units:        units,
		Secrets: []store.SecretDeclaration{{
			SecretID: "clients", Source: store.SecretSourceGenerated, State: store.SecretActive,
			ExportProtected: &unprotected, ExportLocality: "target",
			Type: store.SecretTypeOIDCClient, Endpoint: "backend.api", Port: 8080,
			Issuer: "oidc", RotationInterval: "90d", SystemUser: "wepwawet",
		}},
	}, nil); err != nil {
		t.Fatal(err)
	}
	if _, _, err := database.AcceptRevision(store.RevisionInput{
		DeploymentID: interactive.DeploymentID,
		CommitSHA:    "a1",
		DocumentSHA:  "doc",
		Detail:       `{}`,
		Units:        units,
		Secrets: []store.SecretDeclaration{{
			SecretID: "oidc", Source: store.SecretSourceImport, State: store.SecretActive,
			ImportID:     "deployment/nostreka-zitadel/clients",
			Confidential: true, Redirects: []string{"web.http:/callback"},
			PostLogout: "web.http:/", Roles: []string{"user"},
		}},
	}, nil); err != nil {
		t.Fatal(err)
	}

	resourceServer := store.SecretDeclaration{
		SecretID: "ai-authority", Source: store.SecretSourceImport, State: store.SecretActive,
		ImportID:  "deployment/nostreka-zitadel/clients",
		Validates: "deployment/nostreka-ai-runtime/alder/oidc",
	}
	if _, _, err := database.AcceptRevision(store.RevisionInput{
		DeploymentID: server.DeploymentID,
		CommitSHA:    "h1",
		DocumentSHA:  "doc",
		Detail:       `{}`,
		Units:        units,
		Secrets:      []store.SecretDeclaration{resourceServer},
	}, nil); err != nil {
		t.Fatal(err)
	}
	catalogued, err := database.SecretDeclarations(server.DeploymentID)
	if err != nil {
		t.Fatal(err)
	}
	if len(catalogued) != 1 || !catalogued[0].IsResourceServer() ||
		catalogued[0].Validates != resourceServer.Validates {
		t.Fatalf("catalogued = %+v", catalogued)
	}

	absent := resourceServer
	absent.Validates = "deployment/nostreka-ai-runtime/alder/gone"
	_, _, err = database.AcceptRevision(store.RevisionInput{
		DeploymentID: server.DeploymentID,
		CommitSHA:    "h2",
		DocumentSHA:  "doc",
		Detail:       `{}`,
		Units:        units,
		Secrets:      []store.SecretDeclaration{absent},
	}, nil)
	if !errors.Is(err, store.ErrImportRejected) ||
		!strings.Contains(err.Error(), "deployment/nostreka-ai-runtime/alder/gone") {
		t.Fatalf("missing client error = %v", err)
	}
}

// Catches: a deployment rotating its own imported oidc_client having every
// participant revalidated away as an unrelated consumer, or left on the old
// generation, so the parent reports success while no unit ever reconciles the
// new client secret.
func TestImportedOIDCClientRotatesAtTheConsumer(t *testing.T) {
	database, err := store.Open(filepath.Join(t.TempDir(), "wepwawet.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()

	issuer := registerDeployment(t, database, "nostreka-zitadel", 90)
	consumer := registerDeployment(t, database, "nostreka-ai", 91)
	for _, targetID := range []string{"alder", "dogwood"} {
		if err := database.CreateTarget(targetID, []string{"compose"}); err != nil {
			t.Fatal(err)
		}
	}
	issuerUnits := []store.Unit{{Name: "production", Target: "alder", State: store.UnitActive, Stateless: true}}
	unprotected := false
	if _, _, err := database.AcceptRevision(store.RevisionInput{
		DeploymentID: issuer.DeploymentID,
		CommitSHA:    "z1",
		DocumentSHA:  "doc",
		Detail:       `{}`,
		Units:        issuerUnits,
		Secrets: []store.SecretDeclaration{{
			SecretID: "clients", Source: store.SecretSourceGenerated, State: store.SecretActive,
			ExportProtected: &unprotected, ExportLocality: "fleet",
			Type: store.SecretTypeOIDCClient, Endpoint: "backend.api", Port: 8080,
			Issuer: contract.IssuerOIDC, RotationInterval: "90d", SystemUser: "wepwawet",
		}},
	}, nil); err != nil {
		t.Fatal(err)
	}
	consumerUnits := []store.Unit{
		{Name: "jamie", Target: "alder", State: store.UnitActive, Stateless: true},
		{Name: "lee", Target: "dogwood", State: store.UnitActive, Stateless: true},
	}
	if _, _, err := database.AcceptRevision(store.RevisionInput{
		DeploymentID: consumer.DeploymentID,
		CommitSHA:    "a1",
		DocumentSHA:  "doc",
		Detail:       `{}`,
		Units:        consumerUnits,
		Secrets: []store.SecretDeclaration{{
			SecretID: "web-client", Source: store.SecretSourceImport, State: store.SecretActive,
			ImportID: "deployment/nostreka-zitadel/clients", Confidential: true,
			Redirects: []string{"web.http:/callback"}, PostLogout: "web.http:/",
			Roles: []string{"user"},
		}},
	}, nil); err != nil {
		t.Fatal(err)
	}
	var specs []store.RotationParticipantSpec
	for _, unit := range consumerUnits {
		if err := database.RecordSecretGeneration(consumer.DeploymentID, "web-client",
			store.ScopeDeployment, unit.Name, 1); err != nil {
			t.Fatal(err)
		}
		specs = append(specs, store.RotationParticipantSpec{
			Deployment: "nostreka-ai", Unit: unit.Name, TargetID: unit.Target,
			Role: store.RotationRoleConsumer,
			Payload: importPayload("nostreka-ai", unit.Name, "a1", "web-client",
				"nostreka-zitadel", "clients", 1),
		})
	}
	planned, err := database.PlanSecretRotation("nostreka-ai", "web-client", "", 1, specs)
	if err != nil {
		t.Fatal(err)
	}
	activated, err := database.ActivateRotation(planned.ID)
	if err != nil {
		t.Fatal(err)
	}
	if activated.Status != store.RotationActivating || len(activated.Participants) != 2 {
		t.Fatalf("imported oidc_client rotation = %+v", activated)
	}
	for _, participant := range activated.Participants {
		if participant.Status != store.ParticipantQueued || participant.OperationID == "" {
			t.Fatalf("participant %s/%s = %+v", participant.Deployment, participant.Unit, participant)
		}
		if !payloadHasVersion(participant.Payload, "web-client", planned.ToVersion) {
			t.Fatalf("participant %s/%s payload = %s", participant.Deployment, participant.Unit,
				participant.Payload)
		}
		instance, err := database.SecretInstanceOf(consumer.DeploymentID, "web-client", participant.Unit)
		if err != nil || instance.AuthorityVersion != planned.ToVersion {
			t.Fatalf("catalog for %s = %+v (%v)", participant.Unit, instance, err)
		}
	}
}
