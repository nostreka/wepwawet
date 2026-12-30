package store

import (
	"database/sql"
	"encoding/json"
	"errors"

	"github.com/nostreka/wepwawet/internal/operationfailure"
)

// Operator-visible progress of one durable identity. It is deliberately coarser
// than the per-record statuses beneath it: an operator asks whether the work is
// still going, done, or lost, and everything else is the ordered stage list.
const (
	OperationPending   = "pending"
	OperationSucceeded = "succeeded"
	OperationFailed    = "failed"
	// StageAbsent is a known stage whose durable record does not exist yet.
	// A required stage in this state keeps the whole operation pending.
	StageAbsent = "absent"
)

// Kinds of durable identity the operator surface can read back. A record in
// the operations table is reported as an operation whatever it does: the same
// table carries unit lifecycle, proof, backup, restore and credential work, and
// its own type names which.
const (
	OperationKindOperation = "operation"
	OperationKindFleet     = "fleet"
	OperationKindPlatform  = "platform"
)

// Stage names, in the order the work happens.
const (
	StageExecute   = "execute"
	StageHostRoute = "host-route"
	StageApply     = "apply"
)

// Closed failure classification. Nothing a target, executor or provider stored
// as free text ever reaches the operator through this projection.
const (
	// ReasonTargetReported is a terminal failure the executing boundary
	// reported without an allowlisted category.
	ReasonTargetReported = "target-reported"
	// ReasonApplyStep is a failed platform apply step. The resource and action
	// already name where it stopped; the stored detail is not safe to print.
	ReasonApplyStep    = "apply-step"
	brokerReasonPrefix = "broker-"
)

// brokerFailureCategories restates the closed set the backup broker is allowed
// to report (internal/target: CategoryRequest and friends). That package
// imports this one, so the set cannot be shared from there.
var brokerFailureCategories = map[string]bool{
	"request": true, "ownership": true, "runtime": true,
	"kopia": true, "lock": true, "broker": true,
}

// OperationView is the value-free readback of one durable operation: what it
// is, the ordered stages it is known to consist of, and whether it is still
// going. It carries no payload, no stored result and no error text.
type OperationView struct {
	// ID is the identity that was asked for, which may be any of an
	// operation, a fleet run parent, or a platform apply operation.
	ID     string
	Kind   string
	Status string
	// RunID and Consumer are set when the work belongs to a fleet run.
	RunID    string
	Consumer string
	Stages   []OperationStage
}

// OperationStage is one known step of the whole operation, whether or not its
// durable record exists yet.
type OperationStage struct {
	Position int
	Name     string
	// OperationID is the durable record behind this stage, empty while the
	// stage is only known and not yet queued.
	OperationID string
	Type        string
	Status      string
	// Boundary names where the stage executes: one target, one separately
	// enrolled executor beneath it, or the server itself.
	Boundary string
	// Subject is the structured identity the stage acts on, from participant
	// columns or the explicitly named deployment, unit and installation fields.
	Subject string
	// Reason is the closed failure classification, set only on a failed stage.
	Reason string
	// FailureStage locates a known execution boundary without exposing its
	// free-text diagnostics, filesystem paths or credential material.
	FailureStage string
}

// OperationViewByID resolves one durable identity — a target or executor
// operation, a fleet run parent, or a platform apply operation — into the
// value-free progress of the whole thing it belongs to. It only reads: no
// identity is queued, retried, cancelled or repaired by looking at it.
//
// The reads are independent rather than one snapshot, which cannot report a
// false success: every record it consults advances monotonically, so a stage
// that gains its durable record between two reads is reported as still
// pending, never as complete.
func (s *Store) OperationViewByID(id string) (OperationView, error) {
	op, err := s.OperationByID(id)
	if err == nil {
		return s.operationRecordView(op)
	}
	if !errors.Is(err, ErrNotFound) {
		return OperationView{}, err
	}
	run, err := s.FleetGrantRunByID(id)
	if err == nil {
		return s.fleetRunView(run)
	}
	if !errors.Is(err, ErrNotFound) {
		return OperationView{}, err
	}
	apply, err := s.PlatformOperationByID(id)
	if err != nil {
		return OperationView{}, err
	}
	return platformOperationView(apply), nil
}

// operationRecordView projects one queued operation together with whatever else
// its completion is known to require. A participant of a fleet run projects as
// the whole run, so waiting on the first provider is waiting on all of it.
func (s *Store) operationRecordView(op Operation) (OperationView, error) {
	var runID string
	err := s.db.QueryRow(`SELECT run_id FROM service_grant_run_participants
		WHERE operation_id = ?`, op.ID).Scan(&runID)
	if err == nil {
		run, err := s.FleetGrantRunByID(runID)
		if err != nil {
			return OperationView{}, err
		}
		view, err := s.fleetRunView(run)
		if err != nil {
			return OperationView{}, err
		}
		view.ID = op.ID
		return view, nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return OperationView{}, err
	}

	view := OperationView{ID: op.ID, Kind: OperationKindOperation}
	execute, err := s.operationStage(0, StageExecute, op, "")
	if err != nil {
		return OperationView{}, err
	}
	view.Stages = append(view.Stages, execute)
	route, ok, err := s.hostRouteStage(op, execute.Subject)
	if err != nil {
		return OperationView{}, err
	}
	if ok {
		view.Stages = append(view.Stages, route)
	}
	view.Status = stagesStatus(view.Stages)
	return view, nil
}

// hostRouteStage reports the system-target route half of a host-application
// lifecycle operation. The handoff is created only after the executor half is
// durably succeeded, so between those two facts the stage is a known but
// absent record — which keeps the operation pending rather than succeeded.
func (s *Store) hostRouteStage(op Operation, subject string) (OperationStage, bool, error) {
	if op.Type != OpHostApplicationActivate && op.Type != OpHostApplicationRetire {
		return OperationStage{}, false, nil
	}
	var targetOperationID string
	err := s.db.QueryRow(`SELECT target_operation_id FROM operation_handoffs
		WHERE source_operation_id = ?`, op.ID).Scan(&targetOperationID)
	if err == nil {
		route, err := s.OperationByID(targetOperationID)
		if err != nil {
			return OperationStage{}, false, err
		}
		stage, err := s.operationStage(1, StageHostRoute, route, subject)
		if err != nil {
			return OperationStage{}, false, err
		}
		return stage, true, nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return OperationStage{}, false, err
	}
	if op.Status == StatusFailed {
		// The executor half never succeeded, so no route operation is owed.
		return OperationStage{}, false, nil
	}
	return OperationStage{Position: 1, Name: StageHostRoute, Status: StageAbsent,
		Boundary: "target:" + op.TargetID, Subject: subject}, true, nil
}

// fleetRunView projects the provider-first run in its planned order. Every
// participant is a known stage, including the ones no operation exists for yet.
func (s *Store) fleetRunView(run FleetGrantRun) (OperationView, error) {
	view := OperationView{
		ID:       run.ID,
		Kind:     OperationKindFleet,
		RunID:    run.ID,
		Consumer: run.ConsumerDeployment + "/" + run.ConsumerUnit,
	}
	for _, participant := range run.Participants {
		subject := participant.Deployment + "/" + participant.Unit
		if participant.OperationID == "" {
			view.Stages = append(view.Stages, OperationStage{
				Position: participant.Position, Name: participant.Role,
				Type: participant.Operation, Status: StageAbsent,
				Boundary: "target:" + participant.TargetID, Subject: subject,
			})
			continue
		}
		op, err := s.OperationByID(participant.OperationID)
		if err != nil {
			return OperationView{}, err
		}
		stage, err := s.operationStage(participant.Position, participant.Role, op, subject)
		if err != nil {
			return OperationView{}, err
		}
		view.Stages = append(view.Stages, stage)
	}
	view.Status = stagesStatus(view.Stages)
	if view.Status == OperationSucceeded && run.Status != FleetRunSucceeded {
		// The durable parent is the authority on a complete run.
		view.Status = OperationPending
	}
	return view, nil
}

func platformOperationView(apply PlatformOperation) OperationView {
	view := OperationView{ID: apply.ID, Kind: OperationKindPlatform, Status: OperationPending}
	switch apply.Status {
	case "succeeded":
		view.Status = OperationSucceeded
	case "failed":
		view.Status = OperationFailed
	}
	for _, step := range apply.Steps {
		stage := OperationStage{
			Position: step.Position, Name: StageApply, Type: step.Action,
			Status: step.Status, Boundary: "server", Subject: step.Resource,
		}
		if step.Status == StatusFailed {
			stage.Reason = ReasonApplyStep
		}
		view.Stages = append(view.Stages, stage)
	}
	return view
}

func (s *Store) operationStage(position int, name string, op Operation, subject string) (OperationStage, error) {
	if subject == "" {
		resolved, err := s.operationSubject(op.ID)
		if err != nil {
			return OperationStage{}, err
		}
		subject = resolved
	}
	boundary := "target:" + op.TargetID
	if op.ExecutorID != "" {
		boundary = "executor:" + op.TargetID + "/" + op.ExecutorID
	}
	stage := OperationStage{
		Position: position, Name: name, OperationID: op.ID, Type: op.Type,
		Status: op.Status, Boundary: boundary, Subject: subject,
	}
	if op.Status == StatusFailed {
		stage.Reason = safeFailureReason(op.Step.Result)
		var failure operationfailure.Result
		if json.Unmarshal([]byte(op.Step.Result), &failure) == nil && operationfailure.ValidStage(failure.Stage) {
			stage.FailureStage = failure.Stage
		}
	}
	return stage, nil
}

// operationSubject names the deployment-owned thing one operation acts on. It
// reads the same explicitly named payload fields the deployment history
// projection whitelists — never the payload itself — so nothing a compiled
// bundle carries can reach the operator through this path.
func (s *Store) operationSubject(operationID string) (string, error) {
	var deployment, unit, installation string
	err := s.db.QueryRow(`SELECT
		s.deployment, COALESCE(s.unit, ''), COALESCE(s.installation, '')
		FROM steps s WHERE s.operation_id = ? AND s.deployment IS NOT NULL LIMIT 1`,
		operationID).Scan(&deployment, &unit, &installation)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	if err != nil || deployment == "" {
		return "", err
	}
	switch {
	case unit != "":
		return deployment + "/" + unit, nil
	case installation != "":
		return deployment + "/" + installation, nil
	}
	return deployment, nil
}

// safeFailureReason accepts only a closed execution or broker classification.
// Raw error text and unknown diagnostic fields never reach operator readback.
func safeFailureReason(result string) string {
	var reported struct {
		Category string `json:"error_category"`
		Reason   string `json:"error_reason"`
	}
	if err := json.Unmarshal([]byte(result), &reported); err == nil {
		if operationfailure.ValidReason(reported.Reason) {
			return reported.Reason
		}
		if brokerFailureCategories[reported.Category] {
			return brokerReasonPrefix + reported.Category
		}
	}
	return ReasonTargetReported
}

// stagesStatus is the whole operation's status. One failed stage fails it, and
// every stage must be succeeded before it is: a stage that is only known, or
// whose record is still absent, keeps it pending.
func stagesStatus(stages []OperationStage) string {
	status := OperationSucceeded
	for _, stage := range stages {
		switch stage.Status {
		case StatusFailed:
			return OperationFailed
		case StatusSucceeded:
		default:
			status = OperationPending
		}
	}
	return status
}
