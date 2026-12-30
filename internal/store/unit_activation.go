package store

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
)

// UnitActivation admits one prepared unit activation. Its effective digest is
// recorded in the transaction that queues the operation or plans the fleet run,
// so an attempt never exists without the identity it delivers.
type UnitActivation struct {
	// SubmissionID links an owned operator review.
	SubmissionID string
	// Automatic admits controller work only while its revision is still accepted
	// for an active, unfrozen unit whose deployment has no work in progress.
	Automatic    bool
	Digest       string
	WorkStamp    string // Deployment work observed before automatic evaluation.
	ProviderWork map[string]string
}

// QueueUnitActivation queues one compose or host-application unit activation.
func (s *Store) QueueUnitActivation(activation UnitActivation, targetID, executorID, typ, payload string) (Operation, error) {
	if typ != opActivate && typ != OpHostApplicationActivate {
		return Operation{}, errors.New("unit activation queues only an activation operation")
	}
	var body activationPayload
	if err := json.Unmarshal([]byte(payload), &body); err != nil {
		return Operation{}, err
	}
	tx, err := s.db.Begin()
	if err != nil {
		return Operation{}, err
	}
	defer tx.Rollback()
	if err := admitUnitActivation(tx, activation, body.Deployment, body.Unit, body.DesiredSHA); err != nil {
		return Operation{}, err
	}
	if activation.SubmissionID != "" {
		if err := validateOperatorActionPayload(tx, activation.SubmissionID, targetID, executorID, typ, payload); err != nil {
			return Operation{}, err
		}
	}
	queued, err := queueOperationTx(tx, targetID, executorID, typ, payload)
	if err != nil {
		return Operation{}, err
	}
	if activation.SubmissionID != "" {
		if err := linkOperatorActionOperation(tx, activation.SubmissionID, queued.ID, ""); err != nil {
			return Operation{}, err
		}
	}
	if err := recordUnitDeliveryAttempt(tx, queued.ID, activation.Digest); err != nil {
		return Operation{}, err
	}
	return queued, tx.Commit()
}

// PlanUnitActivationFleetRun plans one provider-first consumer activation. The
// run is the attempt, so a provider that fails before the consumer is queued
// still reports this attempt as failed.
func (s *Store) PlanUnitActivationFleetRun(activation UnitActivation, consumerDeployment, consumerUnit, desiredSHA string,
	grantIDs []string, participants []FleetGrantParticipantSpec) (FleetGrantRun, error) {
	if err := validateFleetGrantPlan(consumerDeployment, consumerUnit, desiredSHA, grantIDs, participants); err != nil {
		return FleetGrantRun{}, err
	}
	if participants[len(participants)-1].Operation != opActivate {
		return FleetGrantRun{}, errors.New("unit activation fleet run must activate its consumer")
	}
	tx, err := s.db.Begin()
	if err != nil {
		return FleetGrantRun{}, err
	}
	defer tx.Rollback()
	if err := admitUnitActivation(tx, activation, consumerDeployment, consumerUnit, desiredSHA); err != nil {
		return FleetGrantRun{}, err
	}
	if activation.Automatic {
		if err := checkAutomaticFleetParticipants(tx, participants, activation.ProviderWork); err != nil {
			return FleetGrantRun{}, err
		}
	}
	if activation.SubmissionID != "" {
		if err := validateOperatorActionFleetPayload(tx, activation.SubmissionID, consumerDeployment,
			consumerUnit, desiredSHA, grantIDs, participants); err != nil {
			return FleetGrantRun{}, err
		}
	}
	run, err := planFleetGrantRunTx(tx, consumerDeployment, consumerUnit, desiredSHA, grantIDs, participants)
	if err != nil {
		return FleetGrantRun{}, err
	}
	if activation.SubmissionID != "" {
		if err := linkOperatorActionOperation(tx, activation.SubmissionID, "", run.ID); err != nil {
			return FleetGrantRun{}, err
		}
	}
	if err := recordUnitDeliveryAttempt(tx, run.ID, activation.Digest); err != nil {
		return FleetGrantRun{}, err
	}
	return run, tx.Commit()
}

// admitUnitActivation runs before anything is queued, so automatic admission
// sees only work that already existed.
func admitUnitActivation(tx *sql.Tx, activation UnitActivation, deployment, unit, desiredSHA string) error {
	if activation.Digest == "" || deployment == "" || unit == "" || desiredSHA == "" {
		return errors.New("unit activation identity is incomplete")
	}
	if activation.Automatic {
		if activation.SubmissionID != "" {
			return errors.New("automatic unit activation cannot link an operator review")
		}
		return checkAutomaticActivation(tx, deployment, unit, desiredSHA, activation.WorkStamp)
	}
	if activation.SubmissionID != "" {
		return validateOperatorActionSubmission(tx, activation.SubmissionID)
	}
	return nil
}

// checkAutomaticFleetParticipants refuses an automatic run past work that began
// while its providers were prepared: every participant's deployment and target
// lane must be idle, and every provider payload must still name the provider's
// effective accepted revision, which for a frozen provider is its freeze.
func checkAutomaticFleetParticipants(tx *sql.Tx, participants []FleetGrantParticipantSpec, providerWork map[string]string) error {
	for _, participant := range participants {
		if err := checkDeliveryIdle(tx, participant.Deployment, participant.TargetID); err != nil {
			return err
		}
		if participant.Role != FleetRoleProvider {
			continue
		}
		stamp, err := unitDeliveryWorkStamp(tx, participant.Deployment)
		if err != nil {
			return err
		}
		if stamp != providerWork[participant.Deployment] {
			return ErrConflict
		}
		var body activationPayload
		if json.Unmarshal([]byte(participant.Payload), &body) != nil ||
			body.Deployment != participant.Deployment || body.Unit != participant.Unit {
			return fmt.Errorf("fleet participant %s/%s payload names another unit", participant.Deployment, participant.Unit)
		}
		var effective, state string
		err = tx.QueryRow(`SELECT COALESCE(u.freeze_revision, r.commit_sha), u.state FROM units u
			JOIN deployments d ON d.id = u.deployment_id JOIN deployment_revisions r ON r.id = d.desired_revision_id
			WHERE d.name = ? AND u.name = ?`, participant.Deployment, participant.Unit).Scan(&effective, &state)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrConflict
		}
		if err != nil {
			return err
		}
		if effective != body.DesiredSHA || state != UnitActive {
			return ErrConflict
		}
	}
	return nil
}

// checkDeliveryIdle uses the same busy boundary as scheduling and diagnostics
// inside the transaction that admits automatic work.
func checkDeliveryIdle(tx *sql.Tx, deployment, targetID string) error {
	blocker, err := unitDeliveryBlocker(tx, deployment, targetID, "")
	if err != nil {
		return err
	}
	if blocker != "" {
		return ErrBusy
	}
	return nil
}

func recordUnitDeliveryAttempt(tx *sql.Tx, id, digest string) error {
	_, err := tx.Exec(`INSERT INTO unit_delivery_attempts (attempt_id, digest) VALUES (?, ?)`, id, digest)
	return err
}
