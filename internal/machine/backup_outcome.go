package machine

import (
	"encoding/json"
	"errors"
	"log/slog"
	"time"

	"github.com/nostreka/wepwawet/internal/store"
	"github.com/nostreka/wepwawet/internal/target"
)

// scheduleGrace is how late a centrally planned capture may start past its
// planned moment before its point is recorded as delayed.
const scheduleGrace = time.Minute

// recordBackupOutcome writes the durable facts of one terminal backup-family
// operation: a capture records its point on both outcomes, so a capture that
// reached one destination still leaves that destination's snapshot
// discoverable; a read-back records verification only when the tree it
// materialized was the recorded snapshot and passed its proof.
func (s *Server) recordBackupOutcome(op store.Operation, status, raw string) error {
	return RecordBackupOutcome(s.store, s.log, op, status, raw)
}

// RecordBackupOutcome is the one recording path for a terminal backup
// operation, shared by the machine API and the synthetic exercise of the
// recovery-root ceremony, so an exercised read-back is recorded exactly as a
// broker's would be. Rejection envelopes never claim a capture.
func RecordBackupOutcome(database *store.Store, log *slog.Logger, op store.Operation, status, raw string) error {
	switch op.Type {
	case target.OpBackupRun:
		reported, err := target.ValidateBackupStep(op.Step.Payload, op.ID, status, raw)
		if err != nil {
			if status == store.StatusFailed {
				if _, rejected := target.DecodeRejectedPayload(raw); rejected == nil {
					return nil
				}
			}
			return err
		}
		var queued target.BackupPayload
		if err := json.Unmarshal([]byte(op.Step.Payload), &queued); err != nil {
			return errors.New("the queued backup payload is unusable")
		}
		point := backupPointOf(op.TargetID, queued, reported)
		stored, err := database.RecordBackupPoint(point)
		switch {
		case errors.Is(err, store.ErrBackupPointConflict), errors.Is(err, store.ErrInvalidBackupPoint):
			// Neither refusal can converge by redelivery, and withholding the
			// acknowledgement would hold the target's only mutating lane open
			// for ever. Record the refusal instead and leave the stored point
			// exactly as it is.
			log.Error("backup point refused", "target", op.TargetID,
				"point", point.PointID, "error", err)
			return nil
		case err != nil:
			return err
		case stored:
			log.Info("backup point recorded", "target", op.TargetID,
				"point", point.PointID, "source", point.Source, "outcome", point.Outcome,
				"destinations", len(point.Destinations))
		}
		return nil
	case target.OpBackupReadback:
		if status != store.StatusSucceeded {
			return nil
		}
		reported, err := target.ValidateReadbackStep(op.Step.Payload, status, raw)
		if err != nil {
			return nil
		}
		verified, err := database.RecordBackupVerification(reported.Point, reported.Destination,
			reported.Snapshot, reported.ManifestSHA256, time.Now().UTC().Format(time.RFC3339))
		if err != nil {
			return err
		}
		if !verified {
			// The read-back ran but produced something other than this point.
			// That is a finding the operator must see, never a reason to keep
			// asking the target to report it again.
			log.Error("backup read-back did not reproduce its point", "target", op.TargetID,
				"point", reported.Point, "destination", reported.Destination)
			return nil
		}
		log.Info("backup point reproduced", "target", op.TargetID, "point", reported.Point,
			"destination", reported.Destination)
		return nil
	default:
		return nil
	}
}

// backupPointOf turns one validated capture result into the stored point. A
// centrally planned foundation capture carries its nominal event; its timing
// is judged against the planned moment the control plane queued it for.
func backupPointOf(targetID string, queued target.BackupPayload, reported target.BackupResult) store.BackupPoint {
	point := store.BackupPoint{
		PointID: reported.Point, TargetID: targetID, Deployment: reported.Deployment,
		Unit: reported.Unit, Backup: reported.Backup, Volume: reported.Volume,
		Database: reported.Database, Source: reported.Source, Policy: reported.Policy,
		DesiredSHA: queued.DesiredSHA, RunKind: reported.Kind,
		Outcome: reported.Outcome, Category: reported.Category,
		StartedAt: reported.StartedAt, CompletedAt: reported.CompletedAt,
		Generation: reported.Generation, ManifestSHA256: reported.ManifestSHA256,
		RootOfTrustSHA256: reported.RootOfTrustSHA256, Synthetic: reported.Synthetic,
	}
	if reported.Kind == target.KindScheduled {
		point.NominalAt = queued.NominalAt
		point.Timing = "on-time"
		planned, err := time.Parse(time.RFC3339, queued.PlannedAt)
		started, startErr := time.Parse(time.RFC3339, reported.StartedAt)
		if err == nil && startErr == nil && started.After(planned.Add(scheduleGrace)) {
			point.Timing = "delayed"
		}
	}
	for _, destination := range reported.Destinations {
		point.Destinations = append(point.Destinations, store.BackupPointDestination{
			Destination: destination.Destination, Outcome: destination.Outcome,
			Snapshot: destination.Snapshot, Category: destination.Category,
		})
	}
	for _, component := range reported.Components {
		point.Components = append(point.Components, store.BackupPointComponent{
			Component: component.Component, Format: component.Format, Artifact: component.Artifact,
			Outcome: component.Outcome, CapturedAt: component.CapturedAt, SizeBytes: component.SizeBytes,
			SHA256: component.SHA256, Validation: component.Validation, Category: component.Category,
		})
	}
	for _, reference := range queued.References {
		point.References = append(point.References, store.BackupPointReference{
			Source: reference.Source, Point: reference.Point,
		})
	}
	return point
}
