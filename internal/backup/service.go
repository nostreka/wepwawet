// Package backup resolves and queues configured backup captures independently
// of the CLI or browser surface.
package backup

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/nostreka/wepwawet/internal/backuppolicy"
	"github.com/nostreka/wepwawet/internal/contract"
	"github.com/nostreka/wepwawet/internal/store"
	"github.com/nostreka/wepwawet/internal/target"
)

type Service struct {
	Store *store.Store
}

type Request struct {
	Deployment string
	Unit       string
	Backup     string
	Source     string
	Target     string
}

// Plan is one value-free capture resolved from current accepted state.
type Plan struct {
	Request      Request
	Subject      string
	Target       string
	EffectiveSHA string
	Volume       string
	Database     string
	Policy       string
	Consistency  string
	Destinations []string
	References   []target.PointReference
	Blockers     []string
	payload      target.BackupPayload
}

// Resolve reads one declared deployment coverage or configured platform source.
// It never compiles an activation, reserves resources or queues work.
func (s *Service) Resolve(_ context.Context, request Request) (Plan, error) {
	if request.Source != "" {
		return s.resolveSource(request)
	}
	return s.resolveCoverage(request)
}

func (s *Service) resolveCoverage(request Request) (Plan, error) {
	if request.Deployment == "" || request.Unit == "" || request.Backup == "" || request.Target != "" {
		return Plan{}, errors.New("backup coverage needs deployment, unit and backup")
	}
	placed, desiredSHA, err := s.Store.UnitPlacement(request.Deployment, request.Unit)
	if err != nil {
		return Plan{}, err
	}
	effectiveSHA := desiredSHA
	if placed.Freeze != nil {
		effectiveSHA = placed.Freeze.Revision
	}
	plan := Plan{
		Request: request, Subject: request.Deployment + "/" + request.Unit + "/" + request.Backup,
		Target: placed.Target, EffectiveSHA: effectiveSHA,
		Destinations: append([]string(nil), target.Destinations...),
	}
	if placed.State != store.UnitActive {
		plan.Blockers = append(plan.Blockers, "unit is not active")
	}
	if !placed.LiveSHA.Valid {
		plan.Blockers = append(plan.Blockers, "unit is not live on its desired revision")
	}
	if len(plan.Blockers) != 0 {
		return plan, nil
	}
	if _, err := s.checkTarget(&plan, placed.Target); err != nil {
		return Plan{}, err
	}
	if len(plan.Blockers) != 0 {
		return plan, nil
	}
	declaration, matches, err := s.Store.UnitBackupCoverage(request.Deployment, request.Unit, effectiveSHA, placed.LiveSHA.String, request.Backup)
	if err != nil {
		return Plan{}, err
	}
	if !matches {
		plan.Blockers = append(plan.Blockers, "unit is not live on its desired revision")
		return plan, nil
	}
	plan.Volume = declaration.SourceVolume
	plan.Database = declaration.SourceDatabase
	plan.Policy = declaration.Policy
	plan.Consistency = declaration.Consistency
	plan.Destinations = backuppolicy.PolicyDestinations(declaration.Policy)
	if declaration.Policy == contract.PolicyNone {
		plan.Blockers = append(plan.Blockers, "backup declaration has policy none")
	}
	plan.payload = target.BackupPayload{
		Deployment: request.Deployment, Unit: request.Unit, Backup: request.Backup,
		Volume: declaration.SourceVolume, Database: declaration.SourceDatabase,
		Policy: declaration.Policy, Consistency: declaration.Consistency,
		DesiredSHA: effectiveSHA, Destinations: append([]string(nil), plan.Destinations...),
	}
	return plan, nil
}

func (s *Service) resolveSource(request Request) (Plan, error) {
	if request.Source == "" || request.Target == "" || request.Deployment != "" || request.Unit != "" || request.Backup != "" {
		return Plan{}, errors.New("platform backup source needs source and target only")
	}
	if !target.ValidBackupSource(request.Source) {
		return Plan{}, fmt.Errorf("unknown backup source %s", request.Source)
	}
	plan := Plan{Request: request, Subject: "source/" + request.Source, Target: request.Target,
		Policy: contract.PolicyStandard, Destinations: append([]string(nil), target.Destinations...)}
	tgt, err := s.checkTarget(&plan, request.Target)
	if err != nil {
		return Plan{}, err
	}
	module, err := s.Store.ActiveBackupModule()
	if err != nil {
		plan.Blockers = append(plan.Blockers, "no active backup module records this source")
	} else {
		var observed map[string]string
		if json.Unmarshal([]byte(module.ObservedJSON), &observed) != nil {
			plan.Blockers = append(plan.Blockers, "the active backup module has unusable observed state")
		} else if !targetInFleet(observed, request.Target) {
			plan.Blockers = append(plan.Blockers, "target is not in the active backup fleet")
		}
	}
	declared := false
	for _, source := range tgt.ProviderFacts.Backup.Foundations {
		declared = declared || source == request.Source
	}
	if !declared {
		plan.Blockers = append(plan.Blockers, "target does not declare this backup source")
	}
	if request.Source == target.SourceRecoverySeed {
		plan.References, err = SeedReferences(s.Store, time.Time{})
		if err != nil {
			plan.Blockers = append(plan.Blockers, "a complete foundation set is not available")
		}
	}
	plan.payload = target.BackupPayload{Source: request.Source, Policy: contract.PolicyStandard,
		Destinations: append([]string(nil), target.Destinations...), References: plan.References}
	return plan, nil
}

func (s *Service) checkTarget(plan *Plan, targetID string) (store.Target, error) {
	tgt, err := s.Store.TargetByID(targetID)
	if err != nil {
		return store.Target{}, err
	}
	allowed, err := s.Store.TargetHasCapability(targetID, target.BackupCapability)
	if err != nil {
		return store.Target{}, err
	}
	if !allowed {
		plan.Blockers = append(plan.Blockers, "target is not approved for backup")
	}
	fresh := false
	if tgt.LastSeenAt.Valid {
		seen, parseErr := time.Parse(time.RFC3339Nano, tgt.LastSeenAt.String)
		fresh = parseErr == nil && time.Since(seen) < 5*time.Minute
	}
	if !fresh {
		plan.Blockers = append(plan.Blockers, "target has not reported an authenticated heartbeat recently")
	}
	return tgt, nil
}

// Queue queues a normally resolved plan. Callers must refuse plans with blockers.
func (s *Service) Queue(plan Plan) (store.Operation, error) {
	if len(plan.Blockers) != 0 {
		return store.Operation{}, store.ErrOperatorActionBlocked
	}
	encoded, err := json.Marshal(plan.payload)
	if err != nil {
		return store.Operation{}, err
	}
	return s.Store.QueueOperationPayload(plan.Target, target.OpBackupRun, string(encoded))
}

// QueueReviewed atomically revalidates and links the reviewed submission.
func (s *Service) QueueReviewed(plan Plan, submissionID string) (store.Operation, error) {
	if len(plan.Blockers) != 0 {
		return store.Operation{}, store.ErrOperatorActionBlocked
	}
	encoded, err := json.Marshal(plan.payload)
	if err != nil {
		return store.Operation{}, err
	}
	return s.Store.QueueOperatorActionOperation(submissionID, plan.Target, "", target.OpBackupRun, string(encoded))
}

func targetInFleet(observed map[string]string, targetID string) bool {
	for _, host := range strings.Split(observed["brokers"], ",") {
		if strings.TrimSpace(host) == targetID {
			return true
		}
	}
	return false
}

// SeedReferences resolves the newest complete point for every foundation source.
// Automatic publication waits for the current daily round. An explicit recovery
// request can still use the latest complete set while a new round is in flight.
func SeedReferences(database *store.Store, daily time.Time) ([]target.PointReference, error) {
	var references []target.PointReference
	for _, source := range target.FoundationSources {
		point, err := database.LatestSucceededSourcePoint(source)
		if errors.Is(err, store.ErrNotFound) {
			return nil, fmt.Errorf("no %s point has been written to both destinations", source)
		}
		if err != nil {
			return nil, err
		}
		if !daily.IsZero() {
			// A manual replacement after a failed daily capture also qualifies.
			at := point.NominalAt
			if point.RunKind == target.KindManual {
				at = point.StartedAt
			}
			when, err := time.Parse(time.RFC3339, at)
			if err != nil || when.Before(daily) {
				return nil, fmt.Errorf("waiting for %s in the current daily foundation set", source)
			}
		}
		reference := target.PointReference{Source: source, Point: point.PointID}
		for _, destination := range point.Destinations {
			reference.Destinations = append(reference.Destinations, target.ReferenceSnapshot{
				Destination: destination.Destination, Snapshot: destination.Snapshot,
			})
		}
		for _, component := range point.Components {
			reference.Components = append(reference.Components, target.ComponentResult{
				Component: component.Component, Format: component.Format, Artifact: component.Artifact,
				Outcome: component.Outcome, CapturedAt: component.CapturedAt, SizeBytes: component.SizeBytes,
				SHA256: component.SHA256, Validation: component.Validation, Category: component.Category,
			})
		}
		if err := reference.Validate(); err != nil {
			return nil, fmt.Errorf("%s point %s is not a complete reference: %w", source, point.PointID, err)
		}
		references = append(references, reference)
	}
	return references, nil
}
