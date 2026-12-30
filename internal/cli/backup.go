package cli

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"strings"
	"time"

	backupdomain "github.com/nostreka/wepwawet/internal/backup"
	"github.com/nostreka/wepwawet/internal/backuppolicy"
	"github.com/nostreka/wepwawet/internal/contract"
	"github.com/nostreka/wepwawet/internal/store"
	"github.com/nostreka/wepwawet/internal/target"
)

const backupUsage = "usage: wepwawet backup <run|points|readback>"

// runBackup owns the operator surface of the one backup-point subsystem:
// manual captures of deployment coverage and platform sources, the recorded
// points, and one bounded read-back from exactly one destination.
func runBackup(args []string, stdout io.Writer) error {
	if len(args) == 0 {
		return errors.New(backupUsage)
	}
	switch args[0] {
	case "run":
		return runBackupRun(args[1:], stdout)
	case "points":
		return runBackupPoints(args[1:], stdout)
	case "readback":
		return runBackupReadback(args[1:], stdout)
	default:
		return errors.New(backupUsage)
	}
}

// runBackupRun queues one manual capture. Nothing executes centrally: the
// target daemon claims the operation and talks to its own root broker. A
// manual point always writes both standard destinations.
func runBackupRun(args []string, stdout io.Writer) error {
	flags := flag.NewFlagSet("backup run", flag.ContinueOnError)
	deployment := flags.String("deployment", "", "deployment identity")
	unit := flags.String("unit", "", "unit to back up")
	declaration := flags.String("backup", "", "backup declaration id")
	source := flags.String("source", "", "platform source id")
	targetFlag := flags.String("target", "", "target that declares the platform source")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if *source != "" {
		if *deployment != "" || *unit != "" || *declaration != "" {
			return errors.New("--source names a platform source; it takes no deployment coverage")
		}
		if *targetFlag == "" {
			return errors.New("--source needs --target")
		}
		return runSourceBackup(*source, *targetFlag, stdout)
	}
	if *deployment == "" || *unit == "" || *declaration == "" {
		return errors.New("--deployment, --unit and --backup are required")
	}
	database, err := openStore()
	if err != nil {
		return err
	}
	defer database.Close()

	service := &backupdomain.Service{Store: database}
	plan, err := service.Resolve(context.Background(), backupdomain.Request{
		Deployment: *deployment, Unit: *unit, Backup: *declaration,
	})
	if err != nil {
		return err
	}
	if len(plan.Blockers) != 0 {
		return errors.New(strings.Join(plan.Blockers, "; "))
	}
	queued, err := service.Queue(plan)
	if err != nil {
		return err
	}
	fmt.Fprintf(stdout, "backup_run=%s target=%s status=%s deployment=%s unit=%s backup=%s %s policy=%s consistency=%s\n",
		queued.ID, queued.TargetID, queued.Status, *deployment, *unit,
		*declaration, coverageSource(plan.Volume, plan.Database), plan.Policy, plan.Consistency)
	return nil
}

// coverageSource names what one declaration covers, value-free: exactly one of
// a logical Compose volume and an imported database alias.
func coverageSource(volume, database string) string {
	if database != "" {
		return "database=" + database
	}
	return "volume=" + volume
}

// runSourceBackup queues one manual capture of a platform source on the
// target that declares it. A recovery-seed capture binds the newest
// foundation set both repositories hold completely.
func runSourceBackup(source, targetID string, stdout io.Writer) error {
	if !target.ValidBackupSource(source) {
		return fmt.Errorf("unknown backup source %s", source)
	}
	database, err := openStore()
	if err != nil {
		return err
	}
	defer database.Close()
	service := &backupdomain.Service{Store: database}
	plan, err := service.Resolve(context.Background(), backupdomain.Request{Source: source, Target: targetID})
	if err != nil {
		return err
	}
	if len(plan.Blockers) != 0 {
		return errors.New(strings.Join(plan.Blockers, "; "))
	}
	queued, err := service.Queue(plan)
	if err != nil {
		return err
	}
	fmt.Fprintf(stdout, "backup_run=%s target=%s status=%s source=%s destinations=%s\n",
		queued.ID, queued.TargetID, queued.Status, source, strings.Join(target.Destinations, ","))
	for _, reference := range plan.References {
		fmt.Fprintf(stdout, "  reference source=%s point=%s\n", reference.Source, reference.Point)
	}
	return nil
}

func queueSourceBackup(database *store.Store, targetID string, payload target.BackupPayload) (store.Operation, error) {
	encoded, err := json.Marshal(payload)
	if err != nil {
		return store.Operation{}, err
	}
	return database.QueueOperationPayload(targetID, target.OpBackupRun, string(encoded))
}

func declaresSource(tgt store.Target, source string) bool {
	for _, declared := range tgt.ProviderFacts.Backup.Foundations {
		if declared == source {
			return true
		}
	}
	return false
}

// runBackupPoints lists recorded points newest first. Every destination and
// component is printed on its own line: a point that reached one repository
// and not the other must read as exactly that, never as a copy count.
func runBackupPoints(args []string, stdout io.Writer) error {
	flags := flag.NewFlagSet("backup points", flag.ContinueOnError)
	source := flags.String("source", "", "filter by platform source")
	deployment := flags.String("deployment", "", "filter by deployment")
	unit := flags.String("unit", "", "filter by unit")
	declaration := flags.String("backup", "", "filter by backup declaration")
	limit := flags.Int("limit", 20, "newest points to print (0 for all)")
	if err := flags.Parse(args); err != nil {
		return err
	}
	database, err := openStore()
	if err != nil {
		return err
	}
	defer database.Close()
	points, err := database.BackupPoints(store.BackupPointFilter{
		Source: *source, Deployment: *deployment, Unit: *unit, Backup: *declaration, Limit: *limit,
	})
	if err != nil {
		return err
	}
	for _, point := range points {
		writeBackupPoint(stdout, point)
	}
	return nil
}

func writeBackupPoint(stdout io.Writer, point store.BackupPoint) {
	line := fmt.Sprintf("backup_point=%s target=%s %s kind=%s outcome=%s started_at=%s completed_at=%s",
		point.PointID, point.TargetID, pointIdentity(point), point.RunKind, point.Outcome,
		point.StartedAt, point.CompletedAt)
	if point.RunKind == target.KindScheduled {
		line += fmt.Sprintf(" nominal_at=%s timing=%s", point.NominalAt, point.Timing)
	}
	if point.Category != "" {
		line += " error_category=" + point.Category
	}
	fmt.Fprintln(stdout, line)
	if point.Generation != "" {
		fmt.Fprintf(stdout, "  seed generation=%s manifest=%s root_of_trust=%s synthetic=%t\n",
			point.Generation, point.ManifestSHA256, point.RootOfTrustSHA256, point.Synthetic)
	}
	for _, reference := range point.References {
		fmt.Fprintf(stdout, "  reference source=%s point=%s\n", reference.Source, reference.Point)
	}
	for _, destination := range point.Destinations {
		line := fmt.Sprintf("  destination=%s outcome=%s", destination.Destination, destination.Outcome)
		if destination.Snapshot != "" {
			line += " snapshot=" + destination.Snapshot
		}
		if destination.Category != "" {
			line += " error_category=" + destination.Category
		}
		if destination.VerifiedAt != "" {
			line += " reproduced_at=" + destination.VerifiedAt
		}
		fmt.Fprintln(stdout, line)
	}
	writeComponents(stdout, point.Components)
}

func pointIdentity(point store.BackupPoint) string {
	if point.Source != "" {
		return "source=" + point.Source
	}
	return fmt.Sprintf("deployment=%s unit=%s backup=%s %s", point.Deployment, point.Unit,
		point.Backup, coverageSource(point.Volume, point.Database))
}

func writeComponents(stdout io.Writer, components []store.BackupPointComponent) {
	for _, component := range components {
		line := fmt.Sprintf("  component=%s format=%s artifact=%s outcome=%s validation=%s",
			component.Component, component.Format, component.Artifact, component.Outcome, component.Validation)
		if component.CapturedAt != "" {
			line += fmt.Sprintf(" captured_at=%s bytes=%d sha256=%s",
				component.CapturedAt, component.SizeBytes, component.SHA256)
		}
		if component.Category != "" {
			line += " stale=true error_category=" + component.Category
		}
		fmt.Fprintln(stdout, line)
	}
}

// recordedConsistency reports the consistency mode the point was captured
// under, read from the immutable coverage of the exact revision it names. The
// read-back does not interpret the mode — it materializes a recorded snapshot
// and counts what came out — but the request carries the declaration's own
// identity rather than an assumed one. A revision that is no longer stored
// leaves the well-formed default.
func recordedConsistency(database *store.Store, point store.BackupPoint) string {
	declaration, err := database.RevisionBackupCoverage(point.Deployment, point.DesiredSHA, point.Backup)
	if err != nil || !contract.ValidVolumeConsistency(declaration.Consistency) {
		return contract.ConsistencyLive
	}
	return declaration.Consistency
}

// readbackWait bounds how long a read-back command waits for central to
// commit the destination's durable reproduction proof. The operation reaches
// its terminal state one step before that proof is written, so reading the
// point once would race the writer and could call a real reproduction unproved.
const readbackWait = time.Minute

// A read-back may extract for twelve hours. Allow the broker response and
// central report to finish instead of reusing the shorter database wait.
const readbackOperationWait = backuppolicy.CaptureTimeout + 2*time.Minute

// runBackupReadback reads one recorded point back from exactly one destination
// into that destination's own bounded scratch tree on the target that captured
// it. Proving both destinations means running this twice, once each, which is
// what keeps one repository from ever standing in for the other.
func runBackupReadback(args []string, stdout io.Writer) error {
	flags := flag.NewFlagSet("backup readback", flag.ContinueOnError)
	pointFlag := flags.String("point", "", "recorded backup point identity")
	destination := flags.String("destination", "", "single destination to read back")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if *pointFlag == "" || *destination == "" {
		return errors.New("--point and --destination are required")
	}
	if !target.ValidDestination(*destination) {
		return fmt.Errorf("unknown destination %s", *destination)
	}
	database, err := openStore()
	if err != nil {
		return err
	}
	defer database.Close()
	point, err := database.BackupPointByID(*pointFlag)
	if errors.Is(err, store.ErrNotFound) {
		return fmt.Errorf("no recorded backup point %s", *pointFlag)
	}
	if err != nil {
		return err
	}
	recorded, err := destinationHoldsPoint(point, *destination)
	if err != nil {
		return err
	}
	if _, err := requireBackupCapableTarget(database, point.TargetID); err != nil {
		return err
	}
	payload := target.BackupPayload{
		Deployment: point.Deployment, Unit: point.Unit, Backup: point.Backup,
		Volume: point.Volume, Database: point.Database, Source: point.Source,
		Policy: point.Policy, RunID: point.PointID,
		RestoreDestination: recorded.Destination, RestoreSnapshot: recorded.Snapshot,
	}
	if point.Volume != "" {
		payload.Consistency = recordedConsistency(database, point)
	}
	encoded, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	queued, err := database.QueueOperationPayload(point.TargetID, target.OpBackupReadback, string(encoded))
	if err != nil {
		return err
	}
	fmt.Fprintf(stdout, "backup_readback=%s target=%s status=%s point=%s destination=%s snapshot=%s\n",
		queued.ID, queued.TargetID, queued.Status, point.PointID, *destination, recorded.Snapshot)
	final, err := waitForOperation(database, queued.ID, readbackOperationWait)
	if err != nil {
		return err
	}
	if final.Status == store.StatusFailed {
		if rejected, err := target.DecodeRejectedPayload(final.Step.Result); err == nil {
			return fmt.Errorf("the target rejected the read-back: %s", rejected.Reason)
		}
	}
	reported, err := target.ValidateReadbackStep(string(encoded), final.Status, final.Step.Result)
	if err != nil {
		return fmt.Errorf("the recorded read-back result failed validation: %w", err)
	}
	if reported.Outcome != store.StatusSucceeded {
		for _, component := range reported.Components {
			if component.Outcome != store.StatusSucceeded {
				fmt.Fprintf(stdout, "readback_component=%s stale=true\n", component.Component)
			}
		}
		return fmt.Errorf("the recorded read-back failed: %s", reported.Category)
	}
	fmt.Fprintf(stdout, "readback_tree=%s/%s/%s\n", target.DefaultScratchRoot, *destination, point.PointID)
	fmt.Fprintf(stdout, "readback_scratch=retained retention=48h hold_on_target=%s release_after_use=true\n", point.TargetID)
	fmt.Fprintf(stdout, "readback_hold=sudo wepwawet backup-scratch hold --point %s --destination %s\n", point.PointID, *destination)
	fmt.Fprintf(stdout, "readback_release=sudo wepwawet backup-scratch release --point %s --destination %s\n", point.PointID, *destination)
	line := fmt.Sprintf("readback_outcome=%s files=%d bytes=%d snapshot=%s",
		reported.Outcome, reported.Files, reported.Bytes, reported.Snapshot)
	if reported.ManifestSHA256 != "" {
		line += " manifest=" + reported.ManifestSHA256
	}
	fmt.Fprintln(stdout, line)
	for _, component := range reported.Components {
		fmt.Fprintf(stdout, "readback_component=%s outcome=%s sha256=%s\n",
			component.Component, component.Outcome, component.SHA256)
	}
	// The broker proved the tree against its source-specific check; the
	// durable record proves it was this point's recorded snapshot and, for a
	// seed, the manifest its publication recorded.
	verifiedAt, err := awaitReadbackProof(database, point.PointID, *destination, readbackWait)
	if err != nil {
		return err
	}
	if verifiedAt == "" {
		fmt.Fprintln(stdout, "readback_reproduced=false")
		return fmt.Errorf("central recorded no reproduction of backup point %s from %s", point.PointID, *destination)
	}
	fmt.Fprintf(stdout, "readback_reproduced=true reproduced_at=%s\n", verifiedAt)
	fmt.Fprintln(stdout, "readback_next=read back the other destination separately; one repository never proves the other")
	return nil
}

// destinationHoldsPoint refuses a read-back the record cannot support: a
// destination the capture never wrote, or one whose own write failed. The
// peer's success is not transferable.
func destinationHoldsPoint(point store.BackupPoint, destination string) (store.BackupPointDestination, error) {
	for _, recorded := range point.Destinations {
		if recorded.Destination != destination {
			continue
		}
		if recorded.Outcome != store.StatusSucceeded || recorded.Snapshot == "" {
			return store.BackupPointDestination{},
				fmt.Errorf("backup point %s was not written to %s", point.PointID, destination)
		}
		return recorded, nil
	}
	return store.BackupPointDestination{},
		fmt.Errorf("backup point %s records no %s destination", point.PointID, destination)
}

func awaitReadbackProof(database *store.Store, pointID, destination string, timeout time.Duration) (string, error) {
	deadline := time.Now().Add(timeout)
	for {
		point, err := database.BackupPointByID(pointID)
		if err != nil {
			return "", err
		}
		for _, recorded := range point.Destinations {
			if recorded.Destination == destination && recorded.VerifiedAt != "" {
				return recorded.VerifiedAt, nil
			}
		}
		if !time.Now().Before(deadline) {
			return "", nil
		}
		time.Sleep(time.Second)
	}
}

// foundationEvery is the control plane's planning cadence for platform
// sources. A capture that becomes due between ticks starts on the next one.
const foundationEvery = time.Minute

// reconcileFoundations plans platform-source captures from the applied
// standard policy on every backup-capable target that declares them, and
// publishes the recovery seed once a complete daily foundation set exists
// that the newest seed does not yet reference.
func reconcileFoundations(ctx context.Context, database *store.Store, log *slog.Logger) {
	planner := &foundationPlanner{database: database, log: log, reasons: map[string]string{}}
	planner.tick(time.Now())
	ticker := time.NewTicker(foundationEvery)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			planner.tick(time.Now())
		}
	}
}

type foundationPlanner struct {
	database *store.Store
	log      *slog.Logger
	// reasons remembers why a source is waiting so a standing condition is
	// logged once, not every minute.
	reasons map[string]string
}

func (p *foundationPlanner) waiting(key, reason string) {
	if p.reasons[key] == reason {
		return
	}
	p.reasons[key] = reason
	p.log.Warn("foundation planning waiting", "source", key, "reason", reason)
}

func (p *foundationPlanner) tick(now time.Time) {
	catalog, err := p.database.BackupPolicyCatalog()
	if errors.Is(err, store.ErrNotFound) {
		p.waiting("catalog", "no backup policy catalog is applied")
		return
	}
	if err != nil {
		p.log.Warn("foundation planning failed", "error", err)
		return
	}
	delete(p.reasons, "catalog")
	var captures []store.BackupPolicyCapture
	for _, policy := range catalog.Policies {
		if policy.Name == backuppolicy.StandardPolicy {
			captures = policy.Captures
		}
	}
	targets, err := p.database.ListTargets()
	if err != nil {
		p.log.Warn("foundation planning failed", "error", err)
		return
	}
	pending, err := pendingSourceOperations(p.database)
	if err != nil {
		p.log.Warn("foundation planning failed", "error", err)
		return
	}
	for _, tgt := range targets {
		if len(tgt.ProviderFacts.Backup.Foundations) == 0 || !freshHeartbeat(tgt, now) {
			continue
		}
		allowed, err := p.database.TargetHasCapability(tgt.ID, target.BackupCapability)
		if err != nil || !allowed {
			p.waiting(tgt.ID, "the target is not approved for backup")
			continue
		}
		delete(p.reasons, tgt.ID)
		for _, source := range tgt.ProviderFacts.Backup.Foundations {
			if source == target.SourceRecoverySeed {
				for _, capture := range captures {
					if capture.Name == backuppolicy.CaptureDaily {
						p.planSeed(tgt.ID, capture.Schedule, now, pending)
					}
				}
				continue
			}
			if !target.ValidBackupSource(source) {
				continue
			}
			p.planFoundation(tgt.ID, source, captures, now, pending)
		}
	}
}

func freshHeartbeat(tgt store.Target, now time.Time) bool {
	if !tgt.LastSeenAt.Valid {
		return false
	}
	seen, err := time.Parse(time.RFC3339Nano, tgt.LastSeenAt.String)
	return err == nil && now.Sub(seen) < 5*time.Minute
}

// pendingSourceOperations lists the platform-source captures already queued
// or running, keyed by target, source and nominal event.
func pendingSourceOperations(database *store.Store) (map[string]bool, error) {
	operations, err := database.OpenBackupOperations(target.OpBackupRun)
	if err != nil {
		return nil, err
	}
	pending := map[string]bool{}
	for _, op := range operations {
		var queued target.BackupPayload
		if json.Unmarshal([]byte(op.Step.Payload), &queued) != nil || queued.Source == "" {
			continue
		}
		pending[op.TargetID+"|"+queued.Source+"|"+queued.NominalAt] = true
	}
	return pending, nil
}

// planFoundation queues the capture of every catalog event that is due and
// not yet recorded for this source on this target. Each event receives one
// deterministic jitter inside its randomized-delay window, exactly as a
// target-local application schedule does.
func (p *foundationPlanner) planFoundation(targetID, source string, captures []store.BackupPolicyCapture,
	now time.Time, pending map[string]bool) {
	for _, capture := range captures {
		schedule, err := backuppolicy.ParseSchedule(capture.Schedule)
		if err != nil {
			p.waiting(source, "the applied schedule is not runnable")
			return
		}
		window, err := backuppolicy.ParseDelay(capture.RandomizedDelay)
		if err != nil {
			p.waiting(source, "the applied delay is not runnable")
			return
		}
		nominal, ok := lastNominal(schedule, now)
		if !ok {
			continue
		}
		planned := nominal.Add(target.Jitter(targetID+"/"+source+"/"+capture.Name, nominal, window))
		if now.Before(planned) {
			continue
		}
		nominalAt := nominal.UTC().Format(time.RFC3339)
		if pending[targetID+"|"+source+"|"+nominalAt] {
			continue
		}
		recorded, err := p.database.HasBackupPointAt(targetID, source, nominalAt)
		if err != nil || recorded {
			continue
		}
		queued, err := queueSourceBackup(p.database, targetID, target.BackupPayload{
			Source: source, Policy: contract.PolicyStandard, Capture: capture.Name,
			NominalAt: nominalAt, PlannedAt: planned.UTC().Format(time.RFC3339),
			Destinations: append([]string(nil), capture.Destinations...),
		})
		if errors.Is(err, store.ErrBusy) {
			return
		}
		if err != nil {
			p.log.Warn("foundation capture not queued", "target", targetID, "source", source, "error", err)
			return
		}
		pending[targetID+"|"+source+"|"+nominalAt] = true
		p.log.Info("foundation capture queued", "target", targetID, "source", source,
			"capture", capture.Name, "nominal_at", nominalAt, "operation", queued.ID)
	}
}

// lastNominal is the newest calendar occurrence at or before now.
func lastNominal(schedule backuppolicy.Schedule, now time.Time) (time.Time, bool) {
	cursor := now.Add(-48 * time.Hour)
	var last time.Time
	found := false
	for {
		next := schedule.Next(cursor)
		if next.After(now) {
			return last, found
		}
		last, found = next, true
		cursor = next
	}
}

// planSeed publishes the recovery seed when a complete foundation set exists
// that the newest published seed does not reference. An explicit request
// after an important change goes through `backup run --source recovery-seed`.
func (p *foundationPlanner) planSeed(targetID, schedule string, now time.Time, pending map[string]bool) {
	if pending[targetID+"|"+target.SourceRecoverySeed+"|"] {
		return
	}
	calendar, err := backuppolicy.ParseSchedule(schedule)
	if err != nil {
		p.waiting(target.SourceRecoverySeed, err.Error())
		return
	}
	daily, ok := lastNominal(calendar, now)
	if !ok {
		return
	}
	references, err := backupdomain.SeedReferences(p.database, daily)
	if err != nil {
		p.waiting(target.SourceRecoverySeed, err.Error())
		return
	}
	delete(p.reasons, target.SourceRecoverySeed)
	latest, err := p.database.LatestSucceededSourcePoint(target.SourceRecoverySeed)
	if err == nil && sameReferenceSet(latest.References, references) {
		return
	}
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		p.log.Warn("seed planning failed", "error", err)
		return
	}
	queued, err := queueSourceBackup(p.database, targetID, target.BackupPayload{
		Source: target.SourceRecoverySeed, Policy: contract.PolicyStandard,
		Destinations: append([]string(nil), target.Destinations...), References: references,
	})
	if errors.Is(err, store.ErrBusy) {
		return
	}
	if err != nil {
		p.log.Warn("seed capture not queued", "target", targetID, "error", err)
		return
	}
	pending[targetID+"|"+target.SourceRecoverySeed+"|"] = true
	p.log.Info("seed capture queued", "target", targetID, "operation", queued.ID)
}

func sameReferenceSet(recorded []store.BackupPointReference, selected []target.PointReference) bool {
	if len(recorded) != len(selected) {
		return false
	}
	points := map[string]string{}
	for _, reference := range recorded {
		points[reference.Source] = reference.Point
	}
	for _, reference := range selected {
		if points[reference.Source] != reference.Point {
			return false
		}
	}
	return true
}
