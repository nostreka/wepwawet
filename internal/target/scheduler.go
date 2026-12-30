package target

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"time"

	"github.com/nostreka/wepwawet/internal/backuppolicy"
	"github.com/nostreka/wepwawet/internal/contract"
)

const scheduledResultProtocol = 1
const ScheduledResultVersion = scheduledResultProtocol
const scheduleGrace = time.Minute
const maxCoalesceSteps = 4096

// ValidateScheduledResult proves the scheduled envelope contains one complete
// application result for its exact logical destination set.
func ValidateScheduledResult(result ScheduledResult) error {
	destinations := make([]string, 0, len(result.Destinations))
	for _, destination := range result.Destinations {
		destinations = append(destinations, destination.Destination)
	}
	want := []string{"mnemosyne-sftp"}
	if result.Capture == "daily" {
		if result.Policy != contract.PolicyShortSFTP {
			want = append(want, "mnemosyne-b2")
		}
	} else if result.Capture != "frequent" {
		return fmt.Errorf("scheduled backup capture is not valid")
	}
	if len(destinations) != len(want) {
		return fmt.Errorf("scheduled backup destinations do not match the capture")
	}
	for index := range want {
		if destinations[index] != want[index] {
			return fmt.Errorf("scheduled backup destinations do not match the capture")
		}
	}
	request := BackupRequest{
		Version: backupProtocol, Action: ActionCapture,
		Point: result.Point, Kind: KindScheduled, Deployment: result.Deployment,
		Unit: result.Unit, Backup: result.Backup, Volume: result.Volume,
		Database: result.Database, Policy: result.Policy,
		Consistency: result.Consistency, Destinations: destinations,
	}
	application := BackupResult{
		Version: backupProtocol, Point: result.Point, Kind: KindScheduled,
		Deployment: result.Deployment, Unit: result.Unit, Backup: result.Backup,
		Volume: result.Volume, Database: result.Database, Policy: result.Policy,
		Consistency: result.Consistency, Outcome: result.Outcome,
		StartedAt: result.StartedAt, CompletedAt: result.CompletedAt,
		Destinations: result.Destinations, Category: result.Category, Message: result.Message,
	}
	return ValidateBackupResult(application, request)
}

// Scheduler runs destination-aware application captures locally and reports
// their sanitized backup points through the daemon's existing mTLS channel.
type Scheduler struct {
	Journal  *Journal
	Socket   string
	Now      func() time.Time
	Dial     func(string) (net.Conn, error)
	Report   func(ScheduledResult) error
	Log      *slog.Logger
	Jobs     DatabaseJobRuntime
	Issuer   IssuerAuthority
	StateDir string
}

func (s Scheduler) now() time.Time {
	if s.Now == nil {
		return time.Now().UTC()
	}
	return s.Now().UTC()
}

func (s Scheduler) warn(message string, args ...any) {
	if s.Log != nil {
		s.Log.Warn(message, args...)
	}
}

// Pass finishes a claimed capture and starts the due ones.
func (s Scheduler) Pass(ctx context.Context) {
	s.ReportPending()
	if s.resumeClaimed(ctx) {
		s.runDue(ctx)
	}
	s.ReportPending()
}

func (s Scheduler) ReportPending() {
	if s.Report == nil {
		return
	}
	pending, versions, err := s.Journal.PendingResults()
	if err != nil {
		s.warn("scheduled outbox unreadable", "error", err)
		return
	}
	for index, result := range pending {
		if err := s.Report(result); err != nil {
			s.warn("scheduled result not reported", "point", result.Point, "error", err)
			continue
		}
		if err := s.Journal.MarkDelivered(result.Point, versions[index]); err != nil {
			s.warn("scheduled result not acknowledged", "point", result.Point, "error", err)
		}
	}
}

// resumeClaimed finishes the capture a restart or an interrupted broker
// exchange left claimed. It reports false while that capture is still in
// flight, so no other capture starts beside it.
func (s Scheduler) resumeClaimed(ctx context.Context) bool {
	entry, event, claimed, err := s.Journal.ClaimedSchedule()
	if err != nil {
		s.warn("claimed schedule unreadable", "error", err)
		return false
	}
	return !claimed || s.execute(ctx, entry, event)
}

func (s Scheduler) runDue(ctx context.Context) {
	for {
		entry, event, claimed, err := s.Journal.ClaimDueSchedule(s.now(), planCapture)
		if err != nil {
			s.warn("schedule claim failed", "error", err)
			return
		}
		if !claimed || !s.execute(ctx, entry, event) {
			return
		}
	}
}

func planCapture(entry ScheduleEntry, stored Event, now time.Time) (Event, Event) {
	schedule, err := backuppolicy.ParseSchedule(entry.Calendar)
	if err != nil {
		return stored, stored
	}
	window, err := backuppolicy.ParseDelay(entry.Delay)
	if err != nil {
		return stored, stored
	}
	claimed := stored
	for steps := 0; steps < maxCoalesceSteps; steps++ {
		nominal := schedule.Next(claimed.Nominal)
		candidate := Event{Nominal: nominal, Planned: plannedAt(entry.ScheduleID, nominal, window)}
		if candidate.Planned.After(now) {
			break
		}
		claimed = candidate
	}
	next := claimed
	for steps := 0; steps < maxCoalesceSteps; steps++ {
		nominal := schedule.Next(next.Nominal)
		next = Event{Nominal: nominal, Planned: plannedAt(entry.ScheduleID, nominal, window)}
		if next.Planned.After(now) {
			break
		}
	}
	return claimed, next
}

func plannedAt(id string, nominal time.Time, window time.Duration) time.Time {
	return nominal.Add(Jitter(id, nominal, window))
}

// execute runs one claimed capture and records its point. It reports false
// while the capture is still in flight: an interrupted broker exchange keeps
// the claim, so a later pass resumes the same point.
func (s Scheduler) execute(ctx context.Context, entry ScheduleEntry, event Event) bool {
	timing := TimingOnTime
	if s.now().After(event.Planned.Add(scheduleGrace)) {
		timing = TimingDelayed
	}
	point := ScheduledRunID(entry.ScheduleID, event.Nominal)
	payload := BackupPayload{
		Deployment: entry.Deployment, Unit: entry.Unit, Backup: entry.Backup,
		Volume: entry.Volume, Database: entry.Database, Policy: entry.Policy,
		Consistency: entry.Consistency, DesiredSHA: entry.DesiredSHA,
		Destinations: append([]string(nil), entry.Destinations...),
	}
	encoded, err := json.Marshal(payload)
	if err != nil {
		s.warn("scheduled payload not encoded", "point", point, "error", err)
		return true
	}
	request, err := captureRequest(string(encoded), point, KindScheduled)
	if err != nil {
		s.warn("scheduled payload is invalid", "point", point, "error", err)
		return true
	}
	status, raw, runErr := s.archive(ctx, entry, string(encoded), point)
	if errors.Is(runErr, errBrokerRetry) || errors.Is(runErr, context.Canceled) {
		s.warn("scheduled capture still in flight", "point", point, "error", runErr)
		return false
	}
	var answer BackupResult
	if runErr != nil || decodeStrict(raw, &answer) != nil ||
		ValidateBackupResult(answer, request) != nil || answer.Outcome != status {
		_, raw, _ = encodeCaptureFailure(request, s.now().Format(stamp),
			CategoryBroker, "the application backup did not return a usable result")
		_ = decodeStrict(raw, &answer)
	}
	result := ScheduledResult{
		Version: scheduledResultProtocol, Point: answer.Point, Capture: entry.Capture,
		Deployment: answer.Deployment, Unit: answer.Unit, Backup: answer.Backup,
		Volume: answer.Volume, Database: answer.Database, Policy: answer.Policy,
		Consistency: answer.Consistency, DesiredSHA: entry.DesiredSHA,
		NominalAt: event.Nominal.UTC().Format(stamp), Timing: timing,
		Outcome: answer.Outcome, Category: answer.Category, Message: answer.Message,
		StartedAt: answer.StartedAt, CompletedAt: answer.CompletedAt,
		Destinations: answer.Destinations,
	}
	if err := s.Journal.CompleteScheduledRun(result, entry.ScheduleID); err != nil {
		s.warn("scheduled result not recorded", "point", point, "error", err)
	}
	return true
}

// ReconcileSchedules installs one independent local schedule for every capture
// in the platform-compiled standard policy.
func ReconcileSchedules(journal *Journal, bundle Bundle, now time.Time) error {
	keep := map[string]bool{}
	for _, coverage := range bundle.Backups {
		if coverage.Policy == contract.PolicyNone {
			continue
		}
		for _, capture := range coverage.Captures {
			schedule, err := backuppolicy.ParseSchedule(capture.Schedule)
			if err != nil {
				return fmt.Errorf("backup %s capture %s: %w", coverage.ID, capture.Name, err)
			}
			window, err := backuppolicy.ParseDelay(capture.Delay)
			if err != nil {
				return fmt.Errorf("backup %s capture %s: %w", coverage.ID, capture.Name, err)
			}
			id := ScheduleID(bundle.Deployment, bundle.Unit, coverage.ID) + "/" + capture.Name
			keep[id] = true
			nominal := schedule.Next(now)
			entry := ScheduleEntry{
				ScheduleID: id, Capture: capture.Name, Deployment: bundle.Deployment,
				Unit: bundle.Unit, Backup: coverage.ID, Volume: coverage.Volume,
				Database: coverage.Database, Policy: coverage.Policy,
				Consistency: coverage.Consistency, Calendar: capture.Schedule,
				Delay: capture.Delay, Destinations: append([]string(nil), capture.Destinations...),
				DesiredSHA: bundle.DesiredSHA,
			}
			if err := journal.UpsertSchedule(entry, Event{
				Nominal: nominal, Planned: plannedAt(id, nominal, window),
			}); err != nil {
				return err
			}
		}
	}
	return journal.DeactivateSchedules(bundle.Deployment, bundle.Unit, keep)
}

func (s Scheduler) archive(ctx context.Context, entry ScheduleEntry, payload, point string) (string, string, error) {
	if entry.Database == "" {
		return runBackupCapture(ctx, s.StateDir, s.Socket, payload, point, KindScheduled, s.Dial)
	}
	return runScheduledDatabaseArchive(ctx, s, entry, payload, point)
}

func RetireSchedules(journal *Journal, deployment, unit string, _ time.Time) error {
	return journal.DeactivateSchedules(deployment, unit, nil)
}
