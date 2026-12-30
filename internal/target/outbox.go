package target

import (
	"database/sql"
	"encoding/json"
	"errors"
	"time"
)

// ScheduleEntry is one destination-aware capture registered for a unit.
type ScheduleEntry struct {
	ScheduleID   string
	Capture      string
	Deployment   string
	Unit         string
	Backup       string
	Volume       string
	Database     string
	Policy       string
	Consistency  string
	Calendar     string
	Delay        string
	Destinations []string
	DesiredSHA   string
}

// Event is one scheduled occurrence. Nominal identifies the event; Planned is
// its one deterministic jittered execution time.
type Event struct {
	Nominal time.Time
	Planned time.Time
}

// ScheduledResult is the target outbox and central-ingest shape for one Kopia
// backup point. Destinations are the broker's sanitized per-provider results.
type ScheduledResult struct {
	Version      int                 `json:"version"`
	Point        string              `json:"point"`
	Capture      string              `json:"capture"`
	Deployment   string              `json:"deployment"`
	Unit         string              `json:"unit"`
	Backup       string              `json:"backup"`
	Volume       string              `json:"volume,omitempty"`
	Database     string              `json:"database,omitempty"`
	Policy       string              `json:"policy"`
	Consistency  string              `json:"consistency,omitempty"`
	DesiredSHA   string              `json:"desired_sha,omitempty"`
	NominalAt    string              `json:"nominal_at"`
	Timing       string              `json:"timing"`
	Outcome      string              `json:"outcome"`
	Category     string              `json:"error_category,omitempty"`
	Message      string              `json:"error_message,omitempty"`
	StartedAt    string              `json:"started_at"`
	CompletedAt  string              `json:"completed_at"`
	Destinations []DestinationResult `json:"destinations"`
}

const (
	TimingOnTime  = "on-time"
	TimingDelayed = "delayed"
	stamp         = time.RFC3339
)

// UpsertSchedule registers or refreshes one capture. An unchanged calendar and
// delay keep the already planned event.
func (j *Journal) UpsertSchedule(entry ScheduleEntry, first Event) error {
	destinations, err := json.Marshal(entry.Destinations)
	if err != nil {
		return err
	}
	tx, err := j.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var currentCalendar, currentDelay, nominal, planned string
	var active int
	err = tx.QueryRow(`SELECT calendar, delay, next_nominal_at, next_planned_at, active
        FROM backup_schedules WHERE schedule_id = ?`, entry.ScheduleID).
		Scan(&currentCalendar, &currentDelay, &nominal, &planned, &active)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		nominal, planned = first.Nominal.UTC().Format(stamp), first.Planned.UTC().Format(stamp)
	case err != nil:
		return err
	case currentCalendar != entry.Calendar || currentDelay != entry.Delay:
		nominal, planned = first.Nominal.UTC().Format(stamp), first.Planned.UTC().Format(stamp)
	}
	if _, err := tx.Exec(`INSERT INTO backup_schedules
        (schedule_id, capture_name, deployment, unit, backup_id, volume, source_database,
         policy, consistency, calendar, delay, destinations, desired_sha, active,
         next_nominal_at, next_planned_at, updated_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?, ?, datetime('now'))
        ON CONFLICT (schedule_id) DO UPDATE SET
            capture_name = excluded.capture_name, volume = excluded.volume,
            source_database = excluded.source_database, policy = excluded.policy,
            consistency = excluded.consistency, calendar = excluded.calendar,
            delay = excluded.delay, destinations = excluded.destinations,
            desired_sha = excluded.desired_sha, active = 1,
            next_nominal_at = excluded.next_nominal_at,
            next_planned_at = excluded.next_planned_at, updated_at = excluded.updated_at`,
		entry.ScheduleID, entry.Capture, entry.Deployment, entry.Unit, entry.Backup,
		entry.Volume, entry.Database, entry.Policy, entry.Consistency, entry.Calendar,
		entry.Delay, string(destinations), entry.DesiredSHA, nominal, planned); err != nil {
		return err
	}
	return tx.Commit()
}

// DeactivateSchedules stops future events of schedules a unit no longer
// declares. A capture already claimed keeps its claim, because its root broker
// may already be archiving it.
func (j *Journal) DeactivateSchedules(deployment, unit string, keep map[string]bool) error {
	rows, err := j.db.Query(`SELECT schedule_id FROM backup_schedules
        WHERE deployment = ? AND unit = ? AND active = 1`, deployment, unit)
	if err != nil {
		return err
	}
	var stale []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			rows.Close()
			return err
		}
		if !keep[id] {
			stale = append(stale, id)
		}
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	for _, id := range stale {
		if _, err := j.db.Exec(`UPDATE backup_schedules SET active = 0,
            updated_at = datetime('now') WHERE schedule_id = ?`, id); err != nil {
			return err
		}
	}
	return nil
}

func scanSchedule(row *sql.Row, entry *ScheduleEntry, nominal, planned *string) error {
	var destinations string
	if err := row.Scan(&entry.ScheduleID, &entry.Capture, &entry.Deployment, &entry.Unit,
		&entry.Backup, &entry.Volume, &entry.Database, &entry.Policy, &entry.Consistency,
		&entry.Calendar, &entry.Delay, &destinations, &entry.DesiredSHA, nominal, planned); err != nil {
		return err
	}
	return json.Unmarshal([]byte(destinations), &entry.Destinations)
}

// ClaimedSchedule returns the capture already in flight, even when its schedule
// was deactivated meanwhile: the claimed point runs to its terminal result,
// which is what releases anything it holds.
func (j *Journal) ClaimedSchedule() (ScheduleEntry, Event, bool, error) {
	var entry ScheduleEntry
	var nominal, planned string
	err := scanSchedule(j.db.QueryRow(`SELECT schedule_id, capture_name, deployment, unit,
        backup_id, volume, source_database, policy, consistency, calendar, delay,
        destinations, desired_sha, claimed_nominal_at, claimed_planned_at
        FROM backup_schedules WHERE claimed_nominal_at IS NOT NULL
        ORDER BY claimed_planned_at, schedule_id LIMIT 1`), &entry, &nominal, &planned)
	if errors.Is(err, sql.ErrNoRows) {
		return ScheduleEntry{}, Event{}, false, nil
	}
	if err != nil {
		return ScheduleEntry{}, Event{}, false, err
	}
	event, err := parseEvent(nominal, planned)
	return entry, event, err == nil, err
}

func (j *Journal) ClaimDueSchedule(now time.Time, plan func(ScheduleEntry, Event, time.Time) (Event, Event)) (ScheduleEntry, Event, bool, error) {
	tx, err := j.db.Begin()
	if err != nil {
		return ScheduleEntry{}, Event{}, false, err
	}
	defer tx.Rollback()
	var entry ScheduleEntry
	var nominal, planned string
	err = scanSchedule(tx.QueryRow(`SELECT schedule_id, capture_name, deployment, unit,
        backup_id, volume, source_database, policy, consistency, calendar, delay,
        destinations, desired_sha, next_nominal_at, next_planned_at
        FROM backup_schedules WHERE active = 1 AND claimed_nominal_at IS NULL
        AND next_planned_at <= ? ORDER BY next_planned_at, schedule_id LIMIT 1`,
		now.UTC().Format(stamp)), &entry, &nominal, &planned)
	if errors.Is(err, sql.ErrNoRows) {
		return ScheduleEntry{}, Event{}, false, nil
	}
	if err != nil {
		return ScheduleEntry{}, Event{}, false, err
	}
	stored, err := parseEvent(nominal, planned)
	if err != nil {
		return ScheduleEntry{}, Event{}, false, err
	}
	claimed, next := plan(entry, stored, now)
	if _, err := tx.Exec(`UPDATE backup_schedules SET next_nominal_at = ?,
        next_planned_at = ?, claimed_nominal_at = ?, claimed_planned_at = ?,
        updated_at = datetime('now') WHERE schedule_id = ?`,
		next.Nominal.UTC().Format(stamp), next.Planned.UTC().Format(stamp),
		claimed.Nominal.UTC().Format(stamp), claimed.Planned.UTC().Format(stamp),
		entry.ScheduleID); err != nil {
		return ScheduleEntry{}, Event{}, false, err
	}
	return entry, claimed, true, tx.Commit()
}

func (j *Journal) CompleteScheduledRun(result ScheduledResult, scheduleID string) error {
	destinations, err := json.Marshal(result.Destinations)
	if err != nil {
		return err
	}
	tx, err := j.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.Exec(`INSERT INTO backup_runs
		(point_id, schedule_id, capture_name, deployment, unit, backup_id, volume, source_database,
         policy, consistency, desired_sha, nominal_at, timing, outcome, category,
         message, started_at, completed_at, destinations, delivered)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0)
		ON CONFLICT (point_id) DO NOTHING`, result.Point, scheduleID, result.Capture, result.Deployment,
		result.Unit, result.Backup, result.Volume, result.Database, result.Policy,
		result.Consistency, result.DesiredSHA, result.NominalAt, result.Timing,
		result.Outcome, result.Category, result.Message, result.StartedAt,
		result.CompletedAt, string(destinations)); err != nil {
		return err
	}
	if _, err := tx.Exec(`UPDATE backup_schedules SET claimed_nominal_at = NULL,
        claimed_planned_at = NULL, updated_at = datetime('now') WHERE schedule_id = ?`,
		scheduleID); err != nil {
		return err
	}
	if _, err := tx.Exec(`DELETE FROM staged_dumps WHERE point_id = ?`, result.Point); err != nil {
		return err
	}
	return tx.Commit()
}

func (j *Journal) PendingResults() ([]ScheduledResult, []int, error) {
	rows, err := j.db.Query(`SELECT point_id, capture_name, deployment, unit, backup_id, volume,
        source_database, policy, consistency, desired_sha, nominal_at, timing,
        outcome, category, message, started_at, completed_at, destinations
        FROM backup_runs WHERE delivered = 0 ORDER BY completed_at, point_id`)
	if err != nil {
		return nil, nil, err
	}
	defer rows.Close()
	var out []ScheduledResult
	var versions []int
	for rows.Next() {
		var result ScheduledResult
		var destinations string
		if err := rows.Scan(&result.Point, &result.Capture, &result.Deployment, &result.Unit, &result.Backup,
			&result.Volume, &result.Database, &result.Policy, &result.Consistency,
			&result.DesiredSHA, &result.NominalAt, &result.Timing, &result.Outcome,
			&result.Category, &result.Message, &result.StartedAt, &result.CompletedAt,
			&destinations); err != nil {
			return nil, nil, err
		}
		if err := json.Unmarshal([]byte(destinations), &result.Destinations); err != nil {
			return nil, nil, err
		}
		result.Version = scheduledResultProtocol
		out = append(out, result)
		versions = append(versions, 1)
	}
	return out, versions, rows.Err()
}

func (j *Journal) MarkDelivered(point string, _ int) error {
	_, err := j.db.Exec(`UPDATE backup_runs SET delivered = 1 WHERE point_id = ?`, point)
	return err
}

func parseEvent(nominal, planned string) (Event, error) {
	at, err := time.Parse(stamp, nominal)
	if err != nil {
		return Event{}, err
	}
	run, err := time.Parse(stamp, planned)
	if err != nil {
		return Event{}, err
	}
	return Event{Nominal: at, Planned: run}, nil
}
