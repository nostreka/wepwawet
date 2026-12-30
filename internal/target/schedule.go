package target

import (
	"crypto/sha256"
	"encoding/hex"
	"time"
)

// Jitter is the deterministic offset of one nominal event. It depends only on
// the stable schedule identity and the event, so a restart, a re-activation or
// a recomputation never moves a run that is already planned.
func Jitter(scheduleID string, nominal time.Time, window time.Duration) time.Duration {
	if window <= 0 {
		return 0
	}
	sum := sha256.Sum256([]byte(scheduleID + "|" + nominal.UTC().Format(time.RFC3339)))
	var value uint64
	for _, b := range sum[:8] {
		value = value<<8 | uint64(b)
	}
	return time.Duration(value%uint64(window/time.Second+1)) * time.Second
}

// ScheduleID is the stable identity of one unit's backup schedule.
func ScheduleID(deployment, unit, backup string) string {
	return deployment + "/" + unit + "/" + backup
}

// ScheduledRunID derives the run identity of one nominal event. It is stable
// across restarts, distinct per schedule and event, and never collides with the
// random identity the control plane mints for a manual run.
func ScheduledRunID(scheduleID string, nominal time.Time) string {
	sum := sha256.Sum256([]byte("wepwawet-scheduled-archive|" + scheduleID + "|" +
		nominal.UTC().Format(time.RFC3339)))
	return hex.EncodeToString(sum[:16])
}
