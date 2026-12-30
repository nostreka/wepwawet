package backuppolicy

import (
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"
)

// CaptureTimeout bounds the existing broker exchange and the overdue readback.
const CaptureTimeout = 12 * time.Hour

// Schedule is the exact calendar subset this build runs: the shape the applied
// policy uses, `*-*-* HH[,HH...]:MM:SS UTC`. Anything else is rejected at the
// earliest boundary rather than approximated.
type Schedule struct {
	Hours  []int
	Minute int
	Second int
}

// ParseSchedule accepts only the daily UTC calendar the applied policy uses.
func ParseSchedule(spec string) (Schedule, error) {
	fields := strings.Fields(strings.TrimSpace(spec))
	if len(fields) != 3 || fields[0] != "*-*-*" || fields[2] != "UTC" {
		return Schedule{}, fmt.Errorf("only `*-*-* HH[,HH...]:MM:SS UTC` schedules are implemented in this build")
	}
	clock := strings.Split(fields[1], ":")
	if len(clock) != 3 {
		return Schedule{}, fmt.Errorf("schedule needs an HH:MM:SS time of day")
	}
	var parsed Schedule
	seen := map[int]bool{}
	for _, raw := range strings.Split(clock[0], ",") {
		hour, err := strconv.Atoi(raw)
		if err != nil || len(raw) != 2 || hour < 0 || hour > 23 {
			return Schedule{}, fmt.Errorf("schedule hour %q is not 00-23", raw)
		}
		if seen[hour] {
			return Schedule{}, fmt.Errorf("schedule repeats hour %02d", hour)
		}
		seen[hour] = true
		parsed.Hours = append(parsed.Hours, hour)
	}
	minute, err := strconv.Atoi(clock[1])
	if err != nil || len(clock[1]) != 2 || minute < 0 || minute > 59 {
		return Schedule{}, fmt.Errorf("schedule minute is not 00-59")
	}
	second, err := strconv.Atoi(clock[2])
	if err != nil || len(clock[2]) != 2 || second < 0 || second > 59 {
		return Schedule{}, fmt.Errorf("schedule second is not 00-59")
	}
	parsed.Minute, parsed.Second = minute, second
	// Normalising rather than demanding sorted input keeps the next-occurrence
	// walk simple and the accepted set forgiving in one obvious way.
	sort.Ints(parsed.Hours)
	return parsed, nil
}

// Next returns the first nominal occurrence strictly after t, in UTC.
func (s Schedule) Next(t time.Time) time.Time {
	t = t.UTC()
	day := time.Date(t.Year(), t.Month(), t.Day(), 0, 0, 0, 0, time.UTC)
	for offset := 0; offset < 2; offset++ {
		for _, hour := range s.Hours {
			candidate := day.AddDate(0, 0, offset).Add(
				time.Duration(hour)*time.Hour +
					time.Duration(s.Minute)*time.Minute +
					time.Duration(s.Second)*time.Second)
			if candidate.After(t) {
				return candidate
			}
		}
	}
	return day.AddDate(0, 0, 2)
}

// ParseDelay accepts the randomized-delay durations the applied policy uses.
func ParseDelay(spec string) (time.Duration, error) {
	if !delayRE.MatchString(spec) {
		return 0, fmt.Errorf("randomized delay must look like 45m or 2h")
	}
	value, err := strconv.Atoi(spec[:len(spec)-1])
	if err != nil {
		return 0, err
	}
	unit := map[byte]time.Duration{
		's': time.Second, 'm': time.Minute, 'h': time.Hour,
		'd': 24 * time.Hour, 'w': 7 * 24 * time.Hour,
	}[spec[len(spec)-1]]
	return time.Duration(value) * unit, nil
}
