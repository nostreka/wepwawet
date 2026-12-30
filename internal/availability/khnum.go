package availability

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/nostreka/wepwawet/internal/store"
)

const (
	khnumBackendOwner = backendOwner + "/khnum"
	khnumFactPrefix   = "khnum/"
	khnumListVersion  = 1
	khnumTimeout      = "10s"
	khnumInterval     = probeInterval
	khnumValidFor     = "3m"
)

// Khnum's runner polls its probe list every two seconds and atomically writes
// the accepted list to <db>.loaded.json. When Wepwawet writes a new list, it
// waits briefly for the runner to confirm the new revision before judging.
const (
	khnumLoadTimeout  = 15 * time.Second
	khnumLoadInterval = 500 * time.Millisecond
)

type khnumProbeList struct {
	Version  int          `json:"version"`
	Runner   string       `json:"runner"`
	Revision string       `json:"revision"`
	Checks   []khnumCheck `json:"checks"`
}

type khnumCheck struct {
	ID           string   `json:"id"`
	Host         string   `json:"host"`
	Installation string   `json:"installation"`
	Service      string   `json:"service,omitempty"`
	Check        string   `json:"check"`
	URL          string   `json:"url"`
	Statuses     []string `json:"statuses,omitempty"`
	Timeout      string   `json:"timeout"`
	Interval     string   `json:"interval"`
	ValidFor     string   `json:"valid_for"`
}

// Khnum is the local Khnum runner integration: one owned v1 JSON probe list
// file written atomically by Wepwawet, and the runner's <db>.loaded.json file
// read back to confirm which runner, revision and checks are active.
type Khnum struct {
	path         string
	staged       string
	loadedPath   string
	runner       string
	loadTimeout  time.Duration
	loadInterval time.Duration
}

// NewKhnum validates the probe list path, loaded-list confirmation path and
// runner identity without touching or requiring the runner to be live yet.
func NewKhnum(listPath, loadedPath, runner string) (*Khnum, error) {
	listPath = strings.TrimSpace(listPath)
	if listPath == "" {
		return nil, errors.New("the Khnum probe list path must not be empty")
	}
	loadedPath = strings.TrimSpace(loadedPath)
	if loadedPath == "" {
		return nil, errors.New("the Khnum loaded list path must not be empty")
	}
	if filepath.Clean(listPath) == filepath.Clean(loadedPath) {
		return nil, errors.New("the Khnum probe list and loaded list paths must differ")
	}
	runner = strings.TrimSpace(runner)
	if runner == "" || len(runner) > 128 {
		return nil, errors.New("the Khnum runner name must be non-empty and at most 128 bytes")
	}
	dir := filepath.Dir(listPath)
	info, err := os.Stat(dir)
	if err != nil {
		return nil, fmt.Errorf("Khnum probe list directory: %w", err)
	}
	if !info.IsDir() {
		return nil, fmt.Errorf("%s is not a directory", dir)
	}
	if existing, err := os.Stat(listPath); err == nil && existing.IsDir() {
		return nil, fmt.Errorf("%s is a directory, not a probe list file", listPath)
	}
	return &Khnum{
		path:         listPath,
		staged:       filepath.Join(dir, "."+filepath.Base(listPath)+".new"),
		loadedPath:   loadedPath,
		runner:       runner,
		loadTimeout:  khnumLoadTimeout,
		loadInterval: khnumLoadInterval,
	}, nil
}

func (k *Khnum) backendOwner() string { return khnumBackendOwner }

func (k *Khnum) ownsFact(owner string) bool {
	return strings.HasPrefix(owner, khnumFactPrefix)
}

func (k *Khnum) reconcile(ctx context.Context, database *store.Store, desired map[string]monitor, owners []string) error {
	wantedList, err := k.buildList(desired, owners)
	if err != nil {
		return backendProblem(database, khnumBackendOwner, "build the Khnum probe list", err)
	}
	changed, err := k.writeList(wantedList)
	if err != nil {
		return backendProblem(database, khnumBackendOwner, "write the Khnum probe list", err)
	}
	readback, err := k.readWrittenList()
	if err != nil {
		return backendProblem(database, khnumBackendOwner, "read the Khnum probe list", err)
	}
	if err := matchesDesiredKhnum(readback, wantedList); err != nil {
		return backendProblem(database, khnumBackendOwner, "confirm the Khnum probe list", err)
	}
	loaded, err := k.awaitLoaded(ctx, wantedList, changed)
	if err != nil {
		return backendProblem(database, khnumBackendOwner, "read the loaded Khnum probe list", err)
	}
	if loaded.Runner != k.runner {
		return backendProblem(database, khnumBackendOwner, "confirm the loaded Khnum probe list",
			fmt.Errorf("Khnum loaded runner %q instead of %q", loaded.Runner, k.runner))
	}

	loadedByID := make(map[string]khnumCheck, len(loaded.Checks))
	for _, check := range loaded.Checks {
		loadedByID[check.ID] = check
	}
	wantedByID := make(map[string]khnumCheck, len(wantedList.Checks))
	for _, check := range wantedList.Checks {
		wantedByID[check.ID] = check
	}

	var problems []error
	if loaded.Revision != wantedList.Revision {
		detail := bounded(fmt.Sprintf("Khnum loaded revision %s instead of %s", loaded.Revision, wantedList.Revision))
		problems = append(problems, errors.New(detail),
			database.RecordAvailabilityFact(store.AvailabilityFact{
				Owner: khnumBackendOwner, Status: store.StatusFailed, Detail: detail,
			}))
	} else {
		problems = append(problems, database.DeleteAvailabilityFact(khnumBackendOwner))
	}

	for _, owner := range owners {
		wanted := desired[owner]
		factOwner := khnumFactPrefix + owner
		loadedCheck, present := loadedByID[owner]
		if !present {
			detail := bounded(fmt.Sprintf("Khnum has not loaded the probe of %s", owner))
			problems = append(problems, errors.New(detail),
				database.RecordAvailabilityFact(fact(factOwner, wanted, "", store.StatusFailed, detail)))
			continue
		}
		if !equalKhnumCheck(loadedCheck, wantedByID[owner]) {
			detail := bounded(fmt.Sprintf("Khnum still loads an outdated probe for %s", owner))
			problems = append(problems, errors.New(detail),
				database.RecordAvailabilityFact(fact(factOwner, wanted, loadedCheck.ID, store.StatusFailed, detail)))
			continue
		}
		problems = append(problems, database.RecordAvailabilityFact(
			fact(factOwner, wanted, loadedCheck.ID, "ready", "")))
	}

	for _, id := range sortedKeys(loadedByID) {
		if _, keep := desired[id]; keep {
			continue
		}
		detail := bounded(fmt.Sprintf("Khnum still loads the removed probe of %s", id))
		problems = append(problems, errors.New(detail),
			database.RecordAvailabilityFact(store.AvailabilityFact{
				Owner: khnumFactPrefix + id, BackendID: id, Status: store.StatusFailed, Detail: detail,
			}))
	}

	facts, factsErr := database.AvailabilityFacts("")
	problems = append(problems, factsErr)
	for _, existing := range facts {
		if !k.ownsFact(existing.Owner) {
			continue
		}
		owner := strings.TrimPrefix(existing.Owner, khnumFactPrefix)
		if _, wanted := desired[owner]; wanted {
			continue
		}
		if _, present := loadedByID[owner]; present {
			continue
		}
		problems = append(problems, database.DeleteAvailabilityFact(existing.Owner))
	}
	return errors.Join(nonNil(problems)...)
}

func (k *Khnum) buildList(desired map[string]monitor, owners []string) (khnumProbeList, error) {
	checks := make([]khnumCheck, 0, len(owners))
	for _, owner := range owners {
		checks = append(checks, khnumCheckFor(desired[owner]))
	}
	canonicalChecks, err := json.Marshal(checks)
	if err != nil {
		return khnumProbeList{}, err
	}
	sum := sha256.Sum256(canonicalChecks)
	return khnumProbeList{
		Version:  khnumListVersion,
		Runner:   k.runner,
		Revision: fmt.Sprintf("sha256:%x", sum),
		Checks:   checks,
	}, nil
}

func khnumCheckFor(m monitor) khnumCheck {
	host := strings.TrimSpace(m.target)
	if host == "" {
		host = m.host
	}
	installation := strings.TrimSpace(m.unit)
	if installation == "" {
		installation = "default"
	}
	check := khnumCheck{
		ID:           m.owner,
		Host:         host,
		Installation: installation,
		Service:      strings.TrimSpace(m.deployment),
		Check:        m.owner,
		URL:          m.probe.url,
		Timeout:      khnumTimeout,
		Interval:     khnumInterval,
		ValidFor:     khnumValidFor,
	}
	if !m.probe.tcp {
		check.Statuses = statusRanges(m.probe.responses)
	}
	return check
}

// statusRanges compacts sorted HTTP status codes into Khnum v1 status entries
// ("204", "200-399").
func statusRanges(responses []int) []string {
	if len(responses) == 0 {
		return nil
	}
	var out []string
	start, end := responses[0], responses[0]
	flush := func() {
		if start == end {
			out = append(out, strconv.Itoa(start))
		} else {
			out = append(out, fmt.Sprintf("%d-%d", start, end))
		}
	}
	for _, code := range responses[1:] {
		if code == end {
			continue
		}
		if code == end+1 {
			end = code
			continue
		}
		flush()
		start, end = code, code
	}
	flush()
	return out
}

func (k *Khnum) writeList(list khnumProbeList) (bool, error) {
	body, err := json.MarshalIndent(list, "", "  ")
	if err != nil {
		return false, err
	}
	body = append(body, '\n')
	if current, err := os.ReadFile(k.path); err == nil && bytes.Equal(current, body) {
		return false, nil
	}
	if err := os.WriteFile(k.staged, body, 0o644); err != nil {
		return false, namedFileProblem("the Khnum probe list", "write", err)
	}
	if err := os.Chmod(k.staged, 0o644); err != nil {
		os.Remove(k.staged)
		return false, namedFileProblem("the Khnum probe list", "write", err)
	}
	if err := os.Rename(k.staged, k.path); err != nil {
		os.Remove(k.staged)
		return false, namedFileProblem("the Khnum probe list", "replace", err)
	}
	return true, nil
}

func (k *Khnum) readWrittenList() (khnumProbeList, error) {
	raw, err := os.ReadFile(k.path)
	if err != nil {
		return khnumProbeList{}, namedFileProblem("the Khnum probe list", "read", err)
	}
	var list khnumProbeList
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&list); err != nil || dec.Decode(new(any)) != io.EOF {
		return khnumProbeList{}, errors.New("the Khnum probe list is not valid v1 JSON")
	}
	return list, nil
}

func (k *Khnum) readLoadedList() (khnumProbeList, error) {
	raw, err := os.ReadFile(k.loadedPath)
	if err != nil {
		return khnumProbeList{}, namedFileProblem("the loaded Khnum probe list", "read", err)
	}
	var list khnumProbeList
	if err := json.Unmarshal(raw, &list); err != nil || list.Version != khnumListVersion ||
		strings.TrimSpace(list.Runner) == "" || strings.TrimSpace(list.Revision) == "" || list.Checks == nil {
		return khnumProbeList{}, errors.New("the loaded Khnum probe list is not valid v1 JSON")
	}
	return list, nil
}

func (k *Khnum) awaitLoaded(ctx context.Context, wanted khnumProbeList, changed bool) (khnumProbeList, error) {
	if !changed {
		return k.readLoadedList()
	}
	deadline := time.Now().Add(k.loadTimeout)
	if caller, bounded := ctx.Deadline(); bounded && caller.Add(-k.loadInterval).Before(deadline) {
		deadline = caller.Add(-k.loadInterval)
	}
	if !time.Now().Before(deadline) {
		return k.readLoadedList()
	}
	wait, cancel := context.WithDeadline(ctx, deadline)
	defer cancel()
	for {
		loaded, err := k.readLoadedList()
		if err == nil && matchesDesiredKhnum(loaded, wanted) == nil {
			return loaded, nil
		}
		select {
		case <-wait.Done():
			if ctx.Err() != nil {
				return khnumProbeList{}, ctx.Err()
			}
			return loaded, err
		case <-time.After(k.loadInterval):
		}
	}
}

func matchesDesiredKhnum(got, wanted khnumProbeList) error {
	if got.Version != wanted.Version {
		return fmt.Errorf("unexpected probe list version %d", got.Version)
	}
	if got.Runner != wanted.Runner {
		return fmt.Errorf("unexpected runner %q", got.Runner)
	}
	if got.Revision != wanted.Revision {
		return fmt.Errorf("unexpected revision %q", got.Revision)
	}
	if len(got.Checks) != len(wanted.Checks) {
		return errors.New("the probe list declares a different number of checks")
	}
	for i := range wanted.Checks {
		if !equalKhnumCheck(got.Checks[i], wanted.Checks[i]) {
			return fmt.Errorf("the probe for %s does not match its desired definition", wanted.Checks[i].ID)
		}
	}
	return nil
}

func equalKhnumCheck(first, second khnumCheck) bool {
	return first.ID == second.ID &&
		first.Host == second.Host &&
		first.Installation == second.Installation &&
		first.Service == second.Service &&
		first.Check == second.Check &&
		first.URL == second.URL &&
		slices.Equal(first.Statuses, second.Statuses) &&
		first.Timeout == second.Timeout &&
		first.Interval == second.Interval &&
		first.ValidFor == second.ValidFor
}
