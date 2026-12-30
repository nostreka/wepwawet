package activation

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/nostreka/wepwawet/internal/contract"
	"github.com/nostreka/wepwawet/internal/forge"
	"github.com/nostreka/wepwawet/internal/store"
)

// What became of a change at one destination, and of the change as a whole.
const (
	ChangeLive       = "live"
	ChangeNoRollout  = "no_rollout"
	ChangeWaiting    = "waiting"
	ChangeBlocked    = "blocked"
	ChangeSuperseded = "superseded"
	ChangeUnknown    = "unknown"
)

// changeOrder ranks outcomes for the summary: the change is only live when no
// affected destination says anything worse.
var changeOrder = []string{ChangeBlocked, ChangeUnknown, ChangeWaiting, ChangeSuperseded, ChangeLive, ChangeNoRollout}

// ChangeRequest names either one revision of a deployment repository or one
// source commit of a product, optionally narrowed to one destination.
type ChangeRequest struct {
	Deployment string `json:"deployment,omitempty"`
	Revision   string `json:"revision,omitempty"`
	// Base is what the change is compared with, by default its first parent.
	Base string `json:"base,omitempty"`

	Project      string `json:"project,omitempty"`
	SourceCommit string `json:"source_commit,omitempty"`
	Package      string `json:"package,omitempty"`

	Unit         string `json:"unit,omitempty"`
	Installation string `json:"installation,omitempty"`
	Target       string `json:"target,omitempty"`
}

// ChangeReport is value-free: comparisons happen here and only their result,
// scope and reason leave the control plane.
type ChangeReport struct {
	ObservedAt       string              `json:"observed_at"`
	Request          ChangeRequest       `json:"request"`
	Outcome          string              `json:"outcome"`
	Reason           string              `json:"reason"`
	AcceptedRevision string              `json:"accepted_revision,omitempty"`
	Destinations     []ChangeDestination `json:"destinations"`
}

// ChangeDestination is one unit, installation, credential or unmapped package,
// or the deployment itself when its history cannot be compared.
type ChangeDestination struct {
	Kind       string `json:"kind"`
	Deployment string `json:"deployment"`
	Name       string `json:"name"`
	Target     string `json:"target,omitempty"`
	Executor   string `json:"executor,omitempty"`
	// Affected is false for a destination the change does not touch.
	Affected bool   `json:"affected"`
	Outcome  string `json:"outcome"`
	Reason   string `json:"reason"`
	Detail   string `json:"detail,omitempty"`

	DesiredRevision string `json:"desired_revision,omitempty"`
	LiveRevision    string `json:"live_revision,omitempty"`
	ReplacedBy      string `json:"replaced_by,omitempty"`

	Health         *ChangeHealth       `json:"health,omitempty"`
	ExpectedImages []ChangeImage       `json:"expected_images,omitempty"`
	LiveImages     []ChangeImage       `json:"live_images,omitempty"`
	Installation   *ChangeInstallation `json:"installation,omitempty"`
	Promotion      *ChangePromotion    `json:"promotion,omitempty"`
}

type ChangeHealth struct {
	Status     string `json:"status"`
	ObservedAt string `json:"observed_at,omitempty"`
}

type ChangeImage struct {
	Service     string `json:"service"`
	PackagePath string `json:"package_path"`
	Digest      string `json:"digest"`
}

// ChangeInstallation keeps the installed, selected and running versions apart.
type ChangeInstallation struct {
	Family           string `json:"family"`
	Variant          string `json:"variant"`
	ExpectedVersion  string `json:"expected_version"`
	InstalledVersion string `json:"installed_version"`
	InstalledCommit  string `json:"installed_source_commit"`
	SelectedVersion  string `json:"selected_version"`
	// RunningVersions is null while the running processes are unknown.
	RunningVersions []string `json:"running_versions"`
	Observation     string   `json:"observation"`
	ObservedAt      string   `json:"observed_at,omitempty"`
}

type ChangePromotion struct {
	PackagePath    string `json:"package_path"`
	Digest         string `json:"digest"`
	State          string `json:"state"`
	Policy         string `json:"policy,omitempty"`
	Service        string `json:"service,omitempty"`
	Unit           string `json:"unit,omitempty"`
	ReleaseGroup   string `json:"release_group,omitempty"`
	PullRequest    int64  `json:"pull_request,omitempty"`
	PullRequestURL string `json:"pull_request_url,omitempty"`
}

func (d *ChangeDestination) set(outcome, reason string) {
	d.Outcome, d.Reason = outcome, reason
}

// Change reads what became of one change. It writes nothing. An error means
// that the answer could not be read, never that nothing was found.
func (s *Service) Change(ctx context.Context, request ChangeRequest) (ChangeReport, error) {
	reader := &changeReader{Service: s, documents: map[string]changeDocument{}}
	report := ChangeReport{ObservedAt: time.Now().UTC().Format(time.RFC3339), Request: request,
		Destinations: []ChangeDestination{}}
	var err error
	if request.Project != "" {
		err = reader.product(ctx, &report)
	} else {
		err = reader.revision(ctx, &report)
	}
	return report, err
}

// settle applies the destination filter and derives the overall outcome.
func (r *ChangeReport) settle(unchanged string) {
	narrowed := r.Request.Unit != "" || r.Request.Installation != "" || r.Request.Target != ""
	r.Destinations = slices.DeleteFunc(r.Destinations, func(d ChangeDestination) bool {
		named := r.Request.Unit == "" && r.Request.Installation == "" ||
			d.Kind == "unit" && d.Name == r.Request.Unit || d.Kind == "installation" && d.Name == r.Request.Installation
		return !named || r.Request.Target != "" && d.Target != r.Request.Target
	})
	if narrowed && len(r.Destinations) == 0 {
		r.Outcome, r.Reason = ChangeUnknown, "destination_not_found"
		return
	}
	r.Outcome, r.Reason = ChangeNoRollout, unchanged
	best := len(changeOrder)
	for _, destination := range r.Destinations {
		if rank := slices.Index(changeOrder, destination.Outcome); destination.Affected && rank < best {
			best, r.Outcome, r.Reason = rank, destination.Outcome, destination.Reason
		}
	}
}

// changeDocument is deployment.yaml at one revision. valid is nil when this
// build can no longer read a document an earlier one accepted.
type changeDocument struct {
	revision string
	raw      []byte
	valid    *contract.Validated
}

type changeReader struct {
	*Service
	repository store.Repository
	documents  map[string]changeDocument
}

func (r *changeReader) document(ctx context.Context, revision string) (changeDocument, error) {
	if document, found := r.documents[revision]; found {
		return document, nil
	}
	document := changeDocument{revision: revision}
	raw, err := r.Forge.File(ctx, r.repository.ProjectID, revision, contract.DocumentName)
	if err != nil {
		return document, fmt.Errorf("read %s at %s: %w", contract.DocumentName, revision, err)
	}
	document.raw = raw
	if validated, err := contract.Validate(ctx, raw, r.repository.Deployment); err == nil {
		document.valid = &validated
	} else if ctx.Err() != nil {
		return document, ctx.Err()
	}
	r.documents[revision] = document
	return document, nil
}

// revision follows one commit of a deployment repository.
func (r *changeReader) revision(ctx context.Context, report *ChangeReport) error {
	request := &report.Request
	var err error
	if r.repository, err = r.Store.RepositoryByDeployment(request.Deployment); err != nil {
		return fmt.Errorf("resolve deployment %q: %w", request.Deployment, err)
	}
	parents, err := r.Forge.Parents(ctx, r.repository.ProjectID, request.Revision)
	if err != nil {
		return fmt.Errorf("read revision %s: %w", request.Revision, err)
	}
	if request.Base == "" && len(parents) != 0 {
		request.Base = parents[0]
	} else if request.Base != "" {
		contained, err := r.Forge.Contains(ctx, r.repository.ProjectID, request.Revision, request.Base)
		if err != nil {
			return fmt.Errorf("read base %s: %w", request.Base, err)
		}
		if !contained {
			return fmt.Errorf("base %s is not an ancestor of %s", request.Base, request.Revision)
		}
	}
	states, err := r.Store.Status(request.Deployment)
	if err != nil {
		return err
	}
	if len(states) != 1 {
		return store.ErrNotFound
	}
	state := states[0]
	report.AcceptedRevision = state.DesiredSHA.String
	history, err := r.Store.RevisionHistory(r.repository.DeploymentID)
	if err != nil {
		return err
	}
	contained := false
	if state.DesiredSHA.Valid {
		if contained, err = r.Forge.Contains(ctx, r.repository.ProjectID, state.DesiredSHA.String, request.Revision); err != nil {
			return fmt.Errorf("compare with accepted revision %s: %w", state.DesiredSHA.String, err)
		}
	}
	if !contained {
		report.Outcome, report.Reason = ChangeWaiting, "acceptance_pending"
		for _, record := range history {
			if record.CommitSHA == request.Revision && record.Valid {
				// It was accepted once, so the branch was rewritten since.
				report.Outcome, report.Reason = ChangeUnknown, "history_rewritten"
			} else if record.CommitSHA == request.Revision {
				report.Outcome, report.Reason = ChangeBlocked, "revision_rejected"
			}
		}
		return nil
	}

	change := revisionChange{changeReader: r, state: state, history: history}
	if change.after, err = r.document(ctx, request.Revision); err != nil {
		return err
	}
	if request.Base != "" {
		change.before, err = r.document(ctx, request.Base)
		if err != nil && !errors.Is(err, forge.ErrNotFound) {
			return err
		}
	}
	if change.accepted, err = r.document(ctx, state.DesiredSHA.String); err != nil {
		return err
	}
	if err := change.evaluate(ctx, report); err != nil {
		return err
	}
	if bytes.Equal(change.before.raw, change.after.raw) {
		report.settle("document_unchanged")
	} else {
		report.settle("no_runtime_effect")
	}
	return nil
}

type revisionChange struct {
	*changeReader
	state                   store.Status
	history                 []store.RevisionRecord
	before, after, accepted changeDocument
}

func (c *revisionChange) evaluate(ctx context.Context, report *ChangeReport) error {
	same := bytes.Equal(c.before.raw, c.after.raw)
	readable := c.after.valid != nil && c.accepted.valid != nil && (c.before.raw == nil || c.before.valid != nil)
	names := map[string]bool{}
	for _, unit := range c.state.Units {
		names[unit.Name] = true
	}
	for _, document := range []changeDocument{c.before, c.after} {
		if document.valid != nil {
			for name := range document.valid.Spec.Units {
				names[name] = true
			}
		}
	}
	for _, name := range slices.Sorted(maps.Keys(names)) {
		destination := ChangeDestination{Kind: "unit", Deployment: c.state.Deployment, Name: name,
			Outcome: ChangeNoRollout, Reason: "unaffected"}
		var unit *store.Unit
		if i := slices.IndexFunc(c.state.Units, func(unit store.Unit) bool { return unit.Name == name }); i >= 0 {
			unit = &c.state.Units[i]
			describeUnit(&destination, c.state, *unit)
		}
		switch {
		case same:
		case !readable:
			destination.Affected = true
			destination.set(ChangeUnknown, "history_unreadable")
		default:
			if err := c.unit(ctx, &destination, unit); err != nil {
				return err
			}
		}
		report.Destinations = append(report.Destinations, destination)
	}

	names = map[string]bool{}
	for _, installation := range c.state.Installations {
		names[installation.Name] = true
	}
	for _, document := range []changeDocument{c.before, c.after} {
		if document.valid != nil {
			for name := range document.valid.Spec.Installations {
				names[name] = true
			}
		}
	}
	for _, name := range slices.Sorted(maps.Keys(names)) {
		destination := ChangeDestination{Kind: "installation", Deployment: c.state.Deployment, Name: name,
			Outcome: ChangeNoRollout, Reason: "unaffected"}
		var delivery *store.InstallationDelivery
		if slices.ContainsFunc(c.state.Installations, func(i store.Installation) bool { return i.Name == name }) {
			read, err := c.Store.InstallationDelivery(c.state.Deployment, name)
			if err != nil {
				return err
			}
			delivery = &read
			describeInstallation(&destination, read)
		}
		switch {
		case same:
		case !readable:
			destination.Affected = true
			destination.set(ChangeUnknown, "history_unreadable")
		default:
			if err := c.installation(&destination, delivery); err != nil {
				return err
			}
		}
		report.Destinations = append(report.Destinations, destination)
	}

	if same {
		return nil
	}
	if !readable {
		if len(report.Destinations) == 0 {
			// Nothing else would say that the comparison was impossible.
			report.Destinations = append(report.Destinations, ChangeDestination{Kind: "deployment",
				Deployment: c.state.Deployment, Name: c.state.Deployment,
				Affected: true, Outcome: ChangeUnknown, Reason: "history_unreadable"})
		}
		return nil
	}
	before := map[string]contract.Credential{}
	if c.before.valid != nil {
		before = c.before.valid.Spec.Credentials
	}
	after := c.after.valid.Spec.Credentials
	names = map[string]bool{}
	for _, name := range slices.Concat(slices.Collect(maps.Keys(before)), slices.Collect(maps.Keys(after))) {
		names[name] = true
	}
	for _, name := range slices.Sorted(maps.Keys(names)) {
		destination, err := c.credential(name, before, after)
		if err != nil {
			return err
		}
		if destination.Affected {
			report.Destinations = append(report.Destinations, destination)
		}
	}
	return nil
}

// credential follows a standalone credential. Only its state can change in
// place, and dropping a retired one needs its completed removal first.
func (c *revisionChange) credential(name string, before, after map[string]contract.Credential) (ChangeDestination, error) {
	declared, found := after[name]
	d := ChangeDestination{Kind: "credential", Deployment: c.state.Deployment, Name: name,
		Target: declared.Target, Executor: declared.Executor}
	old, existed := before[name]
	if !found || existed && old.Lifecycle() == declared.Lifecycle() {
		return d, nil
	}
	d.Affected = true
	accepted, kept := c.accepted.valid.Spec.Credentials[name]
	acceptedActive := kept && accepted.Lifecycle() == contract.InstallationActive
	if declared.Lifecycle() != contract.InstallationActive {
		if acceptedActive {
			d.set(ChangeSuperseded, effectReverted)
			return d, nil
		}
		return d, c.withdrawn(&d, declared.Binding)
	}
	if !acceptedActive {
		d.set(ChangeSuperseded, "retired")
		return d, nil
	}
	return d, c.granted(&d, declared.Owner, declared.Binding)
}

// granted confirms credentials from the records of their executor.
func (r *changeReader) granted(d *ChangeDestination, owner string, bindings ...string) error {
	d.set(ChangeLive, "credential_delivered")
	for _, name := range bindings {
		binding, err := r.Store.BindingDelivery(d.Target, d.Executor, name, owner)
		if err != nil {
			return err
		}
		if binding.Usable && binding.Connected {
			continue
		}
		d.Detail = name
		switch {
		case binding.Usable:
			d.set(ChangeUnknown, "observation_stale")
		case binding.Failed:
			d.set(ChangeBlocked, "credential_failed")
		case !binding.Connected:
			d.set(ChangeWaiting, "target_offline")
		default:
			d.set(ChangeWaiting, "credential_pending")
		}
		return nil
	}
	return nil
}

// withdrawn confirms that an executor removed credentials nothing else on it
// still requests.
func (r *changeReader) withdrawn(d *ChangeDestination, bindings ...string) error {
	d.set(ChangeNoRollout, "retired")
	for _, name := range bindings {
		binding, err := r.Store.BindingDelivery(d.Target, d.Executor, name, "")
		if err != nil {
			return err
		}
		if binding.Requested || !binding.Held {
			continue
		}
		d.Detail = name
		switch {
		case !binding.Connected:
			d.set(ChangeWaiting, "target_offline")
		case binding.Failed:
			d.set(ChangeBlocked, "retirement_failed")
		default:
			d.set(ChangeWaiting, "retirement_pending")
		}
		return nil
	}
	return nil
}

func describeUnit(d *ChangeDestination, state store.Status, unit store.Unit) {
	d.Target, d.Executor, d.LiveRevision = unit.Target, unit.Executor, unit.LiveSHA.String
	d.DesiredRevision = state.DesiredSHA.String
	if unit.Freeze != nil {
		d.DesiredRevision = unit.Freeze.Revision
	}
	if unit.LiveSHA.Valid {
		d.Health = &ChangeHealth{Status: unit.CurrentHealth.Status, ObservedAt: unit.CurrentHealth.ObservedAt.String}
	}
}

// changeIntent is what one document asks of one unit. fields is nil unless
// the unit is active there; delivered follows a freeze.
type changeIntent struct {
	declared, retired, frozen bool
	fields, delivered         map[string]string
	deliveredBy               string
}

func (c *revisionChange) intent(ctx context.Context, document changeDocument, unit string) (changeIntent, error) {
	if document.valid == nil {
		return changeIntent{}, nil
	}
	declared, found := document.valid.Spec.Units[unit]
	intent := changeIntent{declared: found, retired: declared.State == contract.UnitRetired, frozen: declared.Freeze != nil,
		deliveredBy: document.revision}
	if !found || intent.retired {
		return intent, nil
	}
	fields, err := document.valid.UnitActivationFields(unit)
	if err != nil {
		return intent, err
	}
	intent.fields, intent.delivered = fields, fields
	if intent.frozen {
		intent.deliveredBy = declared.Freeze.Revision
		frozen, err := c.document(ctx, declared.Freeze.Revision)
		if err != nil {
			return intent, err
		}
		intent.delivered = nil
		if frozen.valid != nil {
			if intent.delivered, err = frozen.valid.UnitActivationFields(unit); err != nil {
				return intent, err
			}
		}
	}
	return intent, nil
}

func (c *revisionChange) unit(ctx context.Context, d *ChangeDestination, unit *store.Unit) error {
	before, err := c.intent(ctx, c.before, d.Name)
	if err != nil {
		return err
	}
	after, err := c.intent(ctx, c.after, d.Name)
	if err != nil {
		return err
	}
	accepted, err := c.intent(ctx, c.accepted, d.Name)
	if err != nil {
		return err
	}
	if after.fields == nil {
		// Only a unit that was active, or never ran, can be newly retired here.
		// Dropping a declaration needs its completed purge first.
		if !after.retired || before.retired {
			return nil
		}
		d.Affected = true
		return c.retirement(ctx, d, unit, accepted)
	}
	base, want := before.delivered, after.delivered
	if (before.frozen && base == nil && before.fields != nil) || want == nil {
		d.Affected = true
		d.set(ChangeUnknown, "history_unreadable")
		return nil
	}
	if maps.Equal(base, want) {
		// A frozen unit keeps running its pinned revision whatever is declared.
		base, want = before.fields, after.fields
	}
	if maps.Equal(base, want) {
		return nil
	}
	d.Affected = true
	d.ExpectedImages = unitImages(c.after.valid.Result, d.Name)

	liveHas, liveKnown := false, true
	if unit != nil && unit.LiveSHA.Valid {
		live, err := c.document(ctx, unit.LiveSHA.String)
		if err != nil {
			return err
		}
		if live.valid != nil {
			fields, err := live.valid.UnitActivationFields(d.Name)
			if err != nil {
				return err
			}
			liveHas = effectOf(base, want, fields) == effectKept
			d.LiveImages = unitImages(live.valid.Result, d.Name)
		} else {
			// An unreadable old document still has its accepted image pins. A
			// different image proves that the change has not arrived.
			summary, err := c.Store.RevisionResult(c.repository.DeploymentID, unit.LiveSHA.String)
			if err != nil && !errors.Is(err, store.ErrNotFound) {
				return err
			}
			liveKnown = err == nil && unitImagesDiffer(summary, c.after.valid.Result, d.Name)
			d.LiveImages = unitImages(summary, d.Name)
		}
	}
	if liveHas && unit.CurrentHealth.Status == store.HealthHealthy {
		d.set(ChangeLive, "healthy")
		return nil
	}
	if accepted.fields == nil {
		d.set(ChangeSuperseded, "retired")
		return c.replacement(ctx, d, func(intent changeIntent) bool { return intent.fields != nil })
	}
	kept := effectOf(base, want, accepted.fields)
	held := kept
	if accepted.frozen {
		held = effectUnclear
		if accepted.delivered != nil {
			held = effectOf(base, want, accepted.delivered)
		}
	}
	switch {
	case kept != effectKept && held != effectKept:
		if kept == effectUnclear {
			d.set(ChangeUnknown, "changed_again")
			return nil
		}
		d.set(ChangeSuperseded, kept)
		return c.replacement(ctx, d, func(intent changeIntent) bool {
			return intent.fields != nil && effectOf(base, want, intent.fields) == effectKept
		})
	case held != effectKept:
		d.set(ChangeBlocked, "frozen")
		return nil
	case !liveKnown:
		d.set(ChangeUnknown, "live_revision_unreadable")
		return nil
	}
	return c.pending(d, *unit, liveHas)
}

// pending explains why an accepted effect is not confirmed on an active unit.
func (r *changeReader) pending(d *ChangeDestination, unit store.Unit, liveHas bool) error {
	if liveHas {
		switch unit.CurrentHealth.Status {
		case store.HealthHealthy:
			d.set(ChangeLive, "healthy")
		case store.HealthDegraded:
			d.set(ChangeBlocked, "unhealthy")
		case store.HealthUnreachable:
			d.set(ChangeUnknown, "target_unreachable")
		default:
			d.set(ChangeUnknown, "health_stale")
		}
		return nil
	}
	delivery, err := r.Store.UnitDelivery(d.Deployment, d.Name)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		return err
	}
	switch delivery.Problem {
	case "execution":
		d.set(ChangeBlocked, "activation_failed")
		return nil
	case "preparation":
		d.set(ChangeBlocked, "activation_preparation_failed")
		return nil
	case "comparison":
		d.set(ChangeBlocked, "comparison_unavailable")
		return nil
	case "dependency":
		d.set(ChangeWaiting, "dependency_pending")
		return nil
	}
	return r.lane(d, unit, "activation_pending")
}

// lane separates an absent host and running work from work not started yet.
func (r *changeReader) lane(d *ChangeDestination, unit store.Unit, otherwise string) error {
	online, err := r.Store.UnitDeliveryConnected(unit)
	if err != nil {
		return err
	}
	if !online {
		d.set(ChangeWaiting, "target_offline")
		return nil
	}
	busy, err := r.Store.UnitDeliveryBusy(d.Deployment, unit.Target, unit.Executor)
	if err != nil {
		return err
	}
	if busy {
		otherwise = "operation_running"
	}
	d.set(ChangeWaiting, otherwise)
	return nil
}

// retirement confirms a withdrawal from the lifecycle record. The declared
// state alone says only that it was requested.
func (c *revisionChange) retirement(ctx context.Context, d *ChangeDestination, unit *store.Unit, accepted changeIntent) error {
	switch {
	case accepted.fields != nil:
		d.set(ChangeSuperseded, effectReverted)
		return c.replacement(ctx, d, func(intent changeIntent) bool { return intent.retired })
	case unit == nil, unit.PurgedAt.Valid:
		// Acceptance removes a declaration only after its purge completed.
		d.set(ChangeNoRollout, "purged")
	case unit.RetiredAt.Valid && !unit.LiveSHA.Valid:
		d.set(ChangeNoRollout, "retired")
	default:
		return c.lane(d, *unit, "retirement_pending")
	}
	return nil
}

// replacement names the accepted revision that ended the effect, searching
// back from the accepted one within a bounded number of documents.
func (c *revisionChange) replacement(ctx context.Context, d *ChangeDestination, keeps func(changeIntent) bool) error {
	const limit = 30
	found := ""
	for i, read := len(c.history)-1, 0; i >= 0 && read < limit; i-- {
		record := c.history[i]
		if !record.Valid || found == "" && record.CommitSHA != c.accepted.revision {
			continue
		}
		read++
		document, err := c.document(ctx, record.CommitSHA)
		if err != nil {
			return err
		}
		if document.valid == nil {
			return nil
		}
		intent, err := c.intent(ctx, document, d.Name)
		if err != nil {
			return err
		}
		if keeps(intent) {
			d.ReplacedBy = found
			return nil
		}
		found = record.CommitSHA
	}
	return nil
}

const (
	effectKept     = "kept"
	effectReverted = "reverted"
	effectReplaced = "replaced"
	effectUnclear  = "unclear"
)

// effectOf tells whether everything that changed from base to want is still
// so in now. A list changed once more can keep the effect inside it, so that
// stays unclear.
func effectOf(base, want, now map[string]string) string {
	result := effectKept
	check := func(path string) {
		current, present := now[path]
		wanted, declared := want[path]
		if present == declared && current == wanted {
			return
		}
		old, existed := base[path]
		switch {
		case present == existed && current == old:
			if result != effectReplaced {
				result = effectReverted
			}
		case strings.HasPrefix(current, "[") && strings.HasPrefix(wanted, "["):
			if result == effectKept {
				result = effectUnclear
			}
		default:
			result = effectReplaced
		}
	}
	for path, value := range want {
		if old, existed := base[path]; !existed || old != value {
			check(path)
		}
	}
	for path := range base {
		if _, declared := want[path]; !declared {
			check(path)
		}
	}
	return result
}

func unitImages(result contract.Result, unit string) []ChangeImage {
	var images []ChangeImage
	for _, image := range result.Images {
		if image.Unit == unit || image.Unit == "" && len(result.Units) == 1 && result.Units[0].Name == unit {
			images = append(images, ChangeImage{Service: image.Service, PackagePath: image.PackagePath, Digest: image.Digest})
		}
	}
	return images
}

func (c *revisionChange) installation(d *ChangeDestination, delivery *store.InstallationDelivery) error {
	before, _, err := installationFields(c.before, d.Name)
	if err != nil {
		return err
	}
	after, active, err := installationFields(c.after, d.Name)
	if err != nil {
		return err
	}
	if after == nil || maps.Equal(before, after) {
		return nil // Only an already retired declaration can be dropped.
	}
	d.Affected = true
	declared := c.after.valid.Spec.Installations[d.Name]
	d.Target, d.Executor = declared.Target, declared.Executor
	old, existed := contract.Installation{}, false
	if c.before.valid != nil {
		old, existed = c.before.valid.Spec.Installations[d.Name]
	}
	accepted, acceptedActive, err := installationFields(c.accepted, d.Name)
	if err != nil {
		return err
	}
	if !active {
		if acceptedActive {
			d.set(ChangeSuperseded, effectReverted)
			return nil
		}
		// Retiring stops selection, and files stay until an explicit purge.
		// What gives access has to leave the executor.
		if err := c.withdrawn(d, slices.Concat(old.Bindings, declared.Bindings)...); err != nil || d.Outcome != ChangeNoRollout {
			return err
		}
		held, err := c.Store.HeldInstallationSecrets(d.Deployment, d.Name)
		if err != nil || len(held) == 0 {
			return err
		}
		executor, err := c.Store.BindingDelivery(d.Target, d.Executor, "", "")
		if err != nil {
			return err
		}
		if executor.Connected {
			d.set(ChangeWaiting, "retirement_pending")
		} else {
			d.set(ChangeWaiting, "target_offline")
		}
		return nil
	}
	if !acceptedActive {
		d.set(ChangeSuperseded, "retired")
		return nil
	}
	switch effect := effectOf(before, after, accepted); effect {
	case effectKept:
	case effectUnclear:
		d.set(ChangeUnknown, "changed_again")
		return nil
	default:
		d.set(ChangeSuperseded, effect)
		return nil
	}
	if delivery == nil {
		return fmt.Errorf("accepted installation %q has no record", d.Name)
	}
	installed(d, *delivery)
	if d.Outcome != ChangeLive {
		return nil
	}
	if old.State == contract.InstallationRetired {
		old.Bindings, old.Secrets = nil, nil // Withdrawn when it was retired.
	}
	if !maps.Equal(old.Secrets, declared.Secrets) && !delivery.SecretsDelivered {
		d.set(ChangeWaiting, "secrets_pending")
		return nil
	}
	without := func(from, names []string) []string {
		return slices.DeleteFunc(slices.Clone(from), func(name string) bool { return slices.Contains(names, name) })
	}
	if err := c.withdrawn(d, without(old.Bindings, declared.Bindings)...); err != nil || d.Outcome != ChangeNoRollout {
		return err
	}
	if err := c.granted(d, "", without(declared.Bindings, old.Bindings)...); err != nil || d.Outcome != ChangeLive {
		return err
	}
	if existed && len(without(old.Capabilities, declared.Capabilities))+len(without(declared.Capabilities, old.Capabilities)) != 0 {
		// Only a selection carries capabilities, and this change queued none.
		d.set(ChangeUnknown, "access_not_tracked")
		return nil
	}
	d.set(ChangeLive, "installed")
	return nil
}

// installationFields is what one document asks of an installation, with the
// image pins of the release that a coupled installation follows.
func installationFields(document changeDocument, name string) (map[string]string, bool, error) {
	if document.valid == nil {
		return nil, false, nil
	}
	declared, found := document.valid.Spec.Installations[name]
	if !found {
		return nil, false, nil
	}
	if declared.State == "" {
		declared.State = contract.InstallationActive
	}
	pins := map[string]string{}
	for _, pin := range document.valid.Result.Artifacts {
		if declared.Release != "" && pin.ReleaseGroup == declared.Release {
			pins[pin.PackagePath] = pin.Digest
		}
	}
	body, err := json.Marshal(struct {
		contract.Installation
		Pins map[string]string
	}{declared, pins})
	if err != nil {
		return nil, false, err
	}
	fields, err := contract.Fields(body)
	return fields, declared.State == contract.InstallationActive, err
}

func describeInstallation(d *ChangeDestination, delivery store.InstallationDelivery) {
	i := delivery.Resolution.Installation
	d.Target, d.Executor = i.TargetID, i.ExecutorID
	d.Installation = &ChangeInstallation{Family: i.Family, Variant: i.Variant,
		ExpectedVersion: i.DesiredVersion, InstalledVersion: i.LiveVersion, InstalledCommit: i.LiveSourceCommit,
		SelectedVersion: i.SelectedVersion, Observation: delivery.Observation, ObservedAt: i.ObservedAt.String}
	if i.Application != "" && i.RunningObserved {
		d.Installation.RunningVersions = slices.DeleteFunc(strings.Split(i.RunningVersion, ","),
			func(version string) bool { return version == "" })
	}
}

// installed confirms the resolved package of an active installation.
func installed(d *ChangeDestination, delivery store.InstallationDelivery) {
	i := delivery.Resolution.Installation
	switch {
	case delivery.Resolution.Blocker != "":
		d.set(ChangeBlocked, "installation_unresolved")
		d.Detail = delivery.Resolution.Blocker
	case delivery.Installed && delivery.Selected && delivery.Observation != "current":
		d.set(ChangeUnknown, "observation_"+delivery.Observation)
	case delivery.Installed && delivery.Selected && i.RestartOnUpdate &&
		slices.ContainsFunc(d.Installation.RunningVersions, func(version string) bool { return version != i.DesiredVersion }):
		d.set(ChangeWaiting, "restart_pending")
	case delivery.Installed && delivery.Selected:
		d.set(ChangeLive, "installed")
	case !delivery.Connected:
		d.set(ChangeWaiting, "target_offline")
	case delivery.Failed:
		d.set(ChangeBlocked, "installation_failed")
	default:
		d.set(ChangeWaiting, "installation_pending")
	}
}
