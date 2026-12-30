// Package operatoraction owns reviewed, durable submission of the cockpit's
// three bounded actions. HTTP authorization and presentation stay outside it.
package operatoraction

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/nostreka/wepwawet/internal/activation"
	"github.com/nostreka/wepwawet/internal/backup"
	"github.com/nostreka/wepwawet/internal/store"
	"github.com/nostreka/wepwawet/internal/target"
)

const (
	KindUnitActivate         = store.OperatorActionUnitActivate
	KindInstallationActivate = store.OperatorActionInstallationActivate
	KindBackupRun            = store.OperatorActionBackupRun

	FailureInterrupted = store.OperatorActionInterrupted
	FailureStale       = "stale"
	FailurePreparation = "preparation_failed"
	FailureBusy        = "busy"
	FailureBlocked     = "blocked"
)

var (
	ErrStale   = store.ErrOperatorActionStale
	ErrBlocked = store.ErrOperatorActionBlocked
)

type Service struct {
	Store      *store.Store
	Activation *activation.Service
	Backup     *backup.Service
}

type Request struct {
	Kind         string `json:"kind"`
	Deployment   string `json:"deployment,omitempty"`
	Unit         string `json:"unit,omitempty"`
	Installation string `json:"installation,omitempty"`
	Backup       string `json:"backup,omitempty"`
	Source       string `json:"source,omitempty"`
	Target       string `json:"target,omitempty"`
}

type Fact struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

type Review struct {
	ID         string   `json:"id"`
	Kind       string   `json:"kind"`
	Subject    string   `json:"subject"`
	Request    Request  `json:"request"`
	Identities []Fact   `json:"identities"`
	Effects    []string `json:"effects"`
	Blockers   []string `json:"blockers"`
	CreatedAt  string   `json:"created_at"`
}

type Submission struct {
	ID          string               `json:"id"`
	ReviewID    string               `json:"review_id"`
	Status      string               `json:"status"`
	OperationID string               `json:"operation_id,omitempty"`
	RunID       string               `json:"run_id,omitempty"`
	Failure     string               `json:"failure,omitempty"`
	Operation   *store.OperationView `json:"operation,omitempty"`
	CreatedAt   string               `json:"created_at"`
	UpdatedAt   string               `json:"updated_at"`
}

func (s *Service) Review(ctx context.Context, request Request) (Review, error) {
	storedRequest := request.storeRequest()
	guard, err := s.Store.OperatorActionGuard(storedRequest)
	if err != nil {
		return Review{}, err
	}
	review := Review{Kind: request.Kind, Request: request, Identities: []Fact{}, Effects: []string{}, Blockers: []string{}}
	switch request.Kind {
	case KindUnitActivate:
		err = s.reviewUnit(request, guard, &review)
	case KindInstallationActivate:
		err = s.reviewInstallation(request, guard, &review)
	case KindBackupRun:
		err = s.reviewBackup(ctx, request, guard, &review)
	default:
		err = fmt.Errorf("unknown operator action kind %q", request.Kind)
	}
	if err != nil {
		return Review{}, err
	}
	requestJSON, _ := json.Marshal(request)
	identitiesJSON, _ := json.Marshal(review.Identities)
	effectsJSON, _ := json.Marshal(review.Effects)
	blockersJSON, _ := json.Marshal(review.Blockers)
	record, err := s.Store.CreateOperatorActionReview(store.OperatorActionReview{
		Kind: request.Kind, Subject: review.Subject, RequestJSON: string(requestJSON), GuardJSON: guard,
		IdentitiesJSON: string(identitiesJSON), EffectsJSON: string(effectsJSON), BlockersJSON: string(blockersJSON),
	})
	if err != nil {
		return Review{}, err
	}
	review.ID, review.CreatedAt = record.ID, record.CreatedAt
	return review, nil
}

func (s *Service) reviewUnit(request Request, guard string, review *Review) error {
	if request.Deployment == "" || request.Unit == "" || request.Installation != "" || request.Backup != "" || request.Source != "" || request.Target != "" {
		return errors.New("unit activation needs deployment and unit only")
	}
	var snapshot struct {
		DesiredSHA     string `json:"desired_sha"`
		State          string `json:"state"`
		Target         string `json:"target"`
		Executor       string `json:"executor"`
		Runtime        string `json:"runtime"`
		FreezeRevision string `json:"freeze_revision"`
		FreezeReason   string `json:"freeze_reason"`
		Capabilities   string `json:"target_capabilities"`
		Providers      []struct {
			Grant      string `json:"grant"`
			Deployment string `json:"deployment"`
			Unit       string `json:"unit"`
			DesiredSHA string `json:"desired_sha"`
			Target     string `json:"target"`
		} `json:"providers"`
	}
	if err := json.Unmarshal([]byte(guard), &snapshot); err != nil {
		return err
	}
	review.Subject = request.Deployment + "/" + request.Unit
	review.Identities = append(review.Identities,
		Fact{Name: "accepted revision", Value: snapshot.DesiredSHA},
		Fact{Name: "target", Value: snapshot.Target},
		Fact{Name: "runtime", Value: snapshot.Runtime})
	if snapshot.Executor != "" {
		review.Identities = append(review.Identities, Fact{Name: "executor", Value: snapshot.Target + "/" + snapshot.Executor})
	}
	if snapshot.FreezeRevision != "" {
		review.Identities = append(review.Identities,
			Fact{Name: "effective revision", Value: snapshot.FreezeRevision},
			Fact{Name: "freeze reason", Value: snapshot.FreezeReason})
		review.Blockers = append(review.Blockers, "unit is frozen and cannot be activated")
	}
	if snapshot.State != store.UnitActive {
		review.Blockers = append(review.Blockers, "unit is not active")
	}
	capability := "compose"
	if snapshot.Runtime == "host-application" {
		capability = "caddy"
	}
	var capabilities []string
	if err := json.Unmarshal([]byte(snapshot.Capabilities), &capabilities); err != nil {
		return err
	}
	if !has(capabilities, capability) {
		review.Blockers = append(review.Blockers, "target is not approved for "+capability)
	}
	if snapshot.Runtime == "host-application" {
		review.Effects = append(review.Effects,
			"Replace the host-application material, restart its managed systemd user service, verify health and perform the route handoff")
	} else {
		review.Effects = append(review.Effects,
			"Recreate the unit runtime processes and apply its current routes and publications")
	}
	for _, provider := range snapshot.Providers {
		participant := provider.Deployment + "/" + provider.Unit + "@" + provider.DesiredSHA
		review.Identities = append(review.Identities, Fact{Name: "provider participant", Value: participant})
		review.Effects = append(review.Effects, "Activate provider "+participant+" on "+provider.Target+" before the requested unit")
	}
	return nil
}

func (s *Service) reviewInstallation(request Request, guard string, review *Review) error {
	if request.Deployment == "" || request.Installation == "" || request.Unit != "" || request.Backup != "" || request.Source != "" || request.Target != "" {
		return errors.New("installation activation needs deployment and installation only")
	}
	var snapshot struct {
		Target            string   `json:"target"`
		Executor          string   `json:"executor"`
		Family            string   `json:"family"`
		Variant           string   `json:"variant"`
		Version           string   `json:"version"`
		Digest            string   `json:"digest"`
		SourceCommit      string   `json:"source_commit"`
		Release           string   `json:"release"`
		BindingDigest     string   `json:"binding_digest"`
		RequestedBindings []string `json:"requested_bindings"`
		RestartOnUpdate   bool     `json:"restart_on_update"`
		Blocker           string   `json:"blocker"`
	}
	if err := json.Unmarshal([]byte(guard), &snapshot); err != nil {
		return err
	}
	review.Subject = request.Deployment + "/" + request.Installation
	review.Identities = append(review.Identities,
		Fact{Name: "executor", Value: snapshot.Target + "/" + snapshot.Executor},
		Fact{Name: "family", Value: snapshot.Family},
		Fact{Name: "variant", Value: snapshot.Variant},
		Fact{Name: "version", Value: snapshot.Version},
		Fact{Name: "digest", Value: snapshot.Digest},
		Fact{Name: "source commit", Value: snapshot.SourceCommit})
	if snapshot.Release != "" {
		review.Identities = append(review.Identities, Fact{Name: "accepted release", Value: snapshot.Release})
	}
	if snapshot.BindingDigest != "" {
		review.Identities = append(review.Identities, Fact{Name: "binding digest", Value: snapshot.BindingDigest})
	}
	for _, binding := range snapshot.RequestedBindings {
		review.Identities = append(review.Identities, Fact{Name: "binding", Value: binding})
	}
	if snapshot.Blocker != "" {
		review.Blockers = append(review.Blockers, snapshot.Blocker)
	}
	if snapshot.RestartOnUpdate {
		review.Identities = append(review.Identities, Fact{Name: "restart on update", Value: "enabled"})
		review.Effects = append(review.Effects,
			"Materialize and atomically select the exact artifact; after a changed selection, gracefully restart the application if it was running, or resume its interrupted restart")
	} else {
		review.Effects = append(review.Effects,
			"Materialize and atomically select the exact artifact for the next launch; any running application process is preserved")
	}
	return nil
}

func (s *Service) reviewBackup(_ context.Context, request Request, guard string, review *Review) error {
	if request.Source != "" {
		if request.Target == "" || request.Deployment != "" || request.Unit != "" || request.Backup != "" {
			return errors.New("platform backup source needs source and target only")
		}
		if !target.ValidBackupSource(request.Source) {
			return fmt.Errorf("unknown backup source %s", request.Source)
		}
		var snapshot struct {
			Capabilities   string `json:"target_capabilities"`
			ProviderFacts  string `json:"provider_facts"`
			ModuleCount    int    `json:"module_count"`
			ModuleState    string `json:"module_state"`
			ModuleLive     string `json:"module_live"`
			ModuleObserved string `json:"module_observed"`
			SeedReferences []struct {
				Source string `json:"source"`
				Point  string `json:"point"`
			} `json:"seed_references"`
		}
		if err := json.Unmarshal([]byte(guard), &snapshot); err != nil {
			return err
		}
		review.Subject = "source/" + request.Source
		review.Identities = append(review.Identities,
			Fact{Name: "source", Value: request.Source}, Fact{Name: "target", Value: request.Target},
			Fact{Name: "policy", Value: "standard"},
			Fact{Name: "destinations", Value: strings.Join(target.Destinations, ", ")})
		var capabilities []string
		if err := json.Unmarshal([]byte(snapshot.Capabilities), &capabilities); err != nil {
			return err
		}
		if !has(capabilities, target.BackupCapability) {
			review.Blockers = append(review.Blockers, "target is not approved for backup")
		}
		if snapshot.ModuleCount != 1 || snapshot.ModuleState != "active" || snapshot.ModuleLive != "active" {
			review.Blockers = append(review.Blockers, "no active backup module records this source")
		} else {
			var observed map[string]string
			if json.Unmarshal([]byte(snapshot.ModuleObserved), &observed) != nil {
				review.Blockers = append(review.Blockers, "the active backup module has unusable observed state")
			} else if !commaListHas(observed["brokers"], request.Target) {
				review.Blockers = append(review.Blockers, "target is not in the active backup fleet")
			}
		}
		var facts struct {
			Backup struct {
				Foundations []string `json:"foundations"`
			} `json:"backup"`
		}
		if json.Unmarshal([]byte(snapshot.ProviderFacts), &facts) != nil || !has(facts.Backup.Foundations, request.Source) {
			review.Blockers = append(review.Blockers, "target does not declare this backup source")
		}
		if request.Source == target.SourceRecoverySeed {
			if len(snapshot.SeedReferences) != len(target.FoundationSources) {
				review.Blockers = append(review.Blockers, "a complete foundation set is not available")
			}
			for _, reference := range snapshot.SeedReferences {
				review.Identities = append(review.Identities, Fact{Name: "foundation reference", Value: reference.Source + "/" + reference.Point})
			}
		}
	} else {
		if request.Deployment == "" || request.Unit == "" || request.Backup == "" || request.Target != "" {
			return errors.New("backup coverage needs deployment, unit and backup")
		}
		var snapshot struct {
			Target       string   `json:"target"`
			EffectiveSHA string   `json:"effective_sha"`
			InputsMatch  bool     `json:"inputs_match"`
			State        string   `json:"state"`
			Volume       string   `json:"volume"`
			Database     string   `json:"database"`
			Policy       string   `json:"policy"`
			Consistency  string   `json:"consistency"`
			Capabilities string   `json:"target_capabilities"`
			Destinations []string `json:"destinations"`
		}
		if err := json.Unmarshal([]byte(guard), &snapshot); err != nil {
			return err
		}
		destinations := snapshot.Destinations
		if len(destinations) == 0 {
			destinations = target.Destinations
		}
		review.Subject = request.Deployment + "/" + request.Unit + "/" + request.Backup
		review.Identities = append(review.Identities, Fact{Name: "target", Value: snapshot.Target},
			Fact{Name: "effective revision", Value: snapshot.EffectiveSHA},
			Fact{Name: "policy", Value: snapshot.Policy},
			Fact{Name: "destinations", Value: strings.Join(destinations, ", ")})
		if snapshot.Volume != "" {
			review.Identities = append(review.Identities, Fact{Name: "volume", Value: snapshot.Volume})
		}
		if snapshot.Database != "" {
			review.Identities = append(review.Identities, Fact{Name: "database", Value: snapshot.Database})
		}
		if snapshot.Consistency != "" {
			review.Identities = append(review.Identities, Fact{Name: "consistency", Value: snapshot.Consistency})
		}
		var capabilities []string
		if err := json.Unmarshal([]byte(snapshot.Capabilities), &capabilities); err != nil {
			return err
		}
		if !has(capabilities, target.BackupCapability) {
			review.Blockers = append(review.Blockers, "target is not approved for backup")
		}
		if snapshot.State != store.UnitActive {
			review.Blockers = append(review.Blockers, "unit is not active")
		}
		if !snapshot.InputsMatch {
			review.Blockers = append(review.Blockers, "unit is not live on its effective revision")
		}
		if snapshot.Policy == "none" {
			review.Blockers = append(review.Blockers, "backup declaration has policy none")
		}
	}
	tgt, err := s.Store.TargetByID(request.Target)
	if request.Target == "" {
		var snapshot struct {
			Target string `json:"target"`
		}
		if decodeErr := json.Unmarshal([]byte(guard), &snapshot); decodeErr != nil {
			return decodeErr
		}
		tgt, err = s.Store.TargetByID(snapshot.Target)
	}
	if err != nil {
		return err
	}
	fresh := false
	if tgt.LastSeenAt.Valid {
		seen, parseErr := time.Parse(time.RFC3339Nano, tgt.LastSeenAt.String)
		fresh = parseErr == nil && time.Since(seen) < 5*time.Minute
	}
	if !fresh {
		review.Blockers = append(review.Blockers, "target has not reported an authenticated heartbeat recently")
	}
	review.Effects = append(review.Effects, "Capture the configured source to its established destinations without changing storage or restoring data")
	return nil
}

// Execute confirms one durable review. The caller owns the detached bounded
// context; once this method begins preparation, browser cancellation is irrelevant.
func (s *Service) Execute(ctx context.Context, reviewID string) (Submission, error) {
	if existing, err := s.SubmissionForReview(reviewID); err == nil {
		return existing, nil
	} else if !errors.Is(err, store.ErrNotFound) {
		return Submission{}, err
	}
	review, err := s.GetReview(reviewID)
	if err != nil {
		return Submission{}, err
	}
	if len(review.Blockers) != 0 {
		return Submission{}, ErrBlocked
	}
	guard, err := s.Store.OperatorActionGuard(review.Request.storeRequest())
	if err != nil {
		return Submission{}, err
	}
	record, owner, err := s.Store.BeginOperatorActionSubmission(reviewID, guard)
	if err != nil {
		return Submission{}, err
	}
	if !owner {
		return s.GetSubmission(record.ID)
	}
	var executeErr error
	switch review.Kind {
	case KindUnitActivate:
		if s.Activation == nil {
			executeErr = errors.New("activation service is unavailable")
		} else {
			_, executeErr = s.Activation.ActivateReviewed(ctx, review.Request.Deployment, review.Request.Unit, record.ID)
		}
	case KindInstallationActivate:
		_, executeErr = s.Store.QueueOperatorInstallation(record.ID)
	case KindBackupRun:
		service := s.Backup
		if service == nil {
			service = &backup.Service{Store: s.Store}
		}
		var plan backup.Plan
		plan, executeErr = service.Resolve(ctx, backup.Request{
			Deployment: review.Request.Deployment, Unit: review.Request.Unit, Backup: review.Request.Backup,
			Source: review.Request.Source, Target: review.Request.Target,
		})
		if executeErr == nil {
			_, executeErr = service.QueueReviewed(plan, record.ID)
		}
	default:
		executeErr = errors.New("unknown operator action")
	}
	if executeErr != nil {
		failure := safeFailure(executeErr)
		if err := s.Store.FailOperatorActionSubmission(record.ID, failure); err != nil {
			return Submission{}, err
		}
	}
	return s.GetSubmission(record.ID)
}

func safeFailure(err error) string {
	switch {
	case errors.Is(err, store.ErrOperatorActionStale):
		return FailureStale
	case errors.Is(err, store.ErrBusy):
		return FailureBusy
	case errors.Is(err, store.ErrOperatorActionBlocked), errors.Is(err, store.ErrUnitFrozen):
		return FailureBlocked
	default:
		return FailurePreparation
	}
}

func (s *Service) GetReview(id string) (Review, error) {
	record, err := s.Store.OperatorActionReviewByID(id)
	if err != nil {
		return Review{}, err
	}
	review := Review{ID: record.ID, Kind: record.Kind, Subject: record.Subject, CreatedAt: record.CreatedAt}
	if err := json.Unmarshal([]byte(record.RequestJSON), &review.Request); err != nil {
		return Review{}, err
	}
	if err := json.Unmarshal([]byte(record.IdentitiesJSON), &review.Identities); err != nil {
		return Review{}, err
	}
	if err := json.Unmarshal([]byte(record.EffectsJSON), &review.Effects); err != nil {
		return Review{}, err
	}
	if err := json.Unmarshal([]byte(record.BlockersJSON), &review.Blockers); err != nil {
		return Review{}, err
	}
	return review, nil
}

func (s *Service) GetSubmission(id string) (Submission, error) {
	record, err := s.Store.OperatorActionSubmissionByID(id)
	if err != nil {
		return Submission{}, err
	}
	return s.submission(record)
}

func (s *Service) SubmissionForReview(reviewID string) (Submission, error) {
	record, err := s.Store.OperatorActionSubmissionByReview(reviewID)
	if err != nil {
		return Submission{}, err
	}
	return s.submission(record)
}

func (s *Service) ListSubmissions(limit int) ([]Submission, error) {
	records, err := s.Store.ListOperatorActionSubmissions(limit)
	if err != nil {
		return nil, err
	}
	submissions := make([]Submission, 0, len(records))
	for _, record := range records {
		submission, err := s.submission(record)
		if err != nil {
			return nil, err
		}
		submissions = append(submissions, submission)
	}
	return submissions, nil
}

func (s *Service) submission(record store.OperatorActionSubmission) (Submission, error) {
	submission := Submission{
		ID: record.ID, ReviewID: record.ReviewID, Status: record.Status,
		OperationID: record.OperationID, RunID: record.RunID, Failure: record.Failure,
		CreatedAt: record.CreatedAt, UpdatedAt: record.UpdatedAt,
	}
	operationID := record.OperationID
	if record.RunID != "" {
		operationID = record.RunID
	}
	if operationID != "" {
		view, err := s.Store.OperationViewByID(operationID)
		if err != nil {
			return Submission{}, err
		}
		submission.Operation = &view
		submission.Status = view.Status
	}
	return submission, nil
}

func (s *Service) RecoverInterrupted() error {
	return s.Store.RecoverInterruptedOperatorActions()
}

func (r Request) storeRequest() store.OperatorActionRequest {
	return store.OperatorActionRequest{
		Kind: r.Kind, Deployment: r.Deployment, Unit: r.Unit, Installation: r.Installation,
		Backup: r.Backup, Source: r.Source, Target: r.Target,
	}
}

func has(values []string, wanted string) bool {
	for _, value := range values {
		if value == wanted {
			return true
		}
	}
	return false
}

func commaListHas(value, wanted string) bool {
	for _, item := range strings.Split(value, ",") {
		if strings.TrimSpace(item) == wanted {
			return true
		}
	}
	return false
}
