package activation

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/nostreka/wepwawet/internal/contract"
	"github.com/nostreka/wepwawet/internal/store"
)

var (
	errDocumentInvalid      = errors.New("deployment document is invalid")
	errHistoricalComparison = errors.New("historical unit comparison unavailable")
)

// Automatic delivers accepted unit changes through the ordinary activation
// service. Operation history, not process memory, suppresses failed attempts.
// The cache only avoids fetching and rendering immutable Git documents again.
type Automatic struct {
	service   *Service
	documents map[string]contract.Validated
	wake      chan struct{}
}

func NewAutomatic(service *Service) *Automatic {
	return &Automatic{service: service, documents: map[string]contract.Validated{}, wake: make(chan struct{}, 1)}
}

// Wake starts the next pass now instead of at the next tick. Accepting a
// revision creates work, and completing an operation frees the lane of the
// next one. It never blocks: a pass that has not started covers both callers.
func (a *Automatic) Wake() {
	select {
	case a.wake <- struct{}{}:
	default:
	}
}

func (a *Automatic) Run(ctx context.Context, log *slog.Logger) {
	ticker := time.NewTicker(time.Minute)
	defer ticker.Stop()
	for {
		if err := a.Reconcile(ctx, log); err != nil && ctx.Err() == nil {
			log.Warn("automatic unit delivery", "error", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		case <-a.wake:
		}
	}
}

type deploymentEvaluation struct {
	state   store.Status
	pending []unitEvaluation
	blocked bool
}

type unitEvaluation struct {
	unit     store.Unit
	delivery store.UnitDelivery
}

// Reconcile evaluates every unit before selecting work, so a failed unit stops
// its deployment even when a different unit sorts before it. At most one unit
// per deployment is queued; later revisions coalesce until that work finishes.
func (a *Automatic) Reconcile(ctx context.Context, log *slog.Logger) error {
	// Rotation participants deliver through the same target lanes. Settling
	// them first lets a rotation that found its lane busy, or whose generation
	// an ordinary activation already delivered, finish without a resume.
	if err := a.service.Store.SettleOpenRotations(); err != nil {
		log.Warn("rotation settlement deferred", "error", err)
	}
	states, err := a.service.Store.Status("")
	if err != nil {
		return err
	}
	var evaluations []deploymentEvaluation
	for _, state := range states {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if !state.DesiredSHA.Valid {
			continue
		}
		pending, blocked, err := a.evaluateDeployment(ctx, state, log)
		if err != nil {
			if !errors.Is(err, store.ErrConflict) {
				log.Warn("automatic unit comparison deferred", "deployment", state.Deployment, "error", err)
			}
			continue
		}
		evaluations = append(evaluations, deploymentEvaluation{state, pending, blocked})
	}
	// Evaluate the whole fleet before scheduling: consumers must see current
	// provider failures and pending inputs, regardless of deployment sort order.
	for _, evaluation := range evaluations {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if evaluation.blocked || len(evaluation.pending) == 0 {
			continue
		}

		if err := a.deliver(ctx, evaluation.state.Deployment, log); err != nil && !errors.Is(err, store.ErrConflict) {
			log.Warn("automatic unit delivery deferred", "deployment", evaluation.state.Deployment, "error", err)
		}
	}
	return nil
}

func (a *Automatic) evaluateDeployment(ctx context.Context, state store.Status, log *slog.Logger) ([]unitEvaluation, bool, error) {
	var eligible []store.Unit
	for _, unit := range state.Units {
		if unit.State == store.UnitActive && unit.Freeze == nil {
			eligible = append(eligible, unit)
		}
	}
	if len(eligible) == 0 {
		return nil, false, nil
	}
	database := a.service.Store
	repository, err := database.RepositoryByDeployment(state.Deployment)
	if err != nil {
		return nil, true, err
	}
	var pending []unitEvaluation
	blocked := false
	for _, unit := range eligible {
		value, err := a.evaluate(ctx, repository, unit, state.DesiredSHA.String)
		if errors.Is(err, store.ErrBusy) {
			// Compound work can still be pending between its executor and
			// route steps even though no ordinary lane is currently occupied.
			blocked, err = true, nil
		}
		if err != nil {
			if !errors.Is(err, errHistoricalComparison) {
				return nil, true, err
			}
			value.Problem = "comparison"
			log.Warn("automatic unit comparison unavailable", "deployment", state.Deployment, "unit", unit.Name, "error", err)
		}
		if value.Problem != "" {
			blocked = true
		}
		if err := database.RecordUnitDelivery(state.Deployment, unit.Name, value); err != nil {
			return nil, true, err
		}
		if value.DesiredDigest != "" && value.DesiredDigest != value.LiveDigest {
			pending = append(pending, unitEvaluation{unit, value})
		}
	}
	return pending, blocked, nil
}

func (a *Automatic) deliver(ctx context.Context, deployment string, log *slog.Logger) error {
	database := a.service.Store
	// Work may have completed while later deployments were evaluated. Refresh
	// all siblings once idle, including holds and same-SHA credential delivery.
	busy, err := database.UnitDeliveryBusy(deployment, "", "")
	if err != nil {
		return err
	}
	if busy {
		return nil
	}
	workStamp, err := database.UnitDeliveryWorkStamp(deployment)
	if err != nil {
		return err
	}
	fresh, err := database.Status(deployment)
	if err != nil {
		return err
	}
	if len(fresh) != 1 {
		return nil
	}
	state := fresh[0]
	pending, blocked, err := a.evaluateDeployment(ctx, state, log)
	if err != nil {
		return err
	}
	if blocked {
		return nil
	}
	for _, candidate := range pending {
		unit, value := candidate.unit, candidate.delivery
		busy, err := database.UnitDeliveryBusy(state.Deployment, unit.Target, unit.Executor)
		if err != nil {
			return err
		}
		if busy {
			continue
		}
		online, err := database.UnitDeliveryConnected(unit)
		if errors.Is(err, store.ErrNotFound) {
			continue
		}
		if err != nil {
			return err
		}
		if !online {
			continue
		}
		dependencies, err := database.UnitDeliveryDependencies(state.Deployment, unit.Name)
		if err != nil {
			return err
		}
		if len(dependencies) != 0 {
			value.Problem = "dependency"
			if err := database.RecordUnitDelivery(state.Deployment, unit.Name, value); err != nil {
				return err
			}
			continue
		}
		activationCtx, cancel := context.WithTimeout(ctx, 2*time.Minute)
		outcome, err := a.service.ActivateAutomatic(activationCtx, state.Deployment, unit.Name, value.DesiredSHA, value.DesiredDigest, workStamp)
		cancel()
		if errors.Is(err, store.ErrBusy) || errors.Is(err, store.ErrConflict) || errors.Is(err, store.ErrUnitFrozen) {
			return nil
		}
		if err != nil {
			value.Problem = "preparation"
			if recordErr := database.RecordUnitDelivery(state.Deployment, unit.Name, value); recordErr != nil {
				return recordErr
			}
			log.Warn("automatic unit preparation deferred", "deployment", state.Deployment, "unit", unit.Name, "error", err)
			return nil
		}
		id := outcome.Operation.ID
		if outcome.RunID != "" {
			id = outcome.RunID
		}
		log.Info("automatic unit activation queued", "deployment", state.Deployment, "unit", unit.Name, "revision", value.DesiredSHA, "operation", id)
		return nil
	}
	return nil
}

func (a *Automatic) evaluate(ctx context.Context, repository store.Repository, unit store.Unit, desiredSHA string) (store.UnitDelivery, error) {
	value := store.UnitDelivery{DesiredSHA: desiredSHA, LiveSHA: unit.LiveSHA.String}
	desired, err := a.document(ctx, repository, desiredSHA)
	if err != nil {
		return value, err
	}
	desiredBase, err := desired.UnitActivationDigest(unit.Name)
	if err != nil {
		return value, err
	}
	liveBase := ""
	if unit.LiveSHA.Valid {
		live, liveErr := a.document(ctx, repository, unit.LiveSHA.String)
		if liveErr == nil {
			liveBase, liveErr = live.UnitActivationDigest(unit.Name)
		}
		if liveErr != nil {
			if !errors.Is(liveErr, errDocumentInvalid) {
				return value, liveErr
			}
			// Persisted acceptance summaries remain evidence of immutable image
			// pins even when an old document no longer passes today's schema.
			// A proven image change needs delivery; otherwise comparison waits
			// for an explicit activation rather than guessing equivalence.
			previous, err := a.service.Store.RevisionResult(repository.DeploymentID, unit.LiveSHA.String)
			if err != nil {
				return value, err
			}
			if !unitImagesDiffer(previous, desired.Result, unit.Name) {
				return value, errHistoricalComparison
			}
			liveBase = "historical-image-change:" + unit.LiveSHA.String
		}
	}
	value.DesiredDigest, value.LiveDigest, err = a.service.Store.UnitDeliveryDigests(repository.Deployment, unit.Name, desiredBase, liveBase, desired.Result)
	if err != nil {
		return value, err
	}
	attempt, err := a.service.Store.LatestUnitDeliveryAttempt(repository.Deployment, unit.Name)
	if errors.Is(err, store.ErrNotFound) {
		return value, nil
	}
	if err != nil {
		return value, err
	}
	if attempt.Status == store.OperationPending {
		return value, store.ErrBusy
	}
	if attempt.Status == store.OperationFailed {
		same := attempt.Digest == value.DesiredDigest
		if attempt.Digest == "" {
			same = attempt.SHA == desiredSHA
			if !same {
				failed, err := a.document(ctx, repository, attempt.SHA)
				if err != nil {
					if !errors.Is(err, errDocumentInvalid) {
						return value, err
					}
					previous, summaryErr := a.service.Store.RevisionResult(repository.DeploymentID, attempt.SHA)
					if summaryErr != nil {
						return value, summaryErr
					}
					if !unitImagesDiffer(previous, desired.Result, unit.Name) {
						return value, errHistoricalComparison
					}
				} else {
					base, err := failed.UnitActivationDigest(unit.Name)
					if err != nil {
						return value, err
					}
					same = base == desiredBase
				}
			}
		}
		if same {
			value.Problem = "execution"
		}
	}
	return value, nil
}

func (a *Automatic) document(ctx context.Context, repository store.Repository, sha string) (contract.Validated, error) {
	key := repository.Deployment + "/" + sha
	if validated, found := a.documents[key]; found {
		return validated, nil
	}
	if a.service.Forge == nil {
		return contract.Validated{}, errors.New("automatic delivery has no forge client")
	}
	document, err := a.service.Forge.File(ctx, repository.ProjectID, sha, contract.DocumentName)
	if err != nil {
		return contract.Validated{}, err
	}
	validated, err := contract.Validate(ctx, document, repository.Deployment)
	if err != nil {
		return contract.Validated{}, fmt.Errorf("%w: %v", errDocumentInvalid, err)
	}
	if len(a.documents) >= 128 {
		clear(a.documents)
	}
	a.documents[key] = validated
	return validated, nil
}

func unitImagesDiffer(previous, desired contract.Result, unit string) bool {
	images := func(result contract.Result) map[string]string {
		pins := map[string]string{}
		// Early persisted acceptance summaries recorded deployment-wide OCI
		// image pins as artifacts, before per-unit images were introduced.
		for _, pin := range result.Images {
			if pin.Unit == unit || pin.Unit == "" {
				pins[pin.Service] = pin.PackagePath + "@" + pin.Digest
			}
		}
		return pins
	}
	before, after := images(previous), images(desired)
	if len(previous.Images) == 0 {
		for _, pin := range previous.Artifacts {
			before[pin.Service] = pin.PackagePath + "@" + pin.Digest
		}
	}
	// Historical release pins can be only a subset of rendered services.
	// A different key set alone is not proof that an image changed.
	for service, pin := range before {
		if current, found := after[service]; found && current != pin {
			return true
		}
	}
	return false
}
