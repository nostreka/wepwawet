package store

import (
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/nostreka/wepwawet/internal/contract"
)

// UnitDelivery records an evaluation of exact desired/live revisions, without
// rewriting the revision that actually completed activation.
type UnitDelivery struct {
	DesiredSHA, LiveSHA, DesiredDigest, LiveDigest, Problem string
}

// UnitDeliveryWorkStamp detects work that started or finished after evaluation,
// including a sibling failing or a same-SHA credential activation succeeding.
// Queue admission compares it in its own transaction. Counts use the existing
// durable history; no scheduler reservation or new operation state is needed.
func (s *Store) UnitDeliveryWorkStamp(deployment string) (string, error) {
	return unitDeliveryWorkStamp(s.db, deployment)
}

func unitDeliveryWorkStamp(q querier, deployment string) (string, error) {
	var operations, completed, runs, terminalRuns int64
	err := q.QueryRow(`SELECT COUNT(*),COALESCE(SUM(o.status IN ('succeeded','failed')),0),
		(SELECT COUNT(*) FROM service_grant_runs WHERE consumer_deployment=?),
		(SELECT COUNT(*) FROM service_grant_runs WHERE consumer_deployment=? AND status!='activating')
		FROM operations o JOIN steps s ON s.operation_id=o.id AND s.step_key='execute'
		WHERE s.deployment=?`,
		deployment, deployment, deployment).Scan(&operations, &completed, &runs, &terminalRuns)
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("%d/%d/%d/%d", operations, completed, runs, terminalRuns), nil
}

func (s *Store) RecordUnitDelivery(deployment, unit string, value UnitDelivery) error {
	if err := deliveryProblemCategory(value.Problem); err != nil {
		return err
	}
	result, err := s.db.Exec(`INSERT INTO unit_delivery
		(unit_id, desired_sha, live_sha, desired_digest, live_digest, problem)
		SELECT u.id, ?, ?, ?, ?, ? FROM units u JOIN deployments d ON d.id=u.deployment_id
		JOIN deployment_revisions desired ON desired.id=d.desired_revision_id
		LEFT JOIN deployment_revisions live ON live.id=u.live_revision_id
		WHERE d.name=? AND u.name=? AND desired.commit_sha=? AND COALESCE(live.commit_sha,'')=?
		ON CONFLICT(unit_id) DO UPDATE SET desired_sha=excluded.desired_sha,
		live_sha=excluded.live_sha, desired_digest=excluded.desired_digest,
		live_digest=excluded.live_digest, problem=excluded.problem`,
		value.DesiredSHA, value.LiveSHA, value.DesiredDigest, value.LiveDigest, value.Problem,
		deployment, unit, value.DesiredSHA, value.LiveSHA)
	if err != nil {
		return err
	}
	n, err := result.RowsAffected()
	if err == nil && n == 0 {
		return ErrConflict
	}
	return err
}

func (s *Store) UnitDelivery(deployment, unit string) (UnitDelivery, error) {
	return unitDelivery(s.db, deployment, unit)
}

func unitDelivery(q querier, deployment, unit string) (UnitDelivery, error) {
	var value UnitDelivery
	err := q.QueryRow(`SELECT x.desired_sha,x.live_sha,x.desired_digest,x.live_digest,x.problem
		FROM unit_delivery x JOIN units u ON u.id=x.unit_id JOIN deployments d ON d.id=u.deployment_id
		JOIN deployment_revisions desired ON desired.id=d.desired_revision_id
		LEFT JOIN deployment_revisions live ON live.id=u.live_revision_id
		WHERE d.name=? AND u.name=? AND x.desired_sha=desired.commit_sha
		AND x.live_sha=COALESCE(live.commit_sha,'')`, deployment, unit).
		Scan(&value.DesiredSHA, &value.LiveSHA, &value.DesiredDigest, &value.LiveDigest, &value.Problem)
	if errors.Is(err, sql.ErrNoRows) {
		return value, ErrNotFound
	}
	return value, err
}

func (s *Store) UnitRevisionDrift(deployment, unit, desired, live string) (bool, error) {
	return unitRevisionDrift(s.db, deployment, unit, desired, live)
}

func unitRevisionDrift(q querier, deployment, unit, desired, live string) (bool, error) {
	value, err := unitDelivery(q, deployment, unit)
	if errors.Is(err, ErrNotFound) {
		return desired != live, nil
	}
	if err != nil {
		return false, err
	}
	if value.DesiredSHA != desired || value.LiveSHA != live || value.DesiredDigest == "" || value.LiveDigest == "" {
		return desired != live, nil
	}
	return value.DesiredDigest != value.LiveDigest, nil
}

// UnitDeliveryDigests add required static credential generations to the pure
// document identity. Dynamic lease renewal remains owned by its existing worker.
func (s *Store) UnitDeliveryDigests(deployment, unit, desiredBase, liveBase string, desired contract.Result) (string, string, error) {
	return s.unitDeliveryDigests(deployment, unit, desiredBase, liveBase, desired, nil)
}

// PreparedUnitDeliveryDigest is the desired digest of the static generations a
// prepared activation carries, keyed by binding alias. A rotation committed
// after preparation cannot stamp the attempt with a generation it does not
// deliver. The hashed identities stay the ones UnitDeliveryDigests reads.
func (s *Store) PreparedUnitDeliveryDigest(deployment, unit, base string, desired contract.Result,
	generations map[string]int) (string, error) {
	digest, _, err := s.unitDeliveryDigests(deployment, unit, base, "", desired, generations)
	return digest, err
}

func (s *Store) unitDeliveryDigests(deployment, unit, desiredBase, liveBase string, desired contract.Result,
	prepared map[string]int) (string, string, error) {
	repository, err := s.RepositoryByDeployment(deployment)
	if err != nil {
		return "", "", err
	}
	services := map[string]bool{}
	for _, img := range desired.Images {
		if img.Unit == unit || img.Unit == "" {
			services[img.Service] = true
		}
	}
	aliases := map[string]bool{}
	for _, binding := range desired.Bindings {
		if services[binding.Service] && binding.AppliesTo(unit) {
			aliases["secret/"+binding.Alias] = true
		}
	}
	// Import types belong to the producer and are resolved during acceptance;
	// the document summary alone cannot identify imported database leases.
	declarations, err := s.SecretDeclarations(repository.DeploymentID)
	if err != nil {
		return "", "", err
	}
	for _, declaration := range declarations {
		if declaration.Type == SecretTypeDatabaseCredentials {
			delete(aliases, "secret/"+declaration.SecretID)
		}
	}
	deliveries, err := s.secretDeliveries(repository.DeploymentID, desired)
	if err != nil {
		return "", "", err
	}
	wanted, actual := map[string]any{}, map[string]any{}
	for _, fact := range deliveries[unit] {
		identity, _ := fact["identity"].(string)
		if !aliases[identity] {
			continue
		}
		wanted[identity] = fact["expected_generation"]
		if generation, carried := prepared[strings.TrimPrefix(identity, "secret/")]; carried {
			wanted[identity] = generation
		}
		actual[identity] = fact["delivered_generation"]
	}
	hash := func(base string, versions map[string]any) string {
		if base == "" {
			return ""
		}
		raw, _ := json.Marshal(struct {
			Base        string
			Generations map[string]any
		}{base, versions})
		sum := sha256.Sum256(raw)
		return hex.EncodeToString(sum[:])
	}
	return hash(desiredBase, wanted), hash(liveBase, actual), nil
}

type UnitDeliveryAttempt struct{ ID, SHA, Digest, Status string }

// LatestUnitDeliveryAttempt is the newest activation of the unit or its failed
// restart, which can leave the unit without live containers that the same
// unchanged inputs must not repair automatically. Ordinary operations, the
// unit's own provider activations and the fleet runs it consumes are all
// history; the digest is empty unless the attempt was queued with delivery
// metadata. A consumer attempt is its whole run, so a provider failing before
// the consumer is queued still fails it. A provider attempt is only its own
// operation, so a consumer failing later does not fail a provider that succeeded.
func (s *Store) LatestUnitDeliveryAttempt(deployment, unit string) (UnitDeliveryAttempt, error) {
	var attempt UnitDeliveryAttempt
	var provider sql.NullString
	// RFC 3339 text with trimmed fractions does not sort lexically by time.
	err := s.db.QueryRow(`SELECT h.id,h.sha,COALESCE(a.digest,''),h.provider_status FROM (
		SELECT o.id id,COALESCE(s.desired_sha,'') sha,
		o.created_at created,CASE WHEN p.role IS NOT NULL THEN o.status END provider_status
		FROM operations o JOIN steps s ON s.operation_id=o.id AND s.step_key='execute'
		LEFT JOIN service_grant_run_participants p ON p.operation_id=o.id
		WHERE (o.type IN (?,?) OR (o.type=? AND o.status=?)) AND (p.role IS NULL OR p.role=?)
		AND s.deployment=?
		AND s.unit=?
		UNION ALL SELECT r.id,r.desired_sha,r.created_at,NULL FROM service_grant_runs r
		JOIN service_grant_run_participants p ON p.run_id=r.id AND p.role=? AND p.operation_type=?
		WHERE r.consumer_deployment=? AND r.consumer_unit=?
	) h LEFT JOIN unit_delivery_attempts a ON a.attempt_id=h.id
	ORDER BY julianday(h.created) DESC,h.created DESC LIMIT 1`,
		opActivate, OpHostApplicationActivate, opRestart, StatusFailed, FleetRoleProvider, deployment, unit,
		FleetRoleConsumer, opActivate, deployment, unit).
		Scan(&attempt.ID, &attempt.SHA, &attempt.Digest, &provider)
	if errors.Is(err, sql.ErrNoRows) {
		return attempt, ErrNotFound
	}
	if err != nil {
		return attempt, err
	}
	switch {
	case !provider.Valid:
		view, err := s.OperationViewByID(attempt.ID)
		if err != nil {
			return attempt, err
		}
		attempt.Status = view.Status
	case provider.String == StatusSucceeded:
		attempt.Status = OperationSucceeded
	case provider.String == StatusFailed:
		attempt.Status = OperationFailed
	default:
		attempt.Status = OperationPending
	}
	return attempt, nil
}

func (s *Store) UnitDeliveryBusy(deployment, target, executor string) (bool, error) {
	blocker, err := unitDeliveryBlocker(s.db, deployment, target, executor)
	return blocker != "", err
}

// Installation operations belong to their executor lane. They must not
// reserve the entire deployment while that executor is unavailable. Unit and
// shared-resource operations retain deployment-wide serialization. A backup
// read-back reserves only the deployment whose point it reads, not its target.
func unitDeliveryBlocker(q querier, deployment, target, executor string) (string, error) {
	var id string
	err := q.QueryRow(`SELECT o.id FROM operations o JOIN steps s ON s.operation_id=o.id
		WHERE o.status IN (?,?) AND ((o.target_id=? AND o.executor_id IN ('',?) AND o.type<>?)
		OR (o.type NOT IN (?,?,?,?,?,?) AND s.deployment=?))
		ORDER BY o.created_at,o.id LIMIT 1`, StatusQueued, StatusRunning, target, executor, opBackupReadback,
		OpInstallationSelect, OpAgentReconcile, OpUserConfigurationReconcile, OpInstallationPurge,
		OpInstallationSecretsMaterialize, OpInstallationSecretsRemove, deployment).Scan(&id)
	if !errors.Is(err, sql.ErrNoRows) {
		return id, err
	}
	err = q.QueryRow(`SELECT r.id FROM service_grant_runs r WHERE r.status=?
		AND (r.consumer_deployment=? OR EXISTS (SELECT 1 FROM service_grant_run_participants p
		WHERE p.run_id=r.id AND (p.deployment=? OR p.target_id=?)))
		ORDER BY r.id LIMIT 1`, FleetRunActivating, deployment, deployment, target).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	return id, err
}

func (s *Store) UnitDeliveryConnected(unit Unit) (bool, error) {
	t, err := s.TargetByID(unit.Target)
	if err != nil {
		return false, err
	}
	if t.RevokedAt.Valid || !connected(t.LastSeenAt, time.Now().UTC()) {
		return false, nil
	}
	if unit.Executor != "" {
		executors, err := s.ListExecutors(unit.Target)
		if err != nil {
			return false, err
		}
		for _, e := range executors {
			if e.ID == unit.Executor {
				return connected(e.LastSeenAt, time.Now().UTC()), nil
			}
		}
		return false, nil
	}
	return true, nil
}

// Providers are already declared by the accepted grant graph. A local pending
// grant is not sufficient proof for an unattended consumer activation.
func (s *Store) UnitDeliveryDependencies(deployment, unit string) ([]string, error) {
	grants, err := s.WorkloadGrants(deployment)
	if err != nil {
		return nil, err
	}
	var blocked []string
	seen := map[string]bool{}
	for _, grant := range grants {
		if !grant.DesiredPresent || grant.ConsumerDeployment != deployment || grant.ConsumerUnit != unit {
			continue
		}
		key := grant.ProducerDeployment + "/" + grant.ProviderUnit
		if key == deployment+"/"+unit || seen[key] {
			continue
		}
		seen[key] = true
		states, err := s.Status(grant.ProducerDeployment)
		if err != nil {
			return nil, err
		}
		ready := false
		for _, state := range states {
			stopped := false
			for _, sibling := range state.Units {
				if sibling.State != UnitActive || sibling.Freeze != nil {
					continue
				}
				value, err := s.UnitDelivery(state.Deployment, sibling.Name)
				if err != nil && !errors.Is(err, ErrNotFound) {
					return nil, err
				}
				if errors.Is(err, ErrNotFound) || value.Problem == "execution" || value.Problem == "comparison" {
					stopped = true
				}
			}
			for _, provider := range state.Units {
				if provider.Name != grant.ProviderUnit {
					continue
				}
				busy, err := s.UnitDeliveryBusy(state.Deployment, provider.Target, provider.Executor)
				if err != nil {
					return nil, err
				}
				desired := state.DesiredSHA.String
				if provider.Freeze != nil {
					desired = provider.Freeze.Revision
				}
				drift, err := s.UnitRevisionDrift(state.Deployment, provider.Name, desired, provider.LiveSHA.String)
				if err != nil {
					return nil, err
				}
				ready = provider.State == UnitActive && provider.LiveSHA.Valid && provider.CurrentHealth.Status == HealthHealthy && !busy && !drift && !stopped
			}
		}
		if !ready {
			blocked = append(blocked, key)
		}
	}
	sort.Strings(blocked)
	return blocked, nil
}

// Automatic work must still name the current accepted revision of an active,
// unfrozen unit at queue admission, and waits for deployment work already in
// progress. Explicit lifecycle operations keep their established semantics.
func checkAutomaticActivation(tx *sql.Tx, deployment, unit, desiredSHA, workStamp string) error {
	var sha, state string
	var freeze sql.NullString
	err := tx.QueryRow(`SELECT r.commit_sha,u.state,u.freeze_revision FROM units u JOIN deployments d ON d.id=u.deployment_id
		JOIN deployment_revisions r ON r.id=d.desired_revision_id WHERE d.name=? AND u.name=?`, deployment, unit).Scan(&sha, &state, &freeze)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrConflict
	}
	if err != nil {
		return err
	}
	if freeze.Valid {
		return ErrUnitFrozen
	}
	if sha != desiredSHA || state != UnitActive {
		return ErrConflict
	}
	if err := checkDeliveryIdle(tx, deployment, ""); err != nil {
		return err
	}
	current, err := unitDeliveryWorkStamp(tx, deployment)
	if err != nil {
		return err
	}
	if current != workStamp {
		return ErrConflict
	}
	return nil
}

func deliveryProblemCategory(problem string) error {
	switch problem {
	case "", "comparison", "preparation", "dependency", "execution":
		return nil
	}
	return fmt.Errorf("unknown unit delivery problem %q", strings.TrimSpace(problem))
}
