package store

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"sort"

	"github.com/nostreka/wepwawet/internal/backuppolicy"
)

const (
	OperatorActionUnitActivate         = "unit.activate"
	OperatorActionInstallationActivate = "installation.activate"
	OperatorActionBackupRun            = "backup.run"

	OperatorActionPreparing = "preparing"
	OperatorActionQueued    = "queued"
	OperatorActionFailed    = "failed"

	OperatorActionInterrupted = "interrupted"
)

var (
	ErrOperatorActionStale   = errors.New("operator action review is stale")
	ErrOperatorActionBlocked = errors.New("operator action is blocked")
)

// OperatorActionRequest is the exact selector set retained with a review.
// It contains identities only; adapters expose the equivalent domain request.
type OperatorActionRequest struct {
	Kind         string `json:"kind"`
	Deployment   string `json:"deployment,omitempty"`
	Unit         string `json:"unit,omitempty"`
	Installation string `json:"installation,omitempty"`
	Backup       string `json:"backup,omitempty"`
	Source       string `json:"source,omitempty"`
	Target       string `json:"target,omitempty"`
}

// OperatorActionReview is the durable, value-free snapshot shown before confirmation.
// JSON fields are authored by the operator-action domain and never contain payloads.
type OperatorActionReview struct {
	ID             string
	Kind           string
	Subject        string
	RequestJSON    string
	GuardJSON      string
	IdentitiesJSON string
	EffectsJSON    string
	BlockersJSON   string
	CreatedAt      string
}

// OperatorActionSubmission is the idempotency boundary for one reviewed action.
type OperatorActionSubmission struct {
	ID          string
	ReviewID    string
	Status      string
	OperationID string
	RunID       string
	Failure     string
	CreatedAt   string
	UpdatedAt   string
}

func (s *Store) CreateOperatorActionReview(review OperatorActionReview) (OperatorActionReview, error) {
	if review.Kind != OperatorActionUnitActivate && review.Kind != OperatorActionInstallationActivate && review.Kind != OperatorActionBackupRun {
		return OperatorActionReview{}, fmt.Errorf("unknown operator action kind %q", review.Kind)
	}
	for name, value := range map[string]string{
		"request": review.RequestJSON, "guard": review.GuardJSON, "identities": review.IdentitiesJSON,
		"effects": review.EffectsJSON, "blockers": review.BlockersJSON,
	} {
		if !json.Valid([]byte(value)) {
			return OperatorActionReview{}, fmt.Errorf("operator action %s is not valid JSON", name)
		}
	}
	if review.ID == "" {
		var err error
		review.ID, err = newID()
		if err != nil {
			return OperatorActionReview{}, err
		}
	}
	review.CreatedAt = now()
	_, err := s.db.Exec(`INSERT INTO operator_action_reviews
		(id, kind, subject, request_json, guard_json, identities_json, effects_json, blockers_json, created_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`, review.ID, review.Kind, review.Subject,
		review.RequestJSON, review.GuardJSON, review.IdentitiesJSON, review.EffectsJSON,
		review.BlockersJSON, review.CreatedAt)
	return review, err
}

func (s *Store) OperatorActionReviewByID(id string) (OperatorActionReview, error) {
	return scanOperatorActionReview(s.db.QueryRow(`SELECT id, kind, subject, request_json, guard_json,
		identities_json, effects_json, blockers_json, created_at FROM operator_action_reviews WHERE id = ?`, id))
}

func scanOperatorActionReview(row scanner) (OperatorActionReview, error) {
	var review OperatorActionReview
	err := row.Scan(&review.ID, &review.Kind, &review.Subject, &review.RequestJSON, &review.GuardJSON,
		&review.IdentitiesJSON, &review.EffectsJSON, &review.BlockersJSON, &review.CreatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return OperatorActionReview{}, ErrNotFound
	}
	return review, err
}

// BeginOperatorActionSubmission persists ownership before any external preparation.
// An exact retry returns the existing row and never owns preparation again.
func (s *Store) BeginOperatorActionSubmission(reviewID, currentGuard string) (OperatorActionSubmission, bool, error) {
	tx, err := s.db.Begin()
	if err != nil {
		return OperatorActionSubmission{}, false, err
	}
	defer tx.Rollback()
	if existing, err := operatorActionSubmissionByReview(tx, reviewID); err == nil {
		return existing, false, tx.Commit()
	} else if !errors.Is(err, ErrNotFound) {
		return OperatorActionSubmission{}, false, err
	}
	var expected, requestJSON string
	if err := tx.QueryRow(`SELECT guard_json, request_json FROM operator_action_reviews WHERE id = ?`, reviewID).
		Scan(&expected, &requestJSON); errors.Is(err, sql.ErrNoRows) {
		return OperatorActionSubmission{}, false, ErrNotFound
	} else if err != nil {
		return OperatorActionSubmission{}, false, err
	}
	if expected != currentGuard {
		return OperatorActionSubmission{}, false, ErrOperatorActionStale
	}
	var request OperatorActionRequest
	if err := json.Unmarshal([]byte(requestJSON), &request); err != nil {
		return OperatorActionSubmission{}, false, err
	}
	transactionGuard, err := operatorActionGuard(tx, request)
	if err != nil || transactionGuard != expected {
		if err == nil || errors.Is(err, ErrNotFound) {
			return OperatorActionSubmission{}, false, ErrOperatorActionStale
		}
		return OperatorActionSubmission{}, false, err
	}
	id, err := newID()
	if err != nil {
		return OperatorActionSubmission{}, false, err
	}
	created := now()
	if _, err := tx.Exec(`INSERT INTO operator_action_submissions
		(id, review_id, status, created_at, updated_at) VALUES (?, ?, ?, ?, ?)`,
		id, reviewID, OperatorActionPreparing, created, created); err != nil {
		if isUnique(err) {
			existing, readErr := operatorActionSubmissionByReview(tx, reviewID)
			return existing, false, readErr
		}
		return OperatorActionSubmission{}, false, err
	}
	submission := OperatorActionSubmission{ID: id, ReviewID: reviewID, Status: OperatorActionPreparing,
		CreatedAt: created, UpdatedAt: created}
	return submission, true, tx.Commit()
}

func (s *Store) OperatorActionSubmissionByID(id string) (OperatorActionSubmission, error) {
	return scanOperatorActionSubmission(s.db.QueryRow(operatorActionSubmissionSelect+` WHERE id = ?`, id))
}

func (s *Store) OperatorActionSubmissionByReview(reviewID string) (OperatorActionSubmission, error) {
	return operatorActionSubmissionByReview(s.db, reviewID)
}

func (s *Store) ListOperatorActionSubmissions(limit int) ([]OperatorActionSubmission, error) {
	if limit <= 0 {
		limit = 100
	}
	rows, err := s.db.Query(operatorActionSubmissionSelect+` ORDER BY created_at DESC, id DESC LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var submissions []OperatorActionSubmission
	for rows.Next() {
		submission, err := scanOperatorActionSubmission(rows)
		if err != nil {
			return nil, err
		}
		submissions = append(submissions, submission)
	}
	return submissions, rows.Err()
}

func operatorActionSubmissionByReview(q querier, reviewID string) (OperatorActionSubmission, error) {
	return scanOperatorActionSubmission(q.QueryRow(operatorActionSubmissionSelect+` WHERE review_id = ?`, reviewID))
}

const operatorActionSubmissionSelect = `SELECT id, review_id, status, operation_id, run_id,
	failure, created_at, updated_at FROM operator_action_submissions`

func scanOperatorActionSubmission(row scanner) (OperatorActionSubmission, error) {
	var submission OperatorActionSubmission
	err := row.Scan(&submission.ID, &submission.ReviewID, &submission.Status, &submission.OperationID,
		&submission.RunID, &submission.Failure, &submission.CreatedAt, &submission.UpdatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return OperatorActionSubmission{}, ErrNotFound
	}
	return submission, err
}

func (s *Store) FailOperatorActionSubmission(id, failure string) error {
	if failure == "" {
		return errors.New("operator action failure is required")
	}
	result, err := s.db.Exec(`UPDATE operator_action_submissions SET status = ?, failure = ?, updated_at = ?
		WHERE id = ? AND status = ? AND operation_id = '' AND run_id = ''`,
		OperatorActionFailed, failure, now(), id, OperatorActionPreparing)
	if err != nil {
		return err
	}
	changed, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if changed == 0 {
		if _, err := s.OperatorActionSubmissionByID(id); err != nil {
			return err
		}
	}
	return nil
}

// RecoverInterruptedOperatorActions fails only preparation that had no atomically
// linked work. Linked operations and fleet runs are never rewritten by recovery.
func (s *Store) RecoverInterruptedOperatorActions() error {
	_, err := s.db.Exec(`UPDATE operator_action_submissions SET status = ?, failure = ?, updated_at = ?
		WHERE status = ? AND operation_id = '' AND run_id = ''`, OperatorActionFailed,
		OperatorActionInterrupted, now(), OperatorActionPreparing)
	return err
}

// QueueOperatorActionOperation revalidates the review in the same transaction
// that reserves the target lane and links the durable submission.
func (s *Store) QueueOperatorActionOperation(submissionID, targetID, executorID, typ, payload string) (Operation, error) {
	tx, err := s.db.Begin()
	if err != nil {
		return Operation{}, err
	}
	defer tx.Rollback()
	if err := validateOperatorActionSubmission(tx, submissionID); err != nil {
		return Operation{}, err
	}
	if err := validateOperatorActionPayload(tx, submissionID, targetID, executorID, typ, payload); err != nil {
		return Operation{}, err
	}
	queued, err := queueOperationTx(tx, targetID, executorID, typ, payload)
	if err != nil {
		return Operation{}, err
	}
	if err := linkOperatorActionOperation(tx, submissionID, queued.ID, ""); err != nil {
		return Operation{}, err
	}
	return queued, tx.Commit()
}

func validateOperatorActionPayload(tx *sql.Tx, submissionID, targetID, executorID, typ, payload string) error {
	var kind, guardJSON string
	if err := tx.QueryRow(`SELECT review.kind, review.guard_json FROM operator_action_submissions submission
		JOIN operator_action_reviews review ON review.id = submission.review_id WHERE submission.id = ?`,
		submissionID).Scan(&kind, &guardJSON); err != nil {
		return err
	}
	switch kind {
	case OperatorActionUnitActivate:
		var guard unitActionGuard
		var body struct {
			Deployment string `json:"deployment"`
			Unit       string `json:"unit"`
			Target     string `json:"target"`
			DesiredSHA string `json:"desired_sha"`
		}
		if json.Unmarshal([]byte(guardJSON), &guard) != nil || json.Unmarshal([]byte(payload), &body) != nil {
			return ErrOperatorActionStale
		}
		expectedType := opActivate
		if guard.Runtime == "host-application" {
			expectedType = OpHostApplicationActivate
		}
		if typ != expectedType || targetID != guard.Target || executorID != guard.Executor ||
			body.Deployment != guard.Deployment || body.Unit != guard.Unit ||
			body.DesiredSHA != guard.DesiredSHA || body.Target != guard.Target {
			return ErrOperatorActionStale
		}
	case OperatorActionBackupRun:
		if typ != "backup.run" || executorID != "" {
			return ErrOperatorActionStale
		}
		var body struct {
			Deployment   string   `json:"deployment"`
			Unit         string   `json:"unit"`
			Backup       string   `json:"backup"`
			Volume       string   `json:"volume"`
			Database     string   `json:"database"`
			Source       string   `json:"source"`
			Policy       string   `json:"policy"`
			Consistency  string   `json:"consistency"`
			DesiredSHA   string   `json:"desired_sha"`
			Destinations []string `json:"destinations"`
			References   []struct {
				Source string `json:"source"`
				Point  string `json:"point"`
			} `json:"references"`
		}
		if json.Unmarshal([]byte(payload), &body) != nil {
			return ErrOperatorActionStale
		}
		if body.Source != "" {
			var guard struct {
				Source         string   `json:"source"`
				Target         string   `json:"target"`
				Destinations   []string `json:"destinations"`
				SeedReferences []struct {
					Source string `json:"source"`
					Point  string `json:"point"`
				} `json:"seed_references"`
			}
			if json.Unmarshal([]byte(guardJSON), &guard) != nil || targetID != guard.Target ||
				body.Source != guard.Source || body.Policy != "standard" ||
				!slices.Equal(body.Destinations, guard.Destinations) || len(body.References) != len(guard.SeedReferences) {
				return ErrOperatorActionStale
			}
			for index := range body.References {
				if body.References[index] != guard.SeedReferences[index] {
					return ErrOperatorActionStale
				}
			}
			return nil
		}
		var guard struct {
			Deployment   string   `json:"deployment"`
			Unit         string   `json:"unit"`
			Backup       string   `json:"backup"`
			Target       string   `json:"target"`
			Volume       string   `json:"volume"`
			Database     string   `json:"database"`
			Policy       string   `json:"policy"`
			Consistency  string   `json:"consistency"`
			EffectiveSHA string   `json:"effective_sha"`
			Destinations []string `json:"destinations"`
		}
		if json.Unmarshal([]byte(guardJSON), &guard) != nil || targetID != guard.Target ||
			body.Deployment != guard.Deployment || body.Unit != guard.Unit || body.Backup != guard.Backup ||
			body.Volume != guard.Volume || body.Database != guard.Database || body.Policy != guard.Policy ||
			body.Consistency != guard.Consistency || body.DesiredSHA != guard.EffectiveSHA ||
			!slices.Equal(body.Destinations, guard.Destinations) {
			return ErrOperatorActionStale
		}
	case OperatorActionInstallationActivate:
		return ErrConflict
	default:
		return ErrOperatorActionStale
	}
	return nil
}

func validateOperatorActionFleetPayload(tx *sql.Tx, submissionID, deployment, unit, desiredSHA string,
	grantIDs []string, participants []FleetGrantParticipantSpec) error {
	var kind, guardJSON string
	if err := tx.QueryRow(`SELECT review.kind, review.guard_json FROM operator_action_submissions submission
		JOIN operator_action_reviews review ON review.id = submission.review_id WHERE submission.id = ?`,
		submissionID).Scan(&kind, &guardJSON); err != nil {
		return err
	}
	if kind != OperatorActionUnitActivate {
		return ErrOperatorActionStale
	}
	var guard unitActionGuard
	if json.Unmarshal([]byte(guardJSON), &guard) != nil || deployment != guard.Deployment ||
		unit != guard.Unit || desiredSHA != guard.DesiredSHA || guard.Executor != "" {
		return ErrOperatorActionStale
	}
	expectedGrants := make([]string, 0, len(guard.Providers))
	expectedProviders := map[string]unitActionProvider{}
	for _, provider := range guard.Providers {
		expectedGrants = append(expectedGrants, provider.Grant)
		expectedProviders[provider.Deployment+"\x00"+provider.Unit] = provider
	}
	sort.Strings(expectedGrants)
	suppliedGrants := append([]string(nil), grantIDs...)
	sort.Strings(suppliedGrants)
	if !slices.Equal(expectedGrants, suppliedGrants) || len(participants) != len(expectedProviders)+1 {
		return ErrOperatorActionStale
	}
	for position, participant := range participants {
		var body struct {
			Deployment string `json:"deployment"`
			Unit       string `json:"unit"`
			Target     string `json:"target"`
			DesiredSHA string `json:"desired_sha"`
		}
		if json.Unmarshal([]byte(participant.Payload), &body) != nil || participant.Operation != opActivate ||
			body.Deployment != participant.Deployment || body.Unit != participant.Unit || body.Target != participant.TargetID {
			return ErrOperatorActionStale
		}
		if position == len(participants)-1 {
			if participant.Deployment != guard.Deployment || participant.Unit != guard.Unit ||
				participant.TargetID != guard.Target || body.DesiredSHA != guard.DesiredSHA {
				return ErrOperatorActionStale
			}
			continue
		}
		provider, found := expectedProviders[participant.Deployment+"\x00"+participant.Unit]
		if !found || participant.TargetID != provider.Target || body.DesiredSHA != provider.DesiredSHA ||
			provider.Executor != "" || provider.Runtime == "host-application" {
			return ErrOperatorActionStale
		}
		delete(expectedProviders, participant.Deployment+"\x00"+participant.Unit)
	}
	if len(expectedProviders) != 0 {
		return ErrOperatorActionStale
	}
	return nil
}

func linkOperatorActionOperation(tx *sql.Tx, submissionID, operationID, runID string) error {
	result, err := tx.Exec(`UPDATE operator_action_submissions SET status = ?, operation_id = ?, run_id = ?, updated_at = ?
		WHERE id = ? AND status = ? AND operation_id = '' AND run_id = ''`, OperatorActionQueued,
		operationID, runID, now(), submissionID, OperatorActionPreparing)
	if err != nil {
		return err
	}
	changed, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if changed != 1 {
		return ErrConflict
	}
	return nil
}

func validateOperatorActionSubmission(tx *sql.Tx, submissionID string) error {
	var status, expected, requestJSON string
	err := tx.QueryRow(`SELECT submission.status, review.guard_json, review.request_json
		FROM operator_action_submissions submission JOIN operator_action_reviews review ON review.id = submission.review_id
		WHERE submission.id = ?`, submissionID).Scan(&status, &expected, &requestJSON)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrNotFound
	}
	if err != nil {
		return err
	}
	if status != OperatorActionPreparing {
		return ErrConflict
	}
	var request OperatorActionRequest
	if err := json.Unmarshal([]byte(requestJSON), &request); err != nil {
		return err
	}
	current, err := operatorActionGuard(tx, request)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			return ErrOperatorActionStale
		}
		return err
	}
	if current != expected {
		return ErrOperatorActionStale
	}
	return nil
}

// OperatorActionGuard returns the canonical relevant input identity for review.
// Heartbeat timestamps are deliberately absent.
func (s *Store) OperatorActionGuard(request OperatorActionRequest) (string, error) {
	tx, err := s.beginRead()
	if err != nil {
		return "", err
	}
	defer tx.Rollback()
	guard, err := operatorActionGuard(tx, request)
	if err != nil {
		return "", err
	}
	return guard, tx.Commit()
}

func operatorActionGuard(q querier, request OperatorActionRequest) (string, error) {
	var value any
	var err error
	switch request.Kind {
	case OperatorActionUnitActivate:
		value, err = unitOperatorActionGuard(q, request.Deployment, request.Unit)
	case OperatorActionInstallationActivate:
		value, err = installationOperatorActionGuard(q, request.Deployment, request.Installation)
	case OperatorActionBackupRun:
		value, err = backupOperatorActionGuard(q, request)
	default:
		return "", fmt.Errorf("unknown operator action kind %q", request.Kind)
	}
	if err != nil {
		return "", err
	}
	raw, err := json.Marshal(value)
	return string(raw), err
}

type unitActionGuard struct {
	Deployment     string               `json:"deployment"`
	Unit           string               `json:"unit"`
	DesiredSHA     string               `json:"desired_sha"`
	State          string               `json:"state"`
	Target         string               `json:"target"`
	Executor       string               `json:"executor,omitempty"`
	Runtime        string               `json:"runtime"`
	FreezeRevision string               `json:"freeze_revision,omitempty"`
	FreezeReason   string               `json:"freeze_reason,omitempty"`
	HostFamily     string               `json:"host_family,omitempty"`
	HostVersion    string               `json:"host_version,omitempty"`
	HostVariant    string               `json:"host_variant,omitempty"`
	HostDigest     string               `json:"host_digest,omitempty"`
	HostPort       int                  `json:"host_port,omitempty"`
	Capabilities   string               `json:"target_capabilities"`
	Address        string               `json:"target_address,omitempty"`
	PublicIPv4     string               `json:"public_ipv4,omitempty"`
	PublicIPv6     string               `json:"public_ipv6,omitempty"`
	Artifacts      []unitActionArtifact `json:"artifacts"`
	Providers      []unitActionProvider `json:"providers"`
}

type unitActionArtifact struct {
	Package string `json:"package"`
	Digest  string `json:"digest"`
	Service string `json:"service"`
	Unit    string `json:"unit,omitempty"`
	Release string `json:"release,omitempty"`
}

type unitActionProvider struct {
	Grant              string `json:"grant"`
	Deployment         string `json:"deployment"`
	Unit               string `json:"unit"`
	DesiredSHA         string `json:"desired_sha"`
	Target             string `json:"target"`
	Executor           string `json:"executor,omitempty"`
	Runtime            string `json:"runtime"`
	State              string `json:"state"`
	Freeze             string `json:"freeze,omitempty"`
	Protocol           string `json:"protocol"`
	GrantCapabilities  string `json:"grant_capabilities"`
	ProducerSecret     string `json:"producer_secret"`
	ConsumerService    string `json:"consumer_service"`
	ConsumerAlias      string `json:"consumer_alias"`
	TargetCapabilities string `json:"target_capabilities"`
	Address            string `json:"target_address,omitempty"`
	PublicIPv4         string `json:"public_ipv4,omitempty"`
	PublicIPv6         string `json:"public_ipv6,omitempty"`
}

func unitOperatorActionGuard(q querier, deployment, unit string) (unitActionGuard, error) {
	var guard unitActionGuard
	err := q.QueryRow(`SELECT deployment.name, unit.name, revision.commit_sha, unit.state,
		unit.target, unit.executor_id, unit.runtime, COALESCE(unit.freeze_revision, ''),
		COALESCE(unit.freeze_reason, ''), unit.host_family, unit.host_version, unit.host_variant,
		unit.host_digest, unit.host_port, target.capabilities, target.address,
		target.public_ipv4, target.public_ipv6
		FROM units unit JOIN deployments deployment ON deployment.id = unit.deployment_id
		JOIN deployment_revisions revision ON revision.id = deployment.desired_revision_id
		JOIN targets target ON target.id = unit.target
		WHERE deployment.name = ? AND unit.name = ?`, deployment, unit).Scan(
		&guard.Deployment, &guard.Unit, &guard.DesiredSHA, &guard.State, &guard.Target,
		&guard.Executor, &guard.Runtime, &guard.FreezeRevision, &guard.FreezeReason,
		&guard.HostFamily, &guard.HostVersion, &guard.HostVariant, &guard.HostDigest,
		&guard.HostPort, &guard.Capabilities, &guard.Address, &guard.PublicIPv4, &guard.PublicIPv6)
	if errors.Is(err, sql.ErrNoRows) {
		return unitActionGuard{}, ErrNotFound
	}
	if err != nil {
		return unitActionGuard{}, err
	}
	rows, err := q.Query(`SELECT pin.package_path, pin.digest, pin.service, pin.unit, pin.release_group
		FROM deployment_artifact_pins pin JOIN deployments deployment ON deployment.id = pin.deployment_id
		WHERE deployment.name = ? ORDER BY pin.service, pin.package_path`, deployment)
	if err != nil {
		return unitActionGuard{}, err
	}
	for rows.Next() {
		var artifact unitActionArtifact
		if err := rows.Scan(&artifact.Package, &artifact.Digest, &artifact.Service, &artifact.Unit, &artifact.Release); err != nil {
			rows.Close()
			return unitActionGuard{}, err
		}
		guard.Artifacts = append(guard.Artifacts, artifact)
	}
	if err := rows.Close(); err != nil {
		return unitActionGuard{}, err
	}
	rows, err = q.Query(`SELECT grant.grant_id, producer.name, provider.name, revision.commit_sha,
		provider.target, provider.executor_id, provider.runtime, provider.state,
		COALESCE(provider.freeze_revision, ''), grant.protocol, grant.capabilities,
		grant.producer_secret_id, grant.consumer_service, grant.consumer_alias,
		target.capabilities, target.address, target.public_ipv4, target.public_ipv6
		FROM service_workload_grants grant
		JOIN deployments consumer ON consumer.id = grant.consumer_deployment_id
		JOIN deployments producer ON producer.id = grant.producer_deployment_id
		JOIN units provider ON provider.deployment_id = producer.id AND provider.name = grant.provider_unit
		JOIN deployment_revisions revision ON revision.id = producer.desired_revision_id
		JOIN targets target ON target.id = provider.target
		WHERE consumer.name = ? AND grant.consumer_unit = ? AND grant.locality = 'fleet'
		AND grant.desired_present = 1 ORDER BY grant.grant_id`, deployment, unit)
	if err != nil {
		return unitActionGuard{}, err
	}
	defer rows.Close()
	for rows.Next() {
		var provider unitActionProvider
		if err := rows.Scan(&provider.Grant, &provider.Deployment, &provider.Unit,
			&provider.DesiredSHA, &provider.Target, &provider.Executor, &provider.Runtime,
			&provider.State, &provider.Freeze, &provider.Protocol, &provider.GrantCapabilities,
			&provider.ProducerSecret, &provider.ConsumerService, &provider.ConsumerAlias,
			&provider.TargetCapabilities, &provider.Address, &provider.PublicIPv4,
			&provider.PublicIPv6); err != nil {
			return unitActionGuard{}, err
		}
		guard.Providers = append(guard.Providers, provider)
	}
	return guard, rows.Err()
}

// The installation and backup guards are completed in their owning domain files.
func installationOperatorActionGuard(q querier, deployment, installation string) (any, error) {
	resolved, err := resolveInstallationFor(q, deployment, installation)
	if err != nil {
		return nil, err
	}
	return resolved.guard(), nil
}

func backupOperatorActionGuard(q querier, request OperatorActionRequest) (any, error) {
	if request.Source != "" {
		var guard struct {
			Source           string   `json:"source"`
			Target           string   `json:"target"`
			Capabilities     string   `json:"target_capabilities"`
			BackupPrimary    string   `json:"backup_primary"`
			BackupMirror     string   `json:"backup_mirror"`
			ProviderFacts    string   `json:"provider_facts"`
			PlatformRevision string   `json:"platform_revision,omitempty"`
			ModuleName       string   `json:"module_name,omitempty"`
			ModuleProvider   string   `json:"module_provider,omitempty"`
			ModuleState      string   `json:"module_state,omitempty"`
			ModuleLive       string   `json:"module_live,omitempty"`
			ModuleObserved   string   `json:"module_observed,omitempty"`
			ModuleCount      int      `json:"module_count"`
			Destinations     []string `json:"destinations"`
			SeedReferences   []struct {
				Source string `json:"source"`
				Point  string `json:"point"`
			} `json:"seed_references,omitempty"`
		}
		guard.Source, guard.Target = request.Source, request.Target
		guard.Destinations = []string{"mnemosyne-sftp", "mnemosyne-b2"}
		err := q.QueryRow(`SELECT capabilities, backup_primary, backup_mirror, provider_facts
			FROM targets WHERE id = ?`, request.Target).Scan(&guard.Capabilities,
			&guard.BackupPrimary, &guard.BackupMirror, &guard.ProviderFacts)
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		if err != nil {
			return nil, err
		}
		_ = q.QueryRow(`SELECT revision.commit_sha FROM platform_instance platform
			JOIN platform_revisions revision ON revision.id = platform.desired_revision_id
			WHERE platform.singleton = 1`).Scan(&guard.PlatformRevision)
		var live sql.NullString
		if err := q.QueryRow(`SELECT COUNT(*) FROM platform_resources
			WHERE kind = 'module' AND provider = 'kopia'`).Scan(&guard.ModuleCount); err != nil {
			return nil, err
		}
		err = q.QueryRow(`SELECT name, provider, desired_state, live_state, observed_json
			FROM platform_resources WHERE kind = 'module' AND provider = 'kopia'`).Scan(
			&guard.ModuleName, &guard.ModuleProvider, &guard.ModuleState, &live, &guard.ModuleObserved)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return nil, err
		}
		if live.Valid {
			guard.ModuleLive = live.String
		}
		if request.Source == "recovery-seed" {
			for _, source := range []string{"wepwawet-sqlite", "headscale-sqlite", "openbao-raft", "onedev-state"} {
				var point string
				err := q.QueryRow(`SELECT point_id FROM backup_points point WHERE source = ? AND outcome = ?
					AND (SELECT COUNT(*) FROM backup_point_destinations destination
						WHERE destination.point_id = point.point_id) = 2
					ORDER BY completed_at DESC, point_id LIMIT 1`, source, StatusSucceeded).Scan(&point)
				if err != nil && !errors.Is(err, sql.ErrNoRows) {
					return nil, err
				}
				if err == nil {
					guard.SeedReferences = append(guard.SeedReferences, struct {
						Source string `json:"source"`
						Point  string `json:"point"`
					}{Source: source, Point: point})
				}
			}
		}
		return guard, nil
	}
	var guard struct {
		Deployment    string   `json:"deployment"`
		Unit          string   `json:"unit"`
		Backup        string   `json:"backup"`
		DesiredSHA    string   `json:"desired_sha"`
		EffectiveSHA  string   `json:"effective_sha"`
		LiveSHA       string   `json:"live_sha,omitempty"`
		InputsMatch   bool     `json:"inputs_match"`
		State         string   `json:"state"`
		Target        string   `json:"target"`
		Freeze        string   `json:"freeze,omitempty"`
		Volume        string   `json:"volume,omitempty"`
		Database      string   `json:"database,omitempty"`
		Policy        string   `json:"policy"`
		Consistency   string   `json:"consistency"`
		Capabilities  string   `json:"target_capabilities"`
		BackupPrimary string   `json:"backup_primary"`
		BackupMirror  string   `json:"backup_mirror"`
		PolicyDigest  string   `json:"policy_digest,omitempty"`
		PolicySource  string   `json:"policy_source,omitempty"`
		Destinations  []string `json:"destinations"`
	}
	var freeze, live sql.NullString
	err := q.QueryRow(`SELECT deployment.name, unit.name, revision.commit_sha,
		unit.freeze_revision, live_revision.commit_sha, unit.state, unit.target,
		target.capabilities, target.backup_primary, target.backup_mirror
		FROM units unit
		JOIN deployments deployment ON deployment.id = unit.deployment_id
		JOIN deployment_revisions revision ON revision.id = deployment.desired_revision_id
		LEFT JOIN deployment_revisions live_revision ON live_revision.id = unit.live_revision_id
		JOIN targets target ON target.id = unit.target
		WHERE deployment.name = ? AND unit.name = ?`, request.Deployment, request.Unit).
		Scan(&guard.Deployment, &guard.Unit, &guard.DesiredSHA, &freeze, &live,
			&guard.State, &guard.Target, &guard.Capabilities, &guard.BackupPrimary, &guard.BackupMirror)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	guard.EffectiveSHA = guard.DesiredSHA
	guard.Destinations = []string{"mnemosyne-sftp", "mnemosyne-b2"}
	if freeze.Valid {
		guard.Freeze = freeze.String
		guard.EffectiveSHA = freeze.String
	}
	if live.Valid {
		guard.LiveSHA = live.String
	}
	declaration, matches, err := unitBackupCoverage(q, guard.Deployment, guard.Unit, guard.EffectiveSHA, guard.LiveSHA, request.Backup)
	if err != nil {
		return nil, err
	}
	guard.InputsMatch = matches
	guard.Backup = declaration.ID
	guard.Volume = declaration.SourceVolume
	guard.Database = declaration.SourceDatabase
	guard.Policy = declaration.Policy
	guard.Consistency = declaration.Consistency
	guard.Destinations = backuppolicy.PolicyDestinations(declaration.Policy)
	_ = q.QueryRow(`SELECT content_digest, source_revision FROM backup_policy_catalog WHERE id = 1`).
		Scan(&guard.PolicyDigest, &guard.PolicySource)
	return guard, nil
}

func canonicalStrings(values []string) []string {
	out := append([]string(nil), values...)
	sort.Strings(out)
	return out
}
