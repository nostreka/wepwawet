package store

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
)

// Rotation parent and participant lifecycle states.
const (
	RotationPlanned    = "planned"
	RotationActivating = "activating"
	RotationSucceeded  = "succeeded"
	RotationFailed     = "failed"

	ParticipantPending   = "pending"
	ParticipantQueued    = "queued"
	ParticipantSucceeded = "succeeded"
	ParticipantFailed    = "failed"
	ParticipantSkipped   = "skipped"

	RotationRoleProducer = "producer"
	RotationRoleConsumer = "consumer"

	// GlobalRotationDeployment is the reserved producer identity for durable
	// platform-secret fan-out. It has no repository or deployment-owned catalog.
	GlobalRotationDeployment = "@global"
)

// ErrRotationInProgress reports a second non-terminal rotation for the same
// producer secret. The existing rotation id is named in the error text.
var ErrRotationInProgress = errors.New("a non-terminal rotation already exists for this secret")

// RotationParticipantSpec is one activation the durable plan will drive.
type RotationParticipantSpec struct {
	Deployment string
	Unit       string
	TargetID   string
	Role       string
	Payload    string
}

// RotationParticipant is the durable progress of one deployment+unit activation.
type RotationParticipant struct {
	Deployment  string
	Unit        string
	TargetID    string
	Role        string
	Status      string
	OperationID string
	Payload     string
}

// Rotation is one value-free secret rotation parent.
type Rotation struct {
	ID            string
	Deployment    string
	SecretID      string
	AuthorityUnit string
	FromVersion   int
	ToVersion     int
	Status        string
	// SuppliedValue marks a rotation whose to_version holds an operator-supplied
	// value instead of a generated one.
	SuppliedValue bool
	Participants  []RotationParticipant
}

// PlanSecretRotation records a durable from→to plan before the authority is
// touched. authorityUnit is empty for deployment scope. A second open rotation
// for the same producer identity is refused.
func (s *Store) PlanSecretRotation(deployment, secretID, authorityUnit string, fromVersion int,
	participants []RotationParticipantSpec) (Rotation, error) {
	return s.planSecretRotation(deployment, secretID, authorityUnit, fromVersion, participants, false)
}

// PlanSuppliedValueRotation records the same durable plan for a rotation whose
// next generation is an operator-supplied value. The mode is fixed with the
// plan, so a later resume can observe that generation but never mint one.
func (s *Store) PlanSuppliedValueRotation(deployment, secretID, authorityUnit string, fromVersion int,
	participants []RotationParticipantSpec) (Rotation, error) {
	return s.planSecretRotation(deployment, secretID, authorityUnit, fromVersion, participants, true)
}

func (s *Store) planSecretRotation(deployment, secretID, authorityUnit string, fromVersion int,
	participants []RotationParticipantSpec, suppliedValue bool) (Rotation, error) {
	if fromVersion <= 0 {
		return Rotation{}, errors.New("rotation needs the current generation")
	}
	if len(participants) == 0 {
		return Rotation{}, errors.New("rotation needs at least one participant")
	}
	seen := map[string]struct{}{}
	for _, p := range participants {
		key := p.Deployment + "\x00" + p.Unit
		if _, dup := seen[key]; dup {
			return Rotation{}, fmt.Errorf("duplicate rotation participant %s/%s", p.Deployment, p.Unit)
		}
		seen[key] = struct{}{}
		if p.TargetID == "" || p.Payload == "" {
			return Rotation{}, fmt.Errorf("participant %s/%s is incomplete", p.Deployment, p.Unit)
		}
		if p.Role != RotationRoleProducer && p.Role != RotationRoleConsumer {
			return Rotation{}, fmt.Errorf("participant %s/%s has invalid role %q", p.Deployment, p.Unit, p.Role)
		}
	}
	id, err := newID()
	if err != nil {
		return Rotation{}, err
	}
	toVersion := fromVersion + 1
	tx, err := s.db.Begin()
	if err != nil {
		return Rotation{}, err
	}
	defer tx.Rollback()

	var existingID string
	err = tx.QueryRow(`SELECT id FROM secret_rotations
        WHERE deployment = ? AND secret_id = ? AND status IN (?, ?, ?)`,
		deployment, secretID, RotationPlanned, RotationActivating, RotationFailed).Scan(&existingID)
	switch {
	case err == nil:
		return Rotation{}, fmt.Errorf("%w: resume rotation %s", ErrRotationInProgress, existingID)
	case !errors.Is(err, sql.ErrNoRows):
		return Rotation{}, err
	}

	created := now()
	if _, err := tx.Exec(`INSERT INTO secret_rotations
        (id, deployment, secret_id, authority_unit, from_version, to_version, status, supplied_value,
         created_at, updated_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		id, deployment, secretID, authorityUnit, fromVersion, toVersion, RotationPlanned, suppliedValue,
		created, created); err != nil {
		if isUnique(err) {
			err = tx.QueryRow(`SELECT id FROM secret_rotations
                WHERE deployment = ? AND secret_id = ? AND status IN (?, ?, ?)`,
				deployment, secretID, RotationPlanned, RotationActivating, RotationFailed).Scan(&existingID)
			if err == nil {
				return Rotation{}, fmt.Errorf("%w: resume rotation %s", ErrRotationInProgress, existingID)
			}
		}
		return Rotation{}, err
	}
	for _, p := range participants {
		if _, err := tx.Exec(`INSERT INTO secret_rotation_participants
            (rotation_id, deployment, unit, target_id, role, status, payload, created_at, updated_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			id, p.Deployment, p.Unit, p.TargetID, p.Role, ParticipantPending, p.Payload,
			created, created); err != nil {
			return Rotation{}, err
		}
	}
	if err := tx.Commit(); err != nil {
		return Rotation{}, err
	}
	return s.RotationByID(id)
}

// ReplaceParticipantPayload updates a non-terminal participant's value-free
// bundle before explicit resume activation. from/to are never changed.
func (s *Store) ReplaceParticipantPayload(rotationID, deployment, unit, payload string) error {
	if payload == "" || HasSecretValues(payload) {
		return errors.New("rotation payload must be a non-empty value-free bundle")
	}
	res, err := s.db.Exec(`UPDATE secret_rotation_participants
        SET payload = ?, updated_at = ?
        WHERE rotation_id = ? AND deployment = ? AND unit = ?
        AND status IN (?, ?, ?)`,
		payload, now(), rotationID, deployment, unit,
		ParticipantPending, ParticipantFailed, ParticipantQueued)
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return ErrNotFound
	}
	return nil
}

// ActivateRotation stamps the rotated generation, advances the producer catalog
// for the rotation's authority scope, revalidates participants, and queues at
// most one pending participant per free target.
func (s *Store) ActivateRotation(rotationID string) (Rotation, error) {
	tx, err := s.db.Begin()
	if err != nil {
		return Rotation{}, err
	}
	defer tx.Rollback()

	rot, err := scanRotation(tx, rotationID)
	if err != nil {
		return Rotation{}, err
	}
	if rot.Status == RotationSucceeded {
		return loadRotation(tx, rotationID)
	}
	if rot.Status != RotationPlanned && rot.Status != RotationActivating && rot.Status != RotationFailed {
		return Rotation{}, fmt.Errorf("rotation %s is %s", rotationID, rot.Status)
	}

	if rot.Deployment == GlobalRotationDeployment {
		result, err := tx.Exec(`UPDATE platform_secrets SET authority_version = ?, updated_at = ?
            WHERE secret_id = ?`, rot.ToVersion, now(), rot.SecretID)
		if err != nil {
			return Rotation{}, err
		}
		if changed, err := result.RowsAffected(); err != nil {
			return Rotation{}, err
		} else if changed == 0 {
			return Rotation{}, fmt.Errorf("global secret %s is not catalogued", rot.SecretID)
		}
	} else {
		repo, err := repositoryByDeploymentTx(tx, rot.Deployment)
		if err != nil {
			return Rotation{}, err
		}
		// Deployment scope advances every concrete row (marker + units). Unit scope
		// advances only the named unit's row.
		if rot.AuthorityUnit == "" {
			if _, err := tx.Exec(`UPDATE secret_instances SET authority_version = ?, updated_at = ?
            WHERE deployment_id = ? AND secret_id = ?`,
				rot.ToVersion, now(), repo.DeploymentID, rot.SecretID); err != nil {
				return Rotation{}, err
			}
		} else if _, err := tx.Exec(`UPDATE secret_instances SET authority_version = ?, updated_at = ?
        WHERE deployment_id = ? AND secret_id = ? AND unit = ?`,
			rot.ToVersion, now(), repo.DeploymentID, rot.SecretID, rot.AuthorityUnit); err != nil {
			return Rotation{}, err
		}
	}

	rows, err := tx.Query(`SELECT deployment, unit, target_id, role, status, COALESCE(operation_id, ''), payload
        FROM secret_rotation_participants WHERE rotation_id = ? ORDER BY created_at, deployment, unit`,
		rotationID)
	if err != nil {
		return Rotation{}, err
	}
	type row struct {
		deployment, unit, target, role, status, operationID, payload string
	}
	var list []row
	for rows.Next() {
		var r row
		if err := rows.Scan(&r.deployment, &r.unit, &r.target, &r.role, &r.status, &r.operationID, &r.payload); err != nil {
			rows.Close()
			return Rotation{}, err
		}
		list = append(list, r)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return Rotation{}, err
	}

	updated := now()
	for _, r := range list {
		if r.status == ParticipantSucceeded || r.status == ParticipantSkipped {
			continue
		}
		stamped, err := stampRotationPayload(r.payload, rot.SecretID, r.deployment, rot.Deployment,
			rot.AuthorityUnit, r.role, rot.ToVersion)
		if err != nil {
			return Rotation{}, err
		}
		if err := catalogRotatedBinding(tx, r.deployment, r.unit, stamped, rot.Deployment, rot.SecretID,
			rot.AuthorityUnit, r.role, rot.ToVersion); err != nil {
			return Rotation{}, err
		}
		nextStatus := r.status
		if nextStatus == ParticipantFailed {
			nextStatus = ParticipantPending
		}
		// Explicit activate/resume clears operation links on pending work so a
		// fresh queue can attach a new operation id.
		if nextStatus == ParticipantPending || nextStatus == ParticipantFailed {
			nextStatus = ParticipantPending
			if _, err := tx.Exec(`UPDATE secret_rotation_participants
                SET payload = ?, status = ?, operation_id = NULL, updated_at = ?
                WHERE rotation_id = ? AND deployment = ? AND unit = ?`,
				stamped, nextStatus, updated, rotationID, r.deployment, r.unit); err != nil {
				return Rotation{}, err
			}
			continue
		}
		if _, err := tx.Exec(`UPDATE secret_rotation_participants
            SET payload = ?, updated_at = ?
            WHERE rotation_id = ? AND deployment = ? AND unit = ?`,
			stamped, updated, rotationID, r.deployment, r.unit); err != nil {
			return Rotation{}, err
		}
	}
	if _, err := tx.Exec(`UPDATE secret_rotations SET status = ?, updated_at = ? WHERE id = ?`,
		RotationActivating, updated, rotationID); err != nil {
		return Rotation{}, err
	}
	// Revalidate may skip revoked consumers before any queue attempt.
	if err := revalidateRotationParticipants(tx, rot); err != nil {
		return Rotation{}, err
	}
	if _, err := queueReadyRotationParticipants(tx, rotationID); err != nil {
		return Rotation{}, err
	}
	if err := refreshRotationStatus(tx, rotationID); err != nil {
		return Rotation{}, err
	}
	if err := tx.Commit(); err != nil {
		return Rotation{}, err
	}
	return s.RotationByID(rotationID)
}

// ResumeRotation continues a durable rotation on the same planned generation.
func (s *Store) ResumeRotation(rotationID string) (Rotation, error) {
	return s.ActivateRotation(rotationID)
}

// SettleOpenRotations advances activating and failed rotations from recorded
// facts. A pending or failed participant whose unit's latest successful
// activation already delivered the planned generation succeeds, and a pending
// participant of an activating rotation is queued once its target lane is
// free. It never writes a generation and never queues a failed participant
// again, so it is safe on every automatic delivery pass.
func (s *Store) SettleOpenRotations() error {
	rows, err := s.db.Query(`SELECT id FROM secret_rotations WHERE status IN (?, ?)
        ORDER BY created_at, id`, RotationActivating, RotationFailed)
	if err != nil {
		return err
	}
	var ids []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			rows.Close()
			return err
		}
		ids = append(ids, id)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return err
	}
	rows.Close()
	var errs []error
	for _, id := range ids {
		if err := s.settleRotation(id); err != nil {
			errs = append(errs, fmt.Errorf("rotation %s: %w", id, err))
		}
	}
	return errors.Join(errs...)
}

func (s *Store) settleRotation(id string) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	rot, err := loadRotation(tx, id)
	if err != nil {
		return err
	}
	if rot.Status != RotationActivating && rot.Status != RotationFailed {
		return nil
	}
	changed := 0
	for _, p := range rot.Participants {
		if p.Status != ParticipantPending && p.Status != ParticipantFailed {
			continue
		}
		delivered, err := deliveredRotationVersion(tx, rot, p.Deployment, p.Unit, p.Role)
		if err != nil {
			return err
		}
		if delivered < rot.ToVersion {
			continue
		}
		if _, err := tx.Exec(`UPDATE secret_rotation_participants
            SET status = ?, operation_id = NULL, updated_at = ?
            WHERE rotation_id = ? AND deployment = ? AND unit = ?`,
			ParticipantSucceeded, now(), id, p.Deployment, p.Unit); err != nil {
			return err
		}
		changed++
	}
	if changed > 0 {
		// A failure that a later activation has since delivered over no longer
		// holds the parent failed.
		if err := refreshRotationStatus(tx, id); err != nil {
			return err
		}
	}
	queued, err := queueReadyRotationParticipants(tx, id)
	if err != nil {
		return err
	}
	if changed+queued == 0 {
		return nil
	}
	if err := refreshRotationStatus(tx, id); err != nil {
		return err
	}
	return tx.Commit()
}

// ListOpenRotations returns non-terminal rotations, optionally limited to one
// producer deployment name.
func (s *Store) ListOpenRotations(deployment string) ([]Rotation, error) {
	query := `SELECT id FROM secret_rotations WHERE status IN (?, ?, ?)`
	args := []any{RotationPlanned, RotationActivating, RotationFailed}
	if deployment != "" {
		query += ` AND deployment = ?`
		args = append(args, deployment)
	}
	query += ` ORDER BY created_at`
	rows, err := s.db.Query(query, args...)
	if err != nil {
		return nil, err
	}
	// Collect ids before any follow-up query: MaxOpenConns is 1, so loading a
	// rotation while rows stay open deadlocks the pool.
	var ids []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			rows.Close()
			return nil, err
		}
		ids = append(ids, id)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return nil, err
	}
	rows.Close()
	out := make([]Rotation, 0, len(ids))
	for _, id := range ids {
		rot, err := s.RotationByID(id)
		if err != nil {
			return nil, err
		}
		out = append(out, rot)
	}
	return out, nil
}

// RotationByID loads one rotation and its participants.
func (s *Store) RotationByID(id string) (Rotation, error) {
	tx, err := s.beginRead()
	if err != nil {
		return Rotation{}, err
	}
	defer tx.Rollback()
	rot, err := loadRotation(tx, id)
	if err != nil {
		return Rotation{}, err
	}
	return rot, tx.Commit()
}

func scanRotation(q querier, id string) (Rotation, error) {
	var rot Rotation
	err := q.QueryRow(`SELECT id, deployment, secret_id, authority_unit, from_version, to_version, status,
        supplied_value
        FROM secret_rotations WHERE id = ?`, id).
		Scan(&rot.ID, &rot.Deployment, &rot.SecretID, &rot.AuthorityUnit,
			&rot.FromVersion, &rot.ToVersion, &rot.Status, &rot.SuppliedValue)
	if errors.Is(err, sql.ErrNoRows) {
		return Rotation{}, ErrNotFound
	}
	return rot, err
}

func loadRotation(q querier, id string) (Rotation, error) {
	rot, err := scanRotation(q, id)
	if err != nil {
		return Rotation{}, err
	}
	rows, err := q.Query(`SELECT deployment, unit, target_id, role, status, COALESCE(operation_id, ''), payload
        FROM secret_rotation_participants WHERE rotation_id = ?
        ORDER BY created_at, deployment, unit`, id)
	if err != nil {
		return Rotation{}, err
	}
	defer rows.Close()
	for rows.Next() {
		var p RotationParticipant
		if err := rows.Scan(&p.Deployment, &p.Unit, &p.TargetID, &p.Role, &p.Status, &p.OperationID,
			&p.Payload); err != nil {
			return Rotation{}, err
		}
		rot.Participants = append(rot.Participants, p)
	}
	return rot, rows.Err()
}

func repositoryByDeploymentTx(tx *sql.Tx, deployment string) (Repository, error) {
	var repository Repository
	err := tx.QueryRow(`SELECT r.id, r.deployment_id, d.name, r.forge, r.project_path,
        r.project_id, r.default_branch, r.token_id, r.token_verifier, r.token_authority,
        r.token_issued_at
        FROM repositories r JOIN deployments d ON d.id = r.deployment_id
        WHERE d.name = ?`, deployment).Scan(
		&repository.ID, &repository.DeploymentID, &repository.Deployment, &repository.Forge,
		&repository.ProjectPath, &repository.ProjectID, &repository.DefaultBranch,
		&repository.TokenID, &repository.TokenVerifier, &repository.TokenAuthority,
		&repository.TokenIssuedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return Repository{}, ErrNotFound
	}
	return repository, err
}

// rotatedBinding reports whether one payload binding is the identity this
// rotation advances. A producer binds its own generated secret; a consumer
// binds an import that points at the producer. The third shape is a deployment
// rotating its own import alias: an imported oidc_client is issued to the
// importer, so the alias binding itself carries the rotated generation.
func rotatedBinding(role, participantDeployment, producerDeployment, producerSecret, producerUnit,
	secret, authorityDeployment, authoritySecret, authorityProducerUnit string) bool {
	switch role {
	case RotationRoleProducer:
		return secret == producerSecret && authorityDeployment == ""
	case RotationRoleConsumer:
		// An import of a unit-scoped export names the instance it consumes, so
		// rotating one producer unit never advances a sibling unit's consumer.
		if authorityDeployment == producerDeployment && authoritySecret == producerSecret &&
			authorityProducerUnit == producerUnit {
			return true
		}
		return participantDeployment == producerDeployment && secret == producerSecret &&
			authorityDeployment != ""
	default:
		return false
	}
}

func stampRotationPayload(payload, secretID, participantDeployment, producerDeployment, producerUnit,
	role string, version int) (string, error) {
	var body map[string]any
	if err := json.Unmarshal([]byte(payload), &body); err != nil {
		return "", fmt.Errorf("rotation payload: %w", err)
	}
	raw, _ := body["secrets"].([]any)
	for _, item := range raw {
		binding, _ := item.(map[string]any)
		if binding == nil {
			continue
		}
		if role == RotationRoleConsumer && producerDeployment == GlobalRotationDeployment {
			if str(binding["global_secret"]) == secretID {
				binding["version"] = version
			}
			continue
		}
		if rotatedBinding(role, participantDeployment, producerDeployment, secretID, producerUnit,
			str(binding["secret"]), str(binding["authority_deployment"]),
			str(binding["authority_secret"]), str(binding["authority_producer_unit"])) {
			binding["version"] = version
		}
	}
	out, err := json.Marshal(body)
	if err != nil {
		return "", err
	}
	return string(out), nil
}

func str(v any) string {
	s, _ := v.(string)
	return s
}

// catalogRotatedBinding advances only the rotated producer identity or import
// aliases that point at it. Unrelated bindings keep their catalog generations.
func catalogRotatedBinding(tx *sql.Tx, deployment, unit, payload, producerDeployment, producerSecret,
	producerUnit, role string, version int) error {
	var body struct {
		Secrets []struct {
			Secret                string `json:"secret"`
			Scope                 string `json:"scope"`
			Version               int    `json:"version"`
			AuthorityDeployment   string `json:"authority_deployment"`
			AuthoritySecret       string `json:"authority_secret"`
			AuthorityProducerUnit string `json:"authority_producer_unit"`
			GlobalSecret          string `json:"global_secret"`
		} `json:"secrets"`
	}
	if err := json.Unmarshal([]byte(payload), &body); err != nil {
		return fmt.Errorf("rotation payload: %w", err)
	}
	var deploymentID int64
	if err := tx.QueryRow(`SELECT id FROM deployments WHERE name = ?`, deployment).Scan(&deploymentID); err != nil {
		return err
	}
	for _, binding := range body.Secrets {
		if producerDeployment == GlobalRotationDeployment {
			if binding.GlobalSecret != producerSecret || binding.Secret == "" {
				continue
			}
			if _, err := tx.Exec(`INSERT INTO global_secret_unit_bindings
                (deployment_id, unit, alias, global_secret_id, authority_version, created_at, updated_at)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT (deployment_id, unit, alias) DO UPDATE SET
					live_version = CASE
						WHEN global_secret_unit_bindings.global_secret_id = excluded.global_secret_id
						THEN global_secret_unit_bindings.live_version
						ELSE NULL
					END,
                    global_secret_id = excluded.global_secret_id,
                    authority_version = excluded.authority_version,
                    updated_at = excluded.updated_at`,
				deploymentID, unit, binding.Secret, producerSecret, version, now(), now()); err != nil {
				return err
			}
			continue
		}
		match := rotatedBinding(role, deployment, producerDeployment, producerSecret, producerUnit,
			binding.Secret, binding.AuthorityDeployment, binding.AuthoritySecret,
			binding.AuthorityProducerUnit)
		if !match || binding.Secret == "" {
			continue
		}
		scope := binding.Scope
		if scope == "" {
			scope = ScopeDeployment
		}
		if _, err := tx.Exec(`INSERT INTO secret_instances
            (deployment_id, secret_id, scope, unit, authority_version, created_at, updated_at)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT (deployment_id, secret_id, unit) DO UPDATE SET
                scope = excluded.scope,
                authority_version = excluded.authority_version,
                updated_at = excluded.updated_at`,
			deploymentID, binding.Secret, scope, unit, version, now(), now()); err != nil {
			return err
		}
	}
	return nil
}

// revalidateRotationParticipants skips consumers whose grant/import no longer
// qualifies and leaves other pending rows for queue-time freshness checks.
func revalidateRotationParticipants(tx *sql.Tx, rot Rotation) error {
	rows, err := tx.Query(`SELECT deployment, unit, role, status, payload
        FROM secret_rotation_participants
        WHERE rotation_id = ? AND status = ?`, rot.ID, ParticipantPending)
	if err != nil {
		return err
	}
	defer rows.Close()
	type pending struct {
		deployment, unit, role, payload string
	}
	var list []pending
	for rows.Next() {
		var p pending
		var status string
		if err := rows.Scan(&p.deployment, &p.unit, &p.role, &status, &p.payload); err != nil {
			return err
		}
		list = append(list, p)
	}
	if err := rows.Err(); err != nil {
		return err
	}
	for _, p := range list {
		if rot.Deployment == GlobalRotationDeployment {
			current, liveVersion, uses, err := currentGlobalActivation(tx, p.deployment, p.unit, rot.SecretID)
			if err != nil {
				return err
			}
			if !uses {
				if _, err := tx.Exec(`UPDATE secret_rotation_participants
                    SET status = ?, operation_id = NULL, updated_at = ?
                    WHERE rotation_id = ? AND deployment = ? AND unit = ?`,
					ParticipantSkipped, now(), rot.ID, p.deployment, p.unit); err != nil {
					return err
				}
				continue
			}
			if liveVersion >= rot.ToVersion {
				if _, err := tx.Exec(`UPDATE secret_rotation_participants
                    SET status = ?, operation_id = NULL, updated_at = ?
                    WHERE rotation_id = ? AND deployment = ? AND unit = ?`,
					ParticipantSucceeded, now(), rot.ID, p.deployment, p.unit); err != nil {
					return err
				}
				continue
			}
			stamped, err := stampRotationPayload(current, rot.SecretID, p.deployment, rot.Deployment,
				rot.AuthorityUnit, RotationRoleConsumer, rot.ToVersion)
			if err != nil {
				return err
			}
			if err := catalogRotatedBinding(tx, p.deployment, p.unit, stamped, rot.Deployment,
				rot.SecretID, rot.AuthorityUnit, RotationRoleConsumer, rot.ToVersion); err != nil {
				return err
			}
			if _, err := tx.Exec(`UPDATE secret_rotation_participants
                SET payload = ?, updated_at = ?
                WHERE rotation_id = ? AND deployment = ? AND unit = ?`,
				stamped, now(), rot.ID, p.deployment, p.unit); err != nil {
				return err
			}
			continue
		}
		ok, err := participantStillValid(tx, rot, p.deployment, p.unit, p.role, p.payload)
		if err != nil {
			return err
		}
		status := ParticipantSkipped
		if ok {
			// An ordinary activation that already delivered the planned
			// generation completes the participant without another redeploy.
			delivered, err := deliveredRotationVersion(tx, rot, p.deployment, p.unit, p.role)
			if err != nil {
				return err
			}
			if delivered < rot.ToVersion {
				continue
			}
			status = ParticipantSucceeded
		}
		if _, err := tx.Exec(`UPDATE secret_rotation_participants
            SET status = ?, operation_id = NULL, updated_at = ?
            WHERE rotation_id = ? AND deployment = ? AND unit = ?`,
			status, now(), rot.ID, p.deployment, p.unit); err != nil {
			return err
		}
	}
	return nil
}

// deliveredRotationVersion returns the highest generation of the rotated
// binding in the unit's latest successful activation, or 0 when none carries
// it. That activation set the unit's live secret generations.
func deliveredRotationVersion(q querier, rot Rotation, deployment, unit, role string) (int, error) {
	payload, err := latestSuccessfulActivation(q, deployment, unit)
	if err != nil || payload == "" {
		return 0, err
	}
	var body struct {
		Secrets []struct {
			Secret                string `json:"secret"`
			Version               int    `json:"version"`
			AuthorityDeployment   string `json:"authority_deployment"`
			AuthoritySecret       string `json:"authority_secret"`
			AuthorityProducerUnit string `json:"authority_producer_unit"`
			GlobalSecret          string `json:"global_secret"`
		} `json:"secrets"`
	}
	if err := json.Unmarshal([]byte(payload), &body); err != nil {
		return 0, err
	}
	version := 0
	for _, binding := range body.Secrets {
		match := binding.GlobalSecret == rot.SecretID
		if rot.Deployment != GlobalRotationDeployment {
			match = rotatedBinding(role, deployment, rot.Deployment, rot.SecretID, rot.AuthorityUnit,
				binding.Secret, binding.AuthorityDeployment, binding.AuthoritySecret,
				binding.AuthorityProducerUnit)
		}
		if match && binding.Version > version {
			version = binding.Version
		}
	}
	return version, nil
}

// participantStillValid reports whether a pending participant may still be
// delivered. Retired/removed units, revoked/suspended imports and missing
// producer declarations are permanently invalid (caller skips). Stale desired
// SHA is handled separately by payloadFreshEnough.
func participantStillValid(tx *sql.Tx, rot Rotation, deployment, unit, role, payload string) (bool, error) {
	var unitState string
	err := tx.QueryRow(`SELECT u.state FROM units u
        JOIN deployments d ON d.id = u.deployment_id
        WHERE d.name = ? AND u.name = ?`, deployment, unit).Scan(&unitState)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		return false, nil
	case err != nil:
		return false, err
	case unitState != UnitActive:
		return false, nil
	}
	if rot.Deployment == GlobalRotationDeployment {
		_, _, uses, err := currentGlobalActivation(tx, deployment, unit, rot.SecretID)
		return uses, err
	}
	switch role {
	case RotationRoleProducer:
		var state, source, scope, secretType string
		err := tx.QueryRow(`SELECT s.state, s.source, s.scope, s.type FROM secret_declarations s
            JOIN deployments d ON d.id = s.deployment_id
            WHERE d.name = ? AND s.secret_id = ?`, rot.Deployment, rot.SecretID).
			Scan(&state, &source, &scope, &secretType)
		if errors.Is(err, sql.ErrNoRows) {
			return false, nil
		}
		if err != nil {
			return false, err
		}
		validType := secretType == "" || secretType == SecretTypePassword ||
			secretType == SecretTypeOIDCClient
		if state != SecretActive || source != SecretSourceGenerated || !validType {
			return false, nil
		}
		if rot.AuthorityUnit == "" && scope != ScopeDeployment {
			return false, nil
		}
		if rot.AuthorityUnit != "" && scope != ScopeUnit {
			return false, nil
		}
		return true, nil
	case RotationRoleConsumer:
		if deployment == rot.Deployment {
			// The rotating deployment consumes its own declaration: an imported
			// oidc_client is issued to the importer, so the alias's own grant
			// and declaration decide whether this unit may still be delivered.
			var grantState, declState string
			err := tx.QueryRow(`SELECT g.state, s.state FROM secret_grants g
                JOIN deployments cd ON cd.id = g.consumer_deployment_id
                JOIN secret_declarations s ON s.deployment_id = g.consumer_deployment_id
                    AND s.secret_id = g.consumer_alias
                WHERE cd.name = ? AND g.consumer_alias = ?`, deployment, rot.SecretID).
				Scan(&grantState, &declState)
			if err != nil && !errors.Is(err, sql.ErrNoRows) {
				return false, err
			}
			if err == nil {
				return grantState == GrantActive && declState == SecretActive, nil
			}
		}
		var grantState, declState, importID string
		err := tx.QueryRow(`SELECT g.state, s.state, COALESCE(s.import_id, '')
            FROM secret_grants g
            JOIN deployments cd ON cd.id = g.consumer_deployment_id
            JOIN deployments pd ON pd.id = g.producer_deployment_id
            JOIN secret_declarations s ON s.deployment_id = g.consumer_deployment_id
                AND s.secret_id = g.consumer_alias
            WHERE cd.name = ? AND g.consumer_alias IN (
                SELECT json_extract(value, '$.secret') FROM json_each(
                    CASE WHEN json_valid(?) THEN COALESCE(json_extract(?, '$.secrets'), '[]') ELSE '[]' END
                )
                WHERE json_extract(value, '$.authority_deployment') = ?
                  AND json_extract(value, '$.authority_secret') = ?
            )
            AND pd.name = ? AND g.producer_secret_id = ?
            LIMIT 1`,
			deployment, payload, payload, rot.Deployment, rot.SecretID, rot.Deployment, rot.SecretID).
			Scan(&grantState, &declState, &importID)
		if errors.Is(err, sql.ErrNoRows) {
			return false, nil
		}
		if err != nil {
			return false, err
		}
		if grantState != GrantActive || declState != SecretActive {
			return false, nil
		}
		return true, nil
	default:
		return false, nil
	}
}

// payloadFreshEnough reports whether non-rotated binding generations and the
// desired SHA still match the catalog. Used by automatic completion chaining:
// a stale payload is left pending for explicit resume rather than delivered.
func payloadFreshEnough(tx *sql.Tx, deployment, payload string, rot Rotation) (bool, error) {
	if rot.Deployment == GlobalRotationDeployment {
		current, _, uses, err := currentGlobalActivation(tx, deployment, payloadUnit(payload), rot.SecretID)
		if err != nil || !uses {
			return false, err
		}
		return sameGlobalRotationPayload(payload, current, rot.SecretID)
	}
	var body struct {
		DesiredSHA string `json:"desired_sha"`
		Unit       string `json:"unit"`
		Secrets    []struct {
			Secret                string `json:"secret"`
			Scope                 string `json:"scope"`
			Version               int    `json:"version"`
			AuthorityDeployment   string `json:"authority_deployment"`
			AuthoritySecret       string `json:"authority_secret"`
			AuthorityProducerUnit string `json:"authority_producer_unit"`
		} `json:"secrets"`
	}
	if err := json.Unmarshal([]byte(payload), &body); err != nil {
		return false, nil
	}
	var desired string
	err := tx.QueryRow(`SELECT COALESCE(u.freeze_revision, v.commit_sha) FROM deployments d
		JOIN deployment_revisions v ON v.id = d.desired_revision_id
		JOIN units u ON u.deployment_id = d.id AND u.name = ?
		WHERE d.name = ?`, body.Unit, deployment).Scan(&desired)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if body.DesiredSHA != "" && body.DesiredSHA != desired {
		return false, nil
	}
	var deploymentID int64
	if err := tx.QueryRow(`SELECT id FROM deployments WHERE name = ?`, deployment).Scan(&deploymentID); err != nil {
		return false, err
	}
	for _, binding := range body.Secrets {
		// The rotated binding is stamped to to_version by ActivateRotation: the
		// rotating deployment's own secret id — generated or an import alias it
		// holds the credential for — or an import that points at it.
		rotated := binding.Secret == rot.SecretID && deployment == rot.Deployment
		if !rotated {
			rotated = binding.AuthorityDeployment == rot.Deployment &&
				binding.AuthoritySecret == rot.SecretID &&
				binding.AuthorityProducerUnit == rot.AuthorityUnit
		}
		if rotated {
			if binding.Version != rot.ToVersion {
				return false, nil
			}
			continue
		}
		query := `SELECT MAX(authority_version) FROM secret_instances
			WHERE deployment_id = ? AND secret_id = ?`
		args := []any{deploymentID, binding.Secret}
		if binding.Scope == ScopeUnit {
			query += ` AND unit = ?`
			args = append(args, body.Unit)
		}
		var current sql.NullInt64
		if err := tx.QueryRow(query, args...).Scan(&current); err != nil {
			return false, err
		}
		if current.Valid && int(current.Int64) != binding.Version {
			return false, nil
		}
	}
	return true, nil
}

func payloadUnit(payload string) string {
	var body struct {
		Unit string `json:"unit"`
	}
	_ = json.Unmarshal([]byte(payload), &body)
	return body.Unit
}

// currentGlobalActivation returns the latest successful bundle for a unit.
// That remains the last proven workload after a failed forward activation,
// even though the unit's live SHA is deliberately cleared.
func currentGlobalActivation(q querier, deployment, unit, secretID string) (string, int, bool, error) {
	payload, err := latestSuccessfulActivation(q, deployment, unit)
	if err != nil || payload == "" {
		return "", 0, false, err
	}
	var body struct {
		Secrets []struct {
			GlobalSecret string `json:"global_secret"`
			Version      int    `json:"version"`
		} `json:"secrets"`
	}
	if err := json.Unmarshal([]byte(payload), &body); err != nil {
		return "", 0, false, err
	}
	version := 0
	for _, binding := range body.Secrets {
		if binding.GlobalSecret == secretID && binding.Version > version {
			version = binding.Version
		}
	}
	return payload, version, version > 0, nil
}

// latestSuccessfulActivation returns the payload of the unit's latest
// successful activation, or "" when it has none.
func latestSuccessfulActivation(q querier, deployment, unit string) (string, error) {
	var payload string
	err := q.QueryRow(`SELECT step.payload FROM operations operation
        JOIN steps step ON step.operation_id = operation.id
        WHERE operation.type = 'unit.activate' AND operation.status = 'succeeded'
          AND step.deployment = ? AND step.unit = ?
        ORDER BY operation.created_at DESC, operation.id DESC LIMIT 1`, deployment, unit).Scan(&payload)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	return payload, err
}

func sameGlobalRotationPayload(planned, current, secretID string) (bool, error) {
	normalize := func(payload string) ([]byte, error) {
		var body map[string]any
		if err := json.Unmarshal([]byte(payload), &body); err != nil {
			return nil, err
		}
		if raw, ok := body["secrets"].([]any); ok {
			for _, item := range raw {
				binding, _ := item.(map[string]any)
				if str(binding["global_secret"]) == secretID {
					binding["version"] = float64(0)
				}
			}
		}
		return json.Marshal(body)
	}
	a, err := normalize(planned)
	if err != nil {
		return false, err
	}
	b, err := normalize(current)
	if err != nil {
		return false, err
	}
	return string(a) == string(b), nil
}

// queueReadyRotationParticipants enqueues at most one pending participant per
// free target and reports how many participants it queued or skipped. Every
// path — completion chain, settlement and explicit resume — revalidates
// identity and refuses to queue a stale plan-time payload.
func queueReadyRotationParticipants(tx *sql.Tx, rotationID string) (int, error) {
	var parentStatus string
	if err := tx.QueryRow(`SELECT status FROM secret_rotations WHERE id = ?`, rotationID).
		Scan(&parentStatus); err != nil {
		return 0, err
	}
	// Never auto-queue while the parent is failed; explicit resume flips it to
	// activating first.
	if parentStatus == RotationFailed {
		return 0, nil
	}
	rot, err := scanRotation(tx, rotationID)
	if err != nil {
		return 0, err
	}
	rows, err := tx.Query(`SELECT deployment, unit, target_id, role, payload
        FROM secret_rotation_participants
        WHERE rotation_id = ? AND status = ?
        ORDER BY created_at, deployment, unit`, rotationID, ParticipantPending)
	if err != nil {
		return 0, err
	}
	defer rows.Close()
	type pending struct {
		deployment, unit, target, role, payload string
	}
	var list []pending
	for rows.Next() {
		var p pending
		if err := rows.Scan(&p.deployment, &p.unit, &p.target, &p.role, &p.payload); err != nil {
			return 0, err
		}
		list = append(list, p)
	}
	if err := rows.Err(); err != nil {
		return 0, err
	}
	changed := 0
	queuedTarget := map[string]bool{}
	for _, p := range list {
		if queuedTarget[p.target] {
			continue
		}
		ok, err := participantStillValid(tx, rot, p.deployment, p.unit, p.role, p.payload)
		if err != nil {
			return 0, err
		}
		if !ok {
			if _, err := tx.Exec(`UPDATE secret_rotation_participants
                SET status = ?, operation_id = NULL, updated_at = ?
                WHERE rotation_id = ? AND deployment = ? AND unit = ?`,
				ParticipantSkipped, now(), rotationID, p.deployment, p.unit); err != nil {
				return 0, err
			}
			changed++
			continue
		}
		fresh, err := payloadFreshEnough(tx, p.deployment, p.payload, rot)
		if err != nil {
			return 0, err
		}
		if !fresh {
			// Leave pending until explicit resume stores a current payload.
			continue
		}
		if err := checkFrozenOperation(tx, opActivate, p.payload); err != nil {
			return 0, err
		}
		var active int
		if err := tx.QueryRow(`SELECT COUNT(*) FROM operations o JOIN steps s ON s.operation_id = o.id
            WHERE o.target_id = ? AND o.status IN (?, ?) AND (o.type <> ? OR s.deployment = ?)`,
			p.target, StatusQueued, StatusRunning, opBackupReadback, p.deployment).Scan(&active); err != nil {
			return 0, err
		}
		if active > 0 {
			continue
		}
		id, err := newID()
		if err != nil {
			return 0, err
		}
		created := now()
		if _, err := tx.Exec(`INSERT INTO operations (id, target_id, type, status, created_at, updated_at)
            VALUES (?, ?, ?, ?, ?, ?)`, id, p.target, opActivate, StatusQueued, created, created); err != nil {
			return 0, err
		}
		if _, err := tx.Exec(`INSERT INTO steps (operation_id, step_key, status, payload) VALUES (?, 'execute', ?, ?)`,
			id, StatusQueued, p.payload); err != nil {
			return 0, err
		}
		if _, err := tx.Exec(`UPDATE secret_rotation_participants
            SET status = ?, operation_id = ?, updated_at = ?
            WHERE rotation_id = ? AND deployment = ? AND unit = ?`,
			ParticipantQueued, id, created, rotationID, p.deployment, p.unit); err != nil {
			return 0, err
		}
		queuedTarget[p.target] = true
		changed++
	}
	return changed, nil
}

func noteRotationOperationResult(tx *sql.Tx, operationID, status string) error {
	var rotationID string
	err := tx.QueryRow(`SELECT rotation_id FROM secret_rotation_participants
        WHERE operation_id = ?`, operationID).Scan(&rotationID)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	updated := now()
	if status != StatusSucceeded {
		if _, err := tx.Exec(`UPDATE secret_rotation_participants
            SET status = ?, updated_at = ? WHERE operation_id = ?`,
			ParticipantFailed, updated, operationID); err != nil {
			return err
		}
		if _, err := tx.Exec(`UPDATE secret_rotations SET status = ?, updated_at = ? WHERE id = ?`,
			RotationFailed, updated, rotationID); err != nil {
			return err
		}
		// Do not queue further participants while the parent is failed.
		return nil
	}
	if _, err := tx.Exec(`UPDATE secret_rotation_participants
        SET status = ?, updated_at = ? WHERE operation_id = ?`,
		ParticipantSucceeded, updated, operationID); err != nil {
		return err
	}
	var parentStatus string
	if err := tx.QueryRow(`SELECT status FROM secret_rotations WHERE id = ?`, rotationID).
		Scan(&parentStatus); err != nil {
		return err
	}
	if parentStatus == RotationFailed {
		// Another participant already failed; do not advance the fan-out.
		return refreshRotationStatus(tx, rotationID)
	}
	if _, err := queueReadyRotationParticipants(tx, rotationID); err != nil {
		return err
	}
	return refreshRotationStatus(tx, rotationID)
}

func refreshRotationStatus(tx *sql.Tx, rotationID string) error {
	var pending, failed, total int
	if err := tx.QueryRow(`SELECT
        COALESCE(SUM(CASE WHEN status IN (?, ?) THEN 1 ELSE 0 END), 0),
        COALESCE(SUM(CASE WHEN status = ? THEN 1 ELSE 0 END), 0),
        COUNT(*)
        FROM secret_rotation_participants WHERE rotation_id = ?`,
		ParticipantPending, ParticipantQueued, ParticipantFailed, rotationID).
		Scan(&pending, &failed, &total); err != nil {
		return err
	}
	status := RotationActivating
	switch {
	case failed > 0:
		status = RotationFailed
	case pending == 0 && total > 0:
		status = RotationSucceeded
	}
	_, err := tx.Exec(`UPDATE secret_rotations SET status = ?, updated_at = ? WHERE id = ?`,
		status, now(), rotationID)
	return err
}

// RotationSummary is a one-line value-free view for CLI output.
func (r Rotation) Summary() string {
	var pending, queued, succeeded, failed, skipped int
	for _, p := range r.Participants {
		switch p.Status {
		case ParticipantPending:
			pending++
		case ParticipantQueued:
			queued++
		case ParticipantSucceeded:
			succeeded++
		case ParticipantFailed:
			failed++
		case ParticipantSkipped:
			skipped++
		}
	}
	return fmt.Sprintf("rotation=%s status=%s deployment=%s secret=%s from_version=%d to_version=%d participants=%d pending=%d queued=%d succeeded=%d failed=%d skipped=%d",
		r.ID, r.Status, r.Deployment, r.SecretID, r.FromVersion, r.ToVersion,
		len(r.Participants), pending, queued, succeeded, failed, skipped)
}

// HasSecretValues reports whether a payload string carries the materialize-only
// values map.
func HasSecretValues(payload string) bool {
	return strings.Contains(payload, `"secret_values"`) || strings.Contains(payload, `"registry_value"`) || strings.Contains(payload, `"system_jwt"`)
}
