package store

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"reflect"
	"time"

	"github.com/google/uuid"
	"github.com/nostreka/wepwawet/internal/infra"
)

// checkValidity is the longest a requested check may wait for its executor.
const checkValidity = 15 * time.Minute

// ErrNotGranted reports a check the requester holds no current grant for.
var ErrNotGranted = errors.New("check is not granted")

// CheckRequester is one deployment granted one mode of one infrastructure
// operation through one of its own declared secrets.
type CheckRequester struct {
	Deployment string
	Secret     string
	Operation  string
	Mode       string
	GrantedAt  string
	// Only an apply grant is pinned to a catalog revision and one host.
	Revision  string
	HostInput string
	Host      string
}

// CheckRun is the value-free state of one requested check.
type CheckRun struct {
	ID          string            `json:"id"`
	RequestedBy string            `json:"requested_by"`
	Name        string            `json:"name"`
	Mode        string            `json:"mode"`
	Revision    string            `json:"revision"`
	Parameters  map[string]string `json:"parameters"`
	Expires     string            `json:"expires"`
	RequestedAt string            `json:"requested_at"`
	FinishedAt  string            `json:"finished_at,omitempty"`
	// Status is queued, running, succeeded, failed or rejected. Nothing ran for
	// a rejected check, while a failed one may have started.
	Status  string `json:"status"`
	Reason  string `json:"reason,omitempty"`
	Changed *int   `json:"changed,omitempty"`
	Added   *int   `json:"added,omitempty"`
	Removed *int   `json:"removed,omitempty"`
}

// GrantCheck lets deployment request one mode of one operation with the value
// of its declared secret. A change can never be granted here, only by GrantApply.
// Granting the same check again replaces the secret selection.
func (s *Store) GrantCheck(deployment, secret, operation, mode string) error {
	if mode != "check" && mode != "verify" {
		return errors.New("only the check or verify mode of an operation can be granted")
	}
	if !infra.ValidName(operation) {
		return fmt.Errorf("invalid operation name %q", operation)
	}
	deploymentID, err := s.verifiableSecret(deployment, secret)
	if err != nil {
		return err
	}
	_, err = s.db.Exec(`INSERT INTO check_requesters (deployment_id, operation, mode, secret_id, granted_at) VALUES (?, ?, ?, ?, ?)
		ON CONFLICT (deployment_id, operation, mode) DO UPDATE SET secret_id = excluded.secret_id, granted_at = excluded.granted_at`,
		deploymentID, operation, mode, secret, now())
	return err
}

// GrantApply lets deployment request one change: operation at exactly this
// catalog revision, with host as its only input. The current catalog must allow
// it. A new grant for the same operation replaces the previous one.
func (s *Store) GrantApply(deployment, secret, operation, revision, hostInput, host string) error {
	if !infra.HostParameter(hostInput) {
		return fmt.Errorf("%q is not a host input", hostInput)
	}
	deploymentID, err := s.verifiableSecret(deployment, secret)
	if err != nil {
		return err
	}
	request := infra.Request{ID: uuid.NewString(), Revision: revision, Name: operation, Mode: "apply", Confirm: operation,
		Parameters: map[string]string{hostInput: host}, Expires: now()}
	if err := request.Validate(); err != nil {
		return fmt.Errorf("apply grant: %w", err)
	}
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	switch _, err := currentInfraScope(tx, request); {
	case errors.Is(err, ErrOperatorActionStale):
		return fmt.Errorf("the catalog has another revision or is out of date: %w", err)
	case errors.Is(err, ErrOperatorActionBlocked):
		return fmt.Errorf("the catalog does not allow this apply with %s=%s as its only input: %w", hostInput, host, err)
	case err != nil:
		return fmt.Errorf("read the infrastructure catalog: %w", err)
	}
	if _, err := tx.Exec(`INSERT INTO apply_requesters (deployment_id, operation, revision, host_input, host, secret_id, granted_at) VALUES (?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT (deployment_id, operation) DO UPDATE SET revision = excluded.revision, host_input = excluded.host_input,
			host = excluded.host, secret_id = excluded.secret_id, granted_at = excluded.granted_at`,
		deploymentID, operation, revision, hostInput, host, secret, now()); err != nil {
		return err
	}
	return tx.Commit()
}

// RevokeCheck withdraws one grant, also one for apply. A request that no
// executor has taken yet will not run either.
func (s *Store) RevokeCheck(deployment, operation, mode string) error {
	result, err := s.db.Exec(`DELETE FROM check_requesters WHERE operation = ? AND mode = ?
		AND deployment_id = (SELECT id FROM deployments WHERE name = ?)`, operation, mode, deployment)
	if mode == "apply" {
		result, err = s.db.Exec(`DELETE FROM apply_requesters WHERE operation = ?
			AND deployment_id = (SELECT id FROM deployments WHERE name = ?)`, operation, deployment)
	}
	if err != nil {
		return err
	}
	if affected, err := result.RowsAffected(); err != nil || affected == 0 {
		return errors.Join(err, ErrNotFound)
	}
	return nil
}

// currentCheckRequesters holds the grants whose secret is still an active
// declaration. A retired declaration ends its grants.
const currentCheckRequesters = `SELECT d.id AS deployment_id, d.name AS deployment, r.secret_id, r.operation, r.mode, r.granted_at,
		r.revision, r.host_input, r.host
	FROM (SELECT deployment_id, secret_id, operation, mode, granted_at, '' AS revision, '' AS host_input, '' AS host
			FROM check_requesters WHERE mode IN ('check', 'verify')
		UNION ALL
		SELECT deployment_id, secret_id, operation, 'apply', granted_at, revision, host_input, host FROM apply_requesters) r
	JOIN deployments d ON d.id = r.deployment_id
	JOIN secret_declarations sd ON sd.deployment_id = r.deployment_id AND sd.secret_id = r.secret_id
	WHERE sd.state = '` + SecretActive + `' AND sd.source = '` + SecretSourceGenerated + `'
	AND sd.scope = '` + ScopeDeployment + `' AND sd.type = '` + SecretTypePassword + `'`

// grantCovers compares a grant g with the JSON of a request. An apply grant
// covers only its own revision and exactly its one host parameter.
const grantCovers = `g.operation = json_extract(request, '$.name') AND g.mode = json_extract(request, '$.mode')
	AND (g.mode <> 'apply' OR g.revision = json_extract(request, '$.revision')
		AND json_object(g.host_input, g.host) = json_extract(request, '$.parameters'))`

// CheckRequesters lists the current grants.
func (s *Store) CheckRequesters() ([]CheckRequester, error) {
	rows, err := s.db.Query(`SELECT deployment, secret_id, operation, mode, granted_at, revision, host_input, host FROM (` + currentCheckRequesters + `)
		ORDER BY deployment, operation, mode`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []CheckRequester
	for rows.Next() {
		var requester CheckRequester
		if err := rows.Scan(&requester.Deployment, &requester.Secret, &requester.Operation, &requester.Mode, &requester.GrantedAt,
			&requester.Revision, &requester.HostInput, &requester.Host); err != nil {
			return nil, err
		}
		out = append(out, requester)
	}
	return out, rows.Err()
}

// RequestCheck queues one granted check or apply for the infrastructure
// controller. The requester chooses the ID, so delivering the same request again
// only returns its state, also after it expired. An ID never identifies a second request.
func (s *Store) RequestCheck(deployment, secret string, r infra.Request) (CheckRun, error) {
	r.Confirm = r.Name
	if r.Parameters == nil {
		r.Parameters = map[string]string{}
	}
	if r.Validate() != nil {
		return CheckRun{}, infra.ErrInvalid
	}
	expires, _ := time.Parse(time.RFC3339, r.Expires)
	r.Expires = expires.UTC().Format(time.RFC3339)
	request, err := json.Marshal(r)
	if err != nil {
		return CheckRun{}, err
	}

	tx, err := s.db.Begin()
	if err != nil {
		return CheckRun{}, err
	}
	defer tx.Rollback()
	var deploymentID int64
	err = tx.QueryRow(`SELECT g.deployment_id FROM (`+currentCheckRequesters+`) g, (SELECT ? AS request)
		WHERE g.deployment = ? AND g.secret_id = ? AND `+grantCovers, string(request), deployment, secret).Scan(&deploymentID)
	if errors.Is(err, sql.ErrNoRows) {
		return CheckRun{}, ErrNotGranted
	}
	if err != nil {
		return CheckRun{}, err
	}

	var raw string
	var requester sql.NullInt64
	err = tx.QueryRow(`SELECT request, requester_id FROM infra_reviews WHERE id = ?`, r.ID).Scan(&raw, &requester)
	if err == nil {
		var known infra.Request
		if err := json.Unmarshal([]byte(raw), &known); err != nil {
			return CheckRun{}, err
		}
		if requester.Int64 != deploymentID || known.Revision != r.Revision || known.Name != r.Name || known.Mode != r.Mode ||
			known.Expires != r.Expires || !maps.Equal(known.Parameters, r.Parameters) {
			return CheckRun{}, ErrConflict
		}
		return checkRun(tx, deployment, r.ID)
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return CheckRun{}, err
	}

	if left := time.Until(expires); left <= 0 {
		return CheckRun{}, ErrExpired
	} else if left > checkValidity {
		return CheckRun{}, infra.ErrInvalid
	}
	scope, err := currentInfraScope(tx, r)
	if err != nil {
		return CheckRun{}, err
	}
	operation, err := json.Marshal(scope)
	if err != nil {
		return CheckRun{}, err
	}
	queued, err := queueOperationTx(tx, infra.Controller(), infra.Operator(), OpInfraRun, string(request))
	if err != nil {
		return CheckRun{}, err
	}
	if _, err := tx.Exec(`INSERT INTO infra_reviews (id, request, scope, expires_at, operation_id, requester_id) VALUES (?, ?, ?, ?, ?, ?)`,
		r.ID, string(request), string(operation), r.Expires, queued.ID, deploymentID); err != nil {
		return CheckRun{}, err
	}
	run, err := checkRun(tx, deployment, r.ID)
	if err != nil {
		return CheckRun{}, err
	}
	return run, tx.Commit()
}

// CheckRun returns one check that deployment itself requested.
func (s *Store) CheckRun(deployment, id string) (CheckRun, error) {
	return checkRun(s.db, deployment, id)
}

func checkRun(q querier, deployment, id string) (CheckRun, error) {
	var raw, result string
	run := CheckRun{}
	err := q.QueryRow(`SELECT r.request, d.name, o.created_at, o.updated_at, o.status, COALESCE(s.result, '')
		FROM infra_reviews r
		JOIN deployments d ON d.id = r.requester_id
		JOIN operations o ON o.id = r.operation_id
		JOIN steps s ON s.operation_id = o.id AND s.step_key = 'execute'
		WHERE r.id = ? AND d.name = ?`, id, deployment).Scan(&raw, &run.RequestedBy, &run.RequestedAt, &run.FinishedAt, &run.Status, &result)
	if errors.Is(err, sql.ErrNoRows) {
		return CheckRun{}, ErrNotFound
	}
	if err != nil {
		return CheckRun{}, err
	}
	var request infra.Request
	if err := json.Unmarshal([]byte(raw), &request); err != nil {
		return CheckRun{}, err
	}
	run.ID, run.Name, run.Mode, run.Revision = request.ID, request.Name, request.Mode, request.Revision
	run.Parameters, run.Expires = request.Parameters, request.Expires
	if run.Status == StatusQueued || run.Status == StatusRunning {
		run.FinishedAt = ""
		return run, nil
	}
	var outcome infra.Result
	if json.Unmarshal([]byte(result), &outcome) == nil && outcome.Validate() == nil {
		run.Status, run.Reason = outcome.Status, outcome.Reason
		run.Changed, run.Added, run.Removed = outcome.Changed, outcome.Added, outcome.Removed
	}
	return run, nil
}

// rejectUngrantedRequest settles a queued request whose grant was withdrawn
// after it was made, so that it never reaches the executor. An apply also needs
// the catalog to still describe the same operation at the granted revision.
// Work the owner submitted has no requester and is left alone.
func rejectUngrantedRequest(tx *sql.Tx, step Step) (bool, error) {
	if step.Type != OpInfraRun {
		return false, nil
	}
	var granted bool
	err := tx.QueryRow(`SELECT EXISTS (SELECT 1 FROM (`+currentCheckRequesters+`) g WHERE g.deployment_id = r.requester_id AND `+grantCovers+`)
		FROM infra_reviews r WHERE r.operation_id = ? AND r.requester_id IS NOT NULL`, step.OperationID).Scan(&granted)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	reason := infra.ReasonAccessRevoked
	if granted {
		if reason, err = applyObstacle(tx, step.OperationID); err != nil || reason == "" {
			return false, err
		}
	}
	result, err := json.Marshal(infra.Result{Status: "rejected", Reason: reason})
	if err != nil {
		return false, err
	}
	settled := now()
	if _, err := tx.Exec(`UPDATE steps SET status = ?, result = ?, completed_at = ? WHERE operation_id = ? AND step_key = ?`,
		StatusFailed, string(result), settled, step.OperationID, step.StepKey); err != nil {
		return false, err
	}
	_, err = tx.Exec(`UPDATE operations SET status = ?, updated_at = ? WHERE id = ?`, StatusFailed, settled, step.OperationID)
	return err == nil, err
}

// applyObstacle returns why a requested apply may no longer start, or "". The
// executor itself enforces the expiry and the revision of its checkout.
func applyObstacle(tx *sql.Tx, operationID string) (string, error) {
	var id string
	if err := tx.QueryRow(`SELECT id FROM infra_reviews WHERE operation_id = ?`, operationID).Scan(&id); err != nil {
		return "", err
	}
	review, err := readInfraReview(tx, id)
	if err != nil || review.Mode != "apply" {
		return "", err
	}
	scope, err := currentInfraScope(tx, review.Request)
	if errors.Is(err, ErrOperatorActionStale) || err == nil && !reflect.DeepEqual(review.Operation, scope) {
		return "revision_changed", nil
	}
	if err != nil {
		return "unavailable", nil
	}
	return "", nil
}
