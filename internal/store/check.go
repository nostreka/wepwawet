package store

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"time"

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
// of its declared secret. A change can never be granted here. Granting the same
// check again replaces the secret selection.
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

// RevokeCheck withdraws one grant. A check that no executor has taken yet will
// not run either.
func (s *Store) RevokeCheck(deployment, operation, mode string) error {
	result, err := s.db.Exec(`DELETE FROM check_requesters WHERE operation = ? AND mode = ?
		AND deployment_id = (SELECT id FROM deployments WHERE name = ?)`, operation, mode, deployment)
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
const currentCheckRequesters = `SELECT d.id AS deployment_id, d.name AS deployment, r.secret_id, r.operation, r.mode, r.granted_at
	FROM check_requesters r
	JOIN deployments d ON d.id = r.deployment_id
	JOIN secret_declarations sd ON sd.deployment_id = r.deployment_id AND sd.secret_id = r.secret_id
	WHERE sd.state = '` + SecretActive + `' AND sd.source = '` + SecretSourceGenerated + `'
	AND sd.scope = '` + ScopeDeployment + `' AND sd.type = '` + SecretTypePassword + `'`

// CheckRequesters lists the current grants.
func (s *Store) CheckRequesters() ([]CheckRequester, error) {
	rows, err := s.db.Query(`SELECT deployment, secret_id, operation, mode, granted_at FROM (` + currentCheckRequesters + `)
		ORDER BY deployment, operation, mode`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []CheckRequester
	for rows.Next() {
		var requester CheckRequester
		if err := rows.Scan(&requester.Deployment, &requester.Secret, &requester.Operation, &requester.Mode, &requester.GrantedAt); err != nil {
			return nil, err
		}
		out = append(out, requester)
	}
	return out, rows.Err()
}

// RequestCheck queues one granted check for the infrastructure controller. The
// requester chooses the ID, so delivering the same request again only returns
// its state, also after it expired. An ID never identifies a second request.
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

	tx, err := s.db.Begin()
	if err != nil {
		return CheckRun{}, err
	}
	defer tx.Rollback()
	var deploymentID int64
	err = tx.QueryRow(`SELECT deployment_id FROM (`+currentCheckRequesters+`)
		WHERE deployment = ? AND secret_id = ? AND operation = ? AND mode = ?`, deployment, secret, r.Name, r.Mode).Scan(&deploymentID)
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
	request, err := json.Marshal(r)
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

// rejectUngrantedCheck settles a queued check whose grant was withdrawn after
// it was requested, so that it never reaches the executor. Work the owner
// submitted has no requester and is left alone.
func rejectUngrantedCheck(tx *sql.Tx, step Step) (bool, error) {
	if step.Type != OpInfraRun {
		return false, nil
	}
	var ungranted bool
	err := tx.QueryRow(`SELECT EXISTS (SELECT 1 FROM infra_reviews r WHERE r.operation_id = ? AND r.requester_id IS NOT NULL
		AND NOT EXISTS (SELECT 1 FROM (`+currentCheckRequesters+`) g WHERE g.deployment_id = r.requester_id
			AND g.operation = json_extract(r.request, '$.name') AND g.mode = json_extract(r.request, '$.mode')))`,
		step.OperationID).Scan(&ungranted)
	if err != nil || !ungranted {
		return false, err
	}
	result, err := json.Marshal(infra.Result{Status: "rejected", Reason: infra.ReasonAccessRevoked})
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
