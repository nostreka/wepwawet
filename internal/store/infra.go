package store

import (
	"database/sql"
	"encoding/json"
	"errors"
	"reflect"
	"time"

	"github.com/google/uuid"
	"github.com/nostreka/wepwawet/internal/infra"
)

const OpInfraRun = "infra.run"

type InfraSnapshot struct {
	infra.Catalog
	ObservedAt string
}

type InfraReview struct {
	infra.Request
	Operation   infra.Operation
	OperationID string
}

// Only the enrolled installation of nosop can report observations. A
// differently named installation of another product grants no such authority.
func nosopInstalled(q querier, target, executor string) error {
	var installed int
	err := q.QueryRow(`SELECT EXISTS (SELECT 1 FROM installations i
 JOIN deployments d ON d.id=i.deployment_id
 WHERE d.name='nostreka-nosop' AND i.application='nosop' AND i.state='active'
 AND i.target_id=? AND i.executor_id=? AND i.executor_id<>'')`, target, executor).Scan(&installed)
	if err != nil {
		return err
	}
	if installed != 1 {
		return ErrNotFound
	}
	return nil
}

func (s *Store) RecordInfraCatalog(target, executor string, c infra.Catalog) error {
	controller, operator := infra.Controller(), infra.Operator()
	if controller == "" || operator == "" || target != controller || executor != operator {
		return ErrNotFound
	}
	if err := c.Validate(); err != nil {
		return err
	}
	raw, err := json.Marshal(c)
	if err != nil {
		return err
	}
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err := nosopInstalled(tx, target, executor); err != nil {
		return err
	}
	if _, err = tx.Exec(`INSERT INTO infra_catalog(id,catalog,observed_at) VALUES(1,?,?)
 ON CONFLICT(id) DO UPDATE SET catalog=excluded.catalog, observed_at=excluded.observed_at`, string(raw), now()); err != nil {
		return err
	}
	return tx.Commit()
}

func infraCatalog(q querier) (InfraSnapshot, error) {
	var c InfraSnapshot
	var raw string
	err := q.QueryRow("SELECT catalog,observed_at FROM infra_catalog WHERE id=1").Scan(&raw, &c.ObservedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return c, ErrNotFound
	}
	if err != nil {
		return c, err
	}
	err = json.Unmarshal([]byte(raw), &c.Catalog)
	return c, err
}

func (s *Store) InfraCatalog() (InfraSnapshot, error) { return infraCatalog(s.db) }

func (s *Store) RecordInfraEvent(target, executor string, e infra.Event) error {
	if e.Origin != "nosop" && e.Origin != "ansible" {
		return infra.ErrInvalid
	}
	return s.saveInfraEvent(target, executor, e, false)
}

// RecordLocalInfraEvent accepts only the two known controller entry points.
// The Linux listener obtains the subject from the connected process.
func (s *Store) RecordLocalInfraEvent(subject string, e infra.Event) error {
	operator := infra.Operator()
	seed := subject == "root" && e.Origin == "timer" && e.Playbook == "ansible/playbooks/platform/22-wepwawet-target.yml"
	release := operator != "" && subject == operator && e.Origin == "ci" && e.Playbook == "ansible/playbooks/platform/24-wepwawet-release.yml"
	if !seed && !release {
		return infra.ErrInvalid
	}
	return s.saveInfraEvent(infra.ControlTarget(), subject, e, true)
}

func (s *Store) saveInfraEvent(target, executor string, e infra.Event, local bool) error {
	if err := e.Validate(); err != nil {
		return err
	}
	raw, err := json.Marshal(e)
	if err != nil {
		return err
	}
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if !local {
		if err := nosopInstalled(tx, target, executor); err != nil {
			return err
		}
	}
	start, _ := time.Parse(time.RFC3339, e.Started)
	_, err = tx.Exec(`INSERT INTO infra_events(target_id,executor_id,id,started_at,event) VALUES(?,?,?,?,?)
 ON CONFLICT(target_id,executor_id,id) DO NOTHING`, target, executor, e.ID, start.UTC().Format(time.RFC3339Nano), string(raw))
	if err != nil {
		return err
	}
	return tx.Commit()
}

func currentInfraScope(q querier, r infra.Request) (infra.Operation, error) {
	controller, operator := infra.Controller(), infra.Operator()
	if controller == "" || operator == "" {
		return infra.Operation{}, errors.New("infrastructure controller is not configured")
	}
	if err := nosopInstalled(q, controller, operator); err != nil {
		return infra.Operation{}, err
	}
	c, err := infraCatalog(q)
	if err != nil {
		return infra.Operation{}, err
	}
	observed, err := time.Parse(time.RFC3339, c.ObservedAt)
	if err != nil || time.Since(observed) > 15*time.Minute || c.Revision != r.Revision {
		return infra.Operation{}, ErrOperatorActionStale
	}
	if !c.Allows(r) {
		return infra.Operation{}, ErrOperatorActionBlocked
	}
	o, _ := c.Lookup(r.Name)
	return o, nil
}

// A review is an immutable, short-lived decision about one operation, mode,
// commit and set of public parameters. No work is reserved until confirmation.
func (s *Store) ReviewInfra(revision, name, mode string, parameters map[string]string) (InfraReview, error) {
	r := infra.Request{ID: uuid.NewString(), Revision: revision, Name: name, Mode: mode, Parameters: parameters, Confirm: name,
		Expires: time.Now().UTC().Add(15 * time.Minute).Format(time.RFC3339)}
	tx, err := s.db.Begin()
	if err != nil {
		return InfraReview{}, err
	}
	defer tx.Rollback()
	o, err := currentInfraScope(tx, r)
	if err != nil {
		return InfraReview{}, err
	}
	req, err := json.Marshal(r)
	if err != nil {
		return InfraReview{}, err
	}
	scope, err := json.Marshal(o)
	if err != nil {
		return InfraReview{}, err
	}
	if _, err = tx.Exec("DELETE FROM infra_reviews WHERE operation_id IS NULL AND expires_at < ?", time.Now().UTC().Format(time.RFC3339)); err != nil {
		return InfraReview{}, err
	}
	if _, err = tx.Exec("INSERT INTO infra_reviews(id,request,scope,expires_at) VALUES(?,?,?,?)", r.ID, string(req), string(scope), r.Expires); err != nil {
		return InfraReview{}, err
	}
	return InfraReview{Request: r, Operation: o}, tx.Commit()
}

func readInfraReview(q querier, id string) (InfraReview, error) {
	var rev InfraReview
	var raw, scope string
	err := q.QueryRow("SELECT request,scope,COALESCE(operation_id,'') FROM infra_reviews WHERE id=?", id).Scan(&raw, &scope, &rev.OperationID)
	if errors.Is(err, sql.ErrNoRows) {
		return rev, ErrNotFound
	}
	if err != nil {
		return rev, err
	}
	if err = json.Unmarshal([]byte(raw), &rev.Request); err != nil {
		return rev, err
	}
	err = json.Unmarshal([]byte(scope), &rev.Operation)
	return rev, err
}

func (s *Store) InfraReview(id string) (InfraReview, error) { return readInfraReview(s.db, id) }

func (s *Store) ExecuteInfra(id, confirm string) (string, error) {
	tx, err := s.db.Begin()
	if err != nil {
		return "", err
	}
	defer tx.Rollback()
	rev, err := readInfraReview(tx, id)
	if err != nil {
		return "", err
	}
	if confirm != rev.Name {
		return "", ErrOperatorActionBlocked
	}
	if rev.OperationID != "" {
		return rev.OperationID, nil
	}
	expires, err := time.Parse(time.RFC3339, rev.Expires)
	if err != nil || !time.Now().Before(expires) {
		return "", ErrOperatorActionStale
	}
	o, err := currentInfraScope(tx, rev.Request)
	if err != nil {
		return "", err
	}
	if !reflect.DeepEqual(rev.Operation, o) {
		return "", ErrOperatorActionStale
	}
	raw, err := json.Marshal(rev.Request)
	if err != nil {
		return "", err
	}
	op, err := queueOperationTx(tx, infra.Controller(), infra.Operator(), OpInfraRun, string(raw))
	if err != nil {
		return "", err
	}
	if _, err = tx.Exec("UPDATE infra_reviews SET operation_id=? WHERE id=?", op.ID, id); err != nil {
		return "", err
	}
	return op.ID, tx.Commit()
}

func canonicalInfraResult(status, raw string) (string, error) {
	var r infra.Result
	if json.Unmarshal([]byte(raw), &r) != nil || r.Validate() != nil || (status == StatusSucceeded) != (r.Status == "succeeded") {
		return "", ErrInvalidResult
	}
	clean, err := json.Marshal(r)
	return string(clean), err
}

// InfraRun combines closed projections only. CLI and direct playbook runs
// report observations, while cockpit work follows its durable operation.
type InfraRun struct {
	infra.Event
	Target, Executor, OperationID, Reason string
	RequestedBy                           string // the deployment that asked, if it was not the owner
	Parameters                            map[string]string
}

// LatestInfraTrigger excludes terminal inspections and scheduled services:
// only a receipt of the actual automated playbook is evidence for its trigger.
func (s *Store) LatestInfraTrigger(book string) (*infra.Event, error) {
	var raw string
	err := s.db.QueryRow(`SELECT event FROM infra_events
		WHERE target_id=? AND json_extract(event,'$.playbook')=?
		AND json_extract(event,'$.origin') IN ('timer','ci')
		ORDER BY started_at DESC LIMIT 1`, infra.ControlTarget(), book).Scan(&raw)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var event infra.Event
	if err = json.Unmarshal([]byte(raw), &event); err != nil {
		return nil, err
	}
	return &event, nil
}

// infraRuns unites reported runs with the work submitted in the cockpit or
// requested by a granted deployment.
const infraRuns = `SELECT target_id,executor_id,started_at AS started,'' AS finished,'' AS op,'' AS status,event AS body,'' AS result,'' AS requester
 FROM infra_events
 UNION ALL
 SELECT o.target_id,o.executor_id,o.created_at,o.updated_at,o.id,o.status,r.request,COALESCE(s.result,''),COALESCE(d.name,'')
 FROM infra_reviews r JOIN operations o ON o.id=r.operation_id JOIN steps s ON s.operation_id=o.id AND s.step_key='execute'
 LEFT JOIN deployments d ON d.id=r.requester_id`

func (s *Store) InfraHistory(name, book string, offset int) ([]InfraRun, error) {
	return s.readInfraRuns(`SELECT target_id,executor_id,started,finished,op,status,body,result,requester FROM (`+infraRuns+`
 ) WHERE (?='' OR json_extract(body,'$.name')=?) AND (?='' OR json_extract(body,'$.playbook')=?)
 ORDER BY started DESC,target_id,executor_id,json_extract(body,'$.id') LIMIT 51 OFFSET ?`, name, name, book, book, max(0, offset))
}

// latestInfraRuns returns the newest run of every operation or playbook in
// each mode.
func (s *Store) latestInfraRuns() ([]InfraRun, error) {
	return s.readInfraRuns(`SELECT target_id,executor_id,started,finished,op,status,body,result,requester FROM (
 SELECT *,ROW_NUMBER() OVER (
  PARTITION BY COALESCE(json_extract(body,'$.name'),''),COALESCE(json_extract(body,'$.playbook'),''),json_extract(body,'$.mode')
  ORDER BY started DESC,target_id,executor_id,json_extract(body,'$.id')) AS newest
 FROM (` + infraRuns + `)) WHERE newest=1 ORDER BY started DESC,target_id,executor_id`)
}

func (s *Store) readInfraRuns(query string, args ...any) ([]InfraRun, error) {
	rows, err := s.db.Query(query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []InfraRun
	for rows.Next() {
		var r InfraRun
		var raw, result string
		err = rows.Scan(&r.Target, &r.Executor, &r.Started, &r.Finished, &r.OperationID, &r.Status, &raw, &result, &r.RequestedBy)
		if err != nil {
			return nil, err
		}
		if r.OperationID == "" {
			if err = json.Unmarshal([]byte(raw), &r.Event); err != nil {
				return nil, err
			}
		} else {
			var req infra.Request
			if err = json.Unmarshal([]byte(raw), &req); err != nil {
				return nil, err
			}
			r.ID, r.Name, r.Revision, r.Mode, r.Origin, r.Parameters = req.ID, req.Name, req.Revision, req.Mode, "cockpit", req.Parameters
			if r.RequestedBy != "" {
				r.Origin = "service"
			}
			if r.Status == StatusRunning || r.Status == StatusQueued {
				r.Finished = ""
			}
			var res infra.Result
			if result != "" && json.Unmarshal([]byte(result), &res) == nil && res.Validate() == nil {
				r.Added, r.Changed, r.Removed, r.Reason = res.Added, res.Changed, res.Removed, res.Reason
			}
		}
		out = append(out, r)
	}
	return out, rows.Err()
}
