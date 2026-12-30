package store

import (
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
)

const (
	AnalyticsPending = "pending"
	AnalyticsExact   = "exact"
	AnalyticsProblem = "problem"
)

// AnalyticsDeclaration is one route binding that opts into Umami. Aliases are
// intentionally absent: they share the canonical binding's website identity.
type AnalyticsDeclaration struct {
	Unit          string
	Route         string
	Service       string
	CanonicalHost string
}

// AnalyticsWebsite is the retained identity and eventual provider state of one
// deployment/unit/endpoint route binding.
type AnalyticsWebsite struct {
	Deployment       string
	Unit             string
	Route            string
	Service          string
	WebsiteID        string
	CanonicalHost    string
	Desired          bool
	Purging          bool
	Reconciliation   string
	ProblemCode      string
	ProblemDetail    string
	AttemptedAt      string
	ReconciledAt     string
	ReconcilingUntil int64
}

func replaceAnalytics(tx *sql.Tx, deployment string, declared []AnalyticsDeclaration) error {
	type priorAnalytics struct {
		service       string
		websiteID     string
		canonicalHost string
		desired       bool
		purging       bool
	}
	prior := map[string]priorAnalytics{}
	rows, err := tx.Query(`SELECT unit, route, service, website_id, canonical_host, desired, purging
		FROM route_analytics WHERE deployment = ?`, deployment)
	if err != nil {
		return err
	}
	for rows.Next() {
		var unit, route string
		var state priorAnalytics
		if err := rows.Scan(&unit, &route, &state.service, &state.websiteID, &state.canonicalHost,
			&state.desired, &state.purging); err != nil {
			rows.Close()
			return err
		}
		prior[unit+"\x00"+route] = state
	}
	if err := rows.Close(); err != nil {
		return err
	}
	if err := rows.Err(); err != nil {
		return err
	}
	if _, err := tx.Exec(`UPDATE route_analytics SET desired = 0 WHERE deployment = ?`, deployment); err != nil {
		return err
	}
	seen := map[string]bool{}
	for _, route := range declared {
		key := route.Unit + "\x00" + route.Route
		if seen[key] {
			return fmt.Errorf("analytics route %s/%s is repeated", route.Unit, route.Route)
		}
		seen[key] = true
		if route.Unit == "" || route.Route == "" || route.Service == "" || route.CanonicalHost == "" {
			return errors.New("analytics declaration is incomplete")
		}
		state, exists := prior[key]
		if state.purging {
			return fmt.Errorf("analytics route %s/%s is being permanently purged", route.Unit, route.Route)
		}
		websiteID := state.websiteID
		if !exists {
			assigned, err := uuid.NewRandom()
			if err != nil {
				return fmt.Errorf("allocate analytics website identity: %w", err)
			}
			websiteID = assigned.String()
		}
		changed := !exists || !state.desired || state.service != route.Service || state.canonicalHost != route.CanonicalHost
		if _, err := tx.Exec(`INSERT INTO route_analytics
			(deployment, unit, route, service, website_id, canonical_host, desired, reconciliation)
			VALUES (?, ?, ?, ?, ?, ?, 1, ?)
			ON CONFLICT (deployment, unit, route) DO UPDATE SET
				service = excluded.service,
				canonical_host = excluded.canonical_host,
				desired = 1,
				reconciliation = CASE
					WHEN ? THEN excluded.reconciliation ELSE route_analytics.reconciliation END,
				problem_code = CASE
					WHEN ? THEN '' ELSE route_analytics.problem_code END,
				problem_detail = CASE
					WHEN ? THEN '' ELSE route_analytics.problem_detail END`,
			deployment, route.Unit, route.Route, route.Service, websiteID, route.CanonicalHost,
			AnalyticsPending, changed, changed, changed); err != nil {
			return err
		}
	}
	return nil
}

// AdoptAnalyticsWebsite retains an existing provider website identity for an
// accepted route that has not opted into managed analytics yet. The mapping
// starts detached, so nothing reconciles it until an accepted
// analytics: umami declaration reuses this identity instead of allocating a
// new one. A route that already retains an identity, and an identity another
// route already retains or is purging, are both refused.
func (s *Store) AdoptAnalyticsWebsite(website AnalyticsWebsite) error {
	if website.Deployment == "" || website.Unit == "" || website.Route == "" ||
		website.Service == "" || website.WebsiteID == "" || website.CanonicalHost == "" {
		return errors.New("analytics adoption is incomplete")
	}
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var retained string
	var purging bool
	err = tx.QueryRow(`SELECT website_id, purging FROM route_analytics
		WHERE deployment = ? AND unit = ? AND route = ?`,
		website.Deployment, website.Unit, website.Route).Scan(&retained, &purging)
	switch {
	case err == nil:
		return fmt.Errorf("analytics route %s/%s/%s already retains website %s (purging=%t)",
			website.Deployment, website.Unit, website.Route, retained, purging)
	case !errors.Is(err, sql.ErrNoRows):
		return err
	}
	var owner, ownerUnit, ownerRoute string
	err = tx.QueryRow(`SELECT deployment, unit, route, purging FROM route_analytics WHERE website_id = ?`,
		website.WebsiteID).Scan(&owner, &ownerUnit, &ownerRoute, &purging)
	switch {
	case err == nil:
		return fmt.Errorf("website %s is already retained by %s/%s/%s (purging=%t)",
			website.WebsiteID, owner, ownerUnit, ownerRoute, purging)
	case !errors.Is(err, sql.ErrNoRows):
		return err
	}
	if _, err := tx.Exec(`INSERT INTO route_analytics
		(deployment, unit, route, service, website_id, canonical_host, desired, reconciliation)
		VALUES (?, ?, ?, ?, ?, ?, 0, ?)`,
		website.Deployment, website.Unit, website.Route, website.Service, website.WebsiteID,
		website.CanonicalHost, AnalyticsPending); err != nil {
		return err
	}
	return tx.Commit()
}

// AnalyticsWebsite returns the retained route mapping whether it is currently
// desired or detached.
func (s *Store) AnalyticsWebsite(deployment, unit, route string) (AnalyticsWebsite, error) {
	return scanAnalytics(s.db.QueryRow(`SELECT deployment, unit, route, service, website_id,
		canonical_host, desired, purging, reconciliation, problem_code, problem_detail, attempted_at, reconciled_at,
		reconciling_until
		FROM route_analytics WHERE deployment = ? AND unit = ? AND route = ?`, deployment, unit, route))
}

// AnalyticsWebsites returns all retained mappings, optionally limited to one
// deployment and unit. DesiredAnalytics uses the same stable ordering.
func (s *Store) AnalyticsWebsites(deployment, unit string) ([]AnalyticsWebsite, error) {
	query := `SELECT deployment, unit, route, service, website_id, canonical_host, desired, purging,
		reconciliation, problem_code, problem_detail, attempted_at, reconciled_at, reconciling_until
		FROM route_analytics WHERE 1 = 1`
	var args []any
	if deployment != "" {
		query += ` AND deployment = ?`
		args = append(args, deployment)
	}
	if unit != "" {
		query += ` AND unit = ?`
		args = append(args, unit)
	}
	query += ` ORDER BY deployment, unit, route`
	return analyticsRows(s.db.Query(query, args...))
}

// DesiredAnalytics returns every opted-in website. Reconciliation inspects all
// of them on each pass so external drift is repaired, not just prior failures.
func (s *Store) DesiredAnalytics() ([]AnalyticsWebsite, error) {
	return analyticsRows(s.db.Query(`SELECT deployment, unit, route, service, website_id,
		canonical_host, desired, purging, reconciliation, problem_code, problem_detail, attempted_at, reconciled_at,
		reconciling_until
		FROM route_analytics WHERE desired = 1 ORDER BY deployment, unit, route`))
}

func analyticsRows(rows *sql.Rows, err error) ([]AnalyticsWebsite, error) {
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []AnalyticsWebsite
	for rows.Next() {
		website, err := scanAnalytics(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, website)
	}
	return out, rows.Err()
}

func scanAnalytics(row scanner) (AnalyticsWebsite, error) {
	var website AnalyticsWebsite
	err := row.Scan(&website.Deployment, &website.Unit, &website.Route, &website.Service,
		&website.WebsiteID, &website.CanonicalHost, &website.Desired, &website.Purging, &website.Reconciliation,
		&website.ProblemCode, &website.ProblemDetail, &website.AttemptedAt, &website.ReconciledAt,
		&website.ReconcilingUntil)
	if errors.Is(err, sql.ErrNoRows) {
		return AnalyticsWebsite{}, ErrNotFound
	}
	return website, err
}

// BeginAnalyticsReconciliation takes a short durable lease before provider
// work. Purge observes the lease, while revision acceptance remains unblocked.
func (s *Store) BeginAnalyticsReconciliation(website AnalyticsWebsite, until int64) (bool, error) {
	stamp := now()
	result, err := s.db.Exec(`UPDATE route_analytics SET attempted_at = ?, reconciling_until = ?
		WHERE deployment = ? AND unit = ? AND route = ? AND website_id = ?
			AND canonical_host = ? AND desired = 1 AND purging = 0
			AND reconciling_until <= ?`, stamp, until,
		website.Deployment, website.Unit, website.Route, website.WebsiteID, website.CanonicalHost, time.Now().Unix())
	if err != nil {
		return false, err
	}
	claimed, err := result.RowsAffected()
	return claimed == 1, err
}

// RecordAnalyticsExact records a successful read/create/update and releases
// the matching provider lease. A concurrent opt-out only releases the lease.
func (s *Store) RecordAnalyticsExact(website AnalyticsWebsite, lease int64) error {
	stamp := now()
	_, err := s.db.Exec(`UPDATE route_analytics SET reconciling_until = 0,
		reconciliation = CASE WHEN desired = 1 THEN ? ELSE reconciliation END,
		problem_code = CASE WHEN desired = 1 THEN '' ELSE problem_code END,
		problem_detail = CASE WHEN desired = 1 THEN '' ELSE problem_detail END,
		reconciled_at = CASE WHEN desired = 1 THEN ? ELSE reconciled_at END
		WHERE deployment = ? AND unit = ? AND route = ? AND website_id = ?
			AND canonical_host = ? AND reconciling_until = ?`, AnalyticsExact, stamp,
		website.Deployment, website.Unit, website.Route, website.WebsiteID, website.CanonicalHost, lease)
	return err
}

// RecordAnalyticsProblem records a value-free, structured eventual-provider
// problem without changing desired state or the retained website identity.
func (s *Store) RecordAnalyticsProblem(website AnalyticsWebsite, code, detail string) error {
	_, err := s.db.Exec(`UPDATE route_analytics SET reconciliation = ?, problem_code = ?,
		problem_detail = ?, attempted_at = ?
		WHERE deployment = ? AND unit = ? AND route = ? AND website_id = ?
			AND canonical_host = ? AND desired = 1`, AnalyticsProblem, code, detail, now(),
		website.Deployment, website.Unit, website.Route, website.WebsiteID, website.CanonicalHost)
	return err
}

// RecordClaimedAnalyticsProblem records a provider failure and releases only
// the lease held by this reconciliation attempt.
func (s *Store) RecordClaimedAnalyticsProblem(website AnalyticsWebsite, lease int64, code, detail string) error {
	_, err := s.db.Exec(`UPDATE route_analytics SET reconciling_until = 0,
		reconciliation = CASE WHEN desired = 1 THEN ? ELSE reconciliation END,
		problem_code = CASE WHEN desired = 1 THEN ? ELSE problem_code END,
		problem_detail = CASE WHEN desired = 1 THEN ? ELSE problem_detail END
		WHERE deployment = ? AND unit = ? AND route = ? AND website_id = ?
			AND canonical_host = ? AND reconciling_until = ?`, AnalyticsProblem, code, detail,
		website.Deployment, website.Unit, website.Route, website.WebsiteID, website.CanonicalHost, lease)
	return err
}

// BeginAnalyticsPurge marks one detached mapping as being destroyed. Revision
// acceptance refuses to re-enable it until the owner-authorized operation has
// deleted both provider history and this mapping; repeating after a crash
// resumes the same identity.
func (s *Store) BeginAnalyticsPurge(deployment, unit, route string) (AnalyticsWebsite, error) {
	tx, err := s.db.Begin()
	if err != nil {
		return AnalyticsWebsite{}, err
	}
	defer tx.Rollback()
	website, err := scanAnalytics(tx.QueryRow(`SELECT deployment, unit, route, service, website_id,
		canonical_host, desired, purging, reconciliation, problem_code, problem_detail, attempted_at, reconciled_at,
		reconciling_until
		FROM route_analytics WHERE deployment = ? AND unit = ? AND route = ?`, deployment, unit, route))
	if err != nil {
		return AnalyticsWebsite{}, err
	}
	if website.Desired {
		return AnalyticsWebsite{}, errors.New("analytics is still desired; remove analytics: umami and accept that revision before purge")
	}
	if website.ReconcilingUntil > time.Now().Unix() {
		return AnalyticsWebsite{}, errors.New("analytics reconciliation is still in progress; retry purge")
	}
	if _, err := tx.Exec(`UPDATE route_analytics SET purging = 1, reconciling_until = 0
		WHERE deployment = ? AND unit = ? AND route = ? AND website_id = ?`,
		deployment, unit, route, website.WebsiteID); err != nil {
		return AnalyticsWebsite{}, err
	}
	if err := tx.Commit(); err != nil {
		return AnalyticsWebsite{}, err
	}
	website.Purging = true
	return website, nil
}

// DeleteAnalyticsMapping removes one purging mapping after the caller has
// permanently deleted its external website and history.
func (s *Store) DeleteAnalyticsMapping(deployment, unit, route, websiteID string) error {
	result, err := s.db.Exec(`DELETE FROM route_analytics
		WHERE deployment = ? AND unit = ? AND route = ? AND website_id = ? AND desired = 0 AND purging = 1`,
		deployment, unit, route, websiteID)
	if err != nil {
		return err
	}
	removed, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if removed == 0 {
		return errors.New("analytics mapping is still desired or changed during purge")
	}
	return nil
}
