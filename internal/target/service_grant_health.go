package target

import (
	"database/sql"
)

// ServiceGrantObservation joins an applied receipt's generations with a fresh,
// read-only proxy observation; it contains no certificate or credential metadata.
type ServiceGrantObservation struct {
	ID                string `json:"id"`
	Side              string `json:"side"`
	IngressGeneration int    `json:"ingress_generation"`
	EgressGeneration  int    `json:"egress_generation"`
	ProxyHealth       string `json:"proxy_health"`
}

func (j *Journal) serviceGrantReceipts() ([]ServiceGrantObservation, error) {
	rows, err := j.db.Query(`SELECT json_extract(g.value, '$.id'), json_extract(g.value, '$.side'),
		COALESCE(json_extract(g.value, '$.ingress_generation'), 0),
		COALESCE(json_extract(g.value, '$.egress_generation'), 0), json_extract(g.value, '$.proxy_health')
		FROM steps, json_each(CASE WHEN json_valid(steps.result) THEN steps.result ELSE '{}' END,
		'$.service_grants') g
		WHERE steps.status = ? AND steps.type = ?
		ORDER BY steps.completed_at DESC, steps.rowid DESC, g.key DESC`, statusSucceeded, OpActivate)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	seen := map[string]bool{}
	var grants []ServiceGrantObservation
	for rows.Next() {
		var grant ServiceGrantObservation
		var id, side, health sql.NullString
		if err := rows.Scan(&id, &side, &grant.IngressGeneration, &grant.EgressGeneration, &health); err != nil {
			return nil, err
		}
		grant.ID, grant.Side, grant.ProxyHealth = id.String, side.String, health.String
		if grant.ID == "" || seen[grant.ID] {
			continue
		}
		// Mark before filtering: a withdrawal or incomplete newer receipt must
		// never resurrect an older successful generation.
		seen[grant.ID] = true
		if grant.ProxyHealth == "" || grant.ProxyHealth == "revoked" || grant.ProxyHealth == "pending-provider" {
			continue
		}
		switch grant.Side {
		case ServiceGrantSideBoth:
			if grant.IngressGeneration <= 0 || grant.EgressGeneration <= 0 {
				continue
			}
		case ServiceGrantSideProvider:
			if grant.IngressGeneration <= 0 {
				continue
			}
		case ServiceGrantSideConsumer:
			if grant.EgressGeneration <= 0 {
				continue
			}
		default:
			continue
		}
		grants = append(grants, grant)
	}
	return grants, rows.Err()
}

func inspectServiceGrantHealth(journal *Journal, rt HealthRuntime) ([]ServiceGrantObservation, error) {
	grants, err := journal.serviceGrantReceipts()
	if err != nil {
		return nil, err
	}
	for i := range grants {
		grant := &grants[i]
		egress, ingress := "", ""
		if grant.Side != ServiceGrantSideProvider {
			egress = inspectGrantProxy(rt, grant.ID, "egress")
		}
		if grant.Side != ServiceGrantSideConsumer {
			ingress = inspectGrantProxy(rt, grant.ID, "ingress")
		}
		grant.ProxyHealth = "egress=" + egress + ",ingress=" + ingress
	}
	return grants, nil
}

func inspectGrantProxy(rt HealthRuntime, id, side string) string {
	state, err := rt.Inspect(ServiceGrantProject(id), side)
	if err != nil {
		return "unknown"
	}
	if !state.Present {
		return "absent"
	}
	if state.Status == "running" && state.Health != "" && state.Health != "healthy" {
		return "unhealthy"
	}
	switch state.Status {
	case "running", "created", "paused", "restarting", "removing", "exited", "dead":
		return state.Status
	default:
		return "unknown"
	}
}
