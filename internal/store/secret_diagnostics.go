package store

import (
	"database/sql"
	"slices"

	"github.com/nostreka/wepwawet/internal/contract"
)

// secretDeliveries separates authority inventory from materialization on active
// units. Database credentials have one delivery record per lease, rather than
// the shared catalog version left behind by automatic lease replacement.
func (s *Store) secretDeliveries(deploymentID int64, desired contract.Result) (map[string][]map[string]any, error) {
	rows, err := s.db.Query(`SELECT i.unit, i.secret_id, COALESCE(l.service, ''), d.type,
   COALESCE(producer.rotation_interval, d.rotation_interval) != '',
   CASE WHEN d.type = 'database_credentials' THEN l.generation ELSE i.authority_version END,
   CASE WHEN d.type = 'database_credentials' THEN
     CASE WHEN l.state = 'active' AND l.granted_at != '' AND l.granted_generation > 0 THEN l.granted_generation END
     ELSE i.live_version END
   FROM secret_instances i
   JOIN units u ON u.deployment_id=i.deployment_id AND u.name=i.unit AND u.state='active'
   JOIN secret_declarations d ON d.deployment_id=i.deployment_id AND d.secret_id=i.secret_id AND d.state='active'
   JOIN deployments deployment ON deployment.id=i.deployment_id
   LEFT JOIN secret_grants g ON g.consumer_deployment_id=i.deployment_id AND g.consumer_alias=i.secret_id AND g.state='active'
   LEFT JOIN secret_declarations producer ON producer.deployment_id=g.producer_deployment_id AND producer.secret_id=g.producer_secret_id
   LEFT JOIN secret_leases l ON d.type='database_credentials' AND l.consumer_deployment=deployment.name
     AND l.consumer_unit=i.unit AND l.consumer_alias=i.secret_id
     AND ((COALESCE(producer.rotation_interval,d.rotation_interval) != '' AND l.service='')
       OR (COALESCE(producer.rotation_interval,d.rotation_interval) = '' AND l.service!=''))
   WHERE i.deployment_id=?
   ORDER BY 1,2,3`, deploymentID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string][]map[string]any{}
	type leaseKey struct{ unit, alias, service string }
	leases := map[leaseKey]map[string]any{}
	databaseAliases := map[leaseKey]bool{}
	issuedAliases := map[leaseKey]bool{}
	scopedAliases := map[string][]string{}
	for _, binding := range desired.Bindings {
		if _, seen := scopedAliases[binding.Alias]; !seen {
			scopedAliases[binding.Alias] = importConsumerUnits(desired.Bindings, binding.Alias)
		}
	}
	for rows.Next() {
		var unit, secret, service, kind string
		var issued bool
		var expected, delivered sql.NullInt64
		if err := rows.Scan(&unit, &secret, &service, &kind, &issued, &expected, &delivered); err != nil {
			return nil, err
		}
		fact := map[string]any{"unit": unit, "identity": "secret/" + secret}
		if service != "" {
			fact["service"] = service
		}
		if expected.Valid {
			fact["expected_generation"] = int(expected.Int64)
		}
		if delivered.Valid {
			fact["delivered_generation"] = int(delivered.Int64)
		}
		if kind == SecretTypeDatabaseCredentials {
			databaseAliases[leaseKey{unit: unit, alias: secret}] = true
			issuedAliases[leaseKey{unit: unit, alias: secret}] = issued
			// An absent lease has no expected generation; do not mistake the
			// LEFT JOIN's empty service for a shared issued credential.
			if expected.Valid {
				leases[leaseKey{unit, secret, service}] = fact
			}
		} else {
			units := scopedAliases[secret]
			if len(units) != 0 && !delivered.Valid && !slices.Contains(units, unit) {
				continue
			}
			out[unit] = append(out[unit], fact)
		}
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	// The accepted service bindings and per-unit images identify the current
	// consumers. Lease history alone cannot prove a binding is still required.
	seen := map[leaseKey]bool{}
	for _, image := range desired.Images {
		for _, binding := range desired.Bindings {
			if binding.Service != image.Service || !binding.AppliesTo(image.Unit) ||
				!databaseAliases[leaseKey{unit: image.Unit, alias: binding.Alias}] {
				continue
			}
			key := leaseKey{image.Unit, binding.Alias, binding.Service}
			shared := leaseKey{unit: image.Unit, alias: binding.Alias}
			if issuedAliases[shared] {
				key = shared
			}
			if seen[key] {
				continue
			}
			seen[key] = true
			fact, exists := leases[key]
			if !exists {
				fact = map[string]any{"unit": key.unit, "identity": "secret/" + key.alias, "service": key.service}
			}
			out[key.unit] = append(out[key.unit], fact)
		}
	}
	return out, nil
}

func secretDeliveryProblems(deliveries []map[string]any) []Diagnostic {
	var out []Diagnostic
	for _, delivery := range deliveries {
		expected, exists := delivery["expected_generation"]
		if exists && delivery["delivered_generation"] == expected {
			continue
		}
		facts := map[string]any{"unit": delivery["unit"], "expected_generation": expected, "delivered_generation": delivery["delivered_generation"]}
		if service, ok := delivery["service"]; ok {
			facts["service"] = service
		}
		out = append(out, Diagnostic{Code: "secret_generation_drift", Resource: delivery["identity"].(string), Facts: facts})
	}
	return out
}
