package store

import (
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/nostreka/wepwawet/internal/contract"
)

type ServiceBinding = contract.ServiceBinding

// importConsumerUnits returns nil for a deployment-wide alias. Older
// summaries may omit bindings, which also leaves the alias deployment-wide.
func importConsumerUnits(bindings []ServiceBinding, alias string) []string {
	var units []string
	for _, binding := range bindings {
		if binding.Alias != alias {
			continue
		}
		if len(binding.Units) == 0 {
			return nil
		}
		units = append(units, binding.Units...)
	}
	return units
}

// WorkloadGrant is one durable target-local service caller identity.
type WorkloadGrant struct {
	ID                 string
	ProducerDeployment string
	ProducerSecret     string
	ConsumerDeployment string
	ConsumerUnit       string
	ConsumerService    string
	ConsumerAlias      string
	Protocol           string
	Locality           string
	Capabilities       []string
	ProviderUnit       string
	ProviderTarget     string
	ConsumerTarget     string
	ListenerTarget     string
	ListenerPort       int
	DesiredPresent     bool
	IngressGeneration  int
	EgressGeneration   int
	IngressApplied     int
	EgressApplied      int
	IngressHealth      string
	EgressHealth       string
	IngressObservedAt  sql.NullString
	EgressObservedAt   sql.NullString
	ClientSerial       string
	ClientExpiresAt    string
	ServerSerial       string
	ServerExpiresAt    string
}

func canonicalCapabilities(values []string) []string {
	out := append([]string(nil), values...)
	sort.Strings(out)
	return slices.Compact(out)
}

func newGrantID() (string, error) {
	var raw [16]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", err
	}
	return "sg-" + hex.EncodeToString(raw[:]), nil
}

// ReconcileDeploymentWorkloadGrants resolves the accepted consumer bindings
// against current provider placement before activation compiles their wiring.
// A provider retirement may have revoked those grants since acceptance.
func (s *Store) ReconcileDeploymentWorkloadGrants(deployment string) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var deploymentID int64
	var sha string
	if err := tx.QueryRow(`SELECT d.id, r.commit_sha FROM deployments d
		JOIN deployment_revisions r ON r.id = d.desired_revision_id
		WHERE d.name = ?`, deployment).Scan(&deploymentID, &sha); err != nil {
		return err
	}
	if err := refuseUnsettledWorkloadGrantOperation(tx, deploymentID); err != nil {
		return err
	}
	accepted, err := revisionResultTx(tx, deploymentID, sha)
	if err != nil {
		return err
	}
	declarations, err := secretDeclarations(tx, deploymentID)
	if err != nil {
		return err
	}
	if err := reconcileWorkloadGrants(tx, deploymentID, declarations, accepted.Bindings); err != nil {
		return err
	}
	return tx.Commit()
}

func reconcileWorkloadGrants(tx *sql.Tx, consumerDeploymentID int64, declarations []SecretDeclaration, bindings []ServiceBinding) error {
	resolved, err := resolveDeclarations(tx, consumerDeploymentID, declarations, bindings)
	if err != nil {
		return err
	}
	aliases := map[string]SecretDeclaration{}
	for _, declaration := range resolved {
		if declaration.Source == SecretSourceImport {
			aliases[declaration.SecretID] = declaration
		}
	}
	type desiredGrant struct {
		producerID, consumerID int64
		producerSecret         string
		consumerUnit           string
		consumerService        string
		consumerAlias          string
		protocol               string
		locality               string
		capabilities           []string
		providerUnit           string
		providerTarget         string
		consumerTarget         string
	}
	var desired []desiredGrant
	rows, err := tx.Query(`SELECT name, target, freeze_revision FROM units
		WHERE deployment_id = ? AND state = ? ORDER BY name`, consumerDeploymentID, UnitActive)
	if err != nil {
		return err
	}
	type consumerUnit struct {
		name, target string
		freeze       sql.NullString
	}
	var units []consumerUnit
	for rows.Next() {
		var unit consumerUnit
		if err := rows.Scan(&unit.name, &unit.target, &unit.freeze); err != nil {
			rows.Close()
			return err
		}
		units = append(units, unit)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return err
	}
	if err := rows.Close(); err != nil {
		return err
	}
	for _, unit := range units {
		effectiveBindings := bindings
		if unit.freeze.Valid {
			pinned, err := revisionResultTx(tx, consumerDeploymentID, unit.freeze.String)
			if err != nil {
				return err
			}
			effectiveBindings = pinned.Bindings
		}
		for _, binding := range effectiveBindings {
			imported, ok := aliases[binding.Alias]
			if !ok || !binding.AppliesTo(unit.name) || imported.State != SecretActive || imported.Type != SecretTypeServiceEndpoint {
				continue
			}
			if imported.Protocol != "http" && imported.Protocol != "h2c" && imported.Protocol != "tcp" {
				if len(binding.Capabilities) > 0 {
					return fmt.Errorf("service %q import %q requests capabilities from %s: %w",
						binding.Service, binding.Alias, imported.Protocol, ErrImportRejected)
				}
				continue
			}
			if imported.Protocol == "tcp" && len(binding.Capabilities) > 0 {
				return fmt.Errorf("service %q import %q requests capabilities from tcp: %w",
					binding.Service, binding.Alias, ErrImportRejected)
			}
			if binding.SharedNamespace {
				return fmt.Errorf("service %q import %q uses a shared Compose network namespace: %w",
					binding.Service, binding.Alias, ErrImportRejected)
			}
			requested := canonicalCapabilities(binding.Capabilities)
			for _, capability := range requested {
				if !slices.Contains(imported.ExportCapabilities, capability) {
					return fmt.Errorf("service %q import %q requests undeclared capability %q: %w",
						binding.Service, binding.Alias, capability, ErrImportRejected)
				}
			}
			producerName, producerSecret, err := parseImportID(imported.ImportID)
			if err != nil {
				return err
			}
			var producerID int64
			if err := tx.QueryRow(`SELECT id FROM deployments WHERE name = ?`, producerName).Scan(&producerID); err != nil {
				return err
			}
			providerUnit, providerTarget, err := resolveWorkloadGrantProvider(tx, producerID,
				imported.ExportLocality, unit.target, unit.name)
			if err != nil {
				return fmt.Errorf("service import of deployment/%s/%s: %w",
					producerName, producerSecret, err)
			}
			desired = append(desired, desiredGrant{
				producerID: producerID, consumerID: consumerDeploymentID,
				producerSecret: producerSecret, consumerUnit: unit.name,
				consumerService: binding.Service, consumerAlias: binding.Alias,
				protocol: imported.Protocol, locality: imported.ExportLocality,
				capabilities: requested, providerUnit: providerUnit,
				providerTarget: providerTarget, consumerTarget: unit.target,
			})
		}
	}

	keep := map[string]bool{}
	for _, grant := range desired {
		key := strings.Join([]string{fmt.Sprint(grant.producerID), grant.producerSecret,
			grant.consumerUnit, grant.consumerService, grant.consumerAlias}, "\x1f")
		keep[key] = true
		var id, currentCapabilities string
		err := tx.QueryRow(`SELECT grant_id, capabilities FROM service_workload_grants
			WHERE producer_deployment_id = ? AND producer_secret_id = ?
			AND consumer_deployment_id = ? AND consumer_unit = ?
			AND consumer_service = ? AND consumer_alias = ? AND desired_present = 1`,
			grant.producerID, grant.producerSecret, grant.consumerID, grant.consumerUnit,
			grant.consumerService, grant.consumerAlias).Scan(&id, &currentCapabilities)
		if errors.Is(err, sql.ErrNoRows) {
			id, err = newGrantID()
			if err != nil {
				return err
			}
			_, err = tx.Exec(`INSERT INTO service_workload_grants
				(grant_id, producer_deployment_id, producer_secret_id,
				 consumer_deployment_id, consumer_unit, consumer_service, consumer_alias,
				 protocol, locality, capabilities, provider_unit, provider_target,
				 consumer_target, desired_present, ingress_generation, egress_generation,
				 created_at, updated_at)
				VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, 1, 1, ?, ?)`,
				id, grant.producerID, grant.producerSecret, grant.consumerID,
				grant.consumerUnit, grant.consumerService, grant.consumerAlias,
				grant.protocol, grant.locality, joinExtensions(grant.capabilities),
				grant.providerUnit, grant.providerTarget, grant.consumerTarget, now(), now())
		} else if err == nil {
			ingressBump := 0
			if currentCapabilities != joinExtensions(grant.capabilities) {
				ingressBump = 1
			}
			_, err = tx.Exec(`UPDATE service_workload_grants SET
				protocol = ?, locality = ?, capabilities = ?, provider_unit = ?,
				provider_target = ?, consumer_target = ?,
				ingress_generation = ingress_generation + ?, updated_at = ?
				WHERE grant_id = ?`, grant.protocol, grant.locality,
				joinExtensions(grant.capabilities), grant.providerUnit,
				grant.providerTarget, grant.consumerTarget, ingressBump, now(), id)
		}
		if err != nil {
			return err
		}
	}

	rows, err = tx.Query(`SELECT grant_id, producer_deployment_id, producer_secret_id,
		consumer_unit, consumer_service, consumer_alias FROM service_workload_grants
		WHERE consumer_deployment_id = ? AND desired_present = 1`, consumerDeploymentID)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var id, producerSecret, unit, service, alias string
		var producerID int64
		if err := rows.Scan(&id, &producerID, &producerSecret, &unit, &service, &alias); err != nil {
			return err
		}
		key := strings.Join([]string{fmt.Sprint(producerID), producerSecret, unit, service, alias}, "\x1f")
		if keep[key] {
			continue
		}
		if _, err := tx.Exec(`UPDATE service_workload_grants SET desired_present = 0,
			retired_at = ?, updated_at = ? WHERE grant_id = ?`, now(), now(), id); err != nil {
			return err
		}
	}
	if err := rows.Err(); err != nil {
		return err
	}
	// A provider unit retirement revokes its grants in the same revision that
	// changes placement state. Historical rows remain, but can never mint a leaf.
	if _, err = tx.Exec(`UPDATE service_workload_grants SET desired_present = 0,
		retired_at = ?, updated_at = ?
		WHERE producer_deployment_id = ? AND desired_present = 1
		AND NOT EXISTS (
			SELECT 1 FROM units u
			WHERE u.deployment_id = producer_deployment_id
			AND u.name = provider_unit AND u.target = provider_target AND u.state = ?
		)`, now(), now(), consumerDeploymentID, UnitActive); err != nil {
		return err
	}
	return releaseRemovedProviderListeners(tx, consumerDeploymentID)
}

// A provider unit can disappear only after its retirement and purge completed.
// At that point no proxy can still own its fleet listener, including when the
// consumer retired in the same revision and therefore needed no revocation run.
func releaseRemovedProviderListeners(tx *sql.Tx, producerDeploymentID int64) error {
	if _, err := tx.Exec(`DELETE FROM target_listeners
		WHERE deployment = ? AND unit IN (
			SELECT grant_id FROM service_workload_grants g
			WHERE g.producer_deployment_id = ? AND g.desired_present = 0
			AND NOT EXISTS (
				SELECT 1 FROM units u
				WHERE u.deployment_id = g.producer_deployment_id
				AND u.name = g.provider_unit
			)
		)`, serviceGrantListenerOwner, producerDeploymentID); err != nil {
		return err
	}
	_, err := tx.Exec(`UPDATE service_workload_grants SET
		listener_target = '', listener_port = 0, updated_at = ?
		WHERE producer_deployment_id = ? AND desired_present = 0
		AND NOT EXISTS (
			SELECT 1 FROM units u
			WHERE u.deployment_id = producer_deployment_id
			AND u.name = provider_unit
		)`, now(), producerDeploymentID)
	return err
}

func resolveWorkloadGrantProvider(tx *sql.Tx, producerID int64, locality, consumerTarget,
	consumerUnit string) (string, string, error) {
	query := `SELECT name, target FROM units WHERE deployment_id = ? AND state = ?`
	args := []any{producerID, UnitActive}
	if locality == "target" {
		query += ` AND target = ?`
		args = append(args, consumerTarget)
	} else if locality != "fleet" {
		return "", "", fmt.Errorf("locality %q is unsupported: %w", locality, ErrImportRejected)
	}
	query += ` ORDER BY name`
	rows, err := tx.Query(query, args...)
	if err != nil {
		return "", "", err
	}
	defer rows.Close()
	var names, targets []string
	for rows.Next() {
		var unit, target string
		if err := rows.Scan(&unit, &target); err != nil {
			return "", "", err
		}
		names = append(names, unit)
		targets = append(targets, target)
	}
	if err := rows.Err(); err != nil {
		return "", "", err
	}
	if locality == "fleet" {
		if len(names) != 1 {
			return "", "", fmt.Errorf("needs exactly one active provider unit in the fleet: %w", ErrImportRejected)
		}
		return names[0], targets[0], nil
	}
	if unit, ok := ProducerUnit(names, consumerUnit); ok {
		return unit, consumerTarget, nil
	}
	if len(names) == 0 {
		return "", "", fmt.Errorf("no provider unit on target %s: %w", consumerTarget, ErrImportRejected)
	}
	return "", "", fmt.Errorf("%d provider units on target %s and none named %q: %s: %w",
		len(names), consumerTarget, consumerUnit, strings.Join(names, ", "), ErrImportRejected)
}

const serviceGrantListenerOwner = "wepwawet-service-grant"

// ClaimWorkloadGrantListener gives a fleet grant one stable Tailnet listener
// from its provider target's configured M2M range.
func (s *Store) ClaimWorkloadGrantListener(grantID string) (WorkloadGrant, string, error) {
	tx, err := s.db.Begin()
	if err != nil {
		return WorkloadGrant{}, "", err
	}
	defer tx.Rollback()
	var locality, providerTarget, listenerTarget, address string
	var listenerPort, desired, minPort, maxPort int
	if err := tx.QueryRow(`SELECT g.locality, g.provider_target, g.listener_target,
		g.listener_port, g.desired_present, t.address, t.m2m_port_min, t.m2m_port_max
		FROM service_workload_grants g JOIN targets t ON t.id = g.provider_target
		WHERE g.grant_id = ?`, grantID).Scan(&locality, &providerTarget, &listenerTarget,
		&listenerPort, &desired, &address, &minPort, &maxPort); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return WorkloadGrant{}, "", ErrNotFound
		}
		return WorkloadGrant{}, "", err
	}
	if locality != "fleet" || desired == 0 || address == "" {
		return WorkloadGrant{}, "", ErrConflict
	}
	if minPort < 1024 || maxPort < minPort || maxPort > 65535 {
		return WorkloadGrant{}, "", fmt.Errorf("target %s has no configured M2M listener range", providerTarget)
	}
	if listenerPort > 0 {
		if listenerTarget != providerTarget {
			return WorkloadGrant{}, "", fmt.Errorf("grant %s still holds its listener on %s: %w",
				grantID, listenerTarget, ErrConflict)
		}
		if err := claimUnitListeners(tx, serviceGrantListenerOwner, grantID, providerTarget,
			[]contract.Listener{{Protocol: contract.ProtocolTCP, Port: listenerPort}}); err != nil {
			return WorkloadGrant{}, "", err
		}
	} else {
		for port := minPort; port <= maxPort; port++ {
			if _, reserved := contract.ReservedListener(contract.ProtocolTCP, port); reserved {
				continue
			}
			var held int
			if err := tx.QueryRow(`SELECT COUNT(*) FROM target_listeners
				WHERE target_id = ? AND protocol = ? AND port = ?`,
				providerTarget, contract.ProtocolTCP, port).Scan(&held); err != nil {
				return WorkloadGrant{}, "", err
			}
			if held != 0 {
				continue
			}
			listenerPort, listenerTarget = port, providerTarget
			if err := claimUnitListeners(tx, serviceGrantListenerOwner, grantID, providerTarget,
				[]contract.Listener{{Protocol: contract.ProtocolTCP, Port: port}}); err != nil {
				return WorkloadGrant{}, "", err
			}
			if _, err := tx.Exec(`UPDATE service_workload_grants SET listener_target = ?,
				listener_port = ?, updated_at = ? WHERE grant_id = ?`,
				providerTarget, port, now(), grantID); err != nil {
				return WorkloadGrant{}, "", err
			}
			break
		}
		if listenerPort == 0 {
			return WorkloadGrant{}, "", fmt.Errorf("target %s M2M listener range %d-%d is exhausted",
				providerTarget, minPort, maxPort)
		}
	}
	if err := tx.Commit(); err != nil {
		return WorkloadGrant{}, "", err
	}
	grant, err := s.workloadGrant(grantID)
	return grant, address, err
}

// ReleaseWorkloadGrantListener releases a retired fleet grant only after its
// provider-side operation has stopped accepting the identity.
func (s *Store) ReleaseWorkloadGrantListener(grantID string) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var target string
	var port, desired int
	if err := tx.QueryRow(`SELECT listener_target, listener_port, desired_present
		FROM service_workload_grants WHERE grant_id = ?`, grantID).Scan(&target, &port, &desired); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return ErrNotFound
		}
		return err
	}
	if desired != 0 {
		return ErrConflict
	}
	if port > 0 {
		if _, err := tx.Exec(`DELETE FROM target_listeners WHERE target_id = ? AND protocol = ?
			AND port = ? AND deployment = ? AND unit = ?`, target, contract.ProtocolTCP,
			port, serviceGrantListenerOwner, grantID); err != nil {
			return err
		}
	}
	if _, err := tx.Exec(`UPDATE service_workload_grants SET listener_target = '', listener_port = 0,
		updated_at = ? WHERE grant_id = ?`, now(), grantID); err != nil {
		return err
	}
	return tx.Commit()
}

// RecordWorkloadGrantStatus records both target-local sides from an exact
// successful activation receipt, including its sanitized leaf metadata.
func (s *Store) RecordWorkloadGrantStatus(targetID, grantID string, ingressGeneration, egressGeneration int,
	clientSerial, clientExpiry, serverSerial, serverExpiry, health string) error {
	if ingressGeneration <= 0 || egressGeneration <= 0 || clientSerial == "" || serverSerial == "" || health == "" {
		return ErrConflict
	}
	observed := now()
	result, err := s.db.Exec(`UPDATE service_workload_grants SET client_serial = ?,
		client_expires_at = ?, server_serial = ?, server_expires_at = ?,
		ingress_applied_generation = ?, egress_applied_generation = ?,
		ingress_health = ?, egress_health = ?, ingress_health_at = ?, egress_health_at = ?, updated_at = ?
		WHERE grant_id = ? AND desired_present = 1 AND locality = 'target'
		AND provider_target = ? AND consumer_target = ?
		AND ingress_generation = ? AND egress_generation = ?`,
		clientSerial, clientExpiry, serverSerial, serverExpiry, ingressGeneration, egressGeneration,
		health, health, observed, observed, observed, grantID, targetID, targetID, ingressGeneration, egressGeneration)
	if err != nil {
		return err
	}
	if n, err := result.RowsAffected(); err != nil {
		return err
	} else if n != 1 {
		return ErrConflict
	}
	return nil
}

// RecordWorkloadGrantSideStatus records one fleet participant without letting
// either target speak for the other side.
func (s *Store) RecordWorkloadGrantSideStatus(targetID, grantID, side string, generation int,
	serial, expiry, health string) error {
	grant, err := s.workloadGrant(grantID)
	if err != nil {
		return err
	}
	if !grant.DesiredPresent || generation <= 0 || serial == "" {
		return ErrConflict
	}
	observed := now()
	switch side {
	case "provider":
		if grant.ProviderTarget != targetID || generation != grant.IngressGeneration {
			return ErrConflict
		}
		_, err = s.db.Exec(`UPDATE service_workload_grants SET server_serial = ?, server_expires_at = ?,
			ingress_applied_generation = ?, ingress_health = ?, ingress_health_at = ?, updated_at = ?
			WHERE grant_id = ?`, serial, expiry, generation, health, observed, observed, grantID)
	case "consumer":
		if grant.ConsumerTarget != targetID || generation != grant.EgressGeneration {
			return ErrConflict
		}
		_, err = s.db.Exec(`UPDATE service_workload_grants SET client_serial = ?, client_expires_at = ?,
			egress_applied_generation = ?, egress_health = ?, egress_health_at = ?, updated_at = ?
			WHERE grant_id = ?`, serial, expiry, generation, health, observed, observed, grantID)
	default:
		return ErrConflict
	}
	return err
}

// RecordWorkloadGrantHealth accepts only the reporting participant's exact
// current generations. Conditional writes also fence a concurrent withdrawal.
func (s *Store) RecordWorkloadGrantHealth(targetID, grantID, side string, ingressGeneration, egressGeneration int,
	health string) error {
	parts := strings.Split(health, ",")
	if len(parts) != 2 || !strings.HasPrefix(parts[0], "egress=") || !strings.HasPrefix(parts[1], "ingress=") {
		return ErrConflict
	}
	egress, ingress := strings.TrimPrefix(parts[0], "egress="), strings.TrimPrefix(parts[1], "ingress=")
	validState := func(state string) bool {
		switch state {
		case "running", "created", "paused", "restarting", "removing", "exited", "dead", "absent", "unknown", "unhealthy":
			return true
		default:
			return false
		}
	}
	var result sql.Result
	var err error
	observed := now()
	switch side {
	case "both":
		if ingressGeneration <= 0 || egressGeneration <= 0 || !validState(egress) || !validState(ingress) {
			return ErrConflict
		}
		result, err = s.db.Exec(`UPDATE service_workload_grants SET ingress_applied_generation = ?,
			egress_applied_generation = ?, ingress_health = ?, egress_health = ?,
			ingress_health_at = ?, egress_health_at = ?, updated_at = ?
			WHERE grant_id = ? AND desired_present = 1 AND locality = 'target'
			AND provider_target = ? AND consumer_target = ?
			AND ingress_generation = ? AND egress_generation = ?`,
			ingressGeneration, egressGeneration, health, health, observed, observed, observed,
			grantID, targetID, targetID, ingressGeneration, egressGeneration)
	case "provider":
		if ingressGeneration <= 0 || egress != "" || !validState(ingress) {
			return ErrConflict
		}
		result, err = s.db.Exec(`UPDATE service_workload_grants SET ingress_applied_generation = ?,
			ingress_health = ?, ingress_health_at = ?, updated_at = ? WHERE grant_id = ? AND desired_present = 1
			AND locality = 'fleet' AND provider_target = ? AND ingress_generation = ?`,
			ingressGeneration, health, observed, observed, grantID, targetID, ingressGeneration)
	case "consumer":
		if egressGeneration <= 0 || ingress != "" || !validState(egress) {
			return ErrConflict
		}
		result, err = s.db.Exec(`UPDATE service_workload_grants SET egress_applied_generation = ?,
			egress_health = ?, egress_health_at = ?, updated_at = ? WHERE grant_id = ? AND desired_present = 1
			AND locality = 'fleet' AND consumer_target = ? AND egress_generation = ?`,
			egressGeneration, health, observed, observed, grantID, targetID, egressGeneration)
	default:
		return ErrConflict
	}
	if err != nil {
		return err
	}
	if n, err := result.RowsAffected(); err != nil {
		return err
	} else if n != 1 {
		return ErrConflict
	}
	return nil
}

// Effective states of one grant proxy side that are not a container state the
// target observed. Every other value is that observed state, such as "running"
// or "exited".
const (
	GrantProxyWithdrawn = "withdrawn"
	GrantProxyPending   = "pending"
	GrantProxyStale     = "stale"
	GrantProxyRunning   = "running"
)

// IngressStatus and EgressStatus say what central can currently prove about
// one proxy side. Both sides are pending until the grant's desired generations
// are applied, because a target reports nothing for a grant it has not applied.
// A side is stale once its own target has not observed it within the health
// window: the last recorded state then proves nothing about the data path.
func (g WorkloadGrant) IngressStatus(now time.Time) string {
	return g.proxyStatus("ingress", g.IngressHealth, g.IngressObservedAt, now)
}

func (g WorkloadGrant) EgressStatus(now time.Time) string {
	return g.proxyStatus("egress", g.EgressHealth, g.EgressObservedAt, now)
}

func (g WorkloadGrant) proxyStatus(side, health string, observedAt sql.NullString, now time.Time) string {
	if !g.DesiredPresent {
		return GrantProxyWithdrawn
	}
	if health == "" || g.IngressApplied <= 0 || g.IngressApplied != g.IngressGeneration ||
		g.EgressApplied <= 0 || g.EgressApplied != g.EgressGeneration {
		return GrantProxyPending
	}
	if observed, ok := freshHealthTime(observedAt, now); !ok || now.Sub(observed) > currentHealthWindow {
		return GrantProxyStale
	}
	for _, part := range strings.Split(health, ",") {
		if state, found := strings.CutPrefix(part, side+"="); found && state != "" {
			return state
		}
	}
	return "unknown"
}

// WorkloadGrants returns active and retiring grant state involving a deployment.
func (s *Store) WorkloadGrants(deployment string) ([]WorkloadGrant, error) {
	rows, err := s.db.Query(`SELECT g.grant_id, pd.name, g.producer_secret_id,
		cd.name, g.consumer_unit, g.consumer_service, g.consumer_alias,
		g.protocol, g.locality, g.capabilities, g.provider_unit,
		g.provider_target, g.consumer_target, g.listener_target, g.listener_port, g.desired_present,
		g.ingress_generation, g.egress_generation, g.client_serial,
		g.client_expires_at, g.server_serial, g.server_expires_at,
		g.ingress_applied_generation, g.egress_applied_generation, g.ingress_health, g.egress_health,
		g.ingress_health_at, g.egress_health_at
		FROM service_workload_grants g
		JOIN deployments pd ON pd.id = g.producer_deployment_id
		JOIN deployments cd ON cd.id = g.consumer_deployment_id
		WHERE pd.name = ? OR cd.name = ? ORDER BY g.grant_id`, deployment, deployment)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []WorkloadGrant
	for rows.Next() {
		var grant WorkloadGrant
		var capabilities string
		if err := rows.Scan(&grant.ID, &grant.ProducerDeployment, &grant.ProducerSecret,
			&grant.ConsumerDeployment, &grant.ConsumerUnit, &grant.ConsumerService,
			&grant.ConsumerAlias, &grant.Protocol, &grant.Locality, &capabilities,
			&grant.ProviderUnit, &grant.ProviderTarget, &grant.ConsumerTarget,
			&grant.ListenerTarget, &grant.ListenerPort, &grant.DesiredPresent,
			&grant.IngressGeneration, &grant.EgressGeneration,
			&grant.ClientSerial, &grant.ClientExpiresAt, &grant.ServerSerial,
			&grant.ServerExpiresAt, &grant.IngressApplied, &grant.EgressApplied,
			&grant.IngressHealth, &grant.EgressHealth,
			&grant.IngressObservedAt, &grant.EgressObservedAt); err != nil {
			return nil, err
		}
		grant.Capabilities = splitExtensions(capabilities)
		out = append(out, grant)
	}
	return out, rows.Err()
}

// AuthorizeWorkloadGrant proves that a target may request one exact side's leaf.
func (s *Store) AuthorizeWorkloadGrant(grantID, targetID, side string) (WorkloadGrant, error) {
	grants, err := s.workloadGrant(grantID)
	if err != nil {
		return WorkloadGrant{}, err
	}
	if !grants.DesiredPresent {
		return WorkloadGrant{}, ErrConflict
	}
	if side != "client" && side != "server" {
		return WorkloadGrant{}, ErrConflict
	}
	want := grants.ConsumerTarget
	if side == "server" {
		want = grants.ProviderTarget
	}
	if want != targetID {
		return WorkloadGrant{}, ErrConflict
	}
	return grants, nil
}

func (s *Store) workloadGrant(id string) (WorkloadGrant, error) {
	var grant WorkloadGrant
	var capabilities string
	err := s.db.QueryRow(`SELECT g.grant_id, pd.name, g.producer_secret_id,
		cd.name, g.consumer_unit, g.consumer_service, g.consumer_alias,
		g.protocol, g.locality, g.capabilities, g.provider_unit,
		g.provider_target, g.consumer_target, g.listener_target, g.listener_port, g.desired_present,
		g.ingress_generation, g.egress_generation, g.client_serial,
		g.client_expires_at, g.server_serial, g.server_expires_at,
		g.ingress_applied_generation, g.egress_applied_generation, g.ingress_health, g.egress_health,
		g.ingress_health_at, g.egress_health_at
		FROM service_workload_grants g
		JOIN deployments pd ON pd.id = g.producer_deployment_id
		JOIN deployments cd ON cd.id = g.consumer_deployment_id
		WHERE g.grant_id = ?`, id).Scan(&grant.ID, &grant.ProducerDeployment,
		&grant.ProducerSecret, &grant.ConsumerDeployment, &grant.ConsumerUnit,
		&grant.ConsumerService, &grant.ConsumerAlias, &grant.Protocol,
		&grant.Locality, &capabilities, &grant.ProviderUnit,
		&grant.ProviderTarget, &grant.ConsumerTarget, &grant.ListenerTarget,
		&grant.ListenerPort, &grant.DesiredPresent,
		&grant.IngressGeneration, &grant.EgressGeneration, &grant.ClientSerial,
		&grant.ClientExpiresAt, &grant.ServerSerial, &grant.ServerExpiresAt,
		&grant.IngressApplied, &grant.EgressApplied, &grant.IngressHealth, &grant.EgressHealth,
		&grant.IngressObservedAt, &grant.EgressObservedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return WorkloadGrant{}, ErrNotFound
	}
	grant.Capabilities = splitExtensions(capabilities)
	return grant, err
}
