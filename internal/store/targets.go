package store

import (
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"sort"
	"strings"
	"time"

	"github.com/nostreka/wepwawet/internal/identity"
	"github.com/nostreka/wepwawet/internal/providerfacts"
)

const (
	StatusQueued    = "queued"
	StatusRunning   = "running"
	StatusSucceeded = "succeeded"
	StatusFailed    = "failed"
)

var (
	ErrAlreadyExists = errors.New("already exists")
	ErrConflict      = errors.New("conflict")
	ErrConsumed      = errors.New("consumed")
	ErrExpired       = errors.New("expired")
	ErrBusy          = errors.New("target is already executing")
	ErrInvalidResult = errors.New("result is not acceptable")
)

// Target is a registered machine identity and its approved capabilities.
type Target struct {
	ID           string
	Capabilities []string
	Address      string
	PublicIPv4   string
	PublicIPv6   string
	CreatedAt    string
	EnrolledAt   sql.NullString
	CertSerial   sql.NullString
	CertNotAfter sql.NullString
	RevokedAt    sql.NullString
	LastSeenAt   sql.NullString
	OS           string
	OSVersion    string
	Architecture string
	M2MPortMin   int
	M2MPortMax   int
	// BackupPrimary and BackupMirror are the value-free destination identities
	// the target's root broker reports over authenticated heartbeat. Empty
	// means the target runs no broker.
	BackupPrimary string
	BackupMirror  string
	ProviderFacts providerfacts.Facts
}

// TargetPortAllocation is one target-reported loopback reservation joined to
// the central unit lifecycle. Ownership is live, retired, purged or unknown.
type TargetPortAllocation struct {
	Port       int
	Deployment string
	Unit       string
	Service    string
	Endpoint   string
	Ownership  string
}

// TargetPortPool is the latest complete allocation inventory from a target.
type TargetPortPool struct {
	Observed    bool
	Min         int
	Max         int
	Allocations []TargetPortAllocation
}

// Step is one durable unit of work for a target.
type Step struct {
	OperationID string
	StepKey     string
	Type        string
	Status      string
	Result      string
	Payload     string
}

// Operation is the operator-visible progress of one queued command.
type Operation struct {
	ID string
	// TargetID is the machine; ExecutorID names the separately enrolled
	// execution boundary beneath it, empty for the system executor.
	TargetID   string
	ExecutorID string
	Type       string
	Status     string
	CreatedAt  string
	UpdatedAt  string
	Step       Step
}

// CreateTarget inserts a target with a stable ID and approved capabilities.
// A target may approve no system capability at all: a machine that hosts only
// separately enrolled executors — a developer workstation — runs no system
// executor, and an empty approval set is the honest record of that.
func (s *Store) CreateTarget(id string, capabilities []string) error {
	if id == identity.RegistryClientID {
		return fmt.Errorf("target id %q is reserved for the control plane's registry client", id)
	}
	encoded, err := json.Marshal(capabilities)
	if err != nil {
		return err
	}
	_, err = s.db.Exec(`INSERT INTO targets (id, capabilities, created_at) VALUES (?, ?, ?)`,
		id, string(encoded), now())
	if err != nil && isUnique(err) {
		return ErrAlreadyExists
	}
	return err
}

// TargetByID returns one target.
func (s *Store) TargetByID(id string) (Target, error) {
	var target Target
	var raw, rawProviderFacts string
	err := s.db.QueryRow(`SELECT id, capabilities, address, public_ipv4, public_ipv6, created_at, enrolled_at, cert_serial,
		cert_not_after, revoked_at, last_seen_at, os, os_version, architecture, backup_primary, backup_mirror, provider_facts,
		m2m_port_min, m2m_port_max FROM targets WHERE id = ?`, id).Scan(
		&target.ID, &raw, &target.Address, &target.PublicIPv4, &target.PublicIPv6, &target.CreatedAt, &target.EnrolledAt, &target.CertSerial,
		&target.CertNotAfter, &target.RevokedAt, &target.LastSeenAt, &target.OS, &target.OSVersion, &target.Architecture,
		&target.BackupPrimary, &target.BackupMirror, &rawProviderFacts, &target.M2MPortMin, &target.M2MPortMax)
	if errors.Is(err, sql.ErrNoRows) {
		return Target{}, ErrNotFound
	}
	if err != nil {
		return Target{}, err
	}
	if err := json.Unmarshal([]byte(raw), &target.Capabilities); err != nil {
		return Target{}, err
	}
	if err := json.Unmarshal([]byte(rawProviderFacts), &target.ProviderFacts); err != nil {
		return Target{}, err
	}
	return target, nil
}

// SetCapabilities replaces the concrete approved capability set of one target.
func (s *Store) SetCapabilities(id string, capabilities []string) error {
	sorted := append([]string(nil), capabilities...)
	sort.Strings(sorted)
	encoded, err := json.Marshal(sorted)
	if err != nil {
		return err
	}
	result, err := s.db.Exec(`UPDATE targets SET capabilities = ? WHERE id = ?`, string(encoded), id)
	if err != nil {
		return err
	}
	changed, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if changed == 0 {
		return ErrNotFound
	}
	return nil
}

// ListTargets returns every registered target.
func (s *Store) ListTargets() ([]Target, error) {
	rows, err := s.db.Query(`SELECT id, capabilities, address, public_ipv4, public_ipv6, created_at, enrolled_at, cert_serial,
		cert_not_after, revoked_at, last_seen_at, os, os_version, architecture, backup_primary, backup_mirror, provider_facts,
		m2m_port_min, m2m_port_max FROM targets ORDER BY id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Target
	for rows.Next() {
		var target Target
		var raw, rawProviderFacts string
		if err := rows.Scan(&target.ID, &raw, &target.Address, &target.PublicIPv4, &target.PublicIPv6, &target.CreatedAt, &target.EnrolledAt, &target.CertSerial,
			&target.CertNotAfter, &target.RevokedAt, &target.LastSeenAt, &target.OS, &target.OSVersion, &target.Architecture,
			&target.BackupPrimary, &target.BackupMirror, &rawProviderFacts, &target.M2MPortMin, &target.M2MPortMax); err != nil {
			return nil, err
		}
		if err := json.Unmarshal([]byte(raw), &target.Capabilities); err != nil {
			return nil, err
		}
		if err := json.Unmarshal([]byte(rawProviderFacts), &target.ProviderFacts); err != nil {
			return nil, err
		}
		out = append(out, target)
	}
	return out, rows.Err()
}

// SetAddress records the target's private Tailnet address used for DNS.
func (s *Store) SetAddress(id, address string) error {
	address = strings.TrimSpace(address)
	if address == "" {
		return errors.New("target address must not be empty")
	}
	if _, err := s.TargetByID(id); err != nil {
		return err
	}
	_, err := s.db.Exec(`UPDATE targets SET address = ? WHERE id = ?`, address, id)
	return err
}

// SetM2MPortRange records the target-local listener range reserved for fleet
// service-grant ingresses. Deployment documents never select from it.
func (s *Store) SetM2MPortRange(id string, minPort, maxPort int) error {
	if minPort < 1024 || maxPort > 65535 || minPort > maxPort {
		return errors.New("M2M port range must be within 1024-65535")
	}
	if _, err := s.TargetByID(id); err != nil {
		return err
	}
	_, err := s.db.Exec(`UPDATE targets SET m2m_port_min = ?, m2m_port_max = ? WHERE id = ?`,
		minPort, maxPort, id)
	return err
}

// SetPublicIngress records the public addresses from which this target serves
// public routes. They are operator-owned target metadata, never deployment
// input or daemon self-report.
func (s *Store) SetPublicIngress(id, ipv4, ipv6 string) error {
	ipv4 = strings.TrimSpace(ipv4)
	ipv6 = strings.TrimSpace(ipv6)
	parsed4, parsed6 := net.ParseIP(ipv4), net.ParseIP(ipv6)
	if parsed4 == nil || parsed4.To4() == nil {
		return errors.New("public ingress IPv4 is invalid")
	}
	if parsed6 == nil || parsed6.To4() != nil {
		return errors.New("public ingress IPv6 is invalid")
	}
	target, err := s.TargetByID(id)
	if err != nil {
		return err
	}
	approved := false
	for _, capability := range target.Capabilities {
		approved = approved || capability == "public-ingress"
	}
	if !approved {
		return fmt.Errorf("target %s is not approved for public-ingress", id)
	}
	_, err = s.db.Exec(`UPDATE targets SET public_ipv4 = ?, public_ipv6 = ? WHERE id = ?`, ipv4, ipv6, id)
	return err
}

// AddRoute records an authorized private hostname for this target. Repeating
// it is a no-op; a host already owned by another target is rejected.
func (s *Store) AddRoute(id, host string) error {
	return s.AddRouteRecord(id, host, "private")
}

// AddRouteRecord records one globally owned route hostname and its exposure.
// Repeating the same ownership is a no-op; changing exposure or target is a
// conflict rather than an implicit takeover.
func (s *Store) AddRouteRecord(id, host, exposure string) error {
	return s.AddRouteRecords(id, []string{host}, exposure)
}

// AddRouteRecords atomically claims every hostname of one route.
func (s *Store) AddRouteRecords(id string, hosts []string, exposure string) error {
	return s.ClaimRouteRecords(id, "", "", hosts, exposure, false)
}

// ClaimRouteRecords claims hosts for one deployment unit. An unowned legacy
// unit is attributed on replay, while an operator-owned host is never adopted.
// pathless marks a host that serves the issuer origin.
func (s *Store) ClaimRouteRecords(id, deployment, unit string, hosts []string, exposure string, pathless bool) error {
	if _, err := s.TargetByID(id); err != nil {
		return err
	}
	if exposure != "private" && exposure != "public" {
		return fmt.Errorf("invalid route exposure %q", exposure)
	}
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	flag := 0
	if pathless {
		flag = 1
	}
	seen := map[string]bool{}
	for _, host := range hosts {
		host = strings.TrimSpace(host)
		if host == "" {
			return errors.New("route host must not be empty")
		}
		if seen[host] {
			return fmt.Errorf("route host %s is repeated", host)
		}
		seen[host] = true
		var owner, currentExposure, currentDeployment, currentUnit string
		var currentPathless int
		err := tx.QueryRow(`SELECT target_id, exposure, deployment, unit, pathless FROM target_routes WHERE host = ?`,
			host).Scan(&owner, &currentExposure, &currentDeployment, &currentUnit, &currentPathless)
		switch {
		case errors.Is(err, sql.ErrNoRows):
			if _, err := tx.Exec(`INSERT INTO target_routes (target_id, host, exposure, deployment, unit, pathless) VALUES (?, ?, ?, ?, ?, ?)`,
				id, host, exposure, deployment, unit, flag); err != nil {
				return err
			}
		case err != nil:
			return err
		case owner != id || currentExposure != exposure:
			return fmt.Errorf("host %s is already routed on %s as %s", host, owner, currentExposure)
		case currentDeployment != "" && deployment != "" && currentDeployment != deployment:
			return fmt.Errorf("host %s is already owned by %s", host, currentDeployment)
		case currentDeployment == "" && deployment != "":
			return fmt.Errorf("host %s is not deployment-owned", host)
		case currentUnit != "" && unit != "" && currentUnit != unit:
			return fmt.Errorf("host %s is already owned by %s/%s", host, currentDeployment, currentUnit)
		default:
			nextDeployment := currentDeployment
			if deployment != "" {
				nextDeployment = deployment
			}
			nextPathless := currentPathless
			if flag > nextPathless {
				nextPathless = flag
			}
			nextUnit := currentUnit
			if unit != "" {
				nextUnit = unit
			}
			if _, err := tx.Exec(`UPDATE target_routes SET deployment = ?, unit = ?, pathless = ? WHERE host = ?`,
				nextDeployment, nextUnit, nextPathless, host); err != nil {
				return err
			}
		}
	}
	return tx.Commit()
}

// IssuerHost is the producer deployment's pathless origin, preferring public
// during a private-to-public transition. A wildcard is never an origin, and would
// otherwise sort before every concrete name.
func (s *Store) IssuerHost(deployment string) (string, error) {
	var host string
	err := s.db.QueryRow(`SELECT host FROM target_routes
		WHERE deployment = ? AND host != '' AND host NOT LIKE '*.%'
		ORDER BY pathless DESC, CASE exposure WHEN 'public' THEN 0 ELSE 1 END, host LIMIT 1`, deployment).Scan(&host)
	if errors.Is(err, sql.ErrNoRows) {
		return "", fmt.Errorf("oidc issuer %s has no route", deployment)
	}
	return host, err
}

// DeploymentTargetAddress is the mesh address of the target that serves
// deployment's recorded routes.
func (s *Store) DeploymentTargetAddress(deployment string) (string, error) {
	var address string
	err := s.db.QueryRow(`SELECT t.address FROM target_routes r JOIN targets t ON t.id = r.target_id
		WHERE r.deployment = ? AND t.address != '' LIMIT 1`, deployment).Scan(&address)
	if errors.Is(err, sql.ErrNoRows) {
		return "", fmt.Errorf("oidc issuer %s has no routed target address", deployment)
	}
	return address, err
}

// HasRoute reports whether host is already authorized for this target under
// this exposure class. Ownership of a hostname is per class: the two classes
// carry different certificate policies and neither inherits the other's.
func (s *Store) HasRoute(id, host, exposure string) (bool, error) {
	var n int
	err := s.db.QueryRow(`SELECT COUNT(*) FROM target_routes WHERE target_id = ? AND host = ? AND exposure = ?`,
		id, host, exposure).Scan(&n)
	return n > 0, err
}

// RouteRecord is one authorized private hostname and the target address it uses.
type RouteRecord struct {
	Host          string
	Exposure      string
	PrivateAnswer string
	PublicIPv4    string
	PublicIPv6    string
}

// RouteRecords returns every authorized route with addresses from its target's
// operator-owned registration.
func (s *Store) RouteRecords() ([]RouteRecord, error) {
	rows, err := s.db.Query(`SELECT r.host, r.exposure, t.address, t.public_ipv4, t.public_ipv6
		FROM target_routes r JOIN targets t ON t.id = r.target_id ORDER BY r.host`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []RouteRecord
	for rows.Next() {
		var rec RouteRecord
		if err := rows.Scan(&rec.Host, &rec.Exposure, &rec.PrivateAnswer, &rec.PublicIPv4, &rec.PublicIPv6); err != nil {
			return nil, err
		}
		out = append(out, rec)
	}
	return out, rows.Err()
}

// RemoveRouteRecords releases exact hostnames owned by one deployment unit.
// Repeating the removal is a no-op; unrelated target, deployment and unit
// ownership is never touched.
func (s *Store) RemoveRouteRecords(id, deployment, unit string, hosts []string) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	for _, host := range hosts {
		if _, err := tx.Exec(`DELETE FROM target_routes WHERE target_id = ? AND host = ?
            AND deployment = ? AND (unit = ? OR unit = '')`, id, host, deployment, unit); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// ReplaceTargetPortPool atomically stores one complete authenticated target
// report. Missing rows are released only from the report, never from the target
// journal that owns the actual reservation lifecycle.
func (s *Store) ReplaceTargetPortPool(targetID string, minPort, maxPort int, allocations []TargetPortAllocation) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.Exec(`INSERT INTO target_port_pools (target_id, min_port, max_port, observed_at)
        VALUES (?, ?, ?, ?) ON CONFLICT (target_id) DO UPDATE SET
        min_port = excluded.min_port, max_port = excluded.max_port, observed_at = excluded.observed_at`,
		targetID, minPort, maxPort, now()); err != nil {
		return err
	}
	if _, err := tx.Exec(`DELETE FROM target_port_allocations WHERE target_id = ?`, targetID); err != nil {
		return err
	}
	for _, allocation := range allocations {
		if _, err := tx.Exec(`INSERT INTO target_port_allocations
            (target_id, port, deployment, unit, service, endpoint) VALUES (?, ?, ?, ?, ?, ?)`,
			targetID, allocation.Port, allocation.Deployment, allocation.Unit,
			allocation.Service, allocation.Endpoint); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// TargetPortPoolStatus joins target-local reservations to the authoritative
// central unit lifecycle without changing either side.
func (s *Store) TargetPortPoolStatus(targetID string) (TargetPortPool, error) {
	var pool TargetPortPool
	err := s.db.QueryRow(`SELECT min_port, max_port FROM target_port_pools WHERE target_id = ?`, targetID).
		Scan(&pool.Min, &pool.Max)
	if errors.Is(err, sql.ErrNoRows) {
		return pool, nil
	}
	if err != nil {
		return pool, err
	}
	pool.Observed = true
	rows, err := s.db.Query(`SELECT a.port, a.deployment, a.unit, a.service, a.endpoint,
        CASE
            WHEN u.retired_at IS NOT NULL AND u.purged_at IS NULL THEN 'retired'
            WHEN u.live_revision_id IS NOT NULL THEN 'live'
            WHEN u.purged_at IS NOT NULL THEN 'purged'
            ELSE 'unknown'
        END
        FROM target_port_allocations a
        LEFT JOIN deployments d ON d.name = a.deployment
        LEFT JOIN units u ON u.deployment_id = d.id AND u.name = a.unit AND u.target = a.target_id
        WHERE a.target_id = ? ORDER BY a.port`, targetID)
	if err != nil {
		return pool, err
	}
	defer rows.Close()
	for rows.Next() {
		var allocation TargetPortAllocation
		if err := rows.Scan(&allocation.Port, &allocation.Deployment, &allocation.Unit,
			&allocation.Service, &allocation.Endpoint, &allocation.Ownership); err != nil {
			return pool, err
		}
		pool.Allocations = append(pool.Allocations, allocation)
	}
	return pool, rows.Err()
}

// TargetHasCapability reports whether the approved set includes name.
func (s *Store) TargetHasCapability(id, name string) (bool, error) {
	target, err := s.TargetByID(id)
	if err != nil {
		return false, err
	}
	for _, capability := range target.Capabilities {
		if capability == name {
			return true, nil
		}
	}
	return false, nil
}

// AddCapability appends an approved capability. Repeating it is a no-op.
// Read and write share one transaction so two concurrent grants of different
// capabilities both survive instead of one overwriting the other.
func (s *Store) AddCapability(id, name string) error {
	name = strings.TrimSpace(name)
	if name == "" {
		return errors.New("capability must not be empty")
	}
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var raw string
	err = tx.QueryRow(`SELECT capabilities FROM targets WHERE id = ?`, id).Scan(&raw)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrNotFound
	}
	if err != nil {
		return err
	}
	var capabilities []string
	if err := json.Unmarshal([]byte(raw), &capabilities); err != nil {
		return err
	}
	for _, capability := range capabilities {
		if capability == name {
			return nil
		}
	}
	encoded, err := json.Marshal(append(capabilities, name))
	if err != nil {
		return err
	}
	if _, err := tx.Exec(`UPDATE targets SET capabilities = ? WHERE id = ?`, string(encoded), id); err != nil {
		return err
	}
	return tx.Commit()
}

// SaveEnrollmentToken stores the verifier of a one-use enrollment token.
func (s *Store) SaveEnrollmentToken(tokenID, targetID, verifier string, ttl time.Duration) error {
	if _, err := s.TargetByID(targetID); err != nil {
		return err
	}
	_, err := s.db.Exec(`INSERT INTO enrollment_tokens
        (id, target_id, verifier, created_at, expires_at) VALUES (?, ?, ?, ?, ?)`,
		tokenID, targetID, verifier, now(), time.Now().UTC().Add(ttl).Format(time.RFC3339Nano))
	return err
}

// ConsumeEnrollmentToken verifies and consumes a one-use token bound to one
// execution boundary: the exact target, and the executor when the grant names
// one. A second call with the same token fails.
func (s *Store) ConsumeEnrollmentToken(tokenID, secret string,
	verify func(verifier, secret string) bool) (targetID, executorID string, err error) {
	tx, err := s.db.Begin()
	if err != nil {
		return "", "", err
	}
	defer tx.Rollback()

	var verifier, expiresAt string
	var consumed sql.NullString
	err = tx.QueryRow(`SELECT target_id, executor_id, verifier, expires_at, consumed_at
        FROM enrollment_tokens WHERE id = ?`, tokenID).Scan(&targetID, &executorID, &verifier,
		&expiresAt, &consumed)
	if errors.Is(err, sql.ErrNoRows) {
		return "", "", ErrNotFound
	}
	if err != nil {
		return "", "", err
	}
	if consumed.Valid {
		return "", "", ErrConsumed
	}
	expiry, err := time.Parse(time.RFC3339, expiresAt)
	if err != nil {
		return "", "", err
	}
	if !time.Now().UTC().Before(expiry) {
		return "", "", ErrExpired
	}
	if !verify(verifier, secret) {
		return "", "", ErrNotFound
	}
	if _, err := tx.Exec(`UPDATE enrollment_tokens SET consumed_at = ? WHERE id = ? AND consumed_at IS NULL`,
		now(), tokenID); err != nil {
		return "", "", err
	}
	return targetID, executorID, tx.Commit()
}

// MarkEnrolled records the issued certificate metadata after a successful sign.
func (s *Store) MarkEnrolled(targetID, serial, notAfter string) error {
	_, err := s.db.Exec(`UPDATE targets SET enrolled_at = ?, cert_serial = ?, cert_not_after = ? WHERE id = ?`,
		now(), serial, notAfter, targetID)
	return err
}

// MarkCert updates serial and expiry after a renewal without resetting enrollment.
func (s *Store) MarkCert(targetID, serial, notAfter string) error {
	_, err := s.db.Exec(`UPDATE targets SET cert_serial = ?, cert_not_after = ? WHERE id = ?`,
		serial, notAfter, targetID)
	return err
}

// TouchTarget records an authenticated heartbeat and value-free host facts,
// including the broker destination identities of a backup-capable target.
func (s *Store) TouchTarget(targetID, osName, osVersion, architecture, backupPrimary, backupMirror string,
	facts providerfacts.Facts) error {
	raw, err := json.Marshal(facts)
	if err != nil {
		return err
	}
	_, err = s.db.Exec(`UPDATE targets SET last_seen_at = ?, os = ?, os_version = ?, architecture = ?,
		backup_primary = ?, backup_mirror = ?, provider_facts = ? WHERE id = ?`,
		now(), osName, osVersion, architecture, backupPrimary, backupMirror, string(raw), targetID)
	return err
}

// QueueOperation records one typed command and its single execute step.
func (s *Store) QueueOperation(targetID, typ string) (Operation, error) {
	return s.QueueOperationPayload(targetID, typ, "")
}

// QueueOperationPayload records a typed command with a server-authored payload.
func (s *Store) QueueOperationPayload(targetID, typ, payload string) (Operation, error) {
	return s.queueOperation(targetID, "", typ, payload)
}

// QueueExecutorOperation records a typed command in one separately enrolled
// executor's own lane. A user executor's work therefore never waits behind the
// machine's system step, and neither can claim the other's.
func (s *Store) QueueExecutorOperation(targetID, executorID, typ, payload string) (Operation, error) {
	return s.queueOperation(targetID, executorID, typ, payload)
}

func (s *Store) queueOperation(targetID, executorID, typ, payload string) (Operation, error) {
	tx, err := s.db.Begin()
	if err != nil {
		return Operation{}, err
	}
	defer tx.Rollback()
	op, err := queueOperationTx(tx, targetID, executorID, typ, payload)
	if err != nil {
		return Operation{}, err
	}
	return op, tx.Commit()
}

// checkLaneIdle refuses work that would overlap an open operation of the same
// lane. A backup read-back only fills its own broker scratch, for hours, so it
// does not occupy the lane: it excludes another read-back, and changes to the
// deployment whose point it reads. A capture only adds a point, so it runs
// beside any read-back.
func checkLaneIdle(tx *sql.Tx, targetID, executorID, typ, payload string) error {
	var subject struct {
		Deployment string `json:"deployment"`
	}
	// Not every operation names a deployment; such work has no subject here.
	_ = json.Unmarshal([]byte(payload), &subject)
	var active int
	if err := tx.QueryRow(`SELECT COUNT(*) FROM operations o JOIN steps s ON s.operation_id = o.id
		WHERE o.target_id = ?1 AND o.executor_id = ?2 AND o.status IN (?3, ?4)
		AND ((o.type <> ?6 AND ?5 <> ?6)
			OR (o.type = ?6 AND ?5 = ?6)
			OR (?8 <> '' AND s.deployment = ?8 AND o.type <> ?7 AND ?5 <> ?7))`,
		targetID, executorID, StatusQueued, StatusRunning, typ,
		opBackupReadback, opBackupRun, subject.Deployment).Scan(&active); err != nil {
		return err
	}
	if active > 0 {
		return ErrBusy
	}
	return nil
}

// queueOperationTx lets a lifecycle guard and its lane reservation commit together.
func queueOperationTx(tx *sql.Tx, targetID, executorID, typ, payload string) (Operation, error) {
	if err := checkUnbindingOperation(tx, payload); err != nil {
		return Operation{}, err
	}
	if typ == opRestart {
		if err := checkRestartOperation(tx, targetID, executorID, payload); err != nil {
			return Operation{}, err
		}
	}
	if err := checkFrozenOperation(tx, typ, payload); err != nil {
		return Operation{}, err
	}

	if err := checkLaneIdle(tx, targetID, executorID, typ, payload); err != nil {
		return Operation{}, err
	}

	id, err := newID()
	if err != nil {
		return Operation{}, err
	}
	created := now()
	if _, err := tx.Exec(`INSERT INTO operations (id, target_id, executor_id, type, status, created_at, updated_at)
        VALUES (?, ?, ?, ?, ?, ?, ?)`, id, targetID, executorID, typ, StatusQueued, created, created); err != nil {
		return Operation{}, err
	}
	if _, err := tx.Exec(`INSERT INTO steps (operation_id, step_key, status, payload) VALUES (?, 'execute', ?, ?)`,
		id, StatusQueued, payload); err != nil {
		return Operation{}, err
	}
	if typ == opDatabaseRestore {
		// Queueing the restore is what makes it the owner of the generation it
		// was reserved: the load proof the confirmed switch checks is accepted
		// from this operation alone.
		if err := bindRestoreAttempt(tx, id, payload); err != nil {
			return Operation{}, err
		}
	}
	if typ == "unit.purge" || typ == OpHostApplicationPurge {
		var lifecycle lifecyclePayload
		if err := json.Unmarshal([]byte(payload), &lifecycle); err != nil {
			return Operation{}, fmt.Errorf("purge payload: %w", err)
		}
		updated, err := tx.Exec(`UPDATE units SET purge_started_at = ?
			WHERE deployment_id = (SELECT id FROM deployments WHERE name = ?)
			AND name = ? AND target = ? AND state = 'retired' AND retired_at IS NOT NULL
			AND (stateless = 1 OR ?) AND purged_at IS NULL`,
			created, lifecycle.Deployment, lifecycle.Unit, targetID, lifecycle.RetainVolumes)
		if err != nil {
			return Operation{}, err
		}
		if n, err := updated.RowsAffected(); err != nil {
			return Operation{}, err
		} else if n == 0 {
			return Operation{}, fmt.Errorf("unit %s/%s is not ready for purge", lifecycle.Deployment, lifecycle.Unit)
		}
		// Release the logical database catalog only with a committed purge
		// operation. A busy lane or any failed queue attempt keeps it intact.
		if _, err := tx.Exec(`DELETE FROM consumer_databases
			WHERE consumer_deployment = ? AND consumer_unit = ?`, lifecycle.Deployment, lifecycle.Unit); err != nil {
			return Operation{}, err
		}
	}
	return Operation{
		ID:         id,
		TargetID:   targetID,
		ExecutorID: executorID,
		Type:       typ,
		Status:     StatusQueued,
		CreatedAt:  created,
		UpdatedAt:  created,
		Step:       Step{OperationID: id, StepKey: "execute", Type: typ, Status: StatusQueued, Payload: payload},
	}, nil
}

// EnsureHandoffOperation creates the system-target half of one completed
// executor operation exactly once. A retried result report returns the same
// operation instead of publishing the route twice.
func (s *Store) EnsureHandoffOperation(sourceOperationID, targetID, typ, payload string) (Operation, error) {
	tx, err := s.db.Begin()
	if err != nil {
		return Operation{}, err
	}
	defer tx.Rollback()
	var sourceValid int
	if err := tx.QueryRow(`SELECT COUNT(*) FROM operations
		WHERE id = ? AND target_id = ? AND executor_id <> '' AND status = ?
		AND type IN (?, ?)`, sourceOperationID, targetID, StatusSucceeded,
		OpHostApplicationActivate, OpHostApplicationRetire).Scan(&sourceValid); err != nil {
		return Operation{}, err
	}
	if sourceValid == 0 {
		return Operation{}, ErrNotFound
	}

	var existingID string
	err = tx.QueryRow(`SELECT target_operation_id FROM operation_handoffs
		WHERE source_operation_id = ?`, sourceOperationID).Scan(&existingID)
	if err == nil {
		if err := tx.Commit(); err != nil {
			return Operation{}, err
		}
		return s.OperationByID(existingID)
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return Operation{}, err
	}
	if err := checkLaneIdle(tx, targetID, "", typ, payload); err != nil {
		return Operation{}, err
	}
	id, err := newID()
	if err != nil {
		return Operation{}, err
	}
	created := now()
	if _, err := tx.Exec(`INSERT INTO operations
		(id, target_id, executor_id, type, status, created_at, updated_at)
		VALUES (?, ?, '', ?, ?, ?, ?)`, id, targetID, typ, StatusQueued, created, created); err != nil {
		return Operation{}, err
	}
	if _, err := tx.Exec(`INSERT INTO steps (operation_id, step_key, status, payload)
		VALUES (?, 'execute', ?, ?)`, id, StatusQueued, payload); err != nil {
		return Operation{}, err
	}
	if _, err := tx.Exec(`INSERT INTO operation_handoffs
		(source_operation_id, target_operation_id) VALUES (?, ?)`, sourceOperationID, id); err != nil {
		return Operation{}, err
	}
	if err := tx.Commit(); err != nil {
		return Operation{}, err
	}
	return s.OperationByID(id)
}

// RunningStep returns the in-flight step for a target without claiming work. A
// mutation is returned ahead of a backup read-back running beside it.
func (s *Store) RunningStep(targetID string) (Step, error) {
	tx, err := s.beginRead()
	if err != nil {
		return Step{}, err
	}
	defer tx.Rollback()
	step, err := scanOpenStep(tx, targetID, "", StatusRunning)
	if err != nil {
		return Step{}, err
	}
	return step, tx.Commit()
}

// ClaimNextStep returns the running step for a target, or marks the next queued
// step running. At most one mutating step is in flight. A running backup
// read-back is redelivered only while no other step is waiting.
func (s *Store) ClaimNextStep(targetID string) (Step, error) {
	return s.ClaimNextExecutorStep(targetID, "")
}

// ClaimNextExecutorStep is ClaimNextStep for one separately enrolled executor's
// own lane.
func (s *Store) ClaimNextExecutorStep(targetID, executorID string) (Step, error) {
	tx, err := s.db.Begin()
	if err != nil {
		return Step{}, err
	}
	defer tx.Rollback()

	running, err := scanOpenStep(tx, targetID, executorID, StatusRunning)
	if err == nil && running.Type != opBackupReadback {
		return running, tx.Commit()
	}
	if err != nil && !errors.Is(err, ErrNotFound) {
		return Step{}, err
	}
	step, err := scanOpenStep(tx, targetID, executorID, StatusQueued)
	for err == nil {
		rejected, rejectErr := rejectUngrantedRequest(tx, step)
		if rejectErr != nil {
			return Step{}, rejectErr
		}
		if !rejected {
			break
		}
		step, err = scanOpenStep(tx, targetID, executorID, StatusQueued)
	}
	if errors.Is(err, ErrNotFound) && running.OperationID == "" {
		// Keep what was just rejected.
		if err := tx.Commit(); err != nil {
			return Step{}, err
		}
		return Step{}, ErrNotFound
	}
	if errors.Is(err, ErrNotFound) && running.OperationID != "" {
		return running, tx.Commit()
	}
	if err != nil {
		return Step{}, err
	}
	delivered := now()
	if _, err := tx.Exec(`UPDATE steps SET status = ?, delivered_at = ? WHERE operation_id = ? AND step_key = ?`,
		StatusRunning, delivered, step.OperationID, step.StepKey); err != nil {
		return Step{}, err
	}
	if _, err := tx.Exec(`UPDATE operations SET status = ?, updated_at = ? WHERE id = ?`,
		StatusRunning, delivered, step.OperationID); err != nil {
		return Step{}, err
	}
	step.Status = StatusRunning
	return step, tx.Commit()
}

func scanOpenStep(tx *sql.Tx, targetID, executorID, status string) (Step, error) {
	var step Step
	err := tx.QueryRow(`SELECT o.id, s.step_key, o.type, s.status, COALESCE(s.result, ''), COALESCE(s.payload, '')
        FROM operations o JOIN steps s ON s.operation_id = o.id
        WHERE o.target_id = ? AND o.executor_id = ? AND s.status = ?
        ORDER BY o.type = ?, o.created_at LIMIT 1`, targetID, executorID, status, opBackupReadback).Scan(
		&step.OperationID, &step.StepKey, &step.Type, &step.Status, &step.Result, &step.Payload)
	if errors.Is(err, sql.ErrNoRows) {
		return Step{}, ErrNotFound
	}
	return step, err
}

// CompleteStepForTarget records a terminal result only when the step belongs to
// the named target. Ownership is the mutation predicate, not a prior lookup.
// Repeating the same terminal result is idempotent; a different one conflicts.
func (s *Store) CompleteStepForTarget(targetID, operationID, stepKey, status, result string) error {
	return s.CompleteStepForExecutor(targetID, "", operationID, stepKey, status, result)
}

// CompleteStepForExecutor is CompleteStepForTarget for one separately enrolled
// executor: the lane is part of the ownership predicate, so no boundary can
// complete another's step.
func (s *Store) CompleteStepForExecutor(targetID, executorID, operationID, stepKey, status, result string) error {
	if status != StatusSucceeded && status != StatusFailed {
		return fmt.Errorf("invalid terminal status %q", status)
	}
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	result, err = canonicalSubjectBindingResult(tx, operationID, status, result)
	if err != nil {
		return err
	}
	result, err = canonicalSSHCredentialResult(tx, operationID, status, result)
	if err != nil {
		return err
	}
	result, err = canonicalInstallationSecretsResult(tx, operationID, status, result)
	if err != nil {
		return err
	}

	var current, existing, operationType string
	err = tx.QueryRow(`SELECT s.status, COALESCE(s.result, ''), o.type
		FROM steps s JOIN operations o ON o.id = s.operation_id
		WHERE o.target_id = ? AND o.executor_id = ? AND o.id = ? AND s.step_key = ?`,
		targetID, executorID, operationID, stepKey).Scan(&current, &existing, &operationType)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrNotFound
	}
	if err != nil {
		return err
	}
	if operationType == OpInfraRun {
		result, err = canonicalInfraResult(status, result)
		if err != nil {
			return err
		}
	}
	if current == StatusSucceeded || current == StatusFailed {
		if current == status && existing == result {
			return tx.Commit()
		}
		return ErrConflict
	}
	completed := now()
	updated, err := tx.Exec(`UPDATE steps SET status = ?, result = ?, completed_at = ?
		WHERE operation_id = ? AND step_key = ?
		AND EXISTS (SELECT 1 FROM operations o WHERE o.id = steps.operation_id
			AND o.target_id = ? AND o.executor_id = ?)`,
		status, result, completed, operationID, stepKey, targetID, executorID)
	if err != nil {
		return err
	}
	n, err := updated.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return ErrNotFound
	}
	if _, err := tx.Exec(`UPDATE operations SET status = ?, updated_at = ? WHERE id = ? AND target_id = ?`,
		status, completed, operationID, targetID); err != nil {
		return err
	}
	if err := promoteInstallation(tx, operationID, status, result); err != nil {
		return err
	}
	if err := promoteSubjectBinding(tx, operationID, status, result); err != nil {
		return err
	}
	if err := promoteInstallationSecrets(tx, operationID, status, result); err != nil {
		return err
	}
	if err := promoteSSHCredential(tx, operationID, status, result); err != nil {
		return err
	}
	if status == StatusSucceeded {
		if err := promoteActivation(tx, operationID); err != nil {
			return err
		}
	} else if err := clearActivation(tx, operationID); err != nil {
		return err
	}
	// A rotation participant linked to this operation advances (or pauses) the
	// durable fan-out parent and may queue the next pending unit on this target.
	if err := noteRotationOperationResult(tx, operationID, status); err != nil {
		return err
	}
	if err := noteFleetGrantOperationResult(tx, operationID, status); err != nil {
		return err
	}
	return tx.Commit()
}

// OperationByID returns one operation and its step. Replaying an operation
// identity is how a completed mutation is repeated without re-running it.
func (s *Store) OperationByID(id string) (Operation, error) {
	var op Operation
	err := s.db.QueryRow(`SELECT o.id, o.target_id, o.executor_id, o.type, o.status, o.created_at, o.updated_at,
        s.step_key, s.status, COALESCE(s.result, ''), COALESCE(s.payload, '')
        FROM operations o JOIN steps s ON s.operation_id = o.id WHERE o.id = ?`, id).Scan(
		&op.ID, &op.TargetID, &op.ExecutorID, &op.Type, &op.Status, &op.CreatedAt, &op.UpdatedAt,
		&op.Step.StepKey, &op.Step.Status, &op.Step.Result, &op.Step.Payload)
	if errors.Is(err, sql.ErrNoRows) {
		return Operation{}, ErrNotFound
	}
	op.Step.OperationID = op.ID
	op.Step.Type = op.Type
	return op, err
}

// OperationForExecutor returns one operation and its step only when the named
// lane owns it. Ownership is the lookup predicate here exactly as it is the
// mutation predicate in CompleteStepForExecutor, so a reported result can never
// resolve — let alone finalize — another boundary's operation.
func (s *Store) OperationForExecutor(targetID, executorID, operationID, stepKey string) (Operation, error) {
	var op Operation
	err := s.db.QueryRow(`SELECT o.id, o.target_id, o.executor_id, o.type, o.status, o.created_at, o.updated_at,
        s.step_key, s.status, COALESCE(s.result, ''), COALESCE(s.payload, '')
        FROM operations o JOIN steps s ON s.operation_id = o.id
        WHERE o.target_id = ? AND o.executor_id = ? AND o.id = ? AND s.step_key = ?`,
		targetID, executorID, operationID, stepKey).Scan(
		&op.ID, &op.TargetID, &op.ExecutorID, &op.Type, &op.Status, &op.CreatedAt, &op.UpdatedAt,
		&op.Step.StepKey, &op.Step.Status, &op.Step.Result, &op.Step.Payload)
	if errors.Is(err, sql.ErrNoRows) {
		return Operation{}, ErrNotFound
	}
	op.Step.OperationID = op.ID
	op.Step.Type = op.Type
	return op, err
}

// BackupOperations returns manual backup operations, newest first, optionally
// limited to one deployment. The payload is the value-free queued coverage and
// the result is whatever the validated report stored; no extra table exists.
func (s *Store) BackupOperations(operationType string) ([]Operation, error) {
	return s.backupOperations(operationType, StatusQueued, StatusRunning, StatusSucceeded, StatusFailed)
}

// OpenBackupOperations is BackupOperations without the finished history.
func (s *Store) OpenBackupOperations(operationType string) ([]Operation, error) {
	return s.backupOperations(operationType, StatusQueued, StatusRunning)
}

func (s *Store) backupOperations(operationType string, statuses ...string) ([]Operation, error) {
	args := []any{operationType}
	for _, status := range statuses {
		args = append(args, status)
	}
	rows, err := s.db.Query(`SELECT o.id, o.target_id, o.type, o.status, o.created_at, o.updated_at,
        s.step_key, s.status, COALESCE(s.result, ''), COALESCE(s.payload, '')
        FROM operations o JOIN steps s ON s.operation_id = o.id
        WHERE o.type = ? AND o.status IN (?`+strings.Repeat(",?", len(statuses)-1)+`)
        ORDER BY o.created_at DESC`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Operation
	for rows.Next() {
		var op Operation
		if err := rows.Scan(&op.ID, &op.TargetID, &op.Type, &op.Status, &op.CreatedAt,
			&op.UpdatedAt, &op.Step.StepKey, &op.Step.Status, &op.Step.Result,
			&op.Step.Payload); err != nil {
			return nil, err
		}
		op.Step.OperationID = op.ID
		op.Step.Type = op.Type
		out = append(out, op)
	}
	return out, rows.Err()
}

// LatestOperation returns the most recent operation for a target.
func (s *Store) LatestOperation(targetID string) (Operation, error) {
	var op Operation
	err := s.db.QueryRow(`SELECT o.id, o.target_id, o.type, o.status, o.created_at, o.updated_at,
        s.step_key, s.status, COALESCE(s.result, '')
        FROM operations o JOIN steps s ON s.operation_id = o.id
        WHERE o.target_id = ? ORDER BY o.created_at DESC LIMIT 1`, targetID).Scan(
		&op.ID, &op.TargetID, &op.Type, &op.Status, &op.CreatedAt, &op.UpdatedAt,
		&op.Step.StepKey, &op.Step.Status, &op.Step.Result)
	if errors.Is(err, sql.ErrNoRows) {
		return Operation{}, ErrNotFound
	}
	op.Step.OperationID = op.ID
	op.Step.Type = op.Type
	return op, err
}

func newID() (string, error) {
	var raw [16]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(raw[:]), nil
}

func isUnique(err error) bool {
	if err == nil {
		return false
	}
	return strings.Contains(err.Error(), "UNIQUE constraint failed")
}
