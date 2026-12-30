package store

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
)

// ErrProviderHasDatabases reports a shared PostgreSQL unit whose retirement or
// purge would strand consumer databases that only a consumer unit's own purge
// may remove.
var ErrProviderHasDatabases = errors.New("the provider unit still holds unpurged consumer databases")

// ConsumerDatabase is the value-free record of one consumer-derived logical
// database: the identity is stable, the ordinal is what a restore advances.
type ConsumerDatabase struct {
	Deployment string
	Unit       string
	Alias      string
	Generation int
	// Reserved is the ordinal one restore claimed to load into, or zero when
	// none is claimed. It says where a restore was aimed, never that it landed.
	Reserved int
	// Loaded is the reserved generation a successful restore operation proved
	// it loaded. Only a generation that is both reserved and loaded may be
	// switched to.
	Loaded int
	// Origin is what the activation that prepared the live generation reported
	// doing to it: created empty, or reused. Empty until one has reported.
	Origin string
}

// EnsureConsumerDatabase returns the live generation of one consumer database,
// creating generation 1 when the alias is first catalogued. The name the
// adapter derives from it is a target-side fact; central owns only the ordinal.
func (s *Store) EnsureConsumerDatabase(deployment, unit, alias string) (int, error) {
	if _, err := s.db.Exec(`INSERT INTO consumer_databases
        (consumer_deployment, consumer_unit, consumer_alias, generation, reserved_generation, created_at, updated_at)
        VALUES (?, ?, ?, 1, 0, ?, ?)
        ON CONFLICT (consumer_deployment, consumer_unit, consumer_alias) DO NOTHING`,
		deployment, unit, alias, now(), now()); err != nil {
		return 0, err
	}
	var generation int
	err := s.db.QueryRow(`SELECT generation FROM consumer_databases
        WHERE consumer_deployment = ? AND consumer_unit = ? AND consumer_alias = ?`,
		deployment, unit, alias).Scan(&generation)
	return generation, err
}

// ConsumerDatabaseOf returns one catalogued logical database.
func (s *Store) ConsumerDatabaseOf(deployment, unit, alias string) (ConsumerDatabase, error) {
	record := ConsumerDatabase{Deployment: deployment, Unit: unit, Alias: alias}
	err := s.db.QueryRow(`SELECT generation, reserved_generation, loaded_generation, origin
        FROM consumer_databases
        WHERE consumer_deployment = ? AND consumer_unit = ? AND consumer_alias = ?`,
		deployment, unit, alias).Scan(&record.Generation, &record.Reserved, &record.Loaded, &record.Origin)
	if errors.Is(err, sql.ErrNoRows) {
		return ConsumerDatabase{}, ErrNotFound
	}
	return record, err
}

// ReserveRestoreGeneration claims the ordinal one restore will load into. It is
// reserved before the restore is authorized and queued, so it records no proof
// of a load: it drops any proof the ordinal already carried, because the queued
// restore is about to overwrite the generation that proof described. Reserving
// is idempotent, so an interrupted restore resumes into the same generation
// instead of leaking ordinals.
func (s *Store) ReserveRestoreGeneration(deployment, unit, alias string) (int, error) {
	var next int
	err := s.db.QueryRow(`UPDATE consumer_databases
        SET reserved_generation = MAX(generation + 1, reserved_generation),
            loaded_generation = 0, restore_operation = '', updated_at = ?
        WHERE consumer_deployment = ? AND consumer_unit = ? AND consumer_alias = ?
        RETURNING reserved_generation`, now(), deployment, unit, alias).Scan(&next)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, ErrNotFound
	}
	if err != nil {
		return 0, err
	}
	return next, nil
}

// bindRestoreAttempt makes one queued restore operation the owner of the
// reservation it names, in the transaction that queues it. The binding is what
// keeps the proof attached to one attempt: a later restore of the same alias
// takes the reservation over, so the operation it displaced can no longer prove
// a load, however often its result is redelivered.
func bindRestoreAttempt(tx *sql.Tx, operationID, payload string) error {
	var restore restorePayload
	if err := json.Unmarshal([]byte(payload), &restore); err != nil {
		return fmt.Errorf("restore payload: %w", err)
	}
	bound, err := tx.Exec(`UPDATE consumer_databases SET restore_operation = ?, updated_at = ?
        WHERE consumer_deployment = ? AND consumer_unit = ? AND consumer_alias = ?
        AND reserved_generation = ? AND reserved_generation > generation`,
		operationID, now(), restore.Deployment, restore.Unit, restore.Database, restore.Into)
	if err != nil {
		return err
	}
	affected, err := bound.RowsAffected()
	if err != nil {
		return err
	}
	if affected == 0 {
		return fmt.Errorf("restore of %s/%s/%s does not name a reserved generation",
			restore.Deployment, restore.Unit, restore.Database)
	}
	return nil
}

// restorePayload is the part of the queued restore payload central owns. The
// store cannot import the target package, so the four identities the catalog
// needs are named here and covered by the restore round-trip.
type restorePayload struct {
	Deployment string `json:"deployment"`
	Unit       string `json:"unit"`
	Database   string `json:"database"`
	Into       int    `json:"restore_into"`
}

// RecordRestoredLoad records the durable proof that a restore loaded the
// generation it reserved. Only the exact terminal succeeded `database.restore`
// operation reaches it, and the proof is accepted only from the operation that
// still owns the reservation, for the ordinal still reserved above the live
// generation. A result naming another generation, or an older attempt a newer
// restore has displaced, describes work this catalog is no longer waiting for
// and leaves the reservation unproved.
func (s *Store) RecordRestoredLoad(deployment, unit, alias string, generation int, operationID string) error {
	_, err := s.db.Exec(`UPDATE consumer_databases SET loaded_generation = ?, updated_at = ?
        WHERE consumer_deployment = ? AND consumer_unit = ? AND consumer_alias = ?
        AND reserved_generation = ? AND reserved_generation > generation
        AND restore_operation = ?`,
		generation, now(), deployment, unit, alias, generation, operationID)
	return err
}

// SwitchConsumerDatabase makes a successfully restored generation the live one.
// It is the separate confirmed step: restoring into a new generation never
// moves a consumer on its own, and a generation a restore only aimed at is not
// one a consumer may be moved onto.
func (s *Store) SwitchConsumerDatabase(deployment, unit, alias string) (int, error) {
	record, err := s.ConsumerDatabaseOf(deployment, unit, alias)
	if err != nil {
		return 0, err
	}
	if record.Reserved <= record.Generation {
		return 0, fmt.Errorf("no restored generation of %s/%s/%s is waiting for a switch",
			deployment, unit, alias)
	}
	if record.Loaded != record.Reserved {
		return 0, fmt.Errorf("generation %d of %s/%s/%s is reserved but no restore operation proved it loaded",
			record.Reserved, deployment, unit, alias)
	}
	if _, err := s.db.Exec(`UPDATE consumer_databases SET generation = ?, updated_at = ?
        WHERE consumer_deployment = ? AND consumer_unit = ? AND consumer_alias = ?`,
		record.Reserved, now(), deployment, unit, alias); err != nil {
		return 0, err
	}
	return record.Reserved, nil
}

// RecordDatabaseOrigin stores what an activation reported doing to one logical
// database. It moves only forward with the generation it describes, so a
// redelivered older result cannot overwrite a newer honest answer.
func (s *Store) RecordDatabaseOrigin(deployment, unit, alias string, generation int, origin string) error {
	if origin == "" {
		return nil
	}
	_, err := s.db.Exec(`UPDATE consumer_databases SET origin = ?, updated_at = ?
        WHERE consumer_deployment = ? AND consumer_unit = ? AND consumer_alias = ?
        AND generation = ?`, origin, now(), deployment, unit, alias, generation)
	return err
}

// ConsumerDatabasesOf lists the logical databases one unit holds.
func (s *Store) ConsumerDatabasesOf(deployment, unit string) ([]ConsumerDatabase, error) {
	rows, err := s.db.Query(`SELECT consumer_alias, generation, reserved_generation,
        loaded_generation, origin
        FROM consumer_databases WHERE consumer_deployment = ? AND consumer_unit = ?
        ORDER BY consumer_alias`, deployment, unit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []ConsumerDatabase
	for rows.Next() {
		record := ConsumerDatabase{Deployment: deployment, Unit: unit}
		if err := rows.Scan(&record.Alias, &record.Generation, &record.Reserved,
			&record.Loaded, &record.Origin); err != nil {
			return nil, err
		}
		out = append(out, record)
	}
	return out, rows.Err()
}

// ConsumerDatabasesOnTarget lists every catalogued consumer database whose unit
// lives on one target. It is the central half of the provider retirement
// precondition; the target checks the live cluster independently, so a lost or
// stale journal on either side cannot authorize destroying a database.
func (s *Store) ConsumerDatabasesOnTarget(targetID string) ([]ConsumerDatabase, error) {
	rows, err := s.db.Query(`SELECT c.consumer_deployment, c.consumer_unit, c.consumer_alias, c.generation
        FROM consumer_databases c
        JOIN deployments d ON d.name = c.consumer_deployment
        JOIN units u ON u.deployment_id = d.id AND u.name = c.consumer_unit
        WHERE u.target = ? AND u.purged_at IS NULL
        ORDER BY c.consumer_deployment, c.consumer_unit, c.consumer_alias`, targetID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []ConsumerDatabase
	for rows.Next() {
		var record ConsumerDatabase
		if err := rows.Scan(&record.Deployment, &record.Unit, &record.Alias, &record.Generation); err != nil {
			return nil, err
		}
		out = append(out, record)
	}
	return out, rows.Err()
}

// modeSiblingRebind reports whether a retired import alias may move to the
// sibling export of the same database adapter in one revision. Both siblings
// resolve to the same consumer-derived database and owner role, which is what
// makes rebinding the alias identity-preserving rather than a silent takeover
// of one resource by another.
func modeSiblingRebind(q querier, deploymentID int64, current, next SecretDeclaration) (bool, error) {
	state := next.State
	if state == "" {
		state = SecretActive
	}
	if current.Source != SecretSourceImport || next.Source != SecretSourceImport ||
		current.State != SecretRetired || state != SecretActive ||
		current.ImportID == "" || current.ImportID == next.ImportID {
		return false, nil
	}
	currentProducer, currentSecret, err := parseImportID(current.ImportID)
	if err != nil {
		return false, nil
	}
	nextProducer, nextSecret, err := parseImportID(next.ImportID)
	if err != nil {
		return false, nil
	}
	if currentProducer != nextProducer {
		return false, nil
	}
	from, err := exportDeclaration(q, currentProducer, currentSecret)
	if err != nil || importableDatabaseMode(from) == "" {
		return false, err
	}
	into, err := exportDeclaration(q, nextProducer, nextSecret)
	if err != nil {
		return false, err
	}
	// Siblings share the adapter, the listener and the locality, and differ
	// only in how the credential is obtained.
	if importableDatabaseMode(into) == "" || from.Endpoint != into.Endpoint || from.Issuer != into.Issuer ||
		from.ExportLocality != into.ExportLocality || from.DatabaseMode() == into.DatabaseMode() {
		return false, nil
	}
	// Revision one must actually have taken effect: a rebind is never a way to
	// skip the retirement that revokes the old mode's credentials.
	delivered, err := stillDelivered(q, deploymentID, current.SecretID)
	if err != nil || delivered {
		return false, err
	}
	return true, nil
}

// importableDatabaseMode reports the database export mode of a producer
// declaration, or the empty string when it is not an importable database
// export at all.
func importableDatabaseMode(declaration SecretDeclaration) string {
	if declaration.State != SecretActive || declaration.ExportLocality == "" ||
		declaration.ExportProtected == nil || *declaration.ExportProtected {
		return ""
	}
	return declaration.DatabaseMode()
}

func exportDeclaration(q querier, deployment, secretID string) (SecretDeclaration, error) {
	var deploymentID int64
	err := q.QueryRow(`SELECT id FROM deployments WHERE name = ?`, deployment).Scan(&deploymentID)
	if errors.Is(err, sql.ErrNoRows) {
		return SecretDeclaration{}, nil
	}
	if err != nil {
		return SecretDeclaration{}, err
	}
	declarations, err := secretDeclarations(q, deploymentID)
	if err != nil {
		return SecretDeclaration{}, err
	}
	for _, declaration := range declarations {
		if declaration.SecretID == secretID {
			return declaration, nil
		}
	}
	return SecretDeclaration{}, nil
}

// SecretDeclarationsOfDeployment returns one deployment's declarations by name,
// which is what an operator command has rather than a deployment id.
func (s *Store) SecretDeclarationsOfDeployment(deployment string) ([]SecretDeclaration, error) {
	var deploymentID int64
	if err := s.db.QueryRow(`SELECT id FROM deployments WHERE name = ?`, deployment).Scan(&deploymentID); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	return secretDeclarations(s.db, deploymentID)
}
