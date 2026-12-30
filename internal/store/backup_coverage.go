package store

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"sort"

	"github.com/nostreka/wepwawet/internal/contract"
)

// ErrUnknownBackupPolicy reports a declaration naming a policy the applied
// catalog does not define.
var ErrUnknownBackupPolicy = errors.New("backup policy is not defined by the applied catalog")

// ErrDatabaseCoverage reports an imported database alias whose coverage is not
// exactly one declaration, or a `database` declaration naming an alias that is
// not an imported database capability.
var ErrDatabaseCoverage = errors.New("an imported database needs exactly one database backup declaration")

// BackupDeclaration is the value-free coverage record of one durable volume or
// one imported database. Exactly one source is named.
type BackupDeclaration struct {
	ID             string
	SourceVolume   string
	SourceDatabase string
	Policy         string
	Consistency    string
}

// BackupDeclarations returns the deployment's coverage, sorted by declaration.
func (s *Store) BackupDeclarations(deploymentID int64) ([]BackupDeclaration, error) {
	return backupDeclarations(s.db, deploymentID)
}

func backupDeclarations(q querier, deploymentID int64) ([]BackupDeclaration, error) {
	rows, err := q.Query(`SELECT backup_id, source_volume, source_database, policy, consistency
        FROM deployment_backups WHERE deployment_id = ? ORDER BY backup_id`, deploymentID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []BackupDeclaration
	for rows.Next() {
		var declaration BackupDeclaration
		if err := rows.Scan(&declaration.ID, &declaration.SourceVolume, &declaration.SourceDatabase,
			&declaration.Policy, &declaration.Consistency); err != nil {
			return nil, err
		}
		out = append(out, declaration)
	}
	return out, rows.Err()
}

// RevisionBackupCoverage returns one declaration from the immutable validation
// result of an exact accepted revision.
func (s *Store) RevisionBackupCoverage(deployment, sha, id string) (BackupDeclaration, error) {
	return revisionBackupCoverage(s.db, deployment, sha, id)
}

// UnitBackupCoverage accepts an older live SHA only when delivery proved
// equivalent inputs and the same backup exists at both immutable revisions.
func (s *Store) UnitBackupCoverage(deployment, unit, effective, live, id string) (BackupDeclaration, bool, error) {
	return unitBackupCoverage(s.db, deployment, unit, effective, live, id)
}

func unitBackupCoverage(q querier, deployment, unit, effective, live, id string) (BackupDeclaration, bool, error) {
	coverage, err := revisionBackupCoverage(q, deployment, effective, id)
	if err != nil || live == "" {
		return coverage, false, err
	}
	drift, err := unitRevisionDrift(q, deployment, unit, effective, live)
	if err != nil || drift {
		return coverage, false, err
	}
	if live == effective {
		return coverage, true, nil
	}
	previous, err := revisionBackupCoverage(q, deployment, live, id)
	if errors.Is(err, ErrNotFound) {
		return coverage, false, nil
	}
	return coverage, previous == coverage, err
}

func revisionBackupCoverage(q querier, deployment, sha, id string) (BackupDeclaration, error) {
	var detail string
	err := q.QueryRow(`SELECT revision.validation_detail FROM deployment_revisions revision
		JOIN deployments deployment ON deployment.id = revision.deployment_id
		WHERE deployment.name = ? AND revision.commit_sha = ? AND revision.validation_status = 'valid'`,
		deployment, sha).Scan(&detail)
	if errors.Is(err, sql.ErrNoRows) {
		return BackupDeclaration{}, ErrNotFound
	}
	if err != nil {
		return BackupDeclaration{}, err
	}
	var result contract.Result
	if err := json.Unmarshal([]byte(detail), &result); err != nil {
		return BackupDeclaration{}, err
	}
	for _, coverage := range result.Backups {
		if coverage.ID == id {
			return BackupDeclaration{ID: coverage.ID, SourceVolume: coverage.Volume,
				SourceDatabase: coverage.Database, Policy: coverage.Policy,
				Consistency: coverage.Consistency}, nil
		}
	}
	return BackupDeclaration{}, ErrNotFound
}

// replaceBackups makes the declared set the deployment's complete coverage.
// Every executable policy is resolved against the applied catalog inside the
// accepting transaction, so a concurrent catalog replacement cannot leave a
// revision accepted against a policy set that no longer exists.
func replaceBackups(tx *sql.Tx, deploymentID int64, declared []BackupDeclaration) error {
	if err := checkDatabaseCoverage(tx, deploymentID, declared); err != nil {
		return err
	}
	sorted := append([]BackupDeclaration(nil), declared...)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i].ID < sorted[j].ID })
	for _, declaration := range sorted {
		if declaration.Policy == contract.PolicyNone {
			continue
		}
		var known int
		if err := tx.QueryRow(`SELECT COUNT(*) FROM backup_policies WHERE name = ?`,
			declaration.Policy).Scan(&known); err != nil {
			return err
		}
		if known == 0 {
			return fmt.Errorf("backup %q names policy %q: %w",
				declaration.ID, declaration.Policy, ErrUnknownBackupPolicy)
		}
	}
	if _, err := tx.Exec(`DELETE FROM deployment_backups WHERE deployment_id = ?`, deploymentID); err != nil {
		return err
	}
	for _, declaration := range sorted {
		if _, err := tx.Exec(`INSERT INTO deployment_backups
            (deployment_id, backup_id, source_volume, source_database, policy, consistency, created_at, updated_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
			deploymentID, declaration.ID, declaration.SourceVolume, declaration.SourceDatabase,
			declaration.Policy, declaration.Consistency, now(), now()); err != nil {
			return err
		}
	}
	return nil
}

// checkDatabaseCoverage completes the exact-coverage rule for imported
// databases. The document proves on its own that a `database` declaration names
// a declared import and covers it at most once; only the producer's export type
// decides which imports are databases, so the missing half is checked here,
// where the resolved declarations are visible, inside the accepting
// transaction.
func checkDatabaseCoverage(q querier, deploymentID int64, declared []BackupDeclaration) error {
	covered := map[string]string{}
	for _, backup := range declared {
		if backup.SourceDatabase != "" {
			covered[backup.SourceDatabase] = backup.ID
		}
	}
	rows, err := q.Query(`SELECT local.secret_id, COALESCE(producer.type, '')
        FROM secret_declarations local
        LEFT JOIN deployments pd
            ON pd.name = substr(local.import_id, 12, instr(substr(local.import_id, 12), '/') - 1)
        LEFT JOIN secret_declarations producer
            ON producer.deployment_id = pd.id
            AND producer.secret_id = substr(local.import_id, 12 + instr(substr(local.import_id, 12), '/'))
        WHERE local.deployment_id = ? AND local.source = ?
        ORDER BY local.secret_id`, deploymentID, SecretSourceImport)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var alias, producerType string
		if err := rows.Scan(&alias, &producerType); err != nil {
			return err
		}
		backup, hasCoverage := covered[alias]
		isDatabase := producerType == SecretTypeDatabaseCredentials
		switch {
		case isDatabase && !hasCoverage:
			return fmt.Errorf("imported database %q has no `database` backup declaration; declare a policy or `policy: none`: %w",
				alias, ErrDatabaseCoverage)
		case !isDatabase && hasCoverage:
			return fmt.Errorf("backup %q covers %q, which does not import a database capability: %w",
				backup, alias, ErrDatabaseCoverage)
		}
		delete(covered, alias)
	}
	if err := rows.Err(); err != nil {
		return err
	}
	for _, alias := range sortedAliases(covered) {
		return fmt.Errorf("backup %q covers %q, which is not an imported database capability: %w",
			covered[alias], alias, ErrDatabaseCoverage)
	}
	return nil
}

func sortedAliases(covered map[string]string) []string {
	out := make([]string, 0, len(covered))
	for alias := range covered {
		out = append(out, alias)
	}
	sort.Strings(out)
	return out
}

// CountExecutableBackupCoverage reports how many declarations archive through
// the fleet backup module, which refuses retirement while any remain.
func (s *Store) CountExecutableBackupCoverage() (int, error) {
	var count int
	err := s.db.QueryRow(`SELECT COUNT(*) FROM deployment_backups WHERE policy != ?`,
		contract.PolicyNone).Scan(&count)
	return count, err
}
