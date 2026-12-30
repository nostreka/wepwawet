package store

import (
	"database/sql"
	"errors"
	"fmt"
)

// AdoptInstallationImport initializes a private supplied password from an
// existing unit grant. Keep network I/O outside the SQLite writer lock, then
// recheck authorization before making generation 1 visible to executors.
func (s *Store) AdoptInstallationImport(deployment, revision, alias, destination string, generation int, adopt func(Grant) error) error {
	check := func(q querier) (int64, Grant, error) {
		return installationAdoption(q, deployment, revision, alias, destination, generation)
	}
	snapshot, err := s.beginRead()
	if err != nil {
		return err
	}
	id, grant, err := check(snapshot)
	snapshot.Rollback()
	if err != nil {
		return err
	}
	if err := adopt(grant); err != nil {
		return err
	}
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	current, confirmed, err := check(tx)
	if err != nil {
		return err
	}
	if current != id || confirmed != grant {
		return errors.New("installation import changed during adoption")
	}
	_, err = tx.Exec(`INSERT INTO secret_instances
		(deployment_id, secret_id, scope, unit, authority_version, created_at, updated_at)
		VALUES (?, ?, ?, '', 1, ?, ?) ON CONFLICT (deployment_id, secret_id, unit) DO NOTHING`,
		id, destination, ScopeDeployment, now(), now())
	if err != nil {
		return err
	}
	return tx.Commit()
}

func installationAdoption(q querier, deployment, revision, alias, destination string, generation int) (int64, Grant, error) {
	var id int64
	grant := Grant{ConsumerDeployment: deployment, ConsumerAlias: alias, State: GrantActive}
	err := q.QueryRow(`SELECT d.id, p.name, g.producer_secret_id, g.producer_unit
		FROM deployments d JOIN deployment_revisions r ON r.id = d.desired_revision_id
		JOIN secret_grants g ON g.consumer_deployment_id = d.id
		JOIN deployments p ON p.id = g.producer_deployment_id
		JOIN secret_declarations src ON src.deployment_id = d.id AND src.secret_id = g.consumer_alias
		JOIN secret_instances i ON i.deployment_id = p.id AND i.secret_id = g.producer_secret_id AND i.unit = g.producer_unit
		JOIN secret_declarations dst ON dst.deployment_id = d.id AND dst.secret_id = ?
		WHERE d.name = ? AND r.commit_sha = ? AND g.consumer_alias = ? AND g.state = ?
		AND src.type = 'password' AND src.state = 'active' AND g.producer_unit <> ''
		AND i.authority_version = ? AND i.live_version = i.authority_version
		AND dst.source = 'supplied' AND dst.state = 'active' AND dst.export_locality IS NULL
		AND NOT EXISTS (SELECT 1 FROM secret_instances WHERE deployment_id = d.id AND secret_id = dst.secret_id AND authority_version <> 1)
		AND NOT EXISTS (SELECT 1 FROM secret_rotations WHERE deployment = p.name
			AND secret_id = g.producer_secret_id AND status <> ?)`,
		destination, deployment, revision, alias, GrantActive, generation, RotationSucceeded).
		Scan(&id, &grant.ProducerDeployment, &grant.ProducerSecret, &grant.ProducerUnit)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, Grant{}, errors.New("expected the accepted revision, a live unit password import at the requested generation, and a private supplied destination")
	}
	if err != nil {
		return 0, Grant{}, err
	}
	if err := refuseReservedInstance(q, id, destination, ""); err != nil {
		return 0, Grant{}, err
	}
	// A declared source alone is insufficient. Every recipient must already
	// hold this generation on the same target and executor, under a retained alias.
	var total, eligible int
	err = q.QueryRow(`SELECT COUNT(*), COUNT(*) FILTER (WHERE i.state = 'active' AND EXISTS (
		SELECT 1 FROM json_each(i.requested_secrets) old JOIN json_each(l.live_secrets) held ON held.key = old.key
		WHERE old.value = ? AND json_extract(held.value, '$.secret') = old.value
		AND json_extract(held.value, '$.generation') = ?))
		FROM installations i LEFT JOIN installation_secrets l ON l.deployment = ? AND l.installation = i.name
		AND l.target_id = i.target_id AND l.executor_id = i.executor_id
		WHERE i.deployment_id = ? AND ? IN (SELECT value FROM json_each(i.requested_secrets))`,
		alias, generation, deployment, id, destination).Scan(&total, &eligible)
	if err != nil {
		return 0, Grant{}, err
	}
	if total == 0 || total != eligible {
		return 0, Grant{}, fmt.Errorf("only %d of %d destination installations hold the requested import generation", eligible, total)
	}
	return id, grant, nil
}
