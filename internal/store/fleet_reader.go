package store

import (
	"database/sql"
	"fmt"
)

// FleetReader is one deployment granted the read-only fleet projection through
// one of its own declared secrets. The credential itself is never stored here.
type FleetReader struct {
	Deployment string
	Secret     string
	GrantedAt  string
}

// GrantFleetReader records that deployment may read the fleet view with the
// value of its declared secret. The declaration must be an active generated
// deployment-scoped password of the desired revision, because that is the only
// value Wepwawet can both deliver to the consumer and verify on request.
// Granting again replaces the previous secret selection.
func (s *Store) GrantFleetReader(deployment, secret string) error {
	deploymentID, err := s.verifiableSecret(deployment, secret)
	if err != nil {
		return err
	}
	_, err = s.db.Exec(`INSERT INTO fleet_readers (deployment_id, secret_id, granted_at) VALUES (?, ?, ?)
		ON CONFLICT (deployment_id) DO UPDATE SET secret_id = excluded.secret_id, granted_at = excluded.granted_at`,
		deploymentID, secret, now())
	return err
}

// verifiableSecret returns the deployment's ID when secret is one Wepwawet can
// both deliver to it and verify on request.
func (s *Store) verifiableSecret(deployment, secret string) (int64, error) {
	repository, err := s.RepositoryByDeployment(deployment)
	if err != nil {
		return 0, err
	}
	declarations, err := secretDeclarations(s.db, repository.DeploymentID)
	if err != nil {
		return 0, err
	}
	for _, declaration := range declarations {
		if declaration.SecretID != secret {
			continue
		}
		if declaration.Source != SecretSourceGenerated || declaration.Type != SecretTypePassword ||
			declaration.Scope != ScopeDeployment || declaration.State != SecretActive {
			return 0, fmt.Errorf("secret %s of %s must be an active generated deployment-scoped password", secret, deployment)
		}
		return repository.DeploymentID, nil
	}
	return 0, fmt.Errorf("secret %s is not declared by %s", secret, deployment)
}

// RevokeFleetReader withdraws the deployment's fleet read grant.
func (s *Store) RevokeFleetReader(deployment string) error {
	result, err := s.db.Exec(`DELETE FROM fleet_readers WHERE deployment_id = (SELECT id FROM deployments WHERE name = ?)`, deployment)
	if err != nil {
		return err
	}
	affected, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if affected == 0 {
		return ErrNotFound
	}
	return nil
}

// FleetReaders lists the grants whose secret is still an active declaration.
// A grant whose declaration was retired or removed no longer authenticates.
func (s *Store) FleetReaders() ([]FleetReader, error) {
	rows, err := s.db.Query(`SELECT d.name, r.secret_id, r.granted_at
		FROM fleet_readers r
		JOIN deployments d ON d.id = r.deployment_id
		JOIN secret_declarations sd ON sd.deployment_id = r.deployment_id AND sd.secret_id = r.secret_id
		WHERE sd.state = ? AND sd.source = ? AND sd.scope = ? AND sd.type = ?
		ORDER BY d.name`, SecretActive, SecretSourceGenerated, ScopeDeployment, SecretTypePassword)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []FleetReader
	for rows.Next() {
		var reader FleetReader
		if err := rows.Scan(&reader.Deployment, &reader.Secret, &reader.GrantedAt); err != nil {
			return nil, err
		}
		out = append(out, reader)
	}
	return out, rows.Err()
}

func nullTime(value sql.NullString) *string {
	if !value.Valid || value.String == "" {
		return nil
	}
	return &value.String
}
