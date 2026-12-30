package store

import (
	"database/sql"
	"errors"
	"fmt"
)

type CredentialBinding struct {
	Deployment      string
	Name            string
	Binding         string
	Owner           string
	TargetID        string
	ExecutorID      string
	State           string
	ConsumerUnit    string
	ConsumerService string
	ConsumerTarget  string
}

func replaceCredentialBindings(tx *sql.Tx, deploymentID int64, declared []CredentialBinding) error {
	rows, err := tx.Query(`SELECT name, binding, owner, target_id, executor_id, state,
		consumer_unit, consumer_service, consumer_target
		FROM credential_bindings WHERE deployment_id = ?`, deploymentID)
	if err != nil {
		return err
	}
	existing := map[string]CredentialBinding{}
	for rows.Next() {
		var binding CredentialBinding
		if err := rows.Scan(&binding.Name, &binding.Binding, &binding.Owner, &binding.TargetID, &binding.ExecutorID,
			&binding.State, &binding.ConsumerUnit, &binding.ConsumerService, &binding.ConsumerTarget); err != nil {
			rows.Close()
			return err
		}
		existing[binding.Name] = binding
	}
	if err := rows.Close(); err != nil {
		return err
	}
	seen := map[string]bool{}
	for _, binding := range declared {
		if seen[binding.Name] {
			return fmt.Errorf("credential %q is declared more than once", binding.Name)
		}
		seen[binding.Name] = true
		if previous, ok := existing[binding.Name]; ok &&
			(previous.Binding != binding.Binding || previous.Owner != binding.Owner ||
				previous.TargetID != binding.TargetID || previous.ExecutorID != binding.ExecutorID ||
				previous.ConsumerUnit != binding.ConsumerUnit || previous.ConsumerService != binding.ConsumerService ||
				previous.ConsumerTarget != binding.ConsumerTarget) {
			return fmt.Errorf("credential %q cannot change binding, owner or executor; remove its existing identity first", binding.Name)
		}
		if _, err := tx.Exec(`INSERT INTO credential_bindings
			(deployment_id, name, binding, owner, target_id, executor_id, state,
			 consumer_unit, consumer_service, consumer_target)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
			ON CONFLICT (deployment_id, name) DO UPDATE SET state = excluded.state`,
			deploymentID, binding.Name, binding.Binding, binding.Owner, binding.TargetID, binding.ExecutorID, binding.State,
			binding.ConsumerUnit, binding.ConsumerService, binding.ConsumerTarget); err != nil {
			if isUnique(err) {
				return fmt.Errorf("credential %s/%s/%s already has an authoritative declaration", binding.TargetID, binding.ExecutorID, binding.Binding)
			}
			return err
		}
	}
	for name, binding := range existing {
		if seen[name] {
			continue
		}
		if binding.State == InstallationActive {
			return fmt.Errorf("credential %q is active; retire it before removal", name)
		}
		var phase string
		err := tx.QueryRow(`SELECT phase FROM ssh_subject_bindings
			WHERE target_id = ? AND executor_id = ? AND binding = ?`,
			binding.TargetID, binding.ExecutorID, binding.Binding).Scan(&phase)
		if err == nil && phase != "removed" {
			return fmt.Errorf("credential %q is not removed from its executor yet", name)
		}
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		if _, err := tx.Exec(`DELETE FROM credential_bindings WHERE deployment_id = ? AND name = ?`, deploymentID, name); err != nil {
			return err
		}
	}
	return nil
}

func (s *Store) CredentialBindings() ([]CredentialBinding, error) {
	rows, err := s.db.Query(`SELECT d.name, c.name, c.binding, c.owner, c.target_id, c.executor_id, c.state,
		c.consumer_unit, c.consumer_service, c.consumer_target
		FROM credential_bindings c JOIN deployments d ON d.id = c.deployment_id
		ORDER BY d.name, c.name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []CredentialBinding
	for rows.Next() {
		var binding CredentialBinding
		if err := rows.Scan(&binding.Deployment, &binding.Name, &binding.Binding, &binding.Owner,
			&binding.TargetID, &binding.ExecutorID, &binding.State, &binding.ConsumerUnit,
			&binding.ConsumerService, &binding.ConsumerTarget); err != nil {
			return nil, err
		}
		out = append(out, binding)
	}
	return out, rows.Err()
}

func (s *Store) CredentialBindingsOf(deployment string) ([]CredentialBinding, error) {
	rows, err := s.db.Query(`SELECT d.name, c.name, c.binding, c.owner, c.target_id, c.executor_id, c.state,
		c.consumer_unit, c.consumer_service, c.consumer_target
		FROM credential_bindings c JOIN deployments d ON d.id = c.deployment_id
		WHERE d.name = ? ORDER BY c.name`, deployment)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []CredentialBinding
	for rows.Next() {
		var binding CredentialBinding
		if err := rows.Scan(&binding.Deployment, &binding.Name, &binding.Binding, &binding.Owner,
			&binding.TargetID, &binding.ExecutorID, &binding.State, &binding.ConsumerUnit,
			&binding.ConsumerService, &binding.ConsumerTarget); err != nil {
			return nil, err
		}
		out = append(out, binding)
	}
	return out, rows.Err()
}

func (s *Store) CredentialMounts(deployment, unit string) ([]CredentialBinding, error) {
	rows, err := s.db.Query(`SELECT d.name, c.name, c.binding, c.owner, c.target_id, c.executor_id, c.state,
		c.consumer_unit, c.consumer_service, c.consumer_target
		FROM credential_bindings c JOIN deployments d ON d.id = c.deployment_id
		WHERE d.name = ? AND c.consumer_unit = ? AND c.state = 'active' ORDER BY c.name`, deployment, unit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []CredentialBinding
	for rows.Next() {
		var binding CredentialBinding
		if err := rows.Scan(&binding.Deployment, &binding.Name, &binding.Binding, &binding.Owner,
			&binding.TargetID, &binding.ExecutorID, &binding.State, &binding.ConsumerUnit,
			&binding.ConsumerService, &binding.ConsumerTarget); err != nil {
			return nil, err
		}
		out = append(out, binding)
	}
	return out, rows.Err()
}

func (s *Store) CredentialBindingFor(targetID, executorID, binding string) (CredentialBinding, bool, error) {
	var result CredentialBinding
	err := s.db.QueryRow(`SELECT d.name, c.name, c.binding, c.owner, c.target_id, c.executor_id, c.state,
		c.consumer_unit, c.consumer_service, c.consumer_target
		FROM credential_bindings c JOIN deployments d ON d.id = c.deployment_id
		WHERE c.target_id = ? AND c.executor_id = ? AND c.binding = ?`, targetID, executorID, binding).
		Scan(&result.Deployment, &result.Name, &result.Binding, &result.Owner, &result.TargetID,
			&result.ExecutorID, &result.State, &result.ConsumerUnit, &result.ConsumerService, &result.ConsumerTarget)
	if errors.Is(err, sql.ErrNoRows) {
		return CredentialBinding{}, false, nil
	}
	return result, err == nil, err
}
