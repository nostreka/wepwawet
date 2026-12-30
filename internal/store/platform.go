package store

import (
	"database/sql"
	"encoding/json"
	"errors"
)

// PlatformSecret is the value-free catalog of one platform-owned secret.
type PlatformSecret struct {
	SecretID         string
	AuthorityVersion int
}

// PlatformSecretTarget is one target's materialized generation of a platform secret.
type PlatformSecretTarget struct {
	TargetID    string
	SecretID    string
	LiveVersion sql.NullInt64
}

// GlobalSecretBinding is one value-free workload materialization of a
// platform-owned secret.
type GlobalSecretBinding struct {
	Deployment       string
	Unit             string
	Alias            string
	SecretID         string
	AuthorityVersion int
	LiveVersion      sql.NullInt64
}

// ActiveActivation is the last bundle a currently active unit proved healthy.
// Failed forward activations do not replace it, so global-secret rotation can
// safely replay the live workload instead of activating pending desired state.
type ActiveActivation struct {
	Deployment string
	Unit       string
	TargetID   string
	Payload    string
}

// RegistryCredential is the value-free OneDev identity behind the global
// private-registry login. Provisioning is durable so an interrupted takeover
// resumes the same token instead of minting another one.
type RegistryCredential struct {
	SecretID     string
	ForgeTokenID int64
	TokenName    string
	State        string
}

const (
	RegistryCredentialProvisioning = "provisioning"
	RegistryCredentialActive       = "active"
)

// RecordPlatformSecret upserts the catalog entry for a platform-owned secret.
func (s *Store) RecordPlatformSecret(secretID string, version int) error {
	_, err := s.db.Exec(`INSERT INTO platform_secrets
        (secret_id, authority_version, created_at, updated_at)
        VALUES (?, ?, ?, ?)
        ON CONFLICT (secret_id) DO UPDATE SET
            authority_version = excluded.authority_version,
            updated_at = excluded.updated_at`,
		secretID, version, now(), now())
	return err
}

// PlatformSecretOf returns the catalog entry of one platform-owned secret.
func (s *Store) PlatformSecretOf(secretID string) (PlatformSecret, error) {
	var out PlatformSecret
	err := s.db.QueryRow(`SELECT secret_id, authority_version FROM platform_secrets
        WHERE secret_id = ?`, secretID).Scan(&out.SecretID, &out.AuthorityVersion)
	if errors.Is(err, sql.ErrNoRows) {
		return PlatformSecret{}, ErrNotFound
	}
	return out, err
}

// RecordGlobalSecretBinding records the generation a unit's next activation
// will materialize. It never receives the value.
func (s *Store) RecordGlobalSecretBinding(deploymentID int64, unit, alias, secretID string, version int) error {
	_, err := s.db.Exec(`INSERT INTO global_secret_unit_bindings
        (deployment_id, unit, alias, global_secret_id, authority_version, created_at, updated_at)
        VALUES (?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT (deployment_id, unit, alias) DO UPDATE SET
			live_version = CASE
				WHEN global_secret_unit_bindings.global_secret_id = excluded.global_secret_id
				THEN global_secret_unit_bindings.live_version
				ELSE NULL
			END,
            global_secret_id = excluded.global_secret_id,
            authority_version = excluded.authority_version,
            updated_at = excluded.updated_at`,
		deploymentID, unit, alias, secretID, version, now(), now())
	return err
}

// GlobalSecretBindings returns every unit that has prepared or materialized a
// platform credential, ordered for stable operator status.
func (s *Store) GlobalSecretBindings(secretID string) ([]GlobalSecretBinding, error) {
	rows, err := s.db.Query(`SELECT d.name, b.unit, b.alias, b.global_secret_id,
        b.authority_version, b.live_version
        FROM global_secret_unit_bindings b
        JOIN deployments d ON d.id = b.deployment_id
        WHERE b.global_secret_id = ? ORDER BY d.name, b.unit, b.alias`, secretID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []GlobalSecretBinding
	for rows.Next() {
		var binding GlobalSecretBinding
		if err := rows.Scan(&binding.Deployment, &binding.Unit, &binding.Alias,
			&binding.SecretID, &binding.AuthorityVersion, &binding.LiveVersion); err != nil {
			return nil, err
		}
		out = append(out, binding)
	}
	return out, rows.Err()
}

// ActiveGlobalSecretConsumers returns the last successful activation of every
// active unit whose proven bundle consumes secretID. Values never enter these
// payloads; they carry only authority identities and generations.
func (s *Store) ActiveGlobalSecretConsumers(secretID string) ([]ActiveActivation, error) {
	rows, err := s.db.Query(`SELECT d.name, u.name, u.target,
        (SELECT step.payload FROM operations operation
         JOIN steps step ON step.operation_id = operation.id
         WHERE operation.type = 'unit.activate' AND operation.status = 'succeeded'
           AND step.deployment = d.name AND step.unit = u.name
         ORDER BY operation.created_at DESC, operation.id DESC LIMIT 1)
        FROM units u JOIN deployments d ON d.id = u.deployment_id
        WHERE u.state = 'active'
        ORDER BY d.name, u.name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []ActiveActivation
	for rows.Next() {
		var activation ActiveActivation
		var payload sql.NullString
		if err := rows.Scan(&activation.Deployment, &activation.Unit, &activation.TargetID, &payload); err != nil {
			return nil, err
		}
		if !payload.Valid || payload.String == "" {
			continue
		}
		var body struct {
			Secrets []struct {
				GlobalSecret string `json:"global_secret"`
			} `json:"secrets"`
		}
		if err := json.Unmarshal([]byte(payload.String), &body); err != nil {
			return nil, err
		}
		uses := false
		for _, binding := range body.Secrets {
			if binding.GlobalSecret == secretID {
				uses = true
				break
			}
		}
		if !uses {
			continue
		}
		activation.Payload = payload.String
		out = append(out, activation)
	}
	return out, rows.Err()
}

// RecordRegistryCredential records a newly issued OneDev token before its
// value replaces an adopted registry login in the authority.
func (s *Store) RecordRegistryCredential(secretID string, tokenID int64, name string) error {
	_, err := s.db.Exec(`INSERT INTO registry_credentials
        (secret_id, forge_token_id, token_name, state, created_at, updated_at)
        VALUES (?, ?, ?, ?, ?, ?)`, secretID, tokenID, name,
		RegistryCredentialProvisioning, now(), now())
	return err
}

// ReplaceRegistryToken points an unfinished registry credential at the token
// minted in place of one whose value was lost.
func (s *Store) ReplaceRegistryToken(secretID string, tokenID int64) error {
	result, err := s.db.Exec(`UPDATE registry_credentials SET forge_token_id = ?, updated_at = ?
        WHERE secret_id = ? AND state = ?`, tokenID, now(), secretID, RegistryCredentialProvisioning)
	if err != nil {
		return err
	}
	return oneRow(result)
}

// RegistryCredentialOf returns the value-free managed registry identity.
func (s *Store) RegistryCredentialOf(secretID string) (RegistryCredential, error) {
	var out RegistryCredential
	err := s.db.QueryRow(`SELECT secret_id, forge_token_id, token_name, state
        FROM registry_credentials WHERE secret_id = ?`, secretID).
		Scan(&out.SecretID, &out.ForgeTokenID, &out.TokenName, &out.State)
	if errors.Is(err, sql.ErrNoRows) {
		return RegistryCredential{}, ErrNotFound
	}
	return out, err
}

// ActivateRegistryCredential marks the token authoritative after its login is
// the recorded global secret generation.
func (s *Store) ActivateRegistryCredential(secretID string) error {
	result, err := s.db.Exec(`UPDATE registry_credentials SET state = ?, updated_at = ?
        WHERE secret_id = ?`, RegistryCredentialActive, now(), secretID)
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

// PlatformSecretTargets returns every target's live generation of one platform secret.
func (s *Store) PlatformSecretTargets(secretID string) ([]PlatformSecretTarget, error) {
	rows, err := s.db.Query(`SELECT target_id, secret_id, live_version FROM platform_secret_targets
        WHERE secret_id = ? ORDER BY target_id`, secretID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []PlatformSecretTarget
	for rows.Next() {
		var row PlatformSecretTarget
		if err := rows.Scan(&row.TargetID, &row.SecretID, &row.LiveVersion); err != nil {
			return nil, err
		}
		out = append(out, row)
	}
	return out, rows.Err()
}

func stampPlatformSecretLive(tx *sql.Tx, targetID, secretID string, version int) error {
	_, err := tx.Exec(`INSERT INTO platform_secret_targets
        (target_id, secret_id, live_version, created_at, updated_at)
        VALUES (?, ?, ?, ?, ?)
        ON CONFLICT (target_id, secret_id) DO UPDATE SET
            live_version = excluded.live_version,
            updated_at = excluded.updated_at`,
		targetID, secretID, version, now(), now())
	return err
}
