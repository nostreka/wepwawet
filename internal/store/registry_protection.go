package store

import (
	"database/sql"
	"encoding/json"
	"errors"

	"github.com/nostreka/wepwawet/internal/backuppolicy"
)

// ForgeBackupSource is the platform source whose target holds the forge and its
// package registry.
const ForgeBackupSource = "onedev-state"

// RegistryProtection is what registry retention must know before it deletes a
// package version. It reports facts with their times; how old a fact may be and
// which hosts must be present is the retention job's own policy.
type RegistryProtection struct {
	ObservedAt string `json:"observed_at"`
	// Pins are the images of every deployment's accepted revision, and Promotions
	// those of promotions that have not become an accepted revision yet. A
	// detached deployment has no accepted revision and keeps its pins as history.
	Pins       []string `json:"pins"`
	Promotions []string `json:"promotions"`
	// ComposeTargets run at least one active Compose unit.
	ComposeTargets     []string `json:"compose_targets"`
	RetiredDeployments []string `json:"retired_deployments"`
	// Containers holds, by target, the references of all containers.
	Containers map[string]ContainerImages `json:"containers"`
	// BackupStartedAt is the start of the newest forge backup that succeeded at
	// both Mnemosyne destinations, or "" when there is none.
	BackupStartedAt string `json:"backup_started_at"`
}

// ContainerImages is one host's authenticated container inventory.
type ContainerImages struct {
	ObservedAt string   `json:"observed_at"`
	Images     []string `json:"images"`
}

// RecordContainerImages replaces the container inventory of one target.
func (s *Store) RecordContainerImages(targetID string, images []string) error {
	if images == nil {
		images = []string{}
	}
	raw, err := json.Marshal(images)
	if err != nil {
		return err
	}
	_, err = s.db.Exec(`UPDATE targets SET container_images = ?, container_images_at = ? WHERE id = ?`,
		string(raw), now(), targetID)
	return err
}

// RegistryProtection reads one consistent snapshot for the target that backs up
// the forge.
func (s *Store) RegistryProtection(forgeTarget string) (RegistryProtection, error) {
	tx, err := s.db.Begin()
	if err != nil {
		return RegistryProtection{}, err
	}
	defer tx.Rollback()
	view := RegistryProtection{ObservedAt: now(), Containers: map[string]ContainerImages{}}
	for _, list := range []struct {
		into  *[]string
		query string
		args  []any
	}{
		{&view.Pins, `SELECT DISTINCT pin.package_path || '@' || pin.digest
			FROM deployment_artifact_pins pin JOIN deployments d ON d.id = pin.deployment_id
			WHERE d.desired_revision_id IS NOT NULL ORDER BY 1`, nil},
		{&view.Promotions, `SELECT DISTINCT package_path || '@' || digest FROM product_artifacts
			WHERE promotion_state IN (?, ?, ?) ORDER BY 1`, []any{PromotionOpen, PromotionAutoMerge, PromotionMerged}},
		{&view.ComposeTargets, `SELECT DISTINCT target FROM units
			WHERE runtime = 'compose' AND state = 'active' ORDER BY 1`, nil},
		{&view.RetiredDeployments, `SELECT d.name FROM deployments d JOIN units u ON u.deployment_id = d.id
			GROUP BY d.name HAVING min(u.state = 'retired') = 1 ORDER BY 1`, nil},
	} {
		if *list.into, err = stringColumn(tx, list.query, list.args...); err != nil {
			return RegistryProtection{}, err
		}
	}
	rows, err := tx.Query(`SELECT id, container_images, container_images_at FROM targets
		WHERE container_images IS NOT NULL AND revoked_at IS NULL`)
	if err != nil {
		return RegistryProtection{}, err
	}
	defer rows.Close()
	for rows.Next() {
		var id, raw string
		var inventory ContainerImages
		if err := rows.Scan(&id, &raw, &inventory.ObservedAt); err != nil {
			return RegistryProtection{}, err
		}
		if err := json.Unmarshal([]byte(raw), &inventory.Images); err != nil {
			return RegistryProtection{}, err
		}
		view.Containers[id] = inventory
	}
	if err := rows.Err(); err != nil {
		return RegistryProtection{}, err
	}
	err = tx.QueryRow(`SELECT p.started_at FROM backup_points p
		WHERE p.source = ? AND p.target_id = ? AND p.synthetic = 0 AND p.outcome = 'succeeded'
		AND (SELECT COUNT(DISTINCT d.destination) FROM backup_point_destinations d
			WHERE d.point_id = p.point_id AND d.outcome = 'succeeded' AND d.destination IN (?, ?)) = 2
		ORDER BY p.started_at DESC LIMIT 1`, ForgeBackupSource, forgeTarget,
		backuppolicy.DestinationMnemosyneSFTP, backuppolicy.DestinationMnemosyneB2).Scan(&view.BackupStartedAt)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return RegistryProtection{}, err
	}
	return view, nil
}

func stringColumn(tx *sql.Tx, query string, args ...any) ([]string, error) {
	rows, err := tx.Query(query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []string{}
	for rows.Next() {
		var value string
		if err := rows.Scan(&value); err != nil {
			return nil, err
		}
		out = append(out, value)
	}
	return out, rows.Err()
}
