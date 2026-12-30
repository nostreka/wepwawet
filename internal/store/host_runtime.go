package store

import (
	"errors"
	"strings"
)

const (
	HostRuntimeFamily  = "wepwawet-runtime"
	HostRuntimeVariant = "linux-amd64"
	HostRuntimeVendor  = "nostreka/wepwawet"
)

// PromoteHostRuntime records one operator-verified managed-host release. The
// source commit is its immutable version; an exact repeat is idempotent and
// does not move an older release back to the stream head.
func (s *Store) PromoteHostRuntime(revision, digest string, size int64) (GenericArtifact, bool, error) {
	if !lowerHex(revision, 40) || !strings.HasPrefix(digest, "sha256:") ||
		!lowerHex(strings.TrimPrefix(digest, "sha256:"), 64) || size <= 0 {
		return GenericArtifact{}, false, errors.New("host runtime needs a full source commit, SHA-256 digest and positive size")
	}
	return s.insertArtifact(GenericArtifact{
		Family: HostRuntimeFamily, Version: revision, Variant: HostRuntimeVariant,
		Origin: OriginExternalImport, Digest: digest, Size: size, Vendor: HostRuntimeVendor,
	})
}

func lowerHex(value string, length int) bool {
	if len(value) != length {
		return false
	}
	for _, char := range value {
		if (char < '0' || char > '9') && (char < 'a' || char > 'f') {
			return false
		}
	}
	return true
}

// CurrentHostRuntime returns the newest promoted managed-host runtime.
func (s *Store) CurrentHostRuntime() (GenericArtifact, error) {
	return scanGenericArtifact(s.db.QueryRow(genericArtifactSelect+`
		WHERE family = ? AND variant = ?
		ORDER BY ordinal DESC, id DESC LIMIT 1`, HostRuntimeFamily, HostRuntimeVariant))
}

// PinHostRuntime captures the current runtime for one durable operation. A
// repeated key returns its original selection even after another promotion.
func (s *Store) PinHostRuntime(key string) (GenericArtifact, error) {
	if strings.TrimSpace(key) == "" {
		return GenericArtifact{}, errors.New("host runtime pin key is required")
	}
	tx, err := s.db.Begin()
	if err != nil {
		return GenericArtifact{}, err
	}
	defer tx.Rollback()
	if _, err := tx.Exec(`INSERT OR IGNORE INTO host_runtime_pins (pin_key, artifact_id)
		SELECT ?, id FROM generic_artifacts
		WHERE family = ? AND variant = ?
		ORDER BY ordinal DESC, id DESC LIMIT 1`, key, HostRuntimeFamily, HostRuntimeVariant); err != nil {
		return GenericArtifact{}, err
	}
	artifact, err := scanGenericArtifact(tx.QueryRow(genericArtifactSelect+`
		JOIN host_runtime_pins pin ON pin.artifact_id = generic_artifacts.id
		WHERE pin.pin_key = ?`, key))
	if err != nil {
		return GenericArtifact{}, err
	}
	return artifact, tx.Commit()
}

// HostRuntimePin returns the exact runtime already captured by an operation.
func (s *Store) HostRuntimePin(key string) (GenericArtifact, error) {
	if strings.TrimSpace(key) == "" {
		return GenericArtifact{}, errors.New("host runtime pin key is required")
	}
	return scanGenericArtifact(s.db.QueryRow(genericArtifactSelect+`
		JOIN host_runtime_pins pin ON pin.artifact_id = generic_artifacts.id
		WHERE pin.pin_key = ?`, key))
}

// ReleaseHostRuntime releases one operation's retention pin. It is idempotent
// so terminal cleanup can be retried safely.
func (s *Store) ReleaseHostRuntime(key string) error {
	if strings.TrimSpace(key) == "" {
		return errors.New("host runtime pin key is required")
	}
	_, err := s.db.Exec(`DELETE FROM host_runtime_pins WHERE pin_key = ?`, key)
	return err
}

// pruneHostRuntimePins repairs cleanup interrupted after an operation reached
// its durable terminal state. Active operations keep their exact selection.
func (s *Store) pruneHostRuntimePins() error {
	_, err := s.db.Exec(`DELETE FROM host_runtime_pins
		WHERE (pin_key LIKE 'platform-apply/%' AND EXISTS (
			SELECT 1 FROM platform_operations op
			WHERE 'platform-apply/' || op.id = pin_key AND op.status != 'running'))
		OR (pin_key LIKE 'platform-replacement/%' AND NOT EXISTS (
			SELECT 1 FROM platform_host_replacements replacement
			WHERE 'platform-replacement/' || replacement.resource = pin_key))
		OR (pin_key LIKE 'platform-reconcile/%' AND NOT EXISTS (
			SELECT 1 FROM platform_resources resource
			WHERE 'platform-reconcile/' || resource.kind || '/' || resource.name = pin_key
			AND resource.desired_state = 'active' AND resource.live_state = 'active'))`)
	return err
}
