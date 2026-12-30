package store

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"sort"

	"github.com/nostreka/wepwawet/internal/sshpolicy"
)

// SSHPolicyCatalog is the selected value-free fleet client policy.
type SSHPolicyCatalog struct {
	Revision        int
	ContentDigest   string
	SourceRevision  string
	AppliedAt       string
	HostAuthorities sshpolicy.HostAuthorities
	// MaintenanceObserver is nil when the selected policy publishes none.
	MaintenanceObserver *sshpolicy.MaintenanceObserver
	Hosts               map[string]sshpolicy.Host
}

// Names returns sorted host ids.
func (c SSHPolicyCatalog) Names() []string {
	names := make([]string, 0, len(c.Hosts))
	for name := range c.Hosts {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}

// Document returns the executable policy content selected by the store.
func (c SSHPolicyCatalog) Document() sshpolicy.Document {
	return sshpolicy.Document{Revision: c.Revision, HostAuthorities: c.HostAuthorities,
		MaintenanceObserver: c.MaintenanceObserver, Hosts: c.Hosts}
}

// SSHPolicyCatalog returns the selected catalog, or ErrNotFound when absent.
func (s *Store) SSHPolicyCatalog() (SSHPolicyCatalog, error) {
	var catalog SSHPolicyCatalog
	var raw string
	var observer sshpolicy.MaintenanceObserver
	err := s.db.QueryRow(`SELECT revision, content_digest, source_revision, applied_at,
		offline_host_ca, online_host_ca, maintenance_observer_sha256, maintenance_observer_base64, policy_json
		FROM ssh_policy_catalog WHERE id = 1`).
		Scan(&catalog.Revision, &catalog.ContentDigest, &catalog.SourceRevision, &catalog.AppliedAt,
			&catalog.HostAuthorities.Offline, &catalog.HostAuthorities.WepwawetOnline,
			&observer.SHA256, &observer.ContentBase64, &raw)
	if errors.Is(err, sql.ErrNoRows) {
		return SSHPolicyCatalog{}, ErrNotFound
	}
	if err != nil {
		return SSHPolicyCatalog{}, err
	}
	if err := json.Unmarshal([]byte(raw), &catalog.Hosts); err != nil {
		return SSHPolicyCatalog{}, err
	}
	if observer.SHA256 != "" {
		catalog.MaintenanceObserver = &observer
	}
	return catalog, nil
}

// ApplySSHPolicyCatalog atomically selects a complete policy. Returns
// idempotent=true when the executable content is already selected.
func (s *Store) ApplySSHPolicyCatalog(doc sshpolicy.Document, sourceRevision string) (idempotent bool, err error) {
	if err := sshpolicy.ValidSourceRevision(sourceRevision); err != nil {
		return false, err
	}
	if err := doc.Validate(); err != nil {
		return false, err
	}
	digest := doc.Digest()
	tx, err := s.db.Begin()
	if err != nil {
		return false, err
	}
	defer tx.Rollback()

	var currentRevision int
	var currentDigest, currentSource string
	err = tx.QueryRow(`SELECT revision, content_digest, source_revision
		FROM ssh_policy_catalog WHERE id = 1`).
		Scan(&currentRevision, &currentDigest, &currentSource)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		// First apply.
	case err != nil:
		return false, err
	default:
		if sourceRevision == currentSource && digest != currentDigest {
			return false, fmt.Errorf("%w: source commit already applied with different content", sshpolicy.ErrConflict)
		}
		switch {
		case doc.Revision < currentRevision:
			return false, fmt.Errorf("%w: active=%d offered=%d", sshpolicy.ErrDowngrade, currentRevision, doc.Revision)
		case doc.Revision == currentRevision && digest != currentDigest:
			return false, fmt.Errorf("%w: revision %d", sshpolicy.ErrConflict, doc.Revision)
		case digest == currentDigest:
			return true, tx.Commit()
		}
	}

	raw, err := json.Marshal(doc.Hosts)
	if err != nil {
		return false, err
	}
	observer := sshpolicy.MaintenanceObserver{}
	if doc.MaintenanceObserver != nil {
		observer = *doc.MaintenanceObserver
	}
	if _, err := tx.Exec(`INSERT INTO ssh_policy_catalog
		(id, revision, content_digest, source_revision, applied_at, offline_host_ca, online_host_ca,
		 maintenance_observer_sha256, maintenance_observer_base64, policy_json)
		VALUES (1, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(id) DO UPDATE SET
			revision = excluded.revision,
			content_digest = excluded.content_digest,
			source_revision = excluded.source_revision,
			applied_at = excluded.applied_at,
			offline_host_ca = excluded.offline_host_ca,
			online_host_ca = excluded.online_host_ca,
			maintenance_observer_sha256 = excluded.maintenance_observer_sha256,
			maintenance_observer_base64 = excluded.maintenance_observer_base64,
			policy_json = excluded.policy_json`,
		doc.Revision, digest, sourceRevision, now(), doc.HostAuthorities.Offline,
		doc.HostAuthorities.WepwawetOnline, observer.SHA256, observer.ContentBase64, string(raw)); err != nil {
		return false, err
	}
	return false, tx.Commit()
}
