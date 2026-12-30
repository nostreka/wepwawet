package store

import (
	"database/sql"
	"errors"
	"maps"
	"slices"
	"time"

	"github.com/nostreka/wepwawet/internal/contract"
)

// RevisionRecord is one submitted deployment revision.
type RevisionRecord struct {
	CommitSHA string
	Valid     bool
}

// RevisionHistory lists a deployment's submitted revisions, oldest first.
func (s *Store) RevisionHistory(deploymentID int64) ([]RevisionRecord, error) {
	rows, err := s.db.Query(`SELECT commit_sha, validation_status = 'valid' FROM deployment_revisions
		WHERE deployment_id = ? ORDER BY julianday(submitted_at), id`, deploymentID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []RevisionRecord
	for rows.Next() {
		var record RevisionRecord
		if err := rows.Scan(&record.CommitSHA, &record.Valid); err != nil {
			return nil, err
		}
		out = append(out, record)
	}
	return out, rows.Err()
}

// PublicationsBySource lists the registry artifacts one product commit built.
func (s *Store) PublicationsBySource(repositoryID int64, sourceCommit string) ([]GenericArtifact, error) {
	rows, err := s.db.Query(genericArtifactSelect+` WHERE repository_id = ? AND source_commit = ? AND origin = ?
		ORDER BY family, variant, id`, repositoryID, sourceCommit, OriginRepositoryBuild)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []GenericArtifact
	for rows.Next() {
		artifact, err := scanGenericArtifact(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, artifact)
	}
	return out, rows.Err()
}

// InstallationDelivery compares one active installation with what it resolves
// to now, using the executor's last report.
type InstallationDelivery struct {
	Resolution InstallationResolution
	// Installed means that the recorded selection is the resolved one, and
	// Selected that the executor last saw exactly that selection on disk.
	Installed, Selected bool
	// Observation is current, stale or absent.
	Observation string
	Connected   bool
	Failed      bool
	// SecretsDelivered means that the executor holds exactly the requested
	// aliases, whatever their generation.
	SecretsDelivered bool
}

func (s *Store) InstallationDelivery(deployment, name string) (InstallationDelivery, error) {
	resolution, err := s.ResolveInstallation(deployment, name)
	if err != nil {
		return InstallationDelivery{}, err
	}
	i, moment := resolution.Installation, time.Now().UTC()
	delivery := InstallationDelivery{Resolution: resolution, Observation: observation(i.ObservedAt, moment),
		Connected: connected(i.ExecutorLastSeenAt, moment)}
	if resolution.Blocker != "" {
		return delivery, nil
	}
	delivery.Installed = i.LiveVersion == i.DesiredVersion && i.LiveDigest == i.DesiredDigest &&
		i.LiveSourceCommit == i.DesiredSourceCommit && i.LiveBindingDigest == i.DesiredBindingDigest
	delivery.Selected = i.SelectedVersion == i.DesiredVersion && i.ObservedDigest == i.DesiredDigest &&
		i.ObservedSourceCommit == i.DesiredSourceCommit && i.ObservedBindingDigest == i.DesiredBindingDigest
	if delivery.Failed, err = s.selectionFailedAt(i, i.DesiredVersion); err != nil {
		return delivery, err
	}
	aliases, err := s.HeldInstallationSecrets(deployment, name)
	if err != nil {
		return delivery, err
	}
	delivery.SecretsDelivered = maps.Equal(aliases, i.RequestedSecrets)
	return delivery, nil
}

// HeldInstallationSecrets maps every alias an executor still holds for one
// installation, declared or not, to its secret.
func (s *Store) HeldInstallationSecrets(deployment, name string) (map[string]string, error) {
	rows, err := s.InstallationSecrets()
	if err != nil {
		return nil, err
	}
	aliases := map[string]string{}
	for _, row := range rows {
		if row.Deployment == deployment && row.Installation == name {
			for alias, secret := range row.LiveSecrets {
				aliases[alias] = secret.Secret
			}
		}
	}
	return aliases, nil
}

// BindingDelivery is the recorded state of one credential on one executor.
type BindingDelivery struct {
	// Requested means that an active declaration still asks for it.
	Requested bool
	// Usable means that the executor holds the current credential, and Held
	// that no completed removal is recorded for it.
	Usable, Held bool
	// Failed means that it expired or that its last delivery or removal failed
	// and will not be repeated by itself.
	Failed    bool
	Connected bool
}

// BindingDelivery reads a credential that installations and standalone
// declarations of any deployment can share. A non-empty owner must match.
func (s *Store) BindingDelivery(targetID, executorID, name, owner string) (BindingDelivery, error) {
	var delivery BindingDelivery
	executor, err := s.ExecutorByID(targetID, executorID)
	if err != nil && !errors.Is(err, ErrNotFound) {
		return delivery, err
	}
	moment := time.Now().UTC()
	delivery.Connected = err == nil && connected(executor.LastSeenAt, moment)

	installations, err := s.InstallationsOfExecutor(targetID, executorID)
	if err != nil {
		return delivery, err
	}
	delivery.Requested = slices.ContainsFunc(installations, func(i Installation) bool {
		return i.State == InstallationActive && slices.Contains(i.RequestedBindings, name)
	})
	credential, found, err := s.CredentialBindingFor(targetID, executorID, name)
	if err != nil {
		return delivery, err
	}
	delivery.Requested = delivery.Requested || found && credential.State == InstallationActive

	var types [2]string
	var current any
	var field string
	if name == contract.BindingSSHInfraAdmin || name == contract.BindingSSHComputerUse || name == contract.BindingSSHPersonal {
		binding, err := s.SSHSubjectBinding(targetID, executorID, name)
		if errors.Is(err, ErrNotFound) {
			return delivery, nil
		}
		if err != nil {
			return delivery, err
		}
		delivery.Held = binding.Phase != "removed"
		delivery.Usable = binding.Usable(moment) && (owner == "" || binding.Owner == owner)
		delivery.Failed = binding.State(moment) == "failed"
		types = [2]string{OpSSHCredentialMaterialize, OpSSHCredentialRemove}
		field, current = "$.policy_digest", binding.DesiredPolicyDigest
	} else {
		binding, err := s.SubjectBinding(targetID, executorID, name)
		if errors.Is(err, ErrNotFound) {
			return delivery, nil
		}
		if err != nil {
			return delivery, err
		}
		delivery.Held = !binding.RemovedAt.Valid
		delivery.Usable = binding.ExactlyLive()
		types = [2]string{OpSubjectBindingMaterialize, OpSubjectBindingRemove}
		field, current = "$.generation", binding.AuthorityVersion
	}
	if delivery.Usable || delivery.Failed || !delivery.Held {
		return delivery, nil
	}
	var status string
	err = s.db.QueryRow(`SELECT o.status FROM operations o JOIN steps st ON st.operation_id = o.id
		WHERE o.target_id = ? AND o.executor_id = ? AND o.type IN (?, ?) AND json_valid(st.payload)
		AND json_extract(st.payload, '$.binding') = ? AND json_extract(st.payload, ?) = ?
		ORDER BY julianday(o.created_at) DESC, o.created_at DESC LIMIT 1`,
		targetID, executorID, types[0], types[1], name, field, current).Scan(&status)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return delivery, err
	}
	delivery.Failed = status == StatusFailed
	return delivery, nil
}
