package store

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"syscall"

	"github.com/nostreka/wepwawet/internal/identity"
)

var (
	ErrRepositoryUnbinding = errors.New("repository unbind is pending; retry repository unbind")
	ErrRepositoryUseBusy   = errors.New("repository use or unbind is running; retry when it finishes")
)

// LockRepositoryUse holds shared exclusion against remote unbind revocation.
// Credential handoffs and artifact publication hold it across provider calls;
// store writers also take it, so a stale caller cannot introduce a dependency.
// Shared holders do not serialize one another. A pending unbind remains refused
// after its process exits; other repositories remain usable between attempts.
func (s *Store) LockRepositoryUse(repositoryIDs ...int64) (*os.File, error) {
	guard, err := s.lockDatabaseFile("repository", syscall.LOCK_SH, ErrRepositoryUseBusy)
	if err != nil {
		return nil, err
	}
	for _, id := range repositoryIDs {
		if err := checkRepositoryUse(s.db, id); err != nil {
			guard.Close()
			return nil, err
		}
	}
	return guard, nil
}

// LockRepositoryBinding also refuses a new deployment child of a product whose
// unbind was interrupted, including the same rename cases as the unbind guard.
func (s *Store) LockRepositoryBinding(forge, path string, projectID int64) (*os.File, error) {
	guard, err := s.LockRepositoryUse()
	if err != nil {
		return nil, err
	}
	if err := checkRepositoryBinding(s.db, forge, path, projectID); err != nil {
		guard.Close()
		return nil, err
	}
	return guard, nil
}

func checkRepositoryUse(q querier, id int64) error {
	var started string
	err := q.QueryRow(`SELECT unbinding_at FROM repositories WHERE id = ?`, id).Scan(&started)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrNotFound
	}
	if err != nil {
		return err
	}
	if started != "" {
		return ErrRepositoryUnbinding
	}
	return nil
}

func checkRepositoryBinding(q querier, forge, path string, projectID int64) error {
	repositories, err := listRepositories(q)
	if err != nil {
		return err
	}
	candidate := Repository{Forge: forge, ProjectPath: path, ProjectID: projectID}
	for _, repository := range repositories {
		if repository.UnbindingAt == "" {
			continue
		}
		if repository.Forge == forge && (repository.ProjectID == projectID || repository.ProjectPath == path) ||
			deploymentChildOf(q, repository, candidate) {
			return fmt.Errorf("%s: %w", repository.ProjectPath, ErrRepositoryUnbinding)
		}
	}
	return nil
}

// BeginRepositoryUnbind checks eligibility and durably excludes new use before
// any remote revocation. The returned exclusive lock must stay open until the
// attempt finishes. No SQLite transaction is held during provider calls. On a
// crash the OS releases the lock, but only another unbind can finish this row.
func (s *Store) BeginRepositoryUnbind(forge, path string) (Repository, *os.File, error) {
	guard, err := s.lockDatabaseFile("repository", syscall.LOCK_EX, ErrRepositoryUseBusy)
	if err != nil {
		return Repository{}, nil, err
	}
	repository, err := s.reserveRepositoryUnbind(forge, path)
	if err != nil {
		guard.Close()
		return Repository{}, nil, err
	}
	return repository, guard, nil
}

func (s *Store) reserveRepositoryUnbind(forge, path string) (Repository, error) {
	tx, err := s.db.Begin()
	if err != nil {
		return Repository{}, err
	}
	defer tx.Rollback()
	repository, err := repositoryByPath(tx, forge, path)
	if err != nil {
		return Repository{}, err
	}
	if err := checkUnbind(tx, repository.ID); err != nil {
		return Repository{}, err
	}
	if repository.UnbindingAt == "" {
		repository.UnbindingAt = now()
		if _, err := tx.Exec(`UPDATE repositories SET unbinding_at = ? WHERE id = ?`, repository.UnbindingAt, repository.ID); err != nil {
			return Repository{}, err
		}
	}
	return repository, tx.Commit()
}

// Queueing and reserving unbind check each other in their writing transaction,
// so a prepared lifecycle operation cannot enter after its repository retires.
func checkUnbindingOperation(q querier, payload string) error {
	var ref struct {
		Deployment string `json:"deployment"`
	}
	if json.Unmarshal([]byte(payload), &ref) != nil || ref.Deployment == "" {
		return nil
	}
	rows, err := q.Query(`SELECT project_path FROM repositories WHERE unbinding_at <> ''`)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var path string
		if err := rows.Scan(&path); err != nil {
			return err
		}
		if !identity.IsDeploymentChild(path) {
			path = identity.DeploymentPath(path)
		}
		if _, deployment, err := identity.DeploymentFor(path); err == nil && deployment == ref.Deployment {
			return ErrRepositoryUnbinding
		}
	}
	return rows.Err()
}
