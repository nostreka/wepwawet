package store

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"syscall"
)

var ErrPlatformMutationBusy = errors.New("platform mutation is already running")

// LockPlatformMutation holds execution across provider calls without keeping a
// SQLite transaction open. Every operator process and the background host
// reconciler share this lock. Closing the file (or process exit) releases it;
// the durable operation remains available for an ordinary retry after a crash.
func (s *Store) LockPlatformMutation() (*os.File, error) {
	return s.lockDatabaseFile("platform", syscall.LOCK_EX, ErrPlatformMutationBusy)
}

func (s *Store) lockDatabaseFile(scope string, mode int, busy error) (*os.File, error) {
	var path string
	if err := s.db.QueryRow(`SELECT file FROM pragma_database_list WHERE name = 'main'`).Scan(&path); err != nil {
		return nil, err
	}
	path, err := filepath.EvalSymlinks(path)
	if err != nil {
		return nil, fmt.Errorf("resolve %s database: %w", scope, err)
	}
	file, err := os.OpenFile(path+"."+scope+".lock", os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return nil, fmt.Errorf("open %s execution lock: %w", scope, err)
	}
	if err := syscall.Flock(int(file.Fd()), mode|syscall.LOCK_NB); err != nil {
		file.Close()
		if errors.Is(err, syscall.EWOULDBLOCK) {
			return nil, busy
		}
		return nil, fmt.Errorf("lock %s execution: %w", scope, err)
	}
	return file, nil
}

// LockIssuerPolicy serializes the CLI and machine API's read/replace of one target ACL.
func (s *Store) LockIssuerPolicy(targetID string) (*os.File, error) {
	return s.lockDatabaseFile(fmt.Sprintf("issuer-%x", targetID), syscall.LOCK_EX, ErrBusy)
}
