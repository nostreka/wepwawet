package store

import (
	"errors"
	"os"
	"syscall"
)

// The generic artifact registry keeps its bytes in the blob store and its
// records in this database, so a publication and the retention sweep each span
// two systems that cannot commit together. This lock is what makes the pair
// atomic against the other side. It is a file lock beside the database, like
// the repository and platform execution locks, because the operator CLI
// publishes and sweeps from its own process.

// ErrArtifactRegistryBusy refuses a registry mutation while the other half of
// the byte/metadata pair is running.
var ErrArtifactRegistryBusy = errors.New("artifact publication or retention is running; retry when it finishes")

// LockArtifactPublication holds shared exclusion against retention. A publisher
// holds it from the first byte it streams until its record is committed, so the
// sweep cannot release bytes a record is about to name. Publishers are shared
// holders and do not serialize one another.
func (s *Store) LockArtifactPublication() (*os.File, error) {
	return s.lockDatabaseFile("artifact", syscall.LOCK_SH, ErrArtifactRegistryBusy)
}

// LockArtifactRetention excludes every publisher for the whole sweep, so no
// digest can gain a reference between the unreferenced read and the byte
// deletion that acts on it.
func (s *Store) LockArtifactRetention() (*os.File, error) {
	return s.lockDatabaseFile("artifact", syscall.LOCK_EX, ErrArtifactRegistryBusy)
}
