//go:build !linux

package recovery

import (
	"errors"
	"os"
)

// The ceremony runs only inside the Linux recovery image; other hosts run the
// launcher, never the workspace.
func requireMemoryBacked(string) error {
	return errors.New("the recovery workspace exists only inside the recovery image")
}

func workspaceCapacity(string) (WorkspaceCapacity, error) {
	return WorkspaceCapacity{}, errors.New("the recovery workspace exists only inside the recovery image")
}

func ownedByCaller(os.FileInfo) bool { return false }

func requireNoSwap(string) error { return nil }
