package recovery

import (
	"bufio"
	"errors"
	"os"
	"strings"
	"syscall"
)

const tmpfsMagic = 0x01021994

// requireMemoryBacked refuses a workspace that is not on a tmpfs: plaintext
// must never reach the overlay or a host-visible disk.
func requireMemoryBacked(dir string) error {
	var fs syscall.Statfs_t
	if err := syscall.Statfs(dir, &fs); err != nil {
		return err
	}
	if uint32(fs.Type) != tmpfsMagic {
		return errors.New("is not on a memory-backed (tmpfs) filesystem")
	}
	return nil
}

func workspaceCapacity(dir string) (WorkspaceCapacity, error) {
	var fs syscall.Statfs_t
	if err := syscall.Statfs(dir, &fs); err != nil {
		return WorkspaceCapacity{}, err
	}
	blockSize := uint64(fs.Bsize)
	return WorkspaceCapacity{
		TotalBytes:     fs.Blocks * blockSize,
		AvailableBytes: fs.Bavail * blockSize,
	}, nil
}

func ownedByCaller(info os.FileInfo) bool {
	stat, ok := info.Sys().(*syscall.Stat_t)
	return ok && int(stat.Uid) == os.Geteuid()
}

// requireNoSwap refuses to work while any swap device or file is active:
// tmpfs pages can be swapped, so an active swap would let plaintext reach a
// disk that outlives the VM. The image ships with swap.target masked; this
// makes every ceremony command fail closed if that invariant is ever absent.
func requireNoSwap(path string) error {
	file, err := os.Open(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	defer file.Close()
	scanner := bufio.NewScanner(file)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "Filename") {
			continue
		}
		return errors.New("swap is active (" + strings.Fields(line)[0] + "); plaintext must never be swappable to disk")
	}
	return scanner.Err()
}
