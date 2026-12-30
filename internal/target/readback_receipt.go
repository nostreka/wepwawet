package target

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"time"
)

// The operation's original journal receipt fixes the work budget. Transport
// and systemd allow only a small margin for the final sanitized answer.
const readbackResponseMargin = time.Minute

type readbackReceipt struct {
	Request BackupRequest  `json:"request"`
	Result  ReadbackResult `json:"result"`
	// TreeStateSHA256 fingerprints the tree without its file contents. Receipts
	// written before it carry TreeSHA256, which includes them, instead.
	TreeStateSHA256 string `json:"tree_state_sha256,omitempty"`
	TreeSHA256      string `json:"tree_sha256,omitempty"`
	Held            bool   `json:"held,omitempty"`
}

// describes reports whether the tree at path is still the one this receipt was
// written for.
func (r readbackReceipt) describes(ctx context.Context, path string) bool {
	want, contents := r.TreeStateSHA256, false
	if want == "" {
		want, contents = r.TreeSHA256, true
	}
	digest, err := fingerprintReadbackTree(ctx, path, contents)
	return err == nil && digest == want
}

func readbackReceiptPath(cfg BrokerConfig, destination, point string) string {
	return filepath.Join(cfg.ReceiptRoot, "readback-"+destination+"-"+point+".json")
}

func readReadbackReceipt(cfg BrokerConfig, destination, point string) (readbackReceipt, bool, error) {
	path := readbackReceiptPath(cfg, destination, point)
	info, err := os.Lstat(path)
	if os.IsNotExist(err) {
		return readbackReceipt{}, false, nil
	}
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0o600 {
		return readbackReceipt{}, false, errors.New("the read-back receipt is unusable")
	}
	if isBrokerHomePath(path) {
		stat, ok := info.Sys().(*syscall.Stat_t)
		if !ok || stat.Uid != 0 {
			return readbackReceipt{}, false, errors.New("the read-back receipt is not root-owned")
		}
	}
	body, err := os.ReadFile(path)
	if err != nil || len(body) > brokerAnswerLimit {
		return readbackReceipt{}, false, errors.New("the read-back receipt cannot be read")
	}
	var receipt readbackReceipt
	if decodeStrict(string(body), &receipt) != nil ||
		receipt.Request.Destination != destination || receipt.Request.Point != point ||
		ValidateReadbackResult(receipt.Result, receipt.Request) != nil ||
		receipt.Result.Outcome != statusSucceeded || !digestRE.MatchString(receipt.TreeStateSHA256+receipt.TreeSHA256) ||
		!runIDRE.MatchString(receipt.Request.Operation) || !validTimestamp(receipt.Request.Deadline) {
		return readbackReceipt{}, false, errors.New("the read-back receipt does not match its request")
	}
	return receipt, true, nil
}

// Persist before replying, just like capture receipts. There is no separate
// recovery schema: the receipt is useful only while its exact tree validates.
func writeReadbackReceipt(cfg BrokerConfig, receipt readbackReceipt) error {
	body, err := json.Marshal(receipt)
	if err != nil || len(body) > brokerAnswerLimit {
		return errors.New("the read-back receipt cannot be encoded")
	}
	file, err := os.CreateTemp(cfg.ReceiptRoot, ".readback-receipt-")
	if err != nil {
		return err
	}
	defer os.Remove(file.Name())
	if _, err = file.Write(append(body, '\n')); err == nil {
		err = file.Sync()
	}
	closeErr := file.Close()
	if err != nil {
		return err
	}
	if closeErr != nil {
		return closeErr
	}
	if err := os.Rename(file.Name(), readbackReceiptPath(cfg, receipt.Request.Destination, receipt.Request.Point)); err != nil {
		return err
	}
	dir, err := os.Open(cfg.ReceiptRoot)
	if err != nil {
		return err
	}
	defer dir.Close()
	return dir.Sync()
}

// fingerprintReadbackTree covers every entry's name, size, modification time,
// ownership and filesystem identity, so an edited or replaced recovery input
// does not match. Kopia authenticated the contents while it restored them;
// reading them all again only serves receipts that recorded them. Symlinks are
// recorded without following them; mounts are refused.
func fingerprintReadbackTree(ctx context.Context, path string, contents bool) (string, error) {
	// The containing broker directory is root-owned and private. The leaf
	// itself retains archived ownership/permissions (for example postgres),
	// so treating it as a broker root would reject valid application points.
	if err := validateBrokerRoot(filepath.Dir(path)); err != nil {
		return "", err
	}
	info, err := os.Lstat(path)
	if err != nil {
		return "", err
	}
	if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return "", errors.New("the materialized tree is not a regular directory")
	}
	if err := refuseReadbackMounts(path); err != nil {
		return "", err
	}
	root, err := os.OpenRoot(path)
	if err != nil {
		return "", err
	}
	defer root.Close()
	hash := sha256.New()
	encoder := json.NewEncoder(hash)
	err = fs.WalkDir(root.FS(), ".", func(name string, entry fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		info, err := root.Lstat(name)
		if err != nil {
			return err
		}
		stat, ok := info.Sys().(*syscall.Stat_t)
		if !ok {
			return errors.New("the materialized tree has no filesystem identity")
		}
		var content string
		switch {
		case info.Mode().IsRegular():
			if !contents {
				break
			}
			file, err := root.Open(name)
			if err != nil {
				return err
			}
			fileHash := sha256.New()
			_, err = io.Copy(fileHash, &readbackContextReader{ctx: ctx, reader: file})
			closeErr := file.Close()
			if err != nil {
				return err
			}
			if closeErr != nil {
				return closeErr
			}
			content = hex.EncodeToString(fileHash.Sum(nil))
		case info.Mode()&os.ModeSymlink != 0:
			content, err = root.Readlink(name)
			if err != nil {
				return err
			}
		case info.IsDir():
		default:
			return errors.New("the materialized tree has an unsupported filesystem entry")
		}
		return encoder.Encode(struct {
			Name           string
			Mode           uint32
			Size, Modified int64
			Device, Inode  uint64
			UID, GID       uint32
			Content        string
		}{name, uint32(info.Mode()), info.Size(), info.ModTime().UnixNano(),
			uint64(stat.Dev), uint64(stat.Ino), stat.Uid, stat.Gid, content})
	})
	if err != nil {
		return "", err
	}
	return hex.EncodeToString(hash.Sum(nil)), nil
}

type readbackContextReader struct {
	ctx    context.Context
	reader io.Reader
}

func (r *readbackContextReader) Read(data []byte) (int, error) {
	if err := r.ctx.Err(); err != nil {
		return 0, err
	}
	return r.reader.Read(data)
}

// removeFailedReadbackTree owns only the directory created by this broker
// invocation. A replacement, symlink or mounted tree belongs to inspection,
// not automatic deletion. RemoveAll never follows symlinks inside the leaf.
func removeFailedReadbackTree(path string, owned os.FileInfo) error {
	if err := validateBrokerRoot(filepath.Dir(path)); err != nil {
		return err
	}
	current, err := os.Lstat(path)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil || !current.IsDir() || current.Mode()&os.ModeSymlink != 0 || !os.SameFile(owned, current) {
		return errors.New("the failed read-back leaf no longer has its original identity")
	}
	if err := refuseReadbackMounts(path); err != nil {
		return err
	}
	return os.RemoveAll(path)
}

// Same-device bind mounts can point at live volumes, so device numbers alone
// are insufficient. The owning broker runs on Linux; other build targets
// retain the filesystem checks but have no Linux mount table.
func refuseReadbackMounts(path string) error {
	if runtime.GOOS != "linux" {
		return nil
	}
	body, err := os.ReadFile("/proc/self/mountinfo")
	if err != nil {
		return errors.New("the scratch mount boundary cannot be checked")
	}
	unescape := strings.NewReplacer(`\040`, " ", `\011`, "\t", `\012`, "\n", `\134`, `\`)
	for _, line := range strings.Split(string(body), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 5 {
			continue
		}
		mount := unescape.Replace(fields[4])
		if mount == path || strings.HasPrefix(mount, path+string(os.PathSeparator)) {
			return errors.New("the materialized tree contains a mounted filesystem")
		}
	}
	return nil
}
