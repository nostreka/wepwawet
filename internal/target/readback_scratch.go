package target

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const BackupScratchRetention = 48 * time.Hour

// BackupScratchResult describes only local ownership/lifecycle. It makes no
// assertion about live service health or remote snapshot retention.
type BackupScratchResult struct {
	Point, Destination, State string
}

// MaintainBackupScratch is a root-local operation using the broker's read-back
// lock. Only an unchanged, receipted completed tree is disposable.
// A hold is explicit, exclusive and has no age limit: the consumer that took it
// releases it after use.
func MaintainBackupScratch(cfg BrokerConfig, action, destination, point string) ([]BackupScratchResult, error) {
	if action != "cleanup" && action != "hold" && action != "release" {
		return nil, errors.New("scratch action must be cleanup, hold or release")
	}
	if action == "cleanup" {
		if destination != "" || point != "" {
			return nil, errors.New("cleanup takes no point or destination")
		}
	} else if !ValidDestination(destination) || !runIDRE.MatchString(point) {
		return nil, errors.New("hold and release need one recorded point and destination")
	}
	cfg = cfg.withDefaults()
	release, err := lockBroker(readbackLock(cfg.LockPath))
	if err != nil {
		return nil, errors.New("the read-back lock is held; retry after its operation finishes")
	}
	defer release()
	if validateBrokerRoot(cfg.ReceiptRoot) != nil || validateBrokerRoot(cfg.ScratchRoot) != nil {
		return nil, errors.New("the root-owned receipt or scratch directory is unusable")
	}
	ctx, cancel := context.WithTimeout(context.Background(), brokerTimeout)
	defer cancel()
	if action != "cleanup" {
		receipt, found, err := readReadbackReceipt(cfg, destination, point)
		if err != nil || !found {
			return nil, errors.New("the completed read-back receipt is missing or unusable")
		}
		if action == "hold" {
			// One flag records the hold, so only one consumer can own it: a
			// second one would drop the first one's protection on release.
			if receipt.Held {
				return nil, errors.New("the read-back tree already has a hold; its consumer must release it first")
			}
			path, _ := scratchPath(cfg.ScratchRoot, destination, point)
			if !receipt.describes(ctx, path) {
				return nil, errors.New("the completed read-back tree is missing or changed; it cannot be held")
			}
		}
		receipt.Held = action == "hold"
		if err := writeReadbackReceipt(cfg, receipt); err != nil {
			return nil, errors.New("the scratch hold could not be recorded")
		}
		state := "released"
		if receipt.Held {
			state = "held"
		}
		return []BackupScratchResult{{Point: point, Destination: destination, State: state}}, nil
	}
	entries, err := os.ReadDir(cfg.ReceiptRoot)
	if err != nil {
		return nil, errors.New("the completed read-back receipts cannot be listed")
	}
	var results []BackupScratchResult
	for _, entry := range entries {
		if err := ctx.Err(); err != nil {
			return results, errors.New("scratch cleanup reached its bounded deadline")
		}
		for _, destination := range Destinations {
			name := strings.TrimPrefix(entry.Name(), "readback-"+destination+"-")
			point := strings.TrimSuffix(name, ".json")
			if name == entry.Name() || !strings.HasSuffix(name, ".json") || !runIDRE.MatchString(point) {
				continue
			}
			result := BackupScratchResult{Point: point, Destination: destination, State: "unusable-receipt"}
			receipt, found, err := readReadbackReceipt(cfg, destination, point)
			if err == nil && found {
				result.State = cleanupReadbackTree(ctx, cfg, receipt)
			}
			results = append(results, result)
		}
	}
	return results, nil
}

func cleanupReadbackTree(ctx context.Context, cfg BrokerConfig, receipt readbackReceipt) string {
	if receipt.Held {
		return "held"
	}
	completed, err := time.Parse(time.RFC3339Nano, receipt.Result.CompletedAt)
	if err != nil || cfg.Now().Before(completed.Add(BackupScratchRetention)) {
		return "retained"
	}
	path, err := scratchPath(cfg.ScratchRoot, receipt.Request.Destination, receipt.Request.Point)
	if err != nil {
		return "unusable-tree"
	}
	if err := validateBrokerRoot(filepath.Dir(path)); err != nil {
		return "unusable-tree"
	}
	if _, err := os.Lstat(path); os.IsNotExist(err) {
		return "absent"
	}
	if !receipt.describes(ctx, path) {
		return "changed-tree"
	}
	if err := os.RemoveAll(path); err != nil {
		return "cleanup-failed"
	}
	// Keep the receipt as historical identity only. Every replay checks the
	// actual tree, so its deletion cannot masquerade as current reproduction.
	return "removed"
}
