package apppackage

import (
	"context"
	"errors"
	"fmt"
	"os/exec"
	"path/filepath"
	"slices"
	"time"
)

func runPackageRestart(ctx context.Context, root, version, action string) error {
	directory := RevisionDir(root, version)
	receipt, err := readRevisionReceipt(directory)
	if err != nil {
		return err
	}
	// The trusted package owns its process-specific lifecycle. This is a path
	// to a verified executable, never a deployment-supplied shell expression.
	if err := requirePayloadExecutable(directory, receipt.Manifest.Restart); err != nil {
		return err
	}
	command := exec.CommandContext(ctx, filepath.Join(directory, filepath.FromSlash(receipt.Manifest.Restart)), action)
	command.Dir = directory
	// Package output can contain application data; only the exit status is
	// included in the operation result.
	if err := command.Run(); err != nil {
		var exit *exec.ExitError
		if action == "status" && errors.As(err, &exit) && exit.ExitCode() == 3 {
			return errApplicationClosed
		}
		return fmt.Errorf("package restart executable: %w", err)
	}
	return nil
}

func waitForRunningRevision(ctx context.Context, root, version string) error {
	ticker := time.NewTicker(200 * time.Millisecond)
	defer ticker.Stop()
	for {
		running, err := observeRunning(root)
		if err != nil {
			return err
		}
		if slices.Contains(running, version) {
			return nil
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("selected revision %s did not become running: %w", version, ctx.Err())
		case <-ticker.C:
		}
	}
}
