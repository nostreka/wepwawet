// Package operationfailure supplies closed, value-free execution diagnostics.
package operationfailure

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"syscall"
)

var ErrCodexInstallerUnavailable = errors.New("Codex plugin installer is not available")

// Result retains the existing private error receipt while adding a closed
// diagnosis. Operator readback must validate both fields and never echo Error.
type Result struct {
	Error  string `json:"error"`
	Stage  string `json:"error_stage"`
	Reason string `json:"error_reason"`
}

func FromError(stage string, err error) Result {
	return Result{Error: err.Error(), Stage: stage, Reason: reason(err)}
}

func ValidStage(stage string) bool {
	switch stage {
	case "service-grant-prepare", "database-prepare", "service-grant-reconcile",
		"credential-commit", "schedule-reconcile", "agent-install", "public-tls-recovery":
		return true
	}
	return false
}

func ValidReason(reason string) bool {
	switch reason {
	case "codex-installer-unavailable", "permission-denied", "file-not-found",
		"disk-full", "deadline-exceeded", "executable-unavailable":
		return true
	}
	return false
}

func reason(err error) string {
	switch {
	case errors.Is(err, ErrCodexInstallerUnavailable):
		return "codex-installer-unavailable"
	case errors.Is(err, os.ErrPermission):
		return "permission-denied"
	case errors.Is(err, exec.ErrNotFound):
		return "executable-unavailable"
	case errors.Is(err, os.ErrNotExist):
		return "file-not-found"
	case errors.Is(err, syscall.ENOSPC):
		return "disk-full"
	case errors.Is(err, context.DeadlineExceeded):
		return "deadline-exceeded"
	}
	return ""
}
