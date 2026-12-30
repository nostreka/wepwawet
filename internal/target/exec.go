package target

import (
	"errors"
	"os"
	"path/filepath"
)

const (
	// OpNoop is a typed no-side-effect success.
	OpNoop = "proof.noop"
	// OpMarker creates one local marker file and never a second one.
	OpMarker = "proof.marker"
	// OpFail is a typed failure with no external side effect.
	OpFail = "proof.fail"
)

// ErrUnknownOp is returned for a type this daemon does not implement.
var ErrUnknownOp = errors.New("unknown operation type")

// Execute runs a typed built-in. Marker creation is itself idempotent so a
// crash between the effect and the journal finish cannot double-apply.
func Execute(stateDir, typ, operationID, payload string) (status, result string, err error) {
	switch typ {
	case OpNoop:
		return statusSucceeded, encodeResult(map[string]any{"ok": true}), nil
	case OpMarker:
		path := filepath.Join(stateDir, "proof.marker")
		if err := os.MkdirAll(stateDir, 0o700); err != nil {
			return statusFailed, encodeResult(map[string]string{"error": err.Error()}), nil
		}
		if _, err := os.Stat(path); err == nil {
			return statusSucceeded, encodeResult(map[string]any{"path": path, "existed": true}), nil
		}
		if err := os.WriteFile(path, []byte(operationID+"\n"), 0o600); err != nil {
			return statusFailed, encodeResult(map[string]string{"error": err.Error()}), nil
		}
		return statusSucceeded, encodeResult(map[string]any{"path": path, "existed": false}), nil
	case OpFail:
		return statusFailed, encodeResult(map[string]string{"reason": "proof.fail"}), nil
	default:
		return "", "", ErrUnknownOp
	}
}
