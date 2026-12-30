package target

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"os"
	"path/filepath"
	"time"
)

// runBackupCapture is the unprivileged target side of one closed capture
// exchange. It carries logical identities and the platform-compiled
// destination set, never a repository location, credential, binary or path.
// The point is the operation or scheduled event itself, so an exchange a
// target restart interrupted resumes under the same point and the broker
// answers it from its receipt once the original root process has finished.
func runBackupCapture(ctx context.Context, stateDir, socket, payload, point, kind string,
	dial func(string) (net.Conn, error)) (status, result string, err error) {
	request, err := captureRequest(payload, point, kind)
	if err != nil {
		return "", "", err
	}
	started := time.Now().UTC().Format(time.RFC3339)
	fail := func(category, message string) (string, string, error) {
		return encodeCaptureFailure(request, started, category, message)
	}
	if needsActivationRecord(request.Consistency) {
		dir := filepath.Join(stateDir, "units", request.Deployment, request.Unit)
		definition, err := readHealthDefinition(dir, request.Deployment, request.Unit)
		if err != nil {
			return fail(CategoryOwnership, "the unit activation record could not be read")
		}
		request.Containers = definition.Containers
	}
	raw, err := exchangeBroker(ctx, socket, request, dial)
	if errors.Is(err, errBrokerUnavailable) {
		return fail(CategoryBroker, "the backup broker is unavailable")
	}
	if err != nil {
		return "", "", err
	}
	var answer BackupResult
	if decodeStrict(string(raw), &answer) != nil || ValidateBackupResult(answer, request) != nil {
		return fail(CategoryBroker, "the backup broker returned an unusable result")
	}
	if answer.Outcome != statusSucceeded && answer.Category == CategoryLock {
		return "", "", errBrokerRetry
	}
	body, err := json.Marshal(answer)
	if err != nil {
		return fail(CategoryBroker, "the backup result could not be encoded")
	}
	return answer.Outcome, string(body), nil
}

func runBackupRestore(socket, payload string,
	dial func(string) (net.Conn, error)) (status, result string, err error) {
	request, err := restoreRequest(payload)
	if err != nil {
		return "", "", err
	}
	started := time.Now().UTC().Format(time.RFC3339)
	fail := func(category, message string) (string, string, error) {
		return encodeRestoreFailure(request, started, category, message)
	}
	raw, err := exchangeRaw(socket, request, dial)
	if err != nil {
		return fail(CategoryBroker, "the backup broker is unavailable")
	}
	var answer RestoreResult
	if decodeStrict(string(raw), &answer) != nil || ValidateRestoreResult(answer, request) != nil {
		return fail(CategoryBroker, "the backup broker returned an unusable result")
	}
	body, err := json.Marshal(answer)
	if err != nil {
		return fail(CategoryBroker, "the restore result could not be encoded")
	}
	return answer.Outcome, string(body), nil
}

// RunBackupReadback asks the root broker to read one recorded point back from
// exactly one destination into bounded scratch space. A broker transport
// interrupted by target shutdown is retryable: central redelivers the same
// operation and the broker answers from its own state.
func RunBackupReadback(ctx context.Context, socket, payload, operationID string, deadline time.Time,
	dial func(string) (net.Conn, error)) (status, result string, err error) {
	request, err := readbackRequest(payload)
	if err != nil {
		return "", "", err
	}
	started := time.Now().UTC().Format(time.RFC3339)
	fail := func(category, message string) (string, string, error) {
		return encodeReadbackFailure(request, started, category, message)
	}
	if !runIDRE.MatchString(operationID) || deadline.IsZero() {
		return "", "", errors.New("the read-back operation has no original deadline")
	}
	request.Operation = operationID
	request.Deadline = deadline.UTC().Format(time.RFC3339Nano)
	if ctx.Err() != nil {
		return "", "", ctx.Err()
	}
	until := deadline.Add(readbackResponseMargin)
	if !time.Now().Before(until) {
		return fail(CategoryRuntime, "the read-back deadline expired; queue a deliberate retry")
	}
	work, cancel := context.WithDeadline(ctx, until)
	defer cancel()
	if socket == "" {
		return fail(CategoryBroker, "this target has no configured backup broker")
	}
	raw, err := exchangeBroker(work, socket, request, dial)
	if errors.Is(err, errBrokerUnavailable) {
		return fail(CategoryBroker, "the backup broker is unavailable")
	}
	if ctx.Err() != nil {
		return "", "", ctx.Err()
	}
	if errors.Is(err, context.DeadlineExceeded) || !time.Now().Before(until) {
		return fail(CategoryRuntime, "the read-back deadline expired; queue a deliberate retry")
	}
	if err != nil {
		return "", "", err
	}
	var answer ReadbackResult
	if decodeStrict(string(raw), &answer) != nil || ValidateReadbackResult(answer, request) != nil {
		return fail(CategoryBroker, "the backup broker returned an unusable result")
	}
	body, err := json.Marshal(answer)
	if err != nil {
		return fail(CategoryBroker, "the read-back result could not be encoded")
	}
	if answer.Outcome != statusSucceeded && answer.Category == CategoryLock {
		return "", "", errBrokerRetry
	}
	return answer.Outcome, string(body), nil
}

// errBrokerUnavailable marks a broker this target cannot reach at all: none is
// configured, or its socket is missing or not this daemon's to open.
var errBrokerUnavailable = errors.New("the backup broker is unavailable")

// exchangeBroker is the daemon side of one retryable broker exchange. The
// socket bounds its root processes and drops any further connection
// unanswered, and a process that finds its lock held answers just that, so a
// target restarted while its broker is still working gets no result yet. That,
// a broken transport and a stopping daemon leave the operation to be
// redelivered unchanged; only a broker this target cannot reach at all is
// terminal.
func exchangeBroker(ctx context.Context, socket string, request any,
	dial func(string) (net.Conn, error)) ([]byte, error) {
	if socket == "" {
		return nil, errBrokerUnavailable
	}
	raw, err := exchangeRawContext(ctx, socket, request, dial)
	switch {
	case ctx.Err() != nil:
		return nil, ctx.Err()
	case errors.Is(err, os.ErrNotExist) || errors.Is(err, os.ErrPermission):
		return nil, errBrokerUnavailable
	case err != nil || len(raw) == 0:
		return nil, errBrokerRetry
	}
	return raw, nil
}

func encodeCaptureFailure(request BackupRequest, started, category, message string) (string, string, error) {
	result := captureResult(request, started)
	result.Outcome = statusFailed
	result.Category = category
	result.Message = boundedMessage(message)
	result.Destinations = failedDestinations(request.Destinations, category, message)
	result.CompletedAt = time.Now().UTC().Format(time.RFC3339)
	body, err := json.Marshal(result)
	if err != nil {
		return statusFailed, "", nil
	}
	return statusFailed, string(body), nil
}

func encodeRestoreFailure(request BackupRequest, started, category, message string) (string, string, error) {
	result := restoreResult(request, started)
	result.Outcome = statusFailed
	result.Category = category
	result.Message = boundedMessage(message)
	result.CompletedAt = time.Now().UTC().Format(time.RFC3339)
	body, err := json.Marshal(result)
	if err != nil {
		return statusFailed, "", nil
	}
	return statusFailed, string(body), nil
}

func encodeReadbackFailure(request BackupRequest, started, category, message string) (string, string, error) {
	result := readbackResult(request, started)
	result.Outcome = statusFailed
	result.Category = category
	result.Message = boundedMessage(message)
	result.CompletedAt = time.Now().UTC().Format(time.RFC3339)
	body, err := json.Marshal(result)
	if err != nil {
		return statusFailed, "", nil
	}
	return statusFailed, string(body), nil
}
