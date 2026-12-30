package target

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"strings"
	"time"
)

// OpDatabaseRestore loads one already recorded run into a new database
// generation beside the live one. Switching the consumer onto it is a separate
// confirmed step, so restoring into a disposable database is the ordinary path
// with the switch withheld rather than a second mechanism.
const OpDatabaseRestore = "database.restore"

// RunDatabaseBackup stages one online logical dump of the consumer's database
// and then archives it through the ordinary broker path. A filesystem
// declaration is passed straight through: only a database source needs the
// staging step.
func RunDatabaseBackup(ctx context.Context, journal *Journal, rt DatabaseJobRuntime, bao IssuerAuthority,
	stateDir, socket, payload, operationID string, dial func(string) (net.Conn, error)) (status, result string, err error) {
	queued, err := decodeBackupPayload(payload)
	if err != nil {
		return "", "", err
	}
	if queued.Database == "" {
		return runBackupCapture(ctx, stateDir, socket, payload, operationID, queued.Kind(), dial)
	}
	request, err := captureRequest(payload, operationID, queued.Kind())
	if err != nil {
		return "", "", err
	}
	started := time.Now().UTC().Format(time.RFC3339)
	job, err := DatabaseJobFor(journal, queued.Deployment, queued.Unit, queued.Backup, queued.Database)
	if err != nil {
		return encodeCaptureFailure(request, started, CategoryRuntime, "this target holds no such database")
	}
	if err := stageDatabaseDump(ctx, journal, rt, bao, stateDir, job, operationID); err != nil {
		if ctx.Err() != nil {
			return "", "", ctx.Err()
		}
		if errors.Is(err, errDatabaseJobBusy) {
			return "", "", err
		}
		return encodeCaptureFailure(request, started, CategoryRuntime, stagingFailureMessage(err))
	}
	return runBackupCapture(ctx, stateDir, socket, payload, operationID, queued.Kind(), dial)
}

// RunDatabaseRestore retrieves one recorded run into the Wepwawet-owned staging
// volume through the root broker, creates the next database generation under
// the same stable identity and owner role with its required extensions
// pre-created, and loads the staged dump into it. It never touches the live
// generation, and it never switches the consumer.
func RunDatabaseRestore(ctx context.Context, journal *Journal, rt DatabaseJobRuntime, sqlx IssuerSQL,
	bao IssuerAuthority, mgmtHost, stateDir, socket, payload, operationID string,
	dial func(string) (net.Conn, error)) (status, result string, err error) {
	queued, err := decodeBackupPayload(payload)
	if err != nil {
		return "", "", err
	}
	if queued.Database == "" || queued.RestoreInto <= 0 || queued.RunID == "" {
		return "", "", errors.New("the queued restore payload names no recorded run to load")
	}
	// The retrieval names the exact provider snapshot recorded for the source
	// point. Repository configuration and credentials remain fixed at the root
	// broker and never enter this payload.
	request, err := restoreRequest(payload)
	if err != nil {
		return "", "", err
	}
	started := time.Now().UTC().Format(time.RFC3339)
	job, err := DatabaseJobFor(journal, queued.Deployment, queued.Unit, queued.Backup, queued.Database)
	if err != nil {
		return encodeRestoreFailure(request, started, CategoryRuntime, "this target holds no such database")
	}
	if queued.RestoreInto <= job.Generation {
		return encodeRestoreFailure(request, started, CategoryRequest, "a restore never loads into the live generation")
	}
	if holder, err := journal.stagedDump(job.StagingVolume()); err != nil {
		return encodeRestoreFailure(request, started, CategoryRuntime, "the staging volume was not prepared")
	} else if holder != "" {
		return encodeRestoreFailure(request, started, CategoryRuntime, errStagingHeld.Error())
	}
	if err := rt.EnsureLabelledVolume(job.StagingVolume(), job.stagingLabels()); err != nil {
		return encodeRestoreFailure(request, started, CategoryRuntime, "the staging volume was not prepared")
	}
	status, result, err = runBackupRestore(socket, payload, dial)
	if err != nil || status != statusSucceeded {
		return status, result, err
	}
	spec := DatabaseSpec{
		Identity: job.identity(), Generation: queued.RestoreInto, Mode: job.Mode,
		Extensions: queued.Extensions, ProviderProject: job.ProviderProject,
		ProviderService: job.ProviderService, GrantNetwork: job.GrantNetwork,
		ProviderAlias: job.ProviderAlias, ProviderPort: job.ProviderPort,
	}
	if _, err := BootstrapDatabase(ctx, journal, sqlx, bao, mgmtHost, spec); err != nil {
		return encodeRestoreFailure(request, started, CategoryRuntime, "the new database generation was not created")
	}
	if err := LoadDatabase(ctx, rt, bao, stateDir, job, queued.RestoreInto); err != nil {
		return encodeRestoreFailure(request, started, CategoryRuntime, "the staged dump was not loaded")
	}
	return status, result, nil
}

// decodeBackupPayload accepts exactly the payload the control plane authored. A
// payload it cannot use is a delivery invariant rather than a run outcome, so
// it is returned as an error and the step stays redeliverable.
func decodeBackupPayload(payload string) (BackupPayload, error) {
	var queued BackupPayload
	decoder := json.NewDecoder(strings.NewReader(payload))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&queued); err != nil {
		return BackupPayload{}, errors.New("the queued backup payload is unusable")
	}
	return queued, nil
}

// runScheduledDatabaseArchive is the scheduled counterpart of a manual database
// run: the same staged dump, then the same brokered archive.
func runScheduledDatabaseArchive(ctx context.Context, s Scheduler, entry ScheduleEntry, payload, runID string) (string, string, error) {
	started := time.Now().UTC().Format(time.RFC3339)
	requestPayload, err := json.Marshal(BackupPayload{
		Deployment: entry.Deployment, Unit: entry.Unit, Backup: entry.Backup,
		Volume: entry.Volume, Database: entry.Database, Policy: entry.Policy,
		Consistency: entry.Consistency, Destinations: entry.Destinations,
	})
	if err != nil {
		return "", "", err
	}
	request, err := captureRequest(string(requestPayload), runID, KindScheduled)
	if err != nil {
		return "", "", err
	}
	job, jerr := DatabaseJobFor(s.Journal, entry.Deployment, entry.Unit, entry.Backup, entry.Database)
	if jerr != nil {
		return encodeCaptureFailure(request, started, CategoryRuntime, "this target holds no such database")
	}
	if err := stageDatabaseDump(ctx, s.Journal, s.Jobs, s.Issuer, s.StateDir, job, runID); err != nil {
		if ctx.Err() != nil {
			return "", "", ctx.Err()
		}
		if errors.Is(err, errDatabaseJobBusy) {
			return "", "", err
		}
		return encodeCaptureFailure(request, started, CategoryRuntime, stagingFailureMessage(err))
	}
	return runBackupCapture(ctx, s.StateDir, s.Socket, payload, runID, KindScheduled, s.Dial)
}
