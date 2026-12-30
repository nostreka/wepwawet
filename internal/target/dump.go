package target

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"syscall"
	"time"

	"github.com/nostreka/wepwawet/internal/authority"
)

// The fixed file one logical dump is staged as. The staging volume holds
// exactly one dump of one logical database per run, so the name is fixed by
// Wepwawet and never comes from a request.
const stagedDumpFile = "dump.pgc"

// stagingMount is where the staging volume is mounted inside the dump and load
// one-shots. It is fixed, like the file name.
const stagingMount = "/staging"

// DatabaseJobRuntime is the container surface the dump and load one-shots need.
// The image always comes from the running provider container, so the dump tool
// matches the server it talks to.
type DatabaseJobRuntime interface {
	ContainerID(project, service string) (string, error)
	ContainerImage(containerID string) (string, error)
	EnsureLabelledVolume(name string, labels map[string]string) error
	RunJob(ctx context.Context, image, network, envFile, stagingVolume string, args []string) error
}

// DatabaseJob is everything one dump or load needs, all of it derived or
// logical: no repository, destination or backup credential is involved, and the
// database credential is obtained from the authority here rather than carried
// in the operation payload.
type DatabaseJob struct {
	Deployment      string
	Unit            string
	Backup          string
	Alias           string
	Mode            string
	Generation      int
	GrantNetwork    string
	ProviderAlias   string
	ProviderPort    int
	ProviderProject string
	ProviderService string
}

// DatabaseJobFor builds one job from the target's own record of the database
// generation it last activated. The control plane names the declaration and its
// alias; the wiring is target-local fact.
func DatabaseJobFor(journal *Journal, deployment, unit, backup, alias string) (DatabaseJob, error) {
	if journal == nil {
		return DatabaseJob{}, fmt.Errorf("this target has no journal")
	}
	// Bootstrap records the candidate before loading it. Only a successful
	// activation proves which generation the consumer actually selected.
	var generation int
	err := journal.db.QueryRow(`WITH activation AS (
		SELECT result FROM steps WHERE type = ? AND status = ?
		AND json_extract(result, '$.deployment') = ? AND json_extract(result, '$.unit') = ?
		ORDER BY completed_at DESC, rowid DESC LIMIT 1
	) SELECT json_extract(db.value, '$.generation')
	FROM activation, json_each(activation.result, '$.databases') db
	WHERE json_extract(db.value, '$.alias') = ?`,
		OpActivate, statusSucceeded, deployment, unit, alias).Scan(&generation)
	if err != nil {
		return DatabaseJob{}, fmt.Errorf("resolve activated database %s: %w", alias, err)
	}
	record, err := journal.IssuerDatabase(DatabaseIdentity(deployment, unit, alias), generation)
	if err != nil {
		return DatabaseJob{}, err
	}
	if record.Identity == "" {
		return DatabaseJob{}, fmt.Errorf("this target holds no database for %s", alias)
	}
	if record.GrantNetwork == "" || record.ProviderAlias == "" || record.ProviderPort == 0 {
		return DatabaseJob{}, fmt.Errorf("the database for %s has no recorded attachment", alias)
	}
	return DatabaseJob{
		Deployment: deployment, Unit: unit, Backup: backup, Alias: alias,
		Mode: record.Mode, Generation: record.Generation, GrantNetwork: record.GrantNetwork,
		ProviderAlias: record.ProviderAlias, ProviderPort: record.ProviderPort,
		ProviderProject: record.ProviderProject, ProviderService: record.ProviderService,
	}, nil
}

// stagingLabels are the ownership labels the broker resolves the staging volume
// by. They are the same deployment, unit and declaration identities a covered
// manifest volume carries.
func (j DatabaseJob) stagingLabels() map[string]string {
	return map[string]string{
		labelDeployment: j.Deployment,
		labelUnit:       j.Unit,
		labelBackup:     j.Backup,
	}
}

// StagingVolume is the Wepwawet-owned volume this declaration stages into.
func (j DatabaseJob) StagingVolume() string {
	return DatabaseStagingVolume(j.Deployment, j.Unit, j.Backup)
}

func (j DatabaseJob) identity() string {
	return DatabaseIdentity(j.Deployment, j.Unit, j.Alias)
}

// DumpDatabase writes one self-contained online logical dump of the
// consumer's current database generation into its staging volume. It runs from
// the provider unit's own image on the consumer's grant network, so it reaches
// the database exactly the way the consumer does and never through the
// management listener.
func DumpDatabase(ctx context.Context, rt DatabaseJobRuntime, bao IssuerAuthority, stateDir string, job DatabaseJob) error {
	image, err := providerImage(rt, job)
	if err != nil {
		return err
	}
	if err := rt.EnsureLabelledVolume(job.StagingVolume(), job.stagingLabels()); err != nil {
		return err
	}
	credential, err := databaseEnvironment(ctx, bao, stateDir, job, job.Generation)
	if err != nil {
		return err
	}
	defer credential.release(ctx, bao)
	args := dumpDatabaseArgs(job.ProviderAlias, job.ProviderPort, credential.username,
		DatabaseName(job.identity(), job.Generation))
	return rt.RunJob(ctx, image, job.GrantNetwork, credential.envFile, job.StagingVolume(), args)
}

// errDatabaseJobBusy leaves captures retryable while a dump or load container
// still owns the staging volume, including one whose attached CLI died.
var errDatabaseJobBusy = fmt.Errorf("%w: a database job still holds the staging volume", errBrokerRetry)

// databaseJobName reserves the exact volume across both dump and load jobs.
// It is independent of the point and database generation: neither permits a
// second job to use the same staging bytes while an earlier job still exists.
func databaseJobName(volume string) string { return "wepjob-" + volume }

// DefaultDatabaseJobLockRoot is provisioned root:target-group, mode 2770.
// Unlike a service RuntimeDirectory, it and its lock inodes survive either
// service restarting. It holds no credentials or staged database bytes.
const DefaultDatabaseJobLockRoot = "/var/lib/wepwawet-database-job-locks"

// lockDatabaseJob excludes both the target's CLI and a separately running
// restore broker. A killed CLI releases its flock, but its named container
// still excludes new jobs and is checked by the broker before it writes.
// Files inherit the target group from the setgid directory. Both processes
// can lock a read-only descriptor on Linux, including a root-created file.
// Never unlink a lock: a restarted process must open the same inode.
func lockDatabaseJob(root, volume string) (func(), error) {
	if root == "" {
		root = DefaultDatabaseJobLockRoot
	}
	path := filepath.Join(root, databaseJobName(volume)+".lock")
	file, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_RDONLY, 0o640)
	if errors.Is(err, os.ErrExist) {
		// The other process may own this inode. Never change its permissions.
		file, err = os.Open(path)
	} else if err == nil {
		if err := file.Chmod(0o640); err != nil {
			file.Close()
			return nil, err
		}
	}
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(file.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		file.Close()
		if errors.Is(err, syscall.EWOULDBLOCK) || errors.Is(err, syscall.EAGAIN) {
			return nil, errDatabaseJobBusy
		}
		return nil, err
	}
	return func() {
		syscall.Flock(int(file.Fd()), syscall.LOCK_UN)
		file.Close()
	}, nil
}

// errStagingHeld reports a staging volume that still holds the dump of another
// capture which has not reached its terminal result.
var errStagingHeld = errors.New("an unfinished capture still holds the database staging volume")

// stageDatabaseDump leaves one point's complete logical dump in its staging
// volume and records it as that point's before any broker reads it. Only the
// capture's terminal result releases it, never elapsed time: a resumed capture
// may start a new root process against the staged dump at any later moment.
// A capture resumed after a target restart therefore archives the dump it
// already staged, and no other point writes the volume meanwhile.
func stageDatabaseDump(ctx context.Context, journal *Journal, rt DatabaseJobRuntime, bao IssuerAuthority,
	stateDir string, job DatabaseJob, point string) error {
	holder, err := journal.stagedDump(job.StagingVolume())
	switch {
	case err != nil:
		return err
	case holder == point:
		return nil
	case holder != "":
		return errStagingHeld
	}
	if err := DumpDatabase(ctx, rt, bao, stateDir, job); err != nil {
		return err
	}
	return journal.recordStagedDump(job.StagingVolume(), point)
}

// stagingFailureMessage is the sanitized reason a capture could not stage its dump.
func stagingFailureMessage(err error) string {
	if errors.Is(err, errStagingHeld) {
		return err.Error()
	}
	// The dump ran on the target and its output stays there: a non-zero exit
	// fails the run before anything is archived.
	return "the logical dump did not complete"
}

func dumpDatabaseArgs(host string, port int, username, database string) []string {
	return []string{
		"pg_dump", "--format=custom", "--no-password",
		"--host=" + host, "--port=" + strconv.Itoa(port),
		"--username=" + username, "--dbname=" + database,
		"--file=" + filepath.Join(stagingMount, stagedDumpFile),
	}
}

// LoadDatabase restores the staged dump into one database generation. The
// caller has already created that generation and pre-created its required
// extensions, so the load never depends on the dump's own `CREATE EXTENSION`
// statements succeeding under a runtime user's privileges.
func LoadDatabase(ctx context.Context, rt DatabaseJobRuntime, bao IssuerAuthority, stateDir string, job DatabaseJob, into int) error {
	image, err := providerImage(rt, job)
	if err != nil {
		return err
	}
	// The credential is minted against the generation being loaded, not the
	// live one: a lease created for the live database holds `CONNECT` on that
	// database alone, and reaching the new one would depend on `PUBLIC`, which
	// this capability withdraws.
	credential, err := databaseEnvironment(ctx, bao, stateDir, job, into)
	if err != nil {
		return err
	}
	defer credential.release(ctx, bao)
	args := loadRestoreArgs(job.ProviderAlias, job.ProviderPort, credential.username,
		DatabaseName(job.identity(), into))
	return rt.RunJob(ctx, image, job.GrantNetwork, credential.envFile, job.StagingVolume(), args)
}

// Match the TOC descriptor, never an object name.
const skipExtensionEntries = "/^[0-9]+; [0-9]+ [0-9]+ (EXTENSION |COMMENT - EXTENSION )/d"

func loadRestoreArgs(host string, port int, username, database string) []string {
	dump := filepath.Join(stagingMount, stagedDumpFile)
	list := filepath.Join(stagingMount, "toc")
	// A listing failure must abort the load. A failed load must roll back.
	script := "set -euo pipefail; pg_restore -l " + dump +
		" | sed -E '" + skipExtensionEntries + "' > " + list +
		"; exec pg_restore --no-password --single-transaction --use-list=" + list +
		" --host=" + host + " --port=" + strconv.Itoa(port) +
		" --username=" + username + " --dbname=" + database + " " + dump
	return []string{"bash", "-lc", script}
}

func providerImage(rt DatabaseJobRuntime, job DatabaseJob) (string, error) {
	container, err := rt.ContainerID(job.ProviderProject, job.ProviderService)
	if err != nil {
		return "", err
	}
	if container == "" {
		return "", fmt.Errorf("the database provider is not running")
	}
	return rt.ContainerImage(container)
}

// jobCredential is one dump or load credential together with everything needed
// to withdraw it again. A dynamic export's job takes a lease of its own, and
// that lease is revoked on every path out — success or failure — so a run
// cannot leave a working login behind on the database it just read.
type jobCredential struct {
	username string
	envFile  string
	leaseID  string
	warn     func(error)
}

// jobLeaseRevokeTimeout bounds revoking a job lease on the way out. The revoke
// does not follow the daemon's cancellation, so a shutdown that interrupts the
// job cannot skip it, and a stopping daemon still finishes promptly.
const jobLeaseRevokeTimeout = 10 * time.Second

func (c jobCredential) release(ctx context.Context, bao IssuerAuthority) {
	if c.envFile != "" {
		os.Remove(c.envFile)
	}
	if c.leaseID == "" || bao == nil {
		return
	}
	cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), jobLeaseRevokeTimeout)
	defer cancel()
	if err := bao.RevokeLease(cleanup, c.leaseID); err != nil && !errors.Is(err, authority.ErrLeaseUnknown) && c.warn != nil {
		c.warn(err)
	}
}

// databaseEnvironment obtains the credential for one job from the authority and
// writes it to a target-owned file only this process and the one-shot can read.
// It never reaches an operation payload, a command line or the broker.
//
// generation names the database the credential must reach: a dynamic export
// mints a lease against that generation's own connection, so the lease holds
// `CONNECT` on exactly the database the job opens.
func databaseEnvironment(ctx context.Context, bao IssuerAuthority, stateDir string, job DatabaseJob, generation int) (jobCredential, error) {
	if bao == nil {
		return jobCredential{}, fmt.Errorf("a database job requires OpenBao access")
	}
	credential := jobCredential{}
	identity := job.identity()
	var password string
	if job.Mode == DatabaseModeIssued {
		// The issued identity is the durable owner login. It is not a lease and
		// is never revoked by a job.
		creds, err := bao.ReadStaticCreds(ctx, DatabaseStaticRole(identity))
		if err != nil {
			return jobCredential{}, err
		}
		credential.username, password = creds.Username, creds.Password
	} else {
		if err := ensureJobLeaseRole(ctx, bao, job, generation); err != nil {
			return jobCredential{}, err
		}
		creds, err := bao.ReadCreds(ctx, DatabaseLeaseRole(identity, jobLeaseService(generation)))
		if err != nil {
			return jobCredential{}, err
		}
		credential.username, password = creds.Username, creds.Password
		credential.leaseID = creds.LeaseID
	}
	dir := filepath.Join(stateDir, "database-jobs")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		credential.release(ctx, bao)
		return jobCredential{}, err
	}
	file, err := os.CreateTemp(dir, "env-*")
	if err != nil {
		credential.release(ctx, bao)
		return jobCredential{}, err
	}
	credential.envFile = file.Name()
	if err := file.Chmod(0o600); err != nil {
		file.Close()
		credential.release(ctx, bao)
		return jobCredential{}, err
	}
	if _, err := fmt.Fprintf(file, "PGPASSWORD=%s\n", password); err != nil {
		file.Close()
		credential.release(ctx, bao)
		return jobCredential{}, err
	}
	if err := file.Close(); err != nil {
		credential.release(ctx, bao)
		return jobCredential{}, err
	}
	return credential, nil
}

// jobLeaseService is the reserved binding name a dynamic export's dump or load
// credential is issued under. A job is not one of the unit's services, so it
// takes its own lease rather than borrowing a service's, and the generation is
// part of the name because a load reaches a different database than a dump.
func jobLeaseService(generation int) string {
	return "\x1fjob\x1f" + strconv.Itoa(generation)
}

// ensureJobLeaseRole registers the OpenBao role one job takes its credential
// from, against the connection of the generation it will open. It has exactly
// the privileges an ordinary lease has, including the explicit `CONNECT` on
// that generation's database.
func ensureJobLeaseRole(ctx context.Context, bao IssuerAuthority, job DatabaseJob, generation int) error {
	identity := job.identity()
	creation, revocation := leaseStatements(DatabaseName(identity, generation),
		DatabaseOwnerRole(identity))
	return bao.WriteRole(ctx, DatabaseLeaseRole(identity, jobLeaseService(generation)),
		DatabaseConnectionName(identity, generation), creation, revocation, "1h", "24h")
}

// JobLeaseRole is the OpenBao role name one generation's dump or load uses, so
// the control plane can authorize exactly those paths.
func JobLeaseRole(identity string, generation int) string {
	return DatabaseLeaseRole(identity, jobLeaseService(generation))
}
