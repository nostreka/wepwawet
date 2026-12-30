package platform

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"sort"
	"strings"
	"time"

	"github.com/nostreka/wepwawet/internal/store"
	"github.com/nostreka/wepwawet/internal/token"
)

// HostLane is the closed first-contact surface. It can inspect one declared
// SSH lane, install the Wepwawet target runtime, and complete target
// enrollment; it cannot execute caller-selected remote commands.
type HostLane interface {
	Inspect(context.Context, Resource) (HostLaneState, error)
	Prepare(context.Context, Resource, RuntimeMaterial) error
	EnsureWorkerSwap(context.Context, Resource) error
	UpdateRuntime(context.Context, Resource, RuntimeMaterial) error
	Enroll(context.Context, Resource, RuntimeMaterial, string) error
	PrepareRecoveryUserExecutor(context.Context, Resource, RuntimeMaterial) error
	EnrollRecoveryUserExecutor(context.Context, Resource, RuntimeMaterial, string) error
}

type HostLaneState struct {
	OS                            string
	OSVersion                     string
	Architecture                  string
	RuntimeSHA256                 string
	RunningRuntimeSHA256          string
	IdentityInstalled             bool
	EnrollmentTokenID             string
	ServiceActive                 bool
	WorkerReady                   bool
	WorkerSwapReady               bool
	RecoveryUserRuntimeSHA256     string
	RecoveryUserIdentityInstalled bool
	RecoveryUserEnrollmentTokenID string
	RecoveryUserServiceActive     bool
	RecoveryUserToolsReady        bool
}

const workerSwapDesired = "8GiB"

// RuntimeMaterial is local control-plane configuration, separate from the
// value-free platform document. Bootstrap copies all of it; a bounded runtime
// update copies only BinaryPath.
type RuntimeMaterial struct {
	BinaryPath    string
	CAFile        string
	API           string
	ServerName    string
	AuthorityAddr string
}

type TargetAdapter struct {
	Store   *store.Store
	Lane    HostLane
	Runtime RuntimeMaterial
	Now     func() time.Time
}

func (a TargetAdapter) Inspect(ctx context.Context, resource Resource) (Snapshot, error) {
	if resource.Contract == 1 {
		return a.inspectAdopted(resource)
	}
	if resource.Contract != 2 || resource.RecoverySSH == nil || resource.Runtime == nil {
		return Snapshot{}, fmt.Errorf("prepared host %s has no supported contract", resource.Name)
	}
	snapshot := managedHostSnapshot(resource)
	target, targetErr := a.Store.TargetByID(resource.Name)
	if targetErr != nil && !errors.Is(targetErr, store.ErrNotFound) {
		return Snapshot{}, targetErr
	}
	preparation, preparationErr := a.Store.HostPreparationByTarget(resource.Name)
	if preparationErr != nil && !errors.Is(preparationErr, store.ErrNotFound) {
		return Snapshot{}, preparationErr
	}
	if targetErr == nil {
		setCapabilities(&snapshot, target.Capabilities)
		setWorkerPrerequisites(&snapshot, target)
	}
	// Apply refuses an invalid existing recovery executor in every phase, so the
	// plan blocks on it before choosing a phase.
	if resource.RecoveryUserExecutor != "" {
		executor, err := a.Store.ExecutorByID(resource.Name, resource.RecoveryUserExecutor)
		if err != nil && !errors.Is(err, store.ErrNotFound) {
			return Snapshot{}, err
		}
		if err == nil {
			if invalid := validRecoveryUserExecutor(resource, executor); invalid != nil {
				snapshot.Prerequisites = append(snapshot.Prerequisites, invalid.Error())
				return snapshot, nil
			}
		}
	}
	if resource.Presence == PresenceIntermittent && preparationErr == nil &&
		preparationLaneMatches(preparation, resource) && targetErr == nil && target.EnrolledAt.Valid &&
		!a.connected(target.LastSeenAt.String, target.LastSeenAt.Valid) {
		return inspectOfflineTarget(snapshot, target, preparation, resource), nil
	}
	// A retired host keeps its recorded recovery identity but is never brought
	// to the promoted runtime, so only an active host requires that match.
	prepared := preparationMatches(preparation, resource) ||
		resource.State != StateActive && preparationLaneMatches(preparation, resource)
	if preparationErr == nil && prepared &&
		targetErr == nil && target.EnrolledAt.Valid && target.LastSeenAt.Valid {
		return a.inspectOrdinaryTarget(ctx, snapshot, target, preparation, resource)
	}
	if a.Lane == nil {
		snapshot.Prerequisites = []string{"prepared-host SSH recovery credential is not configured"}
		return snapshot, nil
	}
	if err := safeRuntimeMaterial(a.Runtime); err != nil {
		snapshot.Prerequisites = []string{err.Error()}
		return snapshot, nil
	}
	if err := validHostRuntime(resource.Runtime); err != nil {
		snapshot.Prerequisites = []string{err.Error()}
		return snapshot, nil
	}
	digest, err := fileSHA256(a.Runtime.BinaryPath)
	if err != nil {
		snapshot.Prerequisites = []string{"read prepared-host runtime: " + err.Error()}
		return snapshot, nil
	}
	if digest != resource.Runtime.SHA256 {
		snapshot.Prerequisites = []string{fmt.Sprintf(
			"configured prepared-host runtime has sha256 %s, want %s", digest, resource.Runtime.SHA256)}
		return snapshot, nil
	}
	lane, err := a.Lane.Inspect(ctx, resource)
	if err != nil {
		snapshot.Prerequisites = []string{"authenticated SSH recovery lane must answer: " + err.Error()}
		return snapshot, nil
	}
	snapshot.Owned["runtime_sha256"] = lane.RuntimeSHA256
	if preparationErr == nil && preparationLaneMatches(preparation, resource) &&
		targetErr == nil && target.EnrolledAt.Valid {
		snapshot.Owned["runtime_sha256"] = lane.RunningRuntimeSHA256
	}
	snapshot.Observed["os"] = lane.OS
	snapshot.Observed["os_version"] = lane.OSVersion
	snapshot.Observed["architecture"] = lane.Architecture
	snapshot.Observed["recovery_ssh"] = "verified"
	snapshot.Observed["installed_runtime_sha256"] = lane.RuntimeSHA256
	if lane.OS != "ubuntu" || lane.OSVersion != "26.04" || lane.Architecture != "amd64" {
		snapshot.Prerequisites = append(snapshot.Prerequisites,
			"contract-2 prepared host must run Ubuntu 26.04 on x86_64")
	}
	if preparationErr != nil || !preparationMatches(preparation, resource) || lane.RuntimeSHA256 != resource.Runtime.SHA256 {
		snapshot.Observed["phase"] = "preparation"
	} else {
		snapshot.Observed["phase"] = "enrollment"
	}
	snapshot.Observed["enrolled"] = yesNo(targetErr == nil && target.EnrolledAt.Valid)
	snapshot.Observed["service_active"] = yesNo(lane.ServiceActive)
	return snapshot, nil
}

func (a TargetAdapter) inspectAdopted(resource Resource) (Snapshot, error) {
	snapshot := Snapshot{
		ProviderIdentity: "target/" + resource.Name,
		Owned:            map[string]string{},
		Observed:         map[string]string{},
		Immutable:        map[string]string{"target_id": resource.Name},
	}
	target, err := a.Store.TargetByID(resource.Name)
	if errors.Is(err, store.ErrNotFound) {
		snapshot.Prerequisites = []string{"prepared host must be enrolled as target/" + resource.Name}
		return snapshot, nil
	}
	if err != nil {
		return Snapshot{}, err
	}
	setCapabilities(&snapshot, target.Capabilities)
	setWorkerPrerequisites(&snapshot, target)
	snapshot.Observed["enrolled"] = yesNo(target.EnrolledAt.Valid)
	snapshot.Observed["os"] = target.OS
	snapshot.Observed["os_version"] = target.OSVersion
	snapshot.Observed["architecture"] = target.Architecture
	if !supportedAdoptedHost(resource.Provider, target.OS, target.OSVersion, target.Architecture) {
		snapshot.Prerequisites = append(snapshot.Prerequisites,
			"prepared host does not match its adopted operating-system contract")
	}
	snapshot.Observed["connected"] = yesNo(a.connected(target.LastSeenAt.String, target.LastSeenAt.Valid))
	if !target.EnrolledAt.Valid {
		snapshot.Prerequisites = append(snapshot.Prerequisites, "target identity must complete enrollment")
	}
	return snapshot, nil
}

func supportedAdoptedHost(provider, osName, osVersion, architecture string) bool {
	switch provider {
	case "prepared-ubuntu":
		return osName == "ubuntu" && (osVersion == "24.04" || osVersion == "26.04") &&
			(architecture == "amd64" || architecture == "arm64")
	case "prepared-debian":
		return osName == "debian" && osVersion == "12" && architecture == "arm64"
	default:
		return false
	}
}

func (a TargetAdapter) inspectOrdinaryTarget(ctx context.Context, snapshot Snapshot, target store.Target,
	preparation store.HostPreparation, resource Resource) (Snapshot, error) {
	snapshot.Owned["runtime_sha256"] = preparation.RuntimeSHA256
	setWorkerPrerequisites(&snapshot, target)
	snapshot.Observed["phase"] = "target"
	snapshot.Observed["enrolled"] = "yes"
	snapshot.Observed["os"] = target.OS
	snapshot.Observed["os_version"] = target.OSVersion
	snapshot.Observed["architecture"] = target.Architecture
	snapshot.Observed["recovery_ssh"] = "available"
	connected := a.connected(target.LastSeenAt.String, target.LastSeenAt.Valid)
	snapshot.Observed["connected"] = yesNo(connected)
	if connected {
		snapshot.Observed["target_health"] = "healthy"
	} else {
		snapshot.Observed["target_health"] = "unreachable"
	}
	if target.OS != "ubuntu" || target.OSVersion != "26.04" || target.Architecture != "amd64" {
		snapshot.Observed["target_health"] = "unsupported"
		snapshot.Prerequisites = append(snapshot.Prerequisites,
			"contract-2 prepared host must report Ubuntu 26.04 on x86_64 over mTLS")
	}
	var lane HostLaneState
	laneInspected := false
	if resource.Owned["worker_swap"] != "" || resource.RecoveryUserExecutor != "" {
		if a.Lane == nil {
			snapshot.Prerequisites = append(snapshot.Prerequisites,
				"prepared-host SSH recovery credential is not configured")
		} else {
			var err error
			lane, err = a.Lane.Inspect(ctx, resource)
			if err != nil {
				snapshot.Prerequisites = append(snapshot.Prerequisites,
					"prepared host worker prerequisites must be inspectable: "+err.Error())
			} else {
				laneInspected = true
				if resource.Owned["worker_swap"] != "" {
					snapshot.Observed["worker_swap"] = yesNo(lane.WorkerSwapReady)
					if lane.WorkerSwapReady {
						snapshot.Owned["worker_swap"] = resource.Owned["worker_swap"]
					}
				}
			}
		}
	}
	if resource.RecoveryUserExecutor == "" {
		return snapshot, nil
	}
	executor, err := a.Store.ExecutorByID(resource.Name, resource.RecoveryUserExecutor)
	if errors.Is(err, store.ErrNotFound) {
		snapshot.Observed["recovery_user_executor"] = "absent"
		return snapshot, nil
	}
	if err != nil {
		return Snapshot{}, err
	}
	if a.Lane == nil {
		snapshot.Prerequisites = append(snapshot.Prerequisites,
			"prepared-host SSH recovery credential is not configured")
		return snapshot, nil
	}
	if !laneInspected {
		lane, err = a.Lane.Inspect(ctx, resource)
		if err != nil {
			snapshot.Prerequisites = append(snapshot.Prerequisites,
				"recovery user executor must be inspectable: "+err.Error())
			return snapshot, nil
		}
	}
	ready := a.recoveryUserExecutorConnected(executor) &&
		lane.RecoveryUserRuntimeSHA256 == resource.Runtime.SHA256 &&
		lane.RecoveryUserIdentityInstalled && lane.RecoveryUserServiceActive && lane.RecoveryUserToolsReady
	if ready {
		snapshot.Owned["recovery_user_executor"] = resource.RecoveryUserExecutor
		snapshot.Observed["recovery_user_executor"] = "ready"
	} else {
		snapshot.Observed["recovery_user_executor"] = "not-ready"
	}
	return snapshot, nil
}

func (a TargetAdapter) Apply(ctx context.Context, resource Resource, changes []Change) error {
	if resource.Contract == 1 {
		for _, change := range changes {
			if change.Class != "owned" {
				continue
			}
			if change.Field != "capabilities" {
				return fmt.Errorf("prepared host adapter cannot correct %s", change.Field)
			}
			if err := a.Store.SetCapabilities(resource.Name, splitCapabilities(change.After)); err != nil {
				return err
			}
		}
		return nil
	}
	if resource.Contract != 2 || resource.State != StateActive {
		return nil
	}
	if a.Lane == nil {
		return errors.New("prepared-host SSH recovery credential is not configured")
	}
	if err := safeRuntimeMaterial(a.Runtime); err != nil {
		return err
	}
	if err := validHostRuntime(resource.Runtime); err != nil {
		return err
	}
	digest, err := fileSHA256(a.Runtime.BinaryPath)
	if err != nil {
		return err
	}
	if digest != resource.Runtime.SHA256 {
		return fmt.Errorf("prepared-host runtime sha256 is %s, want %s", digest, resource.Runtime.SHA256)
	}
	preparation, preparationErr := a.Store.HostPreparationByTarget(resource.Name)
	target, targetErr := a.Store.TargetByID(resource.Name)
	if preparationErr == nil && preparationLaneMatches(preparation, resource) &&
		preparation.RuntimeSHA256 != resource.Runtime.SHA256 && targetErr == nil && target.EnrolledAt.Valid {
		if err := a.Store.SetCapabilities(resource.Name, splitCapabilities(resource.Owned["capabilities"])); err != nil {
			return err
		}
		if err := a.Lane.UpdateRuntime(ctx, resource, a.Runtime); err != nil {
			return fmt.Errorf("update prepared-host runtime: %w", err)
		}
		lane, err := a.Lane.Inspect(ctx, resource)
		if err != nil {
			return fmt.Errorf("verify updated prepared-host runtime: %w", err)
		}
		if !lane.ServiceActive || lane.RuntimeSHA256 != resource.Runtime.SHA256 ||
			lane.RunningRuntimeSHA256 != resource.Runtime.SHA256 {
			return fmt.Errorf("prepared host runtime after update is installed=%s running=%s active=%t, want %s running",
				lane.RuntimeSHA256, lane.RunningRuntimeSHA256, lane.ServiceActive, resource.Runtime.SHA256)
		}
		if resource.Owned["worker_swap"] != "" && !lane.WorkerSwapReady {
			if err := a.Lane.EnsureWorkerSwap(ctx, resource); err != nil {
				return fmt.Errorf("ensure worker swap after runtime update: %w", err)
			}
			lane, err = a.Lane.Inspect(ctx, resource)
			if err != nil {
				return fmt.Errorf("verify worker swap after runtime update: %w", err)
			}
			if !lane.WorkerSwapReady {
				return errors.New("worker swap is not ready after runtime update")
			}
		}
		if err := a.recordPreparation(resource); err != nil {
			return err
		}
		return a.ensureRecoveryUserExecutor(ctx, resource)
	}
	if preparationErr == nil && preparationMatches(preparation, resource) {
		if targetErr == nil && target.EnrolledAt.Valid &&
			a.connected(target.LastSeenAt.String, target.LastSeenAt.Valid) {
			if err := a.Store.SetCapabilities(resource.Name, splitCapabilities(resource.Owned["capabilities"])); err != nil {
				return err
			}
			needsWorker := resource.Owned["worker_prerequisites"] != "" &&
				!target.ProviderFacts.OneDevWorker.DockerReady
			if resource.Owned["worker_swap"] != "" {
				lane, err := a.Lane.Inspect(ctx, resource)
				if err != nil {
					return fmt.Errorf("inspect worker prerequisites: %w", err)
				}
				needsSwap := !lane.WorkerSwapReady
				if needsWorker {
					if err := a.Lane.Prepare(ctx, resource, a.Runtime); err != nil {
						return fmt.Errorf("prepare worker prerequisites: %w", err)
					}
					lane, err = a.Lane.Inspect(ctx, resource)
					if err != nil {
						return fmt.Errorf("verify worker prerequisites: %w", err)
					}
					if !lane.WorkerReady || !lane.WorkerSwapReady {
						return fmt.Errorf("worker prerequisites after preparation are docker=%t swap=%t",
							lane.WorkerReady, lane.WorkerSwapReady)
					}
					if err := a.Lane.Enroll(ctx, resource, a.Runtime, ""); err != nil {
						return fmt.Errorf("restart prepared worker target: %w", err)
					}
					if err := a.waitForTarget(ctx, resource); err != nil {
						return err
					}
				} else if needsSwap {
					if err := a.Lane.EnsureWorkerSwap(ctx, resource); err != nil {
						return fmt.Errorf("ensure worker swap: %w", err)
					}
					lane, err = a.Lane.Inspect(ctx, resource)
					if err != nil {
						return fmt.Errorf("verify worker swap: %w", err)
					}
					if !lane.WorkerSwapReady {
						return errors.New("worker swap is not ready after preparation")
					}
				}
			}
			return a.ensureRecoveryUserExecutor(ctx, resource)
		}
	}
	lane, err := a.Lane.Inspect(ctx, resource)
	if err != nil {
		return fmt.Errorf("inspect authenticated SSH recovery lane: %w", err)
	}
	if lane.OS != "ubuntu" || lane.OSVersion != "26.04" || lane.Architecture != "amd64" {
		return errors.New("contract-2 prepared host must run Ubuntu 26.04 on x86_64")
	}
	capabilities := splitCapabilities(resource.Owned["capabilities"])
	if err := a.Store.CreateTarget(resource.Name, capabilities); err != nil && !errors.Is(err, store.ErrAlreadyExists) {
		return err
	}
	if err := a.Store.SetCapabilities(resource.Name, capabilities); err != nil {
		return err
	}
	if err := a.Lane.Prepare(ctx, resource, a.Runtime); err != nil {
		return fmt.Errorf("prepare host runtime: %w", err)
	}
	lane, err = a.Lane.Inspect(ctx, resource)
	if err != nil {
		return fmt.Errorf("verify prepared host runtime: %w", err)
	}
	if lane.RuntimeSHA256 != resource.Runtime.SHA256 {
		return fmt.Errorf("prepared host runtime sha256 is %s after install, want %s",
			lane.RuntimeSHA256, resource.Runtime.SHA256)
	}
	if resource.Owned["worker_prerequisites"] != "" && !lane.WorkerReady {
		return fmt.Errorf("worker prerequisites after install are docker=%t swap=%t",
			lane.WorkerReady, lane.WorkerSwapReady)
	}
	if resource.Owned["worker_swap"] != "" && !lane.WorkerSwapReady {
		return errors.New("worker swap is not ready after install")
	}
	if err := a.recordPreparation(resource); err != nil {
		return err
	}
	grant := ""
	if !lane.IdentityInstalled {
		usable, err := a.Store.EnrollmentTokenUsable(lane.EnrollmentTokenID, resource.Name)
		if err != nil {
			return err
		}
		if lane.EnrollmentTokenID == "" || !usable {
			issued, err := token.NewEnrollment()
			if err != nil {
				return err
			}
			if err := a.Store.ReplaceEnrollmentToken(issued.ID, resource.Name, issued.Verifier, time.Hour); err != nil {
				return err
			}
			grant = issued.Value
		}
	}
	if err := a.Lane.Enroll(ctx, resource, a.Runtime, grant); err != nil {
		return fmt.Errorf("enroll prepared host: %w", err)
	}
	if err := a.waitForTarget(ctx, resource); err != nil {
		return err
	}
	return a.ensureRecoveryUserExecutor(ctx, resource)
}

func (a TargetAdapter) ensureRecoveryUserExecutor(ctx context.Context, resource Resource) error {
	if resource.RecoveryUserExecutor == "" {
		return nil
	}
	executor, err := a.Store.ExecutorByID(resource.Name, resource.RecoveryUserExecutor)
	if errors.Is(err, store.ErrNotFound) {
		err = a.Store.CreateExecutor(resource.Name, resource.RecoveryUserExecutor, store.KindUserLinux,
			resource.RecoverySSH.User, []string{store.CapabilityUserConfiguration})
		if err != nil && !errors.Is(err, store.ErrAlreadyExists) {
			return err
		}
		executor, err = a.Store.ExecutorByID(resource.Name, resource.RecoveryUserExecutor)
	}
	if err != nil {
		return err
	}
	if err := validRecoveryUserExecutor(resource, executor); err != nil {
		return err
	}
	lane, err := a.Lane.Inspect(ctx, resource)
	if err != nil {
		return fmt.Errorf("inspect recovery user executor: %w", err)
	}
	ready := lane.RecoveryUserRuntimeSHA256 == resource.Runtime.SHA256 &&
		lane.RecoveryUserIdentityInstalled && lane.RecoveryUserServiceActive && lane.RecoveryUserToolsReady &&
		a.recoveryUserExecutorConnected(executor)
	if ready {
		return nil
	}
	if err := a.Lane.PrepareRecoveryUserExecutor(ctx, resource, a.Runtime); err != nil {
		return fmt.Errorf("prepare recovery user executor: %w", err)
	}
	lane, err = a.Lane.Inspect(ctx, resource)
	if err != nil {
		return fmt.Errorf("inspect prepared recovery user executor: %w", err)
	}
	localReady := lane.RecoveryUserRuntimeSHA256 == resource.Runtime.SHA256 &&
		lane.RecoveryUserIdentityInstalled && lane.RecoveryUserServiceActive && lane.RecoveryUserToolsReady
	if localReady {
		return a.waitForRecoveryUserExecutor(ctx, resource)
	}
	if lane.RecoveryUserIdentityInstalled {
		return errors.New("recovery user executor is not ready after preparation")
	}
	grant := ""
	usable, err := a.Store.ExecutorEnrollmentTokenUsable(lane.RecoveryUserEnrollmentTokenID,
		resource.Name, resource.RecoveryUserExecutor)
	if err != nil {
		return err
	}
	if lane.RecoveryUserEnrollmentTokenID == "" || !usable {
		issued, err := token.NewEnrollment()
		if err != nil {
			return err
		}
		if err := a.Store.SaveExecutorEnrollmentToken(issued.ID, resource.Name,
			resource.RecoveryUserExecutor, issued.Verifier, time.Hour); err != nil {
			return err
		}
		grant = issued.Value
	}
	if err := a.Lane.EnrollRecoveryUserExecutor(ctx, resource, a.Runtime, grant); err != nil {
		return fmt.Errorf("enroll recovery user executor: %w", err)
	}
	return a.waitForRecoveryUserExecutor(ctx, resource)
}

// validRecoveryUserExecutor accepts the declared identity holding the capability
// the platform owns. The platform creates it with only user-configuration;
// capabilities added later through an operator grant stay in place.
func validRecoveryUserExecutor(resource Resource, executor store.Executor) error {
	if executor.Kind != store.KindUserLinux || executor.OSSubject != resource.RecoverySSH.User ||
		!executor.Has(store.CapabilityUserConfiguration) {
		return fmt.Errorf("executor %s/%s must be user/linux subject %s holding %s capability",
			resource.Name, resource.RecoveryUserExecutor, resource.RecoverySSH.User,
			store.CapabilityUserConfiguration)
	}
	return nil
}

func (a TargetAdapter) recoveryUserExecutorConnected(executor store.Executor) bool {
	if !executor.EnrolledAt.Valid || !executor.LastSeenAt.Valid ||
		!a.connected(executor.LastSeenAt.String, true) {
		return false
	}
	enrolled, enrolledErr := time.Parse(time.RFC3339Nano, executor.EnrolledAt.String)
	seen, seenErr := time.Parse(time.RFC3339Nano, executor.LastSeenAt.String)
	return enrolledErr == nil && seenErr == nil && !seen.Before(enrolled)
}

func (a TargetAdapter) waitForRecoveryUserExecutor(ctx context.Context, resource Resource) error {
	ticker := time.NewTicker(250 * time.Millisecond)
	defer ticker.Stop()
	for {
		executor, err := a.Store.ExecutorByID(resource.Name, resource.RecoveryUserExecutor)
		if err == nil && a.recoveryUserExecutorConnected(executor) &&
			executor.OS == "ubuntu" && executor.OSVersion == "26.04" && executor.Architecture == "amd64" {
			return nil
		}
		if err != nil && !errors.Is(err, store.ErrNotFound) {
			return err
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("wait for executor/%s/%s mTLS heartbeat: %w",
				resource.Name, resource.RecoveryUserExecutor, ctx.Err())
		case <-ticker.C:
		}
	}
}

func (a TargetAdapter) waitForTarget(ctx context.Context, resource Resource) error {
	ticker := time.NewTicker(250 * time.Millisecond)
	defer ticker.Stop()
	for {
		target, err := a.Store.TargetByID(resource.Name)
		if err == nil && target.EnrolledAt.Valid && target.LastSeenAt.Valid &&
			target.OS == "ubuntu" && target.OSVersion == "26.04" && target.Architecture == "amd64" &&
			(resource.Owned["worker_prerequisites"] == "" || target.ProviderFacts.OneDevWorker.DockerReady) {
			return nil
		}
		if err != nil && !errors.Is(err, store.ErrNotFound) {
			return err
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("wait for target/%s mTLS heartbeat: %w", resource.Name, ctx.Err())
		case <-ticker.C:
		}
	}
}

// inspectOfflineTarget reads an enrolled intermittent host that stopped
// reporting from its recorded preparation and last heartbeat, without SSH. Its
// identity stays bound; every owned correction waits for the next heartbeat,
// and swap that only SSH can prove is reported unknown rather than current.
func inspectOfflineTarget(snapshot Snapshot, target store.Target, preparation store.HostPreparation,
	resource Resource) Snapshot {
	snapshot.Owned["runtime_sha256"] = preparation.RuntimeSHA256
	if resource.Owned["worker_swap"] != "" {
		snapshot.Owned["worker_swap"] = "unknown"
	}
	snapshot.Observed["phase"] = "target"
	snapshot.Observed["enrolled"] = "yes"
	snapshot.Observed["os"] = target.OS
	snapshot.Observed["os_version"] = target.OSVersion
	snapshot.Observed["architecture"] = target.Architecture
	snapshot.Observed["connected"] = "no"
	snapshot.Observed["target_health"] = "offline"
	snapshot.DeferredOwned = sortedKeys(resource.Owned)
	return snapshot
}

func (TargetAdapter) Retire(context.Context, Resource) error   { return nil }
func (TargetAdapter) Activate(context.Context, Resource) error { return nil }
func (TargetAdapter) Purge(context.Context, Resource) error    { return nil }

func managedHostSnapshot(resource Resource) Snapshot {
	return Snapshot{
		ProviderIdentity: "target/" + resource.Name + "/ssh/" + resource.RecoverySSH.HostKeySHA256,
		Owned:            map[string]string{},
		Observed:         map[string]string{},
		Immutable: map[string]string{
			"target_id": resource.Name, "recovery_endpoint": resource.RecoverySSH.Endpoint,
			"recovery_user":            resource.RecoverySSH.User,
			"recovery_host_key_sha256": resource.RecoverySSH.HostKeySHA256,
		},
	}
}

func preparationMatches(preparation store.HostPreparation, resource Resource) bool {
	return preparationLaneMatches(preparation, resource) &&
		preparation.RuntimeSHA256 == resource.Runtime.SHA256
}

func preparationLaneMatches(preparation store.HostPreparation, resource Resource) bool {
	return preparation.TargetID == resource.Name &&
		preparation.RecoveryEndpoint == resource.RecoverySSH.Endpoint &&
		preparation.RecoveryUser == resource.RecoverySSH.User &&
		preparation.RecoveryHostKey == resource.RecoverySSH.HostKeySHA256
}

func (a TargetAdapter) recordPreparation(resource Resource) error {
	return a.Store.RecordHostPreparation(store.HostPreparation{
		TargetID: resource.Name, RecoveryEndpoint: resource.RecoverySSH.Endpoint,
		RecoveryUser: resource.RecoverySSH.User, RecoveryHostKey: resource.RecoverySSH.HostKeySHA256,
		RuntimeSHA256: resource.Runtime.SHA256,
	})
}

func setCapabilities(snapshot *Snapshot, capabilities []string) {
	approved := append([]string(nil), capabilities...)
	sort.Strings(approved)
	snapshot.Owned["capabilities"] = strings.Join(approved, ",")
}

func setWorkerPrerequisites(snapshot *Snapshot, target store.Target) {
	if target.ProviderFacts.OneDevWorker.DockerReady {
		snapshot.Owned["worker_prerequisites"] = "docker"
	}
}

func (a TargetAdapter) connected(raw string, valid bool) bool {
	if !valid {
		return false
	}
	seen, err := time.Parse(time.RFC3339Nano, raw)
	current := time.Now
	if a.Now != nil {
		current = a.Now
	}
	return err == nil && current().Sub(seen) < 5*time.Minute
}

func runtimeMaterialComplete(runtime RuntimeMaterial) error {
	if runtime.BinaryPath == "" || runtime.CAFile == "" || runtime.API == "" || runtime.ServerName == "" {
		return errors.New("prepared-host runtime binary, CA, API and TLS server name must be configured")
	}
	return nil
}

func validHostRuntime(runtime *HostRuntime) error {
	if runtime == nil {
		return errors.New("prepared-host runtime is not selected")
	}
	digest, err := hex.DecodeString(runtime.SHA256)
	if err != nil || len(digest) != sha256.Size || runtime.SHA256 != strings.ToLower(runtime.SHA256) {
		return errors.New("prepared-host runtime sha256 must be 64 lowercase hexadecimal characters")
	}
	return nil
}

func fileSHA256(path string) (string, error) {
	file, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer file.Close()
	hash := sha256.New()
	if _, err := io.Copy(hash, file); err != nil {
		return "", err
	}
	return hex.EncodeToString(hash.Sum(nil)), nil
}
