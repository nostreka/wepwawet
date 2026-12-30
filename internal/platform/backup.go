package platform

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/nostreka/wepwawet/internal/backuppolicy"
	"github.com/nostreka/wepwawet/internal/store"
)

// KopiaAdapter observes the platform-selected application backup provider.
// Repositories, endpoints and credentials remain root-owned target state; the
// platform document names only the standard policy and the backup-capable fleet.
type KopiaAdapter struct {
	Store *store.Store
	Now   func() time.Time
}

// brokerFactWindow bounds how old a target's last authenticated heartbeat may
// be before it no longer counts as an available backup executor.
const brokerFactWindow = 5 * time.Minute

func (a KopiaAdapter) Inspect(_ context.Context, resource Resource) (Snapshot, error) {
	snapshot := Snapshot{Owned: map[string]string{}, Observed: map[string]string{}}
	prerequisite := func(format string, args ...any) {
		snapshot.Prerequisites = append(snapshot.Prerequisites, fmt.Sprintf(format, args...))
	}
	if resource.State == StateRetired {
		return recordedSnapshot(a.Store, resource, snapshot)
	}
	catalog, err := a.Store.BackupPolicyCatalog()
	switch {
	case errors.Is(err, store.ErrNotFound):
		prerequisite("the backup policy catalog must be applied from the infrastructure repository")
	case err != nil:
		return Snapshot{}, err
	default:
		snapshot.Observed["catalog_revision"] = fmt.Sprintf("%d", catalog.Revision)
		snapshot.Observed["catalog_source"] = catalog.SourceRevision
		found := false
		for _, policy := range catalog.Policies {
			if policy.Name != resource.Policy {
				continue
			}
			found = true
			snapshot.Observed["policy"] = policy.Name
			for _, capture := range policy.Captures {
				snapshot.Observed["capture/"+capture.Name] = capture.Schedule + "|" +
					capture.RandomizedDelay + "|" + strings.Join(capture.Destinations, ",")
			}
		}
		if !found {
			prerequisite("applied catalog revision %d does not define policy %s", catalog.Revision, resource.Policy)
		}
	}
	snapshot.Observed["brokers"] = strings.Join(resource.Hosts, ",")
	if len(resource.Hosts) == 0 {
		prerequisite("no active host declares the backup capability")
		return snapshot, nil
	}
	now := time.Now
	if a.Now != nil {
		now = a.Now
	}
	complete := true
	for _, host := range resource.Hosts {
		target, err := a.Store.TargetByID(host)
		if errors.Is(err, store.ErrNotFound) {
			prerequisite("backup host %s is not an enrolled target", host)
			complete = false
			continue
		}
		if err != nil {
			return Snapshot{}, err
		}
		fresh := false
		if target.LastSeenAt.Valid {
			seen, err := time.Parse(time.RFC3339Nano, target.LastSeenAt.String)
			fresh = err == nil && now().Sub(seen) < brokerFactWindow
		}
		if !fresh {
			prerequisite("backup host %s has not reported an authenticated heartbeat recently", host)
			complete = false
			continue
		}
		// A fresh host's declared foundation sources are observed platform
		// state: which target the control plane plans each capture on.
		for _, source := range target.ProviderFacts.Backup.Foundations {
			key := "foundation/" + source
			if snapshot.Observed[key] != "" {
				snapshot.Observed[key] += ","
			}
			snapshot.Observed[key] += host
		}
	}
	if complete && len(snapshot.Prerequisites) == 0 {
		snapshot.ProviderIdentity = "kopia:" + backuppolicy.DestinationMnemosyneSFTP + "+" +
			backuppolicy.DestinationMnemosyneB2
	}
	return snapshot, nil
}

// Apply owns no correctable field: schedules and retention come from the
// applied catalog, while repository connection and credentials remain root-only.
func (KopiaAdapter) Apply(_ context.Context, _ Resource, changes []Change) error {
	for _, change := range changes {
		if change.Class == "owned" {
			return fmt.Errorf("the kopia adapter cannot correct %s", change.Field)
		}
	}
	return nil
}

func (a KopiaAdapter) Retire(context.Context, Resource) error {
	coverage, err := a.Store.CountExecutableBackupCoverage()
	if err != nil {
		return err
	}
	if coverage > 0 {
		return fmt.Errorf("cannot retire the backup module: %d executable backup declarations still use it", coverage)
	}
	return nil
}

func (KopiaAdapter) Activate(context.Context, Resource) error { return nil }

func (a KopiaAdapter) Purge(ctx context.Context, resource Resource) error {
	if err := a.Retire(ctx, resource); err != nil {
		return err
	}
	points, err := a.Store.CountBackupPoints()
	if err != nil {
		return err
	}
	if points > 0 {
		return fmt.Errorf("cannot purge the backup module: %d recorded backup points are retained data", points)
	}
	return nil
}

var _ Adapter = KopiaAdapter{}
