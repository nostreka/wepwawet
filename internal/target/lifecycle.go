package target

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/nostreka/wepwawet/internal/contract"
)

const (
	// OpRestart restarts the existing live Compose containers in place.
	OpRestart = "unit.restart"
	// OpRetire removes a unit's active runtime while preserving recoverable state.
	OpRetire = "unit.retire"
	// OpPurge removes the retained state of an already retired stateless unit.
	OpPurge = "unit.purge"
)

// PurgeBinding names a dynamic database role whose lease has already retired.
type PurgeBinding struct {
	Alias   string `json:"alias"`
	Service string `json:"service"`
}

// Lifecycle is the value-free target payload shared by retirement and purge.
// RouteHosts names only HTTP route hostnames, which retirement withdraws from
// Caddy. PublicationHosts names publication hostnames. Central DNS withdrawal
// uses the union. The loopback allocations a purge releases are not named
// here: the target holds them, so it releases what it holds rather than what a
// document happens to describe.
type Lifecycle struct {
	Deployment       string   `json:"deployment"`
	Unit             string   `json:"unit"`
	Executor         string   `json:"executor,omitempty"`
	RouteHosts       []string `json:"route_hosts,omitempty"`
	PublicationHosts []string `json:"publication_hosts,omitempty"`
	// Abandon records that retirement replaced desired state only because the
	// attached deployment repository no longer exists on the forge.
	Abandon bool `json:"abandon,omitempty"`
	// RetainVolumes makes stateful purge explicit. Purge never deletes named
	// Docker volumes; this flag authorizes releasing only Wepwawet-owned state.
	RetainVolumes    bool           `json:"retain_volumes,omitempty"`
	DatabaseBindings []PurgeBinding `json:"database_bindings,omitempty"`
	// DatabaseProvider names this unit's own SQL service when the unit is a
	// shared database runtime. It makes retirement and purge check the live
	// cluster for consumer databases, independently of any journal.
	DatabaseProvider string         `json:"database_provider,omitempty"`
	IAM              *IAMActivation `json:"iam,omitempty"`
	OIDCClients      []string       `json:"oidc_clients,omitempty"`
	ServiceGrants    []string       `json:"service_grants,omitempty"`
}

// RetirementRuntime stops and removes Compose containers and networks without
// deleting named volumes.
type RetirementRuntime interface {
	Down(dir, project string) error
}

// Retire removes active runtime state and every materialized secret, but keeps
// the bundle needed to restore the same unit identity. Repeating it is safe
// after any partially completed run.
func Retire(rt RetirementRuntime, stateDir, payload string, pub Publisher) (status, result string, err error) {
	lifecycle, err := decodeLifecycle(payload)
	if err != nil {
		return statusFailed, encodeResult(map[string]string{"error": err.Error()}), nil
	}
	if retained, err := retainedConsumerDatabases(rt, lifecycle); err != nil {
		return statusFailed, encodeResult(map[string]string{"error": err.Error()}), nil
	} else if len(retained) > 0 {
		return statusFailed, encodeResult(map[string]any{
			"error":              "the database provider still holds consumer databases",
			"retained_databases": len(retained),
		}), nil
	}
	dir := filepath.Join(stateDir, "units", lifecycle.Deployment, lifecycle.Unit)
	if grants, ok := rt.(ServiceGrantRuntime); ok {
		for _, id := range lifecycle.ServiceGrants {
			grantDir := filepath.Join(stateDir, "grants", id)
			project := ServiceGrantProject(id)
			if err := markServiceGrantWithdrawn(grantDir); err != nil {
				return statusFailed, encodeResult(map[string]string{"error": err.Error()}), nil
			}
			if err := grants.StopServiceGrantIngress(grantDir, project); err != nil {
				return statusFailed, encodeResult(map[string]string{"error": err.Error()}), nil
			}
			if err := grants.DownServiceGrant(grantDir, project); err != nil {
				return statusFailed, encodeResult(map[string]string{"error": err.Error()}), nil
			}
			if err := os.RemoveAll(grantDir); err != nil {
				return statusFailed, encodeResult(map[string]string{"error": err.Error()}), nil
			}
		}
	}
	if err := applyOIDCLifecycle(lifecycle, pub.BindIP, false); err != nil {
		return statusFailed, encodeResult(map[string]string{"error": err.Error()}), nil
	}
	if err := rt.Down(dir, ProjectName(lifecycle.Deployment, lifecycle.Unit)); err != nil {
		return statusFailed, encodeResult(map[string]string{"error": err.Error()}), nil
	}
	if gr, ok := rt.(GrantRuntime); ok {
		if err := CleanupUnitGrants(gr, lifecycle.Deployment, lifecycle.Unit); err != nil {
			return statusFailed, encodeResult(map[string]string{"error": err.Error()}), nil
		}
	}
	if err := removeRoute(pub, lifecycle.RouteHosts); err != nil {
		return statusFailed, encodeResult(map[string]string{"error": err.Error()}), nil
	}
	matches, err := filepath.Glob(filepath.Join(dir, "secrets-*.env"))
	if err != nil {
		return statusFailed, encodeResult(map[string]string{"error": err.Error()}), nil
	}
	for _, path := range matches {
		if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
			return statusFailed, encodeResult(map[string]string{"error": err.Error()}), nil
		}
	}
	// The unit no longer runs, so every materialized file bundle goes with the
	// environment files. Only Wepwawet-owned unit state is touched.
	if err := os.RemoveAll(filepath.Join(dir, bundleDir)); err != nil {
		return statusFailed, encodeResult(map[string]string{"error": err.Error()}), nil
	}
	return statusSucceeded, encodeResult(map[string]any{
		"deployment": lifecycle.Deployment, "unit": lifecycle.Unit, "retired": true,
	}), nil
}

// retainedConsumerDatabases is the provider retirement preflight. It asks the
// live cluster rather than any journal, so a lost or stale record cannot
// authorize destroying a database, and it names how many identities are
// retained without naming their contents. It is a preflight against the
// runtime, not a second inventory authority: consumer unit purge remains the
// only thing that removes a database.
func retainedConsumerDatabases(rt any, lifecycle Lifecycle) ([]string, error) {
	if lifecycle.DatabaseProvider == "" {
		return nil, nil
	}
	sqlx, ok := rt.(IssuerSQL)
	if !ok {
		return nil, errors.New("this target cannot check the database provider")
	}
	return ProviderDatabaseNames(sqlx, ProjectName(lifecycle.Deployment, lifecycle.Unit),
		lifecycle.DatabaseProvider)
}

// Purge removes the retained bundle and allocation of a retired unit. Named
// volumes are outside this operation and are always left intact.
func Purge(ports PortStore, stateDir, payload string) (status, result string, err error) {
	lifecycle, err := decodeLifecycle(payload)
	if err != nil {
		return statusFailed, encodeResult(map[string]string{"error": err.Error()}), nil
	}
	dir := filepath.Join(stateDir, "units", lifecycle.Deployment, lifecycle.Unit)
	if err := applyOIDCLifecycle(lifecycle, "", true); err != nil {
		return statusFailed, encodeResult(map[string]string{"error": err.Error()}), nil
	}
	if err := os.RemoveAll(dir); err != nil {
		return statusFailed, encodeResult(map[string]string{"error": err.Error()}), nil
	}
	if err := releaseAllocations(ports, lifecycle.Deployment, lifecycle.Unit); err != nil {
		return statusFailed, encodeResult(map[string]string{"error": err.Error()}), nil
	}
	data := "none"
	if lifecycle.RetainVolumes {
		data = "volumes-retained"
	}
	return statusSucceeded, encodeResult(map[string]any{
		"deployment": lifecycle.Deployment, "unit": lifecycle.Unit, "purged": true, "data": data,
	}), nil
}

func applyOIDCLifecycle(lifecycle Lifecycle, bindIP string, delete bool) error {
	if lifecycle.IAM == nil || len(lifecycle.OIDCClients) == 0 {
		return nil
	}
	if lifecycle.IAM.SystemJWT == "" {
		return fmt.Errorf("oidc lifecycle needs a System JWT")
	}
	if managementIP(lifecycle.IAM, bindIP) == "" || lifecycle.IAM.Port <= 0 {
		return fmt.Errorf("oidc lifecycle needs the management listener")
	}
	client := iamClientFrom(lifecycle.IAM, bindIP)
	for _, alias := range lifecycle.OIDCClients {
		appName := oidcApplicationName(lifecycle.Deployment, lifecycle.Unit, alias)
		var err error
		if delete {
			err = client.RemoveOIDCApp(lifecycle.Deployment, appName)
		} else {
			err = client.DeactivateOIDCApp(lifecycle.Deployment, appName)
		}
		if err != nil {
			return err
		}
	}
	return nil
}

func decodeLifecycle(payload string) (Lifecycle, error) {
	var lifecycle Lifecycle
	if err := json.Unmarshal([]byte(payload), &lifecycle); err != nil {
		return Lifecycle{}, errors.New("malformed lifecycle payload")
	}
	if err := contract.ValidIdent(lifecycle.Deployment); err != nil {
		return Lifecycle{}, err
	}
	if err := contract.ValidIdent(lifecycle.Unit); err != nil {
		return Lifecycle{}, err
	}
	for _, host := range lifecycle.RouteHosts {
		if contract.ValidPrivateRouteHost(host) != nil && contract.ValidPublicRouteHost(host) != nil {
			return Lifecycle{}, fmt.Errorf("route host %q is invalid", host)
		}
	}
	for _, host := range lifecycle.PublicationHosts {
		if contract.ValidPublicHost(host) != nil {
			return Lifecycle{}, fmt.Errorf("publication host %q is invalid", host)
		}
	}
	for _, grant := range lifecycle.ServiceGrants {
		if !strings.HasPrefix(grant, "sg-") || len(grant) != 35 {
			return Lifecycle{}, fmt.Errorf("service grant %q is invalid", grant)
		}
	}
	return lifecycle, nil
}

// BindingHosts is the union of route and publication hostnames this unit
// still names, used for central DNS withdrawal.
func (l Lifecycle) BindingHosts() []string {
	seen := map[string]bool{}
	var hosts []string
	for _, host := range append(append([]string{}, l.RouteHosts...), l.PublicationHosts...) {
		if seen[host] {
			continue
		}
		seen[host] = true
		hosts = append(hosts, host)
	}
	return hosts
}

// removeRoute withdraws every hostname this unit published. A route's site
// block and private material are named after its canonical host and an alias
// owns no file of its own, so removing by name withdraws exactly this unit's
// routes and nothing else.
func removeRoute(pub Publisher, hosts []string) error {
	if len(hosts) == 0 {
		return nil
	}
	if pub.CaddyDir == "" || pub.Reload == nil {
		return errors.New("route publisher is not configured")
	}
	for _, host := range hosts {
		if err := unlinkRoute(pub.CaddyDir, host); err != nil {
			return err
		}
	}
	if err := pub.Reload(); err != nil {
		return fmt.Errorf("caddy reload: %w", err)
	}
	return nil
}

// unlinkRoute removes one route's site block and its private material. Caddy
// serves what it was last told to serve, so unlinking alone withdraws nothing
// until a reload succeeds.
func unlinkRoute(dir, host string) error {
	for _, suffix := range []string{".caddy", ".crt", ".key"} {
		if err := os.Remove(filepath.Join(dir, host+suffix)); err != nil && !os.IsNotExist(err) {
			return err
		}
	}
	return nil
}
