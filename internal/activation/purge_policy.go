package activation

import (
	"fmt"
	"slices"
	"strings"

	"github.com/nostreka/wepwawet/internal/authority"
	"github.com/nostreka/wepwawet/internal/store"
	"github.com/nostreka/wepwawet/internal/target"
)

// LifecycleIssuerPolicy preserves active consumers and grants only cleanup
// operations for the unit being purged. Retirement and both purge outcomes
// restore the active policy, even when the last consumer is gone.
func LifecycleIssuerPolicy(grants, history []store.IssuerGrantPath, unit target.Lifecycle, purging bool) string {
	// An abandoned unit can still be active until retirement commits.
	grants = slices.DeleteFunc(grants, func(g store.IssuerGrantPath) bool {
		return g.ConsumerDeployment == unit.Deployment && g.ConsumerUnit == unit.Unit
	})
	policy := authority.TargetIssuerPolicy(issuerPolicyPaths(grants))
	if purging {
		policy += purgePolicy(history)
	}
	if policy == "" {
		// OpenBao rejects an empty document. Leave no database permissions.
		return `path "database/*" { capabilities = ["deny"] }`
	}
	return policy
}

func purgePolicy(history []store.IssuerGrantPath) string {
	var policy strings.Builder
	seen := map[string]bool{}
	add := func(path, capability string) {
		if !seen[path] {
			fmt.Fprintf(&policy, "path %q { capabilities = [%q] }\n", path, capability)
			seen[path] = true
		}
	}
	for _, g := range history {
		id := target.DatabaseIdentity(g.ConsumerDeployment, g.ConsumerUnit, g.ConsumerAlias)
		conn := target.DatabaseConnectionName(id, g.Generation)
		add("database/reset/"+conn, "update")
		add("database/config/"+conn, "delete")
		add("database/roles/"+target.JobLeaseRole(id, g.Generation), "delete")
		if g.Mode == store.DatabaseModeIssued {
			add("database/static-roles/"+target.DatabaseStaticRole(id), "delete")
		} else {
			role := target.DatabaseLeaseRole(id, g.Service)
			add("database/roles/"+role, "delete")
			add("sys/leases/revoke/database/creds/"+role+"/*", "update")
		}
	}
	return policy.String()
}
