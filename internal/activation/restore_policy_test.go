package activation

import (
	"strings"
	"testing"

	"github.com/nostreka/wepwawet/internal/store"
	"github.com/nostreka/wepwawet/internal/target"
)

// catches: a restore into generation 2 being refused because the target
// policy still only named the live generation's OpenBao connection
func TestIssuerPolicyIncludesReservedGeneration(t *testing.T) {
	identity := target.DatabaseIdentity("nostreka-pgvector-proof", "alder", "application_database")
	paths := issuerPolicyPaths([]store.IssuerGrantPath{{
		ConsumerDeployment: "nostreka-pgvector-proof", ConsumerUnit: "alder",
		ConsumerAlias: "application_database", Service: "proof",
		Generation: 1, Reserved: 2,
	}})
	connection := target.DatabaseConnectionName(identity, 2)
	wants := map[string]bool{
		"database/config/" + connection: false,
		"database/reset/" + connection:  false,
	}
	for _, path := range paths {
		if _, ok := wants[path]; ok {
			wants[path] = true
		}
	}
	for path, found := range wants {
		if !found {
			t.Fatalf("reserved generation path %s missing from %s", path, strings.Join(paths, " "))
		}
	}
}
