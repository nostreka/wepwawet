package revision

import (
	"testing"

	"github.com/nostreka/wepwawet/internal/contract"
)

// Catches: an accepted standalone credential grant disappearing from the
// operator's semantic plan while deployment and unit changes remain visible.
func TestDesiredImpactResourcesIncludesStandaloneCredential(t *testing.T) {
	resources := desiredImpactResources(contract.Result{Credentials: []contract.PlacedCredential{{
		Name: "computer-use-jamie", Binding: contract.BindingSSHComputerUse,
		Owner: "jamie", Target: "alder", Executor: "jamie", State: contract.InstallationActive,
	}}}, nil)
	credential, found := resources["credential/computer-use-jamie"]
	if !found || credential.Kind != "credential" || credential.State["owner"] != "jamie" ||
		credential.State["binding"] != contract.BindingSSHComputerUse {
		t.Fatalf("credential impact = %+v, found=%t", credential, found)
	}
}
