package store

import (
	"testing"

	"github.com/nostreka/wepwawet/internal/contract"
)

// Catches a byte-identical rebuild hiding the selected report or inheriting a selection from another release.
func TestFleetImagesFollowTheCurrentPromotionOnly(t *testing.T) {
	const project = "product/deployment"
	summary := contract.Result{
		Artifacts: []contract.ArtifactPin{{PackagePath: "pkg", Digest: "digest", Service: "worker"}},
		Images:    []contract.ImagePin{{Unit: "prod", Service: "sidecar", PackagePath: "pkg", Digest: "digest"}},
	}
	reports := map[string][]Artifact{"pkg@digest": {
		{DeploymentRepositoryPath: project, Service: "worker", SourceCommit: "old", PromotionState: PromotionSuperseded, PublicInputs: []PublicInput{{Version: "v1"}}},
		{DeploymentRepositoryPath: project, Service: "worker", SourceCommit: "selected", PromotionState: PromotionCurrent, PublicInputs: []PublicInput{{Version: "v2"}}},
		{DeploymentRepositoryPath: project, Service: "other", SourceCommit: "unrelated", PromotionState: PromotionCurrent},
	}}
	for _, head := range []string{project, "other/deployment", ""} {
		sources := fleetImages(summary, "prod", head, reports)[0].Sources
		if len(sources) != 3 || sources[0].Current || sources[1].Current != (head == project) || sources[2].Current {
			t.Fatalf("head %q, sources %+v", head, sources)
		}
		if len(sources[0].PublicInputs) != 1 || sources[0].PublicInputs[0].Version != "v1" ||
			len(sources[1].PublicInputs) != 1 || sources[1].PublicInputs[0].Version != "v2" || len(sources[2].PublicInputs) != 0 {
			t.Fatalf("head %q, public inputs crossed between reports: %+v", head, sources)
		}
	}
}

// Catches: a pin followed in one unit lending its source to another unit that
// happens to run the same bytes.
func TestFleetImagesKeepAUnitPromotionInItsUnit(t *testing.T) {
	const project = "product/deployment"
	summary := contract.Result{
		Artifacts: []contract.ArtifactPin{{PackagePath: "pkg", Digest: "digest", Service: "app", Unit: "prod", ReleaseGroup: "suite"}},
		Images: []contract.ImagePin{{Unit: "prod", Service: "app", PackagePath: "pkg", Digest: "digest"},
			{Unit: "dev", Service: "app", PackagePath: "pkg", Digest: "digest"}},
	}
	reports := map[string][]Artifact{"pkg@digest": {
		{DeploymentRepositoryPath: project, Service: "app", Unit: "prod", PromotionState: PromotionCurrent},
		{DeploymentRepositoryPath: project, Service: "app", PromotionState: PromotionCurrent},
	}}
	for unit, followed := range map[string]bool{"prod": true, "dev": false} {
		image := fleetImages(summary, unit, project, reports)[0]
		if image.Sources[0].Current != followed || image.Sources[1].Current || (image.ReleaseGroup == "suite") != followed {
			t.Errorf("%s: %+v", unit, image)
		}
	}
}
