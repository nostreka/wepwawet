package identity

import (
	"testing"

	"github.com/nostreka/wepwawet/internal/instance"
	"github.com/nostreka/wepwawet/internal/instance/instancetest"
)

func TestGitHubDeploymentRepositorySitsNextToTheProduct(t *testing.T) {
	config := instancetest.Fixture()
	config.Forge, config.RegistryHost = "github", "ghcr.io"
	restore, err := instance.Override(config)
	if err != nil {
		t.Fatal(err)
	}
	defer restore()
	if got := DeploymentPath("example/shop"); got != "example/shop-deployment" {
		t.Fatalf("DeploymentPath = %q", got)
	}
	product, deployment, err := DeploymentFor("example/shop-deployment")
	if product != "example/shop" || deployment != "example-shop" || err != nil {
		t.Fatalf("DeploymentFor = %q, %q, %v", product, deployment, err)
	}
	for _, path := range []string{"example/shop", "example/-deployment", "example/shop/deployment", "deployment"} {
		if IsDeploymentChild(path) {
			t.Errorf("%s is a deployment repository", path)
		}
	}
}
