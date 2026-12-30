package identity

import (
	"errors"
	"fmt"
	"strings"

	"github.com/nostreka/wepwawet/internal/instance"
)

// DeploymentChild is the one project name a product's deployment may use on
// OneDev, and the suffix of its repository's name on GitHub, which has no
// child projects: <owner>/<product>-deployment. A
// product repository at <workspace>/<product> owns at most one direct child
// with this name, and a deployment repository anywhere else is invalid.
const DeploymentChild = "deployment"

// ErrNotDeploymentChild reports a project path that is not a product's direct
// deployment child.
var ErrNotDeploymentChild = errors.New("identity: not a product's deployment repository")

// Repository is the stable logical identity of a bound repository: the forge
// and the forge's own project id. The project path and default branch are live
// metadata, so renaming a project refreshes it instead of creating another
// repository.
func Repository(forge string, projectID int64) string {
	return fmt.Sprintf("repository/%s/%d", forge, projectID)
}

// DeploymentFor derives the product project path and the stable deployment
// identity carried by the deployment child at path. The deployment identity is
// never supplied by an operator: <workspace>/<product>/deployment is
// <workspace>-<product>.
func DeploymentFor(path string) (product, deployment string, err error) {
	segments := strings.Split(strings.Trim(path, "/"), "/")
	if instance.Current().Forge == "github" {
		// Read the GitHub name as the OneDev path it stands for.
		if name, found := strings.CutSuffix(segments[len(segments)-1], "-"+DeploymentChild); found && name != "" {
			segments = append(segments[:len(segments)-1], name, DeploymentChild)
		} else {
			segments = nil
		}
	}
	if len(segments) != 3 || segments[2] != DeploymentChild {
		return "", "", fmt.Errorf("%q: %w", path, ErrNotDeploymentChild)
	}
	return segments[0] + "/" + segments[1], segments[0] + "-" + segments[1], nil
}

// DeploymentPath is the path of the deployment repository of product.
func DeploymentPath(product string) string {
	if instance.Current().Forge == "github" {
		return product + "-" + DeploymentChild
	}
	return product + "/" + DeploymentChild
}

// IsDeploymentChild reports whether path names a product's deployment child,
// which is the only repository that may own a deployment.
func IsDeploymentChild(path string) bool {
	_, _, err := DeploymentFor(path)
	return err == nil
}
