package cli

import (
	"bytes"
	"context"
	"embed"
	"errors"
	"flag"
	"fmt"
	"io"
	"strings"
	"text/template"
	"time"

	"github.com/nostreka/wepwawet/internal/authority"
	"github.com/nostreka/wepwawet/internal/contract"
	"github.com/nostreka/wepwawet/internal/forge"
	"github.com/nostreka/wepwawet/internal/identity"
	"github.com/nostreka/wepwawet/internal/instance"
	"github.com/nostreka/wepwawet/internal/store"
	"github.com/nostreka/wepwawet/internal/token"
)

const (
	// deploymentBranch is the branch the template's CI submits from. A created
	// repository has exactly one such branch, so it is not an input.
	deploymentBranch = "main"
)

// forgeName is the one forge this installation binds repositories on. It is
// half of a repository's stable identity.
func forgeName() string {
	if name := instance.Current().Forge; name != "" {
		return name
	}
	return forge.OneDevName // a command that needs no instance configuration
}

// projectPath is the recorded form of a path an operator typed. GitHub ignores
// case and its registry accepts only lower case.
func projectPath(typed string) string {
	path := strings.Trim(typed, "/")
	if forgeName() == forge.GitHubName {
		path = strings.ToLower(path)
	}
	return path
}

//go:embed template/deployment.yaml template/onedev-buildspec.yml template/github-workflow.yml
var deploymentTemplate embed.FS

func runDeployment(args []string, stdout io.Writer) error {
	if len(args) == 0 {
		return errors.New(deploymentUsage)
	}
	switch args[0] {
	case "create":
		return runDeploymentCreate(args[1:], stdout)
	case "attach":
		return runDeploymentAttach(args[1:], stdout)
	case "detach":
		return runDeploymentDetach(args[1:], stdout)
	default:
		return errors.New(deploymentUsage)
	}
}

const deploymentUsage = `usage: wepwawet deployment create --product <forge/path>
       wepwawet deployment attach --project <forge/path>
       wepwawet deployment detach --project <forge/path>`

// runDeploymentAttach attaches a product's one stable deployment to an already
// bound deployment child.
func runDeploymentAttach(args []string, stdout io.Writer) error {
	flags := flag.NewFlagSet("deployment attach", flag.ContinueOnError)
	project := flags.String("project", "", "bound deployment child, for example acme/app/deployment")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if *project == "" {
		return errors.New("--project is required")
	}
	database, err := openStore()
	if err != nil {
		return err
	}
	defer database.Close()

	child := projectPath(*project)
	deployment, err := attachDeployment(database, child)
	if err != nil {
		return err
	}
	fmt.Fprintf(stdout, "attached deployment=%s repository=%s\n", deployment, child)
	return nil
}

// attachDeployment attaches the deployment identity derived from the child's
// own path. The identity is never operator-supplied, and only the direct child
// named deployment beneath a bound product repository may carry one.
func attachDeployment(database *store.Store, child string) (string, error) {
	product, deployment, err := identity.DeploymentFor(child)
	if err != nil {
		return "", err
	}
	if err := contract.ValidIdent(deployment); err != nil {
		return "", fmt.Errorf("deployment identity derived from %s: %w", child, err)
	}
	repository, err := database.RepositoryByPath(forgeName(), child)
	if errors.Is(err, store.ErrNotFound) {
		return "", fmt.Errorf("%s is not bound; bind it first with "+
			`"wepwawet repository bind --project %s"`, child, child)
	} else if err != nil {
		return "", err
	}
	if _, err := database.RepositoryByPath(forgeName(), product); errors.Is(err, store.ErrNotFound) {
		return "", fmt.Errorf("the product repository %s is not bound, so %s cannot be its "+
			"deployment child", product, child)
	} else if err != nil {
		return "", err
	}
	if _, err := database.AttachDeployment(repository.ID, deployment); err != nil {
		return "", fmt.Errorf("attach deployment %s: %w", deployment, err)
	}
	return deployment, nil
}

func runDeploymentDetach(args []string, stdout io.Writer) error {
	flags := flag.NewFlagSet("deployment detach", flag.ContinueOnError)
	project := flags.String("project", "", "bound deployment child, for example acme/app/deployment")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if *project == "" {
		return errors.New("--project is required")
	}
	database, err := openStore()
	if err != nil {
		return err
	}
	defer database.Close()

	child := projectPath(*project)
	if _, _, err := identity.DeploymentFor(child); err != nil {
		return err
	}
	repository, err := database.RepositoryByPath(forgeName(), child)
	if errors.Is(err, store.ErrNotFound) {
		fmt.Fprintf(stdout, "detached repository=%s already-unbound\n", child)
		return nil
	} else if err != nil {
		return err
	}
	detached, err := database.DetachDeployment(repository.ID)
	if err != nil {
		return err
	}
	fmt.Fprintf(stdout, "detached repository=%s identity=%s\n",
		child, identity.Repository(detached.Forge, detached.ProjectID))
	return nil
}

// runDeploymentCreate creates, binds and attaches the one allowed deployment
// child of a bound product repository as one operator flow.
func runDeploymentCreate(args []string, stdout io.Writer) error {
	flags := flag.NewFlagSet("deployment create", flag.ContinueOnError)
	product := flags.String("product", "", "bound OneDev product project, for example acme/app")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if *product == "" {
		return errors.New("--product is required")
	}
	child := identity.DeploymentPath(projectPath(*product))
	_, deployment, err := identity.DeploymentFor(child)
	if err != nil {
		return err
	}
	if err := contract.ValidIdent(deployment); err != nil {
		return fmt.Errorf("deployment identity derived from %s: %w", child, err)
	}

	document, err := renderDocument(deployment)
	if err != nil {
		return err
	}
	ci, err := renderCI()
	if err != nil {
		return err
	}

	database, err := openStore()
	if err != nil {
		return err
	}
	defer database.Close()

	// The product's own binding is what authorizes Wepwawet to own resources
	// beneath it, so it is a precondition rather than something create creates.
	parent, err := database.RepositoryByPath(forgeName(), projectPath(*product))
	if errors.Is(err, store.ErrNotFound) {
		return fmt.Errorf("the product repository %s is not bound; bind it first with "+
			`"wepwawet repository bind --project %s"`, *product, *product)
	} else if err != nil {
		return err
	}
	guard, err := database.LockRepositoryUse(parent.ID)
	if err != nil {
		return err
	}
	defer guard.Close()

	if _, err := database.RepositoryByDeployment(deployment); err == nil {
		return fmt.Errorf("deployment %s is already attached; rebinding is a separate administrative operation",
			deployment)
	} else if !errors.Is(err, store.ErrNotFound) {
		return err
	}

	client, err := openAuthority()
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()

	forgeClient, err := openForge(ctx, client)
	if err != nil {
		return err
	}
	parentID, err := forgeClient.ProjectID(ctx, *product)
	if err != nil {
		return fmt.Errorf("resolve product project %s: %w", *product, err)
	}
	// An existing child is either an unrelated project or the remains of an
	// interrupted run. Neither may be adopted or overwritten here, so the
	// command stops before its first mutation and says how to finish forward.
	if _, err := forgeClient.ProjectID(ctx, child); err == nil {
		return fmt.Errorf("project %s already exists and deployment create never adopts it; "+
			`bind an initialized repository with "wepwawet repository bind --project %s" and `+
			`attach it with "wepwawet deployment attach --project %s", `+
			"or remove the project and create it again", child, child, child)
	} else if !errors.Is(err, forge.ErrNotFound) {
		return fmt.Errorf("check project %s: %w", child, err)
	}

	projectID, notice, err := forgeClient.CreateDeployment(ctx, parentID, child, deploymentBranch,
		fmt.Sprintf("Wepwawet desired state of the %s deployment.", deployment),
		"Initialize the "+deployment+" deployment repository", document, ci)
	if projectID == 0 {
		return err
	}
	// From here the child exists. Every remaining failure names that partial
	// state instead of leaving the operator to discover it.
	partial := func(err error) error {
		return fmt.Errorf("%w; project %s now exists and is not bound, so finish it forward or "+
			"remove it before creating it again", err, child)
	}
	if err != nil {
		return partial(err)
	}
	if _, err := forgeClient.BranchHead(ctx, projectID, deploymentBranch); err != nil {
		return partial(fmt.Errorf("resolve branch %s: %w", deploymentBranch, err))
	}

	// A deployment child submits revisions and publishes nothing, so this binds
	// the submission identity alone: no publisher is provisioned here, and the
	// product's own manager grant is what already authorized creating the child.
	_, issued, err := bindRepository(ctx, database, client, forgeClient, child, projectID,
		deploymentBranch)
	if err != nil {
		return partial(err)
	}
	if _, err := attachDeployment(database, child); err != nil {
		return fmt.Errorf("%w; project %s exists and is bound, so finish it forward with "+
			`"wepwawet deployment attach --project %s"`, err, child, child)
	}
	fmt.Fprintf(stdout, "created deployment=%s repository=%s identity=%s branch=%s",
		deployment, child, identity.Repository(forgeName(), projectID), deploymentBranch)
	if issued.ID != "" {
		fmt.Fprintf(stdout, " token_id=%s authority=kv/%s job_secret=%s", issued.ID,
			authority.RepositoryPath(forgeName(), projectID), forge.JobSecretName)
	}
	fmt.Fprintln(stdout)
	if notice != "" {
		fmt.Fprintf(stdout, "notice: %s\n", notice)
	}
	return nil
}

// renderCI returns the CI definition a new deployment repository starts with.
func renderCI() ([]byte, error) {
	name := "template/onedev-buildspec.yml"
	if forgeName() == forge.GitHubName {
		name = "template/github-workflow.yml"
	}
	raw, err := deploymentTemplate.ReadFile(name)
	return bytes.ReplaceAll(raw, []byte("__WEPWAWET_TLS_SERVER_NAME__"), []byte(instance.Current().TLSServerName)), err
}

// renderDocument writes the placeholder deployment.yaml of one deployment.
func renderDocument(deployment string) ([]byte, error) {
	raw, err := deploymentTemplate.ReadFile("template/deployment.yaml")
	if err != nil {
		return nil, err
	}
	parsed, err := template.New(contract.DocumentName).Parse(string(raw))
	if err != nil {
		return nil, err
	}
	var rendered bytes.Buffer
	if err := parsed.Execute(&rendered, struct{ Deployment string }{deployment}); err != nil {
		return nil, err
	}
	return rendered.Bytes(), nil
}

// bindRepository issues the repository's token, stores the retrievable value in
// the authority under the repository's own identity, materializes it as that
// project's job secret and records the binding. It is the one binding path:
// repository bind binds an existing project and deployment create binds the
// child it has just initialized.
func bindRepository(ctx context.Context, database *store.Store, client *authority.Client,
	anyForge forge.Forge, project string, projectID int64, branch string) (store.Repository,
	token.Token, error) {
	forgeClient, ok := anyForge.(*forge.Client)
	if !ok {
		bound, err := recordGitHubBinding(database, project, projectID, branch)
		return bound, token.Token{}, err
	}
	issued, err := token.New()
	if err != nil {
		return store.Repository{}, token.Token{}, err
	}
	if err := client.PutRepositoryToken(ctx, forgeName(), projectID, issued.ID, issued.Value); err != nil {
		return store.Repository{}, token.Token{}, fmt.Errorf("store the token in the authority: %w", err)
	}
	// Product and platform credentials stay on their publishing branch. A
	// deployment child also admits same-project pull-request builds so they can
	// call the non-mutating preflight endpoint.
	if err := forgeClient.SetJobSecret(ctx, projectID, forge.JobSecretName, issued.Value,
		repositoryTokenAuthorization(project, branch)); err != nil {
		return store.Repository{}, token.Token{}, fmt.Errorf("materialize the job secret: %w", err)
	}
	bound, err := database.BindRepository(store.Binding{
		Forge:          forgeName(),
		ProjectPath:    project,
		ProjectID:      projectID,
		DefaultBranch:  branch,
		TokenID:        issued.ID,
		TokenVerifier:  issued.Verifier,
		TokenAuthority: authority.RepositoryPath(forgeName(), projectID),
	})
	if err != nil {
		return store.Repository{}, token.Token{}, err
	}
	return bound, issued, nil
}

func repositoryTokenAuthorization(project, branch string) string {
	if identity.IsDeploymentChild(project) {
		// OneDev requires a branch authorization to match both source and target
		// branches of a same-project pull request. This excludes external pull
		// requests while allowing the generated preflight job to authenticate.
		return `on branch "**"`
	}
	return fmt.Sprintf("on branch %q", branch)
}
