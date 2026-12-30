package cli

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"regexp"
	"strings"
	"time"

	"github.com/nostreka/wepwawet/internal/activation"
	"github.com/nostreka/wepwawet/internal/store"
)

var errReaderUsage = errors.New("usage: wepwawet reader grant --deployment <name> --secret <id>\n" +
	"       wepwawet reader revoke --deployment <name>\n" +
	"       wepwawet reader list\n" +
	"       wepwawet reader view\n" +
	"       wepwawet reader artifacts --project <forge/path> --source-commit <40hex>\n" +
	"       wepwawet reader change --deployment <name> --revision <40hex> [--base <40hex>]\n" +
	"           [--unit <name> | --installation <name>] [--target <id>]\n" +
	"       wepwawet reader change --project <forge/path> --source-commit <40hex> [--package <path>]\n" +
	"           [--unit <name> | --installation <name>] [--target <id>]")

var fullCommit = regexp.MustCompile(`^[0-9a-f]{40}$`)

// runReader manages which deployments may read the value-free fleet view with
// one of their own declared generated passwords. It touches no secret value:
// delivery and rotation stay with the declared secret.
func runReader(args []string, stdout io.Writer) error {
	if len(args) == 0 {
		return errReaderUsage
	}
	switch args[0] {
	case "grant":
		return runReaderGrant(args[1:], stdout)
	case "revoke":
		return runReaderRevoke(args[1:], stdout)
	case "list":
		return runReaderList(args[1:], stdout)
	case "view":
		return runReaderView(args[1:], stdout)
	case "artifacts":
		return runReaderArtifacts(args[1:], stdout)
	case "change":
		return runReaderChange(args[1:], stdout)
	default:
		return errReaderUsage
	}
}

// Local operator read only. A deployment's fleet grant does not confer
// access to this query over all of a product's reports for a commit.
func runReaderArtifacts(args []string, stdout io.Writer) error {
	flags := flag.NewFlagSet("reader artifacts", flag.ContinueOnError)
	project := flags.String("project", "", "bound product path")
	source := flags.String("source-commit", "", "full product commit SHA")
	if err := flags.Parse(args); err != nil {
		return err
	}
	commit := strings.ToLower(*source)
	if flags.NArg() != 0 || *project == "" || !fullCommit.MatchString(commit) {
		return errReaderUsage
	}
	db, err := openStore()
	if err != nil {
		return err
	}
	defer db.Close()
	repo, err := db.RepositoryByPath(forgeName(), projectPath(*project))
	if err != nil {
		return fmt.Errorf("resolve product %q: %w", *project, err)
	}
	platform, err := db.IsPlatformRepository(repo.ID)
	if err != nil {
		return err
	}
	if platform || !repo.May(store.CapabilityArtifacts) {
		return fmt.Errorf("%q is not a bound product", *project)
	}
	records, err := db.ArtifactsBySource(repo.ID, commit)
	if err != nil {
		return err
	}
	type report struct {
		PackagePath          string              `json:"package_path"`
		Digest               string              `json:"digest"`
		Promotion            string              `json:"promotion"`
		DeploymentRepository string              `json:"deployment_repository,omitempty"`
		Service              string              `json:"service,omitempty"`
		Unit                 string              `json:"unit,omitempty"`
		ReleaseGroup         string              `json:"release_group,omitempty"`
		PullRequest          int64               `json:"pull_request,omitempty"`
		PullRequestURL       string              `json:"pull_request_url,omitempty"`
		PublicInputs         []store.PublicInput `json:"public_inputs,omitempty"`
	}
	artifacts := make([]report, 0, len(records))
	for _, a := range records {
		artifacts = append(artifacts, report{
			PackagePath: a.PackagePath, Digest: a.Digest, Promotion: a.PromotionState,
			DeploymentRepository: a.DeploymentRepositoryPath, Service: a.Service, Unit: a.Unit, ReleaseGroup: a.ReleaseGroup,
			PullRequest: a.PullRequestNumber.Int64, PullRequestURL: a.PullRequestURL(""),
			PublicInputs: a.PublicInputs,
		})
	}
	return json.NewEncoder(stdout).Encode(struct {
		Repository   string   `json:"repository"`
		SourceCommit string   `json:"source_commit"`
		Artifacts    []report `json:"artifacts"`
	}{repo.ProjectPath, commit, artifacts})
}

// runReaderChange prints what became of one change. Like the other local
// reads, its authority is access to the control plane's own database.
func runReaderChange(args []string, stdout io.Writer) error {
	flags := flag.NewFlagSet("reader change", flag.ContinueOnError)
	var request activation.ChangeRequest
	flags.StringVar(&request.Deployment, "deployment", "", "attached deployment name")
	flags.StringVar(&request.Revision, "revision", "", "full deployment repository commit SHA")
	flags.StringVar(&request.Base, "base", "", "full SHA to compare with; default is the first parent")
	flags.StringVar(&request.Project, "project", "", "bound product path")
	flags.StringVar(&request.SourceCommit, "source-commit", "", "full product commit SHA")
	flags.StringVar(&request.Package, "package", "", "only this full package path")
	flags.StringVar(&request.Unit, "unit", "", "only this unit")
	flags.StringVar(&request.Installation, "installation", "", "only this installation")
	flags.StringVar(&request.Target, "target", "", "only destinations on this target")
	if err := flags.Parse(args); err != nil {
		return err
	}
	for _, commit := range []*string{&request.Revision, &request.Base, &request.SourceCommit} {
		*commit = strings.ToLower(*commit)
		if *commit != "" && !fullCommit.MatchString(*commit) {
			return errReaderUsage
		}
	}
	byRevision := request.Deployment != "" && request.Revision != "" &&
		request.Project+request.SourceCommit+request.Package == ""
	bySource := request.Project != "" && request.SourceCommit != "" &&
		request.Deployment+request.Revision+request.Base == ""
	if flags.NArg() != 0 || !byRevision && !bySource || request.Unit != "" && request.Installation != "" {
		return errReaderUsage
	}
	database, err := openStore()
	if err != nil {
		return err
	}
	defer database.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	service, err := openActivationService(ctx, database)
	if err != nil {
		return err
	}
	report, err := service.Change(ctx, request)
	if err != nil {
		return err
	}
	return json.NewEncoder(stdout).Encode(report)
}

func runReaderGrant(args []string, stdout io.Writer) error {
	flags := flag.NewFlagSet("reader grant", flag.ContinueOnError)
	deployment := flags.String("deployment", "", "attached consumer deployment")
	secret := flags.String("secret", "", "its declared generated deployment-scoped password")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if *deployment == "" || *secret == "" || flags.NArg() != 0 {
		return errReaderUsage
	}
	database, err := openStore()
	if err != nil {
		return err
	}
	defer database.Close()
	if err := database.GrantFleetReader(*deployment, *secret); err != nil {
		return err
	}
	_, err = fmt.Fprintf(stdout, "reader=%s secret=%s granted\n", *deployment, *secret)
	return err
}

func runReaderRevoke(args []string, stdout io.Writer) error {
	flags := flag.NewFlagSet("reader revoke", flag.ContinueOnError)
	deployment := flags.String("deployment", "", "consumer deployment")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if *deployment == "" || flags.NArg() != 0 {
		return errReaderUsage
	}
	database, err := openStore()
	if err != nil {
		return err
	}
	defer database.Close()
	if err := database.RevokeFleetReader(*deployment); err != nil {
		return fmt.Errorf("revoke reader %s: %w", *deployment, err)
	}
	_, err = fmt.Fprintf(stdout, "reader=%s revoked\n", *deployment)
	return err
}

// runReaderView prints the same value-free fleet document a granted reader
// receives over HTTP. Local database access is its authority, so an observer
// already allowed to run as the service account needs no reader password.
func runReaderView(args []string, stdout io.Writer) error {
	if len(args) != 0 {
		return errReaderUsage
	}
	database, err := openStore()
	if err != nil {
		return err
	}
	defer database.Close()
	view, err := database.FleetView()
	if err != nil {
		return err
	}
	return json.NewEncoder(stdout).Encode(view.Document())
}

func runReaderList(args []string, stdout io.Writer) error {
	if len(args) != 0 {
		return errReaderUsage
	}
	database, err := openStore()
	if err != nil {
		return err
	}
	defer database.Close()
	readers, err := database.FleetReaders()
	if err != nil {
		return err
	}
	for _, reader := range readers {
		fmt.Fprintf(stdout, "reader=%s secret=%s granted_at=%s\n", reader.Deployment, reader.Secret, reader.GrantedAt)
	}
	_, err = fmt.Fprintf(stdout, "readers=%d\n", len(readers))
	return err
}
