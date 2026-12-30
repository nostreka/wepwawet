package cli

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"sort"
	"strings"
	"time"

	"github.com/nostreka/wepwawet/internal/revision"
	"github.com/nostreka/wepwawet/internal/store"
)

func runPlan(args []string, stdout, stderr io.Writer) error {
	flags := flag.NewFlagSet("plan", flag.ContinueOnError)
	flags.SetOutput(stderr)
	deployment := flags.String("deployment", "", "attached deployment name")
	revisionSHA := flags.String("revision", "", "exact 40-character repository SHA")
	unit := flags.String("unit", "", "limit impact to one unit")
	resource := flags.String("resource", "", "limit impact to one resource identity")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if strings.TrimSpace(*deployment) == "" {
		return errors.New("--deployment is required")
	}
	if strings.TrimSpace(*revisionSHA) == "" {
		return errors.New("--revision is required")
	}
	if *unit != "" && *resource != "" {
		return errors.New("select either --unit or --resource, not both")
	}

	database, err := openStore()
	if err != nil {
		return err
	}
	defer database.Close()
	repository, err := database.RepositoryByDeployment(strings.TrimSpace(*deployment))
	if err != nil {
		return fmt.Errorf("resolve deployment %s: %w", *deployment, err)
	}
	authorityClient, err := openAuthority()
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	forgeClient, err := openForge(ctx, authorityClient)
	if err != nil {
		return err
	}

	subject := store.ViewSubject{Kind: store.SubjectDeployment, Deployment: repository.Deployment}
	if *unit != "" {
		subject.Kind = store.SubjectUnit
		subject.Unit = strings.TrimSpace(*unit)
	}
	if *resource != "" {
		subject.Kind = store.SubjectResource
		subject.Resource = strings.TrimSpace(*resource)
	}
	planner := revision.Service{Store: database, Forge: forgeClient, Authority: authorityClient}
	impact, err := planner.Impact(ctx, repository, strings.ToLower(strings.TrimSpace(*revisionSHA)), subject)
	if err != nil {
		var failure *revision.Error
		if errors.As(err, &failure) {
			return errors.New(failure.OperatorMessage())
		}
		return err
	}
	return writeImpact(stdout, impact)
}

func writeImpact(stdout io.Writer, impact revision.ImpactView) error {
	current := impact.CurrentDesiredSHA
	if current == "" {
		current = "absent"
	}
	if _, err := fmt.Fprintf(stdout,
		"plan deployment=%s repository=%s revision=%s document_sha256=%s current_desired_sha=%s\n",
		impact.Deployment, impact.Repository, impact.Revision, impact.DocumentSHA, current); err != nil {
		return err
	}
	units := make([]string, 0, len(impact.CurrentLive))
	for unit := range impact.CurrentLive {
		units = append(units, unit)
	}
	sort.Strings(units)
	for _, unit := range units {
		sha := impact.CurrentLive[unit]
		if sha == "" {
			sha = "absent"
		}
		if _, err := fmt.Fprintf(stdout, "live unit=%s sha=%s\n", unit, sha); err != nil {
			return err
		}
		if freeze, ok := impact.FrozenUnits[unit]; ok {
			if _, err := fmt.Fprintf(stdout, "frozen unit=%s revision=%s reason=%q\n", unit, freeze.Revision, freeze.Reason); err != nil {
				return err
			}
		}
	}
	units = units[:0]
	for unit := range impact.Compose {
		units = append(units, unit)
	}
	sort.Strings(units)
	var interrupted bool
	for _, unit := range units {
		scope := impact.Compose[unit]
		if len(scope.Recreate)+len(scope.Restart)+len(scope.Create)+len(scope.Remove)+len(scope.Run) != 0 {
			interrupted = true
		}
		if _, err := fmt.Fprintf(stdout, "compose unit=%s recreate=%v restart=%v create=%v remove=%v run=%v\n",
			unit, scope.Recreate, scope.Restart, scope.Create, scope.Remove, scope.Run); err != nil {
			return err
		}
	}
	if len(impact.Changes) == 0 && !interrupted {
		_, err := fmt.Fprintln(stdout, "no changes")
		return err
	}
	for _, change := range impact.Changes {
		if _, err := fmt.Fprintf(stdout, "change action=%s resource=%s kind=%s",
			change.Action, change.Identity, change.Kind); err != nil {
			return err
		}
		for _, state := range []struct {
			name  string
			value map[string]any
		}{{"desired", change.Desired}, {"planned", change.Planned}, {"live", change.Live}} {
			if len(state.value) == 0 {
				continue
			}
			raw, err := json.Marshal(state.value)
			if err != nil {
				return err
			}
			if _, err := fmt.Fprintf(stdout, " %s=%s", state.name, raw); err != nil {
				return err
			}
		}
		if _, err := fmt.Fprintln(stdout); err != nil {
			return err
		}
	}
	return nil
}
