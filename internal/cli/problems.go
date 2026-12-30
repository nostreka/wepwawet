package cli

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"strings"
)

func runProblems(args []string, stdout io.Writer) error {
	flags := flag.NewFlagSet("problems", flag.ContinueOnError)
	deployment := flags.String("deployment", "", "inspect one attached deployment")
	asJSON := flags.Bool("json", false, "emit the value-free problem list as JSON")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if flags.NArg() != 0 {
		return errors.New("usage: wepwawet problems [--deployment <name>] [--json]")
	}
	*deployment = strings.TrimSpace(*deployment)
	var emptySelection bool
	flags.Visit(func(f *flag.Flag) { emptySelection = emptySelection || f.Name == "deployment" && *deployment == "" })
	if emptySelection {
		return errors.New("--deployment must name an attached deployment")
	}
	database, err := openStore()
	if err != nil {
		return err
	}
	defer database.Close()
	problems, err := database.OperatorProblems(*deployment)
	if err != nil {
		if *deployment != "" {
			return fmt.Errorf("inspect deployment %q: %w", *deployment, err)
		}
		return err
	}
	if *asJSON {
		return json.NewEncoder(stdout).Encode(problems)
	}
	for _, problem := range problems {
		fmt.Fprintf(stdout, "problem=%s resource=%s", problem.Code, problem.Resource)
		if problem.Deployment != "" {
			fmt.Fprintf(stdout, " deployment=%s", problem.Deployment)
		}
		if problem.Unit != "" {
			fmt.Fprintf(stdout, " unit=%s", problem.Unit)
		}
		if problem.Service != "" {
			fmt.Fprintf(stdout, " service=%s", problem.Service)
		}
		if problem.OperationID != "" {
			fmt.Fprintf(stdout, " operation=%s", problem.OperationID)
		}
		if problem.Target != "" {
			fmt.Fprintf(stdout, " target=%s", problem.Target)
		}
		if problem.Executor != "" {
			fmt.Fprintf(stdout, " executor=%s", problem.Executor)
		}
		fmt.Fprintf(stdout, "\n  %s\n  next: %s\n", problem.Summary, problem.Next)
	}
	_, err = fmt.Fprintf(stdout, "problems=%d\n", len(problems))
	return err
}
