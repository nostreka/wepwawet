package cli

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
)

func runUnitRestart(args []string, stdout io.Writer) error {
	flags := flag.NewFlagSet("unit restart", flag.ContinueOnError)
	deployment := flags.String("deployment", "", "deployment identity")
	unit := flags.String("unit", "", "unit name")
	wait := flags.Bool("wait", false, "wait for restart and normal readiness")
	timeout := flags.Duration("timeout", defaultOperationWait, "bound on --wait")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if flags.NArg() != 0 || *deployment == "" || *unit == "" {
		return errors.New("usage: wepwawet unit restart --deployment <name> --unit <name> [--wait [--timeout <duration>]]")
	}
	timeoutGiven := false
	flags.Visit(func(f *flag.Flag) { timeoutGiven = timeoutGiven || f.Name == "timeout" })
	if timeoutGiven && !*wait {
		return errors.New("--timeout applies only with --wait")
	}
	if *timeout <= 0 {
		return errors.New("--timeout must be a positive duration")
	}
	database, err := openStore()
	if err != nil {
		return err
	}
	defer database.Close()
	op, err := database.QueueUnitRestart(*deployment, *unit)
	if err != nil {
		return err
	}
	var live struct {
		SHA string `json:"desired_sha"`
	}
	if err := json.Unmarshal([]byte(op.Step.Payload), &live); err != nil {
		return err
	}
	fmt.Fprintf(stdout, "operation=%s target=%s type=%s status=%s deployment=%s unit=%s live_sha=%s\n", op.ID, op.TargetID, op.Type, op.Status, *deployment, *unit, live.SHA)
	if !*wait {
		return nil
	}
	return waitAndReport(database, stdout, op.ID, *timeout)
}
