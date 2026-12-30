package cli

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/nostreka/wepwawet/internal/store"
	"github.com/nostreka/wepwawet/internal/target"
)

// defaultOperationWait bounds a readback that an operator is sitting in front
// of. Activation, a fleet run and a platform apply are minutes of work; a wait
// this wide reaches its conclusion without ever hanging a session.
const defaultOperationWait = 5 * time.Minute

// operationPollInterval is how often the durable record is re-read, clamped by
// whatever is left of the bound so a short wait returns when it says it will.
// Waiting is observation only: nothing is queued, retried or repaired between
// reads.
const operationPollInterval = 2 * time.Second

func runOperation(args []string, stdout io.Writer) error {
	if len(args) == 0 {
		return errors.New("usage: wepwawet operation <show|wait> <id> [--timeout <duration>]")
	}
	switch args[0] {
	case "show":
		return runOperationShow(args[1:], stdout)
	case "wait":
		return runOperationWait(args[1:], stdout)
	}
	return errors.New("usage: wepwawet operation <show|wait> <id> [--timeout <duration>]")
}

func runOperationShow(args []string, stdout io.Writer) error {
	if len(args) != 1 || strings.HasPrefix(args[0], "-") {
		return errors.New("usage: wepwawet operation show <id>")
	}
	database, err := openStore()
	if err != nil {
		return err
	}
	defer database.Close()
	view, err := database.OperationViewByID(args[0])
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return fmt.Errorf("no operation, fleet run or platform apply has identity %s", args[0])
		}
		return err
	}
	printOperationView(stdout, view)
	return printImageCleanupResults(database, stdout, view)
}

func runOperationWait(args []string, stdout io.Writer) error {
	if len(args) == 0 || strings.HasPrefix(args[0], "-") {
		return errors.New("usage: wepwawet operation wait <id> [--timeout <duration>]")
	}
	id := args[0]
	flags := flag.NewFlagSet("operation wait", flag.ContinueOnError)
	timeout := flags.Duration("timeout", defaultOperationWait, "bound on the wait")
	if err := flags.Parse(args[1:]); err != nil {
		return err
	}
	if flags.NArg() != 0 {
		return errors.New("usage: wepwawet operation wait <id> [--timeout <duration>]")
	}
	if *timeout <= 0 {
		return errors.New("--timeout must be a positive duration")
	}
	database, err := openStore()
	if err != nil {
		return err
	}
	defer database.Close()
	return waitAndReport(database, stdout, id, *timeout)
}

// waitAndReport blocks on one durable identity, prints its final projection and
// turns a failure or an expired bound into a nonzero result. A timeout leaves
// the operation exactly as it was: it is neither cancelled nor requeued, and
// the same identity can be waited on again.
func waitAndReport(database *store.Store, stdout io.Writer, id string, timeout time.Duration) error {
	view, err := waitForOperationView(database, id, timeout)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return fmt.Errorf("no operation, fleet run or platform apply has identity %s", id)
		}
		return err
	}
	printOperationView(stdout, view)
	if err := printImageCleanupResults(database, stdout, view); err != nil {
		return err
	}
	switch view.Status {
	case store.OperationFailed:
		return fmt.Errorf("%s %s failed", view.Kind, id)
	case store.OperationSucceeded:
		return nil
	}
	return fmt.Errorf("%s %s is still pending after %s; it is untouched and can be waited on again", view.Kind, id, timeout)
}

func printImageCleanupResults(database *store.Store, stdout io.Writer, view store.OperationView) error {
	for _, stage := range view.Stages {
		if err := printImageCleanupResult(database, stdout, stage.OperationID, stage.Type, stage.Status); err != nil {
			return err
		}
	}
	return nil
}

func printImageCleanupResult(database *store.Store, stdout io.Writer, id, typ, status string) error {
	if typ != target.OpImageGC || (status != store.StatusSucceeded && status != store.StatusFailed) {
		return nil
	}
	op, err := database.OperationByID(id)
	if err != nil {
		return err
	}
	// Decode only the closed image receipt; never echo a raw result or Docker
	// diagnostics. The same projection is available after an asynchronous run,
	// a timed-out wait, and a partially successful cleanup.
	var result target.ImageCleanupResult
	if json.Unmarshal([]byte(op.Step.Result), &result) != nil || result.Validate() != nil {
		fmt.Fprintln(stdout, "image-cleanup=unavailable")
		return nil
	}
	body, err := json.Marshal(result)
	if err != nil {
		return err
	}
	fmt.Fprintf(stdout, "image-cleanup=%s\n", body)
	return nil
}

func waitForOperationView(database *store.Store, id string, timeout time.Duration) (store.OperationView, error) {
	deadline := time.Now().Add(timeout)
	for {
		view, err := database.OperationViewByID(id)
		if err != nil {
			return store.OperationView{}, err
		}
		if view.Status != store.OperationPending {
			return view, nil
		}
		remaining := time.Until(deadline)
		if remaining <= 0 {
			return view, nil
		}
		time.Sleep(min(remaining, operationPollInterval))
	}
}

func printOperationView(stdout io.Writer, view store.OperationView) {
	fmt.Fprintf(stdout, "operation=%s kind=%s status=%s", view.ID, view.Kind, view.Status)
	if view.RunID != "" {
		fmt.Fprintf(stdout, " run=%s consumer=%s", view.RunID, view.Consumer)
	}
	fmt.Fprintln(stdout)
	for _, stage := range view.Stages {
		fmt.Fprintf(stdout, "stage=%d name=%s status=%s", stage.Position, stage.Name, stage.Status)
		if stage.Type != "" {
			fmt.Fprintf(stdout, " type=%s", stage.Type)
		}
		if stage.OperationID != "" {
			fmt.Fprintf(stdout, " id=%s", stage.OperationID)
		}
		fmt.Fprintf(stdout, " boundary=%s", stage.Boundary)
		if stage.Subject != "" {
			fmt.Fprintf(stdout, " subject=%s", stage.Subject)
		}
		if stage.Reason != "" {
			fmt.Fprintf(stdout, " reason=%s", stage.Reason)
		}
		if stage.FailureStage != "" {
			fmt.Fprintf(stdout, " failed-step=%s", stage.FailureStage)
		}
		fmt.Fprintln(stdout)
	}
}
