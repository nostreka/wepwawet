package cli

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"time"

	"github.com/nostreka/wepwawet/internal/store"
	"github.com/nostreka/wepwawet/internal/target"
)

// runRestore drives the manual database recovery seam: retrieve one recorded
// run into a new database generation, then, as a separate confirmed step,
// switch the consumer onto it.
func runRestore(args []string, stdout io.Writer) error {
	if len(args) == 0 {
		return errors.New("usage: wepwawet restore <database|switch> ...")
	}
	switch args[0] {
	case "database":
		return runRestoreDatabase(args[1:], stdout)
	case "switch":
		return runRestoreSwitch(args[1:], stdout)
	default:
		return fmt.Errorf("unknown restore command %q", args[0])
	}
}

// runRestoreDatabase queues one retrieval and load. The operator names one
// covered declaration and one recorded run — logical identities only, never a
// repository, archive path or credential — and the loaded generation is left
// beside the live one until it is switched to explicitly.
func runRestoreDatabase(args []string, stdout io.Writer) error {
	flags := flag.NewFlagSet("restore database", flag.ContinueOnError)
	deployment := flags.String("deployment", "", "deployment identity")
	unit := flags.String("unit", "", "unit holding the database")
	declaration := flags.String("backup", "", "backup declaration id")
	run := flags.String("run", "", "recorded run identity to load")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if *deployment == "" || *unit == "" || *declaration == "" || *run == "" {
		return errors.New("--deployment, --unit, --backup and --run are required")
	}
	database, err := openStore()
	if err != nil {
		return err
	}
	defer database.Close()

	placed, desiredSHA, err := database.UnitPlacement(*deployment, *unit)
	if err != nil {
		return err
	}
	if placed.Freeze != nil {
		desiredSHA = placed.Freeze.Revision
	}
	if placed.State != store.UnitActive {
		return fmt.Errorf("unit %s/%s is desired %s and cannot be restored into", *deployment, *unit, placed.State)
	}
	allowed, err := database.TargetHasCapability(placed.Target, target.BackupCapability)
	if err != nil {
		return err
	}
	if !allowed {
		return fmt.Errorf("target %s is not approved for %s", placed.Target, target.BackupCapability)
	}
	point, err := recordedApplicationPoint(database, *deployment, *unit, *declaration, *run)
	if err != nil {
		return err
	}

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	prepared, err := prepareActivation(ctx, database, *deployment, *unit)
	if err != nil {
		return err
	}
	coverage, err := target.SelectBackupCoverage(prepared.Bundle, *declaration)
	if err != nil {
		return err
	}
	if coverage.Database == "" {
		return fmt.Errorf("backup %s does not cover a database", *declaration)
	}
	if point.Database != coverage.Database {
		return fmt.Errorf("run %s does not cover the current database alias %s", *run, coverage.Database)
	}
	consumer, err := database.SecretDeclarationOf(*deployment, coverage.Database)
	if err != nil {
		return err
	}
	into, err := database.ReserveRestoreGeneration(*deployment, *unit, coverage.Database)
	if err != nil {
		return err
	}
	if err := prepared.AuthorizeIssuer(ctx, database); err != nil {
		return err
	}
	payload, err := json.Marshal(target.BackupPayload{
		Deployment: *deployment, Unit: *unit, Backup: coverage.ID,
		Database: coverage.Database, Policy: coverage.Policy, DesiredSHA: desiredSHA,
		RestoreInto: into, Extensions: consumer.Extensions,
		RunID: *run, RunKind: point.RunKind,
		RestoreDestination: point.Destinations[0].Destination,
		RestoreSnapshot:    point.Destinations[0].Snapshot,
	})
	if err != nil {
		return err
	}
	queued, err := database.QueueOperationPayload(placed.Target, target.OpDatabaseRestore, string(payload))
	if err != nil {
		return err
	}
	// The ordinal is reserved, not loaded: only this operation completing
	// successfully proves the load and makes the generation switchable.
	fmt.Fprintf(stdout, "restore=%s target=%s status=%s deployment=%s unit=%s backup=%s database=%s reserved_generation=%d loaded=false switched=false\n",
		queued.ID, queued.TargetID, queued.Status, *deployment, *unit,
		coverage.ID, coverage.Database, into)
	return nil
}

// recordedApplicationPoint proves the named run belongs to this declaration
// and carries the exact platform-selected provider snapshot a restore may ask
// the root broker to retrieve.
func recordedApplicationPoint(database *store.Store, deployment, unit, declaration, run string) (store.BackupPoint, error) {
	point, err := database.BackupPointByID(run)
	if err != nil {
		return store.BackupPoint{}, fmt.Errorf("run %s is not a recorded backup point", run)
	}
	if point.Deployment != deployment || point.Unit != unit || point.Backup != declaration {
		return store.BackupPoint{}, fmt.Errorf("run %s belongs to another declaration", run)
	}
	if point.Outcome != store.StatusSucceeded {
		return store.BackupPoint{}, fmt.Errorf("run %s did not succeed and has no snapshot to retrieve", run)
	}
	if len(point.Destinations) == 0 ||
		point.Destinations[0].Destination != target.DestinationMnemosyneSFTP ||
		point.Destinations[0].Outcome != store.StatusSucceeded || point.Destinations[0].Snapshot == "" {
		return store.BackupPoint{}, fmt.Errorf("run %s has no standard provider snapshot to retrieve", run)
	}
	return point, nil
}

// runRestoreSwitch is the separate confirmed step that moves a consumer onto a
// loaded generation. Restoring into a disposable database is therefore the
// ordinary path with this step withheld, not a second mechanism.
func runRestoreSwitch(args []string, stdout io.Writer) error {
	flags := flag.NewFlagSet("restore switch", flag.ContinueOnError)
	deployment := flags.String("deployment", "", "deployment identity")
	unit := flags.String("unit", "", "unit holding the database")
	alias := flags.String("alias", "", "imported database alias")
	confirm := flags.String("confirm", "", "exact deployment/unit/alias identity to switch")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if *deployment == "" || *unit == "" || *alias == "" {
		return errors.New("--deployment, --unit and --alias are required")
	}
	identity := *deployment + "/" + *unit + "/" + *alias
	if *confirm != identity {
		// The switch may interrupt service, so it carries the same explicit
		// confirmation every replacement of active storage does.
		return fmt.Errorf("service-interrupting confirmation required: --confirm %s", identity)
	}
	database, err := openStore()
	if err != nil {
		return err
	}
	defer database.Close()
	generation, err := database.SwitchConsumerDatabase(*deployment, *unit, *alias)
	if err != nil {
		return err
	}
	fmt.Fprintf(stdout, "restore_switch deployment=%s unit=%s alias=%s generation=%d\n",
		*deployment, *unit, *alias, generation)
	fmt.Fprintf(stdout, "the next activation of %s/%s materializes the new database part\n", *deployment, *unit)
	return nil
}
