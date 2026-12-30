package cli

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"

	"github.com/nostreka/wepwawet/internal/target"
)

// Local target operation: no central store, network or repository credential.
func runBackupScratch(args []string, stdout io.Writer) error {
	if os.Geteuid() != 0 {
		return errors.New("backup-scratch runs locally as root on the capturing target")
	}
	return backupScratch(args, stdout, BackupBrokerConfig())
}

func backupScratch(args []string, stdout io.Writer, cfg target.BrokerConfig) error {
	if len(args) == 0 {
		return errors.New("usage: wepwawet backup-scratch <hold|release|cleanup> [--point <id> --destination <id>]")
	}
	flags := flag.NewFlagSet("backup-scratch "+args[0], flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	point := flags.String("point", "", "completed read-back point")
	destination := flags.String("destination", "", "completed read-back destination")
	if err := flags.Parse(args[1:]); err != nil {
		return err
	}
	if flags.NArg() != 0 {
		return errors.New("backup-scratch takes only its action and flags")
	}
	results, err := target.MaintainBackupScratch(cfg, args[0], *destination, *point)
	if err != nil {
		return err
	}
	for _, result := range results {
		fmt.Fprintf(stdout, "backup_scratch=%s point=%s destination=%s\n", result.State, result.Point, result.Destination)
		if result.State == "cleanup-failed" {
			err = errors.New("a completed scratch tree could not be removed")
		}
	}
	return err
}
