package cli

import (
	"errors"
	"flag"
	"fmt"
	"io"
)

var errRequesterUsage = errors.New("usage: wepwawet requester grant --deployment <name> --secret <id> --operation <name> --mode check|verify\n" +
	"       wepwawet requester revoke --deployment <name> --operation <name> --mode check|verify\n" +
	"       wepwawet requester list")

// runRequester manages which deployments may request which infrastructure
// checks with one of their own declared generated passwords.
func runRequester(args []string, stdout io.Writer) error {
	if len(args) == 0 {
		return errRequesterUsage
	}
	action := args[0]
	flags := flag.NewFlagSet("requester "+action, flag.ContinueOnError)
	var deployment, secret, operation, mode string
	switch action {
	case "grant":
		flags.StringVar(&secret, "secret", "", "its declared generated deployment-scoped password")
		fallthrough
	case "revoke":
		flags.StringVar(&deployment, "deployment", "", "attached requesting deployment")
		flags.StringVar(&operation, "operation", "", "catalog operation")
		flags.StringVar(&mode, "mode", "", "check or verify")
	case "list":
	default:
		return errRequesterUsage
	}
	if err := flags.Parse(args[1:]); err != nil {
		return err
	}
	if flags.NArg() != 0 || action != "list" && (deployment == "" || operation == "" || mode == "") || action == "grant" && secret == "" {
		return errRequesterUsage
	}
	database, err := openStore()
	if err != nil {
		return err
	}
	defer database.Close()
	switch action {
	case "grant":
		if err := database.GrantCheck(deployment, secret, operation, mode); err != nil {
			return err
		}
		_, err = fmt.Fprintf(stdout, "requester=%s secret=%s operation=%s mode=%s granted\n", deployment, secret, operation, mode)
	case "revoke":
		if err := database.RevokeCheck(deployment, operation, mode); err != nil {
			return fmt.Errorf("revoke %s %s for %s: %w", mode, operation, deployment, err)
		}
		_, err = fmt.Fprintf(stdout, "requester=%s operation=%s mode=%s revoked\n", deployment, operation, mode)
	case "list":
		requesters, listErr := database.CheckRequesters()
		if listErr != nil {
			return listErr
		}
		for _, r := range requesters {
			fmt.Fprintf(stdout, "requester=%s secret=%s operation=%s mode=%s granted_at=%s\n", r.Deployment, r.Secret, r.Operation, r.Mode, r.GrantedAt)
		}
		_, err = fmt.Fprintf(stdout, "requesters=%d\n", len(requesters))
	}
	return err
}
