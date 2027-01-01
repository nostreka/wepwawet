package cli

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"strings"
)

var errRequesterUsage = errors.New("usage: wepwawet requester grant --deployment <name> --secret <id> --operation <name> --mode check|verify\n" +
	"       wepwawet requester grant --deployment <name> --secret <id> --operation <name> --mode apply --revision <40hex> --host <input>=<value>\n" +
	"       wepwawet requester revoke --deployment <name> --operation <name> --mode check|verify|apply\n" +
	"       wepwawet requester list")

// runRequester manages which deployments may request which infrastructure
// checks, or which single apply, with one of their own declared generated
// passwords.
func runRequester(args []string, stdout io.Writer) error {
	if len(args) == 0 {
		return errRequesterUsage
	}
	action := args[0]
	flags := flag.NewFlagSet("requester "+action, flag.ContinueOnError)
	var deployment, secret, operation, mode, revision, host string
	switch action {
	case "grant":
		flags.StringVar(&secret, "secret", "", "its declared generated deployment-scoped password")
		flags.StringVar(&revision, "revision", "", "exact catalog revision, only for apply")
		flags.StringVar(&host, "host", "", "the one host input and its value, only for apply")
		fallthrough
	case "revoke":
		flags.StringVar(&deployment, "deployment", "", "attached requesting deployment")
		flags.StringVar(&operation, "operation", "", "catalog operation")
		flags.StringVar(&mode, "mode", "", "check, verify or apply")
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
	hostInput, hostName, _ := strings.Cut(host, "=")
	if apply := action == "grant" && mode == "apply"; apply != (revision != "") || apply != (host != "") || apply && (hostInput == "" || hostName == "") {
		return errRequesterUsage
	}
	database, err := openStore()
	if err != nil {
		return err
	}
	defer database.Close()
	switch action {
	case "grant":
		if mode == "apply" {
			if err := database.GrantApply(deployment, secret, operation, revision, hostInput, hostName); err != nil {
				return err
			}
			_, err = fmt.Fprintf(stdout, "requester=%s secret=%s operation=%s mode=apply revision=%s host=%s granted\n", deployment, secret, operation, revision, host)
			break
		}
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
			pinned := ""
			if r.Mode == "apply" {
				pinned = fmt.Sprintf(" revision=%s host=%s=%s", r.Revision, r.HostInput, r.Host)
			}
			fmt.Fprintf(stdout, "requester=%s secret=%s operation=%s mode=%s%s granted_at=%s\n", r.Deployment, r.Secret, r.Operation, r.Mode, pinned, r.GrantedAt)
		}
		_, err = fmt.Fprintf(stdout, "requesters=%d\n", len(requesters))
	}
	return err
}
