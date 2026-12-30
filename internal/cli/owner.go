package cli

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/nostreka/wepwawet/internal/instance"
	"github.com/nostreka/wepwawet/internal/ownerauth"
)

const ownerUsage = `usage: wepwawet owner <enroll-authorize [--label <name>] [--ttl <duration>] |
  recover --confirm owner [--ttl <duration>] | status>`

// ownerRootAuthority is the machine authority the owner boundary rests on:
// authorizing a passkey enrollment and recovering from lost credentials are
// local root's to decide, never a visitor's and never a browser's. It is a
// variable so a test can exercise both sides of the check.
var ownerRootAuthority = func() error {
	if os.Geteuid() != 0 {
		return errors.New("owner enrollment and recovery are root-only on the control plane host")
	}
	return nil
}

// runOwner is the local side of the cockpit's owner boundary. Enrollment and
// recovery write, and both prove root before they touch the database; status
// only reads what the database already protects.
func runOwner(args []string, stdout io.Writer) error {
	if len(args) == 0 {
		return errors.New(ownerUsage)
	}
	switch args[0] {
	case "enroll-authorize":
		return runOwnerEnrollAuthorize(args[1:], stdout)
	case "recover":
		return runOwnerRecover(args[1:], stdout)
	case "status":
		return runOwnerStatus(stdout)
	default:
		return errors.New(ownerUsage)
	}
}

func runOwnerEnrollAuthorize(args []string, stdout io.Writer) error {
	flags := flag.NewFlagSet("owner enroll-authorize", flag.ContinueOnError)
	label := flags.String("label", "", "name the enrolled passkey carries by default")
	ttl := flags.Duration("ttl", 30*time.Minute, "how long the authorization stays open")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if err := ownerRootAuthority(); err != nil {
		return err
	}
	database, err := openStore()
	if err != nil {
		return err
	}
	defer database.Close()
	path, err := ownerauth.AuthorizeEnrollment(database, *label, *ttl)
	if err != nil {
		return err
	}
	fmt.Fprintf(stdout, "enrollment authorized for %s, single use\n", ttl.String())
	fmt.Fprintf(stdout, "open %s\n", ownerEnrollmentURL(path))
	return nil
}

func runOwnerRecover(args []string, stdout io.Writer) error {
	flags := flag.NewFlagSet("owner recover", flag.ContinueOnError)
	confirm := flags.String("confirm", "", "type owner to confirm")
	ttl := flags.Duration("ttl", 30*time.Minute, "how long the replacement authorization stays open")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if *confirm != "owner" {
		return errors.New("--confirm owner is required: this revokes every session and passkey")
	}
	if err := ownerRootAuthority(); err != nil {
		return err
	}
	database, err := openStore()
	if err != nil {
		return err
	}
	defer database.Close()
	removed, path, err := ownerauth.Recover(database, *ttl)
	if err != nil {
		return err
	}
	fmt.Fprintf(stdout, "revoked %d passkeys, %d sessions, %d challenges, %d open authorizations\n",
		removed.Passkeys, removed.Sessions, removed.Challenges, removed.Grants)
	fmt.Fprintf(stdout, "enrollment authorized for %s, single use\n", ttl.String())
	fmt.Fprintf(stdout, "open %s\n", ownerEnrollmentURL(path))
	return nil
}

func runOwnerStatus(stdout io.Writer) error {
	database, err := openStore()
	if err != nil {
		return err
	}
	defer database.Close()
	standing, err := ownerauth.Report(database)
	if err != nil {
		return err
	}
	if len(standing.Passkeys) == 0 {
		fmt.Fprintln(stdout, "no owner passkey is registered")
	}
	for _, passkey := range standing.Passkeys {
		used := "never used"
		if passkey.LastUsedAt != "" {
			used = "last used " + passkey.LastUsedAt
		}
		fmt.Fprintf(stdout, "passkey %s added %s, %s\n", passkey.Label, passkey.CreatedAt, used)
	}
	fmt.Fprintf(stdout, "%d live sessions, %d open enrollment authorizations\n",
		standing.Sessions, standing.Grants)
	return nil
}

// ownerEnrollmentURL puts the enrollment path on the origin this instance
// serves the cockpit at, which is the one origin its ceremonies verify against.
func ownerEnrollmentURL(path string) string {
	return strings.TrimRight(env("WEPWAWET_OWNER_ORIGIN", "https://"+instance.Current().TLSServerName), "/") + path
}
