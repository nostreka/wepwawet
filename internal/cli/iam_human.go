package cli

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/nostreka/wepwawet/internal/authority"
	"github.com/nostreka/wepwawet/internal/contract"
	"github.com/nostreka/wepwawet/internal/iam"
	"github.com/nostreka/wepwawet/internal/store"
)

func runIAM(args []string, stdout io.Writer) error {
	if len(args) < 2 || args[0] != "human" {
		return fmt.Errorf("usage: wepwawet iam human <show|ensure|invite|grant|revoke> --client deployment/<deployment>/<unit>/<alias> [identity flags]")
	}
	action := args[1]
	if !slices.Contains([]string{"show", "ensure", "invite", "grant", "revoke"}, action) {
		return fmt.Errorf("unknown IAM human action %q", action)
	}
	flags := flag.NewFlagSet("iam human "+action, flag.ContinueOnError)
	ref := flags.String("client", "", "declared logical IAM client")
	id := flags.String("user-id", "", "stable provider user ID")
	email := flags.String("email", "", "exact email address")
	username := flags.String("username", "", "login name for a new user")
	given := flags.String("given-name", "", "given name for a new user")
	family := flags.String("family-name", "", "family name for a new user")
	role := flags.String("role", "", "one declared role key")
	if err := flags.Parse(args[2:]); err != nil {
		return err
	}
	if flags.NArg() != 0 {
		return fmt.Errorf("unexpected positional arguments")
	}
	if action == "show" {
		if (*id == "") == (*email == "") {
			return fmt.Errorf("show requires exactly one of --user-id or --email")
		}
	} else if *id == "" {
		return fmt.Errorf("--user-id is required; persist it before provisioning")
	}
	if (action == "grant" || action == "revoke") && *role == "" {
		return fmt.Errorf("--role is required")
	}
	database, err := openStore()
	if err != nil {
		return err
	}
	defer database.Close()
	client, issuer, project, roles, err := operatorIAMClient(database, *ref)
	if err != nil {
		return err
	}
	if (action == "grant" || action == "revoke") && !slices.Contains(roles, *role) {
		return fmt.Errorf("role %q is not declared by client %s", *role, *ref)
	}
	var human iam.Human
	if action == "ensure" {
		human, err = client.EnsureHuman(iam.Human{UserID: *id, Username: *username, Email: *email, GivenName: *given, FamilyName: *family})
	} else if *id != "" {
		human, err = client.HumanByID(*id)
	} else {
		human, err = client.HumanByEmail(*email)
	}
	if action == "show" && errors.Is(err, iam.ErrHumanNotFound) {
		return json.NewEncoder(stdout).Encode(map[string]any{"found": false})
	}
	if err != nil {
		return err
	}
	var currentRoles []string
	if action == "grant" || action == "revoke" {
		currentRoles, err = client.SetHumanRole(human.UserID, project, *role, action == "grant")
	} else {
		currentRoles, err = client.HumanRoles(human.UserID, project)
	}
	if err != nil {
		return err
	}
	invitation, err := database.IAMInvitationState(issuer, human.UserID)
	if err != nil {
		return err
	}
	if action == "invite" {
		host, err := database.IssuerHost(issuer)
		if err != nil {
			return err
		}
		needsInvitation, err := client.HumanNeedsInvitation(human.UserID)
		if err != nil {
			return err
		}
		if !needsInvitation {
			invitation = "not-needed"
		} else {
			claimed, state, err := database.BeginIAMInvitation(issuer, human.UserID)
			if err != nil {
				return err
			}
			if !claimed && state != "sent" {
				return fmt.Errorf("invitation outcome is pending; inspect provider delivery before an explicit resend (no new mail sent)")
			}
			if claimed {
				if err := client.InviteHuman(human.UserID, "https://"+host); err != nil {
					return fmt.Errorf("invitation outcome is pending; no automatic resend: %w", err)
				}
				if err := database.CompleteIAMInvitation(issuer, human.UserID); err != nil {
					return err
				}
			}
			invitation = "sent"
		}
	}
	if currentRoles == nil {
		currentRoles = []string{}
	}
	return json.NewEncoder(stdout).Encode(struct {
		iam.Human
		Found      bool     `json:"found"`
		Roles      []string `json:"roles"`
		Invitation string   `json:"invitation"`
	}{human, true, currentRoles, invitation})
}

// operatorIAMClient uses the same declared issuer, System key and management
// listener as workload activation. No bearer leaves this operator process.
func operatorIAMClient(database *store.Store, ref string) (*iam.Client, string, string, []string, error) {
	deployment, unit, alias, err := contract.ParseClientRef(ref)
	if err != nil {
		return nil, "", "", nil, err
	}
	declared, err := database.SecretDeclarationOf(deployment, alias)
	if err != nil {
		return nil, "", "", nil, err
	}
	if declared.State != store.SecretActive || len(declared.Redirects) == 0 {
		return nil, "", "", nil, fmt.Errorf("client %s is not an active interactive IAM declaration", ref)
	}
	issuer, _, secret, err := contract.ParseImportRef(declared.ImportID)
	if err != nil {
		return nil, "", "", nil, err
	}
	producer, err := database.SecretDeclarationOf(issuer, secret)
	if err != nil {
		return nil, "", "", nil, err
	}
	if producer.State != store.SecretActive || producer.Type != store.SecretTypeOIDCClient || producer.Port <= 0 {
		return nil, "", "", nil, fmt.Errorf("client issuer is not active")
	}
	host, err := database.IssuerHost(issuer)
	if err != nil {
		return nil, "", "", nil, err
	}
	address, err := database.DeploymentTargetAddress(issuer)
	if err != nil {
		return nil, "", "", nil, err
	}
	auth, err := openAuthority()
	if err != nil {
		return nil, "", "", nil, err
	}
	pem, err := auth.ReadValue(context.Background(), authority.SystemKeyPath(issuer))
	if err != nil {
		return nil, "", "", nil, err
	}
	key, err := iam.ParseSystemKey(pem)
	if err != nil {
		return nil, "", "", nil, err
	}
	jwt, err := iam.SystemJWT(producer.SystemUser, "https://"+host, key, time.Now())
	if err != nil {
		return nil, "", "", nil, err
	}
	if _, err := url.ParseRequestURI("https://" + host); err != nil || strings.Contains(host, "/") {
		return nil, "", "", nil, fmt.Errorf("invalid IAM issuer host")
	}
	client := &iam.Client{API: iam.NewHTTPTransport("http://"+net.JoinHostPort(address, strconv.Itoa(producer.Port)), host), Token: jwt}
	app, err := client.ValidatedClient(deployment, contract.ProjectName(deployment, unit)+"--"+alias)
	if err != nil {
		return nil, "", "", nil, err
	}
	return client, issuer, app.ProjectID, declared.Roles, nil
}
