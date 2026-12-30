package cli

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/nostreka/wepwawet/internal/contract"
	"github.com/nostreka/wepwawet/internal/identity"
	"github.com/nostreka/wepwawet/internal/installationsecret"
	"github.com/nostreka/wepwawet/internal/sshbinding"
	"github.com/nostreka/wepwawet/internal/store"
	"github.com/nostreka/wepwawet/internal/subjectbinding"
)

func runSubjectBinding(args []string, stdout io.Writer) error {
	if len(args) == 0 {
		return errors.New("usage: wepwawet subject-binding status|reconcile|rotate")
	}
	switch args[0] {
	case "status":
		return runSubjectBindingStatus(args[1:], stdout)
	case "reconcile":
		return runSubjectBindingReconcile(args[1:], stdout)
	case "rotate":
		return runSubjectBindingRotate(args[1:], stdout)
	default:
		return fmt.Errorf("unknown subject-binding command %q", args[0])
	}
}

func runSubjectBindingStatus(args []string, stdout io.Writer) error {
	flags := flag.NewFlagSet("subject-binding status", flag.ContinueOnError)
	targetID := flags.String("target", "", "limit output to one machine")
	if err := flags.Parse(args); err != nil {
		return err
	}
	database, err := openStore()
	if err != nil {
		return err
	}
	defer database.Close()
	desired, err := database.DesiredSubjectBindings()
	if err != nil {
		return err
	}
	consumers := map[string]int{}
	for _, binding := range desired {
		consumers[binding.TargetID+"\x00"+binding.ExecutorID+"\x00"+binding.Binding] = binding.Consumers
	}
	credentials, err := database.CredentialBindings()
	if err != nil {
		return err
	}
	for _, credential := range credentials {
		if credential.State == store.InstallationActive {
			consumers[credential.TargetID+"\x00"+credential.ExecutorID+"\x00"+credential.Binding] = 1
		}
	}
	bindings, err := database.SubjectBindings()
	if err != nil {
		return err
	}
	for _, binding := range bindings {
		if *targetID != "" && binding.TargetID != *targetID {
			continue
		}
		state := binding.State()
		fmt.Fprintf(stdout, "subject-binding=%s/%s/%s consumers=%d state=%s authority_generation=%d live_generation=%d rotated=%t revoked_at=%s removed_at=%s issuer=%s pending_issuer=%s previous_issuer=%s\n",
			binding.TargetID, binding.ExecutorID, binding.Binding,
			consumers[binding.TargetID+"\x00"+binding.ExecutorID+"\x00"+binding.Binding], state,
			binding.AuthorityVersion, binding.LiveVersion, binding.PreviousTokenID.Valid,
			nullString(binding.RevokedAt), nullString(binding.RemovedAt), defaulted(binding.Issuer),
			defaulted(binding.PendingIssuer), defaulted(binding.PreviousIssuer))
	}
	for _, binding := range desired {
		if binding.Binding != contract.BindingOneDev || binding.Account != "" ||
			(*targetID != "" && binding.TargetID != *targetID) {
			continue
		}
		fmt.Fprintf(stdout, "subject-binding=%s/%s/%s consumers=%d problem=no-approved-onedev-account\n",
			binding.TargetID, binding.ExecutorID, binding.Binding, binding.Consumers)
	}
	sshBindings, err := database.SSHSubjectBindings()
	if err != nil {
		return err
	}
	for _, binding := range sshBindings {
		if *targetID != "" && binding.TargetID != *targetID {
			continue
		}
		fmt.Fprintf(stdout, "subject-binding=%s/%s/%s owner=%s consumers=%d state=%s phase=%s desired_policy=%s live_policy=%s observed_policy=%s key=%s ca=%s serial=%s key_id=%s principal=%s permissions=%s valid_before=%s path=%s removed_at=%s\n",
			binding.TargetID, binding.ExecutorID, binding.Binding, binding.Owner,
			consumers[binding.TargetID+"\x00"+binding.ExecutorID+"\x00"+binding.Binding],
			binding.State(time.Now().UTC()), binding.Phase, binding.DesiredPolicyDigest, binding.LivePolicyDigest,
			binding.ObservedPolicyDigest, binding.KeyFingerprint, binding.CAFingerprint,
			binding.Serial, binding.KeyID, binding.Principal, binding.Permissions,
			binding.ValidBefore, binding.MaterializedPath, nullString(binding.RemovedAt))
	}
	return nil
}

func runSubjectBindingReconcile(args []string, stdout io.Writer) error {
	flags := flag.NewFlagSet("subject-binding reconcile", flag.ContinueOnError)
	force := flags.Bool("force", false, "repeat an exact delivery that already failed")
	if err := flags.Parse(args); err != nil {
		return err
	}
	controller, sshController, ctx, closeStore, cancel, err := openSubjectBindingController()
	if err != nil {
		return err
	}
	defer closeStore()
	defer cancel()
	if err := errors.Join(
		controller.Reconcile(ctx, *force),
		sshController.Reconcile(ctx, *force),
		installationsecret.NewController(controller.Store()).Reconcile(ctx, *force),
	); err != nil {
		return err
	}
	fmt.Fprintln(stdout, "subject bindings reconciled")
	return nil
}

func runSubjectBindingRotate(args []string, stdout io.Writer) error {
	flags := flag.NewFlagSet("subject-binding rotate", flag.ContinueOnError)
	targetID := flags.String("target", "", "machine owning the executor")
	executorID := flags.String("executor", "", "enrolled executor identity")
	binding := flags.String("binding", "", "closed subject binding (onedev)")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if err := identity.RequireTargetID(*targetID); err != nil {
		return err
	}
	if err := identity.RequireExecutorID(*executorID); err != nil {
		return err
	}
	selected := strings.TrimSpace(*binding)
	if selected != contract.BindingOneDev {
		return errors.New("--binding must be onedev")
	}
	controller, _, ctx, closeStore, cancel, err := openSubjectBindingController()
	if err != nil {
		return err
	}
	defer closeStore()
	defer cancel()
	if err := controller.Rotate(ctx, *targetID, *executorID, *binding); err != nil {
		return err
	}
	fmt.Fprintf(stdout, "subject-binding=%s/%s/%s rotation=queued\n", *targetID, *executorID, *binding)
	return nil
}

func openSubjectBindingController() (*subjectbinding.Controller, *sshbinding.Controller, context.Context, func(), context.CancelFunc, error) {
	database, err := openStore()
	if err != nil {
		return nil, nil, nil, nil, nil, err
	}
	client, err := openAuthority()
	if err != nil {
		database.Close()
		return nil, nil, nil, nil, nil, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	controller := newSubjectBindingController(database, client)
	return controller, sshbinding.NewController(database), ctx, func() { database.Close() }, cancel, nil
}
