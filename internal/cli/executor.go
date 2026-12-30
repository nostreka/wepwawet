package cli

import (
	"context"
	"database/sql"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/nostreka/wepwawet/internal/contract"
	"github.com/nostreka/wepwawet/internal/executor"
	"github.com/nostreka/wepwawet/internal/identity"
	"github.com/nostreka/wepwawet/internal/installationsecret"
	"github.com/nostreka/wepwawet/internal/instance"
	"github.com/nostreka/wepwawet/internal/store"
	"github.com/nostreka/wepwawet/internal/target"
	"github.com/nostreka/wepwawet/internal/token"
)

func runExecutor(args []string, stdout, stderr io.Writer) error {
	if len(args) == 0 {
		return runExecutorDaemon(stderr)
	}
	switch args[0] {
	case "create":
		return runExecutorCreate(args[1:], stdout)
	case "grant":
		return runExecutorGrant(args[1:], stdout)
	case "onedev-account":
		return runExecutorOneDevAccount(args[1:], stdout)
	case "enroll-token":
		return runExecutorEnrollToken(args[1:], stdout)
	case "enroll":
		return runExecutorEnroll(args[1:], stdout)
	case "status":
		return runExecutorStatus(args[1:], stdout)
	case "abandon":
		return runExecutorAbandon(args[1:], stdout)
	default:
		return fmt.Errorf("unknown executor command %q", args[0])
	}
}

func runExecutorGrant(args []string, stdout io.Writer) error {
	flags := flag.NewFlagSet("executor grant", flag.ContinueOnError)
	targetID := flags.String("target", "", "the machine this execution boundary belongs to")
	id := flags.String("id", "", "stable executor identity")
	capability := flags.String("capability", "", "approved capability")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if err := identity.RequireTargetID(*targetID); err != nil {
		return err
	}
	if err := identity.RequireExecutorID(*id); err != nil {
		return err
	}
	database, err := openStore()
	if err != nil {
		return err
	}
	defer database.Close()
	changed, err := database.GrantExecutorCapability(*targetID, *id, *capability)
	if err != nil {
		return err
	}
	fmt.Fprintf(stdout, "executor=%s/%s capability=%s changed=%t\n", *targetID, *id, *capability, changed)
	return nil
}

// runExecutorOneDevAccount approves, replaces or withdraws the OneDev account
// behind one executor's credential. It changes no account in OneDev.
func runExecutorOneDevAccount(args []string, stdout io.Writer) error {
	flags := flag.NewFlagSet("executor onedev-account", flag.ContinueOnError)
	targetID := flags.String("target", "", "the machine this execution boundary belongs to")
	id := flags.String("id", "", "stable executor identity")
	account := flags.String("account", "", "OneDev account to approve")
	replace := flags.String("replace", "", "currently approved account that --account replaces")
	withdraw := flags.String("withdraw", "", "currently approved account to withdraw")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if err := identity.RequireTargetID(*targetID); err != nil {
		return err
	}
	if err := identity.RequireExecutorID(*id); err != nil {
		return err
	}
	if (*account == "") == (*withdraw == "") || (*withdraw != "" && *replace != "") {
		return errors.New("pass --account, with --replace when one is already approved, or --withdraw")
	}
	current := *replace
	if *withdraw != "" {
		current = *withdraw
	}
	database, err := openStore()
	if err != nil {
		return err
	}
	defer database.Close()
	changed, err := database.SetExecutorOneDevAccount(*targetID, *id, *account, current)
	if err != nil {
		return err
	}
	fmt.Fprintf(stdout, "executor=%s/%s onedev_account=%s changed=%t\n", *targetID, *id, defaulted(*account), changed)
	return nil
}

func runExecutorCreate(args []string, stdout io.Writer) error {
	flags := flag.NewFlagSet("executor create", flag.ContinueOnError)
	targetID := flags.String("target", "", "the machine this execution boundary belongs to")
	id := flags.String("id", "", "stable executor identity, unique on its target")
	kind := flags.String("kind", "", "user/linux or user/macos")
	subject := flags.String("subject", "", "the OS subject the executor runs as")
	var capabilities capabilityFlags
	flags.Var(&capabilities, "capability", "approved capability (repeatable)")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if err := identity.RequireTargetID(*targetID); err != nil {
		return err
	}
	if err := identity.RequireExecutorID(*id); err != nil {
		return err
	}
	database, err := openStore()
	if err != nil {
		return err
	}
	defer database.Close()
	if err := database.CreateExecutor(*targetID, *id, *kind, *subject, capabilities); err != nil {
		return err
	}
	fmt.Fprintf(stdout, "executor=%s/%s kind=%s subject=%s capabilities=%s\n",
		*targetID, *id, *kind, *subject, strings.Join(capabilities, ","))
	return nil
}

func runExecutorEnrollToken(args []string, stdout io.Writer) error {
	flags := flag.NewFlagSet("executor enroll-token", flag.ContinueOnError)
	targetID := flags.String("target", "", "the machine this execution boundary belongs to")
	id := flags.String("id", "", "executor identity")
	out := flags.String("out", "", "mode-0600 file that receives the one-use token")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if err := identity.RequireTargetID(*targetID); err != nil {
		return err
	}
	if err := identity.RequireExecutorID(*id); err != nil {
		return err
	}
	if *out == "" {
		return errors.New("--out is required; the token is never printed")
	}
	database, err := openStore()
	if err != nil {
		return err
	}
	defer database.Close()
	issued, err := token.NewEnrollment()
	if err != nil {
		return err
	}
	if err := database.SaveExecutorEnrollmentToken(issued.ID, *targetID, *id, issued.Verifier, time.Hour); err != nil {
		return err
	}
	if err := os.WriteFile(*out, []byte(issued.Value+"\n"), 0o600); err != nil {
		return err
	}
	fmt.Fprintf(stdout, "executor=%s/%s token_id=%s expires=1h out=%s\n", *targetID, *id, issued.ID, *out)
	return nil
}

func runExecutorEnroll(args []string, stdout io.Writer) error {
	flags := flag.NewFlagSet("executor enroll", flag.ContinueOnError)
	targetID := flags.String("target", "", "the machine this execution boundary belongs to")
	id := flags.String("id", "", "executor identity used in the local CSR")
	tokenFile := flags.String("token-file", "", "file holding the one-use enrollment token")
	api := flags.String("api", env("WEPWAWET_API", ""), "machine API URL")
	caFile := flags.String("ca-file", "", "Nostreka CA used to verify the machine API")
	serverName := flags.String("server-name", env("WEPWAWET_TLS_SERVER_NAME", instance.Current().TLSServerName), "TLS server name")
	stateDir := flags.String("state", executorStateDir(), "executor state directory")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if *tokenFile == "" || *api == "" || *targetID == "" || *id == "" {
		return errors.New("--target, --id, --token-file and --api are required")
	}
	if err := identity.RequireTargetID(*targetID); err != nil {
		return err
	}
	if err := identity.RequireExecutorID(*id); err != nil {
		return err
	}
	raw, err := os.ReadFile(*tokenFile)
	if err != nil {
		return err
	}
	tokenValue := strings.TrimSpace(string(raw))
	if tokenValue == "" {
		return errors.New("token file is empty")
	}
	files := target.StateFiles(*stateDir)
	if *caFile == "" {
		*caFile = files.CA
	}
	csr, keyPEM, err := target.GenerateExecutorCSR(files, *targetID, *id)
	if err != nil {
		return err
	}
	enrolled, err := target.Exchange(*api, tokenValue, csr, keyPEM, *caFile, *serverName, files)
	if err != nil {
		return err
	}
	fmt.Fprintf(stdout, "enrolled executor=%s/%s serial=%s not_after=%s key=%s\n",
		enrolled.Target, enrolled.Executor, enrolled.Serial, enrolled.NotAfter, files.Key)
	return nil
}

func runExecutorAbandon(args []string, stdout io.Writer) error {
	flags := flag.NewFlagSet("executor abandon", flag.ContinueOnError)
	targetID := flags.String("target", "", "the machine the offline executor belongs to")
	id := flags.String("id", "", "executor identity")
	confirm := flags.String("confirm", "", "exact target/executor identity to forget")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if err := identity.RequireTargetID(*targetID); err != nil {
		return err
	}
	if err := identity.RequireExecutorID(*id); err != nil {
		return err
	}
	if *confirm != *targetID+"/"+*id {
		return fmt.Errorf("abandonment confirmation required: --confirm %s/%s", *targetID, *id)
	}
	database, err := openStore()
	if err != nil {
		return err
	}
	defer database.Close()
	abandoned, err := database.AbandonExecutor(*targetID, *id)
	if err != nil {
		return err
	}
	fmt.Fprintf(stdout, "abandoned executor=%s/%s installations=%s credentials=%s dropped_operations=%d target_forgotten=%t\n",
		abandoned.TargetID, abandoned.ExecutorID, listOrNone(abandoned.Installations),
		listOrNone(abandoned.Credentials), len(abandoned.DroppedOperations), abandoned.TargetForgotten)
	return nil
}

func listOrNone(values []string) string {
	if len(values) == 0 {
		return "none"
	}
	return strings.Join(values, ",")
}

func runExecutorStatus(args []string, stdout io.Writer) error {
	flags := flag.NewFlagSet("executor status", flag.ContinueOnError)
	targetID := flags.String("target", "", "limit output to one machine")
	if err := flags.Parse(args); err != nil {
		return err
	}
	database, err := openStore()
	if err != nil {
		return err
	}
	defer database.Close()
	executors, err := database.ListExecutors(*targetID)
	if err != nil {
		return err
	}
	for _, boundary := range executors {
		writeExecutorLine(stdout, boundary)
	}
	return nil
}

func writeExecutorLine(stdout io.Writer, boundary store.Executor) {
	fmt.Fprintf(stdout,
		"executor=%s/%s kind=%s subject=%s capabilities=%s os=%s arch=%s cert_not_after=%s last_seen_at=%s onedev_account=%s\n",
		boundary.TargetID, boundary.ID, boundary.Kind, boundary.OSSubject,
		strings.Join(boundary.Capabilities, ","), releaseSummary(boundary),
		defaulted(boundary.Architecture), nullString(boundary.CertNotAfter),
		nullString(boundary.LastSeenAt), defaulted(boundary.OneDevAccount))
}

func releaseSummary(boundary store.Executor) string {
	if boundary.OS == "" {
		return "absent"
	}
	return boundary.OS + "-" + boundary.OSVersion
}

func defaulted(value string) string {
	if value == "" {
		return "absent"
	}
	return value
}

// executorStateDir is the user executor's own state directory. It is a user
// path by construction: a user executor holds no machine authority and writes
// nothing outside its subject's home.
func executorStateDir() string {
	if configured := env("WEPWAWET_EXECUTOR_STATE", ""); configured != "" {
		return configured
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return ".wepwawet"
	}
	return filepath.Join(home, ".local", "state", "wepwawet")
}

func runExecutorDaemon(stderr io.Writer) error {
	api := env("WEPWAWET_API", "")
	if api == "" {
		return errors.New("WEPWAWET_API is required")
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return err
	}
	stateDir := executorStateDir()
	log := slog.New(slog.NewTextHandler(stderr, &slog.HandlerOptions{Level: slog.LevelInfo}))
	journal, err := target.OpenJournal(filepath.Join(stateDir, "journal.db"))
	if err != nil {
		return err
	}
	defer journal.Close()
	window, err := parseCertRenewWindow()
	if err != nil {
		return err
	}
	every, err := parseCertRenewEvery(6 * time.Hour)
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	err = executor.Run(ctx, executor.Config{
		API:        api,
		ServerName: env("WEPWAWET_TLS_SERVER_NAME", instance.Current().TLSServerName),
		StateDir:   stateDir,
		Home:       home,
		RenewEvery: every,
		CertWindow: window,
		Log:        log,
	}, journal)
	if errors.Is(err, context.Canceled) {
		return nil
	}
	return err
}

func runInstallation(args []string, stdout io.Writer) error {
	if len(args) == 0 {
		return errors.New("usage: wepwawet installation status|activate|purge")
	}
	switch args[0] {
	case "status":
		return runInstallationStatus(args[1:], stdout)
	case "activate":
		return runInstallationActivate(args[1:], stdout)
	case "purge":
		return runInstallationPurge(args[1:], stdout)
	default:
		return fmt.Errorf("unknown installation command %q", args[0])
	}
}

func runInstallationStatus(args []string, stdout io.Writer) error {
	flags := flag.NewFlagSet("installation status", flag.ContinueOnError)
	deployment := flags.String("deployment", "", "limit output to one deployment")
	name := flags.String("installation", "", "limit output to one installation")
	targetID := flags.String("target", "", "limit output to one machine")
	executorID := flags.String("executor", "", "limit output to one executor on --target")
	exact := flags.Bool("exact", false, "fail unless desired, live and observed state match exactly")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if *executorID != "" && *targetID == "" {
		return errors.New("--executor requires --target")
	}
	if *targetID != "" {
		if err := identity.RequireTargetID(*targetID); err != nil {
			return err
		}
	}
	if *executorID != "" {
		if err := identity.RequireExecutorID(*executorID); err != nil {
			return err
		}
	}
	database, err := openStore()
	if err != nil {
		return err
	}
	defer database.Close()
	var installations []store.Installation
	if *deployment == "" {
		installations, err = database.Installations()
	} else {
		installations, err = database.InstallationsOf(*deployment)
	}
	if err != nil {
		return err
	}
	subjectBindings, err := database.SubjectBindings()
	if err != nil {
		return err
	}
	bindingState := map[string]store.SubjectBinding{}
	for _, binding := range subjectBindings {
		bindingState[binding.TargetID+"\x00"+binding.ExecutorID+"\x00"+binding.Binding] = binding
	}
	sshBindings, err := database.SSHSubjectBindings()
	if err != nil {
		return err
	}
	sshBindingState := map[string]store.SSHSubjectBinding{}
	for _, binding := range sshBindings {
		// Installations request only the administrative credential.
		if binding.Binding != contract.BindingSSHInfraAdmin {
			continue
		}
		sshBindingState[binding.TargetID+"\x00"+binding.ExecutorID] = binding
	}
	desiredSecrets, err := installationsecret.DesiredInstallationSecrets(database)
	if err != nil {
		return err
	}
	desiredSecretState := map[string]installationsecret.Desired{}
	for _, desired := range desiredSecrets {
		desiredSecretState[desired.Installation.Deployment+"\x00"+desired.Installation.Name] = desired
	}
	liveSecrets, err := database.InstallationSecrets()
	if err != nil {
		return err
	}
	liveSecretState := map[string]store.InstallationSecrets{}
	for _, row := range liveSecrets {
		liveSecretState[row.Deployment+"\x00"+row.Installation] = row
	}
	matched := 0
	for _, installation := range installations {
		if *name != "" && installation.Name != *name {
			continue
		}
		if *targetID != "" && installation.TargetID != *targetID {
			continue
		}
		if *executorID != "" && installation.ExecutorID != *executorID {
			continue
		}
		matched++
		writeInstallationLine(stdout, "", installation)
		key := installation.Deployment + "\x00" + installation.Name
		secretsExact := writeInstallationSecretLines(stdout, installation, desiredSecretState[key], liveSecretState[key])
		if *exact && (!installationExact(installation) || !installationBindingsExact(installation, bindingState, sshBindingState) || !secretsExact) {
			return fmt.Errorf("installation %s/%s is not exactly live", installation.Deployment, installation.Name)
		}
	}
	if *exact && matched == 0 {
		return errors.New("no installation matches")
	}
	return nil
}

// writeInstallationSecretLines reports every alias the installation binds or
// still holds, with the desired and live secret identity and generation, never
// a value. It returns whether the two sets are identical and fully adopted:
// a withdrawn alias still on disk is as inexact as a missing one.
func writeInstallationSecretLines(stdout io.Writer, installation store.Installation,
	desired installationsecret.Desired, live store.InstallationSecrets) bool {
	aliases := map[string]bool{}
	for alias := range installation.RequestedSecrets {
		aliases[alias] = true
	}
	for alias := range live.LiveSecrets {
		aliases[alias] = true
	}
	names := make([]string, 0, len(aliases))
	for alias := range aliases {
		names = append(names, alias)
	}
	sort.Strings(names)
	exact := true
	for _, alias := range names {
		desiredSecret, desiredGeneration := installation.RequestedSecrets[alias], "absent"
		if desiredSecret == "" {
			desiredSecret = "absent"
		}
		if request, ok := desired.Step.Secrets[alias]; ok {
			desiredGeneration = strconv.Itoa(request.Generation)
		}
		liveSecret, liveGeneration := "absent", "absent"
		if held, ok := live.LiveSecrets[alias]; ok {
			liveSecret, liveGeneration = held.Secret, strconv.Itoa(held.Generation)
		}
		if desiredGeneration == "absent" || desiredSecret != liveSecret || desiredGeneration != liveGeneration {
			exact = false
		}
		fmt.Fprintf(stdout, "  secret alias=%s desired_secret=%s desired_generation=%s live_secret=%s live_generation=%s\n",
			alias, desiredSecret, desiredGeneration, liveSecret, liveGeneration)
	}
	return exact
}

func installationBindingsExact(installation store.Installation, bindings map[string]store.SubjectBinding,
	sshBindings map[string]store.SSHSubjectBinding) bool {
	for _, name := range installation.RequestedBindings {
		if name == contract.BindingSSHInfraAdmin {
			binding, found := sshBindings[installation.TargetID+"\x00"+installation.ExecutorID]
			if !found || !binding.Usable(time.Now().UTC()) {
				return false
			}
			continue
		}
		binding, found := bindings[installation.TargetID+"\x00"+installation.ExecutorID+"\x00"+name]
		if !found || !binding.ExactlyLive() {
			return false
		}
	}
	return true
}

func installationExact(installation store.Installation) bool {
	return installationExactAt(installation, time.Now().UTC())
}

const exactExecutorFreshness = time.Minute

func installationExactAt(installation store.Installation, now time.Time) bool {
	if !freshAt(installation.ExecutorLastSeenAt, now) || !freshAt(installation.ObservedAt, now) ||
		installation.DesiredVersion == "" ||
		installation.DesiredVersion != installation.LiveVersion ||
		installation.DesiredVersion != installation.SelectedVersion ||
		installation.DesiredDigest != installation.LiveDigest {
		return false
	}
	if installation.Configuration == "" {
		return installation.DesiredSourceCommit != "" &&
			installation.DesiredSourceCommit == installation.ObservedSourceCommit &&
			installation.DesiredDigest == installation.ObservedDigest
	}
	return installation.DesiredSourceCommit != "" &&
		installation.DesiredSourceCommit == installation.LiveSourceCommit &&
		installation.DesiredSourceCommit == installation.ObservedSourceCommit &&
		installation.DesiredDigest == installation.ObservedDigest &&
		installation.DesiredBindingDigest != "" &&
		installation.DesiredBindingDigest == installation.LiveBindingDigest &&
		installation.DesiredBindingDigest == installation.ObservedBindingDigest
}

func freshAt(value sql.NullString, now time.Time) bool {
	if !value.Valid {
		return false
	}
	seen, err := time.Parse(time.RFC3339Nano, value.String)
	return err == nil && now.Sub(seen) <= exactExecutorFreshness
}

// writeInstallationLine reports the facts separately: live is the revision
// Wepwawet selected, selected is the selector the executor last observed, and
// running is what the application is executing.
func writeInstallationLine(stdout io.Writer, indent string, installation store.Installation) {
	kind := "application=" + installation.Application
	if installation.Configuration != "" {
		kind = "configuration=" + installation.Configuration
	} else if installation.UserConfiguration != "" {
		kind = "user_configuration=" + installation.UserConfiguration
	}
	fmt.Fprintf(stdout,
		"%sinstallation=%s/%s %s release=%s target=%s executor=%s state=%s capabilities=%s bindings=%s variant=%s desired=%s live=%s selected=%s running=%s desired_source_commit=%s desired_digest=%s desired_binding_digest=%s live_source_commit=%s live_digest=%s live_binding_digest=%s observed_source_commit=%s observed_digest=%s observed_binding_digest=%s observed_at=%s\n",
		indent, installation.Deployment, installation.Name, kind,
		defaulted(installation.Release), installation.TargetID, installation.ExecutorID, installation.State,
		strings.Join(installation.RequestedCapabilities, ","), strings.Join(installation.RequestedBindings, ","),
		defaulted(installation.Variant), defaulted(installation.DesiredVersion),
		defaulted(installation.LiveVersion), defaulted(installation.SelectedVersion),
		defaulted(installation.RunningVersion), defaulted(installation.DesiredSourceCommit),
		defaulted(installation.DesiredDigest), defaulted(installation.DesiredBindingDigest),
		defaulted(installation.LiveSourceCommit), defaulted(installation.LiveDigest),
		defaulted(installation.LiveBindingDigest), defaulted(installation.ObservedSourceCommit),
		defaulted(installation.ObservedDigest), defaulted(installation.ObservedBindingDigest),
		nullString(installation.ObservedAt))
}

func runInstallationActivate(args []string, stdout io.Writer) error {
	flags := flag.NewFlagSet("installation activate", flag.ContinueOnError)
	deployment := flags.String("deployment", "", "deployment that declares the installation")
	name := flags.String("installation", "", "installation identity")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if *deployment == "" {
		return errors.New("--deployment is required")
	}
	database, err := openStore()
	if err != nil {
		return err
	}
	defer database.Close()
	// The operator asking for it is the forward fix, so this pass repeats a
	// selection that already failed at the desired revision, and re-proves an
	// installation this control plane already believes is live.
	decisions, err := database.ReconcileInstallations(*deployment, "", *name, true)
	if err != nil {
		return err
	}
	if len(decisions) == 0 {
		return errors.New("no active installation matches")
	}
	for _, decision := range decisions {
		outcome := decision.Reason
		if decision.Operation != "" {
			outcome = "queued operation=" + decision.Operation
		}
		fmt.Fprintf(stdout, "installation=%s/%s desired=%s %s\n",
			decision.Installation.Deployment, decision.Installation.Name,
			defaulted(decision.Installation.DesiredVersion), outcome)
	}
	return nil
}

func runInstallationPurge(args []string, stdout io.Writer) error {
	flags := flag.NewFlagSet("installation purge", flag.ContinueOnError)
	deployment := flags.String("deployment", "", "deployment that declares the installation")
	name := flags.String("installation", "", "installation identity")
	confirm := flags.String("confirm", "", "exact deployment/installation identity to purge")
	wait := flags.Bool("wait", false, "wait for the purge to reach a terminal state")
	timeout := flags.Duration("timeout", defaultOperationWait, "bound on --wait")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if flags.NArg() != 0 {
		return errors.New("usage: wepwawet installation purge --deployment <name> --installation <name> --confirm <deployment/installation> [--wait [--timeout <duration>]]")
	}
	if *deployment == "" || *name == "" {
		return errors.New("both --deployment and --installation are required")
	}
	identity := *deployment + "/" + *name
	if *confirm != identity {
		return fmt.Errorf("destructive confirmation required: --confirm %s", identity)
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
	queued, err := database.QueueInstallationPurge(*deployment, *name)
	if err != nil {
		return err
	}
	fmt.Fprintf(stdout, "operation=%s target=%s executor=%s type=%s status=%s deployment=%s installation=%s\n",
		queued.ID, queued.TargetID, queued.ExecutorID, queued.Type, queued.Status, *deployment, *name)
	if !*wait {
		return nil
	}
	return waitAndReport(database, stdout, queued.ID, *timeout)
}
