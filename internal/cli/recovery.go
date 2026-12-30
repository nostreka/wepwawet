package cli

import (
	"bufio"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"time"

	"golang.org/x/term"

	"github.com/nostreka/wepwawet/internal/recovery"
)

const recoveryUsage = `usage: wepwawet recovery <command>

operator machine (beside the running workbench):
  workbench --image <path|url> (--manifest <path|url> | --sha256 <digest>) [--session <name>] [--memory <MiB>] [--cpus <n>]
  shell [--session <name>]
  status [--session <name>]
  import --type <sealed-set|image-manifest> --from <path> [--session <name>]
  export --type <candidate> --to <dir> [--session <name>]
  print --to <memory-backed .pdf path | lpr> [--session <name>]
  poweroff [--session <name>]

inside the workbench (on its console):
  versions
  sheet prepare [--synthetic] [--no-editor] | sheet render | sheet discard
  preflight [--openbao <https url>] [<material>...]   (first: real material is prepared and sealed only after it)
  identity generate | identity enter
  material prepare <name> [--synthetic] [--no-editor]
  material seal <name>
  material discard <name>
  candidate build | candidate show | candidate discard
  gateway    (sshd's forced command for the session key: ready, receive <type>, send <type>, poweroff)`

// runRecovery is the workbench surface. Host commands use one loopback SSH
// channel: commandless login opens the PTY shell, while explicit commands use
// the typed guest gateway. Guest commands operate on the memory-backed
// workspace. Both sides run the same binary.
func runRecovery(args []string, stdout io.Writer) error {
	if len(args) == 0 {
		return errors.New(recoveryUsage)
	}
	rest := args[1:]
	switch args[0] {
	case "workbench":
		return runRecoveryWorkbench(rest, stdout)
	case "shell":
		return runRecoveryShell(rest)
	case "import":
		return runRecoveryImport(rest, stdout)
	case "export":
		return runRecoveryExport(rest, stdout)
	case "print":
		return runRecoveryPrint(rest, stdout)
	case "status":
		return runRecoveryStatus(rest, stdout)
	case "poweroff":
		return runRecoveryPoweroff(rest, stdout)
	case "gateway":
		return recovery.Gateway(os.Getenv("SSH_ORIGINAL_COMMAND"), os.Stdin, os.Stdout, os.Stderr)
	case "versions":
		return recovery.PrintVersions(stdout)
	case "identity":
		return runRecoveryIdentity(rest, stdout)
	case "material":
		return runRecoveryMaterial(rest, stdout)
	case "candidate":
		return runRecoveryCandidate(rest, stdout)
	case "sheet":
		return runRecoverySheet(rest, stdout)
	case "preflight":
		return runRecoveryPreflight(rest, stdout)
	default:
		return errors.New(recoveryUsage)
	}
}

// --- operator machine -----------------------------------------------------

func runRecoveryWorkbench(args []string, stdout io.Writer) error {
	flags := flag.NewFlagSet("recovery workbench", flag.ContinueOnError)
	opts := recovery.LaunchOptions{Stdout: stdout}
	flags.StringVar(&opts.Image, "image", "", "official qcow2.zst: a local path or https URL")
	flags.StringVar(&opts.Manifest, "manifest", "", "image manifest (wepwawet-recovery-image/1): a local path or https URL")
	flags.StringVar(&opts.SHA256, "sha256", "", "expected sha256 of the qcow2.zst, as printed on the sheet")
	flags.StringVar(&opts.Session, "session", "default", "session name")
	flags.StringVar(&opts.CacheDir, "cache-dir", "", "verified image cache (default: the user cache directory)")
	flags.IntVar(&opts.MemoryMB, "memory", 4096, "guest memory in MiB")
	flags.IntVar(&opts.CPUs, "cpus", 2, "guest vCPUs")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if opts.Image == "" {
		return errors.New("--image is required")
	}
	return recovery.Launch(opts)
}

func sessionFlag(flags *flag.FlagSet) *string {
	return flags.String("session", "default", "workbench session name")
}

// runRecoveryShell gives the host a usable terminal without exposing the guest
// beyond the existing loopback forward or introducing another credential.
func runRecoveryShell(args []string) error {
	flags := flag.NewFlagSet("recovery shell", flag.ContinueOnError)
	name := sessionFlag(flags)
	if err := flags.Parse(args); err != nil {
		return err
	}
	if flags.NArg() != 0 {
		return errors.New("usage: wepwawet recovery shell [--session <name>]")
	}
	// Keep the shell available to repair an unready workspace (for example,
	// to turn swap off). Material commands enforce their own invariants.
	session, err := recovery.LoadSession(*name)
	if err != nil {
		return err
	}
	cmd := exec.Command("ssh", session.InteractiveSSHArgs()...)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	return cmd.Run()
}

func openSession(name string) (recovery.Session, error) {
	session, err := recovery.LoadSession(name)
	if err != nil {
		return session, err
	}
	_, err = session.WaitReady(90 * time.Second)
	return session, err
}

// runRecoveryStatus asks the guest gateway for readiness: it answers only
// when the workspace is memory-backed and no swap is active.
func runRecoveryStatus(args []string, stdout io.Writer) error {
	flags := flag.NewFlagSet("recovery status", flag.ContinueOnError)
	name := sessionFlag(flags)
	if err := flags.Parse(args); err != nil {
		return err
	}
	session, err := recovery.LoadSession(*name)
	if err != nil {
		return err
	}
	ready, err := session.WaitReady(120 * time.Second)
	if err != nil {
		return err
	}
	fmt.Fprintf(stdout, "session=%s ssh_port=%d image_sha256=%s started_at=%s\n%s\n", session.Name, session.Port, session.Image, session.Started, ready)
	return nil
}

// runRecoveryPoweroff ends the session through the gateway's named shutdown
// operation; the launcher then destroys the overlay and the key.
func runRecoveryPoweroff(args []string, stdout io.Writer) error {
	flags := flag.NewFlagSet("recovery poweroff", flag.ContinueOnError)
	name := sessionFlag(flags)
	if err := flags.Parse(args); err != nil {
		return err
	}
	session, err := recovery.LoadSession(*name)
	if err != nil {
		return err
	}
	cmd := exec.Command("ssh", session.SSHArgs(recovery.GatewayPoweroff)...)
	cmd.Stderr = os.Stderr
	if err := cmd.Run(); err != nil {
		var exit *exec.ExitError
		// sshd's connection drops with the guest; the request itself succeeded.
		if !errors.As(err, &exit) || exit.ExitCode() != 255 {
			return err
		}
	}
	fmt.Fprintf(stdout, "poweroff requested for session %s\n", session.Name)
	return nil
}

func runRecoveryImport(args []string, stdout io.Writer) error {
	flags := flag.NewFlagSet("recovery import", flag.ContinueOnError)
	typ := flags.String("type", "", "artifact type: "+strings.Join(recovery.StreamTypeNames("import"), ", "))
	from := flags.String("from", "", "host file, or directory for a tarred type")
	name := sessionFlag(flags)
	if err := flags.Parse(args); err != nil {
		return err
	}
	if *typ == "" || *from == "" {
		return errors.New("--type and --from are required")
	}
	session, err := openSession(*name)
	if err != nil {
		return err
	}
	cmd := exec.Command("ssh", session.SSHArgs(recovery.GatewayReceive, *typ)...)
	cmd.Stdout, cmd.Stderr = stdout, os.Stderr
	if recovery.StreamTypeTarred(*typ) {
		reader, writer := io.Pipe()
		cmd.Stdin = reader
		go func() { writer.CloseWithError(recovery.TarDirectory(writer, *from)) }()
	} else {
		file, err := os.Open(*from)
		if err != nil {
			return err
		}
		defer file.Close()
		cmd.Stdin = file
	}
	return cmd.Run()
}

func runRecoveryExport(args []string, stdout io.Writer) error {
	flags := flag.NewFlagSet("recovery export", flag.ContinueOnError)
	typ := flags.String("type", "", "artifact type: "+strings.Join(recovery.StreamTypeNames("export"), ", "))
	to := flags.String("to", "", "host directory for a tarred type, otherwise a file")
	name := sessionFlag(flags)
	if err := flags.Parse(args); err != nil {
		return err
	}
	if *typ == "" || *to == "" {
		return errors.New("--type and --to are required")
	}
	if *typ == "sheet" {
		return errors.New("the sheet leaves only through `wepwawet recovery print`")
	}
	session, err := openSession(*name)
	if err != nil {
		return err
	}
	cmd := exec.Command("ssh", session.SSHArgs(recovery.GatewaySend, *typ)...)
	cmd.Stderr = os.Stderr
	if !recovery.StreamTypeTarred(*typ) {
		file, err := os.OpenFile(*to, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if err != nil {
			return err
		}
		defer file.Close()
		cmd.Stdout = file
		if err := cmd.Run(); err != nil {
			_ = os.Remove(*to)
			return err
		}
		fmt.Fprintf(stdout, "exported type=%s to=%s\n", *typ, *to)
		return nil
	}
	if err := os.MkdirAll(*to, 0o700); err != nil {
		return err
	}
	if entries, err := os.ReadDir(*to); err != nil || len(entries) != 0 {
		return fmt.Errorf("%s must be an empty directory", *to)
	}
	out, err := cmd.StdoutPipe()
	if err != nil {
		return err
	}
	if err := cmd.Start(); err != nil {
		return err
	}
	untarErr := recovery.UntarFlat(out, *to)
	if err := cmd.Wait(); err != nil {
		return err
	}
	if untarErr != nil {
		return untarErr
	}
	fmt.Fprintf(stdout, "exported type=%s to=%s\n", *typ, *to)
	return nil
}

// runRecoveryPrint streams the rendered sheet once to the host print path:
// `lpr`, or a PDF on a memory-backed filesystem that the operator prints and
// deletes. It never lands on a disk-backed path.
func runRecoveryPrint(args []string, stdout io.Writer) error {
	flags := flag.NewFlagSet("recovery print", flag.ContinueOnError)
	to := flags.String("to", "", "`lpr` or a .pdf path under a memory-backed directory such as /dev/shm")
	name := sessionFlag(flags)
	if err := flags.Parse(args); err != nil {
		return err
	}
	if *to == "" {
		return errors.New("--to is required")
	}
	session, err := openSession(*name)
	if err != nil {
		return err
	}
	send := exec.Command("ssh", session.SSHArgs(recovery.GatewaySend, "sheet")...)
	send.Stderr = os.Stderr
	if *to == "lpr" {
		printer := exec.Command("lpr")
		pipe, err := send.StdoutPipe()
		if err != nil {
			return err
		}
		printer.Stdin = pipe
		printer.Stderr = os.Stderr
		if err := send.Start(); err != nil {
			return err
		}
		if err := printer.Run(); err != nil {
			return err
		}
		if err := send.Wait(); err != nil {
			return err
		}
		fmt.Fprintln(stdout, "sheet sent to lpr; the workbench destroyed its copy")
		return nil
	}
	if !strings.HasSuffix(*to, ".pdf") {
		return errors.New("--to must be lpr or a .pdf path")
	}
	if err := requireMemoryBackedDir(filepath.Dir(*to)); err != nil {
		return err
	}
	file, err := os.OpenFile(*to, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	defer file.Close()
	send.Stdout = file
	if err := send.Run(); err != nil {
		_ = os.Remove(*to)
		return err
	}
	fmt.Fprintf(stdout, "sheet written to %s: print it now and delete the file; the workbench destroyed its copy\n", *to)
	return nil
}

func requireMemoryBackedDir(dir string) error {
	var fs syscall.Statfs_t
	if err := syscall.Statfs(dir, &fs); err != nil {
		return err
	}
	if uint32(fs.Type) != 0x01021994 {
		return fmt.Errorf("%s is not memory-backed; print through lpr or a tmpfs path such as /dev/shm", dir)
	}
	return nil
}

// --- inside the workbench ---------------------------------------------------

func openWorkspace() (*recovery.Workspace, error) { return recovery.Open("") }

func runRecoveryIdentity(args []string, stdout io.Writer) error {
	if len(args) != 1 {
		return errors.New("usage: wepwawet recovery identity <generate|enter>")
	}
	ws, err := openWorkspace()
	if err != nil {
		return err
	}
	switch args[0] {
	case "generate":
		identity, err := ws.GenerateIdentity()
		if err != nil {
			return err
		}
		fmt.Fprintf(stdout, "identity generated recipient=%s\n", identity.Recipient())
		return nil
	case "enter":
		line, err := readSecretLine("recovery identity from the sheet (AGE-SECRET-KEY-1..., not echoed): ")
		if err != nil {
			return err
		}
		identity, err := ws.EnterIdentity(strings.NewReader(line + "\n"))
		if err != nil {
			return err
		}
		fmt.Fprintf(stdout, "identity loaded recipient=%s\n", identity.Recipient())
		return nil
	default:
		return errors.New("usage: wepwawet recovery identity <generate|enter>")
	}
}

// readSecretLine reads one secret line from the terminal without echo, or
// from stdin when it is not a terminal. It never comes from an argument.
func readSecretLine(prompt string) (string, error) {
	if term.IsTerminal(int(os.Stdin.Fd())) {
		fmt.Fprint(os.Stderr, prompt)
		line, err := term.ReadPassword(int(os.Stdin.Fd()))
		fmt.Fprintln(os.Stderr)
		return strings.TrimSpace(string(line)), err
	}
	line, err := bufio.NewReader(os.Stdin).ReadString('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return "", err
	}
	return strings.TrimSpace(line), nil
}

// runRecoveryPreflight proves the sheet's repository access and every
// authority the named materials will be proved against, before any of them
// is entered. The recovery share needs an ordinary OpenBao operator token
// for its controlled proof; it is read here, never from an argument.
func runRecoveryPreflight(args []string, stdout io.Writer) error {
	flags := flag.NewFlagSet("recovery preflight", flag.ContinueOnError)
	openbao := flags.String("openbao", "", "https address of the OpenBao authority the OpenBao materials are proved against")
	if err := flags.Parse(args); err != nil {
		return err
	}
	ws, err := openWorkspace()
	if err != nil {
		return err
	}
	opts := recovery.PreflightOptions{Materials: flags.Args(), OpenBao: *openbao}
	if slices.Contains(opts.Materials, "openbao-recovery-share") {
		if opts.OpenBaoToken, err = readSecretLine("OpenBao operator token for the recovery-share proof (not echoed): "); err != nil {
			return err
		}
	}
	return ws.Preflight(opts, time.Now(), stdout)
}

func runRecoveryMaterial(args []string, stdout io.Writer) error {
	if len(args) < 2 {
		return errors.New("usage: wepwawet recovery material <prepare|seal|discard> <name> [--synthetic] [--no-editor]")
	}
	flags := flag.NewFlagSet("recovery material", flag.ContinueOnError)
	synthetic := flags.Bool("synthetic", false, "generate structurally valid synthetic material instead of placeholders")
	noEditor := flags.Bool("no-editor", false, "do not open nvim on the prepared directory")
	if err := flags.Parse(args[2:]); err != nil {
		return err
	}
	ws, err := openWorkspace()
	if err != nil {
		return err
	}
	name := args[1]
	switch args[0] {
	case "prepare":
		dir, err := ws.PrepareMaterial(name, *synthetic)
		if err != nil {
			return err
		}
		fmt.Fprintf(stdout, "material prepared name=%s dir=%s synthetic=%t\n", name, dir, *synthetic)
		if !*noEditor && !*synthetic && term.IsTerminal(int(os.Stdin.Fd())) {
			return openEditor(dir)
		}
		return nil
	case "seal":
		item, err := ws.SealMaterial(name)
		if err != nil {
			return err
		}
		fmt.Fprintf(stdout, "material sealed name=%s envelope=%s bytes=%d sha256=%s synthetic=%t\n",
			name, item.Name, item.SizeBytes, item.SHA256, item.Metadata["synthetic"] == "true")
		return nil
	case "discard":
		if err := ws.DiscardMaterial(name); err != nil {
			return err
		}
		fmt.Fprintf(stdout, "material discarded name=%s\n", name)
		return nil
	default:
		return errors.New("usage: wepwawet recovery material <prepare|seal|discard> <name>")
	}
}

func openEditor(path string) error {
	editor := os.Getenv("EDITOR")
	if editor == "" {
		editor = "nvim"
	}
	cmd := exec.Command(editor, path)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	return cmd.Run()
}

func runRecoveryCandidate(args []string, stdout io.Writer) error {
	if len(args) != 1 {
		return errors.New("usage: wepwawet recovery candidate <build|show|discard>")
	}
	ws, err := openWorkspace()
	if err != nil {
		return err
	}
	switch args[0] {
	case "build":
		candidate, err := ws.BuildCandidate(time.Now())
		if err != nil {
			return err
		}
		printCandidate(stdout, candidate)
		return nil
	case "show":
		candidate, err := ws.LoadCandidate()
		if err != nil {
			return err
		}
		printCandidate(stdout, candidate)
		return nil
	case "discard":
		if err := ws.DiscardCandidate(); err != nil {
			return err
		}
		fmt.Fprintln(stdout, "candidate discarded")
		return nil
	default:
		return errors.New("usage: wepwawet recovery candidate <build|show|discard>")
	}
}

func printCandidate(stdout io.Writer, candidate recovery.Candidate) {
	fmt.Fprintf(stdout, "candidate generation=%s root_of_trust=%s recipient=%s synthetic=%t activation_phrase=%s\n",
		candidate.Generation, candidate.RootOfTrustSHA256, candidate.Recipient, candidate.Synthetic, candidate.ActivationPhrase)
}

func runRecoverySheet(args []string, stdout io.Writer) error {
	if len(args) < 1 {
		return errors.New("usage: wepwawet recovery sheet <prepare|render|discard> [--synthetic] [--no-editor]")
	}
	flags := flag.NewFlagSet("recovery sheet", flag.ContinueOnError)
	synthetic := flags.Bool("synthetic", false, "fill the inputs with synthetic values")
	noEditor := flags.Bool("no-editor", false, "do not open nvim on the inputs")
	if err := flags.Parse(args[1:]); err != nil {
		return err
	}
	ws, err := openWorkspace()
	if err != nil {
		return err
	}
	switch args[0] {
	case "prepare":
		path, err := ws.PrepareSheet(*synthetic)
		if err != nil {
			return err
		}
		fmt.Fprintf(stdout, "sheet inputs prepared path=%s synthetic=%t\n", path, *synthetic)
		if !*noEditor && !*synthetic && term.IsTerminal(int(os.Stdin.Fd())) {
			return openEditor(path)
		}
		return nil
	case "render":
		path, err := ws.RenderSheet(time.Now())
		if err != nil {
			return err
		}
		if candidate, err := ws.LoadCandidate(); err == nil && !candidate.Synthetic {
			fmt.Fprintln(stdout, "sheet verified: its exact repository access read the candidate back from mnemosyne-sftp and mnemosyne-b2")
		}
		fmt.Fprintf(stdout, "sheet rendered path=%s next=print it once from the host: wepwawet recovery print --to lpr\n", path)
		return nil
	case "discard":
		if err := ws.DiscardSheet(); err != nil {
			return err
		}
		fmt.Fprintln(stdout, "sheet discarded")
		return nil
	default:
		return errors.New("usage: wepwawet recovery sheet <prepare|render|discard>")
	}
}
