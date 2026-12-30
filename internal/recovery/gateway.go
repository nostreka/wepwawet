package recovery

import (
	"errors"
	"fmt"
	"io"
	"os/exec"
	"strings"
)

// The guest gateway handles explicit commands sent with the launcher's session
// key. An SSH login without a command opens the image's interactive recovery
// shell; SSH_ORIGINAL_COMMAND is otherwise parsed here into exactly the named
// operations import, export, print, readiness and shutdown need.
const (
	GatewayReady    = "ready"
	GatewayReceive  = "receive"
	GatewaySend     = "send"
	GatewayPoweroff = "poweroff"
)

// Gateway executes one gateway operation. stdin carries an imported stream,
// stdout an exported one; every message goes to stderr so streams stay clean.
func Gateway(original string, stdin io.Reader, stdout, stderr io.Writer) error {
	fields := strings.Fields(original)
	if len(fields) == 0 {
		return errors.New("workbench gateway: refused: no operation named (use a commandless SSH login for the shell)")
	}
	switch {
	case fields[0] == GatewayReady && len(fields) == 1:
		ws, err := Open("")
		if err != nil {
			return fmt.Errorf("workbench gateway: not ready: %w", err)
		}
		capacity, err := ws.Capacity()
		if err != nil {
			return fmt.Errorf("workbench gateway: capacity: %w", err)
		}
		fmt.Fprintf(stdout, "ready workspace=%s memory_backed=true swap=off total_bytes=%d available_bytes=%d\n",
			ws.Root, capacity.TotalBytes, capacity.AvailableBytes)
		return nil
	case fields[0] == GatewayReceive && len(fields) == 2:
		ws, err := Open("")
		if err != nil {
			return fmt.Errorf("workbench gateway: %w", err)
		}
		path, err := ws.Receive(fields[1], stdin)
		if err != nil {
			return fmt.Errorf("workbench gateway: %w", err)
		}
		fmt.Fprintf(stderr, "received type=%s path=%s\n", fields[1], path)
		return nil
	case fields[0] == GatewaySend && len(fields) == 2:
		ws, err := Open("")
		if err != nil {
			return fmt.Errorf("workbench gateway: %w", err)
		}
		what, err := ws.Send(fields[1], stdout)
		if err != nil {
			return fmt.Errorf("workbench gateway: %w", err)
		}
		fmt.Fprintf(stderr, "sent type=%s %s\n", fields[1], what)
		return nil
	case fields[0] == GatewayPoweroff && len(fields) == 1:
		fmt.Fprintln(stderr, "powering off; the launcher destroys the overlay and session key")
		cmd := exec.Command("sudo", "-n", "systemctl", "poweroff")
		cmd.Stderr = stderr
		return cmd.Run()
	default:
		return fmt.Errorf("workbench gateway: refused: %q is not a named operation (ready, receive <type>, send <type>, poweroff); the shell requires a commandless SSH login", original)
	}
}
