package cli

import (
	"encoding/json"
	"errors"
	"flag"
	"io"
	"os"

	"github.com/nostreka/wepwawet/internal/sshcredential"
)

// Device key commands operate only inside the current enrolled executor's
// owned credential directory. They never connect to or authorize a device.
func runSSHDeviceKey(args []string, stdout io.Writer) error {
	if len(args) == 0 {
		return errors.New("usage: wepwawet ssh-device-key public|prepare|activate --host <host> [--fingerprint <SHA256:...>]")
	}
	flags := flag.NewFlagSet("ssh-device-key "+args[0], flag.ContinueOnError)
	host := flags.String("host", "", "Host id selected by the SSH policy")
	fingerprint := flags.String("fingerprint", "", "Prepared fingerprint already authorized on the device")
	if err := flags.Parse(args[1:]); err != nil {
		return err
	}
	if *host == "" || flags.NArg() != 0 {
		return errors.New("one --host is required")
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return err
	}
	var key sshcredential.DeviceKey
	switch args[0] {
	case "public":
		key, err = sshcredential.DevicePublicKey(home, *host)
	case "prepare":
		key, err = sshcredential.PrepareDeviceKey(home, *host)
	case "activate":
		key, err = sshcredential.ActivateDeviceKey(home, *host, *fingerprint)
	default:
		return errors.New("unknown ssh-device-key command")
	}
	if err != nil {
		return err
	}
	return json.NewEncoder(stdout).Encode(key)
}
