package platform

import (
	"context"
	_ "embed"
	"errors"
	"fmt"
	"os"
	"strings"

	"github.com/nostreka/wepwawet/internal/instance"
	"github.com/nostreka/wepwawet/internal/sshpolicy"
	"github.com/nostreka/wepwawet/internal/store"
	"golang.org/x/crypto/ssh"
)

//go:embed operator_access.sh
var operatorAccessScript []byte

type SSHOperatorAccess struct {
	lane  *SSHHostLane
	store *store.Store
	keys  []byte
	ca    string
}

func NewSSHOperatorAccess(lane *SSHHostLane, database *store.Store, authorizedKeysFile, userCAFile string) (*SSHOperatorAccess, error) {
	if lane == nil || database == nil {
		return nil, errors.New("operator access requires the recovery SSH lane and fleet SSH policy")
	}
	raw, err := os.ReadFile(authorizedKeysFile)
	if err != nil {
		return nil, fmt.Errorf("read operator authorized keys: %w", err)
	}
	lines := strings.Split(strings.TrimSpace(string(raw)), "\n")
	if len(lines) == 0 || lines[0] == "" {
		return nil, errors.New("operator authorized keys file is empty")
	}
	for _, line := range lines {
		key, _, options, rest, err := ssh.ParseAuthorizedKey([]byte(line + "\n"))
		if err != nil || len(rest) != 0 || len(options) != 0 || key.Type() != ssh.KeyAlgoED25519 {
			return nil, errors.New("operator authorized keys must contain only plain Ed25519 public keys")
		}
	}
	rawCA, err := os.ReadFile(userCAFile)
	if err != nil {
		return nil, fmt.Errorf("read fleet SSH user CA: %w", err)
	}
	ca, _, options, rest, err := ssh.ParseAuthorizedKey(rawCA)
	if err != nil || len(options) != 0 || len(strings.TrimSpace(string(rest))) != 0 {
		return nil, errors.New("fleet SSH user CA must contain one plain public key")
	}
	if _, certificate := ca.(*ssh.Certificate); certificate {
		return nil, errors.New("fleet SSH user CA must not be a certificate")
	}
	return &SSHOperatorAccess{lane: lane, store: database,
		keys: []byte(strings.Join(lines, "\n") + "\n"),
		ca:   strings.TrimSpace(string(ssh.MarshalAuthorizedKey(ca)))}, nil
}

// user returns the guest's administrative account and the maintenance observer
// the selected policy publishes, nil when it publishes none.
func (a *SSHOperatorAccess) user(resource Resource) (string, *sshpolicy.MaintenanceObserver, error) {
	policy, err := a.store.SSHPolicyCatalog()
	if err != nil {
		return "", nil, fmt.Errorf("read fleet SSH policy for operator access: %w", err)
	}
	host, ok := policy.Hosts[resource.Name]
	if !ok || host.Signer != sshpolicy.SignerWepwawetOnline ||
		host.CanonicalName != resource.Name+"."+instance.Current().PrivateDomain ||
		(host.Authentication != "" && host.Authentication != "certificate") {
		return "", nil, fmt.Errorf("host %s must select fleet certificate authentication", resource.Name)
	}
	if !validSSHUser(host.User) || resource.RecoverySSH == nil || host.User != resource.RecoverySSH.User {
		return "", nil, fmt.Errorf("host %s fleet administrative account must match its recovery account", resource.Name)
	}
	return host.User, policy.MaintenanceObserver, nil
}

func (a *SSHOperatorAccess) serverAccess(client *ssh.Client, mode, user string,
	observer *sshpolicy.MaintenanceObserver) ([]byte, error) {
	// The user is validated above; ca is re-encoded from a parsed public key;
	// the observer digest is hex and its content strict base64, validated when the
	// policy was applied. None of the arguments can contain shell syntax.
	command := "sudo -n /bin/sh -s -- " + mode + " " + user + " '" + a.ca + "'"
	if observer != nil {
		command += " " + observer.SHA256
		if mode == "ensure" {
			command += " '" + observer.ContentBase64 + "'"
		}
	}
	return runSSHInput(client, command, operatorAccessScript)
}

func (a *SSHOperatorAccess) Inspect(ctx context.Context, resource Resource) (bool, error) {
	user, observer, err := a.user(resource)
	if err != nil {
		return false, err
	}
	client, err := a.lane.connect(ctx, resource)
	if err != nil {
		return false, err
	}
	defer client.Close()
	output, err := runSSHInput(client, `/bin/sh -eu -c '
file="$HOME/.ssh/authorized_keys"
configured=yes
while IFS= read -r key; do
  test -n "$key" || continue
  if ! test -f "$file" || ! grep -qxF "$key" "$file"; then configured=no; fi
done
printf "%s\n" "$configured"
'`, a.keys)
	if err != nil {
		return false, err
	}
	value := strings.TrimSpace(string(output))
	if value != "yes" && value != "no" {
		return false, fmt.Errorf("operator access inspection returned %q", value)
	}
	if value != "yes" {
		return false, nil
	}
	output, err = a.serverAccess(client, "inspect", user, observer)
	if err != nil {
		return false, fmt.Errorf("inspect fleet SSH user authentication: %w", err)
	}
	value = strings.TrimSpace(string(output))
	if value != "yes" && value != "no" {
		return false, fmt.Errorf("fleet SSH user authentication inspection returned %q", value)
	}
	return value == "yes", nil
}

func (a *SSHOperatorAccess) Ensure(ctx context.Context, resource Resource) error {
	user, observer, err := a.user(resource)
	if err != nil {
		return err
	}
	client, err := a.lane.connect(ctx, resource)
	if err != nil {
		return err
	}
	defer client.Close()
	_, err = runSSHInput(client, `/bin/sh -eu -c '
umask 077
mkdir -p "$HOME/.ssh"
touch "$HOME/.ssh/authorized_keys"
chmod 0700 "$HOME/.ssh"
chmod 0600 "$HOME/.ssh/authorized_keys"
while IFS= read -r key; do
  test -n "$key" || continue
  grep -qxF "$key" "$HOME/.ssh/authorized_keys" || printf "%s\n" "$key" >>"$HOME/.ssh/authorized_keys"
done
'`, a.keys)
	if err != nil {
		return err
	}
	_, err = a.serverAccess(client, "ensure", user, observer)
	if err != nil {
		return fmt.Errorf("ensure fleet SSH user authentication: %w", err)
	}
	return nil
}
