package platform

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/nostreka/wepwawet/internal/instance"
	"github.com/nostreka/wepwawet/internal/target"
	"golang.org/x/crypto/ssh"
)

// SSHHostLane implements only the fixed prepared-host bootstrap. It is not a
// remote command runner: callers can inspect, install this runtime, or enroll
// this target and nothing else.
type SSHHostLane struct {
	signer ssh.Signer
	dial   func(context.Context, string) (net.Conn, error)
}

func NewSSHHostLane(privateKeyFile string) (*SSHHostLane, error) {
	key, err := os.ReadFile(privateKeyFile)
	if err != nil {
		return nil, fmt.Errorf("read prepared-host SSH key: %w", err)
	}
	signer, err := ssh.ParsePrivateKey(key)
	if err != nil {
		return nil, fmt.Errorf("parse prepared-host SSH key: %w", err)
	}
	return &SSHHostLane{signer: signer}, nil
}

func (l *SSHHostLane) Inspect(ctx context.Context, resource Resource) (HostLaneState, error) {
	if resource.RecoveryUserExecutor != "" &&
		(validID(resource.RecoveryUserExecutor) != nil || !validSSHUser(resource.RecoverySSH.User)) {
		return HostLaneState{}, errors.New("invalid recovery user executor identity")
	}
	client, err := l.connect(ctx, resource)
	if err != nil {
		return HostLaneState{}, err
	}
	defer client.Close()
	command := `sudo -n /bin/sh -eu -c '
. /etc/os-release
runtime=""
if test -x /usr/local/bin/wepwawet; then runtime=$(sha256sum /usr/local/bin/wepwawet | cut -d " " -f 1); fi
running=""
identity=no
if test -s /var/lib/wepwawet/tls.key && test -s /var/lib/wepwawet/tls.crt; then identity=yes; fi
token_id=""
if test -s /var/lib/wepwawet/enroll.token; then
  token=$(tr -d "\r\n" </var/lib/wepwawet/enroll.token)
  case "$token" in wpe_*_*) rest=${token#wpe_}; token_id=${rest%%_*} ;; esac
fi
service=no
if systemctl is-active --quiet wepwawet-target.service; then
  service=yes
  pid=$(systemctl show --property MainPID --value wepwawet-target.service)
  if test "$pid" -gt 0 && test -r "/proc/$pid/exe"; then running=$(sha256sum "/proc/$pid/exe" | cut -d " " -f 1); fi
fi
worker=no
if command -v docker >/dev/null 2>&1 && docker info >/dev/null 2>&1 && id -nG wepwawet | grep -qw docker; then worker=yes; fi
worker_swap=no
if test "$worker" = yes && test -f /swapfile &&
   test "$(stat -c %s /swapfile 2>/dev/null || printf 0)" = 8589934592 &&
   grep -Fq "/swapfile " /proc/swaps &&
   test "$(sysctl -n vm.swappiness 2>/dev/null || printf 0)" = 10 &&
   grep -Fqx "/swapfile none swap sw 0 0" /etc/fstab; then
  worker_swap=yes
fi
user_runtime=""
user_identity=no
user_token_id=""
user_service=no
user_tools=no
recovery_executor=` + resource.RecoveryUserExecutor + `
recovery_user=` + resource.RecoverySSH.User + `
if test -n "$recovery_executor" && id -u "$recovery_user" >/dev/null 2>&1; then
  home=$(getent passwd "$recovery_user" | cut -d: -f6)
  state="$home/.local/state/wepwawet"
  if test -x "$home/.local/libexec/wepwawet"; then user_runtime=$(sha256sum "$home/.local/libexec/wepwawet" | cut -d " " -f 1); fi
  if test -s "$state/tls.key" && test -s "$state/tls.crt"; then user_identity=yes; fi
  if test -s "$state/enroll.token"; then
    token=$(tr -d "\r\n" <"$state/enroll.token")
    case "$token" in wpe_*_*) rest=${token#wpe_}; user_token_id=${rest%%_*} ;; esac
  fi
  if systemctl is-active --quiet "wepwawet-executor-$recovery_executor.service"; then user_service=yes; fi
  if test "$(readlink -f /usr/local/bin/nvim || true)" = /opt/neovim-0.12.5/bin/nvim &&
     test "$(readlink -f /usr/local/bin/tree-sitter || true)" = /opt/tree-sitter-cli-0.26.9/tree-sitter &&
     test "$(readlink -f /usr/local/bin/starship || true)" = /opt/starship-1.26.0/starship &&
     test "$(readlink -f /usr/local/bin/zoxide || true)" = /opt/zoxide-0.10.0/zoxide &&
     test "$(readlink -f /usr/local/bin/fzf || true)" = /opt/fzf-0.74.3/fzf &&
     test "$(readlink /usr/local/bin/fd || true)" = /usr/bin/fdfind &&
     test "$(readlink -f /usr/local/bin/bat || true)" = /usr/bin/batcat &&
     test "$(readlink -f /usr/local/bin/eza || true)" = /opt/eza-0.23.5/eza &&
     test "$(readlink -f /usr/local/bin/delta || true)" = /opt/delta-0.19.2/delta &&
     /usr/local/bin/nvim --version | grep -q "^NVIM v0.12.5$" &&
     /usr/local/bin/tree-sitter --version | grep -q "^tree-sitter 0.26.9" &&
     /usr/local/bin/starship --version | grep -q "^starship 1.26.0" &&
     /usr/local/bin/zoxide --version | grep -q "^zoxide 0.10.0$" &&
     /usr/local/bin/fzf --version | grep -q "^0.74.3" &&
     /usr/local/bin/fzf --bash >/dev/null && /usr/local/bin/fzf --zsh >/dev/null &&
     /usr/local/bin/eza --version | grep -q "^v0.23.5" &&
     /usr/local/bin/delta --version | grep -q "^delta 0.19.2$" &&
     grep -Fqx "# BEGIN dotfiles Starship" "$home/.bashrc" &&
     grep -Fq ".config/shell/interactive.bash" "$home/.bashrc" &&
     command -v git >/dev/null && command -v rg >/dev/null && command -v cc >/dev/null &&
     command -v curl >/dev/null && command -v tar >/dev/null &&
     /usr/local/bin/fd --version >/dev/null && /usr/local/bin/bat --version >/dev/null; then user_tools=yes; fi
fi
printf "%s\n%s\n%s\n%s\n%s\n%s\n%s\n%s\n%s\n%s\n%s\n%s\n%s\n%s\n%s\n" "$ID" "$VERSION_ID" "$(uname -m)" "$runtime" "$running" "$identity" "$token_id" "$service" "$worker" "$worker_swap" "$user_runtime" "$user_identity" "$user_token_id" "$user_service" "$user_tools"
'`
	output, err := runSSH(client, command)
	if err != nil {
		return HostLaneState{}, err
	}
	lines := strings.Split(strings.TrimSuffix(string(output), "\n"), "\n")
	if len(lines) != 15 {
		return HostLaneState{}, fmt.Errorf("prepared-host inspection returned %d fields, want 15", len(lines))
	}
	architecture := lines[2]
	if architecture == "x86_64" {
		architecture = "amd64"
	}
	return HostLaneState{
		OS: lines[0], OSVersion: lines[1], Architecture: architecture,
		RuntimeSHA256: lines[3], RunningRuntimeSHA256: lines[4], IdentityInstalled: lines[5] == "yes",
		EnrollmentTokenID: lines[6], ServiceActive: lines[7] == "yes", WorkerReady: lines[8] == "yes",
		WorkerSwapReady: lines[9] == "yes", RecoveryUserRuntimeSHA256: lines[10],
		RecoveryUserIdentityInstalled: lines[11] == "yes", RecoveryUserEnrollmentTokenID: lines[12],
		RecoveryUserServiceActive: lines[13] == "yes", RecoveryUserToolsReady: lines[14] == "yes",
	}, nil
}

func (l *SSHHostLane) Prepare(ctx context.Context, resource Resource, runtime RuntimeMaterial) error {
	if err := safeRuntimeMaterial(runtime); err != nil {
		return err
	}
	client, err := l.connect(ctx, resource)
	if err != nil {
		return err
	}
	defer client.Close()
	digest := resource.Runtime.SHA256
	binary, err := os.ReadFile(runtime.BinaryPath)
	if err != nil {
		return err
	}
	ca, err := os.ReadFile(runtime.CAFile)
	if err != nil {
		return err
	}
	environment := preparedTargetEnv(runtime, instance.Current())
	unit := []byte(`[Unit]
Description=Wepwawet target daemon
Wants=network-online.target
After=network-online.target

[Service]
Type=simple
User=wepwawet
Group=wepwawet
EnvironmentFile=/etc/wepwawet/target.env
ExecStart=/usr/local/bin/wepwawet target
Restart=always
RestartSec=5
NoNewPrivileges=true

[Install]
WantedBy=multi-user.target
`)
	files := []struct {
		path string
		body []byte
	}{
		{"/tmp/wepwawet-bootstrap-" + digest, binary},
		{"/tmp/wepwawet-ca-" + digest, ca},
		{"/tmp/wepwawet-env-" + digest, environment},
		{"/tmp/wepwawet-unit-" + digest, unit},
	}
	for _, file := range files {
		if err := uploadSSH(client, file.path, file.body); err != nil {
			return err
		}
	}
	command := fmt.Sprintf(`sudo -n /bin/sh -eu -c '
if ! getent group wepwawet >/dev/null; then groupadd --system wepwawet; fi
if ! id -u wepwawet >/dev/null 2>&1; then useradd --system --gid wepwawet --home-dir /var/lib/wepwawet --shell /usr/sbin/nologin wepwawet; fi
install -d -o wepwawet -g wepwawet -m 0700 /var/lib/wepwawet
install -d -o root -g wepwawet -m 0750 /etc/wepwawet
install -o root -g root -m 0755 /tmp/wepwawet-bootstrap-%[1]s /usr/local/bin/wepwawet.new
mv -f /usr/local/bin/wepwawet.new /usr/local/bin/wepwawet
install -o wepwawet -g wepwawet -m 0644 /tmp/wepwawet-ca-%[1]s /var/lib/wepwawet/ca.pem
install -o root -g wepwawet -m 0640 /tmp/wepwawet-env-%[1]s /etc/wepwawet/target.env
install -o root -g root -m 0644 /tmp/wepwawet-unit-%[1]s /etc/systemd/system/wepwawet-target.service
%[2]s
rm -f /tmp/wepwawet-bootstrap-%[1]s /tmp/wepwawet-ca-%[1]s /tmp/wepwawet-env-%[1]s /tmp/wepwawet-unit-%[1]s
systemctl daemon-reload
'`, digest, workerPrerequisiteScript(resource))
	_, err = runSSH(client, command)
	return err
}

// EnsureWorkerSwap converges only the root-owned swap prerequisite. It does
// not touch the target runtime, identity, or service, so an enrolled worker
// can be repaired without restarting its worker identity.
func (l *SSHHostLane) EnsureWorkerSwap(ctx context.Context, resource Resource) error {
	if resource.Owned["worker_swap"] == "" {
		return nil
	}
	client, err := l.connect(ctx, resource)
	if err != nil {
		return err
	}
	defer client.Close()
	_, err = runSSH(client, "sudo -n /bin/sh -eu -c '"+workerSwapScript()+"'")
	return err
}

// UpdateRuntime updates the selected binary and reconciles the target's
// instance environment file. Existing target identity, trust, service unit,
// and host prerequisites remain in place.
func (l *SSHHostLane) UpdateRuntime(ctx context.Context, resource Resource, runtime RuntimeMaterial) error {
	if err := safeRuntimeMaterial(runtime); err != nil {
		return err
	}
	if err := validHostRuntime(resource.Runtime); err != nil {
		return err
	}
	digest, err := fileSHA256(runtime.BinaryPath)
	if err != nil {
		return err
	}
	if digest != resource.Runtime.SHA256 {
		return fmt.Errorf("prepared-host runtime sha256 is %s, want %s", digest, resource.Runtime.SHA256)
	}
	binary, err := os.ReadFile(runtime.BinaryPath)
	if err != nil {
		return err
	}
	environment := preparedTargetEnv(runtime, instance.Current())
	client, err := l.connect(ctx, resource)
	if err != nil {
		return err
	}
	defer client.Close()
	temporary := "/tmp/wepwawet-runtime-" + digest
	envTemp := "/tmp/wepwawet-env-" + digest
	if err := uploadSSH(client, temporary, binary); err != nil {
		return err
	}
	if err := uploadSSH(client, envTemp, environment); err != nil {
		return err
	}
	command := fmt.Sprintf(`sudo -n /bin/sh -eu -c '
source=%[1]s
envfile=%[3]s
replacement=/usr/local/bin/wepwawet.new-%[2]s
cleanup() { rm -f "$source" "$envfile" "$replacement"; }
trap cleanup EXIT HUP INT TERM
test "$(sha256sum "$source" | cut -d " " -f 1)" = %[2]s
installed=""
if test -x /usr/local/bin/wepwawet; then installed=$(sha256sum /usr/local/bin/wepwawet | cut -d " " -f 1); fi
if test "$installed" != %[2]s; then
  install -o root -g root -m 0755 "$source" "$replacement"
  test "$(sha256sum "$replacement" | cut -d " " -f 1)" = %[2]s
  mv -f "$replacement" /usr/local/bin/wepwawet
fi
env_changed=no
if ! test -f /etc/wepwawet/target.env || ! cmp -s "$envfile" /etc/wepwawet/target.env; then
  install -d -o root -g wepwawet -m 0750 /etc/wepwawet
  install -o root -g wepwawet -m 0640 "$envfile" /etc/wepwawet/target.env
  env_changed=yes
fi
if systemctl is-active --quiet wepwawet-target.service; then
  pid=$(systemctl show --property MainPID --value wepwawet-target.service)
  running=""
  if test "$pid" -gt 0 && test -r "/proc/$pid/exe"; then running=$(sha256sum "/proc/$pid/exe" | cut -d " " -f 1); fi
  if test "$running" != %[2]s || test "$env_changed" = yes; then systemctl restart wepwawet-target.service; fi
else
  systemctl start wepwawet-target.service
fi
running=""
for delay in 0 1 1 1 1 1 1 1 1 1; do
  sleep "$delay"
  if systemctl is-active --quiet wepwawet-target.service; then
    pid=$(systemctl show --property MainPID --value wepwawet-target.service)
    if test "$pid" -gt 0 && test -r "/proc/$pid/exe"; then running=$(sha256sum "/proc/$pid/exe" | cut -d " " -f 1); fi
  fi
  if test "$running" = %[2]s; then break; fi
done
test "$running" = %[2]s
'`, temporary, digest, envTemp)
	_, err = runSSH(client, command)
	return err
}

func (l *SSHHostLane) PrepareRecoveryUserExecutor(ctx context.Context, resource Resource, runtime RuntimeMaterial) error {
	if err := safeRecoveryUserExecutor(resource, runtime); err != nil {
		return err
	}
	digest, err := fileSHA256(runtime.BinaryPath)
	if err != nil {
		return err
	}
	if digest != resource.Runtime.SHA256 {
		return fmt.Errorf("prepared-host runtime sha256 is %s, want %s", digest, resource.Runtime.SHA256)
	}
	binary, err := os.ReadFile(runtime.BinaryPath)
	if err != nil {
		return err
	}
	ca, err := os.ReadFile(runtime.CAFile)
	if err != nil {
		return err
	}
	home := "/home/" + resource.RecoverySSH.User
	unitName := "wepwawet-executor-" + resource.RecoveryUserExecutor + ".service"
	unit := recoveryUserExecutorUnit(resource.RecoverySSH.User, home, runtime, instance.Current())
	starshipInit := []byte(`
# BEGIN dotfiles Starship
if [[ $- == *i* && ${TERM:-dumb} != dumb ]] && command -v starship >/dev/null 2>&1 && ! declare -F starship_precmd >/dev/null; then
  eval "$(starship init bash)"
fi
if [[ $- == *i* && -r "$HOME/.config/shell/interactive.bash" ]]; then
  source "$HOME/.config/shell/interactive.bash"
fi
# END dotfiles Starship
`)
	client, err := l.connect(ctx, resource)
	if err != nil {
		return err
	}
	defer client.Close()
	files := []struct {
		path string
		body []byte
	}{
		{"/tmp/wepwawet-user-runtime-" + digest, binary},
		{"/tmp/wepwawet-user-ca-" + digest, ca},
		{"/tmp/wepwawet-user-unit-" + digest, unit},
		{"/tmp/wepwawet-starship-init-" + digest, starshipInit},
	}
	for _, file := range files {
		if err := uploadSSH(client, file.path, file.body); err != nil {
			return err
		}
	}
	command := fmt.Sprintf(`sudo -n /bin/sh -eu -c '
runtime=/tmp/wepwawet-user-runtime-%[1]s
ca=/tmp/wepwawet-user-ca-%[1]s
unit=/tmp/wepwawet-user-unit-%[1]s
starship_init=/tmp/wepwawet-starship-init-%[1]s
cleanup() { rm -f "$runtime" "$ca" "$unit" "$starship_init"; }
trap cleanup EXIT HUP INT TERM
test "$(getent passwd %[2]s | cut -d: -f6)" = %[3]s
apt-get update
DEBIAN_FRONTEND=noninteractive apt-get install -y bat build-essential ca-certificates curl fd-find git ripgrep tar unzip
install -d -o root -g root -m 0755 /var/cache/nostreka-user-tools
install_tool_archive() {
  url=$1 checksum=$2 archive=$3
  if ! test -f "$archive" || ! printf "%%s  %%s\n" "$checksum" "$archive" | sha256sum -c - >/dev/null 2>&1; then
    rm -f "$archive"
    curl -fsSL "$url" -o "$archive"
  fi
  printf "%%s  %%s\n" "$checksum" "$archive" | sha256sum -c - >/dev/null
}
install_user_tool() {
  name=$1 version=$2 binary=$3 archive_name=$4 url=$5 checksum=$6 strip_components=$7 expected=$8
  root=/opt/$name-$version
  archive=/var/cache/nostreka-user-tools/$archive_name
  if ! "$root/$binary" --version 2>/dev/null | grep -Fq "$expected"; then
    install_tool_archive "$url" "$checksum" "$archive"
    rm -rf "/opt/.$name-$version.new" "$root"
    install -d -o root -g root -m 0755 "/opt/.$name-$version.new"
    tar -xzf "$archive" -C "/opt/.$name-$version.new" --strip-components="$strip_components"
    test -x "/opt/.$name-$version.new/$binary"
    mv "/opt/.$name-$version.new" "$root"
  fi
}
if ! /opt/neovim-0.12.5/bin/nvim --version 2>/dev/null | grep -q "^NVIM v0.12.5$"; then
  archive=/var/cache/nostreka-user-tools/nvim-linux-x86_64-0.12.5.tar.gz
  install_tool_archive https://github.com/neovim/neovim/releases/download/v0.12.5/nvim-linux-x86_64.tar.gz bce0f56eda1f1b1db6eee8f4133d7a38813ea07933837dd1777411ca384c6875 "$archive"
  rm -rf /opt/.neovim-0.12.5.new /opt/neovim-0.12.5
  install -d -o root -g root -m 0755 /opt/.neovim-0.12.5.new
  tar -xzf "$archive" -C /opt/.neovim-0.12.5.new --strip-components=1
  mv /opt/.neovim-0.12.5.new /opt/neovim-0.12.5
fi
if ! /opt/tree-sitter-cli-0.26.9/tree-sitter --version 2>/dev/null | grep -q "^tree-sitter 0.26.9"; then
  archive=/var/cache/nostreka-user-tools/tree-sitter-cli-linux-x64-0.26.9.zip
  install_tool_archive https://github.com/tree-sitter/tree-sitter/releases/download/v0.26.9/tree-sitter-cli-linux-x64.zip 0ea5daaef79145fe73786f0e3cdc43b62b22ddb36f7f6676c9f8bb72434d78e9 "$archive"
  rm -rf /opt/.tree-sitter-cli-0.26.9.new /opt/tree-sitter-cli-0.26.9
  install -d -o root -g root -m 0755 /opt/.tree-sitter-cli-0.26.9.new
  unzip -q "$archive" -d /opt/.tree-sitter-cli-0.26.9.new
  mv /opt/.tree-sitter-cli-0.26.9.new /opt/tree-sitter-cli-0.26.9
fi
if ! /opt/starship-1.26.0/starship --version 2>/dev/null | grep -q "^starship 1.26.0"; then
  archive=/var/cache/nostreka-user-tools/starship-x86_64-1.26.0.tar.gz
  install_tool_archive https://github.com/starship/starship/releases/download/v1.26.0/starship-x86_64-unknown-linux-musl.tar.gz b7c232b0e8249d8e55a40beb79c5c43a7d370f3f9408bd215deb0170daeaadf3 "$archive"
  rm -rf /opt/.starship-1.26.0.new /opt/starship-1.26.0
  install -d -o root -g root -m 0755 /opt/.starship-1.26.0.new
  tar -xzf "$archive" -C /opt/.starship-1.26.0.new
  mv /opt/.starship-1.26.0.new /opt/starship-1.26.0
fi
install_user_tool zoxide 0.10.0 zoxide zoxide-0.10.0-x86_64-unknown-linux-musl.tar.gz https://github.com/ajeetdsouza/zoxide/releases/download/v0.10.0/zoxide-0.10.0-x86_64-unknown-linux-musl.tar.gz 2d93385b99f3e82cf2701609a1bffcad863fbeb75aa3fe7eb6be4d29be68b1ae 0 "zoxide 0.10.0"
install_user_tool fzf 0.74.3 fzf fzf-0.74.3-linux_amd64.tar.gz https://github.com/junegunn/fzf/releases/download/v0.74.3/fzf-0.74.3-linux_amd64.tar.gz 3501a595e4b5c40a6b047340a0e8f805c46fd4e61ef95ef8a136ba8c61cf6f22 0 "0.74.3"
install_user_tool eza 0.23.5 eza eza_x86_64-unknown-linux-musl.tar.gz https://github.com/eza-community/eza/releases/download/v0.23.5/eza_x86_64-unknown-linux-musl.tar.gz e06eebab74b73d6b7d51a796a353824b001bea82df077706382e100815d28904 0 "v0.23.5"
install_user_tool delta 0.19.2 delta delta-0.19.2-x86_64-unknown-linux-musl.tar.gz https://github.com/dandavison/delta/releases/download/0.19.2/delta-0.19.2-x86_64-unknown-linux-musl.tar.gz f1ea01ca7728ce3462debc359f39dfc7cbbc1a63224b71fefabf92042864aa1b 1 "delta 0.19.2"
chmod 0755 /opt/neovim-0.12.5/bin/nvim /opt/tree-sitter-cli-0.26.9/tree-sitter /opt/starship-1.26.0/starship /opt/zoxide-0.10.0/zoxide /opt/fzf-0.74.3/fzf /opt/eza-0.23.5/eza /opt/delta-0.19.2/delta
rm -f /usr/local/bin/nvim /usr/local/bin/tree-sitter /usr/local/bin/starship /usr/local/bin/zoxide /usr/local/bin/fzf /usr/local/bin/fd /usr/local/bin/bat /usr/local/bin/eza /usr/local/bin/delta
ln -s /opt/neovim-0.12.5/bin/nvim /usr/local/bin/nvim
ln -s /opt/tree-sitter-cli-0.26.9/tree-sitter /usr/local/bin/tree-sitter
ln -s /opt/starship-1.26.0/starship /usr/local/bin/starship
ln -s /opt/zoxide-0.10.0/zoxide /usr/local/bin/zoxide
ln -s /opt/fzf-0.74.3/fzf /usr/local/bin/fzf
ln -s /usr/bin/fdfind /usr/local/bin/fd
ln -s /usr/bin/batcat /usr/local/bin/bat
ln -s /opt/eza-0.23.5/eza /usr/local/bin/eza
ln -s /opt/delta-0.19.2/delta /usr/local/bin/delta
touch %[3]s/.bashrc
sed -i "/^# BEGIN dotfiles Starship$/,/^# END dotfiles Starship$/d" %[3]s/.bashrc
cat "$starship_init" >>%[3]s/.bashrc
chown %[2]s:%[2]s %[3]s/.bashrc
chmod 0644 %[3]s/.bashrc
install -d -o %[2]s -g %[2]s -m 0755 %[3]s/.local/libexec
install -d -o %[2]s -g %[2]s -m 0700 %[3]s/.local/state/wepwawet
installed=""
if test -x %[3]s/.local/libexec/wepwawet; then installed=$(sha256sum %[3]s/.local/libexec/wepwawet | cut -d " " -f 1); fi
if test "$installed" != %[1]s; then
  install -o %[2]s -g %[2]s -m 0755 "$runtime" %[3]s/.local/libexec/wepwawet
  changed=yes
else
  changed=no
fi
install -o %[2]s -g %[2]s -m 0644 "$ca" %[3]s/.local/state/wepwawet/ca.pem
if ! test -f /etc/systemd/system/%[4]s || ! cmp -s "$unit" /etc/systemd/system/%[4]s; then
  install -o root -g root -m 0644 "$unit" /etc/systemd/system/%[4]s
  changed=yes
fi
systemctl daemon-reload
if test -s %[3]s/.local/state/wepwawet/tls.key && test -s %[3]s/.local/state/wepwawet/tls.crt; then
  systemctl enable --now %[4]s
  if test "$changed" = yes; then systemctl restart %[4]s; fi
fi
'`, digest, resource.RecoverySSH.User, home, unitName)
	_, err = runSSH(client, command)
	return err
}

func (l *SSHHostLane) EnrollRecoveryUserExecutor(ctx context.Context, resource Resource,
	runtime RuntimeMaterial, grant string) error {
	if err := safeRecoveryUserExecutor(resource, runtime); err != nil {
		return err
	}
	if strings.ContainsAny(grant, "\r\n") {
		return errors.New("recovery user executor enrollment grant contains a newline")
	}
	client, err := l.connect(ctx, resource)
	if err != nil {
		return err
	}
	defer client.Close()
	home := "/home/" + resource.RecoverySSH.User
	state := home + "/.local/state/wepwawet"
	unitName := "wepwawet-executor-" + resource.RecoveryUserExecutor + ".service"
	if grant != "" {
		if err := uploadSSH(client, "/tmp/wepwawet-user-enroll.token", []byte(grant+"\n")); err != nil {
			return err
		}
	}
	enrollEnv := recoveryUserExecutorEnrollEnv(home, state, instance.Current())
	_, err = runSSH(client, fmt.Sprintf(`sudo -n /bin/sh -eu -c '
if test -s /tmp/wepwawet-user-enroll.token; then
  install -o %[1]s -g %[1]s -m 0600 /tmp/wepwawet-user-enroll.token %[2]s/enroll.token
  rm -f /tmp/wepwawet-user-enroll.token
fi
if ! test -s %[2]s/tls.key || ! test -s %[2]s/tls.crt; then
  test -s %[2]s/enroll.token
  sudo -n -u %[1]s env %[9]s %[3]s/.local/libexec/wepwawet executor enroll --target %[4]s --id %[5]s --token-file %[2]s/enroll.token --api %[6]s --server-name %[7]s --ca-file %[2]s/ca.pem
fi
rm -f %[2]s/enroll.token
systemctl enable %[8]s
systemctl restart %[8]s
'`, resource.RecoverySSH.User, state, home, resource.Name, resource.RecoveryUserExecutor,
		runtime.API, runtime.ServerName, unitName, enrollEnv))
	return err
}

func preparedTargetEnv(runtime RuntimeMaterial, cfg instance.Config) []byte {
	envLines := []string{
		"WEPWAWET_API=" + runtime.API,
		"WEPWAWET_TLS_SERVER_NAME=" + runtime.ServerName,
		"WEPWAWET_TARGET_STATE=/var/lib/wepwawet",
		instance.EnvPrivateDomain + "=" + cfg.PrivateDomain,
		instance.EnvTrustDomain + "=" + cfg.TrustDomain,
		instance.EnvRegistryHost + "=" + cfg.RegistryHost,
		instance.EnvMeshPrefixes + "=" + cfg.FormatMeshPrefixes(),
	}
	if reserved := cfg.FormatReservedHosts(); reserved != "" {
		envLines = append(envLines, instance.EnvReservedHosts+"="+reserved)
	}
	if wildcards := cfg.FormatExtraPrivateWildcards(); wildcards != "" {
		envLines = append(envLines, instance.EnvExtraPrivateWildcards+"="+wildcards)
	}
	if runtime.AuthorityAddr != "" {
		envLines = append(envLines, "WEPWAWET_AUTHORITY_ADDR="+runtime.AuthorityAddr)
	}
	if cfg.ServiceGrantGhostunnelImage != "" {
		envLines = append(envLines, instance.EnvServiceGrantGhostunnelImage+"="+cfg.ServiceGrantGhostunnelImage)
	}
	if cfg.ServiceGrantEnvoyImage != "" {
		envLines = append(envLines, instance.EnvServiceGrantEnvoyImage+"="+cfg.ServiceGrantEnvoyImage)
	}
	if workerURL := target.OneDevWorkerServerURL(); workerURL != "" {
		envLines = append(envLines, target.EnvOneDevWorkerServerURL+"="+workerURL)
	}
	if workerDNS := target.OneDevWorkerDNS(); len(workerDNS) > 0 {
		envLines = append(envLines, target.EnvOneDevWorkerDNS+"="+strings.Join(workerDNS, ","))
	}
	return []byte(strings.Join(envLines, "\n") + "\n")
}

func recoveryUserExecutorUnit(user, home string, runtime RuntimeMaterial, cfg instance.Config) []byte {
	return []byte(`[Unit]
Description=Wepwawet recovery user executor
Wants=network-online.target
After=network-online.target

[Service]
Type=simple
User=` + user + `
Group=` + user + `
Environment=HOME=` + home + `
Environment=WEPWAWET_API=` + runtime.API + `
Environment=WEPWAWET_TLS_SERVER_NAME=` + runtime.ServerName + `
Environment=` + instance.EnvPrivateDomain + `=` + cfg.PrivateDomain + `
Environment=` + instance.EnvTrustDomain + `=` + cfg.TrustDomain + `
Environment=` + instance.EnvRegistryHost + `=` + cfg.RegistryHost + `
Environment=` + instance.EnvMeshPrefixes + `=` + cfg.FormatMeshPrefixes() + `
Environment=WEPWAWET_EXECUTOR_STATE=` + home + `/.local/state/wepwawet
ExecStart=` + home + `/.local/libexec/wepwawet executor
Restart=always
RestartSec=5

[Install]
WantedBy=multi-user.target
`)
}

func recoveryUserExecutorEnrollEnv(home, state string, cfg instance.Config) string {
	return strings.Join([]string{
		"HOME=" + home,
		"WEPWAWET_EXECUTOR_STATE=" + state,
		instance.EnvPrivateDomain + "=" + cfg.PrivateDomain,
		instance.EnvTrustDomain + "=" + cfg.TrustDomain,
		instance.EnvRegistryHost + "=" + cfg.RegistryHost,
		instance.EnvMeshPrefixes + "=" + cfg.FormatMeshPrefixes(),
	}, " ")
}

func safeRecoveryUserExecutor(resource Resource, runtime RuntimeMaterial) error {
	if err := safeRuntimeMaterial(runtime); err != nil {
		return err
	}
	if resource.Runtime == nil || resource.RecoverySSH == nil || resource.RecoveryUserExecutor == "" ||
		validID(resource.RecoveryUserExecutor) != nil || !validSSHUser(resource.RecoverySSH.User) {
		return errors.New("recovery user executor is not safely declared")
	}
	if resource.RecoveryUserExecutor != resource.RecoverySSH.User {
		return errors.New("recovery user executor must match its SSH recovery subject")
	}
	return nil
}

func workerPrerequisiteScript(resource Resource) string {
	if resource.Owned["worker_prerequisites"] != "docker" {
		return ""
	}
	return `apt-get update
DEBIAN_FRONTEND=noninteractive apt-get install -y ca-certificates docker.io
install -o root -g root -m 0644 /tmp/wepwawet-ca-` + resource.Runtime.SHA256 + ` /usr/local/share/ca-certificates/nostreka-root-ca.crt
update-ca-certificates
usermod -aG docker wepwawet
systemctl enable --now docker.service
` + workerSwapScript()
}

func workerSwapScript() string {
	return `swapfile=/swapfile
swapbytes=8589934592
current_bytes=0
if test -f "$swapfile"; then current_bytes=$(stat -c %s "$swapfile"); fi
if test "$current_bytes" != "$swapbytes"; then
  if grep -Fq "/swapfile " /proc/swaps; then swapon_state=yes; else swapon_state=no; fi
  if test "$swapon_state" = yes; then swapoff "$swapfile"; fi
  rm -f "$swapfile"
  fallocate -l "$swapbytes" "$swapfile"
  chmod 0600 "$swapfile"
  mkswap "$swapfile" >/dev/null
fi
chmod 0600 "$swapfile"
if ! grep -Fqx "/swapfile none swap sw 0 0" /etc/fstab; then
  sed -i "\|^/swapfile[[:space:]]|d" /etc/fstab
  printf "%s\n" "/swapfile none swap sw 0 0" >>/etc/fstab
fi
if ! grep -Fq "/swapfile " /proc/swaps; then swapon "$swapfile"; fi
printf "%s\n" "vm.swappiness=10" >/etc/sysctl.d/99-wepwawet-worker-swap.conf
sysctl -p /etc/sysctl.d/99-wepwawet-worker-swap.conf >/dev/null`
}

// Enroll installs grant when non-empty, consumes the target-local copy, and
// starts the service. With an already installed identity it only ensures the
// ordinary mTLS service is enabled and running.
func (l *SSHHostLane) Enroll(ctx context.Context, resource Resource, runtime RuntimeMaterial, grant string) error {
	if err := safeRuntimeMaterial(runtime); err != nil {
		return err
	}
	client, err := l.connect(ctx, resource)
	if err != nil {
		return err
	}
	defer client.Close()
	if grant != "" {
		if strings.ContainsAny(grant, "\r\n") {
			return errors.New("enrollment grant contains a newline")
		}
		if err := uploadSSH(client, "/tmp/wepwawet-enroll.token", []byte(grant+"\n")); err != nil {
			return err
		}
		if _, err := runSSH(client, `sudo -n /bin/sh -eu -c '
install -o wepwawet -g wepwawet -m 0600 /tmp/wepwawet-enroll.token /var/lib/wepwawet/enroll.token
rm -f /tmp/wepwawet-enroll.token
'`); err != nil {
			return err
		}
	}
	command := fmt.Sprintf(`sudo -n /bin/sh -eu -c '
if ! test -s /var/lib/wepwawet/tls.key || ! test -s /var/lib/wepwawet/tls.crt; then
  test -s /var/lib/wepwawet/enroll.token
  sudo -n -u wepwawet /bin/sh -eu -c "set -a; . /etc/wepwawet/target.env; set +a; exec /usr/local/bin/wepwawet target enroll --id %[1]s --token-file /var/lib/wepwawet/enroll.token --ca-file /var/lib/wepwawet/ca.pem"
fi
rm -f /var/lib/wepwawet/enroll.token
systemctl enable wepwawet-target.service
systemctl restart wepwawet-target.service
'`, resource.Name)
	_, err = runSSH(client, command)
	return err
}

func (l *SSHHostLane) InspectTailnet(ctx context.Context, resource Resource) (TailnetState, error) {
	client, err := l.connect(ctx, resource)
	if err != nil {
		return TailnetState{}, err
	}
	defer client.Close()
	output, err := runSSH(client, `sudo -n /bin/sh -eu -c '
if ! command -v tailscale >/dev/null 2>&1; then
  printf "no\nno\n\n\n"
  exit 0
fi
backend=$(tailscale status --json 2>/dev/null | python3 -c "import json,sys; print(json.load(sys.stdin).get(\"BackendState\", \"\"))" 2>/dev/null || true)
prefs=$(tailscale debug prefs 2>/dev/null || true)
control=$(printf "%s" "$prefs" | python3 -c "import json,sys; print(json.load(sys.stdin).get(\"ControlURL\", \"\"))" 2>/dev/null || true)
hostname=$(printf "%s" "$prefs" | python3 -c "import json,sys; print(json.load(sys.stdin).get(\"Hostname\", \"\"))" 2>/dev/null || true)
connected=no
if test "$backend" = Running; then connected=yes; fi
printf "yes\n%s\n%s\n%s\n" "$connected" "$control" "$hostname"
'`)
	if err != nil {
		return TailnetState{}, err
	}
	lines := strings.Split(strings.TrimSuffix(string(output), "\n"), "\n")
	if len(lines) != 4 {
		return TailnetState{}, fmt.Errorf("Tailnet inspection returned %d fields, want 4", len(lines))
	}
	return TailnetState{
		Installed: lines[0] == "yes", Connected: lines[1] == "yes",
		ControlURL: strings.TrimSuffix(lines[2], "/"), Hostname: lines[3],
	}, nil
}

func (l *SSHHostLane) JoinTailnet(ctx context.Context, resource Resource, controlURL, key string) error {
	if u, err := url.Parse(controlURL); err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" ||
		strings.ContainsAny(controlURL, " \t\r\n'\"\\;$`&|<>") {
		return errors.New("Tailnet control URL is invalid")
	}
	if key == "" || strings.ContainsAny(key, "\r\n") {
		return errors.New("Tailnet preauth key is invalid")
	}
	client, err := l.connect(ctx, resource)
	if err != nil {
		return err
	}
	defer client.Close()
	command := fmt.Sprintf(`sudo -n /bin/sh -eu -c '
key=/run/wepwawet-tailnet.authkey
cleanup() { rm -f "$key" /tmp/tailscale-archive-keyring.gpg; }
trap cleanup EXIT HUP INT TERM
umask 077
cat >"$key"
. /etc/os-release
test "$ID" = ubuntu
rm -f /etc/apt/sources.list.d/tailscale.list
apt-get update
DEBIAN_FRONTEND=noninteractive apt-get install -y ca-certificates curl gnupg
curl -fsSL "https://pkgs.tailscale.com/stable/ubuntu/${VERSION_CODENAME}.noarmor.gpg" -o /tmp/tailscale-archive-keyring.gpg
install -o root -g root -m 0644 /tmp/tailscale-archive-keyring.gpg /usr/share/keyrings/tailscale-archive-keyring.gpg
printf "deb [signed-by=/usr/share/keyrings/tailscale-archive-keyring.gpg] https://pkgs.tailscale.com/stable/ubuntu %%s main\n" "$VERSION_CODENAME" >/etc/apt/sources.list.d/tailscale.list
apt-get update
DEBIAN_FRONTEND=noninteractive apt-get install -y tailscale
systemctl enable --now tailscaled
tailscale up --login-server=%s --auth-key=file:"$key" --hostname=%s --accept-dns=false --accept-routes=true --snat-subnet-routes=true --timeout=60s
'`, controlURL, resource.Name)
	_, err = runSSHInput(client, command, []byte(key+"\n"))
	return err
}

func (l *SSHHostLane) readHostCertificate(ctx context.Context, resource Resource) (string, error) {
	client, err := l.connect(ctx, resource)
	if err != nil {
		return "", err
	}
	defer client.Close()
	output, err := runSSH(client, `sudo -n /bin/sh -eu -c '
if test -s /etc/ssh/ssh_host_ed25519_key-cert.pub; then
  cat /etc/ssh/ssh_host_ed25519_key-cert.pub
fi
'`)
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(string(output)), nil
}

func (l *SSHHostLane) installHostCertificate(ctx context.Context, resource Resource, certificate string) error {
	client, err := l.connect(ctx, resource)
	if err != nil {
		return err
	}
	defer client.Close()
	if err := uploadSSH(client, "/tmp/wepwawet-host-certificate", []byte(strings.TrimSpace(certificate)+"\n")); err != nil {
		return err
	}
	_, err = runSSH(client, `sudo -n /bin/sh -eu -c '
install -o root -g root -m 0644 /tmp/wepwawet-host-certificate /etc/ssh/ssh_host_ed25519_key-cert.pub
rm -f /tmp/wepwawet-host-certificate
install -d -o root -g root -m 0755 /etc/ssh/sshd_config.d
printf "%s\n" "HostCertificate /etc/ssh/ssh_host_ed25519_key-cert.pub" >/etc/ssh/sshd_config.d/20-wepwawet-host-certificate.conf
chmod 0644 /etc/ssh/sshd_config.d/20-wepwawet-host-certificate.conf
sshd -t
systemctl reload ssh.service
'`)
	if err != nil {
		return fmt.Errorf("install SSH host certificate: %w", err)
	}
	return nil
}

func (l *SSHHostLane) probeHostCertificate(ctx context.Context, resource Resource,
	principal string, ca ssh.PublicKey) error {
	if resource.RecoverySSH == nil {
		return errors.New("host has no recovery SSH declaration")
	}
	connection, err := l.dialResource(ctx, resource.RecoverySSH.Endpoint)
	if err != nil {
		return err
	}
	checker := ssh.CertChecker{IsHostAuthority: func(candidate ssh.PublicKey, _ string) bool {
		return bytes.Equal(candidate.Marshal(), ca.Marshal())
	}}
	config := &ssh.ClientConfig{
		User:              resource.RecoverySSH.User,
		Auth:              []ssh.AuthMethod{ssh.PublicKeys(l.signer)},
		HostKeyAlgorithms: []string{ssh.CertAlgoED25519v01},
		HostKeyCallback: func(_ string, remote net.Addr, key ssh.PublicKey) error {
			return checker.CheckHostKey(net.JoinHostPort(principal, "22"), remote, key)
		},
		Timeout: 10 * time.Second,
	}
	clientConnection, channels, requests, err := ssh.NewClientConn(connection, resource.RecoverySSH.Endpoint, config)
	if err != nil {
		connection.Close()
		return err
	}
	ssh.NewClient(clientConnection, channels, requests).Close()
	return nil
}

func (l *SSHHostLane) connect(ctx context.Context, resource Resource) (*ssh.Client, error) {
	if resource.RecoverySSH == nil {
		return nil, errors.New("host has no recovery SSH declaration")
	}
	connection, err := l.dialResource(ctx, resource.RecoverySSH.Endpoint)
	if err != nil {
		return nil, err
	}
	config := &ssh.ClientConfig{
		User:              resource.RecoverySSH.User,
		Auth:              []ssh.AuthMethod{ssh.PublicKeys(l.signer)},
		HostKeyAlgorithms: resource.RecoverySSH.hostKeyAlgorithms,
		HostKeyCallback: func(_ string, _ net.Addr, key ssh.PublicKey) error {
			got := ssh.FingerprintSHA256(key)
			if got != resource.RecoverySSH.HostKeySHA256 {
				return fmt.Errorf("SSH host key is %s, want %s", got, resource.RecoverySSH.HostKeySHA256)
			}
			return nil
		},
		Timeout: 10 * time.Second,
	}
	clientConnection, channels, requests, err := ssh.NewClientConn(connection, resource.RecoverySSH.Endpoint, config)
	if err != nil {
		connection.Close()
		return nil, err
	}
	return ssh.NewClient(clientConnection, channels, requests), nil
}

func (l *SSHHostLane) dialResource(ctx context.Context, endpoint string) (net.Conn, error) {
	if l.dial != nil {
		return l.dial(ctx, endpoint)
	}
	dialer := net.Dialer{Timeout: 10 * time.Second}
	return dialer.DialContext(ctx, "tcp", endpoint)
}

func runSSH(client *ssh.Client, command string) ([]byte, error) {
	return runSSHInput(client, command, nil)
}

func runSSHInput(client *ssh.Client, command string, input []byte) ([]byte, error) {
	session, err := client.NewSession()
	if err != nil {
		return nil, err
	}
	defer session.Close()
	if input != nil {
		session.Stdin = bytes.NewReader(input)
	}
	output, err := session.CombinedOutput(command)
	if err != nil {
		detail := strings.TrimSpace(string(output))
		if len(detail) > 2000 {
			detail = detail[len(detail)-2000:]
		}
		if detail != "" {
			return nil, fmt.Errorf("%w: %s", err, detail)
		}
		return nil, err
	}
	return output, nil
}

func uploadSSH(client *ssh.Client, path string, body []byte) error {
	if strings.ContainsAny(path, "'\" \\;\n\r\t") {
		return errors.New("unsafe prepared-host upload path")
	}
	session, err := client.NewSession()
	if err != nil {
		return err
	}
	defer session.Close()
	session.Stdin = bytes.NewReader(body)
	// The name is deterministic so an interrupted upload can be replaced, but
	// noclobber prevents another local user from racing a symlink into the gap.
	return session.Run("rm -f " + path + "; set -C; umask 077; cat > " + path)
}

func safeRuntimeMaterial(runtime RuntimeMaterial) error {
	if err := runtimeMaterialComplete(runtime); err != nil {
		return err
	}
	api, err := url.Parse(runtime.API)
	if err != nil || api.Scheme != "https" || api.Host == "" || api.User != nil ||
		(api.Path != "" && api.Path != "/") || api.RawQuery != "" || api.Fragment != "" {
		return errors.New("prepared-host API must be one HTTPS origin")
	}
	if !validDNSName(runtime.ServerName) {
		return errors.New("prepared-host TLS server name must be one DNS hostname")
	}
	return nil
}
