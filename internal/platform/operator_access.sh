#!/bin/sh
# The same user authentication contract as the ssh_fleet role of the infrastructure repository,
# including the maintenance observer principal forced to the vetted observer.
# HostCertificate remains owned by SSHHostCertificateManager.
set -eu
mode=$1
admin_user=$2
public_ca=$3
# Empty when the selected policy publishes no observer; base64 only for ensure.
observer_sha256=${4:-}
observer_base64=${5:-}
observer=/usr/local/libexec/nostreka-maintenance-observer
ca_file=/etc/ssh/nostreka-agent-ca.pub
principals_dir=/etc/ssh/auth_principals
principals_file=$principals_dir/$admin_user
config_file=/etc/ssh/sshd_config.d/20-wepwawet-user-ca.conf
pending=/etc/ssh/.wepwawet-user-ca-reload

principals() {
  printf '%s\n' 'nostreka-infra-admin'
  if test -n "$observer_sha256"; then
    printf '%s\n' "restrict,command=\"$observer\" nostreka-maintenance-observer"
  fi
}

config() {
  printf '%s\n' \
    '# Managed by Wepwawet. Independent authorized_keys are preserved.' \
    "TrustedUserCAKeys $ca_file" \
    "AuthorizedPrincipalsFile $principals_dir/%u" \
    'PubkeyAuthentication yes'
}

configured() {
  test ! -L "$principals_dir" && test -d "$principals_dir" || return 1
  test "$(stat -c '%u:%g:%a' "$principals_dir")" = 0:0:755 || return 1
  for file in "$ca_file" "$principals_file" "$config_file"; do
    test ! -L "$file" && test -f "$file" || return 1
    test "$(stat -c '%u:%g:%a' "$file")" = 0:0:644 || return 1
  done
  printf '%s\n' "$public_ca" | cmp -s - "$ca_file" || return 1
  principals | cmp -s - "$principals_file" || return 1
  if test -n "$observer_sha256"; then
    test ! -L "$observer" && test -f "$observer" || return 1
    test "$(stat -c '%u:%g:%a' "$observer")" = 0:0:755 || return 1
    test "$(sha256sum "$observer" | cut -d ' ' -f 1)" = "$observer_sha256" || return 1
  fi
  config | cmp -s - "$config_file" || return 1
  effective=$(/usr/sbin/sshd -T -C "user=$admin_user,host=localhost,addr=127.0.0.1") || return 1
  printf '%s\n' "$effective" | grep -qxF "trustedusercakeys $ca_file" || return 1
  printf '%s\n' "$effective" | grep -qxF "authorizedprincipalsfile $principals_dir/%u" || return 1
  printf '%s\n' "$effective" | grep -qxF 'pubkeyauthentication yes' || return 1
}

if configured && test ! -e "$pending"; then
  if test "$mode" = inspect; then printf '%s\n' yes; fi
  exit 0
fi
if test "$mode" = inspect; then
  printf '%s\n' no
  exit 0
fi
test "$mode" = ensure

# Keep a failed/interrupted reload repairable even when disk contents match.
umask 077
touch "$pending"
test ! -L "$principals_dir"
install -d -o root -g root -m 0755 "$principals_dir" /etc/ssh/sshd_config.d
scratch=$(mktemp -d /etc/ssh/.wepwawet-user-ca.XXXXXX)
trap 'rm -rf "$scratch"' EXIT HUP INT TERM
printf '%s\n' "$public_ca" >"$scratch/ca"
principals >"$scratch/principals"
config >"$scratch/config"
if test -n "$observer_sha256"; then
  printf '%s' "$observer_base64" | base64 -d >"$scratch/observer"
  test "$(sha256sum "$scratch/observer" | cut -d ' ' -f 1)" = "$observer_sha256"
  test ! -L "$observer"
  install -d -o root -g root -m 0755 "$(dirname "$observer")"
  install -o root -g root -m 0755 "$scratch/observer" "$observer"
fi
for file in "$ca_file" "$principals_file" "$config_file"; do
  test ! -L "$file"
done
install -o root -g root -m 0644 "$scratch/ca" "$ca_file"
install -o root -g root -m 0644 "$scratch/principals" "$principals_file"
install -o root -g root -m 0644 "$scratch/config" "$config_file"
/usr/sbin/sshd -t
if ! configured; then
  printf '%s\n' 'Effective sshd configuration does not select the fleet user CA and principal file' >&2
  exit 1
fi
systemctl reload ssh.service
rm -f "$pending"
