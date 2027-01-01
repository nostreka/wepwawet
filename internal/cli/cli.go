// Package cli implements the wepwawet command surface.
package cli

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/nostreka/wepwawet/internal/activation"
	"github.com/nostreka/wepwawet/internal/authority"
	"github.com/nostreka/wepwawet/internal/availability"
	"github.com/nostreka/wepwawet/internal/backuppolicy"
	"github.com/nostreka/wepwawet/internal/bundle"
	"github.com/nostreka/wepwawet/internal/certfile"
	"github.com/nostreka/wepwawet/internal/cockpit"
	"github.com/nostreka/wepwawet/internal/contract"
	"github.com/nostreka/wepwawet/internal/dns"
	"github.com/nostreka/wepwawet/internal/forge"
	"github.com/nostreka/wepwawet/internal/hostapp"
	"github.com/nostreka/wepwawet/internal/identity"
	"github.com/nostreka/wepwawet/internal/installationsecret"
	"github.com/nostreka/wepwawet/internal/instance"
	"github.com/nostreka/wepwawet/internal/machine"
	"github.com/nostreka/wepwawet/internal/operatoraction"
	"github.com/nostreka/wepwawet/internal/ownerauth"
	"github.com/nostreka/wepwawet/internal/registry"
	"github.com/nostreka/wepwawet/internal/server"
	"github.com/nostreka/wepwawet/internal/sshbinding"
	"github.com/nostreka/wepwawet/internal/sshpolicy"
	"github.com/nostreka/wepwawet/internal/store"
	"github.com/nostreka/wepwawet/internal/subjectbinding"
	"github.com/nostreka/wepwawet/internal/target"
	"github.com/nostreka/wepwawet/internal/token"
)

const usage = `wepwawet - deployment control plane

usage:
  wepwawet server
  wepwawet iam human <show|ensure|invite|grant|revoke> --client deployment/<deployment>/<unit>/<alias>
      [--user-id <id>] [--email <email>] [--username <name> --given-name <name> --family-name <name>] [--role <key>]
  wepwawet owner <status|enroll-authorize|recover>
  wepwawet platform bind --instance <slug> --project <forge/path>
  wepwawet platform plan --revision <40hex>
  wepwawet platform apply --revision <40hex> [--adopt <resource>=<provider-identity>] [--rebind <resource>=<old-identity>,<new-identity>]
  wepwawet platform recover --operation <id> --confirm <id>
  wepwawet platform replace --resource <host/name> --confirm <host/name>
  wepwawet platform purge --resource <kind/name> --confirm <kind/name>
  wepwawet repository bind --project <forge/path> [--release-branches <branch,...>]
  wepwawet repository rotate-token (--project <forge/path> [--overlap <duration>] | --rotation <id>)
  wepwawet repository unbind --project <forge/path>
  wepwawet repository replace-publisher --project <forge/path> --prior-secret <name>
      --prior-token <name> --confirm <forge/path>
  wepwawet repository rotate-publisher (--project <forge/path> | --rotation <rotation-id>)
  wepwawet deployment create --product <forge/path>
  wepwawet deployment attach --project <forge/path>
  wepwawet deployment detach --project <forge/path>
  wepwawet plan --deployment <name> --revision <40hex> [--unit <name> | --resource <kind/name>]
  wepwawet status [--deployment <name>]
  wepwawet problems [--deployment <name>] [--json]
  wepwawet target create --id <id> --capability <name> [--capability <name>]
  wepwawet target enroll-token --id <id> --out <file>
  wepwawet target enroll --token-file <file> --api <url> [--id <id>]
  wepwawet target queue --id <id> --operation proof.marker
  wepwawet target image-gc --id <id> [--mode preview|apply] [--confirm <id>] [--wait [--timeout <duration>]]
  wepwawet target grant --id <id> --capability <name>
  wepwawet target address --id <id> --address <tailnet-ip>
  wepwawet target ingress --id <id> --ipv4 <address> --ipv6 <address>
  wepwawet target m2m-range --id <id> --min <port> --max <port>
  wepwawet target status --id <id>
  wepwawet executor create --target <id> --id <name> --kind user/linux --subject <os-user>
  wepwawet executor grant --target <id> --id <name> --capability <name>
      --capability host-application
  wepwawet executor onedev-account --target <id> --id <name> (--account <login> [--replace <login>] | --withdraw <login>)
  wepwawet executor enroll-token --target <id> --id <name> --out <file>
  wepwawet executor enroll --target <id> --id <name> --token-file <file> --api <url>
  wepwawet executor status [--target <id>]
  wepwawet executor abandon --target <id> --id <name> --confirm <target/name>
  wepwawet installation status [--deployment <name>] [--installation <name>] [--target <id>] [--executor <id>] [--exact]
  wepwawet installation activate --deployment <name> [--installation <name>]
  wepwawet installation purge --deployment <name> --installation <name> --confirm <deployment/installation> [--wait] [--timeout <duration>]
  wepwawet package build --root <dir> --manifest <file> --out <archive.tar.gz>
  wepwawet package inspect --file <archive.tar.gz>
  wepwawet user-configuration build --root <dir> --configuration <id> --source-commit <40hex>
      --variant <user-linux|user-macos> [--file <target=source>] [--directory <target=source>] --out <archive.tar.gz>
  wepwawet user-configuration inspect --file <archive.tar.gz>
  wepwawet ssh-device-key public|prepare --host <host>
  wepwawet ssh-device-key activate --host <host> --fingerprint <SHA256:...>
  wepwawet subject-binding status [--target <id>]
  wepwawet subject-binding reconcile [--force]
  wepwawet subject-binding rotate --target <id> --executor <id> --binding <onedev>
  wepwawet unit activate --deployment <name> --unit <name> [--wait [--timeout <duration>]]
  wepwawet unit restart --deployment <name> --unit <name> [--wait [--timeout <duration>]]
  wepwawet unit volumes --deployment <name> --unit <name>
  wepwawet operation show <id>
  wepwawet operation wait <id> [--timeout <duration>]
  wepwawet unit retire --deployment <name> --unit <name>
      [--abandon --confirm <deployment/unit>]
  wepwawet unit purge --deployment <name> --unit <name> --confirm <deployment/unit>
      [--retain-volumes]
  wepwawet unit abandon --deployment <name> --unit <name> --confirm <deployment/unit>
  wepwawet analytics adopt --deployment <name> --unit <name> --route <service.endpoint>
      --website-id <uuid>
  wepwawet analytics purge --deployment <name> --unit <name> --route <service.endpoint>
      --confirm <deployment/unit/service.endpoint> --destroy-history
  wepwawet secret adopt --deployment <name> --secret <id> [--unit <name>] < value
  wepwawet secret adopt --global <id> < value
  wepwawet secret adopt-import --deployment <name> --revision <sha> --from <import-alias> --generation <n> --secret <supplied-id>
  wepwawet secret rotate --deployment <name> --secret <id> [--unit <name>] [--value-stdin < value]
  wepwawet secret rotate --global <id> < value
  wepwawet secret rotate --rotation <rotation-id>
  wepwawet reader grant --deployment <name> --secret <id>
  wepwawet reader revoke --deployment <name>
  wepwawet reader list
  wepwawet reader view
  wepwawet reader artifacts --project <forge/path> --source-commit <40hex>
  wepwawet reader change (--deployment <name> --revision <40hex> [--base <40hex>] |
      --project <forge/path> --source-commit <40hex> [--package <path>])
      [--unit <name> | --installation <name>] [--target <id>]
  wepwawet requester grant --deployment <name> --secret <id> --operation <name> --mode check|verify
  wepwawet requester grant --deployment <name> --secret <id> --operation <name> --mode apply
      --revision <40hex> --host <input>=<value>
  wepwawet requester revoke --deployment <name> --operation <name> --mode check|verify|apply
  wepwawet requester list
  wepwawet artifact import --family <name> --version <name> --variant <name>
      (--from-url <url> | --file <path>) [--vendor <name>] [--upstream-checksum sha256:<64hex>]
  wepwawet artifact fetch --family <name> --version <name> --variant <name> --out <file>
  wepwawet artifact list [--family <name>]
  wepwawet artifact delete --family <name> --version <name> --variant <name>
      --confirm <family/version/variant>
  wepwawet artifact gc
  wepwawet host-runtime promote --revision <40hex> --file <linux-amd64-binary> --sha256 <64hex>
  wepwawet host-runtime status
  wepwawet backup-policy apply --source-revision <40hex> [<file>|-]
  wepwawet backup-policy status
  wepwawet ssh-policy apply --source-revision <40hex> [<file>|-]
  wepwawet ssh-policy status
  wepwawet ssh-policy render
  wepwawet backup run --deployment <name> --unit <name> --backup <id>
  wepwawet backup run --source <platform-source> --target <id>
  wepwawet backup points [--source <id>] [--deployment <name> --unit <name> --backup <id>] [--limit <n>]
  wepwawet backup readback --point <id> --destination <id>
  wepwawet backup-scratch <hold|release|cleanup> [--point <id> --destination <id>] (root on target)
  wepwawet recovery-seed input-manifest --dir <path>
  wepwawet recovery-seed synthetic-material --dir <path>
  wepwawet recovery-seed sealed-material --dir <path> --candidate <dir>
  wepwawet recovery-root candidate --candidate <dir>
  wepwawet recovery-root status
  wepwawet recovery-root activate --phrase <phrase>
  wepwawet recovery-root discard
  wepwawet recovery-root synthetic-readback   (synthetic candidates only)
  wepwawet recovery workbench --image <path|url> (--manifest <path|url> | --sha256 <digest>)
  wepwawet recovery status|import|export|print|poweroff ...   (beside a running workbench)
  wepwawet recovery versions|identity|material|candidate|sheet ...   (on the workbench console)
  wepwawet restore database --deployment <name> --unit <name> --backup <id> --run <run-id>
  wepwawet restore switch --deployment <name> --unit <name> --alias <id>
      --confirm <deployment/unit/alias>
  wepwawet target
  wepwawet executor
  wepwawet host-application <deployment>--<unit>

environment:
  WEPWAWET_DATABASE               SQLite path (default /var/lib/wepwawet/wepwawet.db)
  WEPWAWET_LISTEN                 repository API listen address (default 127.0.0.1:9440)
  WEPWAWET_MACHINE_LISTEN         Tailnet-only mTLS listen address (empty disables it; port must be 9443)
  WEPWAWET_MACHINE_CERT_FILE      machine API server certificate
  WEPWAWET_MACHINE_KEY_FILE       machine API server key
  WEPWAWET_MACHINE_CLIENT_CA_FILE CA bundle used to verify target certs
  WEPWAWET_HOST_SSH_KEY_FILE      private key for contract-2 prepared-host recovery SSH
  WEPWAWET_HOST_RUNTIME_BINARY    pinned binary copied by prepared-host bootstrap
  WEPWAWET_HOST_CA_FILE           root CA copied to prepared hosts
  WEPWAWET_HOST_API               machine API URL installed on prepared hosts
  WEPWAWET_HOST_TLS_SERVER_NAME   expected machine API DNS name installed on prepared hosts
  WEPWAWET_HOST_RECOVERY_PUBLIC_KEY_FILE public half projected into new provider guests
  WEPWAWET_PROXMOX_<NAME>_ENDPOINT exact Proxmox API origin for provider proxmox-<name>
  WEPWAWET_PROXMOX_<NAME>_TOKEN_ID_FILE file holding the scoped API token id
  WEPWAWET_PROXMOX_<NAME>_TOKEN_SECRET_FILE file holding the scoped API token secret
  WEPWAWET_PROXMOX_<NAME>_IMAGE_FILE_ID exact supported guest image volume
  WEPWAWET_PROXMOX_<NAME>_VENDOR_DATA_FILE_ID exact qemu-agent vendor-data snippet
  WEPWAWET_PROXMOX_<NAME>_RECOVERY_PRIVATE_KEY_FILE private recovery key (falls back to WEPWAWET_HOST_SSH_KEY_FILE)
  WEPWAWET_PROXMOX_<NAME>_RECOVERY_PUBLIC_KEY_FILE public recovery key (falls back to WEPWAWET_HOST_RECOVERY_PUBLIC_KEY_FILE)
  WEPWAWET_PROXMOX_OPERATOR_AUTHORIZED_KEYS_FILE public human and break-glass keys for disposable guests
  WEPWAWET_SSH_ONLINE_HOST_CA_FILE public online CA for disposable host certificates
  WEPWAWET_PRIVATE_DOMAIN         required private DNS domain for deployments and hosts
  WEPWAWET_TRUST_DOMAIN           required SPIFFE trust domain for target and grant certs
  WEPWAWET_FORGE                  forge backend: onedev (default) or github
  WEPWAWET_REGISTRY_HOST          required container registry host for deployment images
  WEPWAWET_RESERVED_HOSTS         comma-separated host[=reason] entries reserved from deployment routes
  WEPWAWET_EXTRA_PRIVATE_WILDCARDS comma-separated zone[=deployment] extra private wildcard routes
  WEPWAWET_MESH_PREFIXES          required comma-separated private mesh CIDR prefixes
  WEPWAWET_HEADSCALE_URL          Headscale control URL for disposable host bootstrap
  WEPWAWET_SERVICE_GRANT_GHOSTUNNEL_IMAGE digest-pinned ghostunnel image for service grants
  WEPWAWET_SERVICE_GRANT_ENVOY_IMAGE digest-pinned envoy image for service grants
  WEPWAWET_FORGE_URL              OneDev base URL (default https://<WEPWAWET_REGISTRY_HOST>)
  WEPWAWET_AUTHORITY_ADDR         OpenBao address (required for authority operations)
  WEPWAWET_AUTHORITY_ROLE_ID_FILE    file holding the AppRole role id
  WEPWAWET_AUTHORITY_SECRET_ID_FILE  file holding the AppRole secret id
  WEPWAWET_API                    machine API URL for the target daemon
  WEPWAWET_TLS_SERVER_NAME        required expected machine API DNS name
  WEPWAWET_TARGET_STATE           target state directory (default /var/lib/wepwawet)
  WEPWAWET_BACKUP_BROKER_SOCKET   root Kopia backup broker socket the target dials
  WEPWAWET_FOUNDATION_SOURCES     platform sources this target's broker captures (comma-separated)
  WEPWAWET_SESZAT_USER           local account for the native seszat-state backup (unset disables export)
  WEPWAWET_SESZAT_USERS          comma-separated seszat-state*=<account> map for native Seszat backups
  WEPWAWET_TET_PODMAN_SOCKET      fixed Tet rootless socket (/run/user/<uid>/podman/podman.sock)
  WEPWAWET_TET_STATE_ROOT         fixed Tet owner-state tree (default /var/lib/tet/state)
  WEPWAWET_PODMAN_BIN             root broker Podman client (default /usr/bin/podman)
  WEPWAWET_FOUNDATION_WEPWAWET_DATABASE live Wepwawet SQLite source for the wepwawet-sqlite point
  WEPWAWET_FOUNDATION_HEADSCALE_DATABASE live Headscale SQLite source for the headscale-sqlite point
  WEPWAWET_FOUNDATION_HEADSCALE_NOISE_PRIVATE_KEY live Headscale Noise private key captured beside it
  WEPWAWET_CAPTURE_ROOT           root-owned capture trees (default /var/lib/wepwawet-broker/capture)
  WEPWAWET_SCRATCH_ROOT           root-owned read-back trees (default /var/lib/wepwawet-broker/recovery)
  WEPWAWET_SEED_ROOT              root-owned recovery seed tree (default /var/lib/wepwawet-broker/seed)
  WEPWAWET_SEED_INPUT_ROOT        root-owned seed inputs (default /var/lib/wepwawet-broker/seed-inputs)
  WEPWAWET_TARGET_ID              enrolled target id the deterministic Mnemosyne repository locations derive from
  WEPWAWET_MNEMOSYNE_ROLE_ID_FILE    file holding the target's Mnemosyne AppRole role id
  WEPWAWET_MNEMOSYNE_SECRET_ID_FILE  file holding that AppRole's secret id
  WEPWAWET_MNEMOSYNE_SECRET       authority path of the one global access bundle (default mnemosyne/access-bundle)
  WEPWAWET_MNEMOSYNE_SFTP_ROOT    Storage Box directory holding one repository subtree per target (default repository)
  WEPWAWET_MNEMOSYNE_SFTP_PORT    Storage Box SFTP port (default 23)
  WEPWAWET_MNEMOSYNE_SFTP_KEY_FILE root-only file the bundle's Storage Box key is written to
  WEPWAWET_MNEMOSYNE_SFTP_KNOWN_HOSTS root-only file the bundle's known_hosts entries are written to
  WEPWAWET_MNEMOSYNE_B2_BUCKET    immutable Mnemosyne bucket
  WEPWAWET_MNEMOSYNE_B2_ENDPOINT  B2 S3-compatible endpoint
  WEPWAWET_MNEMOSYNE_B2_REGION    B2 region
  WEPWAWET_MNEMOSYNE_RETENTION_SFTP catalog keep policy as six_hourly:daily:monthly
  WEPWAWET_MNEMOSYNE_RETENTION_B2 catalog keep policy as six_hourly:daily:monthly
  WEPWAWET_KOPIA_CACHE_ROOT       root-only bounded Kopia cache root, one directory per destination
  WEPWAWET_OPENBAO_ADDR           OpenBao authority the broker captures from
  WEPWAWET_OPENBAO_TLS_SERVER_NAME expected authority TLS name
  WEPWAWET_OPENBAO_TOKEN_FILE     dedicated capture-token sink file (root-owned)
  WEPWAWET_OPENBAO_BIN            bao binary path (default /usr/bin/bao)
  WEPWAWET_BULK_ROOT              Ansible-mapped bulk storage root for placed volumes (marker-checked)
  WEPWAWET_BLOB_LISTEN            Tailnet-only artifact blob store listen address (port must be 9444)
  WEPWAWET_BLOB_ROOT              content-addressed artifact store root (marker-checked)
  WEPWAWET_ARTIFACT_TARGET        target id whose blob store holds generic artifact bytes
  WEPWAWET_EXECUTOR_STATE         user executor state directory (default ~/.local/state/wepwawet)
  WEPWAWET_REGISTRY_CLIENT_DIR    directory of the registry client leaf (default /var/lib/wepwawet)
  WEPWAWET_TAILNET_IP             target Tailnet address used to bind private routes
  WEPWAWET_PUBLIC_BIND            comma-separated public ingress addresses used to bind public routes and publications
  WEPWAWET_CADDY_DIR              application Caddy fragment directory (default /var/lib/caddy/wepwawet)
  WEPWAWET_CADDY_ADMIN            Caddy admin socket address (default unix//var/lib/caddy/admin.sock)
  WEPWAWET_CADDY_CONFIG           Caddyfile path passed to caddy reload (default /etc/caddy/Caddyfile)
  WEPWAWET_DNS                    "external" when you manage route DNS records yourself, instead of Terraform
  WEPWAWET_DNS_TERRAFORM          dedicated Terraform root for deployment DNS
  WEPWAWET_DNS_BACKEND            optional Terraform backend config file
  WEPWAWET_DNS_PUBLIC_ZONES       comma-separated public zones owned by the route state
  WEPWAWET_TERRAFORM              terraform binary (default terraform)
  WEPWAWET_ROUTE_RENEW_EVERY      how often to reconsider persisted route leaves (default 6h)
  WEPWAWET_GATUS_DIR              local Gatus configuration directory holding the owned probe fragment
  WEPWAWET_GATUS_URL              local Gatus API origin used to read the loaded probes
  WEPWAWET_KHNUM_PROBE_LIST       local Khnum v1 probe list JSON file written by Wepwawet
  WEPWAWET_KHNUM_LOADED_LIST      local Khnum runner <db>.loaded.json file read to confirm loaded probes
  WEPWAWET_KHNUM_RUNNER           Khnum runner name declared in the probe list (default wepwawet)
  WEPWAWET_AVAILABILITY_EVERY     how often to reconcile route probes (default 5m)
  WEPWAWET_UMAMI_URL              self-hosted Umami base URL
  WEPWAWET_OWNER_ORIGIN          exact passkey origin (default https://<WEPWAWET_TLS_SERVER_NAME>)
  WEPWAWET_UMAMI_SCRIPT_URL       public tracker URL (default <Umami URL>/script.js)
  WEPWAWET_CERT_RENEW_WINDOW      remaining lifetime that triggers machine-API renewal (default 168h)
  WEPWAWET_CERT_RENEW_EVERY       how often to reconsider machine-API certificates (default 6h)
  WEPWAWET_CERT_RENEW_ONCE        if 1, force one machine-API renewal at start, then honor the window
  WEPWAWET_ONDEV_SUBJECT_OWNER    account that issued subject credentials before executors had their own
  WEPWAWET_SUBJECT_BINDING_EVERY  subject credential reconciliation interval (default 1m)
  WEPWAWET_PLATFORM_RECONCILE_EVERY disposable provider-host reconciliation interval (default 1m)
`

// Run dispatches one command and returns the process exit code.
func Run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprint(stderr, usage)
		return 2
	}
	switch args[0] {
	case "help", "-h", "--help":
		fmt.Fprint(stdout, usage)
		return 0
	}
	if err := configureInstanceForCommand(args); err != nil {
		fmt.Fprintf(stderr, "wepwawet: %v\n", err)
		return 1
	}
	var err error
	switch args[0] {
	case "server":
		err = runServer(args[1:], stderr)
	case "iam":
		err = runIAM(args[1:], stdout)
	case "owner":
		err = runOwner(args[1:], stdout)
	case "platform":
		err = runPlatform(args[1:], stdout)
	case "deployment":
		err = runDeployment(args[1:], stdout)
	case "repository":
		err = runRepository(args[1:], stdout)
	case "plan":
		err = runPlan(args[1:], stdout, stderr)
	case "status":
		err = runStatus(args[1:], stdout)
	case "problems":
		err = runProblems(args[1:], stdout)
	case "reader":
		err = runReader(args[1:], stdout)
	case "requester":
		err = runRequester(args[1:], stdout)
	case "executor":
		err = runExecutor(args[1:], stdout, stderr)
	case "host-application":
		err = runHostApplication(args[1:])
	case "installation":
		err = runInstallation(args[1:], stdout)
	case "ssh-device-key":
		err = runSSHDeviceKey(args[1:], stdout)
	case "subject-binding":
		err = runSubjectBinding(args[1:], stdout)
	case "target":
		err = runTarget(args[1:], stdout, stderr)
	case "unit":
		err = runUnit(args[1:], stdout)
	case "operation":
		err = runOperation(args[1:], stdout)
	case "analytics":
		err = runAnalytics(args[1:], stdout)
	case "secret":
		err = runSecret(args[1:], stdout)
	case "package":
		err = runPackage(args[1:], stdout)
	case "user-configuration":
		err = runUserConfiguration(args[1:], stdout)
	case "artifact":
		err = runArtifact(args[1:], stdout)
	case "host-runtime":
		err = runHostRuntime(args[1:], stdout)
	case "backup-policy":
		err = runBackupPolicy(args[1:], stdout)
	case "ssh-policy":
		err = runSSHPolicy(args[1:], stdout)
	case "backup":
		err = runBackup(args[1:], stdout)
	case "backup-scratch":
		err = runBackupScratch(args[1:], stdout)
	case "restore":
		err = runRestore(args[1:], stdout)
	case "recovery-seed":
		err = runRecoverySeed(args[1:], stdout)
	case "recovery-root":
		err = runRecoveryRoot(args[1:], stdout)
	case "recovery":
		err = runRecovery(args[1:], stdout)
	case "backup-repositories":
		// Root-only: connects this target's two deterministic Mnemosyne
		// repositories from the delivered global bundle before either broker
		// runs. Like the brokers it is not part of the operator surface.
		err = runBackupRepositories(stdout)
	case "backup-export-seszat":
		err = target.ExportSeszat()
	case "backup-broker":
		// Root-only boundary: one connection, one request, one result. It is
		// not advertised in the operator usage text.
		err = target.ServeBackupBroker(os.Stdin, os.Stdout, BackupBrokerConfig())
	case "help", "-h", "--help":
		fmt.Fprint(stdout, usage)
		return 0
	default:
		fmt.Fprintf(stderr, "unknown command %q\n\n%s", args[0], usage)
		return 2
	}
	if err != nil {
		if message, busy := store.SQLiteDiagnostic(err); busy {
			fmt.Fprintf(stderr, "wepwawet: %s\n", message)
		} else {
			fmt.Fprintf(stderr, "wepwawet: %v\n", err)
		}
		return 1
	}
	return 0
}

func configureInstanceForCommand(args []string) error {
	if len(args) == 0 {
		return nil
	}
	switch args[0] {
	case "server", "target", "executor", "plan", "platform", "deployment",
		"repository", "unit", "installation", "owner", "iam", "analytics",
		"secret", "subject-binding", "ssh-device-key", "artifact", "host-runtime":
		return instance.ConfigureFromEnv()
	case "reader":
		if len(args) > 1 && args[1] == "change" {
			return instance.ConfigureFromEnv()
		}
		return instance.ConfigureFromEnvIfPresent()
	case "ssh-policy":
		if len(args) > 1 && args[1] == "apply" {
			return instance.ConfigureFromEnv()
		}
		return instance.ConfigureFromEnvIfPresent()
	default:
		return instance.ConfigureFromEnvIfPresent()
	}
}

func env(name, fallback string) string {
	if value := strings.TrimSpace(os.Getenv(name)); value != "" {
		return value
	}
	return fallback
}

func openStore() (*store.Store, error) {
	return store.Open(env("WEPWAWET_DATABASE", "/var/lib/wepwawet/wepwawet.db"))
}

// openAuthority builds the OpenBao client from AppRole credential files. The
// values are never accepted as environment variables or command arguments.
func openAuthority() (*authority.Client, error) {
	roleFile := env("WEPWAWET_AUTHORITY_ROLE_ID_FILE", "")
	secretFile := env("WEPWAWET_AUTHORITY_SECRET_ID_FILE", "")
	if roleFile == "" || secretFile == "" {
		return nil, errors.New("set WEPWAWET_AUTHORITY_ROLE_ID_FILE and WEPWAWET_AUTHORITY_SECRET_ID_FILE")
	}
	roleID, err := readCredential(roleFile)
	if err != nil {
		return nil, err
	}
	secretID, err := readCredential(secretFile)
	if err != nil {
		return nil, err
	}
	authorityAddr := env("WEPWAWET_AUTHORITY_ADDR", "")
	if authorityAddr == "" {
		return nil, errors.New("set WEPWAWET_AUTHORITY_ADDR")
	}
	return authority.New(authorityAddr, roleID, secretID), nil
}

func readCredential(path string) (string, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	value := strings.TrimSpace(string(raw))
	if value == "" {
		return "", fmt.Errorf("%s is empty", path)
	}
	return value, nil
}

// openForge takes the control plane's own forge credential from the authority.
func openForge(ctx context.Context, client *authority.Client) (forge.Forge, error) {
	if forgeName() != forge.GitHubName {
		return openOneDev(ctx, client)
	}
	secret, err := client.GetKV(ctx, "wepwawet/forge/github")
	if err != nil {
		return nil, fmt.Errorf("read forge credential: %w", err)
	}
	gitHubToken := strings.TrimSpace(secret["token"]) // a value stored from a file ends in a newline
	if gitHubToken == "" {
		return nil, errors.New("the forge credential in the authority has no token field")
	}
	return forge.NewGitHub(gitHubToken), nil
}

// openOneDev is openForge for what only OneDev has: access tokens, roles, job
// secrets and build agents.
func openOneDev(ctx context.Context, client *authority.Client) (*forge.Client, error) {
	if forgeName() != forge.OneDevName {
		return nil, errors.New("this command manages OneDev and this installation uses " + forgeName())
	}
	secret, err := client.GetKV(ctx, "wepwawet/forge/onedev")
	if err != nil {
		return nil, fmt.Errorf("read forge credential: %w", err)
	}
	if secret["token"] == "" {
		return nil, errors.New("the forge credential in the authority has no token field")
	}
	return forge.New(env("WEPWAWET_FORGE_URL", "https://"+instance.Current().RegistryHost),
		secret["username"], secret["token"]), nil
}

// openWorkerForge uses the dedicated global-administrator identity whose only
// purpose is OneDev agent registration and executor reconciliation.
func openWorkerForge(ctx context.Context, client *authority.Client) (*forge.Client, error) {
	secret, err := client.GetKV(ctx, "wepwawet/forge/onedev-worker-operator")
	if err != nil {
		return nil, fmt.Errorf("read OneDev worker operator credential: %w", err)
	}
	if secret["username"] == "" || secret["token"] == "" {
		return nil, errors.New("the OneDev worker operator credential is incomplete")
	}
	return forge.New(env("WEPWAWET_FORGE_URL", "https://"+instance.Current().RegistryHost),
		secret["username"], secret["token"]), nil
}

// legacySubjectOwner names the one account that issued every subject credential
// before executors had their own. It identifies those credentials and is never
// a fallback for an executor without an approved account.
func legacySubjectOwner() string {
	return env("WEPWAWET_ONDEV_SUBJECT_OWNER", "")
}

// openSubjectIssuer uses the account's own credential. OneDev permits users to
// manage their own access tokens; the control plane's repository account
// deliberately cannot manage another user's tokens.
func openSubjectIssuer(ctx context.Context, client *authority.Client, account string) (*forge.Client, error) {
	path := "wepwawet/forge/onedev-subject-issuers/" + account
	if account == legacySubjectOwner() {
		path = "wepwawet/forge/onedev-subject-issuer"
	}
	secret, err := client.GetKV(ctx, path)
	if err != nil {
		return nil, fmt.Errorf("read subject issuer credential of %s: %w", account, err)
	}
	if secret["username"] != account {
		return nil, fmt.Errorf("the subject issuer credential of %s names another account", account)
	}
	if secret["token"] == "" {
		return nil, fmt.Errorf("the subject issuer credential of %s has no token field", account)
	}
	return forge.New(env("WEPWAWET_FORGE_URL", "https://"+instance.Current().RegistryHost),
		secret["username"], secret["token"]), nil
}

func newSubjectBindingController(database *store.Store, client *authority.Client) *subjectbinding.Controller {
	issuer := subjectbinding.NewIssuer(client, func(ctx context.Context, binding, account string) (subjectbinding.Provider, error) {
		if binding != contract.BindingOneDev {
			return nil, fmt.Errorf("no issuer for subject binding %q", binding)
		}
		oneDev, err := openSubjectIssuer(ctx, client, account)
		if err != nil {
			return nil, err
		}
		return subjectbinding.NewOneDevProvider(oneDev, account), nil
	})
	return subjectbinding.NewController(database, issuer, client, legacySubjectOwner())
}

func runServer(args []string, stderr io.Writer) error {
	flags := flag.NewFlagSet("server", flag.ContinueOnError)
	flags.SetOutput(stderr)
	if err := flags.Parse(args); err != nil {
		return err
	}
	log := slog.New(slog.NewTextHandler(stderr, &slog.HandlerOptions{Level: slog.LevelInfo}))

	database, err := openStore()
	if err != nil {
		return err
	}
	defer database.Close()
	dnsDir := env("WEPWAWET_DNS_TERRAFORM", "")
	dnsPublicZones := addressList(env("WEPWAWET_DNS_PUBLIC_ZONES", ""))
	dnsMode := env("WEPWAWET_DNS", "")
	switch {
	case dnsMode != "" && dnsMode != "external":
		return fmt.Errorf("WEPWAWET_DNS is %q, but only \"external\" is supported", dnsMode)
	case dnsMode == "external" && dnsDir != "":
		return errors.New("set either WEPWAWET_DNS=external or WEPWAWET_DNS_TERRAFORM, not both")
	}
	if dnsDir != "" {
		if err := materializeDNSInput(database, dnsDir, dnsPublicZones); err != nil {
			return fmt.Errorf("materialize deployment DNS input: %w", err)
		}
	}

	client, err := openAuthority()
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	var availabilityProviders []availability.Provider
	var availabilityEvery time.Duration
	if gatusDir := env("WEPWAWET_GATUS_DIR", ""); gatusDir != "" {
		gatusURL := env("WEPWAWET_GATUS_URL", "")
		if gatusURL == "" {
			return errors.New("set WEPWAWET_GATUS_URL")
		}
		gatusProvider, err := availability.NewGatus(gatusDir, gatusURL,
			&http.Client{Timeout: 15 * time.Second})
		if err != nil {
			return err
		}
		availabilityProviders = append(availabilityProviders, gatusProvider)
	}
	khnumProbeList := env("WEPWAWET_KHNUM_PROBE_LIST", "")
	khnumLoadedList := env("WEPWAWET_KHNUM_LOADED_LIST", "")
	if khnumProbeList != "" || khnumLoadedList != "" {
		if khnumProbeList == "" {
			return errors.New("set WEPWAWET_KHNUM_PROBE_LIST")
		}
		if khnumLoadedList == "" {
			return errors.New("set WEPWAWET_KHNUM_LOADED_LIST")
		}
		khnumProvider, err := availability.NewKhnum(khnumProbeList, khnumLoadedList,
			env("WEPWAWET_KHNUM_RUNNER", "wepwawet"))
		if err != nil {
			return err
		}
		availabilityProviders = append(availabilityProviders, khnumProvider)
	}
	if len(availabilityProviders) > 0 {
		availabilityEvery, err = parseDurationEnv("WEPWAWET_AVAILABILITY_EVERY", 5*time.Minute)
		if err != nil {
			return err
		}
		if availabilityEvery <= 0 {
			return errors.New("WEPWAWET_AVAILABILITY_EVERY must be positive")
		}
	}

	forgeClient, err := openForge(ctx, client)
	if err != nil {
		return err
	}

	api := server.New(database, forgeClient, client, log)
	if forgeName() == forge.GitHubName {
		api.WithActions(forge.NewActions("https://" + instance.Current().TLSServerName))
	}
	ownerBoundary, err := ownerauth.New(database, env("WEPWAWET_OWNER_ORIGIN", "https://"+instance.Current().TLSServerName))
	if err != nil {
		return err
	}
	scriptURL := env("WEPWAWET_UMAMI_SCRIPT_URL", "")
	if scriptURL == "" {
		if base := env("WEPWAWET_UMAMI_URL", ""); base != "" {
			scriptURL = strings.TrimRight(base, "/") + "/script.js"
		}
	}
	actions := &operatoraction.Service{Store: database, Activation: &activation.Service{Store: database, Authority: client, Forge: forgeClient, AnalyticsScriptURL: scriptURL}}
	if err := actions.RecoverInterrupted(); err != nil {
		return fmt.Errorf("recover operator submissions: %w", err)
	}
	browser := cockpit.New(database, log).WithActions(actions)
	browserMux := http.NewServeMux()
	browserMux.Handle("GET /assets/", cockpit.StaticHandler())
	ownerBoundary.WithStylesheet(cockpit.Stylesheets()...).Mount(browserMux)
	browserMux.Handle("/", ownerBoundary.Protect(browser.Handler()))
	api.WithCockpit(cockpit.BrowserHeaders(browserMux))
	defer listenInfraReceipts(database, log)()
	bindingEvery, err := parseDurationEnv("WEPWAWET_SUBJECT_BINDING_EVERY", time.Minute)
	if err != nil || bindingEvery <= 0 {
		return errors.New("WEPWAWET_SUBJECT_BINDING_EVERY must be a positive duration")
	}
	bindingController := newSubjectBindingController(database, client)
	sshBindingController := sshbinding.NewController(database)
	go reconcileSubjectBindings(ctx, bindingController, sshBindingController,
		installationsecret.NewController(database), bindingEvery, log)
	go reconcileAnalyticsLoop(ctx, database, client, log)
	automatic := activation.NewAutomatic(actions.Activation)
	api.WithAccepted(automatic.Wake)
	go automatic.Run(ctx, log)
	go reconcileFoundations(ctx, database, log)
	platformEvery, err := parseDurationEnv("WEPWAWET_PLATFORM_RECONCILE_EVERY", time.Minute)
	if err != nil || platformEvery <= 0 {
		return errors.New("WEPWAWET_PLATFORM_RECONCILE_EVERY must be a positive duration")
	}
	go reconcilePlatformHostsLoop(ctx, database, platformEvery, log)
	promotionEvery, err := parseDurationEnv("WEPWAWET_PROMOTION_RECONCILE_EVERY", time.Minute)
	if err != nil || promotionEvery <= 0 {
		return errors.New("WEPWAWET_PROMOTION_RECONCILE_EVERY must be a positive duration")
	}
	go reconcilePromotionsLoop(ctx, api, promotionEvery, log)
	var blobs registry.BlobStore
	if env("WEPWAWET_ARTIFACT_TARGET", "") != "" {
		blobs, err = openBlobClient(ctx, database, client)
		if err != nil {
			return err
		}
		api.WithArtifactStore(blobs)
	}
	address := env("WEPWAWET_LISTEN", "127.0.0.1:9440")
	httpServer := &http.Server{
		Addr:              address,
		Handler:           api.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
	}
	var machineServer *http.Server
	if machineAddr := env("WEPWAWET_MACHINE_LISTEN", ""); machineAddr != "" {
		if err := rejectPublicBind(machineAddr); err != nil {
			return err
		}
		host, _, err := net.SplitHostPort(machineAddr)
		if err != nil {
			return err
		}
		window, err := parseCertRenewWindow()
		if err != nil {
			return err
		}
		every, err := parseCertRenewEvery(6 * time.Hour)
		if err != nil {
			return err
		}
		leaf, err := machine.LoadLeaf(
			env("WEPWAWET_MACHINE_CERT_FILE", ""),
			env("WEPWAWET_MACHINE_KEY_FILE", ""),
			host, client, window)
		if err != nil {
			return err
		}
		tlsConfig, err := machine.TLSConfigLeaf(leaf, env("WEPWAWET_MACHINE_CLIENT_CA_FILE", ""))
		if err != nil {
			return err
		}
		machineAPI := machine.New(database, client, log).WithCompleted(automatic.Wake)
		if blobs != nil {
			// An executor downloads its host-application revisions through the
			// control plane's own authenticated surface, so no byte-store
			// credential ever reaches a user session.
			machineAPI.WithArtifactStore(blobs)
		}
		if dnsDir != "" {
			machineAPI.WithDNS(&dns.Terraform{
				Dir:         dnsDir,
				Backend:     env("WEPWAWET_DNS_BACKEND", ""),
				Terraform:   env("WEPWAWET_TERRAFORM", ""),
				PublicZones: dnsPublicZones,
			})
		} else if dnsMode == "external" {
			machineAPI.WithDNS(dns.External{Log: log})
		} else {
			log.Warn("deployment DNS is not configured, so units with routes cannot finish activation",
				"set", "WEPWAWET_DNS_TERRAFORM or WEPWAWET_DNS=external")
		}
		go settleAbandonedUnitsLoop(ctx, machineAPI, time.Minute, log)
		machineServer = &http.Server{
			Addr:              machineAddr,
			Handler:           machineAPI.Handler(),
			TLSConfig:         tlsConfig,
			ReadHeaderTimeout: 35 * time.Second,
		}
		go renewMachineLeaf(ctx, leaf, every, env("WEPWAWET_CERT_RENEW_ONCE", "") == "1", log)
	}
	if len(availabilityProviders) > 0 {
		go reconcileAvailability(ctx, database, availabilityProviders, availabilityEvery, log)
	}
	go func() {
		<-ctx.Done()
		shutdown, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		httpServer.Shutdown(shutdown)
		if machineServer != nil {
			machineServer.Shutdown(shutdown)
		}
	}()
	errc := make(chan error, 2)
	go func() {
		log.Info("listening", "address", address)
		if err := httpServer.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errc <- err
			return
		}
		errc <- nil
	}()
	if machineServer != nil {
		go func() {
			log.Info("machine listening", "address", machineServer.Addr)
			if err := machineServer.ListenAndServeTLS("", ""); err != nil && !errors.Is(err, http.ErrServerClosed) {
				errc <- err
				return
			}
			errc <- nil
		}()
	}
	return <-errc
}

func materializeDNSInput(database *store.Store, dir string, publicZones []string) error {
	stored, err := database.RouteRecords()
	if err != nil {
		return err
	}
	records := make([]dns.Record, 0, len(stored))
	for _, record := range stored {
		records = append(records, dns.Record{
			Host:     record.Host,
			Exposure: record.Exposure,
			Answer:   record.PrivateAnswer,
			IPv4:     record.PublicIPv4,
			IPv6:     record.PublicIPv6,
		})
	}
	return dns.WriteInput(filepath.Join(dir, "routes.auto.tfvars.json"), records, publicZones)
}

func reconcilePromotionsLoop(ctx context.Context, api *server.Server, every time.Duration, log *slog.Logger) {
	run := func() {
		attempt, cancel := context.WithTimeout(ctx, 45*time.Second)
		defer cancel()
		if err := api.ReconcilePromotions(attempt); err != nil {
			log.Warn("artifact promotion reconciliation failed", "error", err)
		}
	}
	run()
	ticker := time.NewTicker(every)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			run()
		}
	}
}

func settleAbandonedUnitsLoop(ctx context.Context, api *machine.Server, every time.Duration, log *slog.Logger) {
	ticker := time.NewTicker(every)
	defer ticker.Stop()
	for {
		if err := api.SettleAbandonedUnits(ctx); err != nil {
			log.Warn("abandoned unit cleanup failed", "error", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

func reconcileSubjectBindings(ctx context.Context, controller *subjectbinding.Controller,
	sshController *sshbinding.Controller, secretController *installationsecret.Controller,
	every time.Duration, log *slog.Logger) {
	run := func() {
		attempt, cancel := context.WithTimeout(ctx, 45*time.Second)
		defer cancel()
		if err := controller.Reconcile(attempt, false); err != nil {
			log.Warn("subject binding reconciliation failed", "error", err)
		}
		if err := sshController.Reconcile(attempt, false); err != nil {
			log.Warn("SSH subject binding reconciliation failed", "error", err)
		}
		if err := secretController.Reconcile(attempt, false); err != nil {
			log.Warn("installation secret reconciliation failed", "error", err)
		}
	}
	run()
	ticker := time.NewTicker(every)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			run()
		}
	}
}

func parseDurationEnv(name string, fallback time.Duration) (time.Duration, error) {
	raw := strings.TrimSpace(os.Getenv(name))
	if raw == "" {
		return fallback, nil
	}
	every, err := time.ParseDuration(raw)
	if err != nil {
		return 0, fmt.Errorf("%s: %w", name, err)
	}
	return every, nil
}

func parseCertRenewWindow() (time.Duration, error) {
	window, err := parseDurationEnv("WEPWAWET_CERT_RENEW_WINDOW", 7*24*time.Hour)
	if err != nil {
		return 0, err
	}
	if window <= 0 || window >= certfile.MaxTTL {
		return 0, fmt.Errorf("WEPWAWET_CERT_RENEW_WINDOW must be positive and below %s", certfile.MaxTTL)
	}
	return window, nil
}

func parseCertRenewEvery(fallback time.Duration) (time.Duration, error) {
	every, err := parseDurationEnv("WEPWAWET_CERT_RENEW_EVERY", fallback)
	if err != nil {
		return 0, err
	}
	if strings.TrimSpace(os.Getenv("WEPWAWET_CERT_RENEW_EVERY")) != "" && every <= 0 {
		return 0, fmt.Errorf("WEPWAWET_CERT_RENEW_EVERY must be positive")
	}
	return every, nil
}

func renewMachineLeaf(ctx context.Context, leaf *machine.Leaf, every time.Duration, once bool, log *slog.Logger) {
	run := func(force bool) {
		var renewed bool
		var err error
		if force {
			renewed, err = leaf.ForceRenew(ctx)
		} else {
			renewed, err = leaf.Renew(ctx)
		}
		if err != nil {
			log.Warn("machine certificate renew failed", "error", err)
			return
		}
		if renewed {
			log.Info("machine certificate renewed")
		}
	}
	run(once)
	ticker := time.NewTicker(every)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			run(false)
		}
	}
}

func reconcileAvailability(ctx context.Context, database *store.Store, providers []availability.Provider,
	every time.Duration, log *slog.Logger) {
	run := func() {
		// A pass that rewrites a fragment or probe list waits for the provider
		// to reload it, so the attempt outlives one reload cycle.
		attempt, cancel := context.WithTimeout(ctx, 2*time.Minute)
		defer cancel()
		if err := availability.Reconcile(attempt, database, providers...); err != nil {
			log.Warn("availability reconciliation failed", "error", err)
		}
	}
	run()
	ticker := time.NewTicker(every)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			run()
		}
	}
}

func rejectPublicBind(address string) error {
	return requireTailnetBind(address, "machine listen", contract.MachineAPIPort)
}

func requireTailnetBind(address, what string, requiredPort int) error {
	host, port, err := net.SplitHostPort(address)
	if err != nil {
		return fmt.Errorf("%s address: %w", what, err)
	}
	if err := target.MeshBindAddress(host); err != nil {
		return fmt.Errorf("%s address must be a mesh IP: %w", what, err)
	}
	if port != strconv.Itoa(requiredPort) {
		return fmt.Errorf("%s address must use port %d", what, requiredPort)
	}
	return nil
}

func runRepository(args []string, stdout io.Writer) error {
	if len(args) == 0 {
		return errRepositoryUsage
	}
	switch args[0] {
	case "bind":
		return runRepositoryBind(args[1:], stdout)
	case "rotate-token":
		return runRepositoryRotateToken(args[1:], stdout)
	case "unbind":
		return runRepositoryUnbind(args[1:], stdout)
	case "replace-publisher":
		return runRepositoryReplacePublisher(args[1:], stdout)
	case "rotate-publisher":
		return runRepositoryRotatePublisher(args[1:], stdout)
	default:
		return errRepositoryUsage
	}
}

// errRepositoryUsage names the repository subcommands an operator has.
var errRepositoryUsage = errors.New("usage: wepwawet repository bind --project <forge/path> " +
	"[--release-branches <branch,...>]\n" +
	"       wepwawet repository rotate-token (--project <forge/path> [--overlap <duration>] | --rotation <id>)\n" +
	"       wepwawet repository unbind --project <forge/path>\n" +
	"       wepwawet repository replace-publisher --project <forge/path> " +
	"--prior-secret <name> --prior-token <name> --confirm <forge/path>\n" +
	"       wepwawet repository rotate-publisher " +
	"(--project <forge/path> | --rotation <rotation-id>)")

func runRepositoryBind(args []string, stdout io.Writer) error {
	flags := flag.NewFlagSet("repository bind", flag.ContinueOnError)
	project := flags.String("project", "", "existing repository path, for example acme/app")
	releaseBranches := flags.String("release-branches", "",
		"complete comma-separated product branches allowed to publish and report artifacts; must include the default branch")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if *project == "" {
		return errors.New("--project is required")
	}
	path := projectPath(*project)
	if forgeName() == forge.GitHubName {
		if *releaseBranches != "" {
			return errors.New("--release-branches limits OneDev job secrets; on GitHub products report from the default branch")
		}
		return runGitHubBind(path, stdout)
	}

	database, err := openStore()
	if err != nil {
		return err
	}
	defer database.Close()

	client, err := openAuthority()
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()

	forgeClient, err := openOneDev(ctx, client)
	if err != nil {
		return err
	}
	projectID, err := forgeClient.ProjectID(ctx, path)
	if err != nil {
		return fmt.Errorf("resolve project %s: %w", path, err)
	}
	guard, err := database.LockRepositoryBinding(forgeName(), path, projectID)
	if err != nil {
		return err
	}
	defer guard.Close()

	// A product repository is bound only where an owner has already granted the
	// exact management role. This runs before every write of this command, so a
	// missing grant leaves no token, no authority material and no forge change.
	// A deployment child is created and bound under the product's own grant and
	// keeps its existing authorization path.
	if !identity.IsDeploymentChild(path) {
		if err := requireRepositoryManager(ctx, forgeClient, projectID, path); err != nil {
			return err
		}
	}
	// Identity is the forge project, not the path it currently has. Resolving by
	// project id first lets a repeated bind refresh forge-owned metadata without
	// creating another token or repository identity.
	bound, boundErr := database.RepositoryByProject(forgeName(), projectID)
	if boundErr != nil && !errors.Is(boundErr, store.ErrNotFound) {
		return boundErr
	}
	if boundErr == nil {
		platformRepository, err := database.IsPlatformRepository(bound.ID)
		if err != nil {
			return err
		}
		if platformRepository {
			return errors.New("the administratively bound platform repository is not a product repository")
		}
	}
	branch, err := forgeClient.DefaultBranch(ctx, projectID)
	if err != nil {
		return fmt.Errorf("resolve the default branch of %s: %w", path, err)
	}
	if _, err := forgeClient.BranchHead(ctx, projectID, branch); err != nil {
		return fmt.Errorf("resolve branch %s of %s: %w", branch, path, err)
	}
	var publisherExtra *string
	if *releaseBranches != "" {
		if identity.IsDeploymentChild(path) {
			return errors.New("--release-branches applies only to product repositories")
		}
		repository := store.Repository{
			Forge: forgeName(), ProjectPath: path, ProjectID: projectID, DefaultBranch: branch,
		}
		extra, err := resolveReleaseBranches(ctx, forgeClient, repository, *releaseBranches)
		if err != nil {
			return err
		}
		publisherExtra = &extra
	}
	if boundErr == nil {
		if err := proveConsistentProject(ctx, forgeClient, bound, path, projectID); err != nil {
			return err
		}
		if other, err := database.RepositoryByPath(forgeName(), path); err == nil && other.ID != bound.ID {
			return fmt.Errorf("project path %s is already held by %s", path,
				identity.Repository(other.Forge, other.ProjectID))
		} else if err != nil && !errors.Is(err, store.ErrNotFound) {
			return err
		}
		material, err := client.GetKV(ctx, bound.TokenAuthority)
		if err != nil {
			return fmt.Errorf("read the existing repository token: %w", err)
		}
		if material["token_id"] != bound.TokenID || material["token"] == "" {
			return errors.New("the existing repository token does not match its authority record")
		}
		refreshed, err := database.RefreshRepository(bound.ID, path, branch)
		if err != nil {
			return fmt.Errorf("refresh repository metadata: %w", err)
		}
		if err := forgeClient.SetJobSecret(ctx, projectID, forge.JobSecretName, material["token"],
			repositoryTokenAuthorization(path, branch)); err != nil {
			return fmt.Errorf("repository metadata was refreshed but the job secret was not; retry: %w", err)
		}
		publisher, provisioned, err := ensurePublisher(ctx, database, client, forgeClient, refreshed)
		if err != nil {
			return fmt.Errorf("%s stays bound and its metadata is current, but its publisher is "+
				"not: %w", path, err)
		}
		if publisherExtra != nil {
			publisher, err = configureReleaseBranches(ctx, database, client, forgeClient,
				refreshed, publisher, *publisherExtra)
			if err != nil {
				return fmt.Errorf("%s stays bound, but its release branch policy is not current: %w",
					path, err)
			}
		}
		if !identity.IsDeploymentChild(path) {
			if err := forgeClient.SetJobSecret(ctx, projectID, forge.JobSecretName, material["token"],
				publisherAuthorization(refreshed, publisher)); err != nil {
				return fmt.Errorf("%s stays bound, but its release branch policy is not current: %w",
					path, err)
			}
		}
		registryReport := ""
		if !identity.IsDeploymentChild(path) {
			created, busy, err := ensureRegistryCredential(ctx, database, client, forgeClient)
			if err != nil {
				return fmt.Errorf("%s stays bound and its publisher is current, but its registry reader is not: %w",
					path, err)
			}
			registryReport = registryCredentialReport(created, busy)
		}
		fmt.Fprintf(stdout, "refreshed repository=%s identity=%s branch=%s%s%s\n",
			path, identity.Repository(forgeName(), projectID), branch,
			publisherReport(publisher, provisioned)+releaseBranchReport(refreshed, publisher),
			registryReport)
		return nil
	}

	bound, issued, err := bindRepository(ctx, database, client, forgeClient, path, projectID, branch)
	if err != nil {
		return err
	}
	publisher, provisioned, err := ensurePublisher(ctx, database, client, forgeClient, bound)
	if err != nil {
		return fmt.Errorf("%s is bound, but its publisher is not: %w", path, err)
	}
	if publisherExtra != nil {
		publisher, err = configureReleaseBranches(ctx, database, client, forgeClient,
			bound, publisher, *publisherExtra)
		if err != nil {
			return fmt.Errorf("%s is bound, but its release branch policy is not current: %w",
				path, err)
		}
	}
	if !identity.IsDeploymentChild(path) {
		if err := forgeClient.SetJobSecret(ctx, projectID, forge.JobSecretName, issued.Value,
			publisherAuthorization(bound, publisher)); err != nil {
			return fmt.Errorf("%s is bound, but its release branch policy is not current: %w",
				path, err)
		}
	}
	registryReport := ""
	if !identity.IsDeploymentChild(path) {
		created, busy, err := ensureRegistryCredential(ctx, database, client, forgeClient)
		if err != nil {
			return fmt.Errorf("%s is bound and its publisher is current, but its registry reader is not: %w",
				path, err)
		}
		registryReport = registryCredentialReport(created, busy)
	}
	fmt.Fprintf(stdout, "bound repository=%s identity=%s branch=%s token_id=%s authority=kv/%s job_secret=%s%s%s\n",
		path, identity.Repository(forgeName(), projectID), branch, issued.ID,
		authority.RepositoryPath(forgeName(), projectID), forge.JobSecretName,
		publisherReport(publisher, provisioned)+releaseBranchReport(bound, publisher),
		registryReport)
	return nil
}

// relevantArtifacts leaves out the finished promotion history: it keeps the
// newest report of each package, the deployed ones and those still waiting.
func relevantArtifacts(artifacts []store.Artifact) []store.Artifact {
	type artifactPackage struct {
		repository int64
		path       string
	}
	newest := map[artifactPackage]int64{}
	for _, artifact := range artifacts {
		newest[artifactPackage{artifact.RepositoryID, artifact.PackagePath}] = artifact.ID
	}
	var relevant []store.Artifact
	for _, artifact := range artifacts {
		switch artifact.PromotionState {
		case store.PromotionUnmatched, store.PromotionSuperseded, store.PromotionDiscarded:
			if newest[artifactPackage{artifact.RepositoryID, artifact.PackagePath}] != artifact.ID {
				continue
			}
		}
		relevant = append(relevant, artifact)
	}
	return relevant
}

func runStatus(args []string, stdout io.Writer) error {
	flags := flag.NewFlagSet("status", flag.ContinueOnError)
	deployment := flags.String("deployment", "", "limit output to one deployment")
	if err := flags.Parse(args); err != nil {
		return err
	}
	database, err := openStore()
	if err != nil {
		return err
	}
	defer database.Close()

	if certFile := env("WEPWAWET_MACHINE_CERT_FILE", ""); certFile != "" {
		if meta, err := certfile.FileMetadata(certFile); err == nil {
			fmt.Fprintf(stdout, "machine_api not_after=%s serial=%s\n",
				meta.NotAfter.Format(time.RFC3339), meta.Serial)
		}
	}
	if err := writePlatformSecretStatus(database, stdout); err != nil {
		return err
	}
	targets, err := database.ListTargets()
	if err != nil {
		return err
	}
	for _, tgt := range targets {
		notAfter, serial := "absent", "absent"
		if tgt.CertNotAfter.Valid {
			notAfter = tgt.CertNotAfter.String
		}
		if tgt.CertSerial.Valid {
			serial = tgt.CertSerial.String
		}
		fmt.Fprintf(stdout, "target=%s cert_not_after=%s serial=%s\n", tgt.ID, notAfter, serial)
		boundaries, err := database.ListExecutors(tgt.ID)
		if err != nil {
			return err
		}
		for _, boundary := range boundaries {
			fmt.Fprint(stdout, "  ")
			writeExecutorLine(stdout, boundary)
		}
	}

	var bound []store.Repository
	if *deployment == "" {
		if bound, err = database.ListRepositories(); err != nil {
			return err
		}
		for _, repository := range bound {
			capabilities := strings.Join(repository.Capabilities(), ",")
			if capabilities == "" {
				capabilities = "none"
			}
			attached := repository.Deployment
			if attached == "" {
				attached = "absent"
			}
			fmt.Fprintf(stdout, "repository=%s identity=%s deployment=%s capabilities=%s\n",
				repository.ProjectPath, identity.Repository(repository.Forge, repository.ProjectID),
				attached, capabilities)
			if repository.UnbindingAt != "" {
				fmt.Fprintf(stdout, "  unbind=pending started_at=%s retry=repository-unbind\n", repository.UnbindingAt)
			}
		}
	}
	artifacts, err := database.Artifacts(*deployment)
	if err != nil {
		return err
	}
	forgeURL := env("WEPWAWET_FORGE_URL", instance.Current().ForgeURL())
	for _, artifact := range relevantArtifacts(artifacts) {
		deploymentRepository := artifact.DeploymentRepositoryPath
		if deploymentRepository == "" {
			deploymentRepository = "absent"
		}
		service := artifact.Service
		if service == "" {
			service = "absent"
		}
		if artifact.Unit != "" {
			service += " unit=" + artifact.Unit
		}
		pullRequest := artifact.PullRequestRef()
		if pullRequest == "" {
			pullRequest = "absent"
		}
		releaseGroup := artifact.ReleaseGroup
		if releaseGroup == "" {
			releaseGroup = "absent"
		}
		pullRequestLink := ""
		if link := artifact.PullRequestURL(forgeURL); link != "" {
			pullRequestLink = " pull_request_url=" + link
		}
		fmt.Fprintf(stdout, "artifact repository=%s source_commit=%s package=%s digest=%s promotion=%s deployment_repository=%s service=%s release_group=%s pull_request=%s%s\n",
			artifact.RepositoryPath, artifact.SourceCommit, artifact.PackagePath, artifact.Digest,
			artifact.PromotionState, deploymentRepository, service, releaseGroup, pullRequest, pullRequestLink)
	}
	releaseGroups, err := database.ReleaseGroups(*deployment)
	if err != nil {
		return err
	}
	writeReleaseGroupStatus(stdout, releaseGroups)

	rows, err := database.Status(*deployment)
	if err != nil {
		return err
	}
	availabilityFacts, err := database.AvailabilityFacts(*deployment)
	if err != nil {
		return err
	}
	if err := writeBackupPolicyStatus(database, stdout); err != nil {
		return err
	}
	if err := writeSSHPolicyStatus(database, stdout); err != nil {
		return err
	}
	if len(rows) == 0 && *deployment != "" {
		return fmt.Errorf("deployment %q not found", *deployment)
	}
	if len(rows) == 0 && len(targets) == 0 && len(bound) == 0 && len(availabilityFacts) == 0 {
		fmt.Fprintln(stdout, "no bound repository")
		return nil
	}
	if len(rows) == 0 {
		writeAvailabilityFacts(stdout, availabilityFacts)
		return nil
	}
	for _, row := range rows {
		desired := "absent"
		accepted := "absent"
		if row.DesiredSHA.Valid {
			desired = row.DesiredSHA.String
			accepted = row.DesiredAt.String
		}
		repository := row.ProjectPath
		if repository == "" {
			repository = "absent"
		}
		fmt.Fprintf(stdout, "deployment=%s repository=%s desired_sha=%s desired_at=%s\n",
			row.Deployment, repository, desired, accepted)
		for _, declaration := range row.Secrets {
			source := declaration.Source
			if source == "" {
				source = store.SecretSourceGenerated
			}
			line := fmt.Sprintf("  secret=%s source=%s scope=%s state=%s",
				declaration.SecretID, source, declaration.Scope, declaration.State)
			if declaration.ImportID != "" {
				line += " import_id=" + declaration.ImportID
			}
			if declaration.ProducerUnit != "" {
				line += " producer_unit=" + declaration.ProducerUnit
			}
			if declaration.IsResourceServer() {
				line += " validates=" + declaration.Validates
			}
			if declaration.ExportProtected != nil {
				line += fmt.Sprintf(" export_protected=%t export_locality=%s",
					*declaration.ExportProtected, declaration.ExportLocality)
			}
			fmt.Fprintln(stdout, line)
		}
		for _, coverage := range row.Backups {
			consistency := coverage.Consistency
			if consistency == "" {
				consistency = "none"
			}
			line := fmt.Sprintf("  backup=%s %s policy=%s consistency=%s",
				coverage.ID, coverageSource(coverage.SourceVolume, coverage.SourceDatabase),
				coverage.Policy, consistency)
			// An explicit no-backup declaration is coverage, not a run: it never
			// pretends to have scheduled history.
			if coverage.Policy != contract.PolicyNone {
				line += " " + scheduledRunSummary(database, row.Deployment, row.Units, coverage.ID)
			}
			fmt.Fprintln(stdout, line)
		}
		for _, grant := range row.Grants {
			fmt.Fprintf(stdout, "  grant producer=%s/%s consumer=%s/%s state=%s\n",
				grant.ProducerDeployment, grant.ProducerSecret,
				grant.ConsumerDeployment, grant.ConsumerAlias, grant.State)
		}
		workloadGrants, err := database.WorkloadGrants(row.Deployment)
		if err != nil {
			return err
		}
		for _, grant := range workloadGrants {
			if grant.ConsumerDeployment != row.Deployment {
				continue
			}
			listener := "absent"
			if grant.ListenerTarget != "" && grant.ListenerPort > 0 {
				listener = fmt.Sprintf("%s:%d", grant.ListenerTarget, grant.ListenerPort)
			}
			capabilities := strings.Join(grant.Capabilities, ",")
			if capabilities == "" {
				capabilities = "none"
			}
			observedNow := time.Now().UTC()
			ingressHealth, egressHealth := grant.IngressStatus(observedNow), grant.EgressStatus(observedNow)
			fmt.Fprintf(stdout, "  service_grant=%s desired=%t caller=%s/%s/%s export=%s/%s protocol=%s locality=%s provider_target=%s consumer_target=%s listener=%s capabilities=%s ingress=%d/%d ingress_health=%s ingress_expires_at=%s egress=%d/%d egress_health=%s egress_expires_at=%s\n",
				grant.ID, grant.DesiredPresent, grant.ConsumerDeployment, grant.ConsumerUnit,
				grant.ConsumerService, grant.ProducerDeployment, grant.ProducerSecret,
				grant.Protocol, grant.Locality, grant.ProviderTarget, grant.ConsumerTarget,
				listener, capabilities, grant.IngressApplied, grant.IngressGeneration,
				ingressHealth, stringOrAbsent(grant.ServerExpiresAt), grant.EgressApplied,
				grant.EgressGeneration, egressHealth, stringOrAbsent(grant.ClientExpiresAt))
		}
		for _, installation := range row.Installations {
			writeInstallationLine(stdout, "  ", installation)
		}
		for _, credential := range row.Credentials {
			consumer := "absent"
			if credential.ConsumerUnit != "" {
				consumer = credential.ConsumerUnit + "/" + credential.ConsumerService + ":" + credential.ConsumerTarget
			}
			phase, bindingState, principal, expiresAt, materializedPath := "absent", "absent", "absent", "absent", "absent"
			binding, err := database.SSHSubjectBinding(credential.TargetID, credential.ExecutorID, credential.Binding)
			if err == nil {
				phase = binding.Phase
				bindingState = binding.State(time.Now().UTC())
				principal = stringOrAbsent(binding.Principal)
				expiresAt = stringOrAbsent(binding.ValidBefore)
				materializedPath = stringOrAbsent(binding.MaterializedPath)
			} else if !errors.Is(err, store.ErrNotFound) {
				return err
			}
			fmt.Fprintf(stdout, "  credential=%s binding=%s owner=%s target=%s executor=%s state=%s consumer=%s binding_phase=%s binding_state=%s principal=%s expires_at=%s path=%s\n",
				credential.Name, credential.Binding, credential.Owner, credential.TargetID, credential.ExecutorID,
				credential.State, consumer, phase, bindingState, principal, expiresAt, materializedPath)
		}
		if len(row.Units) == 0 {
			if len(row.Installations) == 0 {
				fmt.Fprintln(stdout, "  no declared unit")
			}
			continue
		}
		for _, unit := range row.Units {
			live := "absent"
			if unit.LiveSHA.Valid {
				live = unit.LiveSHA.String
			}
			fmt.Fprintf(stdout, "  unit=%s target=%s executor=%s runtime=%s state=%s stateless=%t live_sha=%s retired_sha=%s retired_at=%s purge_started_at=%s purged_at=%s\n",
				unit.Name, unit.Target, stringOrAbsent(unit.Executor), unit.Runtime, unit.State, unit.Stateless, live,
				nullString(unit.RetiredSHA), nullString(unit.RetiredAt),
				nullString(unit.PurgeStartedAt), nullString(unit.PurgedAt))
			if unit.Freeze != nil {
				fmt.Fprintf(stdout, "    frozen_revision=%s reason=%q\n", unit.Freeze.Revision, unit.Freeze.Reason)
			}
			if unit.HostApplication != "" {
				fmt.Fprintf(stdout, "    host_application=%s port=%d desired_artifact=%s/%s/%s@%s live_artifact=%s@%s\n",
					unit.HostApplication, unit.HostPort, unit.HostFamily, unit.HostVersion,
					unit.HostVariant, unit.HostDigest, stringOrAbsent(unit.LiveHostVersion),
					stringOrAbsent(unit.LiveHostDigest))
			}
			if unit.LiveSHA.Valid {
				observed := "absent"
				if unit.CurrentHealth.ObservedAt.Valid {
					observed = unit.CurrentHealth.ObservedAt.String
				}
				fmt.Fprintf(stdout, "    current_health=%s observed_at=%s reason=%s\n",
					unit.CurrentHealth.Status, observed, unit.CurrentHealth.Reason)
				for _, service := range unit.CurrentHealth.Services {
					fmt.Fprintf(stdout, "      service=%s health=%s reason=%s\n",
						service.Service, service.Status, service.Reason)
				}
			}
			websites, err := database.AnalyticsWebsites(row.Deployment, unit.Name)
			if err != nil {
				return err
			}
			for _, website := range websites {
				fmt.Fprintf(stdout, "    analytics=%s provider=umami desired=%t purging=%t website_id=%s canonical_host=%s reconciliation=%s attempted_at=%s reconciled_at=%s\n",
					website.Route, website.Desired, website.Purging, website.WebsiteID, website.CanonicalHost,
					website.Reconciliation, stringOrAbsent(website.AttemptedAt), stringOrAbsent(website.ReconciledAt))
				if website.Reconciliation == store.AnalyticsProblem {
					fmt.Fprintf(stdout, "      problem=analytics_reconciliation resource=%s/%s/%s code=%s detail=%q\n",
						website.Deployment, website.Unit, website.Route, website.ProblemCode, website.ProblemDetail)
				}
			}
			for _, publication := range unit.Publications {
				fmt.Fprintf(stdout, "    publication=%s protocol=%s port=%d addresses=%s\n",
					publication.Endpoint, publication.Protocol, publication.Port,
					strings.Join(publication.Addresses, ","))
			}
			// The mapping from a logical database identity to its current
			// database name, owner role and generation is what a manual
			// restore needs; every part of it is derived and value-free.
			held, err := database.ConsumerDatabasesOf(row.Deployment, unit.Name)
			if err != nil {
				return err
			}
			for _, record := range held {
				identity := target.DatabaseIdentity(record.Deployment, record.Unit, record.Alias)
				origin := record.Origin
				if origin == "" {
					origin = "never-activated"
				}
				line := fmt.Sprintf("    database=%s generation=%d origin=%s name=%s owner=%s",
					record.Alias, record.Generation, origin,
					target.DatabaseName(identity, record.Generation),
					target.DatabaseOwnerRole(identity))
				if record.Reserved > record.Generation {
					// A reserved ordinal is where a restore was aimed. Only the
					// matching successful restore operation makes it loaded, and
					// only a loaded generation may be switched to.
					line += fmt.Sprintf(" reserved_generation=%d loaded=%t switched=false",
						record.Reserved, record.Loaded == record.Reserved)
				}
				fmt.Fprintln(stdout, line)
			}
			for _, secret := range unit.Secrets {
				liveVersion := "absent"
				if secret.LiveVersion.Valid {
					liveVersion = strconv.FormatInt(secret.LiveVersion.Int64, 10)
				}
				line := fmt.Sprintf("    secret=%s scope=%s version=%d live_version=%s",
					secret.SecretID, secret.Scope, secret.AuthorityVersion, liveVersion)
				if validated := validatedClient(row.Secrets, secret.SecretID); validated != "" {
					line += " validates=" + validated
				}
				fmt.Fprintln(stdout, line)
			}
		}
	}
	writeAvailabilityFacts(stdout, availabilityFacts)
	if err := writeBackupRuns(database, *deployment, stdout); err != nil {
		return err
	}
	// Unfinished durable rotations: automatic delivery settles them as lanes
	// free up; a failed or stalled one waits for an explicit resume of this id.
	rotations, err := database.ListOpenRotations(*deployment)
	if err != nil {
		return err
	}
	for _, rot := range rotations {
		fmt.Fprintln(stdout, "  "+rot.Summary())
	}
	fleetRuns, err := database.ListOpenFleetGrantRuns(*deployment)
	if err != nil {
		return err
	}
	for _, run := range fleetRuns {
		fmt.Fprintf(stdout, "  service_grant_run=%s consumer=%s/%s desired_sha=%s status=%s\n",
			run.ID, run.ConsumerDeployment, run.ConsumerUnit, run.DesiredSHA, run.Status)
		for _, participant := range run.Participants {
			fmt.Fprintf(stdout, "    participant=%d role=%s unit=%s/%s target=%s status=%s operation=%s\n",
				participant.Position, participant.Role, participant.Deployment, participant.Unit,
				participant.TargetID, participant.Status, stringOrAbsent(participant.OperationID))
		}
	}
	return nil
}

func writeAvailabilityFacts(stdout io.Writer, facts []store.AvailabilityFact) {
	for _, fact := range facts {
		deploymentName, unit, host, backendID := fact.Deployment, fact.Unit, fact.Host, fact.BackendID
		if deploymentName == "" {
			deploymentName = "absent"
		}
		if unit == "" {
			unit = "absent"
		}
		if host == "" {
			host = "absent"
		}
		if backendID == "" {
			backendID = "absent"
		}
		fmt.Fprintf(stdout, "availability owner=%s deployment=%s unit=%s host=%s desired=%t status=%s backend_id=%s updated_at=%s detail=%q\n",
			fact.Owner, deploymentName, unit, host, fact.Desired, fact.Status, backendID,
			fact.UpdatedAt, fact.Detail)
	}
}

// validatedClient names the IAM client one materialized alias validates access
// tokens for, so live status identifies a resource-server binding without
// carrying any credential.
func validatedClient(declarations []store.SecretDeclaration, alias string) string {
	for _, declaration := range declarations {
		if declaration.SecretID == alias {
			return declaration.Validates
		}
	}
	return ""
}

// requireBackupCapableTarget is the single application backup placement floor.
func requireBackupCapableTarget(database *store.Store, targetID string) (store.Target, error) {
	return requireCapableTarget(database, targetID, target.BackupCapability)
}

// requireCapableTarget requires an enrolled target with one explicit approval
// and a recent authenticated heartbeat.
func requireCapableTarget(database *store.Store, targetID, capability string) (store.Target, error) {
	tgt, err := database.TargetByID(targetID)
	if errors.Is(err, store.ErrNotFound) {
		return store.Target{}, fmt.Errorf("unknown target %s", targetID)
	} else if err != nil {
		return store.Target{}, err
	}
	allowed, err := database.TargetHasCapability(targetID, capability)
	if err != nil {
		return store.Target{}, err
	}
	if !allowed {
		return store.Target{}, fmt.Errorf("target %s is not approved for %s", targetID, capability)
	}
	const brokerFactWindow = 5 * time.Minute
	fresh := false
	if tgt.LastSeenAt.Valid {
		seen, parseErr := time.Parse(time.RFC3339Nano, tgt.LastSeenAt.String)
		fresh = parseErr == nil && time.Since(seen) < brokerFactWindow
	}
	if !fresh {
		return store.Target{}, fmt.Errorf("target %s has not reported an authenticated heartbeat recently", targetID)
	}
	return tgt, nil
}

// BackupTargetInFleet is the pure placement contract: authorization is the
// target's backup capability, while the applied module owns fleet membership.
func BackupTargetInFleet(observed map[string]string, targetID string) error {
	for _, host := range strings.Split(observed["brokers"], ",") {
		if host == targetID {
			return nil
		}
	}
	if targetID != "" {
		return fmt.Errorf("target %s is not in the applied backup module fleet", targetID)
	}
	return errors.New("backup target is empty")
}

// restoreWaitTimeout bounds one recorded retrieval. An extract from the
// Storage Box is minutes of work, not hours; a wait this wide still cannot
// hang an operator session.
const restoreWaitTimeout = 15 * time.Minute

// waitForOperation blocks until the named operation reaches a terminal status
// or the bound expires. It polls the same durable record the daemon reports
// through, so the conclusion is the recorded result rather than a guess.
func waitForOperation(database *store.Store, operationID string, timeout time.Duration) (store.Operation, error) {
	deadline := time.Now().Add(timeout)
	for {
		op, err := database.OperationByID(operationID)
		if err != nil {
			return store.Operation{}, err
		}
		switch op.Status {
		case store.StatusSucceeded, store.StatusFailed:
			return op, nil
		}
		if time.Now().After(deadline) {
			return op, fmt.Errorf("operation %s did not reach a terminal state within %s", operationID, timeout)
		}
		time.Sleep(2 * time.Second)
	}
}

// runBackupRepositories reads the one global Mnemosyne bundle from OpenBao and
// provisions this target's two deterministic repositories from it, printing one
// value-free line per destination. It runs as root on the target; the
// network-facing server never holds this AppRole or this bundle.
func runBackupRepositories(stdout io.Writer) error {
	config, err := MnemosyneConfig()
	if err != nil {
		return err
	}
	client, err := openMnemosyneAuthority()
	if err != nil {
		return err
	}
	bundle, err := client.GetKV(context.Background(), env("WEPWAWET_MNEMOSYNE_SECRET", "mnemosyne/access-bundle"))
	if err != nil {
		return errors.New("the global Mnemosyne access bundle could not be read from the authority")
	}
	config, err = target.ApplyMnemosyneBundle(config, bundle)
	if err != nil {
		return err
	}
	statuses, err := target.EnsureMnemosyneRepositories(config)
	if err != nil {
		return err
	}
	for _, status := range statuses {
		fmt.Fprintln(stdout, status)
	}
	return nil
}

// openMnemosyneAuthority builds the OpenBao client from the target's own
// backup AppRole files. Like every other AppRole here the values are read from
// root-only files and never accepted as environment variables or arguments.
func openMnemosyneAuthority() (*authority.Client, error) {
	roleFile := env("WEPWAWET_MNEMOSYNE_ROLE_ID_FILE", "")
	secretFile := env("WEPWAWET_MNEMOSYNE_SECRET_ID_FILE", "")
	if roleFile == "" || secretFile == "" {
		return nil, errors.New("set WEPWAWET_MNEMOSYNE_ROLE_ID_FILE and WEPWAWET_MNEMOSYNE_SECRET_ID_FILE")
	}
	roleID, err := readCredential(roleFile)
	if err != nil {
		return nil, err
	}
	secretID, err := readCredential(secretFile)
	if err != nil {
		return nil, err
	}
	authorityAddr := env("WEPWAWET_AUTHORITY_ADDR", "")
	if authorityAddr == "" {
		return nil, errors.New("set WEPWAWET_AUTHORITY_ADDR")
	}
	return authority.New(authorityAddr, roleID, secretID), nil
}

// MnemosyneConfig assembles the root-owned repository provisioner's service
// state: value-free destination identity, the root-only files the delivered
// bundle is written to, and the keep policy of the backup-policy catalog. No
// credential value is accepted here.
func MnemosyneConfig() (target.MnemosyneConfig, error) {
	sftp, err := mnemosyneRetention(target.DestinationMnemosyneSFTP)
	if err != nil {
		return target.MnemosyneConfig{}, err
	}
	b2, err := mnemosyneRetention(target.DestinationMnemosyneB2)
	if err != nil {
		return target.MnemosyneConfig{}, err
	}
	port, err := strconv.Atoi(env("WEPWAWET_MNEMOSYNE_SFTP_PORT", "23"))
	if err != nil || port < 1 || port > 65535 {
		return target.MnemosyneConfig{}, errors.New("WEPWAWET_MNEMOSYNE_SFTP_PORT must be a TCP port")
	}
	return target.MnemosyneConfig{
		KopiaBin: env("WEPWAWET_KOPIA_BIN", ""),
		TargetID: env("WEPWAWET_TARGET_ID", ""),
		Repositories: map[string]string{
			target.DestinationMnemosyneSFTP: env("WEPWAWET_KOPIA_SFTP_CONFIG", ""),
			target.DestinationMnemosyneB2:   env("WEPWAWET_KOPIA_B2_CONFIG", ""),
		},
		PasswordFile: env("WEPWAWET_KOPIA_PASSWORD_FILE", ""),
		CacheRoot:    env("WEPWAWET_KOPIA_CACHE_ROOT", ""),
		LockPath:     env("WEPWAWET_KOPIA_LOCK", ""),
		Access: target.MnemosyneAccess{
			SFTPRoot:       env("WEPWAWET_MNEMOSYNE_SFTP_ROOT", "repository"),
			SFTPPort:       port,
			SFTPKeyFile:    env("WEPWAWET_MNEMOSYNE_SFTP_KEY_FILE", ""),
			SFTPKnownHosts: env("WEPWAWET_MNEMOSYNE_SFTP_KNOWN_HOSTS", ""),
			B2Bucket:       env("WEPWAWET_MNEMOSYNE_B2_BUCKET", ""),
			B2Endpoint:     env("WEPWAWET_MNEMOSYNE_B2_ENDPOINT", ""),
			B2Region:       env("WEPWAWET_MNEMOSYNE_B2_REGION", ""),
		},
		Retention: map[string]target.MnemosyneRetention{
			target.DestinationMnemosyneSFTP: sftp,
			target.DestinationMnemosyneB2:   b2,
		},
	}, nil
}

// mnemosyneRetention reads one destination's keep policy as the three catalog
// classes, `six_hourly:daily:monthly`.
func mnemosyneRetention(destination string) (target.MnemosyneRetention, error) {
	name := "WEPWAWET_MNEMOSYNE_RETENTION_" +
		strings.ToUpper(strings.ReplaceAll(strings.TrimPrefix(destination, "mnemosyne-"), "-", "_"))
	fields := strings.Split(env(name, ""), ":")
	if len(fields) != 3 {
		return target.MnemosyneRetention{}, fmt.Errorf("%s must be six_hourly:daily:monthly", name)
	}
	var counts [3]int
	for index, field := range fields {
		value, err := strconv.Atoi(field)
		if err != nil || value < 0 {
			return target.MnemosyneRetention{}, fmt.Errorf("%s must be six_hourly:daily:monthly", name)
		}
		counts[index] = value
	}
	return target.MnemosyneRetention{SixHourly: counts[0], Daily: counts[1], Monthly: counts[2]}, nil
}

// BackupBrokerConfig assembles the root-owned Kopia broker's fixed
// configuration from its service environment. Nothing here is request-shaped:
// the two repository configuration files carry their own storage credentials
// and the passphrase file is read only by this root process.
func BackupBrokerConfig() target.BrokerConfig {
	return target.BrokerConfig{
		KopiaBin: env("WEPWAWET_KOPIA_BIN", ""),
		Repositories: map[string]string{
			target.DestinationMnemosyneSFTP: env("WEPWAWET_KOPIA_SFTP_CONFIG", ""),
			target.DestinationMnemosyneB2:   env("WEPWAWET_KOPIA_B2_CONFIG", ""),
		},
		PasswordFile:             env("WEPWAWET_KOPIA_PASSWORD_FILE", ""),
		LockPath:                 env("WEPWAWET_KOPIA_LOCK", ""),
		ReceiptRoot:              env("WEPWAWET_BACKUP_RECEIPT_ROOT", ""),
		CaptureRoot:              env("WEPWAWET_CAPTURE_ROOT", ""),
		ScratchRoot:              env("WEPWAWET_SCRATCH_ROOT", ""),
		BulkRoot:                 env("WEPWAWET_BULK_ROOT", ""),
		SeedRoot:                 env("WEPWAWET_SEED_ROOT", ""),
		SeedInputRoot:            env("WEPWAWET_SEED_INPUT_ROOT", ""),
		WepwawetDatabase:         env("WEPWAWET_FOUNDATION_WEPWAWET_DATABASE", ""),
		HeadscaleDatabase:        env("WEPWAWET_FOUNDATION_HEADSCALE_DATABASE", ""),
		HeadscaleNoisePrivateKey: env("WEPWAWET_FOUNDATION_HEADSCALE_NOISE_PRIVATE_KEY", ""),
		HostSourcesFile:          env("WEPWAWET_HOST_SOURCES_FILE", ""),
		Podman:                   env("WEPWAWET_PODMAN_BIN", ""),
		TetPodmanSocket:          env("WEPWAWET_TET_PODMAN_SOCKET", ""),
		TetStateRoot:             env("WEPWAWET_TET_STATE_ROOT", ""),
		SeszatExports:            target.SeszatExporters(env("WEPWAWET_SESZAT_USER", ""), env("WEPWAWET_SESZAT_USERS", "")),
		OpenBaoBin:               env("WEPWAWET_OPENBAO_BIN", ""),
		OpenBaoAddr:              env("WEPWAWET_OPENBAO_ADDR", ""),
		OpenBaoTLSServerName:     env("WEPWAWET_OPENBAO_TLS_SERVER_NAME", ""),
		OpenBaoTokenFile:         env("WEPWAWET_OPENBAO_TOKEN_FILE", ""),
	}
}

func identityLine(identities store.Identities) string {
	return fmt.Sprintf("repositories=%d/%s deployments=%d/%s targets=%d/%s operations=%d/%s",
		identities.Repositories.Count, shortDigest(identities.Repositories.Digest),
		identities.Deployments.Count, shortDigest(identities.Deployments.Digest),
		identities.Targets.Count, shortDigest(identities.Targets.Digest),
		identities.Operations.Count, shortDigest(identities.Operations.Digest))
}

func shortDigest(digest string) string {
	if len(digest) > 16 {
		return digest[:16]
	}
	return digest
}

// scheduledRunSummary describes the latest scheduled run of one declaration
// across this deployment's units, or says plainly that it never ran.
func scheduledRunSummary(database *store.Store, deployment string, units []store.Unit, backup string) string {
	var latest store.BackupPoint
	for _, unit := range units {
		run, err := database.LatestBackupPointOfKind(deployment, unit.Name, backup, target.KindScheduled)
		if err != nil {
			continue
		}
		if latest.PointID == "" || run.CompletedAt > latest.CompletedAt {
			latest = run
		}
	}
	if latest.PointID == "" {
		return "scheduled=never-run"
	}
	summary := fmt.Sprintf("scheduled_point=%s unit=%s nominal_at=%s timing=%s started_at=%s completed_at=%s outcome=%s destinations=%s",
		latest.PointID, latest.Unit, latest.NominalAt, latest.Timing, latest.StartedAt,
		latest.CompletedAt, latest.Outcome, backupDestinationSummary(latest.Destinations))
	if latest.Category != "" {
		summary += " error_category=" + latest.Category
	}
	return summary
}

func backupDestinationSummary(destinations []store.BackupPointDestination) string {
	parts := make([]string, 0, len(destinations))
	for _, destination := range destinations {
		part := destination.Destination + ":" + destination.Outcome
		if destination.Snapshot != "" {
			part += "@" + destination.Snapshot
		}
		if destination.Category != "" {
			part += "/" + destination.Category
		}
		parts = append(parts, part)
	}
	return strings.Join(parts, ",")
}

// writeBackupRuns renders the open backup runs of this deployment and the
// newest finished one of each backup; `backup points` lists the history.
// Queued and running runs are described by the central operation and its
// value-free payload; a terminal run adds the validated sanitized outcome.
func writeBackupRuns(database *store.Store, deployment string, stdout io.Writer) error {
	operations, err := database.BackupOperations(target.OpBackupRun)
	if err != nil {
		return err
	}
	type subject struct{ target, source, deployment, unit, backup string }
	finished := map[subject]bool{}
	for _, op := range operations {
		var queued target.BackupPayload
		if json.Unmarshal([]byte(op.Step.Payload), &queued) != nil {
			continue
		}
		if deployment != "" && queued.Deployment != deployment {
			continue
		}
		covered := subject{source: queued.Source, deployment: queued.Deployment, unit: queued.Unit, backup: queued.Backup}
		if queued.Source != "" {
			covered.target = op.TargetID
		}
		if op.Status == store.StatusSucceeded || op.Status == store.StatusFailed {
			if finished[covered] {
				continue
			}
			finished[covered] = true
		}
		line := fmt.Sprintf("  backup_run=%s status=%s deployment=%s unit=%s backup=%s %s policy=%s queued_at=%s",
			op.ID, op.Status, queued.Deployment, queued.Unit, queued.Backup,
			coverageSource(queued.Volume, queued.Database), queued.Policy, op.CreatedAt)
		if queued.Source != "" {
			line += fmt.Sprintf(" source=%s target=%s", queued.Source, op.TargetID)
		}
		if op.Status == store.StatusSucceeded || op.Status == store.StatusFailed {
			if point, err := database.BackupPointByID(op.ID); err == nil {
				line += fmt.Sprintf(" started_at=%s completed_at=%s outcome=%s destinations=%s",
					point.StartedAt, point.CompletedAt, point.Outcome,
					backupDestinationSummary(point.Destinations))
				if point.Category != "" {
					line += " error_category=" + point.Category
				}
			} else if rejected, err := target.DecodeRejectedPayload(op.Step.Result); err == nil {
				// A run the target refused to start covers nothing, so it has
				// no timing and no outcome to report — only why the payload was
				// unusable, which is what the operator has to fix.
				line += fmt.Sprintf(" outcome=rejected reason=%q", rejected.Reason)
			}
		}
		fmt.Fprintln(stdout, line)
	}
	return nil
}

func runBackupPolicy(args []string, stdout io.Writer) error {
	if len(args) == 0 {
		return errors.New("usage: wepwawet backup-policy <apply|status>")
	}
	switch args[0] {
	case "apply":
		return runBackupPolicyApply(args[1:], stdout)
	case "status":
		return runBackupPolicyStatus(stdout)
	default:
		return fmt.Errorf("unknown backup-policy command %q", args[0])
	}
}

func runBackupPolicyApply(args []string, stdout io.Writer) error {
	flags := flag.NewFlagSet("backup-policy apply", flag.ContinueOnError)
	sourceRevision := flags.String("source-revision", "", "exact 40-hex commit of the infrastructure repository")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if err := backuppolicy.ValidSourceRevision(*sourceRevision); err != nil {
		return err
	}
	raw, err := readPolicyInput(flags.Args())
	if err != nil {
		return err
	}
	doc, err := backuppolicy.Parse(raw)
	if err != nil {
		// Parse/validate errors are value-free field messages; never echo YAML.
		return err
	}
	database, err := openStore()
	if err != nil {
		return err
	}
	defer database.Close()
	idempotent, err := database.ApplyBackupPolicyCatalog(doc, *sourceRevision)
	if err != nil {
		return err
	}
	fmt.Fprintf(stdout, "backup_policy revision=%d source_revision=%s policies=%s idempotent=%t\n",
		doc.Revision, *sourceRevision, strings.Join(doc.Names(), ","), idempotent)
	return nil
}

func runBackupPolicyStatus(stdout io.Writer) error {
	database, err := openStore()
	if err != nil {
		return err
	}
	defer database.Close()
	return writeBackupPolicyStatus(database, stdout)
}

// writeReleaseGroupStatus names the source commit each service of a release
// group is deployed from. A digest without a current report is explicit unknown
// provenance and therefore always skewed.
func writeReleaseGroupStatus(stdout io.Writer, groups []store.ReleaseGroupStatus) {
	for _, group := range groups {
		unit := ""
		if group.Unit != "" {
			unit = " unit=" + group.Unit
		}
		fmt.Fprintf(stdout, "release_group=%s deployment_repository=%s%s skew=%t\n",
			group.ReleaseGroup, group.DeploymentRepositoryPath, unit, group.Skew)
		for _, member := range group.Members {
			sourceCommit := member.SourceCommit
			if sourceCommit == "" {
				sourceCommit = "unknown"
			}
			fmt.Fprintf(stdout, "  service=%s source_commit=%s\n", member.Service, sourceCommit)
		}
	}
}

func writeBackupPolicyStatus(database *store.Store, stdout io.Writer) error {
	catalog, err := database.BackupPolicyCatalog()
	if errors.Is(err, store.ErrNotFound) {
		fmt.Fprintln(stdout, "backup_policy status=absent")
		return nil
	}
	if err != nil {
		return err
	}
	fmt.Fprintf(stdout, "backup_policy revision=%d source_revision=%s applied_at=%s policies=%s\n",
		catalog.Revision, catalog.SourceRevision, catalog.AppliedAt, strings.Join(catalog.Names(), ","))
	return nil
}

// readPolicyInput loads policy YAML from a file path or stdin ("-"/empty),
// never printing the content.
func readPolicyInput(args []string) ([]byte, error) {
	path := ""
	if len(args) > 0 {
		path = args[0]
	}
	switch path {
	case "", "-":
		return io.ReadAll(os.Stdin)
	default:
		return os.ReadFile(path)
	}
}

func runSSHPolicy(args []string, stdout io.Writer) error {
	if len(args) == 0 {
		return errors.New("usage: wepwawet ssh-policy <apply|status|render>")
	}
	switch args[0] {
	case "apply":
		return runSSHPolicyApply(args[1:], stdout)
	case "status":
		return runSSHPolicyStatus(stdout)
	case "render":
		return runSSHPolicyRender(stdout)
	default:
		return fmt.Errorf("unknown ssh-policy command %q", args[0])
	}
}

func runSSHPolicyApply(args []string, stdout io.Writer) error {
	flags := flag.NewFlagSet("ssh-policy apply", flag.ContinueOnError)
	sourceRevision := flags.String("source-revision", "", "exact 40-hex commit of the infrastructure repository")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if err := sshpolicy.ValidSourceRevision(*sourceRevision); err != nil {
		return err
	}
	raw, err := readPolicyInput(flags.Args())
	if err != nil {
		return err
	}
	doc, err := sshpolicy.Parse(raw)
	if err != nil {
		return err
	}
	database, err := openStore()
	if err != nil {
		return err
	}
	defer database.Close()
	idempotent, err := database.ApplySSHPolicyCatalog(doc, *sourceRevision)
	if err != nil {
		return err
	}
	fmt.Fprintf(stdout, "ssh_policy revision=%d source_revision=%s digest=%s hosts=%s idempotent=%t\n",
		doc.Revision, *sourceRevision, doc.Digest(), strings.Join(doc.Names(), ","), idempotent)
	return nil
}

func runSSHPolicyStatus(stdout io.Writer) error {
	database, err := openStore()
	if err != nil {
		return err
	}
	defer database.Close()
	return writeSSHPolicyStatus(database, stdout)
}

func writeSSHPolicyStatus(database *store.Store, stdout io.Writer) error {
	catalog, err := database.SSHPolicyCatalog()
	if errors.Is(err, store.ErrNotFound) {
		fmt.Fprintln(stdout, "ssh_policy status=absent")
		return nil
	}
	if err != nil {
		return err
	}
	fmt.Fprintf(stdout, "ssh_policy revision=%d source_revision=%s digest=%s applied_at=%s hosts=%s\n",
		catalog.Revision, catalog.SourceRevision, catalog.ContentDigest, catalog.AppliedAt,
		strings.Join(catalog.Names(), ","))
	return nil
}

func runSSHPolicyRender(stdout io.Writer) error {
	database, err := openStore()
	if err != nil {
		return err
	}
	defer database.Close()
	catalog, err := database.SSHPolicyCatalog()
	if err != nil {
		return err
	}
	_, err = io.WriteString(stdout, catalog.Document().RenderClientConfig())
	return err
}

func nullString(value sql.NullString) string {
	if value.Valid {
		return value.String
	}
	return "absent"
}

func stringOrAbsent(value string) string {
	if value == "" {
		return "absent"
	}
	return value
}

func runTarget(args []string, stdout, stderr io.Writer) error {
	if len(args) == 0 {
		return runTargetDaemon(stderr)
	}
	switch args[0] {
	case "create":
		return runTargetCreate(args[1:], stdout)
	case "enroll-token":
		return runTargetEnrollToken(args[1:], stdout)
	case "enroll":
		return runTargetEnroll(args[1:], stdout)
	case "queue":
		return runTargetQueue(args[1:], stdout)
	case "image-gc":
		return runTargetImageGC(args[1:], stdout)
	case "grant":
		return runTargetGrant(args[1:], stdout)
	case "address":
		return runTargetAddress(args[1:], stdout)
	case "ingress":
		return runTargetIngress(args[1:], stdout)
	case "m2m-range":
		return runTargetM2MRange(args[1:], stdout)
	case "status":
		return runTargetStatus(args[1:], stdout)
	default:
		return fmt.Errorf("unknown target command %q", args[0])
	}
}

func runTargetCreate(args []string, stdout io.Writer) error {
	flags := flag.NewFlagSet("target create", flag.ContinueOnError)
	id := flags.String("id", "", "stable target identity")
	var capabilities capabilityFlags
	flags.Var(&capabilities, "capability", "approved capability (repeatable)")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if err := identity.RequireTargetID(*id); err != nil {
		return err
	}
	database, err := openStore()
	if err != nil {
		return err
	}
	defer database.Close()
	if err := database.CreateTarget(*id, []string(capabilities)); err != nil {
		return err
	}
	approved := strings.Join(capabilities, ",")
	if approved == "" {
		// A machine that hosts only separately enrolled executors approves no
		// system capability of its own.
		approved = "none"
	}
	fmt.Fprintf(stdout, "target=%s capabilities=%s\n", *id, approved)
	return nil
}

func runTargetEnrollToken(args []string, stdout io.Writer) error {
	flags := flag.NewFlagSet("target enroll-token", flag.ContinueOnError)
	id := flags.String("id", "", "target identity")
	out := flags.String("out", "", "mode-0600 file that receives the one-use token")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if err := identity.RequireTargetID(*id); err != nil {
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
	if _, err := database.TargetByID(*id); err != nil {
		return err
	}
	issued, err := token.NewEnrollment()
	if err != nil {
		return err
	}
	if err := database.SaveEnrollmentToken(issued.ID, *id, issued.Verifier, time.Hour); err != nil {
		return err
	}
	if err := os.WriteFile(*out, []byte(issued.Value+"\n"), 0o600); err != nil {
		return err
	}
	fmt.Fprintf(stdout, "target=%s token_id=%s expires=1h out=%s\n", *id, issued.ID, *out)
	return nil
}

func runTargetEnroll(args []string, stdout io.Writer) error {
	flags := flag.NewFlagSet("target enroll", flag.ContinueOnError)
	id := flags.String("id", "", "stable target identity used in the local CSR")
	tokenFile := flags.String("token-file", "", "file holding the one-use enrollment token")
	api := flags.String("api", env("WEPWAWET_API", ""), "machine API URL")
	caFile := flags.String("ca-file", "", "CA bundle used to verify the machine API")
	serverName := flags.String("server-name", env("WEPWAWET_TLS_SERVER_NAME", instance.Current().TLSServerName), "TLS server name")
	stateDir := flags.String("state", env("WEPWAWET_TARGET_STATE", "/var/lib/wepwawet"), "target state directory")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if *tokenFile == "" || *api == "" || *id == "" {
		return errors.New("--id, --token-file and --api are required")
	}
	if err := identity.RequireTargetID(*id); err != nil {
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
	csr, keyPEM, err := target.EnrollmentCSR(files, *id)
	if err != nil {
		return err
	}
	enrolled, err := target.Exchange(*api, tokenValue, csr, keyPEM, *caFile, *serverName, files)
	if err != nil {
		return err
	}
	target.ClearEnrollmentCSR(files)
	fmt.Fprintf(stdout, "enrolled target=%s serial=%s not_after=%s key=%s\n",
		enrolled.Target, enrolled.Serial, enrolled.NotAfter, files.Key)
	return nil
}

func runTargetQueue(args []string, stdout io.Writer) error {
	flags := flag.NewFlagSet("target queue", flag.ContinueOnError)
	id := flags.String("id", "", "target identity")
	operation := flags.String("operation", "", "typed operation, for example proof.marker")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if err := identity.RequireTargetID(*id); err != nil {
		return err
	}
	capability, ok := requiredCapability(*operation)
	if !ok {
		return fmt.Errorf("unknown operation %q", *operation)
	}
	if *operation == target.OpImageGC {
		return errors.New("use target image-gc to choose preview or confirmed apply")
	}
	database, err := openStore()
	if err != nil {
		return err
	}
	defer database.Close()
	allowed, err := database.TargetHasCapability(*id, capability)
	if err != nil {
		return err
	}
	if !allowed {
		return fmt.Errorf("target %s is not approved for %s", *id, capability)
	}
	queued, err := database.QueueOperation(*id, *operation)
	if err != nil {
		return err
	}
	fmt.Fprintf(stdout, "operation=%s target=%s type=%s status=%s\n",
		queued.ID, queued.TargetID, queued.Type, queued.Status)
	return nil
}

func runTargetImageGC(args []string, stdout io.Writer) error {
	flags := flag.NewFlagSet("target image-gc", flag.ContinueOnError)
	id := flags.String("id", "", "target identity")
	mode := flags.String("mode", target.ImageGCModePreview, "cleanup mode (preview or apply)")
	confirm := flags.String("confirm", "", "exact target identity required for apply")
	wait := flags.Bool("wait", false, "wait for the target operation to finish")
	timeout := flags.Duration("timeout", defaultOperationWait, "bound on the wait")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if flags.NArg() != 0 {
		return errors.New("target image-gc accepts flags only")
	}
	var timeoutSet bool
	flags.Visit(func(f *flag.Flag) { timeoutSet = timeoutSet || f.Name == "timeout" })
	if timeoutSet && !*wait {
		return errors.New("--timeout requires --wait")
	}
	if err := identity.RequireTargetID(*id); err != nil {
		return err
	}
	if *mode != target.ImageGCModePreview && *mode != target.ImageGCModeApply {
		return fmt.Errorf("--mode must be %s or %s", target.ImageGCModePreview, target.ImageGCModeApply)
	}
	if *mode == target.ImageGCModeApply && *confirm != *id {
		return fmt.Errorf("--confirm must exactly match target %s for apply", *id)
	}
	if *mode == target.ImageGCModePreview && *confirm != "" {
		return errors.New("--confirm is only valid with --mode apply")
	}
	if *timeout <= 0 {
		return errors.New("--timeout must be a positive duration")
	}
	database, err := openStore()
	if err != nil {
		return err
	}
	defer database.Close()
	allowed, err := database.TargetHasCapability(*id, "compose")
	if err != nil {
		return err
	}
	if !allowed {
		return fmt.Errorf("target %s is not approved for compose", *id)
	}
	payload, err := json.Marshal(target.ImageCleanupRequest{Mode: *mode})
	if err != nil {
		return err
	}
	queued, err := database.QueueOperationPayload(*id, target.OpImageGC, string(payload))
	if err != nil {
		return err
	}
	fmt.Fprintf(stdout, "operation=%s target=%s type=%s mode=%s status=%s\n",
		queued.ID, queued.TargetID, queued.Type, *mode, queued.Status)
	if *wait {
		return waitAndReport(database, stdout, queued.ID, *timeout)
	}
	return nil
}

// connectedWindow is how long a heartbeat keeps a target connected. Idle
// targets heartbeat roughly every half minute, while an activation can block
// the loop for a 90-second readiness wait plus an image pull. Keep enough room
// for that normal work and print last-seen beside the verdict so degradation
// remains inspectable.
const connectedWindow = 5 * time.Minute

func runTargetStatus(args []string, stdout io.Writer) error {
	flags := flag.NewFlagSet("target status", flag.ContinueOnError)
	id := flags.String("id", "", "target identity")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if err := identity.RequireTargetID(*id); err != nil {
		return err
	}
	database, err := openStore()
	if err != nil {
		return err
	}
	defer database.Close()
	tgt, err := database.TargetByID(*id)
	if err != nil {
		return err
	}
	enrolled := "no"
	if tgt.EnrolledAt.Valid {
		enrolled = "yes"
	}
	notAfter, serial := "absent", "absent"
	if tgt.CertNotAfter.Valid {
		notAfter = tgt.CertNotAfter.String
	}
	if tgt.CertSerial.Valid {
		serial = tgt.CertSerial.String
	}
	lastSeen, connected := "absent", "no"
	if tgt.LastSeenAt.Valid {
		lastSeen = tgt.LastSeenAt.String
		if seen, err := time.Parse(time.RFC3339Nano, lastSeen); err == nil &&
			time.Since(seen) < connectedWindow {
			connected = "yes"
		}
	}
	fmt.Fprintf(stdout,
		"target=%s capabilities=%s address=%s public_ipv4=%s public_ipv6=%s m2m_range=%d-%d os=%s os_version=%s architecture=%s enrolled=%s cert_not_after=%s serial=%s connected=%s last_seen=%s\n",
		tgt.ID, strings.Join(tgt.Capabilities, ","), tgt.Address, tgt.PublicIPv4, tgt.PublicIPv6,
		tgt.M2MPortMin, tgt.M2MPortMax, tgt.OS, tgt.OSVersion, tgt.Architecture,
		enrolled, notAfter, serial, connected, lastSeen)
	pool, err := database.TargetPortPoolStatus(*id)
	if err != nil {
		return err
	}
	if !pool.Observed {
		fmt.Fprintln(stdout, "  port_pool observed=no")
	} else {
		purgeable := 0
		for _, allocation := range pool.Allocations {
			if allocation.Ownership == "retired" {
				purgeable++
			}
		}
		fmt.Fprintf(stdout, "  port_pool allocated=%d remaining=%d purgeable=%d range=%d-%d\n",
			len(pool.Allocations), pool.Max-pool.Min+1-len(pool.Allocations), purgeable, pool.Min, pool.Max)
		for _, allocation := range pool.Allocations {
			fmt.Fprintf(stdout, "    port=%d deployment=%s unit=%s endpoint=%s.%s ownership=%s",
				allocation.Port, allocation.Deployment, allocation.Unit, allocation.Service,
				allocation.Endpoint, allocation.Ownership)
			if allocation.Ownership == "retired" {
				fmt.Fprint(stdout, " purge_releases=yes")
			}
			fmt.Fprintln(stdout)
		}
	}
	op, err := database.LatestOperation(*id)
	if errors.Is(err, store.ErrNotFound) {
		fmt.Fprintln(stdout, "  no operation")
		return nil
	}
	if err != nil {
		return err
	}
	fmt.Fprintf(stdout, "  operation=%s type=%s status=%s step=%s\n",
		op.ID, op.Type, op.Status, op.Step.Status)
	return printImageCleanupResult(database, stdout, op.ID, op.Type, op.Status)
}

func runTargetDaemon(stderr io.Writer) error {
	log := slog.New(slog.NewTextHandler(stderr, &slog.HandlerOptions{Level: slog.LevelInfo}))
	stateDir := env("WEPWAWET_TARGET_STATE", "/var/lib/wepwawet")
	api := env("WEPWAWET_API", "")
	if api == "" {
		return errors.New("set WEPWAWET_API to the Tailnet machine API URL")
	}
	files := target.StateFiles(stateDir)
	journal, err := target.OpenJournal(stateDir + "/journal.db")
	if err != nil {
		return err
	}
	defer journal.Close()
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	log.Info("target daemon starting", "api", api, "state", stateDir)
	window, err := parseCertRenewWindow()
	if err != nil {
		return err
	}
	every, err := parseCertRenewEvery(0)
	if err != nil {
		return err
	}
	if every == 0 {
		every, err = parseDurationEnv("WEPWAWET_ROUTE_RENEW_EVERY", 6*time.Hour)
		if err != nil {
			return err
		}
	}
	cfg := target.Config{
		API:               api,
		ServerName:        env("WEPWAWET_TLS_SERVER_NAME", instance.Current().TLSServerName),
		StateDir:          stateDir,
		BrokerSocket:      env("WEPWAWET_BACKUP_BROKER_SOCKET", ""),
		FoundationSources: splitList(env("WEPWAWET_FOUNDATION_SOURCES", "")),
		BulkRoot:          env("WEPWAWET_BULK_ROOT", ""),
		BlobListen:        env("WEPWAWET_BLOB_LISTEN", ""),
		BlobRoot:          env("WEPWAWET_BLOB_ROOT", ""),
		Files:             files,
		Publisher:         daemonPublisher(),
		RenewEvery:        every,
		CertWindow:        window,
		RenewOnce:         env("WEPWAWET_CERT_RENEW_ONCE", "") == "1",
		Log:               log,
		AuthorityAddr:     env("WEPWAWET_AUTHORITY_ADDR", ""),
	}
	if cfg.BlobListen != "" {
		if err := requireTailnetBind(cfg.BlobListen, "blob listen", contract.ArtifactStorePort); err != nil {
			return err
		}
		if cfg.BlobRoot == "" {
			return errors.New("WEPWAWET_BLOB_LISTEN also needs WEPWAWET_BLOB_ROOT")
		}
	}
	seenSources := map[string]bool{}
	for _, source := range cfg.FoundationSources {
		if !target.ValidBackupSource(source) {
			return fmt.Errorf("WEPWAWET_FOUNDATION_SOURCES names unknown source %q", source)
		}
		if seenSources[source] {
			return fmt.Errorf("WEPWAWET_FOUNDATION_SOURCES names duplicate source %q", source)
		}
		seenSources[source] = true
	}
	err = target.Run(ctx, cfg, journal)
	if errors.Is(err, context.Canceled) {
		log.Info("target daemon stopped")
		return nil
	}
	return err
}

func daemonPublisher() target.Publisher {
	bind := env("WEPWAWET_TAILNET_IP", "")
	dir := env("WEPWAWET_CADDY_DIR", "/var/lib/caddy/wepwawet")
	admin := env("WEPWAWET_CADDY_ADMIN", "unix//var/lib/caddy/admin.sock")
	if bind == "" {
		return target.Publisher{AdminAddress: admin}
	}
	reload := caddyReloadCmd(env("WEPWAWET_CADDY_CONFIG", "/etc/caddy/Caddyfile"), admin)
	return target.Publisher{
		Issuer:          nil, // filled after the mTLS client exists; see target.Run
		AdminAddress:    admin,
		BindIP:          bind,
		PublicBind:      addressList(env("WEPWAWET_PUBLIC_BIND", "")),
		CaddyDir:        dir,
		Reload:          func() error { return reload(context.Background()) },
		ReloadPublicTLS: reload,
	}
}

// addressList reads a comma-separated address list from one environment value.
func addressList(value string) []string {
	var out []string
	for _, entry := range strings.Split(value, ",") {
		if entry = strings.TrimSpace(entry); entry != "" {
			out = append(out, entry)
		}
	}
	return out
}

func caddyReloadCmd(config, address string) func(context.Context) error {
	return func(ctx context.Context) error {
		ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
		defer cancel()
		cmd := exec.CommandContext(ctx, target.CaddyExecutable(), "reload",
			"--config", config, "--force", "--address", address)
		out, err := cmd.CombinedOutput()
		if err != nil {
			return fmt.Errorf("%s: %s", err, bytes.TrimSpace(out))
		}
		return nil
	}
}

func runTargetAddress(args []string, stdout io.Writer) error {
	flags := flag.NewFlagSet("target address", flag.ContinueOnError)
	id := flags.String("id", "", "target identity")
	address := flags.String("address", "", "private Tailnet IPv4")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if err := identity.RequireTargetID(*id); err != nil {
		return err
	}
	if strings.TrimSpace(*address) == "" {
		return errors.New("--address is required")
	}
	database, err := openStore()
	if err != nil {
		return err
	}
	defer database.Close()
	if err := database.SetAddress(*id, *address); err != nil {
		return err
	}
	fmt.Fprintf(stdout, "target=%s address=%s\n", *id, *address)
	return nil
}

func runTargetIngress(args []string, stdout io.Writer) error {
	flags := flag.NewFlagSet("target ingress", flag.ContinueOnError)
	id := flags.String("id", "", "target identity")
	ipv4 := flags.String("ipv4", "", "public ingress IPv4")
	ipv6 := flags.String("ipv6", "", "public ingress IPv6")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if err := identity.RequireTargetID(*id); err != nil {
		return err
	}
	database, err := openStore()
	if err != nil {
		return err
	}
	defer database.Close()
	if err := database.SetPublicIngress(*id, *ipv4, *ipv6); err != nil {
		return err
	}
	fmt.Fprintf(stdout, "target=%s public_ipv4=%s public_ipv6=%s\n", *id, *ipv4, *ipv6)
	return nil
}

func runTargetM2MRange(args []string, stdout io.Writer) error {
	flags := flag.NewFlagSet("target m2m-range", flag.ContinueOnError)
	id := flags.String("id", "", "target identity")
	minPort := flags.Int("min", 0, "first fleet service-grant listener port")
	maxPort := flags.Int("max", 0, "last fleet service-grant listener port")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if err := identity.RequireTargetID(*id); err != nil {
		return err
	}
	if *minPort < 1024 || *maxPort > 65535 || *minPort > *maxPort {
		return errors.New("M2M port range must be within 1024-65535")
	}
	database, err := openStore()
	if err != nil {
		return err
	}
	defer database.Close()
	tgt, err := database.TargetByID(*id)
	if err != nil {
		return err
	}
	changed := tgt.M2MPortMin != *minPort || tgt.M2MPortMax != *maxPort
	if changed {
		if err := database.SetM2MPortRange(*id, *minPort, *maxPort); err != nil {
			return err
		}
	}
	fmt.Fprintf(stdout, "target=%s m2m_range=%d-%d changed=%t\n", *id, *minPort, *maxPort, changed)
	return nil
}

func runTargetGrant(args []string, stdout io.Writer) error {
	flags := flag.NewFlagSet("target grant", flag.ContinueOnError)
	id := flags.String("id", "", "target identity")
	capability := flags.String("capability", "", "approved capability to add")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if err := identity.RequireTargetID(*id); err != nil {
		return err
	}
	if strings.TrimSpace(*capability) == "" {
		return errors.New("--capability is required")
	}
	database, err := openStore()
	if err != nil {
		return err
	}
	defer database.Close()
	if err := database.AddCapability(*id, *capability); err != nil {
		return err
	}
	tgt, err := database.TargetByID(*id)
	if err != nil {
		return err
	}
	fmt.Fprintf(stdout, "target=%s capabilities=%s\n", tgt.ID, strings.Join(tgt.Capabilities, ","))
	return nil
}

func runUnit(args []string, stdout io.Writer) error {
	if len(args) == 0 {
		return errors.New("usage: wepwawet unit <activate|restart|volumes|retire|purge|abandon> --deployment <name> --unit <name>")
	}
	if args[0] == "restart" {
		return runUnitRestart(args[1:], stdout)
	}
	if args[0] == "volumes" {
		return runUnitVolumes(args[1:], stdout)
	}
	if args[0] == "retire" {
		return runUnitRetire(args[1:], stdout)
	}
	if args[0] == "purge" {
		return runUnitPurge(args[1:], stdout)
	}
	if args[0] == "abandon" {
		return runUnitAbandon(args[1:], stdout)
	}
	if args[0] != "activate" {
		return errors.New("usage: wepwawet unit <activate|restart|volumes|retire|purge|abandon> --deployment <name> --unit <name>")
	}
	flags := flag.NewFlagSet("unit activate", flag.ContinueOnError)
	deployment := flags.String("deployment", "", "deployment identity")
	unit := flags.String("unit", "", "unit name")
	wait := flags.Bool("wait", false, "wait for the whole activation to reach a terminal state")
	timeout := flags.Duration("timeout", defaultOperationWait, "bound on --wait")
	if err := flags.Parse(args[1:]); err != nil {
		return err
	}
	if flags.NArg() != 0 {
		return errors.New("usage: wepwawet unit activate --deployment <name> --unit <name> [--wait [--timeout <duration>]]")
	}
	if *deployment == "" || *unit == "" {
		return errors.New("both --deployment and --unit are required")
	}
	// Both bounds are checked before anything is queued, so a rejected flag
	// never leaves an activation running that its operator did not see.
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

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()

	service, err := openActivationService(ctx, database)
	if err != nil {
		return err
	}
	outcome, err := service.Activate(ctx, *deployment, *unit)
	if err != nil {
		return err
	}
	if outcome.RunID != "" {
		fmt.Fprintf(stdout, "run=%s ", outcome.RunID)
	}
	fmt.Fprintf(stdout, "operation=%s target=%s type=%s status=%s deployment=%s unit=%s desired_sha=%s%s\n",
		outcome.Operation.ID, outcome.Operation.TargetID, outcome.Operation.Type, outcome.Operation.Status,
		*deployment, *unit, outcome.Bundle.DesiredSHA, generationSuffix(outcome.Bundle))
	if !*wait {
		return nil
	}
	// A fleet run is the durable parent of everything the activation needs, so
	// waiting on it is waiting past the first provider rather than on it.
	identity := outcome.Operation.ID
	if outcome.RunID != "" {
		identity = outcome.RunID
	}
	return waitAndReport(database, stdout, identity, *timeout)
}

func runUnitVolumes(args []string, stdout io.Writer) error {
	flags := flag.NewFlagSet("unit volumes", flag.ContinueOnError)
	deployment := flags.String("deployment", "", "deployment identity")
	unit := flags.String("unit", "", "unit name")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if *deployment == "" || *unit == "" {
		return errors.New("both --deployment and --unit are required")
	}
	database, err := openStore()
	if err != nil {
		return err
	}
	defer database.Close()
	if _, _, err := database.UnitPlacement(*deployment, *unit); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return fmt.Errorf("unit %s/%s is not declared", *deployment, *unit)
		}
		return err
	}
	repo, err := database.RepositoryByDeployment(*deployment)
	if err != nil {
		return err
	}
	coverages, err := database.BackupDeclarations(repo.DeploymentID)
	if err != nil {
		return err
	}
	if len(coverages) == 0 {
		fmt.Fprintln(stdout, "no covered volume")
		return nil
	}
	for _, coverage := range coverages {
		name := target.VolumeName(*deployment, *unit, coverage.SourceVolume)
		labels := target.VolumeLabels(*deployment, *unit, coverage.SourceVolume, coverage.ID)
		fmt.Fprintf(stdout, "volume=%s", name)
		keys := make([]string, 0, len(labels))
		for key := range labels {
			keys = append(keys, key)
		}
		sort.Strings(keys)
		for _, key := range keys {
			fmt.Fprintf(stdout, " %s=%s", key, labels[key])
		}
		fmt.Fprintln(stdout)
	}
	return nil
}

func runUnitRetire(args []string, stdout io.Writer) error {
	flags := flag.NewFlagSet("unit retire", flag.ContinueOnError)
	deployment := flags.String("deployment", "", "deployment identity")
	unit := flags.String("unit", "", "unit name")
	abandon := flags.Bool("abandon", false, "retire from the last live bundle after the attached forge project was deleted")
	confirm := flags.String("confirm", "", "exact deployment/unit identity required with --abandon")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if *deployment == "" || *unit == "" {
		return errors.New("both --deployment and --unit are required")
	}
	identity := *deployment + "/" + *unit
	if *abandon && *confirm != identity {
		return fmt.Errorf("abandonment confirmation required: --confirm %s", identity)
	}
	database, err := openStore()
	if err != nil {
		return err
	}
	defer database.Close()
	placed, _, err := database.UnitPlacement(*deployment, *unit)
	if err != nil {
		return err
	}
	if placed.Freeze != nil {
		return fmt.Errorf("unit %s is frozen at revision %s (%s): %w",
			identity, placed.Freeze.Revision, placed.Freeze.Reason, store.ErrUnitFrozen)
	}
	if *abandon && placed.RetiredAt.Valid {
		fmt.Fprintf(stdout, "deployment=%s unit=%s target=%s state=retired replayed=true\n",
			*deployment, *unit, placed.Target)
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	service, err := openActivationService(ctx, database)
	if err != nil {
		return err
	}
	var lifecycle target.Lifecycle
	if *abandon {
		placed, lifecycle, err = prepareAbandonedLifecycle(ctx, service, *deployment, *unit)
	} else {
		placed, lifecycle, err = prepareLifecycle(ctx, service, *deployment, *unit, target.OpRetire)
	}
	if err != nil {
		return err
	}
	if err := refuseProviderRetirement(database, *deployment, *unit, placed.Target); err != nil {
		return err
	}
	if !*abandon && placed.State != store.UnitRetired {
		return fmt.Errorf("unit %s/%s is desired %s; commit state: retired first", *deployment, *unit, placed.State)
	}
	if placed.RetiredAt.Valid {
		fmt.Fprintf(stdout, "deployment=%s unit=%s target=%s state=retired replayed=true\n",
			*deployment, *unit, placed.Target)
		return nil
	}
	if run, err := service.QueueFleetRetirement(ctx, *deployment, *unit, placed.Target, lifecycle); err != nil {
		return err
	} else if run.ID != "" {
		fmt.Fprintf(stdout, "run=%s operation=%s target=%s type=%s status=queued deployment=%s unit=%s desired_sha=%s\n",
			run.ID, run.OperationID, run.TargetID, target.OpRetire, *deployment, *unit, run.DesiredSHA)
		return nil
	}
	queued, err := queueLifecycle(database, placed.Target, target.OpRetire, lifecycle)
	if err != nil {
		return err
	}
	fmt.Fprintf(stdout, "operation=%s target=%s type=%s status=%s deployment=%s unit=%s\n",
		queued.ID, queued.TargetID, queued.Type, queued.Status, *deployment, *unit)
	return nil
}

func runUnitPurge(args []string, stdout io.Writer) error {
	flags := flag.NewFlagSet("unit purge", flag.ContinueOnError)
	deployment := flags.String("deployment", "", "deployment identity")
	unit := flags.String("unit", "", "unit name")
	confirm := flags.String("confirm", "", "exact deployment/unit identity to purge")
	retainVolumes := flags.Bool("retain-volumes", false, "release Wepwawet ownership while leaving named Docker volumes intact")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if *deployment == "" || *unit == "" {
		return errors.New("both --deployment and --unit are required")
	}
	identity := *deployment + "/" + *unit
	if *confirm != identity {
		return fmt.Errorf("destructive confirmation required: --confirm %s", identity)
	}
	database, err := openStore()
	if err != nil {
		return err
	}
	defer database.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	var placed store.Unit
	var lifecycle target.Lifecycle
	if *retainVolumes {
		placed, lifecycle, err = prepareRetainedVolumePurge(database, *deployment, *unit)
	} else {
		service, openErr := openActivationService(ctx, database)
		if openErr != nil {
			return openErr
		}
		placed, lifecycle, err = prepareLifecycle(ctx, service, *deployment, *unit, target.OpPurge)
	}
	if err != nil {
		return err
	}
	if err := refuseProviderRetirement(database, *deployment, *unit, placed.Target); err != nil {
		return err
	}
	switch {
	case placed.State != store.UnitRetired:
		return fmt.Errorf("unit %s is not desired retired", identity)
	case !placed.RetiredAt.Valid:
		return fmt.Errorf("unit %s has not completed retirement", identity)
	case !placed.Stateless && !*retainVolumes:
		// Durable volume purge is separate explicit lifecycle work. A unit
		// whose only state is logical databases is a different case: dropping
		// them is exactly what this capability makes purge do.
		return fmt.Errorf("unit %s holds durable volumes; inspect them, then repeat with --retain-volumes", identity)
	case placed.PurgedAt.Valid:
		fmt.Fprintf(stdout, "deployment=%s unit=%s target=%s state=purged replayed=true\n",
			*deployment, *unit, placed.Target)
		return nil
	}
	// Read the identities for the operator summary. Queueing the purge owns
	// their removal from the catalog in the same transaction as the operation.
	held, err := database.ConsumerDatabasesOf(*deployment, *unit)
	if err != nil {
		return err
	}
	queued, err := queueLifecycle(database, placed.Target, target.OpPurge, lifecycle)
	if err != nil {
		return err
	}
	data := "none"
	if *retainVolumes {
		data = "volumes-retained"
	}
	if len(held) > 0 {
		if *retainVolumes {
			data += fmt.Sprintf(",databases=%d", len(held))
		} else {
			data = fmt.Sprintf("databases=%d", len(held))
		}
	}
	fmt.Fprintf(stdout, "operation=%s target=%s type=%s status=%s deployment=%s unit=%s data=%s\n",
		queued.ID, queued.TargetID, queued.Type, queued.Status, *deployment, *unit, data)
	return nil
}

// runUnitAbandon completes a retired unit whose machine is gone, where neither
// unit retire nor unit purge can ever run.
func runUnitAbandon(args []string, stdout io.Writer) error {
	flags := flag.NewFlagSet("unit abandon", flag.ContinueOnError)
	deployment := flags.String("deployment", "", "deployment identity")
	unit := flags.String("unit", "", "unit name")
	confirm := flags.String("confirm", "", "exact deployment/unit identity whose host is permanently gone")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if *deployment == "" || *unit == "" {
		return errors.New("both --deployment and --unit are required")
	}
	if identity := *deployment + "/" + *unit; *confirm != identity {
		return fmt.Errorf("abandonment confirmation required: --confirm %s", identity)
	}
	database, err := openStore()
	if err != nil {
		return err
	}
	defer database.Close()
	placed, _, err := database.UnitPlacement(*deployment, *unit)
	if err != nil {
		return err
	}
	if !placed.PurgedAt.Valid {
		if err := refuseProviderRetirement(database, *deployment, *unit, placed.Target); err != nil {
			return err
		}
	}
	abandoned, err := database.AbandonUnit(*deployment, *unit)
	if err != nil {
		return err
	}
	cleanup := "pending"
	if abandoned.Settled {
		cleanup = "settled"
	}
	if abandoned.Replayed {
		fmt.Fprintf(stdout, "deployment=%s unit=%s target=%s state=purged replayed=true cleanup=%s\n",
			*deployment, *unit, abandoned.TargetID, cleanup)
		return nil
	}
	data := "none"
	if !abandoned.Stateless {
		data = "volumes-left-on-host"
	}
	fmt.Fprintf(stdout, "deployment=%s unit=%s target=%s state=purged cleanup=%s routes=%s databases=%s dropped_operations=%d data=%s secrets=retained\n",
		*deployment, *unit, abandoned.TargetID, cleanup, listOrNone(abandoned.Routes),
		listOrNone(abandoned.Databases), len(abandoned.DroppedOperations), data)
	return nil
}

// refuseProviderRetirement keeps a shared database runtime from retiring or
// purging while consumer databases on its target are unpurged. The refusal
// names the retained logical identities value-free, and the target repeats the
// check against the live cluster, so neither a lost nor a stale record can
// authorize destroying a database.
func refuseProviderRetirement(database *store.Store, deployment, unit, targetID string) error {
	declarations, err := database.SecretDeclarationsOfDeployment(deployment)
	if err != nil {
		return err
	}
	provider := false
	for _, declaration := range declarations {
		if declaration.DatabaseMode() != "" {
			provider = true
		}
	}
	if !provider {
		return nil
	}
	held, err := database.ConsumerDatabasesOnTarget(targetID)
	if err != nil {
		return err
	}
	var retained []string
	for _, record := range held {
		if record.Deployment == deployment && record.Unit == unit {
			continue
		}
		retained = append(retained, fmt.Sprintf("%s/%s/%s", record.Deployment, record.Unit, record.Alias))
	}
	if len(retained) == 0 {
		return nil
	}
	return fmt.Errorf("the database provider %s/%s still serves unpurged consumer databases on %s: %s",
		deployment, unit, targetID, strings.Join(retained, " "))
}

func prepareLifecycle(ctx context.Context, service *activation.Service, deployment, unit, operation string) (store.Unit, target.Lifecycle, error) {
	database := service.Store
	placed, desiredSHA, err := database.UnitPlacement(deployment, unit)
	if err != nil {
		return store.Unit{}, target.Lifecycle{}, err
	}
	capability := unitRuntimeCapability(placed)
	allowed, err := database.TargetHasCapability(placed.Target, capability)
	if err != nil {
		return store.Unit{}, target.Lifecycle{}, err
	}
	if !allowed {
		return store.Unit{}, target.Lifecycle{}, fmt.Errorf("target %s is not approved for %s", placed.Target, capability)
	}
	forgeClient := service.Forge
	repository, err := database.RepositoryByDeployment(deployment)
	if err != nil {
		return store.Unit{}, target.Lifecycle{}, err
	}
	cleanupSHA := desiredSHA
	if operation == target.OpRetire && placed.LiveSHA.Valid {
		cleanupSHA = placed.LiveSHA.String
	}
	if operation == target.OpPurge && placed.RetiredSHA.Valid {
		cleanupSHA = placed.RetiredSHA.String
	}
	document, err := forgeClient.File(ctx, repository.ProjectID, cleanupSHA, contract.DocumentName)
	if err != nil {
		return store.Unit{}, target.Lifecycle{}, fmt.Errorf("fetch %s at %s: %w", contract.DocumentName, cleanupSHA, err)
	}
	var compiled target.Bundle
	if placed.Runtime == "host-application" {
		compiled, err = bundle.CompileHostApplication(ctx, document, deployment, unit, cleanupSHA)
	} else {
		compiled, err = bundle.Compile(ctx, document, deployment, unit, cleanupSHA)
	}
	if err != nil {
		return store.Unit{}, target.Lifecycle{}, err
	}
	if compiled.HostApplication == nil {
		declarations, err := database.SecretDeclarationsOfDeployment(deployment)
		if err != nil {
			return store.Unit{}, target.Lifecycle{}, err
		}
		if err := activation.EnrichIAM(database, declarations, &compiled); err != nil {
			return store.Unit{}, target.Lifecycle{}, err
		}
	}
	lifecycle, err := lifecycleFromBundle(database, compiled)
	lifecycle.Executor = placed.Executor
	return placed, lifecycle, err
}

func prepareAbandonedLifecycle(ctx context.Context, service *activation.Service, deployment, unit string) (store.Unit, target.Lifecycle, error) {
	database := service.Store
	placed, _, err := database.UnitPlacement(deployment, unit)
	if err != nil {
		return store.Unit{}, target.Lifecycle{}, err
	}
	capability := unitRuntimeCapability(placed)
	allowed, err := database.TargetHasCapability(placed.Target, capability)
	if err != nil {
		return store.Unit{}, target.Lifecycle{}, err
	}
	if !allowed {
		return store.Unit{}, target.Lifecycle{}, fmt.Errorf("target %s is not approved for %s", placed.Target, capability)
	}
	repository, err := database.RepositoryByDeployment(deployment)
	if err != nil {
		return store.Unit{}, target.Lifecycle{}, err
	}
	forgeClient := service.Forge
	if _, err := forgeClient.ProjectID(ctx, repository.ProjectPath); err == nil {
		return store.Unit{}, target.Lifecycle{}, fmt.Errorf("forge project %s still exists; retire it through desired state", repository.ProjectPath)
	} else if !errors.Is(err, forge.ErrNotFound) {
		return store.Unit{}, target.Lifecycle{}, fmt.Errorf("resolve forge project %s: %w", repository.ProjectPath, err)
	}
	if _, err := forgeClient.DefaultBranch(ctx, repository.ProjectID); err == nil {
		return store.Unit{}, target.Lifecycle{}, fmt.Errorf("forge project id %d still exists; repair its recorded path before retirement", repository.ProjectID)
	} else if !errors.Is(err, forge.ErrNotFound) {
		return store.Unit{}, target.Lifecycle{}, fmt.Errorf("resolve forge project id %d: %w", repository.ProjectID, err)
	}
	payload, err := database.LiveActivationPayload(deployment, unit)
	if errors.Is(err, store.ErrNotFound) {
		return store.Unit{}, target.Lifecycle{}, fmt.Errorf("unit %s/%s has no successful live activation to clean up", deployment, unit)
	} else if err != nil {
		return store.Unit{}, target.Lifecycle{}, err
	}
	var compiled target.Bundle
	if err := json.Unmarshal([]byte(payload), &compiled); err != nil {
		return store.Unit{}, target.Lifecycle{}, fmt.Errorf("decode last live activation: %w", err)
	}
	lifecycle, err := lifecycleFromBundle(database, compiled)
	if err != nil {
		return store.Unit{}, target.Lifecycle{}, err
	}
	lifecycle.Executor = placed.Executor
	lifecycle.Abandon = true
	return placed, lifecycle, nil
}

func unitRuntimeCapability(placed store.Unit) string {
	if placed.Runtime == "host-application" {
		return "caddy"
	}
	return "compose"
}

func prepareRetainedVolumePurge(database *store.Store, deployment, unit string) (store.Unit, target.Lifecycle, error) {
	placed, _, err := database.UnitPlacement(deployment, unit)
	if err != nil {
		return store.Unit{}, target.Lifecycle{}, err
	}
	allowed, err := database.TargetHasCapability(placed.Target, "compose")
	if err != nil {
		return store.Unit{}, target.Lifecycle{}, err
	}
	if !allowed {
		return store.Unit{}, target.Lifecycle{}, fmt.Errorf("target %s is not approved for compose", placed.Target)
	}
	payload, err := database.SuccessfulRetirementPayload(deployment, unit)
	if errors.Is(err, store.ErrNotFound) {
		return store.Unit{}, target.Lifecycle{}, fmt.Errorf("unit %s/%s has no successful retirement to purge", deployment, unit)
	} else if err != nil {
		return store.Unit{}, target.Lifecycle{}, err
	}
	var lifecycle target.Lifecycle
	if err := json.Unmarshal([]byte(payload), &lifecycle); err != nil {
		return store.Unit{}, target.Lifecycle{}, fmt.Errorf("decode successful retirement: %w", err)
	}
	if lifecycle.Deployment != deployment || lifecycle.Unit != unit {
		return store.Unit{}, target.Lifecycle{}, errors.New("successful retirement names another unit")
	}
	lifecycle.Abandon = false
	lifecycle.RetainVolumes = true
	return placed, lifecycle, nil
}

func lifecycleFromBundle(database *store.Store, compiled target.Bundle) (target.Lifecycle, error) {
	var clients []string
	for _, binding := range compiled.Secrets {
		// A resource-server binding owns no application, so retirement and
		// purge must leave the client it validates to its own deployment.
		if binding.IsOIDCClient() && !binding.IsResourceServer() {
			clients = append(clients, binding.Secret)
		}
	}
	var serviceGrants []string
	grants, err := database.WorkloadGrants(compiled.Deployment)
	if err != nil {
		return target.Lifecycle{}, err
	}
	for _, grant := range grants {
		if (grant.ConsumerDeployment == compiled.Deployment && grant.ConsumerUnit == compiled.Unit) ||
			(grant.ProducerDeployment == compiled.Deployment && grant.ProviderUnit == compiled.Unit) {
			serviceGrants = append(serviceGrants, grant.ID)
		}
	}
	databaseProvider := ""
	if compiled.HostApplication == nil {
		databaseProvider = databaseProviderService(database, compiled.Deployment)
	}
	return target.Lifecycle{
		Deployment: compiled.Deployment, Unit: compiled.Unit,
		RouteHosts: compiled.RouteHosts(), PublicationHosts: compiled.PublicationHosts(),
		DatabaseProvider: databaseProvider,
		IAM:              compiled.IAM,
		OIDCClients:      clients,
		ServiceGrants:    serviceGrants,
	}, nil
}

// databaseProviderService names a deployment's own SQL service when it exports
// a database issuer capability, so its retirement and purge check the live
// cluster for consumer databases before removing anything.
func databaseProviderService(database *store.Store, deployment string) string {
	declarations, err := database.SecretDeclarationsOfDeployment(deployment)
	if err != nil {
		return ""
	}
	for _, declaration := range declarations {
		if declaration.DatabaseMode() == "" {
			continue
		}
		service, _, err := contract.ParseEndpointRef(declaration.Endpoint)
		if err == nil {
			return service
		}
	}
	return ""
}

func queueLifecycle(database *store.Store, targetID, operation string, lifecycle target.Lifecycle) (store.Operation, error) {
	payload, err := json.Marshal(lifecycle)
	if err != nil {
		return store.Operation{}, err
	}
	if lifecycle.Executor != "" {
		typ := store.OpHostApplicationRetire
		if operation == target.OpPurge {
			typ = store.OpHostApplicationPurge
		}
		return database.QueueExecutorOperation(targetID, lifecycle.Executor, typ, string(payload))
	}
	return database.QueueOperationPayload(targetID, operation, string(payload))
}

func runSecret(args []string, stdout io.Writer) error {
	if len(args) == 0 {
		return errors.New("usage: wepwawet secret <adopt|adopt-import|rotate> ...")
	}
	switch args[0] {
	case "adopt":
		return runSecretAdopt(args[1:], stdout)
	case "adopt-import":
		return runSecretAdoptImport(args[1:], stdout)
	case "rotate":
		return runSecretRotate(args[1:], stdout)
	default:
		return fmt.Errorf("unknown secret command %q", args[0])
	}
}

func runSecretAdoptImport(args []string, stdout io.Writer) error {
	flags := flag.NewFlagSet("secret adopt-import", flag.ContinueOnError)
	deployment := flags.String("deployment", "", "consumer deployment")
	revision := flags.String("revision", "", "accepted consumer commit")
	alias := flags.String("from", "", "existing unit password import")
	generation := flags.Int("generation", 0, "live producer generation")
	secret := flags.String("secret", "", "private supplied password")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if flags.NArg() != 0 || *deployment == "" || *revision == "" || *alias == "" || *generation <= 0 || *secret == "" {
		return errors.New("secret adopt-import requires --deployment, --revision, --from, --generation and --secret")
	}
	database, err := openStore()
	if err != nil {
		return err
	}
	defer database.Close()
	client, err := openAuthority()
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	err = database.AdoptInstallationImport(*deployment, *revision, *alias, *secret, *generation, func(grant store.Grant) error {
		source := authority.SecretPath(grant.ProducerDeployment, grant.ProducerSecret, grant.ProducerUnit)
		return client.AdoptGeneration(ctx, source, authority.SecretPath(*deployment, *secret, ""), *generation)
	})
	if err != nil {
		return err
	}
	fmt.Fprintf(stdout, "deployment=%s secret=%s version=1 from=%s source_version=%d\n", *deployment, *secret, *alias, *generation)
	return nil
}

// runSecretAdopt initializes an owned secret's first generation from a value
// read on stdin. The value never appears in argv, stdout, status or logs.
func runSecretAdopt(args []string, stdout io.Writer) error {
	flags := flag.NewFlagSet("secret adopt", flag.ContinueOnError)
	deployment := flags.String("deployment", "", "deployment identity")
	secret := flags.String("secret", "", "declared secret id")
	unit := flags.String("unit", "", "unit instance; required for scope: unit")
	global := flags.String("global", "", "platform-owned global secret id")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if *global != "" {
		if *deployment != "" || *secret != "" || *unit != "" {
			return errors.New("--global cannot be combined with --deployment, --secret or --unit")
		}
		return adoptGlobalSecret(*global, stdout)
	}
	if *deployment == "" || *secret == "" {
		return errors.New("usage: wepwawet secret adopt --deployment <name> --secret <id> [--unit <name>] < value")
	}

	value, err := readAdoptedValue(os.Stdin)
	if err != nil {
		return err
	}

	database, err := openStore()
	if err != nil {
		return err
	}
	defer database.Close()

	repository, err := database.RepositoryByDeployment(*deployment)
	if err != nil {
		return err
	}
	revision, err := database.DesiredRevision(repository.DeploymentID)
	if errors.Is(err, store.ErrNotFound) {
		return fmt.Errorf("deployment %s has no accepted desired revision", *deployment)
	}
	if err != nil {
		return err
	}

	client, err := openAuthority()
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()

	forgeClient, err := openForge(ctx, client)
	if err != nil {
		return err
	}
	document, err := forgeClient.File(ctx, repository.ProjectID, revision.CommitSHA, contract.DocumentName)
	if err != nil {
		return fmt.Errorf("fetch %s at %s: %w", contract.DocumentName, revision.CommitSHA, err)
	}
	if _, err := contract.Validate(ctx, document, *deployment); err != nil {
		return err
	}
	spec, err := contract.Decode(document)
	if err != nil {
		return err
	}
	declared, found := spec.Secrets[*secret]
	if !found {
		return fmt.Errorf("secret %s is not declared in the desired revision", *secret)
	}
	if declared.Lifecycle() == contract.SecretRetired {
		return fmt.Errorf("secret %s is retired and cannot receive a first generation", *secret)
	}

	authorityUnit, err := adoptAuthorityUnit(declared.Scope, *unit)
	if err != nil {
		return err
	}
	if authorityUnit != "" {
		if _, ok := spec.Units[authorityUnit]; !ok {
			return fmt.Errorf("unit %q is not declared in the desired revision", authorityUnit)
		}
	}
	path := authority.SecretPath(*deployment, *secret, authorityUnit)
	generation, err := client.Adopt(ctx, path, value)
	if err != nil {
		return fmt.Errorf("adopt %s: %w", *secret, err)
	}
	// Catalog the authority instance immediately so an adopted secret remains
	// discoverable before any unit activates it. unit is the authority selector:
	// empty for deployment scope, unit name for unit scope.
	if err := database.RecordSecretGeneration(repository.DeploymentID, *secret,
		declared.Scope, authorityUnit, generation.Version); err != nil {
		return err
	}

	if authorityUnit != "" {
		fmt.Fprintf(stdout, "deployment=%s secret=%s scope=%s unit=%s version=%d created=%t\n",
			*deployment, *secret, declared.Scope, authorityUnit, generation.Version, generation.Created)
		return nil
	}
	fmt.Fprintf(stdout, "deployment=%s secret=%s scope=%s version=%d created=%t\n",
		*deployment, *secret, declared.Scope, generation.Version, generation.Created)
	return nil
}

func writePlatformSecretStatus(database *store.Store, stdout io.Writer) error {
	ids := append([]string{contract.RegistryPullID}, contract.GlobalSecretIDs...)
	for _, id := range ids {
		platform, err := database.PlatformSecretOf(id)
		if errors.Is(err, store.ErrNotFound) {
			continue
		}
		if err != nil {
			return err
		}
		fmt.Fprintf(stdout, "secret=%s version=%d\n", contract.GlobalIdentity(platform.SecretID), platform.AuthorityVersion)
		if id == contract.RegistryPullID {
			rows, err := database.PlatformSecretTargets(platform.SecretID)
			if err != nil {
				return err
			}
			for _, row := range rows {
				live := "absent"
				if row.LiveVersion.Valid {
					live = strconv.FormatInt(row.LiveVersion.Int64, 10)
				}
				fmt.Fprintf(stdout, "  target=%s live_version=%s\n", row.TargetID, live)
			}
			continue
		}
		bindings, err := database.GlobalSecretBindings(id)
		if err != nil {
			return err
		}
		for _, binding := range bindings {
			live := "absent"
			if binding.LiveVersion.Valid {
				live = strconv.FormatInt(binding.LiveVersion.Int64, 10)
			}
			fmt.Fprintf(stdout, "  deployment=%s unit=%s alias=%s desired_version=%d live_version=%s\n",
				binding.Deployment, binding.Unit, binding.Alias, binding.AuthorityVersion, live)
		}
	}
	return nil
}

func adoptGlobalSecret(id string, stdout io.Writer) error {
	if id != contract.RegistryPullID && !contract.KnownGlobalSecret(id) {
		return fmt.Errorf("unknown platform secret %q", id)
	}
	database, err := openStore()
	if err != nil {
		return err
	}
	defer database.Close()
	if id == contract.RegistryPullID {
		if _, err := database.RegistryCredentialOf(id); err == nil {
			return fmt.Errorf("%s is managed by product repository binding and cannot be adopted manually",
				contract.GlobalIdentity(id))
		} else if !errors.Is(err, store.ErrNotFound) {
			return err
		}
	}
	value, err := readAdoptedValue(os.Stdin)
	if err != nil {
		return err
	}
	if id == contract.RegistryPullID {
		if _, _, err := target.ParseDockerLogin(value); err != nil {
			return err
		}
	}
	client, err := openAuthority()
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	generation, err := client.Adopt(ctx, authority.GlobalSecretPath(id), value)
	if err != nil {
		return fmt.Errorf("adopt %s: %w", contract.GlobalIdentity(id), err)
	}
	if err := database.RecordPlatformSecret(id, generation.Version); err != nil {
		return err
	}
	var busy []string
	if id == contract.RegistryPullID {
		busy, err = queueRegistryAuth(database, id, generation.Version)
	}
	if err != nil {
		return err
	}
	fmt.Fprintf(stdout, "secret=%s version=%d created=%t\n",
		contract.GlobalIdentity(id), generation.Version, generation.Created)
	if len(busy) > 0 {
		fmt.Fprintf(stdout, "busy_consumers=%s\n", strings.Join(busy, ","))
	}
	return nil
}

func rotateGlobalSecret(id string, stdout io.Writer) error {
	if id != contract.RegistryPullID && !contract.KnownGlobalSecret(id) {
		return fmt.Errorf("unknown platform secret %q", id)
	}
	database, err := openStore()
	if err != nil {
		return err
	}
	defer database.Close()
	if id == contract.RegistryPullID {
		if _, err := database.RegistryCredentialOf(id); err == nil {
			return fmt.Errorf("%s is managed by product repository binding and cannot be rotated from an external value",
				contract.GlobalIdentity(id))
		} else if !errors.Is(err, store.ErrNotFound) {
			return err
		}
	}
	value, err := readAdoptedValue(os.Stdin)
	if err != nil {
		return err
	}
	if id == contract.RegistryPullID {
		if _, _, err := target.ParseDockerLogin(value); err != nil {
			return err
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	if id != contract.RegistryPullID {
		return rotateWorkloadGlobalSecret(ctx, database, id, value, stdout)
	}
	current, err := database.PlatformSecretOf(id)
	if errors.Is(err, store.ErrNotFound) {
		return fmt.Errorf("%s has no generation yet; adopt it first", contract.GlobalIdentity(id))
	}
	if err != nil {
		return err
	}
	client, err := openAuthority()
	if err != nil {
		return err
	}
	version, err := client.EnsureRotated(ctx, authority.GlobalSecretPath(id), value,
		current.AuthorityVersion)
	if err != nil {
		return fmt.Errorf("rotate %s: %w", contract.GlobalIdentity(id), err)
	}
	if version != current.AuthorityVersion+1 {
		return fmt.Errorf("rotate %s: authority returned generation %d, want expected generation %d",
			contract.GlobalIdentity(id), version, current.AuthorityVersion+1)
	}
	if err := database.RecordPlatformSecret(id, version); err != nil {
		return err
	}
	var busy []string
	if id == contract.RegistryPullID {
		busy, err = queueRegistryAuth(database, id, version)
	}
	if err != nil {
		return err
	}
	fmt.Fprintf(stdout, "secret=%s from_version=%d to_version=%d\n",
		contract.GlobalIdentity(id), current.AuthorityVersion, version)
	if len(busy) > 0 {
		fmt.Fprintf(stdout, "busy_consumers=%s\n", strings.Join(busy, ","))
	}
	return nil
}

func rotateWorkloadGlobalSecret(ctx context.Context, database *store.Store, id, value string, stdout io.Writer) error {
	var planned store.Rotation
	open, err := database.ListOpenRotations(store.GlobalRotationDeployment)
	if err != nil {
		return err
	}
	for _, rotation := range open {
		if rotation.SecretID == id {
			planned = rotation
			break
		}
	}
	if planned.ID == "" {
		current, err := database.PlatformSecretOf(id)
		if errors.Is(err, store.ErrNotFound) {
			return fmt.Errorf("%s has no generation yet; adopt it first", contract.GlobalIdentity(id))
		}
		if err != nil {
			return err
		}
		consumers, err := database.ActiveGlobalSecretConsumers(id)
		if err != nil {
			return err
		}
		if len(consumers) == 0 {
			client, err := openAuthority()
			if err != nil {
				return err
			}
			version, err := client.EnsureRotated(ctx, authority.GlobalSecretPath(id), value,
				current.AuthorityVersion)
			if err != nil {
				return fmt.Errorf("rotate %s: %w", contract.GlobalIdentity(id), err)
			}
			if version != current.AuthorityVersion+1 {
				return fmt.Errorf("rotate %s: authority returned generation %d, want expected generation %d",
					contract.GlobalIdentity(id), version, current.AuthorityVersion+1)
			}
			if err := database.RecordPlatformSecret(id, version); err != nil {
				return err
			}
			fmt.Fprintf(stdout, "secret=%s from_version=%d to_version=%d participants=0\n",
				contract.GlobalIdentity(id), current.AuthorityVersion, version)
			return nil
		}
		participants := make([]store.RotationParticipantSpec, 0, len(consumers))
		for _, consumer := range consumers {
			if store.HasSecretValues(consumer.Payload) {
				return errors.New("global rotation payload must not carry secret values")
			}
			participants = append(participants, store.RotationParticipantSpec{
				Deployment: consumer.Deployment,
				Unit:       consumer.Unit,
				TargetID:   consumer.TargetID,
				Role:       store.RotationRoleConsumer,
				Payload:    consumer.Payload,
			})
		}
		planned, err = database.PlanSecretRotation(store.GlobalRotationDeployment, id, "",
			current.AuthorityVersion, participants)
		if err != nil {
			return err
		}
	}
	client, err := openAuthority()
	if err != nil {
		return err
	}
	version, err := client.EnsureRotated(ctx, authority.GlobalSecretPath(id), value, planned.FromVersion)
	if err != nil {
		return fmt.Errorf("rotate %s: %w", contract.GlobalIdentity(id), err)
	}
	if version != planned.ToVersion {
		return fmt.Errorf("rotate %s: authority returned generation %d, want planned generation %d",
			contract.GlobalIdentity(id), version, planned.ToVersion)
	}
	rotated, err := database.ActivateRotation(planned.ID)
	if err != nil {
		return err
	}
	fmt.Fprintln(stdout, rotated.Summary())
	return nil
}

func queueRegistryAuth(database *store.Store, secretID string, version int) (busy []string, err error) {
	targets, err := database.ListTargets()
	if err != nil {
		return nil, err
	}
	payload, err := json.Marshal(target.RegistryAuthStep{Secret: secretID, Version: version})
	if err != nil {
		return nil, err
	}
	if store.HasSecretValues(string(payload)) {
		return nil, errors.New("registry auth payload must not carry secret values")
	}
	live, err := database.PlatformSecretTargets(secretID)
	if err != nil {
		return nil, err
	}
	current := map[string]int{}
	for _, row := range live {
		if row.LiveVersion.Valid {
			current[row.TargetID] = int(row.LiveVersion.Int64)
		}
	}
	for _, tgt := range targets {
		if !tgt.EnrolledAt.Valid {
			continue
		}
		allowed, err := database.TargetHasCapability(tgt.ID, "compose")
		if err != nil {
			return nil, err
		}
		if !allowed {
			continue
		}
		if current[tgt.ID] == version {
			continue
		}
		_, err = database.QueueOperationPayload(tgt.ID, target.OpRegistryAuth, string(payload))
		if errors.Is(err, store.ErrBusy) {
			busy = append(busy, tgt.ID)
			continue
		}
		if err != nil {
			return busy, err
		}
	}
	return busy, nil
}

// readAdoptedValue takes the secret from stdin or an equivalent non-logging
// stream. At most one trailing line ending (\n, \r\n, or \r) is stripped so a
// typical pipe does not keep a newline; any remaining CR/LF is rejected because
// the environment sink is single-line. The value is never printed.
func readAdoptedValue(r io.Reader) (string, error) {
	raw, err := io.ReadAll(r)
	if err != nil {
		return "", err
	}
	value := string(raw)
	switch {
	case strings.HasSuffix(value, "\r\n"):
		value = value[:len(value)-2]
	case strings.HasSuffix(value, "\n"), strings.HasSuffix(value, "\r"):
		value = value[:len(value)-1]
	}
	if value == "" {
		return "", errors.New("adopted value on stdin must not be empty")
	}
	if strings.ContainsAny(value, "\n\r") {
		return "", errors.New("adopted value must be a single line")
	}
	return value, nil
}

// adoptAuthorityUnit selects the concrete authority instance for adoption.
func adoptAuthorityUnit(scope, unit string) (string, error) {
	switch scope {
	case contract.ScopeDeployment:
		if unit != "" {
			return "", errors.New("--unit is not used for a deployment-scoped secret")
		}
		return "", nil
	case contract.ScopeUnit:
		if unit == "" {
			return "", errors.New("--unit is required for a unit-scoped secret")
		}
		if err := contract.ValidIdent(unit); err != nil {
			return "", fmt.Errorf("--unit: %w", err)
		}
		return unit, nil
	default:
		return "", fmt.Errorf("secret scope %q is not supported", scope)
	}
}

func runSecretRotate(args []string, stdout io.Writer) error {
	flags := flag.NewFlagSet("secret rotate", flag.ContinueOnError)
	deployment := flags.String("deployment", "", "deployment identity")
	secret := flags.String("secret", "", "declared secret id")
	unit := flags.String("unit", "", "unit for a unit-scoped secret; rejected for deployment scope")
	rotation := flags.String("rotation", "", "resume this durable rotation id")
	global := flags.String("global", "", "platform-owned global secret id")
	valueStdin := flags.Bool("value-stdin", false, "rotate an owned generated password to the single-line value on stdin")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if *valueStdin && (*global != "" || *rotation != "") {
		return errors.New("--value-stdin is used only with --deployment and --secret; rerun that command to continue its rotation")
	}
	if *global != "" {
		if *deployment != "" || *secret != "" || *unit != "" || *rotation != "" {
			return errors.New("--global cannot be combined with --deployment, --secret, --unit or --rotation")
		}
		return rotateGlobalSecret(*global, stdout)
	}

	database, err := openStore()
	if err != nil {
		return err
	}
	defer database.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()

	// Resume continues the same planned generation: authority is observed, not
	// advanced to a third version; non-terminal participants are recompiled.
	if *rotation != "" {
		rot, err := resumeSecretRotation(ctx, database, *rotation)
		if err != nil {
			return err
		}
		fmt.Fprintln(stdout, rot.Summary())
		return nil
	}
	if *deployment == "" || *secret == "" {
		return errors.New("both --deployment and --secret are required (or pass --rotation)")
	}
	if supplied, err := suppliedSecret(database, *deployment, *secret); err != nil {
		return err
	} else if supplied {
		if *unit != "" {
			return errors.New("--unit is not used for a supplied secret")
		}
		if *valueStdin {
			return errors.New("--value-stdin is not used for a supplied secret; its rotation always reads stdin")
		}
		return rotateSuppliedSecret(ctx, database, *deployment, *secret, os.Stdin, stdout)
	}
	if *valueStdin {
		value, err := readAdoptedValue(os.Stdin)
		if err != nil {
			return err
		}
		rot, err := rotateOwnedPasswordToValue(ctx, database, *deployment, *secret, *unit, value)
		if err != nil {
			return err
		}
		fmt.Fprintln(stdout, rot.Summary())
		return nil
	}
	rot, err := startSecretRotation(ctx, database, *deployment, *secret, *unit)
	if err != nil {
		return err
	}
	fmt.Fprintln(stdout, rot.Summary())
	return nil
}

// suppliedSecret reports whether the declared secret is operator-supplied.
// Such a secret never enters the generated rotation path: it has no unit
// participants, and its next generation is exactly the value on stdin.
func suppliedSecret(database *store.Store, deployment, secret string) (bool, error) {
	repository, err := database.RepositoryByDeployment(deployment)
	if err != nil {
		return false, err
	}
	declarations, err := database.SecretDeclarations(repository.DeploymentID)
	if err != nil {
		return false, err
	}
	for _, declared := range declarations {
		if declared.SecretID == secret {
			return declared.Source == store.SecretSourceSupplied, nil
		}
	}
	return false, fmt.Errorf("secret %s is not declared", secret)
}

// rotateSuppliedSecret writes the concealed stdin value as the next authority
// generation and catalogs it. Installations bound to the secret receive it
// through the installation secret controller; nothing is restarted.
func rotateSuppliedSecret(ctx context.Context, database *store.Store, deployment, secret string,
	stdin io.Reader, stdout io.Writer) error {
	value, err := readAdoptedValue(stdin)
	if err != nil {
		return err
	}
	repository, err := database.RepositoryByDeployment(deployment)
	if err != nil {
		return err
	}
	instance, err := database.SecretInstanceOf(repository.DeploymentID, secret, "")
	if errors.Is(err, store.ErrNotFound) {
		return fmt.Errorf("secret %s has no generation yet; adopt it first", secret)
	}
	if err != nil {
		return err
	}
	client, err := openAuthority()
	if err != nil {
		return err
	}
	path := authority.SecretPath(deployment, secret, "")
	version, err := client.EnsureRotated(ctx, path, value, instance.AuthorityVersion)
	if err != nil {
		return fmt.Errorf("rotate %s: %w", secret, err)
	}
	if err := database.RecordSecretGeneration(repository.DeploymentID, secret, instance.Scope, "", version); err != nil {
		return err
	}
	fmt.Fprintf(stdout, "deployment=%s secret=%s from_version=%d to_version=%d\n",
		deployment, secret, instance.AuthorityVersion, version)
	return nil
}

// startSecretRotation builds a durable plan. Deployment-scoped secrets fan out
// to every producer unit and active import consumer. Unit-scoped secrets rotate
// exactly one unit's authority path and catalog row.
func startSecretRotation(ctx context.Context, database *store.Store, deployment, secret, unitFlag string) (store.Rotation, error) {
	repository, declared, err := rotatableDeclaration(database, deployment, secret)
	if err != nil {
		return store.Rotation{}, err
	}
	from, authUnit, participants, err := planRotationParticipants(ctx, database, repository, declared, unitFlag)
	if err != nil {
		return store.Rotation{}, err
	}
	if dynamicDatabaseRotation(declared) {
		if from, err = dynamicRotationBase(database, deployment, secret, from, participants); err != nil {
			return store.Rotation{}, err
		}
	}
	path := authority.SecretPath(deployment, secret, authUnit)

	planned, err := database.PlanSecretRotation(deployment, secret, authUnit, from, participants)
	if err != nil {
		return store.Rotation{}, err
	}
	if issuedIAMRotation(declared) {
		if err := bumpIssuedRotation(database, deployment, secret, declared, planned); err != nil {
			return store.Rotation{}, fmt.Errorf("rotate %s: %w", secret, err)
		}
	} else if dynamicDatabaseRotation(declared) {
		if err := bumpDynamicDatabaseRotation(database, deployment, secret, planned); err != nil {
			return store.Rotation{}, fmt.Errorf("rotate %s: %w", secret, err)
		}
	} else {
		client, err := openAuthority()
		if err != nil {
			return store.Rotation{}, err
		}
		if err := ensureRotationGeneration(ctx, client, path, planned.FromVersion, planned.ToVersion); err != nil {
			return store.Rotation{}, fmt.Errorf("rotate %s: %w", secret, err)
		}
	}
	return database.ActivateRotation(planned.ID)
}

// rotatableDeclaration resolves an active declared secret that holds a
// credential of its own to rotate.
func rotatableDeclaration(database *store.Store, deployment, secret string) (store.Repository, store.SecretDeclaration, error) {
	repository, err := database.RepositoryByDeployment(deployment)
	if err != nil {
		return store.Repository{}, store.SecretDeclaration{}, err
	}
	declarations, err := database.SecretDeclarations(repository.DeploymentID)
	if err != nil {
		return store.Repository{}, store.SecretDeclaration{}, err
	}
	var declared store.SecretDeclaration
	for _, item := range declarations {
		if item.SecretID == secret {
			declared = item
			break
		}
	}
	switch {
	case declared.SecretID == "":
		return repository, declared, fmt.Errorf("secret %s is not declared", secret)
	case declared.IsResourceServer():
		return repository, declared, fmt.Errorf("secret %s validates an existing client and holds no credential to rotate", secret)
	case declared.Source == store.SecretSourceImport && declared.Type != store.SecretTypeOIDCClient:
		return repository, declared, fmt.Errorf("secret %s is an import; rotate the producer export", secret)
	case declared.State != store.SecretActive:
		return repository, declared, fmt.Errorf("secret %s is %s and cannot be rotated", secret, declared.State)
	}
	return repository, declared, nil
}

// planRotationParticipants reads the current generation of the rotated
// authority instance and compiles every participant before the authority is
// touched. It returns the authority unit, empty for deployment scope.
func planRotationParticipants(ctx context.Context, database *store.Store, repository store.Repository,
	declared store.SecretDeclaration, unitFlag string) (int, string, []store.RotationParticipantSpec, error) {
	deployment, secret := repository.Deployment, declared.SecretID
	switch declared.Scope {
	case store.ScopeUnit:
		unit, err := resolveRotationUnit(database, deployment, unitFlag)
		if err != nil {
			return 0, "", nil, err
		}
		instance, err := database.SecretInstanceOf(repository.DeploymentID, secret, unit)
		if errors.Is(err, store.ErrNotFound) {
			return 0, "", nil, fmt.Errorf("secret %s has no generation yet on unit %s; activate first", secret, unit)
		}
		if err != nil {
			return 0, "", nil, err
		}
		participants, _, err := planUnitScopedParticipants(ctx, database, deployment, secret, unit)
		if err != nil {
			return 0, "", nil, err
		}
		return instance.AuthorityVersion, unit, participants, nil
	case store.ScopeDeployment:
		if unitFlag != "" {
			return 0, "", nil, errors.New("--unit is not used for a deployment-scoped secret")
		}
		from, err := database.SecretAuthorityVersion(repository.DeploymentID, secret)
		if err != nil && issuedIAMRotation(declared) {
			from, err = 1, nil
		}
		if err != nil {
			return 0, "", nil, fmt.Errorf("secret %s has no generation yet; activate a unit first", secret)
		}
		participants, _, err := planDeploymentScopedParticipants(ctx, database, deployment, secret)
		if err != nil {
			return 0, "", nil, err
		}
		return from, "", participants, nil
	default:
		return 0, "", nil, fmt.Errorf("secret scope %q is not supported", declared.Scope)
	}
}

// rotateOwnedPasswordToValue advances an owned generated password to an
// operator-supplied value through the ordinary durable rotation. The plan
// records its supplied mode before the authority is written, so a resume can
// never replace the value with a generated one. Rerunning continues the open
// plan: EnsureRotated writes the value, or recognizes that an interrupted run
// already wrote exactly it.
func rotateOwnedPasswordToValue(ctx context.Context, database *store.Store,
	deployment, secret, unitFlag, value string) (store.Rotation, error) {
	repository, declared, err := rotatableDeclaration(database, deployment, secret)
	if err != nil {
		return store.Rotation{}, err
	}
	if declared.Source != store.SecretSourceGenerated || declared.Issuer != "" ||
		(declared.Type != "" && declared.Type != store.SecretTypePassword) {
		return store.Rotation{}, fmt.Errorf("secret %s is not a generated password; --value-stdin replaces only an owned generated password", secret)
	}
	open, err := database.ListOpenRotations(deployment)
	if err != nil {
		return store.Rotation{}, err
	}
	var planned store.Rotation
	for _, rotation := range open {
		if rotation.SecretID == secret {
			planned = rotation
			break
		}
	}
	continued := planned.ID != ""
	if continued {
		if !planned.SuppliedValue {
			return store.Rotation{}, fmt.Errorf("rotation %s of secret %s generates its value; resume it with --rotation %s",
				planned.ID, secret, planned.ID)
		}
		unit := ""
		if declared.Scope == store.ScopeUnit {
			if unit, err = resolveRotationUnit(database, deployment, unitFlag); err != nil {
				return store.Rotation{}, err
			}
		} else if unitFlag != "" {
			return store.Rotation{}, errors.New("--unit is not used for a deployment-scoped secret")
		}
		if unit != planned.AuthorityUnit {
			return store.Rotation{}, fmt.Errorf("rotation %s replaces unit %q; finish it before rotating unit %q",
				planned.ID, planned.AuthorityUnit, unit)
		}
	} else {
		from, unit, participants, err := planRotationParticipants(ctx, database, repository, declared, unitFlag)
		if err != nil {
			return store.Rotation{}, err
		}
		if planned, err = database.PlanSuppliedValueRotation(deployment, secret, unit, from, participants); err != nil {
			return store.Rotation{}, err
		}
	}

	client, err := openAuthority()
	if err != nil {
		return store.Rotation{}, err
	}
	version, err := client.EnsureRotated(ctx, authority.SecretPath(deployment, secret, planned.AuthorityUnit),
		value, planned.FromVersion)
	if err != nil {
		return store.Rotation{}, fmt.Errorf("rotate %s: %w", secret, err)
	}
	if version != planned.ToVersion {
		return store.Rotation{}, fmt.Errorf("rotate %s: authority returned generation %d, want planned generation %d",
			secret, version, planned.ToVersion)
	}
	if continued {
		// An older plan may carry stale participant payloads; resume recompiles
		// them against current desired state.
		return resumeSecretRotation(ctx, database, planned.ID)
	}
	return database.ActivateRotation(planned.ID)
}

func issuedIAMRotation(declared store.SecretDeclaration) bool {
	if declared.Type == store.SecretTypeOIDCClient {
		return true
	}
	return declared.Type == store.SecretTypePassword && declared.Issuer == contract.IssuerOIDC
}

func dynamicDatabaseRotation(declared store.SecretDeclaration) bool {
	return declared.DatabaseMode() == store.DatabaseModeDynamic
}

// producerDynamicBindings returns the bindings of one participant payload that
// lease the producer's dynamic database export.
func producerDynamicBindings(deployment, unit, payload, producerDeployment, producerSecret string) ([]target.SecretBinding, error) {
	var bundle target.Bundle
	if err := json.Unmarshal([]byte(payload), &bundle); err != nil {
		return nil, fmt.Errorf("participant %s/%s payload: %w", deployment, unit, err)
	}
	var bindings []target.SecretBinding
	for _, binding := range bundle.Secrets {
		if binding.AuthorityDeployment == producerDeployment && binding.AuthoritySecret == producerSecret &&
			binding.IsDatabaseCredentials() && binding.DatabaseMode == target.DatabaseModeDynamic {
			bindings = append(bindings, binding)
		}
	}
	return bindings, nil
}

// dynamicRotationBase plans a dynamic database rotation from the highest
// current generation among the producer and its participating leases. Leases
// are replaced before expiry independently of the producer, so they can be
// ahead of it; planning from the producer alone would leave them ahead of the
// planned generation, and the rotation would fail after advancing others.
func dynamicRotationBase(database *store.Store, producerDeployment, producerSecret string,
	from int, participants []store.RotationParticipantSpec) (int, error) {
	for _, participant := range participants {
		bindings, err := producerDynamicBindings(participant.Deployment, participant.Unit, participant.Payload,
			producerDeployment, producerSecret)
		if err != nil {
			return 0, err
		}
		for _, binding := range bindings {
			generation, err := database.LeaseGeneration(participant.Deployment, participant.Unit,
				binding.Secret, binding.Service)
			if err != nil {
				return 0, err
			}
			from = max(from, generation)
		}
	}
	return from, nil
}

// bumpDynamicDatabaseRotation advances every per-service consumer lease in
// the durable plan. The database issuer keeps these generations in the
// catalog, not in an OpenBao KV value, so manual rotation must not use the
// generated-secret authority path.
func bumpDynamicDatabaseRotation(database *store.Store, producerDeployment, producerSecret string, planned store.Rotation) error {
	for _, participant := range planned.Participants {
		if participant.Status == store.ParticipantSucceeded || participant.Status == store.ParticipantSkipped {
			continue
		}
		bindings, err := producerDynamicBindings(participant.Deployment, participant.Unit, participant.Payload,
			producerDeployment, producerSecret)
		if err != nil {
			return err
		}
		for _, binding := range bindings {
			generation, err := database.ConvergeLeaseGeneration(participant.Deployment, participant.Unit,
				binding.Secret, binding.Service, planned.ToVersion)
			if err != nil {
				return err
			}
			if generation != planned.ToVersion {
				return fmt.Errorf("participant %s/%s secret %s service %s is at generation %d, ahead of planned generation %d",
					participant.Deployment, participant.Unit, binding.Secret, binding.Service,
					generation, planned.ToVersion)
			}
		}
	}
	return nil
}

func bumpIssuedRotation(database *store.Store, deployment, secret string, declared store.SecretDeclaration, planned store.Rotation) error {
	type resolvedParticipant struct {
		deployment   string
		unit         string
		alias        string
		scope        string
		deploymentID int64
	}
	activeConsumers := map[string]bool{}
	if declared.Source != store.SecretSourceImport {
		var err error
		consumers, err := database.ImportConsumers(deployment, secret, "")
		if err != nil {
			return err
		}
		for _, consumer := range consumers {
			activeConsumers[consumer.Deployment+"\x00"+consumer.Unit+"\x00"+consumer.Alias] = true
		}
	}
	resolved := make([]resolvedParticipant, 0, len(planned.Participants))
	for _, participant := range planned.Participants {
		if participant.Status == store.ParticipantSucceeded || participant.Status == store.ParticipantSkipped {
			continue
		}
		alias, scope, err := issuedParticipantBinding(participant, deployment, secret, declared.Source)
		if err != nil {
			return err
		}
		if participant.Role == store.RotationRoleConsumer && declared.Source != store.SecretSourceImport &&
			!activeConsumers[participant.Deployment+"\x00"+participant.Unit+"\x00"+alias] {
			// A retired or suspended import is left for ActivateRotation to skip;
			// it must not gain a fresh generation under either its old alias or a
			// producer-id fallback.
			continue
		}
		repository, err := database.RepositoryByDeployment(participant.Deployment)
		if err != nil {
			return fmt.Errorf("resolve participant deployment %s: %w", participant.Deployment, err)
		}
		resolved = append(resolved, resolvedParticipant{
			deployment: participant.Deployment, unit: participant.Unit, alias: alias, scope: scope,
			deploymentID: repository.DeploymentID,
		})
	}
	// Resolve the whole durable plan before mutating any generation. In
	// particular, a missing consumer must never be recorded under the producer's
	// deployment id as a fallback.
	for _, participant := range resolved {
		gen, err := database.EnsureIssuedGeneration(participant.deployment, participant.unit,
			participant.alias, declared.RotationInterval)
		if err != nil {
			return err
		}
		gen, err = database.ConvergeIssuedGeneration(participant.deployment, participant.unit,
			participant.alias, planned.ToVersion)
		if err != nil {
			return err
		}
		if gen != planned.ToVersion {
			return fmt.Errorf("participant %s/%s secret %s is at generation %d, ahead of planned generation %d",
				participant.deployment, participant.unit, participant.alias, gen, planned.ToVersion)
		}
		if err := database.RecordSecretGeneration(participant.deploymentID, participant.alias,
			participant.scope, participant.unit, gen); err != nil {
			return err
		}
	}
	return nil
}

func issuedParticipantBinding(participant store.RotationParticipant, producerDeployment,
	producerSecret, producerSource string) (string, string, error) {
	var bundle target.Bundle
	if err := json.Unmarshal([]byte(participant.Payload), &bundle); err != nil {
		return "", "", fmt.Errorf("participant %s/%s payload: %w",
			participant.Deployment, participant.Unit, err)
	}
	for _, binding := range bundle.Secrets {
		matches := participant.Role == store.RotationRoleProducer &&
			binding.Secret == producerSecret && binding.AuthorityDeployment == ""
		if participant.Role == store.RotationRoleConsumer {
			matches = binding.AuthorityDeployment == producerDeployment &&
				binding.AuthoritySecret == producerSecret
			if producerSource == store.SecretSourceImport && binding.Secret == producerSecret {
				matches = true
			}
		}
		if !matches {
			continue
		}
		scope := binding.Scope
		if scope == "" {
			scope = store.ScopeDeployment
		}
		return binding.Secret, scope, nil
	}
	return "", "", fmt.Errorf("participant %s/%s payload has no binding for rotated secret %s",
		participant.Deployment, participant.Unit, producerSecret)
}

func resumeSecretRotation(ctx context.Context, database *store.Store, rotationID string) (store.Rotation, error) {
	planned, err := database.RotationByID(rotationID)
	if errors.Is(err, store.ErrNotFound) {
		return store.Rotation{}, fmt.Errorf("rotation %s is not a recorded rotation", rotationID)
	}
	if err != nil {
		return store.Rotation{}, err
	}
	if planned.Status == store.RotationSucceeded {
		return planned, nil
	}
	if planned.Deployment == store.GlobalRotationDeployment {
		client, err := openAuthority()
		if err != nil {
			return store.Rotation{}, err
		}
		version, err := client.CurrentVersion(ctx, authority.GlobalSecretPath(planned.SecretID))
		if err != nil {
			return store.Rotation{}, fmt.Errorf("resume %s: %w", rotationID, err)
		}
		if version == planned.FromVersion {
			return store.Rotation{}, fmt.Errorf("resume %s: authority is still at generation %d; rerun --global %s with the rotated value on stdin",
				rotationID, version, planned.SecretID)
		}
		if version != planned.ToVersion {
			return store.Rotation{}, fmt.Errorf("resume %s: authority is at generation %d, want planned generation %d",
				rotationID, version, planned.ToVersion)
		}
		return database.ResumeRotation(rotationID)
	}
	declared, err := database.SecretDeclarationOf(planned.Deployment, planned.SecretID)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		return store.Rotation{}, err
	}
	if planned.SuppliedValue {
		if err := observeSuppliedGeneration(ctx, planned); err != nil {
			return store.Rotation{}, fmt.Errorf("resume %s: %w", rotationID, err)
		}
	}
	// Issued IAM has no authority generation to observe. Converge every
	// participant's durable issued generation first, then compile payloads from
	// that catalog. Nothing is queued while generations are mixed.
	if issuedIAMRotation(declared) {
		if err := bumpIssuedRotation(database, planned.Deployment, planned.SecretID,
			declared, planned); err != nil {
			return store.Rotation{}, fmt.Errorf("resume %s: %w", rotationID, err)
		}
	} else if dynamicDatabaseRotation(declared) {
		if err := bumpDynamicDatabaseRotation(database, planned.Deployment, planned.SecretID, planned); err != nil {
			return store.Rotation{}, fmt.Errorf("resume %s: %w", rotationID, err)
		}
	}
	// Recompile every non-terminal participant against current desired state so
	// a pending payload cannot roll another binding or document backward.
	for _, p := range planned.Participants {
		if p.Status == store.ParticipantSucceeded || p.Status == store.ParticipantSkipped {
			continue
		}
		prepared, err := prepareActivation(ctx, database, p.Deployment, p.Unit)
		if err != nil {
			// Retired/removed units are skipped by ActivateRotation; any other
			// forge/compile failure is honest and leaves the participant pending.
			if unitNoLongerActivatable(database, p.Deployment, p.Unit) {
				continue
			}
			return store.Rotation{}, fmt.Errorf("%s/%s: %w", p.Deployment, p.Unit, err)
		}
		if err := prepared.ReconcileSecrets(ctx, database); err != nil {
			return store.Rotation{}, fmt.Errorf("%s/%s: %w", p.Deployment, p.Unit, err)
		}
		payload, err := json.Marshal(prepared.Bundle)
		if err != nil {
			return store.Rotation{}, err
		}
		if store.HasSecretValues(string(payload)) {
			return store.Rotation{}, errors.New("rotation payload must not carry secret values")
		}
		if err := database.ReplaceParticipantPayload(rotationID, p.Deployment, p.Unit, string(payload)); err != nil &&
			!errors.Is(err, store.ErrNotFound) {
			return store.Rotation{}, err
		}
	}
	if !planned.SuppliedValue && !issuedIAMRotation(declared) && !dynamicDatabaseRotation(declared) {
		path := authority.SecretPath(planned.Deployment, planned.SecretID, planned.AuthorityUnit)
		client, err := openAuthority()
		if err != nil {
			return store.Rotation{}, err
		}
		if err := ensureRotationGeneration(ctx, client, path, planned.FromVersion, planned.ToVersion); err != nil {
			return store.Rotation{}, fmt.Errorf("resume %s: %w", rotationID, err)
		}
	}
	return database.ResumeRotation(rotationID)
}

// observeSuppliedGeneration requires the authority to already hold the planned
// generation of a supplied-value rotation. Only the operator holds that value,
// so resume never writes one.
func observeSuppliedGeneration(ctx context.Context, planned store.Rotation) error {
	client, err := openAuthority()
	if err != nil {
		return err
	}
	current, err := client.CurrentVersion(ctx,
		authority.SecretPath(planned.Deployment, planned.SecretID, planned.AuthorityUnit))
	switch {
	case errors.Is(err, authority.ErrAbsent):
		return errors.New("authority has no live generation for the secret")
	case err != nil:
		return err
	case current == planned.ToVersion:
		return nil
	case current == planned.FromVersion:
		unit := ""
		if planned.AuthorityUnit != "" {
			unit = " --unit " + planned.AuthorityUnit
		}
		return fmt.Errorf("authority is still at generation %d; rerun wepwawet secret rotate --deployment %s --secret %s%s --value-stdin with the value on stdin",
			current, planned.Deployment, planned.SecretID, unit)
	default:
		return fmt.Errorf("authority is at generation %d, want planned generation %d", current, planned.ToVersion)
	}
}

// unitNoLongerActivatable reports a missing or non-active unit so resume can
// leave skipping to the store rather than treat it as a forge failure.
func unitNoLongerActivatable(database *store.Store, deployment, unit string) bool {
	placed, _, err := database.UnitPlacement(deployment, unit)
	if errors.Is(err, store.ErrNotFound) {
		return true
	}
	if err != nil {
		return false
	}
	return placed.State != store.UnitActive
}

// ensureRotationGeneration makes path hold exactly toVersion. A resume that
// already sees toVersion is a no-op; any other live generation is a conflict.
func ensureRotationGeneration(ctx context.Context, client *authority.Client, path string, from, to int) error {
	current, err := client.CurrentVersion(ctx, path)
	switch {
	case errors.Is(err, authority.ErrAbsent):
		return fmt.Errorf("authority has no live generation for the secret")
	case err != nil:
		return err
	case current == to:
		return nil
	case current == from:
		got, err := client.RotateGenerated(ctx, path, from)
		if err != nil {
			return err
		}
		if got != to {
			return fmt.Errorf("authority returned generation %d, want %d", got, to)
		}
		return nil
	default:
		return fmt.Errorf("authority is at generation %d, want %d or %d", current, from, to)
	}
}

// resolveRotationUnit names the unit a unit-scoped rotation applies to.
func resolveRotationUnit(database *store.Store, deployment, unit string) (string, error) {
	if unit != "" {
		if err := contract.ValidIdent(unit); err != nil {
			return "", fmt.Errorf("--unit: %w", err)
		}
		return unit, nil
	}
	rows, err := database.Status(deployment)
	if err != nil {
		return "", err
	}
	if len(rows) != 1 || len(rows[0].Units) == 0 {
		return "", fmt.Errorf("deployment %s has no declared unit", deployment)
	}
	active := 0
	name := ""
	for _, u := range rows[0].Units {
		if u.State != store.UnitActive {
			continue
		}
		active++
		name = u.Name
	}
	if active == 0 {
		return "", fmt.Errorf("deployment %s has no active unit", deployment)
	}
	if active > 1 {
		return "", errors.New("--unit is required when the deployment declares more than one active unit")
	}
	return name, nil
}

// rotationParticipantRole classifies one unit's binding for the rotated secret.
// An owned secret rotates as a producer. An imported oidc_client rotates as a
// consumer: the client is issued to the importer, so its credential lives at
// the consumer and the import alias is what advances. Any other import holds no
// credential of its own and must be rotated through the producer's export.
func rotationParticipantRole(binding target.SecretBinding, secret string) (string, error) {
	if binding.AuthorityDeployment == "" {
		return store.RotationRoleProducer, nil
	}
	if !binding.IsOIDCClient() {
		return "", fmt.Errorf("secret %s is an import; rotate the producer export", secret)
	}
	return store.RotationRoleConsumer, nil
}

func planUnitScopedParticipants(ctx context.Context, database *store.Store, deployment, secret, unit string) ([]store.RotationParticipantSpec, string, error) {
	prepared, err := prepareActivation(ctx, database, deployment, unit)
	if err != nil {
		return nil, "", err
	}
	binding, found := prepared.Binding(secret)
	if !found {
		return nil, "", fmt.Errorf("unit %s/%s has no binding for secret %s", deployment, unit, secret)
	}
	role, err := rotationParticipantRole(binding, secret)
	if err != nil {
		return nil, "", err
	}
	if err := prepared.ReconcileSecrets(ctx, database); err != nil {
		return nil, "", err
	}
	payload, err := json.Marshal(prepared.Bundle)
	if err != nil {
		return nil, "", err
	}
	if store.HasSecretValues(string(payload)) {
		return nil, "", errors.New("rotation payload must not carry secret values")
	}
	participants := []store.RotationParticipantSpec{{
		Deployment: deployment, Unit: unit, TargetID: prepared.TargetID,
		Role: role, Payload: string(payload),
	}}
	// A unit-scoped export is one credential per instance, so its consumers are
	// exactly those that selected this unit. Rotating it must reach them and
	// must not touch a sibling instance's consumers.
	participants, err = appendImportConsumers(ctx, database, participants, deployment, secret, unit)
	if err != nil {
		return nil, "", err
	}
	return participants, authority.SecretPath(deployment, secret, unit), nil
}

// appendImportConsumers plans one activation per consumer unit that binds the
// rotated export in a service. A candidate unit whose compiled bundle has no
// binding for the alias is skipped: every service travels with every unit, so
// no binding means no service consumes it, and the import belongs to an
// application installation whose credential directory the installation secret
// controller converges instead.
func appendImportConsumers(ctx context.Context, database *store.Store,
	participants []store.RotationParticipantSpec, deployment, secret, producerUnit string,
) ([]store.RotationParticipantSpec, error) {
	consumers, err := database.ImportConsumers(deployment, secret, producerUnit)
	if err != nil {
		return nil, err
	}
	seen := map[string]struct{}{}
	for _, p := range participants {
		seen[p.Deployment+"\x00"+p.Unit] = struct{}{}
	}
	for _, consumer := range consumers {
		key := consumer.Deployment + "\x00" + consumer.Unit
		if _, ok := seen[key]; ok {
			continue
		}
		prepared, err := prepareActivation(ctx, database, consumer.Deployment, consumer.Unit)
		if err != nil {
			return nil, fmt.Errorf("consumer %s/%s: %w", consumer.Deployment, consumer.Unit, err)
		}
		if _, found := prepared.Binding(consumer.Alias); !found {
			continue
		}
		if err := prepared.ReconcileSecrets(ctx, database); err != nil {
			return nil, fmt.Errorf("consumer %s/%s: %w", consumer.Deployment, consumer.Unit, err)
		}
		payload, err := json.Marshal(prepared.Bundle)
		if err != nil {
			return nil, err
		}
		if store.HasSecretValues(string(payload)) {
			return nil, errors.New("rotation payload must not carry secret values")
		}
		seen[key] = struct{}{}
		participants = append(participants, store.RotationParticipantSpec{
			Deployment: consumer.Deployment, Unit: consumer.Unit, TargetID: prepared.TargetID,
			Role: store.RotationRoleConsumer, Payload: string(payload),
		})
	}
	return participants, nil
}

// planDeploymentScopedParticipants compiles every rotating unit activation
// before the authority is touched: the declaring deployment's own units, then
// the consumer units that import its export. An imported oidc_client makes the
// declaring deployment's own units consumers, since the client is issued to
// them. Import fan-out is deployment-scope only; units are not filtered by
// prior materialization rows.
func planDeploymentScopedParticipants(ctx context.Context, database *store.Store, deployment, secret string) ([]store.RotationParticipantSpec, string, error) {
	rows, err := database.Status(deployment)
	if err != nil {
		return nil, "", err
	}
	if len(rows) != 1 || len(rows[0].Units) == 0 {
		return nil, "", fmt.Errorf("deployment %s has no declared unit", deployment)
	}
	var participants []store.RotationParticipantSpec
	for _, unit := range rows[0].Units {
		if unit.State != store.UnitActive {
			continue
		}
		prepared, err := prepareActivation(ctx, database, deployment, unit.Name)
		if err != nil {
			return nil, "", fmt.Errorf("unit %s/%s: %w", deployment, unit.Name, err)
		}
		binding, found := prepared.Binding(secret)
		if !found {
			continue
		}
		role, err := rotationParticipantRole(binding, secret)
		if err != nil {
			return nil, "", err
		}
		if err := prepared.ReconcileSecrets(ctx, database); err != nil {
			return nil, "", fmt.Errorf("unit %s/%s: %w", deployment, unit.Name, err)
		}
		payload, err := json.Marshal(prepared.Bundle)
		if err != nil {
			return nil, "", err
		}
		if store.HasSecretValues(string(payload)) {
			return nil, "", errors.New("rotation payload must not carry secret values")
		}
		participants = append(participants, store.RotationParticipantSpec{
			Deployment: deployment, Unit: unit.Name, TargetID: prepared.TargetID,
			Role: role, Payload: string(payload),
		})
	}
	participants, err = appendImportConsumers(ctx, database, participants, deployment, secret, "")
	if err != nil {
		return nil, "", err
	}
	if len(participants) == 0 {
		return nil, "", fmt.Errorf("deployment %s has no active unit to rotate", deployment)
	}
	return participants, authority.SecretPath(deployment, secret, ""), nil
}

// generationSuffix reports the value-free secret metadata of a queued
// activation so the operator sees which generations it will materialize.
func generationSuffix(compiled target.Bundle) string {
	var extra string
	if len(compiled.Secrets) > 0 {
		extra += " secrets=" + compiled.Generations()
	}
	if compiled.RegistryAuth != nil {
		extra += fmt.Sprintf(" registry=%s=%d", contract.GlobalIdentity(compiled.RegistryAuth.Secret), compiled.RegistryAuth.Version)
	}
	return extra
}

func requiredCapability(operation string) (string, bool) {
	switch operation {
	case target.OpNoop, target.OpMarker, target.OpFail:
		return "proof", true
	case target.OpActivate, target.OpRestart, target.OpRetire, target.OpPurge, target.OpRegistryAuth, target.OpImageGC:
		return "compose", true
	case target.OpHostRouteActivate, target.OpHostRouteRetire:
		return "caddy", true
	default:
		return "", false
	}
}

type capabilityFlags []string

func (c *capabilityFlags) String() string { return strings.Join(*c, ",") }
func (c *capabilityFlags) Set(value string) error {
	value = strings.TrimSpace(value)
	if value == "" {
		return errors.New("capability must not be empty")
	}
	*c = append(*c, value)
	return nil
}

// splitList parses one comma-separated environment list, ignoring blanks.
func splitList(raw string) []string {
	var out []string
	for _, item := range strings.Split(raw, ",") {
		if item = strings.TrimSpace(item); item != "" {
			out = append(out, item)
		}
	}
	return out
}

// runHostApplication is the entry point of the platform's host-application
// service template.
func runHostApplication(args []string) error {
	if len(args) != 1 {
		return errors.New("usage: wepwawet host-application <deployment>--<unit>")
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return err
	}
	return hostapp.Launch(home, args[0])
}
