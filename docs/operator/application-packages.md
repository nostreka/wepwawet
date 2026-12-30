# Application packages

A product publishes one immutable package per OS and architecture from a green
OneDev default-branch build. A deployment assigns its application to user
executors. Publication automatically selects the new package for the next
ordinary launch; open applications continue running unless their installation
opts into the package restart command below. A grouped release can
instead keep a client on the accepted server source commit.

## Package contract

The artifact is a tar.gz with `manifest.json` at its root alongside payload
files. The manifest and payload share one SHA-256 digest and source commit.
There are no installation scripts, process-manager definitions, or
OS package-manager dependencies in this contract. A macOS package may declare
one restart executable for installations that explicitly opt in.

A CLI package manifest:

```json
{
  "version": 1,
  "application": "toolbox",
  "platform": "linux/amd64",
  "commands": {"toolbox": "bin/toolbox"}
}
```

A Linux desktop package adds:

```json
"desktop": {
  "name": "Toolbox",
  "executable": "Toolbox.AppImage",
  "icon": "icons/toolbox.png"
}
```

A macOS package uses `"platform": "darwin/arm64"` and
`"desktop": {"name": "Toolbox", "bundle": "Toolbox.app"}`. The `commands`
object may be empty for a desktop-only application. `icon` is optional.
Linux `desktop.startup_wm_class` may name the application's existing window
class to preserve desktop window grouping. Linux `desktop.executable` may also name a packaged startup script that runs
the AppImage with its application-specific environment. Executables must exist
and have an executable mode. Payload paths are relative;
absolute paths, traversal, and links escaping the package are rejected. Internal
bundle symlinks are allowed. Hardlink archive entries are rejected; producers
using GNU tar should pass `--hard-dereference` to store each hardlinked file
independently while preserving symlinks. Unknown manifest fields fail validation.

The application ID equals the registry family. Its platform determines the
variant: `application-linux-amd64` or `application-darwin-arm64`, for example.
Wepwawet does not maintain a list of supported product names.

## Build and publish

Keep the manifest outside the payload directory when using the offline builder:

```sh
wepwawet package build --root dist/payload --manifest application.json \
  --out dist/toolbox.tar.gz
wepwawet package inspect --file dist/toolbox.tar.gz
```

`package build` refuses to overwrite an existing output. A pipeline may also
produce the same archive format with its existing build tools. Publish the
final archive through the [repository publication endpoint](artifacts.md#first-party-publication),
using its digest and the successful build's exact source commit. The server
validates the entire package, family and platform before advancing the stream.
The executor verifies the digest again when downloading it. Inspection accepts
at most 100,000 archive entries and 8 GiB of payload; decompression including
metadata and padding is bounded as well. Imported upstream
binaries do not qualify for automatic application installation.

Assign it in the deployment's `x-wepwawet` block:

```yaml
installations:
  toolbox-workstation:
    application: toolbox
    target: workstation
    executor: jamie
    # release: toolbox  # optional: follow this accepted grouped release
```

The executor needs the `host-application` capability and a reported supported
OS/architecture. Each application has one installation owner per executor.
Package publication supplies versions; the deployment carries no version pin.

## Installed files and launchers

Material lives under `~/.local/libexec/<application>/releases/<version>`.
`current` selects a revision directory. Manifest commands appear under
`~/.local/bin`; Linux desktop entries under
`~/.local/share/applications/wepwawet-<application>.desktop`; macOS launchers
under `~/Applications/<desktop name>.app`.

Existing unmanaged launchers are not overwritten. If Agent Platform or dotfiles
owns a credential wrapper, retain it there and give the package a separate
command name. Transfer any conflicting launcher through its owning repository
before activation. Application preferences, databases and documents stay in
the application's normal user-data directories outside immutable material.

Wepwawet preserves the selected, previous, and observed running revisions. It
never adds autostart. Existing `host_applications` units remain the separate
contract for managed Linux user services.

## Optional restart after updates

A Linux or macOS package can declare `"restart": "bin/restart"`, a relative path to an
executable included in the verified payload. The installation enables it with
`restart_on_update: true`. Enabling the policy alone does not restart the
currently selected version; it applies to subsequent updates.

Before a changed selection, Wepwawet invokes the executable with `status`: it
must only observe the primary application and exit 0 if running, 3 if closed,
or another nonzero code on failure. CLI proxies do not count as the primary
application. A running result records restart intent before selecting the new
revision. Wepwawet then invokes the executable with `restart`; it must exit 0
only after the selected application has started. Both calls use the selected
revision directory as their working directory. The executable must use the
application's existing graceful lifecycle owner, resume launching after an
interrupted stop, and avoid restarting an already-current application.
For applications with protected work, such as Cua desktop-control sessions,
it must refuse the restart atomically while that work is active. Application
specific session preservation belongs to this executable and its application.

The status, restart and observation share a 30-second deadline. Command output is
discarded; a nonzero exit reports incomplete restart. Wepwawet requires the
selected revision to appear in running observations before declaring success.
Failures keep the restart intent for an explicit installation activate retry,
including interruption after shutdown. Closed applications do not invoke `restart`; completed selection replays do
not invoke either verb. Disabling the policy cancels
pending restart intent on the next selection. A package without a restart
executable cannot be selected with this policy enabled.

## Inspect, repair and remove

```sh
wepwawet installation status --target workstation --executor jamie
wepwawet installation status --deployment toolbox --installation toolbox-workstation --exact
wepwawet installation activate --deployment toolbox --installation toolbox-workstation
wepwawet operation wait <returned-operation-id>
```

Exact status requires fresh observations and matching desired, live and
selected package identity. A different running version is expected while an
old application remains open. A sample whose process scan does not finish in
time, for example under heavy build load, reports running revisions and
ingress as unknown; the executor stays reachable. A failed selection requires
an explicit activate retry after fixing the reported cause. An offline executor reconciles again
when it returns, against current desired state.

Executor shutdown during a selection keeps its original operation running for
redelivery after restart. A package stream the network cuts short (unexpected
EOF or connection reset) is downloaded again into fresh staging, at most three
transfers within one thirty-minute download budget; each must match the
recorded digest in full before selection. A stream still interrupted after the
third transfer, a download timeout while the executor remains running, an
invalid archive or a digest mismatch is a terminal selection failure that keeps
the previous selection and uses the explicit retry path above. A digest
mismatch means the complete stream differs from the recorded artifact.

To uninstall, first accept `state: retired`, then run
`installation purge --deployment toolbox --installation toolbox-workstation
--confirm toolbox/toolbox-workstation --wait`. Purge refuses observed running
material and unknown ownership, removes only owned package files and launchers,
and preserves user data. Remove the retired declaration after successful purge.
Legacy revisions without a payload fingerprint are retained and block purge;
their ownership must be resolved before destructive cleanup.
See [installation lifecycle](targets-executors-and-installations.md#retirement-and-removal).
