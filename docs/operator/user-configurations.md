# User configurations

Ordinary user configurations deliver declarative files and directories to an
enrolled OS subject. They are not agent profiles: they request no agent
capabilities or credentials, run no hooks, and never start, stop, reload,
signal, or restart a process. Existing and future processes see selected files
through their ordinary paths.

## Package contract

The package is a deterministic `tar.gz` containing `manifest.json` and only
regular files and directories below `payload/`. Archive links and other entry
types are rejected. Files may use mode `0600` or `0644`; directories may use
`0700` or `0755`.

```json
{
  "format": "wepwawet-user-configuration.v1",
  "configuration": "dotfiles",
  "source_commit": "0123456789abcdef0123456789abcdef01234567",
  "variant": "user-linux",
  "files": [
    {
      "target": ".config/starship.toml",
      "source": "payload/starship.toml",
      "sha256": "sha256:<64-lowercase-hex>",
      "mode": 420
    }
  ],
  "directories": [
    {
      "target": ".config/nvim",
      "source": "payload/nvim",
      "sha256": "sha256:<64-lowercase-hex>",
      "mode": 493
    }
  ]
}
```

Targets and sources are confined relative paths and may not overlap. A file
digest hashes its bytes. A directory digest walks every descendant, excluding
the mapped root, sorts slash-relative names bytewise, and hashes this exact
record for each entry:

```text
<path> NUL <kind> NUL <four-digit-octal-mode> NUL <leaf> NUL
```

`kind` is `d` for a directory or `f` for a regular file. A directory leaf is
empty. A file leaf is the literal `sha256:<hex>` digest of its bytes. The final
tree value is also prefixed with `sha256:`.

Build or inspect the package without implementing that digest in CI:

```sh
wepwawet user-configuration build \
  --root build/configuration --configuration dotfiles \
  --source-commit "$GIT_COMMIT" --variant user-linux \
  --file .config/starship.toml=payload/starship.toml \
  --directory .config/nvim=payload/nvim \
  --out config-dotfiles-user-linux.tar.gz

wepwawet user-configuration inspect \
  --file config-dotfiles-user-linux.tar.gz
```

Publish a Linux and macOS package from the green default-branch build through
the ordinary first-party registry endpoint:

```text
POST /api/v1/registry/config-dotfiles/<version>/user-linux
Authorization: Bearer <repository job secret>
X-Wepwawet-Digest: sha256:<archive digest>
X-Wepwawet-Source-Commit: <40-character lowercase commit>
Content-Length: <byte count>
```

The server requires the manifest configuration, variant, and source commit to
match the URL family and headers before recording the package. Using the source
commit as the immutable version keeps package and provenance identity obvious.

## Declaration and selection

The assigned executor needs the `user-configuration` capability:

```yaml
x-wepwawet:
  installations:
    dotfiles-jamie:
      user_configuration: dotfiles
      target: hickory
      executor: jamie
```

The executor kind selects `user-linux` or `user-macos`; architecture does not
change this package. A new repository-build stream head queues selection. An
offline executor receives the current desired revision when it reconnects,
without replaying every intermediate publication.

The executor materializes immutable revisions below
`~/.local/share/wepwawet/user-configurations/<deployment>--<installation>`.
Managed home paths link through its `active` selector. Heartbeats validate the
selector, target links, modes, and all mapped bytes. Missing or changed owned
material is reported as an empty observation and queues repair of the same
desired artifact. A failed repair download leaves the previous revision in
place.

## Initial ownership transfer

There is no automatic adoption flag. A first selection refuses every existing
regular file, directory, or foreign link at a managed target and leaves it
unchanged. Transfer each known target deliberately before submitting or
activating its installation:

1. Back up the existing `~/.config/starship.toml` file and `~/.config/nvim`
   directory through the environment-owned procedure.
2. Confirm the backup and that the package contains the intended replacement.
3. Remove only those confirmed target paths from the OS subject.
4. Grant `user-configuration` to the enrolled executor and accept the
   installation declaration.
5. Check `installation status --exact`. If a previously unknown target blocks
   selection, preserve and inspect it, transfer it explicitly, then run
   `installation activate` as the forward repair.

After the first successful selection, Wepwawet records separate ownership for
each target. After materializing the requested package, reconciliation removes
retired mappings before checking or installing new targets and selecting their
payload. Both absolute and relative links through that installation can be
removed, including dangling links. This permits a directory mapping to become
descendant file mappings without writing through the old link into a package
revision. Resolved target parents must stay within the executor home and outside
user-configuration storage.

An ownership entry never permits replacing an ordinary file, directory, or
foreign link, even at a still-active target. These paths are preserved and
reported as conflicts. Retired ownership remains recorded until the target is
removed or confirmed absent; retry continues to report an unresolved replacement.
Inspect and deliberately remove the blocker, then activate again. Completed
changes and ownership are saved even when another reconciliation step fails.

Delivery records only parent directories it actually creates, with their device
and inode identity. Unneeded empty parents are removed deepest-first while that
identity still matches. Pre-existing directories, user replacements, and parents
from older ownership records without directory provenance are preserved. An
interrupted creation whose ownership was not saved is also treated as unknown.
