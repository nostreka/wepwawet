# Recovery workbench

The recovery workbench is the official ephemeral VM in which fundamental
recovery material is prepared, sealed and turned into a candidate physical
recovery root, and from which the printed recovery sheet is produced. It is
also the first trusted tool environment of a cold restore. The
infrastructure repository builds the image; Wepwawet supplies the launcher, the ceremony commands
inside the image and the control plane's candidate record.

## The image

One versioned, secret-free amd64 QEMU disk, `wepwawet-recovery-amd64-<version>.qcow2.zst`,
bound to a `wepwawet-recovery-image/1` manifest that carries the digest of the
compressed and the decompressed image, the exact tool versions the image
recorded at build time, its download locations and a direct fallback QEMU
command. It contains Ubuntu 24.04, the pinned Wepwawet binary, Kopia, `age`,
Ansible, SSH and `nvim`; no Nostreka state, secret, seed or machine identity.
The console logs in the local `recovery` user automatically with passwordless
`sudo` and prints the recorded and live tool versions.

Inside, `/run/wepwawet-recovery` is the secret workspace: a private, dedicated
2 GiB tmpfs. It holds the current roughly 1 GiB seed plus the sheet's bounded
Kopia cache without remounting. `nvim` keeps no swap, backup, undo or shada
files, the
journal is volatile, and swap is disabled durably (`swap.target` is masked),
so plaintext exists only in memory. Every ceremony command and the gateway's
readiness check prove both invariants first — a workspace that is not
memory-backed or any active swap fails closed.

## Launching

```sh
wepwawet recovery workbench --image <path|https URL> --manifest <path|https URL>
wepwawet recovery workbench --image <path> --sha256 <digest from the sheet>
```

The launcher requires `qemu-system-x86_64`, `qemu-img`, `zstd` and `ssh` on
the operator machine. It verifies the compressed digest, decompresses into
the user cache, marks the base read-only, creates a qcow2 overlay on
`/dev/shm` (or the session directory), generates an ed25519 key for this
session, and starts QEMU in the foreground with the console on the terminal.
A cached decompressed base is reused only when a manifest's `image_sha256`
proves it; with nothing but the sheet's compressed digest the base is rebuilt
from the just-verified compressed image on every launch, so a modified cache
can never boot. The guest's SSH service is forwarded to one loopback port;
the session key reaches the guest as a QEMU SMBIOS OEM string (`-smbios
type=11`), read with `dmidecode` at boot, and is the only key its `sshd`
accepts. A directly booted image has no SSH access at all. When the guest
powers off, the workspace, overlay and key are destroyed. KVM is used when
available, `hvf` on macOS, TCG otherwise.

`sshd` accepts only the session key and disables forwarding. Its key-level
forced entrypoint opens the recovery user's login shell only for a login with
no command; `recovery shell` uses that path and forces a PTY. Every explicit
SSH command instead reaches `wepwawet recovery gateway`, which accepts exactly
`ready`, `receive <type>`, `send <type>` and `poweroff`; arbitrary explicit
commands remain refused. There is no shared directory. Beside a running
session the host uses:

```sh
wepwawet recovery shell                                           # interactive guest PTY
wepwawet recovery status                                          # ready, usable capacity, memory backing, no swap
wepwawet recovery import --type sealed-set --from <dir>          # the current envelopes, opaque
wepwawet recovery import --type image-manifest --from <file>     # public image record for the sheet
wepwawet recovery export --type candidate --to <empty dir>       # manifest, description, five envelopes
wepwawet recovery print --to lpr | --to /dev/shm/<name>.pdf       # the sheet, once
wepwawet recovery poweroff                                        # ends the session
```

`export` refuses every type that is not ciphertext or public metadata; the
material, identity and sheet inputs have no type. The candidate export
verifies each envelope is an age file matching the manifest and refuses a
candidate directory holding anything else. The sheet leaves only through
`print`, only once per render, and only to `lpr` or a memory-backed path.

## The ceremony inside the VM

```sh
wepwawet recovery sheet prepare                    # repository access, image record, KMS key
wepwawet recovery preflight [--openbao <https url>] <material>...   # gates every real material below
wepwawet recovery identity generate        # new recovery generation
wepwawet recovery identity enter           # or the identity from the current sheet, not echoed
wepwawet recovery material prepare <name>  # typed placeholder files, opened in nvim
wepwawet recovery material seal <name>     # proves the real material live, then seals it
wepwawet recovery candidate build
# export, publish and read back the candidate (below), then:
wepwawet recovery sheet render             # proves the exact sheet reads the candidate back
```

The five materials, their envelope, their typed files and how `seal` proves
real material before sealing it:

| Name | Envelope | Files | Validation | Live proof |
|---|---|---|---|---|
| `root-ca` | `root-ca-private.age` | `certificate.pem`, `encrypted-key.pem`, `passphrase` | self-signed CA certificate; encrypted PKCS#8 unwraps with the passphrase and is the certificate's key | none needed: validation is the complete proof |
| `openbao-root-token` | `openbao-root-token.age` | `token`, `accessor` | one-line token; the accessor is public metadata | read-only lookup: OpenBao accepts it, and it is the entered accessor's non-expiring orphan root token |
| `openbao-recovery-share` | `openbao-recovery.age` | `share` | base64 or hex, at least 32 bytes | completes root generation; the generated root token is revoked exactly, or every later step refuses until the operator has settled it |
| `gcp-kms-runtime` | `gcp-kms-runtime.age` | `credential.json` | a GCP service-account key with an RSA private key | it reads the sheet's KMS key as OpenBao's seal does, a random value round-trips through it, and it cannot manage that key |
| `gcp-kms-break-glass` | `gcp-kms-break-glass.age` | `credential.json` | as above, and a different account than the runtime one | holds every repair permission on the key and the runtime account, and none on the key ring or another account |

`seal` refuses a leftover placeholder, a directory or file that is not the
operator's at `0700`/`0600`, a symlink or stray file, malformed content and
type-specific inconsistencies such as a certificate/private-key mismatch.
Real material is then proved against its live authority; a refusal leaves
the plaintext in place for correction.
It encrypts a tar of the typed files to the loaded identity's recipient,
opens the envelope again with that identity and re-validates the result,
records the item's size, digest and public metadata, and destroys the
plaintext directory. During a disaster `age -d -i <identity> <envelope> | tar -x`
opens an envelope with nothing but the tools on the image.

`candidate build` needs all five envelopes: those sealed in this session and,
for the rest, the imported sealed set copied unchanged — provided it is
sealed to the same recipient. It writes the `wepwawet-root-of-trust/1`
manifest, the envelopes and `candidate.json`: the root generation
(`root-<UTC second>`), the manifest digest, the recipient, whether any item
is synthetic, and the activation phrase, which is derived from the manifest
digest (four groups of four hex digits). A set with any synthetic item is a
synthetic candidate everywhere it is recorded.

`sheet prepare` writes the sheet inputs — read-only Storage Box and B2
access, each repository's recovery-account-relative path, the complete
authenticated Storage Box `known_hosts` record, the Kopia passphrase and
pinned version, the image record (prefilled from an imported manifest) and the
GCP KMS key — for editing; `sheet render` refuses
placeholders and produces the A4 PDF: the identity, the manifest digest and
phrase, repository access, image coordinates and digest, the KMS warning and
exact commands to verify and boot the image, reconstruct host trust without a
network scan, connect with isolated configuration and a bounded 384 MiB Kopia
cache, restore one authorized seed from each destination independently and
verify its seed and sealed-set manifests. Long host keys are emitted as short shell-quoted
fragments that reconstruct their original lines byte for byte. Every value is text.

`--synthetic` on `material prepare` and `sheet prepare` generates
structurally valid synthetic content instead of placeholders, so the whole
lifecycle is exercised without a real secret. Synthetic material and
synthetic candidates prove nothing and are not verified.

## Verifying real inputs

Every real input is proved against the authority it belongs to before it is
sealed or printed, one input at a time, so a bad value only ever means
re-entering that value; carried envelopes are never opened. Values reach
OpenBao, Google and Kopia only from this process or the memory-backed
workspace: never through an argument, the environment or a log file.

`preflight` runs after `sheet prepare`, naming the materials this ceremony
enters (none for a pure identity rollover or sheet refresh; every other
envelope is carried from the imported sealed set, which is then required).
It reports every failed check at once and records a pass only when all of
them succeed. `material prepare` and `material seal` refuse real material
without a passing preflight that named it, so no fundamental material is
typed before its prerequisites are known to exist. The identity is not
gated; entering it after the preflight is the recommended order, so it is
not typed for a ceremony that cannot proceed. It checks:

- **Repository access:** Kopia connects read-only to `mnemosyne-sftp` and
  `mnemosyne-b2` with exactly the sheet's values, in a workspace directory
  removed afterwards, and reads the current root of trust's sealed manifest
  back from the newest seed carrying it — a manifest-only readback that
  proves transport credentials, host keys, location and passphrase without
  restoring a seed.
- **OpenBao** (with `--openbao <https url>` when an OpenBao material is
  named): initialized and unsealed. For the recovery share also a recovery
  seal that one share completes, and an ordinary operator token — read
  without echo, kept in the workspace for the share proof — that may
  coordinate `sys/generate-root-token`, with no root generation in
  progress. A missing grant is named and stops the preflight.
- **GCP:** the sheet names a KMS CryptoKey when a GCP credential is entered,
  and every GCP envelope carried unchanged still has a live key: its account
  exists and Google still publishes that exact key ID (public key metadata,
  no credential). A deleted carried credential must be replaced.

The recovery share is proved the only way a share can be: `seal` completes
root generation with it through the operator token. It refuses an attempt it
did not start, starts its own, records the attempt (nonce, OTP, start time)
in the workspace and only then submits the share. It settles only what it
can attribute exactly:

- OpenBao answers with the generated token: the workbench records the
  encoded token, decodes it locally, looks up its exact accessor, revokes
  exactly that token and confirms OpenBao no longer accepts it. Until that is
  confirmed, every later step retries the same exact revocation first.
- Any other outcome leaves it unknown whether a root token was generated:
  an error answer (OpenBao can mint the token and still answer with an
  internal error, and a refused share or a stale nonce after an OpenBao
  restart answers the same way), an answer lost or cut off, a gateway's
  error, or the workbench interrupted before recording the answer. OpenBao
  binds no nonce or OTP to the token it generates, and cancelling cannot tell
  this proof's attempt from another operator's, so the workbench revokes,
  cancels and forgets nothing. The record stays, and preflight, `material
  prepare`, `material seal` and `sheet render` refuse until the operator has
  settled it in OpenBao — established whether a root token was generated for
  this ceremony (tokens on path `auth/token/root` created at or after the
  recorded start), revoked it, cancelled the attempt if it is still this
  ceremony's — and removed the record (`verify/root-generation.json` in the
  workspace) by hand. The refusal shows OpenBao's answer; a mistyped share
  is settled the same way before it is entered again.

The record lives in the memory-backed workspace and dies with the VM: if the
VM ends while one is unresolved, nothing reminds anyone, so check OpenBao
for live tokens on path `auth/token/root` before anything else.
The GCP credentials are proved by what Google evaluates for the key itself:
the runtime round trip, and `testIamPermissions` on the exact key, key ring
and service accounts — the effective authority of that key, not an IAM
policy's intent, and nothing is changed. The proved KMS key is recorded as
public `crypto_key` metadata (the break-glass item also records the
`runtime_account` it repairs), and `sheet render` refuses to print another
key.

`sheet render` of a real candidate proves the exact sheet last. The passing
preflight must cover the candidate: every envelope was sealed in this
ceremony, or carried unchanged from the sealed set the preflight checked
without being named in it. Its repository access must read the candidate's
sealed manifest back from both destinations, so it renders only after the
candidate is published and read back. Candidate build also refuses a
break-glass item proved against another runtime account than the candidate
carries.

## Candidate to active on the control plane

```sh
sudo wepwawet recovery-seed sealed-material --dir /var/lib/wepwawet-broker/seed-inputs/sealed/root-of-trust --candidate <exported dir>
wepwawet recovery-root candidate --candidate <exported dir>
wepwawet backup run --source recovery-seed --target <id>   # a seed point carrying the candidate's sealed set
wepwawet backup points --source recovery-seed
wepwawet backup readback --point <id> --destination mnemosyne-sftp
wepwawet backup readback --point <id> --destination mnemosyne-b2
wepwawet recovery-root status
# in the workbench: wepwawet recovery sheet render; on the host: wepwawet recovery print
wepwawet recovery-root activate --phrase <phrase printed on the sheet>
```

`sealed-material` runs as root on the seed target. It verifies the exported
candidate is a complete set, stages it beside the input, keeps the live input
as `<dir>.superseded` and swaps last; it refuses to put a synthetic set where
a real one is. The next `recovery-seed` backup point carries the set; request
it explicitly rather than waiting for the next daily foundation set.

Every published seed point records the digest of the sealed set's manifest
(`root_of_trust` in `backup points --source recovery-seed`). `recovery-root
candidate` registers exactly one open candidate — the same facts again resume
it, different facts are refused until `recovery-root discard` — and refuses a
synthetic candidate while the active root is real. `recovery-root status`
reports, per destination, the newest read-back seed point whose sealed set is
the candidate's. `activate` succeeds only when the entered phrase is the
candidate's and both destinations have such a reproduction; the previously
active root becomes superseded in the same transaction. Until then the old
generation stays active and nothing changes.

`recovery-root synthetic-readback` exists for the synthetic exercise only: it
drives one complete seed lifecycle for the open candidate — one seed point
carrying its sealed set written to both destinations, one read-back from each
— through the control plane's normal recording path with broker-shaped results
and nothing real behind them, so activation can be proved end to end on a
scratch control plane. It refuses a candidate that is not synthetic; a real
sealed set is proved only by a real read-back from both repositories.

Nothing here rotates a Root CA, an OpenBao token or a GCP credential,
restores a service or uploads the image; those remain domain operations.
