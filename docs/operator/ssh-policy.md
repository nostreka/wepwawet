# Fleet SSH policy

Wepwawet consumes one value-free fleet SSH policy authored by the infrastructure repository.
The selected policy is a derived read model: Wepwawet does not discover hosts
or maintain another editable inventory.

Each active host declares its canonical `example.net` identity, Tailnet
address, administrative user and port. A host key is either certified by the
offline CA, certified by Wepwawet's online CA, or pinned explicitly by the
consumer. Optional aliases share the normal route. Optional alternate routes
retain a distinct network address and port while using the canonical identity
as `HostKeyAlias`.

Apply, inspect, and render the policy with:

```sh
wepwawet ssh-policy apply --source-revision <40-hex-commit> <catalog.yaml>
wepwawet ssh-policy status
wepwawet ssh-policy render
```

Apply validates the complete document before opening a transaction. A lower
revision, changed content under the same revision, or changed content from the
same source commit is rejected. Reapplying identical content is a no-op and
preserves the selected source revision and application time.

`status` reports the selected catalog revision, source revision,
content digest, application time, and host ids. `render` reads only the
selected policy and emits deterministic OpenSSH `Host` entries. Normal entries
connect through the canonical DNS name. Alternate entries use the declared route
but pin host verification to that same canonical name.

The publisher may add `maintenance_observer`: the infrastructure repository's vetted
`observe-host.py` as `content_base64` (at most 64 KiB) with its `sha256`, taken
from the same source commit. Apply rejects content that does not match its
digest. Prepared hosts install exactly those bytes as the forced command of the
`nostreka-maintenance-observer` principal (see the platform plane); a changed
observer is new content and therefore needs a higher policy revision.

Apart from the public Host CAs and that observer, the catalog contains no key,
certificate, credential path, or installation authorization. Executor-local SSH credentials and their
materialization belong to the separate typed `ssh-infra-admin` lifecycle. Its
credential fragment is derived from this exact selected policy, so it does not
introduce another editable alias inventory.

## Appliances with dedicated keys

A host that cannot use the fleet user certificate may declare
`authentication: dedicated-key`. Omission or `certificate` retains the usual
certificate. Deploy a build supporting dedicated keys to every declared SSH
executor before publishing a policy that enables them, then reconcile subject
bindings (use `--force` when retrying a previously failed operation). Host trust (`signer`) is independent of user authentication: use
`pinned` plus the infra-owned verified host key for HAOS Dropbear.

The existing `ssh-infra-admin` installation binding creates a separate Ed25519
key for each such host on each executor. Private keys remain on that executor;
the controller sends only the selected public host policy over mTLS. Certificate
renewal preserves device keys. Both normal and alternate aliases select that
host's key, `CertificateFile none` and `IdentityAgent none`.

The selected private path is
`~/.config/wepwawet/bindings/ssh-infra-admin/devices/<host>/current/id_ed25519`.
Directories have mode 0700 and private files mode 0600. Use the local executor
command to retrieve only public bootstrap material:

```sh
wepwawet ssh-device-key public --host cabin-haos
```

Install that public key through the appliance's existing trusted recovery path.
Wepwawet materialization proves local credential delivery; it does not prove
remote authorization or SSH reachability. The device's owning infra adapter
maintains authorized_keys and preserves independent recovery keys.

For replacement, run `ssh-device-key prepare --host <host>` on the executor.
It returns the same pending public key on retry and keeps the current credential
working. Authorize that public key on the appliance, then run
`ssh-device-key activate --host <host> --fingerprint <prepared-fingerprint>`.
Activation atomically selects the prepared private key and deletes its local
predecessor; the result contains the previous public key to remove from the
appliance after verifying the new connection. Repeating activation of the same
fingerprint preserves the selection and returns the previous public key again,
including after an interrupted cleanup or lost CLI response.

Before withdrawing `dedicated-key` or retiring an executor, remove its public
key from the device using the independent recovery path. Local cleanup does
not revoke a copied key on a remote appliance. Withdrawal removes the local
device key directory; re-enrollment generates a new key needing authorization.
Do not replace the selected key files by hand or clone them to another executor.

## Personal access between a person's own devices

`ssh-personal` lets one person's agents reach that person's own accounts on
their other devices. It is independent of `ssh-infra-admin`: separate key,
OpenBao role, principals and client fragment. The infrastructure repository approves devices,
accounts and directions in the policy, and the destination server enforces
them.

```yaml
hosts:
  elm:
    # canonical_name, signer, user, port as usual
    personal:
      - owner: lee
        user: lee
        alias: hickory
        source: {target: hickory-b, executor: lee}
        from: [macbook-lee]
  macbook-lee:
    personal:
      - owner: lee
        user: leedoe
        alias: macbook
        source: {target: macbook-lee, executor: leedoe}
        from: [elm]
```

- `owner` is the person, `user` their OS account on this host. A host gives
  each owner one account and each account one owner.
- `source` approves connecting *from* this account and names the enrolled
  executor that keeps the key. Its target id may differ from the host id.
- `from` lists the hosts whose approved source of the same owner may connect
  *to* this account. Omit it for no inbound access, omit `source` for no
  outbound access. Inbound access needs a Host CA certificate on this host.
- `alias` is the name used by the owner's other devices, by default the host
  id. Choose one that differs from the fleet aliases on an account that also
  loads the `ssh-infra-admin` fragment, because OpenSSH would offer the keys of
  both.

A deployment requests the credential for each source. Nothing is issued until
the policy approves the same owner, executor and OS account and at least one
host accepts it:

```yaml
x-wepwawet:
  credentials:
    lee-elm: {binding: ssh-personal, owner: lee, target: hickory-b, executor: lee}
```

### What the infrastructure repository provides before enabling it

1. **OpenBao role** `ssh-agent-signer/roles/nostreka-personal-<owner>` for each
   person: user certificates only, Ed25519, `ttl` and `max_ttl` 24h,
   `allowed_extensions` `permit-pty`, no critical options, and `allowed_users`
   listing exactly the principals of that person's approved sources.
2. **OpenBao policies**: `update` on `ssh-agent-signer/sign/nostreka-personal-*`
   for `wepwawet-server`, and `create`, `read`, `update` on
   `ssh-agent-signer/roles/nostreka-personal-*` for
   `nostreka-authority-provisioner`. Wepwawet accepts an authority without
   these paths, and only these capabilities once they exist.
3. **Destination authorization**: for every host in `from`, one line in the
   `AuthorizedPrincipalsFile` of `user`, built from the `source` on that host:

   ```text
   restrict,pty nostreka-personal.<owner>.<executor>@<target>
   ```

   The principal names one person on one device, so removing the line withdraws
   that direction at once. Render the whole file together with the
   administrative principals.
4. **Client include** of
   `~/.config/wepwawet/bindings/ssh-personal/current/ssh_config` in the source
   account. The fragment contains only the hosts that accept this source,
   verifies them against its own Host CA file and refuses unknown keys.

Upgrade the control plane and the executors before publishing a policy with
`personal`. An executor older than this profile refuses the certificate and its
operation fails. After upgrading it run `wepwawet subject-binding reconcile
--force`.

### Withdrawal

Removing `source`, or the last `from` that names it, stops signing immediately
and queues removal of the local key and certificate. An offline device keeps
its last certificate for at most 24 hours. Remove its principal from the
destinations to end access sooner; established sessions end only when they are
closed.
