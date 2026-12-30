# Human IAM operations

The trusted control-plane operator can provision a human identity and change
one application's role using the existing declared issuer and System identity.
The command takes a logical client, never an admin token or arbitrary provider
URL. Run it on the control-plane host with the normal Wepwawet environment.

```sh
wepwawet iam human show --client deployment/nostreka-ai/shared/web-client --email anna@example.com
wepwawet iam human ensure --client deployment/nostreka-ai/shared/web-client \
  --user-id <persisted-uuid> --username anna --email anna@example.com \
  --given-name Anna --family-name Bak
wepwawet iam human grant --client deployment/nostreka-ai/shared/web-client \
  --user-id <provider-id> --role <declared-role>
wepwawet iam human invite --client deployment/nostreka-ai/shared/web-client --user-id <provider-id>
wepwawet iam human revoke --client deployment/nostreka-ai/shared/web-client \
  --user-id <provider-id> --role <declared-role>
```

`show` accepts exactly one of `--email` and `--user-id`. A missing user returns
`{"found":false}` successfully. Other successful commands return `found`,
`userId`, `username`, `email`, `givenName`, `familyName`, `state`, `roles` and
`invitation`. These are non-secret identity facts; no verification code or
provider credential is returned.

`ensure` requires a caller-persisted ID and never changes an existing profile.
The same ID must still have the requested username/email. An email already
owned by another ID requires explicit linking by the calling operator; it is
never silently adopted. Creation suppresses ZITADEL's default verification
email. The generated verification code is discarded.

`grant` and `revoke` accept exactly one role declared by that client. They
retain every unrelated role in the project's grant. Revoking the final role
removes the empty grant; it never deletes or disables the shared identity.
Applications must also stop their runtime/routing to make revocation effective
for already-issued tokens.

`invite` checks the person's authentication methods; an existing password,
passkey or external identity makes enrollment unnecessary. Otherwise it records
the send intent before asking ZITADEL to send the invitation. Repeated completed
calls return `sent` without another email. A crash, timeout or provider failure
leaves `pending` and refuses automatic resend, because delivery could already
have happened. Inspect provider delivery and use its explicit resend operation
if another invitation is needed. Do not clear the journal merely to retry.

The invitation journal is part of the existing control-plane database and its
backups. It stores IDs and timestamps only. The public Product and personal
Hermes runtimes receive none of this operator authority.
