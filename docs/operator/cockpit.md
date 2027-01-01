# Operator cockpit

The private browser surface is served by `wepwawet server` at `/`. It shares
the control plane's database and domain services with the CLI. Its owner
passkey login is independent of ZITADEL, repository bearer credentials and
target certificates. Configure `WEPWAWET_OWNER_ORIGIN` to the exact HTTPS
origin; the default is `https://wepwawet.example.net`. A reverse proxy must
serve that origin without adding an external login dependency.

## Access

The first visitor cannot claim ownership. A local root operator authorizes
one expiring enrollment with `wepwawet owner enroll-authorize`, using the
server's database and origin configuration. The returned enrollment link is
a credential: deliver it privately, never put it in a ticket, log or Git.
Open it in the owner's browser and register a passkey. The authenticator must
verify the user; Wepwawet retains the public credential, not its private key.

An authenticated owner can add passkeys and remove them on **Passkeys**.
Removing a passkey revokes its sessions; the last passkey cannot be removed
there. Sessions expire after twelve hours and **Sign out** revokes the current
one. A new login returns to a safe read, never replays a pending write.

If every passkey is lost, local root can run
`wepwawet owner recover --confirm owner`. Recovery revokes all owner passkeys,
sessions, challenges and enrollment authorizations, then issues one new
enrollment link. It does not change deployments, repository credentials or
machine enrollment. `wepwawet owner status` reports credential metadata and
session/grant counts. The infrastructure repository owns the host-specific
access and recovery runbook.

## Read the fleet

- **Attention** uses the same current problems as the operator CLI. Active
  work only explains a unit difference when its actual subject matches.
- **Fleet** finds deployments, units, installations, targets, user executors
  and the platform. Details separate desired, operation, live and observed
  facts, including their timestamps and missing readback.
- **Operations** includes execution history and recent cockpit submissions.
  Preparation that failed before an operation existed remains visible.
  Operation detail follows compound provider work and host-application route
  handoff, then reads the current subject and available backup point results.

A frozen unit shows its effective revision and reason. A newer shared
deployment revision does not imply that unit should upgrade. A selected
application version applies to the next launch; an older running application
is preserved. Completed execution and current health are independent facts.
An old observation is not proof of the just-completed operation.

The panel displays closed, value-free projections. It does not show raw
bundles, provider responses, secret values or daemon logs. A failure reason
such as `target-reported` identifies the reporting boundary, not the cause;
use the exact operation and boundary identity to continue diagnostics.

## Ansible and Terraform

Open **Operations**. **Fleet activity** keeps the existing deployment and
installation history. The infrastructure views share the latest snapshot
published by `nosop`, a wrapper around Ansible and Terraform, on the executor named by
`WEPWAWET_INFRA_CONTROLLER` and `WEPWAWET_INFRA_OPERATOR`. This executor also
runs confirmed requests. Executors listed in
`WEPWAWET_INFRA_EVENT_BOUNDARIES` only report local history. Choosing a host
in the form changes the target of the operation, not the executor.
`WEPWAWET_INFRA_SOURCE_URL` is the address that the source links start with,
such as `https://github.com/<owner>/<repository>/blob`.

- **Playbooks** lists the tracked entry points, including files with several
  named operations or none. Search by file, host or purpose. Source and
  runbook links open the exact reviewed commit.
- **Terraform** lists catalog operations for provider roots and named changes.
  A plan checks the provider's proposed changes. A validation step can work
  without the backend. Neither proves an apply.
- **Automations** distinguishes a trigger that runs Ansible from a service
  that Ansible installs. These records come from `catalog/automations.yml`.
  An unlisted trigger is unknown. A declared schedule does not prove execution.
- **Run history** includes cockpit work, [checks requested by other
  services](repositories-revisions-and-delivery.md#requested-checks) with the
  requesting deployment, reported CLI runs and direct playbook
  receipts. A check can predict changes. A missing count means the tool did
  not supply one. A successful process is separate from checking the service.
- **Run** offers the modes and public inputs declared for each operation.
  Select a host where requested, review the exact scope, then type the
  operation name to submit. **Verify** is a separate step. Steps requiring
  private inputs, interactive Terraform apply or manual interpretation keep
  their CLI instructions. Use the existing terminal for those steps.

The controller refreshes the catalog at startup and every five minutes.
The last snapshot stays readable while disconnected. After fifteen minutes
without a report, new reviews and submissions stop. Each review expires after
fifteen minutes. The executor checks expiry before starting and nosop checks
the exact committed main revision again under its checkout lock. A changed
revision requires a fresh review. Reopening or resubmitting a confirmed
review follows the same operation. An interruption after starting can leave
effects on the host. Check the host before creating a new review. A failed
run is never replayed automatically as a new invocation.

The operator executors forward completed local receipts on
their next sync. Offline CLI work still runs. Direct Ansible invocations must
load the reporting callback to appear. The Linux server also accepts local
receipts for the Cedar seed refresh and release gateway, checking the peer's
OS identity and playbook. These record the Ansible portion of each job.
Shell commands outside nosop, direct Terraform invocations, historical runs
before recording began and services started independently of Ansible do not
produce playbook history. The cockpit never streams terminal output.

## Review and execute fleet actions

The desktop fleet view supports three actions:

| Action | Scope |
|---|---|
| Activate unit | One active, unfrozen unit at its accepted effective revision, including the provider participants and route handoff shown in review. |
| Repeat installation | One named application or configuration installation at the resolved artifact and binding identity. Running application processes remain open. |
| Run configured backup | One explicit deployment/unit/backup coverage, or platform source/target pair, using its configured destinations. |

Start from the subject, review the exact identities, effects and blockers,
then type the displayed subject name to confirm. Reading a review does not
prepare credentials, reserve resources or queue work. Relevant changed inputs
require a new review; the panel never silently advances a confirmed artifact
or revision. Freeze, lifecycle, unbinding, capabilities and busy-lane rules
still apply in the shared domain.

Each review and submission has a stable address. Repeated confirmation returns
the same durable submission. Closing the browser does not cancel accepted
preparation or queued work. If the response is lost, reopen the review or find
the submission in Operations. On server restart, preparation with no linked
operation or fleet run is marked `interrupted`; it is not restarted. Inspect
current facts and create a new review after resolving the cause.

Mobile supports read-only diagnosis and progress. Bulk actions, historical
revision selection, configuration editing, restore, retirement, purge,
detach, freeze changes and agent approval requests remain outside the panel.
Agents continue to use the CLI and repository-scoped interfaces with their
own credentials; an owner session is not an agent credential.
