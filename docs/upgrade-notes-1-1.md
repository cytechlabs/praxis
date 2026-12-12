---
title: Upgrade notes for 1.1
description: What changes when you move from 1.0 to 1.1, what to check before you start, and how to go back.
---

These notes cover moving an existing deployment from `1.0.2` to `1.1.0`. If you
are on `1.0.0` or `1.0.1`, or on a prerelease or local development build,
upgrade to `1.0.2` first by following the
[upgrade notes for 1.0](upgrade-notes-1-0.md), confirm that deployment is
healthy, and then continue here.

If you are installing fresh, follow the [installation guide](install.md)
instead; you do not need this document.

`1.1.0` changes how some existing operations behave. Read
[changes that need action](#changes-that-need-action) before you schedule the
upgrade, not during it.

## Changes that need action

| Change | Who is affected | What to do before upgrading |
| --- | --- | --- |
| Direct and bulk package updates follow patch policy | Anyone who updates packages from the package pages or the package API | [Give hosts a policy and review automation](#direct-updates-follow-patch-policy) |
| Praxis sends and verifies reboots on its own | Anyone with patch policies that reboot | [Deal with waiting reboots and pending approvals](#reboots-are-sent-automatically) |
| Maintenance windows are read in their saved time zone | Anyone with scheduled update jobs and windows that cross midnight or carry a time zone | [Review your windows](#maintenance-windows) |
| Recurring jobs run on the weekday their schedule says, not the day after | Anyone with recurring jobs that name a weekday | [Check weekday schedules](#recurring-job-weekdays) |
| A job run that acted on no host is `skipped`, not `completed` | Anyone with `on_success` job chains or alerts on job outcomes | [Review chains and alerts](#job-outcomes) |
| A different admin must approve a just-in-time access request | Anyone who uses access requests, in particular with a single admin account | [Arrange a second approver](#access-request-approval) |
| Upstream mirror URLs that carry credentials are no longer synced | Mirror operators | [Find and replace them](#mirrors) |
| Publishing a mirror needs a file system that can exchange directories atomically | Mirror operators, in particular with the mirror root on NFS | [Check the mirror root](#mirrors) |
| Bundled PostgreSQL, OpenBao and Caddy move to newer patch releases | Bundled deployments | [Take a bundle and a volume snapshot](#bundled-services) |
| The backend image no longer contains test or lint tools | Anyone who ran `pytest`, `black`, `isort` or `pylint` inside the backend container | Run them from a development environment instead |

## Direct updates follow patch policy

Updates from **Available Updates**, **Security Updates**, **Fleet Search** and
the package API now run as generated patch plans.

- Give every host you update directly an effective patch policy, either bound or
  as the fleet default. A host without one is refused.
- Review automation that calls the update endpoints. Accepted work answers `202`
  with an `operation_id` instead of waiting for the package command, and work no
  policy allows answers `409`. Do not read a 2xx status alone as applied.
- Sync or import [advisories](advisory-feeds.md) if you apply security-only
  updates. A security-only update installs only a pending revision that an active
  applicable security advisory selects, and advisory feeds are off by default.
- Scan hosts after the upgrade. A named package needs a recorded pending update,
  and an RPM package whose epoch no scan has recorded cannot be updated directly.

See [API and compatibility](packages.md#api-and-compatibility) for every changed
response.

## Reboots are sent automatically

A background worker in the backend sends due reboots inside the policy's reboot
window and verifies that each host restarted. It starts with the backend.

- Finish or note the reboots that are still waiting. A patch plan approved before
  the upgrade has no record of the reboot window its approval covered, so Praxis
  sends none of its unsent reboots, automatically or on request. They are held
  with `reboot_window_unapproved`. Plan and approve the work again, or reboot the
  host through your own change process and then **Skip** the row. A new plan can
  only be run for hosts that still have package work to do.
- Act on patch plans that are still waiting for approval votes. A final vote
  approves the package work and leaves its reboots held. Before that vote, reject
  the approval, refresh the plan and request approval again.
- Review automation that calls the reboot endpoints. **Send due reboots** now
  also requires the approval to stand and to cover the window, the policy and
  window to be unchanged and open, and the sender to have scope over the host.
- A reboot whose need is unknown is no longer scheduled. On RPM hosts install
  `dnf-utils` or `yum-utils`; see
  [known distro-specific limitations](support-matrix.md#known-distro-specific-limitations).
- If your hosts need more than 15 minutes to restart, set
  `PRAXIS_REBOOT_VERIFY_TIMEOUT_SECONDS` in `.env`.

See [reboot scheduling](patch-workflows.md#reboot-scheduling).

## Maintenance windows

Scheduled `update` and `security_update` jobs and the schedule views now read a
window's clock times in the time zone saved with it. A window with none is read
in UTC, as before.

- A weekday names the day the window starts. A window set for Friday 22:00 to
  06:00 is open until 06:00 on Saturday, not on Friday morning.
- Open the schedule view after upgrading and compare the next openings with what
  you intend, especially for windows saved with a time zone other than UTC.
- A window with no start time, no end time, equal times or an unknown time zone
  is never open, so a job that relied on one now skips its hosts.
- Windows you bind to a patch policy are still read in UTC. See
  [patch windows](guide-patch-windows.md).

## Recurring job weekdays

Earlier versions ran a numbered weekday one day late. A job saved as Sunday ran
on Monday, Monday ran on Tuesday, and so on to Saturday, which ran on Sunday.
From `1.1.0` the job runs on the day its schedule names. This applies to
existing jobs when the new backend starts, and their stored expressions are not
changed.

For an ordinary weekday schedule, with `*` for both the day of month and the
month and no `#` in the weekday, the stored **Next Run** already showed the
intended day, and the timer now agrees with it. Do not assume the same for other
schedules; see the [known differences](#differences-from-next-run). The schedule
label beside a job is separate: it understands one numbered day only, and can
name the wrong day for a list, a range or a day name saved through the API.

Before you upgrade, while the old version is still running:

- A saved schedule such as `0 2 * * 7`, `1-7` or `sun-thu` could not be
  registered and never ran. It starts running after the upgrade, unless it also
  has a `#` or a stepped month name (see
  [known differences](#differences-from-next-run)). To keep such a job from
  running, **Pause** or delete it in `Automate > Scheduled Jobs` before you
  restart into `1.1.0`, and check that it still shows as paused when you do.
- Note the jobs where you picked an earlier day to make up for the delay, for
  example Saturday to get a Sunday run. Check job templates with a weekly
  schedule too.

After the upgrade:

- Edit the jobs you noted and pick the day you want.
- Review recurring jobs created through the API. Numbered lists, ranges and
  steps move as well: `1-5` ran Tuesday to Saturday and now runs Monday to
  Friday. Day names such as `mon` or `mon-fri` already ran on the right days,
  except with a step: `mon-fri/2` ignored the `/2`.
- Check that each job's new day still falls inside the maintenance window it
  needs.

Schedules that run daily, or on a day of the month with no weekday, are
unchanged.

### Differences from Next Run

Some schedules that can only be saved through the API run on other dates than
**Next Run** shows. These are known cases, not a complete list:

- A day of month together with a weekday runs only on dates that match both,
  while **Next Run** is computed as matching either. `30 2 1-7 * 1` runs at
  02:30 on the first Monday of each month (now Monday, earlier Tuesday), but
  **Next Run** can show any date from the 1st to the 7th, or any Monday.
- A `#` after a day name is ignored: `mon#2` runs every Monday, while **Next
  Run** shows the second Monday. A weekday list containing `#` runs as it did
  before, so a number in it still counts from Monday: `1,mon#2` runs every
  Monday and Tuesday. Replace such a schedule if you need other days.
- A step on a month name or named month range is still ignored.
  `30 2 * jan-mar/2 1` runs on Mondays from January to March, February included: after 1 February
  2026 it runs on 2 February, while **Next Run** shows 2 March. Its weekday is
  corrected, and its months are the same as before. A combination that could not
  be registered before, such as `30 2 * jan-mar/2 7`, still never runs.

Mirror sync schedules are not changed and still number weekdays from Monday
(`0` is Monday), so name the day (`sun`) in a mirror schedule to avoid doubt.

## Job outcomes

A job run in which every host was skipped (busy, or outside a maintenance
window) or, for a scheduled run, no active system matched is now recorded as
`skipped`. It used to be `completed`. **Run now** refuses a job with no active
target system before it records a run. A cancelled run stays `cancelled`
whatever its host counts.

- An `on_success` job no longer starts after such a run, and an `on_failure` job
  does not either. An `on_complete` job still does. A run with at least one
  success and no failure is still `completed` and starts `on_success` jobs. A
  cancelled run starts none of its immediate children, but a child that fires on
  its own schedule with `on_complete` still runs after a cancelled parent,
  because it reads the parent's latest history.
- The run raises `job_completed` with warning severity and a title such as
  `Job 'Nightly updates' skipped`.
  Alert configurations on `job_completed` still receive it; adjust any that
  treat every `job_completed` as success.
- A host held by another package operation is counted as skipped and not as
  failed, and a host not started because of a cancel is counted as cancelled.
  Job History, the dashboard, the activity feed and the jobs export now show the
  skip counts, including for runs stored before the upgrade, which are read this
  way and not rewritten. A stored `completed` run with a recorded count of zero
  successful hosts reads as `skipped` for chaining; one with no recorded count
  keeps `completed`. The jobs export gains a `systems_skipped` column at the
  end, so tools that read it by position are unaffected.

## Access request approval

A just-in-time access request must be approved by an admin other than the person
who made it. An attempt to approve your own request is refused.

- Make sure at least one other admin can decide each requester's requests. With
  a single admin account, add a second one for a different person before that
  admin needs to request access.
- Review automation that creates and approves requests with the same account.

## Mirrors

- A mirror whose upstream URL carries credentials, a query string or a fragment
  stays served but is no longer synced. Follow
  [move off an upstream URL that carries credentials](mirrors-and-airgap.md#move-off-an-upstream-url-that-carries-credentials),
  which includes rotating the credential.
- The file system under the mirror root must support exchanging two directories
  atomically. ext4 does and NFS does not. Without it, the first publication works
  and every later one fails while the published content stays served.
- Publishing needs free space for the files that differ from the published ones,
  in addition to the download directory.
- A mirror tree that fails the [trace check](mirrors-and-airgap.md#clean-a-mirror-tree)
  is not published or exported, and downloads of the affected files return 404.
- RPM mirrors that were reported as `ok` while their upstream was unavailable now
  report `failed`.

## Bundled services

The `1.1.0` Compose files move the bundled services from PostgreSQL `15.18` to
`15.20`, OpenBao `2.6.1` to `2.6.6`, and Caddy `2.11.4` to `2.11.9`. External
PostgreSQL and external OpenBao or Vault deployments are not affected by these
pins.

The `vault` service now runs `ghcr.io/cytechlabs/praxis-openbao`, a release
image published with the backend and frontend, in place of the upstream OpenBao
image plus a package install at every start. The `db_backup` sidecar runs
`postgres:15.20-alpine` in place of Alpine plus a package install. Deploy the
`1.1.0` Compose files together with the `1.1.0` images. An installation from the
source tree builds the runtime with `up -d --build`. The package installs are
gone, so a disconnected host can run the stack from loaded images; see
[disconnected hosts and staged images](install.md#disconnected-hosts-and-staged-images).

Before you change any Compose file, follow
[bundled service version upgrades](production-hardening.md#bundled-service-version-upgrades):
keep a copy of the files you deploy with, take an off-host backup bundle and a
volume snapshot, and read the notes for each service. If you customized the
Caddyfile, validate it against the new Caddy before recreating the service.

## Upgrade steps

1. **Back up, and prove the restore.** See [backup and restore](backup-restore.md).
   For a bundled deployment also take the volume snapshot described above.
2. **Record what you run now**: the image digests, `PRAXIS_VERSION`, a copy of
   `.env`, and a copy of your Compose files.
3. **Take the matching Compose files.** Check out the `v1.1.0` tag, or merge its
   Compose changes into your own files, then pin the version in `.env`:

   ```sh
   PRAXIS_VERSION=1.1.0
   ```

4. **Verify the images** before running them. See
   [verify release artifacts](verify-release-artifacts.md).
5. **Pull and restart.**

   ```sh
   docker compose -f docker-compose.yml -f docker-compose.prod.yml \
       --profile bundled --profile proxy pull

   docker compose -f docker-compose.yml -f docker-compose.prod.yml \
       --profile bundled --profile proxy up -d
   ```

6. **Watch the migrations.** The backend applies them on startup:

   ```sh
   docker compose -f docker-compose.yml -f docker-compose.prod.yml \
       --profile bundled --profile proxy logs -f backend
   ```

7. **Confirm the running version and health** before running anything inside the
   backend container. Pulling an image does not replace a running container.

   ```sh
   docker compose -f docker-compose.yml -f docker-compose.prod.yml \
       --profile bundled --profile proxy ps
   curl -fsS https://praxis.example.com/api/backend/health
   ```

   Use your own address. The services you expect for your deployment are
   running, those with a health check report healthy, and the response reports
   version `1.1.0`. The proxy and the backup sidecar have no health check.

8. **Reconcile lifecycle reference data.**

   ```sh
   docker compose -f docker-compose.yml -f docker-compose.prod.yml \
       --profile bundled --profile proxy exec -T backend \
       python -m app.scripts.update_eol_data
   docker compose -f docker-compose.yml -f docker-compose.prod.yml \
       --profile bundled --profile proxy exec -T backend \
       python -m app.scripts.update_eol_data --dry-run
   #   -> summary should report "0 new, 0 pruned"
   ```

9. **Check it works.** You can sign in, including through single sign-on if you
   use it, and one low-risk command runs against one host.

Keep `UVICORN_WORKERS=1` and run exactly one backend and one agent broker.

## After the upgrade

- **Scan your hosts.** Package epoch, architecture, source package and
  repository origin start empty on existing rows. Until a scan records them, some
  findings read as unknown and some updates are blocked.
- **Decide about advisory feeds.** They are off by default and need outbound
  HTTPS to the publishers. See [advisory feeds](advisory-feeds.md), including how
  to set offline mode under Compose.
- **Trust third-party repositories deliberately.** Nothing is trusted by
  default. See [third-party repository updates](third-party-updates.md).
- **Leave remediation rules until the evidence looks right.** New rules are
  created disabled. See [patch remediation](patch-remediation.md).
- **Check notification preferences.** CVE status changes and stale or recovered
  advisory feeds are new notification types. See
  [monitoring and alerts](monitoring-and-alerts.md).
- **Check single sign-on.** ID tokens must be signed with RS256 and carry the
  `exp`, `iss` and `aud` claims.

## Agents

The control plane now serves the `v1.1.0` agent to hosts that install it.
Upgrading the control plane does not change agents already running on hosts. To
update them, follow [upgrading the agent](upgrade.md#upgrading-the-agent) after
the control plane is confirmed healthy.

## Database changes

The upgrade applies thirteen migrations on top of the `1.0.2` schema. They add
tables and columns for advisory feeds and their evidence, repository origin and
trust, CVE enrichment, finding timelines and reviews, remediation, CVE status
changes and notices, vendor release notices, governed installation records,
direct update operations, reboot automation, and notification access: the
host and the credential a notification concerns, a flag that limits it to
readers who may see that credential, the hosts a multi-host notification
concerns, and per-reader read marks for notifications sent to every user.

Existing data is changed in five places:

- advisory targets with no fixed version are marked as affected with no fix;
- reboot rows that had already started are counted as one attempt;
- the two version columns of the update history are widened;
- existing notifications about a host or a job run that are not tied to an
  operator notice, such as host key changes, job outcomes and credential
  changes, are marked as host notifications. They recorded no host, and none is
  filled in for them. Who a notification is addressed to still applies: one
  sent to every user stays visible to tenant-wide administrators, and one sent
  to a single user stays visible to that user only if they are a tenant-wide
  administrator. A reader with a narrower fleet scope no longer sees them;
- existing security and credential change notifications, including those tied
  to an operator notice, are marked as credential notifications. They recorded
  no credential, so a reader with a narrower fleet scope no longer sees them
  either.

A notification sent to every user that was already marked read stays read for
everyone. New columns on existing rows otherwise start empty or at their
default.

## Rolling back

Migrations are not reversed automatically, and the supported way back is to
restore the backup you took before the upgrade, then redeploy the previous
Compose files and `PRAXIS_VERSION`. Everything recorded since that backup is
lost. For bundled services, follow the
[service rollback](production-hardening.md#rollback) with your volume snapshot.
Do not run the earlier images over upgraded volumes.

If you downgrade the schema instead, stop the backend first. The downgrades
discard publisher-fed advisories, enrichment, reviews, remediation state,
notices, repository trust, operation records, approved reboot windows and reboot
controls. Two of them can refuse:

- the advisory feed downgrade stops while operator-imported advisories carry
  targets the earlier schema cannot hold, and lists them;
- the direct update downgrade stops while an update history version is longer
  than the earlier column allows.

Reboots that Praxis already sent, and packages it already installed, are not
undone by any of this.

## Limits to read before committing

See [known limitations](known-limitations.md) and the
[Linux support matrix](support-matrix.md).
