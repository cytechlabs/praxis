---
title: Jobs and scheduling
description: Build, target, schedule, and audit fleet-wide jobs.
---

A **Job** is a defined unit of work that runs against one or more systems. Every job has a type, a target specification, an optional schedule, and a recorded execution history.

## Job types

- **update** - run the distro package manager with upgrade intent. Fully supported on the deb (`apt`) and EL (`dnf`/`yum`) families; other package managers (`zypper`, `pacman`, `apk`) are detect-only and not serviced for updates - see the [Linux support matrix](support-matrix.md)
- **install** - install one or more named packages
- **remove** - remove one or more named packages
- **command** - run a validated command against the system (goes through the whitelist + approval flow - see [SSH & Security](ssh-and-security.md))
- **script** - run a pre-defined script from the Jobs library
- **report** - gather inventory only, no state change

## Scheduled jobs

`Automate > Scheduled Jobs` is where you define recurring work. The form breaks into four sections:

1. **Basics** - name, description, job type
2. **Schedule** - plain-language schedule builder (daily, weekly on X, monthly on day Y, etc.); Praxis stores a cron expression under the hood but you never write cron directly
3. **Target** - see below
4. **Execution** - max parallel, timeout, dependencies on other jobs

Schedules run in UTC. Weekdays in the stored cron expression follow crontab numbering: `0` or `7` is Sunday, `1` is Monday and `6` is Saturday. Day names (`sun` to `sat`), lists, ranges, steps and `*` work too, so `0 2 * * 1-5` runs at 02:00 UTC Monday to Friday. A step with no end, or an end of Sunday, counts up to day 7: `1/2` is Monday, Wednesday, Friday and Sunday. The schedule builder never sets both a day of month and a weekday. A schedule saved through the API that sets both runs only on dates that match both, although its stored next run is computed as matching either. A `#` after a day name is ignored, so `mon#2` runs every Monday, not only the second.

Toggle `is_recurring` off for a one-shot job. Saving it does not run it; start it with **Run now**, which ignores maintenance windows.

Creating, editing, removing, pausing or resuming a recurring job takes effect without a backend restart: once the change is saved, the scheduler is brought into line with it. A firing that is already queued is discarded only if its timer has since been removed or replaced, for example because you changed the schedule or turned recurrence off. Renaming a job leaves a queued, valid firing eligible to run. This applies to the supported deployment of one backend with one worker (`UVICORN_WORKERS=1`). After changing a schedule, confirm the first run in **Job History**.

Reboots queued by patch update plans are not jobs. A background worker sends and verifies them inside the policy's reboot window; see [reboot scheduling](patch-workflows.md#reboot-scheduling).

> **For OS patching, prefer the patch lifecycle over raw update jobs.** Ad-hoc update jobs run immediately against their target. Staged rings/waves, approvals, reboot control, and rollback come from **Patch Policies** and **Update Plans** - which bind the **Maintenance Windows** you define here. See the **Patch Workflows** help entry.

### Targeting

Praxis supports five target modes:

| `target_type` | Behaviour |
|---|---|
| `all` | every Active system (no target_ids needed) |
| `system` | `target_ids` is a list of System IDs |
| `group` | `target_ids` is a list of Group IDs; child groups are included recursively |
| `tag` | `target_ids` is a list of Tag IDs; tag_match_logic chooses `or`/`and` |
| `smart_group` | `target_ids` is a list of Smart Group IDs; members resolved via the cached membership table |

Smart group targeting is the most common choice for production fleets because the system list auto-refreshes as hosts register or change attributes. See [Smart Groups](fleet-and-hosts.md#smart-groups).

### Package filters

When job type is `update`, the optional package filter narrows the scope:

- **names** - explicit list of packages to update
- **keywords** - substring match across package names
- **security_only** - only security-critical updates

Leave all three blank to update everything with a pending update.

### Dependencies (job chains)

A job can depend on another job's last execution via `depends_on_job_id` plus a `chain_condition`:

- `on_success` - run only if the upstream's last run has the status `completed`
- `on_failure` - run only if the upstream's last run has the status `failed` (useful for remediation jobs)
- `on_complete` - run whenever the upstream finishes, regardless of outcome

A run that acted on no host has the status `skipped`, which satisfies neither `on_success` nor `on_failure`; only `on_complete` follows it. Two checks apply the conditions. When a run finishes, its immediate children are started, but a cancelled run starts none of them, whatever the condition. When a child's own schedule fires, it looks at the parent's latest history of any status, so an `on_complete` child still runs after a cancelled parent. A run in which at least one host succeeded and none failed is `completed` even if other hosts were skipped, so it still starts an `on_success` job. One failed host makes the run `failed`, whatever else succeeded. See [run outcomes](#run-outcomes).

Chains let you compose workflows: backup > update > smoke-test, with remediation jobs on failure branches.

### Parallelism

`max_parallel` caps how many target systems the job touches concurrently. Each parallel worker gets its own SSH connection and DB session. Default is 1 - raise it for patch jobs that hit a big fleet where serial execution would take hours.

## Active jobs

`Automate > Active Jobs` shows currently-executing jobs with per-system progress. The page auto-refreshes every 5 seconds while jobs are running. Click into a job to see the live log stream and cancel/pause if needed.

## Job history

`Automate > Job History` is the paginated audit trail of every execution. Each row links to a detail view with:

- Per-system status + exit code + duration
- Stdout and stderr from each target
- Triggering user or scheduler reason
- Rollback status (when relevant for update jobs)

Use the status filter to triage failures across the fleet, and the date-range filter for scoped investigation.

### Run outcomes

Each run is recorded with one status, decided from what happened to its hosts:

| Status | When |
|---|---|
| `completed` | At least one host succeeded and none failed. Skipped hosts do not change this. |
| `failed` | At least one host failed. |
| `skipped` | No host succeeded or failed: every host was skipped, or a scheduled run found no active system for its target. |
| `cancelled` | A user cancelled the run. This takes precedence over every success and failure count: a cancelled run with failed or succeeded hosts is still `cancelled`. Hosts that had not started are recorded as cancelled and counted as not run. |

A host is skipped when another package operation holds it (busy), or, for a scheduled `update` or `security_update` run, when no window is open for it. The run's message gives the count of each reason, for example `2 systems skipped (busy)` and `1 systems skipped (outside maintenance window)`; an empty target says `No active systems matched the job target`. **Run now** never creates such a run: it refuses a job with no active target system before any history is recorded.

Job History, the Fleet Dashboard recent jobs, the activity feed and the jobs CSV export show the number of skipped hosts beside the status (`systems_skipped`; the export column is blank when the run recorded no per-system results). Job History has a **Skipped** filter and count. Runs recorded before the upgrade are read the same way without being rewritten: a host recorded as busy is counted as skipped and not also as failed, and a host recorded as skipped with the message `Cancelled before execution` is counted as not run. A run that an earlier version recorded as `completed` with a stored count of zero successful hosts is treated as `skipped` when it is used to decide a chain; one with no stored count keeps its recorded status.

A job you run once (not recurring) that was not paused during the run is `completed` afterwards, or `cancelled` if cancelled, whatever its run's status was. A recurring job returns to `scheduled` and runs again at its next time, unless you saved a change while it was running: a job you paused stays paused, a changed schedule is the one honored, and turning recurrence off leaves no timer for the job.

## Failed jobs

`Automate > Failed Jobs` is a convenience filter over Job History where any target system returned non-zero. It exists as its own page because it's the most-visited in an incident.

## Job templates

`Automate > Job Templates` saves a reusable job definition (target + params + schedule). Templates are great for "I run this same weekly patch job across 5 different smart groups" patterns - instantiate a template with a different target and you're done.

## Maintenance windows

`Automate > Maintenance Windows` defines recurring time windows for a system, a group or all systems. A group window applies to the systems directly in that group, not to those in its child groups. A window is a name + target + schedule + enabled flag.

A schedule is a set of weekdays with a start and an end time, read as clock times in the time zone saved with the window. A window saved without a time zone is read in UTC.

- The weekday names the local day on which the window starts. An end time earlier than the start time runs into the next day, so Friday 22:00 to 06:00 is open until 06:00 on Saturday. The end time is not included.
- Across a daylight saving change, clock times that do not exist never occur, and clock times that occur twice are open both times.
- An unknown time zone, a missing start or end time, equal start and end times, or an unreadable schedule is never open.
- The next opening shown for a host, the upcoming schedule and the check that decides a scheduled job all use these same rules, so they agree. Times are returned in UTC.

These rules are used by the windows check for scheduled jobs and by the schedule views. Patch plans, direct updates and patch remediation read their bound window differently; see [other work](#other-work).

Use windows for:

- Database servers where you want patches confined to Sunday 02:00-04:00
- Edge nodes in specific timezones
- Freeze periods (ship tag <-> no unattended changes)

### Scheduled jobs outside a window

These rules apply to jobs defined under **Automate**. Patch plans, direct updates
and patch remediation use windows differently; see [other work](#other-work).

A scheduled run of an `update` or `security_update` job checks each target host as its turn comes. A host is skipped for that run unless an enabled window that applies to it is open at that moment, judged in the time zone saved with the window. This includes a host that no window applies to.

- A skipped host is not queued or retried. A recurring job tries again at its next scheduled time, and skips the host again if no window is open then. Set the job schedule to fire inside the window. The skip message names the next opening, in UTC, only when one exists.
- A run in which every host was skipped is recorded as `skipped`, not `completed`. It raises `job_completed` with warning severity and a title such as `Job 'Nightly updates' skipped` (the job's name is in single quotes). Existing subscriptions still receive it, and it starts neither `on_success` nor `on_failure` jobs. A run with some hosts updated and others skipped is `completed` and lists the skip counts. A `job_failed` alert does not cover skipped hosts; watch for the warning or the history status.
- A job started by a dependency chain is checked in the same way.
- `package_scan` and `audit` jobs run at any time.
- **Run now** ignores maintenance windows for every job type.

### Other work

Patch work uses the window bound to its patch policy (or set on the plan), not
every window that targets a host:

| Work | With a window bound | With no window bound |
|---|---|---|
| [Direct and bulk updates](packages.md#direct-and-bulk-updates) | Accepted work waits while the window is closed and starts after it opens. | Not restricted to a window. |
| Unattended [patch remediation](patch-remediation.md) | Dispatches only while the window is open. | Can dispatch at any time that approval and the other rules allow. |
| A plan that carries remediation work and that you start yourself | Each host is rechecked and left pending while the window is closed. | Not restricted to a window. |
| Any other patch plan you build and start yourself | The window is not checked when you start or dispatch the plan. Do both inside the window yourself. | Not restricted to a window. |

For direct updates and remediation, a bound window is read in UTC, not in a saved time zone, and a bound window
that is missing, disabled or cannot be evaluated, including one that declares
another time zone, is never treated as open. Reboots from patch plans are
governed by the policy's separate reboot window; see
[reboot scheduling](patch-workflows.md#reboot-scheduling).

## Notifications

Job completion fires one of four events: `job_completed`, `job_failed`, `job_cancelled`, `job_rollback`. A `completed` run and a `skipped` run (no host acted on, with warning severity) both raise `job_completed`. Each creates an in-app Notification for the requesting user and, if any Alert Config subscribes to the event, dispatches to Slack / a webhook. See [Monitoring & Alerts](monitoring-and-alerts.md) for alert wiring.
