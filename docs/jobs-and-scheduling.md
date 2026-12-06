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

Toggle `is_recurring` off for a one-shot job. Saving it does not run it; start it with **Run now**, which ignores maintenance windows.

> **Restart the backend after changing a recurring schedule.** The scheduler registers recurring jobs when the backend starts. A recurring job you create or reschedule afterwards does not fire on the new schedule until the next backend restart, even though a next run time is shown; a rescheduled job keeps its old timing until then. The same applies to a job that was paused when the backend started and is resumed later. After a restart, confirm the first run in **Job History**.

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

- `on_success` - run only if the upstream completed successfully
- `on_failure` - run only if the upstream failed (useful for remediation jobs)
- `on_complete` - run whenever the upstream finishes, regardless of outcome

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
- A run in which no host failed is recorded as `completed` and raises `job_completed`, even if every host was skipped. The history entry says how many systems were skipped outside a maintenance window. Check it; a `job_failed` alert does not cover skipped hosts.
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

Job completion fires one of four events: `job_completed`, `job_failed`, `job_cancelled`, `job_rollback`. Each creates an in-app Notification for the requesting user and, if any Alert Config subscribes to the event, dispatches to Slack / a webhook. See [Monitoring & Alerts](monitoring-and-alerts.md) for alert wiring.
