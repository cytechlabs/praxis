---
title: Run a patch window
description: Set up routine patching around an agreed maintenance window, and know which work the window holds.
---

Routine patching should be boring: it happens inside a window someone agreed
to, and you can tell when it did not work.

## 1. Define the window

**Automate > Maintenance Windows > New**. A window is a name, a target (a host, a
group, or the whole fleet), a schedule, and an enabled flag. Use the plain
language schedule builder.

Define windows around the constraint that actually exists: a database host that
may only be touched on Sunday early morning, an edge site in a different
timezone, a change freeze before a release.

A window carries the time zone it was saved with. Scheduled jobs and the schedule views read it in that zone, including overnight windows and daylight saving changes; a window saved without one is read in UTC. Patch policy work (direct updates and remediation) reads its bound window in UTC, so define a window you bind to a policy in UTC. What a window does depends on how the work starts:

- A **patch plan you build and start yourself**, with no remediation work in it,
  is not held or refused because its window is closed. Start and dispatch it
  inside the window. A future scheduled start time on the plan does refuse an
  early start.
- A **plan carrying remediation work** that you start yourself rechecks each host
  and leaves it pending while the bound window is closed.
- A **direct or bulk update** under a policy with a window waits while it is
  closed and starts after it opens. See
  [direct and bulk updates](packages.md#direct-and-bulk-updates).
- **Unattended patch remediation** under a policy with a window dispatches only
  while it is open. With no window bound it can dispatch at any time. See
  [patch remediation](patch-remediation.md).
- A **scheduled `update` or `security_update` job** skips each host that has no
  open window in the window's own time zone, and does not queue it. See
  [scheduled jobs outside a window](jobs-and-scheduling.md#scheduled-jobs-outside-a-window).
- A **reboot** from a patch plan is governed by the policy's reboot window.

## 2. Bind the window to a patch policy

**Update > Patch Policies**. Bind the window to the policy that governs these
hosts. Direct updates and unattended remediation under a policy with no window
binding are not time-boxed, whatever windows exist elsewhere.

Set the reboot behaviour at the same time. The useful combination for routine
patching is to allow reboots and bind a reboot window, so a patch that needs a
restart does not bounce a host in the middle of the day.

## 3. Order the rings

Rings are cohorts, patched in order. A workable default:

1. **canary**, a handful of hosts you can afford to lose for an hour.
2. **early**, a representative subset including at least one of each host role.
3. **broad**, everything else.

Later waves proceed only when earlier ones are healthy, so an ordering that puts
something representative early is what makes staging worth anything.

Use a smart group for each ring where you can, so cohort membership follows the
fleet instead of drifting as hosts are added. See
[fleet and hosts](fleet-and-hosts.md).

## 4. Decide whether approval is needed

If your change process requires sign-off, set approval on the policy. The plan
is frozen when it is approved, so an approver reviews exactly what will run.

For routine security-only patching inside an agreed window, many teams do not
require per-window approval. That is a policy decision, not a technical one.

## 5. Run it, then check the tail

After each window, the interesting hosts are the ones that did not finish
cleanly:

- **Update > Update Plans**, open the execution and filter to failures.
- Praxis sends scheduled reboots inside the reboot window and verifies them on
  its own. Look for failed and held rows in the reboot table of the plan, and use
  its [reboot controls](patch-workflows.md#reboot-controls).
- Pending reboots that could not be scheduled stay **pending** with a reason
  (`window_missing`, `window_disabled`, or `window_unusable`) rather than
  failing. Fix the window and reconcile the reboot queue.
- Editing a reboot window holds the queued reboots of plans approved with its
  earlier definition. Restore it, or plan and approve the work again.
- A host refused with `missing_sudo_method` or `unknown_sudo_method` has a
  credential that does not declare how to escalate. Set a valid escalation
  method on the credential, then re-dispatch or reset the failed reboot.

## 6. Make failures reach you

If you also run scheduled jobs, subscribe an alert configuration to
`job_failed`. That event comes from jobs, not from patch plan executions, and a
run whose hosts were only skipped does not raise it; that run is recorded as
`skipped` and raises `job_completed` with warning severity. Check the plan page and the
job history after each window. See
[monitoring and alerts](monitoring-and-alerts.md).

## Common mistakes

- **A window bound to nothing.** For patch work, the binding lives on the patch
  policy. Scheduled jobs instead use the enabled windows that target the host.
- **Expecting every hand-started plan to wait.** The window does not hold a plan
  that carries no remediation work.
- **A single ring.** One ring is not staging; it is the whole fleet at once.
- **A window too short for the fleet.** A direct update or remediation work
  leaves unstarted hosts pending for a later opening. Another plan that you
  dispatch yourself is not stopped when the window closes. Either widen the
  window or raise the parallelism.
- **A reboot behaviour with no reboot window.** Nothing is scheduled or sent, so
  hosts keep running the old kernel until someone reboots them.

## Related

- [Patch workflows](patch-workflows.md)
- [Jobs and scheduling](jobs-and-scheduling.md)
- [Roll back a bad update](guide-rollback.md)
