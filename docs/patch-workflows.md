---
title: Patch workflows
description: Patch policies, advisories, rings and waves, update plans, approvals, reboots, and rollback.
---

Praxis separates *inventory* (what is installed and updatable, covered in [packages](packages.md)) from *patching* (a governed, staged, approvable process). Everything below lives under the **Update** workspace.

## Patch policies

`Update > Patch Policies` defines **how** a set of hosts gets patched, not when a single job runs. A policy carries:

- **Scope** - which packages the policy governs: security-only, or an explicit allow-list / deny-list of package names. This is the blast-radius control; a too-broad scope means a policy can move more packages than you intended.
- **Rings** - an ordered list of host cohorts (e.g. `canary > early > broad`). Lower rings patch first so you catch a bad update on a few hosts before it reaches the fleet.
- **Maintenance window binding** - patches only dispatch inside the bound window (see **Jobs & Scheduling > Maintenance Windows**). No window means nothing is time-boxed.
- **Reboot behavior** - whether a patch that requires a reboot triggers one, and whether that reboot is held for the maintenance window.
- **Approval requirement** - whether producing/dispatching an update plan needs an approver.

> **The scope + ring pairing is the safety model.** A policy with a wide scope and a single ring patches everything everywhere at once. Start narrow (security-only, canary ring first) and widen deliberately.

## Patch advisories

`Update > Patch Advisories` holds native distribution advisories - Ubuntu USN, Debian security (DSA), and Red Hat updateinfo (RHSA). Praxis joins each advisory's fixed-package targets against host facts and installed packages to compute **per-host applicability** (`applicable` / `fixed` / `not_applicable` / `unknown`). To rank the findings by risk and follow each host's next action, see [patch prioritization](patch-prioritization.md).

Advisories arrive two ways, and both feed the same applicability engine:

- **Advisory feeds** refresh the Debian Security Tracker, Ubuntu USN OVAL and Red Hat CSAF advisories from the publishers on a schedule or with **Sync now**. Feeds are off by default, show how fresh each source is, and respect offline mode. See [advisory feeds](advisory-feeds.md).
- **Exploitation and CVE record enrichment** is optional. The CISA Known Exploited Vulnerabilities catalog marks advisories and findings whose exact CVE is known to be exploited, to help you choose what to patch first; it never changes whether a host is affected. Structured CVE records add upstream product and version evidence, and a distribution verdict for the exact installed build always wins over them. Both can also be loaded from a file with no network. See [advisory feeds](advisory-feeds.md#exploitation-and-cve-record-enrichment).
- **Import advisories** works with no network: pick a source and paste one raw native advisory object, a JSON array of them, or a Red Hat CSAF document downloaded from the publisher. The import records a run (status + imported/refreshed/unchanged/error counts) and recomputes applicability for affected hosts.

Each host finding separates the **vendor release** statement, the **repository candidate** the host's own repositories offer, and the **installed revision**. A finding the vendor confirms but has not yet fixed stays `applicable` (awaiting the vendor fix) and becomes eligible on the next refresh once a fix is published; it is not `unknown`. A host showing `unknown` has insufficient evidence, and the reason is shown - usually missing facts or inventory, which a facts refresh or package scan resolves.

A security-only plan selects a publisher finding only when the host's own repository offers the vendor fix. A package is patched by name, which also upgrades every installed architecture of it, so when another architecture of the same package is unknown or has not been assessed, the package is left unselected with that reason. A withdrawn advisory drops out of a plan preview, the host's findings, every count and smart groups that match on advisory fields immediately, before the host is reassessed. When a publisher corrects an advisory (for example raising the fix from revision 2 to 3), a host's earlier finding is not selected while the host waits for reassessment, and after reassessment it is judged against the corrected fix.

## Update plans, rings, and waves

`Update > Update Plans` is where a policy becomes a concrete, reviewable change. A plan is organized into **waves** that follow the policy's **ring** order: wave 1 targets the first ring, and later waves only proceed once earlier ones are healthy.

On a plan's detail page you see the per-wave, per-host package changes *before* anything runs. Building a plan flips metadata only - it never touches a host.

[Direct and bulk updates](packages.md#direct-and-bulk-updates) from the package pages are plans too, generated from each host's effective policy and named `Direct update on ...`. Their packages, revisions and windows are frozen: they cannot be refreshed, their windows cannot be replaced, and each runs only once. Submit a new update to change the scope.

**A plan with nothing to install will not start.** If no host in the plan has selected package work that can actually be dispatched, starting the execution is **refused with `no_selected_packages`** rather than recorded as a run. Praxis does not create a successful execution that installed nothing, so a green execution always means real package work was attempted. Mixed plans are unaffected: hosts with no applicable work are skipped individually, and the hosts that do have work still patch. The refusal says which case it is - the plan selected nothing at all, the selected work has no dispatchable host left (for example its target system was removed), an earlier run already applied the work, or an earlier attempt failed or only partly succeeded, in which case it reports how many package results succeeded out of the total.

## Approvals

When the policy requires approval, dispatching a plan (or a rollback) is gated: an approver reviews the frozen plan and approves, rejects, or the request is cancelled. Approvals can be multi-level. The approval snapshots ("freezes") the plan so what gets dispatched is exactly what was approved, even if the live inventory shifts afterward.

Approval queues for patch and command actions are reachable from **Operate > Approval Queue** and the plan and rollback surfaces themselves.

## Reboot scheduling

Reboot behavior is a **patch policy** setting, not a separate screen. When a patch needs a reboot, the policy decides whether Praxis reboots the host and whether that reboot is deferred into the bound maintenance window. After a reboot, Praxis re-checks the host so you can confirm it came back and the update actually took effect.

> **A reboot can reach a host.** Enabling automatic reboots without a maintenance window means a security patch can bounce a production box immediately. Bind a window unless you intend that.

### Reboot evidence

**The decision is made from a fresh observation, not from stored inventory.** After a host's package work succeeds under `if_required`, Praxis asks the host directly instead of reading the `reboot_required` fact collected by the last inventory sweep, which predates the update. Each package family answers through the indicator it treats as authoritative:

- **Debian family**: the `/var/run/reboot-required` or `/run/reboot-required` marker.
- **RPM family**: `needs-restarting -r`, read from its exit status (`0` no reboot needed, `1` reboot needed). Any other status is the tool failing rather than an answer. `needs-restarting` ships in `dnf-utils` / `yum-utils` and is absent from a minimal install; see [known distro-specific limitations](support-matrix.md#known-distro-specific-limitations).

The probe is read-only. It rides the same transport and sudo method as the package command, installs nothing, and reboots nothing.

Each observation is recorded on the reboot row under `decision_details.reboot_evidence`: the value, the indicator it came from (`source`), the probe `outcome`, the UTC `collected_at`, the package `family`, the `exit_code`, and a bounded `detail`. The reboot CSV export carries `reboot_evidence_source`, `reboot_evidence_outcome`, and `reboot_evidence_collected_at`.

An observation is reused for up to an hour, and only when it was collected at or after the host finished its package work, so a pre-update reading can never decide a row. Hosts on `never` or `always` are not probed at all, because the answer cannot change their decision; their rows record the outcome `not_collected` with the reason.

**Unknown evidence fails closed.** A row reads `not_required` only on a fresh, successful, negative observation. Everything else - missing, stale, unsupported, timed out, transport failure, malformed output, or a failed probe - produces a **pending** row with the decision code `reboot_evidence_unknown`. On such a row `reboot_required_fact` is `null`, and null does not mean "no reboot needed": read it together with the decision code. Pending rows keep dependent waves blocked with the gate reason `prior_wave_reboots_in_progress`.

An unknown row is never scheduled, and no reboot is sent for it. To clear it, fix why the host could not answer (install `dnf-utils` on an RPM host, restore connectivity), then re-run the reboot reconcile for that execution. The reconcile removes the reboot when the host reports that none is needed, and schedules it when one is. A scheduled reboot that is still needed keeps its time. A reboot that has been sent is never scheduled or sent again, including one that then failed verification. A reboot refused before anything was sent because of the credential's sudo method can be reconciled back into the queue.

### When the reboot queue is incomplete

The queue answers "what still has to reboot". It also reports whether it is a complete account of the run. `GET /patch/update-executions/{id}/reboots` and `GET /patch/update-plans/{id}/reboots` return a `summary.reconciliation` block: `status` (`ok`, `incomplete`, or `failed`), `action_required`, `succeeded_host_count`, `reboot_row_count`, `missing_row_count`, and `last_failure`. The plan-scoped response adds `execution_ids_action_required`.

While `action_required` is set, **the counts are not that answer**, and the plan and execution detail pages carry a *Reboot queue incomplete* warning saying so. `incomplete` means hosts finished patching without a queue row; `failed` means a reconcile pass itself failed.

A failed pass also records a marker on the execution, emits the audit action `patch_update_execution_reboot.reconcile_failed` with outcome `failure`, raises a `patch.reboot_required` notification at `error` severity, and blocks dependent waves with the gate reason `reboot_reconcile_failed`.

Re-run the reboot reconcile for the execution to rebuild the queue. A successful pass clears the marker.

**A staged rollout waits on its reboots.** The reboots of a wave are scheduled as soon as the wave completes, and can be sent and verified while the execution is still running. A later wave starts only when every reboot of the earlier waves is healthy or not needed. A failed reboot keeps the later waves waiting; check the host, then cancel the execution and create a new plan for the remaining hosts.

**Sending and verifying.** Sending due reboots acts on completed waves of a running execution, or on a finished one. Praxis collects the host's facts immediately before sending, stores them with the record that the reboot is being sent, and does not send a reboot without that baseline. A pause or cancel that arrives while a batch is being sent stops the reboots not yet sent. For a direct update, the confirmed window and policy and the access of the requester and the sender are checked again for each host after its facts are read, the window is judged against the clock once more immediately before the command is sent, and a host with a package command that has no result yet is not rebooted. Praxis waits up to 60 seconds for the reboot command; a direct update's reboot with no answer is left for verification to decide and is not sent again. Verification collects the facts again and compares uptime and kernel. A verification interrupted by a restart is taken up again by the next **Verify reboots**.

**Pending reboots retry once you fix the window.** If a reboot can't be scheduled because the maintenance window is missing, disabled, or unusable (for example, bound but with no valid time range), the reboot stays **pending** with a structured reason (`window_missing`, `window_disabled`, or `window_unusable`) instead of failing. Correct the window and re-run scheduling/promotion - the pending reboots dispatch on the next pass, with no need to rebuild the plan.

**Credentials must declare how to escalate.** Patch, rollback, and reboot dispatch honor the host credential's sudo method (`none`, `nopasswd`, or `password`). If a credential has no sudo method set, or an unrecognized one, dispatch is **refused with a structured condition on the row** (`missing_sudo_method` / `unknown_sudo_method`) instead of silently running unprivileged and failing opaquely as non-root. Set a valid sudo method on the credential, then re-dispatch.

## Rollback

If a dispatched update causes trouble, open the **Rollback** panel on the plan execution (`Update Plans > plan > execution`). Rollback is never automatic - it walks an explicit lifecycle:

1. **Evaluate** - Praxis computes rollback feasibility for the execution.
2. **Request approval** - a feasibility summary plus a frozen-plan preview goes to an approver; approvers vote.
3. **Start dispatch** - once approved, rollback begins, batch by batch.
4. **Dispatch next batch / Cancel** - you advance or stop the rollback per cohort, watching per-host state.
5. **Verify due** - after the rollback completes, verification confirms hosts are back to the intended state.

The frozen plan preview always reflects the approval snapshot, not live package state - so an approver reviews exactly what will be undone.

## Related

- **Packages** - inventory, available/security updates, and the support matrix for which package families are serviceable.
- **Compliance Workflows** - turn failing evidence into approved remediation.
- **Patch remediation** - turn confirmed host CVEs into governed update plans, by hand or by an operator-enabled rule: [patch remediation](patch-remediation.md).
- Linux support matrix: [supported distributions](support-matrix.md). Hardening: [production hardening](production-hardening.md).
