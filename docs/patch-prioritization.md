---
title: Patch prioritization
description: See which patch findings to look at first and why, tell confirmed from potentially vulnerable findings, follow each host's next action, look up one CVE across the fleet, and review a potential match without changing what Praxis enforces.
---

Patch prioritization ranks the open findings on your hosts so you can see what to look at first, and shows the evidence behind every ranking. It is a reading aid. It never decides whether a host is affected, whether a fix exists, or whether anything may be patched. Vendor package evidence and your patch approval and execution policy stay in charge of all three.

Open **Update > Patch Priorities**. Each host's own findings also appear on its advisory card, and the same data is available from the `patch/findings` routes of the API.

## Verdicts

Every finding carries one applicability verdict. A verdict says what is true of the host. It is kept apart from what to do about it.

| Verdict | Meaning |
|---|---|
| Confirmed affected | A distribution advisory says this installed build is affected |
| Potentially vulnerable | A CVE record plausibly matches the package, but no distribution verdict confirms or clears this build |
| Fixed | The installed build meets the distribution's fixed version |
| Not applicable | The distribution says this release or package is not affected |
| Unknown | The evidence is not enough to say, the stored evaluation no longer matches current evidence, or the host has no completed assessment. The reason is shown |

A vendor-fixed backport stays fixed. When the distribution has fixed a package with a backport, an upstream version range in a CVE record never turns it back into a finding.

Confirmed and potential counts are always separate. A host is counted once per CVE for each verdict, however many packages it holds for that CVE.

## Evaluated and current evidence

A verdict is computed when a host is assessed and stored with the evidence it was computed from. Praxis compares that stored evaluation with the evidence it holds now before it states a verdict. It compares the installed package (version, epoch, source and architecture), the host's distribution and release, the advisory's revision, the vendor target (its existence, fixed version, state, package, architecture and backport marker) and the CVE record's revision. It also checks whether a recompute for the host is queued or has failed.

When any of them differs, the finding is shown as **Unknown** with each reason, the verdict it last had, and what was evaluated beside what is current. A downgrade, a revised advisory, a replaced vendor target, a changed CVE record and a pending or failed recompute all work this way: a finding last evaluated as fixed is never asserted as fixed on evidence that has since changed. The next action is **Pending verification** until the host is reassessed. Such a finding stays in the ranking at reduced confidence, because an unproven finding is not a clear one.

## Potentially vulnerable

A potential match needs a credible package identity: the CVE record must name the installed package, or an application CPE product that corresponds to it, and the installed version must fall inside a reported affected range or be one Praxis could not rule out. A product name that merely resembles a package name is not enough and produces no finding.

A potential finding shows the package and installed revision, the CVE, the product or alias that matched, the affected range the record reports, and what is still uncertain, typically that an upstream range does not account for the distribution's backports. If the distribution has published a verdict for the exact installed build, that verdict wins: the candidate is suppressed rather than shown.

Filter the list to **Potentially vulnerable** to see only these.

## How the ranking is built

Each open finding gets a score from 0 to 100. The detail view lists every input with the points it contributed.

| Input | What it considers | Up to |
|---|---|---|
| Vendor severity | The distribution's severity for the advisory, or the CVE record's when no advisory applies | 35 |
| Known exploitation | Whether the CVE is listed in the CISA Known Exploited Vulnerabilities catalog | 30 |
| Host applicability | Confirmed ranks above potential | 10 |
| Fleet criticality | The host's recorded environment | 10 |
| Age | How long Praxis has seen the finding on this host | 10 |
| Restart outstanding | Whether the host reports a pending restart or reboot | 5 |

The result falls in a band: urgent (75 and above), high (55), medium (35) or low. Ties break on known exploitation, then severity, then CVE, host and package, so the same data always gives the same order.

An applicable finding that is listed as known exploited rises above an otherwise identical unlisted one.

### Missing intelligence is never good news

An input Praxis does not have is shown as missing and scored conservatively:

- An unknown vendor severity scores as medium, not low.
- Exploitation that cannot be established, because no catalog is loaded or the finding has no CVE, scores a share of the exploitation weight, not zero.
- A host with no recorded environment scores as production.
- A finding with no observation date scores a neutral share of the age weight.

A finding with missing severity or exploitation intelligence is never banded low. Stale evidence lowers the stated confidence of the ranking. It does not lower the score.

The confidence of a ranking is reduced, with each reason listed, when an input is missing, when the installed inventory, the repository listing, the vendor feed, the CVE record feed or the known-exploitation catalog is stale or was never loaded, and when the finding rests on evidence that was superseded after it was evaluated. The detail view shows when the repository listing was observed and which source it came from.

## Next action for each host

Beside the verdict, each finding shows the next action and why.

| Next action | Meaning |
|---|---|
| Pending vendor fix | The distribution confirms the host is affected and has not published a fix |
| Pending repository update | A fix exists, but this host's configured repositories do not yet offer it. Backport released is shown as vendor evidence alongside |
| Update available | A fresh listing of this host's repositories offers a version that meets the fix |
| Fixed | Fresh installed inventory confirms the fixed version |
| Stale evidence | The inventory or repository listing behind the conclusion is too old to rely on |
| Unassessed | The host has no completed assessment |
| Potentially vulnerable | A plausible match awaiting review or vendor evidence |
| Pending verification | The evidence the finding was evaluated on has changed, or a recompute is queued or failed, and the host has not been reassessed |

Stale evidence, unassessed, potentially vulnerable and pending verification are kept distinct so one is never mistaken for another. Evidence older than 72 hours counts as stale.

The detail view shows the installed, candidate and fixed revisions with the linked advisory. **Outcomes by next action** groups the fleet by these states with host counts, and lists CVEs whose hosts do not share one outcome. Select a group or CVE to drill into the hosts. Every group lists the findings it counts, including the closed ones: the Fixed group lists fixed findings and the Not applicable group lists the findings the vendor says do not apply, without any other filter.

## What Praxis observed, and when

For each host and CVE the detail view shows timestamps observed by Praxis rather than taken from the vendor, at three scopes that are labelled separately:

- **First detected on this host and CVE** and **Fix first observed available (host and CVE)** are the earliest across every package and architecture of the host that the CVE touches, and across every episode. A second package, or a finding that is resolved and later returns, never moves either one later.
- **This package and architecture first detected** and **Fix first observed for this package** belong to the one package row the finding is about. A second package of the same CVE has its own values.
- **Current episode began** and **Fix first observed in this episode** appear when a resolved finding has returned. An episode restarts only its own two values.

A fix observation is the first time a fresh listing of this host's own configured repositories offered a version that meets the fix. Each time is shown with the elapsed time, and is preserved across unchanged scans. A fix that is missing is shown as missing, with the reason. This lets you tell a long-standing finding whose fix appeared today from one whose fix has been available for weeks.

Detection is recorded whenever the host's evidence is recomputed, including when only a CVE record or the exploitation catalog changed.

## Remediation progress

Remediation is shown separately from the verdict: awaiting approval or window, in progress, held or skipped with the reason, failed, verification pending, still affected, verified fixed, or unknown.

A plan counts only when it was approved for this exact finding: the same advisory, an architecture the plan covers, the same fix version and, before it runs, the installed build it was prepared for. A plan for another package, advisory, architecture or fix is not shown as this finding's remediation.

A run that is pending or running is in progress and never verified. A run that finished successfully is verification pending until this package, not just the host, has been collected again after the run finished. After that it reads verified fixed or still affected only when the evaluation behind it is current. A finished run that recorded no outcome for the package, or one Praxis could not establish, stays unknown. Holds and skips show the recorded reason code, never the plan's details.

A package is shown as installed only on affirmative proof: a current evaluation, fresh installed inventory, and an installed revision at or above the vendor's fixed version. A dispatch that reported success, a verification that is still pending, or a stored verdict on its own never shows a package as installed or active; it is shown as not proven. When a fix is installed but the host still needs a restart or reboot, the package is shown as installed and not yet active.

Remediation progress reads patch plans and executions. It does not create, approve or run them. A plan or execution that touches a host outside your fleet scope is not described at all: it is hidden whole, so none of its metadata reaches you through a host you can see. Tenant administrators see all of it. The one exception is the CVE page and the status changes that link to it: there each host you can see shows the outcome of its own run once it has run (verification pending, failed, skipped and so on), so the pending and still-affected counts match the hosts listed. Whenever the run also covers hosts you cannot see, the plan, the execution and any reason text stay withheld, and so does everything that describes the plan or the run rather than your host's own outcome: that a plan is a draft, awaits approval or a maintenance window, is held or paused, or that your host has not started yet. Those hosts read as having no remediation, and they are not counted under any remediation state. This holds for every read and every response to an action.

## CVE status changes

The activity menu lists recent CVE status changes grouped by CVE. Praxis records a change the first time it observes it on a host:

| Change | Meaning |
|---|---|
| Exposure confirmed | The host is confirmed affected. A potential match is not a confirmed exposure. |
| Vendor fix published | The vendor published a fixed version, or a backport, for an affected host. |
| Qualifying update available | A fresh listing of the host's own repositories offers a candidate that meets the vendor's fixed version. |
| Verification pending, verified fixed, still affected | Where a governed update run stands once the package was collected again. See [remediation progress](#remediation-progress). |

Each change keeps the time it was first observed and its meaning. The line under it reads where the CVE stands now on every host you may see, from the current findings, with the remediation state of each host and how many hosts have an update offered. A change shows two counts: the hosts that ever went through it and, when different, how many are in that state now ("2 hosts (0 now)" reads as two hosts were awaiting verification and none are now). The now count and the list a link opens never depend on history: they come from the live findings for that exact CVE on every host you may see, so a host that was already affected when history began, or that was assessed before history existed and has no stored change at all, is counted and listed. Such a host is never announced as a change, and the count of hosts that went through a change stays a count of history, so the now count can be higher than the first ("1 host (2 now)"). When hosts of one CVE took different paths, each change shows its own counts. Each count links to the CVE page showing exactly the hosts behind it. Exposure opens the confirmed affected findings, vendor fix opens only the affected findings for which the distribution names a fixed version, a qualifying update opens the findings with an update offered, and verification pending, verified fixed and still affected open the findings whose update run stands in that state. Each count and the list it opens are built from the same findings, so they agree. The same views are available from **Show > Vendor fix** and **Show > Remediation** on the CVE page.

A change is written once. A feed refresh that changes nothing and an inventory scan that finds the same thing add nothing, however often they run. A finding that is fixed and later returns is a new occurrence of the same change, and so is a second run on a host that was updated again before anything was verified: the list keeps the time the change was first observed, and says how many times it repeated and when it last did. Each occurrence is counted once, however it arose, and the times of the most recent occurrences (up to ten, oldest first) are listed under the change. The number of times is how many separate occurrences the most affected host had, counted for that kind of change on its own; a different kind of change never adds to it.

A run that updates several hosts is recorded from the run itself when it finishes, so a host that installed the update shows verification pending as soon as the run ends, before its packages are collected again, and a host whose part of the run failed or was skipped does not. One run can span hosts that belong to different fleets. Each operator sees only the result for their own hosts; the plan, the run and the other hosts are not shown. Changes older than 30 days drop out of the list unless the CVE changed again.

Counts, times and the current state are limited to the hosts the signed-in user may see. A CVE with no host in scope is not listed, and a user with no granted hosts sees none. When a host is first observed after this history began, what it already had is stored as a baseline and is not announced as new.

Operators are notified through the notification menu, not once per host. A batch of changes that settled together becomes one announcement, and each operator who may see at least one of its hosts gets one notification per event type. What the notification says is worked out every time it is read, from the hosts the reader may see at that moment: a single CVE is named, several CVEs are summarized with their counts, and a grant that was revoked or has expired narrows or removes the notification. Nothing stored with it names a host, a count or a CVE. The event types are `cve.exposure_confirmed`, `cve.fix_published`, `cve.update_available` and `cve.verification`; each can be turned off in notification preferences.

An alert config that subscribes to these events receives one generic alert per announcement, never one per host. It says that CVE status changes were recorded and points to the activity menu, and it carries no host, count or CVE, because alert history can be read by operators whose fleet differs from the one the change concerned. A smart-group-scoped config receives none. Each external channel is delivered on its own: the channels an announcement concerns are recorded once, a worker owns a channel's delivery while it holds it and no other worker sends it, and a channel that fails is tried again by itself, up to six attempts, without sending again to the channels that already have it. Marking notifications read follows the same scope as reading them: a notification you can no longer see cannot be marked, and **mark all as read** leaves it unread.

## Coverage

The coverage panel shows how much of the fleet the assessment can see: hosts assessed and unassessed, assessed hosts whose assessment is not current, hosts with stale or missing inventory, the distributions Praxis has vendor advisories for, and the last successful feed refresh. A host that is unassessed, or whose inventory is stale or missing, is unknown. A short list of findings is never evidence that the rest of the fleet is clear.

## Look up one CVE

Enter a full CVE identifier in the lookup box. The result has its own address, so you can bookmark it or share it. It covers every distribution in your fleet scope and shows:

- counts of hosts that are confirmed affected, potentially vulnerable, fixed, not applicable, unknown and unassessed, with each host counted once;
- the evidence for each host, and a breakdown by distribution;
- exploitation status and when the catalog was last loaded;
- how complete the coverage behind the counts is.

The result is one of: not in the catalog, which no advisory, record or catalog entry Praxis holds names; no hosts in your scope; affected hosts found; incomplete; or assessed with no affected hosts.

Assessed with no affected hosts is said only when every host in scope has a current assessment. An assessment is not current when the host's installed packages are stale or missing, were collected again after the assessment, the host's distribution or release changed, or a recompute for the host is queued or has failed. That applies even to a host with no finding for the CVE, because the queued recompute may be about to add one. A stale evidence feed or a finding the evidence cannot decide also makes the answer incomplete. Hosts that are not assessed or not current are unknown, never clear. The status, the coverage block and the drill-down groups use this one definition.

Select any count, or use the **Show** control, to page through the hosts behind it: every verdict, including fixed and not applicable, every next action, the hosts with a finding, the assessed hosts with a current assessment that have none, the assessed hosts whose assessment is not current, and the hosts that are not assessed. Access is checked again every time the link is opened: someone with a narrower fleet scope sees only the hosts they may see, and a revoked grant takes effect on the next request.

## Recheck inventory and review a potential match

Administrators and maintainers with access to a host can:

- **Recheck inventory**, which collects the host's installed packages again and reports the findings as they now stand. If the host cannot be reached, the previous evidence is kept and the failure is reported.
- **Review** a potentially vulnerable finding by recording a decision (likely affected, likely not affected, or needs investigation) and a reason of 10 to 1000 characters.

A review is scoped to the evidence it was written against: the installed package (including its epoch and package type; an epoch of zero is a recorded value and differs from an epoch that was never recorded), the CVE record, the vendor advisories and the host's distribution and release. The installed identity a CVE match was evaluated against is stored with it: binary and source version, source package, epoch, architecture, package type and the host's distribution and release. A change to any of them makes the conclusion stale even when the binary version and the record revision are unchanged, and a stale conclusion cannot be reviewed until the host has been reassessed. The finding carries a digest of that evidence and the id of the latest review; a review request sends both back. If the evidence has changed since the operator was shown it, or another review was recorded meanwhile, the request is refused as stale and nothing is written. Reload the finding and review it again.

Every accepted review is added to the finding's history with its decision, reason, reviewer and the evidence it was bound to. A new review never overwrites an earlier one. When the evidence changes, the current review is shown as reopened, and the history shows which earlier decisions applied to which evidence.

A review annotates a finding. It cannot mark a package fixed, remove the finding from the counts, change its rank, or authorize remediation. Remediation is a separate, governed step described in [patch remediation](patch-remediation.md). Both actions are recorded in the audit trail, as described in the [audit schema](audit-schema.md).

## Related pages

- [Advisory feeds](advisory-feeds.md) describes where the evidence comes from and how fresh it is.
- [Patch workflows](patch-workflows.md) describes the plans, approvals and windows that actually apply patches.
- [Patch remediation](patch-remediation.md) describes how a confirmed finding becomes a governed update plan, by hand or by an operator-enabled rule, and how the result is verified.
