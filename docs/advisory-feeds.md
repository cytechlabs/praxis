---
title: Advisory feeds
description: Keep Debian, Ubuntu and Red Hat security advisories current from the publishers, see how fresh they are, and understand the vendor, repository and installed evidence behind each host finding.
---

Praxis can refresh its advisory catalog directly from the three upstream publishers, on a schedule or on demand, and join each advisory to your hosts. The same catalog can also be loaded by hand with **Import advisories**, which works with no network at all. Both paths feed one advisory store and one applicability engine, so a host's finding looks the same either way.

Open **Update > Patch Advisories > Sources** to see and control the feeds.

## What is fetched

| Feed | Publisher format | What Praxis stores |
|---|---|---|
| Debian Security Tracker | Security Tracker JSON | One advisory per CVE. Targets are Debian **source** packages per release, with the vendor state: fixed (with the fixed version), or open (confirmed affected, no fix yet). |
| Ubuntu USN OVAL | OVAL, bzip2 XML, one file per release | One advisory per USN. Targets are **binary** packages, taken from the publisher's own source-to-binary list, with the fixed epoch, version and revision. |
| Red Hat CSAF | CSAF 2.0 advisories, discovered through `changes.csv` and `deletions.csv` | One advisory per RHSA. Targets are binary RPMs per architecture and release stream, with the fixed `epoch:version-release`. |

Each advisory keeps its source identity (for example `RHSA-2024:2290`, `USN-6663-3` or `CVE-2024-0727`), the publisher revision it was last changed at, and its CVE references.

### What is not covered

Coverage you cannot see is a risk, so the limits are stated here and reported in each feed's coverage summary.

- **Ubuntu kernel notices.** Canonical models kernel and live-patch notices as running-kernel checks, not package versions. They have no package target, are counted as unmapped, and are not guessed at. Hosts are neither flagged nor cleared for them.
- **Red Hat layered products and extended streams.** Only standard RHEL products become targets. OpenShift, other layered products, and the EUS, E4S, AUS and TUS streams are not matched to a standard RHEL host. An advisory with no standard RHEL package is not stored.
- **RHEL derivatives.** Rocky Linux, AlmaLinux and CentOS Stream report their own distribution identity and are not matched to Red Hat advisories.
- **Debian history.** Resolved CVEs older than the configured year are skipped (see scope below). A CVE that is still open is always kept and followed, so when Debian later records its fix the fix is received even if the CVE is older than that year, and it stays in the catalog through every later snapshot for as long as Debian still lists it. Entries Debian marks `unimportant` or `end-of-life`, and CVEs whose status is `undetermined`, produce no target.
- **Red Hat modular packages.** A fix for an RPM module stream (for example `perl:5.32`) is recorded with its stream, but hosts do not report which module streams they have enabled, so a modular fix is never matched to a host affirmatively; it stays unknown.
- **Backports.** None of the three publishers states whether a release fix is a backport, so Praxis never claims one. For Debian the unstable-release fix version is kept as evidence you can compare with the release fix.

A host on a release the publisher does not cover gets no finding for it. That is deliberate: no evidence is neither "affected" nor "clear".

## Enable, schedule and scope

Feeds are **off by default**, so a new or disconnected installation never reaches out. An administrator enables a feed, chooses how often it refreshes (1 to 168 hours, in plain hours, never a cron expression), and sets its scope:

- **Releases.** Debian codenames (`bookworm`, `trixie`), Ubuntu codenames (`jammy`, `noble`), and Red Hat major versions (`8`, `9`, `10`).
- **Debian: resolved since year.** Only CVEs from this year on are imported when resolved.
- **Red Hat: since year, types and per-run limit.** The first sync works through the index oldest first, a bounded number of advisories per run (default 1000), and continues on later runs until caught up. Types are `rhsa` (security, default), `rhba` and `rhea`.

Editing the scope changes only what you send: the releases replace the stored list, and any advanced option you set earlier is kept unless you change or clear it. Changing the scope clears the resume position so the next refresh reads under the new scope, and lets that one snapshot be smaller than the last without being refused. A scope change that is saved while a refresh is running discards what that refresh fetched under the old scope, including its validators, and the feed is refreshed again at once under the new one. **Narrowing** the scope takes effect immediately: targets for releases that are no longer in scope are removed, and a Red Hat advisory left with no release in scope, or older or of another type than the new bounds allow, is withdrawn with the reason, and the affected hosts are queued for reassessment. Widening the scope again restores what narrowing removed, even though the publisher's data has not changed. Advisories you imported by hand are never touched.

A mirror `base_url` must be an `https` URL with no credentials, query string or fragment. Authenticated mirrors are not supported, and such a URL is refused before anything is stored, logged or audited.

Roles: administrators configure feeds. Administrators and maintainers can **Sync now**. Everyone signed in can read feed status. Every configuration change and every refresh outcome is audited (see [the audit schema](audit-schema.md#advisory-feeds)).

## How a refresh behaves

- **Guarded requests.** Every request goes through the outbound guard: the target address is validated and the connection is pinned to it, private, loopback and cloud-metadata addresses are refused, plain `http` to a public host is refused, and redirects are never followed. The scheme and address rules are applied again to every address a request can be sent to, including when private targets are allowed: plain `http` is only ever sent to a private address you allowed (a name that also resolves to a public address never gets it), and unspecified, multicast, reserved and link-local addresses, which include the cloud metadata address, are never reachable.
- **Bounded.** Response size is limited before and after decompression, so neither a large body nor a compression bomb is accepted. XML is parsed with a parser that refuses any DOCTYPE or entity declaration wherever it appears, resolves nothing external, and bounds how much it retains. Ubuntu release files are parsed one at a time, so memory is one file rather than the sum, and all of one refresh's files together are capped.
- **Retried and rate limited.** Connection errors, timeouts, 429 and 5xx are retried with backoff (a `Retry-After` is honored up to 30 seconds). Requests are paced; Red Hat advisories default to four per second.
- **Conditional.** ETag and Last-Modified are sent, so an unchanged publisher costs a few small requests and the run is recorded as *unchanged*, which still counts as a successful verification.
- **One at a time.** A refresh already running for a feed, on any worker, is reported and not duplicated. A run whose worker died is closed as *interrupted* and does not block the feed.
- **Last good snapshot.** Debian and Ubuntu catalogs are parsed completely and applied, together with their withdrawals, in one transaction. A malformed, truncated or unavailable publisher leaves the previous snapshot, its timestamps and `last successful refresh` exactly as they were. Red Hat advisories are applied in batches with a resume cursor, so an interrupted run continues after the last committed advisory instead of starting over. A document that cannot be fetched or read stops the refresh at that document: everything before it is kept, the cursor stays in front of it, the run is recorded as failed, and the next run tries it again. A document is never skipped, and a run in which a document failed is never counted as a successful refresh.
- **Corrections.** An advisory whose content changed is refreshed and its revision updated; unchanged advisories are left untouched. When Red Hat corrects a document so that it no longer has any supported target, the advisory it previously produced is withdrawn, with its targets and the host findings built from them, in the same transaction that moves the resume position.
- **Withdrawals.** An advisory the publisher removes (absent from a full snapshot, or listed in Red Hat's `deletions.csv`) is marked withdrawn with the reason and stops contributing findings; it stays visible under the *Withdrawn* filter. A withdrawn advisory that reappears is restored. The withdrawals and the deletion position that records them are saved in one transaction, a large deletion list is applied a bounded number at a time with the remainder shown as backlog, and a snapshot that would withdraw more than half of the catalog is refused as a probable bad publish.
- **Your records win.** A publisher advisory with the same identity as one you imported by hand never overwrites, takes over or withdraws it; the collision is listed in the run details.
- **Corrections of any kind.** A change to severity, CVE references, title, description, links, dates or any target field (version, state, architecture, module or the vendor's own evidence) refreshes the advisory, not only a change to its main document.

After a refresh changes advisories, the affected hosts are queued for reassessment in the same transaction that saves the change, so the work is recorded if and only if the change is. A crash or a partial run leaves exactly the unfinished hosts queued, and the next refresh, even one that finds the publisher unchanged, and the freshness watchdog both resume them. Hosts are also re-evaluated when their package inventory changes, when their distribution or release facts change, and when they are first enrolled.

## Freshness and the expected schedule

Each enabled feed shows its last successful refresh, the publisher's own timestamp and revision, the expected refresh interval and next expected refresh, and one of four freshness states:

| State | Meaning |
|---|---|
| Disabled | The feed is off. |
| Never | Enabled but no refresh has succeeded yet, and the first deadline has not passed. |
| Fresh | A refresh succeeded within twice the configured interval. |
| Stale | No successful refresh within twice the interval. A feed that has never succeeded becomes stale at its first missed deadline, counted from when it was enabled, and stays stale until a refresh succeeds. |

Freshness is **derived from the last successful refresh**, not from refresh run records. A feed whose scheduler stopped, whose runs never started, or whose runs all fail therefore reads as stale on its own deadline, and the *stale* and *recovered* transitions are recorded once each by a separate watchdog. Opening the Sources page also evaluates it, so a stopped scheduler is visible without waiting for the watchdog.

The activity menu and the Patch Advisories page show affected host coverage (hosts assessed, affected and unknown), the number of findings awaiting a vendor fix, the time of the last completed assessment, and each feed's freshness. A host counts as **assessed** only when an assessment of it has completed from a completed package inventory and the catalog covered its distribution and release when it was made, so a host with no findings in a covered release is assessed, while a host that only has facts, a host never inventoried, and a host in a release no publisher or import covers are not (a host stays uncounted until its pending reassessment completes). Only counted hosts contribute findings and the assessment time, and only active advisories are counted: a withdrawn advisory disappears from the host's findings, the fleet totals and the activity menu at once, even before its hosts are reassessed. The numbers and the timestamp are limited to the hosts the signed-in user may see, and are empty for a user with no granted hosts.

## Offline mode and manual import

Set `ADVISORY_FEEDS_OFFLINE=1` on the backend to make no outbound advisory request at all. This setting belongs to advisory feeds only; it does not change any other outbound connection. Scheduled and manual refreshes then record a *skipped* run and an audit event, and **Sync now** answers with a clear message. Enabled feeds are still reported as stale while offline, so a feed left on in a disconnected install is not silently trusted.

**Import advisories** keeps working with no network and accepts, per source:

- Ubuntu, Debian and Red Hat advisory objects in the shapes described in [patch workflows](patch-workflows.md#patch-advisories).
- A Red Hat **CSAF document** downloaded from the publisher, imported as it is.

An imported advisory is owned by you; a feed refresh updates it if the same advisory arrives, but never withdraws it.

If your hosts reach a mirror of the publishers rather than the internet, set an `https` `base_url` in the feed's scope options. A mirror on a private address additionally needs `ADVISORY_FEED_ALLOW_PRIVATE_TARGETS=1` on the backend, which opens private targets for advisory feeds only.

Network access needed when feeds are enabled: `security-tracker.debian.org`, `security-metadata.canonical.com` and `security.access.redhat.com`, over HTTPS.

## What a host finding tells you

Each finding keeps three kinds of evidence apart, each with its own observation time, so you can see why Praxis reached a verdict. The vendor's observation time belongs to the advisory itself: it is when a refresh that read the publisher's statement committed it. It is a different thing from the advisory's revision, the host's package observation, the repository listing and the feed's own freshness, so a Red Hat refresh that committed some documents and then failed still dates the statements it did commit, and a later batch of unrelated documents leaves those times alone. An advisory you imported shows its import time.

When a publisher corrects an advisory (for example raising the fix from revision 2 to 3) a host's earlier finding is shown as **Pending reassessment** until the host is reassessed, in the host's advisory list, its evidence and the plan preview alike, and it is never offered for patching in that state. Its vendor details stay marked **Superseded** and keep the revision, fix and observation time of the statement the finding was evaluated against; the statement now published is named separately, with its own revision and time. After reassessment the finding shows the corrected fix and is judged against the host's repository again. Pending applies only to a finding that was matched to a vendor statement that has since changed or been removed. A host whose release, architecture or module stream the publisher does not cover stays **Insufficient evidence** with the reason the coverage gives, and is never shown as pending.

**Vendor release.** The publisher's statement for the host's distribution and release: the release it matched, the vendor state, the fixed version, the package it names (a Debian source package or an RPM or deb binary), the architecture and module stream, and a **backport** marker only when the publisher states one (none currently does). A match is always affirmative: for Red Hat the minor release must be the stream the fix was published for, so a fix published for 9.4 says nothing about a 9.2 host, and a host that reports only `9` cannot be matched to a minor stream; both stay unknown. Multilib hosts keep one finding per architecture.

**Repository candidate.** What this host's configured repositories offer for the package, from the host's latest available-updates listing, with the candidate's own epoch and architecture (never copied from the installed package). It is *unknown* unless that listing succeeded against verified metadata within the last 72 hours; a missing, stale, cached, partial or failed listing, or a candidate recorded by a scan that could not vouch for it, never reads as "no update available" and never replaces a verified candidate.

**Installed revision.** The version the host runs, with epoch, architecture, and, for Debian, the source package and source version the vendor statement is compared against.

The finding state combines them using each distribution's own version ordering (epochs, `~` pre-releases and revisions for Debian and Ubuntu; epoch, version and release for RPM):

| State | Meaning |
|---|---|
| Applicable | The release is affected and the installed revision is older than the vendor fix, or the vendor confirms the release is affected and has **not published a fix yet**. |
| Fixed | The installed revision meets or exceeds the vendor fix. |
| Not applicable | The package is not installed, or the vendor reports the release not affected. |
| Unknown | The evidence is insufficient to decide. The reason is shown. |

A finding with no published fix stays **Applicable** and visible; it is not Unknown and not Fixed. When the vendor later publishes the fix, the next refresh updates the same finding with the required version and, once the host's repositories offer it, it becomes eligible for patching without another import.

Eligibility combines the vendor fix with the repository candidate: **eligible** (a fresh candidate meets the fix), **awaiting vendor fix**, **repository behind** (the repositories do not yet offer the fix), **repository unknown**, or not needed.

Common reasons a finding is Unknown, and what to do:

| Reason shown | What it means | What to do |
|---|---|---|
| Source package mapping not recorded | A Debian advisory names a source package and the host's inventory predates source tracking. | Run a package scan on the host. |
| Installed epoch not recorded | An RPM fix states an epoch and the inventory predates epoch tracking. | Run a package scan on the host. |
| Installed architecture not recorded, or publisher lists no fix for architecture | The architecture cannot be matched to the publisher's per-architecture fixes. | Rescan; if the architecture is unsupported by the publisher, assess it another way. |
| Publisher lists fixes for release X but none for Y | The host's release is not one the publisher's fix was published for. | None needed; the host is not claimed fixed or affected. |
| The fix is for an RPM module stream | Hosts do not report their enabled module streams. | Assess modular packages another way. |
| Version compare failed | A version does not parse under the distribution's grammar. | Check the installed version string on the host. |

## Troubleshooting

| Symptom | Likely cause |
|---|---|
| Feed shows *never* or *stale* and last error mentions the outbound policy | The publisher name resolved to a private address, or a mirror needs `ADVISORY_FEED_ALLOW_PRIVATE_TARGETS=1`. |
| Last error mentions HTTP 5xx after 3 attempts | The publisher was unavailable. The previous snapshot is kept and the refresh retries within 30 minutes. |
| Last error says the snapshot is less than half the size of the last good one | The publisher served a truncated catalog. Nothing was withdrawn. Change the scope if the shrink is intended. |
| Red Hat shows a backlog | The first sync is bounded per run and continues automatically; the backlog count falls each run. |
| Hosts show no findings for a release | The publisher does not cover it, or the release is not in the feed's scope. |
| Last error names an advisory id and a document problem | That one Red Hat document could not be read. The refresh stops there and retries it each run; the documents before it are kept. |

## Rolling back

Downgrading Praxis past the revision that introduced advisory feeds removes publisher-fed advisories, which the next refresh re-creates. It never converts or deletes advisories you imported by hand: if any of them carries per-architecture, modular, source-package or not-affected targets the earlier schema cannot hold, the downgrade stops before changing anything and lists them. Export those advisories and remove them deliberately, or stay on the current revision.
