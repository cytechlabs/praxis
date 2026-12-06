---
title: Advisory feeds
description: Keep Debian, Ubuntu and Red Hat security advisories current from the publishers, add optional CISA exploitation and CVE record evidence, see how fresh each source is, and understand the evidence behind each host finding.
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

### Stale and recovered notices

When an enabled feed goes stale, every active operator who relies on it gets one notification, and one more when fresh data returns. The notice names the source, the time of its last successful refresh (or says it never succeeded), how many of the operator's own hosts the source covers, and the next step: open **Update > Patch Advisories > Sources**, read the last error and run **Sync now**, or check that the server can reach the publisher.

A host relies on a distribution feed when it reports that distribution and its release is one the feed imports, matched by the same rule the assessment uses: `bookworm` and `12` are the same Debian release, `jammy` and `22.04` the same Ubuntu release, and Red Hat advisories apply to `rhel` hosts on an imported major release. A host that reports another distribution, such as a rebuild, or a release the feed does not import is not counted. The known exploited and CVE record sources apply to every host. The count is worked out when the notification is read, over the hosts the reader may see at that moment, so a revoked or expired grant narrows it, and an operator with no host the source covers is not notified. The notification stores no count.

Each stretch during which an enabled feed is stale is recorded as one outage, and the watchdog reconciles it on every pass, not only when the feed first turns stale. A source that was already stale when this was introduced, or that stayed stale while offline mode held it idle, is therefore announced once, within one watchdog pass of starting or of offline mode ending. The notice is sent once per outage: further watchdog passes, page loads and refresh failures while the feed stays stale add nothing. A recovery notice is sent only when a stale notice was, and only once the feed has succeeded again: a success newer than the last one the outage began with. A feed that merely reads as fresh again because its refresh interval was lengthened has not returned fresh data, so its outage stays open and nothing is announced; it ends when a refresh really succeeds, or when the feed is switched off. Reconciling is serialized per source and judged again under that lock from the source as it is then, so a refresh that succeeds, a feed that is switched off and a stale reading that was taken earlier cannot each act on an outdated state; whichever runs last agrees with the data. A failure while announcing is rolled back with its claim and tried again on the next pass. These cases raise no notice:

- A feed that is switched off. Switching a stale feed off ends the outage without a recovery notice.
- An enabled feed in offline mode. It is still reported as stale on the Sources page, but the outage is not announced, and loading a file by **Import advisories** that restores freshness ends it without a recovery notice.

The event types are `feed.stale` and `feed.recovered`. Each operator can turn them off in notification preferences. An alert config can subscribe to them to send one generic alert to Slack or a webhook, naming the source and its last success and carrying no host count. An alert config scoped to a smart group is not sent these notices, because a feed outage is not attributed to one host. Each channel is delivered and retried on its own, and a channel that already has the alert is never sent it again.

## Offline mode and manual import

The shipped Compose files do not pass the two advisory feed settings named on
this page from `.env` to the backend. Set them in a Compose override file, for
example `docker-compose.feeds.yml`:

```yaml
services:
  backend:
    environment:
      - ADVISORY_FEEDS_OFFLINE=1
      # Only for a mirror of the publishers on a private address:
      # - ADVISORY_FEED_ALLOW_PRIVATE_TARGETS=1
```

Add `-f docker-compose.feeds.yml` after the other `-f` options on every Compose
command for the deployment, then recreate the backend.

Set `ADVISORY_FEEDS_OFFLINE=1` on the backend to make no outbound advisory request at all. This setting belongs to advisory feeds only; it does not change any other outbound connection. Scheduled and manual refreshes then record a *skipped* run and an audit event, and **Sync now** answers with a clear message. Enabled feeds are still reported as stale while offline, so a feed left on in a disconnected install is not silently trusted, but no stale notice is sent for them.

**Import advisories** keeps working with no network and accepts, per source:

- Ubuntu, Debian and Red Hat advisory objects in the shapes described in [patch workflows](patch-workflows.md#patch-advisories).
- A Red Hat **CSAF document** downloaded from the publisher, imported as it is.

An imported advisory is owned by you; a feed refresh updates it if the same advisory arrives, but never withdraws it.

If your hosts reach a mirror of the publishers rather than the internet, set an `https` `base_url` in the feed's scope options. A mirror on a private address additionally needs `ADVISORY_FEED_ALLOW_PRIVATE_TARGETS=1` on the backend, which opens private targets for advisory feeds only.

Network access needed when feeds are enabled: `security-tracker.debian.org`, `security-metadata.canonical.com` and `security.access.redhat.com`, over HTTPS. The optional enrichment sources below use `www.cisa.gov` (known exploited vulnerabilities) and `raw.githubusercontent.com` (CVE records).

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

To see the evidence ranked by risk, with each host's next action, see [patch prioritization](patch-prioritization.md).

## Exploitation and CVE record enrichment

Two further sources are off by default and appear next to the advisory feeds under **Update > Patch Advisories > Sources**. They share the advisory feeds' schedule, freshness, single-flight refresh, offline mode and audit trail, and they never decide whether a host is affected. That stays with the vendor package evidence described above.

### CISA Known Exploited Vulnerabilities

The source reads the CISA Known Exploited Vulnerabilities (KEV) catalog, `known_exploited_vulnerabilities.json`, as one complete snapshot, by default every 12 hours. An `https` mirror can be set with `base_url`.

A listing is joined to advisories and findings **by exact CVE identifier only**. Case and surrounding ASCII whitespace (space, tab, line feed, carriage return, form feed, vertical tab) are ignored, and nothing else is trimmed, so a trailing letter or a non-ASCII space makes the value a different, unusable identifier. This holds in the displayed standing, the KEV filters, the coverage counts and the finding counts alike, including for identifiers an operator imported with stray spacing or in lower case; a product name, a prefix or a near match never joins. An advisory or finding is shown as one of:

| Standing | Meaning |
|---|---|
| Known exploited | At least one CVE the advisory names is currently listed. This is a priority signal. |
| Delisted from KEV | A CVE it names was listed and the catalog dropped it. It no longer prioritizes. |
| Not on KEV | A catalog has been loaded, the advisory names at least one CVE, and none of them is listed or delisted. |
| KEV unknown | No catalog has ever been loaded, so nothing can be called not listed. |
| (nothing shown) | The advisory names no CVE identifier, so there is nothing to join on. |

A listing informs prioritization and nothing else. A host whose vendor evidence says **Fixed** stays fixed when its CVE is listed, and a finding's state, required version and eligibility are unchanged. The standing appears in the advisory list (with a **Known exploited** filter: **Listed in CISA KEV** and **Not on KEV** each select exactly that standing, so an advisory with no CVE identifier, one with a delisted CVE, and every advisory before a catalog has been loaded are in neither) and detail, on each host finding, on the host's CVE record matches, and as a count of applicable findings in the activity menu.

Provenance and freshness stay with every answer: the catalog version, its release time, when it was last loaded, whether it came from a refresh or an import, and its freshness. A catalog that has gone stale, or a deployment in offline mode, keeps answering from what was last loaded, marked with its age; nothing is cleared and nothing is called not listed on the strength of a missing refresh.

The catalog is a full snapshot. An entry that is no longer listed keeps its row with the time it left and stops prioritizing, and a later listing restores it. Praxis refuses, and keeps the previous catalog, when the document is not valid JSON, lists nothing, declares a count that does not match its entries, has too many malformed entries, states no valid release time or one in the future, is older than the catalog already applied, or would remove more than half of the active listings. Listings that name a CVE no active advisory carries are stored and counted as **Unmatched** in the feed's coverage rather than dropped; **Joined to advisories** counts the rest.

### CVE records

The source reads structured CVE records in CVE Record Format 5 from the CVE List V5 repository, by default every 6 hours. It follows the repository's change log (`cves/deltaLog.json`), then reads each changed record from its conventional path under the configured `base_url`. A record URL is always built from the CVE identifier and the configured base, never taken from the publisher's data.

- **Bounded.** Each refresh reads at most `max_documents_per_run` records (default 500, at most 5000), paced by `requests_per_second` (default 4), and resumes from a cursor. A backlog shows in the feed's status and is worked off over successive runs. `since_year` leaves older CVE identifiers out.
- **Change stream, not history.** An online refresh covers the changes the publisher's log still holds, which is about a month. Older records, and any records you want before the first refresh, come in with **Import from file**.
- **No record is skipped.** A record that cannot be fetched or read stops the refresh in front of it; the records before it are kept and the next run retries it. If the publisher's log no longer reaches back to where the last run stopped, the coverage shows `delta_log_gap`.
- **A malformed change log fails the refresh.** A log that is not a list of deltas, a delta without a valid `fetchTime`, a change that names no valid CVE identifier, a `numberOfChanges` that disagrees with the `new` and `updated` lists, an `error` entry that is not a list, or a fetch time, change time or CVE year that cannot have happened yet is an error, and the run advances neither the feed's freshness nor its validators, so the next run reads the log in full. An empty log, or deltas that name no record, is valid: the run counts as a successful refresh that changed nothing.
- **Corrections and rejections.** A changed record replaces the stored one only when its revision is provably not older. The revision is the record's latest `dateUpdated` or `dateRejected`, else its `datePublished`. A record that states none cannot replace a stored one, an older revision is ignored, and a publication never replaces a rejection of the same revision, so replaying an old mirror cannot bring back a rejected CVE. A timestamp that is not valid, or is more than a day in the future, makes the record an error. A rejected record is kept as rejected, with its reason and any replacement, and stops producing matches. In every case the hosts holding a package the record named are queued for reassessment in the same transaction.
- **Scope follows stored records.** `since_year` decides which new records are read. A record that is already stored is still followed when its year is outside the scope, so a later correction or rejection reaches it and its findings are re-evaluated or retired; the feed's coverage counts these as `followed_outside_scope`.
- **Nothing is silently cut.** A version statement, status-change list, affected-entry list or other list longer than what Praxis keeps, a version value that is longer than kept, and a version value that is not text, are stored flagged as incomplete. A flagged entry or statement is **Unknown**, never a result drawn from the part that was kept.

Records are stored with their product and vendor identifiers, package names, CPE products, affected version statements with their version types, default status, platforms and the record's own revision. Replacement CVEs and GitHub advisory identifiers found in references are kept as aliases for reference only; an alias never joins anything.

#### How a record becomes a host finding

A product keyword only **nominates a candidate**. A host gets a match row only when an installed package could be named by the record, and the row is a statement of evidence, not a verdict:

| Evidence | Meaning |
|---|---|
| In affected range | A credible identity matched and the installed version is inside an affected range. |
| Outside affected range | A credible identity matched and the installed version is outside every affected range, or the record's own statement for the host's operating system says so. |
| Unknown | The identity is not credible or the comparison would need a guess. The reason and the missing evidence are shown. |
| Superseded | A distribution verdict for this exact installed build exists. It decides; the upstream result is kept in the evidence. |

A **credible installed-package identity** is a record's `packageName`, or the product of an application CPE, equal to the installed package name or to the source package the inventory recorded. A match on the free-text product name alone stays unknown, and so does a package name that belongs to a language ecosystem collection (for example npm or PyPI) rather than a distribution. The range comparison such a candidate would give is kept as `would_be` so you can see it, never as a result. Package names are compared exactly after lower-casing and treating `_`, `-` and spaces alike; a Debian binary such as `xz-utils` is not the package `xz`.

Versions are compared under the record's version type:

| Version type | Handling |
|---|---|
| `semver` | Plain dotted numbers only, against the installed upstream version (epoch and distribution revision removed). A pre-release, a letter suffix or any other form is unsupported. |
| `rpm`, `deb` (`dpkg`) | The distribution's own ordering, only against a package of the same family. An RPM bound with an epoch needs the installed epoch. |
| `custom`, no version type, or anything else (`git`, `maven`, `python`, `otherwise`), or free text such as `all` or `< 2.32.0` | Unsupported: these name no ordering a host package can be placed in. |

Whether a scheme can order the package is decided before the bounds are read, so an open range such as `0` up to `*` of an unsupported type, or of a family that does not apply to the host (an `rpm` range on a Debian package), is **Unknown** rather than "inside". An unsupported statement never clears a package. If a comparable range places the package inside an affected range and the unsupported statements could not clear it, the result stays **In affected range** with a caveat; otherwise it is **Unknown**. Overlapping affected and unaffected ranges, an `unknown` range status, no default status for an unlisted version, and a range limited to specific modules, program files or program routines are also **Unknown**, because the inventory records none of them.

A scope can exclude a host only once the installed package is credibly the record's product. A keyword-only candidate stays **Unknown** whatever platforms or operating systems the record names. A match through the source package is compared on the source version the inventory recorded, and is **Unknown** when none was recorded.

Platform, distribution and architecture qualifiers (`platforms`) are checked against the host's recorded distribution, release and the package's architecture. A record limited to other platforms, distributions, releases or architectures is **Outside affected range**. A qualifier that cannot be checked (an architecture the package does not record, a distribution of the same lineage but not the same, an unrecognised platform name, or one statement naming both a non-Linux system and Linux, such as "Windows and Linux") keeps the result **Unknown**. A record whose platform, operating system or version statements were not all stored (a list over the bounds, too many affected entries) never excludes a host and never decides an overlapping range, in either direction: what was not stored might be the statement that covers this host.

Statements scoped to an operating system are checked against the host. An entry whose operating system CPE names another vendor, another release or an extended stream (for example `rhel_els` or `rhel_eus`) is **Outside affected range** for this host. For a host whose distribution cannot be matched to an operating system CPE (for example Fedora or Rocky Linux) the scoped statement is **Unknown**. When the record carries a statement scoped to the host's own operating system, that decides and the record's generic upstream ranges are shown as overridden.

An upstream range cannot see fixes a distribution backported. An **In affected range** result with no distribution verdict says so in its caveats. When an active distribution advisory for the same CVE has a verdict (applicable, fixed or not applicable) made for the exact build installed now (version, epoch and architecture), at the advisory's current revision and against its current target for the host's release, the match is **Superseded** and shows that verdict. A verdict made for an earlier build, another architecture or release, another source package version (for a source target, even when the binary package is unchanged), an earlier revision or target of the advisory, or when the package was not installed, decides nothing: it is kept in the evidence as stale and the match shows the upstream result until the host is reassessed.

Matches are recomputed when a record changes or is rejected, when a host's inventory or facts change, and whenever the host's distribution verdicts are recomputed. A match evaluated against an older revision of its record is shown as **Pending reassessment** until the host is reassessed. The host's matches are in the **Upstream CVE record matches** section of the host's patch advisories card, and at `GET /systems/{id}/cve-matches`. At most 5000 matches are kept per host.

Not used: `cpeApplicability` and other additional containers of a record, product names that carry no package or CPE identity, and CVE identifiers found only in free text.

### Import without the network

**Import from file** on each enrichment source loads a document with no network access. It works with the source disabled and with offline mode on. Administrators and maintainers can import.

- **CISA KEV:** the catalog file as CISA publishes it.
- **CVE records:** one record, a list of records, or an object with a `records` list, in CVE Record Format 5. At most 5000 records and 32 MiB in one file.

An import goes through the same parse, bounds, apply, provenance and audit path as a refresh. It is recorded as a manual run, its rows are marked as imported, the same-document and older-catalog rules apply, and it does not move a refresh's position. An unusable document is refused before anything is stored. The API is `POST /patch/advisories/feeds/{source_kind}/import` with the JSON document as the body. KEV entries and CVE records can be listed, by any signed-in user, at `/patch/advisories/enrichment`; a host's own matches follow the caller's fleet scope.

Vendor patch release notices are not a feed of this page. They corroborate a vendor's CVE records for an application mapping and are loaded separately by an administrator or maintainer; see [third-party repository updates](third-party-updates.md#official-release-notices).

### Scope options

| Source | Options |
|---|---|
| CISA KEV | `base_url` |
| CVE records | `since_year`, `max_documents_per_run`, `requests_per_second`, `base_url` |

These sources have no release scope. A `base_url` must be an `https` URL under the same rules as the advisory feeds.

## Troubleshooting

| Symptom | Likely cause |
|---|---|
| Feed shows *never* or *stale* and last error mentions the outbound policy | The publisher name resolved to a private address, or a mirror needs `ADVISORY_FEED_ALLOW_PRIVATE_TARGETS=1`. |
| Last error mentions HTTP 5xx after 3 attempts | The publisher was unavailable. The previous snapshot is kept and the refresh retries within 30 minutes. |
| Last error says the snapshot is less than half the size of the last good one | The publisher served a truncated catalog. Nothing was withdrawn. Change the scope if the shrink is intended. |
| Red Hat shows a backlog | The first sync is bounded per run and continues automatically; the backlog count falls each run. |
| Hosts show no findings for a release | The publisher does not cover it, or the release is not in the feed's scope. |
| Last error names an advisory id and a document problem | That one Red Hat document could not be read. The refresh stops there and retries it each run; the documents before it are kept. |
| Last error says the catalog is older than the catalog already applied | The KEV file was older than the one already loaded. It was refused and the loaded catalog is kept. |
| A CVE record source reports a backlog | Each run reads a bounded number of changed records and continues on later runs. |
| A host shows a CVE record match as unknown | The record names a product but no package identity, uses a version type that cannot be compared (including `custom` or none), was stored incomplete, or is scoped to modules, routines, a platform or an operating system that cannot be checked. The evidence names which. |
| Last error says the CVE change log is not valid | The publisher's change log could not be read whole. Nothing was applied and the next run reads it again. |
| Last error says the catalog has no valid release timestamp | The KEV file states no usable `dateReleased`, or one in the future. It was refused and the loaded catalog is kept. |

## Rolling back

Downgrading Praxis past the revision that introduced advisory feeds removes publisher-fed advisories, which the next refresh re-creates. It never converts or deletes advisories you imported by hand: if any of them carries per-architecture, modular, source-package or not-affected targets the earlier schema cannot hold, the downgrade stops before changing anything and lists them. Export those advisories and remove them deliberately, or stay on the current revision.
