---
title: Third-party repository updates
description: Discover updates that hosts are offered by trusted third-party APT and RPM repositories, see where each comes from and why it can or cannot be selected, and keep repository trust under administrator control.
---

Some applications reach hosts from the vendor's own APT or RPM repository rather than from the distribution. Praxis finds the updates those repositories offer, shows where each one comes from, and, once an administrator has trusted a repository or an application mapping names the package, lets its updates into a patch plan only when the host's evidence is current. Updates nobody has named are ordinary distribution updates and are not affected.

Open **Update > Repository Updates**.

## What is shown for each candidate

Discovery adds no new scan. It reads the host's package inventory and the available-updates listing that **Scan** already takes, and records the repository each candidate comes from.

| Column | Meaning |
|---|---|
| Installed and offered | The installed revision, the origin recorded for it (or *not recorded*), and the exact revision the host's repositories offer. The offered epoch and architecture are the candidate's own and are never copied from the installed package. |
| Offered from | The repository the package manager would install the candidate from, with credentials removed, and for APT the suite and component. For RPM the repository id the host reports. |
| Observed | When the listing that produced the candidate ran, and its state: **current** (verified and within 72 hours), **stale** (older), **unverified** (cached, partial or failed), or **missing** (no observation was recorded). The host's *latest* listing attempt decides: when it failed or could not be verified, the candidates kept from an earlier scan show as unverified, because they are last-known data the latest check could not confirm. |
| Holds and pins | **Held** when the package is held on the host. **Pinned** when an APT pin priority of 1000 or more applies to the candidate. A hold blocks selection. A pin is shown for the operator's information. |
| Selection | For a repository-path candidate, whether it can be selected for a patch plan and every reason it cannot. An ordinary update is labelled as such, with what the policy would say if its repository were trusted. |

A candidate is shown as an **update only**. Praxis claims that it fixes a CVE only from vendor-authored evidence: the shared advisory intake's Debian, Ubuntu and Red Hat sources and, for an application mapping with its own assessor (GitLab today), the vendor's CVE records corroborated by official release notices retrieved from the vendor (see [Self-managed GitLab](#self-managed-gitlab)). Every other vendor repository candidate carries no fix claim.

When origin evidence is unavailable, for example because the host could not answer the repository query, the repository is shown as *Not reported*. A candidate on the repository path is then held back as unknown; an ordinary update is not affected. A scan that cannot collect the evidence still succeeds.

## Repository trust

Trust is configured only by an administrator, under **Trusted repositories**. Nothing observed on a host and no application mapping creates or enables a trusted repository.

- **APT:** the repository URL, matched as a prefix on a path boundary, so a trust for `https://repo.example.com/app` covers `https://repo.example.com/app/ubuntu` but not `https://repo.example.com/app-other`. Credentials, query strings and fragments are never stored. An entry can be limited to named suites.
- **RPM:** the repository id exactly as the package manager reports it. The id is a label supplied by the host's repository configuration, so treat an RPM trust as an assertion about that id.

An entry can be disabled without deleting it, which holds its candidates back immediately. **Repositories seen on hosts** lists what the fleet's candidates actually come from, with how many hosts and packages use each. A mapping can suggest a repository there, and an administrator then chooses whether to trust it.

Changes to trusted repositories are audited (see [the audit schema](audit-schema.md#third-party-update-discovery)).

### Which updates the repository policy governs

An update is on the **repository path** when an administrator's trusted repository entry (enabled or not) names any repository that offers it, or an application mapping lists its package. Praxis keeps every repository and channel that offers the exact version, so which one APT happens to list first does not matter. Every other update is **ordinary** and behaves as it always did, so a distribution update from a repository nobody configured needs no opt-in and is never held back by the checks below. Trusting a repository is what opts its updates in.

A repository candidate is held back unless all of these hold:

- It is a real upgrade under the package manager's own ordering, epochs and packaging revisions included. A downgrade, the same revision and an unreadable version are refused, whether or not a mapping lists the package. An RPM epoch must be recorded, and an unrecorded epoch is never assumed to be zero.
- The package is not held.
- Its repository is known and covered by an enabled trusted repository, and the exact version is not offered by more than one repository or channel (APT).
- It comes from a verified listing no more than 72 hours old, and the host's latest listing did not fail.
- The installed revision's origin is acceptable (below).
- If an application mapping lists the package, the mapping qualifies the candidate.

### Evidence that could not be established in full

The scan keeps every distinct repository and channel instance that offers the exact version (one instance listed several times counts once), up to a cap, and records whether that is the whole set. When it is not, because more instances offer the version than are kept, a source line could not be read, the host's answer was clipped, or the package fell beyond the lookup cap, the candidate is marked **incomplete**. An incomplete candidate is never an ordinary update and is never eligible, whether trust is configured before or after the scan: it stays on the repository path, held back as `incomplete_origin_evidence` until a new scan establishes the full set. A version that the host's answer names but that has no readable source (an empty or unreadable list) is incomplete, with no origin recorded, and so is an answer that names the package without the offered version. A command that exits nonzero, a warning status included, never establishes completeness: when it printed anything, every package in that batch is incomplete until a clean rescan. What stays ordinary, because nothing invalid was observed, is an answer that simply has no entry for a package and a lookup that fails outright or prints nothing; those collect no origin, as before this feature.

A security finding that an operator imported by hand keeps its established rule, which selects the update when the host's inventory records a candidate, for as long as it was **originally and is currently** not named by a trusted repository or mapping.

### The approved path is never downgraded

When a plan is created, each selected package records which path selected it (`repository`, `ordinary` or `operator_import`) and the complete approved identities: every architecture with its installed and offered revision, epoch and origin. Dispatch reads the recorded path, not today's trust:

- A repository row is always checked strictly, so withdrawing or disabling trust, a hold, or a failed rescan after approval stops it. That includes a manual import that was approved while a trusted repository named its package.
- Only a row that was a legacy manual import when approved, and still is, keeps that exception.
- An ordinary or legacy row that a trusted repository or mapping names by the time it is dispatched is checked strictly against the identities that were approved.

### Installed origin

Where the installed revision came from is kept apart from where the candidate is offered.

- **Known only when the package manager recorded it, for this exact identity.** DNF keeps the repository an installed package came from, and Praxis stores that (`dnf_from_repo`) bound to the epoch, version, release and architecture DNF reported. The record is dropped when the package is upgraded, and a failed, partial or omitted lookup leaves the origin unknown rather than reusing an earlier answer. APT keeps no such record, so an APT package's installed origin is always **unknown** here. Praxis never infers it from the installed version also appearing in a repository: a package rebuilt locally or downloaded by hand under a version string a repository lists looks exactly the same, so a repository listing is an availability hint, never evidence of where the installed package came from. The one other source of acquisition evidence is a governed installation by Praxis itself, judged only by the GitLab assessor (see [Self-managed GitLab](#self-managed-gitlab)); it never relaxes this gate.
- **Unknown or different needs review.** A repository candidate whose installed origin is unknown, or recorded as a different repository from the one now offering the update, is held back until an administrator has reviewed the trusted repository and set **Accept origin change** on it. That setting is per trusted repository, off by default, and audited. A candidate whose installed origin is recorded as the same repository passes without it.
- **Checked again at dispatch.** For RPM the host is asked for DNF's current record, and the update stops if it differs from the one that was reviewed.

## Application mappings

An application mapping describes one product so the same screens work for any of them. It names the editions and package identities, the repositories that publish it, how the upstream version is read from a package version, the supported upstream version range, the installation types it covers, upgrade constraints, fix sources and the evidence for the running version. The pilots are GitLab (Community and Enterprise editions) and Grafana (Enterprise and OSS).

Four capabilities are reported separately because a product can support some and not others:

| Capability | What it answers |
|---|---|
| Detection | Is the product installed, which edition, and at what upstream version. |
| Guided upgrade | When a candidate cannot be applied in one step, which steps the operator must take. |
| Package update | May this candidate be applied as a package update in a patch plan. |
| Verification | Can the result be confirmed afterwards, and from which evidence. |

A capability is **supported**, **partial** or **unsupported**, and a partial or unsupported one states why. Verification is on request and read-only. A mapping with a product assessor confirms the exact installed package revision and what the running service reports (see [Self-managed GitLab](#self-managed-gitlab)); for any other mapping it compares the installed package version after the update. Running-version evidence that the core does not collect, such as a version manifest or a binary's reported version, is declared in the mapping for operators and is not read.

A candidate for a mapped package is **qualified** only when it passes two separate checks.

1. **Native ordering.** The offered revision must be newer than the installed one under the package manager's own version rules, epochs and packaging revisions included. A downgrade, the same revision, an invalid version and an RPM whose epoch is not recorded are refused here. A new packaging revision of the same upstream release (for example `-ce.0` to `-ce.1`) is an update. A change of epoch is never applied as a package update.
2. **Upstream gates.** These read only the upstream version: the range the mapping covers, the required upgrade stops with their minimum patch levels, whether leaving a release series is a guided upgrade, and major upgrades. A patch or packaging update inside one release series passes. A candidate that skips a stop, or that leaves a stop series while the installed release is below the stop's required patch, names the stop to reach first.

The GitLab mapping follows the vendor's published upgrade path: stops at 17.1 (patch 8, only needed for some instances, treated as required), 17.3 (patch 7), 17.5 (patch 5), 17.8 (patch 7), 17.11 (patch 7), and from 18 on at x.2, x.5, x.8 and x.11, where the vendor publishes no patch level and asks for the latest patch of the series. The vendor also requires background migrations to finish before the next step, and Praxis cannot observe them, so moving to another release series is a **guided upgrade** only. Package updates for GitLab are therefore qualified inside a release series. Grafana's mapping qualifies minor updates and keeps major upgrades guided.

Mapping rules live in the mapping files, not in the interface. To add or change one, follow the application mapping onboarding procedure in the contributor documentation of the Praxis repository.

### Sources of fix and upgrade information

Mappings reference vendor documentation for operators. Praxis does not fetch, store or redistribute those pages. The one exception is the GitLab patch release feed, which Praxis reads only when an administrator or maintainer loads it, and keeps as structured facts (see [Official release notices](#official-release-notices)).

| Product | Reference | Publisher | Cadence |
|---|---|---|---|
| GitLab | Upgrade paths and patch release announcements | GitLab Inc. | Regular patch releases, with out-of-band releases for critical fixes |
| Grafana | Security advisories and the upgrade guide | Grafana Labs | When a vulnerability is fixed, with no fixed schedule |

Each reference is published by the vendor for public reading under the site's own terms. Check those terms before copying any of the content elsewhere.

## Self-managed GitLab

The GitLab mapping covers the official `gitlab-ce` and `gitlab-ee` Linux packages (APT and RPM). `gitlab-runner` is a separate component with its own releases, so it is listed but never produces a server finding. Container, Helm and source installations leave no package behind and are reported as **not observed**, never as absent.

### What a host shows

Each GitLab server reports its installed, offered and fixed versions, whether a vendor fix is offered, the route an update takes, the host checks that apply, and the result of the last verification. Open the application card under **Update > Repository Updates**, or read the same data from the API below.

**Provenance** is judged for the installed package and for the offer, and both must be the official package of the edition before a vendor result is confirmed.

- The installed package is **official** when the origin is known for exactly this revision and is the edition's official repository, and its release carries the edition marker (`-ce.N` or `-ee.N`). On RPM that is DNF's own record. APT records none, so an APT package is official only through a **governed installation** (see [Verification](#verification)): the installed revision is the one a governed Praxis run installed from the official repository, confirmed live by an operator-run check. A missing record, or one made for another revision, is **unknown**; any other repository, or a missing marker, is **unofficial**. Either leaves the result **insufficient evidence**, even when nothing is offered. A package that was installed or replaced any other way, including a package built locally under the same version string, stays unknown and no fix is claimed for it however the notices read; its candidate is still shown as an update.
- The offer is official when its release carries the same marker and every repository that offers it is that edition's official repository. A repository trust entry is a separate gate and is not provenance.

**Vendor fix evidence** has two parts that must agree.

1. The vendor's own CVE records, already held by the advisory enrichment (see [advisory feeds](advisory-feeds.md)). The editions a record affects come from the vendor's wording ("GitLab CE/EE", "GitLab EE"); a record that does not say is never assumed to apply to an edition. The offered release must be outside every affected range of every record for the installed edition, including a later range in the same series.
2. The official release notice (below). A fix is claimed only when a held notice announces the offered version for the edition and every in-scope record is matched by a notice entry that names the same editions and puts the installed and the offered release on the same side of its ranges.

The states are **fix offered** (claimed only with both parts and official provenance), **repository lag** (the vendor fixed the branch in a release the repository does not offer, or the offer is not newer than the installed release or is below the fix), **no vendor finding**, **no fix for this branch**, and **insufficient evidence**. A missing, unreadable or conflicting piece of evidence is always insufficient evidence, never a clean answer.

### Official release notices

GitLab announces each patch release in a public feed. Praxis reads it into structured facts per notice: the versions and editions announced, and for each security fix the CVE, severity, the editions the vendor names and the affected ranges. It keeps the notice link, each fix's heading and the one sentence that states what is affected, not the rest of the post.

- **Retrieved or imported.** Only a notice that Praxis itself retrieved from the vendor's official address counts as the publisher's statement. An administrator or maintainer starts that retrieval once; it uses the guarded fetcher (validated address, no redirects, bounded size) and refuses in advisory offline mode. A document an operator uploads is unsigned and could say anything, so it is stored and counted as an **unverified import**, never used as evidence, and it can neither create nor replace a retrieved notice. A later retrieval of the same notice replaces an import. Nothing runs on a schedule, so the report shows how many retrieved notices are held, the newest publication date, when they were last loaded and how many unverified imports sit unused. With no retrieved notice, no fix is claimed.
- **Dates are required.** An entry with a missing or invalid publication or revision date, or one dated more than a day in the future, is refused and reported. A stored notice is replaced only by a reading not dated before it, so a later load cannot roll it back.
- **Loads are serialized.** Concurrent loads queue on a single writer, so racing loads of one notice store it once and the newest revision wins.
- **Read narrowly.** The edition and ranges are prose, so a small grammar reads them (`GitLab CE/EE`, `GitLab EE/CE`, `GitLab EE`, `GitLab CE`; `from X prior to Y`, `before`). Anything it does not fully account for, such as a statement that names no edition, a range written another way ("up to 17.0.1"), or several CVEs in one section, is stored as ambiguous. An ambiguous statement neither confirms nor refutes a record. It does not hold results for a CVE whose vendor record puts neither the installed release, the offered release nor their series in an affected range and whose notice names no release in that series, since such a statement concerns other branches; it does when the record covers the host's branch.
- **Checked at every boundary.** A record and its notice must name the same editions and agree on whether each range boundary either states is affected: each fixed release, the release just below it, each range start, and the installed and offered releases. A record that fixes 17.4 in 17.4.2 against a notice that says 17.4.3 disagrees, even when both put 17.4.1 inside and 17.4.4 outside. A disagreement over a CVE that affects the host holds the result at insufficient evidence and the fixed version is **withheld**, since the two sources cannot both be right.
- **Notice-only CVEs.** A CVE a retrieved notice names for the host's edition with no imported record holds the result at insufficient evidence when its ranges include the installed or offered release. When its ranges cannot be read, it does so whenever its statement mentions, or its notice announces, a release in the installed or offered series. The 17.0.1 notice states CVE-2024-2874 as "all versions up to 16.10.6, versions 16.11 up to 16.11.3, and 17.0 up to 17.0.1", so a host moving from 17.0.0 to 17.0.1 is not corroborated until a record for it is imported.

For example, the 17.4.2 notice states CVE-2024-9164 for GitLab EE only and CVE-2024-8970 for GitLab CE/EE. A Community Edition host moving from 17.4.1 to 17.4.2 is judged on CVE-2024-8970; an Enterprise Edition host on both. A notice that names a CVE for 17.4.1 with no edition stated, and no imported record, holds either host at insufficient evidence until the record is imported.

### Route, prerequisites and guided upgrades

- A patch or packaging update inside the installed release series, on a host declared single-node, is a **pinned package update**. Anything else is a **guided upgrade**: the ordered path lists every required stop the installed release has not reached and ends at the release the repository offers (installed 17.5.1 to offered 17.11.7 is 17.5.5, 17.8.7, 17.11.7). A stop above the offer is named as not yet offered, never as a step.
- The installation shape is **declared** with the host tags `gitlab-single-node` or `gitlab-multi-node`, because Praxis sees packages, not roles. Without the single-node tag, or with both, the update is guided.
- Immediately before an install the host is asked, read-only, whether every role runs locally, services are running, free space is above the policy floor on each data path, the readiness endpoint answers 200, there are no unfinished batched background migrations, and recent nonempty backup and configuration archives exist in the vendor's naming and default locations. Missing or ambiguous evidence refuses the install.

### Verification

**Check running version and health** on a host asks it, read-only, to prove four things. The result is recorded and shown, and an earlier result is pending again once a newer deployment arrives.

1. **The exact package revision.** The package manager reports the installed revision, epoch included, and the package state must be installed (`dpkg` state `installed`, not removed or half-configured). It must equal the release the host should now run: a deployed `17.5.4-ce.1` is not confirmed by a host that still has `17.5.4-ce.0`, and `1:17.5.4-ce.0` is not `17.5.4-ce.0`. The epoch is preserved when it is not zero; an absent epoch and zero are the same.
2. **Or fresh, exact inventory.** When the package manager does not answer, the inventory may stand in only if its audited revision equals the expected one exactly, the host's packages were last observed (`last_audited`) strictly after the latest deployment finished, and that latest observation is not in the future and is no older than 24 hours. The 24 hours run from the most recent scan, not from the deployment or from an earlier verification, so a fresh scan extends it. The inventory never replaces the checks below.
3. **The running instance.** The local web process reports its own version and code revision, and both must equal the installed package and its code revision.
4. **Health.** Every server role is running, the services that must restart have started after the code arrived, and the local readiness endpoint answers 200.

Anything unknown leaves the result **pending**, a failed check makes it **failed**, and only all four make it **verified**. Verification is triggered by an operator; Praxis does not poll hosts for it.

**Installed origin of an APT package.** A verified result that rested on the package manager's live answer also records where the installed package came from, but only when a governed run of Praxis put it there. The record binds to the host, package, architecture, edition and exact `epoch:version`, and requires all of this: the newest governed run of the package on the host succeeded; its plan approved that exact revision on the strict repository path, offered by exactly one fully known repository that is the edition's official repository (the dispatch checked that against the host immediately before installing, pinned to the exact version); the installed epoch, version and architecture are exactly the approved ones; and the latest inventory observation is strictly after the run finished, not in the future and no older than 24 hours (the limit is on that latest observation, so every scan renews it; it is not a limit on the time since the installation or the verification). A result that rested only on the inventory records nothing. The record is a separate evidence kind (`governed_install`), not the package manager's history.

Every assessment checks it again, and it stops holding when the newest run of the package did not succeed, when a package operation was recorded for it after the run, when the installed revision or architecture is no longer the approved one, or when the latest inventory observation is older than the limit. A scan that sees a different revision clears it, and a later verification that cannot establish it clears it too. A departure is also withdrawn for good. When a scan, taken after the run finished, lists the package's architecture at another revision or does not list the package at all, Praxis records that against the run itself, not against the package row. The record survives the row being deleted and added again, and a later scan that finds the exact approved revision again, even with a passing live check, does not restore it: the verification reports that the run no longer vouches for what is installed. Only a newer successful governed installation of the package, which is a different run and is confirmed afresh by its own scan and live check, establishes the origin again. Absence counts only when the listing is complete: a scan whose package listing failed, exited nonzero, carried `dpkg-query` diagnostics, was clipped, did not run to its end or listed no packages at all is reported as a failed scan, keeps the stored inventory and withdraws nothing. A package dpkg lists as installed counts as installed whatever was selected for it (a hold, for example), and a held package is recorded as held. Only GitLab server packages that were installed by an eligible governed run are ever withdrawn, so a governed update of an unrelated package is never affected. A scan taken before or at the moment the run finished never withdraws anything.

The check cannot see a package replaced out of band under the identical version string, which is why it needs a recent observation and a live confirmation, and why hosts upgraded another way stay unconfirmed until the next governed upgrade.

### Endpoints and permissions

Paths are under `/third-party-updates`. Reading is limited to the caller's fleet scope; changing needs the role shown.

| Request | Who | What it does |
|---|---|---|
| `GET /applications/{mapping_id}/hosts` | Any signed-in user, hosts in their fleet scope | Per-host versions, assessment, verification state and `can_verify`, excluded components, coverage, and the release notice status |
| `GET /systems/{id}/applications` | Access to the host | The same for one host |
| `POST /systems/{id}/applications/{mapping_id}/verify` | Administrator or maintainer with access to the host | Runs the read-only verification and records it |
| `GET /release-notices` | Any signed-in user | Retrieved notices held, newest publication, last loaded, unverified imports |
| `POST /release-notices/gitlab/import` | Administrator or maintainer | Stores a patch release feed (Atom) from the request body, up to 16 MiB, with no network access, as an unverified import that is never used as evidence |
| `POST /release-notices/gitlab/fetch` | Administrator or maintainer | Retrieves the official feed and stores it as the publisher's notices |

`can_verify` is true only for a caller the verify request accepts, so the action is offered exactly to those who can use it. Verifications and notice loads are recorded in the audit trail (see the [audit schema](audit-schema.md)).

### Limits of the GitLab support

- An APT GitLab host is confirmed only after a governed Praxis upgrade and an operator-run verification; until then it is shown as unconfirmed and no fix is claimed for it. A package replaced out of band under the identical version string cannot be detected. RPM hosts are confirmed from DNF's record.
- The release feed is not signed, so only a retrieval from the official address is trusted; a deployment that can only import a file gets no fix claims. Notices are prose read by a narrow grammar and loaded by an operator, so they can be out of date or ambiguous, and then hold results at insufficient evidence rather than confirming a fix.
- Verification needs the host's local metrics and readiness endpoints, runs only when requested, and cannot see a multi-node installation's other roles.
- Backups outside the vendor's default locations are not seen, and the free space floor is a Praxis policy value, not a vendor figure.
- The disposable installation test covers one release pair of the Community Edition on Debian, not the RPM packages or Enterprise Edition.

## Selecting a candidate for a patch plan

Plans choose candidates through the existing policy, approval and window paths. When a plan is created, each selected package records the exact offered version and the evidence above. A candidate that is held, a downgrade, from an unknown or untrusted repository, from a stale or unverified listing, of an unreviewed installed origin, or not qualified by its mapping is held back as **unresolvable** with the reasons, and the rest of the plan is unaffected.

Select the explicit candidate with the policy's allowlist scope and check it first with the **validate** request, which applies the same rules without changing anything.

## Validation before dispatch

Immediately before a host's packages are installed, Praxis checks each selected candidate again against the host's current inventory and against the host itself:

1. The recorded path decides what applies (above). The rest of this list is what a repository row must pass.
2. The inventory must hold exactly the identities that were approved, each architecture with the same installed and offered revision. An architecture that has appeared or gone, or a revision that changed, is refused, and dispatch never creates an approval of its own. The candidate must still pass the repository policy: hold, native ordering, trust, freshness, a single source and the installed origin, and its mapping when one applies. Disabling or removing a trusted repository, holding the package, or a failed rescan after the plan was approved therefore stops the update.
3. The host is asked, with read-only commands, about exactly this package identity.
   - **APT** (`apt-cache policy name:arch`): the installed revision, APT's own `Candidate` field, the selected channel, every repository that offers the exact version, and the priority of the version. The check fails if the `Candidate` is not the selected version, the installed revision changed, the priority changed (a new or removed pin), the exact version is offered by more than one repository or channel whatever their priorities are (the scan also records this, so discovery and selection show it), any offering repository is not trusted, or the repository or channel APT would use is not the reviewed one. Priorities say which source APT prefers today, and Praxis cannot bind an install to one source, so a version carried by two sources is ambiguous; this applies to repository rows only, so ordinary distribution updates are unaffected.
   - **RPM** (`rpm -q` and two `dnf repoquery` queries): the installed epoch, version and release, DNF's record of the installed origin, and the offered epoch, version, release, architecture and repository id. An epoch must be a recorded number, so an unknown epoch is never taken as zero. The check fails if the exact identity is not offered, more than one repository offers it, or the one that does is not the reviewed trusted one.
   - A host that cannot answer fails the check.
4. Every repository candidate is installed by its verified identity, `name:arch=version` for APT and `name-epoch:version-release.arch` for RPM, not by name alone. A package installed for several architectures is checked once per architecture with its own evidence, and every architecture must qualify; each is installed as `name:arch=version`. A plan row carries one version, so a repository package whose architectures are offered different revisions is refused at selection, before approval, with the revisions named.

A plan made before approved identities were recorded has none to compare with, so a row of it that a trusted repository or mapping now names is refused until it is planned again; all other rows of such a plan are unaffected.

If any check fails, nothing is installed on that host, its packages are recorded as failed with code `candidate_revalidation_failed`, and the reasons are kept in the host's result and audit event. Other hosts are not affected.

## Limits

- Origin evidence for APT comes from `apt-cache policy name:arch` for up to 2,000 upgradable packages per scan, and flat repositories (suite `./`) are understood. Up to 20 distinct repository and channel instances are kept per candidate. Evidence beyond these bounds is recorded as incomplete, never as absent (see below).
- Only the APT and RPM families are covered, and only packages installed from a package manager. Containers, tarballs and source installs are not detected.
- The listing a candidate comes from is the host's own cached metadata. Refresh and verify it with a scan before selecting.
- Release stops after GitLab 17 carry no minimum patch level because the vendor publishes none. The mapping data comes from the vendor's pages and is reviewed with each release.
