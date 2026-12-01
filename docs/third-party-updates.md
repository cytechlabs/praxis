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

A candidate is shown as an **update only**. Praxis does not claim that it fixes a CVE. A fix is claimed only from a vendor-authored record in the shared advisory intake, which accepts Debian, Ubuntu and Red Hat sources, so a vendor repository candidate carries no fix claim today.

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

- **Known only when the package manager recorded it, for this exact identity.** DNF keeps the repository an installed package came from, and Praxis stores that (`dnf_from_repo`) bound to the epoch, version, release and architecture DNF reported. The record is dropped when the package is upgraded, and a failed, partial or omitted lookup leaves the origin unknown rather than reusing an earlier answer. APT keeps no such record, so an APT package's installed origin is **unknown**. Praxis never infers it from the installed version also appearing in a repository.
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

A capability is **supported**, **partial** or **unsupported**, and a partial or unsupported one states why. Verification currently compares the installed package version after the update. Running-version evidence that the core does not collect, such as a version manifest or a binary's reported version, is declared in the mapping for operators and is not read.

A candidate for a mapped package is **qualified** only when it passes two separate checks.

1. **Native ordering.** The offered revision must be newer than the installed one under the package manager's own version rules, epochs and packaging revisions included. A downgrade, the same revision, an invalid version and an RPM whose epoch is not recorded are refused here. A new packaging revision of the same upstream release (for example `-ce.0` to `-ce.1`) is an update. A change of epoch is never applied as a package update.
2. **Upstream gates.** These read only the upstream version: the range the mapping covers, the required upgrade stops with their minimum patch levels, whether leaving a release series is a guided upgrade, and major upgrades. A patch or packaging update inside one release series passes. A candidate that skips a stop, or that leaves a stop series while the installed release is below the stop's required patch, names the stop to reach first.

The GitLab mapping follows the vendor's published upgrade path: stops at 17.1 (patch 8, only needed for some instances, treated as required), 17.3 (patch 7), 17.5 (patch 5), 17.8 (patch 7), 17.11 (patch 7), and from 18 on at x.2, x.5, x.8 and x.11, where the vendor publishes no patch level and asks for the latest patch of the series. The vendor also requires background migrations to finish before the next step, and Praxis cannot observe them, so moving to another release series is a **guided upgrade** only. Package updates for GitLab are therefore qualified inside a release series. Grafana's mapping qualifies minor updates and keeps major upgrades guided.

Mapping rules live in the mapping files, not in the interface. To add or change one, follow the application mapping onboarding procedure in the contributor documentation of the Praxis repository.

### Sources of fix and upgrade information

Mappings reference vendor documentation for operators. Praxis does not fetch, store or redistribute any of it, so no license obligation attaches to the product.

| Product | Reference | Publisher | Cadence |
|---|---|---|---|
| GitLab | Upgrade paths and patch release announcements | GitLab Inc. | Regular patch releases, with out-of-band releases for critical fixes |
| Grafana | Security advisories and the upgrade guide | Grafana Labs | When a vulnerability is fixed, with no fixed schedule |

Each reference is published by the vendor for public reading under the site's own terms. Check those terms before copying any of the content elsewhere.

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
