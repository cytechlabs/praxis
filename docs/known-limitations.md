---
title: Known limitations
description: What Praxis deliberately does not do, so you can plan complementary controls.
---

Praxis is deliberately scoped. This page states, plainly, what Praxis does *not*
do so operators can plan complementary controls. None of these are defects; they
are boundary decisions for the 1.1 product.

## Compliance is evidence, not attestation

Praxis produces compliance **evidence** and maps its audit vocabulary onto common
control frameworks (SOC 2, PCI DSS, HIPAA). It does **not** certify or attest that
your organization is compliant; running Praxis does not by itself make you SOC 2
/ PCI / HIPAA compliant. Use the [Compliance Evidence Map](compliance-map.md) as
the material you hand an auditor, alongside your own controls and review.

Control areas that are explicitly **outside** the product boundary include
physical security, endpoint data-loss prevention, and network segmentation beyond
the managed fleet.

## In-app audit events are retained indefinitely (no automatic pruning)

Praxis does **not** automatically prune the in-app `audit_events` table in 1.1:
events accumulate until you remove them, and there is no built-in retention
window or scheduled purge. For time-bound or immutable retention, configure an
external sink (syslog / HTTP / file) that meets your standard and manage that
store's retention there; if you also need to bound the in-app table, prune it
yourself against your own policy and storage budget. External delivery is
at-least-once, so receivers should deduplicate on `event_uuid`. See
[Audit Event Schema](audit-schema.md) and the
[Compliance Evidence Map](compliance-map.md).

## Certificate revocation is status- and short-TTL-based (no CRL/OCSP)

Praxis does not run a CRL or OCSP responder in 1.1. Revocation is enforced by
short certificate lifetimes plus authoritative status checks, not by a published
revocation list:

- **SSH user certificates** are Vault-signed and short-lived (TTL bounded by the
  fleet role's session limit). Revocation rotates the SSH CA identifier and drops
  pooled SSH connections so new operations must re-sign, while already-issued
  certs simply expire; rotating the CA keypair additionally redeploys CA trust to
  hosts.
- **Agent certificates** are enforced at the broker: a revoked agent has
  `agent_status = revoked` and its certificate serial is blocklisted, so the
  broker rejects it at verification even before expiry. There is no CRL/OCSP
  distribution point.

If your environment requires CRL/OCSP-based revocation, treat it as a
complementary control outside Praxis 1.1. See [Agent Protocol](agent-protocol.md).

## Not an endpoint DLP product

Praxis governs and audits fleet access and lifecycle actions. It is **not** an
endpoint data-loss-prevention tool: it does not inspect, classify, or block data
movement on the host beyond the operations it brokers and records. Pair Praxis
with a dedicated DLP control if you need one.

## Encryption at rest is an infrastructure responsibility

Praxis documents its deployment posture for PostgreSQL and Vault, but
disk/storage/database **encryption at rest** for the data tier is an operator and
infrastructure responsibility unless you configure it separately (encrypted
volumes, database-level encryption, a managed database with encryption enabled,
etc.). Secret material is custodied in Vault; application metadata and the audit
log live in PostgreSQL. See [Security Model](security-model.md) and
[Production Hardening](production-hardening.md).

## Interactive browser sessions use SSH, not the agent

The optional thin agent exposes a PTY primitive, but in 1.1 **browser interactive
terminal sessions always use SSH transport**, even when a host's transport
preference is set to `agent`. This is deliberate: the agent runs as root with no
per-user identity switching, while an SSH session carries the operator's Unix
principal in a short-lived signed certificate, keeping sessions attributable. A
host's `auto` / `ssh` / `agent` preference governs only non-interactive
operations (exec, file transfer, facts). See [Agent Protocol](agent-protocol.md).

## Remediation is governed and package-oriented

Compliance remediation is a tracked, approval-gated workflow, and its executable
path is package-oriented. **Not every compliance finding can be automatically
fixed.** Checks whose remediation depends on operator-defined steps or host
source content (for example file-content and command-output checks) resolve to
"review required" previews: documented operator intent, not an automated
control. Treat remediation as governed change management, not a guarantee that
every finding is auto-resolved. See [Remediation Workflow](remediation-workflow.md).

## Maintenance windows do not hold every flow

A patch plan that you build and start yourself, with no remediation work in it,
is not held or refused because its maintenance window is closed. A scheduled
update job skips hosts with no open window without queuing them, and a run in
which every host was skipped is recorded as skipped. A manual **Run now** ignores
windows. The hold behaviours are not new in 1.1; the `skipped` run status is. Direct updates and patch
remediation wait only for a window that is bound to their policy or plan; see
[other work and windows](jobs-and-scheduling.md#other-work).

## Recurring job schedules are read at startup

A recurring job that is created or rescheduled while the backend is running, or
that was paused at startup and resumed later, does not fire on its new schedule
until the backend restarts. This is not new in 1.1. See
[jobs and scheduling](jobs-and-scheduling.md).

## Direct updates have bounded coverage

[Direct and bulk updates](packages.md#direct-and-bulk-updates) are governed by
patch policy, with these limits:

- Scheduled jobs, package removal and holds do not create update operations and
  are not placed on the patch reboot queue.
- A reboot is sent only inside the reboot window its plan was approved with, and
  there is no force option or way to approve a changed window for an existing
  plan. A host outside those bounds is rebooted through your own change
  process.
- In a staged rollout, a failed reboot keeps the later waves waiting until it is
  verified or reset, or the operation is canceled and the remaining hosts are
  submitted again.
- A host whose pending updates cannot be traced to a repository, for example one
  using APT `mirror+file:` sources, cannot be updated through Praxis until its
  sources name the repositories directly.
- The commands of one generated plan are sent one host after another, so a large
  group takes as long as its hosts take in sequence.
- A running package command is not interrupted by cancel. When Praxis stops
  waiting for one, the command may finish or may end part way, and the host stays
  unresolved, keeping its place against the operation's concurrency limit, until
  it can be settled or an administrator closes it.
- A command with no result is settled from the host only when it was sent over
  SSH. One sent through the agent may still be queued for delivery, so it always
  waits for an administrator, who has to establish outside Praxis that it can no
  longer arrive. A backend restart while the transport is being chosen has the
  same effect.
- The check for running package work reads process names on the host. Any `apt`,
  `dpkg`, `dnf`, `yum` or `rpm` process counts, so an unrelated one keeps the
  host unresolved, and work that goes on only under another name, such as a
  package script that outlived the package manager, is not seen. A host whose
  credential cannot run the check or whose process list is hidden stays
  unresolved until an administrator closes it.
- Rollback of a patch execution compares versions without the RPM epoch. For a
  direct update that changed a package to or from a nonzero epoch, rollback is
  refused or not verified; revert such a change on the host.
- Installed architectures offered different revisions of one package are blocked,
  because a plan row carries one version.
- The time limit on the package command applies to direct and bulk updates. A
  plan you build and execute yourself waits for its command as before.
- Background work runs in the backend process. After a restart, waiting work
  resumes on the next scheduled pass, and a command that was out is settled from
  what the host reports rather than sent again.
- A security-only update needs advisory data. On a host with none, a package
  classified as a security update by the package manager alone is not selected.

## Advisory coverage is limited to what publishers state

[Advisory feeds](advisory-feeds.md) cover Debian, Ubuntu and Red Hat Enterprise
Linux, and are off by default:

- Rocky Linux, AlmaLinux and CentOS Stream are not matched to Red Hat
  advisories.
- Ubuntu kernel and live-patch notices, Red Hat layered products and extended
  update streams, and RPM module stream fixes are not matched to a host.
- A feed mirror that needs authentication is not supported.
- CVE record and known-exploited sources are optional prioritization evidence.
  They never decide that a host is affected or that a fix exists, and an online
  CVE record refresh reaches back only about a month.

A host without a finding is not thereby shown to be unaffected. See
[what is not covered](advisory-feeds.md#what-is-not-covered).

## Remediation rules apply package updates only

[Patch remediation](patch-remediation.md) changes packages through patch plans.
It does not change configuration or run commands, and acts only on confirmed
findings. Under a policy with no maintenance window, automatic dispatch can run
at any time that approval and the other rules allow. A window that is bound must
be defined in UTC.

## Third-party application support is limited to two products

[Third-party repository updates](third-party-updates.md) cover APT and RPM
packages. Application assessment exists for self-managed GitLab and the Grafana
server only. Moving either to another release series is a guided upgrade that
the operator performs, container, Helm, tarball and source installations are not
observed, and each product has further
[GitLab limits](third-party-updates.md#limits-of-the-gitlab-support) and
[Grafana limits](third-party-updates.md#limits-of-the-grafana-support). The
Grafana support ships the vendor signing key, whose current signing subkey
expires in August 2027.

## Bundled stack versions before 1.1.0 need a package repository

In `1.0.2` and earlier the bundled `vault` and `db_backup` services install
operating system packages when they start, so those versions cannot start,
restart or be recreated on a host with no internet access. From `1.1.0` they run
from the release images alone. See
[running without internet access](support-matrix.md#running-without-internet-access).

## Mirrors cannot authenticate to an upstream

Praxis holds no credential for a mirror upstream, and refuses an upstream URL
that carries one. See [upstream URLs](mirrors-and-airgap.md#upstream-urls).

## Managed-host support has a defined boundary

Package servicing and the patch lifecycle are supported on a specific set of
distributions and package-manager families; other systems may appear in inventory
without being serviceable for changes. Rather than repeat every caveat here, see
the authoritative [Linux Support Matrix](support-matrix.md) for supported /
best-effort / unsupported distributions, package-manager families, architectures,
and known distro-specific limitations.
