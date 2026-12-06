---
title: Linux support matrix
description: Supported, best-effort, and unsupported distributions, package families, and architectures.
---

This document defines the official Linux **managed-host** support boundary for
Praxis 1.1: which distributions, package-manager families, and architectures
Praxis manages, and how far each lifecycle capability is validated.

> **Scope.** This matrix is about the **fleet**: the Linux hosts Praxis
> enrolls and manages. It is **not** about the control-plane deployment
> (Praxis itself runs as container images via `docker compose`; see
> [production-hardening.md](production-hardening.md) for supported
> control-plane deployment shapes).

The boundary here is grounded in the code as it exists on this branch, not in
aspiration. Where a capability is implemented for a family but carries a known
distro-specific caveat, it is called out in
[Known distro-specific limitations](#known-distro-specific-limitations).

## Support tiers

| Tier | Meaning |
|---|---|
| **Supported** | Praxis implements and intends to validate the full lifecycle (enroll → facts → lifecycle/EOL → mirror → content profile → patch → reboot → rollback → compliance) on this target. Bugs here are release-blocking. |
| **Best-effort** | The host enrolls and core read paths work, but at least one lifecycle capability has a known gap, is unvalidated, or depends on a package manager Praxis does not fully service. Usable, not guaranteed. |
| **Unsupported** | Praxis may detect the host (facts collector recognizes the package manager) but does **not** service patching, rollback, or mirror trust for it in 1.1. Not recommended for managed use. |

## Package-manager families

Praxis collapses every reported package manager into one of three families.
Only **two families are serviceable** for patch execution, rollback, mirror
trust, and content profiles. The mapping is enforced in code
(`backend/app/services/patch_update_plan_service.py`).

| Family | Package managers mapped in | Serviceable? |
|---|---|---|
| `apt` | `apt`, `apt-get`, `dpkg` | Yes, with deb mirrors and apt patch/rollback |
| `dnf` | `dnf`, `yum`, `rpm` | Yes, with rpm mirrors and dnf patch/rollback |
| `unknown` | anything else (`zypper`, `pacman`, `apk`, …) | No, rejected as `unsupported_package_family` |

A host whose family resolves to `unknown` is refused at patch dispatch and
rollback with the structured error `unsupported_package_family`.

## Architectures

| Architecture | Status | Notes |
|---|---|---|
| `x86_64` / `amd64` | Supported | Agent ships an amd64 build; SSH transport is architecture-neutral. |
| `aarch64` / `arm64` | Supported | Agent ships an arm64 build (CI cross-compiles both). |
| other (armv7, ppc64le, s390x, riscv64) | Unsupported | No agent build is published; not validated. |

## SSH requirements

Every supported target is reached over SSH by default, so the algorithms its
`sshd` offers are part of the support boundary. Praxis negotiates modern
algorithms only:

| Dimension | Praxis accepts |
|---|---|
| Host keys | `ssh-ed25519`, ECDSA (`nistp256`/`384`/`521`), RSA under `rsa-sha2-512` / `rsa-sha2-256` |
| Pinned host keys | Every host key type above. An RSA host key is pinned under the name its material carries, `ssh-rsa`, whichever RSA-SHA2 algorithm the handshake agreed |
| Public-key signatures | `ssh-ed25519`, ECDSA, `rsa-sha2-512`, `rsa-sha2-256` |
| Key exchange | `curve25519-sha256@libssh.org`, `ecdh-sha2-nistp256/384/521`, `diffie-hellman-group16-sha512`, `diffie-hellman-group-exchange-sha256`, `diffie-hellman-group14-sha256` |

Whatever host key a supported host presents is captured on first use and
verified on every connection afterwards, so host-key verification stays on for
every target in this matrix.

DSA, RSA signatures over SHA-1, SHA-1 key exchange, and GSSAPI key exchange are
refused and cannot be re-enabled from a policy. See
[negotiated algorithms](ssh-and-security.md#negotiated-algorithms).

Every distribution in the Supported and Best-effort tiers below ships an
`sshd` whose defaults satisfy this. A host reachable only over SHA-1 key
exchange or a DSA host key is outside the boundary regardless of its
distribution, and so is an OpenSSH older than 7.8 where certificate
authentication is used, because those releases cannot sign a certificate with
anything but SHA-1.

## Distro / release matrix

Dates are standard upstream EOL from the hand-maintained
`backend/app/db/seed_data/distro_lifecycle.json` snapshot (`as_of`
2026-07-16). "ESM/extended" means the distro is past standard EOL but still
receiving extended/ESM updates.

### Supported

| Distro | Releases | Family | Standard EOL |
|---|---|---|---|
| Ubuntu LTS | 22.04, 24.04, 26.04 | `apt` | 2027-06 / 2029-06 / 2031-06 |
| Debian | 13 | `apt` | 2028-08 (LTS to 2030-06) |
| RHEL | 8, 9, 10 | `dnf` | 2029-05 / 2032-05 / 2035-05 |
| Rocky Linux | 8, 9, 10 | `dnf` | 2029-05 / 2032-05 / 2035-05 |
| AlmaLinux | 8, 9, 10 | `dnf` | 2029-03 / 2032-05 / 2035-05 |

### Best-effort

| Distro | Releases | Family | Why best-effort |
|---|---|---|---|
| Ubuntu LTS | 20.04 | `apt` | Past standard EOL (2025-04); ESM only. |
| Debian | 10, 11, 12 | `apt` | Past standard EOL; extended/LTS window only. |
| RHEL / CentOS | 7 | `dnf`→`yum` | yum-only host: the dnf dispatch invokes `dnf`, which is absent on EL7. See limitation #2. |
| Fedora | current | `dnf` | Maps to the dnf family, but no EOL seed and a fast release cadence; unvalidated. |
| Oracle Linux | 8, 9 | `dnf` | Maps to the dnf family; no EOL seed; unvalidated. |
| Amazon Linux | 2, 2023 | `dnf` | Maps to the dnf family; no EOL seed; unvalidated. |

### Unsupported

| Distro | Package manager | Reason |
|---|---|---|
| openSUSE / SLES | `zypper` | Detect-only; no patch/rollback/mirror support (`unsupported_package_family`). |
| Arch Linux | `pacman` | Detect-only; no patch/rollback/mirror support. |
| Alpine | `apk` | Detect-only; no patch/rollback/mirror support. |
| Any distro past EOL with no ESM/extended window | none | Out of lifecycle coverage. |

## Validation grid

This grid records the **code-path** status of each lifecycle capability per
supported family on this branch. It is a static (code + unit-test) assessment,
not a live-host run; live-host validation per release is tracked as a
follow-up release-checklist gate (see [below](#release-checklist-gate)).

Legend: ✅ implemented and covered by code/unit tests · ⚠️ implemented with a
known limitation · ✖️ not supported.

| Capability | deb family (Ubuntu/Debian) | EL family (RHEL/Rocky/Alma, dnf) |
|---|---|---|
| Enrollment (SSH bootstrap / agent) | ✅ | ✅ |
| Facts collection (`collect-facts.sh`) | ✅ | ✅ |
| Lifecycle / EOL | ✅ | ✅ |
| Mirror trust (signed repo) | ✅ (deb) | ✅ (rpm) |
| Content profile apply | ✅ | ✅ |
| Patch execution | ✅ (`apt-get install`) | ✅ (`dnf install`) |
| Reboot detection | ✅ (`/var/run/reboot-required`) | ⚠️ marker-file only; EL `needs-restarting` not checked (limitation #1) |
| Rollback feasibility | ✅ (apt) | ✅ (dnf) |
| Compliance probes | ✅ (operator-defined, read-only) | ✅ (operator-defined, read-only) |

Unsupported families (`zypper`/`pacman`/`apk`) are ✖️ for mirror trust,
content profile apply, patch execution, and rollback.

Enrollment itself requires a distribution from the seeded catalogue. Guided
onboarding maps a discovered host onto one of the releases listed above and
refuses to add a host it cannot map, so a distribution outside this matrix is
enrollable only by explicitly selecting the release it is closest to, and is
serviced no better than that selection implies.

## Running without internet access

| Version | Bundled stack with no internet access |
|---|---|
| `1.1.0` | Built to run with no internet access once the complete set of release images is on the host: first start, restart, recreation, backup and restore fetch no image and install no package. Release qualification is per architecture (`amd64` and `arm64`). |
| `1.0.2` and earlier | Not supported. The `vault` and `db_backup` services install operating system packages each time their containers start, so every start needs a reachable package repository. Copying the images is not enough. |

The set of images comes from your Compose files and profiles; see
[disconnected hosts and staged images](install.md#disconnected-hosts-and-staged-images)
for staging, loading, starting, recreating and restoring without fetching
anything. Install, upgrade and rebuilding from source still need network access
on a connected host. [Airgap export and import](airgap.md) moves mirrored
package content to a disconnected control plane; it does not install, start or
restore the control plane itself. License activation does not need a network;
see [editions](editions.md#license-activation-offline).

## Advisory and third-party coverage

Being a supported managed host does not mean every kind of evidence exists for
it. This table is the boundary of the evidence features; the linked pages are
authoritative.

| Capability | Covered | Not covered |
|---|---|---|
| [Advisory feeds](advisory-feeds.md) (off by default) | Debian Security Tracker (default scope `bookworm`, `trixie`), Ubuntu USN OVAL (default scope `jammy`, `noble`), Red Hat CSAF for RHEL (default scope 8, 9, 10) | Rocky Linux, AlmaLinux, CentOS Stream, Fedora, Oracle Linux, Amazon Linux; Ubuntu kernel notices; RHEL layered products, extended streams and module streams |
| Manual advisory import | Ubuntu, Debian and Red Hat advisory documents, with no network | Other publishers |
| [Third-party repository discovery](third-party-updates.md) | APT and RPM packages, with repositories an administrator trusts | Containers, tarballs, source installs |
| [GitLab assessment](third-party-updates.md#self-managed-gitlab) | `gitlab-ce` and `gitlab-ee` Linux packages; package updates inside one release series on a declared single node | Moving between release series (guided only), `gitlab-runner` findings, multi-node roles |
| [Grafana server assessment](third-party-updates.md#grafana-server) | `grafana` and `grafana-enterprise` from the vendor stable repositories; package updates inside one release series on a declared single instance with SQLite and default paths | Moving between release series (guided only), clustered or external-database installs, Alloy and Grafana Agent findings |

A default scope is what a feed imports until an administrator changes it; add
the codename of any other supported release you run. A release a publisher does
not cover, or that is out of scope, gets no finding, which is not a statement
that it is unaffected.

The disposable installation tests of the application assessments are narrower
than the rows above: GitLab covers one Community Edition release pair on Debian,
and Grafana covers one update on Debian 12 and AlmaLinux 9 for both editions.

## Known distro-specific limitations

1. **RPM hosts need `needs-restarting` installed for reboot evidence.**
   After patching, Praxis asks the host itself whether it needs a reboot.
   Debian-family hosts answer through the `/var/run/reboot-required` or
   `/run/reboot-required` marker. RPM-family hosts answer through
   `needs-restarting -r`, which ships in `dnf-utils` / `yum-utils` and is
   **absent from a minimal install**. A host without it records the evidence
   outcome `unsupported`, which fails closed: the reboot row stays pending
   rather than reading as "no reboot needed". Install `dnf-utils` (or
   `yum-utils`) on RPM hosts you intend to patch under `if_required`. See
   [reboot evidence](patch-workflows.md#reboot-evidence).

   The stored `reboot_required` **inventory fact** remains Debian-centric:
   both the SSH facts collector
   (`backend/app/services/_assets/collect-facts.sh`) and the agent collector
   set it from the marker files only, so it reads `false` on RPM hosts.
   Reboot decisions no longer read that fact.

2. **The dnf family always invokes `dnf`.** Patch and rollback dispatch build
   `dnf install` / `dnf remove` for the entire dnf family, including hosts
   that report `package_manager=yum`. RHEL 7 / CentOS 7 ship `yum` without
   `dnf`, so patch execution fails there with a package-manager error. EL7 is
   therefore best-effort: facts and lifecycle work, but patching does not.

3. **Detect-only package managers are not serviceable.** `zypper`, `pacman`,
   and `apk` are recognized by the facts collector and surface in inventory,
   but resolve to the `unknown` family and are refused at patch/rollback with
   `unsupported_package_family`. Mirror trust and content-profile apply are
   deb/rpm only.

4. **EOL data covers the deb + EL families only.** `distro_lifecycle.json`
   seeds Ubuntu, Debian, RHEL, Rocky, and AlmaLinux. Fedora, Oracle Linux, and
   Amazon Linux map to the dnf family for patching but have no EOL rows, so
   lifecycle/EOL surfaces are blank for them.

## Release checklist gate

Before tagging a 1.1 release, this matrix should be confirmed against live
hosts for each **Supported** target:

- [ ] Enroll one host per supported family (deb + EL) and confirm facts.
- [ ] Confirm lifecycle/EOL surfaces populate from seeded data.
- [ ] Apply a signed mirror + content profile and confirm host `/etc` writes.
- [ ] Run a patch execution and a rollback on each family.
- [ ] Confirm reboot detection behavior, accounting for limitation #1 on EL.
- [ ] Run a compliance probe set.

Live-host run results should be recorded against this grid per release. Until
then, the grid above reflects code-path support only.
