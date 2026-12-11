# Changelog

All notable changes to Praxis are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and Praxis
adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

Container images and the agent binary share the application version. The app is
released under the `vX.Y.Z` tag (images `ghcr.io/cytechlabs/praxis-backend` and
`praxis-frontend` at `X.Y.Z`); the fleet agent ships under the matching
`agent-vX.Y.Z` tag. See [docs/maintainers/release-checklist.md](docs/maintainers/release-checklist.md)
for the release runbook.

## 1.1.0 - 2026-12-09

A feature release. It keeps distribution advisories current from the
publishers, ranks and remediates the resulting findings through patch policy,
assesses trusted third-party repository updates, puts direct package updates and
reboots on the governed patch lifecycle, and tightens mirror publication. The
changes below are relative to 1.0.2.

Read the [1.1 upgrade notes](docs/upgrade-notes-1-1.md) before upgrading: direct
updates, reboots, recurring job weekdays, mirrors and access request approval
behave differently.

### Added

- Optional advisory feeds for the Debian Security Tracker, Ubuntu USN OVAL and
  Red Hat CSAF, with schedules, scope, freshness states, offline mode, manual
  import and per-finding evidence. Feeds are off by default.
- Optional CISA Known Exploited Vulnerabilities and CVE Record Format 5
  sources, used as prioritization and upstream evidence, never as a vendor
  verdict.
- Patch priorities: ranked findings that separate confirmed from potentially
  vulnerable, a fleet view of one CVE, and reasoned reviews with history.
- Patch remediation by hand or by operator-enabled rule, using the host's patch
  policy, approvals, windows, rings and reboot rules, and verified from fresh
  host evidence.
- CVE status change history, notifications, and notices when an advisory feed
  goes stale or recovers.
- Discovery of updates from third-party APT and RPM repositories, with
  administrator-controlled repository trust and revalidation before dispatch.
- Application assessment for self-managed GitLab and the Grafana server,
  including package provenance, guided upgrade paths and on-request
  verification of the running installation.
- A reboot worker that sends and verifies approved reboots, with pause, resume,
  cancel, skip, reschedule, reset and verification controls.

### Changed

- Direct and bulk package updates run as generated patch plans under the
  effective patch policy. The update endpoints accept work and answer `202`
  with an operation to follow; work no policy allows answers `409`.
- A reboot whose need is unknown is not scheduled. Unsent reboots of plans
  approved before the upgrade are held until the work is planned and approved
  again.
- A mirror upstream URL that carries credentials, a query string or a fragment
  is refused, and an existing mirror with one is no longer synced.
- Mirror publication builds each generation beside the served tree and switches
  in one step, so the mirror root needs a file system that supports atomic
  directory exchange. RPM mirrors with an unavailable upstream report `failed`.
- Offline mirror imports are validated before activation, and delta imports are
  assembled from the signed manifest only.
- A just-in-time access request must be approved by an admin other than the
  requester.
- Creating, editing, removing, pausing or resuming a recurring job takes effect
  without a backend restart on the supported single-worker deployment. A queued
  firing is discarded only if its timer has since been removed or replaced;
  renaming a job leaves a queued, valid firing eligible to run.
- Recurring jobs run on the weekdays their saved schedule names, with `0` or `7`
  as Sunday. Numbered weekdays used to run one day late. Existing jobs are
  corrected without rewriting their stored expressions, and schedules such as
  `0 2 * * 7` that never ran now do. If you picked an earlier day to compensate,
  see the [upgrade notes](docs/upgrade-notes-1-1.md#recurring-job-weekdays).
  A weekday list containing `#` and mirror sync schedules are unchanged.
- A job run in which no host succeeded or failed, because every host was skipped
  or none matched, is recorded as `skipped` instead of `completed`. It starts
  neither `on_success` nor `on_failure` dependents; a run with at least one
  success and no failure stays `completed` and still starts `on_success`
  dependents. A host held by another package operation is skipped, not failed,
  and a host not started because of a cancel is recorded as cancelled. A cancel
  takes precedence over any host counts. Job
  History, the Fleet Dashboard, the activity feed and the jobs CSV export
  (new `systems_skipped` column) report skip counts, runs stored by earlier
  versions are read the same way without being rewritten, and an all-skipped run
  raises `job_completed` with warning severity.
- Scheduled `update` and `security_update` jobs and the schedule views read
  maintenance windows in the time zone saved with them, and agree on when a
  window is open and next opens, across overnight windows and daylight saving
  changes. Patch policy dispatch (direct updates and remediation) follows its
  own rules and still reads a bound window in UTC. A weekday now
  names the day a window starts, and a schedule with a missing start or end
  time, equal times or an unknown time zone is never open.
- The bundled `vault` service runs a release-built OpenBao image,
  `ghcr.io/cytechlabs/praxis-openbao`, versioned with the backend and frontend
  images and pinned to OpenBao 2.6.6 with `jq` and `openssl` added at build
  time. The `db_backup` sidecar runs `postgres:15.20-alpine`. Neither installs
  packages when it starts, so no start downloads anything. The image set can be
  staged on a connected host, loaded on another, and started with
  `--pull never --no-build`. The release requirement is that the bundled stack
  starts, restarts, recreates and restores with no internet access on `amd64`
  and `arm64`; the full lifecycle result on each architecture is not yet
  recorded for a release candidate.
- `scripts/backup-bundle.sh` and `scripts/restore-bundle.sh` use
  `postgres:15.20-alpine` as their helper and neither pull nor build, so restore
  uses images already on the host. Restore
  resolves one set of profiles (`--profile`, `COMPOSE_PROFILES`, the env file or
  `.env`), and checks that every image of that set exists for its platform
  before it changes anything.
- The `db_backup` sidecar installs its cron entry once however often it starts,
  and keeps any other job in its crontab.
- The fleet agent is built with Go 1.26.11.

### Security

- OIDC ID tokens are verified with PyJWT. Tokens must be signed with RS256 and
  carry `exp`, `iss` and `aud`. `python-jose` and its `ecdsa` dependency are
  removed, which retires the findings carried against them in 1.0.2.
- Test and lint tooling, including Black and pylint, is no longer installed in
  the backend production image, and the image build checks for it.
- Mirror upstream credentials are redacted from the API, the interface and run
  errors, and mirror trees that would publish them are refused. Rotate any
  credential that was stored in an upstream URL.
- The bundled services move to PostgreSQL 15.20, OpenBao 2.6.6 and Caddy
  2.11.9.
- Frontend and documentation build dependencies are refreshed, including Vite,
  source-map-js, Zod, Astro and KaTeX.
- The backend production image moves to Python 3.14.11 in both build stages,
  and the frontend production image moves to Node 24.24.0 across the
  dependency, build, and runtime stages.

### Upgrade notes

The documented upgrade path is `1.0.2` to `1.1.0`; upgrade older 1.0 releases to
`1.0.2` first. The upgrade applies thirteen database migrations. Rolling back
means restoring the backup taken before the upgrade. See
[docs/upgrade-notes-1-1.md](docs/upgrade-notes-1-1.md).

### Security findings

The publication gate fails on any CRITICAL finding that has an available fix.
The full report also lists unfixed findings, so it counts more than the gate
does. In the [preliminary validation run](https://github.com/cytechlabs/praxis/actions/runs/48375377516),
all six gates (three images on two architectures) passed with zero fixable
CRITICAL findings.

The table counts package and advisory rows in the full report, per
architecture, for that run:

| Image | CRITICAL | HIGH |
| --- | --- | --- |
| Backend | 5 | 122 |
| Frontend | 1 | 8 |
| OpenBao runtime | 1 | 7 |

- One `util-linux` advisory, reported across eight binary packages, appeared in
  each of the backend and frontend images. A Debian package update cleared it,
  independent of the Python and Node security fixes.
- Six OpenBao rows (the CRITICAL row and five HIGH rows) are against one Go
  module and are version-matching errors: OpenBao 2.6.6 contains the fixes. The
  MiniZip finding does not apply, because the affected code is not present in
  the images.

Findings that remain are carried as documented residuals, not dismissed:

- Two HIGH `go-jose` findings in the OpenBao runtime.
- Findings in SQLite, GLib, XML libraries and other Debian packages.
- Expat bundled with CPython, and Undici vendored by Next.js.

Whether each is reachable in a given deployment is not established here. The
carry is conditional on trusted HTTPS package mirrors, enabled signature
verification, and the OpenBao JWT and OIDC auth methods left disabled, and is
reassessed on 2026-12-15. Confirming these results on the final candidate
images is a separate condition that must pass before the release is tagged. The
release workflow produces the scan reports as build artifacts, and the public
release index links to them.

### Known limitations

See [docs/known-limitations.md](docs/known-limitations.md) and the
[Linux support matrix](docs/support-matrix.md).

Limits of what is new in 1.1.0:

- Advisory feeds do not match RHEL derivatives, Ubuntu kernel notices, RHEL
  layered products or extended streams, or RPM module stream fixes.
- Application assessment covers GitLab and the Grafana server only, and moving
  to another release series is a guided upgrade.
- Under a patch policy with no maintenance window, automatic remediation
  dispatch can run at any time that approval and the other rules allow. A bound
  window must be defined in UTC.
- There is no force option for a reboot outside its approved window.
- The shipped Compose files do not pass the advisory offline and private target
  settings to the backend; set them in an override file.

Limits already present in 1.0.2, now documented or corrected:

- A maintenance window does not hold a patch plan you build and start yourself
  unless it carries remediation work, which is new in 1.1.0.
- A scheduled update job skips, rather than queues, hosts with no open window.
- Airgap deltas cannot express removed files, and a completed import cannot be
  replaced in place.
- The bundled stack installs operating system packages when `vault` and
  `db_backup` start, so 1.0.2 and earlier need a package repository for every
  start. 1.1.0 removes the package installs at start.

The single backend worker, single agent broker, SSH-only browser terminal and
free edition host cap are unchanged from 1.0.

## 1.0.2 - maintenance release

A maintenance release for the 1.0 line. It corrects host-facing defects found
after 1.0.1, makes APT package inventory report how fresh it is, closes
framework, runtime, and documentation-build dependency advisories, and hardens
agent revocation and file transfer. Every change landed on `main` first and was
cherry-picked onto `release/1.0`.

[Application release](https://github.com/cytechlabs/praxis/releases/tag/v1.0.2) | [Agent release](https://github.com/cytechlabs/praxis/releases/tag/agent-v1.0.2)

### Security

- Revoking or disabling an agent now takes effect on its live tunnel and on
  operation dispatch. Dispatch is fenced against committed identity state, the
  affected session is evicted, and an operation interrupted by revocation
  reports what the agent confirmed about it. A revoked agent cannot reconnect.
- PyJWT moves to 2.15.1 for backend authentication and license verification.
- Next.js and its image optimizer move to 16.4.5 with refreshed `sharp`
  runtime packages, closing three critical framework advisories
  (`GHSA-2464-fhr4-w9xw`, `GHSA-673q-mjm6-r5xr`, `GHSA-vcvr-r3jv-pc5j`).
- The frontend production image moves to Node 24.22.3 across the dependency,
  build, and runtime stages.
- The backend production image moves to Python 3.14.10 in both build stages,
  and pip and its vendored packages are removed from the runtime image, which
  retires the findings that were vendored inside pip (setuptools, msgpack, and
  certifi copies). The builder keeps pip; the runtime verifies that neither
  interpreter carries an installed copy.
- The documentation build refreshes js-yaml and svgo within the existing Astro
  dependency ranges, and frontend test tooling (Vitest, brace-expansion,
  js-yaml) is aligned on patched releases.

### Correctness

- APT package scans record per-host metadata freshness: whether the package
  index refresh succeeded, when it last did, and when it was last checked. An
  incomplete scan keeps the last-known inventory instead of replacing it, and
  the fleet dashboard counts a host as confidently scanned only after a
  verified security scan.
- APT source files are parsed one at a time, preserving file boundaries and
  each source's enabled state, and the resulting inventory is compared with
  native APT.
- Ad-hoc package updates record their outcomes in the audit trail.
- Download failures detected before streaming return a non-2xx status. SSH read-ahead is
  bounded, and broker streams are released and audit records finalized when a
  transfer fails or the client disconnects.
- URL-backed filters stay in step with browser navigation and preserve
  concurrent filter updates.

### Packaging and operations

- Browser release qualification is reproducible: authenticated sessions are
  reused, seeded workflows and evidence recovery are verified, and screenshots
  and disposable fixtures are isolated. Generated onboarding passwords stay out
  of Playwright traces.

### Upgrade notes

The upgrade adds four nullable columns to `systems` for APT metadata
freshness. Existing rows are left null and no data is rewritten. Supported
paths are `1.0.1` to `1.0.2` and `1.0.0` to `1.0.2`; the second applies the
1.0.1 migrations first, including the host address uniqueness check. See
[docs/upgrade-notes-1-0.md](docs/upgrade-notes-1-0.md).

### Security findings carried into 1.0.2

Both candidate images passed the scan gate for fixable critical findings.
The following residual findings were accepted for this release:

- Five advisories affect both Debian curl libraries in the backend image.
  The packaging recheck found one medium and four low advisories per library,
  with no supported Bookworm fix available. Published image digests are
  rechecked because Debian packages can change between builds.
- The backend uses `python-jose` for OIDC token verification with the allowed
  algorithm fixed to RS256. Findings in `python-jose` and its `ecdsa`
  dependency remain open pending replacement of that dependency chain.
- Black and pylint ship in the backend image as development tools. Their
  removal from the runtime image is deferred to maintenance.
- Frontend and documentation build dependencies retain audit findings,
  including Vite, source-map-js and Zod. Next.js also bundles Zod for
  configuration validation. Qualification identified no production request
  path to that copy. Dependency updates are deferred to maintenance.

### Known limitations

Unchanged from 1.0.0 except as noted; see
[docs/upgrade-notes-1-0.md](docs/upgrade-notes-1-0.md).

The 1.0.1 limitation that a failed download could return HTTP 200 is
corrected in this release. A transfer that fails after streaming has begun
still cannot change the status already sent; clients detect a truncated body by
comparing the received length with the declared length.

## 1.0.1 - maintenance release

A maintenance release for the 1.0 line. It corrects host-facing defects found
after 1.0.0, closes framework and SSH dependency advisories, and adds a guided
flow for adding the first system. Every change landed on `main` first and was
cherry-picked onto `release/1.0`.

### Security

- FastAPI and Starlette move to releases whose form and multipart parsers are
  not affected by the advisories that applied to the 1.0.0 pins, and the login
  route bounds oversized password candidates.
- SSH connections refuse DSA keys, RSA signatures over SHA-1, SHA-1 key
  exchange, and GSSAPI, on every path including browser sessions and file
  transfer. RSA key material is unaffected and is signed with RSA-SHA2.
- Browser terminal sessions and SFTP negotiate RSA-SHA2 certificates against
  OpenSSH 10 hosts instead of failing authentication.
- Secret scanning detects again: the repository gitleaks configuration loads
  the pinned built-in rule set, and a pre-commit contract fails the commit if
  it ever stops doing so.

### Correctness

- Security scans on RPM-family hosts parse advisory output with its own
  parser, so a host with listed advisories no longer reports zero.
- The fleet dashboard tells apart a fleet that was never security-scanned from
  one scanned with no findings.
- Compliance orders Debian and RPM package versions by their own grammars
  rather than by PEP 440.
- Per-host audit history is complete again: an event about one host names it,
  and an event spanning a set of hosts records every host it affects.
- A patch execution with no dispatchable package work is refused instead of
  being recorded as a successful run that installed nothing.
- Reboot evidence is collected fresh after patching and fails closed when it
  cannot be established.
- Stored SSH credential keys load for Ed25519, ECDSA, and RSA in both the
  OpenSSH container and the older PEM envelopes.
- Access Broker enrollment works on minimal Debian and EL hosts, including
  those without systemd.
- A command policy entry an administrator deleted stays deleted across
  restarts, and the bootstrap administrator is provisioned once per
  installation rather than recreated on every boot.
- Application loggers stay enabled through in-process migrations.

### Added

- A guided flow for adding the first system: connect, authenticate, verify,
  discover, organize, confirm, finish. Nothing permanent is created until the
  final step, host keys are approved explicitly, and a host that cannot be
  reached leaves no record and consumes no licence capacity. This is the one
  approved feature exception in the 1.0 line.

### Packaging and operations

- The production backend image is pinned to Python 3.14.7.
- The backend runtime shell assets ship in the installed wheel and source
  distribution.
- Native select controls are readable in both themes.
- Documentation describes the current release only, and CI publishes
  multi-language test coverage.

### Upgrade notes

`systems.ip_address` gains a uniqueness constraint. The upgrade refuses to run
while duplicate addresses exist and names them rather than merging them; see
[docs/upgrade-notes-1-0.md](docs/upgrade-notes-1-0.md) for the remediation.

### Accepted security findings

The qualified backend image reports no fixable CRITICAL findings, two fixable
HIGH findings and one fixable MEDIUM finding. These findings are accepted for
1.0.1 under the report-only policy in
[docs/maintainers/dependency-security-policy.md](docs/maintainers/dependency-security-policy.md).
No per-finding suppression or scanner gate change was made:

- HIGH: `CVE-2025-47273`, setuptools 70.3.0, fixed in 78.1.1
- HIGH: `GHSA-6v7p-g79w-8964`, msgpack 1.1.2, fixed in 1.2.1
- MEDIUM: `CVE-2026-59890`, setuptools 70.3.0, fixed in 83.0.0

These copies are vendored inside pip, rather than separately installed Python
distributions. Their absence from package metadata does not mean the code is
absent. Remediation must verify patched vendored copies or their safe removal
in the built image; upgrading pip or the base image alone is not proof of a fix.

The qualified frontend image has zero fixable findings. The source dependency
scan reports three additional findings in the documentation build dependencies,
also accepted for 1.0.1:

- HIGH: `CVE-2026-84375`, js-yaml 4.3.1, fixed in 4.3.2
- HIGH: `CVE-2026-84370`, svgo 4.0.2, fixed in 4.1.0
- MEDIUM: `CVE-2026-84369`, svgo 4.0.2, fixed in 4.1.0

These documentation-build packages are absent from both qualified runtime
images, but execute during documentation builds. No exploit path was
demonstrated; absence from runtime images is not a claim of unreachability.
Both sets of accepted findings are scheduled for 1.0.2 maintenance.

The qualification used Trivy 0.70.0 with the vulnerability database updated
2026-09-10. The existing `ignore-unfixed: true` gate excludes findings without
available fixes. Unfiltered scans still reported 17 backend and 4 frontend
CRITICAL findings without fixes; a passing gate does not mean these are absent
or harmless. This reporting limitation is explicitly acknowledged for 1.0.1;
final publication artifacts must be checked for materially changed findings.

The Starlette form-parsing advisories affecting the 1.0.0 pins and the six
libssh2 findings covered by Debian DLA-4773-1 are remediated in the qualified
images, not accepted debt. The backend carries libssh2-1 1.10.0-3+deb12u1.

### Known limitations

Unchanged from 1.0.0; see
[docs/upgrade-notes-1-0.md](docs/upgrade-notes-1-0.md).

A failed file download can return HTTP 200 after streaming headers have been
sent, even though the server audit records failure. Clients should not treat
the status alone as proof of transfer completeness. Correction is scheduled for
1.0.2.

Browser qualification includes accepted test limitations: the full suite is
not green because of authentication prerequisites, login-rate budgeting,
obsolete UI assertions and edition-specific expectations. Focused onboarding
and live operational controls passed. Paid bulk-export downloads, demo and
rollback fixtures, and the routes covered only by the excluded screenshot
suite were not fully exercised. Test repairs and coverage follow-ups are
scheduled for 1.0.2; these gaps are not reported as passing tests.

## 1.0.0 — first stable release

The 1.0 line is the first supported, self-hostable release of Praxis: a
self-hosted control plane for the full lifecycle of a Linux fleet — inventory,
access, content, patching, and compliance — with an auditable supply chain.

The date is finalized when the `v1.0.0` tag is cut; until then this section is
the running summary of what 1.0 ships.

### Fleet inventory and facts

- Host inventory with groups and smart groups, driven by collected host facts
  (distro, release, package manager, reboot-required, and more).
- Distribution lifecycle / EOL tracking: hosts are classified against a shipped
  support matrix so the fleet dashboard surfaces supported, best-effort, and
  end-of-life systems. Reference data is refreshable with
  `python -m app.scripts.update_eol_data`.

### Access and secrets

- All credentials are HashiCorp Vault-backed, in either a Praxis-managed or a
  linked mode; no secret material is stored in the application database.
- Zero-trust SSH access broker: per-user provisioning, an SSH certificate
  authority with host-key TOFU, command approvals, and connection tunables.
- Browser-based interactive SSH terminal with full session recording, SFTP,
  per-user TOTP, fleet RBAC, and audit export.
- OIDC / SSO: bring your own identity provider (no bundled IdP).

### Thin fleet agent

- Optional Go agent that connects a host to the backend over a long-lived mTLS
  WebSocket, for hosts you cannot or do not want to reach over SSH.
- Keyless-cosign-signed release artifacts with per-arch tarballs and checksums;
  see [agent/packaging/README.md](agent/packaging/README.md) for verification.

### Content backbone

- Repository mirror engine with manifest snapshots, a multi-worker-safe
  scheduler, and a global free-space reserve.
- Repository signing and trust: staged manual key rotation with an ephemeral,
  fingerprint-checked signing environment.
- Content channels and content profiles: a single effective profile per host,
  version pins, and explicit apply.
- Air-gap export / import for moving content into disconnected environments.

### Patch lifecycle

- Patch policy engine with rings for staged rollout.
- Patch update plans with preflight snapshots, scoped approvals, maintenance
  windows, per-host execution, and rollback feasibility evaluation.

### Compliance

- Compliance policies with checks, per-host evidence, and pass/fail findings.
- Remediation requests raised from failing findings, tracked to resolution.
- Operator and auditor demo walkthroughs plus a repeatable, synthetic demo
  fixture ([docs/demo-walkthrough-operator.md](docs/demo-walkthrough-operator.md),
  [docs/demo-walkthrough-auditor.md](docs/demo-walkthrough-auditor.md)).

### Packaging, supply chain, and operations

- Open-core edition model with a 15-host free cap enforced by a license JWT.
- Production deployment via `docker-compose.prod.yml`, with images pinned by
  `PRAXIS_VERSION` and runtime healthchecks on the backend and frontend.
- Backend production image runs on Python 3.14 (`python:3.14.6-slim-bookworm`);
  every dependency installs from a wheel (no source builds in the release image).
- Every release attaches a CycloneDX 1.5 SBOM per image; CI runs Trivy against
  both production images and blocks any `CRITICAL` CVE, with SARIF reports
  published as build artifacts.
- Supported production posture is a single backend worker (`UVICORN_WORKERS=1`)
  while interactive SSH sessions are enabled; the entrypoint enforces this.

### Known limitations

See [docs/upgrade-notes-1-0.md](docs/upgrade-notes-1-0.md) for the full list.
Highlights:

- Single-instance backend is the supported topology; horizontal scale-out and
  Docker Swarm are not supported in 1.0.
- Multi-worker interactive SSH sessions are not supported.
- The prod-overlay, end-to-end, upgrade, and backup/restore smokes are manual
  release gates, not blocking CI lanes.
