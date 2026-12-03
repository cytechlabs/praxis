# Adding an application mapping

An application mapping teaches Praxis about one third-party product so its
repository updates can be discovered, qualified and verified without any
product-specific code. A mapping is one JSON file. The two pilots,
`gitlab.json` and `grafana.json`, are the reference examples.

Mapping files live in `backend/app/application_mappings/`. The format is
validated by `backend/app/services/application_mapping_service.py`; the
validator is the schema.

## Procedure

1. **Copy a pilot** that is closest to your product and change `id`, `product`
   and `vendor`. The `id` is lower case letters, digits, `_` and `-`.
2. **Editions and packages.** List each edition and the package name per
   package manager (`apt` or `rpm`). A package name belongs to one mapping.
3. **Trusted origins.** List the repositories the vendor publishes to, in
   their normal form: an `https` APT repository URL with no trailing slash,
   credentials or query, or an RPM repository id. These are suggestions only.
   An administrator still has to trust a repository before any candidate is
   selected.
4. **Version.** Give `upstream_pattern`, a regular expression with a group
   named `upstream` that reads the dotted numeric upstream version from a
   package version, and the `supported_range` the mapping was written and
   checked for (`min` inclusive, `max_exclusive`).
5. **Upgrade constraints.** Set `downgrade` to `forbidden`, choose
   `major_upgrade` (`guided_only` unless the vendor documents that majors are
   safe to apply as a package update) and `cross_series` (`guided_only` when
   moving to another release series needs steps Praxis cannot observe, such as
   background migrations; `allow` otherwise). List `required_stops` in ascending
   order as `major.minor` series, with the vendor's minimum `patch` level when it
   publishes one and no `patch` when it does not. Mark a stop `conditional` only
   if the vendor does; it is still treated as required. Link the vendor's own
   guide in `reference`. Qualification keeps two questions apart: first the
   package manager's native ordering of the whole revision (epoch, version and
   packaging revision), then these upstream gates, which read only the upstream
   version your pattern extracts.
6. **Fix sources.** Keep the `shared_intake` entry. Add a `vendor_reference`
   entry for each document operators should read, with its `publisher`,
   `license`, `redistribution` terms and `cadence`, all stated from the vendor's
   published terms. Set `ingested` to `false`: the core does not fetch or copy
   any source. A source Praxis would download needs a separate review of its
   terms and outbound handling.
7. **Running-version evidence.** Declare how the running version can be
   confirmed. Only `package_inventory` is collected by the core, so any other
   entry must say `"collected": false`.
8. **Capabilities.** Declare `detection`, `guided_upgrade`, `package_update`
   and `verification` each as `supported`, `partial` or `unsupported`. Any
   status other than `supported` needs a `reason`. The validator rejects a
   combination the rest of the mapping cannot back, for example `verification`
   supported with no collected evidence.
9. **Components that are not the product.** List packages the vendor ships
   that are released and patched separately from the product, such as a build
   agent, under `non_server_components` with a `role` and the `reason` they are
   excluded. A host that carries only such a package is shown as excluded and
   produces no finding for the product. A component may not also be an edition
   package.
10. **Product assessor.** A mapping may name an `assessor` and give it
    `assessor_config`. The assessor is code that reads inventory and stored
    evidence and adds what the generic checks cannot know. It is only for facts
    the format cannot express. A mapping that names an assessor which is not
    available is never judged without it: the candidate is blocked.
11. **Do not write product rules anywhere else.** The interface and the
   services read the mapping through the API. A change that needs a product
   name in the frontend or in a service is a sign that the mapping format needs
   to grow instead.

## Check your work

From `backend/`, with the application's dependencies installed:

```sh
python -m app.cli.mappings validate app/application_mappings/myproduct.json
python -m app.cli.mappings list
python -m app.cli.mappings qualify myproduct --installed 2.4.1 --candidate 2.6.0
python -m app.cli.mappings qualify myproduct --manager rpm --installed 2.4.1-1 \
    --candidate 2.6.0-1 --installed-epoch 0 --candidate-epoch 0
```

All three commands run offline and need no database settings or credentials.
`qualify` exits `2` when the candidate is not qualified. An RPM check needs both
epochs, because an unknown epoch is refused rather than assumed to be zero.

`validate` prints every schema error. `qualify` shows whether a candidate would
be qualified for a package update and why not when it is not, so test the
versions on both sides of each constraint: a patch update, a minor update that
crosses a stop, a major update, a downgrade and a version outside the range.

Then add test cases in `backend/tests/services/` next to
`test_pra189_application_mappings.py` that exercise the same versions through
`qualify_update`, and run:

```sh
pytest tests/services/test_pra189_application_mappings.py
```

The shipped mappings are loaded and validated by that test file, so an invalid
file fails the suite.

## Review checklist

- Every URL is `https` and points at the vendor's own documentation.
- The license, redistribution and cadence statements match what the vendor
  publishes, and nothing is copied from it.
- The supported range and stops come from the vendor's current guidance, and
  the reference link is where a reviewer can check them.
- No credentials, private host names or internal addresses appear.
- Capabilities do not claim more than the core collects.

## The GitLab pilot

`gitlab.json` is the reference for a mapping with an assessor. The assessor is
`backend/app/services/gitlab_update_service.py`.

### Sources

Operators are pointed at the vendor's own documents, and nothing is fetched or
copied from them:

- Security releases and the vendor's security process:
  <https://about.gitlab.com/security/faq/>
- Required upgrade stops and the order to follow them:
  <https://docs.gitlab.com/update/upgrade_paths/>
- Background migrations that must finish between stops:
  <https://docs.gitlab.com/update/background_migrations/>
- Backup and configuration backup for the Linux package:
  <https://docs.gitlab.com/omnibus/settings/backups/>

The required stops in the mapping were checked against the upgrade paths page.
The page lists minimum patch levels for 17.x (17.1.8 conditional, 17.3.7, 17.5.5,
17.8.7, 17.11.7) and only the stop series for 18.x and 19.x, which is how the
mapping records them. Re-check them whenever the vendor adds a stop.

### What is read, and what is not

- **Server editions** are the `gitlab-ce` and `gitlab-ee` APT and RPM packages.
  `gitlab-runner` is a listed component and never a server finding. Container,
  Helm and source installations leave no package in the inventory, so coverage
  for them is reported as unknown rather than absent.
- **Provenance of the installed package and of the offer** are judged apart and
  both must be official before a vendor result is confirmed. The installed side
  is official only when the package manager recorded the repository for exactly
  the installed identity and it is the edition's official repository
  (`assessor_config.editions`, one APT base and one RPM repository id per
  edition), and the installed release carries the edition marker (`-ce.N` or
  `-ee.N`). A missing record, or one made for another revision, is `unknown`; any
  other repository or a missing marker is `unofficial`. Both leave the vendor
  result insufficient (`claimed` false) even when nothing is offered. DNF records
  the installed origin for RPM hosts. dpkg records none, and an `apt-cache policy`
  listing only says which repositories offer a revision today, so a package
  rebuilt locally under a version string the repository also lists is
  indistinguishable from the official one. The generic installed-origin gate
  therefore keeps an APT package's origin unknown, an APT host stays unconfirmed,
  and a listing is only an availability hint. The one positive path is a
  governed installation: `acquisition_binding` derives it from the newest
  execution record of the package on the host, its plan snapshot (strict
  repository path, one complete official source, the exact approved
  epoch/version/architecture) and a fresh inventory observation, and
  `record_acquisition` writes it into the package's origin columns with the
  evidence kind `governed_install` only at an operator-run verification that
  passed on the live dpkg answer. Only the GitLab assessor reads that kind (the
  generic reader accepts `dnf_from_repo` alone) and it re-derives the binding
  on every read, so a later non-successful run, a recorded package operation,
  another revision or an old latest observation voids it, and the scan's
  existing clearing on a version change removes the record. The run itself is
  withdrawn durably: before the scan rewrites the inventory,
  `revoke_changed_acquisitions` writes a `package_acquisition_revocations` row
  keyed by the execution package. Only the mapping's configured APT server
  packages are looked at, and only their newest run, when it succeeded and was
  an eligible repository execution (the same strict-path, one-official-source,
  edition-marker rules `acquisition_binding` applies, shared as `_run_claim`),
  so an unrelated package such as `curl` never gets a row. A listing taken after
  the run's `deployed_at` (the same moment that lets an observation confirm it)
  that holds the architecture at another `epoch:version` writes the row. A
  listing that lacks the package writes it only when the listing is complete: the
  APT listing command has no pipeline, so `dpkg-query`'s own exit status is the
  command's, its diagnostics are merged into the output where they are detected,
  and the end marker `PRAXIS_DPKG_LISTING_END` is printed only after a zero
  exit. A nonzero exit, any diagnostic line, a clipped capture or a missing
  marker makes the listing incomplete, so absence proves nothing. The shared
  scan treats a nonzero exit, diagnostics from `dpkg-query` or a listing with
  no packages at all (what it prints for a database directory it cannot find)
  as a failed listing and leaves the stored inventory, the update rows, the
  audit time and the advisory state as they were. The parser, not a filter after
  the producer, decides what is installed: the state word alone, as the live
  checks read `${db:Status-Status}`, so `hold ok installed` and `deinstall ok
  installed` are installed and `config-files` or `half-installed` are not. A
  package dpkg reports as held is recorded as held (the flag is only set from a
  scan, never cleared), so the plan-time hold gate sees it as well as the live
  check at dispatch. The row is
  not tied to the package row, so row
  recreation or a later scan of the exact revision cannot undo it, and
  `acquisition_binding` refuses a revoked run before any other check. Only a
  newer successful run, a different execution package, restores the origin. It
  cannot detect a package replaced under the identical version string between
  two scans. The offered side is official
  only when its release string carries the same marker and every repository that
  offers it is that edition's official repository. Only the offered side decides
  whether a package update is eligible; an unofficial or unknown-origin offer
  routes to a guided upgrade. The repository trust entry an operator creates is a
  separate, generic gate and is not provenance evidence.
- **Vendor fix evidence** comes from the structured CVE records already held by
  the advisory enrichment, restricted to records the vendor published as its own
  CVE numbering authority (`vendor_records.assigners`) and to its product entry.
  The editions a record affects are read from the vendor's own wording ("GitLab
  CE/EE", "GitLab EE", `vendor_records.edition_labels`); a record that does not
  say is never assumed to apply to an edition, and one that bears on the
  installed or offered release leaves the result insufficient. The offered
  release is proved outside every affected range of every applicable record,
  including a later range of the same series that begins after an earlier fix.
  The fixed version shown is the first release above the installed one that is
  clear of all of those ranges. An offer that is not newer than the installed
  release, or is below the vendor fix, is repository lag and never a fix claim,
  even when it falls between affected ranges. Records that cannot be compared, or a store with
  no vendor records, are insufficient evidence, never a clean result.
- **Release notices** (`vendor_release_notice_service.py`) are the vendor's
  patch release announcements, read from its Atom feed
  (`https://docs.gitlab.com/releases/patch-releases.xml`) and stored in
  `vendor_release_notices`. Authority is by `origin`: only `fetch` (the guarded
  fetcher, the publisher's own address) is evidence. An uploaded `import` is
  unsigned, is stored and counted, and can neither create nor replace a `fetch`
  row. Entries need a valid publication date (and a valid revision date when
  present, none more than a day ahead); `effective_at` orders revisions, and
  writes are serialized by an advisory transaction lock with the unique key as
  backstop.
  The parser is a small grammar over the vendor's sentence ("GitLab CE/EE
  affecting all versions starting from X prior to Y, ..."); a statement it does
  not fully account for is stored `ambiguous`, which neither confirms nor
  refutes anything. A fix is claimed only when a notice announces the offered
  version for the edition, every in-scope record has a notice entry with the same
  editions and the same affected state at every boundary either states (each
  fixed release, the release below it, each range start, and the installed and
  offered releases), and no notice names a CVE for the host's release that no
  record covers, including one whose ranges cannot be read but whose statement or
  announced versions fall in the host's series
  (`gitlab_update_service._notice_review`). A disagreement is `disputed` and the
  fixed version is withheld (`required_fixed_version` None, findings without a
  fixed version). No retrieved notices means no claim. Add a prose variant to the parser tests before widening the grammar.
- **Guided upgrades are bound to the target.** The ordered path lists every
  required stop the installed release has not reached, in order, and ends at the
  release the repository offers (installed 17.5.1 to offered 17.11.7 is 17.5.5,
  17.8.7, 17.11.7). A stop above the offer is reported as not yet offered, never
  as a step.
- **Topology** is declared by the operator with the host tags named in
  `topology`. Praxis sees packages, not roles, so it cannot prove an installation
  is single-node. Without the single-node tag, or with a multi-node or both tags,
  the update is a guided upgrade. Before an install the host is also asked
  whether every role in `topology.local_services` runs locally.
- **Prerequisites** are read from the host by read-only commands immediately
  before the install, and anything missing or ambiguous refuses it: running
  services; free space on each configured path (`df`, not the inventory, which is
  only shown when the plan is built); the readiness endpoint answering 200;
  an empty list of unfinished batched background migrations (the query on the
  vendor's background migrations page); and recovery archives. An archive counts
  only when it is a nonempty regular file in the vendor's naming, written when
  its name says (not in the future), newer than `backup_max_age_hours`, and, for
  the data backup, taken from the installed version and edition. Backups outside
  the default locations are not seen, so such a host is refused until a backup
  exists where it is looked for. The free space floor is a Praxis policy value,
  not a vendor figure.
- **Verification** is on request and read-only, and is verified only when the
  running instance proves it. The exact package revision must also be confirmed:
  the package manager is asked (`dpkg-query` or `rpm -q`) for the installed
  revision and it must equal the release the host should now run, so a deployed
  packaging revision such as `17.5.4-ce.1` is not confirmed by a host that still
  has `17.5.4-ce.0`, even though both report upstream 17.5.4. When the package
  manager does not answer, the inventory may stand in only if it is exact and
  fresh: its epoch-qualified revision equals the expected one, it was last
  observed (`Package.last_audited`, never the row's update time, which unrelated
  writes move) strictly after the latest deployment finished
  (`deployed_at < audited_at <= now`), and the latest such observation is within
  `verification.inventory_max_age_hours` (a limit on the age of the latest scan,
  which every scan renews, not on the time since the deployment or an earlier
  verification). Revisions compare as
  `epoch:version`, with an absent epoch equal to zero and a nonzero epoch always
  preserved, so `1:17.5.4-ce.0` is never `17.5.4-ce.0`. The live query prints
  the dpkg status, and only `installed` counts; a removed or half-configured
  package is a failure. The approved epoch and architecture come from the plan's
  candidate snapshot, not from the inventory. The audit never replaces the runtime and
  readiness evidence. The running web process reports its own version
  and code revision on its local metrics page; both must equal the installed
  package version and the installed code revision. In addition every server role
  must be running, `verification.restarted_services` must have started after the
  code reached the host (its inode change time, because its modification time is
  the vendor build date), and the local readiness endpoint must answer 200. A
  version file or a process age alone leaves the result pending. The result is
  recorded in the audit trail for that package version. Verification is held
  against the release the host should now run: a successful deployment of another
  release, or of the same release after the last check, makes the earlier result
  pending until a check confirms the new target, whether or not the inventory has
  caught up (read from the execution records, which the shared dispatch writes).
  A failed deployment changes nothing. No check at all also leaves it pending. The action is
  offered only to callers with the administrator or maintainer role inside their
  fleet scope, which is what the verify route requires.

### Checking it

```sh
python -m app.cli.mappings validate app/application_mappings/gitlab.json
pytest tests/services/test_pra462_gitlab_pilot.py \
    tests/services/test_pra462_gitlab_dispatch.py \
    tests/api/test_pra462_gitlab_applications_api.py
```

The fixtures under `tests/fixtures/third_party/gitlab/official/` are not
synthetic: they are excerpts of the vendor's 17.4.2 patch release notice and the
CVE List V5 records for CVE-2024-9164 (EE only) and CVE-2024-8970 (CE/EE), used
by `test_pra462_gitlab_notices.py`; the 17.0.1 excerpt carries CVE-2024-2874, whose ranges the grammar cannot settle. The other fixtures under
`tests/fixtures/third_party/gitlab/` are synthetic CVE records in the shape the
vendor publishes. Their identifiers are in a range no
authority will assign, and they are not vendor publications. They cover a record
that fixes the installed branch, one that fixes it later (repository lag), one
that does not cover the installed branch, one with no fixed version for the
branch, one that cannot be compared, one from another authority, one that
affects Enterprise Edition only, one that does not state its edition and one
with two disjoint ranges in a single series. The pilot tests build a matching release notice for each synthetic record
(`import_records` does it unless told not to), so a positive claim exercises the
notice review as well.

`tests/realpm/gitlab_installation.sh` is the disposable installation smoke. It
installs the official `gitlab-ce` package in a throwaway container, takes the
vendor's data and configuration backups, runs the commands the product builds,
repeats the product's own prerequisite evaluation until it passes (and refuses to
upgrade otherwise), upgrades with the exact pinned command the product builds, and
records what the instance printed, including with a service stopped.
`tests/realpm/test_pra462_gitlab_installation.py` judges those recordings with the
product's own parsers. The package is about 1.3 GB, so the run needs network
access to the vendor repository, several GB of memory and some minutes. It checks
one release pair of the Community Edition on Debian, not the RPM packages or
Enterprise Edition.
