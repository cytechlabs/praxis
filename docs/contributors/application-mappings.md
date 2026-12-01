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
9. **Do not write product rules anywhere else.** The interface and the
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
