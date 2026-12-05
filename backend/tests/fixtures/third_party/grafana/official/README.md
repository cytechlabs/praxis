Excerpts of public CVE records used as test inputs (not synthetic). Each file is
the record published by Grafana Labs as its own CVE numbering authority, taken
from the CVE List V5 and reduced to its metadata, title and affected entries.
CVE records are reproduced under the CVE Program terms of use
(https://www.cve.org/Legal/TermsOfUse); copyright The MITRE Corporation.

They are kept because each shows a form the reader must handle:

- `CVE-2025-41115.json`: Grafana Enterprise only.
- `CVE-2026-33380.json`: "Grafana OSS" only, fixed by security builds, with an
  inclusive range and a range of security builds of the same release.
- `CVE-2025-3454.json`: no default status; both products listed.
- `CVE-2024-9476.json`: "Grafana OSS and Enterprise".
- `CVE-2024-9264.json`: a status change written as a bare security suffix, which
  cannot be placed.
- `CVE-2025-4123.json`: ranges that start at a security build.
- `CVE-2026-21720.json`: repository-style product names and overlapping ranges
  that all start at the same early release.
- `CVE-2026-27876.json`: the product named without an edition.

The records one directory up (`CVE-2099-*`) are synthetic.
