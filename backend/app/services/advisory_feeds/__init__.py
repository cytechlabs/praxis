"""Publisher advisory feed adapters and the refresh orchestrator.

Each adapter turns one publisher's real format into the canonical advisory
payloads consumed by the shared advisory upsert path:

* ``debian_tracker``: Debian Security Tracker JSON (source packages, per
  release status and fixed versions).
* ``ubuntu_oval``: Canonical USN OVAL (bzip2 XML; source to binary mapping and
  fixed epoch/version/revision per release).
* ``redhat_csaf``: Red Hat CSAF 2 advisories discovered through the
  ``changes.csv`` / ``deletions.csv`` indexes.

``fetcher`` is the only code that opens a network connection. Every request
passes the shared outbound guard, is size bounded before and after decoding,
retried with backoff, and rate limited. ``sync`` owns scheduling state, locking,
snapshot application, freshness and audit.
"""
