Excerpts of public vendor data used as test inputs (not synthetic):

- `patch-release-gitlab-17-4-2-released.xml`: the entry for the 17.4.2 patch
  release from the vendor's patch release feed
  (`https://docs.gitlab.com/releases/patch-releases.xml`), reduced to the
  announcement sentence and the two security sections for the CVEs below.
- `patch-release-gitlab-17-4-2-released-more.xml`: the same entry with two more
  sections (CVE-2024-8977, EE only, and CVE-2024-6530, which does not name the
  edition), for the cases where the notice names a CVE no record covers.
- `CVE-2024-9164.json` (GitLab EE only) and `CVE-2024-8970.json` (GitLab CE/EE):
  the CVE List V5 records published by the vendor.
- `patch-release-gitlab-17-0-1-released.xml`: the 17.0.1 entry reduced to the
  announcement sentence and the section for CVE-2024-2874, whose affected
  versions are written as "all versions up to 16.10.6, versions 16.11 up to
  16.11.3, and 17.0 up to 17.0.1" (a form a range grammar cannot settle).
