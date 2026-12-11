"""PRA-462 - self-managed GitLab from the official Linux packages.

Covers host classification (server editions, runner-only exclusion, unobserved
installation types), the vendor-authored CVE evidence (installed, offered and
fixed versions per release branch, repository lag, insufficient evidence), the
route an update takes (pinned package update or guided upgrade), the read-only
host checks made before an install, and verification of the running service.
"""

from __future__ import annotations

import json
from datetime import datetime, timedelta
from pathlib import Path

import pytest

from app.db.models import AuditEvent, HostFacts, Package, Tag
from app.services import application_mapping_service as mappings
from app.services import gitlab_update_service as gitlab
from app.services import third_party_update_service as discovery
from app.services import update_origin_service as origins
from app.services.advisory_feeds import cve_list
from tests.helpers.third_party import (  # noqa: F401; pylint: disable=unused-import
    GITLAB_REPO,
    HOST_NOW,
    add_candidate,
    cred,
    declare_topology,
    gitlab_answer,
    gitlab_status_text,
    group,
    make_host,
    trust,
)

RPM_CE = "gitlab_gitlab-ce"
RPM_EE = "gitlab_gitlab-ee"


def rpm_candidate(db, host, *, edition="ce", **kw):
    """A candidate whose installed revision the package manager recorded as coming
    from a repository: the only way an installed origin is ever known."""
    repo = kw.pop("repo", f"gitlab_gitlab-{edition}")
    kw.setdefault("name", f"gitlab-{edition}")
    kw.setdefault("installed", f"17.5.1-{edition}.0.el9")
    kw.setdefault("offered", f"17.5.4-{edition}.0.el9")
    kw.setdefault("install_origin", repo)
    kw.setdefault("channel", None)
    return add_candidate(db, host, ptype="rpm", repo=repo, arch="x86_64", **kw)


def rpm_view(db, pkg, upd, host, repo=RPM_CE):
    if not origins.list_trusts(db):
        trust(db, origin=repo, manager="rpm")
    return discovery.assess_candidate(origins.list_trusts(db), pkg, upd, system=host)


FIXTURES = Path(__file__).resolve().parents[1] / "fixtures" / "third_party" / "gitlab"
DOC = mappings.get_mapping("gitlab")
CFG = gitlab.config(DOC)


RELEASED = [
    f"{major}.{minor}.{patch}"
    for major in (16, 17)
    for minor in range(13)
    for patch in range(13)
]
SEVERITY = "This is a high severity issue (CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N , 7.5)."


def _notice_section(name, edition=None, scope=None):
    """The release post section a fixture record corresponds to, in the
    vendor's wording; None for a record no notice can state (no fixed version,
    an opaque version, or an assigner that is not the vendor)."""
    document = json.loads((FIXTURES / f"{name}.json").read_text())
    if document["cveMetadata"].get("assignerShortName") != "GitLab":
        return None
    cna = document["containers"]["cna"]
    versions = [v for a in cna["affected"] for v in a["versions"]]
    if any(not v.get("lessThan") or not v["version"][0].isdigit() for v in versions):
        return None
    description = cna["descriptions"][0]["value"]
    if edition is None:
        edition = (
            "GitLab CE/EE"
            if "GitLab CE/EE" in description
            else "GitLab EE" if "GitLab EE" in description else "GitLab"
        )
    pairs = [f"starting from {v['version']} prior to {v['lessThan']}" for v in versions]
    scope = scope or "all versions " + ", ".join(pairs)
    return (
        f"<h3>Synthetic {name}</h3><p>An issue was discovered in {edition} "
        f"affecting {scope}, which allows a test. {SEVERITY} It is now "
        f"mitigated in the latest release and is assigned {name} .</p>"
    )


def notice_feed(
    *names,
    released=None,
    editions="Community Edition (CE) and Enterprise Edition (EE)",
    sections=None,
    slug=None,
):
    """An Atom patch release feed with one entry announcing ``released`` for the
    named fixture records, as the vendor's feed is shaped."""
    released = RELEASED if released is None else released
    slug = slug or "-".join(n.lower() for n in names) or "none"
    body = "".join(
        sections
        if sections is not None
        else [x for x in (_notice_section(n) for n in names) if x]
    )
    content = (
        f"<p>On January 15, 2026, we released versions {', '.join(released)} for "
        f"GitLab {editions}. These versions contain security fixes.</p>"
        f"<h2>Security fixes</h2>{body}<h2>Recommended action</h2><p>Upgrade.</p>"
    )
    url = f"https://docs.gitlab.com/releases/patches/patch-release-{slug}/"
    from xml.sax.saxutils import escape  # pylint: disable=import-outside-toplevel

    return (
        '<?xml version="1.0" encoding="utf-8"?>'
        '<feed xmlns="http://www.w3.org/2005/Atom"><title>GitLab Patch Releases</title>'
        f"<entry><id>{url}</id><title>GitLab Patch Release</title>"
        f'<link href="{url}" rel="alternate"/><published>2026-01-15T00:00:00Z</published>'
        f"<updated>2026-01-15T00:00:00Z</updated>"
        f'<content type="html">{escape(content)}</content></entry></feed>'
    ).encode("utf-8")


def import_notices(db, data, origin="fetch"):
    from app.services import (
        vendor_release_notice_service as notices,  # pylint: disable=import-outside-toplevel
    )

    result = notices.import_feed(db, data, origin=origin, actor={})
    db.flush()
    return result


def import_records(db, *names, notices=True):
    """Import fixture CVE records and, unless ``notices`` is False, the release
    notice that states the same editions and ranges in the vendor's wording."""
    now = datetime.utcnow()
    for name in names:
        document = json.loads((FIXTURES / f"{name}.json").read_text())
        payload = cve_list.normalize_cve_record(document)
        cve_list.upsert_record(db, payload, now=now, origin="import")
    db.flush()
    if notices and names:
        import_notices(db, notice_feed(*names))


OFFICIAL = {
    "verified": True,
    "edition": "ce",
    "reason": "official",
    "installed": {
        "status": "official",
        "repository": GITLAB_REPO,
        "reason": "official",
    },
    "offered": {"status": "official", "reason": "official"},
}

# Marks an omitted ``identity``; an explicit None is forwarded as no evidence.
_OMITTED = object()


def findings(
    db,
    installed="17.5.1-ce.0",
    offered="17.5.4-ce.0",
    manager="apt",
    edition="ce",
    identity=_OMITTED,
):
    return gitlab.vendor_findings(
        db,
        DOC,
        manager=manager,
        installed_version=installed,
        installed_epoch=0 if manager == "rpm" else None,
        offered_version=offered,
        offered_epoch=0 if manager == "rpm" and offered else None,
        edition_id=edition,
        identity=OFFICIAL if identity is _OMITTED else identity,
    )


def view(db, pkg, upd, host):
    if not origins.list_trusts(db):
        trust(db)
    return discovery.assess_candidate(origins.list_trusts(db), pkg, upd, system=host)


def test_the_findings_helper_keeps_an_omitted_identity_apart_from_none(monkeypatch):
    forwarded = []
    monkeypatch.setattr(
        gitlab, "vendor_findings", lambda *_a, **kw: forwarded.append(kw["identity"])
    )
    empty = {}
    findings(None)
    findings(None, identity=None)
    findings(None, identity=empty)
    assert forwarded[0] is OFFICIAL
    assert forwarded[1] is None
    assert forwarded[2] is empty


# -- mapping ---------------------------------------------------------------


def test_the_shipped_mapping_is_valid_and_carries_operator_source_links():
    assert mappings.validate_mapping(DOC) == []
    urls = {s.get("url") for s in DOC["fix_sources"]}
    assert "https://about.gitlab.com/security/faq/" in urls
    assert "https://docs.gitlab.com/update/upgrade_paths/" in urls
    assert DOC["upgrade_constraints"]["reference"] == (
        "https://docs.gitlab.com/update/upgrade_paths/"
    )
    assert all(not s.get("ingested") for s in DOC["fix_sources"] if "ingested" in s)


def test_editions_cover_the_official_apt_and_rpm_packages():
    names = {
        (e["id"], p["manager"], p["name"])
        for e in DOC["editions"]
        for p in e["packages"]
    }
    assert names == {
        ("ce", "apt", "gitlab-ce"),
        ("ce", "rpm", "gitlab-ce"),
        ("ee", "apt", "gitlab-ee"),
        ("ee", "rpm", "gitlab-ee"),
    }


@pytest.mark.parametrize("manager", ["apt", "rpm"])
def test_a_runner_is_not_a_server_installation(manager):
    assert mappings.find_mapping_for_package(manager, "gitlab-runner") is None
    found = mappings.find_component_for_package(manager, "gitlab-runner")
    assert found[0]["id"] == "gitlab" and found[1]["role"] == "CI runner"


def test_each_edition_names_only_its_own_official_repositories():
    editions = CFG["editions"]
    assert set(editions) == {e["id"] for e in DOC["editions"]}
    listed = {(o["manager"], o["origin"]) for o in DOC["trusted_origins"]}
    for edition_id, spec in editions.items():
        assert spec["release_marker"] == edition_id
        for manager, bases in spec["repositories"].items():
            for base in bases:
                assert (manager, base) in listed
                assert f"gitlab-{edition_id}" in base
                assert f"gitlab-{'ee' if edition_id == 'ce' else 'ce'}" not in base
    assert all(
        urls.startswith(("https://packages.gitlab.com/", "gitlab_gitlab-"))
        for spec in editions.values()
        for bases in spec["repositories"].values()
        for urls in bases
    )


def test_a_component_may_not_also_be_a_product_package():
    doc = json.loads(json.dumps(DOC))
    doc["non_server_components"].append(
        {"manager": "apt", "name": "gitlab-ce", "role": "x", "reason": "y"}
    )
    assert any("already a product package" in e for e in mappings.validate_mapping(doc))


def test_a_collected_command_needs_an_assessor():
    doc = json.loads(json.dumps(DOC))
    del doc["assessor"], doc["assessor_config"]
    assert any("needs an assessor" in e for e in mappings.validate_mapping(doc))


# -- host classification and coverage ---------------------------------------


def test_a_runner_only_host_has_no_server_findings():
    host = gitlab.classify_packages(
        DOC, "apt", [("gitlab-runner", "17.5.0-1"), ("curl", "7.81")]
    )
    assert host["role"] == "excluded_component_only" and host["servers"] == []
    assert host["excluded_components"][0]["package"] == "gitlab-runner"


def test_a_server_with_a_runner_is_still_a_server():
    host = gitlab.classify_packages(
        DOC, "rpm", [("gitlab-ee", "17.5.1-ee.0.el9"), ("gitlab-runner", "17.5.0-1")]
    )
    assert host["role"] == "server"
    assert [s["edition_id"] for s in host["servers"]] == ["ee"]
    assert len(host["excluded_components"]) == 1


def test_a_host_with_neither_is_not_classified():
    assert gitlab.classify_packages(DOC, "apt", [("nginx", "1")])["role"] == "none"


def test_unobserved_installation_types_are_unknown_not_absent():
    cov = gitlab.coverage(DOC)
    assert cov["observed"] == ["package"]
    assert {u["type"] for u in cov["unknown"]} == {"container", "source", "helm"}
    assert all(u["status"] == "unknown" and u["reason"] for u in cov["unknown"])


def test_describe_lists_servers_and_excluded_components_per_host(db, make_host):
    server = make_host()
    add_candidate(db, server)
    runner_host = make_host()
    db.add(
        Package(
            system_id=runner_host.id,
            name="gitlab-runner",
            installed_version="17.5.0-1",
            package_type="deb",
            architecture="amd64",
        )
    )
    db.flush()
    on_server = discovery.describe_applications(db, server)
    assert [i["role"] for i in on_server] == ["server"]
    on_runner = discovery.describe_applications(db, runner_host)
    assert [i["role"] for i in on_runner] == ["excluded_component"]
    assert "released and patched separately" in on_runner[0]["excluded_reason"]
    report = discovery.fleet_applications(db, "gitlab", system_ids=None)
    assert [h["hostname"] for h in report["servers"]] == [server.hostname]
    assert [h["hostname"] for h in report["excluded_hosts"]] == [runner_host.hostname]
    assert {u["type"] for u in report["coverage"]["unknown"]} == {
        "container",
        "source",
        "helm",
    }
    assert discovery.fleet_applications(db, "gitlab", system_ids=set())["servers"] == []


def test_a_runner_candidate_stays_on_the_ordinary_path(db, make_host):
    host = make_host()
    pkg, upd = add_candidate(db, host, name="gitlab-runner", installed="17.5.0-1")
    verdict = discovery.assess_candidate(origins.list_trusts(db), pkg, upd, system=host)
    assert verdict["application"] is None and verdict["path"] == "ordinary"


# -- vendor evidence ---------------------------------------------------------


def test_the_offered_version_that_reaches_the_vendor_fix_claims_it(db):
    import_records(db, "CVE-2099-10001")
    got = findings(db)
    assert got["state"] == gitlab.FIX_OFFERED and got["claimed"] is True
    assert got["required_fixed_version"] == "17.5.3"
    only = got["findings"][0]
    assert only["affected_branch"] == "17.5" and only["fixed_in"] == "17.5.3"
    assert {(b["branch"], b["fixed"]) for b in only["fixed_branches"]} == {
        ("17.3", "17.3.8"),
        ("17.4", "17.4.5"),
        ("17.5", "17.5.3"),
    }


def test_repository_lag_names_the_fix_the_repository_does_not_offer(db):
    import_records(db, "CVE-2099-10001", "CVE-2099-10002")
    got = findings(db)
    assert got["state"] == gitlab.REPOSITORY_LAG and got["claimed"] is False
    assert got["required_fixed_version"] == "17.5.5"
    assert got["offered_affected"] == ["CVE-2099-10002"]
    assert "17.5.4" in got["reason"] and "17.5.5" in got["reason"]


def test_repository_lag_without_any_offer(db):
    import_records(db, "CVE-2099-10002")
    got = findings(db, offered=None)
    assert got["state"] == gitlab.REPOSITORY_LAG
    assert "offers no update" in got["reason"]


def test_fixes_are_per_branch(db):
    import_records(db, "CVE-2099-10001")
    got = findings(db, installed="17.4.1-ce.0", offered="17.4.5-ce.0")
    assert got["required_fixed_version"] == "17.4.5"
    assert got["state"] == gitlab.FIX_OFFERED


def test_a_branch_the_record_does_not_cover_is_not_a_finding(db):
    import_records(db, "CVE-2099-10003")
    got = findings(db)
    assert got["state"] == gitlab.NO_VENDOR_FINDING and got["findings"] == []


def test_a_record_with_no_fixed_version_for_the_branch_has_no_branch_fix(db):
    import_records(db, "CVE-2099-10001", "CVE-2099-10004")
    got = findings(db)
    assert got["state"] == gitlab.NO_BRANCH_FIX and got["claimed"] is False
    assert got["required_fixed_version"] is None
    assert "CVE-2099-10004" in got["reason"]


def test_no_imported_records_is_insufficient_evidence_not_a_clean_result(db):
    got = findings(db)
    assert got["state"] == gitlab.INSUFFICIENT and got["records_considered"] == 0
    assert "no vendor-authored" in got["reason"]


def test_an_assessment_without_records_or_notices_carries_the_whole_notice_review(db):
    got = findings(db)
    assert got["notices"] == {
        "held": {
            "count": 0,
            "unverified_imports": 0,
            "newest_published": None,
            "last_observed": None,
        },
        "released": None,
        "corroborated": [],
        "problems": [],
        "disputed": [],
    }
    assert got["claimed"] is False and got["findings"] == []


def test_a_record_that_cannot_be_compared_is_insufficient_evidence(db):
    import_records(db, "CVE-2099-10005")
    got = findings(db)
    assert got["state"] == gitlab.INSUFFICIENT
    assert got["unresolved"][0]["cve_id"] == "CVE-2099-10005"


def test_a_record_from_another_authority_is_ignored(db):
    import_records(db, "CVE-2099-10006")
    got = findings(db)
    assert got["records_considered"] == 0 and got["state"] == gitlab.INSUFFICIENT


def test_an_unreadable_installed_version_is_insufficient_evidence(db):
    import_records(db, "CVE-2099-10001")
    got = findings(db, installed="weird")
    assert got["state"] == gitlab.INSUFFICIENT and "cannot be read" in got["reason"]


def test_rpm_versions_are_read_by_their_upstream_part(db):
    import_records(db, "CVE-2099-10001")
    got = findings(
        db, installed="17.5.1-ce.0.el9", offered="17.5.4-ce.0.el9", manager="rpm"
    )
    assert got["state"] == gitlab.FIX_OFFERED


# -- editions, intervals and release identity ----------------------------------


def test_a_record_for_the_other_edition_is_not_a_finding(db):
    import_records(db, "CVE-2099-10007")
    assert findings(db)["state"] == gitlab.NO_VENDOR_FINDING
    got = findings(db, installed="17.5.1-ee.0", offered="17.5.4-ee.0", edition="ee")
    assert got["findings"][0]["cve_id"] == "CVE-2099-10007"
    assert got["required_fixed_version"] == "17.5.6"
    assert got["state"] == gitlab.REPOSITORY_LAG


def test_a_record_that_does_not_state_the_edition_is_never_assumed_to_apply(db):
    import_records(db, "CVE-2099-10008")
    for edition, installed in (("ce", "17.5.1-ce.0"), ("ee", "17.5.1-ee.0")):
        got = findings(db, installed=installed, edition=edition)
        assert got["state"] == gitlab.INSUFFICIENT and got["claimed"] is False
        assert "does not state which editions" in got["reason"]
        assert got["unresolved"][0]["cve_id"] == "CVE-2099-10008"


def test_an_unspecified_record_outside_the_installed_range_does_not_matter(db):
    import_records(db, "CVE-2099-10001", "CVE-2099-10008")
    got = findings(db, installed="17.5.1-ce.0", offered="17.5.4-ce.0")
    assert got["state"] == gitlab.INSUFFICIENT
    got = findings(db, installed="17.4.1-ce.0", offered="17.4.5-ce.0")
    assert got["state"] == gitlab.FIX_OFFERED and got["unresolved"] == []


def test_the_offered_version_is_checked_against_every_range_of_a_series(db):
    import_records(db, "CVE-2099-10009")
    inside_second = findings(db, offered="17.5.4-ce.0")
    assert inside_second["state"] == gitlab.REPOSITORY_LAG
    assert inside_second["claimed"] is False
    assert inside_second["offered_affected"] == ["CVE-2099-10009"]
    assert inside_second["required_fixed_version"] == "17.5.6"
    assert "still affected" in inside_second["reason"]
    between = findings(db, offered="17.5.3-ce.0")
    assert between["state"] == gitlab.FIX_OFFERED and between["claimed"] is True
    assert between["required_fixed_version"] == "17.5.3"
    beyond = findings(db, offered="17.5.6-ce.0")
    assert beyond["state"] == gitlab.FIX_OFFERED and beyond["offered_affected"] == []


def test_an_offer_that_lands_in_an_affected_range_the_installed_release_avoids(db):
    import_records(db, "CVE-2099-10009")
    got = findings(db, installed="17.5.3-ce.0", offered="17.5.5-ce.0")
    assert got["findings"] == [] and got["claimed"] is False
    assert got["state"] == gitlab.INSUFFICIENT
    assert "itself affected" in got["reason"]


def _view(db, host, **kw):
    pkg, upd = add_candidate(db, host, **kw)
    return view(db, pkg, upd, host)


# The package manager records where an installed revision came from only for RPM
# hosts, so a confirmed vendor result is reachable on RPM and APT stays
# unconfirmed (see the provenance tests below).


def test_the_official_edition_repository_is_what_makes_the_fix_verified(db, make_host):
    import_records(db, "CVE-2099-10001")
    host = make_host()
    pkg, upd = rpm_candidate(db, host)
    got = rpm_view(db, pkg, upd, host)
    assessment = got["application"]["assessment"]
    assert assessment["vendor"]["identity"]["verified"] is True
    assert assessment["vendor"]["identity"]["installed"]["status"] == "official"
    assert assessment["vendor"]["identity"]["offered"]["status"] == "official"
    assert assessment["vendor"]["claimed"] is True and got["eligible"] is True


@pytest.mark.parametrize(
    "kw,fragment",
    [
        ({"repo": RPM_EE}, "not the official repository of the ce edition"),
        ({"repo": "mirror_gitlab-ce"}, "not the official repository"),
        ({"repo": "gitlab_gitlab-ce-extra"}, "not the official repository"),
        ({"offered": "17.5.4-ee.0.el9"}, "is not marked as a ce release"),
        (
            {
                "sources": [
                    {"repo": RPM_CE, "channel": None},
                    {"repo": "mirror_gitlab-ce", "channel": None},
                ]
            },
            "not the official repository",
        ),
    ],
)
def test_an_unofficial_or_other_edition_source_is_not_a_verified_fix(
    db, make_host, kw, fragment
):
    import_records(db, "CVE-2099-10001")
    trust(db, origin=kw.get("repo", RPM_CE), manager="rpm")
    host = make_host()
    install_origin = RPM_CE
    pkg, upd = rpm_candidate(db, host, install_origin=install_origin, **kw)
    got = discovery.assess_candidate(origins.list_trusts(db), pkg, upd, system=host)
    assessment = got["application"]["assessment"]
    assert assessment["vendor"]["identity"]["verified"] is False
    assert assessment["vendor"]["identity"]["offered"]["status"] == "unofficial"
    assert fragment in assessment["vendor"]["identity"]["reason"]
    assert assessment["vendor"]["claimed"] is False
    assert got["fix_claim"]["claimed"] is False
    assert got["eligible"] is False
    assert assessment["route"] == gitlab.ROUTE_GUIDED
    codes = [r["code"] for r in assessment["guided_upgrade"]["reasons"]]
    assert "repository_identity_unverified" in codes


def test_an_enterprise_package_needs_the_enterprise_repository(db, make_host):
    import_records(db, "CVE-2099-10001")
    host = make_host()
    pkg, upd = rpm_candidate(
        db,
        host,
        edition="ee",
        installed="17.4.1-ee.0.el9",
        offered="17.4.5-ee.0.el9",
    )
    got = rpm_view(db, pkg, upd, host, repo=RPM_EE)
    assessment = got["application"]["assessment"]
    assert assessment["vendor"]["identity"]["verified"] is True
    assert assessment["vendor"]["claimed"] is True


def test_guidance_stops_at_the_release_the_repository_offers(db, make_host):
    host = make_host(topology=None)
    pkg, upd = add_candidate(db, host, installed="17.2.0-ce.0", offered="17.5.5-ce.0")
    guided = view(db, pkg, upd, host)["application"]["assessment"]["guided_upgrade"]
    assert guided["target"] == "17.5.5"
    assert guided["next_required_stop"] == "17.3.7"
    assert [stop["series"] for stop in guided["required_stops"]][-1] == "17.5"
    assert guided["stop_beyond_target"] == "17.8.7"
    assert any("17.5.5" in step for step in guided["steps"])


# -- findings of the second review: provenance, never-claim guards, full path ----


def test_an_offer_below_the_installed_or_fixed_version_never_claims_a_fix(db):
    import_records(db, "CVE-2099-10009")
    # Installed 17.5.4 is in the second range; 17.5.3 lies between the ranges, so
    # it is outside every range yet older than what is installed.
    below = findings(db, installed="17.5.4-ce.0", offered="17.5.3-ce.0")
    assert below["required_fixed_version"] == "17.5.6"
    assert below["claimed"] is False and below["state"] == gitlab.REPOSITORY_LAG
    assert below["offered_affected"] == []
    assert "not newer than the installed" in below["reason"]
    same = findings(db, installed="17.5.4-ce.0", offered="17.5.4-ce.1")
    assert same["claimed"] is False and same["state"] == gitlab.REPOSITORY_LAG


def test_an_offer_below_the_required_fix_never_claims_a_fix(db):
    import_records(db, "CVE-2099-10001")
    got = findings(db, installed="17.5.1-ce.0", offered="17.5.2-ce.0")
    assert got["required_fixed_version"] == "17.5.3"
    assert got["claimed"] is False and got["state"] == gitlab.REPOSITORY_LAG
    at = findings(db, installed="17.5.1-ce.0", offered="17.5.3-ce.0")
    assert at["claimed"] is True


def test_an_older_offer_is_not_a_claim_in_the_candidate_view_either(db, make_host):
    import_records(db, "CVE-2099-10009")
    host = make_host()
    pkg, upd = add_candidate(db, host, installed="17.5.4-ce.0", offered="17.5.3-ce.0")
    got = view(db, pkg, upd, host)
    assert got["fix_claim"]["claimed"] is False
    assert got["application"]["assessment"]["vendor"]["claimed"] is False


def _installed_only(db, host, **kw):
    pkg, upd = rpm_candidate(db, host, **kw)
    db.delete(upd)
    db.flush()
    return pkg


def _vendor(db, host, pkg):
    items = discovery.describe_applications(db, host)
    return [i for i in items if i.get("package") == pkg.name][0]["assessment"]


def test_unknown_installed_provenance_is_unconfirmed_even_with_an_offer(db, make_host):
    import_records(db, "CVE-2099-10001")
    host = make_host()
    pkg, upd = rpm_candidate(db, host, install_origin=None)  # nothing recorded
    got = rpm_view(db, pkg, upd, host)
    vendor = got["application"]["assessment"]["vendor"]
    assert vendor["identity"]["installed"]["status"] == "unknown"
    assert vendor["identity"]["offered"]["status"] == "official"
    assert vendor["identity"]["verified"] is False
    assert vendor["claimed"] is False and vendor["state"] == gitlab.INSUFFICIENT
    assert "not confirmed as the official GitLab release" in vendor["reason"]
    assert got["fix_claim"]["claimed"] is False


def test_a_recorded_installed_origin_of_an_apt_package_is_judged_by_its_exact_identity(
    db, make_host
):
    import_records(db, "CVE-2099-10001")
    host = make_host()
    pkg, upd = add_candidate(db, host, install_origin=GITLAB_REPO)
    vendor = view(db, pkg, upd, host)["application"]["assessment"]["vendor"]
    assert vendor["identity"]["installed"]["status"] == "official"
    assert vendor["identity"]["installed"]["repository"] == GITLAB_REPO
    assert vendor["identity"]["verified"] is True


def test_an_apt_host_with_no_recorded_origin_stays_unconfirmed(db, make_host):
    import_records(db, "CVE-2099-10001")
    host = make_host()
    pkg, upd = add_candidate(db, host)
    vendor = view(db, pkg, upd, host)["application"]["assessment"]["vendor"]
    assert vendor["identity"]["installed"]["status"] == "unknown"
    assert vendor["claimed"] is False and vendor["state"] == gitlab.INSUFFICIENT


def test_a_known_unofficial_installed_origin_is_unconfirmed(db, make_host):
    import_records(db, "CVE-2099-10001")
    host = make_host()
    pkg, upd = rpm_candidate(db, host, install_origin="mirror_gitlab-ce")
    vendor = rpm_view(db, pkg, upd, host)["application"]["assessment"]["vendor"]
    installed = vendor["identity"]["installed"]
    assert installed["status"] == "unofficial"
    assert installed["repository"] == "mirror_gitlab-ce"
    assert vendor["identity"]["offered"]["status"] == "official"
    assert vendor["claimed"] is False and vendor["state"] == gitlab.INSUFFICIENT


def test_an_installed_release_without_the_edition_marker_is_unofficial(db, make_host):
    host = make_host()
    pkg, upd = rpm_candidate(db, host, installed="17.5.1-1.el9")
    identity = rpm_view(db, pkg, upd, host)["application"]["assessment"]["vendor"][
        "identity"
    ]
    assert identity["installed"]["status"] == "unofficial"
    assert "is not marked as a ce release" in identity["installed"]["reason"]


def test_the_other_editions_repository_is_not_official_for_the_installed_package(
    db, make_host
):
    host = make_host()
    pkg, upd = rpm_candidate(db, host, install_origin=RPM_EE)
    identity = rpm_view(db, pkg, upd, host)["application"]["assessment"]["vendor"][
        "identity"
    ]
    assert identity["installed"]["status"] == "unofficial"
    assert "not the official repository of the ce edition" in identity["reason"]


def test_provenance_is_judged_with_nothing_offered(db, make_host):
    import_records(db, "CVE-2099-10003")
    host = make_host()
    pkg = _installed_only(db, host, install_origin=None)
    assessment = _vendor(db, host, pkg)
    vendor = assessment["vendor"]
    assert vendor["identity"]["installed"]["status"] == "unknown"
    assert vendor["identity"]["offered"]["status"] == "none"
    # A clean record result about a release of unknown provenance is not clean.
    assert vendor["state"] == gitlab.INSUFFICIENT and vendor["claimed"] is False
    assert assessment["route"] == gitlab.ROUTE_NONE


def test_an_unofficial_installed_origin_is_judged_with_nothing_offered(db, make_host):
    import_records(db, "CVE-2099-10003")
    host = make_host()
    pkg = _installed_only(db, host, install_origin="mirror_gitlab-ce")
    vendor = _vendor(db, host, pkg)["vendor"]
    assert vendor["identity"]["installed"]["status"] == "unofficial"
    assert vendor["state"] == gitlab.INSUFFICIENT and vendor["claimed"] is False


def test_official_provenance_with_nothing_offered_keeps_the_vendor_result(
    db, make_host
):
    import_records(db, "CVE-2099-10003")
    host = make_host()
    pkg = _installed_only(db, host)
    vendor = _vendor(db, host, pkg)["vendor"]
    assert vendor["identity"]["installed"]["status"] == "official"
    assert vendor["identity"]["offered"]["status"] == "none"
    assert vendor["state"] == gitlab.NO_VENDOR_FINDING


def test_provenance_that_the_manager_recorded_for_another_revision_is_unknown(
    db, make_host
):
    host = make_host()
    pkg, upd = rpm_candidate(db, host)
    pkg.install_origin_identity = "0:17.4.0-ce.0.el9.x86_64"
    db.flush()
    vendor = rpm_view(db, pkg, upd, host)["application"]["assessment"]["vendor"]
    assert vendor["identity"]["installed"]["status"] == "unknown"
    assert vendor["claimed"] is False


def test_the_guided_path_lists_every_required_stop_in_order(db, make_host):
    host = make_host(topology=None)
    pkg, upd = add_candidate(db, host, installed="17.5.1-ce.0", offered="17.11.7-ce.0")
    guided = view(db, pkg, upd, host)["application"]["assessment"]["guided_upgrade"]
    assert [e["version"] for e in guided["ordered_path"]] == [
        "17.5.5",
        "17.8.7",
        "17.11.7",
    ]
    assert guided["ordered_path"][-1]["target"] is True
    assert guided["stop_beyond_target"] == "18.2"
    numbered = [step for step in guided["steps"] if step.startswith("Step ")]
    assert [step.split(":")[0] for step in numbered] == ["Step 1", "Step 2", "Step 3"]
    for version, step in zip(("17.5.5", "17.8.7", "17.11.7"), numbered):
        assert f"upgrade to {version}" in step
    assert "17.3.7" not in " ".join(guided["steps"])


def test_the_guided_path_skips_stops_already_passed_and_ends_at_the_target():
    path = lambda inst, tgt: [  # noqa: E731
        e["version"] for e in gitlab.guided_upgrade(DOC, inst, [], tgt)["ordered_path"]
    ]
    assert path("17.0.5", "17.3.7") == ["17.1.8", "17.3.7"]
    assert path("17.5.6", "17.11.7") == ["17.8.7", "17.11.7"]
    assert path("17.11.7", "18.3.0") == ["18.2", "18.3.0"]
    assert path("17.5.1", "17.5.4") == ["17.5.4"]
    assert path("17.8.7", "17.8.7") == []
    conditional = gitlab.guided_upgrade(DOC, "17.0.5", [], "17.3.7")["ordered_path"]
    assert (
        conditional[0]["conditional"] is True and conditional[1]["conditional"] is False
    )


# -- topology and routing ----------------------------------------------------


def test_a_declared_single_node_patch_is_a_pinned_package_update(db, make_host):
    import_records(db, "CVE-2099-10001")
    host = make_host()
    pkg, upd = rpm_candidate(db, host)
    got = rpm_view(db, pkg, upd, host)
    assessment = got["application"]["assessment"]
    assert assessment["route"] == gitlab.ROUTE_PACKAGE
    assert got["eligible"] is True and got["blockers"] == []
    assert assessment["versions"] == {
        "installed": "17.5.1-ce.0.el9",
        "offered": "17.5.4-ce.0.el9",
        "fixed": "17.5.3",
    }
    assert got["fix_claim"]["claimed"] is True
    assert got["fix_claim"]["cves"] == ["CVE-2099-10001"]
    by_id = {p["id"]: p["status"] for p in assessment["prerequisites"]}
    assert by_id["single_node"] == gitlab.MET
    assert by_id["upgrade_path"] == gitlab.MET
    assert by_id["recovery_readiness"] == gitlab.AT_DISPATCH
    assert by_id["background_migrations"] == gitlab.AT_DISPATCH


@pytest.mark.parametrize(
    "topology,code",
    [
        (None, "topology_unknown"),
        ("multi", "topology_multi_node_declared"),
        ("both", "topology_conflicting_declarations"),
    ],
)
def test_unknown_multi_node_or_conflicting_topology_is_a_guided_upgrade(
    db, make_host, admin_user, topology, code
):
    host = make_host(topology=topology)
    pkg, upd = add_candidate(db, host)
    got = view(db, pkg, upd, host)
    assessment = got["application"]["assessment"]
    assert assessment["route"] == gitlab.ROUTE_GUIDED
    assert got["eligible"] is False
    assert code in [r["code"] for r in assessment["guided_upgrade"]["reasons"]]
    assert any("guided upgrade required" in b["message"] for b in got["blockers"])
    assert assessment["guided_upgrade"]["reference"].startswith(
        "https://docs.gitlab.com/"
    )
    # The repository offers 17.5.4; the stop 17.5.5 is above it, so it is reported
    # as not yet offered and never as the next step.
    assert assessment["guided_upgrade"]["next_required_stop"] is None
    assert assessment["guided_upgrade"]["stop_beyond_target"] == "17.5.5"
    assert assessment["guided_upgrade"]["target"] == "17.5.4"


def test_declaring_the_host_changes_the_route(db, make_host, admin_user):
    host = make_host(topology=None)
    pkg, upd = add_candidate(db, host)
    assert view(db, pkg, upd, host)["eligible"] is False
    declare_topology(db, host, admin_user, "single")
    assert view(db, pkg, upd, host)["eligible"] is True


def test_another_series_is_a_guided_upgrade_naming_the_stop(db, make_host):
    host = make_host()
    pkg, upd = add_candidate(db, host, installed="17.5.6-ce.0", offered="17.11.2-ce.0")
    got = view(db, pkg, upd, host)
    assessment = got["application"]["assessment"]
    assert assessment["route"] == gitlab.ROUTE_GUIDED and not got["eligible"]
    codes = [r["code"] for r in assessment["guided_upgrade"]["reasons"]]
    assert codes == ["skips_required_stop"]
    assert got["application"]["qualification"]["required_stop"] == "17.8.7"
    assert assessment["guided_upgrade"]["next_required_stop"] == "17.8.7"
    assert assessment["guided_upgrade"]["stop_beyond_target"] == "17.11.7"
    # 17.11 needs patch 7, above the 17.11.2 the repository offers, so it is not
    # listed as a stop to take.
    assert [x["series"] for x in assessment["guided_upgrade"]["required_stops"]][
        -1
    ] == "17.8"


def test_an_installed_release_below_its_required_stop_is_guided(db, make_host):
    host = make_host()
    pkg, upd = add_candidate(db, host, installed="17.5.1-ce.0", offered="17.6.0-ce.0")
    got = view(db, pkg, upd, host)
    codes = [
        r["code"] for r in got["application"]["assessment"]["guided_upgrade"]["reasons"]
    ]
    assert codes == ["stop_patch_required"]


def test_a_same_series_packaging_revision_is_a_package_update(db, make_host):
    host = make_host()
    pkg, upd = add_candidate(db, host, installed="17.5.1-ce.0", offered="17.5.1-ce.1")
    assert (
        view(db, pkg, upd, host)["application"]["assessment"]["route"]
        == "package_update"
    )


def test_the_assessment_is_not_a_route_when_nothing_is_offered_to_install(
    db, make_host
):
    host = make_host()
    pkg, upd = add_candidate(db, host, installed="17.5.4-ce.0", offered="17.5.4-ce.0")
    assert view(db, pkg, upd, host)["application"]["assessment"]["route"] == "none"


def _disks(db, host, free):
    facts = db.query(HostFacts).filter(HostFacts.system_id == host.id).one()
    facts.disks = [
        {
            "mountpoint": "/",
            "filesystem": "ext4",
            "total_bytes": 10**12,
            "free_bytes": free,
        }
    ]
    db.flush()


def test_too_little_free_space_blocks_the_update(db, make_host):
    host = make_host()
    pkg, upd = add_candidate(db, host)
    _disks(db, host, 1024**3)
    got = view(db, pkg, upd, host)
    assessment = got["application"]["assessment"]
    assert assessment["route"] == gitlab.ROUTE_BLOCKED and not got["eligible"]
    assert any("Free disk space" in b["message"] for b in got["blockers"])


def test_enough_free_space_is_recorded_as_met(db, make_host):
    host = make_host()
    pkg, upd = add_candidate(db, host)
    _disks(db, host, 50 * 1024**3)
    got = view(db, pkg, upd, host)
    free = {p["id"]: p for p in got["application"]["assessment"]["prerequisites"]}
    assert free["free_space"]["status"] == gitlab.MET and got["eligible"] is True


def test_unknown_free_space_does_not_block_but_is_shown(db, make_host):
    host = make_host()
    pkg, upd = add_candidate(db, host)
    got = view(db, pkg, upd, host)
    free = {p["id"]: p for p in got["application"]["assessment"]["prerequisites"]}
    assert free["free_space"]["status"] == gitlab.UNKNOWN and got["eligible"] is True


def test_the_approval_records_what_it_relied_on(db, make_host, admin_user):
    import_records(db, "CVE-2099-10001")
    host = make_host()
    pkg, upd = rpm_candidate(db, host)
    got = rpm_view(db, pkg, upd, host)
    snap = discovery.candidate_snapshot(got)
    assert snap["assessment"] == {
        "route": "package_update",
        "topology": "single_node_declared",
        "fixed_version": "17.5.3",
        "fix_state": "fix_offered",
    }
    declare_topology(db, host, admin_user, None)
    verdict = discovery.validate_candidate(
        db,
        system_id=host.id,
        name="gitlab-ce",
        version="17.5.4-ce.0.el9",
        snapshot=snap,
    )
    messages = [b["message"] for b in verdict["blockers"]]
    assert verdict["valid"] is False
    assert any("topology changed" in m for m in messages)


# -- read-only host checks before the install ---------------------------------


def run_checks(installed="17.5.1-ce.0", name="gitlab-ce", **kw):
    outputs = [gitlab_answer(argv, **kw) for argv in gitlab.pre_install_argvs(CFG)]
    return gitlab.evaluate_pre_install(
        CFG, outputs, installed_version=installed, manager="apt", name=name
    )


def test_pre_install_checks_are_read_only_commands_that_exit_zero_on_a_negative():
    argvs = gitlab.pre_install_argvs(CFG)
    assert all(a[:2] == ["sh", "-c"] for a in argvs)
    joined = " ".join(a[2] for a in argvs)
    assert "gitlab-ctl status" in joined and "gitlab-psql" in joined
    assert "NOT IN(3, 6)" in joined
    assert "df -Pk" in joined and "/-/readiness" in joined
    assert "-type f -size +0" in joined
    for forbidden in ("gitlab.rb", "install", "reconfigure", "backup create"):
        assert forbidden not in joined


def test_a_healthy_single_node_host_passes():
    assert run_checks() == []


def test_a_host_missing_a_server_role_is_not_single_node():
    out = run_checks(status=gitlab_status_text(missing=("postgresql", "gitaly")))
    assert len(out) == 1 and "gitaly, postgresql" in out[0]["message"]
    assert "guided upgrade" in out[0]["message"]


def test_a_stopped_service_refuses_the_update():
    out = run_checks(status=gitlab_status_text(down=("sidekiq",)))
    assert [b["code"] for b in out] == ["not_qualified"]
    assert "sidekiq" in out[0]["message"]


def test_no_service_report_fails_closed():
    out = run_checks(status="PRAXIS_UNAVAILABLE\n")
    assert [b["code"] for b in out] == ["probe_failed"]


@pytest.mark.parametrize(
    "kw,fragment",
    [
        ({"backup_age": None}, "no nonempty regular data backup"),
        ({"config_age": None}, "no nonempty regular configuration backup"),
        ({"backup_age": 3 * 86400}, "data backup archive is older"),
        ({"config_age": 3 * 86400}, "configuration backup archive is older"),
        ({"backup_size": 0}, "data backup archives are empty"),
        ({"backup_version": "17.4.0"}, "data backup archive was taken from"),
        ({"backup_edition": "ee"}, "data backup archive was taken from"),
        ({"backup_age": -7200}, "data backup archives carry implausible times"),
        ({"backup_ts_skew": 13 * 3600}, "data backup archives carry implausible"),
        ({"backup_ts_skew": -13 * 3600}, "data backup archives carry implausible"),
    ],
)
def test_recovery_must_be_ready(kw, fragment):
    out = run_checks(**kw)
    assert out and all(b["code"] == "not_qualified" for b in out)
    assert any(fragment in b["message"] for b in out), out


def test_a_backup_from_another_edition_is_not_compatible_with_an_enterprise_install():
    out = run_checks(installed="17.5.1-ee.0", name="gitlab-ee", backup_edition="ce")
    assert any("taken from the installed version" in b["message"] for b in out)
    assert (
        run_checks(installed="17.5.1-ee.0", name="gitlab-ee", backup_edition="ee") == []
    )


def test_an_unknown_installed_release_cannot_confirm_a_compatible_backup():
    out = gitlab.evaluate_pre_install(
        CFG, [gitlab_answer(a) for a in gitlab.pre_install_argvs(CFG)]
    )
    assert [b["code"] for b in out] == ["probe_failed"]
    assert "compatible backup cannot be confirmed" in out[0]["message"]


def test_unfinished_background_migrations_refuse_the_update():
    out = run_checks(pending="BackfillThing|projects|id|[]\n")
    assert len(out) == 1 and "1 background migration" in out[0]["message"]


def test_an_unanswered_migration_query_fails_closed():
    outputs = [gitlab_answer(argv) for argv in gitlab.pre_install_argvs(CFG)]
    outputs[2] = "psql: could not connect\nPRAXIS_UNAVAILABLE\n"
    out = gitlab.evaluate_pre_install(
        CFG, outputs, installed_version="17.5.1-ce.0", manager="apt", name="gitlab-ce"
    )
    assert [b["code"] for b in out] == ["probe_failed"]


def test_too_little_live_free_space_refuses_the_update():
    out = run_checks(free_kib=1024 * 1024)
    assert len(out) == len(CFG["prerequisites"]["free_space_paths"])
    assert all(b["code"] == "not_qualified" and "10 GiB" in b["message"] for b in out)


def test_free_space_the_host_does_not_report_fails_closed():
    out = run_checks(free_kib=None)
    assert out and all(b["code"] == "probe_failed" for b in out)
    assert all("could not report free space" in b["message"] for b in out)


def test_an_unhealthy_instance_refuses_the_update():
    out = run_checks(ready="503")
    assert [b["code"] for b in out] == ["not_qualified"]
    assert "readiness answered 503" in out[0]["message"]


def test_an_instance_that_does_not_answer_readiness_fails_closed():
    out = run_checks(ready="000")
    assert [b["code"] for b in out] == ["probe_failed"]


def test_missing_outputs_fail_closed():
    assert gitlab.evaluate_pre_install(CFG, [])[0]["code"] == "probe_failed"
    four = [gitlab_answer(a) for a in gitlab.pre_install_argvs(CFG)][:4]
    assert gitlab.evaluate_pre_install(CFG, four)[0]["code"] == "probe_failed"


def test_unsafe_configured_paths_are_refused():
    cfg = json.loads(json.dumps(CFG))
    cfg["prerequisites"]["backup_dir"] = "/tmp/x; reboot"
    with pytest.raises(ValueError):
        gitlab.pre_install_argvs(cfg)


def test_service_states_are_parsed_from_the_runit_status():
    parsed = gitlab.parse_services(gitlab_status_text(down=("redis",), uptime=7))
    assert parsed["redis"]["state"] == "down"
    assert parsed["puma"] == {"state": "run", "uptime": 7}
    assert "log" not in parsed


# -- verification -------------------------------------------------------------


REVISION = "77879f4e5ea"


def runtime_text(version="17.5.4", revision=REVISION):
    """What the running web process reports about itself on its metrics page."""
    return (
        f'PRAXIS_RUNTIME\ndeployments{{revision="{revision}",version="{version}"}} 1\n'
    )


def verification_outputs(
    code="17.5.4",
    age=3600,
    uptime=120,
    ready="200",
    down=(),
    missing_file=False,
    code_revision=REVISION,
    runtime="17.5.4",
    runtime_revision=REVISION,
    package="17.5.4-ce.0",
    package_state="installed",
    package_arch="amd64",
    package_raw=None,
):
    status = gitlab_status_text(down=down, uptime=uptime)
    file_text = "" if missing_file else f"{code}\n"
    files = (
        f"{file_text}\nPRAXIS_REVISION\n{code_revision or ''}\n"
        f"PRAXIS_MTIME\n{HOST_NOW - age}\nPRAXIS_NOW\n{HOST_NOW}\n"
    )
    ready_text = f"PRAXIS_READY https {ready}\n"
    running = (
        "PRAXIS_RUNTIME\n"
        if runtime is None
        else runtime_text(runtime, runtime_revision)
    )
    if package_raw is not None:
        listed = package_raw
    elif package is None:
        listed = ""
    else:
        listed = f"{package_state}\t{package}\t{package_arch}\n"
    return [status, files, ready_text, running, listed]


def verify(
    expected="17.5.4-ce.0",
    audited=None,
    expected_epoch=None,
    expected_architecture=None,
    **kw,
):
    return gitlab.evaluate_verification(
        CFG,
        "17.5.4",
        verification_outputs(**kw),
        expected_revision=expected,
        expected_epoch=expected_epoch,
        expected_architecture=expected_architecture,
        audited=audited,
    )


def statuses(result):
    return {c["id"]: c["status"] for c in result["checks"]}


def test_a_restarted_healthy_service_on_the_installed_code_is_verified():
    result = verify()
    assert result["state"] == "verified" and result["running_version"] == "17.5.4"
    assert set(statuses(result).values()) == {"pass"}


def test_installed_code_of_another_version_fails():
    result = verify(code="17.5.1")
    assert result["state"] == "failed"
    assert statuses(result)["installed_code_version"] == "fail"


def test_a_service_that_started_before_the_code_was_written_is_not_running_it():
    result = verify(age=60, uptime=3600)
    assert result["state"] == "failed"
    assert statuses(result)["restarted_after_install"] == "fail"


def test_a_stopped_service_fails_verification():
    result = verify(down=("puma",))
    assert (
        result["state"] == "failed" and statuses(result)["services_running"] == "fail"
    )


def test_a_failing_readiness_endpoint_fails_verification():
    result = verify(ready="503")
    assert result["state"] == "failed" and statuses(result)["readiness"] == "fail"


REAL_STATUS = (
    "run: gitaly: (pid 17107) 209s; run: log: (pid 16641) 349s\n"
    "run: gitlab-workhorse: (pid 29826) 33s; run: log: (pid 16988) 229s\n"
    "run: logrotate: (pid 29856) 32s; run: log: (pid 16556) 361s\n"
    "run: nginx: (pid 29863) 32s; run: log: (pid 17038) 225s\n"
    "run: postgresql: (pid 16684) 329s; run: log: (pid 16696) 326s\n"
    "{puma}\n"
    "run: redis: (pid 16583) 356s; run: log: (pid 16592) 355s\n"
    "run: sidekiq: (pid 29894) 31s; run: log: (pid 16931) 235s\n"
)
REAL_UP = "run: puma: (pid 29888) 32s; run: log: (pid 16908) 239s"
REAL_DOWN = "down: puma: 1s, normally up; run: log: (pid 16908) 241s"


def real_files(arrived_secs_ago=62):
    """The shape the host printed: the files carry no trailing newline and each
    marker is separated from them by the command, as the product builds it."""
    return (
        f"17.5.4\nPRAXIS_REVISION\n{REVISION}\nPRAXIS_MTIME\n{HOST_NOW - arrived_secs_ago}\n"
        f"PRAXIS_NOW\n{HOST_NOW}\n"
    )


def real_outputs(puma=REAL_UP, ready="PRAXIS_READY https 000\nPRAXIS_READY http 200\n"):
    return [
        REAL_STATUS.format(puma=puma),
        real_files(),
        ready,
        runtime_text(),
        "installed\t17.5.4-ce.0\tamd64\n",
    ]


def check(
    outputs,
    expected="17.5.4-ce.0",
    audited=None,
    upstream_version="17.5.4",
    expected_epoch=None,
    expected_architecture=None,
):
    return gitlab.evaluate_verification(
        CFG,
        upstream_version,
        outputs,
        expected_revision=expected,
        expected_epoch=expected_epoch,
        expected_architecture=expected_architecture,
        audited=audited,
    )


def test_output_as_a_real_host_prints_it_is_verified():
    result = check(real_outputs())
    assert result["state"] == "verified", statuses(result)


def test_a_stopped_service_in_real_output_fails_rather_than_staying_pending():
    outputs = real_outputs(
        puma=REAL_DOWN, ready="PRAXIS_READY https 000\nPRAXIS_READY http 502\n"
    )
    result = check(outputs)
    assert result["state"] == "failed"
    assert statuses(result)["services_running"] == "fail"
    assert statuses(result)["readiness"] == "fail"


def test_a_stopped_service_is_reported_by_the_pre_install_check_not_as_silence():
    answers = [gitlab_answer(a) for a in gitlab.pre_install_argvs(CFG)]
    answers[0] = REAL_STATUS.format(puma=REAL_DOWN)
    blockers = gitlab.evaluate_pre_install(
        CFG, answers, installed_version="17.5.1-ce.0", manager="apt", name="gitlab-ce"
    )
    assert any("not running before the update: puma" in b["message"] for b in blockers)
    assert not any("service states" in b["message"] for b in blockers)


def test_the_services_command_does_not_treat_its_exit_status_as_the_answer():
    script = gitlab.verification_argvs(CFG)[0][2]
    assert script.rstrip().endswith("; true") and "PRAXIS_UNAVAILABLE" not in script


def test_the_running_identity_comes_from_the_running_process_not_a_file():
    argvs = gitlab.verification_argvs(CFG)
    assert len(argvs) == 4 and all(a[:2] == ["sh", "-c"] for a in argvs)
    assert "curl -s --max-time 30 http://127.0.0.1/-/metrics" in argvs[3][2]
    assert "deployments{" in argvs[3][2]
    for forbidden in ("restart", "reconfigure", "install", "gitlab-rake", "psql"):
        assert forbidden not in " ".join(a[2] for a in argvs)


def test_a_file_version_and_process_age_alone_never_verify():
    result = verify(runtime=None)
    assert result["state"] == "pending"
    assert statuses(result)["running_identity"] == "unknown"
    assert statuses(result)["installed_code_version"] == "pass"
    assert statuses(result)["restarted_after_install"] == "pass"
    assert result["running_version"] is None


@pytest.mark.parametrize(
    "kw,fragment",
    [
        ({"runtime": "17.5.1"}, "reports version 17.5.1, not the installed 17.5.4"),
        ({"runtime_revision": "deadbeef123"}, "reports revision deadbeef123"),
    ],
)
def test_a_running_instance_that_is_not_the_installed_release_fails(kw, fragment):
    result = verify(**kw)
    assert result["state"] == "failed"
    detail = {c["id"]: c["detail"] for c in result["checks"]}["running_identity"]
    assert fragment in detail


def test_an_unreadable_code_revision_leaves_the_running_identity_unconfirmed():
    result = verify(code_revision=None)
    assert result["state"] == "pending"
    assert statuses(result)["running_identity"] == "unknown"


def test_conflicting_runtime_reports_fail():
    outputs = verification_outputs()
    outputs[3] += runtime_text("17.5.1").replace("PRAXIS_RUNTIME\n", "")
    assert check(outputs)["state"] == "failed"


def test_runtime_identity_reads_labels_in_any_order():
    text = 'deployments{version="17.5.4",revision="abc1234"} 1\nother{a="b"} 1\n'
    assert gitlab.runtime_identity(text) == [
        {"version": "17.5.4", "revision": "abc1234"}
    ]
    assert gitlab.runtime_identity('deployments{version="17.5.4"} 1') == []


def test_checks_that_could_not_run_leave_verification_pending():
    result = gitlab.evaluate_verification(CFG, "17.5.4", ["", "", ""])
    assert result["state"] == "pending" and "package_revision" in statuses(result)
    assert set(statuses(result).values()) == {"unknown"}


def test_an_unreachable_readiness_endpoint_is_pending_not_failed():
    assert verify(ready="000")["state"] == "pending"


def test_an_unreadable_version_file_is_pending():
    assert verify(missing_file=True)["state"] == "pending"


# -- exact package revision evidence ----------------------------------------------


def test_the_package_manager_is_asked_for_the_exact_installed_revision():
    apt = gitlab.verification_argvs(CFG, manager="apt", name="gitlab-ce")
    assert len(apt) == 5
    assert apt[4][:2] == ["sh", "-c"] and "dpkg-query -W" in apt[4][2]
    assert "gitlab-ce" in apt[4][2] and apt[4][2].rstrip().endswith("; true")
    # dpkg's own installed state, exact version (epoch included) and architecture.
    for field in ("${db:Status-Status}", "${Version}", "${Architecture}"):
        assert field in apt[4][2]
    rpm = gitlab.verification_argvs(CFG, manager="rpm", name="gitlab-ee")
    assert "rpm -q --qf" in rpm[4][2] and "%{VERSION}-%{RELEASE}" in rpm[4][2]
    for field in ("%{EPOCH}", "%{ARCH}"):
        assert field in rpm[4][2]
    with pytest.raises(ValueError):
        gitlab.verification_argvs(CFG, manager="apt", name="gitlab-ce; reboot")


def test_a_deployed_revision_that_is_not_the_installed_one_never_verifies():
    # The runtime and readiness belong to 17.5.4, as does the installed
    # 17.5.4-ce.0; the deployment asked for 17.5.4-ce.1.
    result = verify(expected="17.5.4-ce.1", package="17.5.4-ce.0")
    assert result["state"] == "failed"
    checks = {c["id"]: c for c in result["checks"]}
    assert checks["package_revision"]["status"] == "fail"
    assert (
        "0:17.5.4-ce.0 installed, not the expected 0:17.5.4-ce.1"
        in checks["package_revision"]["detail"]
    )
    assert checks["running_identity"]["status"] == "pass"


def test_the_live_package_answer_decides_even_when_the_audit_says_otherwise():
    fresh = {"status": "pass", "detail": "audited"}
    assert (
        verify(expected="17.5.4-ce.1", package="17.5.4-ce.0", audited=fresh)["state"]
        == "failed"
    )
    stale = {"status": "unknown", "detail": "old"}
    assert verify(package="17.5.4-ce.0", audited=stale)["state"] == "verified"


def test_the_exact_installed_revision_is_what_verifies_the_deployed_target():
    result = verify(expected="17.5.4-ce.1", package="17.5.4-ce.1")
    assert result["state"] == "verified"
    assert statuses(result)["package_revision"] == "pass"


def test_a_nonzero_epoch_is_part_of_the_package_identity():
    # The same version and release under epoch 1 is another package.
    wrong = verify(package="1:17.5.4-ce.0")
    assert wrong["state"] == "failed"
    detail = {c["id"]: c["detail"] for c in wrong["checks"]}["package_revision"]
    assert "1:17.5.4-ce.0" in detail and "0:17.5.4-ce.0" in detail
    # And the reverse: epoch 1 expected, the epoch-zero answer of the real host.
    assert verify(expected="17.5.4-ce.0", expected_epoch=1)["state"] == "failed"
    assert (
        verify(expected="1:17.5.4-ce.0", package="1:17.5.4-ce.0")["state"] == "verified"
    )
    assert (
        verify(expected="17.5.4-ce.0", expected_epoch=1, package="1:17.5.4-ce.0")[
            "state"
        ]
        == "verified"
    )


def test_an_absent_epoch_and_a_zero_epoch_are_the_same_revision():
    assert verify(package="0:17.5.4-ce.0")["state"] == "verified"
    assert verify(expected_epoch=0)["state"] == "verified"
    assert verify(expected="0:17.5.4-ce.0")["state"] == "verified"
    # The rpm form prints "(none)" for a package with no epoch.
    assert verify(package="(none):17.5.4-ce.0")["state"] == "verified"


def test_a_version_and_an_epoch_that_disagree_are_not_an_identity():
    assert gitlab.revision_key("1:17.5.4-ce.0", 2) is None
    assert gitlab.revision_key("1:17.5.4-ce.0", 1) == "1:17.5.4-ce.0"
    assert gitlab.revision_key("17.5.4-ce.0") == "0:17.5.4-ce.0"
    assert gitlab.revision_key("17.5.4-ce.0", 0) == "0:17.5.4-ce.0"
    assert gitlab.revision_key("") is None and gitlab.revision_key(None) is None
    assert verify(expected="1:17.5.4-ce.0", expected_epoch=2)["state"] == "pending"


@pytest.mark.parametrize(
    "state",
    ["config-files", "half-installed", "unpacked", "half-configured", "not-installed"],
)
def test_a_package_dpkg_does_not_report_installed_never_verifies(state):
    result = verify(package_state=state)
    assert result["state"] == "failed"
    detail = {c["id"]: c["detail"] for c in result["checks"]}["package_revision"]
    assert f"reports the package as {state}, not installed" in detail
    # A fresh exact audit does not rescue a package dpkg says is not installed.
    fresh = {"status": "pass", "detail": "audited"}
    assert verify(package_state=state, audited=fresh)["state"] == "failed"


def test_the_installed_instance_decides_when_dpkg_also_lists_a_removed_one():
    mixed = "config-files\t17.5.1-ce.0\tamd64\ninstalled\t17.5.4-ce.0\tamd64\n"
    assert verify(package_raw=mixed)["state"] == "verified"


def test_the_architecture_of_the_installed_package_must_be_the_expected_one():
    ok = verify(expected_architecture="amd64")
    assert ok["state"] == "verified"
    other = verify(expected_architecture="amd64", package_arch="arm64")
    assert other["state"] == "failed"
    detail = {c["id"]: c["detail"] for c in other["checks"]}["package_revision"]
    assert "arm64" in detail and "not amd64" in detail


def test_a_package_manager_that_does_not_answer_leaves_verification_pending():
    result = verify(package=None)
    assert result["state"] == "pending"
    assert statuses(result)["package_revision"] == "unknown"
    junk = verify(package="dpkg-query: no packages found matching gitlab-ce")
    assert junk["state"] == "pending"
    two = verify(
        package_raw="installed\t17.5.4-ce.0\tamd64\ninstalled\t17.5.4-ce.1\tamd64\n"
    )
    assert two["state"] == "pending" and statuses(two)["package_revision"] == "unknown"


def test_a_fresh_exact_audit_stands_in_for_an_unanswered_live_check():
    audited = {"status": "pass", "detail": "the inventory audited at X lists Y"}
    result = verify(package=None, audited=audited)
    assert result["state"] == "verified"
    detail = {c["id"]: c["detail"] for c in result["checks"]}["package_revision"]
    assert "live check was not answered" in detail


def test_an_audit_alone_never_replaces_the_runtime_and_readiness_evidence():
    audited = {"status": "pass", "detail": "audited"}
    assert verify(package=None, audited=audited, runtime=None)["state"] == "pending"
    assert verify(package=None, audited=audited, ready="503")["state"] == "failed"
    assert verify(package=None, audited=audited, down=("puma",))["state"] == "failed"


NOW = datetime(2026, 12, 2, 12, 0, 0)


def audit(**kw):
    args = {
        "installed_version": "17.5.4-ce.1",
        "audited_at": NOW - timedelta(hours=1),
        "expected": "17.5.4-ce.1",
        "deployed_at": NOW - timedelta(hours=2),
        "now": NOW,
    }
    args.update(kw)
    return gitlab.audited_revision(CFG, **args)


def test_the_audit_is_fresh_exact_evidence_only_in_one_case():
    assert audit()["status"] == "pass"
    assert audit(deployed_at=None)["status"] == "pass"
    assert audit(installed_version="0:17.5.4-ce.1")["status"] == "pass"
    assert audit(installed_epoch=0)["status"] == "pass"
    assert audit(audited_at=NOW)["status"] == "pass"  # at the moment of checking
    assert (
        audit(
            installed_version="1:17.5.4-ce.1", expected="17.5.4-ce.1", expected_epoch=1
        )["status"]
        == "pass"
    )


@pytest.mark.parametrize(
    "kw,fragment",
    [
        ({"audited_at": None}, "no audit"),
        ({"installed_version": "17.5.4-ce.0"}, "not the expected 0:17.5.4-ce.1"),
        ({"audited_at": NOW - timedelta(hours=3)}, "not audited after the latest"),
        ({"audited_at": NOW - timedelta(hours=2)}, "not audited after the latest"),
        ({"audited_at": NOW + timedelta(minutes=1)}, "in the future"),
        (
            {"audited_at": NOW + timedelta(hours=5), "deployed_at": None},
            "in the future",
        ),
        ({"installed_version": "1:17.5.4-ce.1"}, "not the expected 0:17.5.4-ce.1"),
        ({"expected_epoch": 1}, "not the expected 1:17.5.4-ce.1"),
        ({"audited_at": NOW - timedelta(hours=30), "deployed_at": None}, "24 hours"),
        ({"expected": None}, "no audit"),
    ],
)
def test_a_stale_or_inexact_audit_is_not_evidence(kw, fragment):
    got = audit(**kw)
    assert got["status"] == "unknown" and fragment in got["detail"]


def test_the_audit_limit_comes_from_the_mapping():
    assert CFG["verification"]["inventory_max_age_hours"] == 24
    no_limit = {"verification": {}}
    got = gitlab.audited_revision(
        no_limit,
        installed_version="17.5.4-ce.1",
        audited_at=NOW,
        expected="17.5.4-ce.1",
        now=NOW,
    )
    assert got["status"] == "unknown" and "no inventory age limit" in got["detail"]


def test_an_installed_package_alone_leaves_verification_pending(db, make_host):
    host = make_host()
    pkg, _ = add_candidate(db, host, installed="17.5.4-ce.0", offered="17.5.4-ce.1")
    state = gitlab.verification_status(db, host.id, pkg.installed_version)
    assert state["state"] == "pending" and "not confirmed" in state["reason"]


def test_a_recorded_check_verifies_only_the_version_it_was_made_for(db, make_host):
    host = make_host()
    pkg, _ = add_candidate(db, host, installed="17.5.4-ce.0", offered="17.5.4-ce.1")
    gitlab.record_verification(
        db,
        system=host,
        installed_version=pkg.installed_version,
        result=verify(),
        actor={"user_id": None, "username": "t", "ip": None},
    )
    now = gitlab.verification_status(db, host.id, pkg.installed_version)
    assert now["state"] == "verified" and now["running_version"] == "17.5.4"
    assert now["checked_at"].endswith("Z")
    pkg.installed_version = "17.5.5-ce.0"
    db.flush()
    after = gitlab.verification_status(db, host.id, pkg.installed_version)
    assert after["state"] == "pending" and "changed" in after["reason"]
    event = db.query(AuditEvent).filter_by(action=gitlab.VERIFICATION_ACTION).one()
    assert event.target_system_id == host.id and event.outcome == "success"


def test_a_failed_check_is_recorded_as_failed(db, make_host):
    host = make_host()
    pkg, _ = add_candidate(db, host, installed="17.5.4-ce.0", offered="17.5.4-ce.1")
    gitlab.record_verification(
        db,
        system=host,
        installed_version=pkg.installed_version,
        result=verify(ready="503"),
        actor={},
    )
    assert (
        gitlab.verification_status(db, host.id, pkg.installed_version)["state"]
        == "failed"
    )


def test_verify_application_runs_the_checks_and_records_the_result(db, make_host):
    host = make_host()
    add_candidate(db, host, installed="17.5.4-ce.0", offered="17.5.4-ce.1")
    answers = verification_outputs()
    assert len(answers) == 5

    class Result:
        error = None
        exit_code = 0

        def __init__(self, stdout):
            self.stdout = stdout

    ran = []

    def run(system, argv):
        ran.append(argv)
        return Result(answers.pop(0))

    out = discovery.verify_application(db, host, "gitlab", run=run, actor={})
    assert out["state"] == "verified" and out["verification"]["state"] == "verified"
    assert len(ran) == 5 and not answers
    assert all(a[:2] == ["sh", "-c"] for a in ran)
    assert "dpkg-query" in ran[4][2] and "gitlab-ce" in ran[4][2]


class _Out:
    error = None
    exit_code = 0

    def __init__(self, stdout):
        self.stdout = stdout


def verify_scripted(db, host, **kw):
    """Verify against a host answering with ``verification_outputs(**kw)``."""
    answers = verification_outputs(**kw)
    assert len(answers) == 5
    ran = []

    def run(_system, argv):
        ran.append(argv)
        return _Out(answers.pop(0))

    result = discovery.verify_application(db, host, "gitlab", run=run, actor={})
    # The verifier treats a runner error as an unanswered command, so the calls
    # are counted here.
    assert len(ran) == 5 and not answers
    return result


def _deployed(monkeypatch, target, at):
    monkeypatch.setattr(
        gitlab,
        "latest_deployment",
        lambda _db, _system_id: {
            "package": "gitlab-ce",
            "target": target,
            "epoch": None,
            "architecture": None,
            "at": at,
        },
    )


def test_a_deployed_revision_other_than_the_installed_one_is_not_recorded_verified(
    db, make_host, monkeypatch
):
    host = make_host()
    pkg, _ = add_candidate(db, host, installed="17.5.4-ce.0", offered="17.5.4-ce.1")
    now = datetime.utcnow()
    pkg.last_audited = now - timedelta(hours=1)
    _deployed(monkeypatch, "17.5.4-ce.1", now)
    # The host still runs 17.5.4 and the package manager still reports ce.0.
    out = verify_scripted(db, host, package="17.5.4-ce.0")
    assert out["state"] == "failed" and out["installed_version"] == "17.5.4-ce.1"
    assert {c["id"]: c["status"] for c in out["checks"]}["package_revision"] == "fail"
    assert out["verification"]["state"] == "failed"
    event = db.query(AuditEvent).filter_by(action=gitlab.VERIFICATION_ACTION).one()
    assert event.outcome == "failure"


def test_the_deployed_revision_is_verified_once_the_host_reports_it(
    db, make_host, monkeypatch
):
    host = make_host()
    pkg, _ = add_candidate(db, host, installed="17.5.4-ce.0", offered="17.5.4-ce.1")
    now = datetime.utcnow()
    pkg.last_audited = now - timedelta(hours=1)
    _deployed(monkeypatch, "17.5.4-ce.1", now)
    out = verify_scripted(db, host, package="17.5.4-ce.1")
    assert out["state"] == "verified" and out["installed_version"] == "17.5.4-ce.1"
    assert out["verification"]["state"] == "verified"


def test_an_inventory_refreshed_after_the_deployment_is_exact_evidence(
    db, make_host, monkeypatch
):
    host = make_host()
    pkg, _ = add_candidate(db, host, installed="17.5.4-ce.1", offered="17.5.4-ce.2")
    now = datetime.utcnow()
    pkg.last_audited = now - timedelta(minutes=5)
    _deployed(monkeypatch, "17.5.4-ce.1", now - timedelta(minutes=30))
    # The live package query is not answered; the fresh exact audit covers it.
    out = verify_scripted(db, host, package=None)
    assert out["state"] == "verified"
    detail = {c["id"]: c["detail"] for c in out["checks"]}["package_revision"]
    assert "live check was not answered" in detail


def test_unrelated_writes_do_not_make_the_inventory_fresh(db, make_host):
    host = make_host()
    pkg, _ = add_candidate(db, host, installed="17.5.4-ce.0", offered="17.5.4-ce.1")
    now = datetime.utcnow()
    # Audited two days ago; another field was written a moment ago.
    pkg.last_audited = now - timedelta(days=2)
    pkg.updated_at = now
    db.flush()
    out = verify_scripted(db, host, package=None)
    assert out["state"] == "pending"
    detail = {c["id"]: c["detail"] for c in out["checks"]}["package_revision"]
    assert "more than 24 hours ago" in detail
    pkg.last_audited = None
    db.flush()
    never = verify_scripted(db, host, package=None)
    assert never["state"] == "pending"


def test_the_inventory_audit_time_not_the_row_update_time_picks_the_target(
    db, make_host, monkeypatch
):
    host = make_host()
    pkg, _ = add_candidate(db, host, installed="17.5.4-ce.0", offered="17.5.4-ce.1")
    deployed_at = datetime.utcnow() - timedelta(hours=1)
    _deployed(monkeypatch, "17.5.4-ce.1", deployed_at)
    # An unrelated write after the deployment must not hide the stale inventory.
    pkg.updated_at = deployed_at + timedelta(minutes=1)
    pkg.last_audited = deployed_at - timedelta(minutes=10)
    db.flush()
    target = gitlab.verification_target(db, host.id, "17.5.4-ce.0", pkg.last_audited)
    assert target["version"] == "17.5.4-ce.1"
    # Audited after the deployment, the inventory is the evidence.
    pkg.last_audited = deployed_at + timedelta(minutes=1)
    target = gitlab.verification_target(db, host.id, "17.5.4-ce.0", pkg.last_audited)
    assert target["version"] == "17.5.4-ce.0"


def test_verify_application_with_a_failed_command_stays_pending(db, make_host):
    host = make_host()
    add_candidate(db, host, installed="17.5.4-ce.0", offered="17.5.4-ce.1")

    class Failed:
        error = "transport_unavailable"
        exit_code = -1
        stdout = ""

    out = discovery.verify_application(
        db, host, "gitlab", run=lambda s, a: Failed(), actor={}
    )
    assert out["state"] == "pending"


def test_verify_application_refuses_what_it_cannot_verify(db, make_host):
    host = make_host()
    with pytest.raises(discovery.VerificationError) as none_installed:
        discovery.verify_application(db, host, "gitlab", run=None, actor={})
    assert none_installed.value.code == "not_installed"
    with pytest.raises(discovery.VerificationError) as unsupported:
        discovery.verify_application(db, host, "nope", run=None, actor={})
    assert unsupported.value.code == "unsupported"


def test_tags_are_the_only_topology_evidence(db, make_host, admin_user):
    host = make_host(topology=None)
    db.add(Tag(name="unrelated", created_by=admin_user.id))
    db.flush()
    assert gitlab.topology(host, CFG)["state"] == gitlab.TOPOLOGY_UNKNOWN
