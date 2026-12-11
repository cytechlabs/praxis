"""PRA-462 - GitLab application views and verification through the API."""

from __future__ import annotations

from app.db.models import AccessGrant, FleetRole, Package
from app.services import patch_execution_dispatch_service as dispatch
from tests.helpers.third_party import (  # noqa: F401; pylint: disable=unused-import
    add_candidate,
    cred,
    gitlab_status_text,
    group,
    make_host,
)
from tests.services.test_pra462_gitlab_pilot import (
    import_records,
    rpm_candidate,
    verification_outputs,
)

BASE = "/third-party-updates"


def _login(client, user):
    res = client.post(
        "/auth/login", data={"username": user.username, "password": "testpass123"}
    )
    assert res.status_code == 200, res.text
    client.headers.update({"Authorization": f"Bearer {res.json()['access_token']}"})


def _grant(db, user, system):
    role = FleetRole(
        name=f"pra462-role-{system.id}-{user.id}",
        login_mode="per_user",
        allowed_actions_json="[]",
        os_groups_json="[]",
    )
    db.add(role)
    db.flush()
    db.add(
        AccessGrant(
            user_id=user.id,
            system_id=system.id,
            fleet_role_id=role.id,
            login=user.username,
        )
    )
    db.commit()


def _runner(db, host):
    db.add(
        Package(
            system_id=host.id,
            name="gitlab-runner",
            installed_version="17.5.0-1",
            package_type="deb",
            architecture="amd64",
        )
    )
    db.commit()


def test_the_fleet_report_shows_versions_exclusions_and_coverage(
    authed_client, db, make_host
):
    import_records(db, "CVE-2099-10001", "CVE-2099-10002")
    server = make_host()
    rpm_candidate(db, server)
    runner = make_host()
    _runner(db, runner)
    db.commit()
    body = authed_client.get(f"{BASE}/applications/gitlab/hosts").json()
    assert [h["hostname"] for h in body["servers"]] == [server.hostname]
    item = body["servers"][0]["items"][0]
    assert item["role"] == "server" and item["edition"] == "Community Edition"
    assert item["assessment"]["versions"] == {
        "installed": "17.5.1-ce.0.el9",
        "offered": "17.5.4-ce.0.el9",
        "fixed": "17.5.5",
    }
    assert item["assessment"]["vendor"]["state"] == "repository_lag"
    identity = item["assessment"]["vendor"]["identity"]
    assert identity["installed"]["status"] == "official"
    assert identity["offered"]["status"] == "official"
    assert item["verification"]["state"] == "pending"
    assert [h["hostname"] for h in body["excluded_hosts"]] == [runner.hostname]
    assert body["coverage"]["unknown"] and {
        u["type"] for u in body["coverage"]["unknown"]
    } == {"container", "source", "helm"}
    assert authed_client.get(f"{BASE}/applications/nope/hosts").status_code == 404


def test_a_server_with_no_imported_records_or_notices_reports_a_complete_review(
    authed_client, db, make_host
):
    host = make_host()
    rpm_candidate(db, host)
    body = authed_client.get(f"{BASE}/applications/gitlab/hosts").json()
    assessment = body["servers"][0]["items"][0]["assessment"]
    vendor = assessment["vendor"]
    assert vendor["state"] == "insufficient_evidence" and vendor["claimed"] is False
    assert vendor["records_considered"] == 0
    assert vendor["notices"] == {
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
    assert assessment["route"] in {"package_update", "guided_upgrade", "blocked"}


def test_a_server_without_an_update_still_reports_its_state(
    authed_client, db, make_host
):
    import_records(db, "CVE-2099-10002")
    host = make_host()
    _, upd = rpm_candidate(db, host)
    db.delete(upd)
    db.commit()
    body = authed_client.get(f"{BASE}/applications/gitlab/hosts").json()
    item = body["servers"][0]["items"][0]
    assert item["assessment"]["route"] == "none"
    assert item["assessment"]["vendor"]["state"] == "repository_lag"
    assert "offers no update" in item["assessment"]["vendor"]["reason"]


def test_a_server_of_unknown_provenance_is_unconfirmed_even_without_an_update(
    authed_client, db, make_host
):
    import_records(db, "CVE-2099-10002")
    host = make_host()
    _, upd = rpm_candidate(db, host, install_origin=None)
    db.delete(upd)
    db.commit()
    body = authed_client.get(f"{BASE}/applications/gitlab/hosts").json()
    vendor = body["servers"][0]["items"][0]["assessment"]["vendor"]
    assert vendor["identity"]["installed"]["status"] == "unknown"
    assert vendor["identity"]["offered"]["status"] == "none"
    assert vendor["state"] == "insufficient_evidence" and vendor["claimed"] is False


def test_the_fleet_report_respects_fleet_scope(client, db, make_host, maintainer_user):
    allowed = make_host()
    hidden = make_host()
    add_candidate(db, allowed)
    add_candidate(db, hidden)
    _grant(db, maintainer_user, allowed)
    _login(client, maintainer_user)
    body = client.get(f"{BASE}/applications/gitlab/hosts").json()
    assert [h["hostname"] for h in body["servers"]] == [allowed.hostname]


def test_host_applications_distinguish_server_and_runner(authed_client, db, make_host):
    host = make_host()
    add_candidate(db, host)
    _runner(db, host)
    items = authed_client.get(f"{BASE}/systems/{host.id}/applications").json()
    assert sorted(i["role"] for i in items) == ["excluded_component", "server"]


class _Result:
    error = None
    exit_code = 0

    def __init__(self, stdout):
        self.stdout = stdout


def test_verify_records_the_result_and_flips_the_state(
    authed_client, db, make_host, monkeypatch
):
    host = make_host()
    add_candidate(db, host, installed="17.5.4-ce.0", offered="17.5.4-ce.1")
    db.commit()
    answers = verification_outputs()
    assert len(answers) == 5
    ran = []

    def answer(_db, _host, argv):
        ran.append(argv)
        return _Result(answers.pop(0))

    monkeypatch.setattr(dispatch, "default_dispatch", answer)
    before = authed_client.get(f"{BASE}/systems/{host.id}/applications").json()
    assert before[0]["verification"]["state"] == "pending"
    res = authed_client.post(f"{BASE}/systems/{host.id}/applications/gitlab/verify")
    assert res.status_code == 200, res.text
    # The verifier treats a dispatch error as an unanswered command, so the
    # calls are counted here.
    assert len(ran) == 5 and not answers
    assert res.json()["state"] == "verified"
    # No governed installation of this package ever ran, so the installed
    # origin stays unknown and the response says why.
    assert res.json()["acquisition"]["state"] == "not_recorded"
    assert "no governed installation" in res.json()["acquisition"]["reason"]
    after = authed_client.get(f"{BASE}/systems/{host.id}/applications").json()
    assert after[0]["verification"]["state"] == "verified"


def test_verify_refuses_hosts_and_applications_it_cannot_verify(
    authed_client, db, make_host
):
    host = make_host()
    assert (
        authed_client.post(
            f"{BASE}/systems/{host.id}/applications/gitlab/verify"
        ).status_code
        == 409
    )
    assert (
        authed_client.post(
            f"{BASE}/systems/{host.id}/applications/nope/verify"
        ).status_code
        == 404
    )
    assert (
        authed_client.post(
            f"{BASE}/systems/999999/applications/gitlab/verify"
        ).status_code
        == 404
    )


def test_verify_needs_a_role_that_may_change_the_host(
    client, db, make_host, auditor_user
):
    host = make_host()
    add_candidate(db, host)
    _grant(db, auditor_user, host)
    _login(client, auditor_user)
    res = client.post(f"{BASE}/systems/{host.id}/applications/gitlab/verify")
    assert res.status_code == 403


def test_the_verify_action_is_offered_only_to_roles_the_route_accepts(
    client, db, make_host, auditor_user, maintainer_user
):
    host = make_host()
    add_candidate(db, host)
    _grant(db, auditor_user, host)
    _grant(db, maintainer_user, host)
    seen = {}
    for user in (auditor_user, maintainer_user):
        client.headers.pop("Authorization", None)
        _login(client, user)
        fleet = client.get(f"{BASE}/applications/gitlab/hosts").json()
        single = client.get(f"{BASE}/systems/{host.id}/applications").json()
        seen[user.username] = (
            fleet["servers"][0]["items"][0]["can_verify"],
            single[0]["can_verify"],
        )
        route = client.post(f"{BASE}/systems/{host.id}/applications/gitlab/verify")
        # What the report says matches what the verify route does.
        assert (route.status_code != 403) is seen[user.username][0]
    assert seen[auditor_user.username] == (False, False)
    assert seen[maintainer_user.username] == (True, True)


def test_a_runner_only_host_is_never_offered_verification(authed_client, db, make_host):
    host = make_host()
    _runner(db, host)
    report = authed_client.get(f"{BASE}/applications/gitlab/hosts").json()
    items = report["excluded_hosts"][0]["items"]
    assert all("can_verify" not in item for item in items)


# -- official release notices -----------------------------------------------------


def _feed():
    from tests.services.test_pra462_gitlab_notices import (  # pylint: disable=import-outside-toplevel
        feed,
    )

    return feed()


def test_an_import_is_stored_but_only_a_retrieval_counts_in_the_report(
    authed_client, db, make_host, monkeypatch
):
    from app.services import vendor_release_notice_service as notices

    host = make_host()
    add_candidate(db, host)
    db.commit()
    before = authed_client.get(f"{BASE}/applications/gitlab/hosts").json()
    assert before["release_notices"]["count"] == 0
    res = authed_client.post(f"{BASE}/release-notices/gitlab/import", content=_feed())
    assert res.status_code == 200, res.text
    assert res.json()["imported"] == 1 and res.json()["errors"] == []
    after = authed_client.get(f"{BASE}/applications/gitlab/hosts").json()
    assert after["release_notices"]["count"] == 0
    assert after["release_notices"]["unverified_imports"] == 1
    again = authed_client.post(f"{BASE}/release-notices/gitlab/import", content=_feed())
    assert again.json()["unchanged"] == 1
    monkeypatch.setattr(notices, "fetch_official_feed", _feed)
    fetched = authed_client.post(f"{BASE}/release-notices/gitlab/fetch")
    assert fetched.status_code == 200 and fetched.json()["refreshed"] == 1
    held = authed_client.get(f"{BASE}/release-notices").json()
    assert held["count"] == 1 and held["unverified_imports"] == 0
    # A later unsigned import cannot touch what was retrieved.
    protected = authed_client.post(
        f"{BASE}/release-notices/gitlab/import", content=_feed()
    )
    assert protected.json()["protected"] == 1


def test_a_maintainer_may_import_and_an_auditor_may_only_read(
    client, db, make_host, maintainer_user, auditor_user
):
    _login(client, auditor_user)
    assert client.get(f"{BASE}/release-notices").status_code == 200
    denied = client.post(f"{BASE}/release-notices/gitlab/import", content=_feed())
    assert denied.status_code == 403
    assert client.post(f"{BASE}/release-notices/gitlab/fetch").status_code == 403
    client.headers.pop("Authorization", None)
    _login(client, maintainer_user)
    ok = client.post(f"{BASE}/release-notices/gitlab/import", content=_feed())
    assert ok.status_code == 200, ok.text


def test_a_bad_oversized_or_unsized_import_is_refused_and_stores_nothing(
    authed_client, db, monkeypatch
):
    from app.db.models import VendorReleaseNotice
    from app.services import vendor_release_notice_service as notices

    bad = authed_client.post(
        f"{BASE}/release-notices/gitlab/import", content=b"not xml"
    )
    assert bad.status_code == 422
    doctype = b'<?xml version="1.0"?><!DOCTYPE feed [<!ENTITY a "x">]><feed/>'
    refused = authed_client.post(
        f"{BASE}/release-notices/gitlab/import", content=doctype
    )
    assert refused.status_code == 422
    monkeypatch.setattr(notices, "MAX_FEED_BYTES", 50)
    big = authed_client.post(f"{BASE}/release-notices/gitlab/import", content=_feed())
    assert big.status_code == 413
    assert db.query(VendorReleaseNotice).count() == 0


def test_the_fetch_is_audited_as_a_fetch_and_a_failure_is_a_gateway_error(
    authed_client, db, monkeypatch
):
    from app.db.models import AuditEvent, VendorReleaseNotice
    from app.services import vendor_release_notice_service as notices
    from app.services.advisory_feeds.common import FeedUnavailable

    monkeypatch.setattr(notices, "fetch_official_feed", _feed)
    res = authed_client.post(f"{BASE}/release-notices/gitlab/fetch")
    assert res.status_code == 200, res.text
    assert db.query(VendorReleaseNotice).one().origin == "fetch"
    assert db.query(AuditEvent).filter_by(action=notices.AUDIT_IMPORTED).count() == 1

    def down():
        raise FeedUnavailable("connection failed (internal detail 10.0.0.9)")

    monkeypatch.setattr(notices, "fetch_official_feed", down)
    failed = authed_client.post(f"{BASE}/release-notices/gitlab/fetch")
    assert failed.status_code == 502
    assert "10.0.0.9" not in failed.text


def test_the_fetch_refuses_in_offline_mode_and_the_import_still_works(
    authed_client, db, monkeypatch
):
    from app.db.models import VendorReleaseNotice

    monkeypatch.setenv("ADVISORY_FEEDS_OFFLINE", "1")
    refused = authed_client.post(f"{BASE}/release-notices/gitlab/fetch")
    assert refused.status_code == 409
    assert "offline mode" in refused.json()["detail"]
    assert db.query(VendorReleaseNotice).count() == 0
    loaded = authed_client.post(
        f"{BASE}/release-notices/gitlab/import", content=_feed()
    )
    assert loaded.status_code == 200
