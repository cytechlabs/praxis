"""PRA-463 - Grafana application views and verification through the API."""

from __future__ import annotations

import pytest

from app.db.models import Package
from app.services import patch_execution_dispatch_service as dispatch
from app.services import third_party_update_service as discovery
from app.services import tracked_operation_service as tracked
from tests.api.test_pra462_gitlab_applications_api import _grant, _login, _Result
from tests.helpers.grafana import (  # noqa: F401; pylint: disable=unused-import
    OFFERED_RELEASE,
    candidate,
    check_host,
    declare_instances,
    health_text,
    host_for,
    import_records,
    refusals_in_test_transaction,
    rpm_candidate,
    service_text,
    vendor_repository,
    verification_outputs,
)
from tests.helpers.third_party import (  # noqa: F401; pylint: disable=unused-import
    cred,
    group,
    make_host,
    trust,
)

BASE = "/third-party-updates"
NAMED = "0123456789abcdef0123456789abcdef"
AGAIN = "fedcba9876543210fedcba9876543210"


@pytest.fixture(autouse=True)
def no_operations():
    tracked.forget()
    yield
    tracked.forget()


def _alloy(db, host):
    db.add(
        Package(
            system_id=host.id,
            name="alloy",
            installed_version="1.5.0-1",
            package_type="deb",
            architecture="amd64",
        )
    )
    db.commit()


def test_the_mapping_is_listed_with_its_assessor_and_capabilities(authed_client):
    listing = {m["id"]: m for m in authed_client.get(f"{BASE}/mappings").json()}
    assert listing["grafana"]["assessed"] is True
    detail = authed_client.get(f"{BASE}/mappings/grafana").json()
    assert detail["capabilities"]["package_update"]["status"] == "partial"
    assert detail["upgrade_constraints"]["cross_series"] == "guided_only"


def test_the_fleet_report_shows_editions_versions_exclusions_and_coverage(
    authed_client, db, make_host, admin_user
):
    import_records(db, "CVE-2099-20002", "CVE-2099-20003")
    oss, enterprise, collector = make_host("dnf"), make_host("dnf"), make_host()
    for host, edition in ((oss, "oss"), (enterprise, "enterprise")):
        declare_instances(db, host, admin_user)
        rpm_candidate(db, host, edition=edition)
        check_host(db, host)
    _alloy(db, collector)
    db.commit()
    body = authed_client.get(f"{BASE}/applications/grafana/hosts").json()
    servers = {h["hostname"]: h["items"][0] for h in body["servers"]}
    assert set(servers) == {oss.hostname, enterprise.hostname}
    first = servers[oss.hostname]
    assert first["edition"] == "Grafana OSS"
    assert first["assessment"]["versions"] == {
        "installed": "11.6.14-1",
        "offered": "11.6.14^security_04-1",
        "fixed": OFFERED_RELEASE,
    }
    assert first["assessment"]["vendor"]["state"] == "fix_offered"
    assert first["assessment"]["route"] == "package_update"
    assert first["verification"]["state"] == "pending"
    second = servers[enterprise.hostname]["assessment"]
    assert [f["cve_id"] for f in second["vendor"]["findings"]] == ["CVE-2099-20002"]
    assert second["vendor"]["state"] == "repository_lag"
    assert [h["hostname"] for h in body["excluded_hosts"]] == [collector.hostname]
    assert {u["type"] for u in body["coverage"]["unknown"]} == {
        "container",
        "binary_archive",
        "helm",
    }
    assert body.get("release_notices") is None


def test_the_fleet_report_respects_fleet_scope(client, db, make_host, maintainer_user):
    allowed, hidden = make_host(), make_host()
    candidate(db, allowed)
    candidate(db, hidden)
    _grant(db, maintainer_user, allowed)
    _login(client, maintainer_user)
    body = client.get(f"{BASE}/applications/grafana/hosts").json()
    assert [h["hostname"] for h in body["servers"]] == [allowed.hostname]


def test_verify_records_a_stopped_server_as_failed_and_a_healthy_one_as_verified(
    authed_client, db, make_host, monkeypatch
):
    host = make_host()
    candidate(db, host, installed="11.6.14-04", offered="11.6.15")
    db.commit()
    answers, ran = [], []

    def answer(_db, _host, argv):
        ran.append(argv)
        return _Result(answers.pop(0))

    monkeypatch.setattr(dispatch, "default_dispatch", answer)
    url = f"{BASE}/systems/{host.id}/applications/grafana/verify"
    answers.extend(
        verification_outputs(
            service=service_text(active="inactive"), health=health_text(code="000")
        )
    )
    assert len(answers) == 4
    res = authed_client.post(url)
    assert res.status_code == 200, res.text
    # The verifier treats a dispatch error as an unanswered command, so the
    # calls are counted here.
    assert len(ran) == 4 and not answers
    assert res.json()["state"] == "failed"
    shown = authed_client.get(f"{BASE}/systems/{host.id}/applications").json()[0]
    assert shown["verification"]["state"] == "failed"
    assert any(
        "service is inactive" in c["detail"] for c in shown["verification"]["checks"]
    )
    ran.clear()
    answers.extend(verification_outputs())
    assert len(answers) == 4
    res = authed_client.post(url)
    assert len(ran) == 4 and not answers
    assert res.json()["state"] == "verified", res.json()["checks"]
    assert res.json()["running_version"] == OFFERED_RELEASE
    assert res.json()["acquisition"]["state"] == "not_recorded"


def test_verify_needs_a_server_package_and_a_role_that_may_change_the_host(
    authed_client, client, db, make_host, auditor_user
):
    empty = make_host()
    _alloy(db, empty)
    res = authed_client.post(f"{BASE}/systems/{empty.id}/applications/grafana/verify")
    assert res.status_code == 409
    host = make_host()
    candidate(db, host)
    _grant(db, auditor_user, host)
    client.headers.pop("Authorization", None)
    _login(client, auditor_user)
    res = client.post(f"{BASE}/systems/{host.id}/applications/grafana/verify")
    assert res.status_code == 403


def test_the_host_check_is_run_recorded_and_shown_through_the_api(
    authed_client, db, make_host, admin_user, monkeypatch
):
    import_records(db, "CVE-2026-33380")
    host = make_host("dnf")
    declare_instances(db, host, admin_user)
    rpm_candidate(db, host)
    trust(db, origin="grafana", manager="rpm")
    db.commit()
    shown = f"{BASE}/systems/{host.id}/applications"
    before = authed_client.get(shown).json()[0]["assessment"]
    assert before["route"] == "guided_upgrade"
    assert before["host_check"]["state"] == "required"
    assert before["fix_claim"] is None
    transport = host_for(db, host)
    monkeypatch.setattr(
        dispatch, "default_dispatch", lambda _db, system, argv: transport(system, argv)
    )
    res = authed_client.post(f"{shown}/grafana/host-check")
    assert res.status_code == 200, res.text
    assert res.json()["state"] == "passed", res.json()["checks"]
    after = authed_client.get(shown).json()[0]["assessment"]
    assert after["host_check"]["state"] == "passed"
    assert after["host_check"]["offered_version"] == "11.6.14^security_04-1"
    assert after["route"] == "package_update"
    assert after["fix_claim"]["fixed_version"] == OFFERED_RELEASE
    assert transport.installs == []


def test_the_host_check_needs_an_offer_a_product_with_one_and_a_permitted_role(
    authed_client, client, db, make_host, auditor_user, monkeypatch
):
    ran = []
    monkeypatch.setattr(dispatch, "default_dispatch", lambda *a: ran.append(a))
    empty = make_host()
    _alloy(db, empty)
    base = f"{BASE}/systems/{empty.id}/applications"
    assert authed_client.post(f"{base}/grafana/host-check").status_code == 409
    assert authed_client.post(f"{base}/gitlab/host-check").status_code == 404
    host = make_host()
    candidate(db, host)
    _grant(db, auditor_user, host)
    client.headers.pop("Authorization", None)
    _login(client, auditor_user)
    res = client.post(f"{BASE}/systems/{host.id}/applications/grafana/host-check")
    assert res.status_code == 403
    assert ran == []


def _offered(db, make_host, admin_user, monkeypatch):
    """A host with an offered update and a transport that answers its checks."""
    import_records(db, "CVE-2026-33380")
    host = make_host("dnf")
    declare_instances(db, host, admin_user)
    rpm_candidate(db, host)
    trust(db, origin="grafana", manager="rpm")
    db.commit()
    transport = host_for(db, host)
    monkeypatch.setattr(
        dispatch, "default_dispatch", lambda _db, system, argv: transport(system, argv)
    )
    return host, transport


def test_a_named_host_check_can_be_read_back_and_is_not_run_twice(
    authed_client, db, make_host, admin_user, monkeypatch
):
    host, transport = _offered(db, make_host, admin_user, monkeypatch)
    check = f"{BASE}/systems/{host.id}/applications/grafana/host-check"
    asked = f"{check}/operation?operation_id={NAMED}"
    assert authed_client.get(asked).json()["state"] == "unknown"
    res = authed_client.post(f"{check}?operation_id={NAMED}")
    assert res.status_code == 200, res.text
    got = authed_client.get(asked).json()
    assert (got["state"], got["status_code"]) == ("finished", 200)
    assert got["result"] == {"state": "passed"}
    assert authed_client.get(f"{check}/operation").json()["state"] == "idle"
    asked_before = len(transport.calls)
    res = authed_client.post(f"{check}?operation_id={NAMED}")
    assert res.status_code == 409 and "already submitted" in res.json()["detail"]
    assert len(transport.calls) == asked_before


def test_a_running_host_check_is_shown_and_a_second_one_refused(
    authed_client, db, make_host, admin_user, monkeypatch
):
    host, transport = _offered(db, make_host, admin_user, monkeypatch)
    shown = f"{BASE}/systems/{host.id}/applications"
    check = f"{shown}/grafana/host-check"
    fleet = f"{BASE}/applications/grafana/hosts"

    def running(view):
        return view["assessment"]["host_check"].get("running_operation")

    with tracked.operation(("host_check", host.id, "grafana"), NAMED):
        assert running(authed_client.get(shown).json()[0]) == NAMED
        assert running(authed_client.get(fleet).json()["servers"][0]["items"][0]) == (
            NAMED
        )
        assert authed_client.get(f"{check}/operation").json()["state"] == "running"
        res = authed_client.post(f"{check}?operation_id={AGAIN}")
        assert res.status_code == 409 and "already running" in res.json()["detail"]
    assert transport.calls == []
    assert running(authed_client.get(shown).json()[0]) is None


def test_a_refused_host_check_is_read_back_as_the_same_refusal(
    authed_client, make_host, db
):
    empty = make_host()
    _alloy(db, empty)
    check = f"{BASE}/systems/{empty.id}/applications/grafana/host-check"
    res = authed_client.post(f"{check}?operation_id={NAMED}")
    assert res.status_code == 409, res.text
    got = authed_client.get(f"{check}/operation?operation_id={NAMED}").json()
    assert (got["state"], got["status_code"]) == ("finished", 409)
    assert got["detail"] == res.json()["detail"]
    assert authed_client.post(f"{check}?operation_id=short").status_code == 422


def test_a_host_check_that_broke_is_read_back_without_the_error_text(
    authed_client, db, make_host, admin_user, monkeypatch
):
    host, _transport = _offered(db, make_host, admin_user, monkeypatch)

    def broken(*_args, **_kw):
        raise RuntimeError("secret-material")

    monkeypatch.setattr(discovery, "check_application_host", broken)
    check = f"{BASE}/systems/{host.id}/applications/grafana/host-check"
    with pytest.raises(RuntimeError):
        authed_client.post(f"{check}?operation_id={NAMED}")
    got = authed_client.get(f"{check}/operation?operation_id={NAMED}")
    assert got.json()["status_code"] == 500
    assert "secret-material" not in got.text


def test_host_check_outcomes_are_read_only_by_those_who_may_run_one(
    client, db, make_host, auditor_user, maintainer_user
):
    host = make_host()
    candidate(db, host)
    _grant(db, auditor_user, host)
    check = f"{BASE}/systems/{host.id}/applications/grafana/host-check/operation"
    assert client.get(check).status_code == 401
    _login(client, auditor_user)
    assert client.get(check).status_code == 403
    with tracked.operation(("host_check", host.id, "grafana"), NAMED):
        # Someone without a role on the host is not told that anything runs.
        shown = client.get(f"{BASE}/systems/{host.id}/applications").json()[0]
        assert "running_operation" not in (shown["assessment"]["host_check"] or {})
        client.headers.pop("Authorization", None)
        _login(client, maintainer_user)
        assert client.get(check).status_code == 404
