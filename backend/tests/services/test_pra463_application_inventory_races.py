"""PRA-462 / PRA-463 - application views over an inventory that moves or repeats.

A host check commits its record and then reads the inventory again. A scan in
between can remove, replace, multiply or rewrite what was checked: the record
stays and the caller is told of the conflict. A package name listed for several
architectures does not say which row an installation is, so no row is assessed.
"""

from __future__ import annotations

import pytest
from sqlalchemy.orm import Session

from app.db.models import AuditEvent, Package, PackageUpdate
from app.services import governed_application_service as governed
from app.services import grafana_update_service as grafana
from app.services import patch_execution_dispatch_service as dispatch
from app.services import third_party_update_service as discovery
from tests.helpers.grafana import (  # noqa: F401; pylint: disable=unused-import
    candidate,
    check_host,
    declare_instances,
    host_for,
    import_records,
    refusals_in_test_transaction,
    rpm_candidate,
    server_rows,
    vendor_repository,
)
from tests.helpers.third_party import (  # noqa: F401; pylint: disable=unused-import
    add_candidate,
    cred,
    group,
    make_host,
    trust,
)

BASE = "/third-party-updates"


@pytest.fixture
def offered(db, make_host, admin_user):
    import_records(db, "CVE-2026-33380")
    host = make_host("dnf")
    declare_instances(db, host, admin_user)
    rpm_candidate(db, host)
    trust(db, origin="grafana", manager="rpm")
    db.commit()
    return host


def recorded_checks(db, host_id):
    return (
        db.query(AuditEvent)
        .filter(
            AuditEvent.action == governed.HOST_CHECK_ACTION,
            AuditEvent.target_system_id == host_id,
        )
        .all()
    )


def remove_server(db, host_id):
    """What a scan that no longer lists the server package leaves behind."""
    for row in db.query(Package).filter(
        Package.system_id == host_id, Package.name == "grafana"
    ):
        db.delete(row)
    db.commit()


def add_architecture(db, host):
    add_candidate(
        db,
        host,
        name="grafana",
        installed="11.6.14-1",
        offered="11.6.14^security_04-1",
        repo="grafana",
        channel=None,
        priority=None,
        ptype="rpm",
        arch="aarch64",
        install_origin="grafana",
    )
    db.commit()


def replace_edition(db, host):
    remove_server(db, host.id)
    rpm_candidate(db, host, edition="enterprise")
    db.commit()


def replace_row(db, host):
    """The same name, revision and offer in a new row."""
    old = server_rows(db, host)[0].id
    remove_server(db, host.id)
    new, _upd = rpm_candidate(db, host)
    assert new.id != old
    db.commit()


def elsewhere(db, host_id, rewrite):
    """A change committed by another session, as a scan makes it: the rows the
    checking session already holds are not told."""
    with Session(
        bind=db.connection(),
        autoflush=False,
        join_transaction_mode="create_savepoint",
    ) as other:
        pkg = other.query(Package).filter_by(system_id=host_id, name="grafana").one()
        upd = other.query(PackageUpdate).filter_by(package_id=pkg.id).one()
        rewrite(other, pkg, upd)
        other.commit()


def _set(target, **values):
    def rewrite(_session, pkg, upd):
        row = pkg if target == "package" else upd
        for key, value in values.items():
            setattr(row, key, value)

    return rewrite


REWRITES = {
    "installed-version": _set("package", installed_version="11.6.13-1"),
    "installed-epoch": _set("package", epoch=1),
    "architecture": _set("package", architecture="aarch64"),
    "installed-origin": _set("package", install_origin_repo="mirror"),
    "offered-version": _set("offer", available_version="11.6.15-1"),
    "offered-sources": _set(
        "offer", origin_sources=[{"repo": "mirror", "channel": None}]
    ),
    "sources-completeness": _set("offer", origin_sources_complete=False),
}


def independently(rewrite):
    return lambda db, host: elsewhere(db, host.id, rewrite)


def after_record(monkeypatch, change):
    """Apply ``change`` once the host check is committed, before the reload."""
    original = grafana.record_host_check

    def record(db, **kw):
        original(db, **kw)
        change(db, kw["system"])

    monkeypatch.setattr(grafana, "record_host_check", record)


# What changes, the refusal's code and what its message says.
CHANGES = {
    "removed": (
        lambda db, host: remove_server(db, host.id),
        "not_installed",
        "no server package of this application is installed",
    ),
    "other-edition": (replace_edition, "changed", "changed while the host"),
    "same-name-new-row": (replace_row, "changed", "changed while the host"),
    "second-architecture": (add_architecture, "ambiguous", "several server packages"),
    "offer-withdrawn": (
        independently(lambda session, _pkg, upd: session.delete(upd)),
        "no_offer",
        "no update is offered",
    ),
    **{
        name: (independently(rewrite), "changed", "changed while the host")
        for name, rewrite in REWRITES.items()
    },
}


@pytest.mark.parametrize("change", list(CHANGES))
def test_an_inventory_change_after_the_record_is_a_conflict_that_keeps_it(
    db, offered, monkeypatch, change
):
    apply, code, message = CHANGES[change]
    transport = host_for(db, offered)
    after_record(monkeypatch, apply)
    with pytest.raises(discovery.VerificationError) as refused:
        check_host(db, offered, transport=transport)
    assert refused.value.code == code and message in str(refused.value)
    (event,) = recorded_checks(db, offered.id)
    assert event.outcome == "success"
    assert event.target_id == "grafana"


@pytest.mark.parametrize("change", list(CHANGES))
def test_the_api_answers_a_conflict_not_a_server_error(
    authed_client, db, offered, monkeypatch, change
):
    transport = host_for(db, offered)
    monkeypatch.setattr(
        dispatch, "default_dispatch", lambda _db, system, argv: transport(system, argv)
    )
    apply, _code, message = CHANGES[change]
    after_record(monkeypatch, apply)
    host_id = offered.id
    check = f"{BASE}/systems/{host_id}/applications/grafana/host-check"
    operation = "0123456789abcdef0123456789abcdef"
    res = authed_client.post(f"{check}?operation_id={operation}")
    assert res.status_code == 409, res.text
    assert message in res.json()["detail"]
    got = authed_client.get(f"{check}/operation?operation_id={operation}").json()
    assert (got["state"], got["status_code"]) == ("finished", 409)
    assert len(recorded_checks(db, host_id)) == 1


def test_a_package_removed_while_the_host_is_asked_is_still_recorded(db, offered):
    transport = host_for(db, offered)
    host_id = offered.id
    asked = []

    def run(system, argv):
        result = transport(system, argv)
        if not asked:
            remove_server(db, host_id)
        asked.append(argv)
        return result

    with pytest.raises(discovery.VerificationError) as refused:
        check_host(db, offered, transport=run)
    assert refused.value.code == "not_installed"
    assert len(recorded_checks(db, host_id)) == 1


def rows_of(db, host, arches, ptype="rpm"):
    """One server row and offer per architecture, inserted in the given order."""
    for arch, installed in arches:
        add_candidate(
            db,
            host,
            name="grafana",
            installed=installed,
            offered="11.6.14^security_04-1",
            repo="grafana",
            channel=None,
            priority=None,
            ptype=ptype,
            arch=arch,
            install_origin="grafana",
        )


@pytest.mark.parametrize(
    "arches",
    [
        (("x86_64", "11.6.14-1"), ("aarch64", "11.6.14-1")),
        (("x86_64", "11.6.14-1"), ("aarch64", "11.6.13-1")),
        (("aarch64", "11.6.13-1"), ("x86_64", "11.6.14-1")),
    ],
    ids=["same-version", "versions-differ", "versions-differ-reversed"],
)
def test_several_architectures_of_a_server_package_are_not_assessed(
    db, make_host, admin_user, monkeypatch, arches
):
    host = make_host("dnf")
    declare_instances(db, host, admin_user)
    rows_of(db, host, arches)

    def unexpected(*_args, **_kw):
        raise AssertionError("no row may be assessed or verified")

    monkeypatch.setattr(grafana, "assess", unexpected)
    monkeypatch.setattr(grafana, "verification_status", unexpected)
    (item,) = discovery.describe_applications(db, host)
    assert item["role"] == "server" and item["package"] == "grafana"
    assert item["assessment"] is None and item["verification"] is None
    (shown,) = discovery.fleet_applications(db, "grafana")["servers"]
    assert shown["items"][0]["assessment"] is None


def test_a_single_row_is_assessed_from_its_own_offer(db, make_host, admin_user):
    host = make_host("dnf")
    declare_instances(db, host, admin_user)
    rpm_candidate(db, host)
    # Another package's row and offer on the host must not be borrowed.
    add_candidate(db, host, name="alloy", installed="1.5.0-1", offered="1.6.0-1")
    pkg, upd = server_rows(db, host)
    assert db.query(PackageUpdate).filter_by(system_id=host.id).count() == 2
    item = next(
        i for i in discovery.describe_applications(db, host) if i["role"] == "server"
    )
    assert item["installed_version"] == pkg.installed_version
    assert item["assessment"]["host_check"]["offered_version"] == upd.available_version
    assert item["verification"] is not None


@pytest.mark.parametrize("change", list(REWRITES))
def test_the_reload_after_the_record_shows_what_another_session_wrote(
    db, offered, monkeypatch, change
):
    transport = host_for(db, offered)
    held = server_rows(db, offered)
    after_record(monkeypatch, independently(REWRITES[change]))
    with pytest.raises(discovery.VerificationError):
        check_host(db, offered, transport=transport)
    # The very objects the check read now carry the other session's values, and
    # the recorded pass is not offered as evidence about them.
    pkg, upd = server_rows(db, offered)
    assert (pkg, upd) == held
    (item,) = discovery.describe_applications(db, offered)
    assert item["installed_version"] == pkg.installed_version
    assert item["assessment"]["host_check"]["state"] == "required"
    assert item["assessment"]["fix_claim"] is None


def test_a_change_another_session_makes_to_other_packages_is_not_a_conflict(
    db, offered, monkeypatch
):
    add_candidate(db, offered, name="alloy", installed="1.5.0-1", offered="1.6.0-1")
    db.commit()
    transport = host_for(db, offered)

    def rewrite(db, host):
        with Session(
            bind=db.connection(), join_transaction_mode="create_savepoint"
        ) as other:
            row = other.query(Package).filter_by(system_id=host.id, name="alloy").one()
            row.installed_version = "1.5.1-1"
            other.commit()

    after_record(monkeypatch, rewrite)
    got = check_host(db, offered, transport=transport)
    assert got["state"] == "passed"
    assert got["assessment"]["host_check"]["state"] == "passed"


def test_ambiguity_and_assessment_come_from_one_read(db, offered, monkeypatch):
    transport = host_for(db, offered)
    original = discovery._read_inventory  # pylint: disable=protected-access
    reads = []

    def read(db, system_id, **kw):
        rows = original(db, system_id, **kw)
        if kw.get("refresh"):
            reads.append(kw)
            # A second architecture appears as soon as the answer's read is done.
            add_architecture(db, offered)
        else:
            assert not reads, "the answer must not read the inventory again"
        return rows

    monkeypatch.setattr(discovery, "_read_inventory", read)
    got = check_host(db, offered, transport=transport)
    assert len(reads) == 1
    assert got["assessment"]["host_check"]["state"] == "passed"
    monkeypatch.setattr(discovery, "_read_inventory", original)
    (item,) = discovery.describe_applications(db, offered)
    assert item["assessment"] is None
