"""PRA-460 - review regressions for unattended and operator remediation.

Each test names the contract it holds: the gate is evaluated before every batch,
reservation, plan and binding are one transaction, a crash after submission is
resolved from evidence and never dispatched twice, a missing finding is never a
fix, a draft refresh keeps or fails closed, native identities are frozen and
sent exactly, whole-plan visibility holds, and waiting reasons are real.
"""

from __future__ import annotations

import socket
from datetime import datetime, timedelta

import pytest
from sqlalchemy import text

from app.db.models import (
    Package,
    PackageUpdate,
    PatchAdvisory,
    PatchPolicy,
    PatchRemediationItem,
    PatchUpdateExecutionHost,
    PatchUpdatePlan,
    PatchUpdatePlanHost,
    PatchUpdatePlanSelectedPackage,
    SystemMetadata,
)
from app.services import patch_advisory_service as svc
from app.services import patch_execution_dispatch_service as dispatch
from app.services import patch_execution_service as executions
from app.services import patch_findings_service as findings
from app.services import patch_remediation_reconcile_service as recon
from app.services import patch_remediation_rules_service as rules
from app.services import patch_remediation_service as rem
from app.services import patch_update_plan_service as plans
from app.services.advisory_feeds import sync as feed_sync
from tests.helpers.enrichment_lab import Lab
from tests.helpers.pra460_apt import AptHost, grant_plan_hosts
from tests.helpers.probe_session import (  # noqa: F401; pylint: disable=unused-import
    probes_on_the_fixture_connection,
)
from tests.services.test_pra207_patch_findings import (
    GLIBC,
    compute,
    listing,
    load_catalog,
)


@pytest.fixture(autouse=True)
def quiet(monkeypatch):
    # No test reaches a host: fresh inventory is collected only where a test says so.
    monkeypatch.setattr(recon, "request_evidence", lambda *_a, **_k: False)
    monkeypatch.delenv("ADVISORY_FEEDS_OFFLINE", raising=False)
    monkeypatch.setattr(
        socket,
        "getaddrinfo",
        lambda *a, **k: [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 443))
        ],
    )
    events = []
    for module in (feed_sync, svc, rem, rules, recon, plans, dispatch):
        monkeypatch.setattr(module, "safe_emit", lambda **kw: events.append(kw))
    monkeypatch.setattr(executions, "safe_emit", lambda **kw: events.append(kw))
    return events


@pytest.fixture
def lab(db, seed_distro):
    return Lab(db, seed_distro)


@pytest.fixture
def kev(db):
    load_catalog(db)


@pytest.fixture
def transport(db, monkeypatch):
    fake = AptHost(db)
    monkeypatch.setattr(dispatch, "default_dispatch", fake)
    return fake


def make_policy(
    db, admin_user, *, approval=False, scope_kind="security_only", packages=()
):
    row = PatchPolicy(
        slug="p",
        name="p",
        scope_kind=scope_kind,
        scope_packages=list(packages),
        reboot_policy="never",
        rollout_cadence="immediate",
        failure_policy="continue",
        requires_approval=approval,
        required_approvals=1,
        enabled=True,
        is_fleet_default=True,
        created_by=admin_user.id,
    )
    db.add(row)
    db.flush()
    return row


def make_host(db, lab, name, *, fixed="2.36-9+deb12u3", installed="2.36-9+deb12u1"):
    from tests.services.test_pra207_patch_findings import advisory

    host = lab.host(name, "debian", "12")
    package = lab.deb(host, "libc6", installed, source="libc6")
    advisory(db, GLIBC, f"DSA-{name}", "libc6", fixed)
    compute(db, host)
    listing(db, host, package, fixed)
    db.add(SystemMetadata(system_id=host.id, connection_status="connected"))
    db.flush()
    return host, package


def make_rule(db, admin_user, *, mode="dispatch", name="kev", scope=("all", None)):
    rule = rules.create_rule(
        db,
        actor=admin_user,
        caller_scope=None,
        name=name,
        description=None,
        mode=mode,
        scope_kind=scope[0],
        scope_id=scope[1],
        criteria={"kev_only": True},
    )
    rules.set_enabled(
        db,
        rule,
        actor=admin_user,
        enabled=True,
        confirmation=rules.preview(db, rule, scope=None, actor=admin_user)[
            "confirmation"
        ],
        caller_scope=None,
    )
    return rule


def stage_manual(db, admin_user, host_ids):
    proposals = [
        p for p in rem.build_proposals(db, set(host_ids)) if p["state"] == "proposable"
    ]
    return rem.stage_proposals(db, proposals, origin="manual", actor=admin_user)


def finding_for(db, host):
    snap = findings.build_snapshot(db, {host.id})
    found = next((f for f in snap.findings if f["package"]["name"] == "libc6"), None)
    assert found is not None
    return found


def recollect(db, host, package, version):
    package.installed_version = version
    package.last_audited = datetime.utcnow() + timedelta(seconds=5)
    host.last_audited = package.last_audited
    db.flush()
    compute(db, host)


# -- 1. the gate is evaluated before every batch ---------------------------------------------


def one_host_per_batch(monkeypatch):
    real = executions.start_execution
    monkeypatch.setattr(
        executions,
        "start_execution",
        lambda db, **kw: real(db, max_parallel_per_wave=1, **kw),
    )


def after_first_batch(monkeypatch, mutate):
    """Run ``mutate`` once the first batch has been dispatched."""
    real = dispatch.dispatch_next_batch
    state = {"batches": 0}

    def wrapped(*args, **kwargs):
        out = real(*args, **kwargs)
        state["batches"] += 1
        if state["batches"] == 1:
            mutate()
        return out

    monkeypatch.setattr(dispatch, "dispatch_next_batch", wrapped)
    return state


def two_host_rule_run(db, lab, admin_user, monkeypatch):
    policy = make_policy(db, admin_user)
    hosts = [make_host(db, lab, "a"), make_host(db, lab, "b")]
    rule = make_rule(db, admin_user)
    one_host_per_batch(monkeypatch)
    rules.evaluate_rules(db, trigger="test")
    return policy, hosts, rule


def _disable_rule(ctx):
    rules.set_enabled(
        ctx["db"], ctx["rule"], actor=ctx["admin"], enabled=False, caller_scope=None
    )


def _operator_leaves(ctx):
    ctx["admin"].is_active = False
    ctx["db"].flush()


def _policy_disabled(ctx):
    ctx["policy"].enabled = False
    ctx["db"].flush()


def _policy_denies_package(ctx):
    ctx["policy"].scope_kind = "package_denylist"
    ctx["policy"].scope_packages = ["libc6"]
    ctx["db"].flush()


def _host_leaves_rule_scope(ctx):
    ctx["rule"].scope_kind = "system"
    ctx["rule"].scope_id = ctx["hosts"][0][0].id
    ctx["db"].flush()


def _criteria_no_longer_select(ctx):
    ctx["rule"].criteria = {"kev_only": False, "min_severity": "critical"}
    ctx["db"].flush()


@pytest.mark.parametrize(
    "mutate, code",
    [
        (_disable_rule, "rule_not_dispatching"),
        (_operator_leaves, "rule_authority"),
        (_policy_disabled, "policy_blocked"),
        (_policy_denies_package, "policy_blocked"),
        (_host_leaves_rule_scope, "rule_scope"),
        (_criteria_no_longer_select, "rule_scope"),
    ],
)
def test_the_next_batch_is_stopped_when_a_condition_is_lost_after_the_first(
    db, lab, admin_user, kev, transport, monkeypatch, mutate, code
):
    policy, hosts, rule = two_host_rule_run(db, lab, admin_user, monkeypatch)
    ctx = {
        "db": db,
        "rule": rule,
        "admin": admin_user,
        "policy": policy,
        "hosts": hosts,
    }
    after_first_batch(monkeypatch, lambda: mutate(ctx))
    recon.reconcile(db)
    recon.reconcile(db)
    assert len(transport.calls) == 1, transport.calls
    runs = {
        r.system_id_snapshot: r.state for r in db.query(PatchUpdateExecutionHost).all()
    }
    assert sorted(runs.values()) == ["pending", "succeeded"], runs
    waiting = [
        i.waiting["code"]
        for i in db.query(PatchRemediationItem).all()
        if i.waiting and i.status in ("approved", "in_progress")
    ]
    assert code in waiting, waiting


@pytest.mark.parametrize(
    "how, code", [("disable", "window_disabled"), ("close", "window_closed")]
)
def test_a_window_lost_after_the_first_batch_stops_the_next_one(
    db, lab, admin_user, kev, transport, monkeypatch, how, code
):
    import json

    from tests.services.test_pra460_remediation_rules import window

    now = datetime.utcnow().replace(hour=10, minute=0, second=0, microsecond=0)
    win = window(db, admin_user, now=now, open_now=True)
    policy = make_policy(db, admin_user)
    policy.maintenance_window_id = win.id
    make_host(db, lab, "a")
    make_host(db, lab, "b")
    make_rule(db, admin_user)
    one_host_per_batch(monkeypatch)
    rules.evaluate_rules(db, trigger="test", now=now)

    def lose_window():
        if how == "disable":
            win.enabled = False
        else:
            schedule = json.loads(win.schedule)
            schedule["day_of_week"] = [(now.weekday() + 3) % 7]
            win.schedule = json.dumps(schedule)
        db.flush()

    after_first_batch(monkeypatch, lose_window)
    recon.reconcile(db, now=now, clock=lambda: now)
    recon.reconcile(db, now=now, clock=lambda: now)
    assert len(transport.calls) == 1
    waiting = {i.waiting["code"] for i in db.query(PatchRemediationItem) if i.waiting}
    assert code in waiting, waiting


def test_manual_dispatch_revalidates_the_effective_policy(
    db, lab, admin_user, transport
):
    policy = make_policy(db, admin_user)
    host, _ = make_host(db, lab, "a")
    result = stage_manual(db, admin_user, [host.id])
    plan = result["plans"][0]
    plans.approve_directly(db, plan.id, actor_user_id=admin_user.id)
    execution = executions.start_execution(
        db, plan_id=plan.id, actor_user_id=admin_user.id
    )
    policy.enabled = False  # withdrawn after approval, before the host is claimed
    db.flush()
    dispatch.dispatch_next_batch(db, execution.id, actor_user_id=admin_user.id)
    run = db.query(PatchUpdateExecutionHost).one()
    assert transport.calls == []
    assert run.state == "failed"
    blockers = run.error_details["failures"][0]["blockers"]
    assert "no_effective_policy" in {b["code"] for b in blockers}


def test_a_policy_package_list_excludes_a_package_from_proposals(db, lab, admin_user):
    make_policy(db, admin_user, scope_kind="package_allowlist", packages=["openssl"])
    host, _ = make_host(db, lab, "a")
    change = rem.build_proposals(db, {host.id})[0]
    assert change["state"] == "blocked"
    assert change["blocking"][0]["code"] == "package_outside_policy_scope"


# -- 2. reserve, plan, freeze and bind are one transaction -----------------------------------


def test_a_failure_while_binding_leaves_no_item_and_no_plan(
    db, lab, admin_user, monkeypatch
):
    make_policy(db, admin_user)
    host, _ = make_host(db, lab, "a")
    db.commit()
    proposals = list(rem.build_proposals(db, {host.id}))

    def boom(*_a, **_k):
        raise RuntimeError("bind failed")

    monkeypatch.setattr(rem, "_bind_item", boom)
    with pytest.raises(RuntimeError):
        rem.stage_proposals(db, proposals, origin="manual", actor=admin_user)
    assert db.query(PatchRemediationItem).count() == 0
    assert db.query(PatchUpdatePlan).count() == 0


def test_a_lost_reservation_is_not_frozen_into_any_plan(
    db, lab, admin_user, monkeypatch
):
    make_policy(db, admin_user)
    host_a, _ = make_host(db, lab, "a")
    host_b, _ = make_host(db, lab, "b")
    db.commit()
    proposals = rem.build_proposals(db, {host_a.id, host_b.id})
    # Another writer reserved host a's package after the proposals were read.
    winner = PatchRemediationItem(
        system_id=host_a.id,
        package_name="libc6",
        status="approved",
        origin="manual",
        rule_ids=[],
        cves=[],
        rationale={},
    )
    db.add(winner)
    db.commit()
    real = rem.active_item
    calls = {"n": 0}

    def blind_first_pass(*a, **k):
        calls["n"] += 1
        return None if calls["n"] <= len(proposals) else real(*a, **k)

    monkeypatch.setattr(rem, "active_item", blind_first_pass)
    result = rem.stage_proposals(db, proposals, origin="manual", actor=admin_user)
    assert [i.system_id for i in result["items"]] == [host_b.id]
    plan = result["plans"][0]
    assert list(plan.request_snapshot["remediation"]["hosts"]) == [str(host_b.id)]
    named = {
        (h.system_id, s.package_name)
        for h, s in db.query(PatchUpdatePlanHost, PatchUpdatePlanSelectedPackage)
        .join(
            PatchUpdatePlanSelectedPackage,
            PatchUpdatePlanSelectedPackage.plan_host_id == PatchUpdatePlanHost.id,
        )
        .filter(PatchUpdatePlanHost.plan_id == plan.id)
    }
    assert named == {(host_b.id, "libc6")}
    assert any(s["code"] == "already_in_progress" for s in result["skipped"])


def test_every_reserved_item_is_bound_to_its_plan_host_and_frozen_row(
    db, lab, admin_user
):
    make_policy(db, admin_user)
    hosts = [make_host(db, lab, "a")[0], make_host(db, lab, "b")[0]]
    result = stage_manual(db, admin_user, [h.id for h in hosts])
    assert len(result["items"]) == 2
    for item in result["items"]:
        assert item.plan_id == result["plans"][0].id
        host = db.get(PatchUpdatePlanHost, item.plan_host_id)
        assert host.system_id == item.system_id
        selected = (
            db.query(PatchUpdatePlanSelectedPackage)
            .filter_by(plan_host_id=host.id, package_name=item.package_name)
            .one()
        )
        assert selected.state == "selected"


def test_attaching_rules_never_loses_an_association_to_a_stale_read(
    db, lab, admin_user
):
    make_policy(db, admin_user)
    host, _ = make_host(db, lab, "a")
    item = stage_manual(db, admin_user, [host.id])["items"][0]
    assert item.rule_ids == []
    stale = item  # holds rule_ids == [] in memory
    db.execute(
        text(
            "UPDATE patch_remediation_items SET rule_ids = '[7, 9]'::jsonb WHERE id = :i"
        ),
        {"i": item.id},
    )  # another writer attached two rules and committed
    rem.attach_rule(db, stale, 11)
    db.expire_all()
    assert db.get(PatchRemediationItem, item.id).rule_ids == [7, 9, 11]


# -- 3. mutation intent is durable before the remote call ------------------------------------


class Crash(BaseException):
    """The process dying: not an error the dispatcher can catch and record."""


def started_manual_run(db, lab, admin_user, name="a"):
    make_policy(db, admin_user)
    host, package = make_host(db, lab, name)
    plan = stage_manual(db, admin_user, [host.id])["plans"][0]
    plans.approve_directly(db, plan.id, actor_user_id=admin_user.id)
    execution = executions.start_execution(
        db, plan_id=plan.id, actor_user_id=admin_user.id
    )
    db.commit()
    return host, package, plan, execution


def test_a_crash_after_submission_leaves_a_committed_claim_and_is_never_redispatched(
    db, lab, admin_user, monkeypatch
):
    host, package, _plan, execution = started_manual_run(db, lab, admin_user)
    remote = []

    def submit_then_die(_db, _system, cmd):
        remote.append(list(cmd))
        raise Crash()

    monkeypatch.setattr(dispatch, "default_dispatch", AptHost(db, submit_then_die))
    with pytest.raises(Crash):
        dispatch.dispatch_next_batch(db, execution.id, actor_user_id=admin_user.id)
    db.rollback()  # the process is gone; only what was committed survives
    run = db.query(PatchUpdateExecutionHost).one()
    assert run.state == "running"
    intent = run.mutation_intent
    assert intent["argv"] == remote[0]
    assert "libc6:amd64=2.36-9+deb12u3" in intent["argv"]
    before = intent["installed_before"][0]
    assert (before["name"], before["arch"], before["version"]) == (
        "libc6",
        "amd64",
        "2.36-9+deb12u1",
    )
    # A restarted dispatcher finds nothing pending and submits nothing.
    again = dispatch.dispatch_next_batch(db, execution.id, actor_user_id=admin_user.id)
    assert again.no_pending is True
    assert len(remote) == 1
    # Without evidence collected after the intent the host stays unresolved.
    later = datetime.utcnow() + timedelta(hours=1)
    unresolved = recon.reconcile_interrupted(db, execution, now=later)
    assert unresolved[0]["state"] == "unresolved"
    assert len(remote) == 1
    # Evidence collected afterwards settles it, still without a second submission.
    recollect(db, host, package, "2.36-9+deb12u3")
    settled = recon.reconcile_interrupted(db, execution, now=later)
    assert settled[0]["state"] == "succeeded"
    assert len(remote) == 1


def test_the_intent_is_committed_before_the_transport_is_called(
    db, lab, admin_user, monkeypatch
):
    _host, _package, _plan, execution = started_manual_run(db, lab, admin_user)
    observed = {}

    def look(_db, system, _cmd):
        db.rollback()  # what a crash at this instant would keep
        run = db.query(PatchUpdateExecutionHost).one()
        observed["state"] = run.state
        observed["intent"] = run.mutation_intent
        return dispatch.DispatchResult(exit_code=0)

    monkeypatch.setattr(dispatch, "default_dispatch", AptHost(db, look))
    dispatch.dispatch_next_batch(db, execution.id, actor_user_id=admin_user.id)
    assert observed["state"] == "running"
    assert observed["intent"] and observed["intent"]["argv"][0] == "apt-get"


# -- 4. only evidence verifies a fix ---------------------------------------------------------


def test_a_withdrawn_finding_cannot_verify_a_fix(db, lab, admin_user, kev, transport):
    make_policy(db, admin_user)
    host, package = make_host(db, lab, "a")
    make_rule(db, admin_user)
    rules.evaluate_rules(db, trigger="test")
    for _ in range(3):
        recon.reconcile(db)
    item = db.query(PatchRemediationItem).one()
    assert item.status == "verifying" and len(transport.calls) == 1
    db.query(PatchAdvisory).update({PatchAdvisory.withdrawn_at: datetime.utcnow()})
    recollect(db, host, package, "2.36-9+deb12u3")
    rem.refresh_item(db, item)
    assert item.status == "verifying"
    outcome = item.cves[0]
    assert outcome["outcome"] == "pending_verification"
    assert "no current finding" in outcome["pending_reason"]


def test_a_withdrawn_finding_does_not_settle_an_interrupted_host_as_fixed(
    db, lab, admin_user, maintainer_user, kev, transport
):
    from tests.services.test_pra460_remediation_rules import stuck_execution

    host, package, execution, run = stuck_execution(
        db, lab, admin_user, maintainer_user, kev, transport
    )
    db.query(PatchAdvisory).update({PatchAdvisory.withdrawn_at: datetime.utcnow()})
    package.last_audited = datetime.utcnow()  # collected afterwards, still old
    db.flush()
    compute(db, host)
    assert rem.build_proposals(db, {host.id}) == []  # nothing left "to do"
    decision = recon.reconcile_interrupted(db, execution, now=datetime.utcnow())[0]
    assert decision["state"] == "failed"
    assert run.state == "failed" and transport.calls == []


def test_a_manual_interrupted_host_is_reconciled_by_the_pass(
    db, lab, admin_user, transport
):
    host, package, _plan, _ = started_manual_run(db, lab, admin_user)
    run = db.query(PatchUpdateExecutionHost).one()
    run.state = "running"
    run.started_at = datetime.utcnow() - timedelta(hours=2)
    db.flush()
    recollect(db, host, package, "2.36-9+deb12u3")
    report = recon.reconcile(db)
    assert report["reconciled_hosts"] == 1
    db.refresh(run)
    assert run.state == "succeeded" and transport.calls == []


def test_an_interrupted_host_of_a_disabled_rule_is_reconciled_by_the_pass(
    db, lab, admin_user, maintainer_user, kev, transport
):
    from tests.services.test_pra460_remediation_rules import stuck_execution

    host, package, _execution, run = stuck_execution(
        db, lab, admin_user, maintainer_user, kev, transport
    )
    rule = db.query(rules.PatchRemediationRule).one()
    rules.set_enabled(db, rule, actor=admin_user, enabled=False, caller_scope=None)
    recollect(db, host, package, "2.36-9+deb12u3")
    recon.reconcile(db)
    db.refresh(run)
    assert run.state == "succeeded" and transport.calls == []


def identity(**kw):
    base = {
        "package_architecture": "amd64",
        "package_manager": "apt",
        "offered_version": "2.36-9+deb12u3",
        "offered_epoch": None,
    }
    base.update(kw)
    return base


def test_native_order_decides_installed_evidence_not_string_order(db, lab):
    host = lab.host("a", "debian", "12")
    since = datetime.utcnow() - timedelta(minutes=5)
    lab.deb(host, "libc6", "2.36-9+deb12u10")  # newer than u3 natively
    got = rem.identity_evidence(db, host.id, "libc6", [identity()], since=since)
    assert got["state"] == "met"
    pkg = db.query(Package).filter_by(system_id=host.id).one()
    pkg.installed_version = "2.36-9+deb12u2"
    db.flush()
    got = rem.identity_evidence(db, host.id, "libc6", [identity()], since=since)
    assert got["state"] == "unmet"


def test_an_rpm_epoch_outranks_the_version_and_a_missing_epoch_is_unknown(db, lab):
    host = lab.host("r", "rhel", "9")
    since = datetime.utcnow() - timedelta(minutes=5)
    row = lab.rpm(host, "openssl", "1.0-1.el9", epoch=1)
    approved = identity(
        package_architecture="x86_64",
        package_manager="rpm",
        offered_version="3.0.7-28.el9",
        offered_epoch=0,
    )
    got = rem.identity_evidence(db, host.id, "openssl", [approved], since=since)
    assert got["state"] == "met"  # 1:1.0 is newer than 0:3.0.7
    row.epoch = None
    db.flush()
    got = rem.identity_evidence(db, host.id, "openssl", [approved], since=since)
    assert got["state"] == "unknown" and "epoch" in got["reason"]


def test_every_architecture_must_meet_its_revision_and_stale_evidence_is_unknown(
    db, lab
):
    host = lab.host("m", "debian", "12")
    since = datetime.utcnow() - timedelta(minutes=5)
    lab.deb(host, "libc6", "2.36-9+deb12u3")
    lab.deb(host, "libc6", "2.36-9+deb12u1", architecture="i386")
    both = [identity(), identity(package_architecture="i386")]
    got = rem.identity_evidence(db, host.id, "libc6", both, since=since)
    assert got["state"] == "unmet"
    got = rem.identity_evidence(
        db,
        host.id,
        "libc6",
        both + [identity(package_architecture="arm64")],
        since=since,
    )
    assert got["state"] == "unknown"
    got = rem.identity_evidence(
        db, host.id, "libc6", both, since=datetime.utcnow() + timedelta(hours=1)
    )
    assert got["state"] == "unknown"


# -- 5. a draft refresh keeps the binding or fails closed ------------------------------------


def test_a_draft_refresh_rebinds_the_item_to_the_recreated_rows(
    db, lab, admin_user, transport
):
    make_policy(db, admin_user)
    host, _ = make_host(db, lab, "a")
    result = stage_manual(db, admin_user, [host.id])
    plan, item = result["plans"][0], result["items"][0]
    old_host = item.plan_host_id
    plans.refresh_plan(db, plan.id, actor_user_id=admin_user.id)
    db.refresh(item)
    assert item.plan_host_id is not None and item.plan_host_id != old_host
    assert db.get(PatchUpdatePlanHost, item.plan_host_id).system_id == host.id
    rem.refresh_item(db, item)
    assert item.status == "staged"
    plans.approve_directly(db, plan.id, actor_user_id=admin_user.id)
    execution = executions.start_execution(
        db, plan_id=plan.id, actor_user_id=admin_user.id
    )
    dispatch.dispatch_next_batch(db, execution.id, actor_user_id=admin_user.id)
    rem.refresh_item(db, item)
    assert len(transport.calls) == 1
    assert item.status == "verifying" and item.execution_id == execution.id


def test_a_draft_refresh_that_loses_the_row_holds_the_item_and_dispatches_nothing(
    db, lab, admin_user, transport
):
    make_policy(db, admin_user)
    host, package = make_host(db, lab, "a")
    result = stage_manual(db, admin_user, [host.id])
    plan, item = result["plans"][0], result["items"][0]
    package.is_held = True
    db.flush()
    plans.refresh_plan(db, plan.id, actor_user_id=admin_user.id)
    db.refresh(item)
    assert item.status == "held"
    assert item.waiting["code"] == "binding_lost"
    rem.refresh_item(db, item)
    assert item.status == "held"
    plans.approve_directly(db, plan.id, actor_user_id=admin_user.id)
    with pytest.raises(executions.PatchUpdateExecutionError):
        executions.start_execution(db, plan_id=plan.id, actor_user_id=admin_user.id)
    assert transport.calls == []


# -- 6. exact per-architecture native identities ---------------------------------------------


def approved_row(db, lab, admin_user, name="a"):
    make_policy(db, admin_user)
    host, package = make_host(db, lab, name)
    plan = stage_manual(db, admin_user, [host.id])["plans"][0]
    plans.approve_directly(db, plan.id, actor_user_id=admin_user.id)
    execution = executions.start_execution(
        db, plan_id=plan.id, actor_user_id=admin_user.id
    )
    return host, package, execution


def run_failure(db):
    run = db.query(PatchUpdateExecutionHost).one()
    assert run.state == "failed", run.error_details
    return {b["code"] for f in run.error_details["failures"] for b in f["blockers"]}


def test_only_the_approved_architecture_and_revision_are_sent(
    db, lab, admin_user, transport
):
    _host, _package, execution = approved_row(db, lab, admin_user)
    dispatch.dispatch_next_batch(db, execution.id, actor_user_id=admin_user.id)
    assert transport.calls[0][1] == [
        "apt-get",
        "install",
        "-y",
        "--no-install-recommends",
        "libc6:amd64=2.36-9+deb12u3",
    ]


def test_an_architecture_that_appears_after_approval_blocks_the_row(
    db, lab, admin_user, transport
):
    host, _package, execution = approved_row(db, lab, admin_user)
    extra = lab.deb(host, "libc6", "2.36-9+deb12u1", architecture="i386")
    listing(db, host, extra, "2.36-9+deb12u3")
    dispatch.dispatch_next_batch(db, execution.id, actor_user_id=admin_user.id)
    assert transport.calls == []
    assert "identity_added" in run_failure(db)


@pytest.mark.parametrize(
    "change, code",
    [
        (lambda upd, pkg: setattr(upd, "available_epoch", 1), "candidate_changed"),
        (lambda upd, pkg: setattr(upd, "available_arch", "arm64"), "candidate_changed"),
        (
            lambda upd, pkg: setattr(upd, "available_version", "2.36-9+deb12u4"),
            "candidate_changed",
        ),
        (lambda upd, pkg: setattr(pkg, "is_held", True), "held"),
        (
            lambda upd, pkg: setattr(pkg, "installed_version", "2.36-9+deb12u2"),
            "installed_changed",
        ),
        (
            lambda upd, pkg: setattr(upd, "listing_state", "partial"),
            "unverified_metadata",
        ),
    ],
)
def test_a_changed_identity_hold_or_listing_blocks_an_ordinary_package(
    db, lab, admin_user, transport, change, code
):
    host, package, execution = approved_row(db, lab, admin_user)
    update = db.query(PackageUpdate).filter_by(package_id=package.id).one()
    change(update, package)
    db.flush()
    selected = db.query(PatchUpdatePlanSelectedPackage).one()
    blockers, specs = rem.revalidate_identities(db, host, selected)
    assert specs == [] and code in {b["code"] for b in blockers}, blockers
    dispatch.dispatch_next_batch(db, execution.id, actor_user_id=admin_user.id)
    assert transport.calls == []
    assert run_failure(db)


def test_an_rpm_identity_is_sent_with_its_epoch_and_architecture(db, lab):
    from types import SimpleNamespace

    from app.services import third_party_update_service as candidates

    host = lab.host("r", "rhel", "9")
    package = lab.rpm(host, "openssl", "3.0.1-1.el9", epoch=0)
    host.update_listing_state = "fresh"
    host.update_listing_observed_at = datetime.utcnow()
    db.add(
        PackageUpdate(
            package_id=package.id,
            system_id=host.id,
            available_version="3.0.7-28.el9",
            available_epoch=1,
            available_arch="x86_64",
            observed_at=datetime.utcnow(),
            listing_state="fresh",
            source="listing",
            update_type="security",
            discovered_on=datetime.utcnow(),
        )
    )
    db.flush()
    _governed, views = candidates.current_governance(db, host.id, "openssl")
    snapshot = candidates.candidate_snapshot(views[0], candidates.POLICY_ORDINARY)
    selected = SimpleNamespace(
        package_name="openssl",
        available_version_snapshot="3.0.7-28.el9",
        details={"candidates": [snapshot]},
    )
    blockers, specs = rem.revalidate_identities(db, host, selected)
    assert blockers == []
    assert specs == [("openssl", "1:3.0.7-28.el9.x86_64")]
    package.epoch = 2  # installed epoch changed since approval
    db.flush()
    blockers, specs = rem.revalidate_identities(db, host, selected)
    assert specs == [] and {b["code"] for b in blockers} >= {"installed_changed"}


# -- 7. whole-plan visibility and real waiting reasons ---------------------------------------


def test_plan_ids_follow_whole_plan_visibility_in_every_view(db, lab, admin_user):
    from app.api.routes.patch_remediation import _item_view

    make_policy(db, admin_user)
    host_a, _ = make_host(db, lab, "a")
    host_b, _ = make_host(db, lab, "b")
    result = stage_manual(db, admin_user, [host_a.id, host_b.id])
    assert len(result["plans"]) == 1
    item = next((i for i in result["items"] if i.system_id == host_a.id), None)
    assert item is not None
    item.waiting = {"code": "x", "message": "m", "approval_id": 5, "detail": "plan 9"}
    item.rationale = {**item.rationale, "approval_id": 5}
    db.flush()
    plan_id = result["plans"][0].id
    inside = _item_view(db, item, {host_a.id, host_b.id})
    assert inside["plan_id"] == plan_id and inside["waiting"]["approval_id"] == 5
    partial = _item_view(db, item, {host_a.id})  # the plan also covers host b
    assert partial["plan_id"] is None and partial["execution_id"] is None
    assert (
        "approval_id" not in partial["waiting"] and "detail" not in partial["waiting"]
    )
    assert "approval_id" not in partial["rationale"]
    seen = [
        p["item"]
        for p in rem.build_proposals(db, {host_a.id}, viewer_scope={host_a.id})
    ]
    assert seen and all(i["plan_id"] is None for i in seen)
    whole = rem.build_proposals(db, {host_a.id}, viewer_scope=None)
    assert whole[0]["item"]["plan_id"] == plan_id


def automatic_approved(db, lab, admin_user, maintainer, monkeypatch):
    make_policy(db, admin_user, approval=True)
    host, _ = make_host(db, lab, "a")
    make_rule(db, admin_user)
    rules.evaluate_rules(db, trigger="test")
    recon.reconcile(db)
    plan = db.query(PatchUpdatePlan).one()
    grant_plan_hosts(db, maintainer, plan)
    plans.record_approval_vote(
        db, plan.id, actor_user_id=maintainer.id, decision="approve"
    )
    rem.refresh_items(db)
    return host, plan


def test_why_waiting_reports_an_offline_host(
    db, lab, admin_user, maintainer_user, kev, transport, monkeypatch
):
    host, _plan = automatic_approved(db, lab, admin_user, maintainer_user, monkeypatch)
    db.query(SystemMetadata).filter_by(system_id=host.id).update(
        {"connection_status": "unreachable"}
    )
    recon.reconcile(db)
    out = rem.why_waiting(db, finding_for(db, host), scope=None)
    assert out["state"] == "host_offline" and out["resume"] == "automatic"
    assert out["next_action"]["code"] == "wait_for_host"
    assert transport.calls == []


def test_why_waiting_reports_lost_authority(
    db, lab, admin_user, maintainer_user, kev, transport, monkeypatch
):
    host, _plan = automatic_approved(db, lab, admin_user, maintainer_user, monkeypatch)
    admin_user.is_active = False
    db.flush()
    out = rem.why_waiting(db, finding_for(db, host), scope=None)
    assert out["state"] == "rule_authority" and out["resume"] == "operator"
    recon.reconcile(db)
    assert transport.calls == []


def test_why_waiting_reports_an_interrupted_dispatch(
    db, lab, admin_user, maintainer_user, kev, transport
):
    from tests.services.test_pra460_remediation_rules import stuck_execution

    host, _package, _execution, _run = stuck_execution(
        db, lab, admin_user, maintainer_user, kev, transport
    )
    item = db.query(PatchRemediationItem).one()
    rem.refresh_item(db, item)
    assert item.waiting["code"] == "interrupted"
    out = rem.why_waiting(db, finding_for(db, host), scope=None)
    assert out["state"] == "interrupted" and out["resume"] == "automatic"
    assert out["next_action"]["code"] == "recheck_inventory"


def test_why_waiting_reports_a_host_held_behind_the_canary(
    db, lab, admin_user, transport
):
    make_policy(db, admin_user)
    host_a, _ = make_host(db, lab, "a")
    host_b, _ = make_host(db, lab, "b")
    result = stage_manual(db, admin_user, [host_a.id, host_b.id])
    plan = result["plans"][0]
    db.query(PatchUpdatePlanHost).filter_by(
        plan_id=plan.id, system_id=host_b.id
    ).update({"wave_index": 1})
    db.flush()
    plans.approve_directly(db, plan.id, actor_user_id=admin_user.id)
    executions.start_execution(db, plan_id=plan.id, actor_user_id=admin_user.id)
    item_b = next((i for i in result["items"] if i.system_id == host_b.id), None)
    assert item_b is not None
    rem.refresh_item(db, item_b)
    assert item_b.waiting["code"] == "awaiting_canary"
    out = rem.why_waiting(db, finding_for(db, host_b), scope=None)
    assert out["state"] == "awaiting_canary" and out["resume"] == "automatic"
    hidden = rem.why_waiting(db, finding_for(db, host_b), scope={host_b.id})
    assert "earlier waves" in hidden["blocking_condition"]
    assert hidden["canary"] is None and hidden["plan"] is None
