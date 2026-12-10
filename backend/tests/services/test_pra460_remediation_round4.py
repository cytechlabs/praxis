"""PRA-460 - fourth review round regressions: fair scheduling of the reconcile
scans across passes, so items that cannot make progress never hold the front of
the line."""

from __future__ import annotations

from app.db.models import PatchRemediationItem, SystemMetadata
from app.services import patch_execution_dispatch_service as dispatch
from app.services import patch_execution_service as executions
from app.services import patch_remediation_reconcile_service as recon
from app.services import patch_remediation_service as rem
from app.services import patch_update_plan_service as plans
from tests.helpers.probe_session import (  # noqa: F401; pylint: disable=unused-import
    probes_on_the_fixture_connection,
)
from tests.services.test_pra460_remediation_review import (  # noqa: F401; pylint: disable=unused-import
    kev,
    lab,
    make_host,
    make_policy,
    quiet,
    stage_manual,
    transport,
)
from tests.services.test_pra460_remediation_round2 import (
    KERNEL_FIXED,
    kernel_run,
    settle_with,
)


def failed_attempt(db, lab, admin_user, transport, name):
    """A host whose install failed after the command was submitted."""
    host, package = make_host(db, lab, name)
    plan = stage_manual(db, admin_user, [host.id])["plans"][0]
    plans.approve_directly(db, plan.id, actor_user_id=admin_user.id)
    execution = executions.start_execution(
        db, plan_id=plan.id, actor_user_id=admin_user.id
    )
    db.commit()
    transport.result = dispatch.DispatchResult(exit_code=100, stderr="boom")
    dispatch.dispatch_next_batch(db, execution.id, actor_user_id=admin_user.id)
    item = db.query(PatchRemediationItem).filter_by(system_id=host.id).one()
    rem.refresh_item(db, item)
    assert item.status == rem.ITEM_FAILED
    assert rem.attempt_needs_evidence(db, item) is not None
    return host, package, item


def test_ten_stuck_items_do_not_starve_an_eleventh_eligible_partial_failure(
    db, lab, admin_user, kev, transport, monkeypatch
):
    make_policy(db, admin_user)
    asked = []
    monkeypatch.setattr(
        recon, "request_evidence", lambda _db, system_id: asked.append(system_id)
    )
    stuck = []
    # Five items whose host is offline: nothing can be collected or settled.
    for n in range(5):
        host, _package, item = failed_attempt(db, lab, admin_user, transport, f"off{n}")
        meta = db.query(SystemMetadata).filter_by(system_id=host.id).one()
        meta.connection_status = "disconnected"
        stuck.append(item)
    # Five kernel updates: the fixed package is on disk and the evidence is
    # fresh, but the running kernel is not proven, so each stays pending.
    for n in range(5):
        host, package, _ = kernel_run(
            db, lab, admin_user, transport, exit_code=100, name=f"kern{n}"
        )
        settle_with(db, host, package, KERNEL_FIXED)
        item = db.query(PatchRemediationItem).filter_by(system_id=host.id).one()
        rem.refresh_item(db, item)
        stuck.append(item)
    # The eleventh, with the highest id: fresh inventory shows a partial install.
    host, package, eligible = failed_attempt(db, lab, admin_user, transport, "late")
    settle_with(db, host, package, "2.36-9+deb12u2")
    db.commit()
    assert len(stuck) == 10 and eligible.id > max(i.id for i in stuck)

    report = recon.reconcile(db)

    db.refresh(eligible)
    assert report.get("reconciled_attempts") == 1, report
    assert eligible.verification["reconciled"] is True
    for item in stuck:
        db.refresh(item)
        assert not (item.verification or {}).get("reconciled"), item.id
        assert item.reconcile_checked_at is not None


def test_items_that_need_a_request_take_turns_across_passes(
    db, lab, admin_user, kev, transport, monkeypatch
):
    """More items need an evidence request than one pass may make. The ones the
    limit leaves out go first next pass, so every item is asked within two."""
    make_policy(db, admin_user)
    asked = []
    monkeypatch.setattr(
        recon, "request_evidence", lambda _db, system_id: asked.append(system_id)
    )
    hosts = []
    for n in range(recon.MAX_RECHECKS_PER_PASS + 1):
        host, _package, _item = failed_attempt(db, lab, admin_user, transport, f"q{n}")
        hosts.append(host.id)
    db.commit()

    recon.reconcile(db)
    assert len(asked) == recon.MAX_RECHECKS_PER_PASS
    assert hosts[-1] not in asked
    recon.reconcile(db)
    assert hosts[-1] in asked[recon.MAX_RECHECKS_PER_PASS :]
    assert set(asked) == set(hosts)
