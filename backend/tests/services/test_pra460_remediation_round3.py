"""PRA-460 - third review round regressions.

Unattended provenance survives a rule that is disabled, deleted or set to
staging after the host was queried, the time is sampled again for every host at
the last check, a deferral never commits a running claim, and a failed or
partial kernel update stays pending until the running kernel is shown to be the
fixed one.
"""

from __future__ import annotations

from datetime import datetime, timedelta

from app.db.models import (
    PatchRemediationItem,
    PatchUpdateExecutionHost,
    PatchUpdateExecutionReboot,
)
from app.services import patch_execution_service as executions
from app.services import patch_remediation_reconcile_service as recon
from app.services import patch_remediation_rules_service as rules
from app.services import patch_remediation_service as rem
from tests.helpers.probe_session import (  # noqa: F401; pylint: disable=unused-import
    probes_on_the_fixture_connection,
)
from tests.services.test_pra460_remediation_review import (  # noqa: F401; pylint: disable=unused-import
    kev,
    lab,
    make_host,
    make_policy,
    make_rule,
    one_host_per_batch,
    quiet,
    transport,
)
from tests.services.test_pra460_remediation_round2 import (  # noqa: F401
    KERNEL_FIXED,
    kernel_run,
    settle_with,
)
from tests.services.test_pra460_remediation_rules import window

# -- the clock is sampled for every host ----------------------------------------------------


class Clock:
    """A clock that moves when the test says so, and is read once per call."""

    def __init__(self, start):
        self.now = start
        self.reads = 0

    def __call__(self):
        self.reads += 1
        return self.now


def test_the_window_closing_while_a_batch_runs_stops_the_next_host_naturally(
    db, lab, admin_user, kev, transport, monkeypatch
):
    start = datetime.utcnow().replace(hour=10, minute=0, second=0, microsecond=0)
    win = window(db, admin_user, now=start + timedelta(minutes=20), open_now=True)
    policy = make_policy(db, admin_user)
    policy.maintenance_window_id = win.id
    make_host(db, lab, "a")
    make_host(db, lab, "b")
    make_rule(db, admin_user)
    clock = Clock(start + timedelta(minutes=20))
    # The window is open until 10:50. The first install takes forty minutes of
    # the controllable clock, so the second host is reached after it closed.
    transport.on_install = lambda *_a: (
        setattr(clock, "now", clock.now + timedelta(minutes=40)) or transport.result
    )
    real = executions.start_execution
    monkeypatch.setattr(
        executions,
        "start_execution",
        lambda db, **kw: real(db, max_parallel_per_wave=2, **kw),
    )
    rules.evaluate_rules(db, trigger="test", now=clock.now)
    recon.reconcile(db, now=clock.now, clock=clock)
    runs = sorted(r.state for r in db.query(PatchUpdateExecutionHost))
    assert runs == ["pending", "succeeded"], runs
    assert len(transport.calls) == 1
    waiting = [i.waiting["code"] for i in db.query(PatchRemediationItem) if i.waiting]
    assert "window_closed" in waiting, waiting
    assert clock.reads >= 3, "the clock must be read again for each host"


# -- kernel ---------------------------------------------------------------------------------


def test_a_partial_kernel_update_stays_pending_until_the_fixed_kernel_runs(
    db, lab, admin_user, kev, transport
):
    host, package, facts = kernel_run(db, lab, admin_user, transport, exit_code=100)
    item = db.query(PatchRemediationItem).one()
    rem.refresh_item(db, item)
    assert item.status == rem.ITEM_FAILED
    run = db.query(PatchUpdateExecutionHost).one()
    # The fixed package is on disk but the running kernel was collected before
    # the attempt: unknown, so pending.
    settle_with(db, host, package, KERNEL_FIXED)
    recon.reconcile(db)
    db.refresh(item)
    assert {c["outcome"] for c in item.cves} == {rem.OUTCOME_PENDING}, item.cves
    assert item.verification["reconciled"] is False
    # Collected after the attempt, an older kernel still runs: reboot pending.
    facts.collected_at = datetime.utcnow() + timedelta(seconds=60)
    facts.reboot_required = True
    db.flush()
    recon.reconcile(db)
    db.refresh(item)
    assert {c["outcome"] for c in item.cves} == {rem.OUTCOME_REBOOT_PENDING}
    assert item.verification["reconciled"] is False
    assert item.status == rem.ITEM_FAILED
    # The host reboots into it and the kernel is collected again: the next
    # pass settles the item.
    after = datetime.utcnow() + timedelta(minutes=5)
    reboot = (
        db.query(PatchUpdateExecutionReboot).filter_by(execution_host_id=run.id).first()
    )
    if reboot is None:
        reboot = PatchUpdateExecutionReboot(
            execution_id=run.execution_id,
            execution_host_id=run.id,
            plan_id_snapshot=0,
            system_id_snapshot=host.id,
            wave_index=0,
            reboot_policy_snapshot="always",
            decision_code="policy_always",
        )
        db.add(reboot)
    reboot.state = "healthy"
    reboot.verified_at = after
    reboot.completed_at = after
    facts.collected_at = after + timedelta(minutes=1)
    facts.reboot_required = False
    db.flush()
    recon.reconcile(db)
    db.refresh(item)
    assert {c["outcome"] for c in item.cves} == {rem.OUTCOME_VERIFIED_FIXED}, item.cves
    assert item.verification["reconciled"] is True


# -- ordinary DNF: the resolution is validated, drift is rejected ----------------------------

from app.services import third_party_update_service as candidates  # noqa: E402

SNAPSHOT = {
    "architecture": "x86_64",
    "package_architecture": "x86_64",
    "package_manager": "rpm",
    "installed_version": "1.0-1.el9",
    "installed_epoch": 0,
    "offered_version": "1.0-2.el9",
    "offered_epoch": 0,
}
INSTALLED = "praxis-demo\tx86_64\t(none)\t1.0-1.el9\n"
TABLE = """Last metadata expiration check: 0:00:31 ago.
Dependencies resolved.
================================================================================
 Package            Architecture  Version             Repository           Size
================================================================================
Upgrading:
 praxis-demo        x86_64        {version}           praxis-local        5.9 k
{extra}
Transaction Summary
================================================================================
Upgrade  1 Package

Total size: 5.9 k
Operation aborted.
"""


def _live(offered_rows, table, locks=""):
    return candidates.evaluate_live(
        manager="rpm",
        name="praxis-demo",
        version="1.0-2.el9",
        snapshot=SNAPSHOT,
        outputs=[INSTALLED, locks, offered_rows, table],
    )


def _codes(blockers):
    return {b["code"] for b in blockers}


APPROVED_ONLY = "praxis-demo\tx86_64\t0:1.0-2.el9\tpraxis-local\n"
BOTH = APPROVED_ONLY + "praxis-demo\tx86_64\t0:1.0-3.el9\tpraxis-local\n"


def test_dnf_accepts_the_approved_revision_when_it_resolves_exactly():
    table = TABLE.format(version="1.0-2.el9", extra="")
    assert _live(APPROVED_ONLY, table) == []


def test_dnf_rejects_a_newer_candidate_that_appears_beside_the_approved_one():
    table = TABLE.format(version="1.0-2.el9", extra="")
    blockers = _live(BOTH, table)
    assert "candidate_changed" in _codes(blockers)
    assert any("1.0-3" in b["message"] for b in blockers)


def test_dnf_rejects_a_resolution_that_drifted_to_another_revision():
    table = TABLE.format(version="1.0-3.el9", extra="")
    blockers = _live(APPROVED_ONLY, table)
    assert "candidate_changed" in _codes(blockers)
    assert any("not the approved" in b["message"] for b in blockers)


def test_dnf_rejects_a_resolution_that_removes_something():
    extra = "Removing:\n other-pkg        x86_64        1.0-1.el9        @system        1 k\n"
    blockers = _live(APPROVED_ONLY, TABLE.format(version="1.0-2.el9", extra=extra))
    assert "candidate_changed" in _codes(blockers)
    assert any("remove" in b["message"] for b in blockers)


def test_dnf_fails_closed_when_the_resolution_cannot_be_read():
    assert "probe_failed" in _codes(_live(APPROVED_ONLY, "Operation aborted.\n"))
    assert "probe_failed" in _codes(_live(APPROVED_ONLY, ""))


def test_a_long_package_name_wraps_onto_its_own_line_in_the_table():
    text = (
        "Upgrading:\n"
        " a-very-long-package-name-that-wraps\n"
        "                     x86_64   1:2.0-3.el9   baseos   1 k\n"
        "\nTransaction Summary\n"
    )
    assert candidates.parse_dnf_resolution(text) == [
        ("upgrading", "a-very-long-package-name-that-wraps", "x86_64", "1:2.0-3.el9")
    ]


def test_the_dry_run_argv_carries_the_exact_epoch_version_and_architecture():
    argvs = candidates.live_argvs("rpm", "praxis-demo", SNAPSHOT)
    assert argvs[-1] == [
        "dnf",
        "--assumeno",
        "install",
        "praxis-demo-0:1.0-2.el9.x86_64",
    ]
    assert (
        candidates.live_argvs("rpm", "praxis-demo", {**SNAPSHOT, "offered_epoch": None})
        is None
    )
