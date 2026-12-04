"""PRA-407: the background reboot worker, the checks every send passes, recovery
after interruption, thresholds, concurrency and the per-host controls.

No test reaches a host: every transport is a fake.
"""

from __future__ import annotations

import json
from datetime import date, datetime, timedelta

import pytest

from app.db.access_models import AuditEvent
from app.db.models import (
    Distro,
    PatchPolicyHostBinding,
    PatchRebootWorkerStatus,
    PatchUpdateExecutionHost,
    PatchUpdateExecutionReboot,
)
from app.services import (
    patch_policy_service,
    patch_reboot_authority,
    patch_reboot_automation,
    patch_reboot_batch,
    patch_reboot_dispatch_service,
    patch_reboot_operator_service,
    patch_reboot_service,
    patch_reboot_settings,
    patch_reboot_verify_service,
    patch_update_plan_service,
    reboot_evidence_service,
)
from app.services.patch_reboot_operator_service import Operator
from app.services.patch_reboot_service import PatchUpdateRebootError
from tests.conftest import _make_user
from tests.helpers.reboots import (
    FakeHosts,
    completed_run,
    fake_ssh,
    make_hosts,
    make_window,
    still_running,
    window_schedule,
)


class _Interrupted(BaseException):
    """Stands for the process ending: nothing after it runs."""


def _row(db, row_id) -> PatchUpdateExecutionReboot:
    db.expire_all()
    return db.get(PatchUpdateExecutionReboot, row_id)


def _later(seconds: int):
    return lambda: datetime.utcnow() + timedelta(seconds=seconds)


def _work(db, fake, *, clock=datetime.utcnow, now=None):
    """One sweep whose handed-over rows are worked at once."""
    return patch_reboot_automation.sweep(
        db,
        lambda row_id: patch_reboot_automation.process_row(
            db, row_id, **fake.seams(clock)
        )
        or True,
        now=now or clock(),
    )


def _actions(db, row_id):
    return [
        e.action
        for e in db.query(AuditEvent)
        .filter(
            AuditEvent.target_kind == "patch_update_execution_reboot",
            AuditEvent.target_id == str(row_id),
        )
        .order_by(AuditEvent.id)
    ]


def _unbind(db, host):
    db.query(PatchPolicyHostBinding).filter(
        PatchPolicyHostBinding.system_id == host.id
    ).delete()
    db.commit()


@pytest.fixture
def operator(admin_user):
    return Operator(user_id=admin_user.id, username=admin_user.username)


def _setup(db, user, label, count=1, **kwargs):
    hosts = make_hosts(db, count, label=label)
    execution, rows, window, policy = completed_run(
        db, user, hosts, label=label, **kwargs
    )
    assert [r.state for r in rows] == ["scheduled"] * count
    return execution, [r.id for r in rows], window, policy


# ---------------------------------------------------------------------------
# Automatic workflow
# ---------------------------------------------------------------------------


def test_due_reboot_is_sent_and_verified_without_an_api_caller(db, admin_user):
    execution, [row_id], _, _ = _setup(db, admin_user, "auto")
    fake = FakeHosts()

    _work(db, fake)

    row = _row(db, row_id)
    assert row.state == "rebooting"
    assert len(fake.sent) == 1
    assert row.attempt_count == 1
    assert row.dispatch_details["trigger"] == "automatic"
    assert row.dispatch_details["authorized_by"] == admin_user.id

    # Inside the grace period nothing is asked.
    _work(db, fake)
    assert _row(db, row_id).verification_attempt_count == 0

    _work(db, fake, clock=_later(patch_reboot_settings.grace_seconds() + 5))
    row = _row(db, row_id)
    assert row.state == "healthy"
    assert row.verification_attempt_count == 1
    assert row.verification_details["trigger"] == "automatic"
    assert [h["event"] for h in row.history] == [
        "dispatch_claimed",
        "dispatch_accepted",
        "verification_passed",
    ]
    assert len(fake.sent) == 1


def test_reboot_scheduled_for_later_is_left_alone(db, admin_user):
    _, [row_id], _, _ = _setup(db, admin_user, "early", due=False)
    fake = FakeHosts()
    _work(db, fake)
    assert fake.sent == []
    assert _row(db, row_id).state == "scheduled"


def test_unanswered_verification_is_retried_until_the_deadline(db, admin_user):
    _, [row_id], _, _ = _setup(db, admin_user, "patient")
    fake = FakeHosts()
    _work(db, fake)
    fake.reachable = False

    first = patch_reboot_settings.grace_seconds() + 5
    _work(db, fake, clock=_later(first))
    row = _row(db, row_id)
    assert row.state == "rebooting"
    assert row.verification_details["pending"] is True
    assert row.next_verification_at > datetime.utcnow()

    # Not asked again before the retry time.
    _work(db, fake, clock=_later(first + 5))
    assert _row(db, row_id).verification_attempt_count == 1

    fake.reachable = True
    _work(db, fake, clock=_later(first + 60))
    assert _row(db, row_id).state == "healthy"


def test_host_that_never_returns_fails_at_the_deadline(db, admin_user):
    _, [row_id], _, _ = _setup(db, admin_user, "gone")
    fake = FakeHosts()
    _work(db, fake)
    fake.reachable = False
    _work(db, fake, clock=_later(patch_reboot_settings.timeout_seconds() + 5))
    row = _row(db, row_id)
    assert row.state == "failed"
    assert row.verification_details["reason"] == "reachability_failed"


def test_boot_that_began_after_the_send_proves_a_reboot():
    sent = datetime(2026, 1, 1, 12, 0, 0)

    def facts(uptime, at):
        return {
            "uptime_seconds": uptime,
            "kernel_version": "k",
            "collected_at": at.isoformat() + "Z",
        }

    # Up 30 seconds before the send; asked ten minutes later, up 540 seconds.
    pre = facts(30, sent)
    post = facts(540, sent + timedelta(minutes=10))
    evidence = patch_reboot_verify_service._evaluate_reboot_evidence(pre, post, sent)
    assert evidence["rebooted"] and evidence["reason"] == "boot_time_changed"
    assert not patch_reboot_verify_service.proves_not_rebooted(pre, post, sent_at=sent)

    same = facts(630, sent + timedelta(minutes=10))
    evidence = patch_reboot_verify_service._evaluate_reboot_evidence(pre, same, sent)
    assert not evidence["rebooted"]
    assert patch_reboot_verify_service.proves_not_rebooted(pre, same, sent_at=sent)


# ---------------------------------------------------------------------------
# Duplicate prevention and interruption
# ---------------------------------------------------------------------------


def test_a_row_claimed_by_another_process_is_neither_sent_nor_verified(db, admin_user):
    _, [row_id], _, _ = _setup(db, admin_user, "claimed")
    fake = FakeHosts()
    with patch_reboot_service.claim_reboot_row(row_id) as held:
        assert held
        patch_reboot_automation.process_row(db, row_id, **fake.seams())
    assert fake.sent == []

    _work(db, fake)
    with patch_reboot_service.claim_reboot_row(row_id) as held:
        patch_reboot_automation.process_row(db, row_id, **fake.seams(_later(120)))
    row = _row(db, row_id)
    assert row.state == "rebooting" and row.verification_attempt_count == 0


def test_a_second_worker_arriving_mid_send_sends_nothing(db, admin_user):
    _, [row_id], _, _ = _setup(db, admin_user, "midsend")
    fake = FakeHosts()
    real = fake.dispatch

    def dispatch(system, cmd):
        seams = fake.seams(_later(3600))
        patch_reboot_automation.process_row(db, row_id, **seams)
        return real(system, cmd)

    patch_reboot_automation.process_row(
        db, row_id, **{**fake.seams(), "dispatch_callable": dispatch}
    )
    assert len(fake.sent) == 1
    assert _row(db, row_id).verification_attempt_count == 0


def test_stop_between_claim_and_result_is_never_resent(db, admin_user):
    _, [row_id], _, _ = _setup(db, admin_user, "crash")
    fake = FakeHosts()

    def dies(_system, _cmd):
        raise _Interrupted()

    with pytest.raises(_Interrupted):
        patch_reboot_automation.process_row(
            db, row_id, **{**fake.seams(), "dispatch_callable": dies}
        )
    db.rollback()
    row = _row(db, row_id)
    assert row.state == "rebooting"
    assert row.started_at is not None and row.exit_signal_kind is None

    # The host did not reboot: it is asked until the deadline, never resent.
    _work(db, fake, clock=_later(patch_reboot_settings.grace_seconds() + 5))
    assert _row(db, row_id).state == "rebooting"
    _work(db, fake, clock=_later(patch_reboot_settings.timeout_seconds() + 5))
    row = _row(db, row_id)
    assert row.state == "failed"
    assert row.verification_details["reason"] == "no_reboot_evidence"
    assert row.verification_details["dispatch_result"] == "not_recorded"
    assert fake.sent == []


def test_stop_after_the_command_left_is_proven_from_the_host(db, admin_user):
    _, [row_id], _, _ = _setup(db, admin_user, "crashsent")
    fake = FakeHosts()

    def sends_then_dies(system, cmd):
        fake.dispatch(system, cmd)
        raise _Interrupted()

    with pytest.raises(_Interrupted):
        patch_reboot_automation.process_row(
            db, row_id, **{**fake.seams(), "dispatch_callable": sends_then_dies}
        )
    db.rollback()
    _work(db, fake, clock=_later(patch_reboot_settings.grace_seconds() + 5))
    row = _row(db, row_id)
    assert row.state == "healthy"
    assert row.verification_details["dispatch_result"] == "not_recorded"
    assert len(fake.sent) == 1
    # No send event exists, so the verdict carries who the send was for.
    context = json.loads(
        _audit_context(
            db, "patch_update_execution_reboot.verification_passed", row_id
        ).context_json
    )
    assert context["dispatch_result"] == "not_recorded"
    assert context["send"] == {"trigger": "automatic", "authorized_by": admin_user.id}


def test_stop_during_verification_is_released_by_the_next_sweep(db, admin_user):
    _, [row_id], _, _ = _setup(db, admin_user, "crashverify")
    fake = FakeHosts()
    _work(db, fake)

    def dies(_system, _pre):
        raise _Interrupted()

    later = _later(patch_reboot_settings.grace_seconds() + 5)
    with pytest.raises(_Interrupted):
        patch_reboot_automation.process_row(
            db, row_id, **{**fake.seams(later), "health_check_callable": dies}
        )
    db.rollback()
    assert _row(db, row_id).state == "verifying"

    report = _work(db, fake, clock=later)
    assert report["released_claims"] == 1
    assert _row(db, row_id).state == "healthy"
    assert len(fake.sent) == 1


def test_send_with_no_result_from_an_automatic_reboot_waits_for_the_host(
    db, admin_user
):
    _, [row_id], _, _ = _setup(db, admin_user, "timeout")
    fake = FakeHosts()
    fake.signal = "timeout"
    _work(db, fake)
    assert _row(db, row_id).state == "rebooting"


# ---------------------------------------------------------------------------
# Authority: windows, policy, approval, run state, person
# ---------------------------------------------------------------------------


def _held_code(db, row_id):
    return (_row(db, row_id).decision_details.get("dispatch_hold") or {}).get("code")


def test_closed_window_sends_nothing_and_moves_to_the_next_opening(db, admin_user):
    _, [row_id], window, _ = _setup(db, admin_user, "closed")
    fake = FakeHosts()
    later = datetime.utcnow() + timedelta(hours=6)
    _work(db, fake, clock=lambda: later)
    row = _row(db, row_id)
    assert fake.sent == []
    assert row.state == "scheduled"
    assert _held_code(db, row_id) == "reboot_window_closed"
    assert row.scheduled_for_at == patch_reboot_service.next_window_start(
        window, now=later
    )
    assert row.history[-1]["event"] == "moved_to_next_window"


def test_window_closing_between_the_claim_and_the_command_is_honored(
    db, admin_user, monkeypatch
):
    _, [row_id], _, _ = _setup(db, admin_user, "boundary")
    fake = FakeHosts()
    shut = []
    original = patch_reboot_authority.window_gate

    def gate(*args):
        # Everything up to the claim saw an open window; it is shut by the time
        # the command would leave.
        judge = original(*args)
        shut.append(True)
        return judge

    monkeypatch.setattr(patch_reboot_authority, "window_gate", gate)
    patch_reboot_automation.process_row(
        db,
        row_id,
        **{
            **fake.seams(),
            "clock": lambda: datetime.utcnow() + timedelta(hours=3 if shut else 0),
        },
    )
    row = _row(db, row_id)
    assert fake.sent == []
    assert row.state == "scheduled"
    assert row.started_at is None and row.attempt_count == 0


def test_window_edited_after_the_run_started_holds_the_reboot(db, admin_user):
    _, [row_id], window, _ = _setup(db, admin_user, "edited")
    schedule = window_schedule(open_now=True)
    schedule["day_of_week"] = [0, 1, 2, 3, 4, 5, 6, 6]
    window.schedule = json.dumps(schedule)
    db.commit()
    fake = FakeHosts()
    _work(db, fake)
    assert fake.sent == []
    assert _held_code(db, row_id) == "reboot_window_changed"


@pytest.mark.parametrize(
    "change,code",
    [
        ("policy", "reboot_policy_changed"),
        ("superseded", "plan_withdrawn"),
        ("person", "actor_authority"),
        ("decision", "reboot_decision_invalid"),
        ("approval", "plan_approval_missing"),
    ],
)
def test_changed_authority_holds_the_reboot(db, admin_user, change, code):
    execution, [row_id], _, policy = _setup(db, admin_user, f"auth-{change}")
    plan = patch_update_plan_service.get_plan(db, execution.plan_id)
    if change == "policy":
        patch_policy_service.update_policy(
            db, policy.id, {"reboot_policy": "never"}, actor_user_id=admin_user.id
        )
    elif change == "superseded":
        plan.state = "superseded"
    elif change == "person":
        admin_user.is_active = False
    elif change == "decision":
        _row(db, row_id).decision_code = "policy_never"
    else:
        plan.policy_snapshot = {**plan.policy_snapshot, "requires_approval": True}
    db.commit()
    fake = FakeHosts()
    _work(db, fake)
    assert fake.sent == []
    assert _held_code(db, row_id) == code


def test_worker_leaves_to_an_operator_what_an_operator_may_send(
    db, admin_user, operator
):
    execution, [row_id], _, _ = _setup(db, admin_user, "manual-canceled")
    execution.state = "canceled"
    db.commit()
    fake = FakeHosts()
    _work(db, fake)
    assert fake.sent == []
    assert _held_code(db, row_id) == "execution_canceled"

    result = patch_reboot_operator_service.dispatch_now(
        db,
        execution.id,
        row_id,
        operator,
        reason="checked by hand",
        dispatch_callable=fake.dispatch,
        facts_callable=fake.facts,
    )
    assert result.hold is None and result.state == "rebooting"
    assert len(fake.sent) == 1


def test_host_without_facts_is_not_rebooted(db, admin_user):
    _, [row_id], _, _ = _setup(db, admin_user, "nofacts")
    fake = FakeHosts()
    fake.collectable = False
    _work(db, fake)
    assert fake.sent == []
    assert _held_code(db, row_id) == "reboot_baseline_unavailable"


@pytest.mark.parametrize(
    "answer,state,decision",
    [
        ("false", "not_required", "fact_not_required"),
        ("unsupported", "pending", "reboot_evidence_unknown"),
        ("true", "rebooting", "host_fact_reboot_required"),
    ],
)
def test_stale_evidence_is_asked_again_before_the_send(
    db, admin_user, answer, state, decision
):
    def runner(value):
        return lambda _system, _argv: {
            "exit_code": 0,
            "stdout": f"PRAXIS_REBOOT_PROBE={value}",
        }

    _, [row_id], _, _ = _setup(
        db,
        admin_user,
        f"stale-{answer}",
        reboot_policy="if_required",
        evidence_runner=runner("true"),
    )
    row = _row(db, row_id)
    details = dict(row.decision_details)
    block = dict(details["reboot_evidence"])
    old = datetime.utcnow() - timedelta(
        seconds=reboot_evidence_service.MAX_EVIDENCE_AGE_SECONDS + 60
    )
    block["collected_at"] = old.isoformat() + "Z"
    details["reboot_evidence"] = block
    row.decision_details = details
    db.commit()

    fake = FakeHosts()
    patch_reboot_automation.process_row(
        db, row_id, **fake.seams(), evidence_runner=runner(answer)
    )
    row = _row(db, row_id)
    assert (row.state, row.decision_code) == (state, decision)
    assert len(fake.sent) == (1 if answer == "true" else 0)


# ---------------------------------------------------------------------------
# Concurrency and thresholds
# ---------------------------------------------------------------------------


def test_unverified_reboots_count_against_the_run_limit(db, admin_user):
    _, row_ids, _, _ = _setup(db, admin_user, "bound", count=3, max_parallel=1)
    fake = FakeHosts()
    _work(db, fake)
    states = sorted(_row(db, r).state for r in row_ids)
    assert states == ["rebooting", "scheduled", "scheduled"]
    assert len(fake.sent) == 1

    # Nothing more leaves while that one is unverified.
    _work(db, fake, clock=_later(patch_reboot_settings.grace_seconds() - 20))
    assert len(fake.sent) == 1

    # Verifying it frees the room for the next.
    _work(db, fake, clock=_later(patch_reboot_settings.HOLD_RETRY_SECONDS + 65))
    states = sorted(_row(db, r).state for r in row_ids)
    assert states == ["healthy", "rebooting", "scheduled"]
    assert len(fake.sent) == 2


def test_a_host_with_an_unverified_reboot_is_not_sent_another(db, admin_user):
    hosts = make_hosts(db, 1, label="twice")
    _, [first], window, _ = completed_run(db, admin_user, hosts, label="twice-a")
    fake = FakeHosts()
    patch_reboot_automation.process_row(db, first.id, **fake.seams())
    _unbind(db, hosts[0])
    _, [second], _, _ = completed_run(
        db, admin_user, hosts, label="twice-b", window=window
    )
    patch_reboot_automation.process_row(db, second.id, **fake.seams())
    assert len(fake.sent) == 1
    assert _held_code(db, second.id) == "host_reboot_in_progress"


def test_threshold_pauses_the_batch_until_an_operator_resumes(db, admin_user, operator):
    execution, row_ids, _, _ = _setup(
        db, admin_user, "thresh", count=3, max_parallel=1, threshold=0
    )
    fake = FakeHosts()
    fake.signal, fake.exit_code, fake.reboots = "non_zero", 1, False
    _work(db, fake)
    control = patch_reboot_batch.control_for(db, execution.id)
    assert (control.state, control.source) == ("paused", "threshold")
    assert len(fake.sent) == 1

    fake.signal, fake.exit_code, fake.reboots = "exit_zero", 0, True
    _work(db, fake, clock=_later(600))
    assert len(fake.sent) == 1
    summary = patch_reboot_dispatch_service.dispatch_due_reboots(
        db,
        execution.id,
        actor_user_id=admin_user.id,
        **{
            "dispatch_callable": fake.dispatch,
            "facts_callable": fake.facts,
        },
    )
    assert summary.dispatched_count == 0
    assert summary.pause_reason == "reboot_failure_threshold_exceeded"

    patch_reboot_batch.resume(
        db,
        execution.id,
        reason="failure understood",
        actor_user_id=operator.user_id,
        actor_username=operator.username,
    )
    _work(db, fake, clock=_later(1200))
    assert len(fake.sent) == 2
    assert patch_reboot_batch.control_for(db, execution.id).state == "active"


def test_verification_failures_also_pause_the_batch(db, admin_user):
    execution, row_ids, _, _ = _setup(
        db, admin_user, "vthresh", count=2, max_parallel=1, threshold=0
    )
    fake = FakeHosts()
    fake.reboots = False
    _work(db, fake)
    _work(db, fake, clock=_later(patch_reboot_settings.timeout_seconds() + 5))
    assert patch_reboot_batch.control_for(db, execution.id).state == "paused"
    assert len(fake.sent) == 1


# ---------------------------------------------------------------------------
# Operator controls
# ---------------------------------------------------------------------------


def _audit_context(db, action, row_id):
    event = (
        db.query(AuditEvent)
        .filter(AuditEvent.action == action, AuditEvent.target_id == str(row_id))
        .order_by(AuditEvent.id.desc())
        .first()
    )
    assert event is not None, action
    return event


def test_skip_records_who_why_and_survives_a_reconcile(db, admin_user, operator):
    execution, [row_id], _, _ = _setup(db, admin_user, "skip")
    patch_reboot_operator_service.skip(
        db, execution.id, row_id, operator, reason="host being retired"
    )
    patch_reboot_service.reconcile_reboot_queue(db, execution.id)
    row = _row(db, row_id)
    assert (row.state, row.decision_code) == ("skipped", "operator_skipped")
    event = _audit_context(
        db, "patch_update_execution_reboot.skipped_by_operator", row_id
    )
    assert event.actor_user_id == admin_user.id
    assert event.target_system_id == row.system_id_snapshot
    context = json.loads(event.context_json)
    assert context["reason"] == "host being retired"
    assert context["old_state"] == "scheduled"
    assert context["new_state"] == "skipped"
    assert context["at"].endswith("Z")
    assert row.history[-1]["actor_user_id"] == admin_user.id
    with pytest.raises(PatchUpdateRebootError):
        patch_reboot_operator_service.skip(
            db, execution.id, row_id, operator, reason="again"
        )


def test_reschedule_stays_inside_the_window_and_survives_a_reconcile(
    db, admin_user, operator
):
    execution, [row_id], _, _ = _setup(db, admin_user, "resched")
    with pytest.raises(PatchUpdateRebootError, match="not open"):
        patch_reboot_operator_service.reschedule(
            db,
            execution.id,
            row_id,
            operator,
            reason="r",
            scheduled_for_at=datetime.utcnow() + timedelta(hours=6),
        )
    with pytest.raises(PatchUpdateRebootError, match="future"):
        patch_reboot_operator_service.reschedule(
            db,
            execution.id,
            row_id,
            operator,
            reason="r",
            scheduled_for_at=datetime.utcnow() - timedelta(minutes=1),
        )
    target = (datetime.utcnow() + timedelta(minutes=30)).replace(microsecond=0)
    patch_reboot_operator_service.reschedule(
        db, execution.id, row_id, operator, reason="r", scheduled_for_at=target
    )
    patch_reboot_service.reconcile_reboot_queue(db, execution.id)
    row = _row(db, row_id)
    assert (row.state, row.scheduled_for_at) == ("scheduled", target)


def test_send_now_still_needs_an_open_window(db, admin_user, operator):
    execution, [row_id], window, _ = _setup(db, admin_user, "now-closed")
    fake = FakeHosts()
    result = patch_reboot_operator_service.dispatch_now(
        db,
        execution.id,
        row_id,
        operator,
        reason="urgent",
        clock=_later(6 * 3600),
        dispatch_callable=fake.dispatch,
        facts_callable=fake.facts,
    )
    assert result.hold["code"] == "reboot_window_closed"
    assert fake.sent == []
    assert "patch_update_execution_reboot.send_requested" in _actions(db, row_id)


def _failed_unproven(db, admin_user, label):
    execution, [row_id], _, _ = _setup(db, admin_user, label)
    fake = FakeHosts()
    fake.reboots = False
    _work(db, fake)
    _work(db, fake, clock=_later(patch_reboot_settings.timeout_seconds() + 5))
    assert _row(db, row_id).state == "failed"
    return execution, row_id, fake


def test_reset_needs_proof_that_the_host_never_rebooted(db, admin_user, operator):
    execution, row_id, fake = _failed_unproven(db, admin_user, "reset")
    after = datetime.utcnow() + timedelta(hours=1)
    kwargs = {"reason": "sudo fixed"}

    with pytest.raises(PatchUpdateRebootError, match="may still happen"):
        patch_reboot_operator_service.reset(
            db, execution.id, row_id, operator, facts_callable=fake.facts, **kwargs
        )
    fake.collectable = False
    with pytest.raises(PatchUpdateRebootError, match="could not be collected"):
        patch_reboot_operator_service.reset(
            db,
            execution.id,
            row_id,
            operator,
            now=after,
            facts_callable=fake.facts,
            **kwargs,
        )
    fake.collectable = True
    host = _row(db, row_id).system_id_snapshot
    old_boot = fake.boots[host]
    fake.boots[host] = datetime.utcnow()
    with pytest.raises(PatchUpdateRebootError, match="does not show"):
        patch_reboot_operator_service.reset(
            db,
            execution.id,
            row_id,
            operator,
            now=after,
            facts_callable=lambda d, s: fake.facts(d, s, now=after),
            **kwargs,
        )
    fake.boots[host] = old_boot
    # Move the send back instead of the clock, so the new schedule is current.
    row = _row(db, row_id)
    row.started_at = row.started_at - timedelta(hours=1)
    details = dict(row.dispatch_details)
    pre = dict(details["pre_reboot_facts"])
    pre["uptime_seconds"] -= 3600
    pre["collected_at"] = (row.started_at).isoformat() + "Z"
    details["pre_reboot_facts"] = pre
    row.dispatch_details = details
    db.commit()
    patch_reboot_operator_service.reset(
        db, execution.id, row_id, operator, facts_callable=fake.facts, **kwargs
    )
    row = _row(db, row_id)
    assert row.state == "scheduled" and row.started_at is None
    assert row.attempt_count == 1
    assert row.history[-1]["details"]["previous_attempt"]["verification_reason"]
    fake.reboots = True
    _work(db, fake)
    assert _row(db, row_id).attempt_count == 2


def test_retry_verification_reads_the_host_and_sends_nothing(db, admin_user, operator):
    execution, row_id, fake = _failed_unproven(db, admin_user, "reverify")
    host = _row(db, row_id).system_id_snapshot
    fake.boots[host] = datetime.utcnow() + timedelta(seconds=1)
    patch_reboot_operator_service.retry_verification(
        db, execution.id, row_id, operator, reason="rebooted late"
    )
    assert _row(db, row_id).state == "rebooting"
    _work(db, fake, clock=_later(5000))
    assert _row(db, row_id).state == "healthy"
    assert len(fake.sent) == 1


def test_acknowledging_a_failure_keeps_it_failed_and_the_gate_closed(
    db, admin_user, operator
):
    execution, row_id, _ = _failed_unproven(db, admin_user, "ack")
    patch_reboot_operator_service.acknowledge(
        db, execution.id, row_id, operator, reason="vendor case open"
    )
    row = _row(db, row_id)
    assert row.state == "failed"
    assert row.decision_details["acknowledgement"]["reason"] == "vendor case open"
    gate = patch_reboot_service.is_wave_blocked_by_reboot_gate(
        db, execution.id, row.wave_index + 1
    )
    assert gate["reason"] == "prior_wave_reboot_failures"


def test_canceled_batch_drops_unsent_reboots_and_holds_later_waves(
    db, admin_user, operator
):
    execution, row_ids, _, _ = _setup(db, admin_user, "cancel", count=2)
    fake = FakeHosts()
    patch_reboot_batch.pause(
        db,
        execution.id,
        reason="hold",
        actor_user_id=operator.user_id,
        actor_username=operator.username,
    )
    _work(db, fake)
    assert fake.sent == []
    patch_reboot_batch.cancel(
        db,
        execution.id,
        reason="change withdrawn",
        actor_user_id=operator.user_id,
        actor_username=operator.username,
    )
    patch_reboot_service.reconcile_reboot_queue(db, execution.id)
    rows = [_row(db, r) for r in row_ids]
    assert {(r.state, r.decision_code) for r in rows} == {
        ("skipped", "operator_canceled")
    }
    gate = patch_reboot_service.is_wave_blocked_by_reboot_gate(
        db, execution.id, rows[0].wave_index + 1
    )
    assert gate["reason"] == "prior_wave_reboots_canceled"
    with pytest.raises(PatchUpdateRebootError):
        patch_reboot_batch.resume(
            db,
            execution.id,
            reason="x",
            actor_user_id=operator.user_id,
            actor_username=operator.username,
        )
    assert _work(db, fake)["handed_over"] == 0 and fake.sent == []


# ---------------------------------------------------------------------------
# What the approval covers
# ---------------------------------------------------------------------------


def _send_every_way(db, execution, row_id, operator):
    """Try the worker, Send now and Send due reboots, and return what each held
    on. Nothing may leave."""
    fake = FakeHosts()
    seams = {"dispatch_callable": fake.dispatch, "facts_callable": fake.facts}
    _work(db, fake)
    held = [_held_code(db, row_id)]
    result = patch_reboot_operator_service.dispatch_now(
        db, execution.id, row_id, operator, reason="by hand", **seams
    )
    held.append(result.hold["code"])
    row = _row(db, row_id)
    row.scheduled_for_at = datetime.utcnow() - timedelta(seconds=30)
    db.commit()
    summary = patch_reboot_dispatch_service.dispatch_due_reboots(
        db, execution.id, actor_user_id=operator.user_id, **seams
    )
    held.append(summary.pause_reason)
    assert fake.sent == []
    assert _row(db, row_id).started_at is None
    return held


def _widen(db, window):
    schedule = json.loads(window.schedule)
    schedule["start_time"], schedule["end_time"] = "00:00", "23:59"
    window.schedule = json.dumps(schedule)
    db.commit()


def test_approval_binds_the_reboot_window_of_an_ordinary_plan(db, admin_user):
    execution, [row_id], window, _ = _setup(db, admin_user, "bound-window")
    plan = patch_update_plan_service.get_plan(db, execution.plan_id)
    assert plan.approval_reboot_window == (
        patch_reboot_authority.window_to_approve(db, plan)
    )
    assert plan.approval_reboot_window["id"] == window.id
    assert _row(db, row_id).reboot_window_id_snapshot == window.id


def test_window_widened_between_approval_and_start_needs_a_new_approval(
    db, admin_user, operator
):
    hosts = make_hosts(db, 1, label="widened")
    window = make_window(db, admin_user, "widened-window")
    execution, [row], _, _ = completed_run(
        db,
        admin_user,
        hosts,
        label="widened",
        window=window,
        after_approval=lambda _plan: _widen(db, window),
    )
    assert _send_every_way(db, execution, row.id, operator) == (
        ["reboot_window_changed"] * 3
    )


def test_another_window_chosen_after_approval_needs_a_new_approval(
    db, admin_user, operator
):
    hosts = make_hosts(db, 1, label="swapped")
    other = make_window(db, admin_user, "swapped-other")
    execution, [row], _, _ = completed_run(
        db,
        admin_user,
        hosts,
        label="swapped",
        after_approval=lambda plan: patch_update_plan_service.schedule_plan(
            db,
            plan.id,
            actor_user_id=admin_user.id,
            scheduled_start_at=datetime.utcnow() - timedelta(minutes=1),
            reboot_window_id=other.id,
        ),
    )
    assert row.reboot_window_id_snapshot == other.id
    assert _send_every_way(db, execution, row.id, operator) == (
        ["reboot_window_unapproved"] * 3
    )


@pytest.mark.parametrize("record", [None, {}, {"id": "same"}])
def test_a_plan_without_a_complete_window_record_is_never_sent(
    db, admin_user, operator, record
):
    execution, [row_id], window, _ = _setup(db, admin_user, "legacy-window")
    plan = patch_update_plan_service.get_plan(db, execution.plan_id)
    plan.approval_reboot_window = {"id": window.id} if record else record
    # A window recorded when a run started is not an approval of it.
    execution.execution_config_snapshot = {
        **execution.execution_config_snapshot,
        "reboot_window": patch_reboot_authority.window_to_approve(db, plan),
    }
    db.commit()
    assert _send_every_way(db, execution, row_id, operator) == (
        ["reboot_window_unapproved"] * 3
    )


@pytest.mark.parametrize("edited", [False, True])
def test_a_voted_approval_covers_the_window_it_was_asked_for(
    db, admin_user, seed_roles, operator, edited
):
    voter = _make_user(db, seed_roles, "rebootvoter", ["admin"])
    label = f"voted-{int(edited)}"
    hosts = make_hosts(db, 1, label=label)
    window = make_window(db, admin_user, f"{label}-window")

    def approve(plan):
        patch_update_plan_service.request_approval(
            db, plan.id, actor_user_id=admin_user.id
        )
        if edited:
            _widen(db, window)
        patch_update_plan_service.record_approval_vote(
            db, plan.id, actor_user_id=voter.id, decision="approve"
        )

    execution, [row], _, _ = completed_run(
        db, admin_user, hosts, label=label, window=window, approve=approve
    )
    if edited:
        assert _send_every_way(db, execution, row.id, operator) == (
            ["reboot_window_changed"] * 3
        )
        return
    fake = FakeHosts()
    _work(db, fake)
    assert len(fake.sent) == 1


# ---------------------------------------------------------------------------
# Accepted failures
# ---------------------------------------------------------------------------


def _resume(db, execution, operator):
    patch_reboot_batch.resume(
        db,
        execution.id,
        reason="failure understood",
        actor_user_id=operator.user_id,
        actor_username=operator.username,
    )


def _batch_state(db, execution):
    return patch_reboot_batch.state_of(patch_reboot_batch.control_for(db, execution.id))


def test_a_refused_resend_of_an_accepted_failure_pauses_again(db, admin_user, operator):
    execution, [row_id], _, _ = _setup(db, admin_user, "resend", threshold=0)
    fake = FakeHosts()
    fake.signal, fake.exit_code, fake.reboots = "non_zero", 1, False
    _work(db, fake)
    assert _batch_state(db, execution) == "paused"
    _resume(db, execution, operator)
    assert _batch_state(db, execution) == "active"

    patch_reboot_operator_service.reset(
        db,
        execution.id,
        row_id,
        operator,
        reason="try again",
        facts_callable=fake.facts,
    )
    _work(db, fake, clock=_later(5))
    row = _row(db, row_id)
    assert (row.state, row.attempt_count) == ("failed", 2)
    assert _batch_state(db, execution) == "paused"


def test_a_failed_verification_retry_of_an_accepted_failure_pauses_again(
    db, admin_user, operator
):
    execution, [row_id], _, _ = _setup(db, admin_user, "reretry", threshold=0)
    fake = FakeHosts()
    fake.reboots = False
    _work(db, fake)
    _work(db, fake, clock=_later(patch_reboot_settings.timeout_seconds() + 5))
    assert _batch_state(db, execution) == "paused"
    _resume(db, execution, operator)
    # The accepted verdict alone does not pause the batch again.
    row = _row(db, row_id)
    assert patch_reboot_batch.threshold_breach(db, row.execution) is None

    patch_reboot_operator_service.retry_verification(
        db, execution.id, row_id, operator, reason="check again"
    )
    assert _batch_state(db, execution) == "active"
    _work(db, fake, clock=_later(3 * patch_reboot_settings.timeout_seconds()))
    assert _row(db, row_id).state == "failed"
    assert _batch_state(db, execution) == "paused"


# ---------------------------------------------------------------------------
# Stored evidence
# ---------------------------------------------------------------------------


def _answer(value):
    return lambda _system, _argv: {
        "exit_code": 0,
        "stdout": f"PRAXIS_REBOOT_PROBE={value}",
    }


_INCONSISTENT = {
    "other-source": {"source": reboot_evidence_service.SOURCE_RPM_NEEDS_RESTARTING},
    "no-source": {"source": reboot_evidence_service.SOURCE_NONE},
    "no-family": {"family": None},
    "unknown-family": {"family": "unknown"},
    "other-family": {
        "family": "rpm",
        "source": reboot_evidence_service.SOURCE_RPM_NEEDS_RESTARTING,
    },
    "failed-probe": {"outcome": "probe_failed"},
    "no-value": {"value": None},
    "text-value": {"value": "true"},
    "future": {"collected_at": "2999-01-01T00:00:00Z"},
    "undated": {"collected_at": None},
    "failed-status": {"exit_code": 1},
    "no-status": {"exit_code": None},
}


def _tamper(db, row_id, changes):
    row = _row(db, row_id)
    details = dict(row.decision_details)
    details["reboot_evidence"] = {**details["reboot_evidence"], **changes}
    row.decision_details = details
    db.commit()


@pytest.mark.parametrize("name", sorted(_INCONSISTENT))
def test_inconsistent_stored_evidence_is_asked_again_and_fails_closed(
    db, admin_user, name
):
    _, [row_id], _, _ = _setup(
        db,
        admin_user,
        f"ev-{name}",
        reboot_policy="if_required",
        evidence_runner=_answer("true"),
    )
    _tamper(db, row_id, _INCONSISTENT[name])
    asked = []

    def unreachable(system, _argv):
        asked.append(system.id)
        return {"outcome": "transport_error", "exit_code": None}

    fake = FakeHosts()
    patch_reboot_automation.process_row(
        db, row_id, **fake.seams(), evidence_runner=unreachable
    )
    row = _row(db, row_id)
    assert len(asked) == 1 and fake.sent == []
    assert (row.state, row.decision_code) == ("pending", "reboot_evidence_unknown")


def test_consistent_fresh_evidence_is_used_as_it_is(db, admin_user):
    _, [row_id], _, _ = _setup(
        db,
        admin_user,
        "ev-good",
        reboot_policy="if_required",
        evidence_runner=_answer("true"),
    )

    def unasked(_system, _argv):
        raise AssertionError("the stored answer should stand")

    fake = FakeHosts()
    patch_reboot_automation.process_row(
        db, row_id, **fake.seams(), evidence_runner=unasked
    )
    assert len(fake.sent) == 1


def test_reconcile_observes_inconsistent_evidence_again(db, admin_user):
    execution, [row_id], _, _ = _setup(
        db,
        admin_user,
        "ev-reconcile",
        reboot_policy="if_required",
        evidence_runner=_answer("true"),
    )
    _tamper(db, row_id, _INCONSISTENT["other-source"])
    patch_reboot_service.reconcile_reboot_queue(
        db, execution.id, evidence_runner=_answer("false")
    )
    assert _row(db, row_id).decision_code == "fact_not_required"


_ANSWERS = [
    ("deb", True, 0, True),
    ("deb", False, 0, True),
    ("deb", True, 1, False),
    ("deb", False, 1, False),
    ("deb", True, None, False),
    ("rpm", True, 1, True),
    ("rpm", False, 0, True),
    ("rpm", True, 0, False),
    ("rpm", False, 1, False),
    ("rpm", True, 2, False),
    ("rpm", False, None, False),
]


@pytest.mark.parametrize("family,value,exit_code,usable", _ANSWERS)
def test_a_stored_answer_needs_the_exit_status_that_goes_with_it(
    family, value, exit_code, usable
):
    now = datetime.utcnow()
    stored = reboot_evidence_service.RebootEvidence(
        value=value,
        source=reboot_evidence_service.source_for_family(family),
        outcome=reboot_evidence_service.OUTCOME_SUCCESS,
        collected_at=now,
        family=family,
        exit_code=exit_code,
    )
    assert reboot_evidence_service.is_reusable(stored, family=family, now=now) is usable


@pytest.mark.parametrize(
    "family,token",
    [("deb", "true"), ("deb", "false"), ("rpm", "rc:0"), ("rpm", "rc:1")],
)
def test_every_answer_the_probe_parser_records_can_be_reused(family, token):
    now = datetime.utcnow()
    parsed = reboot_evidence_service.parse_probe_result(
        family=family,
        exit_code=0,
        stdout=f"PRAXIS_REBOOT_PROBE={token}",
        stderr="",
        now=now,
    )
    stored = reboot_evidence_service.evidence_from_dict(parsed.to_dict())
    assert reboot_evidence_service.is_reusable(stored, family=family, now=now)


def _rpm_run(db, user, label, answer):
    hosts = make_hosts(db, 1, label=label)
    distro = Distro(
        name=f"Rocky-{label}",
        version="9",
        release_date=date(2022, 7, 14),
        end_of_life_date=date(2032, 5, 31),
    )
    db.add(distro)
    db.flush()
    hosts[0].distro_id = distro.id
    db.commit()
    execution, [row], _, _ = completed_run(
        db,
        user,
        hosts,
        label=label,
        reboot_policy="if_required",
        evidence_runner=_answer(answer),
    )
    return execution, row.id


def test_an_rpm_status_that_means_no_reboot_never_justifies_one(db, admin_user):
    _, row_id = _rpm_run(db, admin_user, "rpm-send", "rc:1")
    _tamper(db, row_id, {"exit_code": 0})
    fake = FakeHosts()
    patch_reboot_automation.process_row(
        db, row_id, **fake.seams(), evidence_runner=_answer("rc:0")
    )
    assert fake.sent == []
    assert _row(db, row_id).decision_code == "fact_not_required"


def test_an_rpm_status_that_means_reboot_is_not_read_as_none_needed(db, admin_user):
    execution, row_id = _rpm_run(db, admin_user, "rpm-negative", "rc:0")
    assert _row(db, row_id).state == "not_required"
    _tamper(db, row_id, {"exit_code": 1})
    patch_reboot_service.reconcile_reboot_queue(
        db, execution.id, evidence_runner=_answer("rc:1")
    )
    assert _row(db, row_id).decision_code == "host_fact_reboot_required"


# ---------------------------------------------------------------------------
# The last look, with the session open
# ---------------------------------------------------------------------------


def _expiring(db, user, label, monkeypatch):
    """A due ``if_required`` reboot whose stored answer is two minutes from
    being too old, behind the product transport."""
    hosts = make_hosts(db, 1, label=label)
    execution, [row], _, _ = completed_run(
        db,
        user,
        hosts,
        label=label,
        reboot_policy="if_required",
        evidence_runner=_answer("true"),
    )
    host = db.get(PatchUpdateExecutionHost, row.execution_host_id)
    host.completed_at = datetime.utcnow() - timedelta(hours=2)
    db.commit()
    age = timedelta(seconds=reboot_evidence_service.MAX_EVIDENCE_AGE_SECONDS - 120)
    _tamper(db, row.id, {"collected_at": (datetime.utcnow() - age).isoformat() + "Z"})
    return execution, row.id, fake_ssh(monkeypatch, db, hosts)


def _send_by(entry, db, execution, row_id, operator, clock):
    facts = FakeHosts().facts
    if entry == "worker":
        patch_reboot_automation.process_row(
            db, row_id, clock=clock, facts_callable=facts
        )
    elif entry == "send-now":
        patch_reboot_operator_service.dispatch_now(
            db,
            execution.id,
            row_id,
            operator,
            reason="by hand",
            clock=clock,
            facts_callable=facts,
        )
    else:
        patch_reboot_dispatch_service.dispatch_due_reboots(
            db,
            execution.id,
            actor_user_id=operator.user_id,
            clock=clock,
            facts_callable=facts,
        )


ENTRIES = ["worker", "send-now", "send-due"]


@pytest.mark.parametrize("entry", ENTRIES)
def test_evidence_that_expires_while_the_session_opens_is_not_acted_on(
    db, admin_user, operator, monkeypatch, entry
):
    execution, row_id, wire = _expiring(db, admin_user, f"slow-{entry}", monkeypatch)
    elapsed = [0]
    wire.connecting = lambda: elapsed.__setitem__(0, 300)

    def clock():
        return datetime.utcnow() + timedelta(seconds=elapsed[0])

    _send_by(entry, db, execution, row_id, operator, clock)
    row = _row(db, row_id)
    assert wire.commands == []
    assert (row.state, row.started_at, row.attempt_count) == ("scheduled", None, 0)
    assert _held_code(db, row_id) == "reboot_evidence_unknown"

    # The next pass asks the host again, and its answer decides.
    wire.connecting = lambda: None
    patch_reboot_automation.process_row(
        db,
        row_id,
        clock=clock,
        facts_callable=FakeHosts().facts,
        evidence_runner=_answer("false"),
    )
    assert wire.commands == []
    assert _row(db, row_id).decision_code == "fact_not_required"


@pytest.mark.parametrize("entry", ENTRIES)
def test_the_product_transport_sends_while_the_evidence_holds(
    db, admin_user, operator, monkeypatch, entry
):
    execution, row_id, wire = _expiring(db, admin_user, f"quick-{entry}", monkeypatch)
    _send_by(entry, db, execution, row_id, operator, datetime.utcnow)
    assert wire.commands == [["sudo", "-n", "systemctl", "reboot"]]
    assert _row(db, row_id).state == "rebooting"


# ---------------------------------------------------------------------------
# A run still under way
# ---------------------------------------------------------------------------


def _under_way(db, user, label, monkeypatch, *, earlier=()):
    hosts = make_hosts(db, 3, label=label)
    execution, rows, _, _ = completed_run(db, user, hosts, label=label)
    wire = fake_ssh(monkeypatch, db, hosts)
    still_running(db, execution, rows, waiting=1, earlier=earlier)
    return execution, [r.id for r in rows], wire


@pytest.mark.parametrize(
    "earlier,code", [((), "reboot_phase_not_ready"), ((2,), "reboot_wave_incomplete")]
)
def test_a_succeeded_host_waits_for_the_rest_of_its_wave(
    db, admin_user, operator, monkeypatch, earlier, code
):
    label = f"wave-{len(earlier)}"
    execution, ids, wire = _under_way(
        db, admin_user, label, monkeypatch, earlier=earlier
    )
    first, waiting = ids[0], ids[1]
    patch_reboot_automation.process_row(db, first, facts_callable=FakeHosts().facts)
    assert wire.commands == []
    assert _held_code(db, first) == code

    with pytest.raises(PatchUpdateRebootError):
        _send_by("send-now", db, execution, first, operator, datetime.utcnow)
    if earlier:
        # Only the finished wave is sent.
        _send_by("send-due", db, execution, first, operator, datetime.utcnow)
        assert len(wire.commands) == 1
        assert _row(db, ids[2]).state == "rebooting"
    else:
        with pytest.raises(PatchUpdateRebootError):
            _send_by("send-due", db, execution, first, operator, datetime.utcnow)
        assert wire.commands == []
    assert _row(db, first).started_at is None
    sent = len(wire.commands)

    host = db.get(PatchUpdateExecutionHost, _row(db, waiting).execution_host_id)
    host.state = "succeeded"
    host.completed_at = datetime.utcnow()
    db.commit()
    patch_reboot_automation.process_row(db, first, facts_callable=FakeHosts().facts)
    assert len(wire.commands) == sent + 1
    assert _row(db, first).state == "rebooting"


@pytest.mark.parametrize(
    "trouble,code",
    [("paused", "execution_paused"), ("reconcile", "reboot_reconcile_failed")],
)
def test_the_worker_keeps_the_refusal_of_a_run_that_may_not_send(
    db, admin_user, monkeypatch, trouble, code
):
    execution, ids, wire = _under_way(
        db, admin_user, f"refused-{trouble}", monkeypatch, earlier=(0,)
    )
    if trouble == "paused":
        execution.state = "paused"
    else:
        execution.progress_summary = {
            **(execution.progress_summary or {}),
            patch_reboot_service.RECONCILIATION_SUMMARY_KEY: {"reason": "boom"},
        }
    db.commit()
    patch_reboot_automation.process_row(db, ids[0], facts_callable=FakeHosts().facts)
    assert wire.commands == []
    assert _held_code(db, ids[0]) == code


# ---------------------------------------------------------------------------
# Verification due times
# ---------------------------------------------------------------------------


def _ask_as_worker(db, row_id, fake, seconds):
    patch_reboot_automation.process_row(db, row_id, **fake.seams(_later(seconds)))
    return _row(db, row_id).verification_attempt_count


def test_the_worker_claims_a_verification_only_when_it_is_due(db, admin_user):
    _, [row_id], _, _ = _setup(db, admin_user, "due-claim")
    fake = FakeHosts()
    _work(db, fake)
    fake.reachable = False
    grace = patch_reboot_settings.grace_seconds()

    # A hand-over that arrives early finds nothing to do.
    assert _ask_as_worker(db, row_id, fake, grace - 10) == 0
    assert _ask_as_worker(db, row_id, fake, grace + 5) == 1
    retry = patch_reboot_settings.VERIFY_RETRY_SECONDS
    assert _ask_as_worker(db, row_id, fake, grace + retry - 5) == 1
    assert _ask_as_worker(db, row_id, fake, grace + retry + 10) == 2


@pytest.mark.parametrize("stored", ["next", "none"])
def test_stored_and_configured_due_times_both_hold_the_worker(db, admin_user, stored):
    _, [row_id], _, _ = _setup(db, admin_user, f"due-{stored}")
    fake = FakeHosts()
    _work(db, fake)
    row = _row(db, row_id)
    grace = patch_reboot_settings.grace_seconds()
    # A grace period stored with the send that is longer than today's, and a
    # row from before due times were stored.
    row.next_verification_at = (
        row.started_at + timedelta(seconds=grace + 600) if stored == "next" else None
    )
    db.commit()
    assert _ask_as_worker(db, row_id, fake, grace - 10) == 0
    assert _ask_as_worker(db, row_id, fake, grace + 5) == (0 if stored == "next" else 1)


def test_verify_now_does_not_wait_for_the_due_time(db, admin_user, operator):
    execution, [row_id], _, _ = _setup(db, admin_user, "due-now")
    fake = FakeHosts()
    _work(db, fake)
    fake.reachable = False
    for attempt in (1, 2):
        patch_reboot_operator_service.verify_now(
            db,
            execution.id,
            row_id,
            operator,
            health_check_callable=fake.probe(datetime.utcnow),
        )
        row = _row(db, row_id)
        assert (row.state, row.verification_attempt_count) == ("rebooting", attempt)


# ---------------------------------------------------------------------------
# Health
# ---------------------------------------------------------------------------


def test_health_reports_sweeps_backlog_and_scope(db, admin_user):
    _, row_ids, _, _ = _setup(db, admin_user, "health", count=2)
    before = patch_reboot_automation.health(db, None)
    assert before["healthy"] is False
    assert before["backlog"]["due"] == 2

    fake = FakeHosts()
    fake.collectable = False
    _work(db, fake)
    after = patch_reboot_automation.health(db, None)
    assert after["healthy"] is True
    assert after["sweep"]["last_succeeded_at"]
    assert after["sweep"]["last_report"]["handed_over"] == 2
    assert after["backlog"]["held"] == 2
    assert patch_reboot_automation.health(db, set())["backlog"]["due"] == 0
    stale = patch_reboot_automation.health(
        db, None, now=datetime.utcnow() + timedelta(minutes=10)
    )
    assert stale["healthy"] is False


def test_a_failing_sweep_is_recorded(db, admin_user, monkeypatch):
    def broken(*_args, **_kwargs):
        raise RuntimeError("secret detail")

    monkeypatch.setattr(patch_reboot_verify_service, "release_abandoned_claims", broken)
    with pytest.raises(RuntimeError):
        patch_reboot_automation.sweep(db, lambda _row: True)
    status = (
        db.query(PatchRebootWorkerStatus)
        .filter(PatchRebootWorkerStatus.name == "sweep")
        .one()
    )
    assert status.consecutive_failures == 1
    assert status.last_error == "RuntimeError during a sweep"
