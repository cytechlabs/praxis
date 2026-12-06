"""PRA-464: JIT access approval requires a second person.

Unit tests over a stubbed session, binding service, and audit emitter, so each
side effect of ``approve`` can be asserted directly.
"""

from datetime import datetime, timedelta
from unittest.mock import MagicMock

import pytest

from app.db.access_models import AccessRequest
from app.services import access_request_service as ar_svc
from app.services import audit_event_service

REQUESTER_ID = 101
APPROVER_ID = 202
BINDING_ID = 303


def _request(status="pending"):
    return AccessRequest(
        id=7,
        requested_by=REQUESTER_ID,
        fleet_role_id=11,
        scope_group_id=22,
        scope_smart_group_id=None,
        duration_seconds=1800,
        status=status,
    )


def _db_returning(req):
    db = MagicMock()
    db.query.return_value.filter.return_value.first.return_value = req
    return db


@pytest.fixture
def create_binding(monkeypatch):
    stub = MagicMock(return_value=MagicMock(id=BINDING_ID))
    monkeypatch.setattr(ar_svc.abs_svc, "create_binding", stub)
    return stub


@pytest.fixture
def safe_emit(monkeypatch):
    stub = MagicMock()
    monkeypatch.setattr(audit_event_service, "safe_emit", stub)
    return stub


def test_requester_cannot_approve_own_request(create_binding, safe_emit):
    req = _request()
    db = _db_returning(req)

    with pytest.raises(ar_svc.AccessRequestError, match="separation of duties"):
        ar_svc.approve(db, req.id, decider_id=REQUESTER_ID, comment="ok")

    create_binding.assert_not_called()
    safe_emit.assert_not_called()
    db.add.assert_not_called()
    db.flush.assert_not_called()
    db.commit.assert_not_called()
    assert req.status == "pending"
    assert req.decided_by is None
    assert req.decided_at is None
    assert req.decision_comment is None
    assert req.resulting_binding_id is None


def test_distinct_approver_grants_and_audits(create_binding, safe_emit):
    req = _request()
    db = _db_returning(req)

    before = datetime.utcnow()
    result = ar_svc.approve(db, req.id, decider_id=APPROVER_ID, comment="ok")
    after = datetime.utcnow()

    create_binding.assert_called_once()
    assert create_binding.call_args.args == (db,)
    kwargs = dict(create_binding.call_args.kwargs)
    expires_at = kwargs.pop("expires_at")
    lifetime = timedelta(seconds=1800)
    assert before + lifetime <= expires_at <= after + lifetime
    assert kwargs == {
        "fleet_role_id": 11,
        "subject_user_id": REQUESTER_ID,
        "scope_group_id": 22,
        "scope_smart_group_id": None,
        "enabled": True,
        "created_by": APPROVER_ID,
    }

    assert result is req
    assert req.status == "approved"
    assert req.decided_by == APPROVER_ID
    assert req.decided_at is not None
    assert req.decision_comment == "ok"
    assert req.resulting_binding_id == BINDING_ID
    db.commit.assert_called_once_with()

    safe_emit.assert_called_once_with(
        db=db,
        action="access_request.approve",
        actor_user_id=APPROVER_ID,
        target_kind="access_request",
        target_id="7",
        context={
            "requested_by": REQUESTER_ID,
            "fleet_role_id": 11,
            "resulting_binding_id": BINDING_ID,
            "duration_seconds": 1800,
            "comment": "ok",
        },
    )


def test_non_pending_request_keeps_state_error(create_binding, safe_emit):
    req = _request(status="rejected")
    db = _db_returning(req)

    with pytest.raises(ar_svc.AccessRequestError, match="in state 'rejected'"):
        ar_svc.approve(db, req.id, decider_id=REQUESTER_ID)

    create_binding.assert_not_called()
    safe_emit.assert_not_called()
    db.commit.assert_not_called()
