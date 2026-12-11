"""Characterization of the decision helpers behind direct package updates,
patch dispatch, reboot verification, remediation and plan selection."""

from __future__ import annotations

import contextlib
from datetime import datetime, timedelta
from types import SimpleNamespace as NS

import pytest

from app.services import direct_update_runner
from app.services import direct_update_service as direct
from app.services import patch_activation as activation
from app.services import patch_execution_dispatch_service as dsp
from app.services import patch_reboot_service as reboot
from app.services import patch_reboot_verify_service as verify
from app.services import patch_remediation_reconcile_service as recon
from app.services import patch_remediation_rules_service as rules
from app.services import patch_remediation_service as rem
from app.services import patch_update_plan_service as plans

# --- Direct package updates ------------------------------------------------


class _DirectQuery:
    def __init__(self, db, key):
        self.db, self.key = db, key

    def filter(self, *_a):
        return self

    join = order_by = filter
    populate_existing = filter

    def first(self):
        self.db.log.append(self.key)
        return self.db.answers.get(self.key)

    def all(self):
        self.db.log.append(self.key)
        return list(self.db.answers.get(self.key) or [])

    def __iter__(self):
        return iter(self.all())


class _DirectDb:
    """Answers queries by the names of what was asked for, and logs them."""

    def __init__(self, **answers):
        self.answers = answers
        self.log = []

    def query(self, *entities):
        key = "_".join(
            getattr(e, "__name__", None) or f"{e.class_.__name__}_{e.key}"
            for e in entities
        )
        return _DirectQuery(self, key)

    def expire_all(self):
        self.log.append("expire_all")

    def commit(self):
        self.log.append("commit")

    def rollback(self):
        self.log.append("rollback")


# -- package rows ------------------------------------------------------------


def _direct_package(pid, name, held=False, arch="amd64"):
    return NS(id=pid, name=name, is_held=held, architecture=arch)


@pytest.mark.parametrize(
    "case,security_only,scope,expected",
    [
        ("held", False, "full", ("held", "the package is held")),
        (
            "unclassified",
            True,
            "full",
            (
                "blocked",
                "only security updates were requested, and the pending update is "
                "not classified as one",
            ),
        ),
        (
            "unclassified",
            True,
            "security_only",
            (
                "blocked",
                "the effective patch policy covers security updates only, and the "
                "pending update is not classified as one",
            ),
        ),
        (
            "none",
            True,
            "full",
            (
                "unavailable",
                "no pending update is recorded for this package; scan the host first",
            ),
        ),
        ("scope", False, "full", ("blocked", "out of scope")),
        (
            "active",
            False,
            "full",
            (
                "in_progress",
                "CVE remediation work for this package is already in progress",
            ),
        ),
        ("unusable", False, "full", ("blocked", "unusable build")),
        ("differ", False, "full", ("blocked", "revisions differ")),
        (
            "sibling",
            True,
            "full",
            (
                "blocked",
                "the pending update of another installed architecture of this "
                "package is not classified as security",
            ),
        ),
        ("noadvisory", True, "full", ("blocked", None)),
        ("ok", False, "full", ("selected", None)),
    ],
)
def test_direct_package_row_refusal_precedence(
    monkeypatch, case, security_only, scope, expected
):
    pkg = _direct_package(1, "openssl", held=case == "held")
    other = _direct_package(2, "openssl", arch="i386")
    kind = "bugfix" if case == "unclassified" else "security"
    pairs = (
        []
        if case in ("none", "held")
        else [(NS(package_id=1, update_type=kind, available_version="2"), pkg)]
    )
    if case == "sibling":
        pairs.append(
            (NS(package_id=2, update_type="bugfix", available_version="2"), other)
        )
    db = _DirectDb(Package=[pkg], PackageUpdate_Package=pairs)
    asked = []
    monkeypatch.setattr(direct.builds, "from_updates", lambda p: [len(list(p))])
    monkeypatch.setattr(direct.builds, "installed_revision", lambda _p: "1")
    monkeypatch.setattr(direct.builds, "offered_revision", lambda *_a: "2")
    # Every later refusal also applies, so only precedence picks the answer.
    late = ("scope", "active", "unusable", "differ")
    first = (
        late.index(case)
        if case in late
        else (0 if case in ("held", "unclassified", "none") else 99)
    )
    monkeypatch.setattr(
        direct.builds, "unusable", lambda _f: "unusable build" if first <= 2 else None
    )
    monkeypatch.setattr(
        direct.builds,
        "revisions_differ",
        lambda _f: "revisions differ" if first <= 3 else None,
    )

    def _scope(*_a):
        asked.append("scope")
        return "out of scope" if first <= 0 else None

    def _active(*_a):
        asked.append("active")
        return object() if first <= 1 else None

    monkeypatch.setattr(direct.remediation, "policy_scope_problem", _scope)
    monkeypatch.setattr(direct.remediation, "active_item", _active)
    monkeypatch.setattr(direct.plans, "security_selection", lambda *_a: {})

    rows = direct._package_rows(
        db, 7, {"scope_kind": scope}, ["openssl"], security_only
    )
    assert len(rows) == 1
    row = rows[0]

    assert row["state"] == expected[0]
    if case == "noadvisory":
        assert row["message"].startswith("no active applicable security advisory")
    else:
        assert row["message"] == expected[1]
    assert asked == ["scope", "active"]
    assert list(row) == [
        "name",
        "installed_version",
        "target_version",
        "update_type",
        "builds",
        "state",
        "message",
        "advisory",
    ]


@pytest.mark.parametrize(
    "state,target,security,reason_name,selected",
    [
        ("selected", "2", False, "SELECTION_REASON_POLICY_FULL", True),
        ("selected", "2", True, "SELECTION_REASON_POLICY_SECURITY_ADVISORY", True),
        ("selected", "3", True, "SELECTION_REASON_NO_AVAILABLE_UPDATE", False),
        ("held", "2", False, "SELECTION_REASON_NO_AVAILABLE_UPDATE", False),
    ],
)
def test_direct_selection_rows_freeze(
    monkeypatch, state, target, security, reason_name, selected
):
    row = {
        "name": "a",
        "state": state,
        "target_version": target,
        "installed_version": None,
        "update_type": "security",
        "builds": [{"rpm": False}],
        "advisory": None,
        "message": None,
    }
    monkeypatch.setattr(direct, "_package_rows", lambda *_a: [row])
    monkeypatch.setattr(direct.builds, "identity", lambda b: b)
    monkeypatch.setattr(direct.builds, "listed", lambda v, _rpm: "L" + v)
    entry = {
        "packages": {"a": "2"},
        "builds": {"a": [{"rpm": False}]},
        "security_only": security,
    }

    rows = direct.selection_rows(
        None, 1, entry, NS(scope_kind="full", scope_packages=None)
    )
    assert len(rows) == 1
    out = rows[0]

    assert out["selection_reason"] == getattr(direct.plans, reason_name)
    assert out["available_version_snapshot"] == ("L2" if selected else None)
    assert out["installed_version_snapshot"] is None
    assert out["details"]["builds"] == ([{"rpm": False}] if selected else [])
    assert ("message" in out["details"]) is (not selected)
    assert list(out)[:7] == [
        "package_name",
        "installed_version_snapshot",
        "available_version_snapshot",
        "selection_reason",
        "state",
        "details",
        "advisory_id_snapshot",
    ]


# -- preview -----------------------------------------------------------------


def _direct_policy(**kw):
    fields = dict(
        id=3,
        slug="s",
        name="n",
        rollout_cadence="all",
        failure_policy="continue",
        scope_kind="full",
        scope_packages=[],
        required_approvals=2,
        requires_approval=False,
        reboot_policy="if_required",
        maintenance_window_id=None,
        reboot_window_id=None,
        enabled=True,
    )
    fields.update(kw)
    return NS(**fields)


@pytest.mark.parametrize(
    "policy_kw,states,names,window,plan_state,disposition,code,message",
    [
        (
            {"enabled": False},
            ["selected"],
            None,
            "open",
            "ok",
            "blocked",
            "policy_disabled",
            "disabled",
        ),
        (
            {},
            ["held", "in_progress"],
            None,
            "open",
            "ok",
            "already_in_progress",
            "already_in_progress",
            "already in progress",
        ),
        (
            {},
            ["held", "held"],
            None,
            "open",
            "ok",
            "no_changes",
            None,
            "All requested packages are held",
        ),
        ({}, [], None, "open", "ok", "no_changes", None, "No updates to apply"),
        (
            {"scope_kind": "security_only"},
            [],
            None,
            "open",
            "ok",
            "no_changes",
            None,
            "No security updates to apply",
        ),
        (
            {},
            [],
            ["x"],
            "open",
            "ok",
            "blocked",
            "no_selectable_packages",
            "no requested package",
        ),
        (
            {},
            ["selected"],
            None,
            "unusable",
            "blocked",
            "blocked",
            "why",
            "cannot plan this host: why",
        ),
        (
            {},
            ["selected"],
            None,
            "unusable",
            "ok",
            "blocked",
            "window_gone",
            "window message",
        ),
        (
            {"requires_approval": True},
            ["selected"],
            None,
            "closed",
            "ok",
            "approval_required",
            None,
            "2 approval(s)",
        ),
        (
            {},
            ["selected"],
            None,
            "closed",
            "ok",
            "waiting_window",
            None,
            "window to open",
        ),
        ({}, ["selected"], None, "open", "ok", "immediate", None, "Runs immediately"),
    ],
)
def test_direct_host_preview_dispositions(
    monkeypatch,
    policy_kw,
    states,
    names,
    window,
    plan_state,
    disposition,
    code,
    message,
):
    policy = _direct_policy(**policy_kw)
    monkeypatch.setattr(direct, "_evidence_snapshot", lambda *_a: {})
    monkeypatch.setattr(direct, "package_family", lambda *_a: "apt")
    monkeypatch.setattr(
        direct.patch_policy_service,
        "resolve_effective_policy",
        lambda *_a: (policy, "bound"),
    )
    decision = {
        "state": "gone" if window == "unusable" else window,
        "usable": window != "unusable",
        "message": "window message",
    }
    monkeypatch.setattr(
        direct.remediation, "window_decision", lambda *_a, **_k: decision
    )
    monkeypatch.setattr(direct, "window_definition", lambda *_a: None)
    monkeypatch.setattr(direct, "_window_view", lambda *_a: None)
    monkeypatch.setattr(
        direct,
        "_package_rows",
        lambda *_a: [
            {"name": f"p{i}", "state": s, "message": "m"} for i, s in enumerate(states)
        ],
    )
    monkeypatch.setattr(direct.plans, "candidate_refusals", lambda *_a: {})
    monkeypatch.setattr(
        direct.plans,
        "_resolve_host_row",
        lambda *_a, **_k: {
            "state": (
                direct.plans.PLAN_HOST_STATE_BLOCKED
                if plan_state == "blocked"
                else "ok"
            ),
            "block_reasons": [{"code": "why"}] if plan_state == "blocked" else [],
            "wave_index": 4,
        },
    )
    monkeypatch.setattr(direct.plans, "_plan_level_block_reasons", lambda **_k: [])
    monkeypatch.setattr(direct, "ContentProfileService", lambda _db: None)

    out = direct._host_preview(
        None,
        NS(id=1, hostname="h"),
        {"security_only": False, "package_names": names},
        {},
        datetime(2026, 1, 1),
    )

    assert (out["disposition"], out["code"]) == (disposition, code)
    assert message in out["message"]
    assert out["wave_index"] == (
        4 if plan_state == "ok" and "selected" in states and policy.enabled else 0
    )
    assert out["reboot"]["note"].startswith("This policy has no reboot window")
    assert list(out["reboot"]) == ["policy", "positive", "negative", "unknown", "note"]
    assert list(out)[:4] == ["system_id", "hostname", "disposition", "code"]


@pytest.mark.parametrize(
    "family,conflict,code",
    [
        ("unknown", False, "unsupported_distribution"),
        ("apt", True, "policy_conflict"),
        ("apt", False, "no_effective_policy"),
    ],
)
def test_direct_host_preview_without_governance(monkeypatch, family, conflict, code):
    def _resolve(*_a):
        if conflict:
            raise direct.patch_policy_service.EffectivePolicyConflict("system", [])
        return None, None

    monkeypatch.setattr(direct, "_evidence_snapshot", lambda *_a: {})
    monkeypatch.setattr(direct, "package_family", lambda *_a: family)
    monkeypatch.setattr(
        direct.patch_policy_service, "resolve_effective_policy", _resolve
    )

    out = direct._host_preview(
        None, NS(id=1, hostname="h"), {"security_only": True}, {}, datetime(2026, 1, 1)
    )

    assert (out["disposition"], out["code"], out["policy"]) == ("blocked", code, None)


def test_direct_plan_refusals_block_only_emptied_hosts():
    chosen = direct.plans.SELECTION_STATE_SELECTED
    db = _DirectDb(
        PatchUpdatePlanSelectedPackage=[
            NS(package_name="a", state=chosen, details={}),
            NS(package_name="b", state="no", details={"message": "moved"}),
        ]
    )
    hosts = [
        {
            "plan_id": 1,
            "system_id": 1,
            "packages": [{"name": "a", "state": "selected", "message": None}],
        },
        {
            "plan_id": 2,
            "system_id": 2,
            "packages": [
                {"name": "b", "state": "selected", "message": None},
                {"name": "c", "state": "selected", "message": None},
                {"name": "d", "state": "held", "message": "h"},
            ],
        },
        {"system_id": 3, "packages": []},
    ]

    assert direct._carry_plan_refusals(db, hosts) == {2}

    assert hosts[0]["plan_id"] == 1
    assert "plan_id" not in hosts[1]
    assert hosts[1]["code"] == "no_selectable_packages"
    assert hosts[1]["message"] == (
        "no requested package can be updated: b: moved; "
        "c: the generated plan did not select this package; d: h"
    )
    assert len(db.log) == 2


# -- resolution --------------------------------------------------------------


@pytest.mark.parametrize(
    "confirmed,reason,found,delivery,code",
    [
        (False, "x", False, None, "confirmation_required"),
        (True, "  short  ", False, None, "confirmation_required"),
        (True, "long enough reason", False, None, "not_unresolved"),
        (True, "long enough reason", True, "agent", "delivery_confirmation_required"),
    ],
)
def test_direct_resolution_gates_before_claim(
    monkeypatch, confirmed, reason, found, delivery, code
):
    asked = []

    def _find(*_a):
        asked.append(1)
        return (
            (NS(plan_id=1), NS(id=2, mutation_intent={"delivery": delivery}))
            if found
            else None
        )

    monkeypatch.setattr(direct, "_unresolved_host", _find)
    monkeypatch.setattr(direct, "_host_claim", lambda *_a: pytest.fail("claimed"))

    with pytest.raises(direct.DirectUpdateError) as err:
        direct.resolve_unresolved_host(
            None,
            NS(id=9),
            1,
            actor=NS(id=1, username="u"),
            actor_ip=None,
            reason=reason,
            no_package_work_confirmed=confirmed,
        )

    assert err.value.code == code
    assert len(asked) == (1 if code != "confirmation_required" else 0)


@pytest.mark.parametrize(
    "last_check,raised,result",
    [
        (
            {"state": "busy", "processes": ["apt 1"]},
            "package_work_running",
            "refused_package_work_running",
        ),
        ({}, None, "closed_unresolved"),
    ],
)
def test_direct_resolution_after_unsettled_idle_host(
    monkeypatch, last_check, raised, result
):
    db = _DirectDb(System=NS(id=1))
    host = NS(
        id=2,
        state="running",
        plan_host_id=5,
        mutation_intent={"delivery": "ssh", "last_check": last_check},
    )
    events = []

    @contextlib.contextmanager
    def _claim(*_a):
        events.append("claim")
        yield True
        events.append("release")

    def _lock(*_a):
        db.log.append("lock")
        return host

    monkeypatch.setattr(direct, "_unresolved_host", lambda *_a: (NS(plan_id=4), host))
    monkeypatch.setattr(direct, "_host_claim", _claim)
    monkeypatch.setattr(direct, "_locked_host", _lock)
    monkeypatch.setattr(direct.dispatch, "selected_packages_for_host", lambda *_a: [])
    monkeypatch.setattr(direct, "package_activity", lambda *_a: ("idle", []))
    monkeypatch.setattr(direct, "_settle_host", lambda *_a, **_k: 0)
    monkeypatch.setattr(direct, "_keep_unresolved", lambda *_a: db.log.append("keep"))
    monkeypatch.setattr(
        direct, "_close_unresolved", lambda *_a, **_k: db.log.append("close")
    )
    monkeypatch.setattr(
        direct, "_stage_audit", lambda *_a, **k: db.log.append(k["context"]["result"])
    )
    monkeypatch.setattr(direct, "flush_audit", lambda *_a: db.log.append("flush"))
    monkeypatch.setattr(direct, "schedule_work", lambda *_a: db.log.append("schedule"))
    call = lambda: direct.resolve_unresolved_host(
        db,
        NS(id=9),
        1,
        actor=NS(id=1, username="u"),
        actor_ip=None,
        reason="long enough reason",
        no_package_work_confirmed=True,
    )

    head = ["lock", "commit", "System", "lock", "commit", "lock", "commit"]
    if raised:
        with pytest.raises(direct.DirectUpdateError) as err:
            call()
        assert err.value.code == raised
        assert "(apt 1)" in str(err.value)
        assert db.log == head + ["keep", result, "commit", "flush"]
    else:
        call()
        assert db.log == head + ["lock", result, "close", "schedule"]


def test_direct_unresolved_message_lists_processes():
    message = direct._unresolved_message(
        {
            "delivery": "ssh",
            "last_check": {"state": "busy", "processes": ["apt 1", "dpkg 2"]},
        }
    )
    assert message.startswith(
        "Package work is still running on the host (apt 1, dpkg 2). The command"
    )
    assert direct._unresolved_message({"last_check": {"state": "busy"}}).startswith(
        "Package work is still running on the host (). "
    )


# -- revalidation and reboot hold ---------------------------------------------


def test_direct_revalidate_blocker_order(monkeypatch):
    plan = NS(
        request_snapshot={
            "direct_update": {
                "operation_id": 1,
                "hosts": {"7": {"security_only": True}},
            }
        },
        policy_snapshot={"reboot_policy": "never", "required_approvals": 1},
        policy_id=3,
    )
    pkg = _direct_package(1, "a", held=True)
    extra = _direct_package(2, "a", arch="i386")
    db = _DirectDb(
        PatchUpdatePlan=plan,
        Package=[pkg],
        PackageUpdate_Package=[
            (NS(update_type="bugfix"), pkg),
            (NS(update_type="security"), extra),
        ],
    )
    policy = _direct_policy(reboot_policy="always", required_approvals=9)
    snapshot = {f: getattr(policy, f) for f in direct._GOVERNANCE_FIELDS}
    snapshot.update(reboot_policy="never", required_approvals=1)
    plan.policy_snapshot = snapshot
    monkeypatch.setattr(direct, "get_operation_row", lambda *_a: NS(requested_by=2))
    monkeypatch.setattr(
        direct.authority, "user_authority_problem", lambda *_a: "no grant"
    )
    monkeypatch.setattr(
        direct.patch_policy_service,
        "resolve_effective_policy",
        lambda *_a: (policy, "k"),
    )
    monkeypatch.setattr(direct.remediation, "policy_scope_problem", lambda *_a: "scope")
    monkeypatch.setattr(
        direct.builds,
        "of_row",
        lambda _s: [
            {
                "installed_architecture": "amd64",
                "installed_version": "1",
                "target_version": "2",
            }
        ],
    )
    monkeypatch.setattr(direct.builds, "installed_revision", lambda _p: "0")
    monkeypatch.setattr(direct.builds, "offered_revision", lambda *_a: "2")
    selected = NS(plan_host_id=1, package_name="a", available_version_snapshot="2")

    found = direct.revalidate_row(db, NS(id=7), selected, 1)

    assert [b["code"] for b in found] == [
        "actor_authority",
        "policy_changed",
        "policy_changed",
        "held_package",
        "installed_version_changed",
        "architecture_added",
        "classification_changed",
    ]
    assert (
        found[1]["message"]
        == "the patch policy changed since the request (reboot_policy)"
    )
    assert db.log == [
        "expire_all",
        "PatchUpdatePlan",
        "Package",
        "PackageUpdate_Package",
    ]


@pytest.mark.parametrize(
    "kinds,expected,reads",
    [
        ([], ["policy_changed", "candidate_changed"], 0),
        (["security"], ["policy_changed", "advisory_changed"], 1),
    ],
)
def test_direct_revalidate_advisory_read(monkeypatch, kinds, expected, reads):
    plan = NS(
        request_snapshot={
            "direct_update": {
                "operation_id": 1,
                "hosts": {"7": {"security_only": True}},
            }
        },
        policy_snapshot={},
        policy_id=3,
    )
    pkg = _direct_package(1, "a")
    db = _DirectDb(
        PatchUpdatePlan=plan,
        Package=[pkg],
        PackageUpdate_Package=[(NS(update_type=k), pkg) for k in kinds],
    )
    asked = []

    def _resolve(*_a):
        raise direct.patch_policy_service.EffectivePolicyConflict("system", [])

    def _selection(*_a):
        asked.append(1)
        return {}

    monkeypatch.setattr(direct, "get_operation_row", lambda *_a: None)
    monkeypatch.setattr(direct.authority, "user_authority_problem", lambda *_a: None)
    monkeypatch.setattr(
        direct.patch_policy_service, "resolve_effective_policy", _resolve
    )
    monkeypatch.setattr(
        direct.builds,
        "of_row",
        lambda _s: [
            {
                "installed_architecture": None,
                "installed_version": "1",
                "target_version": "2",
            }
        ],
    )
    monkeypatch.setattr(direct.builds, "installed_revision", lambda _p: "1")
    monkeypatch.setattr(direct.builds, "offered_revision", lambda *_a: "2")
    monkeypatch.setattr(direct.plans, "security_selection", _selection)
    selected = NS(plan_host_id=1, package_name="a", available_version_snapshot="2")
    readings = {}

    found = direct.revalidate_row(db, NS(id=7), selected, 1, readings)
    direct.revalidate_row(db, NS(id=7), selected, 1, readings)

    assert [b["code"] for b in found] == expected
    assert len(asked) == reads
    assert ("advisories" in readings) is bool(reads)
    assert direct.revalidate_row(_DirectDb(), NS(id=7), selected, 1) == [
        {"code": "plan_gone", "message": "the plan no longer exists"}
    ]


@pytest.mark.parametrize(
    "stop,code,calls",
    [
        ("actor", "actor_authority", ["requester", "authority"]),
        (
            "unresolved",
            "package_work_unresolved",
            ["requester", "authority", "authority", "unresolved"],
        ),
        (
            "policy",
            "reboot_policy_changed",
            ["requester", "authority", "authority", "unresolved", "policy"],
        ),
        (
            "unset",
            "reboot_window_unset",
            ["requester", "authority", "authority", "unresolved", "policy"],
        ),
        (
            "closed",
            "reboot_window_closed",
            ["requester", "authority", "authority", "unresolved", "policy", "decision"],
        ),
        (
            "changed",
            "reboot_window_changed",
            [
                "requester",
                "authority",
                "authority",
                "unresolved",
                "policy",
                "decision",
                "definition",
            ],
        ),
        (
            None,
            None,
            [
                "requester",
                "authority",
                "authority",
                "unresolved",
                "policy",
                "decision",
                "definition",
            ],
        ),
    ],
)
def test_direct_reboot_hold_order(monkeypatch, stop, code, calls):
    seen = []

    def note(name, value):
        def _f(*_a, **_k):
            seen.append(name)
            return value

        return _f

    window = None if stop == "unset" else {"id": 1}
    plan = NS(
        request_snapshot={"direct_update": {"windows": {"reboot": window}}},
        policy_snapshot={"reboot_policy": "if_required", "reboot_window_id": 1},
        policy_id=3,
    )
    policy = _direct_policy(reboot_window_id=2 if stop == "policy" else 1)
    monkeypatch.setattr(direct, "_plan_of", lambda *_a: plan)
    monkeypatch.setattr(direct, "_requester_id", note("requester", 2))
    monkeypatch.setattr(
        direct.authority,
        "user_authority_problem",
        note("authority", "no" if stop == "actor" else None),
    )
    monkeypatch.setattr(
        direct, "unresolved_send", note("unresolved", stop == "unresolved")
    )
    monkeypatch.setattr(
        direct.patch_policy_service,
        "resolve_effective_policy",
        note("policy", (policy, "k")),
    )
    monkeypatch.setattr(
        direct.remediation,
        "window_decision",
        note(
            "decision",
            {"state": "closed" if stop == "closed" else "open", "message": "m"},
        ),
    )
    monkeypatch.setattr(
        direct,
        "window_definition",
        note("definition", {"id": 9} if stop == "changed" else window),
    )

    held = direct.reboot_hold(
        None, NS(), NS(system_id_snapshot=7), now=datetime(2026, 1, 1), sender_user_id=1
    )

    assert (held or {}).get("code") == code
    assert seen == calls


# -- reboot view -------------------------------------------------------------


def _direct_reboot_row(state, decision="d", scheduling=None, started=None):
    return NS(
        state=state,
        decision_code=decision,
        decision_details={"scheduling": {"outcome": scheduling}},
        reboot_policy_snapshot="p",
        reboot_required_fact=True,
        scheduled_for_at=datetime(2026, 1, 1),
        started_at=started,
        verified_at=None,
        execution_id=5,
    )


@pytest.mark.parametrize(
    "state,decision,scheduling,started,hold,later,code",
    [
        ("pending", "CANCEL", None, None, None, False, None),
        ("failed", "CANCEL", None, None, None, True, "reboot_canceled"),
        (
            "pending",
            "UNKNOWN",
            "window_unset",
            None,
            None,
            True,
            "resolve_reboot_evidence",
        ),
        ("pending", "d", "window_unset", None, None, True, "reboot_window_unset"),
        ("pending", "d", "window_changed", None, None, False, "reboot_window_changed"),
        ("pending", "d", None, None, None, False, "reboot_pending"),
        ("scheduled", "UNKNOWN", None, None, {"code": "h", "message": "m"}, True, "h"),
        ("scheduled", "d", None, None, None, False, "dispatch_reboot"),
        ("rebooting", "d", None, None, None, False, "verify_reboot"),
        ("verifying", "d", None, None, None, False, "verify_reboot"),
        ("failed", "d", None, None, None, True, "reboot_not_sent"),
        ("failed", "d", None, datetime(2026, 1, 1), None, True, "reboot_failed"),
        ("skipped", "d", None, None, None, True, None),
    ],
)
def test_direct_reboot_view_actions(
    state, decision, scheduling, started, hold, later, code
):
    decision = {
        "CANCEL": direct.patch_reboot_service.REBOOT_DECISION_OPERATOR_CANCELED,
        "UNKNOWN": direct.patch_reboot_service.REBOOT_DECISION_EVIDENCE_UNKNOWN,
    }.get(decision, decision)

    view, action = direct._reboot_view(
        _direct_reboot_row(state, decision, scheduling, started), hold, later
    )

    assert (action or {}).get("code") == code
    assert list(view) == [
        "state",
        "decision_code",
        "policy",
        "reboot_required",
        "evidence",
        "scheduled_for_at",
        "sent_at",
        "verified_at",
    ]
    assert (view["scheduled_for_at"] is None) is (state == "skipped")
    if action and code != "reboot_canceled":
        assert ("Later rollout" in action["message"]) is later


# -- host record and response --------------------------------------------------


def _direct_frozen(**kw):
    frozen = {
        k: None
        for k in (
            "message",
            "code",
            "policy",
            "maintenance_window",
            "reboot_window",
            "reboot",
            "evidence",
        )
    }
    frozen.update(
        system_id=1,
        hostname="h",
        disposition="immediate",
        approval_required=False,
        packages=[{"name": "a", "state": "selected"}],
        plan_id=4,
    )
    frozen.update(kw)
    return frozen


@pytest.mark.parametrize(
    "plan_state,approval,window,trouble,status,action",
    [
        ("canceled", "pending", None, None, "canceled", None),
        ("blocked", "rejected", None, None, "rejected", "rejected"),
        ("blocked", None, None, None, "blocked", None),
        (
            "awaiting_approval",
            "expired",
            None,
            None,
            "approval_expired",
            "approval_expired",
        ),
        (
            "awaiting_approval",
            "approved",
            None,
            None,
            "pending_approval",
            "pending_approval",
        ),
        ("approved", None, "w", "t", "waiting_window", "window_closed"),
        ("approved", None, None, "t", "queued", "actor_authority"),
        ("approved", None, None, None, "queued", None),
    ],
)
def test_direct_unstarted_host_record(
    monkeypatch, plan_state, approval, window, trouble, status, action
):
    db = _DirectDb(PatchUpdatePlan=NS(id=4, state=plan_state, archived_at=None))
    found = (
        NS(id=1, status=approval, required_approvals=1, expires_at=None)
        if approval
        else None
    )
    monkeypatch.setattr(direct, "_approval", lambda *_a: found)
    monkeypatch.setattr(direct, "_latest_execution", lambda *_a: None)
    problem = (
        {"code": "window_closed", "message": "m", "window": {"w": 1}}
        if window
        else None
    )
    monkeypatch.setattr(direct, "window_problem", lambda *_a: problem)
    monkeypatch.setattr(direct.authority, "user_authority_problem", lambda *_a: trouble)

    record = direct._host_record(db, NS(requested_by=2), _direct_frozen(message="old"))

    assert record["status"] == status
    assert (record["pending_action"] or {}).get("code") == action
    assert record["message"] is None
    assert record["maintenance_window"] == ({"w": 1} if window else None)
    if plan_state == "canceled":
        assert record["approval"]["status"] == "withdrawn"


@pytest.mark.parametrize(
    "host_state,execution_state,error,intent,status,action",
    [
        ("pending", "paused", None, None, "paused", "execution_paused"),
        ("pending", "canceled", None, None, "canceled", None),
        ("pending", "running", None, None, "queued", "waiting_capacity"),
        (
            "running",
            "running",
            None,
            {"delivery": "agent", "unconfirmed": 1},
            "running",
            "send_unconfirmed",
        ),
        ("running", "running", None, {}, "running", "running"),
        ("succeeded", "running", None, None, "succeeded", "reboot_decision_pending"),
        ("succeeded", "done", None, None, "succeeded", "reconcile_reboot_queue"),
        (
            "failed",
            "done",
            {"direct_update": {"closed_by_administrator": True}},
            None,
            "failed",
            "closed_unresolved",
        ),
        (
            "failed",
            "done",
            {"direct_update": {"command_succeeded": True}},
            None,
            "failed",
            "update_unconfirmed",
        ),
        (
            "failed",
            "done",
            {"failures": [{"package": "a", "blockers": [{"message": "x"}]}]},
            None,
            "failed",
            "update_failed",
        ),
        (
            "skipped",
            "done",
            {"direct_update": {"status": "partial"}},
            None,
            "skipped",
            "verification_partial",
        ),
        ("skipped", "done", None, None, "skipped", None),
    ],
)
def test_direct_executed_host_record(
    monkeypatch, host_state, execution_state, error, intent, status, action
):
    host = NS(
        id=8,
        state=host_state,
        wave_index=0,
        error_details=error,
        mutation_intent=intent,
    )
    db = _DirectDb(
        PatchUpdatePlan=NS(id=4, state="approved", archived_at=None),
        PatchUpdatePlanHost=NS(id=6),
        PatchUpdateExecutionHost=host,
        PatchUpdateExecutionHostPackage=[
            NS(package_name="a", outcome="o", installed_version_after="2")
        ],
    )
    state = (
        direct.executions.EXECUTION_STATE_RUNNING
        if execution_state == "running"
        else execution_state
    )
    monkeypatch.setattr(direct, "_approval", lambda *_a: None)
    monkeypatch.setattr(direct, "_latest_execution", lambda *_a: NS(id=5, state=state))
    monkeypatch.setattr(direct, "window_problem", lambda *_a: None)
    monkeypatch.setattr(
        direct.patch_reboot_service, "is_wave_blocked_by_reboot_gate", lambda *_a: None
    )
    monkeypatch.setattr(direct, "_in_flight", lambda *_a: 1)
    monkeypatch.setattr(direct, "_current_hold", lambda *_a: None)

    record = direct._host_record(
        db, NS(requested_by=2, request={"max_parallel": 1}), _direct_frozen()
    )

    assert record["status"] == status
    assert (record["pending_action"] or {}).get("code") == action
    assert record["packages"][0]["installed_after"] == "2"
    if host_state == "running":
        assert record["delivery_confirmation_required"] is bool(
            intent.get("unconfirmed")
        )
    if error and "failures" in error:
        assert record["message"] == "a: x"
    queries = [
        "PatchUpdatePlan",
        "PatchUpdatePlanHost",
        "PatchUpdateExecutionHost",
        "PatchUpdateExecutionHostPackage",
        "PatchUpdateExecutionReboot",
    ]
    if state in direct.executions.NON_TERMINAL_EXECUTION_STATES:
        queries.append("PatchUpdateExecutionHost_id")
    assert db.log == queries


@pytest.mark.parametrize(
    "disposition,action",
    [
        ("already_in_progress", "already_in_progress"),
        ("blocked", "blocked"),
        ("no_changes", None),
    ],
)
def test_direct_unplanned_host_record(disposition, action):
    record = direct._host_record(
        _DirectDb(), NS(), _direct_frozen(plan_id=None, disposition=disposition)
    )
    assert (record["pending_action"] or {}).get("code") == action


@pytest.mark.parametrize(
    "status,verification,expected",
    [
        ("no_changes", {}, {"status": "success", "message": "rm"}),
        (
            "failed",
            {"status": "not_run"},
            {
                "status": "error",
                "message": "rm",
                "packages_updated": 0,
                "packages_failed": None,
            },
        ),
        (
            "failed",
            {
                "status": "unavailable",
                "command_succeeded": True,
                "message": "vm",
                "packages_updated": None,
            },
            {
                "status": "error",
                "message": "vm",
                "packages_updated": None,
                "packages_unrecorded": None,
                "verification": "unavailable",
                "reboot_required": None,
            },
        ),
        (
            "succeeded",
            {"status": "passed", "packages_updated": 1},
            {"status": "success", "verification": "complete", "reboot_required": True},
        ),
        ("already_in_progress", {}, {"status": "already_running", "operation_id": 77}),
        ("blocked", {}, {"status": "blocked", "message": "rm"}),
        ("queued", {}, {"status": "queued", "message": "Operation 9: rm"}),
    ],
)
def test_direct_update_response_shapes(monkeypatch, status, verification, expected):
    record = {
        "status": status,
        "hostname": "h",
        "plan_id": 1,
        "execution_id": 2,
        "pending_action": None,
        "message": "rm",
        "verification": verification,
        "reboot_evidence": (
            {"outcome": "ok", "value": True} if status == "succeeded" else None
        ),
    }
    monkeypatch.setattr(direct, "_host_record", lambda *_a: record)
    operation = NS(
        id=9,
        hosts=[{"system_id": 1, "operation_id": 77, "packages": [{"state": "held"}]}],
    )

    out = direct.update_response(None, operation, 1)

    for key, value in expected.items():
        assert out[key] == value, key
    assert out["packages_skipped"] == 1
    assert ("reboot_required" in out) is ("reboot_required" in expected)
    assert ("applied_at" in out) is (status == "succeeded")


# --- Remediation reads, verification and rule edits ------------------------


_NOW = datetime(2026, 1, 10, 12, 0)


class _Query:
    def __init__(self, result):
        self._result = result

    def filter(self, *_a):
        return self

    def order_by(self, *_a):
        return self

    def first(self):
        return self._result


class _DB:
    def __init__(self, **rows):
        self.rows = rows
        self.calls = []

    def query(self, entity, *_more):
        name = getattr(entity, "__name__", str(entity))
        self.calls.append(name)
        return _Query(self.rows.get(name))

    def commit(self):
        self.calls.append("commit")

    def rollback(self):
        self.calls.append("rollback")


def _finding(fid, state, *, score=None, severity=None):
    return {
        "id": fid,
        "system_id": 1,
        "cve_id": "CVE-1",
        "finding_key": "k",
        "verdict": rem.findings.VERDICT_CONFIRMED,
        "next_action": {"state": state, "why": f"why {fid}"},
        "package": {"name": "p", "fixed_version": "2", "candidate_version": None},
        "priority": None if score is None else {"score": score},
        "advisories": [{"id": fid, "severity": severity}],
        "exploitation": {"status": "listed"},
    }


def test_remediation_cve_entry_block_precedence():
    group = [
        _finding(2, rem.findings.ACTION_UPDATE_AVAILABLE, score=3),
        _finding(1, rem.findings.ACTION_STALE_EVIDENCE, score=8, severity="high"),
        _finding(3, rem.findings.ACTION_UNASSESSED, severity="low"),
    ]
    entry = rem._cve_entry(group, None)
    assert (entry["block_code"], entry["reason"]) == (
        rem.BLOCK_STALE_EVIDENCE,
        "why 1",
    )
    assert (entry["priority"], entry["severity"]) == (8, "high")
    assert entry["finding_ids"] == [2, 1, 3]
    assert entry["advisory_ids"] == [1, 2, 3]
    held = rem._cve_entry(group, {"code": "held_package", "message": "held"})
    assert (held["block_code"], held["reason"]) == ("held_package", "held")
    fixed = rem._cve_entry(group[:1], None)
    assert (fixed["expected"], fixed["block_code"], fixed["reason"]) == (
        rem.EXPECT_FIXED,
        None,
        None,
    )


def test_remediation_threshold_evidence_combines_architectures():
    def arch(version, reason=None):
        entry = {"manager": "apt"}
        if version is None:
            entry["reason"] = reason
        else:
            entry["installed"] = {"version": version}
        return entry

    def judge(*entries):
        return rem.threshold_evidence({"architectures": list(entries)}, "2")

    assert judge(arch("2"), arch("3")) == {"state": "met", "reason": None}
    assert judge(arch("3"), arch("1")) == {"state": "unmet", "reason": None}
    assert judge(arch("1"), arch(None, "first"), arch(None, "second")) == {
        "state": "unknown",
        "reason": "first",
    }


@pytest.mark.parametrize(
    "package, verdict, status, threshold, activation, outcome, extra",
    [
        ("openssl", "fixed", "reboot_pending", "2", None, "reboot_pending", None),
        ("openssl", "fixed", "verified_fixed", "2", None, "verified_fixed", None),
        ("openssl", "fixed", "failed", "2", None, "verified_fixed", "note"),
        ("kernel-core", "fixed", "failed", "2", None, "pending", "pending_reason"),
        ("openssl", "confirmed", "still", "2", None, "still_affected", None),
        ("openssl", "confirmed", "failed", "2", None, "failed", None),
        ("openssl", "confirmed", "other", "2", None, "pending", "pending_reason"),
        ("openssl", "fixed", "verified_fixed", "1", None, "pending", "pending_reason"),
        ("openssl", "confirmed", "failed", "1", None, "still_affected", None),
    ],
)
def test_remediation_per_cve_outcome_table(
    package, verdict, status, threshold, activation, outcome, extra
):
    f = rem.findings
    statuses = {
        "reboot_pending": f.REMEDIATION_REBOOT_PENDING,
        "verified_fixed": f.REMEDIATION_VERIFIED_FIXED,
        "failed": f.REMEDIATION_FAILED,
        "still": f.REMEDIATION_STILL_AFFECTED,
        "other": "other",
    }
    outcomes = {
        "reboot_pending": rem.OUTCOME_REBOOT_PENDING,
        "verified_fixed": rem.OUTCOME_VERIFIED_FIXED,
        "failed": rem.OUTCOME_FAILED,
        "pending": rem.OUTCOME_PENDING,
        "still_affected": rem.OUTCOME_STILL_AFFECTED,
    }
    item = NS(
        package_name=package,
        cves=[{"expected": rem.EXPECT_FIXED, "finding_key": "k", "fixed_version": "2"}],
    )
    found = {
        "verdict": f.VERDICT_FIXED if verdict == "fixed" else f.VERDICT_CONFIRMED,
        "remediation": {"status": statuses[status]},
        "activation": activation,
    }
    evidence = {
        "architectures": [{"manager": "apt", "installed": {"version": threshold}}]
    }
    rows, tally = rem._per_cve_outcomes(item, {"k": found}, evidence)
    assert rows[0]["outcome"] == outcomes[outcome]
    assert tally == {outcomes[outcome]: 1}
    assert [k for k in ("pending_reason", "note") if k in rows[0]] == (
        [extra] if extra else []
    )


@pytest.mark.parametrize(
    "state, resume, action",
    [
        ("ACTION_PENDING_VENDOR_FIX", "automatic", "wait_for_evidence"),
        ("ACTION_STALE_EVIDENCE", "automatic", "recheck_inventory"),
        ("ACTION_UNASSESSED", "operator", "assess_host"),
        ("ACTION_POTENTIALLY_VULNERABLE", "operator", "review_finding"),
    ],
)
def test_remediation_why_waiting_unplanned_block(monkeypatch, state, resume, action):
    monkeypatch.setattr(rem, "active_item", lambda *_a: None)
    monkeypatch.setattr(rem, "_policy_view", lambda *_a: {"id": None})
    out = rem.why_waiting(
        _DB(), _finding(1, getattr(rem.findings, state)), scope=None, now=_NOW
    )
    assert (out["resume"], out["next_action"]["code"]) == (resume, action)
    assert list(out)[-4:] == ["state", "blocking_condition", "resume", "next_action"]


@pytest.mark.parametrize(
    "usable, window_state, start, expected",
    [
        (False, "missing", None, ("window_unusable", "operator", "fix_window")),
        (True, "closed", None, ("awaiting_window", "operator", "start_execution")),
        (True, "open", None, ("ready_to_dispatch", "operator", "start_execution")),
        (False, "missing", 1, ("scheduled", "operator", "fix_window")),
    ],
)
def test_remediation_why_waiting_approved_window(
    monkeypatch, usable, window_state, start, expected
):
    item = NS(
        id=1,
        status=rem.ITEM_APPROVED,
        origin="operator",
        rule_ids=None,
        plan_id=2,
        plan_host_id=None,
        waiting=None,
    )
    plan = NS(
        id=2,
        name="n",
        state="approved",
        maintenance_window_id=None,
        scheduled_start_at=_NOW + timedelta(days=start) if start else None,
    )
    window = {
        "usable": usable,
        "state": window_state,
        "message": "m",
        "next_open_at": "t",
        "timezone": "UTC",
    }
    monkeypatch.setattr(rem, "active_item", lambda *_a: item)
    monkeypatch.setattr(rem, "_policy_view", lambda *_a: {"id": None})
    monkeypatch.setattr(rem.patch_scope, "plan_visible_to_scope", lambda *_a: False)
    monkeypatch.setattr(rem, "window_decision", lambda *_a, **_k: window)
    monkeypatch.setattr(rem, "item_is_automatic", lambda *_a: False)
    out = rem.why_waiting(
        _DB(PatchUpdatePlan=plan),
        _finding(1, rem.findings.ACTION_UPDATE_AVAILABLE),
        scope=set(),
        now=_NOW,
    )
    assert (out["state"], out["resume"], out["next_action"]["code"]) == expected
    assert out["plan"] is None


@pytest.mark.parametrize(
    "run_state, status, why",
    [
        ("paused", rem.ITEM_HELD, "paused why"),
        ("canceled", rem.ITEM_HELD, "the execution is canceled on this host"),
        ("skipped", rem.ITEM_HELD, "host offline"),
        ("failed", rem.ITEM_FAILED, "boom"),
    ],
)
def test_remediation_refresh_item_run_states(monkeypatch, run_state, status, why):
    emitted = []
    monkeypatch.setattr(rem, "_emit", lambda *_a, **kw: emitted.append(kw["context"]))
    item = NS(
        status=rem.ITEM_IN_PROGRESS,
        plan_id=1,
        plan_host_id=2,
        package_name="p",
        waiting={"code": "kept"},
        completed_at=None,
        execution_id=None,
        actor_user_id=None,
        actor_username=None,
    )
    db = _DB(
        PatchUpdatePlan=NS(archived_at=None, state="approved"),
        PatchUpdatePlanHost=NS(id=2, state="ok"),
        PatchUpdatePlanSelectedPackage=NS(state="selected"),
        PatchUpdateExecutionHost=NS(
            id=3,
            execution_id=4,
            state=run_state,
            completed_at=_NOW,
            skip_reasons=[{"code": "host_offline"}],
            error_details={"code": "boom"},
        ),
        PatchUpdateExecution=NS(pause_reason="paused why", cancel_reason=None),
    )
    rem.refresh_item(db, item, now=_NOW)
    assert (item.status, item.execution_id) == (status, 4)
    assert item.waiting["message"] == why
    assert item.waiting["code"] == ("kept" if status == rem.ITEM_HELD else status)
    assert emitted == [{"previous_status": rem.ITEM_IN_PROGRESS, "reason": why}]
    assert db.calls == [
        "PatchUpdatePlan",
        "PatchUpdatePlanHost",
        "PatchUpdatePlanSelectedPackage",
        "PatchUpdateExecutionHost",
        "PatchUpdateExecution",
        "commit",
    ]


def test_remediation_rule_edit_applies_every_changed_field(monkeypatch):
    emitted = []
    monkeypatch.setattr(rules, "validate_scope", lambda *_a: None)
    monkeypatch.setattr(rules, "rule_within_scope", lambda *_a: True)
    monkeypatch.setattr(rules, "_emit", lambda *_a, **kw: emitted.append(kw))
    rule = NS(
        id=1,
        name="old",
        description=None,
        mode="stage",
        scope_kind="all",
        scope_id=None,
        criteria={"kev_only": True},
        enabled=True,
        disabled_at=None,
        updated_by=None,
    )
    rules._update_locked(
        _DB(),
        rule,
        actor=NS(id=5),
        caller_scope=None,
        fields={
            "name": " new ",
            "mode": "dispatch",
            "scope_kind": "system",
            "scope_id": 7,
            "criteria": {"min_severity": "high"},
        },
    )
    assert (rule.name, rule.mode, rule.scope_kind, rule.scope_id) == (
        "new",
        "dispatch",
        "system",
        7,
    )
    assert rule.criteria == {"kev_only": False, "min_severity": "high"}
    assert (rule.enabled, rule.updated_by) == (False, 5)
    assert emitted == [{"definition_changed": True}]


def test_remediation_rule_matches_would_and_triggers(monkeypatch):
    def cve(key, expected, reason=None):
        return {
            "cve_id": key,
            "finding_key": key,
            "expected": expected,
            "reason": reason,
            "known_exploited": key != "c",
            "severity": None,
        }

    proposals = [
        {
            "state": rem.PROPOSAL_PROPOSABLE,
            "blocking": [],
            "cves": [cve("a", rem.EXPECT_FIXED), cve("c", rem.EXPECT_FIXED)],
        },
        {
            "state": rem.PROPOSAL_PROPOSABLE,
            "blocking": [],
            "cves": [cve("b", rem.EXPECT_REMAINS, "still open")],
        },
        {"state": rem.PROPOSAL_PROPOSABLE, "blocking": [], "cves": []},
    ]
    monkeypatch.setattr(rules, "rule_system_ids", lambda *_a: None)
    monkeypatch.setattr(rem, "build_proposals", lambda *_a, **_k: proposals)
    out = rules.matches(None, NS(mode="dispatch", criteria={"kev_only": True}))
    assert [(m["would"], m["would_reason"], m["triggers"]) for m in out] == [
        ("dispatch", None, ["a"]),
        ("wait", "still open", []),
    ]
    assert [(c["matches_rule"], c["triggers"]) for c in out[0]["cves"]] == [
        (True, True),
        (False, False),
    ]
    assert list(out[0])[-2:] == ["would", "would_reason"]


def test_remediation_revalidate_identities_blocker_order(monkeypatch):
    view = {
        "architecture": "amd64",
        "held": True,
        "metadata": {"state": "stale", "detail": None},
        "installed_version": "0",
        "installed_epoch": None,
        "offered_version": "3",
        "offered_epoch": None,
        "offered_architecture": "amd64",
        "package_manager": "apt",
    }
    extra = dict(view, architecture="i386")
    monkeypatch.setattr(
        rem.candidates, "current_governance", lambda *_a: (True, [view, extra])
    )
    monkeypatch.setattr(rem.candidates, "native_order_blocker", lambda *_a: None)
    monkeypatch.setattr(rem.candidates, "install_spec", lambda *_a: None)
    selected = NS(
        package_name="p",
        available_version_snapshot="2",
        details={"candidates": [{"package_architecture": "amd64"}]},
    )
    blockers, specs = rem.revalidate_identities(_DB(), NS(id=1), selected)
    c = rem.candidates
    assert [b["code"] for b in blockers] == [
        c.BLOCK_IDENTITY_ADDED,
        c.BLOCK_HELD,
        c.BLOCK_STALE,
        c.BLOCK_INSTALLED_CHANGED,
        c.BLOCK_CHANGED,
        c.BLOCK_IDENTITY,
    ]
    assert specs == []


# --- Dispatch, reboot verification, reconciliation and plan selection ------


NOW = datetime(2026, 1, 10, 12, 0, 0)


def _sp(name="pkg", details=None, version="2", row_id=1):
    return NS(
        id=row_id,
        package_name=name,
        details=details,
        available_version_snapshot=version,
    )


# --- live probe -------------------------------------------------------------


def _live(monkeypatch, argvs, results, snapshots=None):
    sent, judged = [], []
    monkeypatch.setattr(dsp.candidates, "live_argvs", lambda *a: argvs)

    def evaluate_live(**kw):
        judged.append(kw["outputs"])
        return [{"code": "judged", "message": "m"}]

    monkeypatch.setattr(dsp.candidates, "evaluate_live", evaluate_live)

    def run(_system, argv):
        sent.append(argv)
        result = results[len(sent) - 1]
        if isinstance(result, Exception):
            raise result
        return result

    sp = _sp(details={"candidates": snapshots or [{"package_manager": "dnf"}]})
    return dsp._live_probe(object(), sp, run), sent, judged


def test_dispatch_live_probe_accepts_absent_versionlock_and_shown_dry_run(
    monkeypatch,
):
    absent_stderr = "No such command: versionlock. Please use /usr/bin/dnf --help"
    argvs = [["dnf", "-q", "versionlock", "list"], ["dnf", "--assumeno", "x"], ["a"]]
    results = [
        dsp.DispatchResult(exit_code=1, stderr=absent_stderr),
        dsp.DispatchResult(
            exit_code=1, stdout="T " + dsp.candidates.DNF_ABORTED.upper()
        ),
        dsp.DispatchResult(exit_code=0, stdout="ok"),
    ]
    blockers, sent, judged = _live(monkeypatch, argvs, results)
    assert sent == argvs
    assert judged == [["", results[1].stdout, "ok"]]
    assert blockers == [{"code": "judged", "message": "m"}]


@pytest.mark.parametrize(
    "bad",
    [
        RuntimeError("boom"),
        dsp.DispatchResult(exit_code=1),
        dsp.DispatchResult(exit_code=0, error="transport_error"),
    ],
)
def test_dispatch_live_probe_stops_at_first_failed_command_and_dedups(monkeypatch, bad):
    snapshots = [{"package_manager": "apt"}, {"package_manager": "apt"}]
    blockers, sent, judged = _live(
        monkeypatch, [["one"], ["two"]], [bad, bad], snapshots
    )
    assert sent == [["one"], ["one"]]
    assert judged == []
    assert [b["code"] for b in blockers] == [dsp.candidates.BLOCK_PROBE_FAILED]
    assert blockers[0]["message"].startswith("the host could not confirm the holds")


def test_dispatch_live_probe_without_a_live_check_sends_nothing(monkeypatch):
    blockers, sent, _ = _live(monkeypatch, None, [])
    assert sent == []
    assert blockers == [
        {
            "code": dsp.candidates.BLOCK_PROBE_FAILED,
            "message": "no live check exists for this package identity",
        }
    ]


# --- revalidation -----------------------------------------------------------


def _patch_revalidation(monkeypatch, log, *, governed=True, views=(), **over):
    c = dsp.candidates

    def rec(name, value):
        def fn(*_a, **_k):
            log.append(name)
            return value() if callable(value) else value

        return fn

    values = {
        "policy": c.POLICY_REPOSITORY,
        "direct": [],
        "stale": [],
        "identities": ([], [("pkg", "spec")]),
        "live": [],
        "verdict": {"blockers": []},
        "host_check": True,
        "qualify": lambda: [],
        "spec": ("pkg", "built"),
    }
    values.update(over)
    monkeypatch.setattr(dsp, "_policy_path", rec("policy", values["policy"]))
    monkeypatch.setattr(direct, "revalidate_row", rec("direct", values["direct"]))
    monkeypatch.setattr(rem, "revalidate_row", rec("stale", values["stale"]))
    monkeypatch.setattr(
        rem, "revalidate_identities", rec("identities", values["identities"])
    )
    monkeypatch.setattr(dsp, "_live_probe", rec("live", values["live"]))
    monkeypatch.setattr(
        c, "current_governance", rec("governance", (governed, list(views)))
    )
    monkeypatch.setattr(c, "validate_candidate", rec("validate", values["verdict"]))
    monkeypatch.setattr(dsp, "list_origin_trusts", rec("trusts", lambda: []))
    monkeypatch.setattr(c, "has_host_check", rec("has_check", values["host_check"]))
    monkeypatch.setattr(c, "qualify_for_dispatch", rec("qualify", values["qualify"]))
    monkeypatch.setattr(c, "install_spec", rec("spec", values["spec"]))


def _revalidate(rows, dispatch=lambda *a: None):
    return dsp._revalidate_candidates(
        object(),
        system=NS(id=7),
        selected_packages=rows,
        dispatch_callable=dispatch,
        actor={"user_id": 1},
    )


def _approved(*arches, offered="2", **details):
    return {
        "candidates": [
            {"package_architecture": a, "offered_version": offered} for a in arches
        ],
        **details,
    }


def test_dispatch_revalidation_reads_trusts_once_and_collects_specs(monkeypatch):
    log = []
    _patch_revalidation(
        monkeypatch, log, views=[{"architecture": "a"}, {"architecture": "b"}]
    )
    rows = [
        _sp(details=_approved("a", "b")),
        _sp(details=_approved("a", "b"), row_id=2),
    ]
    failures, specs = _revalidate(rows)
    assert failures == []
    assert specs == {1: [("pkg", "built")] * 2, 2: [("pkg", "built")] * 2}
    per_arch = ["validate", "has_check", "qualify", "spec"]
    first = ["policy", "governance", "validate", "trusts", "has_check", "qualify"]
    assert log == first + ["spec"] + per_arch + ["policy", "governance"] + per_arch * 2


def test_dispatch_revalidation_first_refused_architecture_ends_the_row(monkeypatch):
    log = []
    refusal = {"code": "x", "message": "x"}
    _patch_revalidation(
        monkeypatch,
        log,
        views=[{"architecture": "a"}, {"architecture": "b"}],
        qualify=lambda: [refusal, refusal],
        spec=None,
    )
    failures, specs = _revalidate([_sp(details=_approved("a", "b"))])
    assert failures == [{"package": "pkg", "version": "2", "blockers": [refusal]}]
    assert list(failures[0]) == ["package", "version", "blockers"]
    assert specs == {}
    assert log.count("validate") == 1


@pytest.mark.parametrize(
    "details,views,version,codes",
    [
        ({}, [{"architecture": "a"}], "2", ["BLOCK_NOT_APPROVED"]),
        (_approved("a"), [{"architecture": "a"}], None, ["BLOCK_NOT_APPROVED"]),
        (
            _approved("a"),
            [{"architecture": "b"}],
            "2",
            ["BLOCK_IDENTITY_ADDED", "BLOCK_IDENTITY_MISSING"],
        ),
        (_approved("a", offered="1"), [{"architecture": "a"}], "2", ["BLOCK_CHANGED"]),
    ],
)
def test_dispatch_revalidation_stored_refusals_ask_nothing(
    monkeypatch, details, views, version, codes
):
    log = []
    _patch_revalidation(monkeypatch, log, views=views)
    failures, specs = _revalidate([_sp(details=details, version=version)])
    assert [b["code"] for b in failures[0]["blockers"]] == [
        getattr(dsp.candidates, c) for c in codes
    ]
    assert specs == {}
    assert log == ["policy", "governance"]


def test_dispatch_revalidation_missing_spec_blocks_and_no_callable_skips_host(
    monkeypatch,
):
    log = []
    _patch_revalidation(monkeypatch, log, views=[{"architecture": "a"}], spec=None)
    failures, _ = _revalidate([_sp(details=_approved("a"))])
    assert [b["code"] for b in failures[0]["blockers"]] == [
        dsp.candidates.BLOCK_IDENTITY
    ]
    log.clear()
    assert _revalidate([_sp(details=_approved("a"))], dispatch=None) == ([], {})
    assert log == ["policy", "governance", "validate"]


@pytest.mark.parametrize(
    "over,expected_log,blocked",
    [
        ({"stale": ["s"]}, ["policy", "stale"], ["s"]),
        (
            {"identities": (["i"], [])},
            ["policy", "stale", "identities"],
            ["i"],
        ),
        ({"live": ["l"]}, ["policy", "stale", "identities", "live"], ["l"]),
        ({}, ["policy", "stale", "identities", "live", "governance"], None),
    ],
)
def test_dispatch_revalidation_remediation_order(
    monkeypatch, over, expected_log, blocked
):
    log = []
    _patch_revalidation(
        monkeypatch,
        log,
        governed=False,
        policy=dsp.candidates.POLICY_ORDINARY,
        **over,
    )
    failures, specs = _revalidate([_sp(details={"scope_kind": "remediation"})])
    assert log == expected_log
    if blocked:
        assert failures[0]["blockers"] == blocked
        assert specs == {}
    else:
        assert failures == []
        assert specs == {1: [("pkg", "spec")]}


def test_dispatch_revalidation_direct_refusal_skips_governance(monkeypatch):
    log = []
    _patch_revalidation(monkeypatch, log, direct=["d"])
    failures, _ = _revalidate([_sp(details={"scope_kind": "direct_update"})])
    assert failures[0]["blockers"] == ["d"]
    assert log == ["policy", "direct"]


# --- reboot evidence ---------------------------------------------------------


def _evidence(rebooted, reason, pre_up, post_up, pre_k, post_k):
    return [
        ("rebooted", rebooted),
        ("reason", reason),
        ("pre_uptime_seconds", pre_up),
        ("post_uptime_seconds", post_up),
        ("pre_kernel_version", pre_k),
        ("post_kernel_version", post_k),
    ]


@pytest.mark.parametrize(
    "pre,post,expected",
    [
        (None, None, _evidence(False, "no_baseline", None, None, None, None)),
        (
            {},
            {"uptime_seconds": 1},
            _evidence(False, "no_baseline", None, 1, None, None),
        ),
        (
            {"uptime_seconds": 9},
            {},
            _evidence(False, "no_reboot_evidence", 9, None, None, None),
        ),
        (
            {"uptime_seconds": 9, "kernel_version": "a"},
            {"uptime_seconds": 1, "kernel_version": "b"},
            _evidence(True, "kernel_changed", 9, 1, "a", "b"),
        ),
        (
            {"uptime_seconds": 9, "kernel_version": "a"},
            {"uptime_seconds": 1, "kernel_version": "a"},
            _evidence(True, "uptime_reset", 9, 1, "a", "a"),
        ),
        (
            {"uptime_seconds": 9, "kernel_version": 1},
            {"uptime_seconds": 10, "kernel_version": 2},
            _evidence(False, "no_reboot_evidence", 9, 10, 1, 2),
        ),
    ],
)
def test_dispatch_reboot_evidence_reason_precedence(pre, post, expected):
    got = verify._evaluate_reboot_evidence(pre, post, None)
    assert list(got.items()) == expected


@pytest.mark.parametrize(
    "after,sent,proven",
    [(500, 100, True), (500, 600, False), (30, 0, False), (500, None, False)],
)
def test_dispatch_reboot_evidence_boot_instant(monkeypatch, after, sent, proven):
    monkeypatch.setattr(verify, "_boot_instant", lambda facts: facts["boot"])
    pre = {"uptime_seconds": 1, "boot": NOW}
    post = {"uptime_seconds": 2, "boot": NOW + timedelta(seconds=after)}
    sent_at = None if sent is None else NOW + timedelta(seconds=sent)
    got = verify._evaluate_reboot_evidence(pre, post, sent_at)
    assert got["rebooted"] is proven
    assert got["reason"] == ("boot_time_changed" if proven else "no_reboot_evidence")


# --- kernel activation -------------------------------------------------------


def _activation(**over):
    args = {
        "package_name": "kernel-core",
        "fixed_version": "0:5.2",
        "scheme": "rpm",
        "kernel_version": "5.2.x86_64",
        "kernel_observed_at": NOW,
        "reboot_required": None,
        "installed_packages": [],
        "compare": lambda s, a, b: (a > b) - (a < b),
        "now": NOW,
    }
    args.update(over)
    return activation.evaluate(**args)


@pytest.mark.parametrize(
    "over,state,reason",
    [
        ({"fixed_version": None, "kernel_version": None}, "unknown", "fixed version"),
        ({"kernel_version": ""}, "unknown", "has not been collected for"),
        ({"kernel_observed_at": NOW - timedelta(hours=73)}, "unknown", "too long ago"),
        ({"not_before": NOW}, "unknown", "since the update"),
        ({}, "active", None),
        ({"kernel_version": "5.1.x86_64"}, "reboot_pending", None),
        ({"compare": lambda *a: None}, "unknown", "could not be compared"),
    ],
)
def test_dispatch_activation_rpm_reason_precedence(over, state, reason):
    got = _activation(**over)
    assert got["state"] == state
    assert list(got) == ["state", "running", "observed_at", "reason"]
    if reason is None:
        assert got["reason"] is None
    else:
        assert reason in got["reason"] and got["running"] in (
            None,
            "5.2.x86_64",
        )


@pytest.mark.parametrize(
    "installed,over,state,reason",
    [
        (None, {}, "unknown", "not in the installed inventory"),
        ("linux-image-9", {"reboot_required": True}, "reboot_pending", None),
        ("linux-image-9", {"rebooted_since_install": True}, "active", None),
        ("linux-image-9", {}, "unknown", "same package"),
        ("linux-image-unsigned-9", {}, "reboot_pending", None),
        ("linux-image-unsigned-9", {"compare": lambda *a: 0}, "active", None),
        (
            "linux-image-unsigned-9",
            {"compare": lambda *a: None},
            "unknown",
            "could not be compared",
        ),
    ],
)
def test_dispatch_activation_debian(installed, over, state, reason):
    rows = [NS(name=installed, installed_version="1")] if installed else []
    got = _activation(
        package_name="linux-image-9",
        scheme="deb",
        kernel_version="9",
        fixed_version="2",
        installed_packages=rows,
        **over,
    )
    assert got["state"] == state and got["running"] == "9"
    assert got["reason"] is None if reason is None else reason in got["reason"]


# --- remediation gate and pass ----------------------------------------------


class _DispatchQuery:
    def __init__(self, first=None, rows=()):
        self._first, self._rows = first, list(rows)

    def filter(self, *_a):
        return self

    def order_by(self, *_a):
        return self

    def first(self):
        return self._first

    def all(self):
        return self._rows


def _gate(monkeypatch, **problems):
    log = []

    def rec(name, value):
        def fn(*_a, **_k):
            log.append(name)
            return problems.get(name, value)

        return fn

    rule = NS(id=1)
    monkeypatch.setattr(rem, "item_is_automatic", rec("automatic", True))
    monkeypatch.setattr(rem, "item_rules", rec("item_rules", [rule]))
    monkeypatch.setattr(recon.rules, "operator_problem", rec("operator", None))
    monkeypatch.setattr(recon.rules, "host_membership_problem", rec("member", None))
    monkeypatch.setattr(recon.rules, "criteria_problem", rec("criteria", None))
    monkeypatch.setattr(rem, "policy_problem", rec("policy", None))
    monkeypatch.setattr(recon, "_unexpected_work", rec("unexpected", None))
    monkeypatch.setattr(recon, "plan_items", rec("plan_items", []))
    monkeypatch.setattr(
        rem,
        "window_decision",
        rec("window", {"usable": True, "state": "open", "message": "w"}),
    )
    monkeypatch.setattr(rem, "host_online", rec("online", (True, None)))
    db = NS(query=lambda *_a: _DispatchQuery(first=NS()))
    plan = NS(maintenance_window_id=3, policy_snapshot=None)
    item = NS(id=5, system_id=9, package_name="p")
    return recon.gate(db, plan, [item], now=NOW), log


FULL_GATE = [
    "automatic",
    "item_rules",
    "operator",
    "item_rules",
    "member",
    "criteria",
    "policy",
    "plan_items",
    "unexpected",
    "window",
    "online",
]


def test_dispatch_gate_checks_in_order(monkeypatch):
    got, log = _gate(monkeypatch)
    assert got is None
    assert log == FULL_GATE


@pytest.mark.parametrize(
    "problems,code,last",
    [
        ({"automatic": False}, "rule_not_dispatching", "automatic"),
        ({"operator": "o"}, "rule_authority", "operator"),
        ({"member": "m"}, "rule_scope", "member"),
        ({"criteria": "c"}, "rule_scope", "criteria"),
        ({"policy": "p"}, "policy_blocked", "policy"),
        ({"unexpected": "u"}, "approval_scope", "unexpected"),
        (
            {"window": {"usable": True, "state": "closed", "message": "w"}},
            "window_closed",
            "window",
        ),
        ({"online": (False, "down")}, "host_offline", "online"),
    ],
)
def test_dispatch_gate_first_problem_wins(monkeypatch, problems, code, last):
    got, log = _gate(monkeypatch, **problems)
    assert got["code"] == code
    assert log[-1] == last
    assert log == FULL_GATE[: len(log)]


@pytest.mark.parametrize(
    "state,execution_id,automatic,running,expected",
    [
        ("draft", None, True, None, ["advance", "refresh", "try"]),
        ("approved", None, True, None, ["try"]),
        ("scheduled", 4, True, None, []),
        ("running", None, True, None, []),
        ("approved", 4, True, "running", ["interrupted", "actor", "drive"]),
        ("approved", None, False, "running", ["interrupted", "waiting"]),
        ("approved", 4, True, "paused", ["interrupted"]),
    ],
)
def test_dispatch_remediation_pass_steps(
    monkeypatch, state, execution_id, automatic, running, expected
):
    log = []
    item = NS(
        plan_id=1,
        status=rem.ITEM_STAGED,
        execution_id=execution_id,
        origin="rule",
    )
    plan = NS(id=1, state=state)

    def rec(name, value):
        def fn(*_a, **_k):
            log.append(name)
            return value

        return fn

    def advance(*_a):
        log.append("advance")
        plan.state = "approved"

    monkeypatch.setattr(rem, "refresh_items", lambda *_a: None)
    monkeypatch.setattr(rem, "item_is_automatic", lambda *_a: automatic)
    monkeypatch.setattr(rem, "item_rules", lambda *_a: [NS()])
    execution = NS(state=running) if running else None
    monkeypatch.setattr(recon, "_running_execution", lambda *_a: execution)
    monkeypatch.setattr(recon, "reconcile_interrupted", rec("interrupted", [1, 2]))
    monkeypatch.setattr(recon, "_waiting", rec("waiting", None))
    monkeypatch.setattr(recon, "advance_plan", advance)
    monkeypatch.setattr(recon, "try_dispatch", rec("try", {"started": True}))
    monkeypatch.setattr(recon.rules, "actor_for", rec("actor", NS()))
    monkeypatch.setattr(recon, "drive_execution", rec("drive", {"batches": 3}))
    monkeypatch.setattr(recon, "_scan_verifying", lambda *_a: None)
    monkeypatch.setattr(recon, "_scan_failed", lambda *_a, **_k: None)
    monkeypatch.setattr(recon, "_complete_drained", lambda *_a: None)
    # The active items first, then the plan they belong to.
    responses = [_DispatchQuery(rows=[item]), _DispatchQuery(first=plan)]
    db = NS(
        query=lambda *_a: responses.pop(0),
        refresh=lambda *_a: log.append("refresh"),
        rollback=lambda: log.append("rollback"),
    )
    report = recon.reconcile(db, now=NOW)
    assert not responses
    assert log == expected
    assert report == {
        "advanced": int("advance" in expected),
        "started": int("try" in expected),
        "dispatched_batches": 3 if "drive" in expected else 0,
        "reconciled_hosts": 2 if "interrupted" in expected else 0,
        "rechecked": 0,
    }


# --- Public snapshot and window schedule helpers -----------------------------


def test_advisory_snapshot_keeps_every_key_without_an_advisory():
    assert list(plans.advisory_snapshot(None).items()) == [
        ("advisory_id_snapshot", None),
        ("advisory_source_kind_snapshot", None),
        ("advisory_class_snapshot", None),
        ("advisory_severity_snapshot", None),
    ]


def test_advisory_snapshot_copies_the_advisory_fields():
    advisory = NS(id=7, source_kind="usn", advisory_class="security", severity="high")
    assert plans.advisory_snapshot(advisory) == {
        "advisory_id_snapshot": 7,
        "advisory_source_kind_snapshot": "usn",
        "advisory_class_snapshot": "security",
        "advisory_severity_snapshot": "high",
    }


@pytest.mark.parametrize(
    "raw, parsed",
    [
        (None, None),
        ("not json", None),
        (5, None),
        ('{"start_time": "01:00"}', {"start_time": "01:00"}),
    ],
)
def test_parse_window_schedule_returns_none_when_unreadable(raw, parsed):
    assert reboot.parse_window_schedule(raw) == parsed


def test_parse_window_schedule_returns_a_dict_as_is():
    schedule = {"day_of_week": [0]}
    assert reboot.parse_window_schedule(schedule) is schedule


# --- Hand-over binding and zero-valued plan host ids ---------------------------


def test_direct_schedule_work_binds_by_keyword_and_leaves_the_session_alone(
    monkeypatch,
):
    scheduled = []
    monkeypatch.setattr(direct_update_runner, "schedule", scheduled.append)
    # A bare object fails on any attribute the hand-over might read from it.
    direct.schedule_work(db=object(), plan_ids=[7, 3])
    assert scheduled == [7, 3]


class _RebindQuery(_Query):
    def __iter__(self):
        return iter(self._result)

    def populate_existing(self):
        return self

    def all(self):
        return list(self._result)


class _RebindDB(_DB):
    def query(self, entity, *_more):
        return _RebindQuery(super().query(entity)._result)

    def flush(self):
        self.calls.append("flush")


def _unbound_item(**over):
    values = {
        "system_id": 4,
        "package_name": "openssl",
        "status": rem.ITEM_STAGED,
        "waiting": None,
        "plan_id": None,
        "plan_host_id": None,
        "installed_version": "1",
        "candidate_version": "2",
        "cves": [],
        "completed_at": None,
    }
    return NS(**{**values, **over})


@pytest.mark.parametrize(
    "host, status, queried",
    [
        (NS(id=0), rem.ITEM_STAGED, ["PatchUpdatePlanSelectedPackage"]),
        (None, rem.ITEM_HELD, []),
    ],
)
def test_remediation_binding_looks_up_a_plan_host_with_id_zero(host, status, queried):
    db = _DB(PatchUpdatePlanSelectedPackage=NS(state="selected", details={}))
    item = _unbound_item()
    rem._bind_item(db, item, NS(id=5, state="draft", block_reasons=[]), host)
    assert db.calls == queried
    assert item.plan_host_id == (host.id if host else None)
    assert item.status == status


def test_remediation_rebinding_follows_a_plan_host_with_id_zero():
    item = _unbound_item(
        status=rem.ITEM_HELD, waiting={"code": "binding_lost"}, plan_id=5
    )
    row = NS(
        state="selected",
        details={},
        installed_version_snapshot="2",
        available_version_snapshot="3",
    )
    db = _RebindDB(
        PatchUpdatePlanHost=[NS(id=0, system_id=4)],
        PatchRemediationItem=[item],
        PatchUpdatePlanSelectedPackage=row,
    )
    rem.rebind_after_refresh(db, NS(id=5))
    assert db.calls == [
        "PatchUpdatePlanHost",
        "PatchRemediationItem",
        "PatchUpdatePlanSelectedPackage",
        "flush",
    ]
    assert (item.plan_host_id, item.status, item.waiting) == (0, rem.ITEM_STAGED, None)
    assert (item.installed_version, item.candidate_version) == ("2", "3")


def test_remediation_status_read_skips_the_lookup_for_a_falsy_plan_host_id():
    item = _unbound_item(status=rem.ITEM_CANCELED, plan_host_id=0)
    db = _DB()
    rem.refresh_item(db, item, now=datetime(2026, 1, 1))
    assert db.calls == ["commit"]
    assert item.status == rem.ITEM_CANCELED


@pytest.mark.parametrize(
    "skip_reasons, why",
    [
        (
            [
                {"code": "host_offline", "details": {"hostname": "other-host"}},
                {"code": "host_offline"},
                "window_closed",
            ],
            "host offline; window closed",
        ),
        ([], "skipped by the execution"),
        (None, "skipped by the execution"),
    ],
)
def test_remediation_skipped_run_reports_reason_codes_only(skip_reasons, why):
    item = _unbound_item()
    run = NS(execution_id=9, state="skipped", skip_reasons=skip_reasons)
    result = rem._run_status(_DB(), item, run, None, datetime(2026, 1, 1))
    assert result == (rem.ITEM_HELD, why, None)
    assert item.execution_id == 9
