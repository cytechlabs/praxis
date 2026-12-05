"""Operator-enabled remediation rules and their unattended evaluation.

A rule says which findings (known-exploited, a minimum severity, or named CVEs)
on which hosts (the whole fleet, one host, a group or a smart group) should be
remediated, and whether to stage a plan for review or dispatch it automatically.
A rule has no authority beyond the operator who enabled it and no policy of its
own: every plan it raises is built, approved, ringed, windowed, limited and
rebooted by the host's effective patch policy.

Evaluation runs after advisory and enrichment changes, after host inventory
refreshes, and on a periodic sweep, because a maintenance window opening or a
host returning produces no feed event. Every pass is idempotent: work already
covered by an active item is reused, never repeated.

Unattended progress of the plans a rule raises is in
``patch_remediation_reconcile_service``, which asks this module whether the
operator behind a rule still holds the authority to act.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import logging
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Any, Dict, List, Optional, Set

from sqlalchemy.orm import Session

from ..core.auth import SECRET_KEY, get_user_roles
from ..db.models import PatchRemediationRule, SmartGroupMembership, System, User
from . import patch_remediation_service as rem
from .access_authorization_service import scoped_system_ids
from .advisory_feeds.common import normalize_cve_id
from .audit_event_service import safe_emit

logger = logging.getLogger(__name__)

MODES = ("stage", "dispatch")
SCOPE_KINDS = ("all", "system", "group", "smart_group")
SEVERITIES = ("critical", "high", "medium", "low")
_SEVERITY_RANK = {name: i for i, name in enumerate(reversed(SEVERITIES))}
MAX_CVE_IDS = 200

AUDIT_RULE_CREATED = "patch_remediation_rule.created"
AUDIT_RULE_UPDATED = "patch_remediation_rule.updated"
AUDIT_RULE_ENABLED = "patch_remediation_rule.enabled"
AUDIT_RULE_DISABLED = "patch_remediation_rule.disabled"
AUDIT_RULE_DELETED = "patch_remediation_rule.deleted"
AUDIT_RULE_EVALUATED = "patch_remediation_rule.evaluated"


class RuleError(ValueError):
    """A rule request that cannot be honored, with a stable ``code``."""

    def __init__(self, message: str, code: str = "invalid") -> None:
        super().__init__(message)
        self.code = code


@dataclass
class RuleActor:
    """The operator a rule acts for: the one who enabled it."""

    id: int
    username: Optional[str]


# -- definition, scope ------------------------------------------------------------


def clean_criteria(raw: Optional[Dict[str, Any]]) -> Dict[str, Any]:
    """Validate and normalise rule criteria; at least one criterion is required."""
    raw = dict(raw or {})
    unknown = set(raw) - {"kev_only", "min_severity", "cve_ids"}
    if unknown:
        raise RuleError(f"unknown criteria: {sorted(unknown)}")
    out: Dict[str, Any] = {"kev_only": bool(raw.get("kev_only", False))}
    severity = raw.get("min_severity")
    if severity is not None:
        if severity not in SEVERITIES:
            raise RuleError(f"min_severity must be one of {list(SEVERITIES)}")
        out["min_severity"] = severity
    cves = raw.get("cve_ids")
    if cves is not None:
        cleaned = []
        for value in cves:
            cve = normalize_cve_id(str(value))
            if cve is None:
                raise RuleError(f"{value!r} is not a CVE identifier")
            cleaned.append(cve)
        if len(cleaned) > MAX_CVE_IDS:
            raise RuleError(f"at most {MAX_CVE_IDS} CVE identifiers")
        out["cve_ids"] = sorted(set(cleaned))
    if not (out["kev_only"] or out.get("min_severity") or out.get("cve_ids")):
        raise RuleError(
            "a rule needs at least one criterion: known-exploited, a minimum "
            "severity or named CVEs"
        )
    return out


def validate_scope(db: Session, scope_kind: str, scope_id: Optional[int]) -> None:
    """Refuse a scope selector that is unknown, incomplete or names no host."""
    if scope_kind not in SCOPE_KINDS:
        raise RuleError(f"scope_kind must be one of {list(SCOPE_KINDS)}")
    if scope_kind == "all":
        if scope_id is not None:
            raise RuleError("scope_id is not used for the whole fleet")
        return
    if scope_id is None:
        raise RuleError(f"scope_id is required for scope_kind {scope_kind}")
    ids = rule_system_ids_for(db, scope_kind, scope_id)
    if scope_kind == "system" and not ids:
        raise RuleError("the system does not exist")


def rule_system_ids_for(
    db: Session, scope_kind: str, scope_id: Optional[int]
) -> Optional[Set[int]]:
    """Hosts a scope selector names; ``None`` is the whole fleet."""
    if scope_kind == "all":
        return None
    if scope_kind == "system":
        return {
            row[0] for row in db.query(System.id).filter(System.id == int(scope_id))
        }
    if scope_kind == "group":
        return {
            row[0]
            for row in db.query(System.id).filter(System.group_id == int(scope_id))
        }
    return {
        row[0]
        for row in db.query(SmartGroupMembership.system_id).filter(
            SmartGroupMembership.smart_group_id == int(scope_id)
        )
    }


def rule_system_ids(db: Session, rule: PatchRemediationRule) -> Optional[Set[int]]:
    """Hosts the rule's scope names; ``None`` is the whole fleet."""
    return rule_system_ids_for(db, rule.scope_kind, rule.scope_id)


def rule_within_scope(
    db: Session, rule: PatchRemediationRule, scope: Optional[Set[int]]
) -> bool:
    """Whether a caller with fleet scope ``scope`` may see or change the rule.

    A rule over the whole fleet belongs to a tenant-wide caller. Any other rule
    is visible only when its resolved hosts are non-empty and all inside the
    caller's scope: a mixed, empty or hidden target set is not visible."""
    if scope is None:
        return True
    ids = rule_system_ids(db, rule)
    return ids is not None and bool(ids) and ids <= scope


def definition_digest(rule: PatchRemediationRule) -> str:
    """Identifies exactly what a rule selects and does, for the enable step."""
    body = json.dumps(
        {
            "mode": rule.mode,
            "scope_kind": rule.scope_kind,
            "scope_id": rule.scope_id,
            "criteria": rule.criteria,
        },
        sort_keys=True,
    )
    return hashlib.sha256(body.encode()).hexdigest()[:32]


CONFIRMATION_TTL = timedelta(minutes=15)
_UNSET: Any = object()
_CONFIRMATION_DOMAIN = b"praxis.patch-remediation.rule-enable.v1"


def _sign(body: bytes) -> str:
    key = hmac.new(_CONFIRMATION_DOMAIN, SECRET_KEY.encode(), hashlib.sha256).digest()
    return hmac.new(key, body, hashlib.sha256).hexdigest()


def can_enable(actor: Any) -> bool:
    """Whether the caller holds a role that may enable a rule."""
    return bool(set(get_user_roles(actor)) & {"admin", "maintainer"})


def issue_confirmation(
    rule: PatchRemediationRule, actor: Any, *, now: Optional[datetime] = None
) -> Dict[str, str]:
    """A short-lived confirmation for enabling this exact definition.

    It is issued only by a preview taken by the operator who will enable the rule
    and is bound to the rule, that operator and the definition previewed. It is
    never part of a rule's create, list or get representation."""
    issued = now or datetime.utcnow()
    expires = issued + CONFIRMATION_TTL
    body = json.dumps(
        {
            "rule": rule.id,
            "actor": actor.id,
            "digest": definition_digest(rule),
            "exp": int(expires.timestamp()),
        },
        sort_keys=True,
    ).encode()
    token = f"{base64.urlsafe_b64encode(body).decode()}.{_sign(body)}"
    return {"confirmation": token, "confirmation_expires_at": expires.isoformat() + "Z"}


def confirmation_problem(
    rule: PatchRemediationRule,
    actor: Any,
    confirmation: Optional[str],
    *,
    now: Optional[datetime] = None,
) -> Optional[str]:
    """Why a confirmation does not authorize enabling the rule now, or ``None``."""
    try:
        encoded, signature = (confirmation or "").split(".", 1)
        body = base64.urlsafe_b64decode(encoded.encode())
        claims = json.loads(body)
    except (ValueError, TypeError):
        return (
            "preview this rule and enable it with the confirmation the preview returned"
        )
    if not hmac.compare_digest(signature, _sign(body)):
        return "the confirmation is not valid"
    if claims.get("rule") != rule.id or claims.get("actor") != actor.id:
        return "the confirmation was issued for a different rule or operator"
    if claims.get("digest") != definition_digest(rule):
        return "the rule changed after it was previewed; preview it again"
    if (now or datetime.utcnow()).timestamp() > claims.get("exp", 0):
        return "the preview has expired; preview the rule again"
    return None


def _emit(action: str, rule: PatchRemediationRule, actor: Any, **context: Any) -> None:
    safe_emit(
        action=action,
        outcome="success",
        actor_user_id=getattr(actor, "id", None),
        actor_username=getattr(actor, "username", None),
        target_kind="patch_remediation_rule",
        target_id=str(rule.id),
        context={
            "rule_id": rule.id,
            "name": rule.name,
            "mode": rule.mode,
            "scope_kind": rule.scope_kind,
            "scope_id": rule.scope_id,
            "criteria": rule.criteria,
            "enabled": rule.enabled,
            **context,
        },
    )


# -- CRUD ----------------------------------------------------------------------------


def create_rule(
    db: Session,
    *,
    actor: Any,
    caller_scope: Optional[Set[int]],
    name: str,
    description: Optional[str],
    mode: str,
    scope_kind: str,
    scope_id: Optional[int],
    criteria: Dict[str, Any],
) -> PatchRemediationRule:
    """Create a rule, always disabled, inside the caller's fleet scope."""
    if mode not in MODES:
        raise RuleError(f"mode must be one of {list(MODES)}")
    validate_scope(db, scope_kind, scope_id)
    rule = PatchRemediationRule(
        name=name.strip(),
        description=description,
        enabled=False,
        mode=mode,
        scope_kind=scope_kind,
        scope_id=scope_id,
        criteria=clean_criteria(criteria),
        created_by=actor.id,
        updated_by=actor.id,
    )
    if not rule.name:
        raise RuleError("name is required")
    if not rule_within_scope(db, rule, caller_scope):
        raise RuleError("the rule's hosts are outside your fleet scope", "scope")
    if (
        db.query(PatchRemediationRule)
        .filter(PatchRemediationRule.name == rule.name)
        .first()
    ):
        raise RuleError("a rule with this name exists", "conflict")
    db.add(rule)
    db.commit()
    _emit(AUDIT_RULE_CREATED, rule, actor)
    return rule


def _lock_current(db: Session, rule: PatchRemediationRule) -> PatchRemediationRule:
    """Lock the rule's row and reload it, so what is judged or changed next is
    the definition as committed now and no other session can change it until
    this transaction ends. A caller's earlier copy may be stale."""
    locked = (
        db.query(PatchRemediationRule)
        .filter(PatchRemediationRule.id == rule.id)
        .with_for_update()
        .populate_existing()
        .first()
    )
    if locked is None:
        db.rollback()
        raise RuleError("the rule no longer exists", "not_found")
    return locked


def _authorize_current(
    db: Session, rule: PatchRemediationRule, caller_scope: Any
) -> None:
    """Judge the caller against the rule as it is committed now, under the lock,
    never against the copy they read earlier: another session may have moved the
    rule to hosts the caller has no scope over since. The scope is required
    explicitly (``None`` is a tenant-wide caller) and a rule outside it is
    reported as absent, exactly as it is to a reader. The transaction is ended
    and the lock released on refusal."""
    if caller_scope is _UNSET:
        db.rollback()
        raise RuleError("the caller's fleet scope is required to change a rule")
    if not rule_within_scope(db, rule, caller_scope):
        db.rollback()
        raise RuleError("not found", "scope")


def update_rule(
    db: Session,
    rule: PatchRemediationRule,
    *,
    actor: Any,
    caller_scope: Any = _UNSET,
    fields: Dict[str, Any],
) -> PatchRemediationRule:
    """Change a rule. Any change to what it selects or does disables it, so the
    new definition must be previewed and enabled again. The row is locked and
    reloaded first, so an edit and an enable of the same rule are serialized and
    the later one sees the earlier one's committed definition. The caller must
    hold scope over the rule as it is now and, when the edit moves it, over the
    hosts it would then reach. A refused edit leaves nothing changed and the
    lock released."""
    rule = _lock_current(db, rule)
    _authorize_current(db, rule, caller_scope)
    try:
        return _update_locked(
            db, rule, actor=actor, caller_scope=caller_scope, fields=fields
        )
    except RuleError:
        db.rollback()
        raise


def _apply_name(db: Session, rule: PatchRemediationRule, name: str) -> None:
    """Rename the rule; the name must be present and not another rule's."""
    name = name.strip()
    clash = (
        db.query(PatchRemediationRule)
        .filter(PatchRemediationRule.name == name, PatchRemediationRule.id != rule.id)
        .first()
    )
    if not name or clash:
        raise RuleError("a rule needs a unique name", "conflict")
    rule.name = name


def _apply_mode(rule: PatchRemediationRule, fields: Dict[str, Any]) -> bool:
    """Apply a requested mode; returns whether it changed the definition."""
    if fields.get("mode") is None or fields["mode"] == rule.mode:
        return False
    if fields["mode"] not in MODES:
        raise RuleError(f"mode must be one of {list(MODES)}")
    rule.mode = fields["mode"]
    return True


def _apply_scope(
    db: Session, rule: PatchRemediationRule, fields: Dict[str, Any]
) -> bool:
    """Apply a requested scope selector; returns whether it changed."""
    if fields.get("scope_kind") is None or (
        fields["scope_kind"] == rule.scope_kind
        and fields.get("scope_id", rule.scope_id) == rule.scope_id
    ):
        return False
    validate_scope(db, fields["scope_kind"], fields.get("scope_id"))
    rule.scope_kind = fields["scope_kind"]
    rule.scope_id = fields.get("scope_id")
    return True


def _apply_criteria(rule: PatchRemediationRule, fields: Dict[str, Any]) -> bool:
    """Apply requested criteria; returns whether the normalised form differs."""
    if fields.get("criteria") is None:
        return False
    cleaned = clean_criteria(fields["criteria"])
    if cleaned == rule.criteria:
        return False
    rule.criteria = cleaned
    return True


def _update_locked(
    db: Session,
    rule: PatchRemediationRule,
    *,
    actor: Any,
    caller_scope: Optional[Set[int]],
    fields: Dict[str, Any],
) -> PatchRemediationRule:
    """The edit itself, on a rule row this transaction already holds locked and
    that the caller has been authorized to change as it stands."""
    if "name" in fields and fields["name"] is not None:
        _apply_name(db, rule, fields["name"])
    if "description" in fields:
        rule.description = fields["description"]
    mode_changed = _apply_mode(rule, fields)
    scope_changed = _apply_scope(db, rule, fields)
    criteria_changed = _apply_criteria(rule, fields)
    changed = mode_changed or scope_changed or criteria_changed
    if not rule_within_scope(db, rule, caller_scope):
        db.rollback()
        raise RuleError("the rule's hosts are outside your fleet scope", "scope")
    if changed and rule.enabled:
        rule.enabled = False
        rule.disabled_at = datetime.utcnow()
    rule.updated_by = actor.id
    db.commit()
    _emit(AUDIT_RULE_UPDATED, rule, actor, definition_changed=changed)
    return rule


def delete_rule(
    db: Session,
    rule: PatchRemediationRule,
    *,
    actor: Any,
    caller_scope: Any = _UNSET,
) -> None:
    """Delete a rule; items it staged remain. The caller must hold scope over the
    rule as it is committed now."""
    rule = _lock_current(db, rule)
    _authorize_current(db, rule, caller_scope)
    _emit(AUDIT_RULE_DELETED, rule, actor)
    db.delete(rule)
    db.commit()


def set_enabled(
    db: Session,
    rule: PatchRemediationRule,
    *,
    actor: Any,
    enabled: bool,
    confirmation: Optional[str] = None,
    caller_scope: Any = _UNSET,
) -> PatchRemediationRule:
    """Enable only a definition this operator has just previewed, while they
    still hold an operator role and fleet scope over every host of the rule.
    Disabling takes effect on the next dispatch check but, like every change,
    needs scope over the rule as it stands now.

    The row is locked and reloaded before the confirmation is judged, and the
    flag is written in the same transaction. A rule edited after it was
    previewed, by any session, therefore fails the digest check against the
    definition committed now, and an edit that follows waits for this commit and
    disables the rule it changes."""
    rule = _lock_current(db, rule)
    _authorize_current(db, rule, caller_scope)
    if enabled:
        problem = confirmation_problem(rule, actor, confirmation)
        if problem:
            db.rollback()
            raise RuleError(problem, "preview_required")
        if not can_enable(actor):
            db.rollback()
            raise RuleError("only an administrator or maintainer may enable a rule")
        rule.enabled = True
        rule.enabled_by = actor.id
        rule.enabled_at = datetime.utcnow()
        rule.disabled_at = None
        action = AUDIT_RULE_ENABLED
    else:
        rule.enabled = False
        rule.disabled_at = datetime.utcnow()
        action = AUDIT_RULE_DISABLED
    rule.updated_by = actor.id
    db.commit()
    _emit(action, rule, actor)
    return rule


# -- matching and preview ---------------------------------------------------------------


def _matching_cves(
    rule: PatchRemediationRule, proposal: Dict[str, Any]
) -> List[Dict[str, Any]]:
    crit = rule.criteria or {}
    floor = _SEVERITY_RANK.get(crit.get("min_severity") or "", None)
    named = set(crit.get("cve_ids") or [])
    out = []
    for cve in proposal["cves"]:
        if crit.get("kev_only") and not cve["known_exploited"]:
            continue
        if floor is not None and _SEVERITY_RANK.get(cve["severity"] or "", -1) < floor:
            continue
        if named and (cve["cve_id"] or "").upper() not in named:
            continue
        out.append(cve)
    return out


def _snapshot_ids(rule_ids: Optional[Set[int]], scope: Optional[Set[int]]):
    if rule_ids is None:
        return scope
    return rule_ids if scope is None else rule_ids & scope


def _match_ids(
    db: Session,
    rule: PatchRemediationRule,
    scope: Optional[Set[int]],
    system_ids: Optional[Set[int]],
) -> Optional[Set[int]]:
    """The rule's hosts narrowed by the viewer scope and the requested hosts;
    ``None`` is the whole fleet."""
    ids = _snapshot_ids(rule_system_ids(db, rule), scope)
    if system_ids is not None:
        ids = system_ids if ids is None else ids & system_ids
    return ids


def _would(
    rule: PatchRemediationRule,
    proposal: Dict[str, Any],
    selected: List[Dict[str, Any]],
    addressed: List[Dict[str, Any]],
) -> Dict[str, Optional[str]]:
    """What the rule would do with a change now, and why it would wait."""
    if proposal["state"] == rem.PROPOSAL_PROPOSABLE and addressed:
        return {
            "would": "dispatch" if rule.mode == "dispatch" else "stage",
            "would_reason": None,
        }
    return {
        "would": "wait",
        "would_reason": (
            proposal["blocking"][0]["message"]
            if proposal["blocking"]
            else (selected[0]["reason"] or "no update addresses the CVE yet")
        ),
    }


def _match_entry(
    rule: PatchRemediationRule,
    proposal: Dict[str, Any],
    selected: List[Dict[str, Any]],
) -> Dict[str, Any]:
    """A package change annotated with the CVEs the rule selects and triggers."""
    addressed = [c for c in selected if c["expected"] == rem.EXPECT_FIXED]
    # A trigger is a CVE the rule's criteria select that this change is
    # expected to fix. A CVE the rule selects but the change leaves open, or
    # one the change fixes that the rule does not select, never triggers.
    trigger_keys = {c["finding_key"] for c in addressed}
    selected_keys = {c["finding_key"] for c in selected}
    return {
        **proposal,
        "matched_cves": [c["cve_id"] for c in selected],
        "triggers": [c["cve_id"] for c in addressed],
        "cves": [
            {
                **c,
                "matches_rule": c["finding_key"] in selected_keys,
                "triggers": c["finding_key"] in trigger_keys,
            }
            for c in proposal["cves"]
        ],
        **_would(rule, proposal, selected, addressed),
    }


def matches(
    db: Session,
    rule: PatchRemediationRule,
    *,
    scope: Optional[Set[int]] = None,
    system_ids: Optional[Set[int]] = None,
    now: Optional[datetime] = None,
) -> List[Dict[str, Any]]:
    """Package changes whose CVEs the rule selects, with what the rule would do
    now: ``stage``, ``dispatch`` once approved, or ``wait`` with the reason."""
    ids = _match_ids(db, rule, scope, system_ids)
    if ids is not None and not ids:
        return []
    out = []
    for proposal in rem.build_proposals(db, ids, viewer_scope=scope, now=now):
        selected = _matching_cves(rule, proposal)
        if selected:
            out.append(_match_entry(rule, proposal, selected))
    return out


def preview(
    db: Session,
    rule: PatchRemediationRule,
    *,
    scope: Optional[Set[int]],
    actor: Any = None,
) -> Dict[str, Any]:
    """What the rule would do now. When ``actor`` may enable the rule, the
    preview also carries the confirmation that enabling must quote."""
    found = matches(db, rule, scope=scope)
    counts: Dict[str, int] = {}
    for m in found:
        counts[m["would"]] = counts.get(m["would"], 0) + 1
    out = {
        "rule_id": rule.id,
        "mode": rule.mode,
        "evaluated_at": datetime.utcnow().isoformat() + "Z",
        "counts": counts,
        "matches": found,
        "confirmation": None,
        "confirmation_expires_at": None,
    }
    if rule.id is not None and actor is not None and can_enable(actor):
        out.update(issue_confirmation(rule, actor))
    return out


# -- evaluation ----------------------------------------------------------------------------


def actor_for(db: Session, rule: PatchRemediationRule) -> Optional[RuleActor]:
    """The active operator whose authority the rule uses, if any."""
    user = (
        db.query(User).filter(User.id == rule.enabled_by).first()
        if rule.enabled_by
        else None
    )
    if user is None or not user.is_active:
        return None
    return RuleActor(id=user.id, username=user.username)


def user_authority_problem(
    db: Session, user_id: Optional[int], system_ids: Set[int]
) -> Optional[str]:
    """Why a person may not change these hosts now, or ``None``: they must still
    be active, hold an operator role and hold fleet scope over every host. Read
    from current state each time; nothing is carried over from an earlier check."""
    user = db.query(User).filter(User.id == user_id).first() if user_id else None
    if user is None or not user.is_active:
        return "the operator is no longer active"
    if not set(get_user_roles(user)) & {"admin", "maintainer"}:
        return "the operator no longer holds an operator role"
    scope = scoped_system_ids(db, user)
    if scope is not None and not system_ids <= scope:
        return "the operator no longer has fleet scope over the hosts"
    return None


def operator_problem(db: Session, rule: PatchRemediationRule) -> Optional[str]:
    """Why the operator who enabled the rule may no longer act for it at all, or
    ``None``: still active and still holding an operator role. Fleet scope is
    judged host by host, for the hosts the work is about to touch."""
    user = (
        db.query(User).filter(User.id == rule.enabled_by).first()
        if rule.enabled_by
        else None
    )
    if user is None or not user.is_active:
        return "the operator who enabled the rule is no longer active"
    if not set(get_user_roles(user)) & {"admin", "maintainer"}:
        return "the operator who enabled the rule no longer holds an operator role"
    return None


def authority_problem(db: Session, rule: PatchRemediationRule) -> Optional[str]:
    """Why the rule's enabling operator may no longer act for it, or ``None``."""
    user = (
        db.query(User).filter(User.id == rule.enabled_by).first()
        if rule.enabled_by
        else None
    )
    if user is None or not user.is_active:
        return "the operator who enabled the rule is no longer active"
    if not set(get_user_roles(user)) & {"admin", "maintainer"}:
        return "the operator who enabled the rule no longer holds an operator role"
    scope = scoped_system_ids(db, user)
    if not rule_within_scope(db, rule, scope):
        return (
            "the operator who enabled the rule no longer has fleet scope over its hosts"
        )
    return None


def host_membership_problem(
    db: Session, rule: PatchRemediationRule, system_id: int
) -> Optional[str]:
    """Why one frozen host is no longer one the rule may act on, or ``None``:
    it left the rule's scope, or the enabling operator lost fleet scope over it."""
    ids = rule_system_ids(db, rule)
    if ids is not None and system_id not in ids:
        return "the host is no longer in the rule's scope"
    user = (
        db.query(User).filter(User.id == rule.enabled_by).first()
        if rule.enabled_by
        else None
    )
    if user is None:
        return "the operator who enabled the rule is no longer active"
    scope = scoped_system_ids(db, user)
    if scope is not None and system_id not in scope:
        return (
            "the operator who enabled the rule no longer has fleet scope over the host"
        )
    return None


def criteria_problem(
    db: Session, rule: PatchRemediationRule, system_id: int, package_name: str
) -> Optional[str]:
    """Why the rule, as it stands, no longer selects this package on this host,
    or ``None``. The rule's criteria are applied to current findings again."""
    for found in matches(db, rule, system_ids={system_id}):
        if found["package_name"] == package_name and found["triggers"]:
            return None
    return (
        "no CVE the rule selects is still expected to be fixed by this change on "
        "this host"
    )


def evaluate_rule(
    db: Session,
    rule: PatchRemediationRule,
    *,
    trigger: str,
    system_ids: Optional[Set[int]] = None,
    now: Optional[datetime] = None,
) -> Dict[str, Any]:
    """Stage plans for the rule's current matches. Repeats reuse existing items."""
    now = now or datetime.utcnow()
    summary: Dict[str, Any] = {
        "trigger": trigger,
        "evaluated_at": now.isoformat() + "Z",
        "staged": 0,
        "deduplicated": 0,
        "waiting": 0,
    }
    problem = authority_problem(db, rule)
    if problem is not None:
        summary["error"] = problem
        rule.last_evaluated_at = now
        rule.last_evaluation = summary
        db.commit()
        return summary
    actor = actor_for(db, rule)
    found = matches(db, rule, system_ids=system_ids, now=now)
    # Work already tracked is passed along too, so an overlapping rule is
    # recorded behind the existing item instead of repeating it.
    proposable = [
        m
        for m in found
        if m["would"] in ("stage", "dispatch") or m["state"] == rem.PROPOSAL_IN_PROGRESS
    ]
    summary["waiting"] = sum(
        1
        for m in found
        if m["would"] == "wait" and m["state"] != rem.PROPOSAL_IN_PROGRESS
    )
    result = rem.stage_proposals(
        db,
        proposable,
        origin="rule",
        actor=actor,
        rule=rule,
        rationale={
            "rule": {
                "id": rule.id,
                "name": rule.name,
                "mode": rule.mode,
                "criteria": rule.criteria,
                "scope_kind": rule.scope_kind,
                "scope_id": rule.scope_id,
            },
            "trigger": trigger,
            "matched_cves": sorted({c for m in proposable for c in m["triggers"]}),
        },
    )
    summary["staged"] = len(result["items"])
    summary["deduplicated"] = sum(
        1 for s in result["skipped"] if s["code"] == rem.BLOCK_IN_PROGRESS
    )
    rule.last_evaluated_at = now
    rule.last_evaluation = summary
    db.commit()
    safe_emit(
        action=AUDIT_RULE_EVALUATED,
        outcome="success",
        actor_user_id=actor.id if actor else None,
        actor_username=actor.username if actor else None,
        target_kind="patch_remediation_rule",
        target_id=str(rule.id),
        context={"rule_id": rule.id, "rule": rule.name, **summary},
    )
    return summary


def evaluate_rules(
    db: Session,
    *,
    trigger: str,
    system_ids: Optional[Set[int]] = None,
    now: Optional[datetime] = None,
) -> List[Dict[str, Any]]:
    """Evaluate every enabled rule, lowest id first, so overlapping rules reach
    the same items in a stable order."""
    out = []
    for rule in (
        db.query(PatchRemediationRule)
        .filter(PatchRemediationRule.enabled.is_(True))
        .order_by(PatchRemediationRule.id.asc())
    ):
        try:
            out.append(
                {
                    "rule_id": rule.id,
                    **evaluate_rule(
                        db, rule, trigger=trigger, system_ids=system_ids, now=now
                    ),
                }
            )
        except Exception as exc:  # pylint: disable=broad-except
            db.rollback()
            logger.warning("remediation rule %s evaluation failed: %s", rule.id, exc)
    return out


def evaluate_after_change(
    db: Session, system_ids: Optional[Set[int]], *, trigger: str
) -> None:
    """Best-effort hook after an advisory, enrichment or inventory change. It
    never raises into the change that triggered it; the periodic sweep repairs
    anything this misses."""
    try:
        if (
            db.query(PatchRemediationRule.id)
            .filter(PatchRemediationRule.enabled.is_(True))
            .first()
            is None
        ):
            return
        evaluate_rules(db, trigger=trigger, system_ids=system_ids)
    except Exception as exc:  # pylint: disable=broad-except
        db.rollback()
        logger.warning("remediation evaluation after %s failed: %s", trigger, exc)
