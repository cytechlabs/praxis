"""Audit event for an airgap import or export request that was refused.

The refusal's own message and context carry paths, bundle-supplied strings,
operator input and exception text. They go back to the caller, but none of
them belongs in the audit log or an external sink. The event keeps a reason
code from a fixed set and, at most, UUID-shaped bundle identifiers.
"""

from __future__ import annotations

import hashlib
import json
import re
from typing import Any, Dict, Optional

# Values of a refusal's ``context["reason"]`` that may be recorded. Any other
# value falls back to the refusal's class code.
_REASON_CODES = frozenset(
    {
        "all_mirrors_dropped",
        "bundle_id_not_uuid",
        "channel_repo_mirror_orphaned",
        "channel_slug_invalid",
        "descriptor_file_missing",
        "descriptor_malformed",
        "descriptor_unreadable",
        "force_refused_on_completed_import",
        "force_reuse_kind_mismatch",
        "force_reuse_parent_bundle_id_mismatch",
        "import_in_progress",
        "mirror_slug_invalid",
        "missing_descriptor_path",
        "new_mirror_in_delta_scope",
        "no_armored_public_keys",
        "no_parent_bundle_id",
        "pin_run_missing",
        "pin_run_not_ok",
        "pin_run_wrong_mirror",
        "profile_channel_orphaned",
        "profile_slug_invalid",
        "tar_corrupt",
        "tar_io_error",
    }
)

# A read that broke, as opposed to a check that said no.
_FAILURE_REASON_CODES = frozenset({"descriptor_unreadable", "tar_io_error"})

_BUNDLE_ID = re.compile(r"[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}")


def refusal_event(
    *,
    action: str,
    target_kind: str,
    actor_user_id: Optional[int],
    code: str,
    refusal_context: Dict[str, Any],
    identifier: str,
    target_id: Optional[str] = None,
) -> Dict[str, Any]:
    """Return the ``safe_emit`` arguments for one refused request.

    ``identifier`` names the single context key to keep, if its value is a
    bundle id. Without a ``target_id``, identical recorded events share one
    derived from what is recorded.
    """
    reason = refusal_context.get("reason")
    reason_code = reason if reason in _REASON_CODES else code
    context = {"reason_code": reason_code}
    value = refusal_context.get(identifier)
    if isinstance(value, str) and _BUNDLE_ID.fullmatch(value):
        context[identifier] = value
    if target_id is None:
        target_id = hashlib.sha256(
            json.dumps(context, sort_keys=True).encode("utf-8")
        ).hexdigest()[:32]
    return {
        "action": action,
        "outcome": "failure" if reason_code in _FAILURE_REASON_CODES else "denied",
        "actor_user_id": actor_user_id,
        "target_kind": target_kind,
        "target_id": target_id,
        "context": context,
    }
