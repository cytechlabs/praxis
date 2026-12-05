"""Whether an installed fix is the code that is actually running.

A fixed kernel package on disk protects nothing until the host boots into it.
This module compares what the host is running with the vendor's fixed version
for kernel packages and says so explicitly. It reads only evidence Praxis has
already collected (the installed package inventory and the host's reported
running kernel) and never contacts a host.

States for a kernel package whose installed revision meets the fixed version:

* ``active``: the running kernel is shown to meet the fixed version.
* ``reboot_pending``: the running kernel is shown to be older than the fixed
  version, or the host reports that a reboot is required. The fixed package is
  installed, and the vulnerable kernel is still running.
* ``unknown``: the running kernel evidence is missing, stale, predates the update
  or reboot it must reflect, or cannot be told apart from the previous build.
  This is never read as ``active``.

Packages that are not kernels return ``not_kernel``; the caller falls back to
the host's reboot indicator and any restart evidence it trusts.
"""

from __future__ import annotations

import re
from datetime import datetime, timedelta
from typing import Any, Dict, Iterable, Optional

ACTIVE = "active"
REBOOT_PENDING = "reboot_pending"
UNKNOWN = "unknown"
NOT_KERNEL = "not_kernel"

# Running-kernel evidence older than this cannot say what is running now.
RUNNING_KERNEL_MAX_AGE = timedelta(hours=72)

_RPM_KERNELS = re.compile(
    r"^kernel(-core|-uek|-uek-core|-rt|-rt-core|-debug|-debug-core|-64k|-64k-core)?$"
)
_DEB_KERNELS = re.compile(r"^linux-image-")
_ARCH_SUFFIX = re.compile(r"\.(x86_64|aarch64|i686|i386|ppc64le|s390x|noarch|armv7hl)$")


def is_kernel_package(name: str) -> bool:
    """Whether ``name`` is a package that carries a bootable kernel image."""
    return bool(_RPM_KERNELS.match(name) or _DEB_KERNELS.match(name))


def _running_release(kernel_version: str, scheme: Optional[str]) -> Optional[str]:
    text = (kernel_version or "").strip()
    if not text:
        return None
    if scheme == "rpm":
        return _ARCH_SUFFIX.sub("", text)
    return text


def _strip_epoch(version: str) -> str:
    return re.sub(r"^\d+:", "", version or "", count=1)


def _after(observed: Optional[datetime], reference: Optional[datetime]) -> bool:
    return reference is None or (observed is not None and observed > reference)


def evaluate(
    *,
    package_name: str,
    fixed_version: Optional[str],
    scheme: Optional[str],
    kernel_version: Optional[str],
    kernel_observed_at: Optional[datetime],
    reboot_required: Optional[bool],
    installed_packages: Iterable[Any],
    compare: Any,
    not_before: Optional[datetime] = None,
    rebooted_since_install: bool = False,
    now: Optional[datetime] = None,
) -> Dict[str, Any]:
    """Compare the running kernel with the fixed version for one kernel package.

    ``compare(scheme, left, right)`` is the native version ordering (negative,
    zero or positive, ``None`` when the versions cannot be compared).
    ``installed_packages`` are inventory rows with ``name`` and
    ``installed_version``. ``not_before`` is when the evidence must have been
    collected after (the finish of the update run, or of the reboot that
    followed it); evidence collected earlier cannot reflect that change.
    ``rebooted_since_install`` is true only when a reboot of this host was
    verified after the package was installed.
    """
    now = now or datetime.utcnow()
    if not is_kernel_package(package_name):
        return {"state": NOT_KERNEL, "running": None, "reason": None}
    out: Dict[str, Any] = {
        "state": UNKNOWN,
        "running": None,
        "observed_at": (
            kernel_observed_at.isoformat() + "Z" if kernel_observed_at else None
        ),
        "reason": None,
    }
    unusable = _unusable_evidence_reason(
        fixed_version, kernel_version, kernel_observed_at, not_before, now
    )
    if unusable is not None:
        out["reason"] = unusable
        return out
    out["running"] = kernel_version
    if scheme == "rpm":
        release = _running_release(kernel_version, scheme)
        _apply_order(out, compare(scheme, release or "", _strip_epoch(fixed_version)))
        return out
    # Debian family: the running kernel is named by its package, which the
    # inventory holds; the release string alone does not carry the build.
    wanted = {f"linux-image-{kernel_version}", f"linux-image-unsigned-{kernel_version}"}
    running_pkg = next(
        (p for p in installed_packages if getattr(p, "name", None) in wanted), None
    )
    if running_pkg is None:
        out["reason"] = (
            "the package of the running kernel is not in the installed inventory"
        )
        return out
    if running_pkg.name == package_name:
        _judge_same_package(out, reboot_required, rebooted_since_install)
        return out
    _apply_order(
        out, compare(scheme, running_pkg.installed_version or "", fixed_version)
    )
    return out


def _unusable_evidence_reason(
    fixed_version: Optional[str],
    kernel_version: Optional[str],
    kernel_observed_at: Optional[datetime],
    not_before: Optional[datetime],
    now: datetime,
) -> Optional[str]:
    """Why the evidence cannot be compared with the fix at all, or ``None``."""
    if fixed_version is None:
        return "the vendor fixed version is not known"
    if kernel_observed_at is None or not kernel_version:
        return "the running kernel has not been collected for this host"
    if now - kernel_observed_at > RUNNING_KERNEL_MAX_AGE:
        return "the running kernel was collected too long ago"
    if not _after(kernel_observed_at, not_before):
        return (
            "the running kernel has not been collected since the update "
            "or reboot finished"
        )
    return None


def _apply_order(out: Dict[str, Any], order: Optional[int]) -> None:
    """Record how the running kernel orders against the fixed version."""
    if order is None:
        out["reason"] = "the running kernel could not be compared with the fix"
    else:
        out["state"] = ACTIVE if order >= 0 else REBOOT_PENDING


def _judge_same_package(
    out: Dict[str, Any],
    reboot_required: Optional[bool],
    rebooted_since_install: bool,
) -> None:
    """The same package name runs and is installed: an in-place update to the
    same release string cannot be told apart from the old build without a reboot
    that was observed after the install."""
    if reboot_required is True:
        out["state"] = REBOOT_PENDING
    elif rebooted_since_install:
        out["state"] = ACTIVE
    else:
        out["reason"] = (
            "the running kernel cannot be told apart from the previous "
            "build of the same package"
        )
