"""Origin normalization and validation with no database dependency.

Shared by the trust service and the application mapping validator, so the
offline mapping CLI can check origins without any database configuration.
"""

from __future__ import annotations

import re
from typing import Optional
from urllib.parse import SplitResult, urlsplit

MANAGER_APT = "apt"
MANAGER_RPM = "rpm"
VALID_MANAGERS = frozenset({MANAGER_APT, MANAGER_RPM})

_SAFE_PACKAGE_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9.+_:~-]{0,255}$")
_RPM_REPO_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:@+-]{0,199}$")
_SUITE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._+-]{0,99}$")
MAX_ORIGIN_LENGTH = 500
MAX_CHANNEL_LENGTH = 255
MAX_CHANNELS = 20

_APT_SCHEMES = frozenset({"http", "https", "ftp", "file", "cdrom"})
_DEFAULT_PORTS = {"http": 80, "https": 443, "ftp": 21}


class OriginTrustError(ValueError):
    """An invalid trusted-origin request."""

    def __init__(self, message: str, code: str = "invalid") -> None:
        super().__init__(message)
        self.code = code


# -- origin normalization ----------------------------------------------------


def package_manager_for_type(package_type: Optional[str]) -> Optional[str]:
    """``apt`` or ``rpm`` for an inventory ``package_type``, else None."""
    if package_type in ("deb", "apt", "dpkg"):
        return MANAGER_APT
    if package_type in ("rpm", "dnf", "yum"):
        return MANAGER_RPM
    return None


def _usable_url_text(url: Optional[str]) -> Optional[str]:
    """``url`` trimmed, or None when it is not a bounded single-token string."""
    if not url or not isinstance(url, str):
        return None
    text = url.strip()
    if not text or len(text) > 2048 or any(c.isspace() or ord(c) < 32 for c in text):
        return None
    return text


def _local_location(parts: SplitResult, scheme: str) -> str:
    """``scheme:path`` for a local source, or empty when it names a host or no
    path."""
    path = parts.path.rstrip("/") if parts.netloc == "" else ""
    return f"{scheme}:{path}" if path else ""


def _network_location(parts: SplitResult, scheme: str) -> str:
    """``scheme://host[:port]/path`` without credentials, or empty without a
    host. Raises ValueError for a host or port that cannot be parsed."""
    host = (parts.hostname or "").lower()
    if not host:
        return ""
    port = parts.port
    netloc = f"[{host}]" if ":" in host else host
    if port is not None and port != _DEFAULT_PORTS.get(scheme):
        netloc = f"{netloc}:{port}"
    return f"{scheme}://{netloc}{parts.path.rstrip('/')}"


def normalize_apt_origin(url: Optional[str]) -> Optional[str]:
    """A repository URL reduced to scheme, host, port and path.

    Credentials, query and fragment are dropped, so a source line that embeds a
    password never reaches storage or an API response. The scheme and host are
    lower-cased, a default port and any trailing slash are removed. Returns None
    for anything that is not a usable repository location.
    """
    text = _usable_url_text(url)
    if text is None:
        return None
    try:
        parts = urlsplit(text)
        scheme = parts.scheme.lower()
        if scheme not in _APT_SCHEMES:
            return None
        if scheme in ("file", "cdrom"):
            result = _local_location(parts, scheme)
        else:
            result = _network_location(parts, scheme)
    except ValueError:
        return None
    if not result or len(result) > MAX_ORIGIN_LENGTH:
        return None
    return result


def normalize_rpm_repo_id(value: Optional[str]) -> Optional[str]:
    """The repository id as the package manager prints it, or None."""
    if not value or not isinstance(value, str):
        return None
    text = value.strip()
    if text.startswith("@"):
        # Installed-from markers such as ``@commandline`` are not repositories.
        return None
    return text if _RPM_REPO_ID_RE.match(text) else None


def validate_origin(package_manager: str, origin: str) -> str:
    """The canonical stored form of a trusted origin, or an error."""
    if package_manager not in VALID_MANAGERS:
        raise OriginTrustError("package_manager must be 'apt' or 'rpm'")
    if package_manager == MANAGER_APT:
        normalized = normalize_apt_origin(origin)
        if normalized is None or normalized.split(":", 1)[0] not in ("http", "https"):
            raise OriginTrustError(
                "an APT origin must be an http or https repository URL"
            )
        return normalized
    normalized = normalize_rpm_repo_id(origin)
    if normalized is None:
        raise OriginTrustError("an RPM origin must be a repository id")
    return normalized


def rpm_identity(
    epoch: Optional[int], version_release: Optional[str], arch: Optional[str]
) -> Optional[str]:
    """``epoch:version-release.arch``, the exact identity a record is bound to,
    or None when any part is not recorded. An unrecorded epoch is not zero."""
    if epoch is None or not version_release or not arch:
        return None
    return f"{epoch}:{version_release}.{arch}"


_DEB_EPOCH_RE = re.compile(r"^(\d+):(.+)$")


def deb_identity(version: Optional[str], arch: Optional[str]) -> Optional[str]:
    """The exact identity of an installed Debian package in the same
    ``epoch:version.arch`` form as an RPM: the epoch dpkg prints inside the
    version (none means zero), the rest of the version and the architecture.
    None when the version or architecture is not recorded."""
    if not version or not arch:
        return None
    found = _DEB_EPOCH_RE.match(version.strip())
    epoch, rest = (int(found.group(1)), found.group(2)) if found else (0, version)
    return rpm_identity(epoch, rest, arch)


def package_identity(
    package_type: Optional[str],
    epoch: Optional[int],
    version: Optional[str],
    arch: Optional[str],
) -> Optional[str]:
    """The exact installed identity a recorded install origin is bound to."""
    manager = package_manager_for_type(package_type)
    if manager == MANAGER_RPM:
        return rpm_identity(epoch, version, arch)
    if manager == MANAGER_APT:
        return deb_identity(version, arch)
    return None
