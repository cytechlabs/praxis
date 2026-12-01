"""Origin normalization and validation with no database dependency.

Shared by the trust service and the application mapping validator, so the
offline mapping CLI can check origins without any database configuration.
"""

from __future__ import annotations

import re
from typing import Optional
from urllib.parse import urlsplit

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


def normalize_apt_origin(url: Optional[str]) -> Optional[str]:
    """A repository URL reduced to scheme, host, port and path.

    Credentials, query and fragment are dropped, so a source line that embeds a
    password never reaches storage or an API response. The scheme and host are
    lower-cased, a default port and any trailing slash are removed. Returns None
    for anything that is not a usable repository location.
    """
    if not url or not isinstance(url, str):
        return None
    text = url.strip()
    if not text or len(text) > 2048 or any(c.isspace() or ord(c) < 32 for c in text):
        return None
    try:
        parts = urlsplit(text)
        scheme = parts.scheme.lower()
        if scheme not in _APT_SCHEMES:
            return None
        if scheme in ("file", "cdrom"):
            path = parts.path.rstrip("/") if parts.netloc == "" else ""
            result = f"{scheme}:{path}" if path else ""
        else:
            host = (parts.hostname or "").lower()
            if not host:
                return None
            port = parts.port
            netloc = f"[{host}]" if ":" in host else host
            if port is not None and port != _DEFAULT_PORTS.get(scheme):
                netloc = f"{netloc}:{port}"
            result = f"{scheme}://{netloc}{parts.path.rstrip('/')}"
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
