"""Authenticated vendor package artifacts, and comparing a host's installed files
with them.

Two questions are answered here, for any application whose mapping names the
vendor's repositories and signing key:

* **What is in the official artifact** for one exact package name, native
  revision and architecture. The artifact is reached only through the vendor's
  signed repository metadata: APT ``InRelease`` pins the ``Packages`` index,
  which pins the ``.deb``; RPM ``repomd.xml`` with its detached signature pins
  ``primary.xml``, which pins the ``.rpm``. Every link is checked by digest
  before anything in it is read. Where the metadata does not name exactly one
  artifact, or any link cannot be fetched, authenticated or parsed, there is no
  manifest.
* **Whether the installed files are those files.** A read-only command lists the
  application's program tree and the other files the artifact ships, with their
  SHA-256 digests, and the listing is compared with the manifest.

A match shows what is installed: the artifact's identity. It says nothing about
how, when or from where the files reached the host. It also rests on the host's
own tools reporting honestly, so it is not attestation against a host whose
superuser is hostile.

Nothing here writes to a host. Downloads are written to a temporary file that is
removed once read; only the derived manifest is kept, in memory.
"""

from __future__ import annotations

import gzip
import hashlib
import io
import posixpath
import re
import shlex
import struct
import subprocess
import tarfile
import tempfile
import threading
import time
import zlib
from collections import OrderedDict, deque
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Any, BinaryIO, Dict, FrozenSet, Iterator, List, Optional, Set, Tuple
from urllib.parse import quote, urlparse, urlunparse
from xml.etree import ElementTree
from xml.parsers import expat

import httpx

from . import mirror_gpg, outbound_http_guard
from . import update_origin_service as origins

# Why there is no manifest.
UNAVAILABLE = "unavailable"
UNAUTHENTICATED = "unauthenticated"
MISSING = "missing"
AMBIGUOUS = "ambiguous"
INVALID = "invalid"

# How a listing compares with a manifest.
MATCH = "match"
MISMATCH = "mismatch"
INCOMPLETE = "incomplete"

_MAX_SIGNED = 2 * 1024 * 1024
_MAX_SIGNATURE = 64 * 1024
_MAX_INDEX = 96 * 1024 * 1024
_MAX_INDEX_OPEN = 768 * 1024 * 1024
_MAX_ARTIFACT = 1024 * 1024 * 1024
_MAX_UNPACKED = 4 * 1024 * 1024 * 1024
_MAX_ENTRIES = 100_000
_MAX_HEADER = 64 * 1024 * 1024
_XML_CHUNK = 64 * 1024
_FETCH_SECONDS = 600.0
_CACHE_SECONDS = 24 * 3600.0
_CACHE_ENTRIES = 8
_EXAMPLES = 10

_SHA256 = re.compile(r"^[0-9a-f]{64}$")
_FINGERPRINT = re.compile(r"^[0-9A-F]{40}$")
_RELATIVE = re.compile(r"^[A-Za-z0-9_.+~/-]+$")
_TREE = re.compile(r"^/[A-Za-z0-9_./-]+[A-Za-z0-9_.-]$")
_SUITE = re.compile(r"^[A-Za-z0-9_.-]{1,64}$")
_ARCH = re.compile(r"^[A-Za-z0-9_]{1,32}$")

_RPM_NS = "{http://linux.duke.edu/metadata/common}"
_REPO_NS = "{http://linux.duke.edu/metadata/repo}"

# RPM header tags and file flags.
_TAG_NAME = 1000
_TAG_VERSION = 1001
_TAG_RELEASE = 1002
_TAG_EPOCH = 1003
_TAG_ARCH = 1022
_TAG_FILEMODES = 1030
_TAG_FILEDIGESTS = 1035
_TAG_FILELINKTOS = 1036
_TAG_FILEFLAGS = 1037
_TAG_DIRINDEXES = 1116
_TAG_BASENAMES = 1117
_TAG_DIRNAMES = 1118
_TAG_DIGESTALGO = 5011
_RPM_SHA256 = 8
_RPM_CONFIG = 1
_RPM_GHOST = 64


class ArtifactError(Exception):
    """No authenticated manifest. ``code`` says which link failed."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code
        self.message = message


@dataclass(frozen=True)
class Identity:
    """One exact package: ``version`` is the native revision as the inventory
    records it (``11.6.14`` for APT, ``11.6.14-1`` for RPM)."""

    manager: str
    name: str
    version: str
    epoch: int
    architecture: str

    def text(self) -> str:
        """The identity as an operator reads it."""
        epoch = f"{self.epoch}:" if self.epoch else ""
        return f"{self.name} {epoch}{self.version} {self.architecture}"


@dataclass(frozen=True)
class Manifest:
    """What the authenticated artifact installs. ``files`` maps a path to
    ``("f", sha256)`` or ``("l", target)``; ``config`` are the paths the artifact
    itself declares as configuration and ``ghost`` those it owns without
    shipping."""

    identity: Identity
    files: Dict[str, Tuple[str, str]]
    directories: FrozenSet[str]
    config: FrozenSet[str]
    ghost: FrozenSet[str]
    facts: Dict[str, Any]


# -- fetching ------------------------------------------------------------------


def fetch(url: str, destination: BinaryIO, limit: int) -> Tuple[int, str]:
    """Write ``url`` to ``destination`` and return ``(size, sha256)``. HTTPS
    only, to a validated public address, without redirects, and never more than
    ``limit`` bytes."""
    parsed = urlparse(url)
    if parsed.scheme != "https" or not parsed.hostname:
        raise ArtifactError(UNAVAILABLE, "vendor artifacts are fetched over https only")
    try:
        address = outbound_http_guard.validate_target(
            url, allow_private=False, require_https=True
        )
    except outbound_http_guard.SsrfBlocked as exc:
        raise ArtifactError(
            UNAVAILABLE, f"the vendor address is refused: {exc}"
        ) from exc
    host = parsed.hostname
    port = f":{parsed.port}" if parsed.port else ""
    literal = f"[{address}]" if address.version == 6 else str(address)
    pinned = urlunparse(parsed._replace(netloc=f"{literal}{port}"))
    digest = hashlib.sha256()
    size = 0
    deadline = time.monotonic() + _FETCH_SECONDS
    try:
        with (
            httpx.Client(timeout=60.0, follow_redirects=False) as client,
            client.stream(
                "GET",
                pinned,
                headers={"Host": f"{host}{port}", "Accept-Encoding": "identity"},
                extensions={"sni_hostname": host},
            ) as response,
        ):
            if response.status_code != 200:
                raise ArtifactError(
                    UNAVAILABLE,
                    f"{parsed.path} answered {response.status_code}",
                )
            for chunk in response.iter_raw(1024 * 1024):
                size += len(chunk)
                if size > limit or time.monotonic() > deadline:
                    raise ArtifactError(
                        UNAVAILABLE,
                        f"{parsed.path} is larger or slower than allowed",
                    )
                digest.update(chunk)
                destination.write(chunk)
    except (httpx.HTTPError, OSError) as exc:
        raise ArtifactError(
            UNAVAILABLE, f"{parsed.path} could not be fetched: {type(exc).__name__}"
        ) from exc
    destination.flush()
    return size, digest.hexdigest()


def _download(
    url: str,
    folder: Path,
    filename: str,
    limit: int,
    *,
    sha256: Optional[str] = None,
    size: Optional[int] = None,
) -> Path:
    path = folder / filename
    with open(path, "wb") as handle:
        got_size, got_digest = fetch(url, handle, limit)
    if size is not None and got_size != size:
        raise ArtifactError(
            UNAUTHENTICATED,
            f"{urlparse(url).path} is not the size the signed metadata names",
        )
    if sha256 is not None and got_digest != sha256:
        raise ArtifactError(
            UNAUTHENTICATED,
            f"{urlparse(url).path} does not have the digest the signed metadata names",
        )
    return path


def _join(base: str, relative: str) -> str:
    if (
        not _RELATIVE.match(relative)
        or relative.startswith("/")
        or ".." in relative.split("/")
    ):
        raise ArtifactError(INVALID, "the metadata names a path outside the repository")
    return base + quote(relative, safe="/+~")


# -- signatures ----------------------------------------------------------------


def trust_anchor(cfg: Dict[str, Any]) -> Tuple[str, FrozenSet[str]]:
    """The vendor's armored public key and the fingerprints a signature may come
    from, as the mapping ships them."""
    lines = cfg.get("signing_key") or []
    pinned = frozenset(str(f).upper() for f in cfg.get("signing_fingerprints") or [])
    if not lines or not pinned or not all(_FINGERPRINT.match(f) for f in pinned):
        raise ArtifactError(UNAUTHENTICATED, "no vendor signing key is configured")
    return "\n".join(str(line) for line in lines) + "\n", pinned


def _verify(cfg: Dict[str, Any], folder: Path, arguments: List[str]) -> Dict[str, str]:
    """Run gpg over a signature with only the pinned vendor key and return who
    signed. Anything but good signatures from pinned keys is refused, including
    expired and revoked ones."""
    armored, pinned = trust_anchor(cfg)
    done = _run_gpg(armored, folder, arguments)
    signer = _pinned_signature(done, pinned)
    return {"signed_by": signer[-1].upper(), "signed_at": _signed_at(signer)}


def _run_gpg(
    armored: str, folder: Path, arguments: List[str]
) -> "subprocess.CompletedProcess[bytes]":
    """gpg in a throwaway home that holds only ``armored``."""
    try:
        with mirror_gpg.ephemeral_gnupg_home() as home:
            mirror_gpg.import_armored_public(home, armored)
            return subprocess.run(
                [
                    mirror_gpg.GPG_BIN,
                    "--homedir",
                    str(home),
                    "--batch",
                    "--yes",
                    "--no-auto-key-retrieve",
                    "--status-fd",
                    "1",
                    *arguments,
                ],
                cwd=folder,
                capture_output=True,
                timeout=60,
                check=False,
            )
    except (mirror_gpg.MirrorGPGError, OSError, subprocess.SubprocessError) as exc:
        raise ArtifactError(
            UNAUTHENTICATED,
            f"the vendor signature could not be checked: {type(exc).__name__}",
        ) from exc


def _pinned_signature(
    done: "subprocess.CompletedProcess[bytes]", pinned: FrozenSet[str]
) -> List[str]:
    """The status row of the first valid signature, if gpg succeeded, reported
    nothing bad and every signature is a good one from a pinned key."""
    status = [
        line.split()[1:]
        for line in done.stdout.decode("ascii", "replace").splitlines()
        if line.startswith("[GNUPG:] ")
    ]
    words = [row[0] for row in status if row]
    signers = [row for row in status if row and row[0] == "VALIDSIG"]
    bad = {"BADSIG", "ERRSIG", "EXPSIG", "EXPKEYSIG", "REVKEYSIG", "NODATA"}
    if (
        done.returncode != 0
        or bad.intersection(words)
        or not signers
        or words.count("GOODSIG") != len(signers)
        or any(row[-1].upper() not in pinned for row in signers)
    ):
        raise ArtifactError(
            UNAUTHENTICATED,
            "the repository metadata is not validly signed by the vendor's key",
        )
    return signers[0]


def _signed_at(signer: List[str]) -> Optional[str]:
    stamp = signer[3] if len(signer) > 3 else ""
    if not stamp.isdigit():
        return None
    return datetime.utcfromtimestamp(int(stamp)).isoformat() + "Z"


# -- APT -----------------------------------------------------------------------


def _release_entry(release: str, path: str) -> Tuple[str, int]:
    """The SHA-256 and size the signed Release body gives ``path``."""
    inside = False
    found = []
    for line in release.splitlines():
        if not line.startswith(" "):
            inside = line.strip() == "SHA256:"
            continue
        parts = line.split()
        if inside and len(parts) == 3 and parts[2] == path:
            found.append((parts[0], parts[1]))
    if len(found) != 1 or not _SHA256.match(found[0][0]) or not found[0][1].isdigit():
        raise ArtifactError(
            INVALID, f"the signed release file does not list {path} exactly once"
        )
    return found[0][0], int(found[0][1])


def _fields(stanza: str) -> Dict[str, str]:
    out: Dict[str, str] = {}
    for line in stanza.splitlines():
        if line[:1] in (" ", "\t") or ":" not in line:
            continue
        key, _, value = line.partition(":")
        out[key.strip()] = value.strip()
    return out


def _opened(path: Path) -> BinaryIO:
    return gzip.open(path, "rb")


def _sole_publication(
    found: Set[Tuple[str, str, str]], identity: Identity
) -> Tuple[str, str, str]:
    """The one ``(location, digest, size)`` the repository gives ``identity``.
    None, or differing ones, are refused."""
    if not found:
        raise ArtifactError(
            MISSING, f"the vendor repository publishes no {identity.text()}"
        )
    if len(found) > 1:
        raise ArtifactError(
            AMBIGUOUS,
            f"the vendor repository publishes different files as {identity.text()}",
        )
    return next(iter(found))


def _apt_entry(text: str, identity: Identity) -> Tuple[str, str, int]:
    wanted = (identity.name, identity.version, identity.architecture)
    found = set()
    for stanza in text.split("\n\n"):
        have = _fields(stanza)
        if (
            have.get("Package"),
            have.get("Version"),
            have.get("Architecture"),
        ) == wanted:
            found.add(
                (
                    have.get("Filename") or "",
                    have.get("SHA256") or "",
                    have.get("Size") or "",
                )
            )
    filename, digest, size = _sole_publication(found, identity)
    if not _SHA256.match(digest) or not size.isdigit():
        raise ArtifactError(INVALID, "the package index names no usable digest")
    return filename, digest, int(size)


def _from_apt(cfg: Dict[str, Any], identity: Identity, folder: Path) -> Manifest:
    spec = (cfg.get("repositories") or {}).get(origins.MANAGER_APT) or {}
    base, suite, component = (
        str(spec.get(k) or "") for k in ("base", "suite", "component")
    )
    if not base.endswith("/") or not _SUITE.match(suite) or not _SUITE.match(component):
        raise ArtifactError(UNAVAILABLE, "no APT artifact repository is configured")
    if not _ARCH.match(identity.architecture):
        raise ArtifactError(INVALID, "the architecture is not a plain name")
    root = f"{base}dists/{suite}/"
    signed = _download(root + "InRelease", folder, "InRelease", _MAX_SIGNED)
    # Only what gpg returns as the signed body is read: text around the armour
    # of the downloaded file is not covered by the signature.
    who = _verify(cfg, folder, ["--output", "Release", "--decrypt", signed.name])
    release = (folder / "Release").read_text(encoding="utf-8", errors="replace")
    if _fields(release).get("Suite") != suite:
        raise ArtifactError(
            UNAUTHENTICATED, f"the signed release file is not of the {suite} suite"
        )
    index = f"{component}/binary-{identity.architecture}/Packages.gz"
    digest, size = _release_entry(release, index)
    packages = _download(
        root + index, folder, "Packages.gz", _MAX_INDEX, sha256=digest, size=size
    )
    with _opened(packages) as handle:
        body = handle.read(_MAX_INDEX_OPEN + 1)
    if len(body) > _MAX_INDEX_OPEN:
        raise ArtifactError(INVALID, "the package index is larger than allowed")
    filename, digest, size = _apt_entry(body.decode("utf-8", "replace"), identity)
    if size > _MAX_ARTIFACT:
        raise ArtifactError(INVALID, "the artifact is larger than allowed")
    url = _join(base, filename)
    artifact = _download(
        url, folder, "artifact.deb", _MAX_ARTIFACT, sha256=digest, size=size
    )
    files, directories, config = read_deb(artifact, identity)
    return Manifest(
        identity=identity,
        files=files,
        directories=frozenset(directories),
        config=frozenset(config),
        ghost=frozenset(),
        facts={
            "url": url,
            "sha256": digest,
            "size": size,
            "metadata": root + "InRelease",
            **who,
        },
    )


class _Member:
    """A bounded view of one member of an ar archive."""

    def __init__(self, handle: BinaryIO, offset: int, size: int) -> None:
        self.handle = handle
        self.left = size
        handle.seek(offset)

    def read(self, count: int = -1) -> bytes:
        """Up to ``count`` more bytes of the member, never past its end."""
        if count is None or count < 0 or count > self.left:
            count = self.left
        data = self.handle.read(count)
        self.left -= len(data)
        return data


def _ar_members(handle: BinaryIO) -> Dict[str, Tuple[int, int]]:
    if handle.read(8) != b"!<arch>\n":
        raise ArtifactError(INVALID, "the artifact is not a Debian package")
    members: Dict[str, Tuple[int, int]] = {}
    while True:
        head = handle.read(60)
        if not head:
            return members
        if len(head) < 60 or head[58:60] != b"`\n":
            raise ArtifactError(INVALID, "the Debian package is cut short")
        name = head[:16].decode("ascii", "replace").strip().rstrip("/")
        size = int(head[48:58].decode("ascii", "replace").strip() or "-1")
        if size < 0 or name in members:
            raise ArtifactError(INVALID, "the Debian package is not well formed")
        members[name] = (handle.tell(), size)
        handle.seek(size + (size & 1), 1)


def _tar_of(
    handle: BinaryIO, members: Dict[str, Tuple[int, int]], stem: str
) -> tarfile.TarFile:
    found = [n for n in members if n.startswith(f"{stem}.tar.")]
    if len(found) != 1 or found[0].rsplit(".", 1)[1] not in ("gz", "xz", "zst"):
        raise ArtifactError(INVALID, f"the Debian package has no readable {stem}")
    offset, size = members[found[0]]
    return tarfile.open(
        fileobj=_Member(handle, offset, size),
        mode=f"r|{found[0].rsplit('.', 1)[1]}",
    )


def _installed_path(name: str) -> str:
    """Where an archive member lands, refusing anything but a plain path."""
    if name == ".":
        name = ""
    elif name.startswith("./"):
        name = name[2:]
    path = "/" + name.strip("/")
    if posixpath.normpath(path) != path or any(c in path for c in "\t\n\r"):
        raise ArtifactError(INVALID, "the artifact names an unusable path")
    return path


def read_deb(
    path: Path, identity: Identity
) -> Tuple[Dict[str, Tuple[str, str]], List[str], List[str]]:
    """``(files, directories, config)`` of a Debian package that is exactly
    ``identity``."""
    try:
        with open(path, "rb") as handle:
            members = _ar_members(handle)
            control, config = _deb_control(handle, members)
            if (
                control.get("Package"),
                control.get("Version"),
                control.get("Architecture"),
            ) != (identity.name, identity.version, identity.architecture):
                raise ArtifactError(
                    INVALID, f"the artifact is not the package {identity.text()}"
                )
            files, directories = _deb_data(handle, members)
    except (tarfile.TarError, OSError, EOFError, ValueError) as exc:
        raise ArtifactError(
            INVALID, f"the artifact cannot be read: {exc}"[:200]
        ) from exc
    if not files:
        raise ArtifactError(INVALID, "the artifact ships no file")
    return files, directories, config


def _deb_control(
    handle: BinaryIO, members: Dict[str, Tuple[int, int]]
) -> Tuple[Dict[str, str], List[str]]:
    """The control fields and the declared configuration files."""
    control: Dict[str, str] = {}
    config: List[str] = []
    with _tar_of(handle, members, "control") as archive:
        for entry in archive:
            short = entry.name.lstrip("./")
            if short not in ("control", "conffiles") or not entry.isreg():
                continue
            text = archive.extractfile(entry).read(_MAX_SIGNED)
            decoded = text.decode("utf-8", "replace")
            if short == "control":
                control = _fields(decoded)
            else:
                config = [
                    line.split()[-1]
                    for line in decoded.splitlines()
                    if line.split() and line.split()[-1].startswith("/")
                ]
    return control, config


def _deb_data(
    handle: BinaryIO, members: Dict[str, Tuple[int, int]]
) -> Tuple[Dict[str, Tuple[str, str]], List[str]]:
    """``(files, directories)`` of the data archive, within the entry and
    unpacked-size bounds."""
    files: Dict[str, Tuple[str, str]] = {}
    directories: List[str] = []
    total = 0
    with _tar_of(handle, members, "data") as archive:
        for count, entry in enumerate(archive):
            if count >= _MAX_ENTRIES:
                raise ArtifactError(INVALID, "the artifact has too many files")
            name = _installed_path(entry.name)
            if entry.isdir():
                directories.append(name)
                continue
            if name in files:
                raise ArtifactError(INVALID, "the artifact names a file twice")
            if entry.issym():
                files[name] = ("l", entry.linkname)
            elif entry.islnk():
                files[name] = _hard_link(files, entry)
            elif entry.isreg():
                total += entry.size
                if total > _MAX_UNPACKED:
                    raise ArtifactError(
                        INVALID, "the artifact unpacks to more than allowed"
                    )
                files[name] = ("f", _member_digest(archive, entry))
            else:
                raise ArtifactError(INVALID, "the artifact ships a special file")
    return files, directories


def _hard_link(
    files: Dict[str, Tuple[str, str]], entry: tarfile.TarInfo
) -> Tuple[str, str]:
    linked = files.get(_installed_path(entry.linkname))
    if linked is None:
        raise ArtifactError(INVALID, "the artifact links to an unknown file")
    return linked


def _member_digest(archive: tarfile.TarFile, entry: tarfile.TarInfo) -> str:
    digest = hashlib.sha256()
    source = archive.extractfile(entry)
    for chunk in iter(lambda: source.read(1024 * 1024), b""):
        digest.update(chunk)
    return digest.hexdigest()


# -- RPM -----------------------------------------------------------------------


def _refuse_declaration(*_declared: Any) -> None:
    raise ArtifactError(
        INVALID, "the repository metadata declares a document type or entity"
    )


def _xml_name(name: str) -> str:
    """An expat namespaced name as ElementTree writes it."""
    return "{" + name if "}" in name else name


def _xml_elements(
    source: BinaryIO, limit: int
) -> Iterator[Tuple[ElementTree.Element, ElementTree.Element]]:
    """``(root, element)`` for each element of a repository XML document as it
    ends. The parser is given at most ``limit`` bytes, a chunk at a time, and
    stops at a document type or entity declaration."""
    builder = ElementTree.TreeBuilder()
    opened: List[ElementTree.Element] = []
    ended: List[ElementTree.Element] = []

    def start(name: str, attributes: Dict[str, str]) -> None:
        element = builder.start(
            _xml_name(name), {_xml_name(k): v for k, v in attributes.items()}
        )
        if not opened:
            opened.append(element)

    parser = expat.ParserCreate(namespace_separator="}")
    parser.buffer_text = True
    parser.StartDoctypeDeclHandler = _refuse_declaration
    parser.EntityDeclHandler = _refuse_declaration
    parser.StartElementHandler = start
    parser.EndElementHandler = lambda name: ended.append(builder.end(_xml_name(name)))
    parser.CharacterDataHandler = builder.data
    left = limit
    final = False
    while not final:
        # One byte past what is left is enough to know the document is too long.
        data = source.read(min(_XML_CHUNK, left + 1))
        if len(data) > left:
            raise ArtifactError(INVALID, "the package list is larger than allowed")
        left -= len(data)
        final = not data
        try:
            parser.Parse(data, final)
        except expat.ExpatError as exc:
            raise ElementTree.ParseError(str(exc)) from exc
        except (LookupError, ValueError) as exc:
            # How expat reports an encoding it has no decoder for.
            raise ArtifactError(
                INVALID, "the repository metadata uses an unsupported encoding"
            ) from exc
        for element in ended:
            yield opened[0], element
        ended.clear()


def _repomd_primary(text: bytes) -> Tuple[str, str, int]:
    # The last element to end is the root.
    [(root, _)] = deque(_xml_elements(io.BytesIO(text), _MAX_SIGNED), maxlen=1)
    found = [d for d in root.findall(f"{_REPO_NS}data") if d.get("type") == "primary"]
    if len(found) != 1:
        raise ArtifactError(INVALID, "the signed index does not name one primary list")
    data = found[0]
    checksum = data.find(f"{_REPO_NS}checksum")
    location = data.find(f"{_REPO_NS}location")
    size = data.findtext(f"{_REPO_NS}size") or ""
    if (
        checksum is None
        or location is None
        or checksum.get("type") != "sha256"
        or not _SHA256.match(checksum.text or "")
        or not size.isdigit()
    ):
        raise ArtifactError(INVALID, "the signed index names no usable primary list")
    return location.get("href") or "", checksum.text, int(size)


def _rpm_entry(path: Path, identity: Identity) -> Tuple[str, str, int]:
    version, _, release = identity.version.rpartition("-")
    wanted = (str(identity.epoch), version, release)
    found = set()
    with _opened(path) as handle:
        for root, element in _xml_elements(handle, _MAX_INDEX_OPEN):
            if element.tag != f"{_RPM_NS}package":
                continue
            if _is_rpm_package(element, identity, wanted):
                found.add(_rpm_publication(element))
            element.clear()
            # Emptying an element leaves it attached to the root.
            root.clear()
    href, digest, size = _sole_publication(found, identity)
    if not _SHA256.match(digest or "") or not size.isdigit():
        raise ArtifactError(INVALID, "the package list names no usable digest")
    return href, digest, int(size)


def _is_rpm_package(
    element: ElementTree.Element, identity: Identity, wanted: Tuple[str, str, str]
) -> bool:
    """Whether a package element is ``identity`` at ``(epoch, ver, rel)``."""
    have = element.find(f"{_RPM_NS}version")
    return (
        element.findtext(f"{_RPM_NS}name") == identity.name
        and element.findtext(f"{_RPM_NS}arch") == identity.architecture
        and have is not None
        and (have.get("epoch") or "0", have.get("ver"), have.get("rel")) == wanted
    )


def _rpm_publication(element: ElementTree.Element) -> Tuple[str, str, str]:
    """``(location, sha256, size)`` as a package element states them. A digest
    of another kind is left empty, which is refused later."""
    checksum = element.find(f"{_RPM_NS}checksum")
    location = element.find(f"{_RPM_NS}location")
    size = element.find(f"{_RPM_NS}size")
    if checksum is None or location is None or size is None:
        raise ArtifactError(INVALID, "a package entry is incomplete")
    return (
        location.get("href") or "",
        checksum.text if checksum.get("type") == "sha256" else "",
        size.get("package") or "",
    )


def _from_rpm(cfg: Dict[str, Any], identity: Identity, folder: Path) -> Manifest:
    spec = (cfg.get("repositories") or {}).get(origins.MANAGER_RPM) or {}
    base = str(spec.get("base") or "")
    if not base.endswith("/"):
        raise ArtifactError(UNAVAILABLE, "no RPM artifact repository is configured")
    index = _download(base + "repodata/repomd.xml", folder, "repomd.xml", _MAX_SIGNED)
    signature = _download(
        base + "repodata/repomd.xml.asc", folder, "repomd.xml.asc", _MAX_SIGNATURE
    )
    who = _verify(cfg, folder, ["--verify", signature.name, index.name])
    try:
        href, digest, size = _repomd_primary(index.read_bytes())
        primary = _download(
            _join(base, href),
            folder,
            "primary.xml.gz",
            _MAX_INDEX,
            sha256=digest,
            size=size,
        )
        href, digest, size = _rpm_entry(primary, identity)
    except (ElementTree.ParseError, OSError, EOFError, zlib.error) as exc:
        raise ArtifactError(
            INVALID, f"the package list cannot be read: {exc}"[:200]
        ) from exc
    if size > _MAX_ARTIFACT:
        raise ArtifactError(INVALID, "the artifact is larger than allowed")
    url = _join(base, href)
    artifact = _download(
        url, folder, "artifact.rpm", _MAX_ARTIFACT, sha256=digest, size=size
    )
    files, directories, config, ghost = read_rpm(artifact, identity)
    return Manifest(
        identity=identity,
        files=files,
        directories=frozenset(directories),
        config=frozenset(config),
        ghost=frozenset(ghost),
        facts={
            "url": url,
            "sha256": digest,
            "size": size,
            "metadata": base + "repodata/repomd.xml",
            **who,
        },
    )


def _rpm_header(handle: BinaryIO) -> Dict[int, Any]:
    intro = handle.read(16)
    if len(intro) != 16 or intro[:4] != b"\x8e\xad\xe8\x01":
        raise ArtifactError(INVALID, "the RPM header is not readable")
    count, length = struct.unpack(">II", intro[8:])
    if count > _MAX_ENTRIES or length > _MAX_HEADER:
        raise ArtifactError(INVALID, "the RPM header is larger than allowed")
    index = handle.read(16 * count)
    store = handle.read(length)
    if len(index) != 16 * count or len(store) != length:
        raise ArtifactError(INVALID, "the RPM header is cut short")
    values: Dict[int, Any] = {}
    for position in range(count):
        tag, kind, offset, items = struct.unpack_from(">IIII", index, 16 * position)
        if offset > length or items > length:
            raise ArtifactError(INVALID, "the RPM header points outside itself")
        if kind in (6, 8, 9):
            parts = store[offset:].split(b"\0", items)
            if len(parts) <= items:
                raise ArtifactError(INVALID, "the RPM header is cut short")
            values[tag] = [p.decode("utf-8", "surrogateescape") for p in parts[:items]]
        elif kind in (2, 3, 4, 5):
            code = {2: "B", 3: "H", 4: "I", 5: "Q"}[kind]
            values[tag] = list(struct.unpack_from(f">{items}{code}", store, offset))
    return values


def read_rpm(
    path: Path, identity: Identity
) -> Tuple[Dict[str, Tuple[str, str]], List[str], List[str], List[str]]:
    """``(files, directories, config, ghost)`` of an RPM that is exactly
    ``identity``, from the file digests of its header."""
    try:
        header = _rpm_main_header(path)
        _require_rpm_identity(header, identity)
        files, directories, config, ghost = _rpm_file_list(header)
    except (OSError, KeyError, IndexError, struct.error, ValueError) as exc:
        raise ArtifactError(
            INVALID, f"the artifact cannot be read: {exc}"[:200]
        ) from exc
    if not files:
        raise ArtifactError(INVALID, "the artifact ships no file")
    return files, directories, config, ghost


def _rpm_main_header(path: Path) -> Dict[int, Any]:
    with open(path, "rb") as handle:
        if handle.read(96)[:4] != b"\xed\xab\xee\xdb":
            raise ArtifactError(INVALID, "the artifact is not an RPM package")
        _rpm_header(handle)  # the signature header
        handle.seek((handle.tell() + 7) // 8 * 8)
        return _rpm_header(handle)


def _first_value(header: Dict[int, Any], tag: int) -> Any:
    return (header.get(tag) or [None])[0]


def _require_rpm_identity(header: Dict[int, Any], identity: Identity) -> None:
    """Refuse a header that is not ``identity`` or lacks SHA-256 file digests."""
    if (
        _first_value(header, _TAG_NAME),
        f"{_first_value(header, _TAG_VERSION)}-{_first_value(header, _TAG_RELEASE)}",
        _first_value(header, _TAG_EPOCH) or 0,
        _first_value(header, _TAG_ARCH),
    ) != (identity.name, identity.version, identity.epoch, identity.architecture):
        raise ArtifactError(
            INVALID, f"the artifact is not the package {identity.text()}"
        )
    if _first_value(header, _TAG_DIGESTALGO) != _RPM_SHA256:
        raise ArtifactError(INVALID, "the artifact has no SHA-256 file digests")


def _rpm_file_list(
    header: Dict[int, Any],
) -> Tuple[Dict[str, Tuple[str, str]], List[str], List[str], List[str]]:
    """``(files, directories, config, ghost)`` from the parallel file tags."""
    columns = [
        header[tag]
        for tag in (
            _TAG_BASENAMES,
            _TAG_DIRINDEXES,
            _TAG_FILEMODES,
            _TAG_FILEFLAGS,
            _TAG_FILEDIGESTS,
            _TAG_FILELINKTOS,
        )
    ]
    names = header[_TAG_DIRNAMES]
    if len({len(c) for c in columns}) != 1:
        raise ArtifactError(INVALID, "the RPM file list is not consistent")
    files: Dict[str, Tuple[str, str]] = {}
    directories: List[str] = []
    config: List[str] = []
    ghost: List[str] = []
    for base, folder, mode, flags, digest, link in zip(*columns):
        name = _installed_path(names[folder].lstrip("/") + base)
        if flags & _RPM_GHOST:
            ghost.append(name)
            continue
        kind = mode & 0o170000
        if kind == 0o040000:
            directories.append(name)
            continue
        if name in files:
            raise ArtifactError(INVALID, "the artifact names a file twice")
        files[name] = _rpm_file_record(kind, digest, link)
        if flags & _RPM_CONFIG:
            config.append(name)
    return files, directories, config, ghost


def _rpm_file_record(kind: int, digest: str, link: str) -> Tuple[str, str]:
    if kind == 0o100000 and _SHA256.match(digest):
        return ("f", digest)
    if kind == 0o120000 and link:
        return ("l", link)
    raise ArtifactError(INVALID, "the artifact ships a file without a usable digest")


# -- obtaining -----------------------------------------------------------------

_cache: "OrderedDict[Tuple[Any, ...], Tuple[float, Manifest]]" = OrderedDict()
_locks: Dict[Tuple[Any, ...], threading.Lock] = {}
_guard = threading.Lock()


def forget() -> None:
    """Drop every kept manifest."""
    with _guard:
        _cache.clear()


def obtain(cfg: Dict[str, Any], identity: Identity) -> Manifest:
    """The manifest of the vendor's artifact for exactly ``identity``. A
    manifest authenticated in the last day by this process is reused; failures
    are never kept."""
    _armored, pinned = trust_anchor(cfg)
    spec = (cfg.get("repositories") or {}).get(identity.manager) or {}
    key = (identity, tuple(sorted(pinned)), tuple(sorted(spec.items())))
    with _guard:
        lock = _locks.setdefault(key, threading.Lock())
    with lock:
        with _guard:
            kept = _cache.get(key)
        if kept is not None and time.monotonic() - kept[0] < _CACHE_SECONDS:
            return kept[1]
        build = {origins.MANAGER_APT: _from_apt, origins.MANAGER_RPM: _from_rpm}.get(
            identity.manager
        )
        if build is None:
            raise ArtifactError(UNAVAILABLE, "no artifact check for this package type")
        try:
            with tempfile.TemporaryDirectory(prefix="artifact-") as folder:
                manifest = build(cfg, identity, Path(folder))
        except OSError as exc:
            raise ArtifactError(
                UNAVAILABLE, f"the artifact could not be stored: {type(exc).__name__}"
            ) from exc
        with _guard:
            _cache[key] = (time.monotonic(), manifest)
            _cache.move_to_end(key)
            while len(_cache) > _CACHE_ENTRIES:
                _cache.popitem(last=False)
        return manifest


# -- the host ------------------------------------------------------------------


def _tree(cfg: Dict[str, Any]) -> str:
    tree = str(cfg.get("tree") or "")
    if not _TREE.match(tree) or posixpath.normpath(tree) != tree:
        raise ValueError("the program tree is not a plain absolute path")
    return tree


def _under(path: str, tree: str) -> bool:
    return path == tree or path.startswith(tree + "/")


def listing_script(cfg: Dict[str, Any], manifest: Manifest) -> str:
    """The read-only shell script that lists the program tree and the other files
    the artifact ships. Every command's own exit status is reported."""
    tree = shlex.quote(_tree(cfg))
    outside = sorted(p for p in manifest.files if not _under(p, _tree(cfg)))
    script = (
        "export LC_ALL=C; echo PRAXIS_ARTIFACT; "
        f"find {tree} -printf 'PRAXIS_T\\t%y\\t%p\\t%l\\n'; "
        'echo "PRAXIS_RC tree $?"; '
        f"find {tree} -type f -exec sha256sum {{}} +; "
        'echo "PRAXIS_RC sums $?"; '
    )
    if outside:
        script += (
            f"for p in {' '.join(shlex.quote(p) for p in outside)}; do "
            'if [ -L "$p" ]; then '
            'printf \'PRAXIS_O\\tl\\t%s\\t%s\\n\' "$p" "$(readlink "$p")"; '
            'elif [ -f "$p" ]; then s=$(sha256sum "$p"); '
            'printf \'PRAXIS_O\\tf\\t%s\\t%s %s\\n\' "$p" "$?" "${s%% *}"; '
            'elif [ -e "$p" ]; then printf \'PRAXIS_O\\tother\\t%s\\t\\n\' "$p"; '
            "else printf 'PRAXIS_O\\tabsent\\t%s\\t\\n' \"$p\"; fi; done; "
        )
    return script + "echo PRAXIS_ARTIFACT_END"


class _Unread(Exception):
    """A file the comparison needs was not read on the host."""


@dataclass
class _Listing:
    tree: Dict[str, Tuple[str, str]]
    sums: Dict[str, str]
    outside: Dict[str, Tuple[str, str]]


def _parse_listing(text: str) -> Optional[_Listing]:
    """The listing, or None unless it ran to its end, every command succeeded and
    every line is understood once."""
    if not text.endswith("PRAXIS_ARTIFACT_END\n"):
        return None
    lines = text.split("\n")[:-2]
    if not lines or lines[0] != "PRAXIS_ARTIFACT":
        return None
    out = _Listing({}, {}, {})
    section: Optional[str] = "tree"
    for line in lines[1:]:
        section = _read_listing_line(out, section, line)
        if section is None:
            return None
    return out if section == "outside" else None


def _read_listing_line(out: _Listing, section: str, line: str) -> Optional[str]:
    """Record one line read in ``section`` and return the section that follows,
    or None for a line that is not understood there."""
    if section == "tree":
        if line.startswith("PRAXIS_T\t"):
            return section if _add_entry(out.tree, line) else None
        return "sums" if line == "PRAXIS_RC tree 0" else None
    if section == "sums":
        if line == "PRAXIS_RC sums 0":
            return "outside"
        return section if _add_digest(out.sums, line) else None
    if line.startswith("PRAXIS_O\t") and _add_entry(out.outside, line):
        return section
    return None


def _add_entry(table: Dict[str, Tuple[str, str]], line: str) -> bool:
    """Add a tab-separated ``marker, kind, path, detail`` line, once per path."""
    parts = line.split("\t")
    if len(parts) != 4 or parts[2] in table:
        return False
    table[parts[2]] = (parts[1], parts[3])
    return True


def _add_digest(sums: Dict[str, str], line: str) -> bool:
    """Add a ``sha256sum`` output line, once per path."""
    digest, gap, path = line[:64], line[64:66], line[66:]
    if not _SHA256.match(digest) or gap != "  " or path in sums:
        return False
    sums[path] = digest
    return True


def _kind_problem(kind: str, value: str, found_kind: str, found: str) -> Optional[str]:
    if found_kind != kind:
        return "is another kind of file"
    if kind == "l" and found != value:
        return "links elsewhere"
    return None


def _tree_problem(listing: _Listing, path: str, kind: str, value: str) -> Optional[str]:
    """How a file expected inside the program tree departs from the artifact."""
    found = listing.tree.get(path)
    if found is None:
        return "is missing"
    problem = _kind_problem(kind, value, *found)
    if problem or kind != "f":
        return problem
    return "differs" if listing.sums[path] != value else None


def _outside_problem(
    listing: _Listing, path: str, kind: str, value: str, optional: Tuple[str, ...]
) -> Optional[str]:
    """The same for a file the artifact ships elsewhere."""
    found_kind, found = listing.outside[path]
    if found_kind == "absent":
        return None if path.startswith(optional) else "is missing"
    problem = _kind_problem(kind, value, found_kind, found)
    if problem or kind != "f":
        return problem
    status, _, digest = found.partition(" ")
    if status != "0" or not _SHA256.match(digest):
        raise _Unread("a file of the package could not be read")
    return "differs" if digest != value else None


def _unexpected(listing: _Listing, manifest: Manifest, tree: str) -> List[str]:
    """What the program tree holds that the artifact does not put there. Extra
    empty directories hold nothing and are not reported."""
    return [
        (
            f"{path} is not a directory"
            if path in manifest.directories
            else f"{path} is not part of the artifact"
        )
        for path, (kind, _link) in sorted(listing.tree.items())
        if kind != "d"
        and path != tree
        and path not in manifest.files
        and path not in manifest.ghost
    ]


def compare(cfg: Dict[str, Any], manifest: Manifest, text: str) -> Dict[str, Any]:
    """``state`` is ``match``, ``mismatch`` or ``incomplete``. The program tree
    is walked twice, once to list it and once to digest its regular files, and
    both walks must name exactly the same files. Every file the artifact ships
    must be there with its content (or link target) and the program tree must
    hold nothing else. Files the artifact itself declares as
    configuration are reported when they differ but do not decide; documentation
    the host chose not to install may be absent."""
    tree = _tree(cfg)
    optional = tuple(str(p) for p in cfg.get("optional_prefixes") or [])
    listing = _parse_listing(text or "")
    outside = {p for p in manifest.files if not _under(p, tree)}
    if listing is None or set(listing.outside) != outside:
        return {
            "state": INCOMPLETE,
            "reason": "the host did not list the installed files completely",
        }
    regular = {path for path, (kind, _link) in listing.tree.items() if kind == "f"}
    if regular != set(listing.sums):
        return {
            "state": INCOMPLETE,
            "reason": "the files the host listed and the files it digested are "
            "not the same, so they may have changed while being read; check the "
            "host again",
        }
    if len(outside) == len(manifest.files):
        return {
            "state": INCOMPLETE,
            "reason": "the artifact ships nothing in the program tree",
        }
    problems: List[str] = []
    changed: List[str] = []
    if listing.tree.get(tree, ("", ""))[0] != "d":
        problems.append(f"{tree} is not a directory")
    try:
        for path, (kind, value) in sorted(manifest.files.items()):
            if path in outside:
                problem = _outside_problem(listing, path, kind, value, optional)
            else:
                problem = _tree_problem(listing, path, kind, value)
            if problem is not None:
                into = changed if path in manifest.config else problems
                into.append(f"{path} {problem}")
    except _Unread as exc:
        return {"state": INCOMPLETE, "reason": str(exc)}
    problems += _unexpected(listing, manifest, tree)
    summary = {
        "files_compared": len(set(manifest.files) - manifest.config),
        "configuration_differences": changed[:_EXAMPLES],
        "difference_count": len(problems),
        "differences": problems[:_EXAMPLES],
    }
    if problems:
        return {
            "state": MISMATCH,
            "reason": f"{len(problems)} installed file(s) differ from the official "
            "artifact: " + "; ".join(problems[:3]),
            **summary,
        }
    return {"state": MATCH, "reason": "", **summary}
