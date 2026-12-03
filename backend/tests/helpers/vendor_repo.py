"""A synthetic vendor package repository for the artifact checks (PRA-463).

It builds real ``.deb`` and ``.rpm`` structures and the signed APT and RPM
metadata that name them, signed with a throwaway key generated for the test run,
and answers the product's fetches from memory. The product's own authentication,
parsing and comparison run unchanged against it.
"""

from __future__ import annotations

import atexit
import gzip
import hashlib
import io
import shutil
import struct
import subprocess
import tarfile
import tempfile
from pathlib import Path
from urllib.parse import unquote, urlparse

from app.services import vendor_artifact_service as artifacts

TREE = "/usr/share/grafana"
APT_BASE = "https://apt.grafana.com/"
RPM_BASE = "https://rpm.grafana.com/"
_KEYS = {}


def _gpg(home, *arguments, stdin=None):
    return subprocess.run(
        ["gpg", "--homedir", str(home), "--batch", "--yes", "--quiet", *arguments],
        input=stdin,
        capture_output=True,
        check=True,
        timeout=120,
    ).stdout


# Makes gpg act at a moment long past, to produce a key that has since expired.
_PAST = ("--faked-system-time", "20200101T000000!")


def _clock(owner):
    return _PAST if owner == "expired" else ()


def signing_key(owner="vendor"):
    """``(home, fingerprint, armored public key)`` of a key made for this run.
    The ``expired`` owner's key was valid for a day in 2020."""
    if owner not in _KEYS:
        home = Path(tempfile.mkdtemp(prefix=f"test-{owner}-gpg-"))
        home.chmod(0o700)
        atexit.register(shutil.rmtree, home, ignore_errors=True)
        _gpg(
            home,
            *_clock(owner),
            "--pinentry-mode",
            "loopback",
            "--passphrase",
            "",
            "--quick-gen-key",
            f"Test {owner} <{owner}@example.invalid>",
            "rsa2048",
            "sign",
            "1d" if owner == "expired" else "never",
        )
        listing = _gpg(home, "--with-colons", "--list-keys").decode()
        fingerprint = next(
            line.split(":")[9]
            for line in listing.splitlines()
            if line.startswith("fpr:")
        )
        public = _gpg(home, "--armor", "--export", fingerprint).decode()
        _KEYS[owner] = (home, fingerprint, public)
    return _KEYS[owner]


def sha(data):
    return hashlib.sha256(data).hexdigest()


def config_paths(manager):
    environment = "default" if manager == "apt" else "sysconfig"
    return (
        f"/etc/{environment}/grafana-server",
        "/usr/lib/systemd/system/grafana-server.service",
    )


def package_files(manager, name, version):
    """What the synthetic package of one revision installs: path to bytes, or to
    ``("link", target)``."""
    stamp = f"{name} {version}\n".encode()
    files = {
        f"{TREE}/VERSION": stamp,
        f"{TREE}/bin/grafana": b"server " + stamp,
        f"{TREE}/conf/defaults.ini": b"; defaults " + stamp,
        f"{TREE}/public/build/app.js": b"// app " + stamp,
        f"{TREE}/public/build/current.js": ("link", "app.js"),
        "/usr/sbin/grafana-server": b"#!/bin/sh\n# " + stamp,
        "/usr/share/doc/grafana/changelog.gz": b"changes " + stamp,
    }
    for path in config_paths(manager):
        files[path] = b"# shipped configuration " + stamp
    return files


def _tar(entries):
    out = io.BytesIO()
    with tarfile.open(fileobj=out, mode="w:gz") as archive:
        for name, value in entries:
            info = tarfile.TarInfo(name)
            if value is None:
                info.type = tarfile.DIRTYPE
                archive.addfile(info)
            elif isinstance(value, tuple):
                info.type = tarfile.SYMTYPE
                info.linkname = value[1]
                archive.addfile(info)
            else:
                info.size = len(value)
                archive.addfile(info, io.BytesIO(value))
    return out.getvalue()


def _directories(files):
    found = set()
    for path in files:
        parts = path.strip("/").split("/")[:-1]
        for end in range(1, len(parts) + 1):
            found.add("/".join(parts[:end]))
    return sorted(found)


def build_deb(name, version, arch, files):
    control = (
        f"Package: {name}\nVersion: {version}\nArchitecture: {arch}\n"
        "Description: synthetic\n"
    ).encode()
    conffiles = "".join(f"{p}\n" for p in config_paths("apt") if p in files).encode()
    members = [
        ("debian-binary", b"2.0\n"),
        (
            "control.tar.gz",
            _tar([("./control", control), ("./conffiles", conffiles)]),
        ),
        (
            "data.tar.gz",
            _tar(
                [(f"./{d}", None) for d in _directories(files)]
                + [(f".{p}", v) for p, v in sorted(files.items())]
            ),
        ),
    ]
    out = b"!<arch>\n"
    for member, body in members:
        head = f"{member + '/':<16}{0:<12}{0:<6}{0:<6}{'100644':<8}{len(body):<10}`\n"
        out += head.encode() + body + (b"\n" if len(body) % 2 else b"")
    return out


def rpm_header(tags):
    """An RPM header section from ``{tag: (type, values)}``."""
    index = b""
    store = b""
    for tag, (kind, values) in sorted(tags.items()):
        if kind in (6, 8):
            body = b"".join(v.encode() + b"\0" for v in values)
        else:
            code = {3: "H", 4: "I"}[kind]
            width = {3: 2, 4: 4}[kind]
            store += b"\0" * (-len(store) % width)
            body = struct.pack(f">{len(values)}{code}", *values)
        index += struct.pack(">IIII", tag, kind, len(store), len(values))
        store += body
    return (
        b"\x8e\xad\xe8\x01\0\0\0\0"
        + struct.pack(">II", len(tags), len(store))
        + (index + store)
    )


def build_rpm(name, version, arch, files, *, digest_algorithm=8):
    upstream, _, release = version.rpartition("-")
    paths = sorted(files)
    folders = sorted({p.rsplit("/", 1)[0] + "/" for p in paths})
    links = [isinstance(files[p], tuple) for p in paths]
    tags = {
        1000: (6, [name]),
        1001: (6, [upstream]),
        1002: (6, [release]),
        1022: (6, [arch]),
        1030: (3, [0o120777 if link else 0o100644 for link in links]),
        1035: (8, ["" if link else sha(files[p]) for p, link in zip(paths, links)]),
        1036: (8, [files[p][1] if link else "" for p, link in zip(paths, links)]),
        1037: (4, [17 if p in config_paths("rpm") else 0 for p in paths]),
        1116: (4, [folders.index(p.rsplit("/", 1)[0] + "/") for p in paths]),
        1117: (8, [p.rsplit("/", 1)[1] for p in paths]),
        1118: (8, folders),
        5011: (4, [digest_algorithm]),
    }
    lead = b"\xed\xab\xee\xdb" + b"\0" * 92
    signature = rpm_header({})
    signature += b"\0" * (-len(signature) % 8)
    return lead + signature + rpm_header(tags) + b"payload"


class VendorRepository:
    """The published packages and the signed metadata that names them."""

    def __init__(self):
        self.packages = {}
        self.fetched = []
        # Hooks a test uses to damage what is served: path to bytes -> bytes.
        self.damage = {}
        self.down = False
        self.owner = "vendor"
        self.suite = "stable"

    def publish(self, manager, name, version, arch, files=None, body=None):
        files = files or package_files(manager, name, version)
        if body is None:
            build = build_deb if manager == "apt" else build_rpm
            body = build(name, version, arch, files)
        kind = "deb" if manager == "apt" else "rpm"
        folder = "pool/main" if manager == "apt" else "Packages"
        path = f"{folder}/{name}_{version}_{arch}_{len(self.packages)}.{kind}"
        self.packages.setdefault((manager, name, version, arch), []).append(
            (path, body)
        )

    def _sign(self, mode, body):
        home, fingerprint, _public = signing_key(self.owner)
        return _gpg(
            home,
            *_clock(self.owner),
            "--local-user",
            fingerprint,
            "--armor",
            mode,
            stdin=body,
        )

    def _apt(self, path):
        entries = [
            (key, item)
            for key, items in self.packages.items()
            if key[0] == "apt"
            for item in items
        ]
        index = "".join(
            f"Package: {name}\nVersion: {version}\nArchitecture: {arch}\n"
            f"Filename: {where}\nSize: {len(body)}\nSHA256: {sha(body)}\n\n"
            for (_m, name, version, arch), (where, body) in entries
        )
        packed = gzip.compress(index.encode(), mtime=0)
        if path == "dists/stable/main/binary-amd64/Packages.gz":
            return packed
        if path == "dists/stable/InRelease":
            release = (
                f"Suite: {self.suite}\nCodename: {self.suite}\nSHA256:\n"
                f" {sha(packed)} {len(packed)} main/binary-amd64/Packages.gz\n"
            )
            return self._sign("--clearsign", release.encode())
        return next((body for _k, (where, body) in entries if where == path), None)

    def _rpm(self, path):
        entries = [
            (key, item)
            for key, items in self.packages.items()
            if key[0] == "rpm"
            for item in items
        ]
        listed = "".join(
            f'<package type="rpm"><name>{name}</name><arch>{arch}</arch>'
            f'<version epoch="0" ver="{version.rpartition("-")[0]}" '
            f'rel="{version.rpartition("-")[2]}"/>'
            f'<checksum type="sha256" pkgid="YES">{sha(body)}</checksum>'
            f'<size package="{len(body)}"/><location href="{where}"/></package>'
            for (_m, name, version, arch), (where, body) in entries
        )
        primary = gzip.compress(
            (
                '<?xml version="1.0"?><metadata '
                f'xmlns="http://linux.duke.edu/metadata/common">{listed}</metadata>'
            ).encode(),
            mtime=0,
        )
        listing = f"repodata/{sha(primary)}-primary.xml.gz"
        repomd = (
            '<?xml version="1.0"?><repomd '
            'xmlns="http://linux.duke.edu/metadata/repo"><data type="primary">'
            f'<checksum type="sha256">{sha(primary)}</checksum>'
            f'<location href="{listing}"/><size>{len(primary)}</size></data></repomd>'
        ).encode()
        if path == "repodata/repomd.xml":
            return repomd
        if path == "repodata/repomd.xml.asc":
            return self._sign("--detach-sign", repomd)
        if path == listing:
            return primary
        return next((body for _k, (where, body) in entries if where == path), None)

    def fetch(self, url, destination, limit):
        self.fetched.append(url)
        parsed = urlparse(url)
        base = f"{parsed.scheme}://{parsed.netloc}/"
        path = unquote(parsed.path.lstrip("/"))
        body = None
        if not self.down:
            if base == APT_BASE:
                body = self._apt(path)
            elif base == RPM_BASE:
                body = self._rpm(path)
        if body is None or len(body) > limit:
            raise artifacts.ArtifactError(
                artifacts.UNAVAILABLE, f"/{path} could not be fetched: ConnectError"
            )
        for ending, change in self.damage.items():
            if path.endswith(ending):
                body = change(body)
        destination.write(body)
        destination.flush()
        return len(body), sha(body)


def listing(manager, files, *, change=None):
    """What the artifact listing command prints on a host that holds ``files``;
    ``change`` edits a copy of them first."""
    held = dict(files)
    if change is not None:
        change(held)
    inside = {p: v for p, v in held.items() if p.startswith(TREE + "/")}
    out = ["PRAXIS_ARTIFACT", f"PRAXIS_T\td\t{TREE}\t"]
    out += [
        f"PRAXIS_T\td\t/{d}\t"
        for d in _directories(inside)
        if d.startswith(TREE.strip("/") + "/")
    ]
    for path, value in sorted(inside.items()):
        kind, link = ("l", value[1]) if isinstance(value, tuple) else ("f", "")
        out.append(f"PRAXIS_T\t{kind}\t{path}\t{link}")
    out.append("PRAXIS_RC tree 0")
    out += [f"{sha(v)}  {p}" for p, v in sorted(inside.items()) if isinstance(v, bytes)]
    out.append("PRAXIS_RC sums 0")
    shipped = package_files(manager, "any", "any")
    for path in sorted(p for p in shipped if not p.startswith(TREE + "/")):
        value = held.get(path)
        if value is None:
            out.append(f"PRAXIS_O\tabsent\t{path}\t")
        elif isinstance(value, tuple):
            out.append(f"PRAXIS_O\tl\t{path}\t{value[1]}")
        else:
            out.append(f"PRAXIS_O\tf\t{path}\t0 {sha(value)}")
    out.append("PRAXIS_ARTIFACT_END")
    return "\n".join(out) + "\n"
