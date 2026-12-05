"""PRA-463 - identifying an installed Grafana server by the vendor's artifact.

Covers the authentication chain from the pinned signing key to the artifact on
APT and RPM, every way it can fail to give a manifest, the fetch rules, the
read-only listing run in a real shell against a real directory tree, and what
the product does with each outcome: identity apart from acquisition history,
claim, route, plan validation, dispatch and the recorded evidence.
"""

from __future__ import annotations

import dataclasses
import hashlib
import io
import json
import os
import shutil
import subprocess

import httpx
import pytest

from app.db.models import AuditEvent, UpdateOriginTrust
from app.services import application_mapping_service as mappings
from app.services import grafana_update_service as grafana
from app.services import third_party_update_service as discovery
from app.services import update_origin_service as origins
from app.services import vendor_artifact_service as artifacts
from tests.helpers.grafana import (  # noqa: F401; pylint: disable=unused-import
    candidate,
    check_host,
    declare_instances,
    host_for,
    import_records,
    refusals_in_test_transaction,
    rpm_candidate,
    server_rows,
    vendor_repository,
)
from tests.helpers.third_party import (  # noqa: F401; pylint: disable=unused-import
    GRAFANA_REPO,
    cred,
    group,
    make_host,
    trust,
)
from tests.helpers.vendor_repo import (
    TREE,
    build_deb,
    build_rpm,
    config_paths,
    listing,
    package_files,
    signing_key,
)
from tests.services.test_pra189_third_party_dispatch import execute, run, start

# The product's own fetch, kept before any test replaces it.
REAL_FETCH = artifacts.fetch

DOC = mappings.get_mapping("grafana")
CFG = grafana.config(DOC)["artifact"]
INSTALLED = {"apt": ("11.6.14", "amd64"), "rpm": ("11.6.14-1", "x86_64")}
OFFERED = {"apt": "11.6.14-04", "rpm": "11.6.14^security_04-1"}
BINARY = f"{TREE}/bin/grafana"


def identity(manager, name="grafana", version=None):
    installed, arch = INSTALLED[manager]
    return artifacts.Identity(manager, name, version or installed, 0, arch)


def refused(manager, **kw):
    with pytest.raises(artifacts.ArtifactError) as caught:
        artifacts.obtain(CFG, identity(manager, **kw))
    return caught.value.code


def flip(body):
    """The same length with one byte changed."""
    middle = len(body) // 2
    return body[:middle] + bytes([body[middle] ^ 1]) + body[middle + 1 :]


# -- the mapping's trust data ------------------------------------------------------


def test_the_mapping_pins_the_vendor_key_it_ships():
    shipped = "\n".join(CFG["signing_key"]) + "\n"
    shown = subprocess.run(
        ["gpg", "--batch", "--with-colons", "--show-keys"],
        input=shipped.encode(),
        capture_output=True,
        check=True,
        env={**os.environ, "LC_ALL": "C"},
    ).stdout.decode()
    primaries = [
        shown.splitlines()[i + 1].split(":")[9]
        for i, line in enumerate(shown.splitlines())
        if line.startswith("pub:")
    ]
    assert primaries == CFG["signing_fingerprints"]
    assert CFG["repositories"]["apt"]["base"] == "https://apt.grafana.com/"
    assert CFG["repositories"]["rpm"]["base"] == "https://rpm.grafana.com/"
    assert CFG["tree"] == TREE


# -- authentication chain ----------------------------------------------------------


@pytest.mark.parametrize("manager", ["apt", "rpm"])
@pytest.mark.parametrize("name", ["grafana", "grafana-enterprise"])
def test_the_artifact_of_the_exact_edition_revision_and_architecture(manager, name):
    version, arch = INSTALLED[manager]
    got = artifacts.obtain(CFG, identity(manager, name))
    shipped = package_files(manager, name, version)
    assert set(got.files) == set(shipped)
    assert got.files[BINARY][0] == "f"
    assert got.files[f"{TREE}/public/build/current.js"] == ("l", "app.js")
    assert got.config == frozenset(config_paths(manager))
    assert got.identity.name == name and got.identity.architecture == arch
    assert got.facts["signed_by"] == signing_key()[1]
    assert len(got.facts["sha256"]) == 64 and got.facts["url"].startswith("https://")


@pytest.mark.parametrize(
    "manager,ending",
    [
        ("apt", "InRelease"),
        ("apt", "Packages.gz"),
        ("apt", ".deb"),
        ("rpm", "repomd.xml"),
        ("rpm", "repomd.xml.asc"),
        ("rpm", "primary.xml.gz"),
        ("rpm", ".rpm"),
    ],
)
def test_any_altered_link_of_the_chain_gives_no_manifest(
    vendor_repository, manager, ending
):
    vendor_repository.damage[ending] = flip
    assert refused(manager) == "unauthenticated"


@pytest.mark.parametrize("manager", ["apt", "rpm"])
@pytest.mark.parametrize("owner", ["stranger", "expired"])
def test_metadata_not_validly_signed_by_the_pinned_key_gives_no_manifest(
    vendor_repository, monkeypatch, manager, owner
):
    vendor_repository.owner = owner
    if owner == "expired":
        # Pinned, and still refused because it has expired.
        _home, fingerprint, public = signing_key(owner)
        monkeypatch.setattr(
            artifacts, "trust_anchor", lambda _cfg: (public, frozenset([fingerprint]))
        )
    assert refused(manager) == "unauthenticated"


def test_unsigned_text_around_the_signed_release_is_never_read(vendor_repository):
    forged = b"Suite: stable\nSHA256:\n " + b"0" * 64 + b" 1 main/forged\n"
    vendor_repository.damage["InRelease"] = lambda body: forged + body + forged
    try:
        got = artifacts.obtain(CFG, identity("apt"))
    except artifacts.ArtifactError as exc:
        assert exc.code == "unauthenticated"
    else:
        assert set(got.files) == set(package_files("apt", "grafana", "11.6.14"))


def test_a_release_file_of_another_suite_is_refused(vendor_repository):
    vendor_repository.suite = "beta"
    assert refused("apt") == "unauthenticated"


@pytest.mark.parametrize("manager", ["apt", "rpm"])
def test_a_revision_the_vendor_does_not_publish_is_missing(manager):
    version = "11.6.99" if manager == "apt" else "11.6.99-1"
    assert refused(manager, version=version) == "missing"


@pytest.mark.parametrize("manager", ["apt", "rpm"])
def test_two_different_files_published_as_one_revision_are_ambiguous(
    vendor_repository, manager
):
    version, arch = INSTALLED[manager]
    other = package_files(manager, "grafana", version)
    other[BINARY] = b"another build"
    vendor_repository.publish(manager, "grafana", version, arch, files=other)
    assert refused(manager) == "ambiguous"


@pytest.mark.parametrize("manager", ["apt", "rpm"])
def test_an_artifact_that_is_not_the_package_it_is_listed_as_is_refused(
    vendor_repository, manager
):
    version, arch = INSTALLED[manager]
    build = build_deb if manager == "apt" else build_rpm
    files = package_files(manager, "grafana-enterprise", version)
    vendor_repository.packages[(manager, "grafana", version, arch)] = []
    vendor_repository.publish(
        manager,
        "grafana",
        version,
        arch,
        body=build("grafana-enterprise", version, arch, files),
    )
    assert refused(manager) == "invalid"


def test_an_rpm_without_sha256_file_digests_is_refused(vendor_repository):
    version, arch = INSTALLED["rpm"]
    files = package_files("rpm", "grafana", version)
    vendor_repository.packages[("rpm", "grafana", version, arch)] = []
    vendor_repository.publish(
        "rpm",
        "grafana",
        version,
        arch,
        body=build_rpm("grafana", version, arch, files, digest_algorithm=1),
    )
    assert refused("rpm") == "invalid"


@pytest.mark.parametrize("path", ["../x", "/etc/passwd", "a/../../b", "a b", ""])
def test_a_metadata_path_outside_the_repository_is_refused(path):
    with pytest.raises(artifacts.ArtifactError):
        artifacts._join(  # pylint: disable=protected-access
            "https://apt.grafana.com/", path
        )


@pytest.mark.parametrize("manager", ["apt", "rpm"])
def test_an_authenticated_manifest_is_reused_and_a_failure_is_not(
    vendor_repository, manager
):
    vendor_repository.down = True
    assert refused(manager) == "unavailable"
    vendor_repository.down = False
    first = artifacts.obtain(CFG, identity(manager))
    fetched = len(vendor_repository.fetched)
    vendor_repository.down = True
    assert artifacts.obtain(CFG, identity(manager)) is first
    assert len(vendor_repository.fetched) == fetched
    artifacts.forget()
    assert refused(manager) == "unavailable"


# -- fetching ----------------------------------------------------------------------


class Wire(httpx.SyncByteStream):
    """A response body that arrives as a stream, as it does from a socket."""

    def __init__(self, body):
        self.body = body

    def __iter__(self):
        yield self.body


def answered(status=200, body=b"", **kw):
    return httpx.Response(status, stream=Wire(body), **kw)


def served(monkeypatch, handler, address="93.184.216.34"):
    """The real fetch against a transport answered by ``handler``."""
    seen = []

    def answer(request):
        seen.append(request)
        return handler(request)

    class Client(httpx.Client):
        def __init__(self, **kw):
            super().__init__(transport=httpx.MockTransport(answer), **kw)

    monkeypatch.setattr(artifacts.httpx, "Client", Client)
    monkeypatch.setattr(
        artifacts.outbound_http_guard,
        "_resolve",
        lambda _host: [__import__("ipaddress").ip_address(address)],
    )
    return seen


def test_a_fetch_goes_to_the_validated_address_under_the_vendor_name(monkeypatch):
    seen = served(monkeypatch, lambda _r: answered(body=b"abc"))
    out = io.BytesIO()
    size, digest = REAL_FETCH("https://apt.grafana.com/dists/x", out, 10)
    assert (size, out.getvalue()) == (3, b"abc") and len(digest) == 64
    assert seen[0].url.host == "93.184.216.34"
    assert seen[0].headers["host"] == "apt.grafana.com"
    assert seen[0].extensions["sni_hostname"] == "apt.grafana.com"
    assert "praxis" not in json.dumps(dict(seen[0].headers)).lower()


@pytest.mark.parametrize(
    "answer",
    [
        dict(status=302, headers={"location": "https://elsewhere.example/"}),
        dict(status=404),
        dict(body=b"x" * 11),
    ],
)
def test_a_redirect_an_error_or_too_much_is_no_artifact(monkeypatch, answer):
    seen = served(monkeypatch, lambda _r: answered(**answer))
    with pytest.raises(artifacts.ArtifactError) as caught:
        REAL_FETCH("https://apt.grafana.com/dists/x", io.BytesIO(), 10)
    assert caught.value.code == "unavailable" and len(seen) == 1


@pytest.mark.parametrize(
    "url,address",
    [
        ("http://apt.grafana.com/x", "93.184.216.34"),
        ("https://apt.grafana.com/x", "10.0.0.5"),
        ("https://apt.grafana.com/x", "127.0.0.1"),
        ("https://apt.grafana.com/x", "169.254.169.254"),
    ],
)
def test_nothing_is_asked_of_a_plain_or_internal_address(monkeypatch, url, address):
    seen = served(monkeypatch, lambda _r: httpx.Response(200), address=address)
    with pytest.raises(artifacts.ArtifactError):
        REAL_FETCH(url, io.BytesIO(), 10)
    assert seen == []


# -- the listing in a real shell ----------------------------------------------------


@pytest.fixture
def installed_tree(tmp_path):
    """A package's files laid out for real under a temporary root, with the
    mapping and manifest that describe them there."""
    root = str(tmp_path / "root")
    tree = root + TREE
    shipped = package_files("apt", "grafana", "11.6.14")
    files = {}
    for path, value in shipped.items():
        where = root + path
        os.makedirs(os.path.dirname(where), exist_ok=True)
        if isinstance(value, tuple):
            os.symlink(value[1], where)
            files[where] = ("l", value[1])
        else:
            with open(where, "wb") as handle:
                handle.write(value)
            files[where] = ("f", __import__("hashlib").sha256(value).hexdigest())
    manifest = artifacts.Manifest(
        identity=identity("apt"),
        files=files,
        directories=frozenset([tree, f"{tree}/bin"]),
        config=frozenset(root + p for p in config_paths("apt")),
        ghost=frozenset(),
        facts={},
    )
    cfg = {"tree": tree, "optional_prefixes": [root + "/usr/share/doc/"]}
    return root, cfg, manifest


def listed(cfg, manifest, env=None):
    done = subprocess.run(
        ["sh", "-c", artifacts.listing_script(cfg, manifest)],
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
        env=env,
    )
    return artifacts.compare(cfg, manifest, done.stdout)


def test_untouched_files_match_in_a_real_shell(installed_tree):
    _root, cfg, manifest = installed_tree
    got = listed(cfg, manifest)
    assert got["state"] == "match", got
    # Everything the package ships but its two declared configuration files.
    assert got["files_compared"] == 7 and got["configuration_differences"] == []


def _write(path, body=b"changed"):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "wb") as handle:
        handle.write(body)


def _relink(path, target):
    os.remove(path)
    os.symlink(target, path)


def _copy_behind_link(root, path):
    """The same content, reached through a link."""
    shutil.copy(root + path, root + "/copy")
    _relink(root + path, root + "/copy")


def _move_tree(root):
    os.rename(root + TREE, root + "/elsewhere")
    os.symlink(root + "/elsewhere", root + TREE)


@pytest.mark.parametrize(
    "change,needle",
    [
        (lambda r: _write(r + BINARY), "bin/grafana differs"),
        (lambda r: _write(f"{r}{TREE}/public/build/extra.js"), "not part of"),
        (lambda r: _write(f"{r}{TREE}/new dir/x"), "not part of"),
        (lambda r: os.remove(r + BINARY), "is missing"),
        (
            lambda r: _relink(f"{r}{TREE}/public/build/current.js", "other.js"),
            "links elsewhere",
        ),
        (lambda r: _copy_behind_link(r, BINARY), "another kind of file"),
        (_move_tree, "is not a directory"),
        (lambda r: _write(r + "/usr/sbin/grafana-server"), "grafana-server differs"),
        (lambda r: os.remove(r + "/usr/sbin/grafana-server"), "is missing"),
        (
            lambda r: _copy_behind_link(r, "/usr/sbin/grafana-server"),
            "another kind of file",
        ),
        (
            lambda r: _write(r + "/usr/share/doc/grafana/changelog.gz"),
            "changelog.gz differs",
        ),
    ],
)
def test_any_departure_from_the_artifact_is_a_mismatch(installed_tree, change, needle):
    root, cfg, manifest = installed_tree
    change(root)
    got = listed(cfg, manifest)
    assert got["state"] == "mismatch", got
    assert needle in "; ".join(got["differences"]), got


def test_changed_configuration_is_reported_and_absent_documentation_allowed(
    installed_tree,
):
    root, cfg, manifest = installed_tree
    _write(root + config_paths("apt")[0])
    os.remove(root + "/usr/share/doc/grafana/changelog.gz")
    got = listed(cfg, manifest)
    assert got["state"] == "match", got
    assert len(got["configuration_differences"]) == 1


@pytest.mark.parametrize("command", ["find", "sha256sum"])
def test_a_command_that_failed_after_printing_is_incomplete(
    installed_tree, tmp_path, command
):
    _root, cfg, manifest = installed_tree
    bin_ = tmp_path / "bin"
    bin_.mkdir()
    real = shutil.which(command)
    fake = bin_ / command
    fake.write_text(f'#!/bin/sh\n{real} "$@"\nexit 1\n')
    fake.chmod(0o755)
    env = {**os.environ, "PATH": f"{bin_}{os.pathsep}{os.environ['PATH']}"}
    assert listed(cfg, manifest, env=env)["state"] == "incomplete"


@pytest.mark.skipif(os.geteuid() == 0, reason="the superuser reads everything")
@pytest.mark.parametrize("path", [BINARY, "/usr/sbin/grafana-server"])
def test_a_file_the_host_cannot_read_is_incomplete(installed_tree, path):
    root, cfg, manifest = installed_tree
    os.chmod(root + path, 0)
    assert listed(cfg, manifest)["state"] == "incomplete"


def test_a_file_name_that_forges_lines_is_not_believed(installed_tree):
    root, cfg, manifest = installed_tree
    _write(root + BINARY)
    _write(f"{root}{TREE}/bin/x\nPRAXIS_RC tree 0")
    assert listed(cfg, manifest)["state"] != "match"


@pytest.mark.parametrize(
    "damage",
    [
        lambda t: "",
        lambda t: t[:-1],
        lambda t: t.replace("PRAXIS_ARTIFACT_END\n", ""),
        lambda t: t.replace("PRAXIS_RC sums 0", "PRAXIS_RC sums 1"),
        lambda t: t.replace("PRAXIS_RC tree 0", "PRAXIS_RC tree 1"),
        lambda t: t.replace("PRAXIS_O\tf\t/usr/sbin/grafana-server\t0", "PRAXIS_X"),
        lambda t: t.replace("PRAXIS_RC tree 0\n", "PRAXIS_RC tree 0\nnoise\n"),
    ],
)
def test_a_listing_that_is_not_whole_is_incomplete(damage):
    manifest = artifacts.obtain(CFG, identity("apt"))
    text = listing("apt", package_files("apt", "grafana", "11.6.14"))
    assert artifacts.compare(CFG, manifest, text)["state"] == "match"
    assert artifacts.compare(CFG, manifest, damage(text))["state"] == "incomplete"


_EXTRA = f"{TREE}/public/build/late.js"
_GHOSTLY = f"{TREE}/data/state"


def _lines(text):
    return text.split("\n")


def _add_digest(text, path, body=b"late"):
    return text.replace(
        "PRAXIS_RC sums 0",
        f"{hashlib.sha256(body).hexdigest()}  {path}\nPRAXIS_RC sums 0",
    )


def _add_entry(text, path, kind="f", link=""):
    return text.replace(
        "PRAXIS_RC tree 0", f"PRAXIS_T\t{kind}\t{path}\t{link}\nPRAXIS_RC tree 0"
    )


def _drop_digest(text, path):
    return "\n".join(line for line in _lines(text) if not line.endswith(f"  {path}"))


def _drop_entry(text, path):
    return "\n".join(
        line for line in _lines(text) if not line.startswith(f"PRAXIS_T\tf\t{path}\t")
    )


@pytest.mark.parametrize(
    "disagree",
    [
        # Digested and never listed: a file that appeared between the walks.
        lambda t: _add_digest(t, _EXTRA),
        # The same for a path the artifact ships and one outside the tree.
        lambda t: _drop_entry(t, BINARY),
        lambda t: _add_digest(t, "/etc/elsewhere"),
        # Listed as a file and never digested: one that left between the walks.
        lambda t: _drop_digest(t, BINARY),
        lambda t: _add_entry(t, _EXTRA),
        # A digest for something listed as a directory or a link.
        lambda t: _add_digest(t, f"{TREE}/bin"),
        lambda t: _add_digest(t, f"{TREE}/public/build/current.js"),
    ],
    ids=[
        "digest-only-new",
        "digest-only-shipped",
        "digest-outside-tree",
        "entry-only-shipped",
        "entry-only-new",
        "digest-of-directory",
        "digest-of-link",
    ],
)
def test_walks_that_name_different_files_are_incomplete(disagree):
    manifest = artifacts.obtain(CFG, identity("apt"))
    text = listing("apt", package_files("apt", "grafana", "11.6.14"))
    changed = disagree(text)
    assert changed != text
    got = artifacts.compare(CFG, manifest, changed)
    assert got["state"] == "incomplete", got
    assert "not the same" in got["reason"] and "check the host again" in got["reason"]


def test_a_file_the_package_only_reserves_needs_its_digest_too():
    manifest = dataclasses.replace(
        artifacts.obtain(CFG, identity("apt")), ghost=frozenset([_GHOSTLY])
    )
    text = listing("apt", package_files("apt", "grafana", "11.6.14"))
    listed_only = _add_entry(text, _GHOSTLY)
    assert artifacts.compare(CFG, manifest, listed_only)["state"] == "incomplete"
    whole = _add_digest(listed_only, _GHOSTLY)
    assert artifacts.compare(CFG, manifest, whole)["state"] == "match"


def _between_walks(tmp_path, action):
    """A ``find`` that runs ``action`` just before the walk that digests, so a
    real shell sees the tree change between its two walks."""
    bin_ = tmp_path / "bin"
    bin_.mkdir()
    fake = bin_ / "find"
    fake.write_text(
        '#!/bin/sh\ncase "$*" in *"-type f"*) '
        f'{action} ;; esac\nexec {shutil.which("find")} "$@"\n'
    )
    fake.chmod(0o755)
    return {**os.environ, "PATH": f"{bin_}{os.pathsep}{os.environ['PATH']}"}


@pytest.mark.parametrize("change", ["appears", "leaves", "becomes_a_link"])
def test_a_tree_that_changes_between_the_walks_is_incomplete(
    installed_tree, tmp_path, change
):
    root, cfg, manifest = installed_tree
    late = f"{root}{TREE}/public/build/late.js"
    if change == "appears":
        action = f"echo late > {late}"
    else:
        _write(late)
        action = f"rm -f {late}"
        if change == "becomes_a_link":
            action += f"; ln -s other.js {late}"
    got = listed(cfg, manifest, env=_between_walks(tmp_path, action))
    assert got["state"] == "incomplete", got
    assert "not the same" in got["reason"]


# -- what the product does with it -------------------------------------------------


def patched(held):
    held[BINARY] = b"patched"


@pytest.fixture
def server(db, make_host, admin_user):
    """A declared single instance with one offered security build, healthy and
    backed up, nothing yet checked."""

    def make(manager, name="grafana", **kw):
        import_records(db, "CVE-2026-33380" if name == "grafana" else "CVE-2099-20001")
        host = make_host("dnf" if manager == "rpm" else "apt")
        declare_instances(db, host, admin_user)
        edition = "oss" if name == "grafana" else "enterprise"
        if manager == "rpm":
            rpm_candidate(db, host, edition=edition, **kw)
            trust(db, origin="grafana", manager="rpm")
        else:
            candidate(db, host, edition=edition, **kw)
            # APT records no installed origin: replacing it needs the
            # administrator's review of the repository, which stays required.
            trust(db, origin=GRAFANA_REPO)
        return host

    return make


def assessment(db, host):
    return discovery.describe_applications(db, host)[0]["assessment"]


def planable(db, host):
    pkg, upd = server_rows(db, host)
    return discovery.validate_candidate(
        db, system_id=host.id, name=pkg.name, version=upd.available_version
    )["valid"]


@pytest.mark.parametrize("manager", ["apt", "rpm"])
@pytest.mark.parametrize("name", ["grafana", "grafana-enterprise"])
def test_a_matching_installation_is_identified_claimed_and_planable(
    db, server, manager, name
):
    host = server(manager, name)
    before = assessment(db, host)
    assert before["route"] == grafana.ROUTE_GUIDED and before["fix_claim"] is None
    assert before["vendor"]["identity"]["installed"]["status"] == "unknown"
    assert planable(db, host) is False
    assert check_host(db, host)["state"] == "passed"
    got = assessment(db, host)
    identity_ = got["vendor"]["identity"]
    assert identity_["installed"]["status"] == "official"
    assert identity_["installed"]["basis"] == "artifact_identity"
    assert "not how or from where" in identity_["installed"]["reason"]
    # What is installed is established; how it arrived is reported as it is.
    history = identity_["acquisition"]
    assert history["state"] == (
        "repository_id_recorded" if manager == "rpm" else "not_recorded"
    )
    pkg, _upd = server_rows(db, host)
    assert pkg.install_origin_evidence in (None, "dnf_from_repo")
    assert identity_["artifact"]["state"] == "pass"
    assert identity_["artifact"]["package"] == name
    assert identity_["artifact"]["signed_by"] == signing_key()[1]
    assert got["route"] == grafana.ROUTE_PACKAGE, got["blockers"]
    assert got["fix_claim"]["claimed"] is True
    assert planable(db, host) is True


@pytest.mark.parametrize("manager", ["apt", "rpm"])
@pytest.mark.parametrize(
    "case,status,state",
    [
        ("mismatch", "fail", "failed"),
        ("missing", "unknown", "unknown"),
        ("ambiguous", "unknown", "unknown"),
        ("unauthenticated", "unknown", "unknown"),
        ("unavailable", "unknown", "unknown"),
        ("incomplete", "unknown", "unknown"),
    ],
)
def test_missing_or_doubtful_evidence_is_a_guided_upgrade(
    db, server, vendor_repository, manager, case, status, state
):
    version, arch = INSTALLED[manager]
    key = (manager, "grafana", version, arch)
    answers = {}
    if case == "mismatch":
        answers["files"] = patched
    elif case == "missing":
        vendor_repository.packages[key] = []
    elif case == "ambiguous":
        other = package_files(manager, "grafana", version)
        other[BINARY] = b"another build"
        vendor_repository.publish(manager, "grafana", version, arch, files=other)
    elif case == "unauthenticated":
        vendor_repository.owner = "stranger"
    elif case == "unavailable":
        vendor_repository.down = True
    else:
        answers["files"] = "PRAXIS_ARTIFACT\n"
    host = server(manager)
    checked = check_host(db, host, **answers)
    assert checked["state"] == state, checked["checks"]
    found = {c["id"]: c for c in checked["checks"]}
    assert found["artifact_identity"]["status"] == status, found
    assert found["recovery_readiness"]["status"] == "pass"
    got = assessment(db, host)
    assert got["route"] == grafana.ROUTE_GUIDED, got["blockers"]
    assert got["vendor"]["identity"]["installed"]["status"] == "unknown"
    assert got["fix_claim"] is None and got["vendor"]["claimed"] is False
    assert got["vendor"]["findings"]
    assert "host_check_artifact_identity" in [
        r["code"] for r in got["guided_upgrade"]["reasons"]
    ]
    assert planable(db, host) is False


@pytest.mark.parametrize("origin", ["mirror", "local"])
def test_matching_files_from_a_recorded_other_source_stay_unofficial(
    db, server, origin
):
    host = server("rpm", install_origin=origin)
    checked = check_host(db, host)
    assert {c["id"]: c["status"] for c in checked["checks"]}[
        "artifact_identity"
    ] == "pass"
    got = assessment(db, host)
    assert got["vendor"]["identity"]["installed"]["status"] == "unofficial"
    assert got["route"] == grafana.ROUTE_BLOCKED and got["fix_claim"] is None


def test_an_rpm_without_a_recorded_epoch_is_not_compared(db, server):
    host = server("rpm")
    pkg, _upd = server_rows(db, host)
    comparison = grafana.ArtifactCheck(
        grafana.config(DOC),
        manager="rpm",
        name=pkg.name,
        version=pkg.installed_version,
        epoch=None,
        architecture="x86_64",
    )
    assert comparison.argv is None
    assert comparison.judge(None)[0]["status"] == "unknown"


@pytest.mark.parametrize("manager", ["apt", "rpm"])
def test_files_changed_after_the_check_are_refused_before_the_install(
    db, admin_user, server, manager
):
    host = server(manager)
    assert check_host(db, host)["state"] == "passed"
    execution = start(db, admin_user, host, f"art-drift-{manager}")
    transport = host_for(db, host, files=patched)
    _, row = run(db, admin_user, execution, transport)
    assert row.state == "failed" and transport.installs == [], row.error_details
    assert "installed_artifact_unverified" in json.dumps(row.error_details)
    got = assessment(db, host)
    assert got["host_check"]["state"] == "failed"
    assert got["fix_claim"] is None and got["route"] == grafana.ROUTE_GUIDED
    assert planable(db, host) is False
    latest = (
        db.query(AuditEvent)
        .filter(AuditEvent.action == "third_party_application.host_check_recorded")
        .order_by(AuditEvent.id.desc())
        .first()
    )
    context = json.loads(latest.context_json)
    assert context["source"] == "dispatch"
    assert context["artifact"]["state"] == "fail"
    assert context["artifact"]["differences"] == [f"{BINARY} differs"]
    assert check_host(db, host)["state"] == "passed"
    assert planable(db, host) is True


def _unsettled(manager):
    """A host whose digest walk saw a file its listing walk did not."""
    text = listing(manager, package_files(manager, "grafana", INSTALLED[manager][0]))
    return _add_digest(text, _EXTRA)


@pytest.mark.parametrize("manager", ["apt", "rpm"])
def test_an_inconsistent_listing_neither_plans_nor_installs(
    db, admin_user, server, manager
):
    host = server(manager)
    checked = check_host(db, host, files=_unsettled(manager))
    found = {c["id"]: c for c in checked["checks"]}
    assert checked["state"] == "unknown", found
    assert "not the same" in found["artifact_identity"]["detail"]
    got = assessment(db, host)
    assert got["route"] == grafana.ROUTE_GUIDED and got["fix_claim"] is None
    assert planable(db, host) is False
    # Only a fresh check that reads the same files both times restores it.
    assert check_host(db, host)["state"] == "passed"
    execution = start(db, admin_user, host, f"art-walks-{manager}")
    transport = host_for(db, host, files=_unsettled(manager))
    _, row = run(db, admin_user, execution, transport)
    assert row.state == "failed" and transport.installs == [], row.error_details
    assert "installed_artifact_unverified" in json.dumps(row.error_details)
    assert assessment(db, host)["host_check"]["state"] == "unknown"
    assert planable(db, host) is False
    assert check_host(db, host)["state"] == "passed"
    assert planable(db, host) is True


@pytest.mark.parametrize("manager", ["apt", "rpm"])
def test_dispatch_lists_the_files_again_and_refuses_without_an_artifact(
    db, admin_user, server, vendor_repository, manager
):
    host = server(manager)
    assert check_host(db, host)["state"] == "passed"
    execution = start(db, admin_user, host, f"art-gone-{manager}")
    artifacts.forget()
    vendor_repository.down = True
    transport = host_for(db, host)
    _, row = run(db, admin_user, execution, transport)
    assert row.state == "failed" and transport.installs == [], row.error_details
    assert not any("PRAXIS_ARTIFACT_END" in " ".join(c) for c in transport.calls)
    assert assessment(db, host)["fix_claim"] is None


@pytest.mark.parametrize("manager", ["apt", "rpm"])
@pytest.mark.parametrize("name", ["grafana", "grafana-enterprise"])
def test_the_pinned_update_is_installed_after_the_files_are_listed_again(
    db, admin_user, server, manager, name
):
    host = server(manager, name)
    assert check_host(db, host)["state"] == "passed"
    transport = host_for(db, host)
    summary, row = execute(db, admin_user, host, f"art-ok-{manager}-{name}", transport)
    assert summary.succeeded_count == 1, row.error_details
    assert sum("PRAXIS_ARTIFACT_END" in " ".join(c) for c in transport.calls) == 1
    assert len(transport.installs) == 1
    assert OFFERED[manager] in " ".join(transport.installs[0])


@pytest.mark.parametrize("status,official", [("unknown", True), ("fail", False)])
def test_a_governed_record_does_not_stand_over_files_that_differ(
    db, server, status, official
):
    host = server("apt")
    pkg, _upd = server_rows(db, host)
    pkg.install_origin_repo = GRAFANA_REPO
    pkg.install_origin_evidence = grafana.ACQUISITION_EVIDENCE
    pkg.install_origin_identity = discovery.origins.package_identity(
        pkg.package_type, pkg.epoch, pkg.installed_version, pkg.architecture
    )
    held = {"status": "ok", "repository": GRAFANA_REPO}
    got = grafana.installed_provenance(
        grafana.config(DOC),
        pkg,
        manager="apt",
        edition_id="oss",
        acquisition=held,
        artifact=(status, "detail"),
    )
    assert (got["status"] == "official") is official
    if official:
        assert got["basis"] == "governed_installation"


def test_artifact_identity_does_not_answer_the_apt_origin_review(db, server):
    host = server("apt")
    entry = db.query(UpdateOriginTrust).filter_by(origin=GRAFANA_REPO).one()
    entry.allow_installed_origin_change = False
    db.flush()
    assert check_host(db, host)["state"] == "passed"
    got = assessment(db, host)
    assert got["vendor"]["identity"]["installed"]["status"] == "official"
    assert planable(db, host) is False
    pkg, upd = server_rows(db, host)
    view = discovery.assess_candidate(origins.list_trusts(db), pkg, upd, system=host)
    assert [b["code"] for b in view["blockers"]] == ["installed_origin_unknown"]
    entry.allow_installed_origin_change = True
    db.flush()
    assert planable(db, host) is True


def test_an_installation_with_no_pending_update_says_what_the_comparison_needs(
    db, server
):
    host = server("rpm")
    pkg, _upd = server_rows(db, host)
    got = grafana.release_identity(
        grafana.config(DOC), edition_id="oss", manager="rpm", pkg=pkg, upd=None
    )
    assert got["installed"]["status"] == "unknown"
    assert "none is pending" in got["installed"]["reason"]
    assert "run the host check" not in got["installed"]["reason"]
