"""PR 78 analyzer remediation: contracts that the decomposed package, vendor and
mirror services must keep.
"""

from __future__ import annotations

import gzip
import subprocess
import sys
import threading
from datetime import datetime, timedelta
from pathlib import Path
from types import SimpleNamespace

import pytest

from app.cli import mappings as cli
from app.services import direct_update_service as direct
from app.services import gitlab_update_service as gitlab
from app.services import mirror_retention, patch_priority_scoring
from app.services import vendor_artifact_service as artifacts
from app.services import vendor_release_notice_service as notices
from app.services.package_service import PackageService
from app.services.ssh_service import SSHService

# -- manager-specific parsing --------------------------------------------------


def test_update_listing_parsers_stay_manager_specific():
    apt = "bash/jammy-security 5.1-6 amd64 [upgradable from: 5.1-5]"
    rpm = "vim-common.x86_64  2:9.1.083-1.el9  appstream"

    parsed_apt = PackageService._parse_available_updates_detailed(apt, "apt")
    assert [(u["name"], u["type"], u["suite"]) for u in parsed_apt] == [
        ("bash", "security", "jammy-security")
    ]
    for manager in ("yum", "dnf"):
        parsed = PackageService._parse_available_updates_detailed(rpm, manager)
        assert [
            (u["name"], u["arch"], u["epoch"], u["available_version"]) for u in parsed
        ] == [("vim-common", "x86_64", 2, "9.1.083-1.el9")]
    # Another manager's listing and an unknown manager yield nothing.
    assert PackageService._parse_available_updates_detailed(rpm, "apt") == []
    assert PackageService._parse_available_updates_detailed(apt, "zypper") == []


# -- vendor artifacts ----------------------------------------------------------

_DIGEST = "a" * 64
_LISTING = (
    "PRAXIS_ARTIFACT\n"
    "PRAXIS_T\tf\t/opt/p/bin\t\n"
    "PRAXIS_RC tree 0\n"
    f"{_DIGEST}  /opt/p/bin\n"
    "PRAXIS_RC sums 0\n"
    "PRAXIS_O\tabsent\t/etc/p\t\n"
    "PRAXIS_ARTIFACT_END\n"
)


def test_a_complete_listing_is_read_by_section():
    listing = artifacts._parse_listing(_LISTING)
    assert listing.tree == {"/opt/p/bin": ("f", "")}
    assert listing.sums == {"/opt/p/bin": _DIGEST}
    assert listing.outside == {"/etc/p": ("absent", "")}


@pytest.mark.parametrize(
    "old, new",
    [
        ("PRAXIS_RC tree 0\n", "PRAXIS_RC tree 1\n"),
        ("PRAXIS_RC sums 0\n", ""),
        ("PRAXIS_ARTIFACT_END\n", ""),
        ("PRAXIS_T\tf\t/opt/p/bin\t\n", "PRAXIS_T\tf\t/opt/p/bin\t\n" * 2),
        (f"{_DIGEST}  /opt/p/bin\n", f"{_DIGEST}  /opt/p/bin\n" * 2),
        ("PRAXIS_O\tabsent\t/etc/p\t\n", "PRAXIS_O\tabsent\t/etc/p\t\n" * 2),
        ("PRAXIS_O\tabsent\t/etc/p\t\n", "unexpected\n"),
    ],
)
def test_an_incomplete_or_repeated_listing_is_refused(old, new):
    assert old in _LISTING
    assert artifacts._parse_listing(_LISTING.replace(old, new)) is None


def _primary(tmp_path: Path, *digests: str) -> Path:
    entries = "".join(
        "<package><name>p</name><arch>x86_64</arch>"
        '<version epoch="0" ver="1" rel="2"/>'
        f'<checksum type="sha256">{digest}</checksum>'
        '<size package="5"/><location href="p.rpm"/></package>'
        for digest in digests
    )
    path = tmp_path / "primary.xml.gz"
    path.write_bytes(
        gzip.compress(
            f'<metadata xmlns="http://linux.duke.edu/metadata/common">{entries}'
            "</metadata>".encode()
        )
    )
    return path


def test_the_package_list_must_name_exactly_one_file(tmp_path):
    identity = artifacts.Identity("dnf", "p", "1-2", 0, "x86_64")
    assert artifacts._rpm_entry(_primary(tmp_path, _DIGEST), identity) == (
        "p.rpm",
        _DIGEST,
        5,
    )
    for digests, code in (
        ((), artifacts.MISSING),
        ((_DIGEST, "b" * 64), artifacts.AMBIGUOUS),
        (("short",), artifacts.INVALID),
    ):
        with pytest.raises(artifacts.ArtifactError) as raised:
            artifacts._rpm_entry(_primary(tmp_path, *digests), identity)
        assert raised.value.code == code


def _gpg_answer(*rows: str, returncode: int = 0):
    stdout = "".join(f"[GNUPG:] {row}\n" for row in rows).encode()
    return subprocess.CompletedProcess([], returncode, stdout, b"")


def test_only_good_signatures_from_pinned_keys_are_accepted():
    pinned = frozenset({"AB" * 20})
    valid = f"VALIDSIG {'cd' * 20} 2026-01-01 1767225600 0 4 0 1 10 00 {'ab' * 20}"
    signer = artifacts._pinned_signature(_gpg_answer("GOODSIG x", valid), pinned)
    assert signer[-1].upper() in pinned
    assert artifacts._signed_at(signer) == "2026-01-01T00:00:00Z"
    for answer in (
        _gpg_answer("GOODSIG x", valid, returncode=1),
        _gpg_answer("GOODSIG x", valid, "EXPKEYSIG x"),
        _gpg_answer(valid),
        _gpg_answer("GOODSIG x", valid.replace("ab" * 20, "ef" * 20)),
        _gpg_answer(),
    ):
        with pytest.raises(artifacts.ArtifactError) as raised:
            artifacts._pinned_signature(answer, pinned)
        assert raised.value.code == artifacts.UNAUTHENTICATED


def test_a_notice_feed_keeps_the_entry_bound(monkeypatch):
    monkeypatch.setattr(notices, "MAX_ENTRIES", 1)
    one = b"<feed><entry><id>a</id><link href='x'/></entry></feed>"
    assert notices._atom_entries(one) == [{"links": [{"href": "x"}], "id": "a"}]
    two = b"<feed><entry><id>a</id></entry><entry><id>b</id></entry></feed>"
    with pytest.raises(notices.NoticeError, match="more entries than the bound"):
        notices._atom_entries(two)


# -- mirror retention and imports ----------------------------------------------


def test_retention_always_keeps_the_newest_run():
    now = datetime(2026, 1, 10)
    runs = [
        SimpleNamespace(id=n, finished_at=now - timedelta(days=age), started_at=None)
        for n, age in ((3, 30), (2, 1), (1, 40))
    ]
    assert mirror_retention._ids_to_keep(runs, 0, 0, now) == {3}
    assert mirror_retention._ids_to_keep(runs, 0, 2, now) == {3, 2}
    assert mirror_retention._ids_to_keep(runs, 3, 0, now) == {3, 2, 1}


@pytest.mark.parametrize(
    "module",
    [
        "mirror_sync",
        "mirror_sync.deb",
        "mirror_sync.rpm",
        "mirror_sync.service",
        "mirror_sweep",
        "mirror_sign_current",
    ],
)
def test_each_mirror_module_imports_first_in_a_fresh_interpreter(module):
    done = subprocess.run(
        [sys.executable, "-c", f"import app.services.{module}"],
        cwd=Path(__file__).resolve().parents[2],
        capture_output=True,
        text=True,
        timeout=120,
        check=False,
    )
    assert done.returncode == 0, done.stderr[-2000:]


# -- late binding, totals and exit codes ----------------------------------------


def test_replacing_the_gitlab_deployment_lookup_reaches_verification(monkeypatch):
    monkeypatch.setattr(gitlab, "latest_deployment", lambda _db, system_id: system_id)
    assert gitlab._APPLICATION.deployments(None, 41) == 41


def test_a_score_below_every_band_threshold_has_no_band():
    lowest, floor = patch_priority_scoring.BANDS[-1]
    assert patch_priority_scoring.band_for(floor, incomplete=False) == lowest
    with pytest.raises(StopIteration):
        patch_priority_scoring.band_for(floor - 1, incomplete=False)


def test_mapping_cli_separates_help_from_usage_errors(capsys):
    assert cli.main(["--help"]) == cli.EXIT_OK
    assert cli.main(["no-such-command"]) == cli.EXIT_BAD_ARGS
    capsys.readouterr()


# -- SSH watchdog wrappers -------------------------------------------------------


class _Hang:
    """Blocks until the pooled connections are closed underneath it."""

    def __init__(self, monkeypatch):
        self.closed = threading.Event()
        self.calls = 0

        def close(_service, scope_system_ids=None):
            assert scope_system_ids is None
            self.calls += 1
            self.closed.set()
            return 1

        monkeypatch.setattr(SSHService, "close_all_connections", close)

    def block(self, *_args, **_kwargs):
        assert self.closed.wait(10), "the watchdog never closed the connection"
        raise ConnectionError("closed underneath")


def _observe(monkeypatch, db, work):
    monkeypatch.setattr(PackageService, "_get_pkg_manager", lambda _s, _system: "apt")
    monkeypatch.setattr(PackageService, "_observe_installed_packages", work)
    monkeypatch.setattr(direct.transport_control, "PROBE_SECONDS", -29.95)
    return direct.observe(db, SimpleNamespace(id=1))


def _rescan(monkeypatch, db, work):
    monkeypatch.setattr(PackageService, "scan_packages", work)
    monkeypatch.setattr(direct.transport_control, "SCAN_SECONDS", 0.05)
    return direct._rescan(db, 1)


def _reboot(monkeypatch, db, work):
    monkeypatch.setattr(PackageService, "_collect_reboot_evidence", work)
    monkeypatch.setattr(direct.transport_control, "PROBE_SECONDS", 0.05)
    return direct._reboot_need(
        db,
        SimpleNamespace(policy_snapshot={}),
        SimpleNamespace(id=1),
        [],
        None,
        None,
    )


@pytest.mark.parametrize("wrapper", [_observe, _rescan, _reboot])
def test_a_hung_host_call_is_aborted_at_the_limit(db, monkeypatch, wrapper):
    hang = _Hang(monkeypatch)
    if wrapper is _reboot:
        # The reboot probe has no handler of its own: the abort surfaces.
        with pytest.raises(ConnectionError):
            wrapper(monkeypatch, db, hang.block)
    else:
        assert wrapper(monkeypatch, db, hang.block) is None
    assert hang.calls == 1


class _ManualTimer:
    """Stands in for the watchdog's timer: it never fires by itself."""

    def __init__(self, interval, function):
        self.interval = interval
        self.function = function
        self.daemon = False
        self.started = False
        self.cancelled = False

    def start(self):
        self.started = True

    def cancel(self):
        self.cancelled = True


@pytest.mark.parametrize("wrapper", [_observe, _rescan, _reboot])
def test_a_host_call_that_returns_cancels_its_watchdog(db, monkeypatch, wrapper):
    hang = _Hang(monkeypatch)
    timers = []
    armed_during_call = []

    def timer(interval, function):
        timers.append(_ManualTimer(interval, function))
        return timers[-1]

    def work(*_args, **_kwargs):
        armed_during_call.extend((t.started, t.cancelled) for t in timers)

    monkeypatch.setattr(
        direct.transport_control,
        "threading",
        SimpleNamespace(Timer=timer, Event=threading.Event),
    )
    wrapper(monkeypatch, db, work)
    assert armed_during_call == [(True, False)]
    assert len(timers) == 1 and timers[0].cancelled
    assert hang.calls == 0
