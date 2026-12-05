"""Replacing a published mirror tree: what downloads find while it happens, and
what stays published when any step of it fails.

Runs the real sync and sign-current claim paths with real rsync and gpg over
synthetic trees, with keys generated per test and an in-memory secrets store.
The upstream engine is a stand-in that writes the staging tree, and failures are
injected at function boundaries. A process that dies is stood in for by an
exception nothing handles, after which only its publication lock is released.
"""

from __future__ import annotations

import errno
import os
import shutil
import subprocess
import threading
import time
import uuid
from contextlib import ExitStack
from datetime import datetime
from pathlib import Path

import pytest

from app.db.models import MirrorAlertState, MirrorRepo, MirrorSigningKey, MirrorSyncRun
from app.db.session import SessionLocal
from app.services import (
    mirror_alerts,
    mirror_disk,
    mirror_download,
    mirror_gpg,
    mirror_paths,
    mirror_publication,
    mirror_retention,
    mirror_sign_current,
    mirror_sweep,
    mirror_trace,
)
from app.services.mirror_download import open_download
from app.services.mirror_failures import MirrorFailure
from app.services.mirror_publication import Publication, PublicationError, recover
from app.services.mirror_sign_current import claim_and_sign_current
from app.services.mirror_signing import deb as deb_signing
from app.services.mirror_signing.rpm import RpmSigningEngine
from app.services.mirror_sweep import (
    _persist_claim_for_mirror,
    claim_and_sync_one_mirror,
    settle_crashed_run,
)
from app.services.mirror_sync import SyncResult
from app.services.mirror_sync import service as sync_service

pytestmark = [
    pytest.mark.slow,
    pytest.mark.skipif(
        any(shutil.which(b) is None for b in ("rsync", "gpg")),
        reason="needs rsync and gpg on PATH",
    ),
]

SUITES = ("jammy", "noble")
RELEASE = "dists/jammy/Release"
KEPT = "pool/kept.deb"
CHANGED = "pool/changed.deb"
REMOVED = "pool/removed.deb"
ADDED = "pool/added.deb"
SAME_STAMP = 1_700_000_000


def _tree(version: int) -> dict:
    """The files of one synthetic upstream state."""
    files = {
        f"dists/{suite}/Release": f"Origin: Test\nSuite: {suite}\nSerial: {version}\n"
        for suite in SUITES
    }
    # Trace files make downloads go through an inspection of each generation.
    for name in ("project/trace/host", "project/trace/archive/host"):
        files[name] = f"Date: state {version}\n"
    files[KEPT] = "unchanging\n" * 20000
    files[CHANGED] = f"state {version}\n" * 20000
    files[REMOVED if version == 1 else ADDED] = "only in one state\n"
    return files


def _write_tree(root: Path, files: dict) -> None:
    """Make ``root`` hold exactly ``files``, all with one modification time, so
    that only content tells two states apart.
    """
    if root.exists():
        shutil.rmtree(root)
    for name, text in files.items():
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)
        os.utime(path, (SAME_STAMP, SAME_STAMP))


def _contents(root: Path) -> dict:
    if not root.exists():
        return {}
    return {
        p.relative_to(root).as_posix(): p.read_bytes()
        for p in sorted(root.rglob("*"))
        if p.is_file()
    }


def _identities(root: Path) -> dict:
    """Every entry with what a write to it would disturb."""
    if not root.exists():
        return {}
    found = {}
    for path in [root, *sorted(root.rglob("*"))]:
        status = path.lstat()
        found[path.relative_to(root).as_posix()] = (
            status.st_ino,
            status.st_size,
            status.st_mtime_ns,
        )
    return found


def _snapshots(slug: str) -> list:
    root = mirror_paths.mirror_repo_root(slug)
    return sorted(
        p.relative_to(root).as_posix()
        for name in ("snapshots", "snapshots-staging")
        for p in (root / name).rglob("*")
        if p.is_file()
    )


def _download(slug: str, requested: str):
    """What a request for ``requested`` would be sent, or ``None``."""
    download = open_download(mirror_paths.live_dir(slug), requested)
    if download is None:
        return None
    return _read(download)


def _read(download) -> bytes:
    """The whole of an authorized file; an inspected copy was read to its end."""
    with os.fdopen(download.handle, "rb") as stream:
        stream.seek(0)
        return stream.read()


def _served(slug: str) -> dict:
    names = {*_tree(1), *_tree(2)}
    names |= {f"dists/{suite}/InRelease" for suite in SUITES}
    found = {name: _download(slug, name) for name in sorted(names)}
    return {name: data for name, data in found.items() if data is not None}


class _Mirror:
    """A committed mirror row whose upstream state the test chooses."""

    def __init__(self, mirror_id: int, slug: str) -> None:
        self.id = mirror_id
        self.slug = slug
        self.version = 1
        self.live = mirror_paths.live_dir(slug)
        self.work = mirror_paths.work_dir(slug)
        self.staging = self.live.with_name(".live.next")
        self.journal = self.live.with_name(".live.journal")
        self.upstream_ok = True
        self.relink = None  # applied to the staging tree the engine writes

    def sync(self, version: int) -> str:
        self.version = version
        return claim_and_sync_one_mirror(self.id, self.slug)

    def sign_current(self) -> str:
        return claim_and_sign_current(self.id, self.slug)

    def state(self) -> tuple:
        with SessionLocal() as db:
            mirror = db.get(MirrorRepo, self.id)
            run = (
                db.query(MirrorSyncRun)
                .filter(MirrorSyncRun.mirror_repo_id == self.id)
                .order_by(MirrorSyncRun.id.desc())
                .first()
            )
            return mirror, run


@pytest.fixture
def make_mirror(test_engine, tmp_path, monkeypatch, mock_vault):
    monkeypatch.setenv("PRAXIS_MIRROR_ROOT", str(tmp_path / "mirrors"))
    created = {}

    class _Engine:
        def sync(self, mirror, work, **_options):
            chosen = created[mirror.id]
            if not chosen.upstream_ok:
                return SyncResult(ok=False, error_text="upstream unavailable")
            _write_tree(work, _tree(chosen.version))
            if chosen.relink:
                chosen.relink(work)
            return SyncResult(ok=True)

        def estimate_sync_bytes(self, _mirror):
            return None

    monkeypatch.setattr(sync_service, "engine_for", lambda _mirror: _Engine())
    monkeypatch.setattr(
        sync_service,
        "check_free_space_gate",
        lambda **_kw: mirror_disk.GateDecision(
            allowed=True, reason="", estimate_unavailable=False
        ),
    )

    def make() -> _Mirror:
        slug = f"publication-{uuid.uuid4().hex[:10]}"
        with SessionLocal() as db:
            row = MirrorRepo(
                slug=slug,
                display_name="Publication",
                package_family="deb",
                upstream_url="http://repo.example.invalid/debian",
                distribution="jammy",
                components='["main"]',
                architectures='["amd64"]',
                sync_schedule_cron="0 2 * * *",
                enabled=True,
                source_mode="upstream_sync",
                verify_upstream_signature=False,
                retention_keep_count=10,
                retention_keep_within_days=30,
                last_sync_status="idle",
                current_disk_bytes=0,
            )
            db.add(row)
            db.commit()
            created[row.id] = _Mirror(row.id, slug)
            return created[row.id]

    yield make
    with SessionLocal() as db:
        for mirror_id in created:
            for model in (MirrorAlertState, MirrorSyncRun, MirrorSigningKey):
                db.query(model).filter(model.mirror_repo_id == mirror_id).delete()
            db.query(MirrorRepo).filter(MirrorRepo.id == mirror_id).delete()
        db.commit()


@pytest.fixture
def mirror(make_mirror) -> _Mirror:
    published = make_mirror()
    assert published.sync(1) == "ok", published.state()[1].error_text
    return published


class _Healthy:
    """What is published and recorded before something goes wrong."""

    def __init__(self, mirror: _Mirror) -> None:
        self.mirror = mirror
        self.identities = _identities(mirror.live)
        self.contents = _contents(mirror.live)
        self.served = _served(mirror.slug)
        self.snapshots = _snapshots(mirror.slug)
        self.disk_bytes = mirror.state()[0].current_disk_bytes

    def assert_still_published(self) -> None:
        assert _contents(self.mirror.live) == self.contents
        assert _identities(self.mirror.live).keys() == self.identities.keys()
        assert {k: v[0] for k, v in _identities(self.mirror.live).items()} == {
            k: v[0] for k, v in self.identities.items()
        }
        assert _served(self.mirror.slug) == self.served

    def assert_sync_failed(self, outcome: str, failure: MirrorFailure) -> None:
        row, run = self.mirror.state()
        assert outcome == "failed"
        assert (run.status, run.error_text) == ("failed", failure.value)
        assert run.manifest_path is None and run.manifest_sha256 is None
        assert (row.last_sync_status, row.last_sync_error) == ("failed", failure.value)
        assert row.current_disk_bytes == self.disk_bytes
        assert _snapshots(self.mirror.slug) == self.snapshots
        assert not self.mirror.staging.exists()
        self.assert_still_published()


def _assert_next_published(mirror: _Mirror) -> None:
    for name, text in _tree(2).items():
        assert _download(mirror.slug, name) == text.encode(), name
    assert _download(mirror.slug, REMOVED) is None
    assert not mirror.staging.exists()


# ---------------------------------------------------------------------------
# A publication
# ---------------------------------------------------------------------------


def test_a_publication_shares_unchanged_files_and_replaces_the_rest(mirror):
    before = _identities(mirror.live)

    assert mirror.sync(2) == "ok", mirror.state()[1].error_text

    after = _identities(mirror.live)
    assert after["."][0] != before["."][0]
    assert after[KEPT][0] == before[KEPT][0]
    # Same size and time, different content: the old file must not be kept.
    assert after[CHANGED][1:] == before[CHANGED][1:]
    assert after[CHANGED][0] != before[CHANGED][0]
    _assert_next_published(mirror)
    row, run = mirror.state()
    assert (row.last_sync_status, run.status) == ("ok", "ok")
    assert Path(run.manifest_path).is_file()


def _at_each_step(monkeypatch, observe) -> list:
    """Call ``observe`` around every step of a publication."""
    steps = []

    def around(owner, name, label):
        real = getattr(owner, name)

        def wrapper(*args, **kwargs):
            steps.append((f"before {label}", observe()))
            result = real(*args, **kwargs)
            steps.append((f"after {label}", observe()))
            return result

        monkeypatch.setattr(owner, name, wrapper)

    around(Publication, "build", "build")
    around(sync_service, "promote_staged_manifest", "manifest")
    around(mirror_publication, "_exchange", "switch")
    around(Publication, "commit", "commit")
    around(mirror_publication, "_discard", "cleanup")
    return steps


def test_requests_during_a_publication_find_one_complete_generation(
    mirror, monkeypatch
):
    previous = _served(mirror.slug)
    steps = _at_each_step(monkeypatch, lambda: _served(mirror.slug))
    copy = subprocess.run

    def watched(argv, **kwargs):
        if argv[0] == "rsync":
            # Halfway through: part of the next generation is on disk.
            result = copy(argv, **kwargs)
            steps.append(("copied", _served(mirror.slug)))
            return result
        return copy(argv, **kwargs)

    monkeypatch.setattr(subprocess, "run", watched)

    assert mirror.sync(2) == "ok", mirror.state()[1].error_text

    following = _served(mirror.slug)
    assert following != previous
    labels = [label for label, _ in steps]
    switched = labels.index("after switch")
    assert {"before build", "copied", "before switch", "after commit"} <= set(labels)
    assert all(served == previous for _, served in steps[:switched])
    assert all(served == following for _, served in steps[switched:])


def test_downloads_running_beside_publications_always_succeed(mirror):
    generations = [_served(mirror.slug)]
    assert mirror.sync(2) == "ok"
    generations.append(_served(mirror.slug))
    trace = "project/trace/archive/host"
    names = [RELEASE, "dists/jammy/InRelease", KEPT, CHANGED, trace]
    # Signatures differ between publications, so only their presence is checked.
    allowed = {
        name: {generation[name] for generation in generations}
        for name in (RELEASE, KEPT, CHANGED, trace)
    }
    stop = threading.Event()
    seen: list = []
    wrong: list = []

    def client():
        while not stop.is_set():
            for name in names:
                data = _download(mirror.slug, name)
                seen.append(name)
                if data is None or (name in allowed and data not in allowed[name]):
                    wrong.append((name, data and data[:80]))

    threads = [threading.Thread(target=client) for _ in range(4)]
    for thread in threads:
        thread.start()
    try:
        for version in (1, 2, 1, 2, 1, 2):
            assert mirror.sync(version) == "ok", mirror.state()[1].error_text
    finally:
        stop.set()
        for thread in threads:
            thread.join()

    assert len(seen) > 100
    assert not wrong, wrong[:5]


def test_an_inspection_overtaken_by_a_publication_is_repeated(mirror, monkeypatch):
    inspect = mirror_trace._Inspection.run
    published = []

    def overtaken(inspection):
        view = inspect(inspection)
        if not published:
            published.append(True)
            assert mirror.sync(2) == "ok"
            # What listing a tree under removal would have concluded.
            view.close()
            return mirror_trace._unknown()
        return view

    monkeypatch.setattr(mirror_trace._Inspection, "run", overtaken)

    assert _download(mirror.slug, KEPT) == _tree(2)[KEPT].encode()


def test_a_name_missed_while_the_tree_was_replaced_is_looked_up_again(
    mirror, monkeypatch
):
    resolve = mirror_download._resolve
    missed = []

    def overtaken(live_root, requested):
        if not missed:
            missed.append(True)
            assert mirror.sync(2) == "ok"
            return None
        return resolve(live_root, requested)

    monkeypatch.setattr(mirror_download, "_resolve", overtaken)

    assert _download(mirror.slug, CHANGED) == _tree(2)[CHANGED].encode()


def test_a_download_begun_before_a_publication_finishes_as_it_was(mirror):
    download = open_download(mirror.live, CHANGED)

    assert mirror.sync(2) == "ok"

    with os.fdopen(download.handle, "rb") as stream:
        assert stream.read() == _tree(1)[CHANGED].encode()


# ---------------------------------------------------------------------------
# Failures during promotion
# ---------------------------------------------------------------------------


def _partial_copy(monkeypatch, outcome: str):
    """Let rsync run, then leave only part of its copy and report a failure."""
    run = subprocess.run
    partial = []

    def failing(argv, **kwargs):
        if argv[0] != "rsync":
            return run(argv, **kwargs)
        run(argv, **kwargs)
        staging = Path(argv[-1])
        (staging / CHANGED).unlink()
        # Replaced as rsync would: a file may be shared with the published tree.
        (staging / RELEASE).unlink()
        (staging / RELEASE).write_text("cut short")
        partial.append(sorted(_contents(staging)))
        if outcome == "timeout":
            raise subprocess.TimeoutExpired(argv, kwargs["timeout"])
        return subprocess.CompletedProcess(argv, 23, b"", b"partial transfer")

    monkeypatch.setattr(subprocess, "run", failing)
    return partial


@pytest.mark.parametrize("outcome", ["exit-status", "timeout"])
def test_a_partial_copy_publishes_nothing(mirror, monkeypatch, outcome):
    healthy = _Healthy(mirror)
    during = []
    partial = _partial_copy(monkeypatch, outcome)
    discard = mirror_publication._discard

    def watched(path):
        during.append(_served(mirror.slug))
        discard(path)

    monkeypatch.setattr(mirror_publication, "_discard", watched)

    result = mirror.sync(2)

    assert partial
    assert all(served == healthy.served for served in during)
    healthy.assert_sync_failed(result, MirrorFailure.PUBLISH)


def test_the_next_sync_publishes_after_a_failed_one(mirror, monkeypatch):
    with monkeypatch.context() as patch:
        _partial_copy(patch, "exit-status")
        assert mirror.sync(2) == "failed"

    assert mirror.sync(2) == "ok", mirror.state()[1].error_text

    _assert_next_published(mirror)


def _refuse(code: int):
    def refuse(*_args, **_kwargs):
        raise OSError(code, os.strerror(code))

    return refuse


@pytest.mark.parametrize(
    "owner,name,code",
    [
        (mirror_publication, "_exchange", errno.EINVAL),
        (sync_service, "promote_staged_manifest", errno.ENOSPC),
    ],
    ids=["file-system-cannot-exchange", "manifest-not-promoted"],
)
def test_a_step_that_cannot_be_made_publishes_nothing(
    mirror, monkeypatch, owner, name, code
):
    healthy = _Healthy(mirror)
    monkeypatch.setattr(owner, name, _refuse(code))

    result = mirror.sync(2)

    healthy.assert_sync_failed(result, MirrorFailure.PUBLISH)


def _failing_commit(monkeypatch, *, takes_effect: bool):
    commit = Publication.commit

    def failing(publication, db, run):
        real = db.commit

        def broken():
            if takes_effect:
                real()
            raise RuntimeError("the connection was lost")

        db.commit = broken
        try:
            commit(publication, db, run)
        finally:
            db.commit = real

    monkeypatch.setattr(Publication, "commit", failing)


def test_a_success_that_cannot_be_recorded_is_withdrawn(mirror, monkeypatch):
    healthy = _Healthy(mirror)
    _failing_commit(monkeypatch, takes_effect=False)

    assert mirror.sync(2) == "failed"

    row, run = mirror.state()
    assert (run.status, run.error_text) == ("failed", MirrorFailure.INTERNAL.value)
    assert row.last_sync_status == "failed"
    assert not mirror.staging.exists()
    healthy.assert_still_published()


def test_a_success_recorded_despite_an_error_stays_published(mirror, monkeypatch):
    _failing_commit(monkeypatch, takes_effect=True)

    assert mirror.sync(2) == "ok"

    row, run = mirror.state()
    assert (row.last_sync_status, run.status) == ("ok", "ok")
    assert Path(run.manifest_path).is_file()
    _assert_next_published(mirror)


def test_an_error_while_finalizing_withdraws_the_generation(mirror, monkeypatch):
    healthy = _Healthy(mirror)

    def broken(*_args, **_kwargs):
        raise RuntimeError("retention failed")

    monkeypatch.setattr(
        "app.services.mirror_retention.apply_retention_for_mirror", broken
    )

    assert mirror.sync(2) == "failed"

    assert mirror.state()[1].status == "failed"
    healthy.assert_still_published()


@pytest.mark.parametrize("step", ["copy", "switch", "commit"])
def test_a_first_publication_that_fails_publishes_nothing(
    make_mirror, monkeypatch, step
):
    mirror = make_mirror()
    if step == "copy":
        run = subprocess.run

        def failing(argv, **kwargs):
            result = run(argv, **kwargs)
            if argv[0] == "rsync":
                result.returncode = 23
            return result

        monkeypatch.setattr(subprocess, "run", failing)
    elif step == "switch":
        rename = os.rename

        def refusing(source, target):
            if str(source).endswith(".live.next"):
                raise OSError(errno.EIO, "refused")
            return rename(source, target)

        monkeypatch.setattr(os, "rename", refusing)
    else:
        _failing_commit(monkeypatch, takes_effect=False)

    assert mirror.sync(1) == "failed"

    assert mirror.state()[1].status == "failed"
    assert not mirror.live.exists()
    assert not mirror.staging.exists()
    assert _download(mirror.slug, KEPT) is None


def test_what_an_interrupted_publication_left_is_discarded(mirror):
    _write_tree(mirror.staging, {"pool/half-copied.deb": "left behind"})

    assert mirror.sync(2) == "ok"

    _assert_next_published(mirror)
    assert _download(mirror.slug, "pool/half-copied.deb") is None


def test_one_publication_of_a_tree_runs_at_a_time(mirror):
    healthy = _Healthy(mirror)
    with Publication(mirror.live) as first:
        first.clone()
        with (
            pytest.raises(PublicationError, match="another publication"),
            Publication(mirror.live),
        ):
            pass
        assert first.staging.is_dir()

        result = mirror.sync(2)

    healthy.assert_sync_failed(result, MirrorFailure.PUBLISH)


def _exchange_fails_after(monkeypatch, successes: int) -> list:
    exchange = mirror_publication._exchange
    calls: list = []

    def failing(first, second):
        calls.append(first)
        if len(calls) > successes:
            raise OSError(errno.EIO, "refused")
        exchange(first, second)

    monkeypatch.setattr(mirror_publication, "_exchange", failing)
    return calls


def test_a_generation_that_cannot_be_withdrawn_is_settled_by_a_later_publication(
    mirror, monkeypatch
):
    healthy = _Healthy(mirror)
    with monkeypatch.context() as patch:
        _exchange_fails_after(patch, 1)
        _failing_commit(patch, takes_effect=False)

        assert mirror.sync(2) == "unsettled"

    # The uncommitted generation is served and the committed one is kept.
    assert _download(mirror.slug, CHANGED) == _tree(2)[CHANGED].encode()
    assert _contents(mirror.staging) == healthy.contents
    kept = _both(mirror)

    # While the exchange keeps failing, nothing is removed or published.
    with monkeypatch.context() as patch:
        _exchange_fails_after(patch, 0)

        assert mirror.sync(2) == "failed"

    assert mirror.state()[1].error_text == MirrorFailure.PUBLISH.value
    assert _both(mirror) == kept

    # Once it works the committed generation returns, even with no upstream.
    mirror.upstream_ok = False
    assert mirror.sync(2) == "failed"

    assert mirror.state()[1].error_text == MirrorFailure.UPSTREAM_SYNC.value
    _assert_settled(mirror)
    healthy.assert_still_published()
    mirror.upstream_ok = True
    assert mirror.sync(2) == "ok", mirror.state()[1].error_text
    _assert_next_published(mirror)


# ---------------------------------------------------------------------------
# A process that dies, and what the next publication makes of it
# ---------------------------------------------------------------------------


class _Died(BaseException):
    """Nothing handles this, as nothing runs once a process has gone."""


def _both(mirror: _Mirror) -> tuple:
    """Both generations and the journal, down to what a write would disturb."""
    return (
        _identities(mirror.live),
        _identities(mirror.staging),
        mirror.journal.read_bytes() if mirror.journal.exists() else None,
    )


def _assert_settled(mirror: _Mirror) -> None:
    assert not mirror.staging.exists()
    assert not mirror.journal.exists()


def _only_the_lock_released(monkeypatch) -> None:
    monkeypatch.setattr(
        Publication, "__exit__", lambda publication, *_: os.close(publication._lock)
    )


def _dies(monkeypatch, point: str) -> None:
    """Make the process die at ``point`` of the next publication."""

    def die(owner, name, *, after: bool):
        real = getattr(owner, name)

        def dying(*args, **kwargs):
            if after:
                real(*args, **kwargs)
            raise _Died()

        monkeypatch.setattr(owner, name, dying)
        _only_the_lock_released(monkeypatch)

    if point == "built":
        die(Publication, "_copy", after=True)
    elif point == "journaled":
        die(mirror_publication, "_exchange", after=False)
    elif point == "switched":
        die(mirror_publication, "_exchange", after=True)
    elif point == "committed":
        die(Publication, "confirm", after=False)
    else:  # partway through removing the previous generation
        discard = mirror_publication._discard

        def partly(path):
            if path.with_name(".live.journal").exists():
                (path / KEPT).unlink()
                raise _Died()
            discard(path)

        monkeypatch.setattr(mirror_publication, "_discard", partly)


# Whether the generation being published when the process died is the one that
# belongs published afterwards.
DEATHS = {
    "built": False,
    "journaled": False,
    "switched": False,
    "committed": True,
    "retiring": True,
}


@pytest.mark.parametrize("point", sorted(DEATHS))
def test_a_restart_publishes_what_was_committed(mirror, monkeypatch, point):
    previous = _contents(mirror.live)
    with monkeypatch.context() as patch:
        _dies(patch, point)
        with pytest.raises(_Died):
            mirror.sync(2)
    assert mirror.staging.exists()
    assert mirror.journal.exists() == (point != "built")
    assert (_contents(mirror.live) != previous) == (
        point in ("switched", "committed", "retiring")
    )

    mirror.upstream_ok = False
    assert mirror.sync(2) == "failed"

    assert mirror.state()[1].error_text == MirrorFailure.UPSTREAM_SYNC.value
    _assert_settled(mirror)
    if DEATHS[point]:
        _assert_next_published(mirror)
    else:
        assert _contents(mirror.live) == previous
    mirror.upstream_ok = True
    assert mirror.sync(2) == "ok", mirror.state()[1].error_text
    _assert_next_published(mirror)


@pytest.mark.parametrize("point", ["journaled", "switched", "committed"])
def test_a_restart_settles_a_first_publication(make_mirror, monkeypatch, point):
    mirror = make_mirror()
    with monkeypatch.context() as patch:
        if point == "journaled":
            rename = os.rename

            def dying(source, target):
                if str(source).endswith(".live.next"):
                    raise _Died()
                rename(source, target)

            patch.setattr(os, "rename", dying)
            _only_the_lock_released(patch)
        elif point == "switched":

            def dying_commit(*_args):
                raise _Died()

            patch.setattr(Publication, "commit", dying_commit)
            _only_the_lock_released(patch)
        else:
            _dies(patch, point)
        with pytest.raises(_Died):
            mirror.sync(1)
    assert mirror.journal.exists()

    recover(mirror.live)

    _assert_settled(mirror)
    if point == "committed":
        assert _download(mirror.slug, CHANGED) == _tree(1)[CHANGED].encode()
    else:
        assert not mirror.live.exists()
    assert mirror.sync(1) == "ok", mirror.state()[1].error_text


@pytest.mark.parametrize("point", ["switched", "committed"])
def test_sign_current_after_a_restart_starts_from_what_was_committed(
    mirror, monkeypatch, point
):
    healthy = _Healthy(mirror)
    time.sleep(1.1)
    with monkeypatch.context() as patch:
        _dies(patch, point)
        with pytest.raises(_Died):
            mirror.sign_current()
    signed = _contents(mirror.live)
    assert signed != healthy.contents
    base = signed if point == "committed" else healthy.contents
    cloned = []
    clone = Publication.clone

    def watched(publication):
        cloned.append(_contents(publication.tree))
        clone(publication)

    monkeypatch.setattr(Publication, "clone", watched)

    assert mirror.sign_current() == "ok", mirror.state()[1].error_text

    assert cloned == [base]
    _assert_settled(mirror)


# ---------------------------------------------------------------------------
# A commit whose outcome cannot be told
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("takes_effect", [True, False], ids=["took-effect", "lost"])
def test_an_unknown_outcome_keeps_both_until_it_is_known(
    mirror, monkeypatch, takes_effect
):
    previous = _contents(mirror.live)
    with monkeypatch.context() as patch:
        _failing_commit(patch, takes_effect=takes_effect)
        patch.setattr(mirror_publication, "_run_succeeded", lambda run_id: None)

        # The records can be read once the handler has failed; the tree they
        # call for cannot be published while its own question goes unanswered.
        assert mirror.sync(2) == "unsettled"

        row, run = mirror.state()
        assert row.last_sync_status == run.status
        assert run.status == ("ok" if takes_effect else "failed")
        # The last confirmed generation is served, the other one kept.
        assert _contents(mirror.live) == previous
        assert _contents(mirror.staging)[CHANGED] == _tree(2)[CHANGED].encode()
        kept = _both(mirror)

        assert mirror.sync(2) == "failed"

        assert mirror.state()[1].error_text == MirrorFailure.PUBLISH.value
        assert _both(mirror) == kept

    mirror.upstream_ok = False
    assert mirror.sync(2) == "failed"

    _assert_settled(mirror)
    if takes_effect:
        _assert_next_published(mirror)
    else:
        assert _contents(mirror.live) == previous


def test_an_interrupted_commit_keeps_both(mirror, monkeypatch):
    previous = _contents(mirror.live)
    commit = Publication.commit

    def interrupted(publication, db, run):
        def broken():
            raise _Died()

        db.commit = broken
        commit(publication, db, run)

    with monkeypatch.context() as patch:
        patch.setattr(Publication, "commit", interrupted)
        with pytest.raises(_Died):
            mirror.sync(2)

    assert _contents(mirror.live) == previous
    assert _contents(mirror.staging)[CHANGED] == _tree(2)[CHANGED].encode()
    assert mirror.journal.exists()
    recover(mirror.live)
    _assert_settled(mirror)
    assert _contents(mirror.live) == previous


def test_an_interrupt_right_after_the_switch_restores_the_previous_one(
    mirror, monkeypatch
):
    healthy = _Healthy(mirror)
    exchange = mirror_publication._exchange
    calls = []

    def interrupted(first, second):
        exchange(first, second)
        calls.append(first)
        if len(calls) == 1:
            raise _Died()

    monkeypatch.setattr(mirror_publication, "_exchange", interrupted)

    with pytest.raises(_Died):
        mirror.sync(2)

    _assert_settled(mirror)
    healthy.assert_still_published()


# ---------------------------------------------------------------------------
# What the outer handlers record
# ---------------------------------------------------------------------------


PUBLISHERS = ["sync", "sign-current"]


def _publish(mirror: _Mirror, publisher: str) -> str:
    return mirror.sync(2) if publisher == "sync" else mirror.sign_current()


def _runs(mirror: _Mirror) -> dict:
    with SessionLocal() as db:
        rows = (
            db.query(MirrorSyncRun)
            .filter(MirrorSyncRun.mirror_repo_id == mirror.id)
            .order_by(MirrorSyncRun.id)
            .all()
        )
        return {
            row.id: (row.status, row.error_text, row.manifest_sha256) for row in rows
        }


def _summary(mirror: _Mirror) -> tuple:
    row = mirror.state()[0]
    return (
        row.last_sync_status,
        row.last_sync_error,
        row.last_sync_finished_at,
        row.current_disk_bytes,
    )


def _watch_built(monkeypatch) -> list:
    """The content of each generation as it is about to be switched to."""
    built = []
    switch = Publication.switch

    def watched(publication, run_id, **kwargs):
        built.append(_contents(publication.staging))
        switch(publication, run_id, **kwargs)

    monkeypatch.setattr(Publication, "switch", watched)
    return built


def _watch_alerts(monkeypatch) -> list:
    fired = []

    def record(_db, _mirror, events, **_kwargs):
        fired.extend(event.event_type for event in events)

    monkeypatch.setattr(mirror_alerts, "dispatch_alert_events", record)
    return fired


class _InFlightCommit:
    """The handler loses the commit of a success while the database still holds
    the transaction, which may yet take effect or not.
    """

    def __init__(self) -> None:
        self.session = None

    def install(self, monkeypatch) -> None:
        commit = Publication.commit

        def losing(publication, db, run):
            def broken():
                db.flush()
                self.session = (db.commit_held, db.rollback, db.close)
                db.rollback = db.close = lambda: None
                raise RuntimeError("the connection was lost")

            db.commit_held, db.commit = db.commit, broken
            commit(publication, db, run)

        monkeypatch.setattr(Publication, "commit", losing)

    def finish(self, *, lands: bool) -> None:
        if self.session is None:
            return
        commit, rollback, close = self.session
        self.session = None
        (commit if lands else rollback)()
        close()


@pytest.fixture
def in_flight(mirror):  # after ``mirror``, so it lets go before the cleanup
    held = _InFlightCommit()
    yield held
    held.finish(lands=False)


@pytest.mark.parametrize("lands", [True, False], ids=["lands", "aborts"])
@pytest.mark.parametrize("publisher", PUBLISHERS)
def test_a_success_still_being_committed_is_not_overwritten(
    mirror, in_flight, monkeypatch, publisher, lands
):
    healthy = _Healthy(mirror)
    first = mirror.state()[1].id
    time.sleep(1.1)
    with monkeypatch.context() as patch:
        built = _watch_built(patch)
        in_flight.install(patch)

        assert _publish(mirror, publisher) == "unsettled"

    row, run = mirror.state()
    assert run.status == "running"
    assert row.last_sync_status == ("running" if publisher == "sync" else "ok")
    healthy.assert_still_published()
    kept = _both(mirror)
    recorded = (_runs(mirror), _summary(mirror))

    # Neither handler claims, records or removes anything meanwhile.
    assert mirror.sync(2) == "unsettled"
    assert mirror.sign_current() == "unsettled"
    assert (_runs(mirror), _summary(mirror)) == recorded
    assert _both(mirror) == kept

    in_flight.finish(lands=lands)
    if lands:
        row, committed = mirror.state()
        assert (row.last_sync_status, committed.status) == ("ok", "ok")

    mirror.upstream_ok = False
    assert mirror.sync(2) == "failed"

    runs = _runs(mirror)
    assert runs[first][0] == "ok"
    assert runs[run.id][:2] == (
        ("ok", None) if lands else ("failed", MirrorFailure.STALE.value)
    )
    row = mirror.state()[0]
    assert (row.last_sync_status, row.last_sync_error) == (
        "failed",
        MirrorFailure.UPSTREAM_SYNC.value,
    )
    _assert_settled(mirror)
    assert _contents(mirror.live) == (built[0] if lands else healthy.contents)

    mirror.upstream_ok = True
    assert _publish(mirror, publisher) == "ok", mirror.state()[1].error_text


@pytest.mark.parametrize("lands", [True, False], ids=["lands", "aborts"])
def test_sign_current_settles_a_sync_left_unsettled(
    mirror, in_flight, monkeypatch, lands
):
    healthy = _Healthy(mirror)
    with monkeypatch.context() as patch:
        built = _watch_built(patch)
        in_flight.install(patch)
        assert mirror.sync(2) == "unsettled"
    sync_run = mirror.state()[1].id
    in_flight.finish(lands=lands)
    cloned = []
    clone = Publication.clone

    def watched(publication):
        cloned.append(_contents(publication.tree))
        clone(publication)

    monkeypatch.setattr(Publication, "clone", watched)

    assert mirror.sign_current() == "ok", mirror.state()[1].error_text

    assert cloned == [built[0] if lands else healthy.contents]
    assert _runs(mirror)[sync_run][0] == ("ok" if lands else "failed")
    row = mirror.state()[0]
    assert (row.last_sync_status, row.last_sync_error) == (
        ("ok", None) if lands else ("failed", MirrorFailure.STALE.value)
    )
    _assert_settled(mirror)


def _unanswered_once(monkeypatch) -> None:
    """The database cannot say how a commit ended when first asked."""
    answer = mirror_publication._run_succeeded
    asked = []

    def once(run_id):
        asked.append(run_id)
        return None if len(asked) == 1 else answer(run_id)

    monkeypatch.setattr(mirror_publication, "_run_succeeded", once)


@pytest.mark.parametrize("takes_effect", [True, False], ids=["took-effect", "lost"])
@pytest.mark.parametrize("publisher", PUBLISHERS)
def test_a_handler_settles_from_what_was_committed(
    mirror, monkeypatch, publisher, takes_effect
):
    healthy = _Healthy(mirror)
    first = mirror.state()[1].id
    summary = _summary(mirror)
    time.sleep(1.1)
    with monkeypatch.context() as patch:
        built = _watch_built(patch)
        _failing_commit(patch, takes_effect=takes_effect)
        _unanswered_once(patch)

        assert _publish(mirror, publisher) == ("ok" if takes_effect else "failed")

    row, run = mirror.state()
    recorded = (
        ("ok", None) if takes_effect else ("failed", MirrorFailure.INTERNAL.value)
    )
    assert (run.status, run.error_text) == recorded
    if publisher == "sync":
        assert (row.last_sync_status, row.last_sync_error) == recorded
    else:
        assert _summary(mirror) == summary
    assert _runs(mirror)[first][0] == "ok"
    _assert_settled(mirror)
    if takes_effect:
        assert _contents(mirror.live) == built[0] != healthy.contents
    else:
        healthy.assert_still_published()
    assert _publish(mirror, publisher) == "ok", mirror.state()[1].error_text


@pytest.mark.parametrize("publisher", PUBLISHERS)
def test_an_error_after_a_committed_success_leaves_it(mirror, monkeypatch, publisher):
    if publisher == "sync":  # so that this success is also a recovery
        mirror.upstream_ok = False
        assert mirror.sync(2) == "failed"
        mirror.upstream_ok = True
    healthy = _Healthy(mirror)
    summary = _summary(mirror)
    owner, name = (
        (sync_service, "perform_sync_for_mirror")
        if publisher == "sync"
        else (mirror_sign_current, "perform_sign_current_for_mirror")
    )
    perform = getattr(owner, name)

    def then_broken(*args, **kwargs):
        perform(*args, **kwargs)
        raise RuntimeError("after the commit")

    time.sleep(1.1)
    with monkeypatch.context() as patch:
        built = _watch_built(patch)
        fired = _watch_alerts(patch)
        patch.setattr(owner, name, then_broken)

        assert _publish(mirror, publisher) == "ok"

    row, run = mirror.state()
    assert (run.status, run.error_text) == ("ok", None)
    if publisher == "sync":
        assert (row.last_sync_status, row.last_sync_error) == ("ok", None)
        assert fired == [mirror_alerts.EVENT_SYNC_COMPLETED]
    else:
        assert _summary(mirror) == summary
    _assert_settled(mirror)
    assert _contents(mirror.live) == built[0] != healthy.contents


@pytest.mark.parametrize("takes_effect", [True, False], ids=["took-effect", "lost"])
def test_a_failure_whose_commit_reports_an_error(mirror, monkeypatch, takes_effect):
    healthy = _Healthy(mirror)
    first = mirror.state()[1].id
    perform = sync_service.perform_sync_for_mirror

    def uncommittable(db, *args, **kwargs):
        result = perform(db, *args, **kwargs)
        commit = db.commit

        def broken():
            if takes_effect:
                commit()
            raise RuntimeError("the connection was lost")

        db.commit = broken
        return result

    mirror.upstream_ok = False
    with monkeypatch.context() as patch:
        fired = _watch_alerts(patch)
        patch.setattr(sync_service, "perform_sync_for_mirror", uncommittable)

        assert mirror.sync(2) == "failed"

    failure = MirrorFailure.UPSTREAM_SYNC if takes_effect else MirrorFailure.INTERNAL
    row, run = mirror.state()
    assert (run.status, run.error_text) == ("failed", failure.value)
    assert (row.last_sync_status, row.last_sync_error) == ("failed", failure.value)
    assert fired == ([mirror_alerts.EVENT_SYNC_FAILED] if takes_effect else [])
    assert _runs(mirror)[first][0] == "ok"
    healthy.assert_still_published()
    mirror.upstream_ok = True
    assert mirror.sync(2) == "ok", mirror.state()[1].error_text
    _assert_next_published(mirror)


@pytest.mark.parametrize("publisher", PUBLISHERS)
def test_a_handler_that_cannot_reach_the_records_writes_nothing(
    mirror, monkeypatch, publisher
):
    healthy = _Healthy(mirror)

    def unavailable(*_args):
        raise RuntimeError("no database")

    time.sleep(1.1)
    with monkeypatch.context() as patch:
        _failing_commit(patch, takes_effect=False)
        patch.setattr(mirror_publication, "_run_succeeded", lambda run_id: None)
        patch.setattr(mirror_sweep, "_belt_finalize_failed", unavailable)

        assert _publish(mirror, publisher) == "unsettled"

    row, run = mirror.state()
    assert run.status == "running"
    assert row.last_sync_status == ("running" if publisher == "sync" else "ok")
    healthy.assert_still_published()
    assert mirror.journal.exists()

    mirror.upstream_ok = False
    assert mirror.sync(2) == "failed"

    assert _runs(mirror)[run.id][:2] == ("failed", MirrorFailure.STALE.value)
    _assert_settled(mirror)
    healthy.assert_still_published()


def _run(run_id: int) -> MirrorSyncRun:
    with SessionLocal() as db:
        return db.get(MirrorSyncRun, run_id)


def _add_run(mirror: _Mirror, *, kind: str = "sync") -> int:
    with SessionLocal() as db:
        run = MirrorSyncRun(
            mirror_repo_id=mirror.id,
            started_at=datetime.utcnow(),
            status="running",
            run_kind=kind,
        )
        db.add(run)
        db.commit()
        return run.id


def _set_summary(mirror: _Mirror, status: str, error=None) -> None:
    with SessionLocal() as db:
        row = db.get(MirrorRepo, mirror.id)
        row.last_sync_status, row.last_sync_error = status, error
        db.commit()


def test_a_failed_handler_leaves_a_newer_runs_summary(mirror):
    first = mirror.state()[1].id
    older, newer = _add_run(mirror), _add_run(mirror)
    _set_summary(mirror, "running")
    summary = _summary(mirror)

    assert settle_crashed_run(mirror.id, older, mirror.slug).found == "running"

    assert _runs(mirror)[older][:2] == ("failed", MirrorFailure.INTERNAL.value)
    assert _runs(mirror)[newer][0] == "running"
    assert _summary(mirror) == summary

    assert settle_crashed_run(mirror.id, newer, mirror.slug).found == "running"
    assert _summary(mirror)[:2] == ("failed", MirrorFailure.INTERNAL.value)

    recorded = (_runs(mirror), _summary(mirror))
    assert settle_crashed_run(mirror.id, newer, mirror.slug).found == "failed"
    assert settle_crashed_run(mirror.id, first, mirror.slug).found == "ok"
    assert (_runs(mirror), _summary(mirror)) == recorded


def test_a_held_mirror_row_leaves_the_run_for_later(mirror):
    run_id = _add_run(mirror)
    _set_summary(mirror, "running")
    with SessionLocal() as holder:
        holder.get(MirrorRepo, mirror.id).last_sync_error = "being written"
        holder.flush()

        assert settle_crashed_run(mirror.id, run_id, mirror.slug).outcome == "unsettled"

        holder.rollback()
    assert _runs(mirror)[run_id][0] == "running"
    assert _summary(mirror)[:2] == ("running", None)


@pytest.mark.parametrize(
    "kind, status, rewritten",
    [
        ("sync", "running", True),
        ("sync", "failed", False),  # written since, by a sign-current
        ("sync", "ok", False),
        ("sign_only", "ok", False),
    ],
)
def test_orphan_cleanup_reports_only_the_run_the_summary_awaits(
    mirror, kind, status, rewritten
):
    run_id = _add_run(mirror, kind=kind)
    error = MirrorFailure.NOTHING_TO_SIGN.value if status == "failed" else None
    _set_summary(mirror, status, error)
    summary = _summary(mirror)

    # Also when nothing new is claimed to overwrite the summary.
    with SessionLocal() as db:
        claim = _persist_claim_for_mirror(db, mirror.id, datetime.utcnow(), cap=0)
        db.commit()

    assert claim.outcome == "cap_reached"
    assert _runs(mirror)[run_id][:2] == ("failed", MirrorFailure.STALE.value)
    if rewritten:
        assert _summary(mirror)[:2] == ("failed", MirrorFailure.STALE.value)
    else:
        assert _summary(mirror) == summary


# ---------------------------------------------------------------------------
# A committed generation that cannot be restored yet
# ---------------------------------------------------------------------------


def _fail_once_first(mirror: _Mirror) -> None:
    """So that the next success is a recovery."""
    mirror.upstream_ok = False
    assert mirror.sync(1) == "failed"
    mirror.upstream_ok = True


def _unrestorable(monkeypatch, *, takes_effect: bool) -> None:
    """A commit that reports an error, after which the handler cannot publish
    the generation that the records call for.
    """
    _failing_commit(monkeypatch, takes_effect=takes_effect)
    if takes_effect:
        # Withdrawn while the outcome is unknown; publishing it again fails.
        _unanswered_once(monkeypatch)
        _exchange_fails_after(monkeypatch, 2)
    else:
        _exchange_fails_after(monkeypatch, 1)  # it cannot be withdrawn


@pytest.mark.parametrize("takes_effect", [True, False], ids=["took-effect", "lost"])
@pytest.mark.parametrize("publisher", PUBLISHERS)
def test_a_generation_that_cannot_be_restored_leaves_it_unsettled(
    mirror, monkeypatch, publisher, takes_effect
):
    _fail_once_first(mirror)
    healthy = _Healthy(mirror)
    time.sleep(1.1)
    with monkeypatch.context() as patch:
        built = _watch_built(patch)
        fired = _watch_alerts(patch)
        _unrestorable(patch, takes_effect=takes_effect)

        assert _publish(mirror, publisher) == "unsettled"

    assert fired == []
    run = mirror.state()[1]
    assert run.status == ("ok" if takes_effect else "failed")
    assert mirror.journal.exists()
    served, other = healthy.contents, built[0]
    if not takes_effect:
        served, other = other, served
    assert _contents(mirror.live) == served
    assert _contents(mirror.staging) == other
    kept = _both(mirror)

    # While it still cannot, nothing is removed and no success is announced.
    with monkeypatch.context() as patch:
        fired = _watch_alerts(patch)
        _exchange_fails_after(patch, 0)

        assert _publish(mirror, publisher) == "failed"

    assert mirror.state()[1].error_text == MirrorFailure.PUBLISH.value
    assert mirror_alerts.EVENT_SYNC_COMPLETED not in fired
    assert _both(mirror) == kept

    cloned = []
    clone = Publication.clone

    def watched(publication):
        cloned.append(_contents(publication.tree))
        clone(publication)

    with monkeypatch.context() as patch:
        fired = _watch_alerts(patch)
        patch.setattr(Publication, "clone", watched)

        assert _publish(mirror, publisher) == "ok", mirror.state()[1].error_text

    _assert_settled(mirror)
    if publisher == "sync":
        assert fired == [mirror_alerts.EVENT_SYNC_COMPLETED]
        _assert_next_published(mirror)
    else:  # it signs what the records call for
        assert cloned == [built[0] if takes_effect else healthy.contents]
        assert fired == []


@pytest.mark.parametrize("takes_effect", [True, False], ids=["took-effect", "lost"])
def test_a_recovery_is_announced_once_its_generation_is_published(
    mirror, monkeypatch, takes_effect
):
    _fail_once_first(mirror)
    healthy = _Healthy(mirror)
    with monkeypatch.context() as patch:
        built = _watch_built(patch)
        _unrestorable(patch, takes_effect=takes_effect)
        assert mirror.sync(2) == "unsettled"

    mirror.upstream_ok = False
    with monkeypatch.context() as patch:
        fired = _watch_alerts(patch)
        assert mirror.sync(2) == "failed"

    _assert_settled(mirror)
    assert _contents(mirror.live) == (built[0] if takes_effect else healthy.contents)
    recovered = [mirror_alerts.EVENT_SYNC_COMPLETED] if takes_effect else []
    assert fired == recovered + [mirror_alerts.EVENT_SYNC_FAILED]

    # Settled, so it is not announced again.
    with monkeypatch.context() as patch:
        fired = _watch_alerts(patch)
        assert mirror.sync(2) == "failed"
    assert fired == [mirror_alerts.EVENT_SYNC_FAILED]


@pytest.mark.parametrize("recovering", [True, False], ids=["recovery", "routine"])
def test_sign_current_delivers_a_recovery_it_publishes(mirror, monkeypatch, recovering):
    if recovering:
        _fail_once_first(mirror)
    with monkeypatch.context() as patch:
        _unrestorable(patch, takes_effect=True)
        assert mirror.sync(2) == "unsettled"
    time.sleep(1.1)

    with monkeypatch.context() as patch:
        fired = _watch_alerts(patch)
        assert mirror.sign_current() == "ok", mirror.state()[1].error_text

    assert fired == ([mirror_alerts.EVENT_SYNC_COMPLETED] if recovering else [])
    _assert_settled(mirror)


@pytest.mark.parametrize("publisher", PUBLISHERS)
def test_a_due_recovery_survives_a_later_crash(mirror, monkeypatch, publisher):
    _fail_once_first(mirror)
    with monkeypatch.context() as patch:
        _unrestorable(patch, takes_effect=True)
        assert mirror.sync(2) == "unsettled"

    def broken(*_args):
        raise RuntimeError("after the settlement")

    owner, name = (
        (sync_service, "engine_for")
        if publisher == "sync"
        else (mirror_sign_current, "MirrorSigningKeyService")
    )
    with monkeypatch.context() as patch:
        fired = _watch_alerts(patch)
        patch.setattr(owner, name, broken)
        assert _publish(mirror, publisher) == "failed"

    assert fired == [mirror_alerts.EVENT_SYNC_COMPLETED]
    _assert_settled(mirror)


def _lookup_fails(monkeypatch, publisher: str) -> None:
    """The handler's work fails before it has settled anything: for
    sign-current at its first lookup, for sync on entry.
    """
    if publisher == "sync":
        owner, name = sync_service, "perform_sync_for_mirror"
    else:
        owner, name = mirror_sign_current, "perform_sign_current_for_mirror"
    perform = getattr(owner, name)

    def unavailable(*_args, **_kwargs):
        raise RuntimeError("the lookup failed")

    def failing(db, *args, **kwargs):
        if publisher == "sync":
            unavailable()
        db.query = unavailable
        return perform(db, *args, **kwargs)

    monkeypatch.setattr(owner, name, failing)


@pytest.mark.parametrize("restorable", [True, False], ids=["restores", "cannot-yet"])
@pytest.mark.parametrize("publisher", PUBLISHERS)
def test_a_recovery_published_by_a_failed_handler_is_announced_once(
    mirror, monkeypatch, publisher, restorable
):
    _fail_once_first(mirror)
    with monkeypatch.context() as patch:
        built = _watch_built(patch)
        _unrestorable(patch, takes_effect=True)
        assert mirror.sync(2) == "unsettled"
    time.sleep(1.1)

    with monkeypatch.context() as patch:
        fired = _watch_alerts(patch)
        _lookup_fails(patch, publisher)
        if not restorable:
            _exchange_fails_after(patch, 0)

        assert _publish(mirror, publisher) == ("failed" if restorable else "unsettled")

    assert mirror.state()[1].status == "failed"
    assert fired == ([mirror_alerts.EVENT_SYNC_COMPLETED] if restorable else [])
    assert mirror.journal.exists() != restorable
    if restorable:
        assert _contents(mirror.live) == built[0]

    # The next claim announces it only if nothing has yet.
    mirror.upstream_ok = False
    with monkeypatch.context() as patch:
        fired = _watch_alerts(patch)
        assert mirror.sync(2) == "failed"

    due = [] if restorable else [mirror_alerts.EVENT_SYNC_COMPLETED]
    assert fired == due + [mirror_alerts.EVENT_SYNC_FAILED]
    _assert_settled(mirror)
    assert _contents(mirror.live) == built[0]

    with monkeypatch.context() as patch:
        fired = _watch_alerts(patch)
        assert mirror.sign_current() == "ok", mirror.state()[1].error_text
    assert fired == []


@pytest.mark.parametrize("lands", [True, False], ids=["lands", "aborts"])
def test_a_recovery_that_lands_late_is_announced_by_a_later_claim(
    mirror, in_flight, monkeypatch, lands
):
    _fail_once_first(mirror)
    with monkeypatch.context() as patch:
        fired = _watch_alerts(patch)
        in_flight.install(patch)
        assert mirror.sync(2) == "unsettled"
    assert fired == []
    in_flight.finish(lands=lands)

    mirror.upstream_ok = False
    with monkeypatch.context() as patch:
        fired = _watch_alerts(patch)
        assert mirror.sync(2) == "failed"

    recovered = [mirror_alerts.EVENT_SYNC_COMPLETED] if lands else []
    assert fired == recovered + [mirror_alerts.EVENT_SYNC_FAILED]


# ---------------------------------------------------------------------------
# The previous snapshot while it is being replaced, keeping only one
# ---------------------------------------------------------------------------


def _keep_only_the_latest(mirror: _Mirror) -> dict:
    """Set the tightest retention. Returns the published run's snapshot files."""
    with SessionLocal() as db:
        row = db.get(MirrorRepo, mirror.id)
        row.retention_keep_count, row.retention_keep_within_days = 1, 0
        db.commit()
    return _snapshot_files(mirror.state()[1])


def _snapshot_files(run) -> dict:
    paths = (Path(run.manifest_path), Path(run.manifest_signature_path))
    return {path: path.read_bytes() for path in paths}


def _assert_replaced(mirror: _Mirror, first: int, previous: dict) -> None:
    assert first not in _runs(mirror)
    assert not any(path.exists() for path in previous)
    assert len(_snapshot_files(mirror.state()[1])) == 2


def _after_retention(monkeypatch) -> None:
    apply = mirror_retention.apply_retention_for_mirror

    def then_broken(*args, **kwargs):
        apply(*args, **kwargs)
        raise RuntimeError("after retention")

    monkeypatch.setattr(mirror_retention, "apply_retention_for_mirror", then_broken)


@pytest.mark.parametrize(
    "fault", ["switch", "after-retention", "commit-lost", "commit-unanswered"]
)
def test_a_failed_replacement_keeps_the_previous_snapshot(mirror, monkeypatch, fault):
    previous = _keep_only_the_latest(mirror)
    first = mirror.state()[1].id
    healthy = _Healthy(mirror)
    with monkeypatch.context() as patch:
        if fault == "switch":
            patch.setattr(mirror_publication, "_exchange", _refuse(errno.EIO))
        elif fault == "after-retention":
            _after_retention(patch)
        else:
            _failing_commit(patch, takes_effect=False)
        if fault == "commit-unanswered":
            patch.setattr(mirror_publication, "_run_succeeded", lambda run_id: None)

        expected = "unsettled" if fault == "commit-unanswered" else "failed"
        assert mirror.sync(2) == expected

    assert _snapshot_files(_run(first)) == previous
    assert _runs(mirror)[first][0] == "ok"
    healthy.assert_still_published()

    assert mirror.sync(2) == "ok", mirror.state()[1].error_text
    _assert_replaced(mirror, first, previous)


@pytest.mark.parametrize("answered", [True, False], ids=["at-once", "when-asked"])
def test_a_confirmed_replacement_then_applies_retention(mirror, monkeypatch, answered):
    previous = _keep_only_the_latest(mirror)
    first = mirror.state()[1].id
    with monkeypatch.context() as patch:
        if answered:  # the commit took effect although it reported an error
            _failing_commit(patch, takes_effect=True)

        assert mirror.sync(2) == "ok", mirror.state()[1].error_text

    _assert_replaced(mirror, first, previous)


def test_an_unrestored_replacement_removes_no_snapshot_file(mirror, monkeypatch):
    previous = _keep_only_the_latest(mirror)
    first = mirror.state()[1].id
    healthy = _Healthy(mirror)
    with monkeypatch.context() as patch:
        _unrestorable(patch, takes_effect=True)
        assert mirror.sync(2) == "unsettled"

    # The success dropped the row, but the previous generation is still served.
    assert first not in _runs(mirror)
    assert all(path.read_bytes() == data for path, data in previous.items())
    healthy.assert_still_published()


@pytest.mark.parametrize("lands", [True, False], ids=["lands", "aborts"])
def test_a_replacement_still_being_committed_removes_no_snapshot_file(
    mirror, in_flight, monkeypatch, lands
):
    previous = _keep_only_the_latest(mirror)
    first = mirror.state()[1].id
    with monkeypatch.context() as patch:
        in_flight.install(patch)
        assert mirror.sync(2) == "unsettled"

    assert _snapshot_files(_run(first)) == previous

    in_flight.finish(lands=lands)

    # Nothing confirmed the success to the handler that dropped the row.
    assert (first in _runs(mirror)) != lands
    assert all(path.read_bytes() == data for path, data in previous.items())


def _retain_under_the_next_number(mirror: _Mirror, held: tuple) -> tuple:
    """Files kept by an imported run under the number that the next local run
    will get: they are named after a run of the exporting system. Returns that
    number and the files with their bytes.
    """
    with SessionLocal() as db:
        row = MirrorSyncRun(
            mirror_repo_id=mirror.id,
            started_at=datetime.utcnow(),
            finished_at=datetime.utcnow(),
            status="ok",
            run_kind="import",
        )
        db.add(row)
        db.flush()
        taken = row.id + 1
        paths = (
            mirror_paths.snapshot_manifest_path(mirror.slug, taken),
            mirror_paths.snapshot_manifest_signature_path(mirror.slug, taken),
        )
        files = {paths[index]: f"imported {index}\n".encode() for index in held}
        for path, data in files.items():
            path.write_bytes(data)
        row.manifest_path, row.manifest_signature_path = map(str, paths)
        db.commit()
    return taken, files


@pytest.mark.parametrize("publisher", ["sync", "sign-current"])
@pytest.mark.parametrize("held", [(0, 1), (0,), (1,)], ids=["pair", "manifest", "sig"])
def test_a_retained_file_with_the_run_number_is_kept(mirror, publisher, held):
    taken, files = _retain_under_the_next_number(mirror, held)
    healthy = _Healthy(mirror)

    assert _publish(mirror, publisher) == "failed"

    run = mirror.state()[1]
    assert (run.id, run.status) == (taken, "failed")
    assert run.error_text == MirrorFailure.PUBLISH.value
    assert run.manifest_path is None and run.manifest_signature_path is None
    assert {path: path.read_bytes() for path in files} == files
    assert _snapshots(mirror.slug) == healthy.snapshots
    assert not mirror.staging.exists() and not mirror.journal.exists()
    healthy.assert_still_published()

    # The next run has a number of its own.
    assert mirror.sign_current() == "ok", mirror.state()[1].error_text

    later = mirror.state()[1]
    assert later.id > taken
    assert set(_snapshot_files(later)).isdisjoint(files)
    assert {path: path.read_bytes() for path in files} == files


def test_a_run_that_may_still_commit_cannot_be_judged(mirror):
    run_id = mirror.state()[1].id
    assert mirror_publication._run_succeeded(run_id) is True
    with SessionLocal() as holder:
        row = holder.get(MirrorSyncRun, run_id)
        row.status = "failed"
        holder.flush()  # written, neither committed nor rolled back

        assert mirror_publication._run_succeeded(run_id) is None

        holder.rollback()
    assert mirror_publication._run_succeeded(run_id) is True
    assert mirror_publication._run_succeeded(2**31 - 1) is None


def test_a_database_that_cannot_be_asked_is_not_an_answer(monkeypatch):
    def unavailable():
        raise RuntimeError("no database")

    monkeypatch.setattr("app.db.session.SessionLocal", unavailable)

    assert mirror_publication._run_succeeded(1) is None


@pytest.mark.parametrize("damage", ["journal", "directory"])
def test_a_state_that_cannot_be_understood_is_left_alone(mirror, monkeypatch, damage):
    with monkeypatch.context() as patch:
        _dies(patch, "switched")
        with pytest.raises(_Died):
            mirror.sync(2)
    if damage == "journal":
        mirror.journal.write_text('{"run": "one"}')
    else:  # as after restoring the volume from a copy
        copy = mirror.live.with_name("copy")
        shutil.copytree(mirror.live, copy)
        shutil.rmtree(mirror.live)
        copy.rename(mirror.live)
    kept = _both(mirror)

    assert mirror.sync(2) == "failed"
    assert mirror.sign_current() == "failed"

    assert mirror.state()[1].error_text == MirrorFailure.PUBLISH.value
    assert _both(mirror) == kept


def test_a_linked_live_directory_stays_linked(make_mirror, tmp_path):
    mirror = make_mirror()
    elsewhere = tmp_path / "volume" / "published"
    elsewhere.mkdir(parents=True)
    mirror.live.parent.mkdir(parents=True)
    mirror.live.symlink_to(elsewhere)

    assert mirror.sync(1) == "ok", mirror.state()[1].error_text
    assert mirror.sync(2) == "ok", mirror.state()[1].error_text

    assert mirror.live.is_symlink() and mirror.live.resolve() == elsewhere.resolve()
    assert _download(mirror.slug, CHANGED) == _tree(2)[CHANGED].encode()
    assert not elsewhere.with_name(".published.next").exists()


# ---------------------------------------------------------------------------
# sign-current
# ---------------------------------------------------------------------------


def test_sign_current_publishes_new_signatures_in_one_step(mirror, monkeypatch):
    healthy = _Healthy(mirror)
    during = []
    exchange = mirror_publication._exchange

    def watched(first, second):
        during.append(_served(mirror.slug))
        exchange(first, second)
        during.append(_served(mirror.slug))

    monkeypatch.setattr(mirror_publication, "_exchange", watched)
    time.sleep(1.1)  # signatures carry a creation time in seconds

    assert mirror.sign_current() == "ok", mirror.state()[1].error_text

    after = _identities(mirror.live)
    assert during == [healthy.served, _served(mirror.slug)]
    assert after[KEPT][0] == healthy.identities[KEPT][0]
    for name in ("dists/jammy/InRelease", "dists/noble/Release.gpg"):
        assert after[name][0] != healthy.identities[name][0]
    assert _download(mirror.slug, "dists/jammy/InRelease") != (
        healthy.served["dists/jammy/InRelease"]
    )
    assert not mirror.staging.exists()


def _second_suite_fails(monkeypatch):
    write = deb_signing._atomic_write_bytes
    written = []

    def failing(path, data):
        if "noble" in path.parts:
            raise OSError(errno.ENOSPC, "no space")
        written.append(path)
        write(path, data)

    monkeypatch.setattr(deb_signing, "_atomic_write_bytes", failing)
    return written


@pytest.mark.parametrize("step", ["signing", "copy", "switch", "commit"])
def test_sign_current_that_fails_changes_nothing_published(mirror, monkeypatch, step):
    healthy = _Healthy(mirror)
    time.sleep(1.1)
    if step == "signing":
        written = _second_suite_fails(monkeypatch)
    elif step == "copy":
        _partial_copy(monkeypatch, "exit-status")
    elif step == "switch":
        monkeypatch.setattr(mirror_publication, "_exchange", _refuse(errno.EINVAL))
    else:
        _failing_commit(monkeypatch, takes_effect=False)

    assert mirror.sign_current() == "failed"

    row, run = mirror.state()
    assert (run.run_kind, run.status) == ("sign_only", "failed")
    assert row.last_sync_status in ("ok", "failed")
    if step == "signing":
        assert written  # the first suite had been signed
    assert not mirror.staging.exists()
    healthy.assert_still_published()
    if step != "commit":
        assert _snapshots(mirror.slug) == healthy.snapshots


def test_sign_current_does_not_write_through_a_leftover_temporary(mirror):
    leftover = mirror.live / "dists/jammy/InRelease.tmp"
    leftover.write_text("left by an interrupted signing")
    time.sleep(1.1)
    with ExitStack() as stack:
        held = stack.enter_context(leftover.open("rb"))

        assert mirror.sign_current() == "ok", mirror.state()[1].error_text

        assert held.read() == b"left by an interrupted signing"


# ---------------------------------------------------------------------------
# Signing stays inside the tree it signs
# ---------------------------------------------------------------------------

# Each links part of a tree to somewhere else. The second suite is the one
# linked where a single file is, so that nothing may be signed before refusing.
LINKED = {
    "metadata-directory": "dists",
    "metadata-file": "dists/noble/Release",
}


def _relink(tree: Path, name: str, target: Path) -> None:
    entry = tree / name
    if entry.is_dir() and not entry.is_symlink():
        shutil.rmtree(entry)
    else:
        entry.unlink()
    entry.symlink_to(target)


def _elsewhere(tmp_path: Path, name: str) -> Path:
    """A synthetic copy of ``name`` outside every mirror tree."""
    outside = tmp_path / "elsewhere"
    _write_tree(outside, _tree(2))
    return outside / name


@pytest.mark.parametrize("where", ["published", "outward"])
@pytest.mark.parametrize("linked", sorted(LINKED))
def test_a_sync_refuses_to_sign_through_a_link_out_of_the_tree(
    mirror, tmp_path, linked, where
):
    healthy = _Healthy(mirror)
    name = LINKED[linked]
    target = mirror.live / name if where == "published" else _elsewhere(tmp_path, name)
    outside = tmp_path / "elsewhere"
    untouched = _identities(outside)
    mirror.relink = lambda work: _relink(work, name, target)

    result = mirror.sync(2)

    healthy.assert_sync_failed(result, MirrorFailure.SIGNING)
    assert _identities(mirror.live) == healthy.identities
    assert _identities(outside) == untouched
    if linked == "metadata-file":
        # The first suite is not signed either.
        assert not (mirror.work / "dists/jammy/InRelease").exists()
    assert not mirror.journal.exists()


@pytest.mark.parametrize("where", ["published", "outward"])
@pytest.mark.parametrize("linked", sorted(LINKED))
def test_sign_current_refuses_to_sign_through_a_link_out_of_the_tree(
    mirror, tmp_path, linked, where
):
    name = LINKED[linked]
    if where == "published":
        # Absolute, so that in the copy it still leads into the published tree.
        target = mirror.live / "held" / Path(name).name
        target.parent.mkdir()
        shutil.move(mirror.live / name, target)
        (mirror.live / name).symlink_to(target)
    else:
        target = _elsewhere(tmp_path, name)
        _relink(mirror.live, name, target)
    outside = tmp_path / "elsewhere"
    untouched = _identities(outside)
    healthy = _Healthy(mirror)
    time.sleep(1.1)

    assert mirror.sign_current() == "failed"

    assert mirror.state()[1].error_text == MirrorFailure.SIGNING.value
    assert _identities(mirror.live) == healthy.identities
    assert _contents(mirror.live) == healthy.contents
    assert _identities(outside) == untouched
    assert _snapshots(mirror.slug) == healthy.snapshots
    _assert_settled(mirror)


def test_a_link_at_a_signature_name_is_replaced_not_followed(mirror, tmp_path):
    outside = tmp_path / "elsewhere" / "kept"
    outside.parent.mkdir()
    outside.write_text("someone else's file")

    def occupy(work):
        (work / "dists/jammy/InRelease").symlink_to(outside)

    mirror.relink = occupy

    assert mirror.sync(2) == "ok", mirror.state()[1].error_text

    assert outside.read_text() == "someone else's file"
    published = mirror.live / "dists/jammy/InRelease"
    assert published.is_file() and not published.is_symlink()


@pytest.mark.parametrize("linked", ["repodata", "repodata/repomd.xml"])
def test_rpm_signing_refuses_metadata_outside_the_tree(tmp_path, monkeypatch, linked):
    tree = tmp_path / "tree"
    outside = tmp_path / "elsewhere"
    for root in (tree / "first", tree / "second", outside):
        (root / "repodata").mkdir(parents=True)
        (root / "repodata/repomd.xml").write_text("<repomd/>")
    _relink(tree / "second", linked, outside / linked)
    before = _identities(tree), _identities(outside)

    def must_not_run(*_args):
        raise AssertionError("nothing may be signed")

    monkeypatch.setattr(mirror_gpg, "export_public_armored", must_not_run)
    monkeypatch.setattr(mirror_gpg, "detached_sign", must_not_run)

    result = RpmSigningEngine().sign_native(tree, "0" * 40, tmp_path)

    assert not result.ok and not result.signed_files
    assert "linked outside the tree" in result.error_text
    assert (_identities(tree), _identities(outside)) == before
