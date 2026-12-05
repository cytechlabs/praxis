"""RPM sync against ordinary upstream conditions: a correctly signed repository
publishes, and an unavailable or unverifiable one fails the run and keeps the
last healthy mirror.

Runs the real ``dnf reposync`` through ``claim_and_sync_one_mirror`` against
synthetic repositories on loopback, with real native signing, keys generated per
test and an in-memory secrets store. Skipped where the tools are not installed;
package-bearing cases also need ``rpmbuild``.
"""

from __future__ import annotations

import hashlib
import http.server
import shutil
import socketserver
import subprocess
import threading
import uuid
from pathlib import Path
from types import SimpleNamespace

import pytest

from app.db.models import MirrorAlertState, MirrorRepo, MirrorSigningKey, MirrorSyncRun
from app.db.session import SessionLocal
from app.services import mirror_paths
from app.services.mirror_failures import MirrorFailure
from app.services.mirror_sweep import claim_and_sync_one_mirror
from app.services.mirror_upstream_key_service import MirrorUpstreamKeyService

pytestmark = pytest.mark.slow


def _missing(*binaries: str) -> bool:
    return any(shutil.which(b) is None for b in binaries)


needs_dnf = pytest.mark.skipif(
    _missing("dnf", "createrepo_c", "gpg", "rsync"),
    reason="needs dnf, createrepo_c, gpg and rsync on PATH",
)
needs_rpmbuild = pytest.mark.skipif(_missing("rpmbuild"), reason="needs rpmbuild")


class _Upstream:
    """A loopback repository whose availability the test controls."""

    def __init__(self, root: Path):
        self.root = root
        self.mode = "healthy"
        upstream = self

        class Handler(http.server.SimpleHTTPRequestHandler):
            def __init__(self, *args, **kwargs):
                super().__init__(*args, directory=str(upstream.root), **kwargs)

            def log_message(self, *_args):
                """Keep request logging out of the test output."""

            def do_GET(self):  # noqa: N802
                if upstream.mode == "not_found":
                    return self.send_error(404)
                if upstream.mode == "server_error":
                    return self.send_error(500)
                if upstream.mode == "missing_package" and self.path.endswith(".rpm"):
                    return self.send_error(404)
                if upstream.mode == "not_a_repository":
                    page = b"<html>sign in to continue</html>"
                    self.send_response(200)
                    self.send_header("Content-Length", str(len(page)))
                    self.end_headers()
                    self.wfile.write(page)
                    return None
                return super().do_GET()

        class Server(socketserver.ThreadingTCPServer):
            daemon_threads = True

        self.server = Server(("127.0.0.1", 0), Handler)
        self.port = self.server.server_address[1]
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.stopped = False

    @property
    def url(self) -> str:
        return f"http://127.0.0.1:{self.port}/"

    def stop(self) -> None:
        if not self.stopped:
            self.server.shutdown()
            self.server.server_close()
            self.thread.join(timeout=5)
            self.stopped = True


def _run(*argv, cwd=None) -> bytes:
    proc = subprocess.run(list(argv), cwd=cwd, capture_output=True, check=False)
    assert proc.returncode == 0, proc.stderr.decode(errors="replace")
    return proc.stdout


def _build_rpm(build: Path, destination: Path, name: str) -> None:
    spec = build / f"{name}.spec"
    build.mkdir(parents=True, exist_ok=True)
    spec.write_text(
        f"Name: {name}\nVersion: 1.0\nRelease: 1\nSummary: synthetic\n"
        "License: MIT\nBuildArch: noarch\n%description\nsynthetic\n%files\n"
    )
    _run("rpmbuild", "-bb", "--define", f"_topdir {build / name}", str(spec))
    built = next((build / name).rglob("*.rpm"))
    destination.mkdir(parents=True, exist_ok=True)
    shutil.copy(built, destination / built.name)


class _Signer:
    """A throwaway upstream signing key."""

    def __init__(self, home: Path):
        self.home = home
        home.mkdir(mode=0o700)
        self._gpg("--quick-gen-key", "synthetic <s@example.invalid>", "rsa2048")
        self.public = self._gpg("--armor", "--export").decode()

    def _gpg(self, *args) -> bytes:
        return _run(
            "gpg",
            "--homedir",
            str(self.home),
            "--batch",
            "--yes",
            "--passphrase",
            "",
            *args,
        )

    def sign(self, repo: Path) -> None:
        repomd = repo / "repodata" / "repomd.xml"
        self._gpg("--detach-sign", "--armor", "-o", f"{repomd}.asc", str(repomd))

    def close(self) -> None:
        subprocess.run(
            ["gpgconf", "--homedir", str(self.home), "--kill", "all"],
            capture_output=True,
            check=False,
        )


@pytest.fixture
def make_signer(tmp_path):
    signers = []

    def make() -> _Signer:
        signers.append(_Signer(tmp_path / f"signer-{len(signers)}"))
        return signers[-1]

    yield make
    for signer in signers:
        signer.close()


@pytest.fixture
def trust(monkeypatch):
    """Set the operator's upstream trust keys for this test."""

    def set_keys(*signers: _Signer) -> None:
        keys = [
            SimpleNamespace(armored_public_key=s.public, gpg_fingerprint="synthetic")
            for s in signers
        ]
        monkeypatch.setattr(MirrorUpstreamKeyService, "list_keys", lambda _self: keys)

    set_keys()
    return set_keys


@pytest.fixture
def signed_repo(tmp_path, make_signer, trust):
    """An empty repository signed by a key the operator trusts."""
    repo = tmp_path / "repo"
    repo.mkdir()
    _run("createrepo_c", str(repo))
    signer = make_signer()
    signer.sign(repo)
    trust(signer)
    return repo, signer


@pytest.fixture
def mirror_root(tmp_path, monkeypatch) -> Path:
    monkeypatch.setenv("PRAXIS_MIRROR_ROOT", str(tmp_path / "mirrors"))
    return tmp_path / "mirrors"


@pytest.fixture
def make_upstream():
    started = []

    def make(root: Path) -> _Upstream:
        started.append(_Upstream(root))
        return started[-1]

    yield make
    for upstream in started:
        upstream.stop()


@pytest.fixture
def make_mirror(test_engine, mirror_root, mock_vault):
    """Commit mirror rows the real claim path can see, and remove them."""
    created = []

    def make(**overrides) -> tuple:
        slug = f"upstream-{uuid.uuid4().hex[:10]}"
        fields = dict(
            slug=slug,
            display_name="Upstream failure",
            package_family="rpm",
            distribution="el9",
            components="[]",
            architectures='["x86_64"]',
            sync_schedule_cron="0 2 * * *",
            enabled=True,
            source_mode="upstream_sync",
            verify_upstream_signature=False,
            retention_keep_count=10,
            retention_keep_within_days=30,
            last_sync_status="idle",
            current_disk_bytes=0,
        )
        fields.update(overrides)
        slug = fields["slug"]
        with SessionLocal() as db:
            mirror = MirrorRepo(**fields)
            db.add(mirror)
            db.commit()
            created.append(mirror.id)
            return mirror.id, slug

    yield make
    with SessionLocal() as db:
        for mirror_id in created:
            for model in (MirrorAlertState, MirrorSyncRun, MirrorSigningKey):
                db.query(model).filter(model.mirror_repo_id == mirror_id).delete()
            db.query(MirrorRepo).filter(MirrorRepo.id == mirror_id).delete()
        db.commit()


def _state(mirror_id: int) -> tuple:
    with SessionLocal() as db:
        mirror = db.get(MirrorRepo, mirror_id)
        run = (
            db.query(MirrorSyncRun)
            .filter(MirrorSyncRun.mirror_repo_id == mirror_id)
            .order_by(MirrorSyncRun.id.desc())
            .first()
        )
        return mirror, run


def _snapshot(root: Path) -> dict:
    if not root.exists():
        return {}
    return {
        str(p.relative_to(root)): hashlib.sha256(p.read_bytes()).hexdigest()
        for p in sorted(root.rglob("*"))
        if p.is_file()
    }


def _published(slug: str) -> tuple:
    return (
        _snapshot(mirror_paths.live_dir(slug)),
        _snapshot(mirror_paths.mirror_repo_root(slug) / "snapshots"),
    )


def _assert_failed(mirror_id: int, outcome: str, *failures: MirrorFailure) -> None:
    mirror, run = _state(mirror_id)
    assert outcome == "failed"
    assert mirror.last_sync_status == "failed"
    assert run.status == "failed"
    assert run.error_text in [f.value for f in failures]
    assert mirror.last_sync_error == run.error_text
    assert run.manifest_sha256 is None
    assert run.manifest_path is None


FAILURES = ["not_found", "server_error", "refused", "not_a_repository"]
VERIFY = pytest.mark.parametrize(
    "verify", [False, True], ids=["unverified", "verified"]
)


def _break(upstream: _Upstream, failure: str) -> None:
    if failure == "refused":
        upstream.stop()
    else:
        upstream.mode = failure


def _expected(failure: str, verify: bool) -> list:
    # A sign-in page served for every path is also an unusable signature.
    if failure == "not_a_repository" and verify:
        return [MirrorFailure.UPSTREAM_SYNC, MirrorFailure.UPSTREAM_SIGNATURE]
    return [MirrorFailure.UPSTREAM_SYNC]


@needs_dnf
@VERIFY
@pytest.mark.parametrize("failure", FAILURES)
def test_cold_rpm_sync_reports_an_unavailable_upstream(
    signed_repo, make_upstream, make_mirror, failure, verify
):
    upstream = make_upstream(signed_repo[0])
    mirror_id, slug = make_mirror(
        upstream_url=upstream.url, verify_upstream_signature=verify
    )
    _break(upstream, failure)

    outcome = claim_and_sync_one_mirror(mirror_id, slug)

    _assert_failed(mirror_id, outcome, *_expected(failure, verify))
    assert _published(slug) == ({}, {})


@needs_dnf
@VERIFY
@pytest.mark.parametrize("failure", FAILURES)
def test_warm_rpm_sync_preserves_the_last_healthy_mirror(
    signed_repo, make_upstream, make_mirror, failure, verify
):
    upstream = make_upstream(signed_repo[0])
    mirror_id, slug = make_mirror(
        upstream_url=upstream.url, verify_upstream_signature=verify
    )
    assert claim_and_sync_one_mirror(mirror_id, slug) == "ok", _state(mirror_id)[
        1
    ].error_text
    healthy = _published(slug)
    assert "repodata/repomd.xml" in healthy[0]
    healthy_bytes = _state(mirror_id)[0].current_disk_bytes
    _break(upstream, failure)

    outcome = claim_and_sync_one_mirror(mirror_id, slug)

    _assert_failed(mirror_id, outcome, *_expected(failure, verify))
    assert _published(slug) == healthy
    assert _state(mirror_id)[0].current_disk_bytes == healthy_bytes


@needs_dnf
@pytest.mark.parametrize("slug_length", [18, 64], ids=["short-name", "longest-name"])
def test_signed_rpm_repository_publishes_cold_and_warm(
    signed_repo, make_upstream, make_mirror, slug_length
):
    repo, _signer = signed_repo
    upstream = make_upstream(repo)
    mirror_id, slug = make_mirror(
        slug=f"signed-{uuid.uuid4().hex}{uuid.uuid4().hex}"[:slug_length],
        upstream_url=upstream.url,
        verify_upstream_signature=True,
    )

    generations = []
    for _attempt in ("cold", "warm"):
        outcome = claim_and_sync_one_mirror(mirror_id, slug)
        mirror, run = _state(mirror_id)
        assert outcome == "ok", run.error_text
        assert (mirror.last_sync_status, mirror.last_sync_error) == ("ok", None)
        assert run.signed_with_key_id is not None
        # The published signature is the mirror's own.
        published = mirror_paths.live_dir(slug) / "repodata" / "repomd.xml.asc"
        original = repo / "repodata" / "repomd.xml.asc"
        assert published.read_bytes() != original.read_bytes()
        generations.append(mirror_paths.live_dir(slug).stat().st_ino)
        assert not (mirror_paths.live_dir(slug).parent / ".live.next").exists()
    # The second run replaced the published directory instead of writing in it.
    assert generations[0] != generations[1]


def _untrusted_signer(repo, make_signer, _trust) -> None:
    make_signer().sign(repo)


def _no_signature(repo, _make_signer, _trust) -> None:
    (repo / "repodata" / "repomd.xml.asc").unlink()


def _changed_metadata(repo, _make_signer, _trust) -> None:
    with (repo / "repodata" / "repomd.xml").open("a") as handle:
        handle.write("<!-- revised after signing -->\n")


def _no_trust_keys(_repo, _make_signer, trust) -> None:
    trust()


@needs_dnf
@pytest.mark.parametrize(
    "change", [_untrusted_signer, _no_signature, _changed_metadata, _no_trust_keys]
)
def test_unverifiable_repository_keeps_the_last_verified_mirror(
    signed_repo, make_upstream, make_mirror, make_signer, trust, change
):
    repo, _signer = signed_repo
    upstream = make_upstream(repo)
    mirror_id, slug = make_mirror(
        upstream_url=upstream.url, verify_upstream_signature=True
    )
    assert claim_and_sync_one_mirror(mirror_id, slug) == "ok"
    healthy = _published(slug)
    change(repo, make_signer, trust)

    outcome = claim_and_sync_one_mirror(mirror_id, slug)

    _assert_failed(mirror_id, outcome, MirrorFailure.UPSTREAM_SIGNATURE)
    assert _published(slug) == healthy


@needs_dnf
@VERIFY
def test_rpm_mirror_recovers_once_the_upstream_returns(
    signed_repo, make_upstream, make_mirror, verify
):
    upstream = make_upstream(signed_repo[0])
    mirror_id, slug = make_mirror(
        upstream_url=upstream.url, verify_upstream_signature=verify
    )
    upstream.mode = "not_found"
    assert claim_and_sync_one_mirror(mirror_id, slug) == "failed"
    upstream.mode = "healthy"
    assert claim_and_sync_one_mirror(mirror_id, slug) == "ok"
    mirror, run = _state(mirror_id)
    assert (mirror.last_sync_status, mirror.last_sync_error) == ("ok", None)
    assert run.signed_with_key_id is not None


@needs_dnf
@needs_rpmbuild
@VERIFY
def test_missing_rpm_keeps_published_packages(
    tmp_path, make_upstream, make_mirror, make_signer, trust, verify
):
    repo = tmp_path / "repo"
    signer = make_signer()
    trust(signer)
    _build_rpm(tmp_path / "build", repo, "first")
    _run("createrepo_c", str(repo))
    signer.sign(repo)
    upstream = make_upstream(repo)
    mirror_id, slug = make_mirror(
        upstream_url=upstream.url, verify_upstream_signature=verify
    )
    assert claim_and_sync_one_mirror(mirror_id, slug) == "ok"
    healthy = _published(slug)
    assert "first-1.0-1.noarch.rpm" in healthy[0]
    assert _state(mirror_id)[1].package_count == 1

    # The upstream replaces its package but cannot deliver the new one.
    (repo / "first-1.0-1.noarch.rpm").unlink()
    _build_rpm(tmp_path / "build", repo, "second")
    shutil.rmtree(repo / "repodata")
    _run("createrepo_c", str(repo))
    signer.sign(repo)
    upstream.mode = "missing_package"

    outcome = claim_and_sync_one_mirror(mirror_id, slug)
    _assert_failed(mirror_id, outcome, MirrorFailure.UPSTREAM_SYNC)
    assert _published(slug) == healthy

    upstream.mode = "healthy"
    assert claim_and_sync_one_mirror(mirror_id, slug) == "ok"
    live = _published(slug)[0]
    assert "second-1.0-1.noarch.rpm" in live
    assert "first-1.0-1.noarch.rpm" not in live
