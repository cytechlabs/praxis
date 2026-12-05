"""Mirror upstream URL credential handling at the service layer.

Every credential here is a synthetic marker. External commands and deliveries
are replaced; no test runs a mirror tool or contacts a host.
"""

from __future__ import annotations

import io
import json
import logging
import os
import shutil
import subprocess
from datetime import datetime
from pathlib import Path
from unittest.mock import MagicMock, patch
from urllib.parse import urlparse
from urllib.request import url2pathname

import pytest

from app.db.models import AlertConfig, AlertHistory, MirrorRepo, MirrorSyncRun
from app.services import alert_service, mirror_alerts, mirror_paths, mirror_trace_audit
from app.services.airgap.schema import BundleDescriptor, MirrorRunDescriptor
from app.services.airgap.tar_assembler import PayloadIndexError, plan_payload_members
from app.services.mirror_failures import (
    MIRROR_ALERT_EVENTS,
    MirrorFailure,
    alert_text,
    public_alert_text,
    public_error_text,
)
from app.services.mirror_gpg import gpg_available
from app.services.mirror_sign_current import perform_sign_current_for_mirror
from app.services.mirror_sweep import _belt_finalize_failed, _persist_claim_for_mirror
from app.services.mirror_sync import ERROR_TAIL_BYTES, SyncResult
from app.services.mirror_sync.deb import DebSyncEngine
from app.services.mirror_sync.rpm import RpmSyncEngine, _build_dnf_reposync_argv
from app.services.mirror_sync.service import perform_sync_for_mirror
from app.services.mirror_trace import tree_has_exposing_trace
from app.services.mirror_url_credentials import (
    is_redaction_placeholder,
    new_url_problem,
    redact_url,
    redact_urls_in_text,
    url_is_sensitive,
)
from tests.helpers import mirror_trace_layouts as layouts

MARK = "SyntheticMarker7f3a"
CRED_URL = f"https://synthuser:{MARK}@repo.example.invalid/el9/"
PLAIN_URL = "https://repo.example.invalid/el9/"
LEGACY_TEXT = f"argv build failed: upstream_url='{CRED_URL}' rejected"

CREDENTIAL_URLS = [
    CRED_URL,
    f"https://{MARK}@repo.example.invalid/el9/",
    f"https://:{MARK}@repo.example.invalid/el9/",
    f"http://synthuser:{MARK}@[2001:db8::1]:8080/el9/",
    f"ftp://synthuser:{MARK}%40x@repo.example.invalid/el9/",
    f"rsync://synthuser:{MARK}@repo.example.invalid/el9/",
    f"https://repo.example.invalid/el9/?token={MARK}",
    f"https://repo.example.invalid/el9/?unrecognised={MARK}",
    f"https://repo.example.invalid/el9/#{MARK}",
]

# Not unambiguously a URL with a host, so nothing in them can be trusted.
MALFORMED_URLS = [
    f"https://synthuser:{MARK}/x@repo.example.invalid/",
    f"https://synthuser:{MARK}?x@repo.example.invalid/",
    f"https://synthuser:{MARK}#x@repo.example.invalid/",
    f"https://synthuser:{MARK} x@repo.example.invalid/",
    f"https://synthuser:{MARK}\\@repo.example.invalid/",
    f"https://synthuser:{MARK}\uff20repo.example.invalid/",
    f"synthuser:{MARK}@repo.example.invalid",
]

PLAIN_URLS = [
    "http://archive.ubuntu.com/ubuntu",
    "https://repo.example.invalid:8443/el9/x86_64/os/",
    "https://repo.example.invalid/results/@group/project/",
    "http://[2001:db8::1]:8080/el9/",
    "rsync://repo.example.invalid/debian",
    "airgap-imported://0b9f1c2e-1111-2222-3333-444455556666/ubuntu",
]


def _make_mirror(db, **overrides) -> MirrorRepo:
    base = dict(
        slug="cred-mirror",
        display_name="Credential mirror",
        package_family="rpm",
        upstream_url=CRED_URL,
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
    base.update(overrides)
    mirror = MirrorRepo(**base)
    db.add(mirror)
    db.flush()
    return mirror


def _add_run(db, mirror, **overrides) -> MirrorSyncRun:
    fields = dict(
        mirror_repo_id=mirror.id,
        started_at=datetime.utcnow(),
        status="running",
    )
    fields.update(overrides)
    run = MirrorSyncRun(**fields)
    db.add(run)
    db.flush()
    return run


@pytest.fixture
def mirror_root(tmp_path, monkeypatch) -> Path:
    monkeypatch.setenv("PRAXIS_MIRROR_ROOT", str(tmp_path / "mirrors"))
    return tmp_path / "mirrors"


def _write(path: Path, text: str) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text)
    return path


def _no_command(*_args, **_kwargs):
    raise AssertionError("no external command may run")


# ---------------------------------------------------------------------------
# Classification and redaction
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("url", CREDENTIAL_URLS + MALFORMED_URLS)
def test_credential_urls_are_refused_and_redacted(url):
    problem = new_url_problem(url)
    assert problem is not None
    assert MARK not in problem
    assert url_is_sensitive(url)

    shown = redact_url(url)
    assert MARK not in shown
    assert is_redaction_placeholder(shown)
    assert redact_url(shown) == shown


@pytest.mark.parametrize("url", PLAIN_URLS)
def test_plain_urls_are_accepted_and_unchanged(url):
    assert new_url_problem(url) is None
    assert not url_is_sensitive(url)
    assert redact_url(url) == url
    assert not is_redaction_placeholder(url)


def test_redacted_url_keeps_the_parts_an_operator_needs():
    assert redact_url(CRED_URL) == "https://REDACTED@repo.example.invalid/el9/"
    assert (
        redact_url(f"https://u:{MARK}@h.example.invalid:8443/p?k={MARK}")
        == "https://REDACTED@h.example.invalid:8443/p?REDACTED"
    )


def test_placeholder_with_a_remaining_secret_is_not_a_placeholder():
    assert not is_redaction_placeholder(
        f"https://u:{MARK}@repo.example.invalid/?REDACTED"
    )


def test_redact_urls_in_text_covers_userinfo_and_query():
    text = (
        f"GET https://u:{MARK}@a.example.invalid/x failed; "
        f"redirected to 'https://b.example.invalid/y?sig={MARK}'"
    )
    shown = redact_urls_in_text(text)
    assert MARK not in shown
    assert "a.example.invalid/x failed" in shown
    assert "b.example.invalid/y?REDACTED'" in shown


@pytest.mark.parametrize("failure", list(MirrorFailure))
def test_only_an_exact_category_message_is_repeated(failure):
    assert public_error_text(failure.value) == failure.value
    for altered in (f"{failure.value} {MARK}", f"{MARK} {failure.value}"):
        assert public_error_text(altered) == MirrorFailure.UNRECORDED.value


def test_absent_errors_stay_absent():
    assert public_error_text(None) is None
    assert public_error_text("") == ""


# ---------------------------------------------------------------------------
# Refusal before any command
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("family", ["rpm", "deb"])
@pytest.mark.parametrize("url", CREDENTIAL_URLS + MALFORMED_URLS)
def test_engines_refuse_credential_urls_before_running(
    db, tmp_path, caplog, family, url
):
    caplog.set_level(logging.DEBUG)
    engine = RpmSyncEngine() if family == "rpm" else DebSyncEngine()
    mirror = _make_mirror(db, upstream_url=url, package_family=family)
    work = tmp_path / "work"
    with patch.object(subprocess, "run", side_effect=_no_command) as ran:
        result = engine.sync(mirror, work)

    ran.assert_not_called()
    assert not work.exists()
    assert result == SyncResult(
        ok=False,
        error_text=MirrorFailure.CREDENTIAL_URL.value,
        failure=MirrorFailure.CREDENTIAL_URL,
    )
    assert MARK not in caplog.text


def test_refused_sync_preserves_configuration_history_and_published_tree(
    db, mirror_root, caplog
):
    caplog.set_level(logging.DEBUG)
    mirror = _make_mirror(db, current_disk_bytes=17)
    old_failure = _add_run(db, mirror, status="failed", error_text=LEGACY_TEXT)
    healthy = _add_run(db, mirror, status="ok", manifest_sha256="a" * 64)
    run = _add_run(db, mirror)
    published = _write(mirror_paths.live_dir(mirror.slug) / "marker", "healthy")

    with patch.object(subprocess, "run", side_effect=_no_command):
        ok, events = perform_sync_for_mirror(db, mirror, run)
    db.flush()

    assert not ok
    assert run.error_text == MirrorFailure.CREDENTIAL_URL.value
    assert mirror.last_sync_error == MirrorFailure.CREDENTIAL_URL.value
    assert (mirror.upstream_url, mirror.current_disk_bytes) == (CRED_URL, 17)
    assert old_failure.error_text == LEGACY_TEXT
    assert (healthy.status, healthy.manifest_sha256) == ("ok", "a" * 64)
    assert published.read_text() == "healthy"
    assert not mirror_paths.work_dir(mirror.slug).exists()
    assert [e.message for e in events] == [
        f"Mirror '{mirror.slug}': {MirrorFailure.CREDENTIAL_URL.value}"
    ]
    assert MARK not in caplog.text


def test_claiming_a_credential_mirror_rewrites_nothing(db, mirror_root):
    mirror = _make_mirror(db, last_sync_status="failed", last_sync_error=LEGACY_TEXT)
    old = _add_run(db, mirror, status="failed", error_text=LEGACY_TEXT)
    alert = _legacy_alert(db, _config(db), mirror)

    claim = _persist_claim_for_mirror(db, mirror.id, datetime.utcnow(), cap=10)
    db.flush()

    assert claim.outcome == "slot_taken"
    assert old.error_text == LEGACY_TEXT
    assert MARK in alert.message and MARK in alert.payload
    assert alert.status == "failed"


# ---------------------------------------------------------------------------
# Engine invocation contracts
# ---------------------------------------------------------------------------


def test_rpm_argv_fails_the_run_when_the_upstream_is_unavailable(db, tmp_path):
    mirror = _make_mirror(db, upstream_url=PLAIN_URL)
    argv = _build_dnf_reposync_argv(mirror, tmp_path / "work")
    assert "--setopt=cred-mirror.skip_if_unavailable=False" in argv


def _capture_dnf(returncode=0, stderr=b""):
    """A stand-in for dnf that records its argv and the keys it was offered."""
    seen = {}

    def run(argv, **_kwargs):
        seen["argv"] = argv
        for item in argv:
            if ".gpgkey=" in item:
                urls = item.split("=", 2)[2].split(",")
                seen["keys"] = [
                    Path(url2pathname(urlparse(u).path)).read_text() for u in urls
                ]
            if item.startswith("--setopt=cachedir="):
                seen["private"] = Path(item.split("=", 2)[2]).parent
        return MagicMock(returncode=returncode, stderr=stderr, stdout=b"")

    return seen, run


def test_verified_rpm_sync_requires_a_signature_from_the_trust_keys(db, tmp_path):
    mirror = _make_mirror(db, upstream_url=PLAIN_URL, verify_upstream_signature=True)
    seen, run = _capture_dnf()
    with patch.object(subprocess, "run", side_effect=run):
        result = RpmSyncEngine().sync(
            mirror, tmp_path / "work", trust_anchors=["KEY ONE", "KEY TWO"]
        )

    assert result.ok
    assert "--setopt=cred-mirror.repo_gpgcheck=1" in seen["argv"]
    assert "--assumeyes" in seen["argv"]
    assert "--nogpgcheck" not in seen["argv"]
    assert seen["keys"] == ["KEY ONE", "KEY TWO"]
    assert any(a.startswith("--setopt=logdir=") for a in seen["argv"])
    # The keyring and cache do not outlive the run.
    assert not seen["private"].exists()


@pytest.mark.parametrize(
    "verify,anchors", [(False, ["KEY"]), (True, [])], ids=["unverified", "no-keys"]
)
def test_signature_check_options_need_verification_and_keys(
    db, tmp_path, verify, anchors
):
    mirror = _make_mirror(db, upstream_url=PLAIN_URL, verify_upstream_signature=verify)
    seen, run = _capture_dnf()
    with patch.object(subprocess, "run", side_effect=run):
        RpmSyncEngine().sync(mirror, tmp_path / "work", trust_anchors=anchors)

    assert not any("repo_gpgcheck" in a or ".gpgkey=" in a for a in seen["argv"])
    assert "--assumeyes" not in seen["argv"]
    assert ("--nogpgcheck" in seen["argv"]) is (not verify)


@pytest.mark.parametrize(
    "stderr,failure",
    [
        (
            b"Error: repomd.xml GPG signature verification error: Bad GPG signature",
            MirrorFailure.UPSTREAM_SIGNATURE,
        ),
        (
            b"Error: GPG verification is enabled, but GPG signature is not available.",
            MirrorFailure.UPSTREAM_SIGNATURE,
        ),
        (b"Error: Cannot download repomd.xml", MirrorFailure.UPSTREAM_SYNC),
    ],
)
def test_signature_refusals_keep_their_category(db, tmp_path, stderr, failure):
    mirror = _make_mirror(db, upstream_url=PLAIN_URL, verify_upstream_signature=True)
    _seen, run = _capture_dnf(returncode=1, stderr=stderr)
    with patch.object(subprocess, "run", side_effect=run):
        result = RpmSyncEngine().sync(mirror, tmp_path / "work", trust_anchors=["K"])

    assert (result.ok, result.failure) == (False, failure)


@pytest.mark.parametrize(
    "raised,failure",
    [
        (subprocess.TimeoutExpired("dnf", 1), MirrorFailure.TIMEOUT),
        (FileNotFoundError(), MirrorFailure.TOOL_MISSING),
    ],
)
def test_tool_problems_have_fixed_categories(db, tmp_path, raised, failure):
    mirror = _make_mirror(db, upstream_url=PLAIN_URL)
    with patch.object(subprocess, "run", side_effect=raised):
        assert RpmSyncEngine().sync(mirror, tmp_path / "work").failure is failure


def test_output_is_redacted_before_it_is_truncated(db, tmp_path):
    mirror = _make_mirror(db, upstream_url=PLAIN_URL)
    url = f"https://synthuser:{MARK}@cdn.example.invalid/pkg"
    # Position the tail boundary inside the credential.
    padding = ERROR_TAIL_BYTES - len("@cdn.example.invalid/pkg") - 6
    stderr = f"see {url}{'.' * padding}".encode()
    proc = MagicMock(returncode=1, stderr=stderr, stdout=b"")
    with patch.object(subprocess, "run", return_value=proc):
        result = RpmSyncEngine().sync(mirror, tmp_path / "work")

    assert MARK[-6:] not in result.error_text
    assert "cdn.example.invalid/pkg" in result.error_text


# ---------------------------------------------------------------------------
# Orchestrator
# ---------------------------------------------------------------------------


class _Engine:
    def __init__(self, result=None, prepare=None):
        self.result = result or SyncResult(ok=True)
        self.prepare = prepare
        self.anchors = None

    def estimate_sync_bytes(self, _mirror):
        return None

    def sync(self, _mirror, work, trust_anchors=()):
        self.anchors = list(trust_anchors)
        if self.prepare:
            self.prepare(work)
        return self.result


def _perform(db, mirror, engine):
    run = _add_run(db, mirror)
    with (
        patch("app.services.mirror_sync.service.engine_for", return_value=engine),
        patch(
            "app.services.mirror_sync.service.check_free_space_gate",
            return_value=MagicMock(allowed=True, estimate_unavailable=True),
        ),
    ):
        ok, events = perform_sync_for_mirror(db, mirror, run)
    db.flush()
    return ok, events, run


def test_failure_stores_the_category_and_logs_redacted_detail(db, mirror_root, caplog):
    caplog.set_level(logging.DEBUG)
    mirror = _make_mirror(db, upstream_url=PLAIN_URL)
    detail = f"fetching https://synthuser:{MARK}@cdn.example.invalid/x failed"
    engine = _Engine(SyncResult(ok=False, error_text=detail))

    ok, events, run = _perform(db, mirror, engine)

    assert not ok
    assert run.error_text == MirrorFailure.UPSTREAM_SYNC.value
    assert mirror.last_sync_error == MirrorFailure.UPSTREAM_SYNC.value
    assert events[0].message.endswith(MirrorFailure.UPSTREAM_SYNC.value)
    assert "cdn.example.invalid/x failed" in caplog.text
    assert MARK not in caplog.text


def test_verified_rpm_sync_is_given_the_trust_keys(db, mirror_root):
    mirror = _make_mirror(db, upstream_url=PLAIN_URL, verify_upstream_signature=True)
    engine = _Engine(SyncResult(ok=False, failure=MirrorFailure.UPSTREAM_SIGNATURE))
    key = MagicMock(armored_public_key="ARMORED")
    with patch(
        "app.services.mirror_sync.service.MirrorUpstreamKeyService.list_keys",
        return_value=[key],
    ):
        _ok, events, run = _perform(db, mirror, engine)

    assert engine.anchors == ["ARMORED"]
    assert run.error_text == MirrorFailure.UPSTREAM_SIGNATURE.value
    assert [e.event_type for e in events] == [mirror_alerts.EVENT_UPSTREAM_INVALID]


def _snapshot(root: Path) -> list:
    """Every entry under ``root``, with link targets and file contents."""
    entries = []
    for path in sorted(root.rglob("*")):
        if path.is_symlink():
            detail = os.readlink(path)
        else:
            detail = path.read_bytes() if path.is_file() else None
        entries.append((str(path.relative_to(root)), detail))
    return entries


def _must_not_run(*_args, **_kwargs):
    raise AssertionError("nothing may be signed or promoted")


@pytest.mark.parametrize("layout", layouts.REFUSED_TREES)
def test_staging_trace_entries_stop_signing_and_promotion(db, mirror_root, layout):
    mirror = _make_mirror(db, upstream_url=PLAIN_URL, package_family="deb")
    published = _write(mirror_paths.live_dir(mirror.slug) / "marker", "healthy")
    work = mirror_paths.work_dir(mirror.slug)
    staged = []

    def prepare(tree):
        tree.mkdir(parents=True)
        layout(tree)
        staged.extend(_snapshot(tree))

    with (
        patch(
            "app.services.mirror_sync.service._sign_run_in_work",
            side_effect=_must_not_run,
        ) as sign,
        patch(
            "app.services.mirror_sync.service.Publication",
            side_effect=_must_not_run,
        ) as promote,
    ):
        ok, _events, run = _perform(db, mirror, _Engine(prepare=prepare))

    assert not ok
    sign.assert_not_called()
    promote.assert_not_called()
    assert run.error_text == MirrorFailure.STAGING_CREDENTIAL.value
    assert _snapshot(work) == staged
    assert published.read_text() == "healthy"


@pytest.mark.parametrize("layout", layouts.REFUSED_TREES)
def test_sign_current_refuses_a_published_tree_without_writing(db, mirror_root, layout):
    mirror = _make_mirror(db, upstream_url=PLAIN_URL, package_family="deb")
    live = mirror_paths.live_dir(mirror.slug)
    live.mkdir(parents=True)
    layout(live)
    before = _snapshot(live)
    run = _add_run(db, mirror, run_kind="sign_only")

    with patch(
        "app.services.mirror_sign_current.MirrorSigningKeyService",
        side_effect=_must_not_run,
    ) as keys:
        result = perform_sign_current_for_mirror(db, mirror)
    db.flush()

    keys.assert_not_called()
    assert not result.ok
    assert run.error_text == MirrorFailure.PUBLISHED_TRACE.value
    assert _snapshot(live) == before


@pytest.mark.parametrize(
    "layout",
    [layouts.clean_with_links, lambda root: _write(root / "pool/file", "x")],
    ids=["clean-links", "no-trace"],
)
def test_clean_trees_pass_the_trace_check(tmp_path, layout):
    layout(tmp_path)
    assert not tree_has_exposing_trace(tmp_path)


@pytest.mark.parametrize("layout,requested", layouts.WITHHELD_PATHS)
def test_trace_policy_covers_named_and_resolved_paths(tmp_path, layout, requested):
    root = tmp_path / "tree"
    root.mkdir()
    layout(root)
    assert layouts.withheld(root, requested)


@pytest.mark.parametrize(
    "requested",
    ["pool/../project/trace/a/b/host", "project/./trace/a/b/host"],
)
def test_trace_policy_ignores_dot_segments(tmp_path, requested):
    layouts.nested_file(tmp_path)
    (tmp_path / "pool").mkdir()
    assert layouts.withheld(tmp_path, requested)


@pytest.mark.parametrize(
    "requested", ["project/trace/latest", "project/trace/a/b/host", "pool/file"]
)
def test_trace_policy_releases_clean_and_unrelated_files(tmp_path, requested):
    layouts.clean_with_links(tmp_path)
    # The same text outside the trace directory is not a trace file.
    _write(tmp_path / "pool/file", layouts.EXPOSING)
    assert not layouts.withheld(tmp_path, requested)


@pytest.mark.parametrize(
    "layout", [layouts.linked_among_healthy_files, layouts.dangling_link]
)
def test_a_failing_trace_entry_leaves_healthy_files_available(tmp_path, layout):
    layout(tmp_path)
    _write(tmp_path / "pool/new/package", "healthy elsewhere")
    before = _snapshot(tmp_path)

    assert not layouts.withheld(tmp_path, "pool/new/package")
    assert _snapshot(tmp_path) == before


def test_only_files_the_trace_directory_leads_to_are_withheld(tmp_path):
    layouts.linked_among_healthy_files(tmp_path)

    assert layouts.withheld(tmp_path, "pool/old/host")
    for requested in layouts.RELEASED_PATHS:
        assert not layouts.withheld(tmp_path, requested), requested


def test_an_unlistable_trace_directory_withholds_everything(tmp_path, monkeypatch):
    layouts.linked_among_healthy_files(tmp_path)
    listing = os.scandir

    def refuse(path):
        if Path(path).name == "old":
            raise PermissionError("synthetic: cannot list")
        return listing(path)

    monkeypatch.setattr(os, "scandir", refuse)

    # What the directory leads to is unknown, so nothing can be ruled out.
    for requested in ["pool/old/host", *layouts.RELEASED_PATHS]:
        assert layouts.withheld(tmp_path, requested), requested
    assert tree_has_exposing_trace(tmp_path)


def test_unplanned_failure_stores_a_category(db):
    mirror = _make_mirror(db, last_sync_status="running")  # as a claim leaves it
    run = _add_run(db, mirror)

    _belt_finalize_failed(db, mirror.id, run.id)
    db.flush()

    assert run.error_text == MirrorFailure.INTERNAL.value
    assert mirror.last_sync_error == MirrorFailure.INTERNAL.value


# ---------------------------------------------------------------------------
# Alerts
# ---------------------------------------------------------------------------


def _config(db, alert_type="webhook") -> AlertConfig:
    config = AlertConfig(
        name=f"synthetic-{alert_type}",
        alert_type=alert_type,
        destination="https://hooks.example.invalid/x",
        events="[]",
        enabled=True,
    )
    db.add(config)
    db.flush()
    return config


def _legacy_alert(db, config, mirror, **overrides) -> AlertHistory:
    title = f"Mirror sync failed: {mirror.slug}"
    message = f"Mirror '{mirror.slug}' (rpm, el9) sync failed: {LEGACY_TEXT}"
    fields = dict(
        alert_config_id=config.id,
        event_type="mirror_sync_failed",
        message=f"{title}: {message}",
        sent_at=datetime.utcnow(),
        status="failed",
        next_retry_at=datetime.utcnow(),
        attempt_count=1,
        payload=json.dumps({"title": title, "message": message}),
    )
    fields.update(overrides)
    row = AlertHistory(**fields)
    db.add(row)
    db.flush()
    return row


@pytest.mark.parametrize(
    "builder",
    [
        mirror_alerts.build_sync_failed_event,
        mirror_alerts.build_upstream_invalid_event,
        mirror_alerts.build_disk_pressure_event,
    ],
)
def test_alert_builders_never_repeat_free_text(db, builder):
    event = builder(_make_mirror(db), LEGACY_TEXT)
    assert MARK not in event.title + event.message


@pytest.mark.parametrize("event_type", sorted(MIRROR_ALERT_EVENTS))
def test_current_alerts_survive_the_boundary_unchanged(db, event_type):
    mirror = _make_mirror(db, deleted_at=datetime.utcnow())
    text = alert_text(event_type, mirror.slug, MirrorFailure.CREDENTIAL_URL)
    stored = f"{text.title}: {text.message}"
    assert public_alert_text(db, event_type, stored) == text

    altered = public_alert_text(db, event_type, f"{stored} {MARK}")
    assert MARK not in altered.title + altered.message
    assert mirror.slug in altered.title


def test_an_unknown_name_in_a_stored_title_is_not_repeated(db):
    stored = f"Mirror sync failed: {MARK.lower()}: anything"
    text = public_alert_text(db, "mirror_sync_failed", stored)
    assert text.title == "Mirror sync failed"
    assert MARK.lower() not in text.message


@pytest.mark.parametrize("alert_type", ["webhook", "slack"])
@pytest.mark.parametrize("send", ["sweep", "manual"])
def test_legacy_alerts_are_delivered_in_fixed_wording(db, alert_type, send):
    mirror = _make_mirror(db, enabled=False, deleted_at=datetime.utcnow())
    row = _legacy_alert(db, _config(db, alert_type), mirror)
    db.commit()
    stored = (row.message, row.payload)

    with patch.object(alert_service, "_post", return_value=(200, None)) as post:
        if send == "sweep":
            assert alert_service.retry_pending_deliveries(db) == 1
        else:
            alert_service.force_retry(db, row.id)

    body = post.call_args.args[1].decode()
    assert MARK not in body
    assert MirrorFailure.UNRECORDED.value in body
    db.refresh(row)
    assert row.status == "sent"
    assert (row.message, row.payload) == stored


def test_other_alerts_are_delivered_as_stored(db):
    config = _config(db)
    row = _legacy_alert(
        db, config, _make_mirror(db), event_type="job_failed", payload='{"a": 1}'
    )
    with patch.object(alert_service, "_post", return_value=(200, None)) as post:
        alert_service.attempt_delivery(db, row, config)

    assert post.call_args.args[1] == b'{"a": 1}'


# ---------------------------------------------------------------------------
# Air-gap export
# ---------------------------------------------------------------------------


def _descriptor(slug: str) -> BundleDescriptor:
    run = MirrorRunDescriptor(
        mirror_slug=slug,
        package_family="deb",
        distribution="synthetic",
        components=[],
        architectures=[],
        run_id=1,
        manifest_sha256="",
        manifest_path="",
        byte_count=None,
        package_count=None,
    )
    return BundleDescriptor(
        bundle_version="v1",
        bundle_id="synthetic",
        kind="full",
        parent_bundle_id=None,
        created_at="2026-01-01T00:00:00Z",
        praxis_instance_signing_fingerprint="F",
        profiles=[],
        channels=[],
        mirrors=[run],
    )


def test_export_refuses_a_tree_naming_a_credential_and_leaves_it(mirror_root):
    content = f"Upstream-Mirror: synthuser:{MARK}@repo.example.invalid\n"
    trace = _write(
        mirror_paths.live_dir("exported") / "project" / "trace" / "host", content
    )

    with pytest.raises(PayloadIndexError) as refused:
        plan_payload_members(_descriptor("exported"))

    assert "export refused" in str(refused.value)
    assert MARK not in str(refused.value)
    assert trace.read_text() == content


def test_export_accepts_an_ordinary_trace_file(mirror_root):
    _write(
        mirror_paths.live_dir("exported") / "project" / "trace" / "host",
        "Maintainer: Synthetic <s@example.invalid>\n"
        "Upstream-Mirror: repo.example.invalid\n",
    )
    paths = [p.path_in_tar for p in plan_payload_members(_descriptor("exported"))]
    assert "mirrors/exported/live/project/trace/host" in paths


@pytest.mark.parametrize("layout", layouts.REFUSED_TREES)
def test_export_refuses_nested_and_linked_trace_entries(mirror_root, layout):
    live = mirror_paths.live_dir("exported")
    live.mkdir(parents=True)
    layout(live)
    before = _snapshot(live)

    with pytest.raises(PayloadIndexError) as refused:
        plan_payload_members(_descriptor("exported"))

    assert layouts.MARK not in str(refused.value)
    assert _snapshot(live) == before


def test_export_includes_clean_nested_trace_files(mirror_root):
    live = mirror_paths.live_dir("exported")
    layouts.write(live / "project/trace/a/b/host", layouts.CLEAN)
    paths = [p.path_in_tar for p in plan_payload_members(_descriptor("exported"))]
    assert "mirrors/exported/live/project/trace/a/b/host" in paths


# ---------------------------------------------------------------------------
# Operator migration of a mirror
# ---------------------------------------------------------------------------


def _audit(slug: str) -> tuple:
    """Run the listing of the operator notes: its exit status and findings."""
    out = io.StringIO()
    status = mirror_trace_audit.main([slug], out)
    assert layouts.MARK not in out.getvalue()
    lines = out.getvalue().splitlines()
    return status, [tuple(line.split("\t", 1)) for line in lines if "\t" in line]


def _migrate_as_documented(slug: str, kept: Path) -> list:
    """Copy the mirror, move every listed trace match out of both trees, and
    only then remove the links, all of them because the tree is to be exported.
    Returns the names moved.
    """
    repo = mirror_paths.mirror_repo_root(slug)
    shutil.copytree(repo, kept / "copy", symlinks=True)
    status, findings = _audit(slug)
    assert status == 1
    moved = [name for kind, name in findings if kind == "match-trace"]
    for name in moved:
        target = kept / "moved" / name
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.move(repo / name, target)
    for kind, name in findings:
        if "link" in kind:
            (repo / name).unlink()
    assert _audit(slug) == (0, [])
    return sorted(moved)


@pytest.mark.skipif(
    not gpg_available(), reason="needs gpg on PATH (present in backend image)"
)
@pytest.mark.parametrize(
    "layout",
    [
        layouts.nested_file,
        layouts.linked_file,
        layouts.linked_directory,
        layouts.chained_directory,
        layouts.second_name,
        layouts.aliased_target,
        layouts.linked_trace_directory,
        layouts.aliased_file,
        layouts.aliased_directory,
    ],
)
def test_documented_migration_allows_signing_and_export(
    db, mock_vault, mirror_root, tmp_path, layout
):
    mirror = _make_mirror(db, upstream_url=PLAIN_URL, package_family="deb")
    live = mirror_paths.live_dir(mirror.slug)
    work = mirror_paths.work_dir(mirror.slug)
    for tree in (live, work):
        _write(
            tree / "dists/jammy/Release",
            "Origin: Test\nSuite: jammy\nArchitectures: amd64\n",
        )
        _write(tree / "pool/healthy", "healthy neighbour")
        layout(tree)
    earlier = _write(mirror_paths.snapshot_manifest_path(mirror.slug, 999), "{}")
    repo = mirror_paths.mirror_repo_root(mirror.slug)
    kept = tmp_path / "kept"

    moved = _migrate_as_documented(mirror.slug, kept)

    assert {name.split("/")[0] for name in moved} == {"live", "work"}
    for name in moved:
        assert not (repo / name).exists()
        assert (kept / "moved" / name).read_text() == layouts.EXPOSING
        assert (kept / "copy" / name).read_text() == layouts.EXPOSING
    assert earlier.read_text() == "{}"
    assert (live / "pool/healthy").read_text() == "healthy neighbour"
    assert not tree_has_exposing_trace(work)

    run = _add_run(db, mirror, run_kind="sign_only")
    result = perform_sign_current_for_mirror(db, mirror)
    db.flush()

    assert result.ok, result.error_text
    manifest = json.loads(Path(run.manifest_path).read_text())
    published = {entry["filename"] for entry in manifest["files"]}
    assert "pool/healthy" in published
    assert not published & {
        name.removeprefix("live/") for name in moved if name.startswith("live/")
    }
    exported = [p.path_in_tar for p in plan_payload_members(_descriptor(mirror.slug))]
    assert f"mirrors/{mirror.slug}/live/pool/healthy" in exported
