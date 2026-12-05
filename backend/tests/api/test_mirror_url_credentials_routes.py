"""Mirror API handling of credential-bearing upstream URLs.

Every credential here is a synthetic marker.
"""

from __future__ import annotations

import json
import logging
from datetime import datetime
from pathlib import Path
from unittest.mock import patch

import pytest

from app.db.models import (
    AlertConfig,
    AlertHistory,
    Credential,
    Group,
    MirrorRepo,
    MirrorSyncRun,
    System,
)
from app.services import alert_service, mirror_paths
from app.services.airgap import importer
from app.services.airgap.importer import ingest_staged_bundle
from app.services.airgap.schema import BundleDescriptor, MirrorRunDescriptor
from app.services.airgap.tar_assembler import PayloadIndexError, plan_payload_members
from app.services.mirror_failures import MIRROR_DELIVERY_ERROR, MirrorFailure
from app.services.mirror_serve_credential_service import MirrorServeCredentialService
from tests.helpers import mirror_trace_layouts as layouts

MARK = "SyntheticMarker9c1e"
CRED_URL = f"https://synthuser:{MARK}@repo.example.invalid/el9/"
SHOWN_URL = "https://REDACTED@repo.example.invalid/el9/"
PLAIN_URL = "https://repo.example.invalid/el9/"


@pytest.fixture
def mirror_root(tmp_path, monkeypatch) -> Path:
    monkeypatch.setenv("PRAXIS_MIRROR_ROOT", str(tmp_path))
    return tmp_path


def _body(**overrides) -> dict:
    body = {
        "slug": "cred-api",
        "display_name": "Credential API",
        "package_family": "rpm",
        "upstream_url": PLAIN_URL,
        "distribution": "el9",
        "architectures": ["x86_64"],
        "sync_schedule_cron": "0 2 * * *",
    }
    body.update(overrides)
    return body


def _stored_mirror(db, **overrides) -> MirrorRepo:
    """A row as it may exist from before credentials were refused."""
    leaked = f"argv build failed: upstream_url='{CRED_URL}' rejected"
    fields = dict(
        slug="cred-stored",
        display_name="Stored",
        package_family="rpm",
        upstream_url=CRED_URL,
        distribution="el9",
        components="[]",
        architectures='["x86_64"]',
        sync_schedule_cron="0 2 * * *",
        last_sync_status="failed",
        last_sync_error=leaked,
        current_disk_bytes=0,
    )
    fields.update(overrides)
    mirror = MirrorRepo(**fields)
    db.add(mirror)
    db.flush()
    db.add(
        MirrorSyncRun(
            mirror_repo_id=mirror.id,
            started_at=datetime.utcnow(),
            finished_at=datetime.utcnow(),
            status="failed",
            # A truncated tail that no URL pattern would recognise.
            error_text=f"tail: {MARK}@repo.example.invalid/el9/",
        )
    )
    db.commit()
    return mirror


def _read_everything(client, mirror_id: int) -> str:
    runs = client.get(f"/mirrors/{mirror_id}/runs")
    assert runs.status_code == 200, runs.text
    responses = [
        client.get("/mirrors"),
        client.get(f"/mirrors/{mirror_id}"),
        runs,
        client.get(f"/mirrors/{mirror_id}/runs/{runs.json()[0]['id']}"),
    ]
    assert all(r.status_code == 200 for r in responses)
    return "".join(r.text for r in responses)


REFUSED = [
    CRED_URL,
    f"https://{MARK}@repo.example.invalid/",
    f"https://repo.example.invalid/?token={MARK}",
    f"https://repo.example.invalid/#{MARK}",
    f"https://synthuser:{MARK}/x@repo.example.invalid/",
    f"ssh://synthuser:{MARK}@repo.example.invalid/",
    f"https://synthuser:{MARK}@repo.example.invalid/" + "a" * 600,
]


@pytest.mark.parametrize("url", REFUSED)
def test_create_refuses_credential_urls_without_echo(authed_client, db, caplog, url):
    caplog.set_level(logging.DEBUG)
    res = authed_client.post("/mirrors", json=_body(upstream_url=url))
    assert res.status_code == 422, res.text
    assert res.json()["detail"][0]["loc"] == ["body", "upstream_url"]
    assert MARK not in res.text
    assert MARK not in caplog.text
    assert db.query(MirrorRepo).filter(MirrorRepo.slug == "cred-api").count() == 0


@pytest.mark.parametrize(
    "payload",
    [
        # A missing field makes the default error carry the whole request.
        {k: v for k, v in _body(upstream_url=CRED_URL).items() if k != "slug"},
        _body(upstream_url=[CRED_URL]),
        _body(upstream_url=PLAIN_URL, sync_schedule_cron=CRED_URL),
        [_body(upstream_url=CRED_URL)],
        CRED_URL,
    ],
)
def test_other_validation_errors_do_not_echo_the_request(authed_client, payload):
    res = authed_client.post("/mirrors", json=payload)
    assert res.status_code == 422, res.text
    assert res.json()["detail"]
    assert MARK not in res.text
    assert all(set(e) == {"type", "loc", "msg"} for e in res.json()["detail"])


@pytest.mark.parametrize(
    "raw,content_type",
    [
        (f'{{"upstream_url": "{CRED_URL}",', "application/json"),
        (f"upstream_url={CRED_URL}", "text/plain"),
    ],
)
def test_unparseable_bodies_are_not_echoed(authed_client, raw, content_type):
    res = authed_client.post(
        "/mirrors", content=raw, headers={"Content-Type": content_type}
    )
    assert res.status_code == 422, res.text
    assert MARK not in res.text


def test_stored_credentials_never_leave_through_reads(authed_client, db):
    mirror = _stored_mirror(db)
    text = _read_everything(authed_client, mirror.id)
    assert MARK not in text

    detail = authed_client.get(f"/mirrors/{mirror.id}").json()
    assert detail["upstream_url"] == SHOWN_URL
    assert detail["upstream_url_redacted"] is True
    assert detail["last_sync_error"] == MirrorFailure.UNRECORDED.value
    # Reading changes nothing.
    db.refresh(mirror)
    assert mirror.upstream_url == CRED_URL


def test_plain_mirror_reads_are_unchanged(authed_client):
    created = authed_client.post("/mirrors", json=_body())
    assert created.status_code == 201, created.text
    assert created.json()["upstream_url"] == PLAIN_URL
    assert created.json()["upstream_url_redacted"] is False


@pytest.mark.parametrize(
    "extra", [{}, {"upstream_url": SHOWN_URL}], ids=["omitted", "echoed"]
)
def test_editing_other_fields_keeps_the_stored_url(authed_client, db, extra):
    mirror = _stored_mirror(db)
    res = authed_client.patch(
        f"/mirrors/{mirror.id}", json={"display_name": "Renamed", **extra}
    )
    assert res.status_code == 200, res.text
    assert MARK not in res.text
    db.refresh(mirror)
    assert mirror.display_name == "Renamed"
    assert mirror.upstream_url == CRED_URL


@pytest.mark.parametrize(
    "url",
    [
        "https://REDACTED@repo.example.invalid/other/",
        "https://REDACTED",
        f"https://synthuser:{MARK}x@repo.example.invalid/el9/",
        CRED_URL,
        None,
    ],
)
def test_patch_refuses_bad_replacements_and_keeps_the_stored_url(
    authed_client, db, url
):
    mirror = _stored_mirror(db)
    res = authed_client.patch(f"/mirrors/{mirror.id}", json={"upstream_url": url})
    assert res.status_code == 422, res.text
    assert MARK not in res.text
    db.refresh(mirror)
    assert mirror.upstream_url == CRED_URL
    assert MARK in mirror.last_sync_error  # a refused edit changes nothing


def test_placeholder_cannot_replace_a_plain_url(authed_client, db):
    mirror = _stored_mirror(db, upstream_url=PLAIN_URL)
    res = authed_client.patch(f"/mirrors/{mirror.id}", json={"upstream_url": SHOWN_URL})
    assert res.status_code == 422, res.text
    db.refresh(mirror)
    assert mirror.upstream_url == PLAIN_URL


def test_explicit_null_for_a_required_field_is_refused(authed_client, db):
    mirror = _stored_mirror(db)
    res = authed_client.patch(f"/mirrors/{mirror.id}", json={"display_name": None})
    assert res.status_code == 422, res.text
    assert MARK not in res.text
    cleared = authed_client.patch(
        f"/mirrors/{mirror.id}", json={"disk_budget_bytes": None}
    )
    assert cleared.status_code == 200, cleared.text


def test_replacing_the_url_rewrites_no_history_and_reads_stay_safe(authed_client, db):
    mirror = _stored_mirror(db)
    stored = mirror.last_sync_error

    res = authed_client.patch(f"/mirrors/{mirror.id}", json={"upstream_url": PLAIN_URL})
    assert res.status_code == 200, res.text
    assert res.json()["upstream_url"] == PLAIN_URL
    assert res.json()["upstream_url_redacted"] is False

    # With a plain URL stored nothing marks the older messages as sensitive,
    # and they are still not repeated.
    assert MARK not in _read_everything(authed_client, mirror.id)
    db.expire_all()
    run = db.query(MirrorSyncRun).filter_by(mirror_repo_id=mirror.id).one()
    assert MARK in run.error_text
    assert db.get(MirrorRepo, mirror.id).last_sync_error == stored


def test_manual_sync_of_a_credential_mirror_is_refused_with_the_next_step(
    authed_client, db
):
    mirror = _stored_mirror(db)
    res = authed_client.post(f"/mirrors/{mirror.id}/sync")
    assert res.status_code == 409, res.text
    assert res.json()["detail"] == MirrorFailure.CREDENTIAL_URL.value
    assert db.query(MirrorSyncRun).filter_by(mirror_repo_id=mirror.id).count() == 1


@pytest.mark.parametrize(
    "overrides",
    [{}, {"enabled": False}, {"upstream_url": PLAIN_URL}, {"deleted_at": "now"}],
    ids=["enabled", "disabled", "edited", "removed"],
)
def test_alert_history_reads_use_fixed_wording(authed_client, db, overrides):
    if overrides.get("deleted_at"):
        overrides = {"deleted_at": datetime.utcnow()}
    mirror = _stored_mirror(db, **overrides)
    config = AlertConfig(
        name="synthetic",
        alert_type="webhook",
        destination="https://hooks.example.invalid/x",
        events="[]",
        enabled=True,
    )
    db.add(config)
    db.flush()
    message = f"Mirror sync failed: {mirror.slug}: sync failed: {CRED_URL}"
    error = f"delivery of {CRED_URL} failed"
    other = "Job failed: synthetic"
    for event_type, text, failed_with in (
        ("mirror_sync_failed", message, error),
        ("job_failed", other, "HTTP 503"),
    ):
        db.add(
            AlertHistory(
                alert_config_id=config.id,
                event_type=event_type,
                message=text,
                error_message=failed_with,
                sent_at=datetime.utcnow(),
                status="dead_letter",
                attempt_count=1,
                payload="{}",
            )
        )
    db.commit()

    res = authed_client.get("/alerts/history")

    assert res.status_code == 200, res.text
    assert MARK not in res.text
    rows = {row["event_type"]: row for row in res.json()["history"]}
    assert rows["job_failed"]["message"] == other
    assert rows["job_failed"]["error_message"] == "HTTP 503"
    shown = rows["mirror_sync_failed"]
    assert shown["message"].startswith(f"Mirror sync failed: {mirror.slug}")
    assert shown["message"].endswith(MirrorFailure.UNRECORDED.value)
    assert shown["error_message"] == MIRROR_DELIVERY_ERROR
    db.expire_all()
    stored = db.query(AlertHistory).filter_by(event_type="mirror_sync_failed").one()
    assert (stored.message, stored.error_message) == (message, error)


@pytest.mark.parametrize(
    "outcome,shown_error",
    [
        ((500, f"synthetic delivery error {MARK}"), MIRROR_DELIVERY_ERROR),
        ((200, None), None),
    ],
    ids=["fails-again", "delivered"],
)
def test_manual_retry_response_uses_fixed_wording(
    authed_client, db, outcome, shown_error
):
    mirror = _stored_mirror(db)
    config = AlertConfig(
        name="synthetic-retry",
        alert_type="webhook",
        destination="https://hooks.example.invalid/x",
        events="[]",
        enabled=True,
    )
    db.add(config)
    db.flush()
    message = f"Mirror sync failed: {mirror.slug}: sync failed: {CRED_URL}"
    payload = json.dumps({"message": message})
    row = AlertHistory(
        alert_config_id=config.id,
        event_type="mirror_sync_failed",
        message=message,
        error_message=f"delivery of {CRED_URL} failed",
        sent_at=datetime.utcnow(),
        status="dead_letter",
        attempt_count=3,
        payload=payload,
    )
    db.add(row)
    db.commit()

    with patch.object(alert_service, "_post", return_value=outcome) as post:
        res = authed_client.post(f"/alerts/{config.id}/history/{row.id}/retry")

    assert res.status_code == 200, res.text
    assert MARK not in res.text
    assert MARK not in post.call_args.args[1].decode()
    delivery = res.json()["delivery"]
    assert delivery["error_message"] == shown_error
    assert delivery["message"].endswith(MirrorFailure.UNRECORDED.value)
    db.expire_all()
    stored = db.get(AlertHistory, row.id)
    assert (stored.message, stored.payload) == (message, payload)
    # The new attempt's own outcome is recorded as it always was.
    assert stored.error_message == outcome[1]


@pytest.fixture
def host(db, seed_distro) -> System:
    group = Group(name="cred-serve-grp")
    db.add(group)
    db.flush()
    credential = Credential(name="cred-serve", auth_method="ssh_key", username="root")
    db.add(credential)
    db.flush()
    system = System(
        hostname="cred-serve.example.invalid",
        ip_address="10.40.50.9",
        distro_id=seed_distro.id,
        os_version="22.04",
        status="Active",
        group_id=group.id,
        credentials_id=credential.id,
    )
    db.add(system)
    db.commit()
    return system


def _serve(client, db, host, mirror, requested: str):
    token = MirrorServeCredentialService(db).issue(host_id=host.id, mirror_id=mirror.id)
    return client.get(
        f"/mirrors/{mirror.slug}/serve/{requested}",
        headers={"Authorization": f"Bearer {token.plaintext}"},
    )


@pytest.mark.parametrize(
    "layout,requested",
    layouts.WITHHELD_PATHS + [(layouts.leaves_the_tree, "project/trace/host")],
)
def test_trace_entries_are_not_served(client, db, host, mirror_root, layout, requested):
    mirror = _stored_mirror(db, package_family="deb", distribution="jammy")
    live = mirror_root / mirror.slug / "live"
    live.mkdir(parents=True)
    layout(live)
    stored = (live / requested).resolve()
    before = stored.read_bytes() if stored.is_file() else None

    res = _serve(client, db, host, mirror, requested)

    assert res.status_code == 404
    assert layouts.MARK not in res.text
    # Withheld, not rewritten or removed.
    assert (stored.read_bytes() if stored.is_file() else None) == before


@pytest.mark.parametrize("requested", layouts.RELEASED_PATHS)
def test_files_beside_a_linked_trace_entry_stay_served(
    client, db, host, mirror_root, requested
):
    mirror = _stored_mirror(db, package_family="deb", distribution="jammy")
    live = mirror_root / mirror.slug / "live"
    live.mkdir(parents=True)
    layouts.linked_among_healthy_files(live)

    res = _serve(client, db, host, mirror, requested)

    assert res.status_code == 200
    assert res.content == (live / requested).read_bytes()


@pytest.mark.parametrize(
    "requested", ["project/trace/a/b/host", "project/trace/latest"]
)
def test_clean_trace_files_are_served(client, db, host, mirror_root, requested):
    mirror = _stored_mirror(db, package_family="deb", distribution="jammy")
    live = mirror_root / mirror.slug / "live"
    live.mkdir(parents=True)
    layouts.clean_with_links(live)

    res = _serve(client, db, host, mirror, requested)

    assert res.status_code == 200
    assert res.text == layouts.CLEAN


def _imported_bundle() -> BundleDescriptor:
    run = MirrorRunDescriptor(
        mirror_slug="origin",
        package_family="deb",
        distribution="jammy",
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
        bundle_id="0b9f1c2e-1111-2222-3333-444455556666",
        kind="full",
        parent_bundle_id=None,
        created_at="2026-01-01T00:00:00Z",
        praxis_instance_signing_fingerprint="F",
        profiles=[],
        channels=[],
        mirrors=[run],
    )


def test_content_already_imported_is_held_to_the_serve_and_export_boundary(
    client, db, host, mirror_root, tmp_path, monkeypatch
):
    """Content installed before import applied the trace policy is still on
    disk, so the policy has to hold where it leaves.
    """
    staging = tmp_path / "staging"
    source = staging / "mirrors" / "origin"
    layouts.write(source / "live/project/trace/host", layouts.EXPOSING)
    layouts.write(source / "live/pool/healthy", "healthy neighbour")
    layouts.write(source / "snapshots/1.manifest.json", "{}")
    layouts.write(source / "snapshots/1.manifest.json.sig", "synthetic")
    descriptor = _imported_bundle()

    with monkeypatch.context() as unchecked:
        unchecked.setattr(importer, "tree_has_exposing_trace", lambda root: False)
        (slug,) = ingest_staged_bundle(
            db=db,
            descriptor=descriptor,
            staging_root=staging,
            payload_sha256="0" * 64,
            byte_count=0,
        )
    mirror = db.query(MirrorRepo).filter_by(slug=slug).one()

    withheld = _serve(client, db, host, mirror, "project/trace/host")
    assert withheld.status_code == 404
    assert layouts.MARK not in withheld.text
    assert _serve(client, db, host, mirror, "pool/healthy").status_code == 200

    descriptor.mirrors[0].mirror_slug = slug
    with pytest.raises(PayloadIndexError) as refused:
        plan_payload_members(descriptor)
    assert layouts.MARK not in str(refused.value)
    stored = mirror_paths.live_dir(slug) / "project/trace/host"
    assert stored.read_text() == layouts.EXPOSING
