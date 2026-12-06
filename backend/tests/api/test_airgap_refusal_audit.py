"""Refused airgap import and export requests are audited, without their input.

Each case drives the real route, rolls the request's transaction back, and then
reads the event from a separate connection and from what a sink was sent. The
actor and the sink are committed, as they are in a running deployment, because
the audit event is written on its own session.
"""

from __future__ import annotations

import io
import json
import tarfile
import uuid
from datetime import datetime

import pytest

from app.api.routes import airgap as airgap_routes
from app.db.access_models import AuditEvent, AuditSink, AuditSinkDelivery
from app.db.models import AirgapBundle, AirgapImport, User
from app.db.session import SessionLocal
from app.services import audit_event_service
from app.services.airgap import importer as importer_module
from app.services.airgap.refusal_audit import refusal_event
from app.services.airgap.schema import (
    BUNDLE_SCHEMA_VERSION,
    BundleDescriptor,
    MirrorRunDescriptor,
    serialize_descriptor,
)

# The export route needs a signing key before it plans.
from tests.api.test_pra160_airgap_exports_routes import (  # noqa: F401; pylint: disable=unused-import
    patch_gpg,
)

# Lower case and slug-shaped, so request validation lets it reach the planner.
SENTINEL = "sentinel-do-not-record"
BUNDLE_ID = "11111111-2222-4333-8444-555555555555"
PARENT_ID = "99999999-2222-4333-8444-555555555555"


@pytest.fixture
def audit_capture(test_engine, monkeypatch):
    """Commit an actor and a sink; collect what is stored and forwarded."""
    forwarded = []
    monkeypatch.setitem(
        audit_event_service._TRANSPORTS,
        "http",
        lambda _sink, payload: forwarded.append(payload),
    )
    with SessionLocal() as own:
        name = f"refusal-audit-{uuid.uuid4().hex[:8]}"
        actor = User(username=name, email=f"{name}@example.com", hashed_password="x")
        sink = AuditSink(name=name, kind="http", target="https://sink.invalid")
        own.add_all([actor, sink])
        own.commit()
        actor_id, sink_id = actor.id, sink.id
    monkeypatch.setattr(airgap_routes, "_actor_id", lambda _user: actor_id)

    def events():
        with SessionLocal() as fresh:
            rows = (
                fresh.query(AuditEvent)
                .filter(AuditEvent.actor_user_id == actor_id)
                .order_by(AuditEvent.id)
                .all()
            )
            return [
                {c.name: getattr(row, c.name) for c in AuditEvent.__table__.columns}
                for row in rows
            ]

    yield actor_id, events, forwarded

    with SessionLocal() as own:
        own.query(AuditSinkDelivery).filter(
            AuditSinkDelivery.sink_id == sink_id
        ).delete()
        own.query(AuditEvent).filter(AuditEvent.actor_user_id == actor_id).delete()
        own.query(AuditSink).filter(AuditSink.id == sink_id).delete()
        own.query(User).filter(User.id == actor_id).delete()
        own.commit()


@pytest.fixture
def staging(tmp_path, monkeypatch):
    root = tmp_path / f"staging-{SENTINEL}"
    root.mkdir()
    monkeypatch.setenv("PRAXIS_AIRGAP_IMPORT_STAGING", str(root))
    monkeypatch.setenv("PRAXIS_MIRROR_ROOT", str(tmp_path / "mirrors"))
    return root


def _bundle(directory, **overrides):
    fields = {
        "bundle_version": BUNDLE_SCHEMA_VERSION,
        "bundle_id": BUNDLE_ID,
        "kind": "full",
        "parent_bundle_id": None,
        "created_at": "2026-01-01T00:00:00Z",
        "praxis_instance_signing_fingerprint": SENTINEL,
        "profiles": [],
        "channels": [],
        "mirrors": [],
        **overrides,
    }
    path = directory / f"{SENTINEL}.tar"
    with tarfile.open(path, "w") as tar:
        for name, body in (
            ("bundle.json", serialize_descriptor(BundleDescriptor(**fields))),
            ("bundle.json.sig", SENTINEL.encode()),
        ):
            info = tarfile.TarInfo(name)
            info.size = len(body)
            tar.addfile(info, io.BytesIO(body))
    return path


def _existing_import(db, status, kind="full"):
    db.add(
        AirgapImport(
            bundle_id=BUNDLE_ID,
            kind=kind,
            status=status,
            path=SENTINEL,
            target_mirror_slugs=[],
            started_at=datetime.utcnow(),
        )
    )
    db.commit()


def _bad_slug_mirror():
    return MirrorRunDescriptor(
        mirror_slug=f"Bad {SENTINEL}",
        package_family="deb",
        distribution="jammy",
        components=["main"],
        architectures=["amd64"],
        byte_count=None,
        package_count=None,
        run_id=1,
        manifest_sha256="a" * 64,
        manifest_path=SENTINEL,
        signing_key_fingerprints=[],
        signing_keys_armored=[],
    )


# name -> (reason_code, outcome, http status, recorded bundle id)
IMPORT_CASES = {
    "missing_file": ("tar_file_missing", "denied", 422, None),
    "outside_staging": ("tar_path_outside_staging", "denied", 422, None),
    "corrupt": ("tar_corrupt", "denied", 422, None),
    "io_error": ("tar_io_error", "failure", 422, None),
    "no_descriptor": ("bundle_descriptor_missing", "denied", 422, None),
    "version": ("unsupported_bundle_version", "denied", 422, None),
    "malformed": ("descriptor_malformed", "denied", 422, None),
    "bad_bundle_id": ("bundle_id_not_uuid", "denied", 422, None),
    "bad_slug": ("mirror_slug_invalid", "denied", 422, BUNDLE_ID),
    "already_imported": ("bundle_already_imported", "denied", 409, BUNDLE_ID),
    "force_completed": (
        "force_refused_on_completed_import",
        "denied",
        409,
        BUNDLE_ID,
    ),
    "in_progress": ("import_in_progress", "denied", 409, BUNDLE_ID),
    "kind_mismatch": ("force_reuse_kind_mismatch", "denied", 409, BUNDLE_ID),
}


def _arrange_import(case, db, staging, tmp_path, monkeypatch):
    request = {"force": False}
    if case == "missing_file":
        path = staging / f"{SENTINEL}-absent.tar"
    elif case == "outside_staging":
        path = _bundle(tmp_path)
    elif case in ("corrupt", "no_descriptor"):
        path = staging / f"{SENTINEL}.tar"
        if case == "corrupt":
            path.write_bytes(SENTINEL.encode() * 100)
        else:
            with tarfile.open(path, "w"):
                pass
    elif case == "version":
        path = _bundle(staging, bundle_version=SENTINEL)
    elif case == "malformed":
        path = _bundle(staging)

        def broken(_body):
            raise KeyError(SENTINEL)

        monkeypatch.setattr(importer_module, "deserialize_descriptor", broken)
    elif case == "io_error":
        path = _bundle(staging)

        def unreadable(_path):
            raise OSError(SENTINEL)

        monkeypatch.setattr(importer_module, "_read_descriptor_pair", unreadable)
    elif case == "bad_bundle_id":
        path = _bundle(staging, bundle_id=SENTINEL)
    elif case == "bad_slug":
        path = _bundle(staging, mirrors=[_bad_slug_mirror()])
    else:
        path = _bundle(staging)
        status = "verifying" if case == "in_progress" else "ok"
        kind = "delta" if case == "kind_mismatch" else "full"
        if case == "kind_mismatch":
            status = "failed"
        _existing_import(db, status, kind)
        request["force"] = case in ("force_completed", "kind_mismatch")
    return {"path": str(path), **request}


def _assert_one_event(
    audit_capture, db, *, action, outcome, target_kind, context
) -> dict:
    actor_id, events, forwarded = audit_capture

    # Discard everything the request's transaction held.
    db.close()
    db.bind.get_transaction().rollback()
    with SessionLocal() as fresh:
        assert fresh.query(AirgapImport).filter_by(bundle_id=BUNDLE_ID).count() == 0

    (stored,) = events()
    assert stored["action"] == action
    assert stored["outcome"] == outcome
    assert stored["schema_version"] == 1
    assert stored["actor_user_id"] == actor_id
    assert stored["target_kind"] == target_kind
    assert json.loads(stored["context_json"]) == context

    audit_event_service.run_delivery_sweep(batch=1000)
    (sent,) = [p for p in forwarded if stored["event_uuid"] in p]
    assert json.loads(sent)["context"] == context
    assert json.loads(sent)["outcome"] == outcome

    assert SENTINEL not in repr(stored).lower()
    assert SENTINEL not in sent.lower()
    return stored


@pytest.mark.parametrize("case", list(IMPORT_CASES))
def test_refused_import_is_audited_once(
    case, authed_client, db, audit_capture, staging, tmp_path, monkeypatch
):
    reason_code, outcome, status_code, bundle_id = IMPORT_CASES[case]
    request = _arrange_import(case, db, staging, tmp_path, monkeypatch)

    response = authed_client.post("/airgap/imports", json=request)

    assert response.status_code == status_code, response.text
    context = {"reason_code": reason_code}
    if bundle_id:
        context["bundle_id"] = bundle_id
    stored = _assert_one_event(
        audit_capture,
        db,
        action="airgap_import.refused",
        outcome=outcome,
        target_kind="airgap_import_request",
        context=context,
    )
    assert len(stored["target_id"]) == 32


def _delta_parent_with_unreadable_descriptor(db, tmp_path):
    descriptor = tmp_path / f"{SENTINEL}.json"
    descriptor.write_text(SENTINEL)
    db.add(
        AirgapBundle(
            bundle_id=PARENT_ID,
            kind="full",
            status="ok",
            bundle_descriptor_path=str(descriptor),
            request_payload="{}",
            started_at=datetime.utcnow(),
        )
    )
    db.commit()


# name -> (response code, reason_code, outcome, recorded parent id)
EXPORT_CASES = {
    "unknown_profile": ("unknown_profile", "unknown_profile", "denied", None),
    "unchecked_parent": (
        "delta_parent_missing",
        "delta_parent_missing",
        "denied",
        None,
    ),
    "missing_parent": (
        "delta_parent_missing",
        "delta_parent_missing",
        "denied",
        PARENT_ID,
    ),
    "unreadable_parent": (
        "delta_parent_not_ok",
        "descriptor_unreadable",
        "failure",
        PARENT_ID,
    ),
}


@pytest.mark.parametrize("case", list(EXPORT_CASES))
def test_refused_export_is_audited_once(
    case,
    authed_client,
    db,
    audit_capture,
    mock_vault,
    patch_gpg,  # noqa: F811
    tmp_path,
):
    code, reason_code, outcome, parent_id = EXPORT_CASES[case]
    body = {"profile_slugs": [SENTINEL], "snapshot_selector": {"base": "latest"}}
    if case != "unknown_profile":
        body["kind"] = "delta"
        body["parent_bundle_id"] = SENTINEL if case == "unchecked_parent" else PARENT_ID
    if case == "unreadable_parent":
        _delta_parent_with_unreadable_descriptor(db, tmp_path)

    response = authed_client.post("/airgap/exports", json=body)

    assert response.status_code == 422, response.text
    assert response.json()["code"] == code
    context = {"reason_code": reason_code}
    if parent_id:
        context["parent_bundle_id"] = parent_id
    stored = _assert_one_event(
        audit_capture,
        db,
        action="airgap_export.refused",
        outcome=outcome,
        target_kind="airgap_export_request",
        context=context,
    )
    assert len(stored["target_id"]) == 32


@pytest.mark.parametrize(
    "value", [f"{BUNDLE_ID}\n", BUNDLE_ID.upper() + "A", SENTINEL, 7, None]
)
def test_only_known_reasons_and_bundle_ids_are_kept(value):
    event = refusal_event(
        action="airgap_import.refused",
        target_kind="airgap_import_request",
        actor_user_id=None,
        code="bundle_already_imported",
        refusal_context={"reason": SENTINEL, "bundle_id": value, "path": SENTINEL},
        identifier="bundle_id",
    )
    assert event["context"] == {"reason_code": "bundle_already_imported"}
    assert SENTINEL not in repr(event)
