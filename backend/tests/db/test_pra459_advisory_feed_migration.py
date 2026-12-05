"""PRA-459: advisory feed sync migration, both directions, with operator data.

Runs the real Alembic chain on a throwaway database. Legacy advisories (as an
operator would already hold from manual import) are seeded at the previous
revision; the upgrade must keep them, classify their fixed-package targets, and
leave existing host applicability untouched. The downgrade must restore the
previous constraint and drop only what the previous schema cannot represent
(feed-owned advisories), keeping operator imports.
"""

from __future__ import annotations

import os
import subprocess
import sys
import uuid
from pathlib import Path

import pytest
from sqlalchemy import create_engine, text
from sqlalchemy.engine import make_url

BACKEND = Path(__file__).resolve().parents[2]
PREVIOUS = "system_apt_metadata_freshness"
CURRENT = "advisory_feed_sync"


def _alembic(url: str, *args: str, check: bool = True) -> subprocess.CompletedProcess:
    env = {**os.environ, "DATABASE_URL": url}
    result = subprocess.run(
        [sys.executable, "-m", "alembic", *args],
        cwd=BACKEND,
        env=env,
        capture_output=True,
        text=True,
        timeout=600,
        check=False,
    )
    if check:
        assert result.returncode == 0, result.stderr[-2000:]
    return result


@pytest.fixture
def scratch_url():
    base = make_url(os.environ["DATABASE_URL"])
    name = f"pra459_mig_{uuid.uuid4().hex[:8]}"
    admin = create_engine(base.set(database="postgres"), isolation_level="AUTOCOMMIT")
    with admin.connect() as conn:
        conn.execute(text(f'CREATE DATABASE "{name}"'))
    url = base.set(database=name).render_as_string(hide_password=False)
    try:
        yield url
    finally:
        with admin.connect() as conn:
            conn.execute(text(f'DROP DATABASE IF EXISTS "{name}" WITH (FORCE)'))
        admin.dispose()


def _seed_previous_schema(url: str) -> None:
    engine = create_engine(url)
    with engine.begin() as conn:
        conn.execute(
            text(
                "INSERT INTO patch_advisories (source_kind, source_advisory_id, advisory_class,"
                " severity, title, distro_family, digest, created_at, updated_at) VALUES"
                " ('ubuntu_usn','USN-1-1','security','high','legacy fix','debian','d1',now(),now()),"
                " ('ubuntu_usn','USN-2-1','security','high','legacy no fix','debian','d2',now(),now())"
            )
        )
        conn.execute(
            text(
                "INSERT INTO patch_advisory_fixed_packages (advisory_id, distro_id,"
                " distro_release, package_name, fixed_version, created_at, updated_at)"
                " SELECT id, 'ubuntu', 'noble', 'openssl',"
                " CASE WHEN source_advisory_id='USN-1-1' THEN '3.0.13-0ubuntu3.1' END,"
                " now(), now() FROM patch_advisories"
            )
        )
    engine.dispose()


def _columns(engine, table: str) -> set:
    with engine.connect() as conn:
        return {
            r[0]
            for r in conn.execute(
                text(
                    "SELECT column_name FROM information_schema.columns "
                    "WHERE table_name = :t"
                ),
                {"t": table},
            )
        }


def _insert_feed_advisory(conn, advisory_id: str = "CVE-2024-1") -> None:
    conn.execute(
        text(
            "INSERT INTO patch_advisories (source_kind, source_advisory_id, advisory_class,"
            " severity, title, distro_family, digest, origin, source_revision, created_at, updated_at)"
            " VALUES ('debian_security', :id, 'security','high','feed','debian','d3','feed','etag',now(),now())"
        ),
        {"id": advisory_id},
    )
    conn.execute(
        text(
            "INSERT INTO patch_advisory_fixed_packages (advisory_id, distro_id, distro_release,"
            " package_name, fixed_version, package_kind, vendor_state, created_at, updated_at)"
            " SELECT id,'debian','bookworm','glibc','2.36-9+deb12u6','source','fixed',now(),now()"
            " FROM patch_advisories WHERE source_advisory_id = :id"
        ),
        {"id": advisory_id},
    )


def _insert_manual_target(conn, advisory_id: str, **cols) -> None:
    values = {
        "package_kind": "binary",
        "arch": "",
        "module": "",
        "vendor_state": "fixed",
        **cols,
    }
    conn.execute(
        text(
            "INSERT INTO patch_advisory_fixed_packages (advisory_id, distro_id, distro_release,"
            " package_name, fixed_version, package_kind, arch, module, vendor_state,"
            " created_at, updated_at) SELECT id,'rhel','9.4','mutt','5:2.2.6-2.el9',"
            ":package_kind,:arch,:module,:vendor_state,now(),now()"
            " FROM patch_advisories WHERE source_advisory_id = :id"
        ),
        {"id": advisory_id, **values},
    )


def _snapshot(url: str) -> dict:
    engine = create_engine(url)
    try:
        with engine.connect() as conn:
            return {
                "revision": conn.execute(
                    text("SELECT version_num FROM alembic_version")
                ).scalar(),
                "advisories": conn.execute(
                    text("SELECT count(*) FROM patch_advisories")
                ).scalar(),
                "targets": conn.execute(
                    text("SELECT count(*) FROM patch_advisory_fixed_packages")
                ).scalar(),
            }
    finally:
        engine.dispose()


def test_upgrade_preserves_and_classifies_legacy_rows_then_downgrade_round_trips(
    scratch_url,
):
    _alembic(scratch_url, "upgrade", PREVIOUS)
    _seed_previous_schema(scratch_url)

    _alembic(scratch_url, "upgrade", CURRENT)
    engine = create_engine(scratch_url)
    try:
        with engine.begin() as conn:
            adv = {
                r.source_advisory_id: r
                for r in conn.execute(
                    text(
                        "SELECT source_advisory_id, origin, source_revision, withdrawn_at FROM patch_advisories"
                    )
                )
            }
            assert {k: v.origin for k, v in adv.items()} == {
                "USN-1-1": "manual",
                "USN-2-1": "manual",
            }
            assert all(
                v.withdrawn_at is None and v.source_revision is None
                for v in adv.values()
            )
            targets = {
                r.source_advisory_id: r
                for r in conn.execute(
                    text(
                        "SELECT a.source_advisory_id, f.vendor_state, f.package_kind, f.arch,"
                        " f.module, f.fixed_version FROM patch_advisory_fixed_packages f"
                        " JOIN patch_advisories a ON a.id = f.advisory_id"
                    )
                )
            }
            # A target with no fix was already treated as affected; it now says so.
            assert targets["USN-1-1"].vendor_state == "fixed"
            assert targets["USN-2-1"].vendor_state == "affected"
            assert targets["USN-2-1"].fixed_version is None
            assert all(
                t.package_kind == "binary" and t.arch == "" and t.module == ""
                for t in targets.values()
            )
            assert {
                "update_listing_state",
                "update_listing_observed_at",
                "update_listing_checked_at",
            } <= _columns(engine, "systems")
            assert {
                "epoch",
                "architecture",
                "source_name",
                "source_version",
            } <= _columns(engine, "packages")
            assert {
                "available_epoch",
                "available_arch",
                "observed_at",
                "listing_state",
                "source",
            } <= _columns(engine, "package_updates")
            assert {"evidence", "advisory_revision", "package_arch"} <= _columns(
                engine, "patch_advisory_host_applicability"
            )
            assert "enabled_at" in _columns(engine, "patch_advisory_feed_sources")
            assert (
                conn.execute(
                    text("SELECT count(*) FROM patch_advisory_feed_sources")
                ).scalar()
                == 0
            )
            # Feed-owned data is the only thing the downgrade may drop.
            _insert_feed_advisory(conn)
    finally:
        engine.dispose()

    _alembic(scratch_url, "downgrade", PREVIOUS)
    engine = create_engine(scratch_url)
    try:
        with engine.connect() as conn:
            ids = {
                r[0]
                for r in conn.execute(
                    text("SELECT source_advisory_id FROM patch_advisories")
                )
            }
            # Feed advisories are re-created by the next sync; operator imports survive.
            assert ids == {"USN-1-1", "USN-2-1"}
            assert not {"origin", "withdrawn_at", "source_revision"} & _columns(
                engine, "patch_advisories"
            )
            assert not {
                "package_kind",
                "arch",
                "module",
                "vendor_state",
                "evidence",
            } & _columns(engine, "patch_advisory_fixed_packages")
            assert not {"epoch", "source_name"} & _columns(engine, "packages")
            assert not {"available_epoch", "listing_state"} & _columns(
                engine, "package_updates"
            )
            assert "package_arch" not in _columns(
                engine, "patch_advisory_host_applicability"
            )
            assert "update_listing_state" not in _columns(engine, "systems")
            tables = {
                r[0]
                for r in conn.execute(
                    text(
                        "SELECT table_name FROM information_schema.tables WHERE table_schema='public'"
                    )
                )
            }
            assert (
                not {
                    "patch_advisory_feed_sources",
                    "patch_advisory_feed_runs",
                    "patch_advisory_recompute_queue",
                    "patch_advisory_host_assessments",
                }
                & tables
            )
            # The previous per-target uniqueness is back.
            dup = conn.execute(
                text(
                    "SELECT count(*) FROM pg_constraint WHERE conname = 'uq_patch_advisory_fixed_packages_target'"
                )
            ).scalar()
            assert dup == 1
            assert (
                conn.execute(
                    text("SELECT count(*) FROM patch_advisory_fixed_packages")
                ).scalar()
                == 2
            )
    finally:
        engine.dispose()

    _alembic(scratch_url, "upgrade", "head")  # and forward again from the downgrade


@pytest.mark.parametrize(
    "columns",
    [
        {"arch": "x86_64"},
        {"module": "mutt:3"},
        {"package_kind": "source"},
        {"vendor_state": "not_affected"},
    ],
)
def test_downgrade_refuses_before_changing_anything_when_manual_data_would_be_lost(
    scratch_url, columns
):
    _alembic(scratch_url, "upgrade", CURRENT)
    engine = create_engine(scratch_url)
    with engine.begin() as conn:
        _insert_feed_advisory(conn)  # feed data must not be touched by a refusal either
        conn.execute(
            text(
                "INSERT INTO patch_advisories (source_kind, source_advisory_id, advisory_class,"
                " severity, title, distro_family, digest, origin, created_at, updated_at)"
                " VALUES ('redhat_updateinfo','RHSA-2024:2290','security','high','imported',"
                "'rhel','d9','manual',now(),now())"
            )
        )
        _insert_manual_target(conn, "RHSA-2024:2290", **columns)
    engine.dispose()
    before = _snapshot(scratch_url)

    result = _alembic(scratch_url, "downgrade", PREVIOUS, check=False)

    assert result.returncode != 0
    assert "Downgrade refused" in result.stderr
    assert "redhat_updateinfo/RHSA-2024:2290" in result.stderr  # names what blocks it
    assert "Nothing was changed" in result.stderr
    assert "Export them" in result.stderr  # actionable guidance
    assert _snapshot(scratch_url) == before  # revision, advisories and targets intact


def test_downgrade_proceeds_once_the_blocking_records_are_removed_deliberately(
    scratch_url,
):
    _alembic(scratch_url, "upgrade", CURRENT)
    engine = create_engine(scratch_url)
    with engine.begin() as conn:
        conn.execute(
            text(
                "INSERT INTO patch_advisories (source_kind, source_advisory_id, advisory_class,"
                " severity, title, distro_family, digest, origin, created_at, updated_at)"
                " VALUES ('redhat_updateinfo','RHSA-2024:2290','security','high','imported',"
                "'rhel','d9','manual',now(),now())"
            )
        )
        _insert_manual_target(conn, "RHSA-2024:2290", arch="x86_64")
    assert _alembic(scratch_url, "downgrade", PREVIOUS, check=False).returncode != 0
    with engine.begin() as conn:  # the operator exports, then removes it on purpose
        conn.execute(
            text(
                "DELETE FROM patch_advisories WHERE source_advisory_id='RHSA-2024:2290'"
            )
        )
    engine.dispose()
    _alembic(scratch_url, "downgrade", PREVIOUS)


def test_one_running_refresh_per_source_is_enforced_by_the_database(db):
    from datetime import datetime

    from sqlalchemy.exc import IntegrityError

    from app.db.models import PatchAdvisoryFeedRun, PatchAdvisoryFeedSource

    source = PatchAdvisoryFeedSource(source_kind="debian_security")
    db.add(source)
    db.flush()
    now = datetime.utcnow()
    db.add(
        PatchAdvisoryFeedRun(
            source_id=source.id, trigger="manual", status="running", started_at=now
        )
    )
    db.flush()
    # A finished run alongside the running one is fine.
    db.add(
        PatchAdvisoryFeedRun(
            source_id=source.id, trigger="manual", status="failed", started_at=now
        )
    )
    db.flush()
    db.add(
        PatchAdvisoryFeedRun(
            source_id=source.id, trigger="scheduled", status="running", started_at=now
        )
    )
    with pytest.raises(IntegrityError):
        db.flush()
    db.rollback()


@pytest.mark.parametrize(
    "values",
    [
        {"interval_hours": 0},
        {"interval_hours": 169},
        {"freshness_state": "weird"},
    ],
)
def test_feed_source_constraints(db, values):
    from sqlalchemy.exc import IntegrityError

    from app.db.models import PatchAdvisoryFeedSource

    db.add(PatchAdvisoryFeedSource(source_kind="ubuntu_usn", **values))
    with pytest.raises(IntegrityError):
        db.flush()
    db.rollback()
