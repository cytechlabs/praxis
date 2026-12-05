"""PRA-207: patch prioritization migration, both directions.

Runs the real Alembic chain on a throwaway database. The upgrade adds the finding
timeline and review tables with their uniqueness and vocabulary constraints; the
downgrade removes exactly those tables and leaves advisories, applicability and
CVE evidence untouched.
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
PREVIOUS = "vulnerability_enrichment"
CURRENT = "patch_prioritization"
TABLES = {
    "patch_finding_timelines",
    "patch_finding_reviews",
    "patch_finding_review_events",
}


def _alembic(url: str, *args: str) -> None:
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
    assert result.returncode == 0, result.stderr[-2000:]


@pytest.fixture
def scratch_url():
    base = make_url(os.environ["DATABASE_URL"])
    name = f"pra207_mig_{uuid.uuid4().hex[:8]}"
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


def _tables(engine) -> set:
    with engine.connect() as conn:
        return {
            r[0]
            for r in conn.execute(
                text("SELECT table_name FROM information_schema.tables")
            )
        }


def _columns(engine, table: str) -> set:
    with engine.connect() as conn:
        return {
            r[0]
            for r in conn.execute(
                text(
                    "SELECT column_name FROM information_schema.columns"
                    " WHERE table_name = :t"
                ),
                {"t": table},
            )
        }


def test_upgrade_adds_the_tables_and_downgrade_removes_only_those(scratch_url):
    _alembic(scratch_url, "upgrade", PREVIOUS)
    engine = create_engine(scratch_url)
    try:
        assert not TABLES & _tables(engine)
        _alembic(scratch_url, "upgrade", CURRENT)
        assert TABLES <= _tables(engine)
        # Every model table carries the shared id and timestamps.
        for table in TABLES:
            assert {"id", "created_at", "updated_at"} <= _columns(engine, table)
        assert {
            "first_detected_at",
            "episode_started_at",
            "episode_fix_first_available_at",
            "episode_fix_available_version",
            "fix_first_available_at",
            "episode",
            "resolved_at",
        } <= _columns(engine, "patch_finding_timelines")
        assert {"decision", "reason", "evidence_fingerprint"} <= _columns(
            engine, "patch_finding_reviews"
        )
        # Advisory evidence the downgrade must keep exists in both schemas.
        keep = {"patch_advisories", "cve_host_matches", "cisa_kev_entries"}
        assert keep <= _tables(engine)

        _alembic(scratch_url, "downgrade", PREVIOUS)
        assert not TABLES & _tables(engine)
        assert keep <= _tables(engine)

        _alembic(scratch_url, "upgrade", CURRENT)
        assert TABLES <= _tables(engine)
    finally:
        engine.dispose()
