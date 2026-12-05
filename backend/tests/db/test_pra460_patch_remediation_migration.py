"""PRA-460: remediation ledger migration, both directions.

Runs the real Alembic chain on a throwaway database. The upgrade adds the rule
and item tables with the active-item uniqueness guarantee; the downgrade removes
exactly those tables and leaves patch plans and findings evidence in place.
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
from sqlalchemy.exc import IntegrityError

BACKEND = Path(__file__).resolve().parents[2]
PREVIOUS = "patch_prioritization"
LEDGER = "patch_remediation"
INTENT = "patch_remediation_intent"
CURRENT = "patch_remediation_fair_scan"
TABLES = {"patch_remediation_rules", "patch_remediation_items"}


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
    name = f"pra460_mig_{uuid.uuid4().hex[:8]}"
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


def _insert_item(conn, system_id: int, status: str) -> None:
    conn.execute(
        text(
            "INSERT INTO patch_remediation_items"
            " (system_id, package_name, status, origin, created_at, updated_at)"
            " VALUES (:s, 'libc6', :st, 'manual', now(), now())"
        ),
        {"s": system_id, "st": status},
    )


def test_upgrade_adds_the_tables_and_downgrade_removes_only_those(scratch_url):
    _alembic(scratch_url, "upgrade", PREVIOUS)
    engine = create_engine(scratch_url)
    try:
        assert not TABLES & _tables(engine)
        _alembic(scratch_url, "upgrade", CURRENT)
        assert TABLES <= _tables(engine)
        for table in TABLES:
            assert {"id", "created_at", "updated_at"} <= _columns(engine, table)
        keep = {"patch_update_plans", "patch_finding_timelines", "patch_advisories"}
        assert keep <= _tables(engine)

        _alembic(scratch_url, "downgrade", PREVIOUS)
        assert not TABLES & _tables(engine)
        assert keep <= _tables(engine)

        _alembic(scratch_url, "upgrade", CURRENT)
        assert TABLES <= _tables(engine)
    finally:
        engine.dispose()


def test_only_one_active_item_exists_per_host_package(scratch_url):
    _alembic(scratch_url, "upgrade", LEDGER)
    engine = create_engine(scratch_url)
    system_id = 1
    try:
        with engine.begin() as conn:
            # The guarantee under test is the partial unique index, not the
            # host row; foreign keys are not enforced for this connection.
            conn.execute(text("SET LOCAL session_replication_role = replica"))
            _insert_item(conn, system_id, "staged")
        with (
            pytest.raises(IntegrityError),
            engine.begin() as conn,
        ):
            conn.execute(text("SET LOCAL session_replication_role = replica"))
            _insert_item(conn, system_id, "in_progress")
        with engine.begin() as conn:
            conn.execute(text("SET LOCAL session_replication_role = replica"))
            # A finished item does not block the next episode, and finished
            # items may repeat as history.
            conn.execute(text("UPDATE patch_remediation_items SET status='failed'"))
            _insert_item(conn, system_id, "staged")
            _insert_item(conn, system_id, "failed")
    finally:
        engine.dispose()


def test_the_mutation_intent_column_is_added_and_removed_alone(scratch_url):
    _alembic(scratch_url, "upgrade", LEDGER)
    engine = create_engine(scratch_url)
    try:
        hosts = "patch_update_execution_hosts"
        assert "mutation_intent" not in _columns(engine, hosts)
        _alembic(scratch_url, "upgrade", INTENT)
        assert "mutation_intent" in _columns(engine, hosts)
        _alembic(scratch_url, "downgrade", LEDGER)
        assert "mutation_intent" not in _columns(engine, hosts)
        assert TABLES <= _tables(engine)  # the ledger itself is untouched
    finally:
        engine.dispose()


def test_the_scan_marker_column_is_added_and_removed_alone(scratch_url):
    _alembic(scratch_url, "upgrade", INTENT)
    engine = create_engine(scratch_url)
    try:
        items = "patch_remediation_items"
        assert "reconcile_checked_at" not in _columns(engine, items)
        _alembic(scratch_url, "upgrade", CURRENT)
        assert "reconcile_checked_at" in _columns(engine, items)
        _alembic(scratch_url, "downgrade", INTENT)
        assert "reconcile_checked_at" not in _columns(engine, items)
        assert "mutation_intent" in _columns(engine, "patch_update_execution_hosts")
        assert TABLES <= _tables(engine)
    finally:
        engine.dispose()
