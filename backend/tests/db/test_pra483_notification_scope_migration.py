"""PRA-483: notification host scope migration, both directions.

Runs the real Alembic chain on a throwaway database. Existing rows keep their
content and read state; a row (broadcast or personal) whose event type always concerns a host or the
hosts of an execution is marked host-scoped without a host (never one guessed
from its text); notices and other rows stay as they were. The downgrade drops the new
table and columns and leaves the notifications.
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
PREVIOUS = "reboot_automation"
CURRENT = "notification_host_scope"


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
    name = f"pra483_mig_{uuid.uuid4().hex[:8]}"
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


def _add(conn, ntype: str, *, user_id=None, is_read=False, title="t") -> int:
    return conn.execute(
        text(
            "INSERT INTO notifications (type, title, message, severity, is_read,"
            " user_id, created_at) VALUES (:t, :title, 'm', 'info', :r, :u, now())"
            " RETURNING id"
        ),
        {"t": ntype, "title": title, "r": is_read, "u": user_id},
    ).scalar()


def test_upgrade_and_downgrade_keep_notifications(scratch_url):
    _alembic(scratch_url, "upgrade", PREVIOUS)
    engine = create_engine(scratch_url)
    try:
        with engine.begin() as conn:
            user = conn.execute(
                text(
                    'INSERT INTO "user" (username, email, hashed_password, is_active)'
                    " VALUES ('u483', 'u483@example.test', 'x', true) RETURNING id"
                )
            ).scalar()
            host_bc = _add(conn, "host_key_changed")
            host_read = _add(conn, "system_recovered", is_read=True)
            plain_bc = _add(conn, "maintenance_notice")
            bulk_bc = _add(conn, "bulk_operation_complete")
            host_personal = _add(conn, "host_key_changed", user_id=user)
            ambiguous = _add(conn, "patch.executed")
            rollback = _add(conn, "patch.rollback_started")
            approval_personal = _add(conn, "command_approved", user_id=user)
            job_personal = _add(conn, "job_completed", user_id=user)
            other_personal = _add(conn, "mention", user_id=user)
            approval_patch = _add(conn, "patch_approval_approved", user_id=user)
            cred_bc = _add(conn, "credential_change")

        _alembic(scratch_url, "upgrade", CURRENT)
        assert {"system_id", "host_scoped", "credential_id"} <= _columns(
            engine, "notifications"
        )
        assert {"notification_id", "user_id", "read_at", "id", "created_at"} <= (
            _columns(engine, "notification_reads")
        )
        with engine.connect() as conn:
            rows = {
                r[0]: r[1:]
                for r in conn.execute(
                    text(
                        "SELECT id, host_scoped, system_id, is_read FROM notifications"
                    )
                )
            }
        assert rows[host_bc] == (True, None, False)
        assert rows[host_read] == (True, None, True)
        assert rows[ambiguous] == (True, None, False)
        assert rows[plain_bc] == (False, None, False)
        assert rows[bulk_bc] == (True, None, False)
        assert rows[host_personal] == (True, None, False)
        assert rows[approval_personal] == (True, None, False)
        assert rows[rollback] == (True, None, False)
        assert rows[job_personal] == (True, None, False)
        assert rows[other_personal] == (False, None, False)
        assert rows[approval_patch] == (True, None, False)
        assert rows[cred_bc] == (True, None, False)
        with engine.connect() as conn:
            flagged = {
                r[0]
                for r in conn.execute(
                    text("SELECT id FROM notifications WHERE credential_scoped")
                )
            }
        assert flagged == {cred_bc}

        _alembic(scratch_url, "downgrade", PREVIOUS)
        assert "host_scoped" not in _columns(engine, "notifications")
        assert "system_id" not in _columns(engine, "notifications")
        assert "credential_id" not in _columns(engine, "notifications")
        assert "credential_scoped" not in _columns(engine, "notifications")
        assert _columns(engine, "notification_hosts") == set()
        with engine.connect() as conn:
            assert (
                conn.execute(text("SELECT count(*) FROM notifications")).scalar() == 12
            )
            assert (
                conn.execute(
                    text("SELECT is_read FROM notifications WHERE id = :i"),
                    {"i": host_read},
                ).scalar()
                is True
            )
        assert _columns(engine, "notification_reads") == set()

        _alembic(scratch_url, "upgrade", CURRENT)
    finally:
        engine.dispose()
