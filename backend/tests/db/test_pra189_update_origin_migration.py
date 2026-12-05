"""PRA-189: update origin migration, both directions, with operator data.

Runs the real Alembic chain on a throwaway database. A candidate row written at
the previous revision must survive the upgrade with its origin unknown, the new
table must enforce its vocabulary and uniqueness, and the downgrade must drop
only what the previous schema cannot hold.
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
PREVIOUS = "advisory_feed_sync"
CURRENT = "update_origin_trust"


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
    name = f"pra189_mig_{uuid.uuid4().hex[:8]}"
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


def _columns(engine, table):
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


def _seed_candidate(engine):
    with engine.begin() as conn:
        conn.execute(
            text(
                "INSERT INTO distros (name, version, release_date, end_of_life_date, created_at, updated_at) VALUES ('Ubuntu','22.04','2022-04-21','2027-04-21',now(),now())"
            )
        )
        conn.execute(
            text(
                "INSERT INTO groups (name, description, created_at, updated_at) "
                "VALUES ('g', 'g', now(), now())"
            )
        )
        conn.execute(
            text(
                "INSERT INTO credentials (name, auth_method, username, vault_path, created_at, updated_at) "
                "VALUES ('c', 'password', 'root', 'x', now(), now())"
            )
        )
        conn.execute(
            text(
                "INSERT INTO systems (hostname, ip_address, distro_id, group_id, credentials_id, os_version, status, created_at, updated_at) "
                "SELECT 'h', '10.9.9.9', d.id, g.id, c.id, '22.04', 'Active', now(), now() "
                "FROM distros d, groups g, credentials c LIMIT 1"
            )
        )
        conn.execute(
            text(
                "INSERT INTO packages (system_id, name, installed_version, created_at, updated_at, is_held) "
                "SELECT id, 'gitlab-ce', '17.5.1', now(), now(), false FROM systems LIMIT 1"
            )
        )
        conn.execute(
            text(
                "INSERT INTO package_updates (package_id, system_id, available_version, update_type, discovered_on, created_at, updated_at) "
                "SELECT p.id, p.system_id, '17.5.4', 'normal', now(), now(), now() FROM packages p"
            )
        )


def test_upgrade_keeps_candidates_and_downgrade_drops_only_new_data(scratch_url):
    _alembic(scratch_url, "upgrade", PREVIOUS)
    engine = create_engine(scratch_url)
    try:
        assert "origin_repo" not in _columns(engine, "package_updates")
        _seed_candidate(engine)

        _alembic(scratch_url, "upgrade", CURRENT)
        cols = _columns(engine, "package_updates")
        assert {"origin_repo", "origin_channel", "origin_priority"} <= cols
        with engine.connect() as conn:
            row = conn.execute(
                text(
                    "SELECT available_version, origin_repo, origin_channel, origin_priority "
                    "FROM package_updates"
                )
            ).one()
        assert tuple(row) == ("17.5.4", None, None, None)

        insert = text(
            "INSERT INTO update_origin_trusts (label, package_manager, origin, enabled, created_at, updated_at) "
            "VALUES ('a', :m, :o, true, now(), now())"
        )
        with engine.begin() as conn:
            conn.execute(insert, {"m": "apt", "o": "https://apt.example.com"})
        with (
            pytest.raises(IntegrityError),
            engine.begin() as conn,
        ):
            conn.execute(insert, {"m": "apt", "o": "https://apt.example.com"})
        with (
            pytest.raises(IntegrityError),
            engine.begin() as conn,
        ):
            conn.execute(insert, {"m": "zypper", "o": "x"})

        _alembic(scratch_url, "downgrade", PREVIOUS)
        assert "origin_repo" not in _columns(engine, "package_updates")
        with engine.connect() as conn:
            assert (
                conn.execute(text("SELECT count(*) FROM package_updates")).scalar() == 1
            )
            assert not conn.execute(
                text("SELECT to_regclass('update_origin_trusts')")
            ).scalar()
        _alembic(scratch_url, "upgrade", "head")
    finally:
        engine.dispose()
