"""Fixture support for tests that dispatch hosts seeded through the ``db`` fixture.

The candidate probes of a dispatch run on a session of their own so that what the
SSH service commits cannot persist a held claim. The ``db`` fixture's rows are
uncommitted and live in one outer transaction on one connection, so that session
joins the fixture's connection in a savepoint: it sees the rows, and closing it
leaves the fixture transaction alone. Isolation from a held claim is proven on
real connections in tests/services/test_pra481_isolated_dispatch.py.
"""

import pytest
from sqlalchemy.orm import Session

from app.services import patch_execution_dispatch_service as dispatch


@pytest.fixture(autouse=True)
def probes_on_the_fixture_connection(monkeypatch, db):
    monkeypatch.setattr(
        dispatch,
        "_isolated_session",
        lambda held: Session(
            bind=held.get_bind(), join_transaction_mode="create_savepoint"
        ),
    )
