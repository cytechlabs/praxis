"""PRA-458: the job export keeps its public ``format`` query parameter.

The handler parameter is named ``export_format`` so it does not shadow the
``format`` built-in; the query name and accepted values are the contract.
"""

from types import SimpleNamespace
from unittest.mock import MagicMock

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from app.api.routes import export as export_routes
from app.core.auth import get_current_user
from app.db.session import get_db


@pytest.fixture
def client():
    app = FastAPI()
    app.include_router(export_routes.router, prefix="/export")
    db = MagicMock()
    db.query.return_value.order_by.return_value.limit.return_value.all.return_value = []
    admin = SimpleNamespace(roles=[SimpleNamespace(name="admin")])
    app.dependency_overrides[get_db] = lambda: db
    app.dependency_overrides[get_current_user] = lambda: admin
    return TestClient(app)


def test_format_query_name_selects_json(client):
    response = client.get("/export/jobs", params={"format": "json"})
    assert response.status_code == 200
    assert response.headers["content-type"].startswith("application/json")
    assert response.json() == []


def test_format_defaults_to_csv(client):
    response = client.get("/export/jobs")
    assert response.status_code == 200
    assert response.headers["content-type"].startswith("text/csv")
    assert response.text.splitlines()[0].startswith("id,job_id,start_time")


def test_other_formats_are_rejected(client):
    assert client.get("/export/jobs", params={"format": "xml"}).status_code == 422
    # The handler's own parameter name is not part of the public API.
    response = client.get("/export/jobs", params={"export_format": "json"})
    assert response.headers["content-type"].startswith("text/csv")
