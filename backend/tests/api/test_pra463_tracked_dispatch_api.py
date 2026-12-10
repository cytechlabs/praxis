"""PRA-463 - reading the outcome of a dispatch whose answer did not arrive.

The success and the refusal of a Grafana update are dispatched through the API
under an operation id and read back from the operation record, which is what the
interface does when its proxy stops waiting.
"""

from __future__ import annotations

import pytest

from app.db.models import PatchUpdateExecutionHost
from app.services import patch_execution_dispatch_service as dispatch
from app.services import tracked_operation_service as tracked
from tests.api.test_pra462_gitlab_applications_api import _grant, _login
from tests.helpers.grafana import (  # noqa: F401; pylint: disable=unused-import
    check_host,
    host_for,
    refusals_in_test_transaction,
    vendor_repository,
)
from tests.helpers.probe_session import (  # noqa: F401; pylint: disable=unused-import
    probes_on_the_fixture_connection,
)
from tests.helpers.third_party import (  # noqa: F401; pylint: disable=unused-import
    cred,
    group,
    make_host,
)
from tests.services.test_pra189_third_party_dispatch import start
from tests.services.test_pra463_grafana_artifacts import (  # noqa: F401; pylint: disable=unused-import
    patched,
    server,
)

NAMED = "0123456789abcdef0123456789abcdef"
AGAIN = "fedcba9876543210fedcba9876543210"


@pytest.fixture(autouse=True)
def no_operations():
    tracked.forget()
    yield
    tracked.forget()


@pytest.fixture
def ready(db, admin_user, server, monkeypatch):
    """A checked and approved Grafana update, running, and the transport the API
    dispatch will use once ``answers`` are chosen."""

    def make(**answers):
        host = server("apt")
        assert check_host(db, host)["state"] == "passed"
        execution = start(db, admin_user, host, "tracked-grafana")
        db.commit()
        transport = host_for(db, host, **answers)
        monkeypatch.setattr(
            dispatch,
            "default_dispatch",
            lambda _db, system, argv: transport(system, argv),
        )
        return host, execution, transport

    return make


def _url(execution):
    return f"/patch/update-executions/{execution.id}/dispatch-next"


def _row(db, execution):
    return db.query(PatchUpdateExecutionHost).filter_by(execution_id=execution.id).one()


def test_a_named_dispatch_is_read_back_and_never_sent_twice(authed_client, db, ready):
    _host, execution, transport = ready()
    url = _url(execution)
    res = authed_client.post(f"{url}?operation_id={NAMED}")
    assert res.status_code == 200, res.text
    got = authed_client.get(f"{url}/operation?operation_id={NAMED}").json()
    assert (got["state"], got["status_code"]) == ("finished", 200)
    assert got["result"] == {
        name: res.json()[name]
        for name in (
            "execution_id",
            "wave_index",
            "dispatched_count",
            "succeeded_count",
            "failed_count",
            "no_pending",
            "pause_reason",
            "finalized_state",
        )
    }
    assert got["result"]["succeeded_count"] == 1
    res = authed_client.post(f"{url}?operation_id={NAMED}")
    assert res.status_code == 409 and "already submitted" in res.json()["detail"]
    assert len(transport.installs) == 1


def test_a_refused_dispatch_is_read_back_and_installs_nothing(authed_client, db, ready):
    _host, execution, transport = ready(files=patched)
    url = _url(execution)
    assert authed_client.post(f"{url}?operation_id={NAMED}").status_code == 200
    got = authed_client.get(f"{url}/operation?operation_id={NAMED}").json()
    assert (got["result"]["succeeded_count"], got["result"]["failed_count"]) == (0, 1)
    row = _row(db, execution)
    assert row.state == "failed" and transport.installs == []
    assert "installed_artifact_unverified" in str(row.error_details)


def test_a_second_named_dispatch_waits_for_the_first(authed_client, db, ready):
    _host, execution, transport = ready()
    url = _url(execution)
    with tracked.operation(("dispatch_next", execution.id), NAMED):
        assert authed_client.get(f"{url}/operation").json()["operation_id"] == NAMED
        res = authed_client.post(f"{url}?operation_id={AGAIN}")
        assert res.status_code == 409 and "already running" in res.json()["detail"]
        assert transport.calls == [] and _row(db, execution).state == "pending"
    assert authed_client.post(f"{url}?operation_id={AGAIN}").status_code == 200
    assert len(transport.installs) == 1


def test_a_dispatch_the_state_refuses_is_read_back_as_that_refusal(
    authed_client, db, ready
):
    _host, execution, transport = ready()
    url = _url(execution)
    paused = authed_client.post(
        f"/patch/update-executions/{execution.id}/pause", json={}
    )
    assert paused.status_code == 200, paused.text
    res = authed_client.post(f"{url}?operation_id={NAMED}")
    assert res.status_code == 422
    got = authed_client.get(f"{url}/operation?operation_id={NAMED}").json()
    assert (got["status_code"], got["detail"]) == (422, res.json()["detail"])
    assert transport.calls == []


def test_dispatch_outcomes_need_the_role_and_scope_that_dispatch_needs(
    client, db, ready, auditor_user, maintainer_user
):
    host, execution, _transport = ready()
    url = f"{_url(execution)}/operation"
    assert client.get(url).status_code == 401
    _grant(db, auditor_user, host)
    _login(client, auditor_user)
    assert client.get(url).status_code == 403
    client.headers.pop("Authorization", None)
    _login(client, maintainer_user)
    assert client.get(url).status_code == 404
    _grant(db, maintainer_user, host)
    assert client.get(url).json()["state"] == "idle"
