"""PRA-449: ``tunnel_handler`` lifecycle contract.

These tests drive ``tunnel_handler`` in-process with a scripted websocket so
each stage of the tunnel lifecycle can be pinned on its own: peer
authentication, the hello/welcome handshake, registration and replacement, and
teardown ordering. They assert the observable contract (close codes, audit
events, registry and manager calls, and the order they happen in), so the
handler can be restructured without changing what a peer or the audit trail
sees.
"""

from __future__ import annotations

import asyncio
import json
from datetime import datetime, timedelta

import pytest
from websockets.exceptions import ConnectionClosed, ConnectionClosedOK

from app.broker import handlers
from app.broker.audit import (
    TUNNEL_CONNECTED,
    TUNNEL_DISCONNECTED,
    TUNNEL_REJECTED,
    TUNNEL_REPLACED,
)
from app.broker.handlers import REJECT_NOT_ACTIVE, BrokerRejection, tunnel_handler
from app.broker.protocol import SERVER_CAPABILITIES
from app.broker.registry import AgentRegistry
from app.broker.tls import PeerCertError, PeerIdentity, format_fingerprint_for_wire

FINGERPRINT = "ab" * 32
SYSTEM_ID = 4949


def _closed() -> ConnectionClosedOK:
    return ConnectionClosedOK(None, None)


def _identity(system_id: int = SYSTEM_ID) -> PeerIdentity:
    return PeerIdentity(
        system_id=system_id,
        serial_hex="0a0b",
        fingerprint_sha256=FINGERPRINT,
        not_after=datetime.utcnow() + timedelta(hours=1),
        subject_cn=f"agent-{system_id}",
    )


def _hello(**overrides) -> str:
    msg = {
        "type": "hello",
        "protocol_version": 1,
        "agent_version": "9.9.9",
        "capabilities": list(SERVER_CAPABILITIES) + ["not-a-real-capability"],
        "cert_fingerprint": format_fingerprint_for_wire(FINGERPRINT),
    }
    msg.update(overrides)
    return json.dumps(msg)


class _Log:
    """One ordered record of everything the handler does to its collaborators."""

    def __init__(self) -> None:
        self.entries: list[tuple] = []

    def add(self, *entry) -> None:
        self.entries.append(entry)

    def kinds(self) -> list[str]:
        return [e[0] for e in self.entries]

    def of(self, kind: str) -> list[tuple]:
        return [e for e in self.entries if e[0] == kind]

    def audit_actions(self) -> list[str]:
        return [e[1] for e in self.of("audit")]


class _FakeWs:
    """Scripted websocket. ``recv`` serves queued messages; a queued exception
    is raised instead. Closing the socket makes a pending ``recv`` raise, as a
    real one does."""

    def __init__(
        self,
        log: _Log,
        name: str,
        *,
        inbound=(),
        path: str = "/agent/tunnel",
        send_error: Exception | None = None,
        close_error: Exception | None = None,
    ) -> None:
        self.log = log
        self.name = name
        self.path = path
        self.remote_address = ("127.0.0.1", 1)
        self.closed = False
        self.sent: list[dict] = []
        self._inbound: asyncio.Queue = asyncio.Queue()
        self._send_error = send_error
        self._close_error = close_error
        for item in inbound:
            self._inbound.put_nowait(item)

    def feed(self, item) -> None:
        self._inbound.put_nowait(item)

    async def recv(self):
        item = await self._inbound.get()
        if isinstance(item, ConnectionClosed):
            self.closed = True
        if isinstance(item, Exception):
            raise item
        return item

    async def send(self, payload: str) -> None:
        if self._send_error is not None:
            raise self._send_error
        self.sent.append(json.loads(payload))

    async def close(self, code: int = 1000, reason: str = "") -> None:
        self.log.add("ws.close", self.name, code, reason)
        self.closed = True
        self._inbound.put_nowait(_closed())
        if self._close_error is not None:
            raise self._close_error


class _LoggingRegistry(AgentRegistry):
    def __init__(self, log: _Log) -> None:
        super().__init__()
        self._log = log

    async def register(self, entry):
        self._log.add("register", entry.tunnel_session_id)
        return await super().register(entry)

    async def unregister(self, system_id, tunnel_session_id):
        self._log.add("unregister", tunnel_session_id)
        return await super().unregister(system_id, tunnel_session_id)


class _FakeManager:
    def __init__(self, log: _Log) -> None:
        self._log = log

    async def terminalize_for_session(self, tunnel_session_id, *, reason):
        self._log.add("terminalize", tunnel_session_id, reason)
        return []

    async def authorize_tunnel(self, _entry):
        return None


@pytest.fixture
def log() -> _Log:
    return _Log()


@pytest.fixture
def audit(log):
    def _emit(**kwargs):
        log.add("audit", kwargs["action"], kwargs)

    return _emit


@pytest.fixture
def registry(log):
    return _LoggingRegistry(log)


@pytest.fixture
def manager(log):
    return _FakeManager(log)


@pytest.fixture(autouse=True)
def _peer(monkeypatch):
    monkeypatch.setattr(handlers, "_extract", lambda _ws: _identity())


def _accept(identity: PeerIdentity):
    return {"system_id": identity.system_id}


async def _run(ws, audit, registry, manager=None, *, validator=_accept, writer=None):
    await asyncio.wait_for(
        tunnel_handler(
            ws,
            identity_validator=validator,
            registry=registry,
            manager=manager,
            last_seen_writer=writer,
            audit_emit=audit,
        ),
        timeout=5.0,
    )


def _rejected(log: _Log) -> dict:
    events = [e[2] for e in log.of("audit") if e[1] == TUNNEL_REJECTED]
    assert len(events) == 1
    return events[0]


# ---------------------------------------------------------------------------
# Peer authentication
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_unknown_path_is_closed_before_any_work(log, audit, registry):
    calls: list[str] = []

    def validator(identity):
        calls.append("validator")
        return _accept(identity)

    ws = _FakeWs(log, "ws", path="/agent/other")
    await _run(ws, audit, registry, validator=validator)

    assert log.of("ws.close") == [("ws.close", "ws", 4404, "unknown path")]
    assert calls == []
    assert log.audit_actions() == []
    assert registry.all() == []


@pytest.mark.asyncio
async def test_validator_returning_none_rejects_as_not_active(log, audit, registry):
    ws = _FakeWs(log, "ws")
    await _run(ws, audit, registry, validator=lambda _identity: None)

    assert log.of("ws.close") == [("ws.close", "ws", 4001, REJECT_NOT_ACTIVE)]
    event = _rejected(log)
    assert event["outcome"] == "denied"
    assert event["target_system_id"] == SYSTEM_ID
    assert event["context"] == {"reason": REJECT_NOT_ACTIVE}
    assert log.kinds() == ["ws.close", "audit"]
    assert registry.all() == []


@pytest.mark.asyncio
async def test_validator_rejection_code_is_carried_to_close_and_audit(
    log, audit, registry
):
    def validator(_identity):
        raise BrokerRejection("serial_mismatch", "stale cert")

    ws = _FakeWs(log, "ws")
    await _run(ws, audit, registry, validator=validator)

    assert log.of("ws.close") == [("ws.close", "ws", 4001, "serial_mismatch")]
    event = _rejected(log)
    assert event["outcome"] == "denied"
    assert event["target_system_id"] == SYSTEM_ID
    assert event["context"] == {"reason": "serial_mismatch"}


@pytest.mark.asyncio
async def test_unparseable_peer_cert_rejects_without_a_system_id(
    log, audit, registry, monkeypatch
):
    def bad_extract(_ws):
        raise PeerCertError("no URI SAN")

    monkeypatch.setattr(handlers, "_extract", bad_extract)
    ws = _FakeWs(log, "ws")
    await _run(ws, audit, registry)

    assert log.of("ws.close") == [("ws.close", "ws", 4001, handlers.REJECT_BAD_CERT)]
    event = _rejected(log)
    assert event["outcome"] == "denied"
    assert event["target_system_id"] is None
    assert event["context"] == {
        "reason": handlers.REJECT_BAD_CERT,
        "detail": "no URI SAN",
    }


@pytest.mark.asyncio
async def test_validator_crash_closes_with_internal_error(log, audit, registry):
    def validator(_identity):
        raise RuntimeError("database unreachable")

    ws = _FakeWs(log, "ws")
    await _run(ws, audit, registry, validator=validator)

    assert log.of("ws.close") == [("ws.close", "ws", 1011, "internal error")]
    event = _rejected(log)
    assert event["outcome"] == "failure"
    assert event["target_system_id"] == SYSTEM_ID
    assert event["context"] == {"reason": "internal_error"}
    # The failure detail never reaches the audit trail.
    assert "database unreachable" not in json.dumps(event, default=str)
    assert registry.all() == []


# ---------------------------------------------------------------------------
# Handshake
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_disconnect_before_hello_leaves_no_trace(log, audit, registry, manager):
    ws = _FakeWs(log, "ws", inbound=[_closed()])
    await _run(ws, audit, registry, manager)

    assert log.kinds() == []
    assert registry.all() == []


@pytest.mark.asyncio
async def test_invalid_hello_is_rejected_with_its_handshake_code(
    log, audit, registry, manager
):
    ws = _FakeWs(log, "ws", inbound=[_hello(type="not-hello")])
    await _run(ws, audit, registry, manager)

    assert log.of("ws.close") == [("ws.close", "ws", 4001, "handshake_bad_type")]
    event = _rejected(log)
    assert event["outcome"] == "denied"
    assert event["target_system_id"] == SYSTEM_ID
    assert event["context"] == {"reason": "handshake_bad_type"}
    assert ws.sent == []
    assert registry.all() == []
    assert log.of("terminalize") == []


@pytest.mark.asyncio
async def test_fingerprint_mismatch_in_hello_is_rejected(log, audit, registry):
    other = format_fingerprint_for_wire("cd" * 32)
    ws = _FakeWs(log, "ws", inbound=[_hello(cert_fingerprint=other)])
    await _run(ws, audit, registry)

    assert log.of("ws.close") == [
        ("ws.close", "ws", 4001, "handshake_fingerprint_mismatch")
    ]
    assert _rejected(log)["context"] == {"reason": "handshake_fingerprint_mismatch"}


@pytest.mark.asyncio
async def test_disconnect_while_sending_welcome_registers_nothing(
    log, audit, registry, manager
):
    ws = _FakeWs(log, "ws", inbound=[_hello()], send_error=_closed())
    await _run(ws, audit, registry, manager)

    assert log.of("register") == []
    assert log.audit_actions() == []
    assert log.of("terminalize") == []


@pytest.mark.asyncio
async def test_welcome_reflects_the_authenticated_identity(
    log, audit, registry, manager
):
    ws = _FakeWs(log, "ws", inbound=[_hello(), _closed()])
    await _run(ws, audit, registry, manager)

    welcome = ws.sent[0]
    assert welcome["type"] == "welcome"
    assert welcome["system_id"] == SYSTEM_ID
    assert welcome["cert_fingerprint"] == format_fingerprint_for_wire(FINGERPRINT)
    assert welcome["accepted_capabilities"] == SERVER_CAPABILITIES
    assert welcome["heartbeat_interval_seconds"] == (
        handlers.HEARTBEAT_INTERVAL_SECONDS
    )
    assert welcome["heartbeat_dead_seconds"] == handlers.HEARTBEAT_DEAD_SECONDS
    # The session id in the welcome is the one registered and audited.
    [(_, session_id)] = log.of("register")
    assert welcome["tunnel_session_id"] == session_id
    connected = [e[2] for e in log.of("audit") if e[1] == TUNNEL_CONNECTED]
    assert connected[0]["context"]["tunnel_session_id"] == session_id
    assert connected[0]["context"]["agent_version"] == "9.9.9"


# ---------------------------------------------------------------------------
# Registration, last-seen, teardown
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_connect_registers_then_stamps_last_seen_then_audits(
    log, audit, registry, manager
):
    def writer(system_id, agent_version=None):
        log.add("last_seen", system_id, agent_version)

    ws = _FakeWs(log, "ws", inbound=[_hello(), _closed()])
    await _run(ws, audit, registry, manager, writer=writer)

    kinds = log.kinds()
    assert kinds.index("register") < kinds.index("last_seen")
    assert kinds.index("last_seen") < kinds.index("audit")
    assert log.of("last_seen") == [("last_seen", SYSTEM_ID, "9.9.9")]
    assert log.audit_actions()[0] == TUNNEL_CONNECTED


@pytest.mark.asyncio
async def test_teardown_order_after_peer_disconnect(log, audit, registry, manager):
    ws = _FakeWs(log, "ws", inbound=[_hello(), _closed()])
    await _run(ws, audit, registry, manager)

    [(_, session_id)] = log.of("register")
    tail = [e for e in log.entries if e[0] != "register"]
    assert [e[0] for e in tail] == ["audit", "unregister", "terminalize", "audit"]
    assert tail[0][1] == TUNNEL_CONNECTED
    assert tail[1] == ("unregister", session_id)
    assert tail[2] == ("terminalize", session_id, "tunnel_closed")
    assert tail[3][1] == TUNNEL_DISCONNECTED
    disconnected = tail[3][2]
    assert disconnected["context"]["tunnel_session_id"] == session_id
    assert disconnected["context"]["duration_ms"] >= 0
    # The peer closed first, so the handler does not close a closed socket.
    assert log.of("ws.close") == []
    assert registry.all() == []


@pytest.mark.asyncio
async def test_teardown_closes_an_open_socket_before_the_disconnect_event(
    log, audit, registry, manager, monkeypatch
):
    ws = _FakeWs(log, "ws", inbound=[_hello()])

    async def end_lifecycle(*_args, **_kwargs):
        return None

    # The lifecycle ends on its own while the socket is still open.
    monkeypatch.setattr(handlers, "_run_lifecycle", end_lifecycle)
    await _run(ws, audit, registry, manager)

    order = [e[0] if e[0] != "audit" else e[1] for e in log.entries]
    assert order == [
        "register",
        TUNNEL_CONNECTED,
        "unregister",
        "terminalize",
        "ws.close",
        TUNNEL_DISCONNECTED,
    ]
    assert log.of("ws.close") == [("ws.close", "ws", 1000, "tunnel_done")]


@pytest.mark.asyncio
async def test_teardown_survives_a_failing_close(
    log, audit, registry, manager, monkeypatch
):
    ws = _FakeWs(log, "ws", inbound=[_hello()], close_error=_closed())

    async def end_lifecycle(*_args, **_kwargs):
        return None

    monkeypatch.setattr(handlers, "_run_lifecycle", end_lifecycle)
    await _run(ws, audit, registry, manager)

    assert log.audit_actions()[-1] == TUNNEL_DISCONNECTED
    assert registry.all() == []


@pytest.mark.asyncio
async def test_teardown_runs_when_the_handler_is_cancelled(
    log, audit, registry, manager
):
    ws = _FakeWs(log, "ws", inbound=[_hello()])
    task = asyncio.create_task(
        tunnel_handler(
            ws,
            identity_validator=_accept,
            registry=registry,
            manager=manager,
            audit_emit=audit,
        )
    )
    for _ in range(200):
        if registry.get(SYSTEM_ID) is not None and TUNNEL_CONNECTED in (
            log.audit_actions()
        ):
            break
        await asyncio.sleep(0.01)
    assert registry.get(SYSTEM_ID) is not None

    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await asyncio.wait_for(task, timeout=5.0)

    [(_, session_id)] = log.of("register")
    assert ("unregister", session_id) in log.entries
    assert ("terminalize", session_id, "tunnel_closed") in log.entries
    assert log.audit_actions()[-1] == TUNNEL_DISCONNECTED
    assert registry.get(SYSTEM_ID) is None


@pytest.mark.asyncio
async def test_without_a_manager_teardown_still_unregisters_and_audits(
    log, audit, registry
):
    ws = _FakeWs(log, "ws", inbound=[_hello(), _closed()])
    await _run(ws, audit, registry, manager=None)

    assert log.of("terminalize") == []
    assert log.of("unregister")
    assert log.audit_actions() == [TUNNEL_CONNECTED, TUNNEL_DISCONNECTED]


# ---------------------------------------------------------------------------
# Replacement
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_newest_tunnel_replaces_the_old_one(log, audit, registry, manager):
    first = _FakeWs(log, "first", inbound=[_hello()])
    second = _FakeWs(log, "second", inbound=[_hello()])

    def start(ws):
        return asyncio.create_task(
            tunnel_handler(
                ws,
                identity_validator=_accept,
                registry=registry,
                manager=manager,
                audit_emit=audit,
            )
        )

    async def until(predicate):
        for _ in range(300):
            if predicate():
                return
            await asyncio.sleep(0.01)
        raise AssertionError("condition not reached")

    t1 = start(first)
    await until(lambda: registry.get(SYSTEM_ID) is not None)
    first_session = registry.get(SYSTEM_ID).tunnel_session_id

    t2 = start(second)
    await until(
        lambda: registry.get(SYSTEM_ID) is not None
        and registry.get(SYSTEM_ID).tunnel_session_id != first_session
    )
    second_session = registry.get(SYSTEM_ID).tunnel_session_id
    await until(lambda: first.closed and t1.done())

    # The predecessor is told why, then closed.
    assert first.sent[-1] == {"type": "bye", "reason": "replaced"}
    assert ("ws.close", "first", 1000, "replaced") in log.entries
    # Its ops are terminalised for the replacement, and again at its own
    # teardown, each scoped to its own session.
    assert ("terminalize", first_session, "tunnel_replaced") in log.entries
    assert ("terminalize", first_session, "tunnel_closed") in log.entries
    assert not [e for e in log.of("terminalize") if e[1] == second_session]
    # The newer registration survives the older tunnel's teardown.
    assert registry.get(SYSTEM_ID).tunnel_session_id == second_session

    # REPLACED is announced between the two CONNECTED events.
    assert log.audit_actions()[:3] == [
        TUNNEL_CONNECTED,
        TUNNEL_REPLACED,
        TUNNEL_CONNECTED,
    ]
    replaced = [e[2] for e in log.of("audit") if e[1] == TUNNEL_REPLACED][0]
    assert replaced["context"]["tunnel_session_id"] == first_session
    assert replaced["context"]["replaced_by_session"] == second_session

    second.feed(_closed())
    await asyncio.wait_for(t2, timeout=5.0)
    assert registry.get(SYSTEM_ID) is None
