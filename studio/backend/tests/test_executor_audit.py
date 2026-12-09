# SPDX-License-Identifier: AGPL-3.0-only
# Copyright 2026-present the Unsloth AI Inc. team. All rights reserved. See /studio/LICENSE.AGPL-3.0

"""Audit log and per-chat limits for the remote executor.

Covers: the audit store (record, newest-first list, filters, detail
truncation, append-only shape), the per-chat fairness limits (validators,
the rolling-window rate limiter), dispatch-side recording (dispatched,
tier/node/chat-busy and rate-limit refusals, rejected and completed
outcomes, progress milestones), the audit and limits routes, and the
node-side recording (refusals and run start/completion in the node's own
log).
"""

from __future__ import annotations

import asyncio
import base64
import json
import time
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi import FastAPI
from fastapi.testclient import TestClient

from auth.authentication import authenticated_via_api_key, get_current_subject
from core.executor import audit, grants_db
from core.executor.channel import ChannelConnection, registry
from core.executor.dispatch import (
    ChatBusyError,
    NodeBusyError,
    TierDeniedError,
    dispatch_tool_request,
)
from core.executor.limits import (
    DEFAULT_CHAT_REQUESTS_PER_MINUTE,
    DEFAULT_MAX_RUNS_PER_CHAT,
    ChatRateLimiter,
    RateLimitError,
    chat_rate_limiter,
    normalize_chat_requests_per_minute,
    normalize_max_runs_per_chat,
    validate_chat_requests_per_minute,
    validate_max_runs_per_chat,
)
from core.executor.node_channel import NodeChannel
from core.executor.terminal import set_node_folders

INSTALL_ID = "0123456789abcdef" * 4
HUB_ID = "b" * 64
NODE_ID = "a" * 64
NOW_MS = 1_800_000_000_000


def _keypair():
    private = Ed25519PrivateKey.generate()
    public_raw = private.public_key().public_bytes(
        encoding = serialization.Encoding.Raw,
        format = serialization.PublicFormat.Raw,
    )
    return private, base64.b64encode(public_raw).decode("ascii")


class _Identity:
    def __init__(self, install_id, private_key):
        self.install_id = install_id
        self._private_key = private_key

    def sign(self, data: bytes) -> bytes:
        return self._private_key.sign(data)


class _FakeWebSocket:
    def __init__(self, inbound):
        self._inbound = list(inbound)
        self.sent = []

    async def send(self, text):
        self.sent.append(json.loads(text))

    async def send_json(self, payload):
        self.sent.append(payload)

    async def recv(self):
        if not self._inbound:
            await asyncio.sleep(3600)
        return self._inbound.pop(0)


class _DispatchSocket:
    """A hub-side socket that captures envelopes; the test resolves the
    pending future the way the websocket handler would."""

    def __init__(self):
        self.sent = []

    async def send_json(self, payload):
        self.sent.append(payload)


@pytest.fixture
def tmp_studio_root(tmp_path, monkeypatch):
    """A fresh install root; the node's folders point at the tmp dir."""
    monkeypatch.setenv("UNSLOTH_STUDIO_HOME", str(tmp_path))
    share = tmp_path / "share"
    share.mkdir()
    (share / "studio_install_id").write_text(INSTALL_ID + "\n", encoding = "utf-8")
    grants_db.reset_schema_state_for_tests()
    registry._connections.clear()
    chat_rate_limiter.reset_for_tests()
    set_node_folders([str(tmp_path)], str(tmp_path))
    return tmp_path


def _paired_node(**overrides):
    grants_db.record_paired_node(
        NODE_ID,
        base64.b64encode(b"\x01" * 32).decode("ascii"),
        "desktop",
        int(time.time() * 1000),
        executor_enabled = True,
        **overrides,
    )


def _client(subject: str | None, *, via_api_key: bool = False):
    from routes import executor as executor_routes

    app = FastAPI()
    app.include_router(executor_routes.router, prefix = "/api/executor")
    if subject is not None:
        app.dependency_overrides[get_current_subject] = lambda: subject
    app.dependency_overrides[authenticated_via_api_key] = lambda: via_api_key
    return TestClient(app)


def _drive(channel, fake, *, timeout_s = 30):
    """Run the channel until a terminal frame arrives, then stop."""

    async def _run():
        task = asyncio.create_task(channel.run_connection(fake))
        deadline = time.time() + timeout_s
        while time.time() < deadline:
            if any(f["type"] in ("tool_result", "tool_reject") for f in fake.sent):
                break
            await asyncio.sleep(0.05)
        task.cancel()
        try:
            await task
        except asyncio.CancelledError:
            pass

    asyncio.run(_run())


def _node_request(
    monkeypatch,
    *,
    command,
    request_id = "req-1",
    approved = False,
    working_folder = None,
    deadline_ms = None,
    tier = None,
):
    """Drive one node-side tool request through a fake socket; return sent frames."""
    private, _public_key = _keypair()
    monkeypatch.setattr(
        "core.executor.node_channel.node_identity",
        lambda: _Identity(NODE_ID, private),
    )
    if tier is not None:
        from core.executor.tiers import set_node_tier

        set_node_tier(HUB_ID, tier)
    channel = NodeChannel("http://hub:8787", HUB_ID)
    ack = json.dumps(
        {"type": "hello_ack", "version": "1", "hub_install_id": HUB_ID}
    )
    request = json.dumps(
        {
            "type": "tool_request",
            "request_id": request_id,
            "chat_id": "chat-1",
            "tool": "terminal",
            "args": {"command": command},
            "deadline_ms": deadline_ms or int(time.time() * 1000) + 30_000,
            "working_folder": working_folder,
            "approved": approved,
        }
    )
    fake = _FakeWebSocket([ack, request])
    _drive(channel, fake)
    return fake.sent


def _register_channel():
    """A live hub-side channel for NODE_ID, backed by a capturing socket."""
    sock = _DispatchSocket()
    connection = ChannelConnection(
        node_install_id = NODE_ID,
        display_name = "desktop",
        capabilities = None,
        version = "1",
        connected_at_ms = int(time.time() * 1000),
        last_heartbeat_ms = int(time.time() * 1000),
        websocket = sock,
        loop = asyncio.new_event_loop(),
    )
    registry.register(connection)
    return sock, connection


async def _dispatch_and_answer(
    sock, connection, *, chat_id = "chat-1", command = "echo hi", answer = None
):
    """Dispatch one terminal request and answer it like the node would."""
    sent_before = len(sock.sent)
    task = asyncio.create_task(
        dispatch_tool_request(
            NODE_ID,
            chat_id = chat_id,
            tool = "terminal",
            args = {"command": command},
            deadline_ms = int(time.time() * 1000) + 60_000,
            on_progress = lambda _text: None,
        )
    )
    deadline = time.time() + 10
    while time.time() < deadline and len(sock.sent) <= sent_before:
        await asyncio.sleep(0.01)
    assert len(sock.sent) > sent_before, "the dispatch never sent an envelope"
    request_id = sock.sent[-1]["request_id"]
    future = connection.pending[request_id]
    future.set_result(
        answer
        or {
            "status": "ok",
            "request_id": request_id,
            "exit_code": 0,
            "output": "hi",
            "duration_ms": 5,
            "truncated": False,
            "timed_out": False,
            "cancelled": False,
        }
    )
    return await task


# ---------------------------------------------------------------------------
# Audit store
# ---------------------------------------------------------------------------


def test_audit_records_and_lists_newest_first(tmp_studio_root):
    first = audit.record_event(
        "tool_request",
        node_install_id = NODE_ID,
        chat_id = "chat-1",
        request_id = "req-1",
        actor = "owner",
        outcome = "dispatched",
        now_ms = NOW_MS,
    )
    second = audit.record_event(
        "completed",
        node_install_id = NODE_ID,
        chat_id = "chat-1",
        request_id = "req-1",
        actor = "owner",
        outcome = "completed",
        now_ms = NOW_MS + 1000,
    )
    assert first is not None and second is not None and second > first
    rows = audit.list_events(node_install_id = NODE_ID)
    assert [row["event"] for row in rows] == ["completed", "tool_request"]
    assert rows[0]["ts_ms"] == NOW_MS + 1000
    assert rows[0]["request_id"] == "req-1"
    assert rows[0]["actor"] == "owner"


def test_audit_filters_by_chat_request_and_event(tmp_studio_root):
    audit.record_event("tool_request", node_install_id = NODE_ID, chat_id = "chat-1", request_id = "req-1", now_ms = NOW_MS)
    audit.record_event("tool_request", node_install_id = NODE_ID, chat_id = "chat-2", request_id = "req-2", now_ms = NOW_MS + 1)
    audit.record_event("completed", node_install_id = NODE_ID, chat_id = "chat-1", request_id = "req-1", now_ms = NOW_MS + 2)
    assert len(audit.list_events(chat_id = "chat-1")) == 2
    assert len(audit.list_events(chat_id = "chat-2")) == 1
    assert len(audit.list_events(request_id = "req-2")) == 1
    assert [row["event"] for row in audit.list_events(event = "completed")] == ["completed"]
    assert audit.list_events(node_install_id = "c" * 64) == []
    assert audit.list_events(limit = 1, offset = 0)[0]["event"] == "completed"
    assert audit.list_events(limit = 1, offset = 1)[0]["event"] == "tool_request"


def test_audit_truncates_long_details_and_never_raises(tmp_studio_root):
    row_id = audit.record_event(
        "tool_request", node_install_id = NODE_ID, detail = "x" * 5000
    )
    assert row_id is not None
    row = audit.list_events(node_install_id = NODE_ID)[0]
    assert len(row["detail"]) == 2000
    # A row with no filters at all lists everything, newest first.
    assert audit.list_events()[0]["id"] == row_id


def test_audit_has_no_edit_or_delete_path():
    assert not hasattr(audit, "delete_event")
    assert not hasattr(audit, "update_event")
    assert not hasattr(audit, "clear_events")


# ---------------------------------------------------------------------------
# Fairness limits
# ---------------------------------------------------------------------------


def test_limit_validators_and_normalizers():
    assert validate_max_runs_per_chat(1) == 1
    assert validate_max_runs_per_chat(8) == 8
    for bad in (0, 9, "2", True, None, 1.5):
        with pytest.raises(ValueError):
            validate_max_runs_per_chat(bad)
    assert normalize_max_runs_per_chat(None) == DEFAULT_MAX_RUNS_PER_CHAT
    assert normalize_max_runs_per_chat(99) == DEFAULT_MAX_RUNS_PER_CHAT
    assert normalize_max_runs_per_chat(3) == 3
    assert validate_chat_requests_per_minute(30) == 30
    assert validate_chat_requests_per_minute(600) == 600
    for bad in (0, 601, "30", None):
        with pytest.raises(ValueError):
            validate_chat_requests_per_minute(bad)
    assert normalize_chat_requests_per_minute(None) == DEFAULT_CHAT_REQUESTS_PER_MINUTE
    assert normalize_chat_requests_per_minute(5) == 5


def test_rate_limiter_allows_up_to_the_limit_then_refuses():
    limiter = ChatRateLimiter()
    for _ in range(3):
        limiter.check(NODE_ID, "chat-1", 3, NOW_MS)
    with pytest.raises(RateLimitError) as excinfo:
        limiter.check(NODE_ID, "chat-1", 3, NOW_MS + 1000)
    assert excinfo.value.limit == 3
    assert excinfo.value.retry_after_ms == 59_000
    # Another chat is unaffected, and the window expiring frees the first.
    limiter.check(NODE_ID, "chat-2", 3, NOW_MS + 1000)
    limiter.check(NODE_ID, "chat-1", 3, NOW_MS + 60_001)


def test_grant_row_stores_chat_limits(tmp_studio_root):
    _paired_node()
    node = grants_db.list_paired_nodes()[0]
    assert node["max_runs_per_chat"] == DEFAULT_MAX_RUNS_PER_CHAT
    assert node["chat_requests_per_minute"] == DEFAULT_CHAT_REQUESTS_PER_MINUTE
    updated = grants_db.set_paired_node_chat_limits(
        NODE_ID, max_runs_per_chat = 2, chat_requests_per_minute = 10
    )
    assert updated is not None
    assert updated["max_runs_per_chat"] == 2
    assert updated["chat_requests_per_minute"] == 10
    assert grants_db.set_paired_node_chat_limits("d" * 64, max_runs_per_chat = 2) is None
    with pytest.raises(ValueError):
        grants_db.set_paired_node_chat_limits(NODE_ID, max_runs_per_chat = 0)


# ---------------------------------------------------------------------------
# Dispatch-side audit
# ---------------------------------------------------------------------------


def test_dispatch_records_dispatched_and_completed(tmp_studio_root):
    _paired_node()
    sock, connection = _register_channel()
    asyncio.run(_dispatch_and_answer(sock, connection))
    rows = audit.list_events(node_install_id = NODE_ID)
    events = [(row["event"], row["outcome"]) for row in rows]
    assert ("tool_request", "dispatched") in events
    assert ("completed", "completed") in events
    completed = next(row for row in rows if row["event"] == "completed")
    assert "Exit code 0" in (completed["detail"] or "")
    assert completed["request_id"] == sock.sent[-1]["request_id"]
    assert completed["chat_id"] == "chat-1"


def test_dispatch_records_rejected_outcome(tmp_studio_root):
    _paired_node()
    sock, connection = _register_channel()
    asyncio.run(
        _dispatch_and_answer(
            sock,
            connection,
            answer = {
                "status": "rejected",
                "request_id": "req-x",
                "reason": "blocked_command",
                "detail": "Blocked command(s) for safety: rm",
                "acknowledged": True,
            },
        )
    )
    rows = audit.list_events(node_install_id = NODE_ID, event = "rejected")
    assert len(rows) == 1
    assert rows[0]["reason"] == "blocked_command"
    assert rows[0]["outcome"] == "rejected"


def test_dispatch_records_tier_denied_and_never_sends(tmp_studio_root):
    _paired_node()
    grants_db.set_paired_node_tier(NODE_ID, "restricted")
    sock, connection = _register_channel()
    with pytest.raises(TierDeniedError):
        asyncio.run(
            dispatch_tool_request(
                NODE_ID,
                chat_id = "chat-1",
                tool = "terminal",
                args = {"command": "curl https://example.com"},
                deadline_ms = int(time.time() * 1000) + 60_000,
            )
        )
    assert sock.sent == []
    rows = audit.list_events(node_install_id = NODE_ID)
    assert len(rows) == 1
    assert rows[0]["event"] == "tool_request"
    assert rows[0]["outcome"] == "refused"
    assert rows[0]["reason"] == "tier_denied"


def test_dispatch_records_node_busy(tmp_studio_root):
    _paired_node()
    sock, connection = _register_channel()
    connection.active_runs = 2  # the default ceiling

    async def _run():
        with pytest.raises(NodeBusyError):
            await dispatch_tool_request(
                NODE_ID,
                chat_id = "chat-1",
                tool = "terminal",
                args = {"command": "echo hi"},
                deadline_ms = int(time.time() * 1000) + 60_000,
            )

    asyncio.run(_run())
    rows = audit.list_events(node_install_id = NODE_ID)
    assert len(rows) == 1
    assert rows[0]["reason"] == "node_busy"


def test_dispatch_refuses_a_second_run_from_the_same_chat(tmp_studio_root):
    _paired_node()
    sock, connection = _register_channel()

    async def _run():
        first = asyncio.create_task(
            dispatch_tool_request(
                NODE_ID,
                chat_id = "chat-1",
                tool = "terminal",
                args = {"command": "echo hi"},
                deadline_ms = int(time.time() * 1000) + 60_000,
            )
        )
        deadline = time.time() + 10
        while time.time() < deadline and not sock.sent:
            await asyncio.sleep(0.01)
        assert sock.sent, "the first dispatch never sent an envelope"
        # A second run from the same chat is refused visibly, not queued.
        with pytest.raises(ChatBusyError):
            await dispatch_tool_request(
                NODE_ID,
                chat_id = "chat-1",
                tool = "terminal",
                args = {"command": "echo yo"},
                deadline_ms = int(time.time() * 1000) + 60_000,
            )
        # Another chat may still use the node's remaining slot.
        second_chat = asyncio.create_task(
            dispatch_tool_request(
                NODE_ID,
                chat_id = "chat-2",
                tool = "terminal",
                args = {"command": "echo yo"},
                deadline_ms = int(time.time() * 1000) + 60_000,
            )
        )
        deadline = time.time() + 10
        while time.time() < deadline and len(sock.sent) < 2:
            await asyncio.sleep(0.01)
        assert len(sock.sent) == 2
        for pending_id in list(connection.pending):
            connection.pending[pending_id].set_result(
                {
                    "status": "ok",
                    "request_id": pending_id,
                    "exit_code": 0,
                    "output": "hi",
                    "duration_ms": 5,
                    "truncated": False,
                    "timed_out": False,
                    "cancelled": False,
                }
            )
        await first
        await second_chat

    asyncio.run(_run())
    rows = audit.list_events(node_install_id = NODE_ID)
    assert any(
        row["event"] == "tool_request"
        and row["outcome"] == "refused"
        and row["reason"] == "chat_busy"
        for row in rows
    )


def test_dispatch_rate_limit_refuses_visibly(tmp_studio_root):
    _paired_node()
    grants_db.set_paired_node_chat_limits(NODE_ID, chat_requests_per_minute = 2)
    sock, connection = _register_channel()

    async def _run():
        for _ in range(2):
            await _dispatch_and_answer(sock, connection)
        with pytest.raises(RateLimitError):
            await dispatch_tool_request(
                NODE_ID,
                chat_id = "chat-1",
                tool = "terminal",
                args = {"command": "echo hi"},
                deadline_ms = int(time.time() * 1000) + 60_000,
            )

    asyncio.run(_run())
    rows = audit.list_events(node_install_id = NODE_ID)
    assert any(
        row["reason"] == "rate_limited" and row["outcome"] == "refused"
        for row in rows
    )


def test_dispatch_records_progress_milestones_not_every_chunk(tmp_studio_root):
    _paired_node()
    sock, connection = _register_channel()

    async def _run():
        task = asyncio.create_task(
            dispatch_tool_request(
                NODE_ID,
                chat_id = "chat-1",
                tool = "terminal",
                args = {"command": "echo hi"},
                deadline_ms = int(time.time() * 1000) + 60_000,
                on_progress = lambda _text: None,
            )
        )
        deadline = time.time() + 10
        while time.time() < deadline and not sock.sent:
            await asyncio.sleep(0.01)
        request_id = sock.sent[-1]["request_id"]
        callback = connection.progress[request_id]
        # Ten chunks, then a big one past the 100_000 boundary: two rows.
        for _ in range(10):
            callback("x" * 1000)
        callback("y" * 150_000)
        connection.pending[request_id].set_result(
            {
                "status": "ok",
                "request_id": request_id,
                "exit_code": 0,
                "output": "hi",
                "duration_ms": 5,
                "truncated": False,
                "timed_out": False,
                "cancelled": False,
            }
        )
        await task

    asyncio.run(_run())
    milestones = audit.list_events(node_install_id = NODE_ID, event = "progress")
    assert len(milestones) == 2
    assert "160000 chars streamed" in (milestones[0]["detail"] or "")


# ---------------------------------------------------------------------------
# Routes
# ---------------------------------------------------------------------------


def test_audit_route_lists_and_filters(tmp_studio_root):
    _paired_node()
    audit.record_event("tool_request", node_install_id = NODE_ID, chat_id = "chat-1", request_id = "req-1", outcome = "dispatched")
    audit.record_event("completed", node_install_id = NODE_ID, chat_id = "chat-1", request_id = "req-1", outcome = "completed")
    with _client("owner") as client:
        response = client.get("/api/executor/audit")
        assert response.status_code == 200, response.text
        body = response.json()
        assert body["count"] == 2
        assert body["entries"][0]["event"] == "completed"
        filtered = client.get("/api/executor/audit", params = {"event": "tool_request"})
        assert filtered.json()["count"] == 1
        by_chat = client.get("/api/executor/audit", params = {"chat_id": "chat-9"})
        assert by_chat.json()["count"] == 0
        assert client.get("/api/executor/audit", params = {"limit": 0}).status_code == 422
    # Non-owners cannot read the log.
    with _client(None) as client:
        assert client.get("/api/executor/audit").status_code in (401, 403)


def test_limits_route_sets_chat_limits_and_audits_the_change(tmp_studio_root):
    _paired_node()
    with _client("owner") as client:
        response = client.put(
            f"/api/executor/nodes/{NODE_ID}/limits",
            json = {"max_runs_per_chat": 2, "chat_requests_per_minute": 10},
        )
        assert response.status_code == 200, response.text
        assert response.json() == {
            "node_install_id": NODE_ID,
            "max_concurrent_runs": 2,
            "max_runs_per_chat": 2,
            "chat_requests_per_minute": 10,
            "max_transfer_bytes": 100 * 1024 * 1024,
        }
        # A missing field leaves that limit alone, and an unchanged call
        # writes no audit row.
        again = client.put(
            f"/api/executor/nodes/{NODE_ID}/limits",
            json = {"max_runs_per_chat": 2},
        )
        assert again.status_code == 200
        assert again.json()["chat_requests_per_minute"] == 10
        assert client.put(
            f"/api/executor/nodes/{NODE_ID}/limits",
            json = {"max_runs_per_chat": 0},
        ).status_code == 400
        assert client.put(
            f"/api/executor/nodes/{NODE_ID}/limits",
            json = {"chat_requests_per_minute": 601},
        ).status_code == 400
    rows = audit.list_events(node_install_id = NODE_ID, event = "ceiling_changed")
    assert len(rows) == 1
    assert "runs per chat 1 -> 2" in (rows[0]["detail"] or "")


def test_tool_request_route_maps_chat_busy_and_rate_limited(tmp_studio_root, monkeypatch):
    """The route turns the new fairness errors into visible statuses:
    409 for a busy chat, 429 for a rate-limited one."""
    from core.executor.dispatch import ChatBusyError
    from core.executor.limits import RateLimitError
    from routes import executor as executor_routes

    _paired_node()
    app = FastAPI()
    app.include_router(executor_routes.router, prefix = "/api/executor")
    app.dependency_overrides[get_current_subject] = lambda: "owner"
    app.dependency_overrides[authenticated_via_api_key] = lambda: False

    async def _raise_chat_busy(*args, **kwargs):
        raise ChatBusyError(NODE_ID, "chat-1", 1, 1)

    async def _raise_rate_limited(*args, **kwargs):
        raise RateLimitError(NODE_ID, "chat-1", 30, 1000)

    body = {
        "chat_id": "chat-1",
        "tool": "terminal",
        "args": {"command": "echo hi"},
        "deadline_ms": int(time.time() * 1000) + 60_000,
    }
    with TestClient(app) as client:
        monkeypatch.setattr(
            executor_routes, "dispatch_tool_request", _raise_chat_busy
        )
        busy = client.post(f"/api/executor/nodes/{NODE_ID}/tool-request", json = body)
        assert busy.status_code == 409, busy.text
        assert "per chat" in busy.json()["detail"]
        monkeypatch.setattr(
            executor_routes, "dispatch_tool_request", _raise_rate_limited
        )
        limited = client.post(
            f"/api/executor/nodes/{NODE_ID}/tool-request", json = body
        )
        assert limited.status_code == 429, limited.text
        assert "per minute" in limited.json()["detail"]


# ---------------------------------------------------------------------------
# Node-side audit
# ---------------------------------------------------------------------------


def test_node_refusals_are_audited_locally(tmp_studio_root, monkeypatch):
    _paired_node()
    sent = _node_request(monkeypatch, command = "rm -rf /")
    assert any(f["type"] == "tool_reject" for f in sent)
    rows = audit.list_events(node_install_id = NODE_ID, event = "rejected")
    assert len(rows) == 1
    assert rows[0]["reason"] == "blocked_command"
    assert rows[0]["actor"] == HUB_ID
    assert rows[0]["chat_id"] == "chat-1"


def test_node_bad_folder_is_audited(tmp_studio_root, monkeypatch):
    _paired_node()
    sent = _node_request(
        monkeypatch, command = "echo hi", working_folder = "/etc"
    )
    assert any(f["type"] == "tool_reject" for f in sent)
    rows = audit.list_events(node_install_id = NODE_ID, event = "rejected")
    assert len(rows) == 1
    assert rows[0]["reason"] == "bad_working_folder"


def test_node_run_start_and_completion_are_audited(tmp_studio_root, monkeypatch):
    _paired_node()
    sent = _node_request(monkeypatch, command = "echo hi")
    assert any(f["type"] == "tool_result" for f in sent)
    rows = audit.list_events(node_install_id = NODE_ID)
    events = [row["event"] for row in rows]
    assert "started" in events
    assert "completed" in events
    completed = next(row for row in rows if row["event"] == "completed")
    assert "Exit code 0" in (completed["detail"] or "")
