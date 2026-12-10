# SPDX-License-Identifier: AGPL-3.0-only
# Copyright 2026-present the Unsloth AI Inc. team. All rights reserved. See /studio/LICENSE.AGPL-3.0

"""Failure/UX matrix: one named, visible outcome for every failure mode.

Covers: dispatch-time offline refusal naming the node and the reason,
mid-run channel drop (output kept, run failed/channel_closed), revoke
mid-run (run failed/revoked, channel closed, audit rows), mid-run target
switch (the running run keeps its pinned node), timeout (the node kills
the process group, run failed/timeout with the output so far), late
results (audited and discarded, never overwriting the settled outcome),
and the two-device races (a repeated request id is refused as a
duplicate, a second concurrent send to the same chat is refused
chat_busy, a second approval loses to the first). Node-side request-id
dedup is covered in test_executor_channel.py
(test_node_client_deduplicates_a_repeated_request_id) and approval
first-wins in test_tool_approvals.py (test_first_decision_is_immutable,
test_duplicate_resolve_after_completion_returns_false).
"""

from __future__ import annotations

import asyncio
import base64
import json
import threading
import time

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi import FastAPI
from fastapi.testclient import TestClient

from auth.authentication import authenticated_via_api_key, get_current_subject
from core.executor import audit, grants_db, runs
from core.executor.channel import ChannelConnection, registry
from core.executor.dispatch import (
    ChatBusyError,
    DuplicateRequestError,
    dispatch_tool_request,
)
from core.executor.limits import chat_rate_limiter
from core.executor.node_channel import ChannelStoppedError, NodeChannel
from core.executor.terminal import set_node_folders
from core.executor.targets import TargetUnavailableError

INSTALL_ID = "0123456789abcdef" * 4
HUB_ID = "b" * 64
NODE_ID = "a" * 64
OTHER_NODE_ID = "c" * 64
NOW_MS = 1_800_000_000_000
CAPABILITIES = {"os": "linux", "shell": "bash", "tools": []}


class _DispatchSocket:
    """A hub-side socket that captures envelopes; the test resolves the
    pending future the way the websocket handler would."""

    def __init__(self):
        self.sent = []

    async def send_json(self, payload):
        self.sent.append(payload)


@pytest.fixture
def tmp_studio_root(tmp_path, monkeypatch):
    """A fresh install root with a fresh executor db."""
    monkeypatch.setenv("UNSLOTH_STUDIO_HOME", str(tmp_path))
    share = tmp_path / "share"
    share.mkdir()
    (share / "studio_install_id").write_text(INSTALL_ID + "\n", encoding = "utf-8")
    grants_db.reset_schema_state_for_tests()
    registry._connections.clear()
    chat_rate_limiter.reset_for_tests()
    set_node_folders([str(tmp_path)], str(tmp_path))
    return tmp_path


def _paired_node(node_id = NODE_ID, name = "desktop"):
    grants_db.record_paired_node(
        node_id,
        base64.b64encode(b"\x01" * 32).decode("ascii"),
        name,
        int(time.time() * 1000),
        executor_enabled = True,
    )


def _register_channel(node_id = NODE_ID):
    """A live hub-side channel for a node, backed by a capturing socket."""
    sock = _DispatchSocket()
    connection = ChannelConnection(
        node_install_id = node_id,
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


def _client(subject: str | None = "owner"):
    from routes import executor as executor_routes

    app = FastAPI()
    app.include_router(executor_routes.router, prefix = "/api/executor")
    if subject is not None:
        app.dependency_overrides[get_current_subject] = lambda: subject
    app.dependency_overrides[authenticated_via_api_key] = lambda: False
    return TestClient(app)


async def _dispatch_task(sock, connection, **kwargs):
    """Start a dispatch; returns (task, request_id) once the envelope is out."""
    task = asyncio.create_task(
        dispatch_tool_request(
            kwargs.get("node_id", NODE_ID),
            chat_id = kwargs.get("chat_id", "chat-1"),
            tool = "terminal",
            args = {"command": kwargs.get("command", "echo hi")},
            deadline_ms = int(time.time() * 1000) + 60_000,
            on_progress = kwargs.get("on_progress"),
            request_id = kwargs.get("request_id"),
        )
    )
    deadline = time.time() + 10
    while time.time() < deadline and not sock.sent:
        await asyncio.sleep(0.01)
    assert sock.sent, "the dispatch never sent an envelope"
    return task, sock.sent[-1]["request_id"]


def _ok_answer(request_id, output = "hi", **overrides):
    answer = {
        "status": "ok",
        "request_id": request_id,
        "exit_code": 0,
        "output": output,
        "duration_ms": 5,
        "truncated": False,
        "timed_out": False,
        "cancelled": False,
    }
    answer.update(overrides)
    return answer


# ---------------------------------------------------------------------------
# Node offline before dispatch: named refusal, in the chat and the audit log
# ---------------------------------------------------------------------------


def test_offline_dispatch_names_the_node_and_the_reason(tmp_studio_root):
    """A dispatch to a paired node with no live channel fails visibly:
    the endpoint names the node and the reason, and the audit log carries
    the same refusal. No run record is left behind."""
    _paired_node()
    response = _client().post(
        f"/api/executor/nodes/{NODE_ID}/tool-request",
        json = {
            "chat_id": "chat-1",
            "tool": "terminal",
            "deadline_ms": int(time.time() * 1000) + 30_000,
        },
    )
    assert response.status_code == 409
    assert "desktop" in response.json()["detail"]
    assert "unreachable" in response.json()["detail"]
    assert runs.list_runs(chat_id = "chat-1") == []


def test_offline_dispatch_is_audited(tmp_studio_root):
    _paired_node()
    with pytest.raises(TargetUnavailableError) as excinfo:
        asyncio.run(
            dispatch_tool_request(
                NODE_ID,
                chat_id = "chat-1",
                tool = "terminal",
                args = {"command": "echo hi"},
                deadline_ms = int(time.time() * 1000) + 30_000,
                request_id = "req-offline",
            )
        )
    assert excinfo.value.reason == "unreachable"
    refused = [
        row
        for row in audit.list_events(request_id = "req-offline")
        if row["event"] == "tool_request" and row["outcome"] == "refused"
    ]
    assert len(refused) == 1
    assert refused[0]["reason"] == "unreachable"


# ---------------------------------------------------------------------------
# Two devices racing: duplicate request ids, and a second send to one chat
# ---------------------------------------------------------------------------


def test_duplicate_request_id_is_refused_not_rerun(tmp_studio_root):
    """A retry of a settled dispatch — same request id, dropped
    acknowledgement or a second device — is refused as a duplicate with
    the run's status, and the node never sees a second envelope."""
    _paired_node()
    sock, connection = _register_channel()

    async def _run():
        task, request_id = await _dispatch_task(
            sock, connection, request_id = "req-dup"
        )
        connection.pending[request_id].set_result(_ok_answer(request_id))
        outcome = await task
        assert outcome["status"] == "ok"
        assert runs.get_run("req-dup")["status"] == "completed"
        with pytest.raises(DuplicateRequestError) as excinfo:
            await dispatch_tool_request(
                NODE_ID,
                chat_id = "chat-1",
                tool = "terminal",
                args = {"command": "echo hi"},
                deadline_ms = int(time.time() * 1000) + 60_000,
                request_id = "req-dup",
            )
        assert excinfo.value.existing_status == "completed"
        assert len(sock.sent) == 1

    asyncio.run(_run())
    refused = [
        row
        for row in audit.list_events(request_id = "req-dup")
        if row["event"] == "tool_request" and row["outcome"] == "refused"
    ]
    assert len(refused) == 1
    assert refused[0]["reason"] == "duplicate_request"


def test_duplicate_race_only_one_dispatch_wins(tmp_studio_root):
    """Two dispatches with the same request id at the same time: one
    wins, the other is refused as a duplicate — never a double execution.
    The two run in different chats so the per-chat cap cannot mask the
    duplicate check; the run-record insert is the serialization point."""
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
                request_id = "req-race",
            )
        )
        second = asyncio.create_task(
            dispatch_tool_request(
                NODE_ID,
                chat_id = "chat-2",
                tool = "terminal",
                args = {"command": "echo hi"},
                deadline_ms = int(time.time() * 1000) + 60_000,
                request_id = "req-race",
            )
        )
        done, pending = await asyncio.wait(
            {first, second}, timeout = 10, return_when = asyncio.FIRST_COMPLETED
        )
        assert len(done) == 1, "one dispatch must lose the race first"
        loser = next(iter(done))
        with pytest.raises(DuplicateRequestError):
            await loser
        winner = next(iter(pending))
        assert len(sock.sent) == 1
        request_id = sock.sent[0]["request_id"]
        assert request_id == "req-race"
        connection.pending[request_id].set_result(_ok_answer(request_id))
        outcome = await winner
        assert outcome["status"] == "ok"
        assert runs.get_run("req-race")["status"] == "completed"

    asyncio.run(_run())


def test_second_concurrent_send_to_the_same_chat_is_chat_busy(tmp_studio_root):
    """Two devices sending to the same chat at once: the first dispatch
    holds the chat's run slot, the second is refused chat_busy with the
    limit named — never two tool calls interleaved on one chat."""
    _paired_node()
    sock, connection = _register_channel()

    async def _run():
        first, request_id = await _dispatch_task(sock, connection)
        with pytest.raises(ChatBusyError) as excinfo:
            await dispatch_tool_request(
                NODE_ID,
                chat_id = "chat-1",
                tool = "terminal",
                args = {"command": "echo hi"},
                deadline_ms = int(time.time() * 1000) + 60_000,
            )
        assert excinfo.value.limit == 1
        assert len(sock.sent) == 1
        connection.pending[request_id].set_result(_ok_answer(request_id))
        assert (await first)["status"] == "ok"

    asyncio.run(_run())


# ---------------------------------------------------------------------------
# Revoke mid-run: the run is cancelled, closed as revoked, channel closed
# ---------------------------------------------------------------------------


def test_revoke_mid_run_closes_the_run_as_revoked(tmp_studio_root):
    """A grant revoked while a run is in flight closes the run as
    failed/revoked — not as a generic channel drop — with the output
    streamed so far kept, and an audit row naming the revoke."""
    _paired_node()
    sock, connection = _register_channel()

    async def _run():
        task, request_id = await _dispatch_task(sock, connection)
        connection.progress[request_id]("partial\n")
        grants_db.revoke_paired_node(NODE_ID, int(time.time() * 1000))
        registry.unregister(NODE_ID, sock)
        with pytest.raises(ConnectionError):
            await task

    asyncio.run(_run())
    record = runs.get_run(sock.sent[0]["request_id"])
    assert record["status"] == "failed"
    assert record["reason"] == "revoked"
    assert record["output"] == "partial\n"
    failed = [
        row
        for row in audit.list_events(request_id = record["request_id"])
        if row["event"] == "failed"
    ]
    assert len(failed) == 1
    assert failed[0]["reason"] == "revoked"


def test_revoke_endpoint_closes_the_live_channel(tmp_studio_root):
    """Revoking through the API closes the node's live channel now, so
    the run does not keep going until the next heartbeat."""
    from core.executor.capabilities import EXECUTOR_PROTOCOL_VERSION
    from core.executor.channel import build_hello

    private = Ed25519PrivateKey.generate()
    public_key = base64.b64encode(
        private.public_key().public_bytes(
            encoding = serialization.Encoding.Raw,
            format = serialization.PublicFormat.Raw,
        )
    ).decode("ascii")

    class _Identity:
        def __init__(self, install_id, key):
            self.install_id = install_id
            self._key = key

        def sign(self, data: bytes) -> bytes:
            return self._key.sign(data)

    grants_db.record_paired_node(
        NODE_ID,
        public_key,
        "desktop",
        int(time.time() * 1000),
        capabilities = CAPABILITIES,
        version = str(EXECUTOR_PROTOCOL_VERSION),
        executor_enabled = True,
    )
    identity = _Identity(NODE_ID, private)
    hello = build_hello(identity, CAPABILITIES, now_ms = int(time.time() * 1000))
    client = _client()
    with client.websocket_connect("/api/executor/channel") as ws:
        ws.send_json(hello)
        assert ws.receive_json()["type"] == "hello_ack"
        assert registry.is_connected(NODE_ID)
        response = client.delete(f"/api/executor/nodes/{NODE_ID}")
        assert response.status_code == 200
        assert response.json() == {"revoked": True}
        # The hub closed the socket: the next read is a disconnect.
        with pytest.raises(Exception):
            ws.receive_json()
    # Leaving the websocket block completes the close handshake; the
    # server-side handler then unregisters in its finally, so poll
    # briefly for the registry to clear.
    deadline = time.time() + 5
    while registry.is_connected(NODE_ID) and time.time() < deadline:
        time.sleep(0.05)
    assert not registry.is_connected(NODE_ID)
    revoked = [
        row
        for row in audit.list_events(node_install_id = NODE_ID)
        if row["event"] == "grant_revoked"
    ]
    assert len(revoked) == 1


# ---------------------------------------------------------------------------
# Late results: audited and discarded, never overwriting the settled outcome
# ---------------------------------------------------------------------------


def test_late_result_is_audited_and_discarded(tmp_studio_root):
    """A tool_result that arrives after its run settled as failed/timeout
    is recorded in the audit log as a late result and discarded: the run
    keeps its timeout outcome and its output."""
    from routes.executor import _resolve_tool_answer

    _paired_node()
    sock, connection = _register_channel()
    runs.create_run(
        request_id = "req-late",
        chat_id = "chat-1",
        node_install_id = NODE_ID,
        tool = "terminal",
        command = "echo hi",
    )
    runs.append_output("req-late", "partial\n")
    assert runs.finish_run(
        "req-late", status = runs.STATUS_FAILED, reason = "timeout"
    )
    resolved = _resolve_tool_answer(
        connection,
        {
            "type": "tool_result",
            "request_id": "req-late",
            "status": "ok",
            "exit_code": 0,
            "output": "partial\nlate\n",
            "duration_ms": 5,
            "truncated": False,
            "timed_out": False,
            "cancelled": False,
        },
    )
    assert resolved is False
    record = runs.get_run("req-late")
    assert record["status"] == "failed"
    assert record["reason"] == "timeout"
    assert record["output"] == "partial\n"
    late = [
        row
        for row in audit.list_events(request_id = "req-late")
        if row["event"] == "late_result"
    ]
    assert len(late) == 1
    assert late[0]["outcome"] == "discarded"
    assert late[0]["reason"] == "late_result"
    assert "failed" in late[0]["detail"] and "timeout" in late[0]["detail"]


def test_answer_for_a_pending_dispatch_resolves_and_an_orphan_is_dropped(
    tmp_studio_root,
):
    """The same helper resolves a live answer to its future, and drops an
    answer for an unknown request id without an audit row."""
    from routes.executor import _resolve_tool_answer

    _paired_node()
    sock, connection = _register_channel()
    loop = asyncio.new_event_loop()
    future = loop.create_future()
    connection.pending["req-live"] = future
    resolved = _resolve_tool_answer(
        connection,
        {
            "type": "tool_result",
            "request_id": "req-live",
            "status": "ok",
            "exit_code": 0,
            "output": "hi\n",
            "duration_ms": 5,
            "truncated": False,
            "timed_out": False,
            "cancelled": False,
        },
    )
    assert resolved is True
    assert future.result()["status"] == "ok"
    assert _resolve_tool_answer(
        connection,
        {"type": "tool_result", "request_id": "req-orphan", "status": "ok"},
    ) is False
    assert audit.list_events(request_id = "req-orphan") == []
    loop.close()


def test_answer_carries_the_nodes_sandbox_report(tmp_studio_root):
    """The node's tool_result carries a sandbox block (level, backend,
    os_isolated); the resolved outcome must carry it too, or the run
    record never learns what actually confined the run. A malformed
    sandbox value is dropped to None, never passed through."""
    from routes.executor import _resolve_tool_answer

    _paired_node()
    sock, connection = _register_channel()
    loop = asyncio.new_event_loop()
    future = loop.create_future()
    connection.pending["req-sandboxed"] = future
    resolved = _resolve_tool_answer(
        connection,
        {
            "type": "tool_result",
            "request_id": "req-sandboxed",
            "status": "ok",
            "exit_code": 0,
            "output": "hi\n",
            "duration_ms": 5,
            "truncated": False,
            "timed_out": False,
            "cancelled": False,
            "sandbox": {
                "level": "low",
                "backend": None,
                "os_isolated": False,
            },
        },
    )
    assert resolved is True
    assert future.result()["sandbox"] == {
        "level": "low",
        "backend": None,
        "os_isolated": False,
    }

    future2 = loop.create_future()
    connection.pending["req-unsandboxed"] = future2
    assert _resolve_tool_answer(
        connection,
        {
            "type": "tool_result",
            "request_id": "req-unsandboxed",
            "status": "ok",
            "sandbox": "high",
        },
    ) is True
    assert future2.result()["sandbox"] is None
    loop.close()


# ---------------------------------------------------------------------------
# Target switch mid-run: the running run keeps its pinned node
# ---------------------------------------------------------------------------


def test_target_switch_mid_run_keeps_the_pinned_node(tmp_studio_root):
    """A generation run pins its executor at creation; changing the
    chat's target afterwards still resolves the running run to the old
    node, and only the next run sees the new one."""
    from storage import chat_generation_runs_db as runs_db
    from storage import studio_db
    from core.executor.remote_run import resolve_chat_executor

    _paired_node(NODE_ID, "desktop")
    _paired_node(OTHER_NODE_ID, "laptop")
    studio_db.upsert_chat_thread(
        {
            "id": "thread-1",
            "title": "Chat",
            "modelType": "base",
            "modelId": "local",
            "createdAt": 1,
            "executor": NODE_ID,
        }
    )
    studio_db.upsert_chat_message(
        {
            "id": "user-1",
            "threadId": "thread-1",
            "role": "user",
            "content": [{"type": "text", "text": "Hello"}],
            "createdAt": 2,
        }
    )
    run, created = runs_db.create_run(
        run_id = "run-1",
        owner_subject = "alice",
        thread_id = "thread-1",
        user_message_id = "user-1",
        assistant_message_id = "assistant-1",
        request_payload = {
            "model": "local",
            "messages": [{"role": "user", "content": "Hello"}],
            "stream": True,
        },
    )
    assert created is True
    assert run["executor"] == NODE_ID
    assert resolve_chat_executor("thread-1") == NODE_ID
    # The user switches the chat's target mid-run: the running run stays.
    studio_db.upsert_chat_thread(
        {
            "id": "thread-1",
            "title": "Chat",
            "modelType": "base",
            "modelId": "local",
            "createdAt": 1,
            "executor": OTHER_NODE_ID,
        }
    )
    assert resolve_chat_executor("thread-1") == NODE_ID
    token = runs_db.get_worker_token("run-1")
    finished = runs_db.finish_run(
        "run-1", worker_token = token, status = "completed"
    )
    assert finished is not None
    assert resolve_chat_executor("thread-1") == OTHER_NODE_ID


# ---------------------------------------------------------------------------
# Node side: a revoked hello is fatal, not a reconnect loop
# ---------------------------------------------------------------------------


def test_node_stops_reconnecting_when_the_hub_revokes(monkeypatch):
    """When the hub refuses the hello as revoked, the node raises
    ChannelStoppedError — run_forever treats that as fatal — instead of
    retrying the dead grant forever."""
    private = Ed25519PrivateKey.generate()

    class _Identity:
        install_id = NODE_ID

        def sign(self, data: bytes) -> bytes:
            return private.sign(data)

    monkeypatch.setattr(
        "core.executor.node_channel.node_identity", lambda: _Identity()
    )
    monkeypatch.setattr(
        "core.executor.node_channel.node_capabilities",
        lambda: {"os": "linux", "shell": "bash", "tools": []},
    )
    # run_connection imports get_node_tier locally from core.executor.tiers,
    # so the patch belongs on that module, not on node_channel.
    monkeypatch.setattr(
        "core.executor.tiers.get_node_tier", lambda hub_id: "approve"
    )

    class _FakeWebSocket:
        def __init__(self, inbound):
            self._inbound = list(inbound)
            self.sent = []

        async def send(self, text):
            self.sent.append(json.loads(text))

        async def recv(self):
            return self._inbound.pop(0)

    channel = NodeChannel("http://hub:8787", HUB_ID)
    ack = json.dumps(
        {
            "type": "error",
            "reason": "revoked",
            "detail": "This node's grant is revoked.",
        }
    )
    fake = _FakeWebSocket([ack])
    with pytest.raises(ChannelStoppedError, match = "revoked"):
        asyncio.run(channel.run_connection(fake))


# ---------------------------------------------------------------------------
# Live wire: real node against a real hub over TCP
# ---------------------------------------------------------------------------


def _serve_live_hub(port: int):
    """A real uvicorn hub on 127.0.0.1:port, paired with this install as
    both hub and node; returns (server, thread). The caller stops it."""
    import httpx
    import uvicorn

    from core.executor.identity import node_identity
    from routes import executor as executor_routes
    from utils import executor_enabled as enabled_mod

    identity = node_identity()
    node_id = identity.install_id
    grants_db.record_paired_node(
        node_id,
        identity.public_key_b64,
        "desktop",
        int(time.time() * 1000),
        capabilities = CAPABILITIES,
        version = "1",
        executor_enabled = True,
    )
    grants_db.record_paired_hub(
        INSTALL_ID,
        base64.b64encode(b"\x02" * 32).decode("ascii"),
        f"http://127.0.0.1:{port}",
        int(time.time() * 1000),
    )
    enabled_mod.set_executor_enabled(True)
    app = FastAPI()
    app.include_router(executor_routes.router, prefix = "/api/executor")
    app.dependency_overrides[get_current_subject] = lambda: "owner"
    app.dependency_overrides[authenticated_via_api_key] = lambda: False
    config = uvicorn.Config(app, host = "127.0.0.1", port = port, log_level = "error")
    server = uvicorn.Server(config)
    thread = threading.Thread(target = server.run, daemon = True)
    thread.start()
    deadline = time.time() + 15
    while time.time() < deadline:
        try:
            with httpx.Client(timeout = 2) as client:
                if (
                    client.get(f"http://127.0.0.1:{port}/api/executor/role").status_code
                    == 200
                ):
                    break
        except httpx.HTTPError:
            time.sleep(0.1)
    else:
        pytest.fail("test server did not start")
    return server, thread, node_id


def _stop_live_hub(server, thread):
    server.should_exit = True
    thread.join(timeout = 10)


def test_live_wire_timeout_kills_the_run(tmp_studio_root):
    """A command that outruns its deadline is killed on the node
    (process group) and closes as failed/timeout on the hub, with the
    output streamed before the deadline kept — and the user sees the
    timeout, not a generic error."""
    import httpx

    port = 18788
    server, thread, node_id = _serve_live_hub(port)
    try:

        async def drive():
            channel = NodeChannel(f"http://127.0.0.1:{port}", INSTALL_ID)
            task = asyncio.create_task(channel.run_forever())
            try:
                for _ in range(100):
                    if channel.connected:
                        break
                    await asyncio.sleep(0.05)
                assert channel.connected, "node channel did not connect"

                def _dispatch():
                    with httpx.Client(timeout = 15) as client:
                        return client.post(
                            f"http://127.0.0.1:{port}/api/executor/nodes/"
                            f"{node_id}/tool-request",
                            json = {
                                "chat_id": "chat-1",
                                "tool": "terminal",
                                "args": {"command": "echo started; sleep 30"},
                                "deadline_ms": int(time.time() * 1000) + 1_000,
                            },
                        )

                response = await asyncio.to_thread(_dispatch)
                assert response.status_code == 200, response.text
                body = response.json()
                assert body["timed_out"] is True
            finally:
                channel.stop()
                task.cancel()
                try:
                    await task
                except (asyncio.CancelledError, Exception):
                    pass

        asyncio.run(drive())
    finally:
        _stop_live_hub(server, thread)
    found = runs.list_runs(chat_id = "chat-1")
    assert len(found) == 1
    assert found[0]["status"] == "failed"
    assert found[0]["reason"] == "timeout"
    assert "started" in found[0]["output"]
    # The hub and the node share one audit table in this live-wire setup,
    # so the node's own timeout row is in here too: filter to the hub's.
    failed = [
        row
        for row in audit.list_events(request_id = found[0]["request_id"])
        if row["event"] == "failed" and row["reason"] == "timeout"
    ]
    assert len(failed) == 1


def test_live_wire_channel_drop_mid_run_fails_the_run(tmp_studio_root):
    """The node going away mid-run ends the run failed/channel_closed on
    the hub, with the output streamed so far kept — never left running,
    never silently restarted."""
    import httpx

    port = 18789
    server, thread, node_id = _serve_live_hub(port)
    try:

        async def drive():
            channel = NodeChannel(f"http://127.0.0.1:{port}", INSTALL_ID)
            task = asyncio.create_task(channel.run_forever())
            try:
                for _ in range(100):
                    if channel.connected:
                        break
                    await asyncio.sleep(0.05)
                assert channel.connected, "node channel did not connect"

                result: dict = {}

                def _dispatch():
                    with httpx.Client(timeout = 30) as client:
                        response = client.post(
                            f"http://127.0.0.1:{port}/api/executor/nodes/"
                            f"{node_id}/tool-request",
                            json = {
                                "chat_id": "chat-1",
                                "tool": "terminal",
                                # seq prints ~9 KB before sleeping: the
                                # node's reader only releases output in
                                # 4 KiB chunks, so a short print would not
                                # stream mid-run at all. "1000" sits inside
                                # the first chunk; "1999" only arrives with
                                # the final chunk when the command ends.
                                "args": {"command": "seq 1 2000; sleep 30"},
                                "deadline_ms": int(time.time() * 1000) + 60_000,
                            },
                        )
                    result["status"] = response.status_code
                    result["body"] = response.text

                dispatch_thread = threading.Thread(target = _dispatch, daemon = True)
                dispatch_thread.start()
                # Wait until the run is live and its first output streamed.
                deadline = time.time() + 15
                while time.time() < deadline:
                    found = runs.list_runs(chat_id = "chat-1")
                    if (
                        found
                        and found[0]["status"] == "running"
                        and "1000" in found[0]["output"]
                    ):
                        break
                    await asyncio.sleep(0.05)
                else:
                    pytest.fail("the run never started streaming")
                # The node goes away mid-run: the channel drops.
                channel.stop()
                task.cancel()
                try:
                    await task
                except (asyncio.CancelledError, Exception):
                    pass
                dispatch_thread.join(timeout = 15)
                assert result.get("status") == 409, result
            finally:
                try:
                    channel.stop()
                    task.cancel()
                    await task
                except (asyncio.CancelledError, Exception):
                    pass

        asyncio.run(drive())
    finally:
        _stop_live_hub(server, thread)
    found = runs.list_runs(chat_id = "chat-1")
    assert len(found) == 1
    assert found[0]["status"] == "failed"
    assert found[0]["reason"] == "channel_closed"
    assert "1000" in found[0]["output"]
    assert found[0]["output_chars"] > 4000
    failed = [
        row
        for row in audit.list_events(request_id = found[0]["request_id"])
        if row["event"] == "failed" and row["reason"] == "channel_closed"
    ]
    assert len(failed) == 1
