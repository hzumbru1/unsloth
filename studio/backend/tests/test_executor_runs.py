# SPDX-License-Identifier: AGPL-3.0-only
# Copyright 2026-present the Unsloth AI Inc. team. All rights reserved. See /studio/LICENSE.AGPL-3.0

"""Durable executor runs: the hub-side record, dispatch wiring, and routes.

Covers: the run store (create, streamed output with its cap, terminal
transitions that only move a run still running, list filters and preview,
startup reconciliation to interrupted), the dispatch integration (a run
is created when the envelope goes out, progress lands in the record,
completion/rejection/channel-drop close it with the named outcome, a
refused dispatch leaves no record), and the runs routes (list, single
run with full output, 404).
"""

from __future__ import annotations

import asyncio
import base64
import time

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from auth.authentication import authenticated_via_api_key, get_current_subject
from core.executor import audit, grants_db, runs
from core.executor.channel import ChannelConnection, registry
from core.executor.dispatch import NodeBusyError, dispatch_tool_request
from core.executor.limits import chat_rate_limiter
from core.executor.terminal import set_node_folders

INSTALL_ID = "0123456789abcdef" * 4
NODE_ID = "a" * 64
NOW_MS = 1_800_000_000_000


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


def _paired_node():
    grants_db.record_paired_node(
        NODE_ID,
        base64.b64encode(b"\x01" * 32).decode("ascii"),
        "desktop",
        int(time.time() * 1000),
        executor_enabled = True,
    )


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


def _client(subject: str | None, *, via_api_key: bool = False):
    from routes import executor as executor_routes

    app = FastAPI()
    app.include_router(executor_routes.router, prefix = "/api/executor")
    if subject is not None:
        app.dependency_overrides[get_current_subject] = lambda: subject
    app.dependency_overrides[authenticated_via_api_key] = lambda: via_api_key
    return TestClient(app)


async def _dispatch_task(sock, connection, **kwargs):
    """Start a dispatch; returns (task, request_id) once the envelope is out."""
    task = asyncio.create_task(
        dispatch_tool_request(
            NODE_ID,
            chat_id = kwargs.get("chat_id", "chat-1"),
            tool = "terminal",
            args = {"command": kwargs.get("command", "echo hi")},
            deadline_ms = int(time.time() * 1000) + 60_000,
            on_progress = kwargs.get("on_progress"),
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
# Run store
# ---------------------------------------------------------------------------


def test_create_and_get_round_trip(tmp_studio_root):
    assert runs.create_run(
        request_id = "req-1",
        chat_id = "chat-1",
        node_install_id = NODE_ID,
        command = "echo hi",
        working_folder = "/work",
        approved = True,
    )
    record = runs.get_run("req-1")
    assert record is not None
    assert record["status"] == "running"
    assert record["chat_id"] == "chat-1"
    assert record["node_install_id"] == NODE_ID
    assert record["tool"] == "terminal"
    assert record["command"] == "echo hi"
    assert record["working_folder"] == "/work"
    assert record["approved"] is True
    assert record["output"] == ""
    assert record["output_chars"] == 0
    assert record["exit_code"] is None
    assert record["completed_at"] is None
    assert runs.get_run("missing") is None


def test_create_is_idempotent(tmp_studio_root):
    assert runs.create_run(request_id = "req-1", chat_id = "chat-1", node_install_id = NODE_ID)
    assert not runs.create_run(request_id = "req-1", chat_id = "chat-1", node_install_id = NODE_ID)
    assert runs.get_run("req-1")["status"] == "running"


def test_append_output_grows_and_caps(tmp_studio_root):
    runs.create_run(request_id = "req-1", chat_id = "chat-1", node_install_id = NODE_ID)
    runs.append_output("req-1", "hello ")
    runs.append_output("req-1", "world")
    record = runs.get_run("req-1")
    assert record["output"] == "hello world"
    assert record["output_chars"] == 11
    assert record["truncated"] is False
    big = "x" * (runs.MAX_STORED_OUTPUT_CHARS + 100)
    runs.append_output("req-1", big)
    record = runs.get_run("req-1")
    assert record["output_chars"] == runs.MAX_STORED_OUTPUT_CHARS
    assert len(record["output"]) == runs.MAX_STORED_OUTPUT_CHARS
    assert record["truncated"] is True
    # Past the cap, further chunks are dropped, not appended.
    runs.append_output("req-1", "more")
    assert runs.get_run("req-1")["output_chars"] == runs.MAX_STORED_OUTPUT_CHARS


def test_append_after_terminal_is_dropped(tmp_studio_root):
    runs.create_run(request_id = "req-1", chat_id = "chat-1", node_install_id = NODE_ID)
    runs.append_output("req-1", "before")
    assert runs.finish_run("req-1", status = runs.STATUS_COMPLETED, exit_code = 0)
    runs.append_output("req-1", "after")
    record = runs.get_run("req-1")
    assert record["output"] == "before"
    assert record["output_chars"] == 6


def test_finish_only_moves_a_running_run(tmp_studio_root):
    runs.create_run(request_id = "req-1", chat_id = "chat-1", node_install_id = NODE_ID)
    assert runs.finish_run(
        "req-1",
        status = runs.STATUS_COMPLETED,
        exit_code = 0,
        duration_ms = 42,
        output = "hi",
    )
    record = runs.get_run("req-1")
    assert record["status"] == "completed"
    assert record["exit_code"] == 0
    assert record["duration_ms"] == 42
    assert record["completed_at"] is not None
    # A late second outcome cannot overwrite the first.
    assert not runs.finish_run("req-1", status = runs.STATUS_FAILED, reason = "error")
    assert runs.get_run("req-1")["status"] == "completed"
    assert runs.get_run("req-1")["exit_code"] == 0
    assert not runs.finish_run("missing", status = runs.STATUS_FAILED)
    assert not runs.finish_run("req-1", status = "bogus")


def test_finish_prefers_the_longer_result_output(tmp_studio_root):
    # A progress frame dropped because no callback was registered: the
    # result's output is authoritative and replaces the short prefix.
    runs.create_run(request_id = "req-1", chat_id = "chat-1", node_install_id = NODE_ID)
    runs.append_output("req-1", "hi")
    runs.finish_run("req-1", status = runs.STATUS_COMPLETED, exit_code = 0, output = "hi there")
    assert runs.get_run("req-1")["output"] == "hi there"
    # But a result shorter than what streamed never erases streamed text.
    runs.create_run(request_id = "req-2", chat_id = "chat-1", node_install_id = NODE_ID)
    runs.append_output("req-2", "streamed text")
    runs.finish_run("req-2", status = runs.STATUS_COMPLETED, exit_code = 0, output = "short")
    assert runs.get_run("req-2")["output"] == "streamed text"


def test_list_runs_filters_and_previews(tmp_studio_root):
    runs.create_run(request_id = "req-1", chat_id = "chat-1", node_install_id = NODE_ID, command = "one")
    runs.create_run(request_id = "req-2", chat_id = "chat-1", node_install_id = NODE_ID, command = "two")
    runs.create_run(request_id = "req-3", chat_id = "chat-2", node_install_id = NODE_ID, command = "three")
    runs.append_output("req-1", "z" * 20_000)
    runs.finish_run("req-1", status = runs.STATUS_COMPLETED, exit_code = 0)
    listed = runs.list_runs(chat_id = "chat-1")
    assert [row["request_id"] for row in listed] == ["req-2", "req-1"]
    by_id = {row["request_id"]: row for row in listed}
    # The list carries a preview, with the full length alongside it.
    assert len(by_id["req-1"]["output"]) == runs.LIST_OUTPUT_PREVIEW_CHARS
    assert by_id["req-1"]["output_chars"] == 20_000
    assert runs.list_runs(chat_id = "chat-2")[0]["request_id"] == "req-3"
    assert runs.list_runs(chat_id = "chat-1", status = "completed")[0]["request_id"] == "req-1"
    assert runs.list_runs(chat_id = "chat-1", status = "running")[0]["request_id"] == "req-2"
    assert runs.list_runs(chat_id = "missing") == []
    whole = runs.list_runs(chat_id = "chat-1", output_preview_chars = None)
    assert len(whole[1]["output"]) == 20_000


def test_list_running(tmp_studio_root):
    runs.create_run(request_id = "req-1", chat_id = "chat-1", node_install_id = NODE_ID)
    runs.create_run(request_id = "req-2", chat_id = "chat-1", node_install_id = NODE_ID)
    runs.finish_run("req-2", status = runs.STATUS_COMPLETED, exit_code = 0)
    assert [row["request_id"] for row in runs.list_running()] == ["req-1"]


def test_reconcile_interrupted_runs(tmp_studio_root):
    runs.create_run(request_id = "req-1", chat_id = "chat-1", node_install_id = NODE_ID, command = "sleep 30")
    runs.append_output("req-1", "partial output")
    runs.create_run(request_id = "req-2", chat_id = "chat-1", node_install_id = NODE_ID)
    runs.finish_run("req-2", status = runs.STATUS_COMPLETED, exit_code = 0)
    settled = runs.reconcile_interrupted_runs()
    assert settled == ["req-1"]
    record = runs.get_run("req-1")
    assert record["status"] == "interrupted"
    assert record["reason"] == "hub_restart"
    assert record["output"] == "partial output"
    assert record["completed_at"] is not None
    # The interruption is visible in the audit log, with its outcome.
    rows = audit.list_events(request_id = "req-1", event = "failed")
    assert len(rows) == 1
    assert rows[0]["outcome"] == "interrupted"
    assert rows[0]["reason"] == "hub_restart"
    assert "not re-executed" in (rows[0]["detail"] or "")
    # The completed run is untouched, and a second reconcile is a no-op.
    assert runs.get_run("req-2")["status"] == "completed"
    assert runs.reconcile_interrupted_runs() == []


# ---------------------------------------------------------------------------
# Dispatch integration
# ---------------------------------------------------------------------------


def test_dispatch_creates_and_closes_the_run(tmp_studio_root):
    _paired_node()
    sock, connection = _register_channel()
    streamed: list[str] = []

    async def _answer():
        task, request_id = await _dispatch_task(
            sock, connection, on_progress = streamed.append
        )
        record = runs.get_run(request_id)
        assert record is not None
        assert record["status"] == "running"
        assert record["command"] == "echo hi"
        assert record["chat_id"] == "chat-1"
        assert record["node_install_id"] == NODE_ID
        assert record["approved"] is False
        # Progress frames land in the record as they stream.
        connection.progress[request_id]("line1\n")
        connection.progress[request_id]("line2\n")
        assert runs.get_run(request_id)["output"] == "line1\nline2\n"
        assert streamed == ["line1\n", "line2\n"]
        connection.pending[request_id].set_result(
            _ok_answer(request_id, output = "line1\nline2\n")
        )
        outcome = await task
        assert outcome["status"] == "ok"
        record = runs.get_run(request_id)
        assert record["status"] == "completed"
        assert record["exit_code"] == 0
        assert record["duration_ms"] == 5
        assert record["output"] == "line1\nline2\n"
        assert record["completed_at"] is not None

    asyncio.run(_answer())


def test_dispatch_records_output_without_a_progress_callback(tmp_studio_root):
    """A run that finishes while nobody watches still replays its output:
    the progress callback is registered even when the caller does not
    stream, and the result's output fills any gap."""
    _paired_node()
    sock, connection = _register_channel()

    async def _answer():
        task, request_id = await _dispatch_task(sock, connection, on_progress = None)
        assert request_id in connection.progress
        connection.progress[request_id]("chunk\n")
        connection.pending[request_id].set_result(
            _ok_answer(request_id, output = "chunk\n")
        )
        await task
        assert runs.get_run(request_id)["output"] == "chunk\n"
        assert runs.get_run(request_id)["status"] == "completed"

    asyncio.run(_answer())


def test_dispatch_rejection_closes_the_run_rejected(tmp_studio_root):
    _paired_node()
    sock, connection = _register_channel()

    async def _answer():
        task, request_id = await _dispatch_task(sock, connection)
        connection.pending[request_id].set_result(
            {
                "status": "rejected",
                "request_id": request_id,
                "reason": "blocked_command",
                "detail": "Refused.",
            }
        )
        outcome = await task
        assert outcome["status"] == "rejected"
        record = runs.get_run(request_id)
        assert record["status"] == "rejected"
        assert record["reason"] == "blocked_command"
        assert record["completed_at"] is not None

    asyncio.run(_answer())


def test_dispatch_channel_drop_closes_the_run_failed(tmp_studio_root):
    """The channel dropping mid-run ends the run failed/channel_closed,
    with the output streamed so far kept — never left running."""
    _paired_node()
    sock, connection = _register_channel()

    async def _answer():
        task, request_id = await _dispatch_task(sock, connection)
        connection.progress[request_id]("partial\n")
        registry.unregister(NODE_ID, sock)
        with pytest.raises(ConnectionError):
            await task
        record = runs.get_run(request_id)
        assert record["status"] == "failed"
        assert record["reason"] == "channel_closed"
        assert record["output"] == "partial\n"
        assert record["completed_at"] is not None

    asyncio.run(_answer())


def test_refused_dispatch_leaves_no_run(tmp_studio_root):
    """A dispatch refused before the envelope goes out is not a run:
    the record is created only past every gate."""
    _paired_node()
    _sock, connection = _register_channel()
    connection.active_runs = 2  # the node's ceiling
    with pytest.raises(NodeBusyError):
        asyncio.run(
            dispatch_tool_request(
                NODE_ID,
                chat_id = "chat-1",
                tool = "terminal",
                args = {"command": "echo hi"},
                deadline_ms = int(time.time() * 1000) + 60_000,
            )
        )
    assert runs.list_runs(chat_id = "chat-1") == []


def test_dispatch_timeout_closes_the_run_failed(tmp_studio_root, monkeypatch):
    """A node that never answers fails the run with reason timeout."""
    import core.executor.dispatch as dispatch_module

    # The dispatch waits deadline + TOOL_RESULT_GRACE_S (10 s); shrink
    # the grace so the test does not wait it out.
    monkeypatch.setattr(dispatch_module, "TOOL_RESULT_GRACE_S", 0.05)
    _paired_node()
    sock, connection = _register_channel()

    async def _run():
        with pytest.raises((TimeoutError, asyncio.TimeoutError)):
            await dispatch_tool_request(
                NODE_ID,
                chat_id = "chat-1",
                tool = "terminal",
                args = {"command": "echo hi"},
                deadline_ms = int(time.time() * 1000) + 100,
                on_progress = lambda _text: None,
            )

    asyncio.run(_run())
    found = runs.list_runs(chat_id = "chat-1")
    assert len(found) == 1
    assert found[0]["status"] == "failed"
    assert found[0]["reason"] == "timeout"


# ---------------------------------------------------------------------------
# Routes
# ---------------------------------------------------------------------------


def test_runs_routes_list_and_read(tmp_studio_root):
    runs.create_run(
        request_id = "req-1",
        chat_id = "chat-1",
        node_install_id = NODE_ID,
        command = "echo hi",
        working_folder = "/work",
    )
    runs.append_output("req-1", "z" * 20_000)
    runs.finish_run("req-1", status = runs.STATUS_COMPLETED, exit_code = 0, output = "z" * 20_000)
    runs.create_run(
        request_id = "req-2",
        chat_id = "chat-1",
        node_install_id = NODE_ID,
        command = "sleep 30",
    )
    with _client("owner") as client:
        listed = client.get("/api/executor/runs", params = {"chat_id": "chat-1"})
        assert listed.status_code == 200, listed.text
        body = listed.json()
        assert body["count"] == 2
        by_id = {row["request_id"]: row for row in body["runs"]}
        # The list carries a preview of the output, not the whole thing.
        assert by_id["req-1"]["output_preview"] is True
        assert len(by_id["req-1"]["output"]) == runs.LIST_OUTPUT_PREVIEW_CHARS
        assert by_id["req-1"]["output_chars"] == 20_000
        assert by_id["req-1"]["status"] == "completed"
        assert by_id["req-1"]["exit_code"] == 0
        assert by_id["req-2"]["status"] == "running"
        # The single run returns the whole stored output.
        single = client.get("/api/executor/runs/req-1")
        assert single.status_code == 200, single.text
        assert single.json()["output_preview"] is False
        assert len(single.json()["output"]) == 20_000
        assert single.json()["command"] == "echo hi"
        assert single.json()["working_folder"] == "/work"
        missing = client.get("/api/executor/runs/nope")
        assert missing.status_code == 404


def test_runs_routes_filter_by_node_and_status(tmp_studio_root):
    runs.create_run(request_id = "req-1", chat_id = "chat-1", node_install_id = NODE_ID)
    runs.create_run(request_id = "req-2", chat_id = "chat-2", node_install_id = NODE_ID)
    runs.finish_run("req-2", status = runs.STATUS_COMPLETED, exit_code = 0)
    with _client("owner") as client:
        by_node = client.get(
            "/api/executor/runs", params = {"node_install_id": NODE_ID}
        )
        assert by_node.json()["count"] == 2
        running = client.get("/api/executor/runs", params = {"status": "running"})
        assert [row["request_id"] for row in running.json()["runs"]] == ["req-1"]
        empty = client.get("/api/executor/runs", params = {"chat_id": "chat-9"})
        assert empty.json() == {"runs": [], "count": 0}
