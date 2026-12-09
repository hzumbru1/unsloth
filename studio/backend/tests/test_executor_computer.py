# SPDX-License-Identifier: AGPL-3.0-only
# Copyright 2026-present the Unsloth AI Inc. team. All rights reserved. See /studio/LICENSE.AGPL-3.0

"""Computer use on an executor node: frames, input, tiers, audit, dispatch."""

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
from core.executor import audit, frames as frame_store, grants_db, runs
from core.executor.capabilities import EXECUTOR_PROTOCOL_VERSION, node_capabilities
from core.executor.channel import registry
from core.executor.computer import (
    check_computer_tier,
    classify_computer_actions,
    computer_needs_approval,
    describe_computer_args,
    frame_envelope,
)
from core.executor.node_channel import NodeChannel
from core.executor.tiers import set_node_tier

INSTALL_ID = "0123456789abcdef" * 4
HUB_ID = "b" * 64
NODE_ID = "a" * 64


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

    async def recv(self):
        if not self._inbound:
            await asyncio.sleep(3600)
        return self._inbound.pop(0)


@pytest.fixture
def tmp_studio_root(tmp_path, monkeypatch):
    """A fresh install root, with the virtual computer-use backend."""
    monkeypatch.setenv("UNSLOTH_STUDIO_HOME", str(tmp_path))
    monkeypatch.setenv("UNSLOTH_STUDIO_COMPUTER_USE_BACKEND", "virtual")
    share = tmp_path / "share"
    share.mkdir()
    (share / "studio_install_id").write_text(INSTALL_ID + "\n", encoding = "utf-8")
    grants_db.reset_schema_state_for_tests()
    registry._connections.clear()
    frame_store.clear_for_tests()
    from core.inference.computer_use.backends import reset_backend

    reset_backend()
    yield tmp_path
    reset_backend()


def _fake_identity(monkeypatch):
    private, _public_key = _keypair()
    identity = _Identity(NODE_ID, private)
    monkeypatch.setattr(
        "core.executor.node_channel.node_identity", lambda: identity
    )
    return identity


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
    tool,
    args,
    request_id = "req-1",
    approved = False,
    deadline_ms = None,
):
    """Drive one node-side computer request through a fake socket; return sent frames."""
    _fake_identity(monkeypatch)
    channel = NodeChannel("http://hub:8787", HUB_ID)
    ack = json.dumps(
        {"type": "hello_ack", "version": "1", "hub_install_id": HUB_ID}
    )
    request = json.dumps(
        {
            "type": "tool_request",
            "request_id": request_id,
            "chat_id": "chat-1",
            "tool": tool,
            "args": args,
            "deadline_ms": deadline_ms or int(time.time() * 1000) + 30_000,
            "working_folder": None,
            "approved": approved,
        }
    )
    fake = _FakeWebSocket([ack, request])
    _drive(channel, fake)
    return fake.sent


def _terminal(sent):
    return next(
        (f for f in sent if f["type"] in ("tool_result", "tool_reject")), None
    )


def _client(subject: str | None = "owner"):
    from routes import executor as executor_routes

    app = FastAPI()
    app.include_router(executor_routes.router, prefix = "/api/executor")
    if subject is not None:
        app.dependency_overrides[get_current_subject] = lambda: subject
    app.dependency_overrides[authenticated_via_api_key] = lambda: False
    return TestClient(app)


# ---------------------------------------------------------------------------
# Classification and tiers
# ---------------------------------------------------------------------------


def test_classify_move_is_input_not_destructive():
    kind, destructive, _detail = classify_computer_actions(
        {"action": "move", "x": 500, "y": 500}
    )
    assert kind == "input"
    assert destructive is False


def test_classify_screenshot_is_read_not_destructive():
    kind, destructive, _detail = classify_computer_actions({"action": "screenshot"})
    assert kind == "read"
    assert destructive is False


def test_classify_click_drag_submit_and_risky_key_are_destructive():
    for args in (
        {"action": "click", "x": 500, "y": 500},
        {"action": "drag", "x": 100, "y": 100, "to_x": 200, "to_y": 200},
        {"action": "type", "text": "hi", "submit": True},
        {"action": "key", "keys": "alt+f4"},
    ):
        kind, destructive, detail = classify_computer_actions(args)
        assert kind == "input"
        assert destructive is True, args
        assert detail


def test_classify_plain_type_and_benign_key_are_not_destructive():
    for args in (
        {"action": "type", "text": "hello"},
        {"action": "key", "keys": "ctrl+a"},
        {"action": "scroll", "direction": "down", "amount": 3},
    ):
        _kind, destructive, _detail = classify_computer_actions(args)
        assert destructive is False, args


def test_classify_blocked_chord_raises():
    with pytest.raises(ValueError, match = "never sent"):
        classify_computer_actions({"action": "key", "keys": "ctrl+alt+delete"})


def test_classify_unparseable_args_raises():
    with pytest.raises(ValueError):
        classify_computer_actions({"action": "explode"})


def test_tier_restricted_refuses_input_and_asks_for_screenshots():
    allowed, reason, _detail = check_computer_tier(
        "restricted", args = {"action": "move", "x": 1, "y": 1}
    )
    assert allowed is False
    assert reason == "tier_denied"
    allowed, reason, _detail = check_computer_tier(
        "restricted", args = {"action": "screenshot"}
    )
    assert allowed is False
    assert reason == "tier_denied"
    allowed, _reason, _detail = check_computer_tier(
        "restricted", args = {"action": "screenshot"}, approved = True
    )
    assert allowed is True


def test_tier_approve_and_full_ask_only_for_destructive():
    for tier in ("approve", "full"):
        allowed, _r, _d = check_computer_tier(
            tier, args = {"action": "move", "x": 1, "y": 1}
        )
        assert allowed is True, tier
        allowed, reason, _d = check_computer_tier(
            tier, args = {"action": "click", "x": 1, "y": 1}
        )
        assert allowed is False, tier
        assert reason == "destructive_denied"
        allowed, _r, _d = check_computer_tier(
            tier, args = {"action": "click", "x": 1, "y": 1}, approved = True
        )
        assert allowed is True, tier


def test_describe_never_includes_typed_text_in_full():
    text = "s3cr3t-password-that-must-not-appear-in-any-log"
    summary = describe_computer_args({"action": "type", "text": text})
    assert text not in summary
    assert "Type" in summary


def test_computer_needs_approval():
    assert computer_needs_approval({"action": "move", "x": 1, "y": 1}, "approve") is False
    assert computer_needs_approval({"action": "click", "x": 1, "y": 1}, "approve") is True
    assert computer_needs_approval({"action": "move", "x": 1, "y": 1}, "restricted") is True
    assert computer_needs_approval({"action": "screenshot"}, "full") is False
    assert computer_needs_approval({"action": "explode"}, "full") is False


def test_capabilities_advertise_computer_tools_when_backend_available(
    tmp_studio_root,
):
    assert node_capabilities()["tools"] == ["terminal", "screenshot", "computer"]


def test_frame_envelope_is_empty_without_a_frame():
    assert frame_envelope(None) == ""
    assert frame_envelope({}) == ""


# ---------------------------------------------------------------------------
# Frame store: transient, latest only
# ---------------------------------------------------------------------------


def test_frame_store_keeps_only_the_latest(tmp_studio_root):
    frame_store.store_frame(
        "chat-1",
        {"data": "aGVsbG8=", "width": 10, "height": 10},
        request_id = "r1",
        node_install_id = NODE_ID,
    )
    frame_store.store_frame(
        "chat-1",
        {"data": "d29ybGQ=", "width": 20, "height": 20},
        request_id = "r2",
        node_install_id = NODE_ID,
    )
    latest = frame_store.latest_frame("chat-1")
    assert latest is not None
    assert latest["request_id"] == "r2"
    assert latest["width"] == 20
    assert frame_store.latest_frame("chat-2") is None


def test_frame_store_ignores_a_frame_without_pixels(tmp_studio_root):
    frame_store.store_frame(
        "chat-1", {}, request_id = "r1", node_install_id = NODE_ID
    )
    assert frame_store.latest_frame("chat-1") is None


# ---------------------------------------------------------------------------
# Node side: screenshots and input through a fake socket
# ---------------------------------------------------------------------------


def test_node_screenshot_returns_a_frame(tmp_studio_root, monkeypatch):
    sent = _node_request(
        monkeypatch, tool = "screenshot", args = {"action": "screenshot"}
    )
    answer = _terminal(sent)
    assert answer is not None
    assert answer["type"] == "tool_result"
    assert answer["status"] == "ok"
    assert "Screenshot captured" in answer["output"]
    frame = answer["frame"]
    assert frame["width"] == 1008
    assert frame["height"] == 616
    raw = base64.b64decode(frame["data"], validate = True)
    assert raw[:3] == b"\xff\xd8\xff"  # JPEG
    events = audit.list_events(request_id = "req-1")
    assert any(e["event"] == "started" for e in events)
    assert any(e["event"] == "completed" for e in events)
    completed = next(e for e in events if e["event"] == "completed")
    assert "Screenshot captured" in (completed["detail"] or "")
    assert frame["data"] not in (completed["detail"] or "")


def test_node_move_runs_and_returns_a_fresh_frame(tmp_studio_root, monkeypatch):
    sent = _node_request(
        monkeypatch,
        tool = "computer",
        args = {"action": "move", "x": 500, "y": 500},
    )
    answer = _terminal(sent)
    assert answer is not None
    assert answer["type"] == "tool_result"
    assert answer["status"] == "ok"
    assert "Move the pointer to (500, 500)" in answer["output"]
    assert answer["frame"] is not None
    assert answer["frame"]["width"] == 1008


def test_node_click_without_approval_is_refused(tmp_studio_root, monkeypatch):
    sent = _node_request(
        monkeypatch,
        tool = "computer",
        args = {"action": "click", "x": 500, "y": 500},
    )
    answer = _terminal(sent)
    assert answer is not None
    assert answer["type"] == "tool_reject"
    assert answer["reason"] == "destructive_denied"
    events = audit.list_events(request_id = "req-1")
    assert any(
        e["event"] == "rejected" and e["reason"] == "destructive_denied"
        for e in events
    )


def test_node_click_with_approval_runs_and_types(tmp_studio_root, monkeypatch):
    sent = _node_request(
        monkeypatch,
        tool = "computer",
        args = {
            "then": [
                {"action": "click", "x": 500, "y": 406},
                {"action": "type", "text": "hello"},
            ]
        },
        approved = True,
    )
    answer = _terminal(sent)
    assert answer is not None
    assert answer["type"] == "tool_result"
    assert answer["status"] == "ok"
    assert "Click at (500, 406)" in answer["output"]
    assert 'Type "hello"' in answer["output"]
    from core.inference.computer_use.backends import get_backend

    assert get_backend().text == "hello"


def test_node_restricted_tier_refuses_input(tmp_studio_root, monkeypatch):
    set_node_tier(HUB_ID, "restricted")
    sent = _node_request(
        monkeypatch,
        tool = "computer",
        args = {"action": "move", "x": 500, "y": 500},
    )
    answer = _terminal(sent)
    assert answer is not None
    assert answer["type"] == "tool_reject"
    assert answer["reason"] == "tier_denied"


def test_node_restricted_tier_screenshot_needs_approval(
    tmp_studio_root, monkeypatch
):
    set_node_tier(HUB_ID, "restricted")
    sent = _node_request(
        monkeypatch, tool = "screenshot", args = {"action": "screenshot"}
    )
    answer = _terminal(sent)
    assert answer is not None
    assert answer["type"] == "tool_reject"
    assert answer["reason"] == "tier_denied"
    sent = _node_request(
        monkeypatch,
        tool = "screenshot",
        args = {"action": "screenshot"},
        request_id = "req-2",
        approved = True,
    )
    answer = _terminal(sent)
    assert answer is not None
    assert answer["type"] == "tool_result"
    assert answer["status"] == "ok"


def test_node_bad_arguments_are_refused(tmp_studio_root, monkeypatch):
    sent = _node_request(
        monkeypatch, tool = "computer", args = {"action": "explode"}
    )
    answer = _terminal(sent)
    assert answer is not None
    assert answer["type"] == "tool_reject"
    assert answer["reason"] == "bad_request"


def test_node_expired_computer_request_is_refused(tmp_studio_root, monkeypatch):
    sent = _node_request(
        monkeypatch,
        tool = "screenshot",
        args = {"action": "screenshot"},
        deadline_ms = int(time.time() * 1000) - 1_000,
    )
    answer = _terminal(sent)
    assert answer is not None
    assert answer["type"] == "tool_reject"
    assert answer["reason"] == "expired"


def test_node_open_missing_app_fails_as_a_result_not_a_reject(
    tmp_studio_root, monkeypatch
):
    sent = _node_request(
        monkeypatch,
        tool = "computer",
        args = {"action": "open_app", "name": "missing"},
        approved = True,
    )
    answer = _terminal(sent)
    assert answer is not None
    assert answer["type"] == "tool_result"
    assert answer["status"] == "error"
    assert "was not done" in answer["output"]


# ---------------------------------------------------------------------------
# Hub side: frames endpoint and the confirmation decision
# ---------------------------------------------------------------------------


def test_frames_endpoint_is_404_before_any_screenshot(tmp_studio_root):
    client = _client()
    response = client.get("/api/executor/frames", params = {"chat_id": "chat-1"})
    assert response.status_code == 404


def test_needs_tool_confirmation_for_remote_computer(tmp_studio_root):
    from state.tool_policy import needs_tool_confirmation

    grants_db.record_paired_node(
        NODE_ID,
        base64.b64encode(b"\x03" * 32).decode("ascii"),
        "desktop",
        int(time.time() * 1000),
        capabilities = {
            "os": "darwin",
            "shell": "zsh",
            "tools": ["terminal", "screenshot", "computer"],
            "tier": "approve",
        },
        version = str(EXECUTOR_PROTOCOL_VERSION),
        executor_enabled = True,
    )
    kwargs = dict(
        confirm_tool_calls = True,
        bypass_permissions = False,
        permission_mode = "auto",
    )
    assert (
        needs_tool_confirmation(
            **kwargs,
            name = "computer",
            arguments = {"action": "move", "x": 1, "y": 1},
            remote_executor = NODE_ID,
        )
        is False
    )
    assert (
        needs_tool_confirmation(
            **kwargs,
            name = "computer",
            arguments = {"action": "click", "x": 1, "y": 1},
            remote_executor = NODE_ID,
        )
        is True
    )


def test_remote_computer_tool_offered_only_when_node_advertises_it(
    tmp_studio_root, monkeypatch
):
    from types import SimpleNamespace

    from routes.inference import _remote_computer_use_tool

    monkeypatch.setattr(
        "core.executor.remote_run.resolve_chat_executor",
        lambda thread_id: NODE_ID,
    )
    grants_db.record_paired_node(
        NODE_ID,
        base64.b64encode(b"\x03" * 32).decode("ascii"),
        "desktop",
        int(time.time() * 1000),
        capabilities = {"os": "darwin", "shell": "zsh", "tools": ["terminal"]},
        version = str(EXECUTOR_PROTOCOL_VERSION),
        executor_enabled = True,
    )
    payload = SimpleNamespace(thread_id = "chat-1")
    assert _remote_computer_use_tool(payload) is None
    grants_db.update_paired_node_status(
        NODE_ID,
        capabilities = {
            "os": "darwin",
            "shell": "zsh",
            "tools": ["terminal", "screenshot", "computer"],
        },
        version = str(EXECUTOR_PROTOCOL_VERSION),
        executor_enabled = True,
        now_ms = int(time.time() * 1000),
    )
    tool = _remote_computer_use_tool(payload)
    assert tool is not None
    assert tool["function"]["name"] == "computer"
    assert "remote node" in tool["function"]["description"]
    assert "0 to 1000" in tool["function"]["description"]


# ---------------------------------------------------------------------------
# Live wire: a real node answers a screenshot and a move over TCP
# ---------------------------------------------------------------------------


def test_live_wire_screenshot_and_move(tmp_studio_root, monkeypatch):
    """A real NodeChannel answers screenshot/computer dispatches through
    the HTTP endpoint; the frame lands in the chat's frame store, and the
    run record carries the action summary, never the pixels."""
    import httpx
    import uvicorn

    from core.executor.identity import node_identity
    from routes import executor as executor_routes
    from utils import executor_enabled as enabled_mod

    monkeypatch.setenv("UNSLOTH_STUDIO_COMPUTER_USE_BACKEND", "virtual")
    from core.inference.computer_use.backends import reset_backend

    reset_backend()
    identity = node_identity()
    node_id = identity.install_id
    paired_at = int(time.time() * 1000)
    grants_db.record_paired_node(
        node_id,
        identity.public_key_b64,
        "desktop",
        paired_at,
        capabilities = {
            "os": "linux",
            "shell": "bash",
            "tools": ["terminal", "screenshot", "computer"],
            "tier": "approve",
        },
        version = str(EXECUTOR_PROTOCOL_VERSION),
        executor_enabled = True,
    )
    app = FastAPI()
    app.include_router(executor_routes.router, prefix = "/api/executor")
    app.dependency_overrides[get_current_subject] = lambda: "owner"
    app.dependency_overrides[authenticated_via_api_key] = lambda: False
    grants_db.record_paired_hub(
        INSTALL_ID,
        base64.b64encode(b"\x02" * 32).decode("ascii"),
        "http://127.0.0.1:18788",
        int(time.time() * 1000),
    )
    enabled_mod.set_executor_enabled(True)

    config = uvicorn.Config(app, host = "127.0.0.1", port = 18788, log_level = "error")
    server = uvicorn.Server(config)
    thread = threading.Thread(target = server.run, daemon = True)
    thread.start()
    try:
        deadline = time.time() + 15
        while time.time() < deadline:
            try:
                with httpx.Client(timeout = 2) as client:
                    response = client.get("http://127.0.0.1:18788/api/executor/role")
                if response.status_code == 200:
                    break
            except httpx.HTTPError:
                time.sleep(0.1)
        else:
            pytest.fail("test server did not start")

        async def drive():
            channel = NodeChannel("http://127.0.0.1:18788", INSTALL_ID)
            task = asyncio.create_task(channel.run_forever())
            try:
                for _ in range(100):
                    if channel.connected:
                        break
                    await asyncio.sleep(0.05)
                assert channel.connected, "node channel did not connect"

                def _post(payload):
                    with httpx.Client(timeout = 15) as client:
                        return client.post(
                            "http://127.0.0.1:18788/api/executor/nodes/"
                            f"{node_id}/tool-request",
                            json = payload,
                        )

                def _get(path):
                    with httpx.Client(timeout = 5) as client:
                        return client.get(f"http://127.0.0.1:18788{path}")

                # A screenshot dispatch returns the frame; the chat's
                # frame store has it, and the run record does not.
                response = await asyncio.to_thread(
                    _post,
                    {
                        "chat_id": "chat-1",
                        "tool": "screenshot",
                        "args": {"action": "screenshot"},
                        "deadline_ms": int(time.time() * 1000) + 30_000,
                    },
                )
                assert response.status_code == 200, response.text
                body = response.json()
                assert body["status"] == "ok"
                assert body["frame"]["width"] == 1008
                assert "Screenshot captured" in body["output"]
                stored = await asyncio.to_thread(
                    _get, "/api/executor/frames?chat_id=chat-1"
                )
                assert stored.status_code == 200, stored.text
                assert stored.json()["width"] == 1008
                shot_runs = runs.list_runs(chat_id = "chat-1")
                assert len(shot_runs) == 1
                assert shot_runs[0]["tool"] == "screenshot"
                assert shot_runs[0]["status"] == "completed"
                assert "Screenshot captured" in shot_runs[0]["output"]
                assert "data:image" not in shot_runs[0]["output"]
                assert body["frame"]["data"] not in shot_runs[0]["output"]

                # A move runs; a click without approval is refused 409.
                response = await asyncio.to_thread(
                    _post,
                    {
                        "chat_id": "chat-1",
                        "tool": "computer",
                        "args": {"action": "move", "x": 500, "y": 500},
                        "deadline_ms": int(time.time() * 1000) + 30_000,
                    },
                )
                assert response.status_code == 200, response.text
                assert response.json()["status"] == "ok"
                response = await asyncio.to_thread(
                    _post,
                    {
                        "chat_id": "chat-1",
                        "tool": "computer",
                        "args": {"action": "click", "x": 500, "y": 500},
                        "deadline_ms": int(time.time() * 1000) + 30_000,
                    },
                )
                assert response.status_code == 409, response.text
                assert "needs an explicit approval" in response.text
            finally:
                channel.stop()
                task.cancel()
                try:
                    await task
                except (asyncio.CancelledError, Exception):
                    pass

        asyncio.run(drive())
    finally:
        server.should_exit = True
        thread.join(timeout = 10)
        reset_backend()
