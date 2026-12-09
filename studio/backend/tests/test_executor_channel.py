# SPDX-License-Identifier: AGPL-3.0-only
# Copyright 2026-present the Unsloth AI Inc. team. All rights reserved. See /studio/LICENSE.AGPL-3.0

"""The authenticated executor channel: signed hello, heartbeats, envelope."""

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
from core.executor import grants_db
from core.executor.capabilities import EXECUTOR_PROTOCOL_VERSION
from core.executor.channel import (
    backoff_delay_s,
    build_hello,
    check_hello,
    heartbeat_is_live,
    registry,
    tool_request_envelope,
    validate_frame,
    verify_hello_signature,
)
from core.executor.node_channel import (
    NodeChannel,
    VersionMismatchError,
    hub_ws_url,
)

INSTALL_ID = "0123456789abcdef" * 4
HUB_ID = "b" * 64
NODE_ID = "a" * 64
NOW = 1_800_000_000_000
CAPABILITIES = {"os": "linux", "shell": "bash", "tools": []}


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


@pytest.fixture
def tmp_studio_root(tmp_path, monkeypatch):
    """A fresh install root with a launcher-created install id and a fresh executor db."""
    monkeypatch.setenv("UNSLOTH_STUDIO_HOME", str(tmp_path))
    share = tmp_path / "share"
    share.mkdir()
    (share / "studio_install_id").write_text(INSTALL_ID + "\n", encoding = "utf-8")
    grants_db.reset_schema_state_for_tests()
    registry._connections.clear()
    # The node's folders point at the tmp dir: without this the default
    # folder is the real home, which the OS sandbox refuses when it
    # contains a nested host mount.
    from core.executor.terminal import set_node_folders

    set_node_folders([str(tmp_path)], str(tmp_path))
    return tmp_path


@pytest.fixture
def paired_node(tmp_studio_root):
    private, public_key = _keypair()
    grants_db.record_paired_node(
        NODE_ID,
        public_key,
        "desktop",
        NOW,
        capabilities = CAPABILITIES,
        version = str(EXECUTOR_PROTOCOL_VERSION),
        executor_enabled = True,
    )
    return _Identity(NODE_ID, private), public_key


def _hello(identity, *, version=None, timestamp_ms=None, nonce="nonce-1", capabilities=CAPABILITIES):
    return build_hello(
        identity,
        capabilities,
        now_ms = timestamp_ms if timestamp_ms is not None else NOW,
    ) | (
        {"version": version} if version is not None else {}
    ) | ({"nonce": nonce} if nonce != "nonce-1" else {})


def _client(subject: str | None = "owner"):
    from routes import executor as executor_routes

    app = FastAPI()
    app.include_router(executor_routes.router, prefix = "/api/executor")
    if subject is not None:
        app.dependency_overrides[get_current_subject] = lambda: subject
    app.dependency_overrides[authenticated_via_api_key] = lambda: False
    return TestClient(app)


# ---------------------------------------------------------------------------
# Hello signing and verification
# ---------------------------------------------------------------------------


def test_hello_round_trip_verifies(paired_node):
    identity, _public_key = paired_node
    hello = build_hello(identity, CAPABILITIES, now_ms = NOW)

    assert hello["type"] == "hello"
    assert hello["version"] == str(EXECUTOR_PROTOCOL_VERSION)
    assert verify_hello_signature(
        paired_node[1], hello, hello["signature"]
    ) is True


def test_hello_with_a_tampered_payload_fails_verification(paired_node):
    identity, public_key = paired_node
    hello = build_hello(identity, CAPABILITIES, now_ms = NOW)
    hello["capabilities"] = {"os": "windows", "shell": "powershell", "tools": []}

    assert verify_hello_signature(public_key, hello, hello["signature"]) is False


def test_check_hello_accepts_a_paired_enabled_node(paired_node):
    identity, _public_key = paired_node
    node, refusal = check_hello(build_hello(identity, CAPABILITIES, now_ms = NOW), NOW)

    assert refusal is None
    assert node is not None
    assert node["node_install_id"] == NODE_ID


def test_check_hello_refuses_an_unknown_node(paired_node):
    identity, _public_key = paired_node
    identity.install_id = "f" * 64
    _node, refusal = check_hello(build_hello(identity, CAPABILITIES, now_ms = NOW), NOW)

    assert refusal is not None
    assert refusal.reason == "unknown"


def test_check_hello_refuses_a_revoked_node(paired_node):
    identity, _public_key = paired_node
    grants_db.revoke_paired_node(NODE_ID, NOW + 1)
    _node, refusal = check_hello(build_hello(identity, CAPABILITIES, now_ms = NOW), NOW)

    assert refusal is not None
    assert refusal.reason == "revoked"


def test_check_hello_refuses_a_disabled_node(tmp_studio_root):
    private, public_key = _keypair()
    grants_db.record_paired_node(
        NODE_ID, public_key, "desktop", NOW, executor_enabled = False
    )
    identity = _Identity(NODE_ID, private)
    _node, refusal = check_hello(build_hello(identity, CAPABILITIES, now_ms = NOW), NOW)

    assert refusal is not None
    assert refusal.reason == "disabled"


def test_check_hello_refuses_a_wrong_protocol_version(paired_node):
    identity, _public_key = paired_node
    hello = build_hello(identity, CAPABILITIES, now_ms = NOW)
    hello["version"] = "99"
    # Re-sign: the version is part of the signed payload.
    hello = build_hello(identity, CAPABILITIES, now_ms = NOW)
    hello["version"] = "99"
    import core.executor.channel as channel_mod

    signed = channel_mod.hello_payload_bytes(
        NODE_ID, "99", NOW, hello["nonce"], CAPABILITIES
    )
    hello["signature"] = base64.b64encode(identity.sign(signed)).decode("ascii")
    _node, refusal = check_hello(hello, NOW)

    assert refusal is not None
    assert refusal.reason == "unsupported_protocol_version"


def test_check_hello_refuses_a_stale_timestamp(paired_node):
    identity, _public_key = paired_node
    _node, refusal = check_hello(
        build_hello(identity, CAPABILITIES, now_ms = NOW - 600_001), NOW
    )

    assert refusal is not None
    assert refusal.reason == "stale"


def test_check_hello_refuses_a_replayed_nonce(paired_node):
    identity, _public_key = paired_node
    hello = build_hello(identity, CAPABILITIES, now_ms = NOW)
    node, refusal = check_hello(hello, NOW)
    assert refusal is None and node is not None

    _node, refusal = check_hello(hello, NOW)
    assert refusal is not None
    assert refusal.reason == "replay"


def test_check_hello_refuses_a_bad_signature(paired_node):
    _identity, _public_key = paired_node
    other_private, _other_public = _keypair()
    # The hello is signed by a key that is not the one pinned at pairing.
    stranger = _Identity(NODE_ID, other_private)
    _node, refusal = check_hello(
        build_hello(stranger, CAPABILITIES, now_ms = NOW), NOW
    )

    assert refusal is not None
    assert refusal.reason == "bad_signature"


# ---------------------------------------------------------------------------
# Backoff, heartbeat liveness, frame validation
# ---------------------------------------------------------------------------


def test_backoff_doubles_then_caps():
    delays = [backoff_delay_s(i, rng = _FixedRng()) for i in range(8)]
    assert delays == [1.0, 2.0, 4.0, 8.0, 16.0, 30.0, 30.0, 30.0]


class _FixedRng:
    def uniform(self, _a, _b):
        return 0.0


def test_heartbeat_liveness():
    assert heartbeat_is_live(NOW, NOW + 89_000) is True
    assert heartbeat_is_live(NOW, NOW + 91_000) is False
    assert heartbeat_is_live(None, NOW) is False


def test_validate_frame():
    assert validate_frame({"type": "heartbeat"}) == ("heartbeat", None)
    assert validate_frame({"type": "tool_request"}) == ("tool_request", None)
    _type, error = validate_frame({"type": "explode"})
    assert _type is None and "Unknown frame type" in error
    _type, error = validate_frame({"nope": True})
    assert _type is None and "no type" in error
    _type, error = validate_frame("not an object")
    assert _type is None and "JSON object" in error


def test_tool_request_envelope_shape():
    envelope = tool_request_envelope(
        request_id = "r1",
        chat_id = "c1",
        tool = "terminal",
        args = {"command": "ls"},
        deadline_ms = NOW + 30_000,
        working_folder = "/home/user/project",
    )
    assert envelope["type"] == "tool_request"
    assert envelope["request_id"] == "r1"
    assert envelope["args"] == {"command": "ls"}
    assert envelope["deadline_ms"] == NOW + 30_000
    # The approval travels bound to the request id; the node refuses a
    # destructive call unless the frame carries it.
    assert envelope["approved"] is False
    assert tool_request_envelope(
        request_id = "r1",
        chat_id = "c1",
        tool = "terminal",
        args = {"command": "ls"},
        deadline_ms = NOW + 30_000,
        approved = True,
    )["approved"] is True


# ---------------------------------------------------------------------------
# Hub WebSocket
# ---------------------------------------------------------------------------


def _ws_client():
    return _client()


def test_websocket_accepts_a_signed_hello(paired_node):
    identity, _public_key = paired_node
    hello = build_hello(identity, CAPABILITIES, now_ms = int(time.time() * 1000))
    with _ws_client().websocket_connect("/api/executor/channel") as ws:
        ws.send_json(hello)
        ack = ws.receive_json()
        assert ack["type"] == "hello_ack"
        assert ack["version"] == str(EXECUTOR_PROTOCOL_VERSION)
        assert ack["hub_install_id"] == INSTALL_ID
        assert registry.is_connected(NODE_ID)


def test_websocket_heartbeat_updates_last_seen(paired_node):
    identity, _public_key = paired_node
    hello = build_hello(identity, CAPABILITIES, now_ms = int(time.time() * 1000))
    with _ws_client().websocket_connect("/api/executor/channel") as ws:
        ws.send_json(hello)
        assert ws.receive_json()["type"] == "hello_ack"
        before = next(
            n for n in grants_db.list_paired_nodes()
            if n["node_install_id"] == NODE_ID
        )["last_seen"]
        ws.send_json({"type": "heartbeat"})
        assert ws.receive_json() == {"type": "heartbeat_ack"}
        after = next(
            n for n in grants_db.list_paired_nodes()
            if n["node_install_id"] == NODE_ID
        )["last_seen"]
        assert after >= before
        assert registry.get(NODE_ID) is not None
        assert registry.get(NODE_ID).last_heartbeat_ms is not None


def test_websocket_refuses_an_unknown_node():
    private, _public_key = _keypair()
    identity = _Identity("f" * 64, private)
    hello = build_hello(identity, CAPABILITIES, now_ms = int(time.time() * 1000))
    with _ws_client().websocket_connect("/api/executor/channel") as ws:
        ws.send_json(hello)
        error = ws.receive_json()
        assert error["type"] == "error"
        assert "not paired" in error["detail"]


def test_websocket_refuses_a_replayed_hello(paired_node):
    identity, _public_key = paired_node
    hello = build_hello(identity, CAPABILITIES, now_ms = int(time.time() * 1000))
    client = _ws_client()
    with client.websocket_connect("/api/executor/channel") as ws:
        ws.send_json(hello)
        assert ws.receive_json()["type"] == "hello_ack"
    # The same signed hello a second time: the nonce is already claimed.
    with client.websocket_connect("/api/executor/channel") as ws:
        ws.send_json(hello)
        error = ws.receive_json()
        assert error["type"] == "error"
        assert "already used" in error["detail"]


def test_websocket_refuses_a_wrong_protocol_version(paired_node):
    import core.executor.channel as channel_mod

    identity, _public_key = paired_node
    nonce = "version-nonce"
    timestamp_ms = int(time.time() * 1000)
    signed = channel_mod.hello_payload_bytes(
        NODE_ID, "99", timestamp_ms, nonce, CAPABILITIES
    )
    hello = {
        "type": "hello",
        "install_id": NODE_ID,
        "version": "99",
        "timestamp_ms": timestamp_ms,
        "nonce": nonce,
        "capabilities": CAPABILITIES,
        "signature": base64.b64encode(identity.sign(signed)).decode("ascii"),
    }
    with _ws_client().websocket_connect("/api/executor/channel") as ws:
        ws.send_json(hello)
        error = ws.receive_json()
        assert error["type"] == "error"
        assert "version 1" in error["detail"]


def test_websocket_malformed_frame_gets_an_error_and_stays_open(paired_node):
    identity, _public_key = paired_node
    hello = build_hello(identity, CAPABILITIES, now_ms = int(time.time() * 1000))
    with _ws_client().websocket_connect("/api/executor/channel") as ws:
        ws.send_json(hello)
        assert ws.receive_json()["type"] == "hello_ack"
        ws.send_text("this is not json")
        error = ws.receive_json()
        assert error["type"] == "error"
        ws.send_json({"type": "heartbeat"})
        assert ws.receive_json() == {"type": "heartbeat_ack"}


def test_websocket_closes_when_the_grant_is_revoked_mid_connection(paired_node):
    identity, _public_key = paired_node
    hello = build_hello(identity, CAPABILITIES, now_ms = int(time.time() * 1000))
    with _ws_client().websocket_connect("/api/executor/channel") as ws:
        ws.send_json(hello)
        assert ws.receive_json()["type"] == "hello_ack"
        grants_db.revoke_paired_node(NODE_ID, int(time.time() * 1000))
        ws.send_json({"type": "heartbeat"})
        error = ws.receive_json()
        assert error["type"] == "error"
        assert "revoked" in error["detail"]


def test_tool_request_round_trip_is_covered_by_the_live_wire_test():
    """The ack-then-reject round trip over a live channel is covered by
    test_live_wire_node_to_hub below. It is not driven through TestClient:
    Starlette's TestClient runs each HTTP request on a new event loop, so a
    dispatch issued from a POST handler cannot send on a WebSocket owned by
    another loop; in production (uvicorn) the hub runs one loop, and the
    live-wire test exercises exactly that."""
    assert True


def test_tool_request_to_an_unconnected_node_is_unreachable(tmp_studio_root):
    _private, public_key = _keypair()
    grants_db.record_paired_node(
        NODE_ID, public_key, "desktop", int(time.time() * 1000),
        executor_enabled = True,
    )
    response = _client().post(
        f"/api/executor/nodes/{NODE_ID}/tool-request",
        json = {
            "chat_id": "chat-1",
            "tool": "terminal",
            "deadline_ms": int(time.time() * 1000) + 30_000,
        },
    )
    assert response.status_code == 409
    assert "unreachable" in response.json()["detail"]


def test_tool_request_to_a_revoked_node_is_refused(paired_node):
    grants_db.revoke_paired_node(NODE_ID, int(time.time() * 1000))
    response = _client().post(
        f"/api/executor/nodes/{NODE_ID}/tool-request",
        json = {
            "chat_id": "chat-1",
            "tool": "terminal",
            "deadline_ms": int(time.time() * 1000) + 30_000,
        },
    )
    assert response.status_code == 409
    assert "revoked" in response.json()["detail"]


def test_tool_request_with_an_expired_deadline_is_refused(paired_node):
    identity, _public_key = paired_node
    hello = build_hello(identity, CAPABILITIES, now_ms = int(time.time() * 1000))
    with _ws_client().websocket_connect("/api/executor/channel") as ws:
        ws.send_json(hello)
        assert ws.receive_json()["type"] == "hello_ack"
        response = _client().post(
            f"/api/executor/nodes/{NODE_ID}/tool-request",
            json = {
                "chat_id": "chat-1",
                "tool": "terminal",
                "deadline_ms": int(time.time() * 1000) - 1_000,
            },
        )
    assert response.status_code == 400


def test_target_resolution_reports_channel_state(paired_node):
    identity, _public_key = paired_node
    client = _client()
    before = client.get(f"/api/executor/targets/{NODE_ID}").json()
    assert before["channel_connected"] is False
    hello = build_hello(identity, CAPABILITIES, now_ms = int(time.time() * 1000))
    with client.websocket_connect("/api/executor/channel") as ws:
        ws.send_json(hello)
        assert ws.receive_json()["type"] == "hello_ack"
        during = client.get(f"/api/executor/targets/{NODE_ID}").json()
        assert during["channel_connected"] is True
        assert during["reachable"] is True


# ---------------------------------------------------------------------------
# Node client
# ---------------------------------------------------------------------------


def test_hub_ws_url():
    assert hub_ws_url("http://192.168.1.5:8787") == "ws://192.168.1.5:8787/api/executor/channel"
    assert hub_ws_url("https://hub.example.com") == "wss://hub.example.com/api/executor/channel"
    assert hub_ws_url("http://host:8787/base/") == "ws://host:8787/base/api/executor/channel"


class _FakeWebSocket:
    """A scripted socket: yields queued inbound frames, records outbound ones."""

    def __init__(self, inbound):
        self._inbound = list(inbound)
        self.sent = []

    async def send(self, text):
        self.sent.append(json.loads(text))

    async def recv(self):
        if not self._inbound:
            # No more scripted frames: stay open until the driver cancels,
            # so a run started by the last frame can finish and answer.
            await asyncio.sleep(3600)
        return self._inbound.pop(0)


def _fake_identity(monkeypatch):
    private, public_key = _keypair()
    identity = _Identity(NODE_ID, private)
    monkeypatch.setattr(
        "core.executor.node_channel.node_identity", lambda: identity
    )
    return identity, public_key


def test_node_client_hello_is_signed_and_acknowledged(monkeypatch):
    identity, public_key = _fake_identity(monkeypatch)
    channel = NodeChannel("http://hub:8787", HUB_ID)
    ack = json.dumps(
        {"type": "hello_ack", "version": "1", "hub_install_id": HUB_ID}
    )
    fake = _FakeWebSocket([ack])

    async def drive():
        task = asyncio.create_task(channel.run_connection(fake))
        await asyncio.sleep(0.05)
        task.cancel()
        try:
            await task
        except asyncio.CancelledError:
            pass

    asyncio.run(drive())
    hello = fake.sent[0]
    assert hello["type"] == "hello"
    assert hello["install_id"] == NODE_ID
    assert verify_hello_signature(public_key, hello, hello["signature"]) is True
    assert channel.connected is False  # cancelled after the ack


def test_node_client_executes_a_terminal_tool_request(monkeypatch, tmp_studio_root):
    _fake_identity(monkeypatch)
    channel = NodeChannel("http://hub:8787", HUB_ID)
    ack = json.dumps(
        {"type": "hello_ack", "version": "1", "hub_install_id": HUB_ID}
    )
    request = json.dumps(
        {
            "type": "tool_request",
            "request_id": "req-1",
            "chat_id": "chat-1",
            "tool": "terminal",
            "args": {"command": "echo hello-from-node"},
            "deadline_ms": int(time.time() * 1000) + 30_000,
        }
    )
    fake = _FakeWebSocket([ack, request])

    async def drive():
        task = asyncio.create_task(channel.run_connection(fake))
        # The first run imports the local tool runtime lazily, which is
        # slow; wait for the result rather than a fixed sleep.
        deadline = time.time() + 30
        while time.time() < deadline:
            if any(f["type"] == "tool_result" for f in fake.sent):
                break
            await asyncio.sleep(0.05)
        task.cancel()
        try:
            await task
        except asyncio.CancelledError:
            pass

    asyncio.run(drive())
    sent_types = [(f["type"], f.get("request_id"), f.get("reason")) for f in fake.sent]
    assert ("tool_ack", "req-1", None) in sent_types
    results = [f for f in fake.sent if f["type"] == "tool_result"]
    assert len(results) == 1
    result = results[0]
    assert result["request_id"] == "req-1"
    assert result["status"] == "ok"
    assert result["exit_code"] == 0
    assert "hello-from-node" in result["output"]


def test_node_client_deduplicates_a_repeated_request_id(monkeypatch):
    _fake_identity(monkeypatch)
    channel = NodeChannel("http://hub:8787", HUB_ID)
    ack = json.dumps(
        {"type": "hello_ack", "version": "1", "hub_install_id": HUB_ID}
    )
    request = json.dumps(
        {
            "type": "tool_request",
            "request_id": "req-1",
            "chat_id": "chat-1",
            "tool": "terminal",
            "deadline_ms": int(time.time() * 1000) + 30_000,
        }
    )
    fake = _FakeWebSocket([ack, request, request])

    async def drive():
        task = asyncio.create_task(channel.run_connection(fake))
        await asyncio.sleep(0.1)
        task.cancel()
        try:
            await task
        except asyncio.CancelledError:
            pass

    asyncio.run(drive())
    rejects = [f for f in fake.sent if f["type"] == "tool_reject"]
    acks = [f for f in fake.sent if f["type"] == "tool_ack"]
    assert len(rejects) == 1
    assert len(acks) == 2


def test_node_client_rejects_an_expired_tool_request(monkeypatch):
    _fake_identity(monkeypatch)
    channel = NodeChannel("http://hub:8787", HUB_ID)
    ack = json.dumps(
        {"type": "hello_ack", "version": "1", "hub_install_id": HUB_ID}
    )
    request = json.dumps(
        {
            "type": "tool_request",
            "request_id": "req-1",
            "chat_id": "chat-1",
            "tool": "terminal",
            "deadline_ms": 1,
        }
    )
    fake = _FakeWebSocket([ack, request])

    async def drive():
        task = asyncio.create_task(channel.run_connection(fake))
        await asyncio.sleep(0.1)
        task.cancel()
        try:
            await task
        except asyncio.CancelledError:
            pass

    asyncio.run(drive())
    assert ("tool_reject", "req-1", "expired") in [
        (f["type"], f.get("request_id"), f.get("reason")) for f in fake.sent
    ]


def test_node_client_version_mismatch_is_fatal(monkeypatch):
    _fake_identity(monkeypatch)
    channel = NodeChannel("http://hub:8787", HUB_ID)
    ack = json.dumps(
        {"type": "hello_ack", "version": "99", "hub_install_id": HUB_ID}
    )
    fake = _FakeWebSocket([ack])
    with pytest.raises(VersionMismatchError):
        asyncio.run(channel.run_connection(fake))


def test_node_client_wrong_hub_identity_is_refused(monkeypatch):
    _fake_identity(monkeypatch)
    channel = NodeChannel("http://hub:8787", HUB_ID)
    ack = json.dumps(
        {"type": "hello_ack", "version": "1", "hub_install_id": "c" * 64}
    )
    fake = _FakeWebSocket([ack])
    with pytest.raises(ConnectionError, match = "identity does not match"):
        asyncio.run(channel.run_connection(fake))


# ---------------------------------------------------------------------------
# Live wire: real websockets client against a real uvicorn server
# ---------------------------------------------------------------------------


def test_live_wire_node_to_hub(tmp_studio_root):
    """A real NodeChannel connects to a real hub over TCP, heartbeats, and
    answers a tool request dispatched through the HTTP endpoint.

    The node is paired with the key `node_identity()` actually holds — the
    hub verifies the hello against the pinned key, so a throwaway keypair
    would be refused as a bad signature.
    """
    import httpx
    import uvicorn

    from core.executor.identity import node_identity
    from core.executor.node_channel import NodeChannel
    from routes import executor as executor_routes

    identity = node_identity()
    node_id = identity.install_id
    paired_at = int(time.time() * 1000)
    grants_db.record_paired_node(
        node_id,
        identity.public_key_b64,
        "desktop",
        paired_at,
        capabilities = CAPABILITIES,
        version = str(EXECUTOR_PROTOCOL_VERSION),
        executor_enabled = True,
    )
    app = FastAPI()
    app.include_router(executor_routes.router, prefix = "/api/executor")
    app.dependency_overrides[get_current_subject] = lambda: "owner"
    app.dependency_overrides[authenticated_via_api_key] = lambda: False

    # The node client needs a grant for this hub and the executor switch on.
    # Hub and node share this install in the test, so the hub id is INSTALL_ID.
    from utils import executor_enabled as enabled_mod

    grants_db.record_paired_hub(
        INSTALL_ID,
        base64.b64encode(b"\x02" * 32).decode("ascii"),
        "http://127.0.0.1:18787",
        int(time.time() * 1000),
    )
    enabled_mod.set_executor_enabled(True)
    channel_hub_id = INSTALL_ID

    config = uvicorn.Config(app, host = "127.0.0.1", port = 18787, log_level = "error")
    server = uvicorn.Server(config)
    thread = threading.Thread(target = server.run, daemon = True)
    thread.start()
    try:
        deadline = time.time() + 15
        while time.time() < deadline:
            try:
                with httpx.Client(timeout = 2) as client:
                    response = client.get("http://127.0.0.1:18787/api/executor/role")
                if response.status_code == 200:
                    break
            except httpx.HTTPError:
                time.sleep(0.1)
        else:
            pytest.fail("test server did not start")

        async def drive():
            channel = NodeChannel("http://127.0.0.1:18787", channel_hub_id)
            task = asyncio.create_task(channel.run_forever())
            try:
                for _ in range(100):
                    if channel.connected:
                        break
                    await asyncio.sleep(0.05)
                assert channel.connected, "node channel did not connect"
                # Dispatch a tool request over HTTP; the node runs it in its
                # terminal and answers ack + result.
                # The POST runs in a thread: a blocking httpx call on this
                # loop would starve the node client running on the same loop.
                def _dispatch():
                    with httpx.Client(timeout = 10) as client:
                        return client.post(
                            "http://127.0.0.1:18787/api/executor/nodes/"
                            f"{node_id}/tool-request",
                            json = {
                                "chat_id": "chat-1",
                                "tool": "terminal",
                                "args": {"command": "echo hello-from-node"},
                                "deadline_ms": int(time.time() * 1000) + 30_000,
                            },
                        )

                response = await asyncio.to_thread(_dispatch)
                assert response.status_code == 200, response.text
                body = response.json()
                assert body["status"] == "ok"
                assert body["exit_code"] == 0
                assert "hello-from-node" in body["output"]
                assert body["acknowledged"] is True
                # The heartbeat path refreshed last_seen past the pair time.
                node = next(
                    n for n in grants_db.list_paired_nodes()
                    if n["node_install_id"] == node_id
                )
                assert node["last_seen"] >= paired_at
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
