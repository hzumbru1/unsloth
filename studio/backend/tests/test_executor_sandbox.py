# SPDX-License-Identifier: AGPL-3.0-only
# Copyright 2026-present the Unsloth AI Inc. team. All rights reserved. See /studio/LICENSE.AGPL-3.0

"""The kernel sandbox for executor-node runs: levels, capability
advertisement, the sandboxed launch, hub refusals, run records, and the
node-side setting.

The live tests run a real command inside the OS sandbox on this host
(bubblewrap on Linux) and prove the property the policy jail alone
cannot give: a path the shell builds at runtime cannot escape the
working folder. They skip when this host has no working OS sandbox.
"""

from __future__ import annotations

import asyncio
import base64
import json
import shlex
import sqlite3
import time
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi import FastAPI
from fastapi.testclient import TestClient

from auth.authentication import authenticated_via_api_key, get_current_subject
from core.executor import audit, grants_db, runs
from core.executor.channel import ChannelConnection, registry
from core.executor.dispatch import dispatch_tool_request
from core.executor.node_channel import NodeChannel
from core.executor.sandbox import (
    SandboxRefusedError,
    effective_sandbox_level,
    launcher_failed,
    node_sandbox_capability,
    normalize_sandbox_level,
    sandbox_refusal_from,
    validate_sandbox_level,
)
from core.executor.terminal import (
    run_terminal,
    set_node_folders,
)
from core.executor.tiers import (
    get_node_policy,
    get_node_sandbox_level,
    set_node_sandbox_level,
    set_node_tier,
)
from core.executor.limits import chat_rate_limiter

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


class _DispatchSocket:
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


def _sandbox_available() -> bool:
    return bool(node_sandbox_capability().get("available"))


def _deadline_ms(seconds: int = 60) -> int:
    return int(time.time() * 1000) + seconds * 1000


def _drive(channel, fake, *, timeout_s = 60):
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
    tier = None,
):
    """Drive one node-side tool request through a fake socket; return sent frames."""
    private, _public_key = _keypair()
    monkeypatch.setattr(
        "core.executor.node_channel.node_identity",
        lambda: _Identity(NODE_ID, private),
    )
    if tier is not None:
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
            "deadline_ms": _deadline_ms(30),
            "working_folder": working_folder,
            "approved": approved,
        }
    )
    fake = _FakeWebSocket([ack, request])
    _drive(channel, fake)
    return fake.sent


def _paired_node(**overrides):
    grants_db.record_paired_node(
        NODE_ID,
        base64.b64encode(b"\x01" * 32).decode("ascii"),
        "desktop",
        int(time.time() * 1000),
        executor_enabled = True,
        **overrides,
    )


def _register_channel(*, capabilities=None):
    """A live hub-side channel for NODE_ID, backed by a capturing socket."""
    sock = _DispatchSocket()
    connection = ChannelConnection(
        node_install_id = NODE_ID,
        display_name = "desktop",
        capabilities = capabilities,
        version = "1",
        connected_at_ms = int(time.time() * 1000),
        last_heartbeat_ms = int(time.time() * 1000),
        websocket = sock,
        loop = asyncio.new_event_loop(),
    )
    registry.register(connection)
    return sock, connection


def _client(subject: str | None):
    from routes import executor as executor_routes

    app = FastAPI()
    app.include_router(executor_routes.router, prefix = "/api/executor")
    if subject is not None:
        app.dependency_overrides[get_current_subject] = lambda: subject
    app.dependency_overrides[authenticated_via_api_key] = lambda: False
    return TestClient(app)


# ---------------------------------------------------------------------------
# Levels
# ---------------------------------------------------------------------------


def test_validate_sandbox_level_accepts_high_low_off():
    assert validate_sandbox_level("high") == "high"
    assert validate_sandbox_level("low") == "low"
    assert validate_sandbox_level("off") == "off"


def test_validate_sandbox_level_rejects_anything_else():
    with pytest.raises(ValueError, match = "sandbox_level must be"):
        validate_sandbox_level("none")
    with pytest.raises(ValueError, match = "sandbox_level must be"):
        validate_sandbox_level(None)


def test_normalize_sandbox_level_falls_back_to_high():
    assert normalize_sandbox_level("low") == "low"
    assert normalize_sandbox_level("bogus") == "high"
    assert normalize_sandbox_level(None) == "high"


def test_effective_level_off_only_for_full_tier():
    assert effective_sandbox_level("off", "full") == "off"
    assert effective_sandbox_level("off", "approve") == "high"
    assert effective_sandbox_level("off", "restricted") == "high"
    assert effective_sandbox_level("off", None) == "high"
    assert effective_sandbox_level("high", "full") == "high"
    assert effective_sandbox_level("low", "approve") == "low"


def test_node_sandbox_level_round_trip(tmp_studio_root):
    assert get_node_sandbox_level() == "high"
    assert set_node_sandbox_level("low") == "low"
    assert get_node_sandbox_level() == "low"
    assert get_node_policy()["sandbox_level"] == "low"
    assert set_node_sandbox_level("off") == "off"
    with pytest.raises(ValueError):
        set_node_sandbox_level("none")
    assert get_node_sandbox_level() == "off"


def test_node_sandbox_level_corrupt_file_falls_back(tmp_studio_root, monkeypatch):
    from core.executor.tiers import node_policy_path

    node_policy_path().write_text('{"sandbox_level": "bogus"}', encoding = "utf-8")
    assert get_node_sandbox_level() == "high"


# ---------------------------------------------------------------------------
# Capability advertisement
# ---------------------------------------------------------------------------


def test_capability_shape_and_probe_consistency(tmp_studio_root):
    from core.inference import os_sandbox

    capability = node_sandbox_capability()
    assert set(capability) >= {
        "backend",
        "available",
        "reason",
        "level",
        "effective_level",
    }
    assert capability["level"] == "high"
    assert capability["effective_level"] == "high"
    direct = os_sandbox.capability_snapshot(
        execution_kind = "terminal",
        selected_executable = "/bin/sh",
    )
    assert capability["available"] is bool(direct.available)
    assert capability["backend"] == direct.backend


def test_capability_effective_level_follows_tier(tmp_studio_root):
    set_node_sandbox_level("off")
    assert node_sandbox_capability(tier = "full")["effective_level"] == "off"
    assert node_sandbox_capability(tier = "approve")["effective_level"] == "high"
    assert node_sandbox_capability()["effective_level"] == "high"


def test_capability_never_raises(tmp_studio_root, monkeypatch):
    monkeypatch.setattr(
        "core.inference.os_sandbox.capability_snapshot",
        lambda **kwargs: (_ for _ in ()).throw(RuntimeError("probe exploded")),
    )
    capability = node_sandbox_capability()
    assert capability["available"] is False
    assert "probe could not run" in capability["reason"]


def test_launcher_failed_markers():
    assert launcher_failed(
        "bwrap: Failed to mount /proc: No such file", "bubblewrap", exit_code = 1
    )
    assert launcher_failed(
        "sandbox-exec: sandbox_init: No such file", "macos-seatbelt", exit_code = 1
    )
    assert not launcher_failed("bwrap: Failed to mount", "software-safeguards")
    # The marker later in the output is the command's own text, not the
    # launcher: a dead launcher writes its error first.
    assert not launcher_failed(
        "exit code 1\nbwrap: not at the start", "bubblewrap", exit_code = 1
    )
    # A command that prints the marker and succeeds is not a failure.
    assert not launcher_failed("bwrap: hello", "bubblewrap", exit_code = 0)
    assert not launcher_failed("", "bubblewrap")


def test_sandbox_refusal_mapping():
    from core.inference.os_sandbox import (
        SandboxBuildError,
        SandboxUnavailableError,
        WorkdirUnsafeError,
    )

    assert sandbox_refusal_from(
        SandboxUnavailableError("no bwrap")
    ).reason == "sandbox_unavailable"
    assert sandbox_refusal_from(
        WorkdirUnsafeError("bad workdir")
    ).reason == "sandbox_workdir_unsafe"
    assert sandbox_refusal_from(
        SandboxBuildError("build broke")
    ).reason == "sandbox_build_failed"


# ---------------------------------------------------------------------------
# The sandboxed launch (live, on this host's OS sandbox)
# ---------------------------------------------------------------------------


@pytest.mark.skipif(
    not _sandbox_available(), reason = "this host has no working OS sandbox"
)
def test_run_terminal_high_runs_inside_the_os_sandbox(tmp_studio_root):
    result = run_terminal(
        "echo hello-from-sandbox", tmp_studio_root, _deadline_ms(), sandbox_level = "high"
    )
    assert result.status == "ok"
    assert "hello-from-sandbox" in result.output
    assert result.sandbox_level == "high"
    assert result.sandbox_backend
    assert result.os_isolated is True


@pytest.mark.skipif(
    not _sandbox_available(), reason = "this host has no working OS sandbox"
)
def test_run_terminal_high_blocks_a_runtime_computed_escape(tmp_studio_root):
    outside = tmp_studio_root.parent / "outside-sandbox"
    outside.mkdir(exist_ok = True)
    target = outside / "escaped.txt"
    code = (
        "import os; open(os.path.join(%r, %r), \"w\").write(\"pwned\")"
        % (str(outside), "escaped.txt")
    )
    result = run_terminal(
        "python3 -c " + shlex.quote(code),
        tmp_studio_root,
        _deadline_ms(),
        sandbox_level = "high",
    )
    assert result.exit_code != 0
    assert not target.exists()
    assert result.os_isolated is True


@pytest.mark.skipif(
    not _sandbox_available(), reason = "this host has no working OS sandbox"
)
def test_run_terminal_low_lets_the_same_escape_through(tmp_studio_root):
    # The contrast that justifies the slice: the policy jail alone cannot
    # see a path the shell builds at runtime.
    outside = tmp_studio_root.parent / "outside-sandbox"
    outside.mkdir(exist_ok = True)
    target = outside / "escaped.txt"
    code = (
        "import os; open(os.path.join(%r, %r), \"w\").write(\"pwned\")"
        % (str(outside), "escaped.txt")
    )
    result = run_terminal(
        "python3 -c " + shlex.quote(code),
        tmp_studio_root,
        _deadline_ms(),
        sandbox_level = "low",
    )
    assert result.exit_code == 0
    assert target.exists()
    assert result.os_isolated is False
    assert result.sandbox_backend is None
    target.unlink()


@pytest.mark.skipif(
    not _sandbox_available(), reason = "this host has no working OS sandbox"
)
def test_run_terminal_high_still_writes_inside_the_folder(tmp_studio_root):
    work = tmp_studio_root / "work"
    work.mkdir()
    code = "import os; open(os.path.join(os.getcwd(), \"inside.txt\"), \"w\").write(\"ok\")"
    result = run_terminal(
        "python3 -c " + shlex.quote(code),
        work,
        _deadline_ms(),
        sandbox_level = "high",
    )
    assert result.exit_code == 0
    assert (work / "inside.txt").read_text(encoding = "utf-8") == "ok"


def test_run_terminal_off_skips_the_jail(tmp_studio_root):
    outside = tmp_studio_root.parent / "outside-sandbox"
    outside.mkdir(exist_ok = True)
    target = outside / "off.txt"
    result = run_terminal(
        f"echo hi > {target}",
        tmp_studio_root,
        _deadline_ms(),
        sandbox_level = "off",
    )
    assert result.exit_code == 0
    assert target.read_text(encoding = "utf-8").strip() == "hi"
    assert result.sandbox_level == "off"
    assert result.os_isolated is False


def test_run_terminal_high_refuses_when_the_backend_is_gone(
    tmp_studio_root, monkeypatch
):
    from core.inference.os_sandbox import SandboxUnavailableError

    def _boom(*args, **kwargs):
        raise SandboxUnavailableError("bwrap vanished")

    monkeypatch.setattr(
        "core.executor.sandbox.prepare_sandboxed_launch", _boom
    )
    with pytest.raises(SandboxRefusedError) as excinfo:
        run_terminal(
            "echo hi", tmp_studio_root, _deadline_ms(), sandbox_level = "high"
        )
    assert excinfo.value.reason == "sandbox_unavailable"


def test_run_terminal_low_never_prepares_a_launch(tmp_studio_root, monkeypatch):
    def _boom(*args, **kwargs):
        raise AssertionError("low must not prepare an OS launch")

    monkeypatch.setattr(
        "core.executor.sandbox.prepare_sandboxed_launch", _boom
    )
    result = run_terminal(
        "echo hi", tmp_studio_root, _deadline_ms(), sandbox_level = "low"
    )
    assert result.status == "ok"
    assert result.os_isolated is False


def test_run_terminal_high_workdir_unsafe_refusal(tmp_studio_root, monkeypatch):
    from core.inference.os_sandbox import WorkdirUnsafeError

    def _boom(*args, **kwargs):
        raise WorkdirUnsafeError("the session workdir is not safe")

    monkeypatch.setattr(
        "core.executor.sandbox.prepare_sandboxed_launch", _boom
    )
    with pytest.raises(SandboxRefusedError) as excinfo:
        run_terminal(
            "echo hi", tmp_studio_root, _deadline_ms(), sandbox_level = "high"
        )
    assert excinfo.value.reason == "sandbox_workdir_unsafe"


# ---------------------------------------------------------------------------
# Node-side request handling
# ---------------------------------------------------------------------------


def test_node_rejects_when_sandbox_unavailable(tmp_studio_root, monkeypatch):
    monkeypatch.setattr(
        "core.executor.sandbox.node_sandbox_capability",
        lambda **kwargs: {
            "backend": "bubblewrap",
            "available": False,
            "reason": "user namespaces are disabled",
            "level": "high",
            "effective_level": "high",
        },
    )
    sent = _node_request(monkeypatch, command = "echo hi")
    rejects = [f for f in sent if f["type"] == "tool_reject"]
    assert len(rejects) == 1
    assert rejects[0]["reason"] == "sandbox_unavailable"
    assert "unsandboxed" in rejects[0]["detail"]
    assert not any(f["type"] == "tool_result" for f in sent)


@pytest.mark.skipif(
    not _sandbox_available(), reason = "this host has no working OS sandbox"
)
def test_node_result_carries_sandbox_info(tmp_studio_root, monkeypatch):
    sent = _node_request(monkeypatch, command = "echo hi")
    results = [f for f in sent if f["type"] == "tool_result"]
    assert len(results) == 1
    sandbox = results[0].get("sandbox")
    assert sandbox is not None
    assert sandbox["level"] == "high"
    assert sandbox["os_isolated"] is True
    assert sandbox["backend"]


def test_node_off_with_full_tier_skips_the_jail(tmp_studio_root, monkeypatch):
    set_node_sandbox_level("off")
    outside = tmp_studio_root.parent / "outside-sandbox"
    outside.mkdir(exist_ok = True)
    target = outside / "off.txt"
    # A redirection is classified destructive, so the request carries
    # the approval the destructive gate requires; the point here is the
    # jail, not the approval.
    sent = _node_request(
        monkeypatch, command = f"echo hi > {target}", tier = "full", approved = True
    )
    results = [f for f in sent if f["type"] == "tool_result"]
    assert len(results) == 1
    assert results[0]["status"] == "ok"
    assert target.read_text(encoding = "utf-8").strip() == "hi"


def test_node_off_with_approve_tier_clamps_to_high(tmp_studio_root, monkeypatch):
    set_node_sandbox_level("off")
    sent = _node_request(monkeypatch, command = "echo hi", tier = "approve")
    results = [f for f in sent if f["type"] == "tool_result"]
    assert len(results) == 1
    assert results[0]["sandbox"]["level"] == "high"


# ---------------------------------------------------------------------------
# Hub-side dispatch
# ---------------------------------------------------------------------------


def test_hub_refuses_advertised_high_without_backend(tmp_studio_root):
    _paired_node(
        capabilities = {
            "os": "linux",
            "tools": ["terminal"],
            "sandbox": {
                "backend": "bubblewrap",
                "available": False,
                "reason": "user namespaces are disabled",
                "level": "high",
                "effective_level": "high",
            },
        }
    )
    _register_channel(
        capabilities = {
            "sandbox": {
                "backend": "bubblewrap",
                "available": False,
                "reason": "user namespaces are disabled",
                "level": "high",
                "effective_level": "high",
            }
        }
    )

    async def _run():
        with pytest.raises(SandboxRefusedError) as excinfo:
            await dispatch_tool_request(
                NODE_ID,
                chat_id = "chat-1",
                tool = "terminal",
                args = {"command": "echo hi"},
                deadline_ms = _deadline_ms(),
            )
        assert excinfo.value.reason == "sandbox_unavailable"

    asyncio.run(_run())
    entries = audit.list_events(node_install_id = NODE_ID)
    assert any(
        entry["reason"] == "sandbox_unavailable" for entry in entries
    )
    assert runs.list_runs(chat_id = "chat-1") == []


def test_hub_proceeds_when_sandbox_is_not_advertised(tmp_studio_root):
    _paired_node(capabilities = {"os": "linux", "tools": ["terminal"]})
    sock, connection = _register_channel(capabilities = {"os": "linux"})

    async def _run():
        task = asyncio.create_task(
            dispatch_tool_request(
                NODE_ID,
                chat_id = "chat-1",
                tool = "terminal",
                args = {"command": "echo hi"},
                deadline_ms = _deadline_ms(),
            )
        )
        deadline = time.time() + 10
        while time.time() < deadline and not sock.sent:
            await asyncio.sleep(0.01)
        assert sock.sent, "the dispatch never sent an envelope"
        request_id = sock.sent[-1]["request_id"]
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
                "sandbox": {
                    "level": "high",
                    "backend": "bubblewrap",
                    "os_isolated": True,
                },
            }
        )
        return await task

    outcome = asyncio.run(_run())
    assert outcome["status"] == "ok"
    record = runs.list_runs(chat_id = "chat-1")
    assert len(record) == 1
    assert record[0]["sandbox_level"] == "high"
    assert record[0]["sandbox_backend"] == "bubblewrap"
    assert record[0]["os_isolated"] is True


# ---------------------------------------------------------------------------
# Run records and migration
# ---------------------------------------------------------------------------


def test_run_records_carry_sandbox_fields(tmp_studio_root):
    assert runs.create_run(
        request_id = "req-sb",
        chat_id = "chat-1",
        node_install_id = NODE_ID,
        command = "echo hi",
        sandbox_level = "high",
    )
    record = runs.get_run("req-sb")
    assert record["sandbox_level"] == "high"
    assert record["sandbox_backend"] is None
    # A run still going has not reported its isolation yet.
    assert record["os_isolated"] is None
    assert runs.finish_run(
        "req-sb",
        status = runs.STATUS_COMPLETED,
        exit_code = 0,
        sandbox_level = "high",
        sandbox_backend = "bubblewrap",
        os_isolated = True,
    )
    record = runs.get_run("req-sb")
    assert record["sandbox_level"] == "high"
    assert record["sandbox_backend"] == "bubblewrap"
    assert record["os_isolated"] is True


def test_run_finish_without_sandbox_keeps_the_expected_level(tmp_studio_root):
    runs.create_run(
        request_id = "req-sb2",
        chat_id = "chat-1",
        node_install_id = NODE_ID,
        command = "echo hi",
        sandbox_level = "low",
    )
    assert runs.finish_run("req-sb2", status = runs.STATUS_COMPLETED, exit_code = 0)
    record = runs.get_run("req-sb2")
    assert record["sandbox_level"] == "low"
    # The level the dispatch expected is kept; the isolation verdict
    # stays unknown because the node never reported one.
    assert record["os_isolated"] is None


def test_executor_runs_table_migrates_from_the_old_schema(tmp_path, monkeypatch):
    # A database written before this slice has no sandbox columns; the
    # first connection must add them, like the paired_nodes migration.
    monkeypatch.setenv("UNSLOTH_STUDIO_HOME", str(tmp_path))
    grants_db.reset_schema_state_for_tests()
    db_dir = tmp_path / "share" / "executor"
    db_dir.mkdir(parents = True)
    conn = sqlite3.connect(db_dir / "executor.db")
    conn.execute(
        """
        CREATE TABLE executor_runs (
            request_id TEXT PRIMARY KEY, chat_id TEXT, node_install_id TEXT,
            tool TEXT, command TEXT, working_folder TEXT,
            approved INTEGER NOT NULL DEFAULT 0, status TEXT NOT NULL,
            reason TEXT, output TEXT NOT NULL DEFAULT '', output_chars INTEGER NOT NULL DEFAULT 0,
            exit_code INTEGER, duration_ms INTEGER, truncated INTEGER NOT NULL DEFAULT 0,
            created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL, completed_at INTEGER
        )
        """
    )
    conn.commit()
    conn.close()
    conn = grants_db._connection()
    try:
        columns = {
            row[1]
            for row in conn.execute("PRAGMA table_info(executor_runs)").fetchall()
        }
    finally:
        conn.close()
    assert {"sandbox_level", "sandbox_backend", "os_isolated"} <= columns


# ---------------------------------------------------------------------------
# Node-side setting endpoint
# ---------------------------------------------------------------------------


def test_sandbox_endpoint_round_trip(tmp_studio_root):
    client = _client("owner")
    response = client.get("/api/executor/sandbox")
    assert response.status_code == 200
    body = response.json()
    assert body["sandbox_level"] == "high"
    assert body["sandbox"]["level"] == "high"
    response = client.put(
        "/api/executor/sandbox", json = {"sandbox_level": "low"}
    )
    assert response.status_code == 200
    assert response.json()["sandbox_level"] == "low"
    assert get_node_sandbox_level() == "low"
    response = client.put(
        "/api/executor/sandbox", json = {"sandbox_level": "none"}
    )
    assert response.status_code == 400
    entries = audit.list_events()
    assert any(
        entry["event"] == "sandbox_level_changed" for entry in entries
    )


def test_sandbox_endpoint_requires_owner(tmp_studio_root):
    client = _client(None)
    assert client.get("/api/executor/sandbox").status_code in (401, 403)
