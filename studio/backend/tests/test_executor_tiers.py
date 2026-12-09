# SPDX-License-Identifier: AGPL-3.0-only
# Copyright 2026-present the Unsloth AI Inc. team. All rights reserved. See /studio/LICENSE.AGPL-3.0

"""Permission tiers, the node jail, and the per-node run ceiling.

Covers: the tier model (classification, the per-tier decision table, the
node policy store), the jail (redirections, cd, copy destinations,
symlinks, environment tricks), the hub-side enforcement (tier refusal and
the busy ceiling at dispatch), the node-side enforcement (tier, jail and
ceiling rejections through a fake channel), and the tier/limit routes.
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
from core.executor import grants_db
from core.executor.channel import ChannelConnection, registry
from core.executor.dispatch import (
    NodeBusyError,
    TierDeniedError,
    check_hub_tier,
    dispatch_tool_request,
    execute_remote_terminal_sync,
)
from core.executor.node_channel import NodeChannel
from core.executor.targets import resolve_executor_target
from core.executor.terminal import (
    JailEscapeError,
    check_command_confined,
    first_outside_read,
    run_terminal,
    sanitized_node_env,
    set_node_folders,
)
from core.executor.tiers import (
    DEFAULT_MAX_CONCURRENT_RUNS,
    DEFAULT_MAX_TRANSFER_BYTES,
    DEFAULT_TIER,
    check_tier,
    classify_command_classes,
    get_node_max_concurrent_runs,
    get_node_policy,
    get_node_tier,
    lexical_outside_read,
    set_node_max_concurrent_runs,
    set_node_tier,
    validate_max_concurrent_runs,
    validate_tier,
)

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


@pytest.fixture
def tmp_studio_root(tmp_path, monkeypatch):
    """A fresh install root; the node's folders point at the tmp dir."""
    monkeypatch.setenv("UNSLOTH_STUDIO_HOME", str(tmp_path))
    share = tmp_path / "share"
    share.mkdir()
    (share / "studio_install_id").write_text(INSTALL_ID + "\n", encoding = "utf-8")
    grants_db.reset_schema_state_for_tests()
    registry._connections.clear()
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
):
    """Drive one node-side tool request through a fake socket; return sent frames."""
    private, _public_key = _keypair()
    monkeypatch.setattr(
        "core.executor.node_channel.node_identity",
        lambda: _Identity(NODE_ID, private),
    )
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


def _reject(sent, request_id = "req-1"):
    return next(
        (
            f
            for f in sent
            if f["type"] == "tool_reject" and f["request_id"] == request_id
        ),
        None,
    )


# ---------------------------------------------------------------------------
# Tier model
# ---------------------------------------------------------------------------


def test_default_tier_is_approve():
    assert DEFAULT_TIER == "approve"
    assert validate_tier("restricted") == "restricted"
    with pytest.raises(ValueError):
        validate_tier("everything")
    with pytest.raises(ValueError):
        validate_tier(None)


def test_validate_max_concurrent_runs():
    assert validate_max_concurrent_runs(1) == 1
    assert validate_max_concurrent_runs(8) == 8
    with pytest.raises(ValueError):
        validate_max_concurrent_runs(0)
    with pytest.raises(ValueError):
        validate_max_concurrent_runs(9)
    with pytest.raises(ValueError):
        validate_max_concurrent_runs(True)


def test_classify_command_classes():
    assert classify_command_classes("ls -la") == {}
    assert classify_command_classes("curl https://example.com") == {
        "network": ["curl"]
    }
    assert classify_command_classes("git pull") == {"network": ["git pull"]}
    assert classify_command_classes("git status") == {}
    assert classify_command_classes("pip install requests") == {
        "install": ["pip install"]
    }
    assert classify_command_classes("npm add react") == {"install": ["npm add"]}
    assert classify_command_classes("pip list") == {}
    assert classify_command_classes("sudo apt update") == {"privilege": ["sudo"]}
    assert classify_command_classes("echo hi > notes.txt") == {"write": [">"]}
    assert classify_command_classes("echo hi | tee out.txt") == {"write": ["tee"]}
    assert classify_command_classes("python -m pip install x") == {
        "install": ["python -m pip install"]
    }
    assert classify_command_classes("echo 'unclosed") == {"unparseable": []}


def test_check_tier_restricted():
    denied, reason, detail = check_tier(
        "restricted", classes = classify_command_classes("curl https://x.example")
    )
    assert (denied, reason) == (False, "tier_denied")
    assert "Restricted" in detail and "curl" in detail
    for command in ("pip install x", "sudo ls", "rm -rf /tmp/x"):
        classes = classify_command_classes(command)
        denied, _reason, _detail = check_tier(
            "restricted", classes = classes, destructive = command.startswith("rm")
        )
        assert denied is False, command
    # A write asks; with the approval it runs.
    classes = classify_command_classes("echo hi > notes.txt")
    assert check_tier("restricted", classes = classes)[0] is False
    assert check_tier("restricted", classes = classes, approved = True)[0] is True
    # A destructive command never runs under restricted, even approved.
    assert check_tier(
        "restricted", destructive = True, approved = True
    )[0] is False
    # A read outside the working folder is refused.
    assert check_tier(
        "restricted", outside_read = "/etc/passwd"
    )[0] is False
    assert check_tier("restricted", classes = classify_command_classes("ls"))[0] is True


def test_check_tier_approve_and_full():
    classes = classify_command_classes("pip install x")
    assert check_tier("approve", classes = classes)[0] is False
    assert check_tier("approve", classes = classes, approved = True)[0] is True
    assert check_tier("full", classes = classes)[0] is True
    # Destructive commands are not the tier's denial: the destructive gate
    # owns them (reason "destructive_denied" without an approval, in every
    # tier). The tier passes them through and the gate decides.
    assert check_tier("approve", destructive = True)[0] is True
    assert check_tier("full", destructive = True)[0] is True
    # Routine network and writes run in approve and full.
    assert check_tier(
        "approve", classes = classify_command_classes("curl https://x")
    )[0] is True
    assert check_tier(
        "full", classes = classify_command_classes("echo hi > notes.txt")
    )[0] is True
    assert check_tier("nonsense")[0] is False


def test_lexical_outside_read():
    assert lexical_outside_read("cat /etc/passwd", "/home/u/work") == "/etc/passwd"
    assert lexical_outside_read("cat ../secret", "/home/u/work") == "../secret"
    assert lexical_outside_read("cat sub/file.txt", "/home/u/work") is None
    assert lexical_outside_read("cat /home/u/work/file", "/home/u/work") is None
    assert lexical_outside_read("ls", "/home/u/work") is None


# ---------------------------------------------------------------------------
# Node policy store
# ---------------------------------------------------------------------------


def test_node_policy_defaults_and_round_trip(tmp_studio_root):
    assert get_node_policy() == {
        "default_tier": "approve",
        "tiers": {},
        "max_concurrent_runs": DEFAULT_MAX_CONCURRENT_RUNS,
        "max_transfer_bytes": DEFAULT_MAX_TRANSFER_BYTES,
        "sandbox_level": "high",
    }
    assert get_node_tier(HUB_ID) == "approve"
    assert set_node_tier(HUB_ID, "restricted") == "restricted"
    assert get_node_tier(HUB_ID) == "restricted"
    assert get_node_tier("c" * 64) == "approve"
    assert set_node_max_concurrent_runs(1) == 1
    assert get_node_max_concurrent_runs() == 1
    with pytest.raises(ValueError):
        set_node_tier(HUB_ID, "everything")
    with pytest.raises(ValueError):
        set_node_max_concurrent_runs(0)
    # A corrupt file falls back to the defaults rather than refusing runs.
    (tmp_studio_root / "share" / "executor" / "node_policy.json").write_text(
        "{not json", encoding = "utf-8"
    )
    assert get_node_tier(HUB_ID) == "approve"


# ---------------------------------------------------------------------------
# Jail
# ---------------------------------------------------------------------------


def test_jail_allows_routine_commands(tmp_studio_root):
    work = tmp_studio_root / "work"
    work.mkdir()
    for command in (
        "ls -la",
        "echo hi > notes.txt",
        "echo hi >> notes.txt",
        "echo hi > /dev/null",
        "cd sub",
        "cp /etc/hosts dest.txt",
        "cat sub/file.txt",
        "FOO=bar ls",
    ):
        check_command_confined(command, work)


def test_jail_refuses_redirections_outside(tmp_studio_root):
    work = tmp_studio_root / "work"
    work.mkdir()
    for command in (
        "echo hi > /etc/hosts",
        "echo hi >> ../outside.txt",
        "echo hi 2> /tmp/err.log",
    ):
        with pytest.raises(JailEscapeError):
            check_command_confined(command, work)


def test_jail_refuses_cd_and_copy_destinations_outside(tmp_studio_root):
    work = tmp_studio_root / "work"
    work.mkdir()
    for command in (
        "cd /etc",
        "cd ..",
        "cd ../..",
        "cp notes.txt /etc/copy.txt",
        "mv notes.txt /tmp/notes.txt",
        "touch /etc/newfile",
        "mkdir /tmp/newdir",
        "tee /etc/log.txt",
    ):
        with pytest.raises(JailEscapeError):
            check_command_confined(command, work)


def test_jail_refuses_symlink_escape_in_write_target(tmp_studio_root):
    work = tmp_studio_root / "work"
    work.mkdir()
    outside = tmp_studio_root / "outside"
    outside.mkdir()
    link = work / "escape"
    link.symlink_to(outside, target_is_directory = True)
    with pytest.raises(JailEscapeError):
        check_command_confined("echo hi > escape/notes.txt", work)
    # The same symlink as a read is allowed by the jail (reads are the
    # tier's job); only the write position is confined here.
    check_command_confined("cat escape/notes.txt", work)


def test_jail_refuses_environment_tricks(tmp_studio_root):
    work = tmp_studio_root / "work"
    work.mkdir()
    for command in (
        "LD_PRELOAD=/tmp/evil.so ls",
        "LD_LIBRARY_PATH=/tmp/lib ls",
        "DYLD_INSERT_LIBRARIES=/tmp/evil.dylib ls",
        "PYTHONPATH=/tmp/evil ls",
        "HOME=/etc ls",
        "FOO=/etc/passwd ls",
    ):
        with pytest.raises(JailEscapeError):
            check_command_confined(command, work)


def test_jail_refuses_unparseable_commands(tmp_studio_root):
    with pytest.raises(JailEscapeError):
        check_command_confined("echo 'unclosed", tmp_studio_root)


def test_first_outside_read(tmp_studio_root):
    work = tmp_studio_root / "work"
    work.mkdir()
    assert first_outside_read("cat /etc/passwd", work) == "/etc/passwd"
    assert first_outside_read("cat ../secret", work) == "../secret"
    assert first_outside_read("cat sub/file.txt", work) is None
    assert first_outside_read("echo hi > /etc/x", work) is None


def test_sanitized_node_env(tmp_studio_root, monkeypatch):
    work = tmp_studio_root / "work"
    work.mkdir()
    monkeypatch.setenv("LD_PRELOAD", "/tmp/evil.so")
    monkeypatch.setenv("PYTHONPATH", "/tmp/evil")
    env = sanitized_node_env(work)
    assert "LD_PRELOAD" not in env
    assert "PYTHONPATH" not in env
    assert env["HOME"] == str(work)
    assert env["TMPDIR"] == str(work / ".node-tmp")
    assert (work / ".node-tmp").is_dir()


def test_run_terminal_enforces_jail_and_scrubbed_env(tmp_studio_root):
    work = tmp_studio_root / "work"
    work.mkdir()
    with pytest.raises(JailEscapeError):
        run_terminal(
            "echo hi > /etc/escape.txt",
            work,
            int(time.time() * 1000) + 30_000,
        )
    result = run_terminal(
        "echo $HOME",
        work,
        int(time.time() * 1000) + 30_000,
    )
    assert result.status == "ok"
    assert result.output.strip() == str(work)
    result = run_terminal(
        "echo hi > notes.txt && cat notes.txt",
        work,
        int(time.time() * 1000) + 30_000,
    )
    assert result.status == "ok"
    assert "hi" in result.output


# ---------------------------------------------------------------------------
# Grant store: tier and limit columns
# ---------------------------------------------------------------------------


def test_grants_db_tier_and_limit(tmp_studio_root):
    _paired_node()
    node = grants_db.list_paired_nodes()[0]
    assert node["tier"] == "approve"
    assert node["max_concurrent_runs"] == DEFAULT_MAX_CONCURRENT_RUNS
    assert grants_db.set_paired_node_tier(NODE_ID, "restricted") is True
    assert grants_db.set_paired_node_limit(NODE_ID, 1) is True
    node = grants_db.list_paired_nodes()[0]
    assert node["tier"] == "restricted"
    assert node["max_concurrent_runs"] == 1
    assert grants_db.set_paired_node_tier("d" * 64, "full") is False
    assert grants_db.set_paired_node_limit("d" * 64, 1) is False
    with pytest.raises(ValueError):
        grants_db.set_paired_node_tier(NODE_ID, "everything")
    with pytest.raises(ValueError):
        grants_db.set_paired_node_limit(NODE_ID, 0)


def test_target_resolution_carries_tier_and_limit(tmp_studio_root):
    _paired_node()
    grants_db.set_paired_node_tier(NODE_ID, "full")
    grants_db.set_paired_node_limit(NODE_ID, 3)
    resolution = resolve_executor_target(NODE_ID, int(time.time() * 1000))
    assert resolution.tier == "full"
    assert resolution.max_concurrent_runs == 3
    assert resolution.as_dict()["tier"] == "full"


# ---------------------------------------------------------------------------
# Hub enforcement: dispatch tier refusal and busy ceiling
# ---------------------------------------------------------------------------


def _fake_connection():
    connection = ChannelConnection(
        node_install_id = NODE_ID,
        display_name = "desktop",
        capabilities = {"tools": ["terminal"]},
        version = "1",
        connected_at_ms = int(time.time() * 1000),
        last_heartbeat_ms = int(time.time() * 1000),
        websocket = _FakeWebSocket([]),
        loop = asyncio.new_event_loop(),
    )
    registry.register(connection)
    return connection


def test_dispatch_refuses_restricted_network(tmp_studio_root):
    _paired_node()
    grants_db.set_paired_node_tier(NODE_ID, "restricted")
    _fake_connection()
    with pytest.raises(TierDeniedError) as excinfo:
        asyncio.run(
            dispatch_tool_request(
                NODE_ID,
                chat_id = "chat-1",
                tool = "terminal",
                args = {"command": "curl https://example.com"},
                deadline_ms = int(time.time() * 1000) + 30_000,
            )
        )
    assert "Restricted" in excinfo.value.detail


def test_dispatch_refuses_when_node_is_busy(tmp_studio_root):
    _paired_node()
    connection = _fake_connection()
    connection.active_runs = 2
    with pytest.raises(NodeBusyError) as excinfo:
        asyncio.run(
            dispatch_tool_request(
                NODE_ID,
                chat_id = "chat-1",
                tool = "terminal",
                args = {"command": "ls"},
                deadline_ms = int(time.time() * 1000) + 30_000,
            )
        )
    assert excinfo.value.limit == 2
    assert excinfo.value.active == 2
    assert connection.active_runs == 2


def test_sync_wrapper_refuses_tier_denied_without_a_channel(tmp_studio_root):
    _paired_node()
    grants_db.set_paired_node_tier(NODE_ID, "restricted")
    result = execute_remote_terminal_sync(
        NODE_ID,
        chat_id = "chat-1",
        command = "curl https://example.com",
        deadline_ms = int(time.time() * 1000) + 30_000,
    )
    assert "tier_denied" in result
    assert "Restricted" in result
    assert "curl" in result


def test_check_hub_tier_uses_the_stored_tier(tmp_studio_root):
    _paired_node()
    resolution = resolve_executor_target(NODE_ID, int(time.time() * 1000))
    assert resolution.tier == "approve"
    check_hub_tier(resolution, args = {"command": "curl https://example.com"})
    grants_db.set_paired_node_tier(NODE_ID, "restricted")
    resolution = resolve_executor_target(NODE_ID, int(time.time() * 1000))
    with pytest.raises(TierDeniedError):
        check_hub_tier(resolution, args = {"command": "curl https://example.com"})


# ---------------------------------------------------------------------------
# Node enforcement: tier, jail and ceiling through a fake channel
# ---------------------------------------------------------------------------


def test_node_refuses_restricted_network(tmp_studio_root, monkeypatch):
    # `curl` is on Studio's own blocklist, so the node refuses it as
    # blocked before the tier is even consulted; `git pull` reaches the
    # network without tripping the blocklist, so it reaches the tier check.
    set_node_tier(HUB_ID, "restricted")
    sent = _node_request(monkeypatch, command = "git pull")
    rejected = _reject(sent)
    assert rejected is not None
    assert rejected["reason"] == "tier_denied"
    assert "Restricted" in rejected["detail"]


def test_node_refuses_restricted_outside_read(tmp_studio_root, monkeypatch):
    set_node_tier(HUB_ID, "restricted")
    sent = _node_request(monkeypatch, command = "cat /etc/passwd")
    rejected = _reject(sent)
    assert rejected is not None
    assert rejected["reason"] == "tier_denied"


def test_node_refuses_jail_escape_in_any_tier(tmp_studio_root, monkeypatch):
    # A redirect to an absolute outside path is flagged destructive by
    # Studio's classifier, so the tier answers before the jail unless the
    # request carries an approval; with the approval the tier passes and
    # the jail refuses the escape itself.
    sent = _node_request(
        monkeypatch, command = "echo hi > /etc/escape.txt", approved = True
    )
    rejected = _reject(sent)
    assert rejected is not None
    assert rejected["reason"] == "jail_escape"


def test_node_refuses_when_its_own_ceiling_is_hit(tmp_studio_root, monkeypatch):
    # A limit of 1 with one run already in flight: the second request is
    # refused before execution. Drive the first request in the background
    # by hand: here the ceiling is proven by pre-filling _running through
    # a channel whose run never finishes within the drive window.
    set_node_max_concurrent_runs(1)
    private, _public_key = _keypair()
    monkeypatch.setattr(
        "core.executor.node_channel.node_identity",
        lambda: _Identity(NODE_ID, private),
    )
    channel = NodeChannel("http://hub:8787", HUB_ID)
    # Pretend a run is already in flight for this channel; only the count
    # matters for the ceiling check. A Mock stands in for the task: the
    # channel's teardown calls ``cancel()`` on every in-flight entry.
    from unittest.mock import Mock

    channel._running["in-flight"] = Mock()
    ack = json.dumps(
        {"type": "hello_ack", "version": "1", "hub_install_id": HUB_ID}
    )
    request = json.dumps(
        {
            "type": "tool_request",
            "request_id": "req-2",
            "chat_id": "chat-1",
            "tool": "terminal",
            "args": {"command": "ls"},
            "deadline_ms": int(time.time() * 1000) + 30_000,
            "working_folder": None,
            "approved": False,
        }
    )
    fake = _FakeWebSocket([ack, request])
    _drive(channel, fake)
    rejected = _reject(fake.sent, request_id = "req-2")
    assert rejected is not None
    assert rejected["reason"] == "node_busy"
    assert "limit 1" in rejected["detail"]


def test_node_allows_routine_command_under_approve(tmp_studio_root, monkeypatch):
    sent = _node_request(monkeypatch, command = "echo hello")
    assert _reject(sent) is None
    result = next(f for f in sent if f["type"] == "tool_result")
    assert result["status"] == "ok"
    assert "hello" in result["output"]


# ---------------------------------------------------------------------------
# Routes: tier and limits
# ---------------------------------------------------------------------------


def _client(subject: str | None):
    from routes import executor as executor_routes

    app = FastAPI()
    app.include_router(executor_routes.router, prefix = "/api/executor")
    if subject is not None:
        app.dependency_overrides[get_current_subject] = lambda: subject
    app.dependency_overrides[authenticated_via_api_key] = lambda: False
    return TestClient(app)


def test_grant_tier_route_sets_and_advertises(tmp_studio_root, monkeypatch):
    from routes import executor as executor_routes

    grants_db.record_paired_hub(
        HUB_ID, base64.b64encode(b"\x02" * 32).decode("ascii"),
        "https://hub.example", int(time.time() * 1000),
    )
    # The tier change re-advertises to the hub; the hub is unreachable here,
    # so the push must not fail the change.
    monkeypatch.setattr(
        executor_routes, "_push_node_status", lambda identity: (0, 1)
    )
    with _client("owner") as client:
        response = client.put(
            f"/api/executor/grants/{HUB_ID}/tier", json = {"tier": "restricted"}
        )
        assert response.status_code == 200, response.text
        assert response.json() == {"hub_install_id": HUB_ID, "tier": "restricted"}
        assert get_node_tier(HUB_ID) == "restricted"
        grants = client.get("/api/executor/grants")
        assert grants.status_code == 200
        assert grants.json()[0]["tier"] == "restricted"
        bad = client.put(
            f"/api/executor/grants/{HUB_ID}/tier", json = {"tier": "everything"}
        )
        assert bad.status_code == 400
        missing = client.put(
            f"/api/executor/grants/{'d' * 64}/tier", json = {"tier": "full"}
        )
        assert missing.status_code == 404


def test_node_limits_route(tmp_studio_root):
    with _client("owner") as client:
        assert client.get("/api/executor/limits").json() == {
            "max_concurrent_runs": DEFAULT_MAX_CONCURRENT_RUNS,
            "max_transfer_bytes": DEFAULT_MAX_TRANSFER_BYTES,
        }
        response = client.put(
            "/api/executor/limits", json = {"max_concurrent_runs": 1}
        )
        assert response.status_code == 200
        assert response.json() == {
            "max_concurrent_runs": 1,
            "max_transfer_bytes": DEFAULT_MAX_TRANSFER_BYTES,
        }
        assert get_node_max_concurrent_runs() == 1
        assert client.put(
            "/api/executor/limits", json = {"max_concurrent_runs": 9}
        ).status_code == 400


def test_hub_node_limits_route(tmp_studio_root):
    _paired_node()
    with _client("owner") as client:
        response = client.put(
            f"/api/executor/nodes/{NODE_ID}/limits",
            json = {"max_concurrent_runs": 3},
        )
        assert response.status_code == 200, response.text
        assert response.json() == {
            "node_install_id": NODE_ID,
            "max_concurrent_runs": 3,
            "max_runs_per_chat": 1,
            "chat_requests_per_minute": 30,
            "max_transfer_bytes": DEFAULT_MAX_TRANSFER_BYTES,
        }
        nodes = client.get("/api/executor/nodes")
        assert nodes.json()[0]["max_concurrent_runs"] == 3
        assert nodes.json()[0]["tier"] == "approve"
        assert client.put(
            f"/api/executor/nodes/{NODE_ID}/limits",
            json = {"max_concurrent_runs": 0},
        ).status_code == 400
        assert client.put(
            f"/api/executor/nodes/{'d' * 64}/limits",
            json = {"max_concurrent_runs": 1},
        ).status_code == 404


def test_pair_records_advertised_tier(tmp_studio_root):
    code = grants_db.issue_pairing_code(int(time.time() * 1000))
    with _client(None) as client:
        response = client.post(
            "/api/executor/pair",
            json = {
                "code": code,
                "install_id": NODE_ID,
                "public_key": base64.b64encode(b"\x01" * 32).decode("ascii"),
                "display_name": "desktop",
                "capabilities": {"os": "linux", "shell": "bash", "tier": "restricted"},
                "version": "1",
                "executor_enabled": True,
            },
        )
    assert response.status_code == 200, response.text
    assert grants_db.list_paired_nodes()[0]["tier"] == "restricted"
