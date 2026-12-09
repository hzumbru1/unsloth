# SPDX-License-Identifier: AGPL-3.0-only
# Copyright 2026-present the Unsloth AI Inc. team. All rights reserved. See /studio/LICENSE.AGPL-3.0

"""Terminal execution on an executor node: folder checks, classification,
runs, node-side request handling, hub dispatch formatting and autostart."""

from __future__ import annotations

import asyncio
import base64
import json
import time
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from core.executor import grants_db
from core.executor.channel import registry
from core.executor.dispatch import (
    execute_remote_terminal_sync,
    format_remote_tool_result,
)
from core.executor.node_channel import (
    NodeChannel,
    ensure_node_channels_started,
    stop_node_channel,
)
from core.executor.terminal import (
    FolderOutsideAllowedRoots,
    classify_terminal_command,
    get_node_folders,
    resolve_working_folder,
    run_terminal,
    set_node_folders,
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


def _drive(channel, fake, *, wait_for, timeout_s = 30):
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
    tmp_path,
    *,
    command,
    request_id = "req-1",
    approved = False,
    working_folder = None,
    tool = "terminal",
    deadline_ms = None,
    extra_frames = (),
):
    """Drive one node-side tool request through a fake socket; return sent frames."""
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
            "args": {"command": command},
            "deadline_ms": deadline_ms or int(time.time() * 1000) + 30_000,
            "working_folder": working_folder,
            "approved": approved,
        }
    )
    fake = _FakeWebSocket([ack, request, *extra_frames])
    _drive(channel, fake, wait_for = "tool_result")
    return fake.sent


# ---------------------------------------------------------------------------
# Folder resolution
# ---------------------------------------------------------------------------


def test_folders_default_to_home(tmp_studio_root, monkeypatch):
    # Without a folders file the defaults are the user's home directory.
    monkeypatch.setattr(
        "core.executor.terminal.node_folders_path",
        lambda: tmp_studio_root / "missing" / "folders.json",
    )
    folders = get_node_folders()
    assert folders["allowed_roots"] == [str(Path.home())]
    assert folders["default_folder"] == str(Path.home())


def test_folders_round_trip(tmp_studio_root):
    saved = set_node_folders([str(tmp_studio_root / "work")], str(tmp_studio_root))
    assert saved["allowed_roots"] == [str(tmp_studio_root / "work")]
    assert get_node_folders() == saved


def test_resolve_working_folder_inside_root(tmp_studio_root):
    work = tmp_studio_root / "work"
    work.mkdir()
    assert resolve_working_folder(str(work)) == work.resolve()
    assert resolve_working_folder(None) == tmp_studio_root.resolve()
    assert resolve_working_folder("work") == work.resolve()


def test_resolve_working_folder_outside_root_is_rejected(tmp_studio_root):
    with pytest.raises(FolderOutsideAllowedRoots):
        resolve_working_folder("/")


def test_resolve_working_folder_symlink_escape_is_rejected(tmp_studio_root):
    outside = tmp_studio_root.parent / "outside-root"
    outside.mkdir(exist_ok = True)
    link = tmp_studio_root / "escape"
    link.symlink_to(outside, target_is_directory = True)
    with pytest.raises(FolderOutsideAllowedRoots):
        resolve_working_folder(str(link))


def test_resolve_working_folder_symlink_inside_root_is_allowed(tmp_studio_root):
    inside = tmp_studio_root / "inside"
    inside.mkdir()
    link = tmp_studio_root / "alias"
    link.symlink_to(inside, target_is_directory = True)
    assert resolve_working_folder(str(link)) == inside.resolve()


# ---------------------------------------------------------------------------
# Classification
# ---------------------------------------------------------------------------


def test_classify_ok_command():
    assert classify_terminal_command("ls -la") == ("ok", "")


def test_classify_empty_command_is_bad_request():
    kind, _detail = classify_terminal_command("   ")
    assert kind == "bad_request"


def test_classify_blocked_command_is_refused():
    kind, detail = classify_terminal_command("rm -rf /tmp/xyz")
    assert kind == "blocked"
    assert "rm" in detail


def test_classify_destructive_command_needs_approval():
    kind, _detail = classify_terminal_command("mv /tmp/a /tmp/b")
    assert kind == "destructive"


# ---------------------------------------------------------------------------
# Runs
# ---------------------------------------------------------------------------


def test_run_terminal_echo(tmp_studio_root):
    result = run_terminal(
        "echo hello-from-node",
        tmp_studio_root,
        int(time.time() * 1000) + 30_000,
    )
    assert result.status == "ok"
    assert result.exit_code == 0
    assert "hello-from-node" in result.output
    assert result.timed_out is False
    assert result.cancelled is False


def test_run_terminal_nonzero_exit_is_an_error(tmp_studio_root):
    result = run_terminal(
        "exit 3",
        tmp_studio_root,
        int(time.time() * 1000) + 30_000,
    )
    assert result.status == "error"
    assert result.exit_code == 3


def test_run_terminal_times_out_and_kills_the_group(tmp_studio_root):
    result = run_terminal(
        "sleep 30",
        tmp_studio_root,
        int(time.time() * 1000) + 500,
    )
    assert result.timed_out is True
    assert result.status == "error"
    assert result.duration_ms < 10_000


def test_run_terminal_output_is_capped_and_streamed(tmp_studio_root):
    streamed: list[str] = []
    result = run_terminal(
        "yes | head -c 5000",
        tmp_studio_root,
        int(time.time() * 1000) + 30_000,
        on_output = streamed.append,
        max_chars = 100,
    )
    assert result.truncated is True
    assert len(result.output) <= 100
    assert "".join(streamed) == result.output


# ---------------------------------------------------------------------------
# Node-side request handling
# ---------------------------------------------------------------------------


def test_node_rejects_destructive_without_approval(monkeypatch, tmp_studio_root):
    sent = _node_request(
        monkeypatch, tmp_studio_root, command = "mv /tmp/a /tmp/b"
    )
    rejects = [f for f in sent if f["type"] == "tool_reject"]
    assert len(rejects) == 1
    assert rejects[0]["reason"] == "destructive_denied"
    assert rejects[0]["request_id"] == "req-1"
    assert not (tmp_studio_root / "b").exists()


def test_node_runs_destructive_with_approval_bound_to_the_request(
    monkeypatch, tmp_studio_root
):
    (tmp_studio_root / "a").write_text("data", encoding = "utf-8")
    sent = _node_request(
        monkeypatch,
        tmp_studio_root,
        command = "mv a b",
        approved = True,
    )
    results = [f for f in sent if f["type"] == "tool_result"]
    assert len(results) == 1
    assert results[0]["status"] == "ok"
    assert results[0]["exit_code"] == 0
    assert (tmp_studio_root / "b").exists()
    assert not (tmp_studio_root / "a").exists()


def test_node_rejects_a_bad_working_folder(monkeypatch, tmp_studio_root):
    sent = _node_request(
        monkeypatch,
        tmp_studio_root,
        command = "echo hi",
        working_folder = "/",
    )
    rejects = [f for f in sent if f["type"] == "tool_reject"]
    assert len(rejects) == 1
    assert rejects[0]["reason"] == "bad_working_folder"
    assert "outside the allowed roots" in rejects[0]["detail"]


def test_node_rejects_an_unknown_tool(monkeypatch, tmp_studio_root):
    sent = _node_request(
        monkeypatch, tmp_studio_root, command = "echo hi", tool = "web_search"
    )
    rejects = [f for f in sent if f["type"] == "tool_reject"]
    assert len(rejects) == 1
    assert rejects[0]["reason"] == "unknown_tool"


def test_node_rejects_a_blocked_command(monkeypatch, tmp_studio_root):
    sent = _node_request(
        monkeypatch, tmp_studio_root, command = "rm -rf /tmp/xyz"
    )
    rejects = [f for f in sent if f["type"] == "tool_reject"]
    assert len(rejects) == 1
    assert rejects[0]["reason"] == "blocked_command"


def test_node_streams_progress_frames(monkeypatch, tmp_studio_root):
    sent = _node_request(
        monkeypatch,
        tmp_studio_root,
        command = "for i in 1 2 3; do echo line$i; sleep 0.2; done",
    )
    progress = [f for f in sent if f["type"] == "tool_progress"]
    assert len(progress) >= 1
    assert all(f["request_id"] == "req-1" for f in progress)
    results = [f for f in sent if f["type"] == "tool_result"]
    assert len(results) == 1
    assert results[0]["status"] == "ok"
    assert "line1" in results[0]["output"]
    assert "line3" in results[0]["output"]


def test_node_cancel_kills_the_run(monkeypatch, tmp_studio_root):
    cancel = json.dumps({"type": "tool_cancel", "request_id": "req-1"})
    sent = _node_request(
        monkeypatch,
        tmp_studio_root,
        command = "sleep 30",
        extra_frames = (cancel,),
    )
    results = [f for f in sent if f["type"] == "tool_result"]
    assert len(results) == 1
    assert results[0]["cancelled"] is True
    assert results[0]["status"] == "error"


# ---------------------------------------------------------------------------
# Hub dispatch formatting and failure paths
# ---------------------------------------------------------------------------


def test_format_remote_tool_result_ok():
    assert format_remote_tool_result(
        {"status": "ok", "exit_code": 0, "output": "hello\n"},
        node_display_name = "desktop",
    ) == "hello"


def test_format_remote_tool_result_empty_output():
    assert format_remote_tool_result(
        {"status": "ok", "exit_code": 0, "output": ""},
    ) == "(no output)"


def test_format_remote_tool_result_nonzero_exit():
    assert format_remote_tool_result(
        {"status": "ok", "exit_code": 3, "output": "boom\n"},
    ) == "Exit code 3:\nboom\n"


def test_format_remote_tool_result_rejected_names_the_reason():
    text = format_remote_tool_result(
        {
            "status": "rejected",
            "reason": "destructive_denied",
            "detail": "Needs an explicit approval.",
        },
        node_display_name = "desktop",
    )
    assert "desktop refused" in text
    assert "destructive_denied" in text
    assert "Needs an explicit approval." in text


def test_format_remote_tool_result_timeout_and_cancel():
    assert "timed out" in format_remote_tool_result(
        {"status": "ok", "exit_code": None, "output": "partial", "timed_out": True},
        node_display_name = "desktop",
    )
    assert format_remote_tool_result(
        {"status": "ok", "exit_code": None, "output": "", "cancelled": True},
    ) == "Execution cancelled."


def test_sync_dispatch_to_an_unconnected_node_fails_visibly(tmp_studio_root):
    _, public_key = _keypair()
    grants_db.record_paired_node(
        NODE_ID,
        public_key,
        "desktop",
        NOW_MS,
        executor_enabled = True,
    )
    result = execute_remote_terminal_sync(
        NODE_ID,
        chat_id = "chat-1",
        command = "echo hi",
        deadline_ms = int(time.time() * 1000) + 30_000,
    )
    assert result.startswith("Error: ")
    assert "not reachable" in result
    assert "will not run anywhere else" in result


def test_sync_dispatch_refuses_destructive_without_approval(tmp_studio_root):
    result = execute_remote_terminal_sync(
        NODE_ID,
        chat_id = "chat-1",
        command = "mv /tmp/a /tmp/b",
        deadline_ms = int(time.time() * 1000) + 30_000,
    )
    assert "destructive_denied" in result
    assert "explicit approval" in result


# ---------------------------------------------------------------------------
# Confirmation policy and executor resolution
# ---------------------------------------------------------------------------


def test_needs_confirmation_forces_destructive_remote_calls_even_in_full_access():
    from state.tool_policy import needs_tool_confirmation

    assert needs_tool_confirmation(
        confirm_tool_calls = False,
        bypass_permissions = True,
        permission_mode = "full",
        name = "terminal",
        arguments = {"command": "mv /tmp/a /tmp/b"},
        remote_executor = NODE_ID,
    ) is True
    assert needs_tool_confirmation(
        confirm_tool_calls = False,
        bypass_permissions = True,
        permission_mode = "full",
        name = "terminal",
        arguments = {"command": "ls"},
        remote_executor = NODE_ID,
    ) is False


def test_resolve_chat_executor_without_a_thread_is_plain_chat():
    from core.executor.remote_run import resolve_chat_executor

    assert resolve_chat_executor(None) is None
    assert resolve_chat_executor("") is None


def test_resolve_request_executor_without_ids_is_plain_chat():
    from core.executor.remote_run import resolve_request_executor

    class _Payload:
        generation_run_id = None
        thread_id = None

    assert resolve_request_executor(_Payload()) is None


# ---------------------------------------------------------------------------
# Channel autostart
# ---------------------------------------------------------------------------


def test_autostart_starts_channels_for_paired_hubs_when_enabled(
    tmp_studio_root,
):
    from utils import executor_enabled as enabled_mod

    grants_db.record_paired_hub(
        HUB_ID,
        base64.b64encode(b"\x02" * 32).decode("ascii"),
        "http://127.0.0.1:18787",
        int(time.time() * 1000),
    )
    enabled_mod.set_executor_enabled(True)

    async def _run():
        started = ensure_node_channels_started()
        assert started == [HUB_ID]
        # A second call does not start a duplicate channel.
        assert ensure_node_channels_started() == []
        stop_node_channel(HUB_ID)

    asyncio.run(_run())


def test_autostart_is_a_noop_when_the_switch_is_off(tmp_studio_root):
    from utils import executor_enabled as enabled_mod

    grants_db.record_paired_hub(
        HUB_ID,
        base64.b64encode(b"\x02" * 32).decode("ascii"),
        "http://127.0.0.1:18787",
        int(time.time() * 1000),
    )
    enabled_mod.set_executor_enabled(False)

    async def _run():
        assert ensure_node_channels_started() == []

    asyncio.run(_run())
