# SPDX-License-Identifier: AGPL-3.0-only
# Copyright 2026-present the Unsloth AI Inc. team. All rights reserved. See /studio/LICENSE.AGPL-3.0

"""Chunked file transfer hub<->node: the hub driver, the node handlers,
the REST endpoints, and the live wire between them."""

from __future__ import annotations

import asyncio
import base64
import json
import threading
import time
from pathlib import Path

import httpx
import pytest
import uvicorn
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi import FastAPI
from fastapi.testclient import TestClient

from auth.authentication import authenticated_via_api_key, get_current_subject
from core.executor import audit, grants_db, transfers
from core.executor.capabilities import EXECUTOR_PROTOCOL_VERSION
from core.executor.channel import ChannelConnection, registry
from core.executor.files import (
    TRANSFER_CHUNK_SIZE,
    chunk_bounds,
    chunk_count,
    chunk_hashes,
    partial_path,
    sha256_hex,
    write_transfer_manifest,
)
from core.executor.node_channel import NodeChannel
from core.executor.terminal import set_node_folders
from core.executor.tiers import set_node_max_transfer_bytes, set_node_tier
from core.executor.transfers import (
    TransferCancelledError,
    TransferFailedError,
    TransferRefusedError,
    download_from_node,
    get_transfer_status,
    upload_to_node,
)

INSTALL_ID = "0123456789abcdef" * 4
HUB_ID = "b" * 64
NODE_ID = "a" * 64
NOW = 1_800_000_000_000
CAPABILITIES = {"os": "linux", "shell": "bash", "tools": []}
NODE_PUBLIC_KEY = base64.b64encode(b"\x01" * 32).decode("ascii")

# Three chunks at the real chunk size: two full, one short.
DATA = bytes((i * 7) % 256 for i in range(TRANSFER_CHUNK_SIZE * 2 + 88_000))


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
    """A fresh install root; the node's folders point at the tmp dir."""
    monkeypatch.setenv("UNSLOTH_STUDIO_HOME", str(tmp_path))
    share = tmp_path / "share"
    share.mkdir()
    (share / "studio_install_id").write_text(INSTALL_ID + "\n", encoding = "utf-8")
    grants_db.reset_schema_state_for_tests()
    registry._connections.clear()
    transfers.reset_transfer_statuses_for_tests()
    set_node_folders([str(tmp_path)], str(tmp_path))
    return tmp_path


@pytest.fixture
def paired_node(tmp_studio_root):
    grants_db.record_paired_node(
        NODE_ID,
        NODE_PUBLIC_KEY,
        "desktop",
        NOW,
        capabilities = CAPABILITIES,
        version = str(EXECUTOR_PROTOCOL_VERSION),
        executor_enabled = True,
    )
    return tmp_studio_root


def _register_connection(node_id: str, fake_socket) -> ChannelConnection:
    connection = ChannelConnection(
        node_install_id = node_id,
        display_name = "desktop",
        capabilities = CAPABILITIES,
        version = "1",
        connected_at_ms = NOW,
        last_heartbeat_ms = NOW,
        websocket = fake_socket,
        loop = asyncio.get_running_loop(),
    )
    registry.register(connection)
    fake_socket.connection = connection
    return connection


def _audit_events(event: str) -> list[dict]:
    return audit.list_events(event = event, limit = 100)


# ---------------------------------------------------------------------------
# Fake node sockets for the hub driver
# ---------------------------------------------------------------------------


class _FakeNodeUploadSocket:
    """Answers upload frames like a node: ready, per-chunk acks, complete."""

    def __init__(self, *, resume_offset: int = 0, reject=None, error_chunks=()):
        self.sent: list[dict] = []
        self.resume_offset = resume_offset
        self.reject = reject
        self.error_chunks = set(error_chunks)
        self.connection: ChannelConnection | None = None
        self.start_frame: dict | None = None

    async def send_json(self, frame: dict) -> None:
        self.sent.append(frame)
        if self.connection is None:
            return
        session = self.connection.transfers.get(frame.get("transfer_id"))
        if session is None:
            return
        if frame["type"] == "file_upload_start":
            self.start_frame = frame
            if self.reject is not None:
                if not session.done.done():
                    session.done.set_result(
                        {
                            "status": "rejected",
                            "reason": self.reject[0],
                            "detail": self.reject[1],
                        }
                    )
            elif not session.ready.done():
                session.ready.set_result(self.resume_offset)
        elif frame["type"] == "file_chunk":
            index = frame["index"]
            if index in self.error_chunks:
                self.error_chunks.discard(index)
                session.acks.put_nowait(("error", index, "chunk_hash_mismatch"))
            else:
                session.acks.put_nowait(("ack", index))
        elif frame["type"] == "file_upload_finish":
            if not session.done.done():
                session.done.set_result(
                    {
                        "status": "completed",
                        "size": self.start_frame["total_size"],
                        "sha256": self.start_frame["total_sha256"],
                    }
                )


class _FakeNodeDownloadSocket:
    """Answers a download like a node: ready, then chunks one ack at a time."""

    def __init__(self, data: bytes, *, reject=None, corrupt_chunks=()):
        self.data = data
        self.sent: list[dict] = []
        self.reject = reject
        self.corrupt_chunks = set(corrupt_chunks)
        self.corrupted: set[int] = set()
        self.connection: ChannelConnection | None = None

    async def send_json(self, frame: dict) -> None:
        self.sent.append(frame)
        if self.connection is None:
            return
        session = self.connection.transfers.get(frame.get("transfer_id"))
        if session is None:
            return
        if frame["type"] == "file_download_start":
            if self.reject is not None:
                if not session.done.done():
                    session.done.set_result(
                        {
                            "status": "rejected",
                            "reason": self.reject[0],
                            "detail": self.reject[1],
                        }
                    )
                return
            if not session.ready.done():
                session.ready.set_result(
                    {
                        "total_size": len(self.data),
                        "total_sha256": sha256_hex(self.data),
                        "chunk_size": TRANSFER_CHUNK_SIZE,
                        "chunk_hashes": chunk_hashes(self.data),
                    }
                )
            asyncio.create_task(self._stream(session))
        elif frame["type"] == "file_chunk_ack":
            session.acks.put_nowait(("ack", frame["index"], ""))
        elif frame["type"] == "file_chunk_error":
            session.acks.put_nowait(
                ("error", frame["index"], frame.get("reason") or "")
            )

    async def _stream(self, session) -> None:
        for index in range(chunk_count(len(self.data))):
            start, end = chunk_bounds(index, len(self.data))
            data = self.data[start:end]
            for attempt in range(2):
                corrupt = (
                    index in self.corrupt_chunks and index not in self.corrupted
                )
                if corrupt:
                    self.corrupted.add(index)
                    sent = bytes([data[0] ^ 0xFF]) + data[1:]
                else:
                    sent = data
                session.chunks.put_nowait(
                    ("chunk", index, sent, sha256_hex(data))
                )
                kind, ack_index, _reason = await session.acks.get()
                if kind == "ack" and ack_index == index:
                    break
                if kind != "error" or ack_index != index:
                    return
            else:
                return
        if not session.done.done():
            session.done.set_result(
                {
                    "status": "completed",
                    "size": len(self.data),
                    "sha256": sha256_hex(self.data),
                }
            )


class _SilentSocket:
    """Answers the handshake, then never acks a chunk: the cancel path's socket."""

    def __init__(self):
        self.sent: list[dict] = []
        self.connection: ChannelConnection | None = None

    async def send_json(self, frame: dict) -> None:
        self.sent.append(frame)
        if self.connection is None:
            return
        session = self.connection.transfers.get(frame.get("transfer_id"))
        if session is None:
            return
        if frame["type"] == "file_upload_start" and not session.ready.done():
            session.ready.set_result(0)


def _upload_args(source: Path, data: bytes) -> dict:
    return {
        "path": "report.bin",
        "source_path": source,
        "total_size": len(data),
        "total_sha256": sha256_hex(data),
        "chunk_hashes": chunk_hashes(data),
    }


def _write_source(tmp_path: Path, data: bytes) -> Path:
    source = tmp_path / "spool.bin"
    source.write_bytes(data)
    return source


# ---------------------------------------------------------------------------
# Hub driver: upload
# ---------------------------------------------------------------------------


def test_upload_round_trip(paired_node, tmp_path):
    fake = _FakeNodeUploadSocket()
    result = asyncio.run(_register_and_upload(fake, tmp_path))
    assert result["status"] == "completed"
    assert result["size"] == len(DATA)
    assert result["sha256"] == sha256_hex(DATA)
    assert [f["type"] for f in fake.sent] == [
        "file_upload_start",
        "file_chunk",
        "file_chunk",
        "file_chunk",
        "file_upload_finish",
    ]
    assert [f["index"] for f in fake.sent if f["type"] == "file_chunk"] == [0, 1, 2]
    assert fake.sent[0]["total_sha256"] == sha256_hex(DATA)
    assert len(fake.sent[0]["chunk_hashes"]) == 3
    started = _audit_events(audit.EVENT_TRANSFER_STARTED)
    completed = _audit_events(audit.EVENT_TRANSFER_COMPLETED)
    assert len(started) == 1 and len(completed) == 1
    assert sha256_hex(DATA) in completed[0]["detail"]
    assert str(len(DATA)) in completed[0]["detail"]
    assert "report.bin" in completed[0]["detail"]


async def _register_and_upload(fake, tmp_path):
    _register_connection(NODE_ID, fake)
    source = _write_source(tmp_path, DATA)
    return await upload_to_node(
        NODE_ID, chat_id = "chat-1", **_upload_args(source, DATA)
    )


def test_upload_resumes_from_the_nodes_partial(paired_node, tmp_path):
    fake = _FakeNodeUploadSocket(resume_offset = TRANSFER_CHUNK_SIZE)
    result = asyncio.run(_register_and_upload(fake, tmp_path))
    assert result["status"] == "completed"
    sent_chunks = [f for f in fake.sent if f["type"] == "file_chunk"]
    assert [f["index"] for f in sent_chunks] == [1, 2]
    assert len(sent_chunks) == 2


def test_upload_retries_a_chunk_after_a_hash_mismatch(paired_node, tmp_path):
    fake = _FakeNodeUploadSocket(error_chunks = {1})
    result = asyncio.run(_register_and_upload(fake, tmp_path))
    assert result["status"] == "completed"
    sent_chunks = [f for f in fake.sent if f["type"] == "file_chunk"]
    assert [f["index"] for f in sent_chunks] == [0, 1, 1, 2]


def test_upload_fails_when_the_node_rejects(paired_node, tmp_path):
    fake = _FakeNodeUploadSocket(reject = ("bad_path", "The path escapes the folder."))
    with pytest.raises(TransferFailedError) as excinfo:
        asyncio.run(_register_and_upload(fake, tmp_path))
    assert excinfo.value.reason == "bad_path"
    failed = _audit_events(audit.EVENT_TRANSFER_FAILED)
    assert len(failed) == 1
    assert failed[0]["reason"] == "bad_path"
    assert failed[0]["outcome"] == "failed"


def test_upload_refuses_an_oversized_file(paired_node, tmp_path):
    grants_db.set_paired_node_transfer_limit(NODE_ID, 1024)
    fake = _FakeNodeUploadSocket()
    with pytest.raises(TransferRefusedError) as excinfo:
        asyncio.run(_register_and_upload(fake, tmp_path))
    assert excinfo.value.reason == "transfer_too_large"
    assert fake.sent == []
    failed = _audit_events(audit.EVENT_TRANSFER_FAILED)
    assert failed[0]["outcome"] == "refused"
    assert failed[0]["reason"] == "transfer_too_large"


def test_upload_refuses_under_the_restricted_tier_without_approval(
    paired_node, tmp_path
):
    grants_db.set_paired_node_tier(NODE_ID, "restricted")
    fake = _FakeNodeUploadSocket()
    with pytest.raises(TransferRefusedError) as excinfo:
        asyncio.run(_register_and_upload(fake, tmp_path))
    assert excinfo.value.reason == "tier_denied"
    assert fake.sent == []


def test_upload_under_the_restricted_tier_runs_with_approval(
    paired_node, tmp_path
):
    grants_db.set_paired_node_tier(NODE_ID, "restricted")
    fake = _FakeNodeUploadSocket()

    async def run():
        _register_connection(NODE_ID, fake)
        source = _write_source(tmp_path, DATA)
        return await upload_to_node(
            NODE_ID,
            chat_id = "chat-1",
            approved = True,
            **_upload_args(source, DATA),
        )

    result = asyncio.run(run())
    assert result["status"] == "completed"


def test_upload_refuses_when_the_node_is_busy(paired_node, tmp_path):
    fake = _FakeNodeUploadSocket()

    async def run():
        connection = _register_connection(NODE_ID, fake)
        connection.active_runs = 2
        source = _write_source(tmp_path, DATA)
        return await upload_to_node(
            NODE_ID, chat_id = "chat-1", **_upload_args(source, DATA)
        )

    with pytest.raises(TransferRefusedError) as excinfo:
        asyncio.run(run())
    assert excinfo.value.reason == "node_busy"


def test_upload_refuses_when_the_chat_is_busy(paired_node, tmp_path):
    fake = _FakeNodeUploadSocket()

    async def run():
        connection = _register_connection(NODE_ID, fake)
        connection.active_by_chat["chat-1"] = 1
        source = _write_source(tmp_path, DATA)
        return await upload_to_node(
            NODE_ID, chat_id = "chat-1", **_upload_args(source, DATA)
        )

    with pytest.raises(TransferRefusedError) as excinfo:
        asyncio.run(run())
    assert excinfo.value.reason == "chat_busy"


def test_upload_to_an_unconnected_node_is_unreachable(paired_node, tmp_path):
    source = _write_source(tmp_path, DATA)
    with pytest.raises(TransferRefusedError) as excinfo:
        asyncio.run(
            upload_to_node(
                NODE_ID, chat_id = "chat-1", **_upload_args(source, DATA)
            )
        )
    assert excinfo.value.reason == "unreachable"


def test_upload_can_be_cancelled(paired_node, tmp_path):
    fake = _SilentSocket()

    async def run():
        _register_connection(NODE_ID, fake)
        source = _write_source(tmp_path, DATA)
        task = asyncio.create_task(
            upload_to_node(
                NODE_ID, chat_id = "chat-1", **_upload_args(source, DATA)
            )
        )
        await asyncio.sleep(0.1)
        # The start frame carries the transfer id; the live status is
        # visible while the transfer is stuck on its first chunk.
        transfer_id = fake.sent[0]["transfer_id"]
        status = get_transfer_status(transfer_id)
        assert status is not None and status["status"] == "active"
        assert status["transferred_bytes"] == 0
        assert await transfers.cancel_transfer(NODE_ID, transfer_id) is True
        with pytest.raises(TransferCancelledError):
            await task
        return transfer_id

    transfer_id = asyncio.run(run())
    assert any(
        f["type"] == "file_cancel" and f["transfer_id"] == transfer_id
        for f in fake.sent
    )
    cancelled = _audit_events(audit.EVENT_TRANSFER_CANCELLED)
    assert len(cancelled) == 1
    assert get_transfer_status(transfer_id)["status"] == "cancelled"


# ---------------------------------------------------------------------------
# Hub driver: download
# ---------------------------------------------------------------------------


def test_download_round_trip(paired_node):
    fake = _FakeNodeDownloadSocket(DATA)
    received: list[bytes] = []

    async def run():
        _register_connection(NODE_ID, fake)
        return await download_from_node(
            NODE_ID,
            chat_id = "chat-1",
            path = "report.bin",
            on_chunk = received.append,
        )

    result = asyncio.run(run())
    assert result["status"] == "completed"
    assert result["size"] == len(DATA)
    assert result["sha256"] == sha256_hex(DATA)
    assert b"".join(received) == DATA
    assert len(received) == 3
    assert _audit_events(audit.EVENT_TRANSFER_COMPLETED)


def test_download_retries_a_chunk_after_a_hash_mismatch(paired_node):
    fake = _FakeNodeDownloadSocket(DATA, corrupt_chunks = {1})
    received: list[bytes] = []

    async def run():
        _register_connection(NODE_ID, fake)
        return await download_from_node(
            NODE_ID,
            chat_id = "chat-1",
            path = "report.bin",
            on_chunk = received.append,
        )

    result = asyncio.run(run())
    assert result["status"] == "completed"
    assert b"".join(received) == DATA
    assert any(
        f["type"] == "file_chunk_error" and f["index"] == 1 for f in fake.sent
    )


def test_download_refuses_an_oversized_file(paired_node):
    grants_db.set_paired_node_transfer_limit(NODE_ID, 1024)
    fake = _FakeNodeDownloadSocket(DATA)

    async def run():
        _register_connection(NODE_ID, fake)
        return await download_from_node(
            NODE_ID, chat_id = "chat-1", path = "report.bin"
        )

    with pytest.raises(TransferFailedError) as excinfo:
        asyncio.run(run())
    assert excinfo.value.reason == "transfer_too_large"
    assert any(f["type"] == "file_cancel" for f in fake.sent)


def test_download_fails_when_the_node_rejects(paired_node):
    fake = _FakeNodeDownloadSocket(DATA, reject = ("file_not_found", "No file there."))

    async def run():
        _register_connection(NODE_ID, fake)
        return await download_from_node(
            NODE_ID, chat_id = "chat-1", path = "missing.bin"
        )

    with pytest.raises(TransferFailedError) as excinfo:
        asyncio.run(run())
    assert excinfo.value.reason == "file_not_found"


def test_download_is_allowed_under_the_restricted_tier(paired_node):
    grants_db.set_paired_node_tier(NODE_ID, "restricted")
    fake = _FakeNodeDownloadSocket(DATA)
    received: list[bytes] = []

    async def run():
        _register_connection(NODE_ID, fake)
        return await download_from_node(
            NODE_ID,
            chat_id = "chat-1",
            path = "report.bin",
            on_chunk = received.append,
        )

    result = asyncio.run(run())
    assert result["status"] == "completed"
    assert b"".join(received) == DATA


def test_unknown_transfer_status_is_none():
    assert get_transfer_status("no-such-transfer") is None

# ---------------------------------------------------------------------------
# Node side: scripted sockets
# ---------------------------------------------------------------------------


class _FakeWebSocket:
    """A scripted socket: yields queued inbound frames, records outbound ones."""

    def __init__(self, inbound):
        self._inbound = list(inbound)
        self.sent = []

    async def send(self, text):
        self.sent.append(json.loads(text))

    async def recv(self):
        if not self._inbound:
            await asyncio.sleep(3600)
        return self._inbound.pop(0)


class _AutoAckFakeWebSocket(_FakeWebSocket):
    """Answers each file_chunk with an ack, like a hub that verifies hashes.

    Frames can arrive after the scripted ones run out (the ack to a chunk
    the node just sent), so recv waits on an event instead of sleeping.
    """

    def __init__(self, inbound):
        super().__init__(inbound)
        self._arrived = asyncio.Event()

    async def send(self, text):
        frame = json.loads(text)
        self.sent.append(frame)
        if frame["type"] == "file_chunk":
            self._inbound.append(
                json.dumps(
                    {
                        "type": "file_chunk_ack",
                        "transfer_id": frame["transfer_id"],
                        "index": frame["index"],
                    }
                )
            )
            self._arrived.set()

    async def recv(self):
        while True:
            if self._inbound:
                return self._inbound.pop(0)
            self._arrived.clear()
            if self._inbound:
                return self._inbound.pop(0)
            await self._arrived.wait()


def _fake_identity(monkeypatch):
    private, public_key = _keypair()
    identity = _Identity(NODE_ID, private)
    monkeypatch.setattr(
        "core.executor.node_channel.node_identity", lambda: identity
    )
    return identity, public_key


def _hello_ack():
    return json.dumps(
        {"type": "hello_ack", "version": "1", "hub_install_id": HUB_ID}
    )


def _drive_until(channel, fake, *, terminal_types, timeout_s = 30):
    """Run the channel until a terminal frame arrives, then stop."""

    async def _run():
        task = asyncio.create_task(channel.run_connection(fake))
        deadline = time.time() + timeout_s
        while time.time() < deadline:
            if any(f["type"] in terminal_types for f in fake.sent):
                break
            await asyncio.sleep(0.05)
        task.cancel()
        try:
            await task
        except asyncio.CancelledError:
            pass

    asyncio.run(_run())


def _upload_start(*, transfer_id = "t-1", path = "report.bin", size = None, sha = None, hashes = None, approved = False):
    return json.dumps(
        {
            "type": "file_upload_start",
            "transfer_id": transfer_id,
            "chat_id": "chat-1",
            "path": path,
            "total_size": len(DATA) if size is None else size,
            "total_sha256": sha256_hex(DATA) if sha is None else sha,
            "chunk_size": TRANSFER_CHUNK_SIZE,
            "chunk_hashes": chunk_hashes(DATA) if hashes is None else hashes,
            "deadline_ms": int(time.time() * 1000) + 30_000,
            "approved": approved,
        }
    )


def _upload_chunk(transfer_id, index, data):
    return json.dumps(
        {
            "type": "file_chunk",
            "transfer_id": transfer_id,
            "index": index,
            "data": base64.b64encode(data).decode("ascii"),
            "sha256": sha256_hex(data),
        }
    )


def _upload_chunks(transfer_id, data):
    return [
        _upload_chunk(transfer_id, index, data[start:end])
        for index, (start, end) in enumerate(
            chunk_bounds(i, len(data)) for i in range(chunk_count(len(data)))
        )
    ]


def test_node_upload_round_trip(monkeypatch, tmp_studio_root, tmp_path):
    _fake_identity(monkeypatch)
    channel = NodeChannel("http://hub:8787", HUB_ID)
    frames = [_hello_ack(), _upload_start()] + _upload_chunks("t-1", DATA)
    frames.append(
        json.dumps({"type": "file_upload_finish", "transfer_id": "t-1"})
    )
    fake = _FakeWebSocket(frames)
    _drive_until(channel, fake, terminal_types = ("file_complete", "file_reject"))
    assert (tmp_path / "report.bin").read_bytes() == DATA
    assert not partial_path(tmp_path / "report.bin").exists()
    complete = [f for f in fake.sent if f["type"] == "file_complete"]
    assert len(complete) == 1
    assert complete[0]["sha256"] == sha256_hex(DATA)
    ready = [f for f in fake.sent if f["type"] == "file_upload_ready"]
    assert ready[0]["resume_offset"] == 0
    assert len(_audit_events(audit.EVENT_TRANSFER_STARTED)) == 1
    assert len(_audit_events(audit.EVENT_TRANSFER_COMPLETED)) == 1


def test_node_upload_resumes_from_a_partial(monkeypatch, tmp_studio_root, tmp_path):
    _fake_identity(monkeypatch)
    destination = tmp_path / "report.bin"
    partial = partial_path(destination)
    partial.write_bytes(DATA[:TRANSFER_CHUNK_SIZE])
    write_transfer_manifest(
        destination,
        total_size = len(DATA),
        total_sha256 = sha256_hex(DATA),
        chunk_size = TRANSFER_CHUNK_SIZE,
        hashes = chunk_hashes(DATA),
    )
    channel = NodeChannel("http://hub:8787", HUB_ID)
    remaining = _upload_chunks("t-1", DATA)[1:]
    frames = [_hello_ack(), _upload_start()] + remaining
    frames.append(
        json.dumps({"type": "file_upload_finish", "transfer_id": "t-1"})
    )
    fake = _FakeWebSocket(frames)
    _drive_until(channel, fake, terminal_types = ("file_complete", "file_reject"))
    assert destination.read_bytes() == DATA
    ready = [f for f in fake.sent if f["type"] == "file_upload_ready"]
    assert ready[0]["resume_offset"] == TRANSFER_CHUNK_SIZE
    started = _audit_events(audit.EVENT_TRANSFER_STARTED)
    assert "Resuming from" in started[0]["detail"]


def test_node_upload_refuses_a_path_escape(monkeypatch, tmp_studio_root, tmp_path):
    _fake_identity(monkeypatch)
    channel = NodeChannel("http://hub:8787", HUB_ID)
    fake = _FakeWebSocket([_hello_ack(), _upload_start(path = "../escape.txt")])
    _drive_until(channel, fake, terminal_types = ("file_reject",))
    rejects = [f for f in fake.sent if f["type"] == "file_reject"]
    assert len(rejects) == 1
    assert rejects[0]["reason"] == "bad_path"
    assert not (tmp_path.parent / "escape.txt").exists()


def test_node_upload_refuses_an_oversized_file(monkeypatch, tmp_studio_root, tmp_path):
    _fake_identity(monkeypatch)
    set_node_max_transfer_bytes(1024)
    channel = NodeChannel("http://hub:8787", HUB_ID)
    fake = _FakeWebSocket([_hello_ack(), _upload_start()])
    _drive_until(channel, fake, terminal_types = ("file_reject",))
    rejects = [f for f in fake.sent if f["type"] == "file_reject"]
    assert rejects[0]["reason"] == "transfer_too_large"


def test_node_upload_refuses_under_the_restricted_tier_without_approval(
    monkeypatch, tmp_studio_root, tmp_path
):
    _fake_identity(monkeypatch)
    set_node_tier(HUB_ID, "restricted")
    channel = NodeChannel("http://hub:8787", HUB_ID)
    fake = _FakeWebSocket([_hello_ack(), _upload_start()])
    _drive_until(channel, fake, terminal_types = ("file_reject",))
    rejects = [f for f in fake.sent if f["type"] == "file_reject"]
    assert rejects[0]["reason"] == "tier_denied"


def test_node_upload_under_the_restricted_tier_runs_with_approval(
    monkeypatch, tmp_studio_root, tmp_path
):
    _fake_identity(monkeypatch)
    set_node_tier(HUB_ID, "restricted")
    channel = NodeChannel("http://hub:8787", HUB_ID)
    frames = [_hello_ack(), _upload_start(approved = True)] + _upload_chunks("t-1", DATA)
    frames.append(
        json.dumps({"type": "file_upload_finish", "transfer_id": "t-1"})
    )
    fake = _FakeWebSocket(frames)
    _drive_until(channel, fake, terminal_types = ("file_complete", "file_reject"))
    assert (tmp_path / "report.bin").read_bytes() == DATA


def test_node_upload_refuses_when_busy(monkeypatch, tmp_studio_root, tmp_path):
    _fake_identity(monkeypatch)
    from core.executor.node_channel import _NodeTransferSession
    from core.executor.tiers import set_node_max_concurrent_runs

    set_node_max_concurrent_runs(1)
    channel = NodeChannel("http://hub:8787", HUB_ID)
    channel._transfer_sessions["busy"] = _NodeTransferSession(
        transfer_id = "busy",
        chat_id = "chat-1",
        direction = "upload",
        relative_path = "other.bin",
        destination = tmp_path / "other.bin",
        total_size = 10,
        total_sha256 = "x" * 64,
        chunk_size = TRANSFER_CHUNK_SIZE,
        chunk_hashes = ["y" * 64],
    )
    fake = _FakeWebSocket([_hello_ack(), _upload_start()])
    _drive_until(channel, fake, terminal_types = ("file_reject",))
    rejects = [f for f in fake.sent if f["type"] == "file_reject"]
    assert rejects[0]["reason"] == "node_busy"


def test_node_upload_rejects_a_corrupt_chunk(monkeypatch, tmp_studio_root, tmp_path):
    _fake_identity(monkeypatch)
    channel = NodeChannel("http://hub:8787", HUB_ID)
    start, end = chunk_bounds(0, len(DATA))
    good = DATA[start:end]
    corrupt = bytes([good[0] ^ 0xFF]) + good[1:]
    frames = [
        _hello_ack(),
        _upload_start(),
        json.dumps(
            {
                "type": "file_chunk",
                "transfer_id": "t-1",
                "index": 0,
                # The frame claims the good hash but carries corrupt bytes.
                "data": base64.b64encode(corrupt).decode("ascii"),
                "sha256": sha256_hex(good),
            }
        ),
    ]
    fake = _FakeWebSocket(frames)
    _drive_until(
        channel, fake, terminal_types = ("file_chunk_error", "file_reject")
    )
    errors = [f for f in fake.sent if f["type"] == "file_chunk_error"]
    assert len(errors) == 1
    assert errors[0]["reason"] == "chunk_hash_mismatch"
    assert not (tmp_path / "report.bin").exists()


def test_node_download_round_trip(monkeypatch, tmp_studio_root, tmp_path):
    _fake_identity(monkeypatch)
    (tmp_path / "report.bin").write_bytes(DATA)
    channel = NodeChannel("http://hub:8787", HUB_ID)
    start = json.dumps(
        {
            "type": "file_download_start",
            "transfer_id": "t-1",
            "chat_id": "chat-1",
            "path": "report.bin",
            "deadline_ms": int(time.time() * 1000) + 30_000,
        }
    )
    fake = _AutoAckFakeWebSocket([_hello_ack(), start])
    _drive_until(channel, fake, terminal_types = ("file_complete", "file_reject"))
    chunks = [f for f in fake.sent if f["type"] == "file_chunk"]
    assert len(chunks) == 3
    received = b"".join(
        base64.b64decode(f["data"]) for f in chunks
    )
    assert received == DATA
    complete = [f for f in fake.sent if f["type"] == "file_complete"]
    assert len(complete) == 1
    assert complete[0]["sha256"] == sha256_hex(DATA)
    assert len(_audit_events(audit.EVENT_TRANSFER_COMPLETED)) == 1


def test_node_download_refuses_a_missing_file(monkeypatch, tmp_studio_root):
    _fake_identity(monkeypatch)
    channel = NodeChannel("http://hub:8787", HUB_ID)
    start = json.dumps(
        {
            "type": "file_download_start",
            "transfer_id": "t-1",
            "chat_id": "chat-1",
            "path": "missing.bin",
            "deadline_ms": int(time.time() * 1000) + 30_000,
        }
    )
    fake = _FakeWebSocket([_hello_ack(), start])
    _drive_until(channel, fake, terminal_types = ("file_reject",))
    rejects = [f for f in fake.sent if f["type"] == "file_reject"]
    assert rejects[0]["reason"] == "file_not_found"


def test_node_download_refuses_a_path_escape(monkeypatch, tmp_studio_root):
    _fake_identity(monkeypatch)
    channel = NodeChannel("http://hub:8787", HUB_ID)
    start = json.dumps(
        {
            "type": "file_download_start",
            "transfer_id": "t-1",
            "chat_id": "chat-1",
            "path": "../escape.txt",
            "deadline_ms": int(time.time() * 1000) + 30_000,
        }
    )
    fake = _FakeWebSocket([_hello_ack(), start])
    _drive_until(channel, fake, terminal_types = ("file_reject",))
    rejects = [f for f in fake.sent if f["type"] == "file_reject"]
    assert rejects[0]["reason"] == "bad_path"


# ---------------------------------------------------------------------------
# REST endpoints: refusal paths (no live channel needed)
# ---------------------------------------------------------------------------


def _client(subject: str | None = "owner"):
    from routes import executor as executor_routes

    app = FastAPI()
    app.include_router(executor_routes.router, prefix = "/api/executor")
    if subject is not None:
        app.dependency_overrides[get_current_subject] = lambda: subject
    app.dependency_overrides[authenticated_via_api_key] = lambda: False
    return TestClient(app)


def test_upload_to_an_unknown_node_is_404(tmp_studio_root):
    response = _client().post(
        f"/api/executor/nodes/{NODE_ID}/files/upload",
        data = {"chat_id": "chat-1", "path": "report.bin"},
        files = {"file": ("report.bin", b"hello")},
    )
    assert response.status_code == 404


def test_upload_to_an_unconnected_node_is_409(paired_node):
    response = _client().post(
        f"/api/executor/nodes/{NODE_ID}/files/upload",
        data = {"chat_id": "chat-1", "path": "report.bin"},
        files = {"file": ("report.bin", b"hello")},
    )
    assert response.status_code == 409
    assert "unreachable" in response.json()["detail"]


def test_upload_past_the_hub_cap_is_413(paired_node):
    grants_db.set_paired_node_transfer_limit(NODE_ID, 10)
    response = _client().post(
        f"/api/executor/nodes/{NODE_ID}/files/upload",
        data = {"chat_id": "chat-1", "path": "report.bin"},
        files = {"file": ("report.bin", b"this is more than ten bytes")},
    )
    assert response.status_code == 413


def test_download_from_an_unknown_node_is_404(tmp_studio_root):
    response = _client().post(
        f"/api/executor/nodes/{NODE_ID}/files/download",
        json = {"chat_id": "chat-1", "path": "report.bin"},
    )
    assert response.status_code == 404


def test_transfer_status_unknown_is_404(tmp_studio_root):
    assert _client().get("/api/executor/transfers/nope").status_code == 404


def test_transfer_cancel_unknown_reports_nothing_cancelled(tmp_studio_root):
    response = _client().post("/api/executor/transfers/nope/cancel")
    assert response.status_code == 200
    assert response.json() == {"cancelled": False}


def test_node_limits_accept_a_transfer_cap(paired_node):
    response = _client().put(
        f"/api/executor/nodes/{NODE_ID}/limits",
        json = {"max_transfer_bytes": 50_000_000},
    )
    assert response.status_code == 200
    assert response.json()["max_transfer_bytes"] == 50_000_000
    node = next(
        n for n in grants_db.list_paired_nodes()
        if n["node_install_id"] == NODE_ID
    )
    assert node["max_transfer_bytes"] == 50_000_000
    bad = _client().put(
        f"/api/executor/nodes/{NODE_ID}/limits",
        json = {"max_transfer_bytes": 0},
    )
    assert bad.status_code == 400


def test_local_limits_accept_a_transfer_cap(tmp_studio_root):
    response = _client().put(
        "/api/executor/limits", json = {"max_transfer_bytes": 25_000_000}
    )
    assert response.status_code == 200
    assert response.json()["max_transfer_bytes"] == 25_000_000
    assert response.json()["max_concurrent_runs"] == 2
    read = _client().get("/api/executor/limits")
    assert read.json()["max_transfer_bytes"] == 25_000_000
    empty = _client().put("/api/executor/limits", json = {})
    assert empty.status_code == 400


def test_target_resolution_reports_the_transfer_cap(paired_node):
    resolution = _client().get(f"/api/executor/targets/{NODE_ID}").json()
    assert resolution["max_transfer_bytes"] == 100 * 1024 * 1024


# ---------------------------------------------------------------------------
# Live wire: real websockets client against a real uvicorn server
# ---------------------------------------------------------------------------


def test_live_wire_upload_download_and_resume(tmp_studio_root, tmp_path):
    """Upload a file to the node over TCP, fetch it back, and resume a partial.

    The node is paired with the key `node_identity()` actually holds, and
    the working folder is the tmp dir, so the node's files land where the
    test can read them.
    """
    from core.executor.identity import node_identity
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

    from utils import executor_enabled as enabled_mod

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

                def _upload(data, path, transfer_id):
                    with httpx.Client(timeout = 30) as client:
                        return client.post(
                            "http://127.0.0.1:18788/api/executor/nodes/"
                            f"{node_id}/files/upload",
                            data = {
                                "chat_id": "chat-1",
                                "path": path,
                                "transfer_id": transfer_id,
                            },
                            files = {"file": (path, data)},
                        )

                def _download(path, transfer_id):
                    with httpx.Client(timeout = 30) as client:
                        return client.post(
                            "http://127.0.0.1:18788/api/executor/nodes/"
                            f"{node_id}/files/download",
                            json = {
                                "chat_id": "chat-1",
                                "path": path,
                                "transfer_id": transfer_id,
                            },
                        )

                response = await asyncio.to_thread(
                    _upload, DATA, "report.bin", "live-upload-1"
                )
                assert response.status_code == 200, response.text
                body = response.json()
                assert body["status"] == "completed"
                assert body["size"] == len(DATA)
                assert body["sha256"] == sha256_hex(DATA)
                assert (tmp_path / "report.bin").read_bytes() == DATA

                response = await asyncio.to_thread(
                    _download, "report.bin", "live-download-1"
                )
                assert response.status_code == 200, response.text
                assert response.content == DATA
                assert response.headers["x-transfer-sha256"] == sha256_hex(DATA)

                # Resume: plant a partial holding the first chunk of a
                # second file, then upload the whole file again. The node
                # reports the resume in its audit row, and the file lands
                # complete.
                second = bytes((i * 3) % 256 for i in range(600_000))
                destination = tmp_path / "second.bin"
                partial_path(destination).write_bytes(
                    second[:TRANSFER_CHUNK_SIZE]
                )
                write_transfer_manifest(
                    destination,
                    total_size = len(second),
                    total_sha256 = sha256_hex(second),
                    chunk_size = TRANSFER_CHUNK_SIZE,
                    hashes = chunk_hashes(second),
                )
                response = await asyncio.to_thread(
                    _upload, second, "second.bin", "live-upload-2"
                )
                assert response.status_code == 200, response.text
                assert destination.read_bytes() == second
                started = audit.list_events(
                    event = audit.EVENT_TRANSFER_STARTED, limit = 100
                )
                resumed = [
                    row for row in started
                    if row["request_id"] == "live-upload-2"
                ]
                # Both sides write a started row for the same transfer id
                # (hub and node share this install in the test); the
                # node's row is the one that names the resume.
                assert len(resumed) == 2
                assert any("Resuming from" in row["detail"] for row in resumed)

                # The progress endpoint saw the finished transfer.
                with httpx.Client(timeout = 5) as client:
                    status = client.get(
                        "http://127.0.0.1:18788/api/executor/transfers/live-upload-1"
                    )
                assert status.status_code == 200
                assert status.json()["status"] == "completed"
                assert status.json()["transferred_bytes"] == len(DATA)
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
