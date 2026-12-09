# SPDX-License-Identifier: AGPL-3.0-only
# Copyright 2026-present the Unsloth AI Inc. team. All rights reserved. See /studio/LICENSE.AGPL-3.0

"""Hub side of chunked file transfer to and from a node.

A transfer is a multi-frame exchange over the node's authenticated
channel (see ``core.executor.files`` for the chunking, hashing and resume
rules, and ``core.executor.node_channel`` for the node side):

Upload (hub -> node):
  ``file_upload_start`` (manifest: path, size, whole-file hash, chunk
  hashes) -> ``file_upload_ready`` (how many leading bytes the node
  already has, from its partial file) -> ``file_chunk`` / ``file_chunk_ack``
  per remaining chunk -> ``file_upload_finish`` -> ``file_complete``.
Download (node -> hub) is the mirror: ``file_download_start`` ->
``file_download_ready`` (manifest) -> ``file_chunk`` / ``file_chunk_ack``
per chunk -> ``file_complete``. A chunk whose hash does not match is
answered ``file_chunk_error`` and resent once; a second mismatch fails
the transfer visibly.

Gates, in order, before any byte moves: the target resolves and has a
live channel; the file fits the hub's per-node transfer cap; the node's
tier allows the direction (an upload is a write, so the restricted tier
runs it only with an explicit approval — the same Allow/Deny card as a
restricted write — while a download is a read inside the folder and is
allowed in every tier); the node is under its run ceiling and the chat
under its per-chat cap. A transfer holds a run slot exactly like a
terminal run (``core.executor.dispatch.acquire_run_slot``), so the
ceiling and the fairness cap count it, and a refusal names its reason
(``tier_denied``, ``node_busy``, ``chat_busy``, ``transfer_too_large``,
``unreachable``). Transfers do not consume the per-minute dispatch rate
budget: they are user-initiated file moves, not model tool calls, and
the rate limiter exists to cut off runaway model loops.

The node's own cap is enforced on receipt, so the smaller cap wins.
Every transfer is an audit row (start, completion, failure,
cancellation, with path, size and hashes — never file contents), and a
live status record is kept in memory for the progress endpoint; the
audit log is the durable record, the status is the live view and is
lost on a hub restart.
"""

from __future__ import annotations

import asyncio
import base64
import binascii
import hashlib
import threading
import time
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable

from core.executor import audit
from core.executor.channel import (
    FILE_FRAME_TYPES,
    file_chunk_frame,
    file_download_start_frame,
    file_upload_start_frame,
    registry,
)
from core.executor.dispatch import (
    ACTOR_OWNER,
    ChatBusyError,
    NodeBusyError,
    TierDeniedError,
    acquire_run_slot,
    release_run_slot,
)
from core.executor.files import TRANSFER_CHUNK_SIZE, chunk_bounds, chunk_count, sha256_hex
from core.executor.targets import TargetUnavailableError, resolve_executor_target

# The node answers a handshake (ready) or a chunk ack within this long;
# a silent node fails the transfer rather than hanging the chat.
TRANSFER_HANDSHAKE_TIMEOUT_S = 30.0
TRANSFER_CHUNK_TIMEOUT_S = 60.0
# A whole transfer gets ten minutes from the start frame; a 100 MiB file
# over a tunnel has room, and a stalled one is failed, not left running.
TRANSFER_DEADLINE_S = 600.0
# Audit progress rows at each quarter of the file, never per chunk.
_TRANSFER_MILESTONE_FRACTIONS = (0.25, 0.5, 0.75)
# Live status records are in-memory only; keep the newest 200.
TRANSFER_STATUS_MAX_ENTRIES = 200

# A client-supplied transfer id is an opaque token, not a path: letters,
# digits, dash and underscore only.
_TRANSFER_ID_CHARS = frozenset(
    "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_"
)


def is_valid_transfer_id(value: object) -> bool:
    """A client-supplied transfer id: 1-64 chars of the safe token alphabet."""
    return (
        isinstance(value, str)
        and 1 <= len(value) <= 64
        and all(ch in _TRANSFER_ID_CHARS for ch in value)
    )


class TransferRefusedError(Exception):
    """A transfer gate refused the move; ``reason`` names why."""

    def __init__(self, reason: str, detail: str):
        super().__init__(detail)
        self.reason = reason
        self.detail = detail


class TransferFailedError(Exception):
    """A transfer that started failed part-way; ``reason`` names why."""

    def __init__(self, reason: str, detail: str):
        super().__init__(detail)
        self.reason = reason
        self.detail = detail


class TransferCancelledError(Exception):
    """The transfer was cancelled; the node's partial file stays for resume."""


# ---------------------------------------------------------------------------
# Live status (in-memory; the audit log is the durable record)
# ---------------------------------------------------------------------------

_transfer_statuses: dict[str, dict] = {}
_status_lock = threading.Lock()


def _set_status(transfer_id: str, **fields) -> None:
    with _status_lock:
        record = _transfer_statuses.get(transfer_id)
        if record is None:
            record = {"transfer_id": transfer_id}
            _transfer_statuses[transfer_id] = record
        record.update(fields)
        record["updated_ms"] = int(time.time() * 1000)
        # Keep only the newest entries; a finished transfer stays readable
        # until it ages out, then the audit log is the record.
        if len(_transfer_statuses) > TRANSFER_STATUS_MAX_ENTRIES:
            oldest = sorted(
                _transfer_statuses,
                key = lambda key: _transfer_statuses[key].get("updated_ms", 0),
            )[: len(_transfer_statuses) - TRANSFER_STATUS_MAX_ENTRIES]
            for key in oldest:
                _transfer_statuses.pop(key, None)


def get_transfer_status(transfer_id: str) -> dict | None:
    """A copy of one transfer's live status, or ``None`` when unknown."""
    with _status_lock:
        record = _transfer_statuses.get(transfer_id)
        return dict(record) if record is not None else None


def reset_transfer_statuses_for_tests() -> None:
    """Drop every live status; tests only."""
    with _status_lock:
        _transfer_statuses.clear()


# ---------------------------------------------------------------------------
# Transfer session: the frames the channel loop routes here
# ---------------------------------------------------------------------------


@dataclass
class TransferSession:
    """One transfer in flight on the hub: the futures and queues the
    channel loop resolves as frames arrive."""

    transfer_id: str
    node_install_id: str
    chat_id: str
    direction: str
    path: str
    total_size: int
    total_sha256: str | None
    # The upload handshake answers with the resume offset; the download
    # handshake answers with the manifest. Both resolve ``ready``.
    ready: asyncio.Future = field(default_factory = asyncio.Future)
    # Upload: ("ack", index) or ("error", index, reason) per chunk.
    acks: asyncio.Queue = field(default_factory = asyncio.Queue)
    # Download: ("chunk", index, data, sha256) per chunk.
    chunks: asyncio.Queue = field(default_factory = asyncio.Queue)
    # Terminal answer: {"status": "completed", ...} or
    # {"status": "rejected", "reason": ..., "detail": ...}.
    done: asyncio.Future = field(default_factory = asyncio.Future)
    cancel_event: asyncio.Event = field(default_factory = asyncio.Event)
    loop: asyncio.AbstractEventLoop | None = None
    transferred_bytes: int = 0


def _resolve_future(future: asyncio.Future, value) -> None:
    if not future.done():
        future.set_result(value)


def route_transfer_frame(connection, frame: dict) -> bool:
    """Route one file frame arriving on the hub's channel loop to its session.

    Returns ``True`` when the frame was a file frame (handled or dropped
    as unknown); ``False`` when it was not a file frame at all. A frame
    for an unknown transfer id is dropped, never fatal: one stray frame
    must not kill a live node connection.
    """
    frame_type = frame.get("type")
    if frame_type not in FILE_FRAME_TYPES:
        return False
    transfer_id = frame.get("transfer_id")
    session = (
        connection.transfers.get(transfer_id)
        if isinstance(transfer_id, str)
        else None
    )
    if session is None:
        return True
    if frame_type == "file_upload_ready":
        offset = frame.get("resume_offset")
        if isinstance(offset, int) and offset >= 0:
            _resolve_future(session.ready, int(offset))
    elif frame_type == "file_download_ready":
        size = frame.get("total_size")
        sha256 = frame.get("total_sha256")
        chunk_size = frame.get("chunk_size")
        hashes = frame.get("chunk_hashes")
        if (
            isinstance(size, int)
            and isinstance(sha256, str)
            and isinstance(chunk_size, int)
            and isinstance(hashes, list)
        ):
            _resolve_future(
                session.ready,
                {
                    "total_size": int(size),
                    "total_sha256": sha256,
                    "chunk_size": int(chunk_size),
                    "chunk_hashes": list(hashes),
                },
            )
    elif frame_type == "file_chunk":
        index = frame.get("index")
        data_b64 = frame.get("data")
        sha256 = frame.get("sha256")
        if (
            isinstance(index, int)
            and isinstance(data_b64, str)
            and isinstance(sha256, str)
        ):
            try:
                data = base64.b64decode(data_b64, validate = True)
            except (binascii.Error, ValueError):
                return True
            session.chunks.put_nowait(("chunk", int(index), data, sha256))
    elif frame_type == "file_chunk_ack":
        index = frame.get("index")
        if isinstance(index, int):
            session.acks.put_nowait(("ack", int(index)))
    elif frame_type == "file_chunk_error":
        index = frame.get("index")
        reason = frame.get("reason") or "chunk_hash_mismatch"
        if isinstance(index, int):
            session.acks.put_nowait(("error", int(index), str(reason)))
    elif frame_type == "file_complete":
        _resolve_future(
            session.done,
            {
                "status": "completed",
                "size": frame.get("size"),
                "sha256": frame.get("sha256"),
            },
        )
    elif frame_type == "file_reject":
        _resolve_future(
            session.done,
            {
                "status": "rejected",
                "reason": frame.get("reason") or "rejected",
                "detail": frame.get("detail") or "",
            },
        )
    return True


async def cancel_transfer(node_install_id: str, transfer_id: str) -> bool:
    """Cancel an in-flight transfer: flag the driver and tell the node to stop.

    Returns ``False`` when there is no live transfer with that id. The
    node's partial file stays, so a retry resumes instead of restarting.
    The cancel flag is set thread-safely: the endpoint may run on another
    loop than the driver's, and the node is told on the channel's loop.
    """
    connection = registry.get(node_install_id)
    if connection is None:
        return False
    session = connection.transfers.get(transfer_id)
    if session is None:
        return False
    loop = session.loop
    if loop is not None:
        try:
            running = asyncio.get_running_loop()
        except RuntimeError:
            running = None
        if running is loop:
            session.cancel_event.set()
        else:
            loop.call_soon_threadsafe(session.cancel_event.set)
    else:
        session.cancel_event.set()
    websocket = connection.websocket
    if websocket is not None:
        frame = {"type": "file_cancel", "transfer_id": transfer_id}
        try:
            running = asyncio.get_running_loop()
        except RuntimeError:
            running = None
        try:
            if loop is not None and running is not loop:
                asyncio.run_coroutine_threadsafe(
                    websocket.send_json(frame), loop
                )
            else:
                await websocket.send_json(frame)
        except Exception:  # noqa: BLE001 -- a dying channel cannot be told to stop
            pass
    return True


# ---------------------------------------------------------------------------
# Shared gates and audit
# ---------------------------------------------------------------------------


def _now_ms() -> int:
    return int(time.time() * 1000)


def check_hub_transfer_tier(resolution, *, direction: str, approved: bool) -> None:
    """Enforce the node's tier on the hub, before a transfer starts.

    An upload is a write inside the working folder: the restricted tier
    runs it only with an explicit approval bound to this transfer, like a
    restricted write; a download is a read inside the folder and is
    allowed in every tier. The node re-enforces the same rule on receipt
    with real path resolution.
    """
    from core.executor.tiers import check_tier

    classes = {"write": ["file upload"]} if direction == "upload" else {}
    allowed, reason, detail = check_tier(
        resolution.tier,
        classes = classes,
        destructive = False,
        approved = approved,
        outside_read = None,
    )
    if not allowed:
        raise TierDeniedError(reason, detail)


def _audit_failed(
    node_install_id: str,
    chat_id: str,
    transfer_id: str,
    *,
    outcome: str,
    reason: str,
    detail: str,
) -> None:
    audit.record_event(
        audit.EVENT_TRANSFER_FAILED,
        node_install_id = node_install_id,
        chat_id = chat_id,
        request_id = transfer_id,
        actor = ACTOR_OWNER,
        outcome = outcome,
        reason = reason,
        detail = detail,
    )


def _transfer_detail(path: str, size: int | None, sha256: str | None) -> str:
    detail = f"File '{path}'."
    if size is not None:
        detail += f" Size {size} bytes."
    if sha256:
        detail += f" SHA-256 {sha256}."
    return detail


class _TransferRun:
    """One transfer's gates, slot, session, audit rows and status record.

    Used as an async context manager by both drivers so the slot is
    always released, the session always unregistered, and the terminal
    audit row always written — including when a gate refuses before any
    frame goes out.
    """

    def __init__(
        self,
        node_install_id: str,
        *,
        chat_id: str,
        direction: str,
        path: str,
        total_size: int | None,
        total_sha256: str | None,
        approved: bool,
        transfer_id: str | None,
        on_progress: Callable[[int, int], None] | None,
    ):
        self.node_install_id = node_install_id
        self.chat_id = chat_id
        self.direction = direction
        self.path = path
        self.total_size = total_size
        self.total_sha256 = total_sha256
        self.approved = approved
        self.transfer_id = (
            transfer_id if is_valid_transfer_id(transfer_id) else uuid.uuid4().hex
        )
        self.on_progress = on_progress
        self.connection = None
        self.resolution = None
        self.session: TransferSession | None = None
        self.deadline_ms = _now_ms() + int(TRANSFER_DEADLINE_S * 1000)
        self._next_milestone = 0
        self._milestones = (
            []
            if total_size is None or total_size <= 0
            else [
                max(1, int(total_size * fraction))
                for fraction in _TRANSFER_MILESTONE_FRACTIONS
            ]
        )
        self._terminal_audited = False

    async def __aenter__(self) -> "_TransferRun":
        node_install_id = self.node_install_id
        chat_id = self.chat_id
        transfer_id = self.transfer_id
        _set_status(
            transfer_id,
            node_install_id = node_install_id,
            chat_id = chat_id,
            direction = self.direction,
            path = self.path,
            total_size = self.total_size,
            transferred_bytes = 0,
            status = "active",
            sha256 = self.total_sha256,
        )
        try:
            self.resolution = resolve_executor_target(node_install_id, _now_ms())
            if not self.resolution.reachable:
                raise TransferRefusedError(
                    self.resolution.reason or "unknown",
                    f"Executor target is {self.resolution.reason}.",
                )
            self.connection = registry.get(node_install_id)
            if self.connection is None or self.connection.websocket is None:
                raise TransferRefusedError(
                    "unreachable", "The node has no live channel."
                )
            if (
                self.direction == "upload"
                and self.total_size is not None
                and self.total_size > self.resolution.max_transfer_bytes
            ):
                raise TransferRefusedError(
                    "transfer_too_large",
                    f"The file is {self.total_size} bytes, over this node's "
                    f"transfer cap of {self.resolution.max_transfer_bytes} bytes.",
                )
            try:
                check_hub_transfer_tier(
                    self.resolution,
                    direction = self.direction,
                    approved = self.approved,
                )
            except TierDeniedError as exc:
                raise TransferRefusedError("tier_denied", exc.detail) from exc
            try:
                acquire_run_slot(self.connection, self.resolution, chat_id)
            except (NodeBusyError, ChatBusyError) as exc:
                reason = (
                    "node_busy"
                    if isinstance(exc, NodeBusyError)
                    else "chat_busy"
                )
                raise TransferRefusedError(reason, str(exc)) from exc
        except TransferRefusedError as exc:
            _audit_failed(
                node_install_id,
                chat_id,
                transfer_id,
                outcome = "refused",
                reason = exc.reason,
                detail = _transfer_detail(
                    self.path, self.total_size, self.total_sha256
                )
                + f" Refused: {exc.detail}",
            )
            self._terminal_audited = True
            _set_status(
                transfer_id, status = "failed", reason = exc.reason
            )
            raise
        loop = asyncio.get_running_loop()
        self.session = TransferSession(
            transfer_id = transfer_id,
            node_install_id = node_install_id,
            chat_id = chat_id,
            direction = self.direction,
            path = self.path,
            total_size = self.total_size or 0,
            total_sha256 = self.total_sha256,
            loop = loop,
        )
        self.connection.transfers[transfer_id] = self.session
        return self

    async def __aexit__(self, exc_type, exc, tb) -> bool:
        if self.connection is not None:
            if self.session is not None:
                self.connection.transfers.pop(self.transfer_id, None)
            if self.resolution is not None:
                release_run_slot(self.connection, self.chat_id)
        if exc_type is TransferCancelledError:
            # Tell the node to stop too, when the cancel did not already
            # come through cancel_transfer: the partial stays for resume.
            await self._cancel_on_node()
            if not self._terminal_audited:
                audit.record_event(
                    audit.EVENT_TRANSFER_CANCELLED,
                    node_install_id = self.node_install_id,
                    chat_id = self.chat_id,
                    request_id = self.transfer_id,
                    actor = ACTOR_OWNER,
                    outcome = "cancelled",
                    detail = _transfer_detail(
                        self.path, self.total_size, self.total_sha256
                    ),
                )
                self._terminal_audited = True
            _set_status(self.transfer_id, status = "cancelled")
        elif exc_type is not None and issubclass(exc_type, TransferFailedError):
            if not self._terminal_audited:
                _audit_failed(
                    self.node_install_id,
                    self.chat_id,
                    self.transfer_id,
                    outcome = "failed",
                    reason = exc.reason,
                    detail = _transfer_detail(
                        self.path, self.total_size, self.total_sha256
                    )
                    + f" Failed: {exc.detail}",
                )
                self._terminal_audited = True
            _set_status(
                self.transfer_id, status = "failed", reason = exc.reason
            )
        return False

    def _check_cancelled(self) -> None:
        if self.session is not None and self.session.cancel_event.is_set():
            raise TransferCancelledError("The transfer was cancelled.")

    async def _wait_cancellable(self, coro):
        """Await *coro*, raising TransferCancelledError if the transfer is
        cancelled first, so a cancel lands at once instead of waiting out
        a handshake or chunk timeout."""
        assert self.session is not None
        wait_task = asyncio.create_task(coro)
        cancel_task = asyncio.create_task(self.session.cancel_event.wait())
        done, pending = await asyncio.wait(
            {wait_task, cancel_task}, return_when = asyncio.FIRST_COMPLETED
        )
        for task in pending:
            task.cancel()
        if pending:
            await asyncio.gather(*pending, return_exceptions = True)
        if cancel_task in done:
            await self._cancel_on_node()
            raise TransferCancelledError("The transfer was cancelled.")
        return wait_task.result()

    def _check_deadline(self) -> None:
        if _now_ms() >= self.deadline_ms:
            raise TransferFailedError(
                "timeout", "The transfer did not finish before its deadline."
            )

    def progress(self, transferred_bytes: int) -> None:
        """Record progress: the live status, the callback, and audit milestones."""
        if self.session is not None:
            self.session.transferred_bytes = transferred_bytes
        total = self.total_size or 0
        _set_status(self.transfer_id, transferred_bytes = transferred_bytes)
        if self.on_progress is not None:
            self.on_progress(transferred_bytes, total)
        while (
            self._next_milestone < len(self._milestones)
            and transferred_bytes >= self._milestones[self._next_milestone]
        ):
            audit.record_event(
                audit.EVENT_TRANSFER_PROGRESS,
                node_install_id = self.node_install_id,
                chat_id = self.chat_id,
                request_id = self.transfer_id,
                actor = ACTOR_OWNER,
                outcome = "milestone",
                detail = _transfer_detail(
                    self.path, self.total_size, self.total_sha256
                )
                + f" Transferred {transferred_bytes} of {total} bytes.",
            )
            self._next_milestone += 1

    def complete(self, size: int, sha256: str | None) -> dict:
        """The terminal audit row and status for a finished transfer."""
        audit.record_event(
            audit.EVENT_TRANSFER_COMPLETED,
            node_install_id = self.node_install_id,
            chat_id = self.chat_id,
            request_id = self.transfer_id,
            actor = ACTOR_OWNER,
            outcome = "completed",
            detail = _transfer_detail(self.path, size, sha256),
        )
        self._terminal_audited = True
        _set_status(
            self.transfer_id,
            status = "completed",
            transferred_bytes = size,
            total_size = size,
            sha256 = sha256,
        )
        return {
            "transfer_id": self.transfer_id,
            "status": "completed",
            "direction": self.direction,
            "path": self.path,
            "size": size,
            "sha256": sha256,
        }

    async def _send(self, frame: dict) -> None:
        assert self.connection is not None and self.connection.websocket is not None
        try:
            await self.connection.websocket.send_json(frame)
        except Exception as exc:  # noqa: BLE001 -- a dying channel fails the transfer
            raise TransferFailedError(
                "channel_closed", "The node channel closed during the transfer."
            ) from exc

    async def _await_ready(self) -> object:
        """The handshake answer: resume offset (upload) or manifest (download).

        A rejection arrives on ``done`` instead; a timeout fails the transfer.
        """
        assert self.session is not None
        done, _pending = await self._wait_cancellable(
            asyncio.wait(
                {self.session.ready, self.session.done},
                timeout = TRANSFER_HANDSHAKE_TIMEOUT_S,
                return_when = asyncio.FIRST_COMPLETED,
            )
        )
        if self.session.done in done:
            result = self.session.done.result()
            raise TransferFailedError(
                result.get("reason") or "rejected",
                result.get("detail") or "The node refused the transfer.",
            )
        if self.session.ready not in done:
            raise TransferFailedError(
                "timeout", "The node did not answer the transfer in time."
            )
        return self.session.ready.result()

    async def _await_done(self) -> dict:
        """The terminal answer after the last chunk: completion or rejection."""
        assert self.session is not None
        try:
            result = await self._wait_cancellable(
                asyncio.wait_for(
                    self.session.done, timeout = TRANSFER_HANDSHAKE_TIMEOUT_S
                )
            )
        except (TimeoutError, asyncio.TimeoutError) as exc:
            raise TransferFailedError(
                "timeout", "The node did not confirm the transfer in time."
            ) from exc
        if result.get("status") != "completed":
            raise TransferFailedError(
                result.get("reason") or "rejected",
                result.get("detail") or "The node refused the transfer.",
            )
        return result

    async def _cancel_on_node(self) -> None:
        """Tell the node to stop; best effort, never fatal to the cancel itself."""
        if self.connection is None or self.connection.websocket is None:
            return
        try:
            await self.connection.websocket.send_json(
                {"type": "file_cancel", "transfer_id": self.transfer_id}
            )
        except Exception:  # noqa: BLE001 -- a dying channel cannot be told to stop
            pass


# ---------------------------------------------------------------------------
# Upload: hub -> node
# ---------------------------------------------------------------------------


async def upload_to_node(
    node_install_id: str,
    *,
    chat_id: str,
    path: str,
    source_path: Path,
    total_size: int,
    total_sha256: str,
    chunk_hashes: list[str],
    working_folder: str | None = None,
    approved: bool = False,
    transfer_id: str | None = None,
    on_progress: Callable[[int, int], None] | None = None,
) -> dict:
    """Send the file at *source_path* to the node's working folder.

    *total_size*, *total_sha256* and *chunk_hashes* describe the file (the
    caller computed them while spooling the upload); they travel in the
    start frame so the node can resume from its partial file. Returns the
    completed transfer record. Raises :class:`TransferRefusedError` when
    a gate refuses before any byte moves, :class:`TransferFailedError`
    when the transfer fails part-way, and :class:`TransferCancelledError`
    when it is cancelled; the node's partial file stays in every failure
    case, so a retry resumes instead of restarting.
    """
    if total_size < 0:
        raise ValueError("total_size must not be negative")
    if total_size > 0 and len(chunk_hashes) != chunk_count(
        total_size, TRANSFER_CHUNK_SIZE
    ):
        raise ValueError("chunk_hashes do not match total_size")
    run = _TransferRun(
        node_install_id,
        chat_id = chat_id,
        direction = "upload",
        path = path,
        total_size = total_size,
        total_sha256 = total_sha256,
        approved = approved,
        transfer_id = transfer_id,
        on_progress = on_progress,
    )
    async with run:
        assert run.session is not None
        await run._send(
            file_upload_start_frame(
                transfer_id = run.transfer_id,
                chat_id = chat_id,
                path = path,
                total_size = total_size,
                total_sha256 = total_sha256,
                chunk_size = TRANSFER_CHUNK_SIZE,
                chunk_hashes = chunk_hashes,
                deadline_ms = run.deadline_ms,
                working_folder = working_folder,
                approved = approved,
            )
        )
        audit.record_event(
            audit.EVENT_TRANSFER_STARTED,
            node_install_id = node_install_id,
            chat_id = chat_id,
            request_id = run.transfer_id,
            actor = ACTOR_OWNER,
            outcome = "started",
            detail = _transfer_detail(path, total_size, total_sha256),
        )
        resume_offset = await run._await_ready()
        if not isinstance(resume_offset, int) or resume_offset < 0:
            raise TransferFailedError(
                "bad_ready", "The node answered the upload with an invalid resume offset."
            )
        if resume_offset > total_size:
            raise TransferFailedError(
                "bad_ready", "The node claimed more bytes than the file has."
            )
        transferred = int(resume_offset)
        run.progress(transferred)
        total_chunks = chunk_count(total_size, TRANSFER_CHUNK_SIZE)
        start_chunk = transferred // TRANSFER_CHUNK_SIZE
        try:
            source = Path(source_path).open("rb")
        except OSError as exc:
            raise TransferFailedError(
                "read_error", f"The spooled upload could not be read: {exc}."
            ) from exc
        with source:
            for index in range(start_chunk, total_chunks):
                run._check_cancelled()
                run._check_deadline()
                start, end = chunk_bounds(index, total_size, TRANSFER_CHUNK_SIZE)
                source.seek(start)
                data = source.read(end - start)
                if len(data) != end - start:
                    raise TransferFailedError(
                        "read_error", "The spooled upload ended early."
                    )
                chunk_sha = sha256_hex(data)
                frame = file_chunk_frame(
                    transfer_id = run.transfer_id,
                    index = index,
                    data_b64 = base64.b64encode(data).decode("ascii"),
                    sha256 = chunk_sha,
                )
                # A chunk the node rejects for a hash mismatch is sent once
                # more; a second mismatch fails the transfer visibly.
                for attempt in range(2):
                    await run._send(frame)
                    try:
                        kind, ack_index, *rest = await run._wait_cancellable(
                            asyncio.wait_for(
                                run.session.acks.get(),
                                timeout = TRANSFER_CHUNK_TIMEOUT_S,
                            )
                        )
                    except (TimeoutError, asyncio.TimeoutError) as exc:
                        raise TransferFailedError(
                            "timeout",
                            f"The node did not acknowledge chunk {index} in time.",
                        ) from exc
                    if kind == "ack" and ack_index == index:
                        break
                    if kind == "error" and ack_index == index and attempt == 0:
                        continue
                    raise TransferFailedError(
                        "chunk_hash_mismatch"
                        if kind == "error"
                        else "bad_ack",
                        f"The node rejected chunk {index}"
                        + (f": {rest[0]}" if rest else "."),
                    )
                transferred = end
                run.progress(transferred)
        await run._send(
            {"type": "file_upload_finish", "transfer_id": run.transfer_id}
        )
        result = await run._await_done()
        if result.get("sha256") not in (None, total_sha256):
            raise TransferFailedError(
                "hash_mismatch",
                "The node confirmed the file with a different hash than the upload.",
            )
        return run.complete(total_size, total_sha256)


# ---------------------------------------------------------------------------
# Download: node -> hub
# ---------------------------------------------------------------------------


async def download_from_node(
    node_install_id: str,
    *,
    chat_id: str,
    path: str,
    working_folder: str | None = None,
    approved: bool = False,
    transfer_id: str | None = None,
    on_chunk: Callable[[bytes], None] | None = None,
    on_progress: Callable[[int, int], None] | None = None,
) -> dict:
    """Fetch one file from the node's working folder.

    Each chunk is hash-verified as it arrives and handed to *on_chunk*
    (the caller spools it); a chunk that fails verification is asked for
    once more, and a second failure fails the transfer. The whole-file
    hash is verified before the transfer counts as complete, so a caller
    that streams the bytes onward only does so after this returns.
    Returns the completed transfer record.
    """
    run = _TransferRun(
        node_install_id,
        chat_id = chat_id,
        direction = "download",
        path = path,
        total_size = None,
        total_sha256 = None,
        approved = approved,
        transfer_id = transfer_id,
        on_progress = on_progress,
    )
    async with run:
        assert run.session is not None
        await run._send(
            file_download_start_frame(
                transfer_id = run.transfer_id,
                chat_id = chat_id,
                path = path,
                deadline_ms = run.deadline_ms,
                working_folder = working_folder,
                approved = approved,
            )
        )
        audit.record_event(
            audit.EVENT_TRANSFER_STARTED,
            node_install_id = node_install_id,
            chat_id = chat_id,
            request_id = run.transfer_id,
            actor = ACTOR_OWNER,
            outcome = "started",
            detail = _transfer_detail(path, None, None),
        )
        manifest = await run._await_ready()
        if not isinstance(manifest, dict):
            raise TransferFailedError(
                "bad_ready", "The node answered the download with an invalid manifest."
            )
        total_size = int(manifest["total_size"])
        total_sha256 = str(manifest["total_sha256"])
        chunk_size = int(manifest["chunk_size"])
        hashes = list(manifest["chunk_hashes"])
        if total_size < 0 or chunk_size <= 0:
            raise TransferFailedError(
                "bad_ready", "The node answered the download with an invalid manifest."
            )
        if len(hashes) != chunk_count(total_size, chunk_size):
            raise TransferFailedError(
                "bad_ready", "The node's chunk list does not match the file size."
            )
        # The hub's cap is checked once the size is known: the node
        # already checked its own cap before answering.
        if total_size > run.resolution.max_transfer_bytes:
            await run._cancel_on_node()
            raise TransferFailedError(
                "transfer_too_large",
                f"The file is {total_size} bytes, over this node's "
                f"transfer cap of {run.resolution.max_transfer_bytes} bytes.",
            )
        run.total_size = total_size
        run.total_sha256 = total_sha256
        run._milestones = [
            max(1, int(total_size * fraction))
            for fraction in _TRANSFER_MILESTONE_FRACTIONS
        ]
        _set_status(
            run.transfer_id,
            total_size = total_size,
            sha256 = total_sha256,
        )
        hasher = hashlib.sha256()
        transferred = 0
        total_chunks = chunk_count(total_size, chunk_size)
        for index in range(total_chunks):
            run._check_cancelled()
            run._check_deadline()
            # A chunk that fails verification is asked for once more; the
            # node resends it, and a second failure fails the transfer.
            data = None
            for attempt in range(2):
                try:
                    kind, got_index, got_data, got_sha = await run._wait_cancellable(
                        asyncio.wait_for(
                            run.session.chunks.get(),
                            timeout = TRANSFER_CHUNK_TIMEOUT_S,
                        )
                    )
                except (TimeoutError, asyncio.TimeoutError) as exc:
                    raise TransferFailedError(
                        "timeout",
                        f"The node did not send chunk {index} in time.",
                    ) from exc
                if kind != "chunk" or got_index != index:
                    raise TransferFailedError(
                        "bad_chunk",
                        f"The node sent an unexpected chunk (wanted {index}).",
                    )
                if sha256_hex(got_data) != got_sha or got_sha != hashes[index]:
                    await run._send(
                        {
                            "type": "file_chunk_error",
                            "transfer_id": run.transfer_id,
                            "index": index,
                            "reason": "chunk_hash_mismatch",
                        }
                    )
                    if attempt == 0:
                        continue
                    raise TransferFailedError(
                        "chunk_hash_mismatch",
                        f"Chunk {index} failed verification twice.",
                    )
                data = got_data
                break
            assert data is not None
            await run._send(
                {
                    "type": "file_chunk_ack",
                    "transfer_id": run.transfer_id,
                    "index": index,
                }
            )
            hasher.update(data)
            if on_chunk is not None:
                on_chunk(data)
            transferred += len(data)
            run.progress(transferred)
        result = await run._await_done()
        if hasher.hexdigest() != total_sha256:
            raise TransferFailedError(
                "hash_mismatch",
                "The downloaded bytes do not match the file's hash.",
            )
        if result.get("sha256") not in (None, total_sha256):
            raise TransferFailedError(
                "hash_mismatch",
                "The node confirmed the file with a different hash than the manifest.",
            )
        return run.complete(total_size, total_sha256)


__all__ = [
    "TRANSFER_CHUNK_TIMEOUT_S",
    "TRANSFER_DEADLINE_S",
    "TRANSFER_HANDSHAKE_TIMEOUT_S",
    "TRANSFER_STATUS_MAX_ENTRIES",
    "TransferCancelledError",
    "TransferFailedError",
    "TransferRefusedError",
    "TransferSession",
    "cancel_transfer",
    "check_hub_transfer_tier",
    "download_from_node",
    "get_transfer_status",
    "is_valid_transfer_id",
    "reset_transfer_statuses_for_tests",
    "route_transfer_frame",
    "upload_to_node",
]
