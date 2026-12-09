# SPDX-License-Identifier: AGPL-3.0-only
# Copyright 2026-present the Unsloth AI Inc. team. All rights reserved. See /studio/LICENSE.AGPL-3.0

"""The node side of the executor channel: dial the hub, stay connected.

The node initiates everything outbound — a machine behind NAT never needs an
inbound port. On connect it sends a signed ``hello`` (the first production
caller of ``NodeIdentity.sign()``), then heartbeats every 30 s and answers
tool requests. A ``terminal`` tool request runs in Studio's terminal
runtime on this machine (see ``core/executor/terminal.py``): the working
folder is resolved against this node's allowed roots, the grant's
permission tier is enforced (see ``core/executor/tiers.py``), the command
passes the node jail, and blocked commands are refused, and a destructive
command runs only with an approval bound to that request id. The node also
enforces its own ceiling on simultaneous runs. Output streams back as
``tool_progress`` frames and the run ends with ``tool_result``.

``websockets`` is imported lazily, the way the realtime-speech path does it,
so a Studio install without it still starts; only the channel needs it.

A ``screenshot`` or ``computer`` tool request runs on this machine's own
computer-use backend (see ``core.executor.computer``): a frame is captured
and returned in the ``tool_result``, and pointer/keyboard actions run
through the same backend calls the local computer tool uses, under the
grant's tier — restricted allows no input and a screenshot only with an
approval, and a destructive action runs only with an approval bound to
that request id. A frame or input request holds a run slot exactly like
a terminal run.
"""

from __future__ import annotations

import asyncio
import base64
import binascii
import hashlib
import json
import os
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import urlparse, urlunparse

from core.executor import audit, grants_db
from core.executor.capabilities import EXECUTOR_PROTOCOL_VERSION, node_capabilities
from core.executor.channel import (
    FILE_FRAME_TYPES,
    HEARTBEAT_INTERVAL_S,
    backoff_delay_s,
    build_hello,
    validate_frame,
)
from core.executor.files import (
    TRANSFER_CHUNK_SIZE,
    TransferPathError,
    chunk_count,
    discard_partial,
    partial_path,
    resolve_transfer_destination,
    sha256_hex,
    verified_prefix_bytes,
    verify_file_hash,
    write_transfer_manifest,
)
from core.executor.identity import node_identity
from core.executor.terminal import (
    FolderOutsideAllowedRoots,
    classify_terminal_command,
    resolve_working_folder,
    run_terminal,
)
from utils.executor_enabled import get_executor_enabled

# How long the node waits for the hub's hello_ack before giving up on a connect.
HELLO_ACK_TIMEOUT_S = 10.0


class VersionMismatchError(Exception):
    """The hub speaks a protocol version this node does not. Fatal: no retry."""


class ChannelStoppedError(Exception):
    """The channel was stopped, or the executor switch / grant went away."""


@dataclass
class _NodeTransferSession:
    """One file transfer in flight on the node.

    Uploads are event-driven (chunks arrive as frames); downloads stream
    from a task. Both hold a run slot: the ceiling counts terminal runs
    and transfers together, so a transfer can make the node busy and a
    terminal run can make a transfer wait.
    """

    transfer_id: str
    chat_id: str | None
    direction: str
    relative_path: str
    destination: Path
    total_size: int
    total_sha256: str
    chunk_size: int
    chunk_hashes: list[str]
    # Upload: the next chunk index the node expects. Download: the next
    # chunk index the node will send.
    next_index: int = 0
    transferred_bytes: int = 0
    # Set on file_cancel, a revoked grant, or a dropped channel. An
    # asyncio event: the download task races it against the hub's chunk
    # acks, and every setter runs on the channel loop.
    cancel_event: asyncio.Event = field(default_factory = asyncio.Event)
    # Download only: the hub's per-chunk answers, ("ack", index) or
    # ("error", index, reason).
    ack_queue: asyncio.Queue = field(default_factory = asyncio.Queue)


class _TransferCancelled(Exception):
    """This node's side of a transfer was cancelled."""


def _download_manifest(path: Path) -> tuple[int, str, list[str]]:
    """Size, whole-file hash and chunk hashes of the file at *path*.

    Runs in a thread: a 100 MiB file is a full read pass before the first
    chunk goes out, and the channel loop must not block on it.
    """
    hasher = hashlib.sha256()
    hashes: list[str] = []
    size = 0
    with Path(path).open("rb") as handle:
        while True:
            data = handle.read(TRANSFER_CHUNK_SIZE)
            if not data:
                break
            hasher.update(data)
            hashes.append(sha256_hex(data))
            size += len(data)
    return size, hasher.hexdigest(), hashes


def hub_ws_url(base_url: str) -> str:
    """``http://host:8787`` -> ``ws://host:8787/api/executor/channel``."""
    parsed = urlparse(base_url)
    scheme = "wss" if parsed.scheme == "https" else "ws"
    path = parsed.path.rstrip("/") + "/api/executor/channel"
    return urlunparse((scheme, parsed.netloc, path, "", "", ""))


class NodeChannel:
    """One node's channel to one paired hub.

    ``run_forever`` loops until stopped, a version mismatch, or the executor
    switch / grant going away. ``run_connection`` drives a single already-open
    socket and is the part tests exercise with a fake websocket.
    """

    def __init__(self, hub_base_url: str, hub_install_id: str):
        self.hub_base_url = hub_base_url
        self.hub_install_id = hub_install_id
        self.connected = False
        self.last_heartbeat_ack_ms: int | None = None
        self._stop = asyncio.Event()
        self._seen_request_ids: set[str] = set()
        # In-flight terminal runs, by request id, with their cancel events.
        # A tool_cancel, a revoked grant, or a dropped channel kills the
        # process group through the event; nothing keeps running headless.
        self._running: dict[str, asyncio.Task] = {}
        self._run_cancels: dict[str, threading.Event] = {}
        # In-flight computer-use runs, by request id. A frame or input
        # request holds a run slot exactly like a terminal run, so the
        # ceiling counts terminal runs, transfers and computer runs
        # together; the cancel event lives in ``_run_cancels`` with the
        # terminal runs, so a tool_cancel stops one the same way.
        self._computer_running: set[str] = set()
        self._computer_tasks: dict[str, asyncio.Task] = {}
        # In-flight file transfers, by transfer id. Uploads are received
        # frame by frame; downloads stream from a task in
        # ``_transfer_tasks``. A transfer id is forgotten once the transfer
        # ends, so a retry with the same id starts a fresh transfer that
        # resumes from the partial file instead of being ignored as a
        # duplicate.
        self._transfer_sessions: dict[str, _NodeTransferSession] = {}
        self._transfer_tasks: dict[str, asyncio.Task] = {}
        # This install's id, set once the hello is signed; the node's own
        # audit rows name it as the node the event happened on.
        self._own_install_id: str | None = None

    def _audit(
        self,
        event: str,
        *,
        request_id: str | None = None,
        chat_id: str | None = None,
        outcome: str | None = None,
        reason: str | None = None,
        detail: str | None = None,
    ) -> None:
        """One row in this node's local audit log.

        The actor is the hub that sent the request: the node enforces its
        own policy, but the hub is the party that asked. The hub keeps its
        own copy of what it observed; this copy survives a channel that
        dies before the rejection reaches the hub.
        """
        audit.record_event(
            event,
            node_install_id = self._own_install_id,
            chat_id = chat_id,
            request_id = request_id,
            actor = self.hub_install_id,
            outcome = outcome,
            reason = reason,
            detail = detail,
        )

    def stop(self) -> None:
        self._stop.set()

    def _now_ms(self) -> int:
        return int(time.time() * 1000)

    async def _send(self, websocket, frame: dict) -> None:
        await websocket.send(json.dumps(frame))

    async def _reject(
        self,
        websocket,
        request_id: str,
        reason: str,
        detail: str = "",
        chat_id: str | None = None,
    ) -> None:
        # Every node-side refusal is a row in the node's local audit log,
        # so a denial is traceable here even when the channel dies before
        # the rejection reaches the hub.
        self._audit(
            audit.EVENT_REJECTED,
            request_id = request_id,
            chat_id = chat_id,
            outcome = "rejected",
            reason = reason,
            detail = detail,
        )
        frame: dict = {
            "type": "tool_reject",
            "request_id": request_id,
            "reason": reason,
        }
        if detail:
            frame["detail"] = detail
        await self._send(websocket, frame)

    def _cancel_running(self, request_id: str | None = None) -> None:
        """Kill the process group of one run, or of every run when id is None.

        Only the event is set: the run notices it, kills its process group,
        and answers as a cancelled result on the still-open channel.
        """
        targets = (
            [request_id]
            if request_id is not None
            else list(self._run_cancels)
        )
        for target in targets:
            event = self._run_cancels.get(target)
            if event is not None:
                event.set()

    async def _send_result(
        self, websocket, request_id: str, result, started_ms: int
    ) -> None:
        await self._send(
            websocket,
            {
                "type": "tool_result",
                "request_id": request_id,
                "status": result.status,
                "exit_code": result.exit_code,
                "output": result.output,
                "duration_ms": result.duration_ms,
                "truncated": result.truncated,
                "timed_out": result.timed_out,
                "cancelled": result.cancelled,
                # What confined the run, as it actually ran: the hub
                # records this on the run, so a run's confinement is
                # what happened, not what was asked for.
                "sandbox": {
                    "level": result.sandbox_level,
                    "backend": result.sandbox_backend,
                    "os_isolated": result.os_isolated,
                },
            },
        )

    async def _run_tool_request(
        self,
        websocket,
        *,
        request_id: str,
        chat_id: str | None,
        command: str,
        deadline_ms: int,
        working_folder,
        cancel_event: threading.Event,
        sandbox_level: str = "high",
    ) -> None:
        """Run one accepted terminal request and answer with tool_result.

        Output streams as tool_progress frames while the command runs. The
        run ends terminally: a result for a finished command, a rejection
        only when the run itself could not start. A cancel kills the
        process group and answers as a cancelled result, not a rejection.
        A channel that drops mid-run cancels this task; the process group
        is killed through the event and no answer is attempted on the dead
        socket. A sandbox that cannot be built refuses here, as a
        ``tool_reject`` naming it — the command never runs unsandboxed.
        """
        loop = asyncio.get_running_loop()
        started_ms = self._now_ms()
        try:
            progress_queue: asyncio.Queue[str] = asyncio.Queue()

            def _on_output(text: str) -> None:
                loop.call_soon_threadsafe(progress_queue.put_nowait, text)

            run_task = asyncio.create_task(
                asyncio.to_thread(
                    run_terminal,
                    command,
                    working_folder,
                    deadline_ms,
                    on_output = _on_output,
                    cancel_event = cancel_event,
                    sandbox_level = sandbox_level,
                )
            )
            result = None
            while True:
                done, _pending = await asyncio.wait(
                    {run_task},
                    timeout = 0.05,
                )
                while True:
                    try:
                        text = progress_queue.get_nowait()
                    except asyncio.QueueEmpty:
                        break
                    try:
                        await self._send(
                            websocket,
                            {
                                "type": "tool_progress",
                                "request_id": request_id,
                                "text": text,
                            },
                        )
                    except Exception:
                        # A dying channel ends the run when the connection
                        # task cancels this one; a failed progress send is
                        # not itself a result.
                        break
                if done:
                    break
            from core.executor.sandbox import SandboxRefusedError

            try:
                result = await run_task
            except SandboxRefusedError as exc:
                # The OS sandbox could not be built (or its launcher
                # died): the command never ran, so this is a rejection,
                # not a result — and the hub closes the run as rejected
                # with the same named reason. _reject audits it locally.
                await self._reject(
                    websocket, request_id, exc.reason, exc.detail, chat_id = chat_id
                )
                return
            except asyncio.CancelledError:
                # A cancellation aimed at this task (the channel going away)
                # must propagate; a cancellation of the run itself arrives
                # through the event and returns a result instead.
                current = asyncio.current_task()
                cancelling = getattr(current, "cancelling", None)
                if cancelling is None or cancelling():
                    raise
                result = None
            if result is not None:
                if result.cancelled:
                    event, outcome = audit.EVENT_CANCELLED, "cancelled"
                elif result.status == "ok" and not result.timed_out:
                    event, outcome = audit.EVENT_COMPLETED, "completed"
                else:
                    event, outcome = audit.EVENT_FAILED, "failed"
                detail = f"Exit code {result.exit_code}."
                detail += f" Duration {result.duration_ms} ms."
                if result.timed_out:
                    detail += " The command timed out."
                self._audit(
                    event,
                    request_id = request_id,
                    chat_id = chat_id,
                    outcome = outcome,
                    detail = detail,
                )
                await self._send_result(websocket, request_id, result, started_ms)
            else:
                # The run task went away without a result; the hub reports
                # the outcome as a cancellation rather than hanging.
                self._audit(
                    audit.EVENT_CANCELLED,
                    request_id = request_id,
                    chat_id = chat_id,
                    outcome = "cancelled",
                    detail = "The run ended without a result.",
                )
                await self._send(
                    websocket,
                    {
                        "type": "tool_result",
                        "request_id": request_id,
                        "status": "error",
                        "exit_code": None,
                        "output": "",
                        "duration_ms": self._now_ms() - started_ms,
                        "truncated": False,
                        "timed_out": False,
                        "cancelled": True,
                    },
                )
        except asyncio.CancelledError:
            # The channel is going away: kill the process group and do not
            # try to answer on a dead socket.
            self._audit(
                audit.EVENT_CANCELLED,
                request_id = request_id,
                chat_id = chat_id,
                outcome = "cancelled",
                detail = "The channel went away mid-run.",
            )
            cancel_event.set()
            raise
        except Exception as exc:  # noqa: BLE001 -- a run failure is a result, not a dead channel
            self._audit(
                audit.EVENT_FAILED,
                request_id = request_id,
                chat_id = chat_id,
                outcome = "failed",
                detail = f"Execution error: {exc}",
            )
            try:
                await self._send(
                    websocket,
                    {
                        "type": "tool_result",
                        "request_id": request_id,
                        "status": "error",
                        "exit_code": None,
                        "output": f"Execution error: {exc}",
                        "duration_ms": self._now_ms() - started_ms,
                        "truncated": False,
                        "timed_out": False,
                        "cancelled": False,
                    },
                )
            except Exception:
                pass
        finally:
            self._running.pop(request_id, None)
            self._run_cancels.pop(request_id, None)

    def _active_run_count(self) -> int:
        """Runs in flight on this node, of every kind the ceiling counts:
        terminal runs, file transfers, and computer-use runs."""
        return (
            len(self._running)
            + len(self._transfer_sessions)
            + len(self._computer_running)
        )

    async def _run_computer_request(
        self,
        websocket,
        *,
        request_id: str,
        chat_id: str | None,
        tool: str,
        args: dict,
        deadline_ms: int,
        cancel_event: threading.Event,
    ) -> None:
        """Run one accepted screenshot or computer request and answer.

        The capture and the input actions run in a thread (backend calls
        block); a cancel between actions ends the call, and a channel
        that drops mid-run cancels this task, so no answer is attempted
        on a dead socket. The frame travels in the ``tool_result``; the
        audit row and the hub's run record carry its size, never the
        pixels.
        """
        from core.executor.computer import (
            capture_frame,
            frame_summary,
            run_computer_actions,
        )
        from core.inference.computer_use.backends import get_backend

        started_ms = self._now_ms()
        try:
            if tool == "screenshot":
                display = args.get("display")
                frame = await asyncio.to_thread(
                    capture_frame,
                    get_backend(),
                    display = (
                        int(display)
                        if isinstance(display, int)
                        else None
                    ),
                )
                output = frame_summary(frame)
                result_frame = frame
            else:
                from core.inference.computer_use.actions import parse_actions

                actions = parse_actions(args)
                output, result_frame = await asyncio.to_thread(
                    run_computer_actions,
                    get_backend(),
                    actions,
                    cancel_event = cancel_event,
                    coordinates = "grid",
                )
            status = "ok"
            if output.startswith("Error:"):
                # An action failed mid-call: the run still answers
                # terminally, with the failure in its text, like a
                # terminal command that ran and failed.
                status = "error"
            self._audit(
                audit.EVENT_COMPLETED if status == "ok" else audit.EVENT_FAILED,
                request_id = request_id,
                chat_id = chat_id,
                outcome = "completed" if status == "ok" else "failed",
                detail = (
                    f"{tool} run finished. Duration "
                    f"{self._now_ms() - started_ms} ms."
                    + (
                        f" {frame_summary(result_frame)}"
                        if result_frame is not None
                        else ""
                    )
                ),
            )
            await self._send(
                websocket,
                {
                    "type": "tool_result",
                    "request_id": request_id,
                    "status": status,
                    "exit_code": None,
                    "output": output,
                    "duration_ms": self._now_ms() - started_ms,
                    "truncated": False,
                    "timed_out": False,
                    "cancelled": False,
                    "frame": result_frame,
                },
            )
        except asyncio.CancelledError:
            self._audit(
                audit.EVENT_CANCELLED,
                request_id = request_id,
                chat_id = chat_id,
                outcome = "cancelled",
                detail = "The channel went away mid-run.",
            )
            cancel_event.set()
            raise
        except Exception as exc:  # noqa: BLE001 -- a run failure is a result, not a dead channel
            self._audit(
                audit.EVENT_FAILED,
                request_id = request_id,
                chat_id = chat_id,
                outcome = "failed",
                detail = f"Execution error: {exc}",
            )
            try:
                await self._send(
                    websocket,
                    {
                        "type": "tool_result",
                        "request_id": request_id,
                        "status": "error",
                        "exit_code": None,
                        "output": f"Execution error: {exc}",
                        "duration_ms": self._now_ms() - started_ms,
                        "truncated": False,
                        "timed_out": False,
                        "cancelled": False,
                    },
                )
            except Exception:
                pass
        finally:
            self._computer_running.discard(request_id)
            self._computer_tasks.pop(request_id, None)
            self._run_cancels.pop(request_id, None)

    async def _handle_computer_tool(
        self, websocket, frame: dict, *, request_id: str, chat_id: str | None
    ) -> None:
        """Guard and run one screenshot or computer request.

        Guards, in order: the deadline has not passed, the arguments
        parse, the grant's tier allows the call (restricted: no input at
        all, a screenshot only with an approval), a destructive action
        carries an approval bound to this request id, and the node is
        under its run ceiling. Any guard failure is a visible
        ``tool_reject`` with a reason; nothing runs.
        """
        from core.executor.computer import check_computer_tier
        from core.executor.tiers import get_node_max_concurrent_runs, get_node_tier

        tool = str(frame.get("tool"))
        deadline_ms = frame.get("deadline_ms")
        if isinstance(deadline_ms, int) and deadline_ms < self._now_ms():
            await self._reject(websocket, request_id, "expired", chat_id = chat_id)
            return
        args = frame.get("args") if isinstance(frame.get("args"), dict) else {}
        allowed, tier_reason, tier_detail = check_computer_tier(
            get_node_tier(self.hub_install_id),
            args = args,
            approved = frame.get("approved") is True,
        )
        if not allowed:
            await self._reject(
                websocket, request_id, tier_reason, tier_detail, chat_id = chat_id
            )
            return
        node_limit = get_node_max_concurrent_runs()
        if self._active_run_count() >= node_limit:
            await self._reject(
                websocket,
                request_id,
                "node_busy",
                f"This node is already running {self._active_run_count()} "
                f"command(s) (limit {node_limit}).",
                chat_id = chat_id,
            )
            return
        self._audit(
            audit.EVENT_STARTED,
            request_id = request_id,
            chat_id = chat_id,
            outcome = "started",
            detail = f"{tool} request accepted and started on this node.",
        )
        cancel_event = threading.Event()
        self._run_cancels[request_id] = cancel_event
        self._computer_running.add(request_id)
        task = asyncio.create_task(
            self._run_computer_request(
                websocket,
                request_id = request_id,
                chat_id = chat_id,
                tool = tool,
                args = args,
                deadline_ms = int(deadline_ms)
                if isinstance(deadline_ms, int)
                else self._now_ms() + 300_000,
                cancel_event = cancel_event,
            )
        )
        self._computer_tasks[request_id] = task

    async def _handle_tool_request(self, websocket, frame: dict) -> None:
        """Acknowledge receipt, guard the request, then run it.

        Guards, in order: the tool is one this node runs, the deadline has
        not passed, the working folder resolves inside an allowed root, the
        command is not blocklisted, the grant's tier allows the command's
        classes, the command stays inside the working folder's jail (unless
        the effective sandbox level is ``off``, which only a full tier
        honours), the OS sandbox is available when the effective level is
        ``high``, and the node is under its run ceiling; a destructive
        command carries an approval bound to this request id. Any guard
        failure is a visible ``tool_reject`` with a reason; nothing runs.
        A repeated request id is acknowledged but not re-processed.
        """
        request_id = frame.get("request_id")
        if not isinstance(request_id, str) or not request_id:
            await self._send(
                websocket,
                {"type": "error", "detail": "tool_request has no request_id."},
            )
            return
        chat_id = frame.get("chat_id")
        if not isinstance(chat_id, str) or not chat_id:
            chat_id = None
        await self._send(
            websocket, {"type": "tool_ack", "request_id": request_id}
        )
        if request_id in self._seen_request_ids:
            return
        self._seen_request_ids.add(request_id)
        if frame.get("tool") in ("screenshot", "computer"):
            await self._handle_computer_tool(
                websocket, frame, request_id = request_id, chat_id = chat_id
            )
            return
        if frame.get("tool") != "terminal":
            await self._reject(
                websocket,
                request_id,
                "unknown_tool",
                f"This node does not run the tool '{frame.get('tool')}'.",
                chat_id = chat_id,
            )
            return
        deadline_ms = frame.get("deadline_ms")
        if isinstance(deadline_ms, int) and deadline_ms < self._now_ms():
            await self._reject(websocket, request_id, "expired", chat_id = chat_id)
            return
        try:
            working_folder = resolve_working_folder(frame.get("working_folder"))
        except FolderOutsideAllowedRoots as exc:
            await self._reject(websocket, request_id, "bad_working_folder", str(exc), chat_id = chat_id)
            return
        except ValueError as exc:
            await self._reject(websocket, request_id, "bad_working_folder", str(exc), chat_id = chat_id)
            return
        args = frame.get("args") if isinstance(frame.get("args"), dict) else {}
        command = str(args.get("command") or "")
        try:
            kind, detail = classify_terminal_command(command)
        except Exception as exc:  # noqa: BLE001 -- a classifier failure refuses, never runs
            await self._reject(
                websocket, request_id, "bad_request", f"Could not screen the command: {exc}",
                chat_id = chat_id,
            )
            return
        if kind == "bad_request":
            await self._reject(websocket, request_id, "bad_request", detail, chat_id = chat_id)
            return
        if kind == "blocked":
            await self._reject(websocket, request_id, "blocked_command", detail, chat_id = chat_id)
            return
        # The tier is this grant's ceiling, read fresh per request: a tier
        # change applies to the next request, never to a running one. The
        # hub enforces the same rule before dispatching; the node is
        # authoritative here, with real path resolution.
        from core.executor.terminal import (
            JailEscapeError,
            check_command_confined,
            first_outside_read,
        )
        from core.executor.tiers import (
            check_tier,
            classify_command_classes,
            get_node_max_concurrent_runs,
            get_node_tier,
        )

        tier = get_node_tier(self.hub_install_id)
        classes = classify_command_classes(command)
        outside_read = (
            first_outside_read(command, working_folder)
            if tier == "restricted"
            else None
        )
        allowed, tier_reason, tier_detail = check_tier(
            tier,
            classes = classes,
            destructive = kind == "destructive",
            approved = frame.get("approved") is True,
            outside_read = outside_read,
        )
        if not allowed:
            await self._reject(websocket, request_id, tier_reason, tier_detail, chat_id = chat_id)
            return
        # The destructive gate owns its reason ("destructive_denied") and
        # runs before the jail, so a destructive command without an
        # approval is refused as destructive, not as a jail escape.
        if kind == "destructive" and frame.get("approved") is not True:
            await self._reject(
                websocket,
                request_id,
                "destructive_denied",
                "This command is destructive, so it needs an explicit approval for this request.",
                chat_id = chat_id,
            )
            return
        # The effective sandbox level for this grant's tier: ``off`` is
        # honoured only for a full tier, anything else clamps back to
        # ``high``. At ``off`` there is no jail either — the owner chose
        # full trust for this grant — but the blocklist and the
        # destructive gate above still applied.
        from core.executor.sandbox import (
            SandboxRefusedError,
            effective_sandbox_level,
            node_sandbox_capability,
        )
        from core.executor.tiers import get_node_sandbox_level

        sandbox_level = effective_sandbox_level(get_node_sandbox_level(), tier)
        if sandbox_level != "off":
            try:
                check_command_confined(command, working_folder)
            except JailEscapeError as exc:
                await self._reject(websocket, request_id, "jail_escape", str(exc), chat_id = chat_id)
                return
        # The OS sandbox is the real enforcement; the jail above is the
        # static backstop. At ``high`` a node with no working backend
        # refuses here, on the cached probe — the launch inside the run
        # task re-checks authoritatively, so a backend that dies between
        # the two still refuses rather than running unsandboxed.
        if sandbox_level == "high":
            capability = node_sandbox_capability(tier = tier)
            if not capability.get("available"):
                await self._reject(
                    websocket,
                    request_id,
                    "sandbox_unavailable",
                    "This node cannot run commands in the OS sandbox "
                    f"({capability.get('reason') or 'no working backend'}), "
                    "and its sandbox level is high, so the run is refused "
                    "rather than run unsandboxed.",
                    chat_id = chat_id,
                )
                return
        node_limit = get_node_max_concurrent_runs()
        # The ceiling counts terminal runs, file transfers and computer
        # runs together: a transfer or a frame/input request in flight
        # holds a slot exactly like a run.
        if self._active_run_count() >= node_limit:
            await self._reject(
                websocket,
                request_id,
                "node_busy",
                f"This node is already running {self._active_run_count()} command(s) "
                f"(limit {node_limit}).",
                chat_id = chat_id,
            )
            return
        # The run starts here: one audit row for it, so the node's log
        # shows the start even when the channel dies before the result.
        self._audit(
            audit.EVENT_STARTED,
            request_id = request_id,
            chat_id = chat_id,
            outcome = "started",
            detail = "Terminal command accepted and started on this node.",
        )
        # The cancel event exists before the run task starts: a tool_cancel
        # that arrives in the meantime must still kill the run, not be lost
        # to the race between accepting the request and starting it.
        cancel_event = threading.Event()
        self._run_cancels[request_id] = cancel_event
        run_task = asyncio.create_task(
            self._run_tool_request(
                websocket,
                request_id = request_id,
                chat_id = chat_id,
                command = command,
                deadline_ms = int(deadline_ms) if isinstance(deadline_ms, int) else self._now_ms() + 300_000,
                working_folder = working_folder,
                cancel_event = cancel_event,
                sandbox_level = sandbox_level,
            )
        )
        self._running[request_id] = run_task

    # -- File transfers ----------------------------------------------------
    # Chunked hub<->node moves over the same channel (see
    # core.executor.files for the resume rules and core.executor.transfers
    # for the hub driver). Guards run in the same order on both sides:
    # path inside the working folder, size under this node's cap, tier,
    # ceiling — and every refusal is a visible file_reject with a named
    # reason, never a silent drop.

    def _transfer_detail(
        self, *, path: str, size: int | None, sha256: str | None
    ) -> str:
        detail = f"File '{path}'."
        if size is not None:
            detail += f" Size {size} bytes."
        if sha256:
            detail += f" SHA-256 {sha256}."
        return detail

    async def _reject_transfer(
        self,
        websocket,
        transfer_id: str,
        reason: str,
        detail: str = "",
        chat_id: str | None = None,
        *,
        path: str | None = None,
        size: int | None = None,
        sha256: str | None = None,
    ) -> None:
        # Every node-side transfer refusal is a row in the node's local
        # audit log, so a denial is traceable here even when the channel
        # dies before the rejection reaches the hub.
        audit_detail = detail
        if path:
            audit_detail = (
                self._transfer_detail(path = path, size = size, sha256 = sha256)
                + f" Refused: {detail}"
            )
        self._audit(
            audit.EVENT_TRANSFER_FAILED,
            request_id = transfer_id,
            chat_id = chat_id,
            outcome = "refused",
            reason = reason,
            detail = audit_detail,
        )
        frame: dict = {
            "type": "file_reject",
            "transfer_id": transfer_id,
            "reason": reason,
        }
        if detail:
            frame["detail"] = detail
        await self._send(websocket, frame)

    def _drop_transfer_session(self, transfer_id: str) -> None:
        """Forget an in-flight transfer id; the partial file stays for resume."""
        self._transfer_sessions.pop(transfer_id, None)
        self._transfer_tasks.pop(transfer_id, None)

    def _transfer_gate_tier(
        self, *, direction: str, approved: bool
    ) -> tuple[bool, str, str]:
        """This grant's tier for a transfer direction.

        An upload is a write inside the working folder: the restricted
        tier runs it only with an explicit approval bound to this
        transfer. A download is a read inside the folder, allowed in
        every tier. The hub enforces the same rule before dispatching.
        """
        from core.executor.tiers import check_tier, get_node_tier

        classes = {"write": ["file upload"]} if direction == "upload" else {}
        return check_tier(
            get_node_tier(self.hub_install_id),
            classes = classes,
            destructive = False,
            approved = approved,
            outside_read = None,
        )

    def _transfer_ceiling_hit(self) -> tuple[bool, int, int]:
        """Whether the node is at its run ceiling, counting runs and transfers."""
        from core.executor.tiers import get_node_max_concurrent_runs

        limit = get_node_max_concurrent_runs()
        active = self._active_run_count()
        return active >= limit, active, limit

    async def _handle_file_upload_start(self, websocket, frame: dict) -> None:
        transfer_id = frame.get("transfer_id")
        if not isinstance(transfer_id, str) or not transfer_id:
            await self._send(
                websocket,
                {"type": "error", "detail": "file_upload_start has no transfer_id."},
            )
            return
        chat_id = frame.get("chat_id")
        if not isinstance(chat_id, str) or not chat_id:
            chat_id = None
        if transfer_id in self._transfer_sessions:
            await self._reject_transfer(
                websocket,
                transfer_id,
                "duplicate_transfer",
                "A transfer with this id is already in flight.",
                chat_id,
            )
            return
        deadline_ms = frame.get("deadline_ms")
        if isinstance(deadline_ms, int) and deadline_ms < self._now_ms():
            await self._reject_transfer(websocket, transfer_id, "expired", chat_id = chat_id)
            return
        relative_path = frame.get("path")
        try:
            destination = resolve_transfer_destination(
                relative_path, frame.get("working_folder")
            )
        except FolderOutsideAllowedRoots as exc:
            await self._reject_transfer(
                websocket, transfer_id, "bad_working_folder", str(exc), chat_id
            )
            return
        except TransferPathError as exc:
            await self._reject_transfer(
                websocket, transfer_id, "bad_path", str(exc), chat_id
            )
            return
        total_size = frame.get("total_size")
        total_sha256 = frame.get("total_sha256")
        chunk_size = frame.get("chunk_size")
        hashes = frame.get("chunk_hashes")
        if (
            not isinstance(total_size, int)
            or total_size < 0
            or not isinstance(total_sha256, str)
            or not total_sha256
            or chunk_size != TRANSFER_CHUNK_SIZE
            or not isinstance(hashes, list)
            or not all(isinstance(h, str) for h in hashes)
            or len(hashes) != chunk_count(total_size, TRANSFER_CHUNK_SIZE)
        ):
            await self._reject_transfer(
                websocket,
                transfer_id,
                "bad_request",
                "The upload manifest is invalid.",
                chat_id,
                path = str(relative_path),
            )
            return
        from core.executor.tiers import get_node_max_transfer_bytes

        node_cap = get_node_max_transfer_bytes()
        if total_size > node_cap:
            await self._reject_transfer(
                websocket,
                transfer_id,
                "transfer_too_large",
                f"The file is {total_size} bytes, over this node's "
                f"transfer cap of {node_cap} bytes.",
                chat_id,
                path = str(relative_path),
                size = total_size,
            )
            return
        allowed, tier_reason, tier_detail = self._transfer_gate_tier(
            direction = "upload", approved = frame.get("approved") is True
        )
        if not allowed:
            await self._reject_transfer(
                websocket,
                transfer_id,
                tier_reason,
                tier_detail,
                chat_id,
                path = str(relative_path),
                size = total_size,
            )
            return
        ceiling_hit, active, limit = self._transfer_ceiling_hit()
        if ceiling_hit:
            await self._reject_transfer(
                websocket,
                transfer_id,
                "node_busy",
                f"This node is already running {active} command(s) "
                f"(limit {limit}).",
                chat_id,
                path = str(relative_path),
                size = total_size,
            )
            return
        # Resume: verify the partial file's chunks against the manifest;
        # the verified leading bytes are what the hub may skip. The check
        # reads the partial, so it runs in a thread.
        resume_offset = await asyncio.to_thread(
            verified_prefix_bytes,
            destination,
            total_size = total_size,
            total_sha256 = total_sha256,
            chunk_size = chunk_size,
            hashes = list(hashes),
        )
        partial = partial_path(destination)
        try:
            partial.parent.mkdir(parents = True, exist_ok = True)
            partial.touch(exist_ok = True)
        except OSError as exc:
            await self._reject_transfer(
                websocket,
                transfer_id,
                "write_error",
                f"The partial file could not be created: {exc}.",
                chat_id,
                path = str(relative_path),
                size = total_size,
            )
            return
        write_transfer_manifest(
            destination,
            total_size = total_size,
            total_sha256 = total_sha256,
            chunk_size = chunk_size,
            hashes = list(hashes),
        )
        session = _NodeTransferSession(
            transfer_id = transfer_id,
            chat_id = chat_id,
            direction = "upload",
            relative_path = str(relative_path),
            destination = destination,
            total_size = total_size,
            total_sha256 = total_sha256,
            chunk_size = chunk_size,
            chunk_hashes = list(hashes),
            next_index = resume_offset // chunk_size if chunk_size else 0,
            transferred_bytes = resume_offset,
        )
        self._transfer_sessions[transfer_id] = session
        self._audit(
            audit.EVENT_TRANSFER_STARTED,
            request_id = transfer_id,
            chat_id = chat_id,
            outcome = "started",
            detail = self._transfer_detail(
                path = str(relative_path),
                size = total_size,
                sha256 = total_sha256,
            )
            + (
                f" Resuming from {resume_offset} of {total_size} bytes."
                if resume_offset
                else ""
            ),
        )
        await self._send(
            websocket,
            {
                "type": "file_upload_ready",
                "transfer_id": transfer_id,
                "resume_offset": resume_offset,
            },
        )

    async def _handle_upload_chunk(self, websocket, frame: dict) -> None:
        transfer_id = frame.get("transfer_id")
        index = frame.get("index")
        if not isinstance(transfer_id, str) or not isinstance(index, int):
            return
        session = self._transfer_sessions.get(transfer_id)
        if session is None or session.direction != "upload":
            await self._send(
                websocket,
                {
                    "type": "file_chunk_error",
                    "transfer_id": transfer_id,
                    "index": index,
                    "reason": "unknown_transfer",
                },
            )
            return
        if session.cancel_event.is_set():
            return
        data_b64 = frame.get("data")
        sha256 = frame.get("sha256")
        if not isinstance(data_b64, str) or not isinstance(sha256, str):
            await self._send(
                websocket,
                {
                    "type": "file_chunk_error",
                    "transfer_id": transfer_id,
                    "index": index,
                    "reason": "bad_chunk",
                },
            )
            return
        if index < session.next_index:
            # A chunk the hub re-sent after a lost ack: already on disk,
            # so ack it again instead of appending it twice.
            await self._send(
                websocket,
                {
                    "type": "file_chunk_ack",
                    "transfer_id": transfer_id,
                    "index": index,
                },
            )
            return
        if index != session.next_index:
            await self._send(
                websocket,
                {
                    "type": "file_chunk_error",
                    "transfer_id": transfer_id,
                    "index": index,
                    "reason": "bad_chunk",
                },
            )
            return
        try:
            data = base64.b64decode(data_b64, validate = True)
        except (binascii.Error, ValueError):
            await self._send(
                websocket,
                {
                    "type": "file_chunk_error",
                    "transfer_id": transfer_id,
                    "index": index,
                    "reason": "bad_chunk",
                },
            )
            return
        if sha256_hex(data) != sha256 or sha256 != session.chunk_hashes[index]:
            await self._send(
                websocket,
                {
                    "type": "file_chunk_error",
                    "transfer_id": transfer_id,
                    "index": index,
                    "reason": "chunk_hash_mismatch",
                },
            )
            return
        try:
            with partial_path(session.destination).open("ab") as handle:
                handle.write(data)
                handle.flush()
        except OSError as exc:
            await self._reject_transfer(
                websocket,
                transfer_id,
                "write_error",
                f"The chunk could not be written: {exc}.",
                session.chat_id,
                path = session.relative_path,
                size = session.total_size,
                sha256 = session.total_sha256,
            )
            self._drop_transfer_session(transfer_id)
            return
        session.next_index += 1
        session.transferred_bytes += len(data)
        await self._send(
            websocket,
            {
                "type": "file_chunk_ack",
                "transfer_id": transfer_id,
                "index": index,
            },
        )

    async def _handle_file_upload_finish(self, websocket, frame: dict) -> None:
        transfer_id = frame.get("transfer_id")
        if not isinstance(transfer_id, str):
            return
        session = self._transfer_sessions.get(transfer_id)
        if session is None or session.direction != "upload":
            return
        if session.cancel_event.is_set():
            return
        if session.transferred_bytes != session.total_size:
            await self._reject_transfer(
                websocket,
                transfer_id,
                "incomplete",
                f"Only {session.transferred_bytes} of {session.total_size} "
                "bytes arrived; the partial file is kept so a retry resumes.",
                session.chat_id,
                path = session.relative_path,
                size = session.total_size,
                sha256 = session.total_sha256,
            )
            self._drop_transfer_session(transfer_id)
            return
        # The whole-file hash is the last check before the file is put in
        # place; it reads the partial, so it runs in a thread.
        ok = await asyncio.to_thread(
            verify_file_hash,
            partial_path(session.destination),
            expected_sha256 = session.total_sha256,
        )
        if not ok:
            await self._reject_transfer(
                websocket,
                transfer_id,
                "hash_mismatch",
                "The received bytes do not match the file's hash; the "
                "partial file is kept so a retry resumes from the good prefix.",
                session.chat_id,
                path = session.relative_path,
                size = session.total_size,
                sha256 = session.total_sha256,
            )
            self._drop_transfer_session(transfer_id)
            return
        try:
            os.replace(
                partial_path(session.destination), session.destination
            )
            discard_partial(session.destination)
        except OSError as exc:
            await self._reject_transfer(
                websocket,
                transfer_id,
                "write_error",
                f"The file could not be put in place: {exc}.",
                session.chat_id,
                path = session.relative_path,
                size = session.total_size,
                sha256 = session.total_sha256,
            )
            self._drop_transfer_session(transfer_id)
            return
        self._audit(
            audit.EVENT_TRANSFER_COMPLETED,
            request_id = transfer_id,
            chat_id = session.chat_id,
            outcome = "completed",
            detail = self._transfer_detail(
                path = session.relative_path,
                size = session.total_size,
                sha256 = session.total_sha256,
            ),
        )
        self._drop_transfer_session(transfer_id)
        await self._send(
            websocket,
            {
                "type": "file_complete",
                "transfer_id": transfer_id,
                "size": session.total_size,
                "sha256": session.total_sha256,
            },
        )

    async def _handle_file_download_start(self, websocket, frame: dict) -> None:
        transfer_id = frame.get("transfer_id")
        if not isinstance(transfer_id, str) or not transfer_id:
            await self._send(
                websocket,
                {"type": "error", "detail": "file_download_start has no transfer_id."},
            )
            return
        chat_id = frame.get("chat_id")
        if not isinstance(chat_id, str) or not chat_id:
            chat_id = None
        if transfer_id in self._transfer_sessions:
            await self._reject_transfer(
                websocket,
                transfer_id,
                "duplicate_transfer",
                "A transfer with this id is already in flight.",
                chat_id,
            )
            return
        deadline_ms = frame.get("deadline_ms")
        if isinstance(deadline_ms, int) and deadline_ms < self._now_ms():
            await self._reject_transfer(websocket, transfer_id, "expired", chat_id = chat_id)
            return
        relative_path = frame.get("path")
        try:
            destination = resolve_transfer_destination(
                relative_path, frame.get("working_folder")
            )
        except FolderOutsideAllowedRoots as exc:
            await self._reject_transfer(
                websocket, transfer_id, "bad_working_folder", str(exc), chat_id
            )
            return
        except TransferPathError as exc:
            await self._reject_transfer(
                websocket, transfer_id, "bad_path", str(exc), chat_id
            )
            return
        if not destination.is_file():
            await self._reject_transfer(
                websocket,
                transfer_id,
                "file_not_found",
                f"No file at {relative_path} in the working folder.",
                chat_id,
                path = str(relative_path),
            )
            return
        from core.executor.tiers import get_node_max_transfer_bytes

        node_cap = get_node_max_transfer_bytes()
        try:
            size = destination.stat().st_size
        except OSError as exc:
            await self._reject_transfer(
                websocket,
                transfer_id,
                "read_error",
                f"The file could not be read: {exc}.",
                chat_id,
                path = str(relative_path),
            )
            return
        if size > node_cap:
            await self._reject_transfer(
                websocket,
                transfer_id,
                "transfer_too_large",
                f"The file is {size} bytes, over this node's "
                f"transfer cap of {node_cap} bytes.",
                chat_id,
                path = str(relative_path),
                size = size,
            )
            return
        allowed, tier_reason, tier_detail = self._transfer_gate_tier(
            direction = "download", approved = frame.get("approved") is True
        )
        if not allowed:
            await self._reject_transfer(
                websocket,
                transfer_id,
                tier_reason,
                tier_detail,
                chat_id,
                path = str(relative_path),
                size = size,
            )
            return
        ceiling_hit, active, limit = self._transfer_ceiling_hit()
        if ceiling_hit:
            await self._reject_transfer(
                websocket,
                transfer_id,
                "node_busy",
                f"This node is already running {active} command(s) "
                f"(limit {limit}).",
                chat_id,
                path = str(relative_path),
                size = size,
            )
            return
        # The manifest is a full read pass over the file, in a thread.
        total_size, total_sha256, hashes = await asyncio.to_thread(
            _download_manifest, destination
        )
        session = _NodeTransferSession(
            transfer_id = transfer_id,
            chat_id = chat_id,
            direction = "download",
            relative_path = str(relative_path),
            destination = destination,
            total_size = total_size,
            total_sha256 = total_sha256,
            chunk_size = TRANSFER_CHUNK_SIZE,
            chunk_hashes = hashes,
        )
        self._transfer_sessions[transfer_id] = session
        self._audit(
            audit.EVENT_TRANSFER_STARTED,
            request_id = transfer_id,
            chat_id = chat_id,
            outcome = "started",
            detail = self._transfer_detail(
                path = str(relative_path),
                size = total_size,
                sha256 = total_sha256,
            ),
        )
        await self._send(
            websocket,
            {
                "type": "file_download_ready",
                "transfer_id": transfer_id,
                "total_size": total_size,
                "total_sha256": total_sha256,
                "chunk_size": TRANSFER_CHUNK_SIZE,
                "chunk_hashes": hashes,
            },
        )
        task = asyncio.create_task(self._stream_download(websocket, session))
        self._transfer_tasks[transfer_id] = task

    async def _await_download_ack(
        self, session: _NodeTransferSession
    ) -> tuple[str, int, str]:
        """The hub's answer to one chunk, or a cancellation.

        Races the ack queue against the transfer's cancel event so a
        cancelled download stops at once instead of waiting for an ack
        that will never come.
        """
        get_task = asyncio.create_task(session.ack_queue.get())
        cancel_task = asyncio.create_task(session.cancel_event.wait())
        done, pending = await asyncio.wait(
            {get_task, cancel_task}, return_when = asyncio.FIRST_COMPLETED
        )
        for task in pending:
            task.cancel()
        if pending:
            await asyncio.gather(*pending, return_exceptions = True)
        if cancel_task in done:
            return ("cancelled", -1, "")
        return get_task.result()

    async def _stream_download(self, websocket, session: _NodeTransferSession) -> None:
        """Send one file's chunks, one ack at a time, until it is done.

        A chunk the hub rejects for a hash mismatch is sent once more; a
        second mismatch, a bad answer, or a cancel ends the transfer. The
        task is cancelled when the channel drops; the hub's driver fails
        its own side and the file on the node is untouched.
        """
        transfer_id = session.transfer_id
        try:
            total_chunks = chunk_count(session.total_size, session.chunk_size)
            with session.destination.open("rb") as handle:
                for index in range(total_chunks):
                    if session.cancel_event.is_set():
                        raise _TransferCancelled()
                    start = index * session.chunk_size
                    end = min(session.total_size, start + session.chunk_size)
                    handle.seek(start)
                    data = handle.read(end - start)
                    if len(data) != end - start:
                        raise OSError("The file changed while it was being read.")
                    frame = {
                        "type": "file_chunk",
                        "transfer_id": transfer_id,
                        "index": index,
                        "data": base64.b64encode(data).decode("ascii"),
                        "sha256": sha256_hex(data),
                    }
                    for attempt in range(2):
                        await self._send(websocket, frame)
                        kind, ack_index, reason = await self._await_download_ack(session)
                        if kind == "cancelled":
                            raise _TransferCancelled()
                        if kind == "ack" and ack_index == index:
                            break
                        if (
                            kind == "error"
                            and ack_index == index
                            and reason == "chunk_hash_mismatch"
                            and attempt == 0
                        ):
                            continue
                        raise OSError(
                            f"The hub rejected chunk {index}"
                            + (f": {reason}" if reason else ".")
                        )
                    session.next_index += 1
                    session.transferred_bytes += len(data)
            self._audit(
                audit.EVENT_TRANSFER_COMPLETED,
                request_id = transfer_id,
                chat_id = session.chat_id,
                outcome = "completed",
                detail = self._transfer_detail(
                    path = session.relative_path,
                    size = session.total_size,
                    sha256 = session.total_sha256,
                ),
            )
            self._drop_transfer_session(transfer_id)
            await self._send(
                websocket,
                {
                    "type": "file_complete",
                    "transfer_id": transfer_id,
                    "size": session.total_size,
                    "sha256": session.total_sha256,
                },
            )
        except _TransferCancelled:
            self._audit(
                audit.EVENT_TRANSFER_CANCELLED,
                request_id = transfer_id,
                chat_id = session.chat_id,
                outcome = "cancelled",
                detail = self._transfer_detail(
                    path = session.relative_path,
                    size = session.total_size,
                    sha256 = session.total_sha256,
                ),
            )
            self._drop_transfer_session(transfer_id)
        except asyncio.CancelledError:
            self._audit(
                audit.EVENT_TRANSFER_CANCELLED,
                request_id = transfer_id,
                chat_id = session.chat_id,
                outcome = "cancelled",
                detail = self._transfer_detail(
                    path = session.relative_path,
                    size = session.total_size,
                    sha256 = session.total_sha256,
                )
                + " The channel went away mid-transfer.",
            )
            self._drop_transfer_session(transfer_id)
            raise
        except Exception as exc:  # noqa: BLE001 -- a streaming failure is a rejection, not a dead channel
            self._audit(
                audit.EVENT_TRANSFER_FAILED,
                request_id = transfer_id,
                chat_id = session.chat_id,
                outcome = "failed",
                reason = "stream_error",
                detail = self._transfer_detail(
                    path = session.relative_path,
                    size = session.total_size,
                    sha256 = session.total_sha256,
                )
                + f" Failed: {exc}",
            )
            self._drop_transfer_session(transfer_id)
            try:
                await self._send(
                    websocket,
                    {
                        "type": "file_reject",
                        "transfer_id": transfer_id,
                        "reason": "stream_error",
                        "detail": str(exc),
                    },
                )
            except Exception:
                pass

    def _handle_file_cancel(self, frame: dict) -> None:
        """Stop one transfer: the hub asked for it, or the grant went away.

        An upload keeps its partial file and manifest, so a retry resumes
        instead of restarting; a download's streaming task notices the
        event and stops. The id is forgotten either way.
        """
        transfer_id = frame.get("transfer_id")
        if not isinstance(transfer_id, str):
            return
        session = self._transfer_sessions.get(transfer_id)
        if session is None:
            return
        session.cancel_event.set()
        if session.direction == "upload":
            self._audit(
                audit.EVENT_TRANSFER_CANCELLED,
                request_id = transfer_id,
                chat_id = session.chat_id,
                outcome = "cancelled",
                detail = self._transfer_detail(
                    path = session.relative_path,
                    size = session.total_size,
                    sha256 = session.total_sha256,
                ),
            )
            self._drop_transfer_session(transfer_id)

    async def _handle_transfer_frame(self, websocket, frame: dict) -> None:
        """One file frame from the hub, by type."""
        frame_type = frame.get("type")
        if frame_type == "file_upload_start":
            await self._handle_file_upload_start(websocket, frame)
        elif frame_type == "file_chunk":
            await self._handle_upload_chunk(websocket, frame)
        elif frame_type == "file_upload_finish":
            await self._handle_file_upload_finish(websocket, frame)
        elif frame_type == "file_download_start":
            await self._handle_file_download_start(websocket, frame)
        elif frame_type in ("file_chunk_ack", "file_chunk_error"):
            transfer_id = frame.get("transfer_id")
            index = frame.get("index")
            session = (
                self._transfer_sessions.get(transfer_id)
                if isinstance(transfer_id, str)
                else None
            )
            if session is not None and session.direction == "download":
                if frame_type == "file_chunk_ack" and isinstance(index, int):
                    session.ack_queue.put_nowait(("ack", int(index), ""))
                elif frame_type == "file_chunk_error" and isinstance(index, int):
                    session.ack_queue.put_nowait(
                        ("error", int(index), str(frame.get("reason") or ""))
                    )
        elif frame_type == "file_cancel":
            self._handle_file_cancel(frame)
        # file_upload_ready, file_download_ready, file_complete and
        # file_reject flow node -> hub; the node never receives them.

    async def _handle_frame(self, websocket, frame: dict) -> bool:
        """Handle one hub frame. Returns False when the connection must close."""
        frame_type, error = validate_frame(frame)
        if error is not None:
            await self._send(websocket, {"type": "error", "detail": error})
            return True
        if frame_type in FILE_FRAME_TYPES:
            await self._handle_transfer_frame(websocket, frame)
            return True
        if frame_type == "heartbeat_ack":
            self.last_heartbeat_ack_ms = self._now_ms()
            return True
        if frame_type == "tool_request":
            await self._handle_tool_request(websocket, frame)
            return True
        if frame_type == "tool_cancel":
            request_id = frame.get("request_id")
            if isinstance(request_id, str):
                # Kill the process group; the run answers as cancelled.
                # The id stays seen, so a re-sent request is not re-run.
                self._cancel_running(request_id)
            return True
        if frame_type == "error":
            return True
        return True

    async def _heartbeat_loop(self, websocket) -> None:
        """Send a heartbeat every interval until stopped or the socket dies."""
        while not self._stop.is_set():
            await asyncio.sleep(HEARTBEAT_INTERVAL_S)
            if self._stop.is_set():
                return
            await self._send(websocket, {"type": "heartbeat"})

    async def run_connection(self, websocket) -> None:
        """Authenticate and drive one open socket until it closes or stops.

        The hello is signed with this install's private key — the first
        production caller of ``NodeIdentity.sign()``. A version mismatch in
        the hub's answer is fatal; anything else that closes the socket is a
        reconnect, handled by ``run_forever``.
        """
        identity = node_identity()
        # The hello advertises this grant's tier, so the hub records the
        # ceiling the node itself enforces; the hub cannot raise it. The
        # sandbox advertisement carries the effective level for this
        # grant next to it, for the same reason.
        self._own_install_id = identity.install_id
        from core.executor.sandbox import node_sandbox_capability
        from core.executor.tiers import get_node_tier

        capabilities = node_capabilities()
        capabilities["tier"] = get_node_tier(self.hub_install_id)
        capabilities["sandbox"] = node_sandbox_capability(
            tier = capabilities["tier"]
        )
        hello = build_hello(identity, capabilities)
        await self._send(websocket, hello)
        try:
            raw = await asyncio.wait_for(websocket.recv(), timeout = HELLO_ACK_TIMEOUT_S)
        except (asyncio.TimeoutError, TimeoutError) as exc:
            raise ConnectionError("The hub did not answer the hello.") from exc
        try:
            ack = json.loads(raw)
        except ValueError as exc:
            raise ConnectionError("The hub answered the hello with invalid JSON.") from exc
        if not isinstance(ack, dict) or ack.get("type") == "error":
            if isinstance(ack, dict) and ack.get("reason") == "revoked":
                # The hub cut the grant: reconnecting would only be refused
                # again, so this is fatal, not a drop to retry. The node
                # stays revoked until it is paired again.
                raise ChannelStoppedError(
                    "The hub revoked this node's grant."
                )
            raise ConnectionError(
                f"The hub refused the channel: {ack.get('detail', 'unknown') if isinstance(ack, dict) else 'invalid hello_ack'}."
            )
        if ack.get("type") != "hello_ack":
            raise ConnectionError("The hub did not acknowledge the hello.")
        if str(ack.get("version")) != str(EXECUTOR_PROTOCOL_VERSION):
            raise VersionMismatchError(
                f"The hub speaks protocol version {ack.get('version')}."
            )
        if ack.get("hub_install_id") != self.hub_install_id:
            raise ConnectionError("The hub's identity does not match the paired grant.")
        self.connected = True
        heartbeat_task = asyncio.create_task(self._heartbeat_loop(websocket))
        try:
            while not self._stop.is_set():
                raw = await websocket.recv()
                try:
                    frame = json.loads(raw)
                except ValueError:
                    await self._send(
                        websocket,
                        {"type": "error", "detail": "Frame is not valid JSON."},
                    )
                    continue
                if not await self._handle_frame(websocket, frame):
                    return
        finally:
            self.connected = False
            heartbeat_task.cancel()
            # A dropped channel kills every in-flight run: the design's
            # rule is that nothing keeps running headless after the hub
            # goes away, and a reconnect never resumes an old run.
            self._cancel_running()
            for task in list(self._running.values()):
                task.cancel()
            for task in list(self._computer_tasks.values()):
                task.cancel()
            # Transfers stop too, but their partial files stay on disk:
            # a retry after the reconnect resumes instead of restarting.
            for session in list(self._transfer_sessions.values()):
                session.cancel_event.set()
            for task in list(self._transfer_tasks.values()):
                task.cancel()

    async def run_forever(self) -> None:
        """Keep the channel up: connect, drive, back off, reconnect.

        Stops without retrying when the executor switch goes off, the grant
        is revoked, or the hub speaks another protocol version. The
        ``websockets`` import is lazy so the module loads without it.
        """
        from websockets.asyncio.client import connect

        attempt = 0
        while not self._stop.is_set():
            if not get_executor_enabled():
                raise ChannelStoppedError("The executor switch is off.")
            hubs = grants_db.list_paired_hubs()
            hub = next(
                (
                    h
                    for h in hubs
                    if h["hub_install_id"] == self.hub_install_id
                    and h.get("revoked_at") is None
                ),
                None,
            )
            if hub is None:
                raise ChannelStoppedError("This node has no live grant for the hub.")
            try:
                async with connect(
                    hub_ws_url(hub["base_url"]),
                    max_size = 4 * 1024 * 1024,
                    open_timeout = 10,
                ) as websocket:
                    attempt = 0
                    await self.run_connection(websocket)
            except VersionMismatchError:
                raise
            except ChannelStoppedError:
                raise
            except Exception:
                if self._stop.is_set():
                    return
                delay = backoff_delay_s(attempt)
                attempt += 1
                await asyncio.sleep(delay)
                continue
            if self._stop.is_set():
                return
            # A clean close is still a drop: back off and reconnect.
            delay = backoff_delay_s(attempt)
            attempt += 1
            await asyncio.sleep(delay)


# -- Process-wide channel tasks -------------------------------------------
# One task per hub; the executor routes start them, tests replace them.

_channel_tasks: dict[str, asyncio.Task] = {}
_channels: dict[str, NodeChannel] = {}

# The application's event loop, recorded at startup: sync endpoints (the
# pairing grant is one) cannot reach a running loop, so the autostart uses
# this one to schedule channel tasks from any thread.
_app_loop: asyncio.AbstractEventLoop | None = None


def set_app_event_loop(loop: asyncio.AbstractEventLoop | None) -> None:
    """Record the loop node channels run on; called once at app startup."""
    global _app_loop
    _app_loop = loop


def _channel_loop() -> asyncio.AbstractEventLoop | None:
    try:
        return asyncio.get_running_loop()
    except RuntimeError:
        return _app_loop


def channel_task_running(hub_install_id: str) -> bool:
    task = _channel_tasks.get(hub_install_id)
    return task is not None and not task.done()


def start_node_channel(hub_install_id: str, hub_base_url: str) -> bool:
    """Start the node channel to one hub, once. Returns False when already running."""
    if channel_task_running(hub_install_id):
        return False
    channel = NodeChannel(hub_base_url, hub_install_id)
    task = asyncio.get_running_loop().create_task(channel.run_forever())
    _channel_tasks[hub_install_id] = task
    _channels[hub_install_id] = channel

    def _forget(_task: asyncio.Task) -> None:
        _channel_tasks.pop(hub_install_id, None)
        _channels.pop(hub_install_id, None)

    task.add_done_callback(_forget)
    return True


def stop_node_channel(hub_install_id: str) -> bool:
    """Stop the node channel to one hub, killing any in-flight runs.

    Returns False when no channel was running. The stop is graceful first
    (the channel's own stop event ends its reconnect loop), then the task
    is cancelled so a run in progress does not linger.
    """
    channel = _channels.pop(hub_install_id, None)
    task = _channel_tasks.pop(hub_install_id, None)
    if channel is None and task is None:
        return False
    if channel is not None:
        channel.stop()
    if task is not None and not task.done():
        task.cancel()
    return True


def ensure_node_channels_started() -> list[str]:
    """Start this node's channel to every paired hub, when the switch is on.

    This is the autostart: app startup, the executor switch turning on,
    and a new pairing all call it, so the channel no longer needs the
    manual ``POST /channel/start``. Hubs already connected are skipped.
    Callable from sync endpoints too: the channel task is scheduled on
    the app loop recorded at startup when there is no running loop here.
    Returns the hub install ids whose channels were started by this call.
    Never raises: a hub that cannot be started now is retried by the next call.
    """
    try:
        if not get_executor_enabled():
            return []
        hubs = grants_db.list_paired_hubs()
    except Exception:
        return []
    loop = _channel_loop()
    if loop is None:
        return []
    started = []
    for hub in hubs:
        if hub.get("revoked_at") is not None:
            continue
        hub_install_id = hub.get("hub_install_id")
        base_url = hub.get("base_url")
        if not hub_install_id or not base_url:
            continue
        if channel_task_running(hub_install_id):
            continue
        try:
            running_loop = asyncio.get_running_loop()
        except RuntimeError:
            running_loop = None
        if running_loop is loop:
            if start_node_channel(hub_install_id, base_url):
                started.append(hub_install_id)
        else:
            # From another thread: schedule the start on the app loop.
            def _start(
                _hub_install_id: str = hub_install_id,
                _base_url: str = base_url,
            ) -> None:
                start_node_channel(_hub_install_id, _base_url)

            try:
                loop.call_soon_threadsafe(_start)
            except RuntimeError:
                continue
            started.append(hub_install_id)
    return started
