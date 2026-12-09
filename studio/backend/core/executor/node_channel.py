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
"""

from __future__ import annotations

import asyncio
import json
import threading
import time
from urllib.parse import urlparse, urlunparse

from core.executor import audit, grants_db
from core.executor.capabilities import EXECUTOR_PROTOCOL_VERSION, node_capabilities
from core.executor.channel import (
    HEARTBEAT_INTERVAL_S,
    backoff_delay_s,
    build_hello,
    validate_frame,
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
    ) -> None:
        """Run one accepted terminal request and answer with tool_result.

        Output streams as tool_progress frames while the command runs. The
        run ends terminally: a result for a finished command, a rejection
        only when the run itself could not start. A cancel kills the
        process group and answers as a cancelled result, not a rejection.
        A channel that drops mid-run cancels this task; the process group
        is killed through the event and no answer is attempted on the dead
        socket.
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
            try:
                result = await run_task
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

    async def _handle_tool_request(self, websocket, frame: dict) -> None:
        """Acknowledge receipt, guard the request, then run it.

        Guards, in order: the tool is one this node runs, the deadline has
        not passed, the working folder resolves inside an allowed root, the
        command is not blocklisted, the grant's tier allows the command's
        classes, the command stays inside the working folder's jail, and
        the node is under its run ceiling; a destructive command carries an
        approval bound to this request id. Any guard failure is a visible
        ``tool_reject`` with a reason; nothing runs. A repeated request id
        is acknowledged but not re-processed.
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
        try:
            check_command_confined(command, working_folder)
        except JailEscapeError as exc:
            await self._reject(websocket, request_id, "jail_escape", str(exc), chat_id = chat_id)
            return
        node_limit = get_node_max_concurrent_runs()
        if len(self._running) >= node_limit:
            await self._reject(
                websocket,
                request_id,
                "node_busy",
                f"This node is already running {len(self._running)} command(s) "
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
            )
        )
        self._running[request_id] = run_task

    async def _handle_frame(self, websocket, frame: dict) -> bool:
        """Handle one hub frame. Returns False when the connection must close."""
        frame_type, error = validate_frame(frame)
        if error is not None:
            await self._send(websocket, {"type": "error", "detail": error})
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
        # ceiling the node itself enforces; the hub cannot raise it.
        self._own_install_id = identity.install_id
        from core.executor.tiers import get_node_tier

        capabilities = node_capabilities()
        capabilities["tier"] = get_node_tier(self.hub_install_id)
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
