# SPDX-License-Identifier: AGPL-3.0-only
# Copyright 2026-present the Unsloth AI Inc. team. All rights reserved. See /studio/LICENSE.AGPL-3.0

"""The node side of the executor channel: dial the hub, stay connected.

The node initiates everything outbound — a machine behind NAT never needs an
inbound port. On connect it sends a signed ``hello`` (the first production
caller of ``NodeIdentity.sign()``), then heartbeats every 30 s and answers
tool requests. No tool runs on a node yet: every ``tool_request`` is
acknowledged and then rejected with ``not_implemented``, visibly, so the hub
never mistakes this slice for execution. The terminal slice replaces that
rejection with a real run.

``websockets`` is imported lazily, the way the realtime-speech path does it,
so a Studio install without it still starts; only the channel needs it.
"""

from __future__ import annotations

import asyncio
import json
import time
from urllib.parse import urlparse, urlunparse

from core.executor import grants_db
from core.executor.capabilities import EXECUTOR_PROTOCOL_VERSION, node_capabilities
from core.executor.channel import (
    HEARTBEAT_INTERVAL_S,
    backoff_delay_s,
    build_hello,
    validate_frame,
)
from core.executor.identity import node_identity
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

    def stop(self) -> None:
        self._stop.set()

    def _now_ms(self) -> int:
        return int(time.time() * 1000)

    async def _send(self, websocket, frame: dict) -> None:
        await websocket.send(json.dumps(frame))

    async def _handle_tool_request(self, websocket, frame: dict) -> None:
        """Acknowledge receipt, then reject: no tool runs on a node yet.

        The rejection is the honest answer for this slice. A repeated request
        id is acknowledged but not re-processed.
        """
        request_id = frame.get("request_id")
        if not isinstance(request_id, str) or not request_id:
            await self._send(
                websocket,
                {"type": "error", "detail": "tool_request has no request_id."},
            )
            return
        await self._send(
            websocket, {"type": "tool_ack", "request_id": request_id}
        )
        if request_id in self._seen_request_ids:
            return
        self._seen_request_ids.add(request_id)
        deadline_ms = frame.get("deadline_ms")
        if isinstance(deadline_ms, int) and deadline_ms < self._now_ms():
            reason = "expired"
        else:
            reason = "not_implemented"
        await self._send(
            websocket,
            {"type": "tool_reject", "request_id": request_id, "reason": reason},
        )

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
                self._seen_request_ids.discard(request_id)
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
        hello = build_hello(identity, node_capabilities())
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

    def _forget(_task: asyncio.Task) -> None:
        _channel_tasks.pop(hub_install_id, None)

    task.add_done_callback(_forget)
    return True
