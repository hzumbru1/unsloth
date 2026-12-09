# SPDX-License-Identifier: AGPL-3.0-only
# Copyright 2026-present the Unsloth AI Inc. team. All rights reserved. See /studio/LICENSE.AGPL-3.0

"""The authenticated executor channel: node-initiated WebSocket, hub to node.

Transport decision (2026-12-08, design doc): WebSocket, not long-poll — the
hub must push ``tool_request`` frames to the node, and long-poll would emulate
push with held requests and the same auth machinery. One node, one hub, one
connection. The node opens the connection outbound (nodes may sit behind NAT);
the hub never dials a node.

Every frame is JSON with a ``type``. The first frame a node sends is a signed
``hello``; the hub verifies it against the public key pinned at pairing and
only then registers the connection. Heartbeats keep the node fresh; the
60-minute staleness window in target resolution stays as a fallback.

Frame types:
  node -> hub: ``hello``, ``heartbeat``, ``capabilities``, ``tool_ack``,
    ``tool_reject``, ``tool_progress``, ``tool_result``
  hub -> node: ``hello_ack``, ``heartbeat_ack``, ``tool_request``,
    ``tool_cancel``, ``error``

A node that cannot run a tool answers ``tool_reject`` with a reason; a node
that runs one streams ``tool_progress`` chunks while it runs and answers
terminally with ``tool_result``. The terminal slice is what turns a request
into a run; nothing here executes anything.
"""

from __future__ import annotations

import asyncio
import base64
import binascii
import json
import random
import time
import uuid
from dataclasses import dataclass, field

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from core.executor import grants_db
from core.executor.capabilities import EXECUTOR_PROTOCOL_VERSION
from core.executor.targets import MAX_STATUS_SKEW_MS

# The node sends a heartbeat this often; the hub closes a channel that misses
# three in a row. Heartbeats are the primary liveness signal; the resolver's
# 60-minute staleness window is the fallback.
HEARTBEAT_INTERVAL_S = 30.0
HEARTBEAT_MISS_LIMIT = 3
HEARTBEAT_TIMEOUT_S = HEARTBEAT_INTERVAL_S * HEARTBEAT_MISS_LIMIT

# Reconnect backoff: 1 s doubling to a 30 s cap, with jitter. A version
# mismatch is fatal and never retries.
RECONNECT_BASE_DELAY_S = 1.0
RECONNECT_MAX_DELAY_S = 30.0

# A hello nonce is good for the same window the hub accepts timestamps in.
NONCE_TTL_MS = MAX_STATUS_SKEW_MS

# A tool request that is not acknowledged within this long is failed by the hub.
TOOL_ACK_TIMEOUT_S = 10.0

NODE_FRAME_TYPES = frozenset(
    {
        "hello",
        "heartbeat",
        "capabilities",
        "tool_ack",
        "tool_reject",
        "tool_progress",
        "tool_result",
    }
)
HUB_FRAME_TYPES = frozenset(
    {"hello_ack", "heartbeat_ack", "tool_request", "tool_cancel", "error"}
)
# File transfer frames (see core.executor.files / transfers): the chunk
# frame flows both ways — hub to node on upload, node to hub on download —
# so the transfer types live in their own set and validate against the
# union of all three.
FILE_FRAME_TYPES = frozenset(
    {
        "file_upload_start",
        "file_upload_ready",
        "file_upload_finish",
        "file_download_start",
        "file_download_ready",
        "file_chunk",
        "file_chunk_ack",
        "file_chunk_error",
        "file_complete",
        "file_reject",
        "file_cancel",
    }
)

# Close codes the hub uses when it refuses a channel (1008: policy violation).
CLOSE_UNSUPPORTED_VERSION = 1008
CLOSE_UNAUTHORIZED = 1008


def _now_ms() -> int:
    return int(time.time() * 1000)


def backoff_delay_s(attempt: int, rng: random.Random | None = None) -> float:
    """Reconnect delay for *attempt* (0-based): 1, 2, 4, 8, 16, 30, 30, ...

    Jittered by up to 20% so two nodes that drop together do not reconnect in
    lockstep. Pure, so tests can pin the sequence.
    """
    delay = min(
        RECONNECT_BASE_DELAY_S * (2 ** max(0, attempt)),
        RECONNECT_MAX_DELAY_S,
    )
    jitter = (rng or random).uniform(0.0, 0.2 * delay)
    return delay + jitter


def heartbeat_is_live(last_heartbeat_ms: int | None, now_ms: int) -> bool:
    """True when a heartbeat arrived within the miss window."""
    if last_heartbeat_ms is None:
        return False
    return int(now_ms) - int(last_heartbeat_ms) <= int(HEARTBEAT_TIMEOUT_S * 1000)


def hello_payload_bytes(
    install_id: str,
    version: str,
    timestamp_ms: int,
    nonce: str,
    capabilities: dict | None,
) -> bytes:
    """The canonical bytes a node signs for its hello; the hub rebuilds them
    byte-for-byte before verifying, so field order and spacing cannot drift."""
    payload = {
        "install_id": install_id,
        "version": version,
        "timestamp_ms": int(timestamp_ms),
        "nonce": nonce,
        "capabilities": capabilities,
    }
    return json.dumps(payload, sort_keys = True, separators = (",", ":")).encode("utf-8")


def build_hello(identity, capabilities: dict | None, now_ms: int | None = None) -> dict:
    """Sign a hello with the node's private key.

    This is the first production caller of ``NodeIdentity.sign()``. The
    signature covers the canonical payload; the hub verifies it against the
    key pinned at pairing before the channel is registered.
    """
    timestamp_ms = int(now_ms) if now_ms is not None else _now_ms()
    nonce = uuid.uuid4().hex
    signed = hello_payload_bytes(
        identity.install_id,
        str(EXECUTOR_PROTOCOL_VERSION),
        timestamp_ms,
        nonce,
        capabilities,
    )
    signature = base64.b64encode(identity.sign(signed)).decode("ascii")
    return {
        "type": "hello",
        "install_id": identity.install_id,
        "version": str(EXECUTOR_PROTOCOL_VERSION),
        "timestamp_ms": timestamp_ms,
        "nonce": nonce,
        "capabilities": capabilities,
        "signature": signature,
    }


def verify_hello_signature(
    public_key_b64: str, hello: dict, signature_b64: str
) -> bool:
    """True only when *signature_b64* is a valid Ed25519 signature of the
    canonical hello payload under the pinned public key."""
    try:
        public_key = Ed25519PublicKey.from_public_bytes(
            base64.b64decode(public_key_b64, validate = True)
        )
        signature = base64.b64decode(signature_b64, validate = True)
        signed = hello_payload_bytes(
            hello["install_id"],
            hello["version"],
            hello["timestamp_ms"],
            hello["nonce"],
            hello.get("capabilities"),
        )
        public_key.verify(signature, signed)
    except (binascii.Error, ValueError, InvalidSignature, KeyError, TypeError):
        return False
    return True


@dataclass(frozen = True)
class HelloRefusal:
    """Why a hello was refused; ``reason`` is what the hub reports."""

    reason: str
    detail: str


def check_hello(
    hello: dict, now_ms: int
) -> tuple[dict | None, HelloRefusal | None]:
    """Validate a hello frame against the grant store.

    Returns ``(node, None)`` when the node may connect, or ``(None, refusal)``
    with the reason. Checks, in order: the node is known, its grant is live,
    its executor switch is on, the protocol version matches, the timestamp is
    fresh, the signature is valid under the pinned key, and the nonce has not
    been used before. The nonce is claimed only after every other check
    passes, so a refused hello does not burn a nonce.
    """
    if not isinstance(hello, dict) or hello.get("type") != "hello":
        return None, HelloRefusal("bad_hello", "The first frame must be a hello.")
    install_id = hello.get("install_id")
    if not isinstance(install_id, str) or not install_id:
        return None, HelloRefusal("bad_hello", "The hello has no install id.")
    nodes = grants_db.list_paired_nodes()
    node = next(
        (n for n in nodes if n["node_install_id"] == install_id), None
    )
    if node is None:
        return None, HelloRefusal("unknown", "This node is not paired with the hub.")
    if node.get("revoked_at") is not None:
        return None, HelloRefusal("revoked", "This node's grant is revoked.")
    if not node.get("executor_enabled"):
        return None, HelloRefusal(
            "disabled", "This node's executor switch is off."
        )
    if str(hello.get("version")) != str(EXECUTOR_PROTOCOL_VERSION):
        return None, HelloRefusal(
            "unsupported_protocol_version",
            f"The hub speaks protocol version {EXECUTOR_PROTOCOL_VERSION}.",
        )
    timestamp_ms = hello.get("timestamp_ms")
    if not isinstance(timestamp_ms, int) or abs(now_ms - timestamp_ms) > MAX_STATUS_SKEW_MS:
        return None, HelloRefusal("stale", "The hello timestamp is too old.")
    nonce = hello.get("nonce")
    if not isinstance(nonce, str) or not nonce:
        return None, HelloRefusal("bad_hello", "The hello has no nonce.")
    signature = hello.get("signature")
    if not isinstance(signature, str) or not signature:
        return None, HelloRefusal("bad_hello", "The hello has no signature.")
    if not verify_hello_signature(node["public_key"], hello, signature):
        return None, HelloRefusal(
            "bad_signature", "The hello signature does not match the pinned key."
        )
    if not grants_db.record_channel_nonce(nonce, install_id, now_ms, NONCE_TTL_MS):
        return None, HelloRefusal("replay", "This hello was already used.")
    return node, None


def validate_frame(frame: object) -> tuple[str | None, str | None]:
    """Check one decoded frame; returns ``(type, error)`` with at most one set.

    A bad frame gets an ``error`` reply, never a dropped channel: one malformed
    message must not kill a live node connection.
    """
    if not isinstance(frame, dict):
        return None, "Frame must be a JSON object."
    frame_type = frame.get("type")
    if not isinstance(frame_type, str) or not frame_type:
        return None, "Frame has no type."
    if frame_type not in NODE_FRAME_TYPES and frame_type not in HUB_FRAME_TYPES and frame_type not in FILE_FRAME_TYPES:
        return None, f"Unknown frame type: {frame_type}."
    return frame_type, None


def file_upload_start_frame(
    *,
    transfer_id: str,
    chat_id: str,
    path: str,
    total_size: int,
    total_sha256: str,
    chunk_size: int,
    chunk_hashes: list[str],
    deadline_ms: int,
    working_folder: str | None = None,
    approved: bool = False,
) -> dict:
    """Offer one file to the node: the manifest travels first, so the node
    can answer with how much of it it already has (resume) before any
    chunk is sent. ``approved`` is the chat's explicit Allow for this
    transfer id: under the restricted tier an upload is a write, so it
    runs only when it is true, and the node re-checks the tier itself."""
    return {
        "type": "file_upload_start",
        "transfer_id": transfer_id,
        "chat_id": chat_id,
        "path": path,
        "total_size": int(total_size),
        "total_sha256": total_sha256,
        "chunk_size": int(chunk_size),
        "chunk_hashes": list(chunk_hashes),
        "deadline_ms": int(deadline_ms),
        "working_folder": working_folder,
        "approved": bool(approved),
    }


def file_download_start_frame(
    *,
    transfer_id: str,
    chat_id: str,
    path: str,
    deadline_ms: int,
    working_folder: str | None = None,
    approved: bool = False,
) -> dict:
    """Ask the node for one file: the node answers with the manifest
    (size, whole-file hash, chunk hashes) or a rejection."""
    return {
        "type": "file_download_start",
        "transfer_id": transfer_id,
        "chat_id": chat_id,
        "path": path,
        "deadline_ms": int(deadline_ms),
        "working_folder": working_folder,
        "approved": bool(approved),
    }


def file_chunk_frame(
    *, transfer_id: str, index: int, data_b64: str, sha256: str
) -> dict:
    """One chunk of a file, base64 in JSON: the receiver verifies the hash
    before accepting it, and answers ``file_chunk_ack`` or
    ``file_chunk_error``."""
    return {
        "type": "file_chunk",
        "transfer_id": transfer_id,
        "index": int(index),
        "data": data_b64,
        "sha256": sha256,
    }


def tool_request_envelope(
    *,
    request_id: str,
    chat_id: str,
    tool: str,
    args: dict | None = None,
    deadline_ms: int,
    working_folder: str | None = None,
    approved: bool = False,
) -> dict:
    """One tool call, hub to node.

    ``approved`` carries the chat's explicit Allow for this request id:
    a destructive call runs only when it is true, and the node re-checks
    destructiveness itself rather than trusting the hub's word for it.
    A repeated request id is acknowledged but not re-processed.
    """
    return {
        "type": "tool_request",
        "request_id": request_id,
        "chat_id": chat_id,
        "tool": tool,
        "args": args or {},
        "deadline_ms": int(deadline_ms),
        "working_folder": working_folder,
        "approved": bool(approved),
    }


@dataclass
class ChannelConnection:
    """One live node channel on the hub: the socket plus what it advertised."""

    node_install_id: str
    display_name: str | None
    capabilities: dict | None
    version: str | None
    connected_at_ms: int
    last_heartbeat_ms: int | None = None
    websocket: object = field(default = None, repr = False)
    pending: dict[str, asyncio.Future] = field(default_factory = dict, repr = False)
    acked_request_ids: set[str] = field(default_factory = set, repr = False)
    # Live output callbacks per in-flight request id; a ``tool_progress``
    # frame for an id with no callback is dropped, never queued.
    progress: dict = field(default_factory = dict, repr = False)
    # The event loop the channel was registered on; the synchronous dispatch
    # wrapper drives its coroutine on this loop from a tool worker thread.
    loop: object = field(default = None, repr = False)
    # Runs currently dispatched to this node and awaiting a terminal answer.
    # The hub's per-node ceiling (``max_concurrent_runs`` on the grant row)
    # is enforced against this count at dispatch time.
    active_runs: int = 0
    # Runs in flight per chat, for the per-chat fairness cap: one chat may
    # not take every slot on the node. Enforced against this count at
    # dispatch time, next to the per-node ceiling above.
    active_by_chat: dict[str, int] = field(default_factory = dict, repr = False)
    # File transfers in flight, by transfer id. A transfer holds a run
    # slot exactly like a terminal run (see ``core.executor.transfers``):
    # the hub's ceiling and per-chat cap count it, and the websocket loop
    # routes its frames here through ``route_transfer_frame``.
    transfers: dict = field(default_factory = dict, repr = False)

    def is_live(self, now_ms: int) -> bool:
        return heartbeat_is_live(self.last_heartbeat_ms, now_ms)


class ChannelRegistry:
    """The hub's in-memory map of live node channels, keyed by install id.

    In-memory by design: a hub restart drops every channel, nodes reconnect
    with fresh hellos, and the grant store (not this registry) is the source
    of truth for who may connect. ``last_seen`` in the grant store is still
    updated from heartbeats, so target resolution keeps working across a
    restart.
    """

    def __init__(self) -> None:
        self._connections: dict[str, ChannelConnection] = {}

    def register(self, connection: ChannelConnection) -> None:
        """Register a channel, closing any previous one for the same node.

        A node reconnecting replaces its old socket; the old one is abandoned
        and its pending requests fail rather than being answered twice.
        """
        old = self._connections.get(connection.node_install_id)
        if old is not None and old.websocket is not None:
            for future in old.pending.values():
                if not future.done():
                    future.set_exception(
                        ConnectionError("Channel replaced by a new connection.")
                    )
        self._connections[connection.node_install_id] = connection

    def unregister(self, node_install_id: str, websocket: object | None = None) -> None:
        """Drop a channel, but only when it is still the registered one."""
        current = self._connections.get(node_install_id)
        if current is None:
            return
        if websocket is not None and current.websocket is not websocket:
            return
        for future in current.pending.values():
            if not future.done():
                future.set_exception(ConnectionError("Channel closed."))
        del self._connections[node_install_id]

    def get(self, node_install_id: str) -> ChannelConnection | None:
        return self._connections.get(node_install_id)

    def is_connected(self, node_install_id: str) -> bool:
        return node_install_id in self._connections

    def connected_ids(self) -> list[str]:
        return sorted(self._connections)


# One registry per process; the routes module owns it and tests replace it.
registry = ChannelRegistry()
