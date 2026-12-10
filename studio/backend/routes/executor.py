# SPDX-License-Identifier: AGPL-3.0-only
# Copyright 2026-present the Unsloth AI Inc. team. All rights reserved. See /studio/LICENSE.AGPL-3.0

"""Executor install surfaces: this installation's role, identity and paired grants.

The hub side issues a one-time code, lists the nodes that redeemed it, and can
revoke one. The node side redeems a hub-issued code outbound, after verifying the
hub's health identity, and records the resulting grant locally. The private key
never leaves this machine and is never part of a response.
"""

from __future__ import annotations

import asyncio
import base64
import binascii
import hashlib
import os
import re
import socket
import tempfile
import time
from pathlib import Path
from typing import Literal

import httpx
from fastapi import APIRouter, Depends, File, Form, HTTPException, Query, UploadFile, WebSocket, WebSocketDisconnect
from fastapi.responses import StreamingResponse
from pydantic import BaseModel, Field
from starlette.background import BackgroundTask

from auth import policy
from auth.authentication import get_current_subject, require_ui_session
from core.executor import audit, grants_db, runs
from core.executor import transfers as executor_transfers
from core.executor.capabilities import EXECUTOR_PROTOCOL_VERSION, node_capabilities
from core.executor.channel import (
    FILE_FRAME_TYPES,
    HEARTBEAT_TIMEOUT_S,
    ChannelConnection,
    check_hello,
    registry,
    validate_frame,
)
from core.executor.dispatch import (
    ACTOR_OWNER,
    ChatBusyError,
    dispatch_tool_request,
)
from core.executor.files import (
    TRANSFER_CHUNK_SIZE,
    sha256_hex,
)
from core.executor.limits import (
    RateLimitError,
    validate_chat_requests_per_minute,
    validate_max_runs_per_chat,
)
from core.executor.node_channel import (
    channel_task_running,
    ensure_node_channels_started,
    start_node_channel,
    stop_node_channel,
)
from core.executor.tiers import (
    TIERS,
    get_node_max_concurrent_runs,
    get_node_max_transfer_bytes,
    get_node_tier,
    set_node_max_concurrent_runs,
    set_node_max_transfer_bytes,
    set_node_tier,
    validate_max_concurrent_runs,
    validate_max_transfer_bytes,
    validate_tier,
)
from core.executor.hub_verify import (
    HubIdentity,
    InvalidHubUrl,
    normalize_base_url,
    verify_hub,
)
from core.executor.identity import NodeIdentity, node_identity
from core.executor.targets import (
    MAX_STATUS_SKEW_MS,
    resolve_executor_target,
    status_payload_bytes,
    verify_node_status_signature,
)
from utils.executor_enabled import get_executor_enabled, set_executor_enabled
from utils.install_role import get_install_role, set_install_role

router = APIRouter()

_PAIRING_CODE_TTL_MS = 600_000
_HUB_TIMEOUT_S = 8.0
_INSTALL_ID_RE = re.compile(r"^[0-9a-f]{64}$")
_PUBLIC_KEY_BYTES = 32
_MAX_DISPLAY_NAME = 120
_MAX_VERSION = 64
_MAX_CAPABILITIES = 32


class RoleResponse(BaseModel):
    role: str


class EnabledResponse(BaseModel):
    enabled: bool


class EnabledPayload(BaseModel):
    enabled: bool


class IdentityResponse(BaseModel):
    install_id: str
    public_key: str
    role: str


class RolePayload(BaseModel):
    role: Literal["main", "node"]


class PairingCodeResponse(BaseModel):
    code: str
    expiresAt: int


class PairPayload(BaseModel):
    code: str = Field(..., min_length = 1, max_length = 512)
    install_id: str = Field(..., max_length = 64)
    public_key: str = Field(..., max_length = 64)
    display_name: str = Field(default = "", max_length = _MAX_DISPLAY_NAME)
    # What the node advertises about itself; the hub records it with the grant.
    capabilities: dict | None = None
    version: str | None = Field(default = None, max_length = _MAX_VERSION)
    executor_enabled: bool = False


class PairResponse(BaseModel):
    hubInstallId: str
    hubPublicKey: str


class NodeStatusPayload(BaseModel):
    capabilities: dict | None = None
    version: str | None = Field(default = None, max_length = _MAX_VERSION)
    executor_enabled: bool = False
    timestamp_ms: int
    signature: str = Field(..., min_length = 1, max_length = 512)


class StatusRefreshResponse(BaseModel):
    pushed: int
    failed: int


class GrantPayload(BaseModel):
    baseUrl: str = Field(..., min_length = 1, max_length = 2048)
    code: str = Field(..., min_length = 1, max_length = 512)


class ToolRequestPayload(BaseModel):
    chat_id: str = Field(..., min_length = 1, max_length = 256)
    tool: str = Field(..., min_length = 1, max_length = 128)
    args: dict | None = None
    deadline_ms: int
    working_folder: str | None = Field(default = None, max_length = 4096)
    # The chat's explicit Allow for this request: a destructive call runs
    # only when it is true, and the node re-checks destructiveness itself.
    approved: bool = False


class ChannelStartPayload(BaseModel):
    hub_install_id: str | None = None


class TierPayload(BaseModel):
    tier: str


class TierResponse(BaseModel):
    hub_install_id: str
    tier: str


class NodeLimitsPayload(BaseModel):
    max_concurrent_runs: int | None = None
    # Per-chat fairness limits, optional so one call can change the node
    # ceiling, the per-chat cap, the per-chat rate, or any combination.
    # A missing field leaves that limit as it is.
    max_runs_per_chat: int | None = None
    chat_requests_per_minute: int | None = None
    # The hub's cap on a single file moved to or from this node, in bytes.
    max_transfer_bytes: int | None = None


class NodeLimitsResponse(BaseModel):
    node_install_id: str
    max_concurrent_runs: int
    max_runs_per_chat: int
    chat_requests_per_minute: int
    max_transfer_bytes: int


class AuditEntry(BaseModel):
    id: int
    ts_ms: int
    event: str
    node_install_id: str | None = None
    chat_id: str | None = None
    request_id: str | None = None
    actor: str | None = None
    outcome: str | None = None
    reason: str | None = None
    detail: str | None = None


class AuditResponse(BaseModel):
    entries: list[AuditEntry]
    count: int


class LocalLimitsPayload(BaseModel):
    max_concurrent_runs: int | None = None
    # This node's own cap on a single transferred file, in bytes.
    max_transfer_bytes: int | None = None


class LocalLimitsResponse(BaseModel):
    max_concurrent_runs: int
    max_transfer_bytes: int


class SandboxPayload(BaseModel):
    sandbox_level: str


class SandboxResponse(BaseModel):
    sandbox_level: str
    # The OS sandbox this node can actually provide, as the hub sees it:
    # backend, availability, reason, and the level that applies.
    sandbox: dict


class NodeFoldersPayload(BaseModel):
    allowed_roots: list[str] = Field(..., max_length = 64)
    default_folder: str = Field(..., max_length = 4096)


class NodeFoldersResponse(BaseModel):
    allowed_roots: list[str]
    default_folder: str
    # False when nothing is stored and the defaults (the home folder)
    # are in effect, so the panel can say so.
    configured: bool


class FileTransferResponse(BaseModel):
    transfer_id: str
    status: str
    direction: str
    path: str
    size: int | None = None
    sha256: str | None = None


class TransferStatusResponse(BaseModel):
    transfer_id: str
    node_install_id: str | None = None
    chat_id: str | None = None
    direction: str | None = None
    path: str | None = None
    total_size: int | None = None
    transferred_bytes: int | None = None
    status: str
    reason: str | None = None
    sha256: str | None = None
    updated_ms: int | None = None


class FileDownloadPayload(BaseModel):
    chat_id: str = Field(..., min_length = 1, max_length = 256)
    path: str = Field(..., min_length = 1, max_length = 4096)
    transfer_id: str | None = None
    working_folder: str | None = Field(default = None, max_length = 4096)
    approved: bool = False


class TransferCancelResponse(BaseModel):
    cancelled: bool


class ExecutorRunResponse(BaseModel):
    """One durable executor run.

    ``output`` is the streamed output recorded so far. The list endpoint
    returns a preview of it (see ``output_preview``); the single-run
    endpoint returns the whole stored output. ``output_chars`` is always
    the full stored length.
    """

    request_id: str
    chat_id: str | None = None
    node_install_id: str | None = None
    tool: str | None = None
    command: str | None = None
    working_folder: str | None = None
    approved: bool = False
    status: str
    reason: str | None = None
    output: str = ""
    output_chars: int = 0
    output_preview: bool = False
    exit_code: int | None = None
    duration_ms: int | None = None
    truncated: bool = False
    sandbox_level: str | None = None
    sandbox_backend: str | None = None
    os_isolated: bool | None = None
    created_at: int | None = None
    updated_at: int | None = None
    completed_at: int | None = None


class ExecutorRunsResponse(BaseModel):
    runs: list[ExecutorRunResponse]
    count: int


class RevokedResponse(BaseModel):
    revoked: bool


def _now_ms() -> int:
    return int(time.time() * 1000)


def _is_install_id(value: str) -> bool:
    return isinstance(value, str) and bool(_INSTALL_ID_RE.fullmatch(value))


def _is_public_key(value: str) -> bool:
    """A node/hub key is base64 of a raw 32-byte Ed25519 public key."""
    if not isinstance(value, str):
        return False
    try:
        return len(base64.b64decode(value, validate = True)) == _PUBLIC_KEY_BYTES
    except (binascii.Error, ValueError):
        return False


def require_owner(current_subject: str = Depends(get_current_subject)) -> str:
    """Run after authentication and admit only the installation owner.

    Pairing codes and grants are installation-wide authority, so a managed account
    must not issue one even when its own permissions would allow the action.
    """
    if not policy.full_access_permitted():
        raise HTTPException(
            status_code = 403, detail = "Only the installation owner can do this"
        )
    return current_subject


def _node_display_name() -> str:
    """The name this node sends to a hub; the hostname is enough for the grant list."""
    name = (socket.gethostname() or "").strip()
    return name[:_MAX_DISPLAY_NAME] or "Studio node"


def _pair_with_hub(base_url: str, code: str, identity: NodeIdentity) -> HubIdentity:
    """Redeem *code* at an already-verified hub and return the hub's identity.

    This is the outbound pairing call; the code travels only over this connection
    and is never logged. A 400 means the hub refused the code; anything else that
    is not a valid identity response is treated as an unusable hub. The node
    advertises its capabilities, protocol version and executor switch with the
    pairing, so the hub's grant record is fresh from the first check-in.
    """
    try:
        response = httpx.post(
            f"{normalize_base_url(base_url)}/api/executor/pair",
            json = {
                "code": code,
                "install_id": identity.install_id,
                "public_key": identity.public_key_b64,
                "display_name": _node_display_name(),
                "capabilities": node_capabilities(),
                "version": str(EXECUTOR_PROTOCOL_VERSION),
                "executor_enabled": get_executor_enabled(),
            },
            timeout = _HUB_TIMEOUT_S,
            follow_redirects = False,
            trust_env = False,
        )
    except httpx.TimeoutException as exc:
        raise HTTPException(
            status_code = 502, detail = "The hub did not respond in time."
        ) from exc
    except httpx.HTTPError as exc:
        raise HTTPException(
            status_code = 502, detail = "The hub could not be reached."
        ) from exc
    except (UnicodeError, ValueError, httpx.InvalidURL) as exc:
        raise HTTPException(status_code = 502, detail = "The hub URL is invalid.") from exc

    if response.status_code == 400:
        raise HTTPException(status_code = 400, detail = "The hub refused the pairing code.")
    if response.status_code != 200:
        raise HTTPException(
            status_code = 502, detail = "The hub did not accept the pairing request."
        )

    try:
        payload = response.json()
    except ValueError as exc:
        raise HTTPException(
            status_code = 502, detail = "The hub returned an invalid pairing response."
        ) from exc

    if not isinstance(payload, dict):
        raise HTTPException(
            status_code = 502, detail = "The hub returned an invalid pairing response."
        )

    hub_install_id = payload.get("hubInstallId")
    hub_public_key = payload.get("hubPublicKey")
    if not _is_install_id(hub_install_id) or not _is_public_key(hub_public_key):
        raise HTTPException(
            status_code = 502, detail = "The hub returned an invalid pairing response."
        )
    return HubIdentity(install_id = hub_install_id, public_key_b64 = hub_public_key)


@router.get("/role", response_model = RoleResponse)
def read_role(_current_subject: str = Depends(get_current_subject)):
    """This installation's role; ``main`` when it has never been set."""

    return {"role": get_install_role()}


@router.put("/role", response_model = RoleResponse)
def update_role(
    payload: RolePayload,
    _current_subject: str = Depends(require_owner),
    _ui_session: None = Depends(require_ui_session),
):
    """Set this installation's role; the store writes it atomically and privately."""

    try:
        role = set_install_role(payload.role)
    except ValueError as exc:
        raise HTTPException(status_code = 400, detail = str(exc)) from exc
    return {"role": role}


def _push_node_status(identity: NodeIdentity) -> tuple[int, int]:
    """Push this node's signed status to every hub it is paired with.

    Best effort by design: a hub that is down must not block the local switch
    that triggered the push, and the next check-in refreshes it. Returns
    (pushed, failed) counts for the refresh endpoint to report. Each hub
    gets its own tier in the capabilities, so the hub records the ceiling
    this node enforces for that grant.
    """
    base_capabilities = node_capabilities()
    pushed = 0
    failed = 0
    for hub in grants_db.list_paired_hubs():
        if hub.get("revoked_at") is not None:
            continue
        capabilities = {
            **base_capabilities,
            "tier": get_node_tier(hub["hub_install_id"]),
        }
        # The sandbox advertisement carries the effective level for this
        # grant's tier next to the tier, for the same reason.
        from core.executor.sandbox import node_sandbox_capability

        capabilities["sandbox"] = node_sandbox_capability(
            tier = capabilities["tier"]
        )
        payload = {
            "capabilities": capabilities,
            "version": str(EXECUTOR_PROTOCOL_VERSION),
            "executor_enabled": get_executor_enabled(),
            "timestamp_ms": _now_ms(),
        }
        signed = status_payload_bytes(
            identity.install_id,
            payload["timestamp_ms"],
            payload["capabilities"],
            payload["version"],
            payload["executor_enabled"],
        )
        body = {
            **payload,
            "signature": base64.b64encode(identity.sign(signed)).decode("ascii"),
        }
        try:
            response = httpx.post(
                f"{normalize_base_url(hub['base_url'])}/api/executor/nodes/{identity.install_id}/status",
                json = body,
                timeout = _HUB_TIMEOUT_S,
                follow_redirects = False,
                trust_env = False,
            )
            if response.status_code == 200:
                pushed += 1
            else:
                failed += 1
        except (httpx.HTTPError, ValueError):
            failed += 1
    return pushed, failed


def _advertised_tier(capabilities: dict | None) -> str | None:
    """The tier a node advertised in its capabilities, when it sent a valid one."""
    if not isinstance(capabilities, dict):
        return None
    tier = capabilities.get("tier")
    return tier if isinstance(tier, str) and tier in TIERS else None


def _transfer_spool_dir() -> Path:
    """Where the hub spools files in transit: under the executor share,
    so a transfer never holds a whole file in memory."""
    from utils.paths.storage_roots import studio_root

    path = studio_root() / "share" / "executor" / ".transfer-spool"
    path.mkdir(parents = True, exist_ok = True)
    return path


def _spool_path() -> Path:
    """One fresh spool file; the caller deletes it when the transfer ends."""
    descriptor, name = tempfile.mkstemp(
        dir = _transfer_spool_dir(), prefix = ".transfer-", suffix = ".bin"
    )
    os.close(descriptor)
    return Path(name)


async def _spool_upload(
    upload: UploadFile, *, cap_bytes: int
) -> tuple[Path, int, str, list[str]]:
    """Spool an uploaded file to disk, hashing as it streams.

    Returns ``(spool path, size, whole-file SHA-256, chunk hashes)``.
    The upload is refused with 413 as soon as it passes the hub's
    per-node transfer cap, so a huge file never fills the spool. The
    caller deletes the spool file when the transfer ends.
    """
    spool = _spool_path()
    hasher = hashlib.sha256()
    size = 0
    try:
        with spool.open("wb") as handle:
            while True:
                data = await upload.read(64 * 1024)
                if not data:
                    break
                size += len(data)
                if size > cap_bytes:
                    raise HTTPException(
                        status_code = 413,
                        detail = (
                            f"The file is over this node's transfer cap of "
                            f"{cap_bytes} bytes."
                        ),
                    )
                hasher.update(data)
                handle.write(data)
    except BaseException:
        try:
            spool.unlink()
        except OSError:
            pass
        raise
    # A second local pass over the spool slices the chunk hashes; the
    # upload stream itself cannot be trusted to deliver full blocks.
    hashes: list[str] = []
    with spool.open("rb") as handle:
        while True:
            data = handle.read(TRANSFER_CHUNK_SIZE)
            if not data:
                break
            hashes.append(sha256_hex(data))
    expected_chunks = (
        (size + TRANSFER_CHUNK_SIZE - 1) // TRANSFER_CHUNK_SIZE if size else 0
    )
    if len(hashes) != expected_chunks:
        try:
            spool.unlink()
        except OSError:
            pass
        raise HTTPException(status_code = 500, detail = "The spooled upload is inconsistent.")
    return spool, size, hasher.hexdigest(), hashes


def _transfer_http_error(exc: Exception) -> HTTPException:
    """A transfer failure as an HTTP error, with the named reason in the detail."""
    from core.executor.transfers import (
        TransferCancelledError,
        TransferFailedError,
        TransferRefusedError,
    )

    if isinstance(exc, TransferCancelledError):
        return HTTPException(status_code = 409, detail = "The transfer was cancelled.")
    if isinstance(exc, TransferRefusedError):
        return HTTPException(
            status_code = 409,
            detail = f"The transfer was refused ({exc.reason}): {exc.detail}",
        )
    if isinstance(exc, TransferFailedError):
        return HTTPException(
            status_code = 502,
            detail = f"The transfer failed ({exc.reason}): {exc.detail}",
        )
    return HTTPException(status_code = 502, detail = f"The transfer failed: {exc}")


@router.get("/enabled", response_model = EnabledResponse)
def read_enabled(_current_subject: str = Depends(get_current_subject)):
    """Whether this machine offers itself as an executor; off when never set."""

    return {"enabled": get_executor_enabled()}


@router.put("/enabled", response_model = EnabledResponse)
async def update_enabled(
    payload: EnabledPayload,
    _current_subject: str = Depends(require_owner),
    _ui_session: None = Depends(require_ui_session),
):
    """Set this machine's executor switch, off by default and separate from role.

    Turning the switch on or off checks the machine in with its paired hubs, so
    the hub's record of the node stays fresh; a hub that cannot be reached does
    not block the local change. Turning it on also starts the node channels to
    its paired hubs, and turning it off stops them (killing any in-flight
    runs); the channel no longer needs the manual ``POST /channel/start``.
    """
    try:
        enabled = set_executor_enabled(payload.enabled)
    except ValueError as exc:
        raise HTTPException(status_code = 400, detail = str(exc)) from exc
    if enabled:
        ensure_node_channels_started()
    else:
        from core.executor.node_channel import _channel_tasks

        for hub_install_id in list(_channel_tasks):
            stop_node_channel(hub_install_id)
    try:
        identity = node_identity()
    except RuntimeError:
        return {"enabled": enabled}
    _push_node_status(identity)
    return {"enabled": enabled}


@router.post("/status/refresh", response_model = StatusRefreshResponse)
def refresh_node_status(
    _current_subject: str = Depends(require_owner),
    _ui_session: None = Depends(require_ui_session),
):
    """Check this node in with its paired hubs, refreshing their last-seen time.

    Called when the executor panel loads, so a live node stays fresh without a
    channel. Hubs that cannot be reached are counted, not fatal.
    """
    try:
        identity = node_identity()
    except RuntimeError as exc:
        raise HTTPException(status_code = 500, detail = str(exc)) from exc
    pushed, failed = _push_node_status(identity)
    return {"pushed": pushed, "failed": failed}


@router.get("/identity", response_model = IdentityResponse)
def read_identity(_current_subject: str = Depends(get_current_subject)):
    """This installation's public identity; the private key never leaves the machine."""

    try:
        identity = node_identity()
    except RuntimeError as exc:
        raise HTTPException(status_code = 500, detail = str(exc)) from exc
    return {
        "install_id": identity.install_id,
        "public_key": identity.public_key_b64,
        "role": get_install_role(),
    }


@router.post("/pairing-codes", response_model = PairingCodeResponse)
def create_pairing_code(
    _current_subject: str = Depends(require_owner),
    _ui_session: None = Depends(require_ui_session),
):
    """Issue a single-use, ten-minute code another machine can redeem."""

    now = _now_ms()
    code = grants_db.issue_pairing_code(now, ttl_ms = _PAIRING_CODE_TTL_MS)
    return {"code": code, "expiresAt": now + _PAIRING_CODE_TTL_MS}


@router.post("/pair", response_model = PairResponse)
def pair(payload: PairPayload):
    """Redeem a pairing code. Unauthenticated: the one-time code is the credential.

    The response carries only the hub's public identity. A malformed node identity
    is a 422; a wrong, expired or already-used code is one generic 400 so a caller
    cannot tell those cases apart.
    """
    if not _is_install_id(payload.install_id) or not _is_public_key(payload.public_key):
        raise HTTPException(status_code = 422, detail = "Invalid node identity.")

    now = _now_ms()
    if not grants_db.redeem_pairing_code(payload.code, now):
        raise HTTPException(
            status_code = 400, detail = "The pairing code is invalid or expired."
        )

    try:
        hub = node_identity()
    except RuntimeError as exc:
        raise HTTPException(
            status_code = 500, detail = "This install's node identity is unavailable."
        ) from exc

    display_name = payload.display_name.strip()[:_MAX_DISPLAY_NAME] or "Studio node"
    if payload.capabilities is not None and (
        not isinstance(payload.capabilities, dict)
        or len(payload.capabilities) > _MAX_CAPABILITIES
    ):
        raise HTTPException(status_code = 422, detail = "Invalid node capabilities.")
    try:
        grants_db.record_paired_node(
            payload.install_id,
            payload.public_key,
            display_name,
            now,
            capabilities = payload.capabilities,
            version = payload.version,
            executor_enabled = payload.executor_enabled,
        )
    except grants_db.KeyConflictError as exc:
        raise HTTPException(status_code = 409, detail = str(exc)) from exc
    # The tier arrives in the advertised capabilities; the hub records what
    # the node sent and never invents one, so it cannot raise the ceiling.
    advertised = _advertised_tier(payload.capabilities)
    if advertised is not None:
        grants_db.set_paired_node_tier(payload.install_id, advertised)
    return {
        "hubInstallId": hub.install_id,
        "hubPublicKey": hub.public_key_b64,
    }


@router.get("/nodes")
def list_nodes(
    _current_subject: str = Depends(require_owner),
    _ui_session: None = Depends(require_ui_session),
):
    """Nodes paired with this hub, including revoked ones for the settings view.

    Each row carries the node's advertised tier and the hub's per-node run
    ceiling, so the panel can show both without another call."""

    return grants_db.list_paired_nodes()


@router.put("/nodes/{install_id}/limits", response_model = NodeLimitsResponse)
def update_node_limits(
    install_id: str,
    payload: NodeLimitsPayload,
    _current_subject: str = Depends(require_owner),
    _ui_session: None = Depends(require_ui_session),
):
    """Set the hub's limits for one node: the ceiling on simultaneous runs
    dispatched to it, the per-chat fairness limits on top, and the cap on
    a single file moved to or from it.

    Owner-only. ``max_concurrent_runs`` is 1–8, ``max_runs_per_chat`` 1–8,
    ``chat_requests_per_minute`` 1–600, ``max_transfer_bytes`` 1–1 GiB; a
    field left out is left as it is. These bound dispatch from this hub;
    they do not touch the node's own ceiling or cap, and they apply to
    the next dispatch, never to a run already going. A change is an audit
    row, so a raised limit is traceable.
    """
    if not _is_install_id(install_id):
        raise HTTPException(status_code = 404, detail = "Executor node not found.")
    try:
        limit = (
            validate_max_concurrent_runs(payload.max_concurrent_runs)
            if payload.max_concurrent_runs is not None
            else None
        )
        chat_cap = (
            validate_max_runs_per_chat(payload.max_runs_per_chat)
            if payload.max_runs_per_chat is not None
            else None
        )
        chat_rate = (
            validate_chat_requests_per_minute(payload.chat_requests_per_minute)
            if payload.chat_requests_per_minute is not None
            else None
        )
        transfer_cap = (
            validate_max_transfer_bytes(payload.max_transfer_bytes)
            if payload.max_transfer_bytes is not None
            else None
        )
    except ValueError as exc:
        raise HTTPException(status_code = 400, detail = str(exc)) from exc
    node = next(
        (
            n
            for n in grants_db.list_paired_nodes()
            if n["node_install_id"] == install_id
        ),
        None,
    )
    if node is None or node.get("revoked_at") is not None:
        raise HTTPException(status_code = 404, detail = "Executor node not found.")
    before = (
        node.get("max_concurrent_runs"),
        node.get("max_runs_per_chat"),
        node.get("chat_requests_per_minute"),
        node.get("max_transfer_bytes"),
    )
    if limit is not None and not grants_db.set_paired_node_limit(install_id, limit):
        raise HTTPException(status_code = 404, detail = "Executor node not found.")
    if chat_cap is not None or chat_rate is not None:
        updated = grants_db.set_paired_node_chat_limits(
            install_id,
            max_runs_per_chat = chat_cap,
            chat_requests_per_minute = chat_rate,
        )
        if updated is None:
            raise HTTPException(status_code = 404, detail = "Executor node not found.")
        node = updated
    else:
        node = next(
            (
                n
                for n in grants_db.list_paired_nodes()
                if n["node_install_id"] == install_id
            ),
            node,
        )
    if transfer_cap is not None and not grants_db.set_paired_node_transfer_limit(
        install_id, transfer_cap
    ):
        raise HTTPException(status_code = 404, detail = "Executor node not found.")
    node = next(
        (
            n
            for n in grants_db.list_paired_nodes()
            if n["node_install_id"] == install_id
        ),
        node,
    )
    after = (
        node.get("max_concurrent_runs"),
        node.get("max_runs_per_chat"),
        node.get("chat_requests_per_minute"),
        node.get("max_transfer_bytes"),
    )
    if before != after:
        audit.record_event(
            audit.EVENT_CEILING_CHANGED,
            node_install_id = install_id,
            actor = ACTOR_OWNER,
            outcome = "changed",
            detail = (
                "Hub limits changed: concurrent runs "
                f"{before[0]} -> {after[0]}, runs per chat "
                f"{before[1]} -> {after[1]}, requests per minute per chat "
                f"{before[2]} -> {after[2]}, max transfer bytes "
                f"{before[3]} -> {after[3]}."
            ),
        )
    return {
        "node_install_id": install_id,
        "max_concurrent_runs": node.get("max_concurrent_runs"),
        "max_runs_per_chat": node.get("max_runs_per_chat"),
        "chat_requests_per_minute": node.get("chat_requests_per_minute"),
        "max_transfer_bytes": node.get("max_transfer_bytes"),
    }


@router.post(
    "/nodes/{install_id}/files/upload", response_model = FileTransferResponse
)
async def upload_file_to_node(
    install_id: str,
    chat_id: str = Form(..., min_length = 1, max_length = 256),
    path: str = Form(..., min_length = 1, max_length = 4096),
    transfer_id: str | None = Form(default = None),
    working_folder: str | None = Form(default = None, max_length = 4096),
    approved: bool = Form(default = False),
    file: UploadFile = File(...),
    _current_subject: str = Depends(require_owner),
    _ui_session: None = Depends(require_ui_session),
):
    """Send one uploaded file to a node's working folder.

    Owner-only. The file is spooled to disk on the hub (never held whole
    in memory), then streamed to the node in chunks over its channel with
    a content hash per chunk and for the whole file; the node puts it in
    place only when the whole-file hash matches. ``path`` is the file's
    path relative to the chat's working folder on the node — an absolute
    path, a ``..`` escape, or a symlink out of the folder is refused by
    the node before any byte moves. ``transfer_id`` is an optional client
    token for the progress endpoint; a fresh one is minted when omitted.
    The transfer holds a run slot like a terminal run, so a busy node or
    a restricted tier without an approval refuses it visibly.
    """
    if not _is_install_id(install_id):
        raise HTTPException(status_code = 404, detail = "Executor node not found.")
    if transfer_id is not None and not executor_transfers.is_valid_transfer_id(
        transfer_id
    ):
        raise HTTPException(status_code = 400, detail = "Invalid transfer_id.")
    resolution = resolve_executor_target(install_id, _now_ms())
    if not resolution.reachable:
        if resolution.reason == "unknown":
            raise HTTPException(status_code = 404, detail = "Executor node not found.")
        raise HTTPException(
            status_code = 409,
            detail = f"Executor target is {resolution.reason}.",
        )
    spool, size, file_sha256, hashes = await _spool_upload(
        file, cap_bytes = resolution.max_transfer_bytes
    )
    try:
        result = await executor_transfers.upload_to_node(
            install_id,
            chat_id = chat_id,
            path = path,
            source_path = spool,
            total_size = size,
            total_sha256 = file_sha256,
            chunk_hashes = hashes,
            working_folder = working_folder,
            approved = approved,
            transfer_id = transfer_id,
        )
    except Exception as exc:  # noqa: BLE001 -- every transfer failure is an HTTP error
        raise _transfer_http_error(exc) from exc
    finally:
        try:
            spool.unlink()
        except OSError:
            pass
    return result


@router.post("/nodes/{install_id}/files/download")
async def download_file_from_node(
    install_id: str,
    payload: FileDownloadPayload,
    _current_subject: str = Depends(require_owner),
    _ui_session: None = Depends(require_ui_session),
):
    """Fetch one file from a node's working folder, as a download.

    Owner-only. The node streams the file in chunks over its channel;
    each chunk is hash-verified as it arrives and the whole-file hash is
    verified before the bytes are handed to the client, so a corrupted
    download is a visible failure, never a bad file. ``path`` is relative
    to the chat's working folder on the node. The response carries the
    transfer id and the file's SHA-256 in headers.
    """
    if not _is_install_id(install_id):
        raise HTTPException(status_code = 404, detail = "Executor node not found.")
    if payload.transfer_id is not None and not executor_transfers.is_valid_transfer_id(
        payload.transfer_id
    ):
        raise HTTPException(status_code = 400, detail = "Invalid transfer_id.")
    resolution = resolve_executor_target(install_id, _now_ms())
    if not resolution.reachable:
        if resolution.reason == "unknown":
            raise HTTPException(status_code = 404, detail = "Executor node not found.")
        raise HTTPException(
            status_code = 409,
            detail = f"Executor target is {resolution.reason}.",
        )
    spool = _spool_path()
    handle = spool.open("wb")
    try:
        result = await executor_transfers.download_from_node(
            install_id,
            chat_id = payload.chat_id,
            path = payload.path,
            working_folder = payload.working_folder,
            approved = payload.approved,
            transfer_id = payload.transfer_id,
            on_chunk = lambda data: handle.write(data),
        )
    except Exception as exc:  # noqa: BLE001 -- every transfer failure is an HTTP error
        handle.close()
        try:
            spool.unlink()
        except OSError:
            pass
        raise _transfer_http_error(exc) from exc
    handle.close()
    filename = Path(payload.path).name or "download"
    headers = {
        "Content-Disposition": f'attachment; filename="{filename}"',
        "X-Transfer-Id": result["transfer_id"],
        "X-Transfer-Sha256": result["sha256"] or "",
    }

    def _stream():
        try:
            with spool.open("rb") as source:
                while True:
                    data = source.read(64 * 1024)
                    if not data:
                        break
                    yield data
        finally:
            try:
                spool.unlink()
            except OSError:
                pass

    return StreamingResponse(
        _stream(),
        media_type = "application/octet-stream",
        headers = headers,
    )


@router.get("/transfers/{transfer_id}", response_model = TransferStatusResponse)
def read_transfer_status(
    transfer_id: str,
    _current_subject: str = Depends(require_owner),
    _ui_session: None = Depends(require_ui_session),
):
    """Live progress of one file transfer: bytes moved, total, and status.

    The status is in-memory on the hub and is lost on a restart; the
    audit log is the durable record. Unknown or aged-out ids are 404.
    """
    record = executor_transfers.get_transfer_status(transfer_id)
    if record is None:
        raise HTTPException(status_code = 404, detail = "Transfer not found.")
    return record


@router.post(
    "/transfers/{transfer_id}/cancel", response_model = TransferCancelResponse
)
async def cancel_file_transfer(
    transfer_id: str,
    _current_subject: str = Depends(require_owner),
    _ui_session: None = Depends(require_ui_session),
):
    """Cancel an in-flight file transfer.

    The node's partial file stays, so a retry resumes instead of
    restarting. A transfer that already finished, failed, or is unknown
    reports that nothing was cancelled.
    """
    record = executor_transfers.get_transfer_status(transfer_id)
    if record is None or record.get("status") != "active":
        return {"cancelled": False}
    node_install_id = record.get("node_install_id")
    if not isinstance(node_install_id, str) or not node_install_id:
        return {"cancelled": False}
    cancelled = await executor_transfers.cancel_transfer(
        node_install_id, transfer_id
    )
    return {"cancelled": cancelled}


@router.get("/runs", response_model = ExecutorRunsResponse)
def list_executor_runs(
    chat_id: str | None = Query(default = None),
    node_install_id: str | None = Query(default = None),
    status: str | None = Query(default = None),
    limit: int = Query(default = 20, ge = 1, le = 50),
    _current_subject: str = Depends(require_owner),
    _ui_session: None = Depends(require_ui_session),
):
    """Durable executor runs for a chat (or a node), newest first.

    This is the reattach surface: reopening a chat loads its runs and
    replays the output recorded so far, then polls while any run is
    still active — the record, not a second dispatch, is the source, so
    reattaching never re-runs the command and never duplicates output.
    The ``output`` of each run is a preview (8_000 chars); the
    single-run endpoint returns the whole stored output. A run that
    finished while nobody was watching reads here with its outcome.
    """
    found = runs.list_runs(
        chat_id = chat_id,
        node_install_id = node_install_id,
        status = status,
        limit = limit,
    )
    entries = [
        {
            **run,
            "output_preview": run["output_chars"] > len(run["output"]),
        }
        for run in found
    ]
    return {"runs": entries, "count": len(entries)}


@router.get("/runs/{request_id}", response_model = ExecutorRunResponse)
def read_executor_run(
    request_id: str,
    _current_subject: str = Depends(require_owner),
    _ui_session: None = Depends(require_ui_session),
):
    """One durable executor run, with its whole stored output.

    Unknown request ids are 404. A run still ``running`` keeps growing
    as its progress frames arrive; polling this endpoint reattaches to
    it and continues streaming from the record, without re-running it.
    """
    record = runs.get_run(request_id)
    if record is None:
        raise HTTPException(status_code = 404, detail = "Executor run not found.")
    return {**record, "output_preview": False}


@router.get("/frames")
def read_latest_frame(
    chat_id: str = Query(...),
    _current_subject: str = Depends(require_owner),
    _ui_session: None = Depends(require_ui_session),
):
    """The chat's latest screen frame from its executor node, if any.

    Transient by design: the hub keeps one frame per chat in memory
    only — a hub restart drops it, and a chat with no screenshot yet is
    404. The pixels never reach the audit log or a run record; the run
    record says a frame was captured, and this endpoint is the only
    place the picture itself can be read back.
    """
    from core.executor import frames as frame_store

    frame = frame_store.latest_frame(chat_id)
    if frame is None:
        raise HTTPException(
            status_code = 404, detail = "This chat has no screen frame yet."
        )
    return frame


@router.get("/audit", response_model = AuditResponse)
def list_audit(
    node_install_id: str | None = Query(default = None),
    chat_id: str | None = Query(default = None),
    request_id: str | None = Query(default = None),
    event: str | None = Query(default = None),
    limit: int = Query(default = 100, ge = 1, le = 500),
    offset: int = Query(default = 0, ge = 0),
    _current_subject: str = Depends(require_owner),
    _ui_session: None = Depends(require_ui_session),
):
    """The hub's audit log, newest first, owner-only.

    Filters by node, chat, request or event; ``limit`` caps the page at
    500. The log is append-only: there is no edit or delete path, here or
    anywhere else.
    """
    entries = audit.list_events(
        node_install_id = node_install_id,
        chat_id = chat_id,
        request_id = request_id,
        event = event,
        limit = limit,
        offset = offset,
    )
    return {"entries": entries, "count": len(entries)}


def _target_display_name(install_id: str) -> str:
    """The paired node's display name for an error, or a short id."""
    try:
        for node in grants_db.list_paired_nodes():
            if node["node_install_id"] == install_id:
                return node.get("display_name") or f"node {install_id[:12]}…"
    except Exception:  # noqa: BLE001 -- a missing name never blocks the error
        pass
    return f"node {install_id[:12]}…"


def _close_live_channel(install_id: str, *, reason: str) -> None:
    """Close a live node channel now, from a sync endpoint.

    A revoked node must not keep running until its next frame: closing
    the socket kills its in-flight runs on the node and fails the hub's
    pending dispatches, which close their runs with the revoked reason
    (see ``core.executor.dispatch._channel_close_reason``). Best effort:
    a close that cannot be scheduled never fails the revoke. Never raises.
    """
    connection = registry.get(install_id)
    if connection is None or connection.websocket is None:
        return
    loop = getattr(connection, "loop", None)
    if loop is None or not loop.is_running():
        return
    try:
        asyncio.run_coroutine_threadsafe(
            connection.websocket.close(code = 1008, reason = reason), loop
        )
    except Exception:  # noqa: BLE001 -- closing a dying channel never fails a revoke
        return


def _validated_frame(value) -> dict | None:
    """A frame from a node's ``tool_result``, or ``None`` when it is not
    one: a dict with base64 JPEG data and positive dimensions, under the
    frame cap. A bad frame never fails the dispatch — the text result
    still lands, and the chat simply shows no new picture."""
    if not isinstance(value, dict):
        return None
    data = value.get("data")
    width = value.get("width")
    height = value.get("height")
    if (
        not isinstance(data, str)
        or not data
        or len(data) > 2 * 1024 * 1024
        or not isinstance(width, int)
        or width <= 0
        or not isinstance(height, int)
        or height <= 0
    ):
        return None
    return {
        "data": data,
        "mime_type": "image/jpeg",
        "width": width,
        "height": height,
        "display": value.get("display") if isinstance(value.get("display"), int) else 0,
        "captured_at_ms": value.get("captured_at_ms")
        if isinstance(value.get("captured_at_ms"), int)
        else 0,
    }


def _resolve_tool_answer(connection: ChannelConnection, frame: dict) -> bool:
    """Resolve a node's terminal answer to its pending dispatch.

    Returns True when a pending future took the answer. False when the
    answer is late: no dispatch is waiting for it — the run already
    settled (timeout, cancel, channel close) — so the result is audited
    as a late result and discarded, never applied to the settled run.
    An answer for a request id with no run record at all is an orphan
    and is dropped without an audit row: there is nothing to attribute it to.
    """
    request_id = frame.get("request_id")
    future = (
        connection.pending.get(request_id)
        if isinstance(request_id, str)
        else None
    )
    if future is not None and not future.done():
        if frame.get("type") == "tool_result":
            result_frame = _validated_frame(frame.get("frame"))
            future.set_result(
                {
                    "status": frame.get("status") or "ok",
                    "request_id": request_id,
                    "exit_code": frame.get("exit_code"),
                    "output": frame.get("output") or "",
                    "duration_ms": frame.get("duration_ms"),
                    "truncated": bool(frame.get("truncated")),
                    "timed_out": bool(frame.get("timed_out")),
                    "cancelled": bool(frame.get("cancelled")),
                    "frame": result_frame,
                    # What confined the run, as the node reports it ran:
                    # dispatch records this on the run, so it must cross
                    # this seam or the record keeps only the level the
                    # dispatch expected and never learns the backend or
                    # whether the run was OS-isolated.
                    "sandbox": (
                        frame.get("sandbox")
                        if isinstance(frame.get("sandbox"), dict)
                        else None
                    ),
                    "acknowledged": isinstance(request_id, str)
                    and request_id in connection.acked_request_ids,
                }
            )
            # A frame is transient: the chat keeps only the latest one,
            # in memory, never in the run record or the audit log.
            if result_frame is not None and isinstance(request_id, str):
                record = runs.get_run(request_id)
                if record is not None and record.get("chat_id"):
                    from core.executor import frames as frame_store

                    frame_store.store_frame(
                        record["chat_id"],
                        result_frame,
                        request_id = request_id,
                        node_install_id = connection.node_install_id,
                    )
        else:
            future.set_result(
                {
                    "status": "rejected",
                    "request_id": request_id,
                    "reason": frame.get("reason"),
                    "detail": frame.get("detail") or "",
                    "acknowledged": isinstance(request_id, str)
                    and request_id in connection.acked_request_ids,
                }
            )
        return True
    if isinstance(request_id, str):
        record = runs.get_run(request_id)
        if record is not None and record["status"] in runs.TERMINAL_STATUSES:
            audit.record_event(
                audit.EVENT_LATE_RESULT,
                node_install_id = connection.node_install_id,
                chat_id = record.get("chat_id"),
                request_id = request_id,
                actor = ACTOR_OWNER,
                outcome = "discarded",
                reason = "late_result",
                detail = (
                    f"The node answered after the run already settled as "
                    f"{record['status']} ({record.get('reason') or 'no reason'}); "
                    f"the late {frame.get('type')} was discarded."
                ),
            )
    return False


@router.delete("/nodes/{install_id}", response_model = RevokedResponse)
def revoke_node(
    install_id: str,
    _current_subject: str = Depends(require_owner),
    _ui_session: None = Depends(require_ui_session),
):
    """Revoke one node grant; a second call reports that nothing changed.

    Revoking also closes the node's live channel now, so an in-flight run
    is cancelled on the node and closed on the hub with the revoked
    reason, instead of running on until the next heartbeat.
    """

    revoked = grants_db.revoke_paired_node(install_id, _now_ms())
    if revoked:
        audit.record_event(
            audit.EVENT_GRANT_REVOKED,
            node_install_id = install_id,
            actor = ACTOR_OWNER,
            outcome = "revoked",
            detail = "The hub revoked this node's grant.",
        )
        _close_live_channel(install_id, reason = "revoked")
    return {"revoked": revoked}


@router.post("/nodes/{install_id}/status")
def update_node_status(install_id: str, payload: NodeStatusPayload):
    """Accept one node's signed check-in. Unauthenticated: the node's Ed25519
    signature over the canonical payload is the credential, verified against
    the public key pinned at pairing. A replayed status is harmless — it only
    refreshes last-seen — and a timestamp outside five minutes is refused.
    """
    if not _is_install_id(install_id):
        raise HTTPException(status_code = 404, detail = "Executor node not found.")
    nodes = grants_db.list_paired_nodes()
    node = next((n for n in nodes if n["node_install_id"] == install_id), None)
    if node is None:
        raise HTTPException(status_code = 404, detail = "Executor node not found.")
    if node.get("revoked_at") is not None:
        raise HTTPException(status_code = 409, detail = "Executor node grant is revoked.")
    now = _now_ms()
    if abs(now - int(payload.timestamp_ms)) > MAX_STATUS_SKEW_MS:
        raise HTTPException(status_code = 400, detail = "Status timestamp is too old.")
    if payload.capabilities is not None and (
        not isinstance(payload.capabilities, dict)
        or len(payload.capabilities) > _MAX_CAPABILITIES
    ):
        raise HTTPException(status_code = 422, detail = "Invalid node capabilities.")
    signed = status_payload_bytes(
        install_id,
        payload.timestamp_ms,
        payload.capabilities,
        payload.version,
        payload.executor_enabled,
    )
    if not verify_node_status_signature(node["public_key"], signed, payload.signature):
        raise HTTPException(status_code = 400, detail = "Status signature is invalid.")
    if not grants_db.update_paired_node_status(
        install_id,
        capabilities = payload.capabilities,
        version = payload.version,
        executor_enabled = payload.executor_enabled,
        now_ms = now,
    ):
        raise HTTPException(status_code = 409, detail = "Executor node grant is revoked.")
    advertised = _advertised_tier(payload.capabilities)
    if advertised is not None:
        grants_db.set_paired_node_tier(install_id, advertised)
    updated = next(
        n for n in grants_db.list_paired_nodes() if n["node_install_id"] == install_id
    )
    return updated


@router.get("/targets/{install_id}")
def check_target(
    install_id: str,
    _current_subject: str = Depends(require_owner),
    _ui_session: None = Depends(require_ui_session),
):
    """Resolve one per-chat executor target: whether it can be used right now,
    and why not when it cannot. No fallback is offered here; the caller shows
    the reason and blocks the action."""
    if not _is_install_id(install_id):
        raise HTTPException(status_code = 404, detail = "Executor node not found.")
    resolution = resolve_executor_target(install_id, _now_ms()).as_dict()
    connection = registry.get(install_id)
    resolution["channel_connected"] = connection is not None and connection.is_live(
        _now_ms()
    )
    return resolution


@router.post("/nodes/{install_id}/tool-request")
async def send_tool_request(
    install_id: str,
    payload: ToolRequestPayload,
    _current_subject: str = Depends(require_owner),
    _ui_session: None = Depends(require_ui_session),
):
    """Dispatch one tool request to a connected node and return its answer.

    Owner-only. The dispatch lives in ``core.executor.dispatch`` so the chat
    tool loops can call it too; this endpoint is the manual seam for it.
    A terminal request runs on the node and streams back as a ``tool_result``;
    a refusal (bad folder, blocked or unapproved destructive command) comes
    back as a ``tool_reject`` with its reason, never as a local run. A
    ``screenshot`` or ``computer`` request works the same way: the frame
    comes back in the answer's ``frame`` field (and as the chat's latest
    frame at ``GET /frames``), and an input refusal names its reason —
    ``tier_denied`` under the restricted tier, ``destructive_denied``
    without an approval bound to the request id.
    """
    from core.executor.targets import TargetUnavailableError
    from core.executor.dispatch import (
        DuplicateRequestError,
        NodeBusyError,
        TierDeniedError,
    )
    from core.executor.sandbox import SandboxRefusedError

    if not _is_install_id(install_id):
        raise HTTPException(status_code = 404, detail = "Executor node not found.")
    try:
        outcome = await dispatch_tool_request(
            install_id,
            chat_id = payload.chat_id,
            tool = payload.tool,
            args = payload.args,
            deadline_ms = payload.deadline_ms,
            working_folder = payload.working_folder,
            approved = payload.approved,
        )
    except TargetUnavailableError as exc:
        if exc.reason == "unknown":
            raise HTTPException(
                status_code = 404, detail = "Executor node not found."
            ) from exc
        raise HTTPException(
            status_code = 409,
            detail = (
                f"Executor target {_target_display_name(install_id)} "
                f"is {exc.reason}."
            ),
        ) from exc
    except DuplicateRequestError as exc:
        raise HTTPException(
            status_code = 409,
            detail = (
                "This tool request was already dispatched "
                f"(run is {exc.existing_status}); it will not run twice."
            ),
        ) from exc
    except NodeBusyError as exc:
        raise HTTPException(
            status_code = 409,
            detail = (
                f"Executor node is already running {exc.active} command(s) "
                f"(limit {exc.limit})."
            ),
        ) from exc
    except ChatBusyError as exc:
        raise HTTPException(
            status_code = 409,
            detail = (
                f"This chat is already running {exc.active} command(s) on "
                f"the executor node (limit {exc.limit} per chat)."
            ),
        ) from exc
    except RateLimitError as exc:
        raise HTTPException(
            status_code = 429,
            detail = (
                f"This chat dispatched too many tool requests to the "
                f"executor node (limit {exc.limit} per minute). "
                f"Retry after {exc.retry_after_ms} ms."
            ),
        ) from exc
    except TierDeniedError as exc:
        raise HTTPException(
            status_code = 409, detail = exc.detail
        ) from exc
    except SandboxRefusedError as exc:
        # A sandbox refusal is a 409, not the 400 a plain ValueError
        # would get: the request is well-formed, the node cannot run it
        # confined at its level.
        raise HTTPException(
            status_code = 409, detail = exc.detail
        ) from exc
    except ValueError as exc:
        raise HTTPException(status_code = 400, detail = str(exc)) from exc
    except ConnectionError as exc:
        raise HTTPException(
            status_code = 409, detail = "The node channel closed."
        ) from exc
    except (TimeoutError, asyncio.TimeoutError) as exc:
        raise HTTPException(
            status_code = 504, detail = "The node did not answer the tool request."
        ) from exc
    return outcome


@router.post("/channel/start")
async def start_channel(
    payload: ChannelStartPayload,
    _current_subject: str = Depends(require_owner),
    _ui_session: None = Depends(require_ui_session),
):
    """Start this node's channel to one paired hub, once.

    The node dials outbound; nothing here opens an inbound port. When no hub
    is named, the earliest unrevoked paired hub is used. Starting twice
    reports the channel as already running. This endpoint is now a manual
    fallback: app startup, the executor switch, and a new pairing all start
    the channels on their own.
    """
    from core.executor.node_channel import _channel_tasks

    if not get_executor_enabled():
        raise HTTPException(
            status_code = 400, detail = "The executor switch is off."
        )
    hubs = [
        h for h in grants_db.list_paired_hubs() if h.get("revoked_at") is None
    ]
    hub = None
    if payload.hub_install_id is not None:
        hub = next(
            (h for h in hubs if h["hub_install_id"] == payload.hub_install_id),
            None,
        )
        if hub is None:
            raise HTTPException(
                status_code = 404, detail = "No live grant for that hub."
            )
    elif hubs:
        hub = hubs[0]
    if hub is None:
        raise HTTPException(
            status_code = 409, detail = "This node is not paired with any hub."
        )
    started = start_node_channel(hub["hub_install_id"], hub["base_url"])
    return {
        "running": True,
        "already_running": not started,
        "hub_install_id": hub["hub_install_id"],
        "outgoing_channels": sorted(_channel_tasks),
    }


@router.get("/channel/status")
def channel_status(
    _current_subject: str = Depends(require_owner),
    _ui_session: None = Depends(require_ui_session),
):
    """Live executor channels: incoming node connections on this hub, and this
    install's outgoing node channels."""
    from core.executor.node_channel import _channel_tasks

    now = _now_ms()
    return {
        "incoming": [
            {
                "node_install_id": conn.node_install_id,
                "display_name": conn.display_name,
                "capabilities": conn.capabilities,
                "version": conn.version,
                "connected_at_ms": conn.connected_at_ms,
                "last_heartbeat_ms": conn.last_heartbeat_ms,
                "live": conn.is_live(now),
            }
            for conn in (registry.get(node_id) for node_id in registry.connected_ids())
            if conn is not None
        ],
        "outgoing": sorted(_channel_tasks),
    }


@router.websocket("/channel")
async def executor_channel(websocket: WebSocket):
    """One node's authenticated channel to this hub.

    Unauthenticated at the HTTP level: the signed hello in the first frame
    is the credential, verified against the key pinned at pairing. The hub
    refuses an unknown node, a revoked grant, a disabled switch, a wrong
    protocol version, a stale timestamp, a bad signature, or a replayed
    nonce — each with an ``error`` frame and a 1008 close. After the hello,
    heartbeats refresh last-seen, capability re-advertisements update the
    registry, and tool answers resolve pending dispatches. A revoked grant
    closes the channel on the next frame.
    """
    import asyncio
    import json

    await websocket.accept()
    now = _now_ms()
    try:
        raw = await asyncio.wait_for(websocket.receive_text(), timeout = 10.0)
    except (asyncio.TimeoutError, TimeoutError):
        await websocket.close(code = 1008, reason = "hello timeout")
        return
    except WebSocketDisconnect:
        return
    try:
        hello = json.loads(raw)
    except ValueError:
        await websocket.send_json(
            {"type": "error", "detail": "The first frame must be valid JSON."}
        )
        await websocket.close(code = 1008, reason = "bad hello")
        return
    node, refusal = check_hello(hello, now)
    if refusal is not None or node is None:
        audit.record_event(
            audit.EVENT_CHANNEL_REFUSED,
            node_install_id = hello.get("install_id")
            if isinstance(hello, dict)
            else None,
            actor = hello.get("install_id") if isinstance(hello, dict) else None,
            outcome = "refused",
            reason = refusal.reason if refusal is not None else "bad_hello",
            detail = refusal.detail if refusal is not None else "",
        )
        await websocket.send_json(
            {
                "type": "error",
                "reason": refusal.reason if refusal is not None else "bad_hello",
                "detail": refusal.detail if refusal is not None else "",
            }
        )
        await websocket.close(code = 1008, reason = refusal.reason)
        return
    try:
        hub_identity = node_identity()
    except RuntimeError:
        await websocket.send_json(
            {"type": "error", "detail": "The hub identity is unavailable."}
        )
        await websocket.close(code = 1008, reason = "hub identity unavailable")
        return
    connection = ChannelConnection(
        node_install_id = node["node_install_id"],
        display_name = node.get("display_name"),
        capabilities = hello.get("capabilities"),
        version = str(hello.get("version")),
        connected_at_ms = now,
        last_heartbeat_ms = now,
        websocket = websocket,
        # The loop the channel lives on: the synchronous dispatch wrapper
        # drives its coroutine here from a tool worker thread.
        loop = asyncio.get_running_loop(),
    )
    registry.register(connection)
    grants_db.touch_node_last_seen(node["node_install_id"], now)
    audit.record_event(
        audit.EVENT_CHANNEL_CONNECTED,
        node_install_id = node["node_install_id"],
        actor = node["node_install_id"],
        outcome = "connected",
        detail = "The node's authenticated channel connected.",
    )
    # The hello carries the tier this node enforces for the grant; record
    # what the node sent, so the hub's dispatch check uses the live ceiling.
    advertised = _advertised_tier(hello.get("capabilities"))
    if advertised is not None:
        grants_db.set_paired_node_tier(node["node_install_id"], advertised)
    await websocket.send_json(
        {
            "type": "hello_ack",
            "version": str(EXECUTOR_PROTOCOL_VERSION),
            "hub_install_id": hub_identity.install_id,
        }
    )
    try:
        while True:
            try:
                raw = await asyncio.wait_for(
                    websocket.receive_text(), timeout = HEARTBEAT_TIMEOUT_S
                )
            except (asyncio.TimeoutError, TimeoutError):
                await websocket.close(code = 1008, reason = "heartbeat timeout")
                return
            try:
                frame = json.loads(raw)
            except ValueError:
                await websocket.send_json(
                    {"type": "error", "detail": "Frame is not valid JSON."}
                )
                continue
            frame_type, error = validate_frame(frame)
            if error is not None:
                await websocket.send_json({"type": "error", "detail": error})
                continue
            # A revoked grant closes the channel on the next frame; a revoked
            # node must not keep a live channel to a hub that cut it off.
            live = next(
                (
                    n
                    for n in grants_db.list_paired_nodes()
                    if n["node_install_id"] == node["node_install_id"]
                ),
                None,
            )
            if live is None or live.get("revoked_at") is not None:
                await websocket.send_json(
                    {
                        "type": "error",
                        "reason": "revoked",
                        "detail": "This node's grant is revoked.",
                    }
                )
                await websocket.close(code = 1008, reason = "revoked")
                return
            if frame_type == "heartbeat":
                heartbeat_now = _now_ms()
                connection.last_heartbeat_ms = heartbeat_now
                grants_db.touch_node_last_seen(node["node_install_id"], heartbeat_now)
                await websocket.send_json({"type": "heartbeat_ack"})
            elif frame_type in FILE_FRAME_TYPES:
                # File transfers: the driver owns the session, the loop
                # only routes frames to it.
                executor_transfers.route_transfer_frame(connection, frame)
            elif frame_type == "capabilities":
                connection.capabilities = frame.get("capabilities")
                connection.version = str(frame.get("version") or connection.version)
                grants_db.update_paired_node_status(
                    node["node_install_id"],
                    capabilities = frame.get("capabilities"),
                    version = connection.version,
                    executor_enabled = True,
                    now_ms = _now_ms(),
                )
                await websocket.send_json({"type": "heartbeat_ack"})
            elif frame_type == "tool_ack":
                # Receipt only: the dispatch waits for the terminal answer
                # (tool_result, or tool_reject when the node refuses).
                request_id = frame.get("request_id")
                if isinstance(request_id, str):
                    connection.acked_request_ids.add(request_id)
            elif frame_type == "tool_progress":
                # Live output: streamed to the dispatch's progress callback,
                # which feeds the chat's tool_output events.
                request_id = frame.get("request_id")
                callback = (
                    connection.progress.get(request_id)
                    if isinstance(request_id, str)
                    else None
                )
                text = frame.get("text")
                if callback is not None and isinstance(text, str) and text:
                    callback(text)
            elif frame_type == "tool_result":
                # Resolves the pending dispatch, or audits and discards a
                # late answer for a run that already settled.
                _resolve_tool_answer(connection, frame)
            elif frame_type == "tool_reject":
                _resolve_tool_answer(connection, frame)
            elif frame_type == "error":
                continue
    except WebSocketDisconnect:
        return
    finally:
        audit.record_event(
            audit.EVENT_CHANNEL_DISCONNECTED,
            node_install_id = node["node_install_id"],
            actor = node["node_install_id"],
            outcome = "disconnected",
            detail = "The node's channel closed.",
        )
        registry.unregister(node["node_install_id"], websocket)


@router.post("/grants")
def create_grant(
    payload: GrantPayload,
    _current_subject: str = Depends(require_owner),
    _ui_session: None = Depends(require_ui_session),
):
    """Verify a hub, redeem *code* there, and record the grant on this node."""

    try:
        base_url = normalize_base_url(payload.baseUrl)
    except ValueError as exc:
        raise HTTPException(
            status_code = 400, detail = str(exc) or "The hub URL is invalid."
        ) from exc

    try:
        verified = verify_hub(base_url)
    except InvalidHubUrl as exc:
        raise HTTPException(
            status_code = 400, detail = str(exc) or "The hub URL is invalid."
        ) from exc
    except ValueError as exc:
        raise HTTPException(
            status_code = 502, detail = str(exc) or "The hub could not be verified."
        ) from exc

    try:
        identity = node_identity()
    except RuntimeError as exc:
        raise HTTPException(status_code = 500, detail = str(exc)) from exc

    paired = _pair_with_hub(base_url, payload.code, identity)
    if paired.install_id != verified.install_id:
        raise HTTPException(
            status_code = 502,
            detail = "The hub's identity changed while pairing.",
        )

    now = _now_ms()
    try:
        grants_db.record_paired_hub(
            paired.install_id, paired.public_key_b64, base_url, now
        )
    except grants_db.KeyConflictError as exc:
        raise HTTPException(status_code = 409, detail = str(exc)) from exc
    # A new grant starts the node channel to this hub on its own; the
    # manual POST /channel/start is only a fallback.
    ensure_node_channels_started()
    return {
        "hub_install_id": paired.install_id,
        "public_key": paired.public_key_b64,
        "base_url": base_url,
        "paired_at": now,
        "revoked_at": None,
    }


@router.get("/grants")
def list_grants(
    _current_subject: str = Depends(require_owner),
    _ui_session: None = Depends(require_ui_session),
):
    """Hubs this node is paired with, including revoked ones.

    Each row carries the tier this node enforces for that hub's grant, so
    the panel can show and change it without another call."""

    return [
        {**hub, "tier": get_node_tier(hub["hub_install_id"])}
        for hub in grants_db.list_paired_hubs()
    ]


@router.put("/grants/{hub_install_id}/tier", response_model = TierResponse)
def update_grant_tier(
    hub_install_id: str,
    payload: TierPayload,
    _current_subject: str = Depends(require_owner),
    _ui_session: None = Depends(require_ui_session),
):
    """Set the permission tier this node enforces for one hub's grant.

    Owner-only. The tier is this node's ceiling for that hub: the hub
    cannot raise it, and a change applies to the next request, never to a
    running one. The next check-in advertises it to the hub.
    """
    if not _is_install_id(hub_install_id):
        raise HTTPException(status_code = 404, detail = "Executor hub not found.")
    try:
        tier = validate_tier(payload.tier)
    except ValueError as exc:
        raise HTTPException(status_code = 400, detail = str(exc)) from exc
    hubs = grants_db.list_paired_hubs()
    hub = next(
        (h for h in hubs if h["hub_install_id"] == hub_install_id), None
    )
    if hub is None or hub.get("revoked_at") is not None:
        raise HTTPException(status_code = 404, detail = "Executor hub not found.")
    previous_tier = get_node_tier(hub_install_id)
    set_node_tier(hub_install_id, tier)
    if previous_tier != tier:
        # The node's local log names this install as the node; the hub
        # is the grant the tier belongs to, named in the detail.
        try:
            own_install_id = node_identity().install_id
        except RuntimeError:
            own_install_id = None
        audit.record_event(
            audit.EVENT_TIER_CHANGED,
            node_install_id = own_install_id,
            actor = ACTOR_OWNER,
            outcome = "changed",
            detail = (
                f"Permission tier for hub {hub_install_id[:12]}… changed: "
                f"{previous_tier} -> {tier}."
            ),
        )
    try:
        identity = node_identity()
        _push_node_status(identity)
    except RuntimeError:
        pass
    return {"hub_install_id": hub_install_id, "tier": tier}


@router.get("/limits", response_model = LocalLimitsResponse)
def read_local_limits(
    _current_subject: str = Depends(require_owner),
    _ui_session: None = Depends(require_ui_session),
):
    """This node's own ceiling on simultaneous terminal runs, and its own
    cap on a single transferred file."""

    return {
        "max_concurrent_runs": get_node_max_concurrent_runs(),
        "max_transfer_bytes": get_node_max_transfer_bytes(),
    }


@router.put("/limits", response_model = LocalLimitsResponse)
def update_local_limits(
    payload: LocalLimitsPayload,
    _current_subject: str = Depends(require_owner),
    _ui_session: None = Depends(require_ui_session),
):
    """Set this node's own ceiling on simultaneous terminal runs (1–8)
    and its own cap on a single transferred file (1 byte–1 GiB).

    Owner-only. A field left out is left as it is; at least one field
    must be given. Applies to the next request, never to a run or
    transfer already going.
    """
    try:
        limit = (
            validate_max_concurrent_runs(payload.max_concurrent_runs)
            if payload.max_concurrent_runs is not None
            else None
        )
        transfer_cap = (
            validate_max_transfer_bytes(payload.max_transfer_bytes)
            if payload.max_transfer_bytes is not None
            else None
        )
    except ValueError as exc:
        raise HTTPException(status_code = 400, detail = str(exc)) from exc
    if limit is None and transfer_cap is None:
        raise HTTPException(
            status_code = 400, detail = "Nothing to change."
        )
    previous = get_node_max_concurrent_runs()
    previous_cap = get_node_max_transfer_bytes()
    if limit is not None:
        set_node_max_concurrent_runs(limit)
    if transfer_cap is not None:
        set_node_max_transfer_bytes(transfer_cap)
    if previous != get_node_max_concurrent_runs() or previous_cap != get_node_max_transfer_bytes():
        try:
            own_install_id = node_identity().install_id
        except RuntimeError:
            own_install_id = None
        audit.record_event(
            audit.EVENT_CEILING_CHANGED,
            node_install_id = own_install_id,
            actor = ACTOR_OWNER,
            outcome = "changed",
            detail = (
                "This node's own limits changed: "
                f"concurrent runs {previous} -> {get_node_max_concurrent_runs()}, "
                f"max transfer bytes {previous_cap} -> {get_node_max_transfer_bytes()}."
            ),
        )
    return {
        "max_concurrent_runs": get_node_max_concurrent_runs(),
        "max_transfer_bytes": get_node_max_transfer_bytes(),
    }


@router.get("/sandbox", response_model = SandboxResponse)
def read_node_sandbox(
    _current_subject: str = Depends(require_owner),
    _ui_session: None = Depends(require_ui_session),
):
    """This node's OS-sandbox level for remote runs, and what it can provide.

    The level is the node's own policy; the capability is what the OS
    sandbox probe says this machine can actually do right now.
    """
    from core.executor.sandbox import node_sandbox_capability
    from core.executor.tiers import get_node_sandbox_level

    return {
        "sandbox_level": get_node_sandbox_level(),
        "sandbox": node_sandbox_capability(),
    }


@router.put("/sandbox", response_model = SandboxResponse)
def update_node_sandbox(
    payload: SandboxPayload,
    _current_subject: str = Depends(require_owner),
    _ui_session: None = Depends(require_ui_session),
):
    """Set this node's OS-sandbox level for remote runs (``high``/``low``/``off``).

    Owner-only. Applies to the next request, never to a run already
    going. Storing ``off`` does not by itself run anything unconfined:
    it is honoured only for a grant whose tier is ``full``; for any
    other tier it clamps back to ``high``. The next check-in advertises
    the new level to every paired hub.
    """
    from core.executor.sandbox import node_sandbox_capability
    from core.executor.tiers import get_node_sandbox_level, set_node_sandbox_level

    previous = get_node_sandbox_level()
    try:
        level = set_node_sandbox_level(payload.sandbox_level)
    except ValueError as exc:
        raise HTTPException(status_code = 400, detail = str(exc)) from exc
    if previous != level:
        try:
            own_install_id = node_identity().install_id
        except RuntimeError:
            own_install_id = None
        audit.record_event(
            audit.EVENT_SANDBOX_LEVEL_CHANGED,
            node_install_id = own_install_id,
            actor = ACTOR_OWNER,
            outcome = "changed",
            detail = (
                "This node's sandbox level for remote runs changed: "
                f"{previous} -> {level}."
            ),
        )
    try:
        identity = node_identity()
        _push_node_status(identity)
    except RuntimeError:
        pass
    return {
        "sandbox_level": get_node_sandbox_level(),
        "sandbox": node_sandbox_capability(),
    }


@router.get("/folders", response_model = NodeFoldersResponse)
def read_node_folders(
    _current_subject: str = Depends(require_owner),
    _ui_session: None = Depends(require_ui_session),
):
    """This node's allowed working folders and its default folder.

    The node's own policy; the hub cannot set it. The list returned
    here is the list ``resolve_working_folder`` enforces on every run.
    ``configured`` is false when no folders file is stored and the
    defaults (the home folder) are in effect.
    """
    from core.executor.terminal import get_node_folders, node_folders_configured

    folders = get_node_folders()
    return {
        "allowed_roots": folders["allowed_roots"],
        "default_folder": folders["default_folder"],
        "configured": node_folders_configured(),
    }


@router.put("/folders", response_model = NodeFoldersResponse)
def update_node_folders(
    payload: NodeFoldersPayload,
    _current_subject: str = Depends(require_owner),
    _ui_session: None = Depends(require_ui_session),
):
    """Set this node's allowed working folders and default folder.

    Owner-only. Every folder is validated the way the runtime resolves
    it — symlinks resolved, a real directory or a creatable path, and
    the default folder inside one of the allowed roots — and the change
    is all-or-nothing: an invalid entry refuses the whole change and
    nothing is stored. Applies to the next request, never to a run
    already going.
    """
    from core.executor.terminal import (
        get_node_folders,
        node_folders_configured,
        set_node_folders,
        validate_node_folders,
    )

    previous = get_node_folders()
    try:
        roots, default = validate_node_folders(
            payload.allowed_roots, payload.default_folder
        )
    except ValueError as exc:
        raise HTTPException(status_code = 400, detail = str(exc)) from exc
    saved = set_node_folders(roots, default)
    if previous != saved:
        try:
            own_install_id = node_identity().install_id
        except RuntimeError:
            own_install_id = None
        audit.record_event(
            audit.EVENT_FOLDERS_CHANGED,
            node_install_id = own_install_id,
            actor = ACTOR_OWNER,
            outcome = "changed",
            detail = (
                "This node's allowed working folders changed: "
                f"roots {previous['allowed_roots']} -> {saved['allowed_roots']}, "
                f"default {previous['default_folder']} -> {saved['default_folder']}."
            ),
        )
    return {
        "allowed_roots": saved["allowed_roots"],
        "default_folder": saved["default_folder"],
        "configured": node_folders_configured(),
    }


@router.delete("/grants/{hub_install_id}", response_model = RevokedResponse)
def revoke_grant(
    hub_install_id: str,
    _current_subject: str = Depends(require_owner),
    _ui_session: None = Depends(require_ui_session),
):
    """Revoke one hub grant; a second call reports that nothing changed.

    Revoking also stops this node's channel to that hub, killing any
    in-flight runs on it; a revoked grant never keeps a live channel.
    """

    revoked = grants_db.revoke_paired_hub(hub_install_id, _now_ms())
    if revoked:
        stop_node_channel(hub_install_id)
        try:
            own_install_id = node_identity().install_id
        except RuntimeError:
            own_install_id = None
        audit.record_event(
            audit.EVENT_GRANT_REVOKED,
            node_install_id = own_install_id,
            actor = ACTOR_OWNER,
            outcome = "revoked",
            detail = f"The node revoked its grant for hub {hub_install_id[:12]}….",
        )
    return {"revoked": revoked}
