# SPDX-License-Identifier: AGPL-3.0-only
# Copyright 2026-present the Unsloth AI Inc. team. All rights reserved. See /studio/LICENSE.AGPL-3.0

"""Executor install surfaces: this installation's role, identity and paired grants.

The hub side issues a one-time code, lists the nodes that redeemed it, and can
revoke one. The node side redeems a hub-issued code outbound, after verifying the
hub's health identity, and records the resulting grant locally. The private key
never leaves this machine and is never part of a response.
"""

from __future__ import annotations

import base64
import binascii
import re
import socket
import time
from typing import Literal

import httpx
from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field

from auth import policy
from auth.authentication import get_current_subject, require_ui_session
from core.executor import grants_db
from core.executor.capabilities import EXECUTOR_PROTOCOL_VERSION, node_capabilities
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
    (pushed, failed) counts for the refresh endpoint to report.
    """
    payload = {
        "capabilities": node_capabilities(),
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
    pushed = 0
    failed = 0
    for hub in grants_db.list_paired_hubs():
        if hub.get("revoked_at") is not None:
            continue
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


@router.get("/enabled", response_model = EnabledResponse)
def read_enabled(_current_subject: str = Depends(get_current_subject)):
    """Whether this machine offers itself as an executor; off when never set."""

    return {"enabled": get_executor_enabled()}


@router.put("/enabled", response_model = EnabledResponse)
def update_enabled(
    payload: EnabledPayload,
    _current_subject: str = Depends(require_owner),
    _ui_session: None = Depends(require_ui_session),
):
    """Set this machine's executor switch, off by default and separate from role.

    Turning the switch on or off checks the machine in with its paired hubs, so
    the hub's record of the node stays fresh; a hub that cannot be reached does
    not block the local change.
    """
    try:
        enabled = set_executor_enabled(payload.enabled)
    except ValueError as exc:
        raise HTTPException(status_code = 400, detail = str(exc)) from exc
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
    return {
        "hubInstallId": hub.install_id,
        "hubPublicKey": hub.public_key_b64,
    }


@router.get("/nodes")
def list_nodes(
    _current_subject: str = Depends(require_owner),
    _ui_session: None = Depends(require_ui_session),
):
    """Nodes paired with this hub, including revoked ones for the settings view."""

    return grants_db.list_paired_nodes()


@router.delete("/nodes/{install_id}", response_model = RevokedResponse)
def revoke_node(
    install_id: str,
    _current_subject: str = Depends(require_owner),
    _ui_session: None = Depends(require_ui_session),
):
    """Revoke one node grant; a second call reports that nothing changed."""

    return {"revoked": grants_db.revoke_paired_node(install_id, _now_ms())}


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
    return resolve_executor_target(install_id, _now_ms()).as_dict()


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
    """Hubs this node is paired with, including revoked ones."""

    return grants_db.list_paired_hubs()


@router.delete("/grants/{hub_install_id}", response_model = RevokedResponse)
def revoke_grant(
    hub_install_id: str,
    _current_subject: str = Depends(require_owner),
    _ui_session: None = Depends(require_ui_session),
):
    """Revoke one hub grant; a second call reports that nothing changed."""

    return {"revoked": grants_db.revoke_paired_hub(hub_install_id, _now_ms())}
