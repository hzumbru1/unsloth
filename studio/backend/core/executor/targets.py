# SPDX-License-Identifier: AGPL-3.0-only
# Copyright 2026-present the Unsloth AI Inc. team. All rights reserved. See /studio/LICENSE.AGPL-3.0

"""Resolve a per-chat executor target against the paired-node grant store.

A target is usable only when the hub holds an unrevoked grant for it, the
node has its executor switch on, and the node has checked in recently. There
is no channel yet, so "recently" is the last-seen time from pairing or a
signed status call; the heartbeat slice replaces this with continuous
freshness. Nothing here falls back to another machine or to local execution:
an unusable target fails visibly, and the caller decides what to show.
"""

from __future__ import annotations

import base64
import binascii
import json
from dataclasses import dataclass

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from core.executor import grants_db

# A node that has not checked in within the hour is treated as unreachable.
# Pairing and the enable toggle both check in, and the node pushes a status
# refresh whenever the executor panel loads, so a live node stays fresh.
STALE_AFTER_MS = 3_600_000
# A status call whose timestamp is further than this from the hub's clock is
# refused, so a replayed status cannot keep a dead node looking fresh.
MAX_STATUS_SKEW_MS = 300_000

TARGET_REASONS = ("unknown", "revoked", "disabled", "unreachable")


@dataclass(frozen = True)
class TargetResolution:
    """What the hub knows about one executor target, and whether it can be used."""

    node_install_id: str
    display_name: str | None
    reachable: bool
    reason: str | None
    last_seen: int | None
    executor_enabled: bool
    capabilities: dict | None
    version: str | None
    # The node's advertised permission tier (its ceiling) and the hub's
    # per-node run ceiling; both travel with the resolution so dispatch and
    # the panel share one source instead of re-reading the grant store.
    tier: str = "approve"
    max_concurrent_runs: int = 2
    # The hub's per-chat fairness limits for this node: how many runs one
    # chat may hold at once, and how many requests it may dispatch in a
    # rolling minute. They travel here so dispatch enforces them from the
    # same resolution as the node ceiling.
    max_runs_per_chat: int = 1
    chat_requests_per_minute: int = 30
    # The hub's per-node cap on a single transferred file, in bytes.
    max_transfer_bytes: int = 100 * 1024 * 1024

    def as_dict(self) -> dict:
        return {
            "node_install_id": self.node_install_id,
            "display_name": self.display_name,
            "reachable": self.reachable,
            "reason": self.reason,
            "last_seen": self.last_seen,
            "executor_enabled": self.executor_enabled,
            "capabilities": self.capabilities,
            "version": self.version,
            "tier": self.tier,
            "max_concurrent_runs": self.max_concurrent_runs,
            "max_runs_per_chat": self.max_runs_per_chat,
            "chat_requests_per_minute": self.chat_requests_per_minute,
            "max_transfer_bytes": self.max_transfer_bytes,
        }


class TargetUnavailableError(Exception):
    """The requested executor target cannot be used; ``reason`` names why."""

    def __init__(self, reason: str, node_install_id: str):
        super().__init__(f"Executor target {node_install_id} is unavailable: {reason}")
        self.reason = reason
        self.node_install_id = node_install_id


def resolve_executor_target(node_install_id: str, now_ms: int) -> TargetResolution:
    """Check one paired node against the grant store and its last check-in."""
    nodes = grants_db.list_paired_nodes()
    node = next(
        (n for n in nodes if n["node_install_id"] == node_install_id),
        None,
    )
    if node is None:
        return TargetResolution(
            node_install_id = node_install_id,
            display_name = None,
            reachable = False,
            reason = "unknown",
            last_seen = None,
            executor_enabled = False,
            capabilities = None,
            version = None,
        )
    last_seen = node.get("last_seen")
    if node.get("revoked_at") is not None:
        reason = "revoked"
    elif not node.get("executor_enabled"):
        reason = "disabled"
    elif last_seen is None or int(now_ms) - int(last_seen) > STALE_AFTER_MS:
        reason = "unreachable"
    else:
        reason = None
    from core.executor.limits import (
        DEFAULT_CHAT_REQUESTS_PER_MINUTE,
        DEFAULT_MAX_RUNS_PER_CHAT,
    )
    from core.executor.tiers import (
        DEFAULT_MAX_CONCURRENT_RUNS,
        DEFAULT_MAX_TRANSFER_BYTES,
        normalize_tier,
    )

    return TargetResolution(
        node_install_id = node_install_id,
        display_name = node.get("display_name"),
        reachable = reason is None,
        reason = reason,
        last_seen = last_seen,
        executor_enabled = bool(node.get("executor_enabled")),
        capabilities = node.get("capabilities"),
        version = node.get("version"),
        tier = normalize_tier(node.get("tier")),
        max_concurrent_runs = node.get("max_concurrent_runs")
        or DEFAULT_MAX_CONCURRENT_RUNS,
        max_runs_per_chat = node.get("max_runs_per_chat")
        or DEFAULT_MAX_RUNS_PER_CHAT,
        chat_requests_per_minute = node.get("chat_requests_per_minute")
        or DEFAULT_CHAT_REQUESTS_PER_MINUTE,
        max_transfer_bytes = node.get("max_transfer_bytes")
        or DEFAULT_MAX_TRANSFER_BYTES,
    )


def require_executor_target(node_install_id: str, now_ms: int) -> TargetResolution:
    """Resolve one target or raise, so send-time and patch-time checks share one rule."""
    resolution = resolve_executor_target(node_install_id, now_ms)
    if not resolution.reachable:
        raise TargetUnavailableError(resolution.reason or "unknown", node_install_id)
    return resolution


def status_payload_bytes(
    install_id: str,
    timestamp_ms: int,
    capabilities: dict | None,
    version: str | None,
    executor_enabled: bool,
) -> bytes:
    """The canonical bytes a node signs for a status call; the hub rebuilds them
    byte-for-byte before verifying, so field order and spacing cannot drift."""
    payload = {
        "install_id": install_id,
        "timestamp_ms": int(timestamp_ms),
        "capabilities": capabilities,
        "version": version,
        "executor_enabled": bool(executor_enabled),
    }
    return json.dumps(payload, sort_keys = True, separators = (",", ":")).encode("utf-8")


def verify_node_status_signature(
    public_key_b64: str, payload: bytes, signature_b64: str
) -> bool:
    """True only when *signature_b64* is a valid Ed25519 signature of *payload*
    under the pinned public key. Anything malformed is a refusal, not an error."""
    try:
        public_key = Ed25519PublicKey.from_public_bytes(
            base64.b64decode(public_key_b64, validate = True)
        )
        signature = base64.b64decode(signature_b64, validate = True)
        public_key.verify(signature, payload)
    except (binascii.Error, ValueError, InvalidSignature):
        return False
    return True
