# SPDX-License-Identifier: AGPL-3.0-only
# Copyright 2026-present the Unsloth AI Inc. team. All rights reserved. See /studio/LICENSE.AGPL-3.0

"""Per-chat executor target resolution and signed node status calls."""

from __future__ import annotations

import base64

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from core.executor import grants_db
from core.executor.targets import (
    STALE_AFTER_MS,
    TargetUnavailableError,
    require_executor_target,
    resolve_executor_target,
    status_payload_bytes,
    verify_node_status_signature,
)

NOW = 1_800_000_000_000
NODE_ID = "a" * 64
PUBLIC_KEY = "c" * 44
CAPABILITIES = {"os": "linux", "shell": "bash", "tools": []}


@pytest.fixture
def tmp_executor_home(tmp_path, monkeypatch):
    monkeypatch.setenv("UNSLOTH_STUDIO_HOME", str(tmp_path))
    grants_db.reset_schema_state_for_tests()
    return tmp_path


def _paired_node(**overrides):
    grants_db.record_paired_node(
        NODE_ID,
        PUBLIC_KEY,
        "desktop",
        NOW,
        capabilities = overrides.get("capabilities", CAPABILITIES),
        version = overrides.get("version", "1"),
        executor_enabled = overrides.get("executor_enabled", True),
    )


def test_unknown_node_is_not_reachable(tmp_executor_home):
    resolution = resolve_executor_target(NODE_ID, NOW)

    assert resolution.reachable is False
    assert resolution.reason == "unknown"


def test_fresh_enabled_node_is_reachable(tmp_executor_home):
    _paired_node()

    resolution = resolve_executor_target(NODE_ID, NOW + 60_000)

    assert resolution.reachable is True
    assert resolution.reason is None
    assert resolution.capabilities == CAPABILITIES
    assert resolution.version == "1"


def test_revoked_node_is_blocked(tmp_executor_home):
    _paired_node()
    grants_db.revoke_paired_node(NODE_ID, NOW + 1)

    resolution = resolve_executor_target(NODE_ID, NOW + 2)

    assert resolution.reachable is False
    assert resolution.reason == "revoked"


def test_disabled_node_is_blocked(tmp_executor_home):
    _paired_node(executor_enabled = False)

    resolution = resolve_executor_target(NODE_ID, NOW)

    assert resolution.reachable is False
    assert resolution.reason == "disabled"


def test_stale_node_is_unreachable(tmp_executor_home):
    _paired_node()

    resolution = resolve_executor_target(NODE_ID, NOW + STALE_AFTER_MS + 1)

    assert resolution.reachable is False
    assert resolution.reason == "unreachable"


def test_require_raises_with_the_reason(tmp_executor_home):
    with pytest.raises(TargetUnavailableError) as excinfo:
        require_executor_target(NODE_ID, NOW)

    assert excinfo.value.reason == "unknown"


def test_status_signature_round_trip():
    private_key = Ed25519PrivateKey.generate()
    public_raw = private_key.public_key().public_bytes(
        encoding = serialization.Encoding.Raw,
        format = serialization.PublicFormat.Raw,
    )
    public_key = base64.b64encode(public_raw).decode("ascii")
    payload = status_payload_bytes(NODE_ID, NOW, CAPABILITIES, "1", True)
    signature = base64.b64encode(private_key.sign(payload)).decode("ascii")

    assert verify_node_status_signature(public_key, payload, signature) is True
    assert (
        verify_node_status_signature(public_key, payload + b"x", signature) is False
    )
    assert (
        verify_node_status_signature(public_key, payload, base64.b64encode(b"x" * 64).decode())
        is False
    )
    assert verify_node_status_signature(public_key, payload, "not-base64!!") is False


def test_status_payload_is_canonical():
    first = status_payload_bytes(NODE_ID, NOW, CAPABILITIES, "1", True)
    second = status_payload_bytes(NODE_ID, NOW, {"tools": [], "shell": "bash", "os": "linux"}, "1", True)

    assert first == second
