# SPDX-License-Identifier: AGPL-3.0-only
# Copyright 2026-present the Unsloth AI Inc. team. All rights reserved. See /studio/LICENSE.AGPL-3.0

"""Pairing codes and grants: hashed, single use, expiring, and revocable."""

from __future__ import annotations

import hashlib
import os
import sqlite3
import stat
import threading

import pytest

from core.executor import grants_db

NOW = 1_800_000_000_000
TTL = 600_000
NODE_ID = "a" * 64
HUB_ID = "b" * 64
PUBLIC_KEY = "c" * 44


@pytest.fixture
def tmp_executor_home(tmp_path, monkeypatch):
    """Isolate one install root and forget any schema cached for an earlier root."""
    monkeypatch.setenv("UNSLOTH_STUDIO_HOME", str(tmp_path))
    grants_db.reset_schema_state_for_tests()
    return tmp_path


def _rows(table: str) -> list[sqlite3.Row]:
    conn = sqlite3.connect(grants_db.db_path())
    conn.row_factory = sqlite3.Row
    try:
        return conn.execute(f"SELECT * FROM {table}").fetchall()  # noqa: S608 - fixed names
    finally:
        conn.close()


def test_code_is_single_use(tmp_executor_home):
    code = grants_db.issue_pairing_code(NOW)

    assert grants_db.redeem_pairing_code(code, NOW + 1) is True
    assert grants_db.redeem_pairing_code(code, NOW + 2) is False

    rows = _rows("pairing_codes")
    assert len(rows) == 1
    assert rows[0]["used_at"] == NOW + 1


def test_concurrent_redeem_has_exactly_one_winner(tmp_executor_home):
    code = grants_db.issue_pairing_code(NOW)
    barrier = threading.Barrier(2)
    results: list[bool] = []
    lock = threading.Lock()

    def redeem() -> None:
        barrier.wait()
        outcome = grants_db.redeem_pairing_code(code, NOW + 1)
        with lock:
            results.append(outcome)

    threads = [threading.Thread(target = redeem) for _ in range(2)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()

    assert sorted(results) == [False, True]


def test_code_expires(tmp_executor_home):
    expiring = grants_db.issue_pairing_code(NOW, ttl_ms = TTL)
    already_expired = grants_db.issue_pairing_code(NOW - TTL, ttl_ms = TTL)

    assert grants_db.redeem_pairing_code(expiring, NOW + TTL - 1) is True
    assert grants_db.redeem_pairing_code(already_expired, NOW) is False

    # At the expiry instant the code is no longer valid, and an expired code is not marked used.
    # Issuing it also prunes the earlier used and expired rows, which can never be redeemed.
    at_expiry = grants_db.issue_pairing_code(NOW, ttl_ms = TTL)
    assert grants_db.redeem_pairing_code(at_expiry, NOW + TTL) is False

    rows = _rows("pairing_codes")
    assert len(rows) == 1
    assert rows[0]["used_at"] is None


def test_code_is_stored_hashed_and_never_in_the_database_bytes(tmp_executor_home):
    code = grants_db.issue_pairing_code(NOW)
    digest = hashlib.sha256(code.encode("utf-8")).hexdigest()

    rows = _rows("pairing_codes")
    assert len(rows) == 1
    assert rows[0]["code_hash"] == digest
    assert code != digest

    raw = grants_db.db_path().read_bytes()
    assert code.encode("utf-8") not in raw
    assert digest.encode("ascii") in raw


def test_database_paths_and_permissions(tmp_executor_home):
    grants_db.issue_pairing_code(NOW)

    assert grants_db.db_path() == tmp_executor_home / "share" / "executor" / "executor.db"
    assert grants_db.db_path().is_file()

    if os.name == "nt":
        pytest.skip("POSIX mode bits are not meaningful on Windows")
    assert stat.S_IMODE(grants_db.db_path().parent.stat().st_mode) == 0o700
    assert stat.S_IMODE(grants_db.db_path().stat().st_mode) == 0o600


def test_revoke_is_idempotent_and_visible(tmp_executor_home):
    grants_db.record_paired_node(NODE_ID, PUBLIC_KEY, "desktop", NOW)

    assert grants_db.revoke_paired_node(NODE_ID, NOW + 10) is True
    assert grants_db.revoke_paired_node(NODE_ID, NOW + 20) is False
    assert grants_db.revoke_paired_node("unknown", NOW + 20) is False

    nodes = grants_db.list_paired_nodes()
    assert len(nodes) == 1
    assert nodes[0]["revoked_at"] == NOW + 10

    grants_db.record_paired_hub(HUB_ID, PUBLIC_KEY, "https://hub.example", NOW)
    assert grants_db.revoke_paired_hub(HUB_ID, NOW + 10) is True
    assert grants_db.revoke_paired_hub(HUB_ID, NOW + 20) is False

    hubs = grants_db.list_paired_hubs()
    assert len(hubs) == 1
    assert hubs[0]["revoked_at"] == NOW + 10


def test_paired_nodes_and_hubs_are_separate(tmp_executor_home):
    grants_db.record_paired_node(NODE_ID, PUBLIC_KEY, "desktop", NOW)
    grants_db.record_paired_hub(HUB_ID, PUBLIC_KEY, "https://hub.example", NOW)

    assert [row["node_install_id"] for row in grants_db.list_paired_nodes()] == [NODE_ID]
    assert [row["hub_install_id"] for row in grants_db.list_paired_hubs()] == [HUB_ID]
    assert len(_rows("paired_nodes")) == 1
    assert len(_rows("paired_hubs")) == 1

    # Revoking one direction does not touch the other.
    assert grants_db.revoke_paired_node(NODE_ID, NOW + 1) is True
    assert grants_db.list_paired_hubs()[0]["revoked_at"] is None


def test_recording_twice_updates_instead_of_duplicating(tmp_executor_home):
    grants_db.record_paired_node(NODE_ID, PUBLIC_KEY, "old name", NOW)
    grants_db.record_paired_node(NODE_ID, PUBLIC_KEY, "new name", NOW + 50)

    nodes = grants_db.list_paired_nodes()
    assert len(nodes) == 1
    assert nodes[0]["display_name"] == "new name"
    assert nodes[0]["public_key"] == PUBLIC_KEY
    assert nodes[0]["paired_at"] == NOW + 50
    assert nodes[0]["revoked_at"] is None

    grants_db.record_paired_hub(HUB_ID, PUBLIC_KEY, "https://old.example", NOW)
    grants_db.record_paired_hub(HUB_ID, PUBLIC_KEY, "https://new.example", NOW + 50)

    hubs = grants_db.list_paired_hubs()
    assert len(hubs) == 1
    assert hubs[0]["base_url"] == "https://new.example"
    assert hubs[0]["paired_at"] == NOW + 50


def test_a_different_key_cannot_silently_rebind_an_active_grant(tmp_executor_home):
    other_key = "d" * 44
    grants_db.record_paired_node(NODE_ID, PUBLIC_KEY, "desktop", NOW)

    with pytest.raises(grants_db.KeyConflictError, match = "different public key"):
        grants_db.record_paired_node(NODE_ID, other_key, "impostor", NOW + 10)

    nodes = grants_db.list_paired_nodes()
    assert nodes[0]["public_key"] == PUBLIC_KEY
    assert nodes[0]["display_name"] == "desktop"
    assert nodes[0]["paired_at"] == NOW

    grants_db.record_paired_hub(HUB_ID, PUBLIC_KEY, "https://hub.example", NOW)
    with pytest.raises(grants_db.KeyConflictError, match = "different public key"):
        grants_db.record_paired_hub(HUB_ID, other_key, "https://hub.example", NOW + 10)

    hubs = grants_db.list_paired_hubs()
    assert hubs[0]["public_key"] == PUBLIC_KEY
    assert hubs[0]["paired_at"] == NOW


def test_a_revoked_grant_can_be_replaced_by_a_new_key(tmp_executor_home):
    other_key = "d" * 44
    grants_db.record_paired_node(NODE_ID, PUBLIC_KEY, "desktop", NOW)
    assert grants_db.revoke_paired_node(NODE_ID, NOW + 10) is True

    grants_db.record_paired_node(NODE_ID, other_key, "replaced", NOW + 20)
    node = grants_db.list_paired_nodes()[0]
    assert node["public_key"] == other_key
    assert node["revoked_at"] is None

    grants_db.record_paired_hub(HUB_ID, PUBLIC_KEY, "https://hub.example", NOW)
    assert grants_db.revoke_paired_hub(HUB_ID, NOW + 10) is True

    grants_db.record_paired_hub(HUB_ID, other_key, "https://hub.example", NOW + 20)
    hub = grants_db.list_paired_hubs()[0]
    assert hub["public_key"] == other_key
    assert hub["revoked_at"] is None


def test_issuing_a_code_prunes_used_and_expired_codes(tmp_executor_home):
    used = grants_db.issue_pairing_code(NOW)
    assert grants_db.redeem_pairing_code(used, NOW + 1) is True

    # Plant an expired row directly so the next issue sees used and expired at once.
    expired_hash = hashlib.sha256(b"expired").hexdigest()
    conn = sqlite3.connect(grants_db.db_path())
    try:
        conn.execute(
            "INSERT INTO pairing_codes (code_hash, created_at, expires_at, used_at) VALUES (?, ?, ?, NULL)",
            (expired_hash, NOW - TTL, NOW - 1),
        )
        conn.commit()
    finally:
        conn.close()

    fresh = grants_db.issue_pairing_code(NOW + 2)

    rows = _rows("pairing_codes")
    assert [row["code_hash"] for row in rows] == [hashlib.sha256(fresh.encode()).hexdigest()]
    assert rows[0]["used_at"] is None


def test_recording_again_after_revoke_regrants(tmp_executor_home):
    grants_db.record_paired_node(NODE_ID, PUBLIC_KEY, "desktop", NOW)
    assert grants_db.revoke_paired_node(NODE_ID, NOW + 10) is True

    grants_db.record_paired_node(NODE_ID, PUBLIC_KEY, "desktop", NOW + 20)

    nodes = grants_db.list_paired_nodes()
    assert len(nodes) == 1
    assert nodes[0]["revoked_at"] is None


def test_pairing_records_capabilities_version_and_enabled(tmp_executor_home):
    grants_db.record_paired_node(
        NODE_ID,
        PUBLIC_KEY,
        "desktop",
        NOW,
        capabilities = {"os": "linux", "shell": "bash", "tools": []},
        version = "1",
        executor_enabled = True,
    )

    nodes = grants_db.list_paired_nodes()
    assert len(nodes) == 1
    assert nodes[0]["capabilities"] == {"os": "linux", "shell": "bash", "tools": []}
    assert nodes[0]["version"] == "1"
    assert nodes[0]["executor_enabled"] is True
    assert nodes[0]["last_seen"] == NOW


def test_pairing_without_advertisement_defaults_to_disabled(tmp_executor_home):
    grants_db.record_paired_node(NODE_ID, PUBLIC_KEY, "desktop", NOW)

    nodes = grants_db.list_paired_nodes()
    assert nodes[0]["capabilities"] is None
    assert nodes[0]["version"] is None
    assert nodes[0]["executor_enabled"] is False
    assert nodes[0]["last_seen"] == NOW


def test_status_update_refreshes_advertisement_and_last_seen(tmp_executor_home):
    grants_db.record_paired_node(NODE_ID, PUBLIC_KEY, "desktop", NOW)

    updated = grants_db.update_paired_node_status(
        NODE_ID,
        capabilities = {"os": "darwin", "shell": "zsh", "tools": []},
        version = "1",
        executor_enabled = True,
        now_ms = NOW + 5_000,
    )

    assert updated is True
    nodes = grants_db.list_paired_nodes()
    assert nodes[0]["capabilities"] == {"os": "darwin", "shell": "zsh", "tools": []}
    assert nodes[0]["executor_enabled"] is True
    assert nodes[0]["last_seen"] == NOW + 5_000


def test_status_update_never_revives_a_revoked_node(tmp_executor_home):
    grants_db.record_paired_node(NODE_ID, PUBLIC_KEY, "desktop", NOW)
    assert grants_db.revoke_paired_node(NODE_ID, NOW + 1) is True

    updated = grants_db.update_paired_node_status(
        NODE_ID,
        capabilities = {"os": "linux", "shell": "bash", "tools": []},
        version = "1",
        executor_enabled = True,
        now_ms = NOW + 2,
    )

    assert updated is False
    assert grants_db.list_paired_nodes()[0]["revoked_at"] is not None
