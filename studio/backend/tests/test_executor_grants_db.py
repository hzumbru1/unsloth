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
    at_expiry = grants_db.issue_pairing_code(NOW, ttl_ms = TTL)
    assert grants_db.redeem_pairing_code(at_expiry, NOW + TTL) is False

    rows = _rows("pairing_codes")
    assert sum(row["used_at"] is not None for row in rows) == 1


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
    grants_db.record_paired_node(NODE_ID, PUBLIC_KEY + "d", "new name", NOW + 50)

    nodes = grants_db.list_paired_nodes()
    assert len(nodes) == 1
    assert nodes[0]["display_name"] == "new name"
    assert nodes[0]["public_key"] == PUBLIC_KEY + "d"
    assert nodes[0]["paired_at"] == NOW + 50
    assert nodes[0]["revoked_at"] is None

    grants_db.record_paired_hub(HUB_ID, PUBLIC_KEY, "https://old.example", NOW)
    grants_db.record_paired_hub(HUB_ID, PUBLIC_KEY, "https://new.example", NOW + 50)

    hubs = grants_db.list_paired_hubs()
    assert len(hubs) == 1
    assert hubs[0]["base_url"] == "https://new.example"
    assert hubs[0]["paired_at"] == NOW + 50


def test_recording_again_after_revoke_regrants(tmp_executor_home):
    grants_db.record_paired_node(NODE_ID, PUBLIC_KEY, "desktop", NOW)
    assert grants_db.revoke_paired_node(NODE_ID, NOW + 10) is True

    grants_db.record_paired_node(NODE_ID, PUBLIC_KEY, "desktop", NOW + 20)

    nodes = grants_db.list_paired_nodes()
    assert len(nodes) == 1
    assert nodes[0]["revoked_at"] is None
