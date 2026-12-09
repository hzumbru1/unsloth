# SPDX-License-Identifier: AGPL-3.0-only
# Copyright 2026-present the Unsloth AI Inc. team. All rights reserved. See /studio/LICENSE.AGPL-3.0

"""Install-wide pairing codes and grants at ``<studio_root>/share/executor/executor.db``.

A hub issues a one-time pairing code; a node redeems it outbound. The code is
stored only as a SHA-256 hex digest, so the database never holds a redeemable
credential. Redeeming is a single conditional ``UPDATE``, so two callers race on
SQLite's write lock and exactly one sees a changed row.

The hub's view of paired nodes and a node's view of paired hubs live in separate
tables: the same install can act as both without one list leaking into the other.
"""

from __future__ import annotations

import hashlib
import json
import os
import secrets
import sqlite3
import threading
from pathlib import Path

from storage.studio_db import connect_studio_db
from utils.paths.storage_roots import ensure_dir, studio_root

_SCHEMA_LOCK = threading.Lock()
_SCHEMA_READY: set[Path] = set()


class KeyConflictError(Exception):
    """An install is already paired, unrevoked, under a different pinned key.

    Re-pairing is how a grant is refreshed, not how its identity silently changes:
    a caller must revoke the existing grant before a new key can take its place.
    """


def db_path() -> Path:
    """Install-level database holding pairing codes and both grant directions."""
    return studio_root() / "share" / "executor" / "executor.db"


def reset_schema_state_for_tests() -> None:
    with _SCHEMA_LOCK:
        _SCHEMA_READY.clear()


def _ensure_schema(conn: sqlite3.Connection) -> None:
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS pairing_codes (
            code_hash TEXT PRIMARY KEY,
            created_at INTEGER,
            expires_at INTEGER,
            used_at INTEGER
        )
        """
    )
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS paired_nodes (
            node_install_id TEXT PRIMARY KEY,
            public_key TEXT,
            display_name TEXT,
            paired_at INTEGER,
            revoked_at INTEGER
        )
        """
    )
    # A node advertises what it can do and when it last checked in; rows paired
    # before these columns existed backfill last_seen from paired_at below.
    node_columns = {
        row[1] for row in conn.execute("PRAGMA table_info(paired_nodes)").fetchall()
    }
    for column, spec in (
        ("capabilities_json", "TEXT"),
        ("version", "TEXT"),
        ("last_seen", "INTEGER"),
        ("executor_enabled", "INTEGER NOT NULL DEFAULT 0"),
        ("tier", "TEXT"),
        ("max_concurrent_runs", "INTEGER NOT NULL DEFAULT 2"),
        ("max_runs_per_chat", "INTEGER NOT NULL DEFAULT 1"),
        ("chat_requests_per_minute", "INTEGER NOT NULL DEFAULT 30"),
        ("max_transfer_bytes", "INTEGER NOT NULL DEFAULT 104857600"),
    ):
        if column not in node_columns:
            conn.execute(f"ALTER TABLE paired_nodes ADD COLUMN {column} {spec}")
    conn.execute(
        "UPDATE paired_nodes SET last_seen = paired_at WHERE last_seen IS NULL"
    )
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS executor_audit (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            ts_ms INTEGER NOT NULL,
            event TEXT NOT NULL,
            node_install_id TEXT,
            chat_id TEXT,
            request_id TEXT,
            actor TEXT,
            outcome TEXT,
            reason TEXT,
            detail TEXT
        )
        """
    )
    # Newest-first reads by node, chat or request are the audit page's queries.
    conn.execute(
        "CREATE INDEX IF NOT EXISTS idx_executor_audit_node_ts "
        "ON executor_audit (node_install_id, ts_ms DESC, id DESC)"
    )
    conn.execute(
        "CREATE INDEX IF NOT EXISTS idx_executor_audit_chat_ts "
        "ON executor_audit (chat_id, ts_ms DESC, id DESC)"
    )
    conn.execute(
        "CREATE INDEX IF NOT EXISTS idx_executor_audit_request "
        "ON executor_audit (request_id, ts_ms DESC, id DESC)"
    )
    # Durable executor runs (see core.executor.runs): one row per
    # dispatched terminal run, with the output streamed so far and the
    # terminal outcome. A run survives the client closing, the channel
    # dropping and the hub restarting; startup reconciliation settles
    # any row still "running" as interrupted.
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS executor_runs (
            request_id TEXT PRIMARY KEY,
            chat_id TEXT,
            node_install_id TEXT,
            tool TEXT,
            command TEXT,
            working_folder TEXT,
            approved INTEGER NOT NULL DEFAULT 0,
            status TEXT NOT NULL,
            reason TEXT,
            output TEXT NOT NULL DEFAULT '',
            output_chars INTEGER NOT NULL DEFAULT 0,
            exit_code INTEGER,
            duration_ms INTEGER,
            truncated INTEGER NOT NULL DEFAULT 0,
            sandbox_level TEXT,
            sandbox_backend TEXT,
            -- Nullable on purpose: unknown until the node reports what
            -- actually ran. A running run must not read as "not
            -- isolated" before it has reported anything.
            os_isolated INTEGER,
            created_at INTEGER NOT NULL,
            updated_at INTEGER NOT NULL,
            completed_at INTEGER
        )
        """
    )
    # Runs recorded before the sandbox columns existed backfill below.
    run_columns = {
        row[1] for row in conn.execute("PRAGMA table_info(executor_runs)").fetchall()
    }
    for column, spec in (
        ("sandbox_level", "TEXT"),
        ("sandbox_backend", "TEXT"),
        ("os_isolated", "INTEGER"),
    ):
        if column not in run_columns:
            conn.execute(f"ALTER TABLE executor_runs ADD COLUMN {column} {spec}")
    conn.execute(
        "CREATE INDEX IF NOT EXISTS idx_executor_runs_chat "
        "ON executor_runs (chat_id, created_at DESC, request_id DESC)"
    )
    conn.execute(
        "CREATE INDEX IF NOT EXISTS idx_executor_runs_node_status "
        "ON executor_runs (node_install_id, status)"
    )
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS paired_hubs (
            hub_install_id TEXT PRIMARY KEY,
            public_key TEXT,
            base_url TEXT,
            paired_at INTEGER,
            revoked_at INTEGER
        )
        """
    )
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS channel_nonces (
            nonce TEXT,
            node_install_id TEXT,
            expires_at INTEGER,
            PRIMARY KEY (nonce, node_install_id)
        )
        """
    )
    conn.commit()


def _connection() -> sqlite3.Connection:
    path = db_path()
    ensure_dir(path.parent)
    try:
        os.chmod(path.parent, 0o700)
    except OSError:
        pass

    conn = connect_studio_db(path, timeout = 5.0)
    conn.row_factory = sqlite3.Row
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass

    with _SCHEMA_LOCK:
        if path.resolve() not in _SCHEMA_READY:
            try:
                _ensure_schema(conn)
            except Exception:
                conn.close()
                raise
            _SCHEMA_READY.add(path.resolve())
    return conn


def _code_hash(code: str) -> str:
    return hashlib.sha256(code.encode("utf-8")).hexdigest()


def issue_pairing_code(now_ms: int, ttl_ms: int = 600_000) -> str:
    """Create a one-time code, store its digest, and return the raw code once.

    Used and expired codes can never be redeemed again, so issuing a code also
    prunes them instead of letting the table grow for the life of the install.
    """
    code = secrets.token_urlsafe(32)
    conn = _connection()
    try:
        conn.execute(
            "DELETE FROM pairing_codes WHERE used_at IS NOT NULL OR expires_at <= ?",
            (int(now_ms),),
        )
        conn.execute(
            "INSERT INTO pairing_codes (code_hash, created_at, expires_at, used_at) VALUES (?, ?, ?, NULL)",
            (_code_hash(code), int(now_ms), int(now_ms) + int(ttl_ms)),
        )
        conn.commit()
    finally:
        conn.close()
    return code


def redeem_pairing_code(code: str, now_ms: int) -> bool:
    """Consume *code* if it is known, unused and unexpired; exactly one caller wins."""
    conn = _connection()
    try:
        cursor = conn.execute(
            """
            UPDATE pairing_codes
               SET used_at = ?
             WHERE code_hash = ? AND used_at IS NULL AND expires_at > ?
            """,
            (int(now_ms), _code_hash(code), int(now_ms)),
        )
        conn.commit()
        return cursor.rowcount == 1
    finally:
        conn.close()


def _capabilities_json(capabilities: dict | None) -> str | None:
    if capabilities is None:
        return None
    return json.dumps(capabilities, sort_keys = True, separators = (",", ":"))


def _node_from_row(row: sqlite3.Row) -> dict:
    from core.executor.limits import (
        normalize_chat_requests_per_minute,
        normalize_max_runs_per_chat,
    )
    from core.executor.tiers import (
        DEFAULT_MAX_CONCURRENT_RUNS,
        MAX_CONCURRENT_RUNS_LIMIT,
        normalize_tier,
    )

    node = dict(row)
    raw = node.pop("capabilities_json", None)
    try:
        node["capabilities"] = json.loads(raw) if raw else None
    except (TypeError, ValueError):
        node["capabilities"] = None
    node["executor_enabled"] = bool(node.get("executor_enabled"))
    # The tier mirrors what the node advertised; an old row or a value the
    # node never sent means the default tier. The limit is clamped the same
    # way so a hand-edited row cannot lift the ceiling past the cap.
    node["tier"] = normalize_tier(node.get("tier"))
    try:
        limit = int(node.get("max_concurrent_runs"))
    except (TypeError, ValueError):
        limit = DEFAULT_MAX_CONCURRENT_RUNS
    node["max_concurrent_runs"] = min(
        max(limit, 1), MAX_CONCURRENT_RUNS_LIMIT
    ) if limit else DEFAULT_MAX_CONCURRENT_RUNS
    # Per-chat fairness limits, added with the audit slice: a row written
    # before them, or a hand-edited one outside the range, reads as the
    # default, so a stale row can never lift the fairness cap.
    node["max_runs_per_chat"] = normalize_max_runs_per_chat(
        node.get("max_runs_per_chat")
    )
    node["chat_requests_per_minute"] = normalize_chat_requests_per_minute(
        node.get("chat_requests_per_minute")
    )
    # The hub's per-node cap on a single transferred file, added with the
    # files slice: a row written before it, or a hand-edited one outside
    # the range, reads as the default, so a stale row can never lift the cap.
    from core.executor.tiers import normalize_max_transfer_bytes

    node["max_transfer_bytes"] = normalize_max_transfer_bytes(
        node.get("max_transfer_bytes")
    )
    return node


def record_paired_node(
    node_install_id: str,
    public_key: str,
    display_name: str,
    now_ms: int,
    *,
    capabilities: dict | None = None,
    version: str | None = None,
    executor_enabled: bool = False,
    last_seen_ms: int | None = None,
) -> None:
    """Record or refresh one node grant; a fresh pairing clears an earlier revoke.

    An unrevoked grant with a different key is refused: re-pairing must not silently
    rebind a pinned identity. The same key is idempotent, and a revoked grant may be
    replaced by a new key. Pairing also records what the node advertised about
    itself; a re-pair refreshes the advertisement and the last-seen time.
    """
    conn = _connection()
    try:
        conn.execute("BEGIN IMMEDIATE")
        existing = conn.execute(
            "SELECT public_key, revoked_at FROM paired_nodes WHERE node_install_id = ?",
            (node_install_id,),
        ).fetchone()
        if (
            existing is not None
            and existing["revoked_at"] is None
            and existing["public_key"] != public_key
        ):
            raise KeyConflictError(
                "This node is already paired with a different public key; "
                "revoke the existing grant before pairing it again."
            )
        conn.execute(
            """
            INSERT INTO paired_nodes (node_install_id, public_key, display_name, paired_at, revoked_at, capabilities_json, version, last_seen, executor_enabled)
            VALUES (?, ?, ?, ?, NULL, ?, ?, ?, ?)
            ON CONFLICT(node_install_id) DO UPDATE SET
                public_key = excluded.public_key,
                display_name = excluded.display_name,
                paired_at = excluded.paired_at,
                revoked_at = NULL,
                capabilities_json = excluded.capabilities_json,
                version = excluded.version,
                last_seen = excluded.last_seen,
                executor_enabled = excluded.executor_enabled
            """,
            (
                node_install_id,
                public_key,
                display_name,
                int(now_ms),
                _capabilities_json(capabilities),
                version,
                int(last_seen_ms) if last_seen_ms is not None else int(now_ms),
                1 if executor_enabled else 0,
            ),
        )
        conn.commit()
    except BaseException:
        conn.rollback()
        raise
    finally:
        conn.close()


def update_paired_node_status(
    node_install_id: str,
    *,
    capabilities: dict | None,
    version: str | None,
    executor_enabled: bool,
    now_ms: int,
) -> bool:
    """Refresh one node's advertisement and last-seen time; ``False`` when the node
    is unknown or revoked. A status update never revives a revoked grant."""
    conn = _connection()
    try:
        cursor = conn.execute(
            """
            UPDATE paired_nodes
               SET capabilities_json = ?, version = ?, last_seen = ?, executor_enabled = ?
             WHERE node_install_id = ? AND revoked_at IS NULL
            """,
            (
                _capabilities_json(capabilities),
                version,
                int(now_ms),
                1 if executor_enabled else 0,
                node_install_id,
            ),
        )
        conn.commit()
        return cursor.rowcount > 0
    finally:
        conn.close()


def touch_node_last_seen(node_install_id: str, now_ms: int) -> bool:
    """Refresh only one node's last-seen time; ``False`` when unknown or revoked.

    The channel heartbeat calls this, so a live node stays fresh without
    rewriting its advertisement on every beat. It never revives a revoked grant.
    """
    conn = _connection()
    try:
        cursor = conn.execute(
            """
            UPDATE paired_nodes
               SET last_seen = ?
             WHERE node_install_id = ? AND revoked_at IS NULL
            """,
            (int(now_ms), node_install_id),
        )
        conn.commit()
        return cursor.rowcount > 0
    finally:
        conn.close()


def record_channel_nonce(
    nonce: str, node_install_id: str, now_ms: int, ttl_ms: int = 600_000
) -> bool:
    """Claim *nonce* for one node; ``False`` when that nonce was already used.

    A channel hello is accepted only with a fresh nonce, so a replayed hello
    cannot resume another node's session. Nonces live for the same window the
    hub accepts timestamps in, and expired ones are pruned on claim.
    """
    conn = _connection()
    try:
        conn.execute(
            "DELETE FROM channel_nonces WHERE expires_at <= ?",
            (int(now_ms),),
        )
        cursor = conn.execute(
            """
            INSERT OR IGNORE INTO channel_nonces (nonce, node_install_id, expires_at)
            VALUES (?, ?, ?)
            """,
            (nonce, node_install_id, int(now_ms) + int(ttl_ms)),
        )
        conn.commit()
        return cursor.rowcount == 1
    finally:
        conn.close()


def list_paired_nodes() -> list[dict]:
    conn = _connection()
    try:
        rows = conn.execute(
            "SELECT node_install_id, public_key, display_name, paired_at, revoked_at, "
            "capabilities_json, version, last_seen, executor_enabled, tier, "
            "max_concurrent_runs, max_runs_per_chat, chat_requests_per_minute, "
            "max_transfer_bytes "
            "FROM paired_nodes ORDER BY paired_at, node_install_id"
        ).fetchall()
        return [_node_from_row(row) for row in rows]
    finally:
        conn.close()


def set_paired_node_tier(node_install_id: str, tier: str) -> bool:
    """Record the tier a node advertised for its grant; ``False`` when unknown
    or revoked. The hub never invents a tier — it only stores what the node
    sent, so the hub cannot raise the node's ceiling."""
    from core.executor.tiers import validate_tier

    tier = validate_tier(tier)
    conn = _connection()
    try:
        cursor = conn.execute(
            "UPDATE paired_nodes SET tier = ? "
            "WHERE node_install_id = ? AND revoked_at IS NULL",
            (tier, node_install_id),
        )
        conn.commit()
        return cursor.rowcount > 0
    finally:
        conn.close()


def set_paired_node_limit(
    node_install_id: str, max_concurrent_runs: int
) -> bool:
    """Store the hub's per-node run ceiling; ``False`` when unknown or revoked.

    This is the hub-side knob: it bounds how many runs the hub will dispatch
    to this node at once. It does not touch the node's own ceiling.
    """
    from core.executor.tiers import validate_max_concurrent_runs

    max_concurrent_runs = validate_max_concurrent_runs(max_concurrent_runs)
    conn = _connection()
    try:
        cursor = conn.execute(
            "UPDATE paired_nodes SET max_concurrent_runs = ? "
            "WHERE node_install_id = ? AND revoked_at IS NULL",
            (int(max_concurrent_runs), node_install_id),
        )
        conn.commit()
        return cursor.rowcount > 0
    finally:
        conn.close()


def set_paired_node_chat_limits(
    node_install_id: str,
    *,
    max_runs_per_chat: int | None = None,
    chat_requests_per_minute: int | None = None,
) -> dict | None:
    """Store the hub's per-chat fairness limits for one node.

    Owner-set through the limits endpoint; each field is optional, so one
    call can change the per-chat run cap, the per-chat dispatch rate, or
    both. Returns the updated node row, or ``None`` when the node is
    unknown or revoked. Applies to the next dispatch, never to a run
    already going.
    """
    from core.executor.limits import (
        validate_chat_requests_per_minute,
        validate_max_runs_per_chat,
    )

    updates: dict[str, int] = {}
    if max_runs_per_chat is not None:
        updates["max_runs_per_chat"] = validate_max_runs_per_chat(max_runs_per_chat)
    if chat_requests_per_minute is not None:
        updates["chat_requests_per_minute"] = validate_chat_requests_per_minute(
            chat_requests_per_minute
        )
    if not updates:
        return None
    conn = _connection()
    try:
        sets = ", ".join(f"{column} = ?" for column in updates)
        cursor = conn.execute(
            f"UPDATE paired_nodes SET {sets} "
            "WHERE node_install_id = ? AND revoked_at IS NULL",
            (*updates.values(), node_install_id),
        )
        conn.commit()
        if cursor.rowcount == 0:
            return None
    finally:
        conn.close()
    return next(
        (
            node
            for node in list_paired_nodes()
            if node["node_install_id"] == node_install_id
        ),
        None,
    )


def set_paired_node_transfer_limit(
    node_install_id: str, max_transfer_bytes: int
) -> bool:
    """Store the hub's per-node cap on a single transferred file.

    ``False`` when unknown or revoked. This is the hub-side knob: it
    bounds how large a file the hub will send to (or fetch from) this
    node. It does not touch the node's own cap; the smaller wins.
    """
    from core.executor.tiers import validate_max_transfer_bytes

    max_transfer_bytes = validate_max_transfer_bytes(max_transfer_bytes)
    conn = _connection()
    try:
        cursor = conn.execute(
            "UPDATE paired_nodes SET max_transfer_bytes = ? "
            "WHERE node_install_id = ? AND revoked_at IS NULL",
            (int(max_transfer_bytes), node_install_id),
        )
        conn.commit()
        return cursor.rowcount > 0
    finally:
        conn.close()


def revoke_paired_node(node_install_id: str, now_ms: int) -> bool:
    """Revoke a node grant once; ``False`` when it was already revoked or unknown."""
    conn = _connection()
    try:
        cursor = conn.execute(
            "UPDATE paired_nodes SET revoked_at = ? "
            "WHERE node_install_id = ? AND revoked_at IS NULL",
            (int(now_ms), node_install_id),
        )
        conn.commit()
        return cursor.rowcount > 0
    finally:
        conn.close()


def record_paired_hub(
    hub_install_id: str, public_key: str, base_url: str, now_ms: int
) -> None:
    """Record or refresh one hub grant; a fresh pairing clears an earlier revoke.

    An unrevoked grant with a different key is refused: re-pairing must not silently
    rebind a pinned identity. The same key is idempotent, and a revoked grant may be
    replaced by a new key.
    """
    conn = _connection()
    try:
        conn.execute("BEGIN IMMEDIATE")
        existing = conn.execute(
            "SELECT public_key, revoked_at FROM paired_hubs WHERE hub_install_id = ?",
            (hub_install_id,),
        ).fetchone()
        if (
            existing is not None
            and existing["revoked_at"] is None
            and existing["public_key"] != public_key
        ):
            raise KeyConflictError(
                "This hub is already paired with a different public key; "
                "revoke the existing grant before pairing it again."
            )
        conn.execute(
            """
            INSERT INTO paired_hubs (hub_install_id, public_key, base_url, paired_at, revoked_at)
            VALUES (?, ?, ?, ?, NULL)
            ON CONFLICT(hub_install_id) DO UPDATE SET
                public_key = excluded.public_key,
                base_url = excluded.base_url,
                paired_at = excluded.paired_at,
                revoked_at = NULL
            """,
            (hub_install_id, public_key, base_url, int(now_ms)),
        )
        conn.commit()
    except BaseException:
        conn.rollback()
        raise
    finally:
        conn.close()


def list_paired_hubs() -> list[dict]:
    conn = _connection()
    try:
        rows = conn.execute(
            "SELECT hub_install_id, public_key, base_url, paired_at, revoked_at "
            "FROM paired_hubs ORDER BY paired_at, hub_install_id"
        ).fetchall()
        return [dict(row) for row in rows]
    finally:
        conn.close()


def revoke_paired_hub(hub_install_id: str, now_ms: int) -> bool:
    """Revoke a hub grant once; ``False`` when it was already revoked or unknown."""
    conn = _connection()
    try:
        cursor = conn.execute(
            "UPDATE paired_hubs SET revoked_at = ? "
            "WHERE hub_install_id = ? AND revoked_at IS NULL",
            (int(now_ms), hub_install_id),
        )
        conn.commit()
        return cursor.rowcount > 0
    finally:
        conn.close()
