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


def record_paired_node(
    node_install_id: str, public_key: str, display_name: str, now_ms: int
) -> None:
    """Record or refresh one node grant; a fresh pairing clears an earlier revoke.

    An unrevoked grant with a different key is refused: re-pairing must not silently
    rebind a pinned identity. The same key is idempotent, and a revoked grant may be
    replaced by a new key.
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
            INSERT INTO paired_nodes (node_install_id, public_key, display_name, paired_at, revoked_at)
            VALUES (?, ?, ?, ?, NULL)
            ON CONFLICT(node_install_id) DO UPDATE SET
                public_key = excluded.public_key,
                display_name = excluded.display_name,
                paired_at = excluded.paired_at,
                revoked_at = NULL
            """,
            (node_install_id, public_key, display_name, int(now_ms)),
        )
        conn.commit()
    except BaseException:
        conn.rollback()
        raise
    finally:
        conn.close()


def list_paired_nodes() -> list[dict]:
    conn = _connection()
    try:
        rows = conn.execute(
            "SELECT node_install_id, public_key, display_name, paired_at, revoked_at "
            "FROM paired_nodes ORDER BY paired_at, node_install_id"
        ).fetchall()
        return [dict(row) for row in rows]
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
