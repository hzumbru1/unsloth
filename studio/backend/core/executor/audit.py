# SPDX-License-Identifier: AGPL-3.0-only
# Copyright 2026-present the Unsloth AI Inc. team. All rights reserved. See /studio/LICENSE.AGPL-3.0

"""Durable audit log for remote executor events.

Every remote executor event lands here, on the hub for what the hub
observes and on the node for what the node enforces locally — both sides
write to the same ``executor_audit`` table in their own ``executor.db``,
so a denial is traceable to a log line even when the channel dies before
the node's rejection reaches the hub.

Each entry carries the request id, chat id, node id, actor, timestamp and
an outcome/reason; command output is never stored, only the exit status
and duration, so the log stays small and cannot leak a run's output.
Progress is recorded as milestones (first chunk, then each 100_000
streamed chars), never as every streamed chunk.

Append-only in spirit: this module exposes record and list only. There is
no update or delete path, and no route exposes one either. Recording never
raises: a failure to write the log must not fail the dispatch it audits,
so errors are swallowed and the caller carries on.
"""

from __future__ import annotations

import time

from core.executor import grants_db

# Events, by shape. ``tool_request`` covers the whole dispatch decision:
# outcome "dispatched" when the envelope goes out, "refused" with a
# reason (tier_denied, node_busy, chat_busy, rate_limited, unknown,
# revoked, disabled, stale, unreachable) when it does not.
EVENT_TOOL_REQUEST = "tool_request"
EVENT_APPROVED = "approved"
EVENT_DENIED = "denied"
EVENT_STARTED = "started"
EVENT_PROGRESS = "progress"
EVENT_COMPLETED = "completed"
EVENT_FAILED = "failed"
EVENT_CANCELLED = "cancelled"
EVENT_REJECTED = "rejected"
EVENT_CHANNEL_CONNECTED = "channel_connected"
EVENT_CHANNEL_DISCONNECTED = "channel_disconnected"
EVENT_CHANNEL_REFUSED = "channel_refused"
# A node's terminal answer that arrived after the run already settled
# (timeout, cancel, channel close): audited and discarded, never applied
# to the settled run.
EVENT_LATE_RESULT = "late_result"
EVENT_TIER_CHANGED = "tier_changed"
EVENT_SANDBOX_LEVEL_CHANGED = "sandbox_level_changed"
EVENT_FOLDERS_CHANGED = "folders_changed"
EVENT_CEILING_CHANGED = "ceiling_changed"
EVENT_GRANT_REVOKED = "grant_revoked"
# File transfers: start, completion, failure and cancellation, each with
# the path, size and hashes — never the file's contents. Progress rows are
# milestones (each quarter of the file), never every chunk.
EVENT_TRANSFER_STARTED = "transfer_started"
EVENT_TRANSFER_PROGRESS = "transfer_progress"
EVENT_TRANSFER_COMPLETED = "transfer_completed"
EVENT_TRANSFER_FAILED = "transfer_failed"
EVENT_TRANSFER_CANCELLED = "transfer_cancelled"

# A detail is a sentence, not a transcript.
_MAX_DETAIL_CHARS = 2_000

# Progress milestones: the first streamed chunk, then each boundary crossed.
PROGRESS_MILESTONE_CHARS = 100_000


def _now_ms() -> int:
    return int(time.time() * 1000)


def _clean(value: object) -> str | None:
    if value is None:
        return None
    text = str(value)
    return text[:_MAX_DETAIL_CHARS] if len(text) > _MAX_DETAIL_CHARS else text


def record_event(
    event: str,
    *,
    node_install_id: str | None = None,
    chat_id: str | None = None,
    request_id: str | None = None,
    actor: str | None = None,
    outcome: str | None = None,
    reason: str | None = None,
    detail: str | None = None,
    now_ms: int | None = None,
) -> int | None:
    """Append one audit row; returns its id, or ``None`` when it could not
    be written. Never raises."""
    try:
        conn = grants_db._connection()
        try:
            cursor = conn.execute(
                """
                INSERT INTO executor_audit
                    (ts_ms, event, node_install_id, chat_id, request_id,
                     actor, outcome, reason, detail)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    int(now_ms) if now_ms is not None else _now_ms(),
                    str(event),
                    _clean(node_install_id),
                    _clean(chat_id),
                    _clean(request_id),
                    _clean(actor),
                    _clean(outcome),
                    _clean(reason),
                    _clean(detail),
                ),
            )
            conn.commit()
            return int(cursor.lastrowid)
        finally:
            conn.close()
    except Exception:  # noqa: BLE001 -- the audit log must never break a dispatch
        return None


def list_events(
    *,
    node_install_id: str | None = None,
    chat_id: str | None = None,
    request_id: str | None = None,
    event: str | None = None,
    limit: int = 100,
    offset: int = 0,
) -> list[dict]:
    """Newest-first audit rows matching every filter given. Never raises;
    a database that cannot be read means an empty list, not a failed page."""
    try:
        conn = grants_db._connection()
        try:
            where = []
            params: list[object] = []
            for column, value in (
                ("node_install_id", node_install_id),
                ("chat_id", chat_id),
                ("request_id", request_id),
                ("event", event),
            ):
                if value is not None:
                    where.append(f"{column} = ?")
                    params.append(value)
            clause = f"WHERE {' AND '.join(where)}" if where else ""
            rows = conn.execute(
                f"""
                SELECT id, ts_ms, event, node_install_id, chat_id, request_id,
                       actor, outcome, reason, detail
                  FROM executor_audit
                {clause}
                 ORDER BY ts_ms DESC, id DESC
                 LIMIT ? OFFSET ?
                """,
                (*params, max(1, min(int(limit), 500)), max(0, int(offset))),
            ).fetchall()
            return [dict(row) for row in rows]
        finally:
            conn.close()
    except Exception:  # noqa: BLE001 -- a missing log is an empty page, not a crash
        return []
