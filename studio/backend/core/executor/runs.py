# SPDX-License-Identifier: AGPL-3.0-only
# Copyright 2026-present the Unsloth AI Inc. team. All rights reserved. See /studio/LICENSE.AGPL-3.0

"""Durable records for remote executor runs, on the hub.

A terminal dispatch is a run: request id, chat id, node, command, working
folder, approval, status, the output streamed so far, and the exit status.
The record is created when the dispatch goes out, appended to as progress
frames arrive, and closed with a terminal outcome — so a run survives the
client closing, the channel dropping, and the hub restarting. Reopening
the chat reattaches to the record and replays the output recorded so far;
reattach replays, it never re-runs the command, because there is no code
path that re-sends a tool request for an existing request id.

The table lives in the same ``executor.db`` as the grants and the audit
log (see ``core.executor.grants_db``). Statuses:

- ``running`` — dispatched, awaiting the node's terminal answer.
- ``completed`` — the node answered ok (exit code recorded).
- ``failed`` — the node errored or timed out, or the channel closed
  mid-run (``reason`` names it: ``timeout``, ``channel_closed``, ...).
- ``cancelled`` — the user stopped the run.
- ``rejected`` — the node refused to run it at all.
- ``interrupted`` — the run was still in flight when the hub went down.
  Only startup reconciliation writes this status: the hub never observed
  the ending, so it records the interruption instead of guessing one.
  The node kills its process group when the channel drops, so nothing
  keeps running headless after the hub goes away.

Like the audit log, nothing here ever raises: a failure to write the
record must not fail the dispatch it describes. Terminal transitions
happen only from ``running``, so a late result cannot overwrite an
outcome reconciliation already settled, and a reconciled run is never
re-executed.
"""

from __future__ import annotations

import time

from core.executor import audit, grants_db

STATUS_RUNNING = "running"
STATUS_COMPLETED = "completed"
STATUS_FAILED = "failed"
STATUS_CANCELLED = "cancelled"
STATUS_REJECTED = "rejected"
STATUS_INTERRUPTED = "interrupted"

TERMINAL_STATUSES = frozenset(
    {
        STATUS_COMPLETED,
        STATUS_FAILED,
        STATUS_CANCELLED,
        STATUS_REJECTED,
        STATUS_INTERRUPTED,
    }
)

# The node already bounds terminal output at NODE_TOOL_OUTPUT_MAX_CHARS
# (400_000 chars); the hub stores at most that much per run, so a chatty
# command cannot grow the table without bound.
MAX_STORED_OUTPUT_CHARS = 400_000
# The list endpoint returns a preview of this many chars per run, with
# the full length in ``output_chars``; the single-run endpoint returns
# the whole stored output.
LIST_OUTPUT_PREVIEW_CHARS = 8_000


def _now_ms() -> int:
    return int(time.time() * 1000)


def _row_to_dict(row) -> dict:
    return {
        "request_id": row["request_id"],
        "chat_id": row["chat_id"],
        "node_install_id": row["node_install_id"],
        "tool": row["tool"],
        "command": row["command"],
        "working_folder": row["working_folder"],
        "approved": bool(row["approved"]),
        "status": row["status"],
        "reason": row["reason"],
        "output": row["output"] or "",
        "output_chars": int(row["output_chars"] or 0),
        "exit_code": row["exit_code"],
        "duration_ms": row["duration_ms"],
        "truncated": bool(row["truncated"]),
        # What confined the run, as it actually ran: the level the
        # dispatch expected, replaced on close by the node's answer.
        # ``None`` for a run recorded before these columns existed, or
        # for a tool with no subprocess to confine — and for a run
        # still going, whose isolation is unknown until the node
        # reports it. Never ``False`` by default: a running run must
        # not read as "not isolated" before it has reported anything.
        "sandbox_level": row["sandbox_level"],
        "sandbox_backend": row["sandbox_backend"],
        "os_isolated": (
            bool(row["os_isolated"]) if row["os_isolated"] is not None else None
        ),
        "created_at": int(row["created_at"]),
        "updated_at": int(row["updated_at"]),
        "completed_at": row["completed_at"],
    }


def create_run(
    *,
    request_id: str,
    chat_id: str,
    node_install_id: str,
    tool: str = "terminal",
    command: str = "",
    working_folder: str | None = None,
    approved: bool = False,
    sandbox_level: str | None = None,
    now_ms: int | None = None,
) -> bool:
    """Insert one run in status ``running``; ``False`` when it already exists
    or could not be written. Never raises. ``sandbox_level`` is the
    confinement the dispatch expects, from the node's advertisement;
    the node's answer replaces it on close with what actually ran."""
    try:
        conn = grants_db._connection()
        try:
            now = int(now_ms) if now_ms is not None else _now_ms()
            cursor = conn.execute(
                """
                INSERT OR IGNORE INTO executor_runs
                    (request_id, chat_id, node_install_id, tool, command,
                     working_folder, approved, status, reason, output,
                     output_chars, exit_code, duration_ms, truncated,
                     sandbox_level, sandbox_backend, os_isolated,
                     created_at, updated_at, completed_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, NULL, '', 0, NULL, NULL, 0,
                        ?, NULL, NULL, ?, ?, NULL)
                """,
                (
                    str(request_id),
                    str(chat_id),
                    str(node_install_id),
                    str(tool),
                    str(command or ""),
                    str(working_folder) if working_folder is not None else None,
                    1 if approved else 0,
                    STATUS_RUNNING,
                    str(sandbox_level) if sandbox_level is not None else None,
                    now,
                    now,
                ),
            )
            conn.commit()
            return cursor.rowcount == 1
        finally:
            conn.close()
    except Exception:  # noqa: BLE001 -- the record must never break a dispatch
        return False


def append_output(request_id: str, text: str, *, now_ms: int | None = None) -> None:
    """Append streamed text to a run's recorded output, up to the cap.

    Only a run still ``running`` grows: a chunk that arrives after the
    terminal outcome is dropped, never appended to a finished record.
    Past the cap the text is cut and the run is marked truncated. Never
    raises.
    """
    if not text:
        return
    try:
        conn = grants_db._connection()
        try:
            now = int(now_ms) if now_ms is not None else _now_ms()
            row = conn.execute(
                "SELECT output_chars, truncated FROM executor_runs "
                "WHERE request_id = ? AND status = ?",
                (str(request_id), STATUS_RUNNING),
            ).fetchone()
            if row is None:
                return
            stored = int(row["output_chars"] or 0)
            room = MAX_STORED_OUTPUT_CHARS - stored
            if room <= 0:
                if not row["truncated"]:
                    conn.execute(
                        "UPDATE executor_runs SET truncated = 1, updated_at = ? "
                        "WHERE request_id = ?",
                        (now, str(request_id)),
                    )
                    conn.commit()
                return
            accepted = text[:room]
            conn.execute(
                "UPDATE executor_runs "
                "SET output = output || ?, output_chars = output_chars + ?, "
                "    truncated = ?, updated_at = ? "
                "WHERE request_id = ? AND status = ?",
                (
                    accepted,
                    len(accepted),
                    1 if len(accepted) < len(text) else int(row["truncated"] or 0),
                    now,
                    str(request_id),
                    STATUS_RUNNING,
                ),
            )
            conn.commit()
        finally:
            conn.close()
    except Exception:  # noqa: BLE001 -- the record must never break a dispatch
        return


def finish_run(
    request_id: str,
    *,
    status: str,
    reason: str | None = None,
    exit_code: int | None = None,
    duration_ms: int | None = None,
    output: str | None = None,
    truncated: bool | None = None,
    sandbox_level: str | None = None,
    sandbox_backend: str | None = None,
    os_isolated: bool | None = None,
    now_ms: int | None = None,
) -> bool:
    """Close a run with its terminal outcome; ``True`` when it transitioned.

    Only a run still ``running`` moves: a second terminal call is a
    no-op, so a late result cannot overwrite an outcome reconciliation
    already settled. When the node's result carries output longer than
    what streamed in — a progress frame dropped because no callback was
    registered — the result's output is authoritative and replaces the
    recorded prefix; it never shortens what the user already saw
    streaming. Never raises. The sandbox fields, when given, replace the
    level the dispatch expected with what the node reports actually ran.
    """
    if status not in TERMINAL_STATUSES:
        return False
    try:
        conn = grants_db._connection()
        try:
            now = int(now_ms) if now_ms is not None else _now_ms()
            row = conn.execute(
                "SELECT output, output_chars, truncated FROM executor_runs "
                "WHERE request_id = ? AND status = ?",
                (str(request_id), STATUS_RUNNING),
            ).fetchone()
            if row is None:
                return False
            stored_output = row["output"] or ""
            stored_chars = int(row["output_chars"] or 0)
            stored_truncated = bool(row["truncated"])
            if output is not None and len(output) > len(stored_output):
                new_output = output[:MAX_STORED_OUTPUT_CHARS]
                new_chars = len(new_output)
                new_truncated = (
                    True
                    if len(output) > MAX_STORED_OUTPUT_CHARS
                    else bool(truncated) if truncated is not None else stored_truncated
                )
            else:
                new_output = stored_output
                new_chars = stored_chars
                new_truncated = (
                    bool(truncated) if truncated is not None else stored_truncated
                )
            cursor = conn.execute(
                """
                UPDATE executor_runs
                   SET status = ?, reason = ?, output = ?, output_chars = ?,
                       exit_code = ?, duration_ms = ?, truncated = ?,
                       sandbox_level = COALESCE(?, sandbox_level),
                       sandbox_backend = COALESCE(?, sandbox_backend),
                       os_isolated = COALESCE(?, os_isolated),
                       updated_at = ?, completed_at = ?
                 WHERE request_id = ? AND status = ?
                """,
                (
                    status,
                    str(reason) if reason is not None else None,
                    new_output,
                    new_chars,
                    int(exit_code) if exit_code is not None else None,
                    int(duration_ms) if duration_ms is not None else None,
                    1 if new_truncated else 0,
                    str(sandbox_level) if sandbox_level is not None else None,
                    str(sandbox_backend) if sandbox_backend is not None else None,
                    1 if os_isolated is True else 0 if os_isolated is False else None,
                    now,
                    now,
                    str(request_id),
                    STATUS_RUNNING,
                ),
            )
            conn.commit()
            return cursor.rowcount == 1
        finally:
            conn.close()
    except Exception:  # noqa: BLE001 -- the record must never break a dispatch
        return False


def get_run(request_id: str) -> dict | None:
    """One run by request id, with its full stored output, or ``None``."""
    try:
        conn = grants_db._connection()
        try:
            row = conn.execute(
                "SELECT * FROM executor_runs WHERE request_id = ?",
                (str(request_id),),
            ).fetchone()
            return _row_to_dict(row) if row is not None else None
        finally:
            conn.close()
    except Exception:  # noqa: BLE001 -- a missing record is None, not a crash
        return None


def list_runs(
    *,
    chat_id: str | None = None,
    node_install_id: str | None = None,
    status: str | None = None,
    limit: int = 20,
    output_preview_chars: int | None = LIST_OUTPUT_PREVIEW_CHARS,
) -> list[dict]:
    """Runs newest first, matching every filter given.

    ``output_preview_chars`` caps the returned ``output`` to a preview
    (``None`` returns it whole); ``output_chars`` always carries the
    full stored length, so a caller can tell a preview from the whole
    output. Never raises; a database that cannot be read is an empty list.
    """
    try:
        conn = grants_db._connection()
        try:
            where = []
            params: list[object] = []
            if output_preview_chars is None:
                output_expr = "output"
            else:
                # The substr placeholder is first in the SQL text, so its
                # value goes first in the parameter list.
                output_expr = "substr(output, 1, ?)"
                params.append(int(output_preview_chars))
            for column, value in (
                ("chat_id", chat_id),
                ("node_install_id", node_install_id),
                ("status", status),
            ):
                if value is not None:
                    where.append(f"{column} = ?")
                    params.append(value)
            clause = f"WHERE {' AND '.join(where)}" if where else ""
            rows = conn.execute(
                f"""
                SELECT request_id, chat_id, node_install_id, tool, command,
                       working_folder, approved, status, reason,
                       {output_expr} AS output,
                       output_chars, exit_code, duration_ms, truncated,
                       sandbox_level, sandbox_backend, os_isolated,
                       created_at, updated_at, completed_at
                  FROM executor_runs
                {clause}
                 ORDER BY created_at DESC, request_id DESC
                 LIMIT ?
                """,
                (*params, max(1, min(int(limit), 50))),
            ).fetchall()
            return [_row_to_dict(row) for row in rows]
        finally:
            conn.close()
    except Exception:  # noqa: BLE001 -- a missing list is empty, not a crash
        return []


def list_running() -> list[dict]:
    """Every run still ``running``, oldest first. Never raises."""
    try:
        conn = grants_db._connection()
        try:
            rows = conn.execute(
                "SELECT * FROM executor_runs WHERE status = ? "
                "ORDER BY created_at, request_id",
                (STATUS_RUNNING,),
            ).fetchall()
            return [_row_to_dict(row) for row in rows]
        finally:
            conn.close()
    except Exception:  # noqa: BLE001 -- a missing list is empty, not a crash
        return []


def reconcile_interrupted_runs(
    *, reason: str = "hub_restart", now_ms: int | None = None
) -> list[str]:
    """Mark every run still ``running`` as ``interrupted``.

    This is the hub-startup reconciliation: a run in flight when the hub
    went down has no observed ending — the node killed its process group
    when the channel dropped — so it gets the definitive outcome
    ``interrupted`` with the named reason, never a silent re-execution
    and never a ``running`` row left hanging. Each settled run also gets
    an audit row, so the interruption is visible in the audit log as well
    as in the chat's run list. Returns the settled request ids.
    Never raises.
    """
    settled: list[str] = []
    try:
        running = list_running()
        if not running:
            return settled
        now = int(now_ms) if now_ms is not None else _now_ms()
        for run in running:
            if finish_run(
                run["request_id"],
                status = STATUS_INTERRUPTED,
                reason = reason,
                now_ms = now,
            ):
                settled.append(run["request_id"])
                audit.record_event(
                    audit.EVENT_FAILED,
                    node_install_id = run["node_install_id"],
                    chat_id = run["chat_id"],
                    request_id = run["request_id"],
                    actor = "owner",
                    outcome = "interrupted",
                    reason = reason,
                    detail = (
                        "The run was still in flight when the hub went "
                        "down; the node killed its process group when the "
                        "channel dropped. It was not re-executed."
                    ),
                )
        return settled
    except Exception:  # noqa: BLE001 -- reconciliation must never break startup
        return settled
