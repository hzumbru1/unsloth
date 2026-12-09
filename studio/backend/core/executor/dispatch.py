# SPDX-License-Identifier: AGPL-3.0-only
# Copyright 2026-present the Unsloth AI Inc. team. All rights reserved. See /studio/LICENSE.AGPL-3.0

"""Dispatch a tool request from the hub to a node's live channel.

This is the hub side of the channel, factored out of the routes so the
tool loops (which must not import route modules) can call it. The flow:

1. resolve the target — unknown, revoked, disabled or stale fails here,
   before anything is sent;
2. the node must have a live channel — an unreachable node fails visibly,
   with no fallback to another machine or to local execution;
3. send the ``tool_request`` envelope (carrying the destructive approval,
   when the chat already granted it for this request id) and wait for the
   terminal answer — ``tool_result`` or ``tool_reject`` — until the
   deadline plus a short grace window for a late result;
4. ``tool_progress`` frames stream to ``on_progress`` as they arrive.

The synchronous wrapper exists for the tool loops, which execute tools on
worker threads: it drives the dispatch on the event loop the channel was
registered on and polls the caller's cancel event while waiting, sending
``tool_cancel`` when the user stops the run.
"""

from __future__ import annotations

import asyncio
import concurrent.futures
import threading
import time
import uuid
from typing import Callable

from core.executor.channel import (
    registry,
    tool_request_envelope,
)
from core.executor.targets import TargetUnavailableError, resolve_executor_target

# A result that arrives shortly after the deadline still lands instead of
# being reported as a timeout; past this the hub stops listening.
TOOL_RESULT_GRACE_S = 10.0


def _now_ms() -> int:
    return int(time.time() * 1000)


def format_remote_tool_result(
    outcome: dict, *, node_display_name: str | None = None
) -> str:
    """Turn a node's terminal answer into the tool result the model sees.

    The shape matches the local terminal tool: the output, prefixed with
    the exit code when the command failed. A rejection names its reason
    and the node, so the model (and the user reading the transcript) can
    tell a refusal from a command that ran and failed.
    """
    node = node_display_name or "the remote node"
    if outcome.get("status") == "rejected":
        reason = outcome.get("reason") or "rejected"
        detail = outcome.get("detail") or ""
        text = f"Error: {node} refused the terminal call ({reason})."
        if detail:
            text += f" {detail}"
        return text
    if outcome.get("status") != "ok":
        detail = outcome.get("detail") or outcome.get("output") or ""
        text = f"Error: the terminal call on {node} failed."
        if detail:
            text += f" {detail}"
        return text
    output = outcome.get("output") or ""
    if outcome.get("timed_out"):
        return (
            f"Error: the command timed out on {node}."
            + (f"\nPartial output:\n{output}" if output.strip() else "")
        )
    if outcome.get("cancelled"):
        return "Execution cancelled." + (f"\n{output}" if output.strip() else "")
    exit_code = outcome.get("exit_code")
    if exit_code not in (None, 0):
        return f"Exit code {exit_code}:\n{output}" if output.strip() else f"Exit code {exit_code}."
    result = output.strip()
    if not result:
        return "(no output)"
    if outcome.get("truncated"):
        result += "\n... (output truncated)"
    return result


async def dispatch_tool_request(
    node_install_id: str,
    *,
    chat_id: str,
    tool: str,
    args: dict | None = None,
    deadline_ms: int,
    working_folder: str | None = None,
    approved: bool = False,
    on_progress: Callable[[str], None] | None = None,
) -> dict:
    """Send one tool request over a node's live channel and await its answer.

    Returns the node's terminal answer (``tool_result`` or ``tool_reject``
    as a dict). Raises ``TargetUnavailableError`` when the node cannot be
    used, ``ValueError`` for a deadline already past, ``ConnectionError``
    when the channel closes mid-request, and ``TimeoutError`` when the node
    never answers by the deadline plus grace.
    """
    resolution = resolve_executor_target(node_install_id, _now_ms())
    if not resolution.reachable:
        raise TargetUnavailableError(resolution.reason or "unknown", node_install_id)
    connection = registry.get(node_install_id)
    if connection is None or connection.websocket is None:
        raise TargetUnavailableError("unreachable", node_install_id)
    if int(deadline_ms) < _now_ms():
        raise ValueError("The tool request deadline has already passed.")
    request_id = uuid.uuid4().hex
    loop = asyncio.get_running_loop()
    future = loop.create_future()
    connection.pending[request_id] = future
    if on_progress is not None:
        connection.progress[request_id] = on_progress
    try:
        await connection.websocket.send_json(
            tool_request_envelope(
                request_id = request_id,
                chat_id = chat_id,
                tool = tool,
                args = args,
                deadline_ms = deadline_ms,
                working_folder = working_folder,
                approved = approved,
            )
        )
        timeout_s = max(
            0.0, (int(deadline_ms) - _now_ms()) / 1000.0
        ) + TOOL_RESULT_GRACE_S
        return await asyncio.wait_for(future, timeout = timeout_s)
    finally:
        connection.pending.pop(request_id, None)
        connection.progress.pop(request_id, None)
        connection.acked_request_ids.discard(request_id)


async def cancel_tool_request(node_install_id: str, request_id: str) -> bool:
    """Send ``tool_cancel`` for one in-flight request. False when no channel."""
    connection = registry.get(node_install_id)
    if connection is None or connection.websocket is None:
        return False
    try:
        await connection.websocket.send_json(
            {"type": "tool_cancel", "request_id": request_id}
        )
    except Exception:  # noqa: BLE001 -- a dying channel cannot be cancelled
        return False
    return True


def execute_remote_terminal_sync(
    node_install_id: str,
    *,
    chat_id: str,
    command: str,
    deadline_ms: int,
    working_folder: str | None = None,
    approved: bool = False,
    cancel_event: threading.Event | None = None,
    timeout_s: float | None = None,
    on_output: Callable[[str], None] | None = None,
) -> str:
    """Run one terminal command on a node, from a worker thread.

    Drives :func:`dispatch_tool_request` on the event loop the node's
    channel was registered on, polls ``cancel_event`` while waiting (and
    sends ``tool_cancel`` when it fires), and returns the model-facing
    result string. Every failure path returns a visible error string;
    nothing here raises, falls back to local execution, or retries on
    another machine.
    """
    from core.executor.remote_run import remote_terminal_is_destructive

    display_name = _node_display_name(node_install_id)
    if not command or not command.strip():
        return "No command provided."
    if remote_terminal_is_destructive({"command": command}) and not approved:
        return (
            f"Error: {display_name} refused the terminal call "
            "(destructive_denied). This command is destructive, so it needs "
            "an explicit approval before it runs on the node."
        )

    async def _dispatch() -> dict:
        outcome = await dispatch_tool_request(
            node_install_id,
            chat_id = chat_id,
            tool = "terminal",
            args = {"command": command},
            deadline_ms = deadline_ms,
            working_folder = working_folder,
            approved = approved,
            on_progress = on_output,
        )
        return outcome

    connection = registry.get(node_install_id)
    loop = connection.loop if connection is not None else None
    if loop is None or connection is None or connection.websocket is None:
        return (
            f"Error: {display_name} is not reachable. "
            "This chat will not run anywhere else."
        )
    request_future = asyncio.run_coroutine_threadsafe(_dispatch(), loop)
    # The dispatch mints the request id internally; the cancel below needs
    # it, so poll the future and cancel by id through the pending map.
    wait_s = timeout_s if timeout_s is not None else max(
        1.0, (int(deadline_ms) - _now_ms()) / 1000.0
    ) + TOOL_RESULT_GRACE_S + 5.0
    deadline_wait = time.monotonic() + wait_s
    cancelled = False
    while True:
        try:
            outcome = request_future.result(timeout = 0.25)
            break
        except concurrent.futures.TimeoutError:
            if cancel_event is not None and cancel_event.is_set():
                cancelled = True
                break
            if time.monotonic() >= deadline_wait:
                request_future.cancel()
                return (
                    f"Error: {display_name} did not answer the terminal call in time."
                )
            continue
        except TargetUnavailableError as exc:
            return (
                f"Error: {display_name} is unavailable ({exc.reason}). "
                "This chat will not run anywhere else."
            )
        except ValueError as exc:
            return f"Error: {exc}"
        except ConnectionError:
            return (
                f"Error: the channel to {display_name} closed during the terminal call."
            )
        except (TimeoutError, asyncio.TimeoutError):
            return (
                f"Error: {display_name} did not answer the terminal call in time."
            )
        except Exception as exc:  # noqa: BLE001 -- a dispatch failure is a visible error
            return f"Error: the terminal call on {display_name} failed: {exc}"
    if cancelled:
        _cancel_pending(node_install_id, loop)
        return "Execution cancelled."
    if not isinstance(outcome, dict):
        return f"Error: {display_name} answered the terminal call with an invalid result."
    return format_remote_tool_result(outcome, node_display_name = display_name)


def _cancel_pending(node_install_id: str, loop) -> None:
    """Best-effort cancel of this node's in-flight requests, from a thread."""
    connection = registry.get(node_install_id)
    if connection is None:
        return
    for request_id in list(connection.pending):
        asyncio.run_coroutine_threadsafe(
            cancel_tool_request(node_install_id, request_id), loop
        )


def _node_display_name(node_install_id: str) -> str:
    from core.executor import grants_db

    try:
        for node in grants_db.list_paired_nodes():
            if node["node_install_id"] == node_install_id:
                return node.get("display_name") or f"Executor {node_install_id[:12]}…"
    except Exception:  # noqa: BLE001 -- a missing name never blocks the error
        pass
    return f"Executor {node_install_id[:12]}…"


# Backwards-compatible name: the route used to own the dispatch.
__all__ = [
    "TOOL_RESULT_GRACE_S",
    "cancel_tool_request",
    "dispatch_tool_request",
    "execute_remote_terminal_sync",
    "format_remote_tool_result",
]
