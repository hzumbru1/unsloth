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

Every dispatch is also a durable run (see ``core.executor.runs``): the
record is created once the dispatch is past every gate, appended to as
progress frames arrive, and closed with the terminal outcome — so a run
survives the client closing, the channel dropping and the hub restarting,
and reopening the chat reattaches to the record and replays its output
instead of re-running the command.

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

from core.executor import audit, runs
from core.executor.channel import (
    registry,
    tool_request_envelope,
)
from core.executor.limits import (
    RateLimitError,
    chat_rate_limiter,
)
from core.executor.sandbox import SandboxRefusedError
from core.executor.targets import TargetUnavailableError, resolve_executor_target

# A result that arrives shortly after the deadline still lands instead of
# being reported as a timeout; past this the hub stops listening.
TOOL_RESULT_GRACE_S = 10.0

# Every hub-side audit row is written by the installation owner: the
# executor routes and the tool loops admit no other actor.
ACTOR_OWNER = "owner"


class TierDeniedError(Exception):
    """The node's tier refuses this tool call; ``detail`` names the tier and why."""

    def __init__(self, reason: str, detail: str):
        super().__init__(detail)
        self.reason = reason
        self.detail = detail


class NodeBusyError(Exception):
    """The node is already running its ceiling of concurrent runs."""

    def __init__(self, node_install_id: str, limit: int, active: int):
        super().__init__(
            f"Executor target {node_install_id} is already running "
            f"{active} commands (limit {limit})."
        )
        self.node_install_id = node_install_id
        self.limit = limit
        self.active = active


class ChatBusyError(Exception):
    """One chat already holds its fairness cap of runs on this node."""

    def __init__(self, node_install_id: str, chat_id: str, limit: int, active: int):
        super().__init__(
            f"Chat {chat_id} is already running {active} command(s) on "
            f"{node_install_id} (limit {limit} per chat)."
        )
        self.node_install_id = node_install_id
        self.chat_id = chat_id
        self.limit = limit
        self.active = active


class DuplicateRequestError(Exception):
    """This request id was already dispatched; ``existing_status`` is the
    run it belongs to (``running`` or its terminal outcome). A retry after
    a dropped acknowledgement is refused with this, never run twice."""

    def __init__(self, request_id: str, existing_status: str):
        super().__init__(
            f"Tool request {request_id} was already dispatched "
            f"(run is {existing_status})."
        )
        self.request_id = request_id
        self.existing_status = existing_status


def acquire_run_slot(connection, resolution, chat_id: str) -> None:
    """Claim one run slot on a node for one chat, or raise.

    The per-node ceiling and the per-chat fairness cap share this check:
    terminal dispatches and file transfers both call it, so a transfer
    holds a slot exactly like a terminal run and is refused with the same
    named reasons (``node_busy``, ``chat_busy``). The caller must release
    the slot with :func:`release_run_slot`; there is no queue, matching
    the no-queueing rule.
    """
    if connection.active_runs >= resolution.max_concurrent_runs:
        raise NodeBusyError(
            resolution.node_install_id,
            resolution.max_concurrent_runs,
            connection.active_runs,
        )
    chat_active = connection.active_by_chat.get(chat_id, 0)
    if chat_active >= resolution.max_runs_per_chat:
        raise ChatBusyError(
            resolution.node_install_id,
            chat_id,
            resolution.max_runs_per_chat,
            chat_active,
        )
    connection.active_runs += 1
    connection.active_by_chat[chat_id] = chat_active + 1


def release_run_slot(connection, chat_id: str) -> None:
    """Give back a slot claimed by :func:`acquire_run_slot`."""
    connection.active_runs = max(0, connection.active_runs - 1)
    remaining = connection.active_by_chat.get(chat_id, 0) - 1
    if remaining > 0:
        connection.active_by_chat[chat_id] = remaining
    else:
        connection.active_by_chat.pop(chat_id, None)


def _advertised_sandbox(resolution) -> dict | None:
    """The sandbox capability a node advertised, when it sent a valid one."""
    capabilities = resolution.capabilities
    if not isinstance(capabilities, dict):
        return None
    sandbox = capabilities.get("sandbox")
    return sandbox if isinstance(sandbox, dict) else None


def _sandbox_detail(sandbox: dict | None) -> str:
    """One line naming a run's confinement, for an audit row or a run record."""
    if not isinstance(sandbox, dict):
        return ""
    level = sandbox.get("level")
    backend = sandbox.get("backend")
    os_isolated = sandbox.get("os_isolated") is True
    if level == "off":
        return " Sandbox off (full-tier grant)."
    if os_isolated:
        return f" Sandbox {level} via {backend or 'OS sandbox'}, OS-isolated."
    if level == "low":
        return " Sandbox low, policy jail only."
    return f" Sandbox {level or 'unknown'}."


def _check_advertised_sandbox(
    resolution, *, request_id: str | None, chat_id: str, node_install_id: str
) -> None:
    """Refuse a terminal dispatch to a node that advertises no sandbox.

    The node re-enforces the same rule on receipt with a fresh probe,
    so this is a fast path, never the authority. A node that does not
    advertise sandbox capability at all predates this slice: the hub
    cannot verify it, so the dispatch proceeds and the node enforces.
    """
    from core.executor.sandbox import SandboxRefusedError

    sandbox = _advertised_sandbox(resolution)
    if sandbox is None:
        return
    if sandbox.get("effective_level") == "high" and sandbox.get("available") is False:
        reason = sandbox.get("reason") or "no working OS sandbox backend"
        detail = (
            "The node cannot run commands in the OS sandbox "
            f"({reason}), and its sandbox level is high, so the run is "
            "refused rather than run unsandboxed."
        )
        audit.record_event(
            audit.EVENT_TOOL_REQUEST,
            node_install_id = node_install_id,
            chat_id = chat_id,
            request_id = request_id,
            actor = ACTOR_OWNER,
            outcome = "refused",
            reason = "sandbox_unavailable",
            detail = detail,
        )
        raise SandboxRefusedError("sandbox_unavailable", detail)


def check_hub_tier(
    resolution,
    *,
    tool: str = "terminal",
    args: dict | None = None,
    working_folder: str | None = None,
    approved: bool = False,
) -> None:
    """Enforce the node's tier on the hub, before dispatching a tool call.

    Raises :class:`TierDeniedError` with a detail naming the tier and the
    refused command class (or the refused computer action). The node
    re-enforces the same rule on receipt with real path resolution (or
    real screen state); the hub's checks here are lexical only, so the
    node is authoritative.
    """
    if tool in ("screenshot", "computer"):
        from core.executor.computer import check_computer_tier

        allowed, reason, detail = check_computer_tier(
            resolution.tier, args = args, approved = approved
        )
        if not allowed:
            raise TierDeniedError(reason, detail)
        return
    from core.executor.remote_run import remote_terminal_is_destructive
    from core.executor.tiers import (
        check_tier,
        classify_command_classes,
        lexical_outside_read,
    )

    command = str((args or {}).get("command") or "")
    classes = classify_command_classes(command)
    destructive = remote_terminal_is_destructive({"command": command})
    outside_read = (
        lexical_outside_read(command, working_folder)
        if resolution.tier == "restricted"
        else None
    )
    allowed, reason, detail = check_tier(
        resolution.tier,
        classes = classes,
        destructive = destructive,
        approved = approved,
        outside_read = outside_read,
    )
    if not allowed:
        raise TierDeniedError(reason, detail)


def _channel_close_reason(node_install_id: str) -> str:
    """Why a channel that just closed ended the run: ``revoked`` when the
    grant was cut while the run was in flight, ``channel_closed``
    otherwise. A revoke that lands mid-run closes the run as revoked,
    not as a generic channel drop. Never raises."""
    try:
        from core.executor import grants_db

        for node in grants_db.list_paired_nodes():
            if node["node_install_id"] == node_install_id:
                return (
                    "revoked"
                    if node.get("revoked_at") is not None
                    else "channel_closed"
                )
    except Exception:  # noqa: BLE001 -- a missing grant store means channel_closed
        pass
    return "channel_closed"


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
    request_id: str | None = None,
) -> dict:
    """Send one tool request over a node's live channel and await its answer.

    Returns the node's terminal answer (``tool_result`` or ``tool_reject``
    as a dict). Raises ``TargetUnavailableError`` when the node cannot be
    used, ``ValueError`` for a deadline already past, ``ConnectionError``
    when the channel closes mid-request, ``TimeoutError`` when the node
    never answers by the deadline plus grace, and
    ``DuplicateRequestError`` when the request id was already dispatched.

    Every decision lands in the audit log: the dispatch, a refusal
    (tier, node busy, chat busy, rate limit, unreachable), progress
    milestones (first chunk, then each 100_000 streamed chars — never every
    chunk), and the terminal outcome. A caller may supply ``request_id``
    so its own pre-checks and this dispatch share one auditable id; when
    it does not, one is minted here.
    """
    resolution = resolve_executor_target(node_install_id, _now_ms())
    if not resolution.reachable:
        audit.record_event(
            audit.EVENT_TOOL_REQUEST,
            node_install_id = node_install_id,
            chat_id = chat_id,
            request_id = request_id,
            actor = ACTOR_OWNER,
            outcome = "refused",
            reason = resolution.reason,
            detail = f"Executor target is {resolution.reason}.",
        )
        raise TargetUnavailableError(resolution.reason or "unknown", node_install_id)
    # A repeated request id is a retry of a dispatch that already happened,
    # not a new run: refuse it visibly instead of running the command
    # twice. The create_run check below is the atomic backstop for two
    # dispatches that pass this read together.
    if request_id is not None:
        existing = runs.get_run(request_id)
        if existing is not None:
            audit.record_event(
                audit.EVENT_TOOL_REQUEST,
                node_install_id = node_install_id,
                chat_id = chat_id,
                request_id = request_id,
                actor = ACTOR_OWNER,
                outcome = "refused",
                reason = "duplicate_request",
                detail = (
                    "This tool request was already dispatched; its run is "
                    f"{existing['status']}."
                ),
            )
            raise DuplicateRequestError(request_id, existing["status"])
    connection = registry.get(node_install_id)
    if connection is None or connection.websocket is None:
        audit.record_event(
            audit.EVENT_TOOL_REQUEST,
            node_install_id = node_install_id,
            chat_id = chat_id,
            request_id = request_id,
            actor = ACTOR_OWNER,
            outcome = "refused",
            reason = "unreachable",
            detail = "The node has no live channel.",
        )
        raise TargetUnavailableError("unreachable", node_install_id)
    if int(deadline_ms) < _now_ms():
        raise ValueError("The tool request deadline has already passed.")
    if tool in ("terminal", "screenshot", "computer"):
        # The hub refuses first, so a tier-denied call never crosses the
        # channel; the node re-enforces the same rule on receipt.
        try:
            check_hub_tier(
                resolution,
                tool = tool,
                args = args,
                working_folder = working_folder,
                approved = approved,
            )
        except TierDeniedError as exc:
            audit.record_event(
                audit.EVENT_TOOL_REQUEST,
                node_install_id = node_install_id,
                chat_id = chat_id,
                request_id = request_id,
                actor = ACTOR_OWNER,
                outcome = "refused",
                reason = exc.reason,
                detail = exc.detail,
            )
            raise
    if tool == "terminal":
        # A node advertising high with no working backend is refused
        # before anything is sent; the node re-enforces on receipt.
        _check_advertised_sandbox(
            resolution,
            request_id = request_id,
            chat_id = chat_id,
            node_install_id = node_install_id,
        )
    # The per-node ceiling and the per-chat cap share one check (see
    # acquire_run_slot): a refused dispatch never holds a slot.
    try:
        acquire_run_slot(connection, resolution, chat_id)
    except NodeBusyError:
        audit.record_event(
            audit.EVENT_TOOL_REQUEST,
            node_install_id = node_install_id,
            chat_id = chat_id,
            request_id = request_id,
            actor = ACTOR_OWNER,
            outcome = "refused",
            reason = "node_busy",
            detail = (
                f"The node is already running {connection.active_runs} "
                f"command(s) (limit {resolution.max_concurrent_runs})."
            ),
        )
        raise
    except ChatBusyError:
        audit.record_event(
            audit.EVENT_TOOL_REQUEST,
            node_install_id = node_install_id,
            chat_id = chat_id,
            request_id = request_id,
            actor = ACTOR_OWNER,
            outcome = "refused",
            reason = "chat_busy",
            detail = (
                f"Chat {chat_id} is already running "
                f"{connection.active_by_chat.get(chat_id, 0)} command(s) "
                f"on this node (limit {resolution.max_runs_per_chat} per chat)."
            ),
        )
        raise
    # The rate check runs last, after every other gate, so a refused
    # dispatch never consumes rate budget — and a successful check counts
    # this dispatch against the chat's rolling minute.
    try:
        chat_rate_limiter.check(
            node_install_id,
            chat_id,
            resolution.chat_requests_per_minute,
            _now_ms(),
        )
    except RateLimitError as exc:
        # The slot was already claimed above; a rate refusal gives it back,
        # so a refused dispatch never holds a slot.
        release_run_slot(connection, chat_id)
        audit.record_event(
            audit.EVENT_TOOL_REQUEST,
            node_install_id = node_install_id,
            chat_id = chat_id,
            request_id = request_id,
            actor = ACTOR_OWNER,
            outcome = "refused",
            reason = "rate_limited",
            detail = (
                f"Chat {chat_id} dispatched more than "
                f"{resolution.chat_requests_per_minute} tool requests in a "
                f"minute; retry after {exc.retry_after_ms} ms."
            ),
        )
        raise
    if request_id is None:
        request_id = uuid.uuid4().hex
    # The durable run record: created once the dispatch is past every
    # gate, so every run the node is asked to run has a record to
    # reattach to — and a refused dispatch never leaves one behind.
    # The insert is the atomic serialization point for two dispatches
    # with the same request id that passed the early read together: the
    # loser gives its slot back and refuses as a duplicate.
    if not runs.create_run(
        request_id = request_id,
        chat_id = chat_id,
        node_install_id = node_install_id,
        tool = tool,
        command = _run_command(tool, args),
        working_folder = working_folder,
        approved = approved,
        # The confinement the dispatch expects, from the node's
        # advertisement; the node's answer carries what actually ran,
        # and finish_run records that instead.
        sandbox_level = (
            _advertised_sandbox(resolution) or {}
        ).get("effective_level"),
    ):
        existing = runs.get_run(request_id)
        if existing is not None:
            release_run_slot(connection, chat_id)
            audit.record_event(
                audit.EVENT_TOOL_REQUEST,
                node_install_id = node_install_id,
                chat_id = chat_id,
                request_id = request_id,
                actor = ACTOR_OWNER,
                outcome = "refused",
                reason = "duplicate_request",
                detail = (
                    "This tool request was already dispatched; its run is "
                    f"{existing['status']}."
                ),
            )
            raise DuplicateRequestError(request_id, existing["status"])
        # The record could not be written at all (not a duplicate): the
        # dispatch carries on, as before — the record must never break it.
    loop = asyncio.get_running_loop()
    future = loop.create_future()
    connection.pending[request_id] = future
    # Progress milestones, not every chunk: the first streamed text, then
    # each 100_000-char boundary crossed. The callback still forwards
    # every chunk to the chat; only the audit row is throttled. The run
    # record, unlike the audit row, takes every chunk: it is the replay
    # source when the chat is reopened, so no streamed text may be lost.
    progress_chars = 0
    next_milestone = 0

    def _milestone_progress(text: str) -> None:
        nonlocal progress_chars, next_milestone
        if on_progress is not None:
            on_progress(text)
        runs.append_output(request_id, text)
        progress_chars += len(text)
        if progress_chars >= next_milestone:
            audit.record_event(
                audit.EVENT_PROGRESS,
                node_install_id = node_install_id,
                chat_id = chat_id,
                request_id = request_id,
                actor = ACTOR_OWNER,
                outcome = "milestone",
                detail = f"{progress_chars} chars streamed.",
            )
            next_milestone = (
                progress_chars // audit.PROGRESS_MILESTONE_CHARS + 1
            ) * audit.PROGRESS_MILESTONE_CHARS

    # The progress callback is registered whether or not the caller
    # streams: the run record takes every chunk either way, so a run
    # that finishes while nobody watches still replays its output.
    connection.progress[request_id] = _milestone_progress
    # The slot was claimed above (acquire_run_slot); it is released in the
    # finally below, whether the request answers, times out, or fails.
    try:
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
        except Exception:
            # The envelope never went out: the channel died between the
            # checks above and the send. The run ends here, failed, so it
            # is never left "running" with nothing to answer it. A grant
            # revoked in that window names the revoke, not the drop.
            close_reason = _channel_close_reason(node_install_id)
            audit.record_event(
                audit.EVENT_FAILED,
                node_install_id = node_install_id,
                chat_id = chat_id,
                request_id = request_id,
                actor = ACTOR_OWNER,
                outcome = "failed",
                reason = close_reason,
                detail = (
                    "The node's grant was revoked before the tool request was sent."
                    if close_reason == "revoked"
                    else "The node channel closed before the tool request was sent."
                ),
            )
            runs.finish_run(
                request_id, status = runs.STATUS_FAILED, reason = close_reason
            )
            raise
        audit.record_event(
            audit.EVENT_TOOL_REQUEST,
            node_install_id = node_install_id,
            chat_id = chat_id,
            request_id = request_id,
            actor = ACTOR_OWNER,
            outcome = "dispatched",
            detail = f"Tool '{tool}' dispatched to the node.",
        )
        timeout_s = max(
            0.0, (int(deadline_ms) - _now_ms()) / 1000.0
        ) + TOOL_RESULT_GRACE_S
        try:
            outcome = await asyncio.wait_for(future, timeout = timeout_s)
        except (TimeoutError, asyncio.TimeoutError):
            audit.record_event(
                audit.EVENT_FAILED,
                node_install_id = node_install_id,
                chat_id = chat_id,
                request_id = request_id,
                actor = ACTOR_OWNER,
                outcome = "failed",
                reason = "timeout",
                detail = "The node did not answer the tool request in time.",
            )
            runs.finish_run(
                request_id, status = runs.STATUS_FAILED, reason = "timeout"
            )
            raise
        except ConnectionError:
            close_reason = _channel_close_reason(node_install_id)
            audit.record_event(
                audit.EVENT_FAILED,
                node_install_id = node_install_id,
                chat_id = chat_id,
                request_id = request_id,
                actor = ACTOR_OWNER,
                outcome = "failed",
                reason = close_reason,
                detail = (
                    "The node's grant was revoked during the tool request."
                    if close_reason == "revoked"
                    else "The node channel closed during the tool request."
                ),
            )
            runs.finish_run(
                request_id, status = runs.STATUS_FAILED, reason = close_reason
            )
            raise
        _record_terminal_outcome(
            outcome, node_install_id, chat_id, request_id
        )
        return outcome
    finally:
        release_run_slot(connection, chat_id)
        connection.pending.pop(request_id, None)
        connection.progress.pop(request_id, None)
        connection.acked_request_ids.discard(request_id)


def _run_command(tool: str, args: dict | None) -> str:
    """The run record's label for one dispatch: the command for a terminal
    run, the action summary for a screenshot or computer run (typed text
    truncated, never in full)."""
    if tool == "terminal":
        return str((args or {}).get("command") or "")
    if tool in ("screenshot", "computer"):
        from core.executor.computer import describe_computer_args

        return describe_computer_args(args)
    return ""


def _record_terminal_outcome(
    outcome: dict, node_install_id: str, chat_id: str, request_id: str
) -> None:
    """One audit row for a terminal answer from the node, and the run's close.

    ``completed`` for a run that finished, ``failed`` for a run that
    errored or timed out, ``cancelled`` for a stopped run, ``rejected``
    with the node's reason when it refused to run at all. The detail
    carries the exit status and duration, never the output. The run
    record closes with the same outcome, carrying the exit status and
    the node's full output (authoritative over any streamed prefix).
    """
    status = outcome.get("status")
    if status == "rejected":
        audit.record_event(
            audit.EVENT_REJECTED,
            node_install_id = node_install_id,
            chat_id = chat_id,
            request_id = request_id,
            actor = ACTOR_OWNER,
            outcome = "rejected",
            reason = outcome.get("reason"),
            detail = outcome.get("detail") or "",
        )
        runs.finish_run(
            request_id,
            status = runs.STATUS_REJECTED,
            reason = outcome.get("reason"),
            output = outcome.get("output") or "",
        )
        return
    if outcome.get("cancelled"):
        event, result = audit.EVENT_CANCELLED, "cancelled"
        run_status = runs.STATUS_CANCELLED
        run_reason = "cancelled"
    elif status == "ok" and not outcome.get("timed_out"):
        event, result = audit.EVENT_COMPLETED, "completed"
        run_status = runs.STATUS_COMPLETED
        run_reason = None
    else:
        event, result = audit.EVENT_FAILED, "failed"
        run_status = runs.STATUS_FAILED
        # One name for a timeout, whichever side observed it: the node
        # killing the run at its deadline and the hub giving up waiting
        # both close the run as failed/timeout.
        run_reason = "timeout" if outcome.get("timed_out") else "error"
    detail = ""
    if outcome.get("exit_code") is not None:
        detail += f"Exit code {outcome.get('exit_code')}."
    if outcome.get("duration_ms") is not None:
        detail += f" Duration {outcome.get('duration_ms')} ms."
    if outcome.get("timed_out"):
        detail += " The command timed out."
    if outcome.get("frame"):
        # The frame itself is never in the log; its size is the record.
        from core.executor.computer import frame_summary

        detail += " " + frame_summary(outcome["frame"])
    sandbox = outcome.get("sandbox") if isinstance(outcome.get("sandbox"), dict) else None
    if sandbox is not None:
        # What confined the run, as it actually ran — from the node's
        # answer, never from what the dispatch expected.
        detail += _sandbox_detail(sandbox)
    # The audit row carries the same named reason as the run record
    # (timeout, error, cancelled) — a terminal outcome must be visible
    # in the log with its reason, not just as a bare "failed".
    audit.record_event(
        event,
        node_install_id = node_install_id,
        chat_id = chat_id,
        request_id = request_id,
        actor = ACTOR_OWNER,
        outcome = result,
        reason = run_reason,
        detail = detail,
    )
    runs.finish_run(
        request_id,
        status = run_status,
        reason = run_reason,
        exit_code = outcome.get("exit_code"),
        duration_ms = outcome.get("duration_ms"),
        output = outcome.get("output") or "",
        truncated = bool(outcome.get("truncated")),
        sandbox_level = sandbox.get("level") if sandbox is not None else None,
        sandbox_backend = sandbox.get("backend") if sandbox is not None else None,
        os_isolated = sandbox.get("os_isolated") is True if sandbox is not None else None,
    )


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
    # The request id is minted here so the pre-check refusals below and
    # the dispatch share one auditable id; the dispatch uses it as given.
    request_id = uuid.uuid4().hex
    # Fail fast, before touching the channel: the tier refusal names the
    # tier and the refused class, and a busy node reports its ceiling.
    try:
        _resolution = resolve_executor_target(node_install_id, _now_ms())
        check_hub_tier(
            _resolution,
            args = {"command": command},
            working_folder = working_folder,
            approved = approved,
        )
    except TierDeniedError as exc:
        audit.record_event(
            audit.EVENT_TOOL_REQUEST,
            node_install_id = node_install_id,
            chat_id = chat_id,
            request_id = request_id,
            actor = ACTOR_OWNER,
            outcome = "refused",
            reason = "tier_denied",
            detail = exc.detail,
        )
        return (
            f"Error: {display_name} refused the terminal call (tier_denied). "
            f"{exc.detail}"
        )
    except TargetUnavailableError as exc:
        audit.record_event(
            audit.EVENT_TOOL_REQUEST,
            node_install_id = node_install_id,
            chat_id = chat_id,
            request_id = request_id,
            actor = ACTOR_OWNER,
            outcome = "refused",
            reason = exc.reason,
            detail = f"Executor target is {exc.reason}.",
        )
        return (
            f"Error: {display_name} is unavailable ({exc.reason}). "
            "This chat will not run anywhere else."
        )
    if remote_terminal_is_destructive({"command": command}) and not approved:
        audit.record_event(
            audit.EVENT_DENIED,
            node_install_id = node_install_id,
            chat_id = chat_id,
            request_id = request_id,
            actor = ACTOR_OWNER,
            outcome = "denied",
            reason = "destructive_denied",
            detail = (
                "This command is destructive, so it needs an explicit "
                "approval before it runs on the node."
            ),
        )
        return (
            f"Error: {display_name} refused the terminal call "
            "(destructive_denied). This command is destructive, so it needs "
            "an explicit approval before it runs on the node."
        )
    if remote_terminal_is_destructive({"command": command}) and approved:
        # The chat's explicit Allow for this request, recorded with the
        # request id so the run that follows is traceable to its approval.
        audit.record_event(
            audit.EVENT_APPROVED,
            node_install_id = node_install_id,
            chat_id = chat_id,
            request_id = request_id,
            actor = ACTOR_OWNER,
            outcome = "approved",
            reason = "destructive_approved",
            detail = "A destructive command runs with an explicit approval.",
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
            request_id = request_id,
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
                audit.record_event(
                    audit.EVENT_FAILED,
                    node_install_id = node_install_id,
                    chat_id = chat_id,
                    request_id = request_id,
                    actor = ACTOR_OWNER,
                    outcome = "failed",
                    reason = "timeout",
                    detail = "The node did not answer the terminal call in time.",
                )
                # The dispatch's own timeout normally fires first and
                # closes the run; this is the safety net for the wait
                # expiring first, so the run is never left "running".
                # finish_run only moves a run still running, so a run
                # the dispatch already closed is untouched.
                runs.finish_run(
                    request_id, status = runs.STATUS_FAILED, reason = "timeout"
                )
                return (
                    f"Error: {display_name} did not answer the terminal call in time."
                )
            continue
        except TargetUnavailableError as exc:
            return (
                f"Error: {display_name} is unavailable ({exc.reason}). "
                "This chat will not run anywhere else."
            )
        except NodeBusyError as exc:
            return (
                f"Error: {display_name} is already running {exc.active} "
                f"command(s) (limit {exc.limit}). Wait for one to finish, "
                "then try again. This chat will not run anywhere else."
            )
        except ChatBusyError as exc:
            return (
                f"Error: this chat is already running {exc.active} "
                f"command(s) on {display_name} (limit {exc.limit} per chat). "
                "Wait for it to finish, then try again. This chat will not "
                "run anywhere else."
            )
        except RateLimitError as exc:
            return (
                f"Error: this chat dispatched too many tool requests to "
                f"{display_name} (limit {exc.limit} per minute). "
                f"Retry after {exc.retry_after_ms} ms."
            )
        except DuplicateRequestError as exc:
            return (
                f"Error: this terminal call was already dispatched "
                f"(run is {exc.existing_status}); it will not run twice."
            )
        except SandboxRefusedError as exc:
            return (
                f"Error: {display_name} refused the terminal call "
                f"({exc.reason}). {exc.detail}"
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


def format_remote_computer_result(
    outcome: dict, *, node_display_name: str | None = None
) -> str:
    """Turn a node's computer answer into the tool result the model sees.

    The shape matches the local computer tool: a line naming what was
    done (and what stopped it), plus — through the caller — the frame
    the node took after the actions. A rejection names its reason and
    the node, so the model (and the user reading the transcript) can
    tell a refusal from an action that ran and failed.
    """
    node = node_display_name or "the remote node"
    if outcome.get("status") == "rejected":
        reason = outcome.get("reason") or "rejected"
        detail = outcome.get("detail") or ""
        text = f"Error: {node} refused the computer call ({reason})."
        if detail:
            text += f" {detail}"
        return text
    if outcome.get("status") != "ok":
        detail = outcome.get("detail") or outcome.get("output") or ""
        text = f"Error: the computer call on {node} failed."
        if detail:
            text += f" {detail}"
        return text
    output = outcome.get("output") or ""
    if outcome.get("timed_out"):
        return (
            f"Error: the computer call timed out on {node}."
            + (f"\nPartial output:\n{output}" if output.strip() else "")
        )
    if outcome.get("cancelled"):
        return "Execution cancelled." + (f"\n{output}" if output.strip() else "")
    return output.strip() or "(no output)"


def execute_remote_computer_sync(
    node_install_id: str,
    *,
    chat_id: str,
    args: dict | None = None,
    deadline_ms: int,
    approved: bool = False,
    cancel_event: threading.Event | None = None,
    timeout_s: float | None = None,
) -> str:
    """Run one computer call on a node, from a worker thread.

    Mirrors :func:`execute_remote_terminal_sync`: fail fast on tier and
    target checks, pause a destructive call without its approval, drive
    the dispatch on the channel's loop, and return the model-facing
    result string — with the node's frame attached as an image, exactly
    as the local computer tool attaches its screenshot. Every failure
    path returns a visible error string; nothing here raises, falls back
    to local execution, or retries on another machine.
    """
    from core.executor.computer import (
        check_computer_tier,
        classify_computer_actions,
        frame_envelope,
    )

    display_name = _node_display_name(node_install_id)
    request_id = uuid.uuid4().hex
    try:
        _kind, destructive, _detail = classify_computer_actions(args)
    except ValueError as exc:
        return f"Error: {exc}"
    try:
        _resolution = resolve_executor_target(node_install_id, _now_ms())
        allowed, reason, detail = check_computer_tier(
            _resolution.tier,
            args = args,
            approved = approved,
            include_destructive = False,
        )
        if not allowed:
            audit.record_event(
                audit.EVENT_TOOL_REQUEST,
                node_install_id = node_install_id,
                chat_id = chat_id,
                request_id = request_id,
                actor = ACTOR_OWNER,
                outcome = "refused",
                reason = reason,
                detail = detail,
            )
            return f"Error: {display_name} refused the computer call ({reason}). {detail}"
    except TargetUnavailableError as exc:
        audit.record_event(
            audit.EVENT_TOOL_REQUEST,
            node_install_id = node_install_id,
            chat_id = chat_id,
            request_id = request_id,
            actor = ACTOR_OWNER,
            outcome = "refused",
            reason = exc.reason,
            detail = f"Executor target is {exc.reason}.",
        )
        return (
            f"Error: {display_name} is unavailable ({exc.reason}). "
            "This chat will not run anywhere else."
        )
    if destructive and not approved:
        audit.record_event(
            audit.EVENT_DENIED,
            node_install_id = node_install_id,
            chat_id = chat_id,
            request_id = request_id,
            actor = ACTOR_OWNER,
            outcome = "denied",
            reason = "destructive_denied",
            detail = (
                "This computer action is destructive, so it needs an explicit "
                "approval before it runs on the node."
            ),
        )
        return (
            f"Error: {display_name} refused the computer call "
            "(destructive_denied). This computer action is destructive, so it needs "
            "an explicit approval before it runs on the node."
        )
    if destructive and approved:
        audit.record_event(
            audit.EVENT_APPROVED,
            node_install_id = node_install_id,
            chat_id = chat_id,
            request_id = request_id,
            actor = ACTOR_OWNER,
            outcome = "approved",
            reason = "destructive_approved",
            detail = "A destructive computer action runs with an explicit approval.",
        )

    async def _dispatch() -> dict:
        outcome = await dispatch_tool_request(
            node_install_id,
            chat_id = chat_id,
            tool = "computer",
            args = args,
            deadline_ms = deadline_ms,
            working_folder = None,
            approved = approved,
            request_id = request_id,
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
                audit.record_event(
                    audit.EVENT_FAILED,
                    node_install_id = node_install_id,
                    chat_id = chat_id,
                    request_id = request_id,
                    actor = ACTOR_OWNER,
                    outcome = "failed",
                    reason = "timeout",
                    detail = "The node did not answer the computer call in time.",
                )
                runs.finish_run(
                    request_id, status = runs.STATUS_FAILED, reason = "timeout"
                )
                return (
                    f"Error: {display_name} did not answer the computer call in time."
                )
            continue
        except TargetUnavailableError as exc:
            return (
                f"Error: {display_name} is unavailable ({exc.reason}). "
                "This chat will not run anywhere else."
            )
        except NodeBusyError as exc:
            return (
                f"Error: {display_name} is already running {exc.active} "
                f"command(s) (limit {exc.limit}). Wait for one to finish, "
                "then try again. This chat will not run anywhere else."
            )
        except ChatBusyError as exc:
            return (
                f"Error: this chat is already running {exc.active} "
                f"command(s) on {display_name} (limit {exc.limit} per chat). "
                "Wait for it to finish, then try again. This chat will not "
                "run anywhere else."
            )
        except RateLimitError as exc:
            return (
                f"Error: this chat dispatched too many tool requests to "
                f"{display_name} (limit {exc.limit} per minute). "
                f"Retry after {exc.retry_after_ms} ms."
            )
        except DuplicateRequestError as exc:
            return (
                f"Error: this computer call was already dispatched "
                f"(run is {exc.existing_status}); it will not run twice."
            )
        except ValueError as exc:
            return f"Error: {exc}"
        except ConnectionError:
            return (
                f"Error: the channel to {display_name} closed during the computer call."
            )
        except (TimeoutError, asyncio.TimeoutError):
            return (
                f"Error: {display_name} did not answer the computer call in time."
            )
        except Exception as exc:  # noqa: BLE001 -- a dispatch failure is a visible error
            return f"Error: the computer call on {display_name} failed: {exc}"
    if cancelled:
        _cancel_pending(node_install_id, loop)
        return "Execution cancelled."
    if not isinstance(outcome, dict):
        return f"Error: {display_name} answered the computer call with an invalid result."
    result = format_remote_computer_result(outcome, node_display_name = display_name)
    frame = outcome.get("frame") if isinstance(outcome, dict) else None
    return result + frame_envelope(frame if isinstance(frame, dict) else None)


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
    "ACTOR_OWNER",
    "ChatBusyError",
    "DuplicateRequestError",
    "NodeBusyError",
    "TierDeniedError",
    "acquire_run_slot",
    "release_run_slot",
    "cancel_tool_request",
    "check_hub_tier",
    "dispatch_tool_request",
    "execute_remote_computer_sync",
    "execute_remote_terminal_sync",
    "format_remote_computer_result",
    "format_remote_tool_result",
]
