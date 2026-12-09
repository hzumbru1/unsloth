# SPDX-License-Identifier: AGPL-3.0-only
# Copyright 2026-present the Unsloth AI Inc. team. All rights reserved. See /studio/LICENSE.AGPL-3.0

"""Resolve which executor a chat's tools run on, if any.

A chat with no target is plain chat: its tools run locally, exactly as
before. A chat whose thread names a paired node runs its terminal tool on
that node, and nothing else runs locally for it. The resolution is read
once per request (or once per tool loop) and then pinned: a target change
mid-run applies to the next run, never to the one already going.

The pinned run wins over the thread: a durable generation run records the
target it started with, so a thread edit during the run cannot move an
in-flight action to another machine.
"""

from __future__ import annotations


def resolve_chat_executor(thread_id: str | None) -> str | None:
    """The node a chat's tools run on, or ``None`` for plain chat.

    The active generation run's pinned target first, then the thread's
    stored target. Never raises: a database that cannot be read means
    plain chat, not a failed request.
    """
    if not thread_id:
        return None
    try:
        from storage import chat_generation_runs_db

        for run in chat_generation_runs_db.list_active(str(thread_id)):
            if run.get("executor"):
                return str(run["executor"])
    except Exception:  # noqa: BLE001 -- resolution failure is plain chat
        pass
    try:
        from storage import studio_db

        thread = studio_db.get_chat_thread(str(thread_id))
        if thread is not None and thread.get("executor"):
            return str(thread["executor"])
    except Exception:  # noqa: BLE001 -- resolution failure is plain chat
        pass
    return None


def resolve_request_executor(payload) -> str | None:
    """The node a chat-completions request's tools run on, or ``None``.

    A generation run id names its pinned target directly; otherwise the
    thread's stored target. Never raises.
    """
    run_id = getattr(payload, "generation_run_id", None)
    if run_id:
        try:
            from storage import chat_generation_runs_db

            run = chat_generation_runs_db.get_run(str(run_id))
            if run is not None and run.get("executor"):
                return str(run["executor"])
        except Exception:  # noqa: BLE001 -- resolution failure is plain chat
            pass
    return resolve_chat_executor(getattr(payload, "thread_id", None))


def remote_terminal_is_destructive(arguments) -> bool:
    """True when a terminal call is destructive by Studio's own classifier.

    This is the same ``is_high_risk_tool_call`` the local tool loop uses to
    decide whether to ask, so the hub's confirmation card and the node's
    enforcement agree. A command too deep to analyse counts as destructive,
    matching the local loop.
    """
    from core.inference.tools import classifying_under, is_high_risk_tool_call

    try:
        with classifying_under(None):
            return bool(is_high_risk_tool_call("terminal", arguments or {}))
    except RecursionError:
        return True
