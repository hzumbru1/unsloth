# SPDX-License-Identifier: AGPL-3.0-only
# Copyright 2026-present the Unsloth AI Inc. team. All rights reserved. See /studio/LICENSE.AGPL-3.0

"""Per-chat fairness limits on top of the per-node run ceiling.

The per-node ceiling (slice 4) bounds how many runs a node does at once,
but one chat could still take every slot. These limits keep a single chat
from starving the others on the same node:

- ``max_runs_per_chat`` — how many runs one chat may have in flight on a
  node at once. Default 1: a generation run is sequential within a chat
  (one model turn at a time), so 1 never binds a legitimate turn — it only
  binds a second, concurrent dispatch for the same chat, from a manual
  call or a second device driving the same chat. A chat that hits it is
  refused visibly with reason ``chat_busy``; there is no queue, matching
  the node ceiling's no-queueing rule.
- ``chat_requests_per_minute`` — how many tool requests one chat may
  dispatch to a node in a rolling minute. Default 30: far above a normal
  turn's handful of calls, low enough that a runaway model loop is cut
  off quickly. Exceeding it fails visibly with reason ``rate_limited``
  and a retry-after, never silently.

Both are owner-adjustable per node through the limits endpoint and stored
on the grant row, so they survive a hub restart. The rate window itself is
in-memory: a hub restart resets the counters, which is the safe direction
(a restart never carries a stale block forward).

The node does not enforce these: fairness is a hub dispatch policy — the
node only ever sees requests the hub already chose to send, and it keeps
enforcing its own ceiling (``node_busy``) on receipt.
"""

from __future__ import annotations

import threading
from collections import deque

# One chat, one run in flight: a generation run is sequential per chat.
DEFAULT_MAX_RUNS_PER_CHAT = 1
MAX_RUNS_PER_CHAT = 8

# Thirty dispatches a minute per chat: a normal turn uses a handful.
DEFAULT_CHAT_REQUESTS_PER_MINUTE = 30
MAX_CHAT_REQUESTS_PER_MINUTE = 600

_RATE_WINDOW_MS = 60_000


class RateLimitError(Exception):
    """One chat dispatched too fast; ``retry_after_ms`` says when to retry."""

    def __init__(self, node_install_id: str, chat_id: str, limit: int, retry_after_ms: int):
        super().__init__(
            f"Chat {chat_id} dispatched too many tool requests to "
            f"{node_install_id} (limit {limit} per minute)."
        )
        self.node_install_id = node_install_id
        self.chat_id = chat_id
        self.limit = limit
        self.retry_after_ms = max(0, int(retry_after_ms))


def validate_max_runs_per_chat(value: object) -> int:
    """A per-chat run cap: an integer from 1 to ``MAX_RUNS_PER_CHAT``."""
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError("max_runs_per_chat must be an integer")
    if not 1 <= value <= MAX_RUNS_PER_CHAT:
        raise ValueError(
            f"max_runs_per_chat must be between 1 and {MAX_RUNS_PER_CHAT}"
        )
    return value


def normalize_max_runs_per_chat(value: object) -> int:
    """A stored per-chat run cap, or the default when nothing valid was stored."""
    try:
        return validate_max_runs_per_chat(value)
    except (TypeError, ValueError):
        return DEFAULT_MAX_RUNS_PER_CHAT


def validate_chat_requests_per_minute(value: object) -> int:
    """A per-chat dispatch rate: an integer from 1 to ``MAX_CHAT_REQUESTS_PER_MINUTE``."""
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError("chat_requests_per_minute must be an integer")
    if not 1 <= value <= MAX_CHAT_REQUESTS_PER_MINUTE:
        raise ValueError(
            "chat_requests_per_minute must be between 1 and "
            f"{MAX_CHAT_REQUESTS_PER_MINUTE}"
        )
    return value


def normalize_chat_requests_per_minute(value: object) -> int:
    """A stored per-chat dispatch rate, or the default when nothing valid was stored."""
    try:
        return validate_chat_requests_per_minute(value)
    except (TypeError, ValueError):
        return DEFAULT_CHAT_REQUESTS_PER_MINUTE


class ChatRateLimiter:
    """Rolling-window dispatch counts, keyed by (node, chat).

    In-memory by design (see the module docstring). Thread-safe: the
    dispatch path runs on the channel's event loop, but the manual
    endpoint and the sync wrapper can reach it from other threads.
    """

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._windows: dict[tuple[str, str], deque[int]] = {}

    def check(
        self, node_install_id: str, chat_id: str, limit: int, now_ms: int
    ) -> None:
        """Record one dispatch and raise :class:`RateLimitError` when the
        chat is over *limit* in the last minute. A successful check counts
        the dispatch; a refused one does not."""
        key = (str(node_install_id), str(chat_id))
        window_start = int(now_ms) - _RATE_WINDOW_MS
        with self._lock:
            window = self._windows.setdefault(key, deque())
            while window and window[0] <= window_start:
                window.popleft()
            if len(window) >= int(limit):
                raise RateLimitError(
                    node_install_id,
                    chat_id,
                    int(limit),
                    retry_after_ms = int(window[0]) + _RATE_WINDOW_MS - int(now_ms),
                )
            window.append(int(now_ms))

    def reset_for_tests(self) -> None:
        """Drop every window; tests only."""
        with self._lock:
            self._windows.clear()


# One limiter per process; the routes module owns it and tests reset it.
chat_rate_limiter = ChatRateLimiter()
