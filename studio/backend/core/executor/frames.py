# SPDX-License-Identifier: AGPL-3.0-only
# Copyright 2026-present the Unsloth AI Inc. team. All rights reserved. See /studio/LICENSE.AGPL-3.0

"""The latest screen frame per chat, held in memory only.

A frame is transient by design: the hub keeps one per chat — the most
recent screenshot or computer-use result — and a new frame replaces it.
Frames are never written to ``executor.db``, never written to the audit
log, and never stored in a run record; the run record may say a frame
was captured, never carry its pixels. A hub restart drops every frame,
and the chat shows none until the next screenshot. The store is keyed by
chat id, so a frame can only be read back for the chat that asked for it.
"""

from __future__ import annotations

import threading

_lock = threading.Lock()
_latest: dict[str, dict] = {}


def store_frame(chat_id: str, frame: dict, *, request_id: str, node_install_id: str) -> None:
    """Remember one frame as the chat's latest. Never raises."""
    if not isinstance(chat_id, str) or not chat_id:
        return
    if not isinstance(frame, dict) or not frame.get("data"):
        return
    record = {
        "request_id": str(request_id),
        "node_install_id": str(node_install_id),
        "chat_id": chat_id,
        "data": str(frame["data"]),
        "mime_type": str(frame.get("mime_type") or "image/jpeg"),
        "width": int(frame.get("width") or 0),
        "height": int(frame.get("height") or 0),
        "display": int(frame.get("display") or 0),
        "captured_at_ms": int(frame.get("captured_at_ms") or 0),
    }
    with _lock:
        _latest[chat_id] = record


def latest_frame(chat_id: str) -> dict | None:
    """The chat's latest frame, or ``None`` when it has none."""
    if not isinstance(chat_id, str):
        return None
    with _lock:
        record = _latest.get(chat_id)
    return dict(record) if record is not None else None


def clear_for_tests() -> None:
    """Drop every stored frame; tests only."""
    with _lock:
        _latest.clear()
