# SPDX-License-Identifier: AGPL-3.0-only
# Copyright 2026-present the Unsloth AI Inc. team. All rights reserved. See /studio/LICENSE.AGPL-3.0

"""Computer use on an executor node: screen frames and pointer/keyboard input.

This is the remote half of Studio's local computer-use stack
(``core.inference.computer_use``), reused here rather than reinvented:

- Frames come from ``screen.take`` on the node's own backend — the same
  capture, resize-to-1008px and JPEG encode the local tool uses.
- Input actions are validated by ``actions.parse_actions`` and driven
  through the same backend calls (``move``/``click``/``drag``/``scroll``/
  ``type_text``/``key``) the local tool uses, with the same runtime
  guards: blocked chords are never sent, an OS security prompt halts the
  call, and nothing lands on Unsloth's own window on the node.

What is deliberately *not* reused is the local tool's session state
(``state.computer_use``): a remote call has no local chat session on the
node, so coordinates are mapped against a fresh screenshot taken on the
node at action time, and there is no per-chat app-allow list on the node
— the grant tier is the allow list. The differences this causes are
recorded in the design doc.

Tools, through the existing ``tool_request`` envelope (protocol version 1;
no new frame types, no envelope change):

- ``screenshot`` — one frame, on request. A frame is transient: the node
  returns it in the ``tool_result`` and the hub keeps only the latest
  frame per chat in memory. Frames are never stored in ``executor.db``,
  never in the audit log, and never in a run record — the record may say
  a frame was captured, never carry its pixels.
- ``computer`` — one call's worth of actions (at most ``MAX_ACTIONS``,
  the local tool's bound), run in order, stopping at the first that
  fails. The result carries a fresh frame taken after the actions, so
  the model sees what actually happened.

Tier rules (enforced on the hub before dispatch and re-enforced on the
node on receipt, with real screen state):

- ``restricted`` — no input at all, and a screenshot only with an
  explicit approval: the screen is outside the working folder, and the
  restricted tier reads only inside it.
- ``approve`` / ``full`` — screenshots run without asking; input runs
  without asking, except a destructive action, which needs an explicit
  approval bound to the request id in *every* tier, exactly like a
  destructive terminal command.

Destructive, for computer use, means an action that can change state
irreversibly without a further look: any click (a click can confirm a
dialog, buy, or submit), a drag (it moves things), typing that submits
(``submit`` / a trailing newline), a key chord from the local policy's
risky set (``cmd+q``, ``alt+f4``, ...), and opening a sensitive app (a
terminal, a password manager, a system tool). Moving the pointer,
scrolling, waiting, plain typing, and a benign key are not destructive.

Typed text is never written to the audit log or a run record: the detail
and the run's command carry char counts and the action's shape, never
the text itself.
"""

from __future__ import annotations

import base64
import io
import json
import time
from typing import Any

from core.inference.computer_use import screen as _screen
from core.inference.computer_use.actions import (
    INPUT_OPS,
    MAX_ACTIONS,
    describe as _describe_action,
    parse_actions,
)
from core.inference.computer_use.keys import chord_text
from core.inference.computer_use.policy import _RISKY
from core.inference.mcp_images import SENTINEL as _IMAGE_SENTINEL

COMPUTER_TOOLS = ("screenshot", "computer")

# A frame is a JPEG of at most 1008 px on its long edge at quality 80; one
# is a few hundred KiB at most. Past this something is wrong, so the node
# refuses rather than pushing an unbounded frame down the channel.
MAX_FRAME_B64_CHARS = 2 * 1024 * 1024

# One call may chain this many actions; the local tool's bound, shared.
MAX_COMPUTER_ACTIONS = MAX_ACTIONS


class ComputerActionError(Exception):
    """An action failed while running; the run ends with this as its result."""


class FrameTooLargeError(Exception):
    """A captured frame is past the size cap and is not sent."""


def _now_ms() -> int:
    return int(time.time() * 1000)


# ---------------------------------------------------------------------------
# Classification: what a call is, and whether it asks first
# ---------------------------------------------------------------------------


def describe_computer_args(args: dict | None) -> str:
    """One line naming a computer call, for the run record and the chat.

    Typed text is never included in full — the local tool's ``describe``
    already truncates it to 40 chars, and that is all that is kept here.
    An unparseable call is named as such; the dispatch refuses it before
    anything runs.
    """
    if not isinstance(args, dict):
        return "Computer action (invalid arguments)"
    try:
        actions = parse_actions(args)
    except ValueError:
        return "Computer action (invalid arguments)"
    if not actions:
        return "Computer action"
    return "; ".join(_describe_action(action) for action in actions)


def classify_computer_actions(args: dict | None) -> tuple[str, bool, str]:
    """Classify one computer call.

    Returns ``(kind, destructive, detail)`` where ``kind`` is ``"read"``
    for a call that only looks (screenshot, zoom, cursor, wait) and
    ``"input"`` otherwise, ``destructive`` is whether any action needs
    an approval bound to the request id, and ``detail`` names the
    destructive action when there is one. Raises ``ValueError`` when the
    arguments do not parse, or name a chord that is never sent.
    """
    if not isinstance(args, dict):
        raise ValueError("arguments must be an object with an action.")
    actions = parse_actions(args)
    from core.inference.computer_use.policy import _platform, blocked_chord

    destructive = False
    detail = ""
    kind = "read"
    for action in actions:
        op = action["op"]
        if op in INPUT_OPS or op == "open_app":
            kind = "input"
        if op == "key":
            for chord in action["chords"]:
                if blocked_chord(chord):
                    raise ValueError(
                        f"{chord_text(chord)} takes the screen away or ends "
                        "the session, so it is never sent."
                    )
                if chord_text(chord) in _RISKY.get(_platform(), set()):
                    destructive, detail = (
                        True,
                        f"{chord_text(chord)} can close or delete things.",
                    )
        if op == "click":
            destructive, detail = True, "A click can confirm a dialog."
        elif op == "drag":
            destructive, detail = True, "A drag moves things."
        elif op == "type" and action.get("submit"):
            destructive, detail = True, "Typing that submits a form."
        elif op == "open_app":
            from core.inference.computer_use.policy import _sensitive_app_name

            sensitive = _sensitive_app_name(action["name"])
            if sensitive:
                destructive, detail = (
                    True,
                    f"{action['name']} is {sensitive}.",
                )
    return kind, destructive, detail


def check_computer_tier(
    tier: str,
    *,
    args: dict | None = None,
    approved: bool = False,
    include_destructive: bool = True,
) -> tuple[bool, str, str]:
    """Decide whether a computer call may run under *tier*.

    Returns ``(allowed, reason, detail)``; ``reason`` is ``""`` when
    allowed, else ``"tier_denied"`` — except a destructive call without
    an approval, which is ``"destructive_denied"``, the same reason the
    terminal gate uses, so the chat's Allow/Deny card and the node agree.
    A call that does not parse is ``"bad_request"``.

    ``include_destructive`` is ``False`` for the model tool loop's
    pre-check, which audits a destructive refusal as a denial (and an
    approval as an approval) in its own branch, exactly like the
    terminal loop does — the dispatch and the node keep the full gate.
    """
    try:
        kind, destructive, destructive_detail = classify_computer_actions(args)
    except ValueError as exc:
        return False, "bad_request", str(exc)
    if tier == "restricted":
        if kind == "input":
            return (
                False,
                "tier_denied",
                "Tier 'Restricted' does not allow computer input at all.",
            )
        if not approved:
            return (
                False,
                "tier_denied",
                "Tier 'Restricted' takes a screenshot only with an explicit "
                "approval for this request: the screen is outside the "
                "working folder.",
            )
        return True, "", ""
    if include_destructive and destructive and not approved:
        return (
            False,
            "destructive_denied",
            "This computer action is destructive, so it needs an explicit "
            f"approval for this request. {destructive_detail}",
        )
    return True, "", ""


def computer_needs_approval(args: Any, tier: str | None) -> bool:
    """Whether a computer call pauses for the chat's Allow/Deny card.

    True for any call under the restricted tier (input is refused there,
    a screenshot asks), and for a destructive call in any tier. A call
    that does not parse never asks — the run refuses it instead. Never
    raises: a policy lookup failure means no card, and the node still
    enforces the same rule on receipt.
    """
    try:
        kind, destructive, _detail = classify_computer_actions(args)
    except (ValueError, TypeError):
        return False
    if tier == "restricted":
        return True
    if kind == "input" and destructive:
        return True
    return False


# ---------------------------------------------------------------------------
# Frames: capture on the node, envelope for the model
# ---------------------------------------------------------------------------


def capture_frame(backend, *, display: int | None = None) -> dict:
    """One screenshot from *backend*, as a frame dict.

    The frame is a JPEG at most 1008 px on its long edge (the local
    tool's sizing), base64 in ``data``. ``width``/``height`` are the
    resized image the model is shown; coordinates in a call are mapped
    against this size. Raises ``FrameTooLargeError`` past the cap, and
    ``ValueError`` for a display that does not exist.
    """
    displays = backend.displays()
    if display is not None:
        wanted = next((d for d in displays if d.index == display), None)
        if wanted is None:
            raise ValueError(f"there is no display {display}.")
    else:
        wanted = next((d for d in displays if d.primary), displays[0])
    shot = _screen.take(backend, wanted)
    buffer = io.BytesIO()
    shot.image.convert("RGB").save(buffer, format = "JPEG", quality = _screen.JPEG_QUALITY)
    data = base64.b64encode(buffer.getvalue()).decode("ascii")
    if len(data) > MAX_FRAME_B64_CHARS:
        raise FrameTooLargeError(
            f"The screenshot is {len(data)} characters, over the "
            f"{MAX_FRAME_B64_CHARS}-character frame cap."
        )
    return {
        "data": data,
        "mime_type": "image/jpeg",
        "width": int(shot.frame.width),
        "height": int(shot.frame.height),
        "display": int(shot.frame.display.index),
        "captured_at_ms": _now_ms(),
    }


def frame_envelope(frame: dict | None) -> str:
    """A frame as the image attachment the model reads, or ``""``.

    The same sentinel the local computer tool appends to its result, so
    the tool loop treats a remote frame exactly like a local one.
    """
    if not isinstance(frame, dict) or not frame.get("data"):
        return ""
    return "\n" + _IMAGE_SENTINEL + json.dumps(
        [{"data": frame["data"], "mimeType": frame.get("mime_type") or "image/jpeg"}]
    )


def frame_from_image(image, *, display: int, width: int, height: int) -> dict:
    """A PIL image as a frame dict, with the same size cap as a capture."""
    buffer = io.BytesIO()
    image.convert("RGB").save(buffer, format = "JPEG", quality = _screen.JPEG_QUALITY)
    data = base64.b64encode(buffer.getvalue()).decode("ascii")
    if len(data) > MAX_FRAME_B64_CHARS:
        raise FrameTooLargeError(
            f"The screenshot is {len(data)} characters, over the "
            f"{MAX_FRAME_B64_CHARS}-character frame cap."
        )
    return {
        "data": data,
        "mime_type": "image/jpeg",
        "width": int(width),
        "height": int(height),
        "display": int(display),
        "captured_at_ms": _now_ms(),
    }


def frame_summary(frame: dict | None) -> str:
    """One line about a frame, for the run record and the audit log.

    Dimensions and size only — never the pixels, and never the frame
    itself.
    """
    if not isinstance(frame, dict):
        return "No screenshot was captured."
    size_kb = len(str(frame.get("data") or "")) * 3 // 4 // 1024
    return (
        f"Screenshot captured: {frame.get('width')}x{frame.get('height')} "
        f"JPEG, about {size_kb} KB."
    )


# ---------------------------------------------------------------------------
# Input: run one call's actions on the node
# ---------------------------------------------------------------------------


def _check_cancel(cancel_event) -> None:
    if cancel_event is not None and cancel_event.is_set():
        raise ComputerActionError("it was stopped.")


def _front_guard(backend, action: dict) -> None:
    """The runtime guards, before an input action lands.

    An OS security prompt halts the call (only the user can answer it),
    and nothing lands on Unsloth's own window on the node — a click on a
    waiting Allow button there would be the model approving itself. A
    blocked app is refused outright.
    """
    from core.inference.computer_use import policy

    front = backend.front_window()
    if policy.is_security_prompt(front):
        raise ComputerActionError(
            "an operating system security prompt is there, and only the "
            "user can answer it. Ask the user to deal with it."
        )
    if action["op"] in ("type", "key") and policy.is_own_window(front):
        raise ComputerActionError(
            "Unsloth's own window is in front, so the keys would go into "
            "this chat. Click the window you mean first, or use open_app."
        )
    blocked = policy.blocked_window(front)
    if blocked:
        raise ComputerActionError(
            f"{blocked} is blocked in Unsloth's settings, so nothing is "
            "done in it. Do not try again; tell the user."
        )


def _window_guard(backend, window, action: dict) -> None:
    """The guards for the window one action would land in."""
    from core.inference.computer_use import policy

    if window is None:
        return
    if policy.is_security_prompt(window):
        raise ComputerActionError(
            "an operating system security prompt is there, and only the "
            "user can answer it. Ask the user to deal with it."
        )
    blocked = policy.blocked_window(window)
    if blocked:
        raise ComputerActionError(
            f"{blocked} is blocked in Unsloth's settings, so nothing is "
            "done in it. Do not try again; tell the user."
        )
    if action["op"] in ("click", "type", "key") and policy.is_own_window(window):
        raise ComputerActionError(
            "that point is on Unsloth's own window, which this tool does "
            "not control. Use open_app, or click a window that is not "
            "Unsloth."
        )


def _to_desktop(frame, mode: str, x: float, y: float) -> tuple[float, float]:
    """Grid (0–1000) or frame-pixel coordinates, to desktop points."""
    ix, iy = _screen.image_point(frame, mode, x, y)
    return frame.to_desktop(ix, iy)


def run_computer_actions(
    backend,
    actions: list[dict],
    *,
    cancel_event=None,
    coordinates: str = "grid",
) -> tuple[str, dict | None]:
    """Run one call's parsed actions on *backend*, in order.

    Returns ``(result_text, frame)``: the result names what was done (and
    what stopped it, when an action failed — actions after the failure
    never run), and the frame is a fresh screenshot taken after the
    actions, so the model sees what actually happened. Coordinates are
    mapped against that fresh screenshot's size, taken at the start of
    the call: the model acts on the screen as the node sees it now, not
    on a stale picture. This is the one place the remote run differs
    from the local tool, which re-checks the target against the frame the
    model saw — the node keeps no frame between requests, so there is
    nothing to compare against. A stop between actions ends the call at
    once; the current backend call finishes first, it cannot be undone.
    """
    import time as _time

    shot = _screen.take(
        backend,
        next(
            (d for d in backend.displays() if d.primary),
            backend.displays()[0],
        ),
    )
    frame = shot.frame
    done: list[str] = []
    notes: list[str] = []
    zoomed: dict | None = None
    failed: str | None = None
    failed_at = len(actions)
    for index, action in enumerate(actions):
        _check_cancel(cancel_event)
        try:
            note, zoom = _do_action(backend, frame, action, coordinates, cancel_event)
        except ComputerActionError as exc:
            failed, failed_at = str(exc), index
            break
        except Exception as exc:  # noqa: BLE001 -- a platform failure ends the call, not the channel
            failed, failed_at = str(exc), index
            break
        if note:
            notes.append(note)
        if zoom is not None:
            zoomed = zoom
        done.append(_describe_action(action))
    lines: list[str] = []
    if failed is not None:
        lines.append(
            f"Error: {_describe_action(actions[failed_at])} was not done: {failed}"
        )
        if done:
            lines.append("Done before it: " + "; ".join(done) + ".")
        left = len(actions) - failed_at - 1
        if left:
            lines.append(
                f"Not run: the {left} action{'s' if left != 1 else ''} after it."
            )
    else:
        lines.append("Done: " + "; ".join(done) + "." if done else "Done.")
    lines.extend(notes)
    if zoomed is not None:
        # A zoom is for reading: the enlarged view is the frame the model
        # gets back, and coordinates still refer to the full screenshot.
        lines.append(
            "Enlarged view attached. It is only for reading: x and y still "
            "refer to the full screenshot."
        )
        return "\n".join(lines), zoomed
    try:
        after = capture_frame(backend)
    except Exception:  # noqa: BLE001 -- a failed re-shot still leaves the text result
        after = None
    if after is not None:
        lines.append(
            f"Screenshot attached: {after['width']}x{after['height']} pixels. "
            "x and y run from 0 to 1000 across it, from its top-left corner."
            if coordinates == "grid"
            else f"Screenshot attached: {after['width']}x{after['height']} pixels."
        )
    return "\n".join(lines), after


def _sleep(cancel_event, seconds: float) -> None:
    end = time.monotonic() + seconds
    while True:
        _check_cancel(cancel_event)
        left = end - time.monotonic()
        if left <= 0:
            return
        time.sleep(min(0.1, left))


def _do_action(
    backend, frame, action: dict, coordinates: str, cancel_event
) -> tuple[str | None, dict | None]:
    """One parsed action, against the node's backend.

    Returns ``(note, zoom)``: a line for the result text (the pointer
    position, for ``cursor``), and a zoomed frame (for ``zoom``).
    """
    from core.inference.computer_use import policy

    op = action["op"]
    if op == "screenshot":
        return None, None
    if op == "cursor":
        try:
            point = backend.cursor()
        except Exception:  # noqa: BLE001 -- only used to report the position
            return "The pointer position needs a screenshot first.", None
        x, y = frame.from_desktop(*point)
        if coordinates == "grid":
            x, y = x / frame.width * _screen.GRID, y / frame.height * _screen.GRID
        return f"The pointer is at ({round(x)}, {round(y)}).", None
    if op == "zoom":
        left, top = frame.to_desktop(
            *_screen.image_point(frame, coordinates, *action["region"][:2])
        )
        right, bottom = frame.to_desktop(
            *_screen.image_point(frame, coordinates, *action["region"][2:])
        )
        shot = _screen.take(
            backend,
            next(
                (d for d in backend.displays() if d.primary),
                backend.displays()[0],
            ),
        )
        region = (
            *shot.frame.from_desktop(left, top),
            *shot.frame.from_desktop(right, bottom),
        )
        cropped = _screen.zoom(shot, region)
        return None, frame_from_image(
            cropped,
            display = shot.frame.display.index,
            width = cropped.width,
            height = cropped.height,
        )
    if op == "wait":
        _sleep(cancel_event, float(action["seconds"]))
        return None, None
    if op == "open_app":
        _check_cancel(cancel_event)
        backend.open_app(action["name"])
        _sleep(cancel_event, 0.8)
        return None, None
    if op == "move":
        x, y = _to_desktop(frame, coordinates, action["x"], action["y"])
        backend.move(x, y)
        return None, None
    if op == "click":
        _front_guard(backend, action)
        x, y = _to_desktop(frame, coordinates, action["x"], action["y"])
        under = backend.window_at(x, y) or backend.front_window()
        _window_guard(backend, under, action)
        backend.click(x, y, action["button"], action["count"], action["mods"])
        return None, None
    if op == "drag":
        _front_guard(backend, action)
        start = _to_desktop(frame, coordinates, action["x"], action["y"])
        end = _to_desktop(frame, coordinates, action["to_x"], action["to_y"])
        under = backend.window_at(*start) or backend.front_window()
        _window_guard(backend, under, action)
        steps = 12
        points = [
            (
                start[0] + (end[0] - start[0]) * step / steps,
                start[1] + (end[1] - start[1]) * step / steps,
            )
            for step in range(steps + 1)
        ]
        backend.drag(points)
        return None, None
    if op == "scroll":
        _front_guard(backend, action)
        if "x" in action:
            x, y = _to_desktop(frame, coordinates, action["x"], action["y"])
            under = backend.window_at(x, y) or backend.front_window()
            _window_guard(backend, under, action)
            backend.move(x, y)
        backend.scroll(action["dx"], action["dy"])
        return None, None
    if op == "type":
        text = action["text"]
        pieces = [text[at : at + 40] for at in range(0, len(text), 40)] or [""]
        for piece in [*pieces, None] if action["submit"] else pieces:
            _check_cancel(cancel_event)
            _front_guard(backend, action)
            if piece is None:
                backend.key((), "enter")
            elif piece:
                backend.type_text(piece)
        return None, None
    if op == "key":
        for chord in action["chords"]:
            if policy.blocked_chord(chord):
                raise ComputerActionError(
                    f"{chord_text(chord)} takes the screen away or ends the "
                    "session, so it is never sent."
                )
        for _ in range(action["repeat"]):
            for mods, key in action["chords"]:
                _check_cancel(cancel_event)
                _front_guard(backend, action)
                backend.key(mods, key)
        return None, None
    raise ComputerActionError(f"'{op}' is not an action this node runs.")
