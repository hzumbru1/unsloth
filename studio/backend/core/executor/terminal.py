# SPDX-License-Identifier: AGPL-3.0-only
# Copyright 2026-present the Unsloth AI Inc. team. All rights reserved. See /studio/LICENSE.AGPL-3.0

"""Terminal execution on an executor node.

A ``tool_request`` for the ``terminal`` tool lands here. The run is guarded
before anything executes:

- the request's working folder is resolved (symlinks included) and must sit
  inside one of this node's allowed roots;
- commands Studio's own blocklist refuses are refused, never run;
- commands Studio's own high-risk classifier flags as destructive run only
  with an explicit approval bound to that request id.

Execution itself reuses Studio's local shell selection (``_get_shell_cmd``)
and runs the command as the same OS user, streaming stdout/stderr back in
bounded chunks. It does NOT run inside the OS sandbox jail: that jail is
built around a local session's project folder and confinement, neither of
which exists on a node. The folder check, the blocked-command refusal and
the destructive-approval gate are this slice's enforcement; the sandbox
and the permission tiers are the next slice's work. That gap is stated,
not hidden.
"""

from __future__ import annotations

import json
import os
import queue
import subprocess
import sys
import tempfile
import threading
import time
from dataclasses import dataclass
from pathlib import Path

# Live output per tool call, matching the hub's streaming cap: a tight print
# loop cannot flood the channel, and the result still carries the truncation.
NODE_TOOL_OUTPUT_MAX_CHARS = 400_000

# A command that prints forever is killed at the request deadline; the
# deadline is the bound, so there is no separate run timeout.


class FolderOutsideAllowedRoots(ValueError):
    """The resolved working folder escapes every allowed root."""


class BlockedCommandError(ValueError):
    """Studio's blocklist refuses this command; it never runs."""

    def __init__(self, blocked: set[str]):
        super().__init__(
            f"Blocked command(s) for safety: {', '.join(sorted(blocked))}"
        )
        self.blocked = set(blocked)


@dataclass(frozen = True)
class TerminalResult:
    """What a node run produced, in the shape the hub turns into a tool result."""

    exit_code: int | None
    output: str
    duration_ms: int
    truncated: bool
    timed_out: bool
    cancelled: bool = False

    @property
    def status(self) -> str:
        return "ok" if self.exit_code == 0 and not self.timed_out and not self.cancelled else "error"


def node_folders_path() -> Path:
    """Install-level executor folders file, next to the executor switch."""
    from utils.paths.storage_roots import studio_root

    return studio_root() / "share" / "executor" / "folders.json"


def _default_folders() -> dict:
    home = str(Path.home())
    return {"allowed_roots": [home], "default_folder": home}


def get_node_folders() -> dict:
    """This node's allowed roots and default folder.

    The defaults are the user's home directory: a node runs the user's own
    commands in their own folders. A narrower root is a later settings
    change, not a code change. A corrupt file falls back to the defaults
    rather than refusing every run.
    """
    try:
        raw = node_folders_path().read_text(encoding = "utf-8")
    except (OSError, ValueError):
        return _default_folders()
    try:
        payload = json.loads(raw)
    except (TypeError, ValueError):
        return _default_folders()
    if not isinstance(payload, dict):
        return _default_folders()
    defaults = _default_folders()
    roots = payload.get("allowed_roots")
    if not isinstance(roots, list) or not roots or not all(
        isinstance(root, str) and root for root in roots
    ):
        roots = defaults["allowed_roots"]
    default_folder = payload.get("default_folder")
    if not isinstance(default_folder, str) or not default_folder:
        default_folder = defaults["default_folder"]
    return {"allowed_roots": list(roots), "default_folder": default_folder}


def set_node_folders(allowed_roots: list[str], default_folder: str) -> dict:
    """Store the node's allowed roots and default folder, atomically and privately."""
    if not allowed_roots or not all(
        isinstance(root, str) and root for root in allowed_roots
    ):
        raise ValueError("allowed_roots must be a non-empty list of paths")
    if not isinstance(default_folder, str) or not default_folder:
        raise ValueError("default_folder must be a path")
    directory = node_folders_path().parent
    directory.mkdir(parents = True, exist_ok = True)
    try:
        os.chmod(directory, 0o700)
    except OSError:
        pass
    payload = {"allowed_roots": list(allowed_roots), "default_folder": default_folder}
    descriptor, temp_name = tempfile.mkstemp(
        dir = directory, prefix = ".folders-", suffix = ".tmp"
    )
    try:
        with os.fdopen(descriptor, "w", encoding = "utf-8") as handle:
            json.dump(payload, handle)
            handle.write("\n")
            handle.flush()
            os.fsync(handle.fileno())
        try:
            os.chmod(temp_name, 0o600)
        except OSError:
            pass
        os.replace(temp_name, node_folders_path())
    except BaseException:
        try:
            os.unlink(temp_name)
        except OSError:
            pass
        raise
    return payload


def _is_within(path: Path, root: Path) -> bool:
    try:
        path.relative_to(root)
    except ValueError:
        return False
    return True


def resolve_working_folder(
    requested: str | None,
    *,
    allowed_roots: list[str] | None = None,
    default_folder: str | None = None,
) -> Path:
    """Resolve the request's working folder after symlink resolution.

    ``requested`` is the folder the hub sent, or ``None`` for this node's
    default folder. The resolved path must sit inside one of the allowed
    roots; anything else raises ``FolderOutsideAllowedRoots`` before any
    command runs. A relative folder is resolved against the default folder,
    never against the process cwd.
    """
    folders = get_node_folders()
    roots = [
        Path(root).expanduser().resolve()
        for root in (allowed_roots if allowed_roots is not None else folders["allowed_roots"])
    ]
    default = Path(
        default_folder if default_folder is not None else folders["default_folder"]
    ).expanduser()
    if requested is None or not str(requested).strip():
        resolved = default.resolve()
    else:
        candidate = Path(str(requested)).expanduser()
        if not candidate.is_absolute():
            candidate = default / candidate
        resolved = candidate.resolve()
    if not any(_is_within(resolved, root) for root in roots):
        raise FolderOutsideAllowedRoots(
            f"Working folder {resolved} is outside the allowed roots."
        )
    return resolved


def classify_terminal_command(command: str) -> tuple[str, str]:
    """Classify one terminal command with Studio's own screens.

    Returns ``("ok" | "blocked" | "destructive", detail)``. ``blocked`` is
    Studio's blocklist — those commands never run, approval or not.
    ``destructive`` is Studio's high-risk classifier (the same one the local
    tool loop uses to decide whether to ask) — those run only with an
    approval bound to the request id. An empty command is a bad request.
    The classifiers are imported lazily so this module loads without the
    whole local tool runtime.
    """
    from core.inference.tools import (
        _find_blocked_commands,
        is_high_risk_tool_call,
    )

    if not command or not command.strip():
        return "bad_request", "No command provided."
    blocked = _find_blocked_commands(command)
    if blocked:
        return "blocked", f"Blocked command(s) for safety: {', '.join(sorted(blocked))}"
    try:
        destructive = is_high_risk_tool_call("terminal", {"command": command})
    except RecursionError:
        # Too deep to analyse counts as high risk, matching the local loop.
        destructive = True
    if destructive:
        return (
            "destructive",
            "This command is destructive or high-risk, so it needs an explicit approval.",
        )
    return "ok", ""


def _shell_argv(command: str) -> list[str]:
    """The platform shell invocation, reusing Studio's local selection."""
    from core.inference.tools import _get_shell_cmd

    return _get_shell_cmd(command)


def run_terminal(
    command: str,
    working_folder: Path | str,
    deadline_ms: int,
    *,
    on_output=None,
    cancel_event: threading.Event | None = None,
    max_chars: int = NODE_TOOL_OUTPUT_MAX_CHARS,
) -> TerminalResult:
    """Run *command* in *working_folder* until it finishes or the deadline.

    Stdout and stderr are merged, like the local terminal tool, and streamed
    to ``on_output`` in bounded chunks. The process group is killed on
    timeout or on ``cancel_event``. ``working_folder`` must already be
    resolved; this function does not re-check it.
    """
    started = time.monotonic()
    argv = _shell_argv(command)
    popen_kwargs: dict = {
        "stdout": subprocess.PIPE,
        "stderr": subprocess.STDOUT,
        "stdin": subprocess.DEVNULL,
        "text": True,
        "encoding": "utf-8",
        "errors": "replace",
        "cwd": str(working_folder),
    }
    if sys.platform == "win32":
        popen_kwargs["creationflags"] = subprocess.CREATE_NO_WINDOW
    else:
        popen_kwargs["start_new_session"] = True

    chunks: queue.Queue[str | None] = queue.Queue()
    output_parts: list[str] = []
    output_chars = 0
    truncated = False

    def _reader(proc: subprocess.Popen) -> None:
        try:
            assert proc.stdout is not None
            while True:
                text = proc.stdout.read(4096)
                if not text:
                    break
                chunks.put(text)
        finally:
            chunks.put(None)

    proc = subprocess.Popen(argv, **popen_kwargs)
    reader = threading.Thread(target = _reader, args = (proc,), daemon = True)
    reader.start()

    def _drain() -> None:
        nonlocal output_chars, truncated
        while True:
            try:
                text = chunks.get_nowait()
            except queue.Empty:
                return
            if text is None:
                return
            # The live stream carries the same bounded slice as the result.
            if output_chars < max_chars:
                accepted = text[: max(0, max_chars - output_chars)]
                output_parts.append(accepted)
                output_chars += len(accepted)
                if len(accepted) < len(text):
                    truncated = True
            else:
                accepted = ""
                truncated = True
            if on_output is not None and accepted:
                on_output(accepted)

    timed_out = False
    cancelled = False
    try:
        while True:
            try:
                proc.wait(timeout = 0.1)
                break
            except subprocess.TimeoutExpired:
                pass
            _drain()
            now_ms = int(time.time() * 1000)
            if cancel_event is not None and cancel_event.is_set():
                cancelled = True
                break
            if now_ms >= int(deadline_ms):
                timed_out = True
                break
        if timed_out or cancelled:
            _kill_process_group(proc)
            try:
                proc.wait(timeout = 5)
            except subprocess.TimeoutExpired:
                pass
    finally:
        # The reader exits on stdout EOF, which follows process exit; drain
        # after joining so no buffered output is lost.
        reader.join(timeout = 5)
        _drain()
    duration_ms = int((time.monotonic() - started) * 1000)
    return TerminalResult(
        exit_code = proc.returncode,
        output = "".join(output_parts),
        duration_ms = duration_ms,
        truncated = truncated,
        timed_out = timed_out,
        cancelled = cancelled,
    )


def _kill_process_group(proc: subprocess.Popen) -> None:
    """Kill the process group, or the process alone where groups do not exist."""
    try:
        if sys.platform == "win32":
            proc.kill()
        else:
            import signal

            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except (OSError, ProcessLookupError):
                proc.kill()
    except (OSError, ProcessLookupError):
        pass
