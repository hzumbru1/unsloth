# SPDX-License-Identifier: AGPL-3.0-only
# Copyright 2026-present the Unsloth AI Inc. team. All rights reserved. See /studio/LICENSE.AGPL-3.0

"""Terminal execution on an executor node.

A ``tool_request`` for the ``terminal`` tool lands here. The run is guarded
before anything executes:

- the request's working folder is resolved (symlinks included) and must sit
  inside one of this node's allowed roots;
- the node's permission tier is checked by the caller (hub and node both);
- the command passes the node jail (:func:`check_command_confined`): writes,
  redirections, ``cd`` targets and path-valued environment assignments that
  point outside the working folder are refused, and the child runs with a
  scrubbed environment (dangerous variables stripped, ``HOME`` and the temp
  directories pointed inside the working folder);
- commands Studio's own blocklist refuses are refused, never run;
- commands Studio's own high-risk classifier flags as destructive run only
  with an explicit approval bound to that request id.

Execution itself reuses Studio's local shell selection (``_get_shell_cmd``)
and runs the command as the same OS user, streaming stdout/stderr back in
bounded chunks.

The kernel sandbox (``core.executor.sandbox``) is the second layer, and
the real enforcement: at level ``high`` (the default) the command runs
inside the OS sandbox Studio already uses locally (bubblewrap on Linux,
Seatbelt on macOS, the MXC process container on Windows), with the
working folder as the one writable area. The sandbox is required, never
fallen back from — an unavailable backend, an unsafe working folder,
or a dead launcher refuses the run visibly (``SandboxRefusedError``)
instead of running it unsandboxed. At level ``low`` there is no OS
sandbox and the policy jail is the only confinement; at level ``off``
there is neither, and ``off`` is honoured only for a ``full``-tier
grant. The run result carries the level, backend, and whether OS
isolation was actually active, so the hub records what confined the
run rather than what was asked for.

What the jail is and is not: it is a static scan of the command text plus a
scrubbed child environment, not a kernel sandbox. It catches the escapes
the runtime can see before execution — absolute and ``..`` paths in write
positions, shell redirections, ``cd`` out of the folder, symlinks in a
write target's path, and environment tricks such as ``LD_PRELOAD`` or a
``HOME`` pointing elsewhere. It does not confine what the shell computes at
runtime: a command that builds a path dynamically (``python -c`` opening a
path assembled from pieces, ``$(...)`` expansions) can still reach outside
the folder, and reads of system paths (``/usr/bin``, shared libraries) are
allowed because the shell needs them to run at all. The restricted tier
refuses reads outside the folder at the policy layer; the jail does not
try to. The OS sandbox above is what binds those runtime-computed paths:
inside it, a write outside the working folder fails at the kernel, not
at the scan. The sandbox does not confine the network, and it binds the
working folder as given — a working folder that is the whole home
confines writes to the home, not to a project subfolder.
"""

from __future__ import annotations

import json
import os
import queue
import re
import shlex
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


class JailEscapeError(ValueError):
    """The command tries to leave the working folder; it never runs."""


# Writes to these pseudo-devices are harmless and routine (`> /dev/null`).
_DEVICE_PATHS = frozenset(
    {
        "/dev/null",
        "/dev/zero",
        "/dev/full",
        "/dev/stdin",
        "/dev/stdout",
        "/dev/stderr",
        "/dev/tty",
        "/dev/urandom",
        "/dev/random",
    }
)

# Environment variables that hand the child a way out of the folder or a
# different interpreter/library: refused as assignments in the command and
# stripped from the inherited environment.
_DANGEROUS_ENV_VARS = frozenset(
    {
        "LD_PRELOAD",
        "LD_LIBRARY_PATH",
        "LD_AUDIT",
        "DYLD_INSERT_LIBRARIES",
        "DYLD_LIBRARY_PATH",
        "DYLD_FRAMEWORK_PATH",
        "PYTHONPATH",
        "PYTHONSTARTUP",
        "PYTHONHOME",
        "PERL5LIB",
        "PERL5OPT",
        "RUBYLIB",
        "RUBYOPT",
        "NODE_OPTIONS",
        "BASH_ENV",
        "ENV",
        "CDPATH",
        "IFS",
    }
)

# Write verbs whose path arguments are destinations: every one must stay in
# the folder. `cp`/`mv`/`ln` are handled separately — only their last path
# argument is the destination; their sources are reads.
_JAIL_WRITE_VERBS = frozenset(
    {"touch", "mkdir", "rmdir", "chmod", "chown", "install", "tee"}
)
_JAIL_COPY_VERBS = frozenset({"cp", "mv", "ln"})

_ENV_ASSIGNMENT_RE = re.compile(r"^([A-Za-z_][A-Za-z0-9_]*)=(.*)$")
_REDIRECTION_RE = re.compile(r"^\d+>$")


@dataclass(frozen = True)
class TerminalResult:
    """What a node run produced, in the shape the hub turns into a tool result."""

    exit_code: int | None
    output: str
    duration_ms: int
    truncated: bool
    timed_out: bool
    cancelled: bool = False
    # What confined the run: the sandbox level that applied, the OS
    # backend that ran it (``None`` when there was no OS sandbox), and
    # whether OS isolation was actually active. The hub records these,
    # so a run's confinement is what happened, not what was asked for.
    sandbox_level: str = "low"
    sandbox_backend: str | None = None
    os_isolated: bool = False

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


def node_folders_configured() -> bool:
    """Whether folders.json stores an explicit configuration.

    Without one, the effective folders are the defaults (the home
    folder); the settings surface uses this to say so instead of
    presenting the defaults as a choice the owner made.
    """
    try:
        raw = node_folders_path().read_text(encoding = "utf-8")
        payload = json.loads(raw)
    except (OSError, TypeError, ValueError):
        return False
    return isinstance(payload, dict)


def _validate_folder_path(value: object, label: str) -> Path:
    """Resolve one folder path the way the runtime resolves it.

    Symlinks are resolved (``Path.resolve``), so what is stored is the
    real folder the jail and the sandbox confine runs to. The folder
    must exist as a directory, or be creatable: its nearest existing
    ancestor must be a directory, matching the runtime, which resolves
    a not-yet-created working folder through its parent.
    """
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{label} must be a folder path.")
    resolved = Path(value).expanduser().resolve()
    if resolved.exists():
        if not resolved.is_dir():
            raise ValueError(f"{label} {resolved} is not a folder.")
        return resolved
    ancestor = resolved.parent
    while not ancestor.exists():
        if ancestor.parent == ancestor:
            raise ValueError(
                f"{label} {resolved} cannot be created: no existing parent folder."
            )
        ancestor = ancestor.parent
    if not ancestor.is_dir():
        raise ValueError(
            f"{label} {resolved} cannot be created: {ancestor} is not a folder."
        )
    return resolved


def validate_node_folders(
    allowed_roots: object, default_folder: object
) -> tuple[list[str], str]:
    """Validate a folders change before anything is stored.

    Mirrors what :func:`resolve_working_folder` enforces at run time:
    every allowed root is a real directory (or a creatable path), and
    the default folder sits inside one of the allowed roots, because a
    run that names no folder lands there and is refused anywhere else.
    Returns the resolved ``(roots, default)`` to store; raises
    ``ValueError`` with the reason so the caller can refuse the whole
    change and store nothing.
    """
    if not isinstance(allowed_roots, list) or not allowed_roots:
        raise ValueError("Allowed folders must name at least one folder.")
    roots: list[str] = []
    for root in allowed_roots:
        resolved = str(_validate_folder_path(root, "Allowed folder"))
        if resolved not in roots:
            roots.append(resolved)
    default = _validate_folder_path(default_folder, "Default folder")
    if not any(_is_within(default, Path(root)) for root in roots):
        raise ValueError(
            f"Default folder {default} is outside the allowed folders; "
            "it must sit inside one of them."
        )
    return roots, str(default)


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


def _resolve_within(candidate: str, folder: Path) -> Path | None:
    """*candidate* resolved (symlinks included) when it stays inside *folder*.

    Returns ``None`` when it escapes, cannot be resolved, or loops through
    a symlink. A path that does not exist yet resolves through its parent,
    so a symlink in the parent directory cannot smuggle a new file out.
    """
    path = Path(candidate).expanduser()
    if not path.is_absolute():
        path = folder / path
    try:
        resolved = path.resolve()
    except (OSError, RuntimeError):
        return None
    return resolved if _is_within(resolved, folder) else None


def _looks_like_path(token: str) -> bool:
    return (
        "/" in token
        or token.startswith("~")
        or token in ("..", ".")
        or ".." in Path(token).parts
    )


def check_command_confined(command: str, working_folder: Path | str) -> None:
    """Refuse a command that escapes *working_folder* before it runs.

    Raises :class:`JailEscapeError` when the command, as statically
    readable, writes or redirects outside the folder, changes directory
    out of it, assigns a dangerous environment variable, or gives a
    path-valued environment variable a value outside the folder. An
    unparseable command is refused rather than run. Reads of absolute
    paths are allowed here — the shell needs system paths, and the
    restricted tier refuses outside reads at the policy layer instead.
    """
    from core.executor.tiers import _command_words

    folder = Path(working_folder)
    try:
        lexer = shlex.shlex(command, posix = True, punctuation_chars = ";|&<>")
        lexer.whitespace_split = True
        tokens = list(lexer)
    except ValueError as exc:
        raise JailEscapeError(
            "The command could not be parsed, so it is refused rather than run."
        ) from exc
    separators = frozenset({";", "&&", "||", "|", "&", "(", ")"})
    for index, token in enumerate(tokens):
        if token in (">", ">>", ">|", "&>") or _REDIRECTION_RE.match(token):
            if index + 1 >= len(tokens):
                raise JailEscapeError("A redirection in the command has no target.")
            target = tokens[index + 1]
            if target in _DEVICE_PATHS:
                continue
            if _resolve_within(target, folder) is None:
                raise JailEscapeError(
                    f"The command redirects output to {target}, outside the working folder."
                )
            continue
        match = _ENV_ASSIGNMENT_RE.match(token)
        if match:
            name, value = match.group(1), match.group(2)
            if name in _DANGEROUS_ENV_VARS:
                raise JailEscapeError(
                    f"The command sets {name}, which can redirect the shell "
                    "outside the working folder."
                )
            if _looks_like_path(value) and _resolve_within(value, folder) is None:
                raise JailEscapeError(
                    f"The command sets {name} to {value}, outside the working folder."
                )
            continue
    for index, word in _command_words(tokens):
        base = word.rsplit("/", 1)[-1]
        rest = []
        for token in tokens[index + 1 :]:
            if token in separators:
                break
            rest.append(token)
        if base == "cd":
            targets = [t for t in rest if not t.startswith("-")]
            if targets and _resolve_within(targets[0], folder) is None:
                raise JailEscapeError(
                    f"The command changes directory to {targets[0]}, outside the working folder."
                )
            continue
        if base == "dd":
            for token in rest:
                if token.startswith("of="):
                    target = token[3:]
                    if target not in _DEVICE_PATHS and _resolve_within(target, folder) is None:
                        raise JailEscapeError(
                            f"The command writes to {target}, outside the working folder."
                        )
            continue
        if base in _JAIL_WRITE_VERBS:
            for token in rest:
                if token.startswith("-") or not _looks_like_path(token):
                    continue
                if token in _DEVICE_PATHS:
                    continue
                if _resolve_within(token, folder) is None:
                    raise JailEscapeError(
                        f"The command writes to {token}, outside the working folder."
                    )
            continue
        if base in _JAIL_COPY_VERBS:
            # Every non-option argument is a path (a bare filename is a
            # path in the working folder); only the last is the destination.
            paths = [t for t in rest if not t.startswith("-")]
            if paths and _resolve_within(paths[-1], folder) is None:
                raise JailEscapeError(
                    f"The command writes to {paths[-1]}, outside the working folder."
                )


def first_outside_read(command: str, working_folder: Path | str) -> str | None:
    """First path token *command* reads from outside *working_folder*.

    Real resolution (symlinks included), for the restricted tier's rule
    that reads stay inside the folder. Returns the offending token, or
    ``None`` when every path token stays inside. Redirection targets are
    writes, not reads, and are skipped here — the jail refuses those.
    """
    folder = Path(working_folder)
    try:
        lexer = shlex.shlex(command, posix = True, punctuation_chars = ";|&<>")
        lexer.whitespace_split = True
        tokens = list(lexer)
    except ValueError:
        return None
    for index, token in enumerate(tokens):
        if index > 0 and tokens[index - 1] in (">", ">>", ">|", "&>"):
            continue
        if index > 0 and _REDIRECTION_RE.match(tokens[index - 1]):
            continue
        candidates = [token]
        if "=" in token:
            candidates.append(token.split("=", 1)[1])
        for candidate in candidates:
            if not _looks_like_path(candidate):
                continue
            if candidate in _DEVICE_PATHS:
                continue
            if _resolve_within(candidate, folder) is None:
                return token
    return None


def sanitized_node_env(working_folder: Path | str) -> dict[str, str]:
    """The child environment for a node run: dangerous variables stripped,
    and ``HOME`` plus the temp directories pointed inside the working
    folder, so ``$HOME`` and ``$TMPDIR`` cannot be the way out. ``PATH``
    is kept as-is — the shell needs the system tools, and a binary's
    location is not a file write.
    """
    folder = Path(working_folder)
    env = {
        key: value
        for key, value in os.environ.items()
        if key not in _DANGEROUS_ENV_VARS
    }
    tmp = folder / ".node-tmp"
    try:
        tmp.mkdir(parents = True, exist_ok = True)
        os.chmod(tmp, 0o700)
    except OSError:
        pass
    env["HOME"] = str(folder)
    env["TMPDIR"] = str(tmp)
    env["TEMP"] = str(tmp)
    env["TMP"] = str(tmp)
    return env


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
    enforce_jail: bool = True,
    sandbox_level: str | None = None,
) -> TerminalResult:
    """Run *command* in *working_folder* until it finishes or the deadline.

    Stdout and stderr are merged, like the local terminal tool, and streamed
    to ``on_output`` in bounded chunks. The process group is killed on
    timeout or on ``cancel_event``. ``working_folder`` must already be
    resolved; this function does not re-check it. With ``enforce_jail``
    (the default) the command is refused before it runs when it escapes
    the folder, and the child runs with a scrubbed environment; pass
    ``False`` only for callers that already confined the command.

    ``sandbox_level`` is the *effective* level for this run (the caller
    computes it from the node's level and the grant's tier); ``None``
    resolves the node's configured level with no tier, so ``off``
    clamps back to ``high``. At ``high`` the command runs inside the OS
    sandbox (``core.executor.sandbox.prepare_sandboxed_launch``), which
    is required: an unavailable backend, an unsafe working folder, or
    a build failure raises ``SandboxRefusedError`` and nothing runs.
    At ``low`` the policy jail is the only confinement; at ``off`` there
    is neither jail nor sandbox. A dead sandbox launcher (its error in
    the output, the command never having run) raises
    ``SandboxRefusedError`` too, after the run, rather than reporting
    a failed command.
    """
    folder = Path(working_folder)
    if sandbox_level is None:
        from core.executor.sandbox import effective_sandbox_level
        from core.executor.tiers import get_node_sandbox_level

        level = effective_sandbox_level(get_node_sandbox_level(), None)
    else:
        from core.executor.sandbox import normalize_sandbox_level

        level = normalize_sandbox_level(sandbox_level)
    if level == "off":
        # Full-trust only (the caller gates this on a full-tier grant):
        # no jail, no OS sandbox. The blocklist and the destructive gate
        # already ran before this function; they still apply.
        enforce_jail = False
    if enforce_jail:
        check_command_confined(command, folder)
        env = sanitized_node_env(folder)
    else:
        env = None
    started = time.monotonic()
    argv = _shell_argv(command)
    prepared = None
    sandbox_backend: str | None = None
    os_isolated = False
    if level == "high":
        from core.executor import sandbox as node_sandbox

        try:
            prepared = node_sandbox.prepare_sandboxed_launch(
                argv,
                folder,
                env if env is not None else dict(os.environ),
                cancel_event = cancel_event,
            )
        except Exception as exc:  # noqa: BLE001 -- every build failure refuses
            if cancel_event is not None and cancel_event.is_set():
                # The run was stopped while the sandbox was being built:
                # that is a cancellation, not a sandbox failure — the
                # command never ran, and the caller reports it as
                # cancelled rather than refused.
                return TerminalResult(
                    exit_code = None,
                    output = "",
                    duration_ms = int((time.monotonic() - started) * 1000),
                    truncated = False,
                    timed_out = False,
                    cancelled = True,
                    sandbox_level = level,
                    sandbox_backend = None,
                    os_isolated = False,
                )
            raise node_sandbox.sandbox_refusal_from(exc) from exc
        sandbox_backend = prepared.backend
        if prepared.execution_record is not None:
            os_isolated = bool(prepared.execution_record.os_isolation)
    popen_kwargs: dict = {
        "stdout": subprocess.PIPE,
        "stderr": subprocess.STDOUT,
        "stdin": subprocess.DEVNULL,
        "text": True,
        "encoding": "utf-8",
        "errors": "replace",
        "cwd": str(folder),
    }
    if prepared is not None:
        # The launch owns the argv (bwrap/sandbox-exec prefix), workdir,
        # env and pre-exec; the pre-exec is what puts the child in its
        # own session, so Popen must not also ask for a new session.
        popen_kwargs["cwd"] = prepared.workdir
        popen_kwargs["env"] = prepared.env
        if sys.platform == "win32":
            popen_kwargs["creationflags"] = subprocess.CREATE_NO_WINDOW
        elif prepared.preexec_fn is not None:
            popen_kwargs["preexec_fn"] = prepared.preexec_fn
        else:
            popen_kwargs["start_new_session"] = True
        popen_kwargs["close_fds"] = prepared.close_fds
        if prepared.pass_fds:
            popen_kwargs["pass_fds"] = tuple(prepared.pass_fds)
    else:
        if env is not None:
            popen_kwargs["env"] = env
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

    if prepared is not None:
        from core.inference import os_sandbox

        try:
            proc = os_sandbox.spawn_prepared_launch(prepared, **popen_kwargs)
        except BaseException:
            # The launch was built but never started: its private temp
            # dir and owned files are still ours to clean up.
            prepared.cleanup()
            raise
    else:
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
        if prepared is not None:
            prepared.cleanup()
    duration_ms = int((time.monotonic() - started) * 1000)
    output = "".join(output_parts)
    if prepared is not None and os_isolated:
        # A dead launcher writes its own error before the command runs:
        # that is a sandbox failure, not a failed command, and the stale
        # probe verdict is dropped so the next check re-probes.
        from core.executor.sandbox import launcher_failed

        if launcher_failed(output, sandbox_backend or "", exit_code = proc.returncode):
            try:
                from core.inference.sandbox_probe import reset_probe_cache

                reset_probe_cache()
            except Exception:  # noqa: BLE001 -- the refusal stands regardless
                pass
            from core.executor.sandbox import SandboxRefusedError

            raise SandboxRefusedError(
                "sandbox_build_failed",
                "The OS sandbox launcher failed before the command ran: "
                + output[:400].strip(),
            )
    return TerminalResult(
        exit_code = proc.returncode,
        output = output,
        duration_ms = duration_ms,
        truncated = truncated,
        timed_out = timed_out,
        cancelled = cancelled,
        sandbox_level = level,
        sandbox_backend = sandbox_backend,
        os_isolated = os_isolated,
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
