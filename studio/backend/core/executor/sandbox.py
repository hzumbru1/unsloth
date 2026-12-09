# SPDX-License-Identifier: AGPL-3.0-only
# Copyright 2026-present the Unsloth AI Inc. team. All rights reserved. See /studio/LICENSE.AGPL-3.0

"""The kernel sandbox for executor-node runs.

A node terminal run is confined by two layers. The policy jail
(``core.executor.terminal.check_command_confined`` plus a scrubbed child
environment) is a static scan: it catches the escapes the runtime can
see before execution, but a command that builds a path at runtime can
still reach outside the working folder. The OS sandbox below is the real
enforcement: the command runs inside the kernel confinement Studio
already uses locally (``core.inference.os_sandbox`` — bubblewrap on
Linux, Seatbelt/sandbox-exec on macOS, the MXC process container on
Windows), with the working folder as the one writable area and the rest
of the filesystem read-only or hidden. The policy jail stays as
defense-in-depth; the sandbox is what binds a runtime-computed path.

Levels (the design's ``sandbox_level``):

- ``high`` (default) — the OS sandbox is required. When the backend is
  unavailable on this node, the run is refused visibly
  (``sandbox_unavailable``), never silently run unsandboxed.
- ``low`` — no OS sandbox; the policy jail is the only confinement.
  Recorded honestly as ``os_isolated: false``.
- ``off`` — no OS sandbox and no policy jail either. Only ever honoured
  when the grant's tier is ``full`` (see :func:`effective_sandbox_level`);
  for any other tier it clamps back to ``high``. The blocklist and the
  destructive Allow/Deny gate still apply in every level.

The level is this node's own policy, stored in ``node_policy.json``
(see ``core.executor.tiers``) and owner-settable on the node; the hub
cannot raise it. The node advertises its capability (backend,
availability, reason, configured and effective level) in its hello and
status, and the hub refuses a dispatch to a node that advertises
``high`` with no working backend — the node re-enforces the same rule
on receipt with a fresh probe, so the advertisement is a fast path,
never the authority.

What the sandbox does not confine, stated plainly:

- The network: the sandbox shares the host network namespace (no
  egress proxy on the node), so a command can still reach the internet.
  Network installs and privilege escalation stay gated by the tier.
- Computer-use actions: a pointer/keyboard action runs through the
  local computer-use backend, not a shell, so there is no subprocess to
  confine. Those stay gated by tier and approval instead.
- A working folder that is the whole home directory: the sandbox binds
  the working folder writable, so a node whose working folder is its
  home confines writes to the home, not to a project subfolder. A
  narrower working folder confines more tightly; the panel says which.
"""

from __future__ import annotations

import os
import shutil
import sys

SANDBOX_LEVELS = ("high", "low", "off")
DEFAULT_SANDBOX_LEVEL = "high"

REASON_UNAVAILABLE = "sandbox_unavailable"
REASON_WORKDIR_UNSAFE = "sandbox_workdir_unsafe"
REASON_BUILD_FAILED = "sandbox_build_failed"

# Launcher stderr prefixes for refusing to build the sandbox, not payload
# failures: when a sandboxed run's output starts with one of these, the
# launcher itself died and the command never ran.
_LAUNCHER_FAILURE_MARKERS = {
    "bubblewrap": "bwrap: ",
    "macos-seatbelt": "sandbox-exec: ",
}


class SandboxRefusedError(ValueError):
    """A run cannot be sandboxed at its level; it never runs unsandboxed.

    ``reason`` is one of ``sandbox_unavailable`` (no working OS backend
    on this node), ``sandbox_workdir_unsafe`` (the working folder cannot
    be confined), or ``sandbox_build_failed`` (the sandbox could not be
    built or its launcher died). Raised by the node when the launch
    cannot be built, and by the hub when the node advertises ``high``
    with no working backend.
    """

    def __init__(self, reason: str, detail: str):
        super().__init__(detail)
        self.reason = reason
        self.detail = detail


def validate_sandbox_level(value: object) -> str:
    """A sandbox level as stored, or a ``ValueError`` naming the valid ones."""
    if isinstance(value, str) and value in SANDBOX_LEVELS:
        return value
    raise ValueError(
        f"sandbox_level must be one of {', '.join(SANDBOX_LEVELS)}, not {value!r}"
    )


def normalize_sandbox_level(value: object) -> str:
    """A sandbox level, falling back to the default for anything unknown."""
    try:
        return validate_sandbox_level(value)
    except ValueError:
        return DEFAULT_SANDBOX_LEVEL


def effective_sandbox_level(configured: str, tier: str | None) -> str:
    """The level that actually applies to one grant's tier.

    ``off`` is honoured only for a ``full`` tier — the design's Full
    access runs with the sandbox off. For any other tier an ``off``
    setting clamps back to ``high`` rather than silently running
    unconfined: the tier is the ceiling, and a chat cannot lower the
    node's confinement below what its tier allows.
    """
    level = normalize_sandbox_level(configured)
    if level == "off" and tier != "full":
        return "high"
    return level


def _shell_executable() -> str:
    """The shell the sandbox probe should identity-check against."""
    if os.name == "nt":
        return os.environ.get("COMSPEC") or "cmd.exe"
    shell = os.environ.get("SHELL") or "/bin/sh"
    return shutil.which(os.path.basename(shell)) or shell


def node_sandbox_capability(*, tier: str | None = None) -> dict:
    """This node's OS-sandbox capability, as advertised to a paired hub.

    Never raises: a probe that cannot run means the sandbox is not
    advertised as available, not a failed capability check. The probe
    itself is cached in-process by ``sandbox_probe``. ``tier`` is the
    grant the advertisement is for; the effective level is computed for
    it (``off`` clamps to ``high`` unless the tier is ``full``).
    """
    from core.executor.tiers import get_node_sandbox_level

    configured = get_node_sandbox_level()
    try:
        from core.inference import os_sandbox

        capability = os_sandbox.capability_snapshot(
            execution_kind = "terminal",
            selected_executable = _shell_executable(),
        )
        backend = str(capability.backend or "")
        available = bool(capability.available)
        reason = str(capability.reason or "")
        limitations = [str(item) for item in (capability.limitations or ())]
    except Exception as exc:  # noqa: BLE001 -- an unusable probe is not advertised
        backend = "unavailable"
        available = False
        reason = f"The OS sandbox probe could not run: {exc}"
        limitations = []
    return {
        "backend": backend,
        "available": available,
        "reason": reason,
        "limitations": limitations,
        "level": configured,
        "effective_level": effective_sandbox_level(configured, tier),
    }


def sandbox_refusal_from(exc: BaseException) -> SandboxRefusedError:
    """Map an ``os_sandbox`` failure to the refusal the node reports."""
    from core.inference import os_sandbox

    if isinstance(exc, os_sandbox.WorkdirUnsafeError):
        return SandboxRefusedError(
            REASON_WORKDIR_UNSAFE,
            f"The working folder cannot be confined in the OS sandbox: {exc}",
        )
    if isinstance(exc, os_sandbox.SandboxBuildError):
        return SandboxRefusedError(
            REASON_BUILD_FAILED,
            f"The OS sandbox could not be built: {exc}",
        )
    return SandboxRefusedError(
        REASON_UNAVAILABLE,
        f"The OS sandbox is unavailable on this node: {exc}",
    )


def launcher_failed(output: str, backend: str, *, exit_code: int | None = None) -> bool:
    """Whether a sandboxed run's output is a dead launcher, not a result.

    The launcher writes its own error to the child's stderr before the
    command runs and exits non-zero, so the marker at the start of a
    failing run means the command never ran — the run is a sandbox
    failure, not a failed command. A command that merely prints the
    marker (and exits zero) is not a launcher failure.
    """
    marker = _LAUNCHER_FAILURE_MARKERS.get(backend)
    if marker is None or not output:
        return False
    if exit_code is not None and exit_code == 0:
        return False
    return output.lstrip().startswith(marker)


def prepare_sandboxed_launch(argv, workdir, env, *, cancel_event=None):
    """Build the OS-sandboxed launch for a node terminal run.

    ``requested_mode="required"``: the backend is required, never fallen
    back from. An unavailable backend, an unsafe working folder, or a
    build failure raises the ``os_sandbox`` error for it — callers map
    it with :func:`sandbox_refusal_from` and refuse the run. The
    returned launch must be spawned with ``os_sandbox.
    spawn_prepared_launch`` and cleaned up with ``prepared.cleanup()``
    after the run, whatever its outcome.
    """
    from core.inference import os_sandbox

    plan = os_sandbox.ToolLaunchPlan(
        argv = tuple(argv),
        workdir = str(workdir),
        env = dict(env),
        preexec_fn = None if sys.platform == "win32" else _node_preexec,
        requested_mode = "required",
        execution_kind = "terminal",
        cancel_event = cancel_event,
    )
    return os_sandbox.prepare_tool_launch(plan)


def _node_preexec() -> None:
    """The sandboxed child gets its own session, so the run's kill path
    (killpg on the process group) cannot reach the server's group."""
    try:
        os.setsid()
    except OSError:
        pass
    try:
        os.umask(0o077)
    except OSError:
        pass
