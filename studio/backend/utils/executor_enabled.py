# SPDX-License-Identifier: AGPL-3.0-only
# Copyright 2026-present the Unsloth AI Inc. team. All rights reserved. See /studio/LICENSE.AGPL-3.0

"""Install-wide executor switch at ``<studio_root>/share/executor/enabled.json``.

Execution is a separate per-machine switch, off by default, and independent of
the install role: a main machine does not execute for others by being main, and
a node does not execute by being a node. The file is written atomically and kept
private; absence means disabled, the behaviour Studio had before this setting
existed.
"""

from __future__ import annotations

import json
import os
import tempfile
from pathlib import Path

from utils.paths.storage_roots import studio_root


def enabled_path() -> Path:
    """Install-level executor switch; the executor directory holds all executor state."""
    return studio_root() / "share" / "executor" / "enabled.json"


def _private_dir() -> Path:
    directory = enabled_path().parent
    directory.mkdir(parents = True, exist_ok = True)
    try:
        os.chmod(directory, 0o700)
    except OSError:
        pass
    return directory


def get_executor_enabled() -> bool:
    """Whether this machine offers itself as an executor; ``False`` when unset."""
    try:
        raw = enabled_path().read_text(encoding = "utf-8")
    except (OSError, ValueError):
        return False
    try:
        payload = json.loads(raw)
    except (TypeError, ValueError):
        return False
    enabled = payload.get("enabled") if isinstance(payload, dict) else None
    return enabled is True


def set_executor_enabled(enabled: bool) -> bool:
    """Store the executor switch; only a real boolean is accepted."""
    if not isinstance(enabled, bool):
        raise ValueError(f"enabled must be a boolean, got {enabled!r}")

    directory = _private_dir()
    descriptor, temp_name = tempfile.mkstemp(
        dir = directory, prefix = ".enabled-", suffix = ".tmp"
    )
    try:
        with os.fdopen(descriptor, "w", encoding = "utf-8") as handle:
            json.dump({"enabled": enabled}, handle)
            handle.write("\n")
            handle.flush()
            os.fsync(handle.fileno())
        try:
            os.chmod(temp_name, 0o600)
        except OSError:
            pass
        os.replace(temp_name, enabled_path())
    except BaseException:
        try:
            os.unlink(temp_name)
        except OSError:
            pass
        raise
    return enabled
