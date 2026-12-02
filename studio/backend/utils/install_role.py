# SPDX-License-Identifier: AGPL-3.0-only
# Copyright 2026-present the Unsloth AI Inc. team. All rights reserved. See /studio/LICENSE.AGPL-3.0

"""Install-wide executor role at ``<studio_root>/share/executor/role.json``.

An installation is either ``main`` (the machine that issues pairing codes) or
``node`` (a machine that pairs to a main). The role is install state, not
account state, so it lives under ``share/`` beside the install id. The file is
written atomically and kept private; absence means ``main``, the behaviour
Studio had before this setting existed.
"""

from __future__ import annotations

import json
import os
import tempfile
from pathlib import Path

from utils.paths.storage_roots import studio_root

ROLES = ("main", "node")
DEFAULT_ROLE = "main"


def role_path() -> Path:
    """Install-level role file; the executor directory holds all executor state."""
    return studio_root() / "share" / "executor" / "role.json"


def _private_dir() -> Path:
    directory = role_path().parent
    directory.mkdir(parents = True, exist_ok = True)
    try:
        os.chmod(directory, 0o700)
    except OSError:
        pass
    return directory


def get_install_role() -> str:
    """The stored role, or ``main`` when nothing valid is stored."""
    try:
        raw = role_path().read_text(encoding = "utf-8")
    except (OSError, ValueError):
        return DEFAULT_ROLE
    try:
        payload = json.loads(raw)
    except (TypeError, ValueError):
        return DEFAULT_ROLE
    role = payload.get("role") if isinstance(payload, dict) else None
    return role if role in ROLES else DEFAULT_ROLE


def set_install_role(role: str) -> str:
    """Store *role*; raises ``ValueError`` for anything but ``main`` or ``node``."""
    if role not in ROLES:
        raise ValueError(f"role must be one of {', '.join(ROLES)}, got {role!r}")

    directory = _private_dir()
    descriptor, temp_name = tempfile.mkstemp(
        dir = directory, prefix = ".role-", suffix = ".tmp"
    )
    try:
        with os.fdopen(descriptor, "w", encoding = "utf-8") as handle:
            json.dump({"role": role}, handle)
            handle.write("\n")
            handle.flush()
            os.fsync(handle.fileno())
        try:
            os.chmod(temp_name, 0o600)
        except OSError:
            pass
        os.replace(temp_name, role_path())
    except BaseException:
        try:
            os.unlink(temp_name)
        except OSError:
            pass
        raise
    return role
