# SPDX-License-Identifier: AGPL-3.0-only
# Copyright 2026-present the Unsloth AI Inc. team. All rights reserved. See /studio/LICENSE.AGPL-3.0

"""What this install advertises when it pairs or checks in as an executor node.

The advertisement is honest about what exists today: the OS and shell, and
the terminal tool. File tools are not advertised until the slice that runs
them lands, so a hub never offers a node for work it cannot do.
"""

from __future__ import annotations

import os
import platform

# The executor protocol this install speaks; a hub refuses a version it does
# not know. Bumped only when the on-the-wire status/tool envelope changes.
EXECUTOR_PROTOCOL_VERSION = 1


def node_capabilities() -> dict:
    """This machine's executor capabilities, as advertised to a paired hub."""
    from core.executor.tiers import get_node_tier

    if os.name == "nt":
        shell = "powershell"
    else:
        shell = os.path.basename(os.environ.get("SHELL") or "/bin/sh") or "sh"
    tools = ["terminal"]
    if _computer_use_available():
        # Screen frames and pointer/keyboard input run on this node; see
        # core/executor/computer.py. A headless machine advertises
        # neither, so a hub never offers it work it cannot do.
        tools.extend(["screenshot", "computer"])
    from core.executor.sandbox import node_sandbox_capability

    return {
        "os": platform.system().lower(),
        "shell": shell,
        # The terminal tool runs on a node; see core/executor/terminal.py.
        "tools": tools,
        # The tier this node offers by default; a per-hub tier replaces it
        # in the hello and status the node sends to that hub.
        "tier": get_node_tier(),
        # The OS sandbox this node can actually provide for remote runs:
        # backend, availability, and the level that applies. A per-hub
        # effective level replaces this in the hello and status the node
        # sends to that hub, next to the per-hub tier.
        "sandbox": node_sandbox_capability(),
    }


def _computer_use_available() -> bool:
    """True when this machine has a working computer-use backend.

    Never raises: a backend that cannot start means the tools are not
    advertised, not a failed capability check.
    """
    try:
        from core.inference.computer_use.backends import get_backend

        return get_backend().unavailable_reason() is None
    except Exception:  # noqa: BLE001 -- an unusable backend is not advertised
        return False
