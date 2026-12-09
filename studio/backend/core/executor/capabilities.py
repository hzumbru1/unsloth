# SPDX-License-Identifier: AGPL-3.0-only
# Copyright 2026-present the Unsloth AI Inc. team. All rights reserved. See /studio/LICENSE.AGPL-3.0

"""What this install advertises when it pairs or checks in as an executor node.

The advertisement is honest about what exists today: the OS and shell, and an
empty tool list. Terminal and file tools are not advertised until the slice
that runs them lands, so a hub never offers a node for work it cannot do.
"""

from __future__ import annotations

import os
import platform

# The executor protocol this install speaks; a hub refuses a version it does
# not know. Bumped only when the on-the-wire status/tool envelope changes.
EXECUTOR_PROTOCOL_VERSION = 1


def node_capabilities() -> dict:
    """This machine's executor capabilities, as advertised to a paired hub."""
    if os.name == "nt":
        shell = "powershell"
    else:
        shell = os.path.basename(os.environ.get("SHELL") or "/bin/sh") or "sh"
    return {
        "os": platform.system().lower(),
        "shell": shell,
        # No tools run on a node yet; the terminal slice fills this in.
        "tools": [],
    }
