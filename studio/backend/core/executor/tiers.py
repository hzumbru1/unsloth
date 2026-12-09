# SPDX-License-Identifier: AGPL-3.0-only
# Copyright 2026-present the Unsloth AI Inc. team. All rights reserved. See /studio/LICENSE.AGPL-3.0

"""Permission tiers for executor nodes.

Three tiers, one per node grant, stored on the node itself (the node's own
policy file, keyed by hub install id) and mirrored on the hub in the paired
node row, where it arrives through the node's capability advertisement
(pairing, status check-in, hello). The tier is a ceiling: a chat cannot
raise it, the hub cannot send a tier in a request, and the node re-enforces
it on receipt. Changing a tier applies to the next request, never to a
running one — both sides read the stored tier per request.

Deviation from the design doc, recorded rather than hidden: the doc's tier
section says a chat stores a requested tier, the hub sends it, and the node
clamps it to the ceiling. No per-chat tier exists in the build (there is no
chat-level tier field, picker, or storage for one), so this slice does not
invent one: the grant tier *is* the effective tier on both sides. A
per-chat downward tier, if wanted later, can be layered on this check
without changing the ceiling.

Tier model (design doc table, made concrete):

| Tier         | Terminal | Network | Installs | Privilege escalation | Writes in folder | Destructive |
| ------------ | -------- | ------- | -------- | -------------------- | ---------------- | ----------- |
| restricted   | yes      | no      | no       | no                   | ask each time    | never, even approved |
| approve      | yes      | yes     | ask      | ask                  | yes              | ask         |
| full         | yes      | yes     | yes      | yes                  | yes              | ask         |

"Ask" means the request runs only with an explicit approval bound to that
request id — the chat's existing Allow/Deny card. Destructive commands ask
in *every* tier, including full access, per the design's destructive rule;
that ask is enforced by the destructive gate (reason
"destructive_denied"), not by the tier check — the tier only adds the
restricted tier's outright refusal of destructive commands, even approved.
"Ask" for a restricted write is wired through ``state.tool_policy``: a
restricted write needs confirmation, so the card appears and the approval
travels with the request; without it the node refuses. A command class is
decided by a static scan of the command text (see
:func:`classify_command_classes`); it is a policy screen, not a proof — a
shell can smuggle a network call past a static scan (``python -c`` with a
built-up URL, for instance). The jail in ``core.executor.terminal`` is the
filesystem backstop for writes and redirections; the tier screen is the
backstop for command classes. Neither is claimed to be a kernel sandbox.

The node ceiling lives here too: ``max_concurrent_runs`` per node (hub
grant row) and per install (node policy file), both defaulting to
``DEFAULT_MAX_CONCURRENT_RUNS``. The hub enforces its copy at dispatch; the
node enforces its own copy on receipt. The two knobs are deliberately
separate: the hub's is the owner's dispatch limit for that node, the node's
is the machine's own hard ceiling.
"""

from __future__ import annotations

import json
import os
import re
import shlex
import tempfile
from pathlib import Path, PurePosixPath

# ---------------------------------------------------------------------------
# Tier definitions
# ---------------------------------------------------------------------------

TIERS = ("restricted", "approve", "full")
DEFAULT_TIER = "approve"

TIER_LABELS = {
    "restricted": "Restricted",
    "approve": "Approve for me",
    "full": "Full access",
}

TIER_DESCRIPTIONS = {
    "restricted": "Reads and commands inside the working folder only. No network, "
    "no installs, no privilege escalation, nothing destructive; each write asks first.",
    "approve": "Runs routine commands. Installs, privilege escalation and "
    "destructive commands ask first.",
    "full": "Runs everything without asking, except destructive commands, "
    "which always ask first.",
}

# Command classes: network, install, privilege, write. "destructive" is not
# decided here — Studio's own high-risk classifier owns it (see
# ``core.executor.terminal.classify_terminal_command``) and the caller passes
# it in. "unparseable" is reported when the command cannot be lexed at all.
_COMMAND_CLASSES = ("network", "install", "privilege", "write")

_NETWORK_COMMANDS = frozenset(
    {
        "curl",
        "wget",
        "ssh",
        "scp",
        "sftp",
        "rsync",
        "nc",
        "ncat",
        "netcat",
        "telnet",
        "ftp",
        "aria2c",
        "axel",
    }
)
_INSTALL_COMMANDS = frozenset(
    {
        "pip",
        "pip3",
        "npm",
        "yarn",
        "pnpm",
        "bun",
        "brew",
        "apt",
        "apt-get",
        "dnf",
        "yum",
        "pacman",
        "zypper",
        "gem",
        "cargo",
        "go",
    }
)
_INSTALL_SUBCOMMANDS = frozenset({"install", "add", "i"})
_PRIVILEGE_COMMANDS = frozenset({"sudo", "su", "doas", "runuser", "pkexec"})
_WRITE_COMMANDS = frozenset(
    {"cp", "mv", "ln", "touch", "mkdir", "rmdir", "chmod", "chown", "install", "tee"}
)
# `git clone/fetch/pull/push` reaches the network; other git subcommands do not.
_GIT_NETWORK_SUBCOMMANDS = frozenset({"clone", "fetch", "pull", "push"})

# ---------------------------------------------------------------------------
# Node ceiling
# ---------------------------------------------------------------------------

DEFAULT_MAX_CONCURRENT_RUNS = 2
MAX_CONCURRENT_RUNS_LIMIT = 8

# ---------------------------------------------------------------------------
# File transfer size cap
# ---------------------------------------------------------------------------

# A single file moved hub<->node may be at most 100 MiB by default: large
# enough for real project files, small enough that a runaway transfer cannot
# fill a node's disk or stall the channel. The owner may raise it to 1 GiB
# on either side (the hub's per-node limit, or the node's own policy); the
# smaller of the two caps is what a transfer actually faces.
TRANSFER_CHUNK_SIZE = 256 * 1024
DEFAULT_MAX_TRANSFER_BYTES = 100 * 1024 * 1024
MAX_TRANSFER_BYTES_LIMIT = 1024 * 1024 * 1024


def validate_tier(tier: object) -> str:
    """Return *tier* when it is one of the three tiers, else raise ValueError."""
    if isinstance(tier, str) and tier in TIERS:
        return tier
    raise ValueError(f"tier must be one of {', '.join(TIERS)}, got {tier!r}")


def normalize_tier(tier: object) -> str:
    """A stored tier, or the default when nothing valid was stored."""
    return tier if isinstance(tier, str) and tier in TIERS else DEFAULT_TIER


def validate_max_concurrent_runs(value: object) -> int:
    """A per-node run limit: an integer from 1 to ``MAX_CONCURRENT_RUNS_LIMIT``."""
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError("max_concurrent_runs must be an integer")
    if not 1 <= value <= MAX_CONCURRENT_RUNS_LIMIT:
        raise ValueError(
            f"max_concurrent_runs must be between 1 and {MAX_CONCURRENT_RUNS_LIMIT}"
        )
    return value


def validate_max_transfer_bytes(value: object) -> int:
    """A per-file transfer cap: an integer number of bytes, 1 to ``MAX_TRANSFER_BYTES_LIMIT``."""
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError("max_transfer_bytes must be an integer")
    if not 1 <= value <= MAX_TRANSFER_BYTES_LIMIT:
        raise ValueError(
            f"max_transfer_bytes must be between 1 and {MAX_TRANSFER_BYTES_LIMIT}"
        )
    return value


def normalize_max_transfer_bytes(value: object) -> int:
    """A stored per-file transfer cap, or the default when nothing valid was stored."""
    try:
        return validate_max_transfer_bytes(value)
    except (TypeError, ValueError):
        return DEFAULT_MAX_TRANSFER_BYTES


# ---------------------------------------------------------------------------
# Node-side policy store
# ---------------------------------------------------------------------------


def node_policy_path() -> Path:
    """Install-level node policy: per-hub tiers and the local run ceiling."""
    from utils.paths.storage_roots import studio_root

    return studio_root() / "share" / "executor" / "node_policy.json"


def _default_policy() -> dict:
    from core.executor.sandbox import DEFAULT_SANDBOX_LEVEL

    return {
        "default_tier": DEFAULT_TIER,
        "tiers": {},
        "max_concurrent_runs": DEFAULT_MAX_CONCURRENT_RUNS,
        "max_transfer_bytes": DEFAULT_MAX_TRANSFER_BYTES,
        "sandbox_level": DEFAULT_SANDBOX_LEVEL,
    }


def get_node_policy() -> dict:
    """This node's tier policy; a missing or corrupt file means the defaults."""
    try:
        raw = node_policy_path().read_text(encoding = "utf-8")
    except (OSError, ValueError):
        return _default_policy()
    try:
        payload = json.loads(raw)
    except (TypeError, ValueError):
        return _default_policy()
    if not isinstance(payload, dict):
        return _default_policy()
    policy = _default_policy()
    if isinstance(payload.get("default_tier"), str):
        policy["default_tier"] = normalize_tier(payload["default_tier"])
    tiers = payload.get("tiers")
    if isinstance(tiers, dict):
        policy["tiers"] = {
            hub: normalize_tier(tier)
            for hub, tier in tiers.items()
            if isinstance(hub, str) and hub
        }
    try:
        policy["max_concurrent_runs"] = validate_max_concurrent_runs(
            payload.get("max_concurrent_runs")
        )
    except ValueError:
        pass
    try:
        policy["max_transfer_bytes"] = validate_max_transfer_bytes(
            payload.get("max_transfer_bytes")
        )
    except ValueError:
        pass
    from core.executor.sandbox import normalize_sandbox_level

    policy["sandbox_level"] = normalize_sandbox_level(payload.get("sandbox_level"))
    return policy


def _save_node_policy(policy: dict) -> dict:
    path = node_policy_path()
    directory = path.parent
    directory.mkdir(parents = True, exist_ok = True)
    try:
        os.chmod(directory, 0o700)
    except OSError:
        pass
    descriptor, temp_name = tempfile.mkstemp(
        dir = directory, prefix = ".node-policy-", suffix = ".tmp"
    )
    try:
        with os.fdopen(descriptor, "w", encoding = "utf-8") as handle:
            json.dump(policy, handle)
            handle.write("\n")
            handle.flush()
            os.fsync(handle.fileno())
        try:
            os.chmod(temp_name, 0o600)
        except OSError:
            pass
        os.replace(temp_name, path)
    except BaseException:
        try:
            os.unlink(temp_name)
        except OSError:
            pass
        raise
    return policy


def get_node_tier(hub_install_id: str | None = None) -> str:
    """This node's tier for one hub grant, or its default tier when unlisted."""
    policy = get_node_policy()
    if hub_install_id:
        return policy["tiers"].get(hub_install_id, policy["default_tier"])
    return policy["default_tier"]


def set_node_tier(hub_install_id: str, tier: str) -> str:
    """Store the tier for one hub grant; the next request uses it, never a running one."""
    tier = validate_tier(tier)
    if not isinstance(hub_install_id, str) or not hub_install_id:
        raise ValueError("hub_install_id must be a non-empty string")
    policy = get_node_policy()
    policy["tiers"][hub_install_id] = tier
    _save_node_policy(policy)
    return tier


def set_node_default_tier(tier: str) -> str:
    """Store the tier new hub grants start with."""
    tier = validate_tier(tier)
    policy = get_node_policy()
    policy["default_tier"] = tier
    _save_node_policy(policy)
    return tier


def get_node_max_concurrent_runs() -> int:
    """This node's own hard ceiling on simultaneous terminal runs."""
    return get_node_policy()["max_concurrent_runs"]


def set_node_max_concurrent_runs(value: int) -> int:
    """Store this node's own ceiling on simultaneous terminal runs."""
    value = validate_max_concurrent_runs(value)
    policy = get_node_policy()
    policy["max_concurrent_runs"] = value
    _save_node_policy(policy)
    return value


def get_node_max_transfer_bytes() -> int:
    """This node's own cap on a single transferred file, in bytes."""
    return get_node_policy()["max_transfer_bytes"]


def get_node_sandbox_level() -> str:
    """This node's OS-sandbox level for remote runs (``high`` by default)."""
    from core.executor.sandbox import normalize_sandbox_level

    return normalize_sandbox_level(get_node_policy().get("sandbox_level"))


def set_node_sandbox_level(value: object) -> str:
    """Store this node's OS-sandbox level for remote runs.

    Owner-only through ``PUT /api/executor/sandbox``. Applies to the
    next request, never to a run already going. Storing ``off`` does not
    by itself run anything unconfined: ``off`` is honoured only for a
    grant whose tier is ``full`` (see
    ``core.executor.sandbox.effective_sandbox_level``); for any other
    tier it clamps back to ``high``.
    """
    from core.executor.sandbox import validate_sandbox_level

    level = validate_sandbox_level(value)
    policy = get_node_policy()
    policy["sandbox_level"] = level
    _save_node_policy(policy)
    return level


def set_node_max_transfer_bytes(value: int) -> int:
    """Store this node's own cap on a single transferred file, in bytes.

    Owner-only through ``PUT /api/executor/limits``. Applies to the next
    transfer, never to one already going; the hub enforces its own copy
    before dispatching, and the smaller cap wins.
    """
    value = validate_max_transfer_bytes(value)
    policy = get_node_policy()
    policy["max_transfer_bytes"] = value
    _save_node_policy(policy)
    return value


# ---------------------------------------------------------------------------
# Command classification
# ---------------------------------------------------------------------------

_SEPARATORS = frozenset({";", "&&", "||", "|", "&", "(", ")"})


def _lex(command: str) -> list[str] | None:
    """Shell tokens for *command*, or ``None`` when it cannot be lexed."""
    try:
        lexer = shlex.shlex(command, posix = True, punctuation_chars = ";|&<>")
        lexer.whitespace_split = True
        return list(lexer)
    except ValueError:
        return None


def _command_words(tokens: list[str]) -> list[tuple[int, str]]:
    """(index, word) for each word that starts a command: the first token,
    and any token following a separator, an env assignment run, or ``env``.

    Only the shape is needed — which bare command names appear — so option
    tokens (``-rf``) are skipped and a word after a command word is an
    argument, not a new command.
    """
    words: list[tuple[int, str]] = []
    expect_command = True
    for index, token in enumerate(tokens):
        if token in _SEPARATORS:
            expect_command = True
            continue
        if expect_command:
            if re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*=.*", token):
                # A leading VAR=value assignment: the command follows it.
                continue
            if token.startswith("-"):
                continue
            words.append((index, token))
            # `env VAR=... cmd` prefixes a command the same way assignments do.
            expect_command = token == "env"
    return words


def classify_command_classes(command: str) -> dict[str, list[str]]:
    """Command classes *command* belongs to, with the evidence for each.

    Returns a mapping like ``{"network": ["curl"], "write": [">"]}``; an
    empty mapping means a routine read-only command, and ``{"unparseable":
    []}`` means the command could not be lexed at all. The scan is static
    and heuristic: it sees the command text, not what the shell will do
    with it (a ``python -c`` that builds a URL at runtime is not caught
    here — the tier check is a policy screen, not a sandbox).
    """
    if not command or not command.strip():
        return {}
    tokens = _lex(command)
    if tokens is None:
        return {"unparseable": []}
    found: dict[str, list[str]] = {}

    def _add(kind: str, evidence: str) -> None:
        found.setdefault(kind, [])
        if evidence not in found[kind]:
            found[kind].append(evidence)

    for index, word in _command_words(tokens):
        base = word.rsplit("/", 1)[-1]
        if base in _NETWORK_COMMANDS:
            _add("network", base)
        if base in _PRIVILEGE_COMMANDS:
            _add("privilege", base)
        if base in _WRITE_COMMANDS:
            _add("write", base)
        if base in _INSTALL_COMMANDS:
            rest = [
                t for t in tokens[index + 1 :] if not t.startswith("-")
            ]
            if rest and rest[0] in _INSTALL_SUBCOMMANDS:
                _add("install", f"{base} {rest[0]}")
        if base == "git":
            rest = [
                t for t in tokens[index + 1 :] if not t.startswith("-")
            ]
            if rest and rest[0] in _GIT_NETWORK_SUBCOMMANDS:
                _add("network", f"git {rest[0]}")
        if base in ("python", "python3", "node", "deno", "bun", "ruby", "perl", "php"):
            # A script runner's own arguments are not its class; only an
            # explicit `-m pip install` / `pip install` spelling counts.
            if "pip" in tokens[index + 1 : index + 4] and "install" in tokens:
                _add("install", f"{base} -m pip install")
        if base == "dd":
            if any(t.startswith("of=") for t in tokens[index + 1 :]):
                _add("write", "dd of=")
    for index, token in enumerate(tokens):
        if token in (">", ">>", ">|", "&>"):
            _add("write", token)
        elif re.fullmatch(r"\d+>", token):
            _add("write", token)
        elif token == ">&" and index + 1 < len(tokens) and tokens[index + 1].isdigit():
            # `2>&1` is a file-descriptor dup, not a write to a file.
            continue
    return found


def lexical_outside_read(command: str, working_folder: str | None) -> str | None:
    """First absolute (or ``..``-escaping) path token in *command* that sits
    lexically outside *working_folder*, or ``None``.

    Lexical only — the hub cannot resolve the node's symlinks, so the node
    re-checks with real resolution (see ``core.executor.terminal``). Used
    for the restricted tier's "reads only inside the working folder" rule.
    """
    if not working_folder:
        return None
    tokens = _lex(command)
    if tokens is None:
        return None
    folder = PurePosixPath(working_folder)
    for token in tokens:
        if token in _SEPARATORS or token.startswith("-"):
            continue
        if token.startswith("~"):
            candidate = PurePosixPath(token.replace("~", str(folder), 1))
        elif token.startswith("/"):
            candidate = PurePosixPath(token)
        elif ".." in PurePosixPath(token).parts:
            candidate = folder / token
        else:
            continue
        resolved = PurePosixPath(*_lexical_norm(candidate))
        if resolved != folder and folder not in resolved.parents:
            return token
    return None


def _lexical_norm(path: PurePosixPath) -> list[str]:
    """Resolve ``.`` and ``..`` lexically, without touching the filesystem."""
    parts: list[str] = []
    for part in path.parts:
        if part in ("", "."):
            continue
        if part == "..":
            if parts and parts[-1] != "..":
                parts.pop()
            continue
        parts.append(part)
    if path.is_absolute():
        return ["/", *parts]
    return parts


# ---------------------------------------------------------------------------
# Tier enforcement
# ---------------------------------------------------------------------------


def check_tier(
    tier: str,
    *,
    classes: dict[str, list[str]] | None = None,
    destructive: bool = False,
    approved: bool = False,
    outside_read: str | None = None,
) -> tuple[bool, str, str]:
    """Decide whether a terminal request may run under *tier*.

    Returns ``(allowed, reason, detail)``. ``reason`` is ``""`` when
    allowed, else ``"tier_denied"``; ``detail`` names the tier and the
    reason in words the hub can show verbatim. ``classes`` is the output
    of :func:`classify_command_classes`; ``destructive`` is Studio's own
    high-risk classification; ``approved`` is whether an explicit approval
    bound to this request id was given; ``outside_read`` is a path token
    the command reads from outside the working folder, when one was found.
    """
    tier = normalize_tier(tier) if tier in TIERS else tier
    if tier not in TIERS:
        return (
            False,
            "tier_denied",
            f"Tier {tier!r} is not a known permission tier, so the request is refused.",
        )
    classes = classes or {}
    label = TIER_LABELS[tier]

    def _deny(what: str, evidence: list[str] | None = None) -> tuple[bool, str, str]:
        detail = f"Tier '{label}' does not allow {what}."
        if evidence:
            detail += f" The command uses: {', '.join(evidence)}."
        return False, "tier_denied", detail

    def _needs_approval(
        what: str, evidence: list[str] | None = None
    ) -> tuple[bool, str, str]:
        if approved:
            return True, "", ""
        detail = (
            f"Tier '{label}' runs {what} only with an explicit approval for "
            "this request, and none was given."
        )
        if evidence:
            detail += f" The command uses: {', '.join(evidence)}."
        return False, "tier_denied", detail

    if tier == "restricted":
        if outside_read is not None:
            return _deny(
                f"reads outside the working folder ({outside_read})",
            )
        if "network" in classes:
            return _deny("network access", classes["network"])
        if "install" in classes:
            return _deny("installs", classes["install"])
        if "privilege" in classes:
            return _deny("privilege escalation", classes["privilege"])
        if destructive:
            return (
                False,
                "tier_denied",
                f"Tier '{label}' never runs destructive commands, even with an approval.",
            )
        if "write" in classes:
            return _needs_approval("writes", classes["write"])
        return True, "", ""
    if tier == "approve":
        if "install" in classes:
            return _needs_approval("installs", classes["install"])
        if "privilege" in classes:
            return _needs_approval(
                "privilege escalation", classes["privilege"]
            )
        # Destructive commands are not denied here: the destructive gate
        # owns them (it refuses without an approval bound to the request id
        # with reason "destructive_denied", in every tier). The tier only
        # adds the restricted tier's outright refusal, above.
        return True, "", ""
    # full
    return True, "", ""
