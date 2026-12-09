# SPDX-License-Identifier: AGPL-3.0-only
# Copyright 2026-present the Unsloth AI Inc. team. All rights reserved. See /studio/LICENSE.AGPL-3.0

"""Chunked file transfer between hub and node: hashing, paths, resume.

A transfer moves one file in ``TRANSFER_CHUNK_SIZE`` chunks over the
authenticated channel (see ``core.executor.transfers`` for the hub driver
and ``core.executor.node_channel`` for the node side). Every chunk carries
its own SHA-256, and the whole file carries one too, so a corrupted chunk
is caught where it lands and a corrupted file is caught before it is put
in place. File contents never enter the audit log — only paths, sizes and
hashes do.

Resume: the node keeps a partial file (``<dest>.partial``) and a small
manifest (``<dest>.partial.json``) naming the expected size, whole-file
hash, chunk size and chunk hashes. A new transfer for the same path, size
and hash does not restart: the node verifies the partial file's chunks
against the manifest, one by one from the start, and reports how many
leading bytes are already good. The hub then sends only the rest. The
manifest is advisory — verification is authoritative — so a manifest that
lies, or a partial written past its end, is corrected by the check, never
trusted.

Paths: a transfer path is resolved on the node inside the chat's working
folder only, with the same realpath + allowed-roots discipline as the
terminal slice (``core.executor.terminal.resolve_working_folder``). A
path that escapes the folder — ``..``, an absolute path outside it, or a
symlink in any component that points out — is refused before any byte
moves, on both sides of the check: the node resolves for real, and the
hub refuses a path that is already visibly outside the folder it sent.
"""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path

from core.executor.terminal import resolve_working_folder
from core.executor.tiers import TRANSFER_CHUNK_SIZE

# A transfer path is a relative path inside the working folder; anything
# longer is a bad request, not a file.
MAX_TRANSFER_PATH_CHARS = 4096


class TransferPathError(ValueError):
    """The transfer path escapes the working folder or names no file."""


class TransferTooLargeError(ValueError):
    """The file is bigger than the transfer cap."""

    def __init__(self, size: int, limit: int):
        super().__init__(
            f"The file is {size} bytes, over the transfer cap of {limit} bytes."
        )
        self.size = size
        self.limit = limit


def sha256_hex(data: bytes) -> str:
    """The SHA-256 of *data*, as lowercase hex."""
    return hashlib.sha256(data).hexdigest()


def chunk_hashes(data: bytes, chunk_size: int = TRANSFER_CHUNK_SIZE) -> list[str]:
    """One SHA-256 per chunk of *data*, in order; an empty file has no chunks."""
    return [
        sha256_hex(data[start : start + chunk_size])
        for start in range(0, len(data), chunk_size)
    ]


def chunk_count(total_size: int, chunk_size: int = TRANSFER_CHUNK_SIZE) -> int:
    """How many chunks a file of *total_size* bytes splits into."""
    if total_size <= 0:
        return 0
    return (int(total_size) + int(chunk_size) - 1) // int(chunk_size)


def chunk_bounds(
    index: int, total_size: int, chunk_size: int = TRANSFER_CHUNK_SIZE
) -> tuple[int, int]:
    """The ``(start, end)`` byte range of chunk *index* of a file of *total_size*."""
    start = int(index) * int(chunk_size)
    return start, min(int(total_size), start + int(chunk_size))


def _is_within(path: Path, root: Path) -> bool:
    try:
        path.relative_to(root)
    except ValueError:
        return False
    return True


def resolve_transfer_path(
    relative_path: str | None,
    working_folder: Path | str,
) -> Path:
    """Resolve a transfer path inside *working_folder* (symlinks included).

    *working_folder* must already be resolved. The path must be a non-empty
    relative path naming a file strictly inside the folder: an absolute
    path, a ``..`` that climbs out, a path that resolves to the folder
    itself, or any symlink component pointing out all raise
    :class:`TransferPathError` before any byte moves. A path that does not
    exist yet resolves through its parent, so a symlink in the parent
    directory cannot smuggle a new file out.
    """
    if relative_path is None or not str(relative_path).strip():
        raise TransferPathError("A transfer needs a file path inside the working folder.")
    raw = str(relative_path)
    if len(raw) > MAX_TRANSFER_PATH_CHARS:
        raise TransferPathError("The transfer path is too long.")
    candidate = Path(raw).expanduser()
    if candidate.is_absolute():
        raise TransferPathError(
            f"The transfer path {raw} must be relative to the working folder."
        )
    folder = Path(working_folder)
    try:
        resolved = (folder / candidate).resolve()
    except (OSError, RuntimeError) as exc:
        raise TransferPathError(
            f"The transfer path {raw} could not be resolved."
        ) from exc
    if resolved == folder or not _is_within(resolved, folder):
        raise TransferPathError(
            f"The transfer path {raw} escapes the working folder."
        )
    return resolved


def resolve_transfer_destination(
    relative_path: str | None,
    requested_folder: str | None,
) -> Path:
    """Resolve the working folder, then the transfer path inside it.

    One call for the node side: the folder itself must sit inside an
    allowed root (``resolve_working_folder`` raises
    ``FolderOutsideAllowedRoots`` otherwise), and the path inside it.
    """
    folder = resolve_working_folder(requested_folder)
    return resolve_transfer_path(relative_path, folder)


# ---------------------------------------------------------------------------
# Partial files and resume
# ---------------------------------------------------------------------------


def partial_path(destination: Path) -> Path:
    """Where the in-progress bytes for *destination* live."""
    return Path(str(destination) + ".partial")


def manifest_path(destination: Path) -> Path:
    """Where the partial file's manifest lives, next to it."""
    return Path(str(destination) + ".partial.json")


def write_transfer_manifest(
    destination: Path,
    *,
    total_size: int,
    total_sha256: str,
    chunk_size: int,
    hashes: list[str],
) -> dict:
    """Record what a partial file is supposed to become.

    Written atomically (a temp file renamed into place) so a half-written
    manifest is never read as a real one. A manifest whose fields do not
    match the transfer offered later means the partial is for another
    file, and the transfer restarts from zero.
    """
    manifest = {
        "total_size": int(total_size),
        "total_sha256": str(total_sha256),
        "chunk_size": int(chunk_size),
        "chunk_hashes": list(hashes),
    }
    path = manifest_path(destination)
    path.parent.mkdir(parents = True, exist_ok = True)
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_text(json.dumps(manifest, sort_keys = True), encoding = "utf-8")
    os.replace(tmp, path)
    return manifest


def read_transfer_manifest(destination: Path) -> dict | None:
    """The partial file's manifest, or ``None`` when there is none or it is unreadable."""
    try:
        payload = json.loads(manifest_path(destination).read_text(encoding = "utf-8"))
    except (OSError, ValueError):
        return None
    if not isinstance(payload, dict):
        return None
    try:
        total_size = int(payload["total_size"])
        chunk_size = int(payload["chunk_size"])
        hashes = list(payload["chunk_hashes"])
        total_sha256 = str(payload["total_sha256"])
    except (KeyError, TypeError, ValueError):
        return None
    if total_size < 0 or chunk_size <= 0 or not all(
        isinstance(h, str) for h in hashes
    ):
        return None
    if len(hashes) != chunk_count(total_size, chunk_size):
        return None
    return {
        "total_size": total_size,
        "total_sha256": total_sha256,
        "chunk_size": chunk_size,
        "chunk_hashes": hashes,
    }


def discard_partial(destination: Path) -> None:
    """Drop a partial file and its manifest; a fresh transfer starts from zero."""
    for path in (partial_path(destination), manifest_path(destination)):
        try:
            path.unlink()
        except OSError:
            pass


def verified_prefix_bytes(
    destination: Path,
    *,
    total_size: int,
    total_sha256: str,
    chunk_size: int,
    hashes: list[str],
) -> int:
    """How many leading bytes of the partial file are already good.

    Reads the partial chunk by chunk and checks each against its hash;
    the first mismatch, short read, or missing chunk ends the prefix. A
    partial with no matching manifest, or a manifest for another file, is
    discarded and counts as zero — the transfer restarts from the start
    rather than trusting bytes it cannot verify.
    """
    manifest = read_transfer_manifest(destination)
    if manifest is None:
        discard_partial(destination)
        return 0
    if (
        manifest["total_size"] != int(total_size)
        or manifest["total_sha256"] != str(total_sha256)
        or manifest["chunk_size"] != int(chunk_size)
        or manifest["chunk_hashes"] != list(hashes)
    ):
        discard_partial(destination)
        return 0
    partial = partial_path(destination)
    if not partial.is_file():
        return 0
    verified = 0
    try:
        with partial.open("rb") as handle:
            for index, expected in enumerate(hashes):
                start, end = chunk_bounds(index, total_size, chunk_size)
                data = handle.read(end - start)
                if len(data) != end - start:
                    break
                if sha256_hex(data) != expected:
                    break
                verified = end
    except OSError:
        return 0
    return verified


def verify_file_hash(path: Path, *, expected_sha256: str) -> bool:
    """True when the file at *path* hashes to *expected_sha256*."""
    hasher = hashlib.sha256()
    try:
        with Path(path).open("rb") as handle:
            while True:
                data = handle.read(1024 * 1024)
                if not data:
                    break
                hasher.update(data)
    except OSError:
        return False
    return hasher.hexdigest() == expected_sha256
